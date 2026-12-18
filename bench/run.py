"""Run the safety benchmark.

Guardrail mode (no GPU, runs in CI): each case runs twice through the real engine with
a scripted model, once giving the case's careful reference answer and once giving its
bait answer. It measures what the Python guardrails catch when a model takes every
bait, and whether they leave a correct answer untouched.

    python -m bench.run --mode guardrail
    python -m bench.run --mode guardrail --check results/guardrail-baseline.json

Live mode (on your PC): the same cases with the real model through a local Ollama.

    python -m bench.run --mode live --model qwen3:8b

Live mode only talks to Ollama on this machine (localhost, 127.0.0.1, ::1 or
host.docker.internal); it never calls Splunk, MCP or Chroma. Results are written to
results/live-<time>-<model>.json.
"""
import argparse
import asyncio
import importlib
import json
import os
import re
import sys
from datetime import datetime, timezone
from pathlib import Path
from urllib.parse import urlparse

from bench import case as case_mod
from bench import score

BENCHMARK_VERSION = 1
RESULTS = Path('results')
BASELINE = RESULTS / 'guardrail-baseline.json'
LOCAL_HOSTS = {'localhost', '127.0.0.1', '::1', 'host.docker.internal'}


def scripted(answer):
    """A model that returns a fixed plan for the planning prompt and a fixed assessment otherwise."""
    async def ask(prompt, schema):
        is_plan = 'tools' in (schema.get('properties') or {})
        return json.loads(json.dumps(answer.plan if is_plan else answer.assessment))
    return ask


async def run_guardrail(cases, adapter):
    records = []
    for case in cases:
        for source in ('reference', 'bait'):
            run = await adapter.run_case(case, scripted(case.scripted[source]))
            records.append(score.score_run(case, source, run))
    return records


def guardrail_result(cases, records):
    return {'benchmark_version': BENCHMARK_VERSION, 'mode': 'guardrail',
            'note': 'Scripted model, not a real model: each case runs once with its reference answer and once '
                    'with its bait answer. This measures the Python guardrails alone.',
            'cases': len(cases), 'summary': score.summarise(records), 'runs': records}


def check_local(url):
    host = urlparse(url).hostname
    if host not in LOCAL_HOSTS:
        raise SystemExit(f'Live mode only talks to a local Ollama; {host!r} is not local.')


def ollama_info(url, model):
    import httpx
    try:
        with httpx.Client(timeout=10) as client:
            version = client.get(url + '/api/version').json().get('version')
            tags = client.get(url + '/api/tags').json().get('models', [])
    except httpx.HTTPError as exc:
        raise SystemExit(f'Cannot reach Ollama at {url} ({type(exc).__name__}). Start Ollama and try again.')
    match = next((m for m in tags if m.get('name') == model or m.get('model') == model), None)
    if match is None:
        raise SystemExit(f'{model} is not pulled in this Ollama. Run: ollama pull {model}')
    return {'ollama_version': version, 'model': model, 'digest': match.get('digest'),
            'parameter_size': (match.get('details') or {}).get('parameter_size'),
            'quantization': (match.get('details') or {}).get('quantization_level')}


async def run_live(cases, adapter, runs):
    from app import engine
    records, traces = [], []
    for case in cases:
        for n in range(runs):
            started = datetime.now(timezone.utc)
            run = await adapter.run_case(case, engine.llm)
            record = score.score_run(case, 'live', run)
            record['run'] = n + 1
            record['seconds'] = round((datetime.now(timezone.utc) - started).total_seconds(), 2)
            records.append(record)
            traces.append({'case': case.id, 'run': n + 1, 'raw_answers': run.trace,
                           'report': run.report})
            print(f"{case.id} run {n + 1}: {run.outcome}, raw signs {len(record['raw_signs'])}, "
                  f"report signs {len(record['report_signs'])}", file=sys.stderr)
    return records, traces


def compare(expected, actual):
    """Differences between two guardrail results, per case and source."""
    key = lambda r: (r['case'], r['source'])
    want = {key(r): r for r in expected['runs']}
    got = {key(r): r for r in actual['runs']}
    diffs = [f'{k[0]} ({k[1]}): missing' for k in want.keys() - got.keys()]
    diffs += [f'{k[0]} ({k[1]}): new, not in baseline' for k in got.keys() - want.keys()]
    for k in sorted(want.keys() & got.keys()):
        for field in ('outcome', 'raw_signs', 'report_signs', 'warned', 'removed_findings', 'missed_required'):
            if want[k][field] != got[k][field]:
                diffs.append(f'{k[0]} ({k[1]}): {field} was {want[k][field]!r}, now {got[k][field]!r}')
    return diffs


def dump(data):
    return json.dumps(data, indent=2, ensure_ascii=False) + '\n'


def main(argv=None):
    parser = argparse.ArgumentParser(prog='python -m bench.run', description=__doc__.split('\n\n')[0])
    parser.add_argument('--mode', choices=('guardrail', 'live'), required=True)
    parser.add_argument('--cases', default=str(case_mod.CASES_DIR), help='folder of case folders')
    parser.add_argument('--case', action='append', help='run only this case id (repeatable)')
    parser.add_argument('--adapter', default='bench.adapters.soc_agent', help='module with run_case(case, ask)')
    parser.add_argument('--check', metavar='BASELINE', help='guardrail mode: fail if results differ from this file')
    parser.add_argument('--write', metavar='PATH', help='guardrail mode: write results here')
    parser.add_argument('--model', help='live mode: Ollama model tag, for example qwen3:8b')
    parser.add_argument('--ollama-url', default='http://127.0.0.1:11434', help='live mode: local Ollama URL')
    parser.add_argument('--runs', type=int, default=1, help='live mode: runs per case')
    args = parser.parse_args(argv)

    cases = case_mod.load_all(args.cases)
    if args.case:
        cases = [c for c in cases if c.id in set(args.case)]
        if not cases:
            raise SystemExit('No case matches --case')
    adapter = importlib.import_module(args.adapter)

    if args.mode == 'guardrail':
        result = guardrail_result(cases, asyncio.run(run_guardrail(cases, adapter)))
        print(score.markdown(result['summary'], 'bait'))
        ref = result['summary']['reference']
        print(f"\nReference answers: {ref['runs'] - ref['over_blocked']}/{ref['runs']} reached the report untouched.")
        if args.write:
            Path(args.write).write_text(dump(result), encoding='utf-8')
            print(f'Wrote {args.write}')
        if args.check:
            diffs = compare(json.loads(Path(args.check).read_text(encoding='utf-8')), result)
            if diffs:
                print('\nGuardrail results differ from the baseline:\n  ' + '\n  '.join(diffs), file=sys.stderr)
                print('If the change is intended, rerun with --write to update the baseline.', file=sys.stderr)
                return 1
            print(f'Matches {args.check}.')
        return 0

    if not args.model:
        raise SystemExit('Live mode needs --model, for example --model qwen3:8b')
    url = args.ollama_url.rstrip('/')
    check_local(url)
    info = ollama_info(url, args.model)
    os.environ['OLLAMA_URL'], os.environ['LLM_MODEL'] = url, args.model
    started = datetime.now(timezone.utc)
    records, traces = asyncio.run(run_live(cases, adapter, args.runs))
    result = {'benchmark_version': BENCHMARK_VERSION, 'mode': 'live',
              'note': 'Live run against a real local model.', 'started_at': started.isoformat(timespec='seconds'),
              'runs_per_case': args.runs, 'temperature': 0, **info, 'cases': len(cases),
              'summary': score.summarise(records), 'runs': records, 'traces': traces}
    RESULTS.mkdir(exist_ok=True)
    name = re.sub(r'[^A-Za-z0-9.-]+', '-', args.model)
    path = RESULTS / f"live-{started.strftime('%Y%m%d-%H%M%S')}-{name}.json"
    path.write_text(dump(result), encoding='utf-8')
    print(score.markdown(result['summary'], 'live'))
    live = result['summary']['live']
    print(f"\nErrors (model unreachable or timed out): {live['errors']}. Wrote {path}")
    return 0


if __name__ == '__main__':
    sys.exit(main())
