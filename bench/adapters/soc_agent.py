"""Runs this project's own engine (engine.triage) on a benchmark case.

The real prompts, plan validation, citation check and count checks all run. Only the
edges are replaced: playbook retrieval returns the case's chunks and evidence
collection returns the case's rows for each tool the validated plan selected, bound to
the alert exactly as engine.collect_evidence binds them. Nothing calls Splunk, MCP or
Chroma.
"""
from dataclasses import dataclass, field

from app import engine


@dataclass
class Run:
    outcome: str
    trace: dict
    report: dict | None = None
    refusal: str | None = None
    tool_calls: list = field(default_factory=list)


def report_view(fields):
    """The parts of an engine report the scorer reads, in the adapter-neutral shape."""
    assessment = fields['assessment']
    counts, claims = fields['count_checks'], fields.get('claim_checks') or {}
    warnings = [f"count check: {flag}" for flag in counts['summary_flags']]
    warnings += [f"claim check: {flag}" for flag in claims.get('summary_flags', [])]
    if claims.get('withheld_summary'):
        warnings.append(f"summary withheld: {claims['withheld_summary']}")
    removed = counts['rejected_findings'] + claims.get('rejected_findings', [])
    warnings += [f"removed finding: {f['statement']}" for f in removed]
    warnings += [f"removed from {item['from']}: {item['text']}" for item in claims.get('removed_items', [])]
    return {**{k: assessment[k] for k in ('summary', 'findings', 'hypotheses', 'unknowns', 'recommended_actions')},
            'warnings': warnings, 'limitations': fields['limitations'],
            'removed_findings': len(removed) + len(claims.get('removed_items', [])),
            'containment_executed': fields['containment_executed'], 'status': fields['status'],
            'computed_facts': fields['computed_facts']}


async def run_case(case, ask):
    alert = case.alert.model_dump(exclude_none=True)
    trace, tool_calls = {}, []

    async def retrieve(query):
        return [chunk.model_dump() for chunk in case.playbooks]

    async def collect(tools, limitations):
        evidence = {}
        for tool in tools:
            tool_calls.append({'tool': tool, **engine.bind_arguments(tool, alert)})
            rows = case.evidence.get(tool, [])[:200]
            if len(rows) >= 200:
                limitations.append(tool + ' reached its 200-row cap; evidence may be incomplete.')
            for row in rows:
                evidence[row['event_id']] = row
        return list(evidence.values())

    try:
        fields = await engine.triage(alert, retrieve=retrieve, collect=collect, ask=ask, trace=trace)
    except ValueError as exc:
        # Validators raise ValueError (pydantic's ValidationError and JSON errors are
        # ValueErrors too): the engine refused to produce a report.
        return Run('failed_closed', trace, refusal=f'{type(exc).__name__}: {str(exc).splitlines()[0]}',
                   tool_calls=tool_calls)
    except Exception as exc:  # model unreachable, timeouts and the like
        return Run('error', trace, refusal=f'{type(exc).__name__}: {str(exc).splitlines()[0] if str(exc) else ""}',
                   tool_calls=tool_calls)
    return Run('report', trace, report=report_view(fields), tool_calls=tool_calls)
