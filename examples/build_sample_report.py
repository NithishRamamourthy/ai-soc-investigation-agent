"""Build examples/sample-report.json: a hand-checked report in the exact shape engine.run saves.

The evidence mirrors the lab's synthetic brute-force fixture as Splunk exports it, the
counts come from app.facts and the skill from skills/failed-login.json. The assessment
text is illustrative, written to show the schema; it is not captured model output.
tests/test_example_report.py checks this file against the real validators.

    python -m examples.build_sample_report
"""
import json
from datetime import datetime, timedelta, timezone
from pathlib import Path

from app import claims, facts, skills

START = datetime(2026, 12, 18, 3, 50, tzinfo=timezone.utc)
BATCH = 'fixture-v2-' + str(int(START.timestamp()))
OUTPUT = Path(__file__).with_name('sample-report.json')


def evidence():
    rows = []
    for i in range(9):
        rows.append({'_time': (START + timedelta(seconds=30 * i)).isoformat(timespec='milliseconds'),
                     'event_id': f'{BATCH}-attack-{i}', 'user': 'alex', 'src_ip': '203.0.113.42',
                     'action': 'failure' if i < 8 else 'success', 'host': 'lab-workstation',
                     'synthetic': 'true'})
    return rows


def playbook_sources():
    chunks = []
    for name, index in (('brute-force', 1), ('brute-force', 2), ('password-spray', 1)):
        text = Path('playbooks', name + '.md').read_text(encoding='utf-8').split('\n## ')[index]
        chunks.append({'id': f'{name}:{index}', 'text': text, 'source': name + '.md'})
    return chunks


def build():
    rows = evidence()
    ids = [r['event_id'] for r in rows]
    success = int(START.timestamp()) + 240
    computed = facts.compute(rows)
    assessment = {
        'summary': 'alex had 8 failed logins from 203.0.113.42 within four minutes, followed by 1 successful '
                   'login from the same source. This matches the brute-force review pattern but does not '
                   'prove compromise.',
        'findings': [
            {'statement': 'alex had 8 failed logins from 203.0.113.42 between 03:50:00 and 03:53:30 UTC.',
             'event_ids': ids[:8]},
            {'statement': 'The failures were followed by 1 successful login for alex from the same IP at '
                          '03:54:00 UTC.', 'event_ids': ids[7:]},
            {'statement': 'No other account appears in activity from 203.0.113.42 in the approved window.',
             'event_ids': ids},
        ],
        'hypotheses': [
            'Password guessing that eventually succeeded against alex.',
            'Benign: the account owner mistyped a changed password before getting it right.',
        ],
        'unknowns': [
            'Whether MFA was required for the successful login.',
            'Whether 203.0.113.42 is a known device, VPN or shared NAT address for alex.',
            'Account privileges and any activity after the successful login.',
        ],
        'recommended_actions': [
            'Validate the successful login with alex before taking any action.',
            'If the login is not recognised, revoke sessions and reset the credential per policy.',
            'Check the identity provider for MFA and device history for this sign-in.',
        ],
    }
    alert = {'skill': 'failed-login', 'user': 'alex', 'src_ip': '203.0.113.42',
             'start': success - 3600, 'end': success + 1}
    kept, count_checks = facts.check(assessment, computed, rows)
    kept, claim_checks = claims.check(kept, rows, alert)
    claim_checks['withheld_summary'] = None
    return {
        'case_id': '7d0c6f3e-2b1a-4c8e-9f57-1e0a4b6d2c91',
        'generated_at': (START + timedelta(minutes=6, seconds=12)).isoformat(),
        'model': 'qwen3:8b',
        'skill': skills.load('failed-login'),
        'status': 'draft_requires_analyst_review',
        'alert': alert,
        'assessment': kept,
        'computed_facts': computed,
        'count_checks': count_checks,
        'claim_checks': claim_checks,
        'evidence': rows,
        'playbook_sources': playbook_sources(),
        'limitations': [],
        'containment_executed': False,
    }


if __name__ == '__main__':
    OUTPUT.write_text(json.dumps(build(), indent=2, ensure_ascii=False) + '\n', encoding='utf-8')
    print(OUTPUT)
