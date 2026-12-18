"""Real-service smoke test. Requires bootstrapped synthetic logs and downloaded models."""
import json
import os
import time
from datetime import datetime, timezone
import httpx


def main():
    started = datetime.now(timezone.utc)
    with httpx.Client(base_url=os.getenv('AGENT_URL', 'http://localhost:8080'), headers={
            'X-API-Key': os.environ['AGENT_API_KEY']}, timeout=120) as client:
        readiness = client.get('/api/readiness')
        readiness.raise_for_status()
        assert readiness.json() == {'splunk': 'ready', 'playbooks': 'ready', 'ollama': 'ready'}, readiness.json()
        for attempt in range(30):
            response = client.post('/api/alerts/collect')
            response.raise_for_status()
            cases = response.json()['cases']
            if cases:
                break
            time.sleep(5)
        else:
            raise AssertionError('No fixture alerts found in Splunk')
        candidates = [client.get('/api/cases/' + c['id']).json() for c in cases]
        fixture = next((c for c in candidates if c['alert']['user'] == 'alex'
                        and c['alert']['src_ip'] == '203.0.113.42'), None)
        assert fixture, 'Expected synthetic fixture alert for alex / 203.0.113.42'
        assert any(c['alert'].get('skill') == 'password-spray' and c['alert']['src_ip'] == '198.51.100.7'
                   for c in candidates), 'Expected synthetic password-spray alert for 198.51.100.7'
        # A fresh bounded window avoids reusing a report from a prior smoke run.
        payload = {**fixture['alert'], 'end': int(time.time()) + 1}
        created = client.post('/api/cases', json=payload)
        created.raise_for_status()
        assert created.json()['status'] == 'pending_approval', 'Smoke case already exists; rerun after this second'
        case_id = created.json()['id']
        approved = client.post(f'/api/cases/{case_id}/approve')
        approved.raise_for_status()
        assert approved.json()['status'] == 'running'
        for attempt in range(250):
            detail = client.get('/api/cases/' + case_id).json()
            if detail['status'] == 'failed':
                raise AssertionError(detail['error'])
            if detail['status'] == 'completed':
                break
            time.sleep(5)
        else:
            raise AssertionError('Investigation exceeded smoke-test deadline')
        report = detail['report']
        assert len(report['evidence']) >= 9
        assert report['assessment']['findings'], 'Expected evidence-backed findings'
        assert report['containment_executed'] is False
        assert report['status'] == 'draft_requires_analyst_review'
        assert report['case_id'] == case_id
        assert datetime.fromisoformat(report['generated_at']) >= started
        evidence_ids = {e['event_id'] for e in report['evidence']}
        assert len(evidence_ids) == len(report['evidence'])
        assert all(f['event_ids'] and set(f['event_ids']) <= evidence_ids for f in report['assessment']['findings'])
        assert any(a['action'] == 'approved' for a in detail['audit'])
        assert any(a['action'] == 'tool_completed' for a in detail['audit'])
        downloaded = client.get(f'/api/cases/{case_id}/report')
        assert downloaded.status_code == 200 and downloaded.json()['case_id'] == case_id
        print(json.dumps({'result': 'passed', 'case_id': case_id, 'events': len(report['evidence']),
                          'findings': len(report['assessment']['findings']),
                          'audit_actions': [a['action'] for a in detail['audit']]}))


if __name__ == '__main__':
    main()
