"""The README's synthetic demo desk keeps working against the real app."""
from fastapi.testclient import TestClient

from app import store
from app.main import app
from scripts import demo_desk


def test_demo_desk_seeds_a_completed_case_and_a_pending_one(tmp_path, monkeypatch):
    monkeypatch.setattr(store, 'ROOT', tmp_path)
    monkeypatch.setenv('AGENT_API_KEY', demo_desk.API_KEY)
    demo_desk.install(monkeypatch.setattr)
    with TestClient(app) as client:
        assert demo_desk.seed(client) == 'completed'
        headers = {'X-API-Key': demo_desk.API_KEY}
        cases = {c['alert']['skill']: c for c in client.get('/api/cases', headers=headers).json()}
        assert cases['password-spray']['status'] == 'pending_approval'
        detail = client.get(f"/api/cases/{cases['failed-login']['id']}", headers=headers).json()
    report = detail['report']
    assert report['status'] == 'draft_requires_analyst_review'
    assert report['computed_facts']['failures'] == 8
    assert report['count_checks'] == {'rejected_findings': [], 'summary_flags': []}
    assert report['containment_executed'] is False
    assert [a['action'] for a in detail['audit']] == ['created', 'approved', 'retrieval', 'plan_validated',
                                                       'report_generated']
