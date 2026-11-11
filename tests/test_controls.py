import pytest
from fastapi.testclient import TestClient
from app import store, main, engine
from app.splunk import identity


@pytest.fixture
def client(tmp_path, monkeypatch):
    monkeypatch.setattr(store, 'ROOT', tmp_path)
    monkeypatch.setenv('AGENT_API_KEY', 'test-only-key')
    with TestClient(main.app) as c:
        yield c


def test_auth_and_approval_gate(client, monkeypatch):
    calls = []
    async def fake(case_id, alert):
        calls.append(case_id)
    monkeypatch.setattr(engine, 'investigate', fake)
    headers = {'X-API-Key': 'test-only-key'}
    payload = {'user': 'alex', 'src_ip': '203.0.113.42', 'start': 100, 'end': 200}
    assert client.post('/api/cases', json=payload).status_code == 401
    response = client.post('/api/cases', json=payload, headers=headers)
    assert response.status_code == 201
    case_id = response.json()['id']
    assert response.json()['status'] == 'pending_approval'
    assert calls == []
    assert client.post('/api/cases', json=payload, headers=headers).json()['id'] == case_id
    assert client.post(f'/api/cases/{case_id}/approve').status_code == 401
    assert calls == []
    assert client.post(f'/api/cases/{case_id}/approve', headers=headers).status_code == 200
    assert calls == [case_id]
    assert client.post(f'/api/cases/{case_id}/approve', headers=headers).status_code == 409


def test_rejection_blocks_execution(client):
    headers = {'X-API-Key': 'test-only-key'}
    case_id = client.post('/api/cases', headers=headers, json={
        'user': 'alex', 'src_ip': '203.0.113.42', 'start': 100, 'end': 200}).json()['id']
    assert client.post(f'/api/cases/{case_id}/reject', headers=headers).status_code == 200
    assert client.post(f'/api/cases/{case_id}/approve', headers=headers).status_code == 409


@pytest.mark.parametrize('value', ['alex" | delete', '*', 'a\n| rest /services', 'a b'])
def test_spl_injection_rejected(value):
    with pytest.raises(ValueError):
        identity(value)


def test_oversized_window_rejected(client):
    assert client.post('/api/cases', headers={'X-API-Key': 'test-only-key'}, json={
        'user': 'alex', 'src_ip': '203.0.113.42', 'start': 1, 'end': 100000}).status_code == 422


def test_disallowed_plan_rejected():
    skill = {'max_tools': 2, 'allowed_tools': ['get_user_logins'], 'required_tools': ['get_user_logins']}
    with pytest.raises(ValueError):
        engine.validate_plan({'tools': ['get_user_logins', 'disable_account']}, skill)


def test_hallucinated_citation_rejected():
    assessment = {'summary': 'test', 'findings': [{'statement': 'claim', 'event_ids': ['invented']}],
                  'hypotheses': [], 'unknowns': [], 'recommended_actions': []}
    with pytest.raises(ValueError):
        engine.validate_assessment(assessment, [{'event_id': 'real'}])
