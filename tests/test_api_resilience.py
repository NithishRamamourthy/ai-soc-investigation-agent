import json
import pytest
from fastapi.testclient import TestClient
from app import store, main, engine


@pytest.fixture
def client(tmp_path, monkeypatch):
    monkeypatch.setattr(store, 'ROOT', tmp_path)
    monkeypatch.setenv('AGENT_API_KEY', 'test-key')
    with TestClient(main.app) as client:
        client.headers['X-API-Key'] = 'test-key'
        yield client


def test_malformed_detection_does_not_hide_valid_alert(client, monkeypatch):
    monkeypatch.setattr(main.splunk, 'alerts', lambda *_: [
        {'user': 'invalid user', 'src_ip': '203.0.113.42', 'last_success': '10000'},
        {'user': 'alex', 'src_ip': '203.0.113.42', 'last_success': None},
        {'user': 'alex', 'src_ip': '203.0.113.42', 'last_success': '10000'},
    ])
    response = client.post('/api/alerts/collect')
    assert response.status_code == 200
    assert len(response.json()['cases']) == 1
    case_id = response.json()['cases'][0]['id']
    assert client.get('/api/cases/' + case_id).json()['alert'] == {
        'user': 'alex', 'src_ip': '203.0.113.42', 'start': 6400, 'end': 10001}
    with store.db() as c:
        skipped = c.execute("SELECT detail FROM audit WHERE action='invalid_alert_rows_skipped'").fetchone()
    assert json.loads(skipped['detail'])['count'] == 2


def test_approval_rolls_back_if_audit_cannot_be_written(client, monkeypatch):
    ran = []
    async def fake(case_id, alert):
        ran.append(case_id)
    monkeypatch.setattr(engine, 'investigate', fake)
    case_id = client.post('/api/cases', json={'user': 'alex', 'src_ip': '203.0.113.42',
                                           'start': 100, 'end': 200}).json()['id']
    def fail(*args, **kwargs):
        raise RuntimeError('simulated audit failure')
    monkeypatch.setattr(store, 'audit', fail)
    with pytest.raises(RuntimeError, match='simulated audit failure'):
        client.post(f'/api/cases/{case_id}/approve')
    assert client.get(f'/api/cases/{case_id}').json()['status'] == 'pending_approval'
    assert ran == []


def test_non_ascii_key_rejected(monkeypatch):
    from fastapi import HTTPException
    monkeypatch.setenv('AGENT_API_KEY', 'test-key')
    main.authorized('test-key')
    with pytest.raises(HTTPException) as exc:
        main.authorized('é')
    assert exc.value.status_code == 401
