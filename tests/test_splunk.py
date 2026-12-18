import json
import os
from urllib.parse import parse_qs

import httpx
import pytest

from app import splunk
from scripts import bootstrap


def test_export_uses_reader_context_and_discards_previews(monkeypatch):
    def respond(request):
        assert request.url.path == '/servicesNS/siem_reader/search/search/v2/jobs/export'
        form = parse_qs(request.content.decode())
        assert form['preview'] == ['false']
        assert form['earliest_time'] == ['10']
        return httpx.Response(200, text='\n'.join(json.dumps(item) for item in [
            {'preview': True, 'result': {'event_id': 'preview'}},
            {'preview': 'true', 'result': {'event_id': 'preview'}},
            {'preview': False, 'result': {'event_id': 'final'}},
        ]))
    client = httpx.Client(transport=httpx.MockTransport(respond))
    monkeypatch.setenv('SPLUNK_READER_PASSWORD', 'test-only')
    monkeypatch.setattr(splunk.httpx, 'Client', lambda **kwargs: client)
    assert splunk.search('search index=security', 10, 20) == [{'event_id': 'final'}]


def test_export_error_does_not_return_partial_evidence(monkeypatch):
    client = httpx.Client(transport=httpx.MockTransport(lambda request: httpx.Response(
        200, text='{"result":{"event_id":"partial"}}\n'
                  '{"messages":[{"type":"ERROR","text":"search failed"}]}')))
    monkeypatch.setenv('SPLUNK_READER_PASSWORD', 'test-only')
    monkeypatch.setattr(splunk.httpx, 'Client', lambda **kwargs: client)
    with pytest.raises(RuntimeError, match='rejected'):
        splunk.search('search index=security', 10, 20)


def test_provision_reconciles_existing_privileges_and_extraction(monkeypatch):
    updates = {}
    def respond(request):
        if request.method == 'GET':
            return httpx.Response(200, json={'entry': [{'content': {'token': 'test-token'}}]})
        updates[request.url.path] = parse_qs(request.content.decode(), keep_blank_values=True)
        return httpx.Response(200)
    monkeypatch.setenv('SPLUNK_READER_PASSWORD', 'test-only')
    with httpx.Client(base_url='https://splunk:8089', transport=httpx.MockTransport(respond)) as client:
        assert bootstrap.provision(client) == 'test-token'
    role = updates['/services/authorization/roles/siem_lab_reader']
    assert role['capabilities'] == ['search']
    assert role['imported_roles'] == ['']
    assert role['srchIndexesAllowed'] == ['security']
    assert updates['/services/authentication/users/siem_reader']['roles'] == ['siem_lab_reader']
    assert updates['/servicesNS/nobody/search/configs/conf-props/siem:auth']['KV_MODE'] == ['json']
    assert updates['/servicesNS/nobody/search/configs/conf-props/siem:auth/acl']['sharing'] == ['global']
    assert updates['/services/data/inputs/http/siem-lab-fixtures']['disabled'] == ['0']


def test_fixture_ids_stable_fresh_and_unique():
    events = bootstrap.fixture_events(18000)
    assert events == bootstrap.fixture_events(18001)
    assert events != bootstrap.fixture_events(19800)
    assert len({event['event']['event_id'] for event in events}) == 20
    assert all(18000 - 3600 < event['time'] < 18000 for event in events)
    assert all(event['event']['synthetic'] is True for event in events)


def test_seed_reconciles_partial_batch_and_skips_completed_batch(monkeypatch):
    events = bootstrap.fixture_events(18000)
    present = {event['event']['event_id'] for event in events[:5]}
    posts = []
    monkeypatch.setattr(bootstrap, 'indexed_ids', lambda client, events: present)
    def post(url, **kwargs):
        sent = [json.loads(line) for line in kwargs['content'].splitlines()]
        posts.append(sent)
        present.update(event['event']['event_id'] for event in sent)
        return httpx.Response(200, json={'code': 0}, request=httpx.Request('POST', url))
    monkeypatch.setattr(bootstrap.httpx, 'post', post)
    assert bootstrap.seed(None, 'test-token', events) == 15
    assert posts == [events[5:]]
    assert bootstrap.seed(None, 'test-token', events) == 0
    assert len(posts) == 1


def test_seed_does_not_blindly_replay_ambiguous_timeout(monkeypatch):
    calls = []
    monkeypatch.setattr(bootstrap, 'indexed_ids', lambda client, events: set())
    def post(url, **kwargs):
        calls.append(url)
        raise httpx.ReadTimeout('Acceptance unknown')
    monkeypatch.setattr(bootstrap.httpx, 'post', post)
    with pytest.raises(httpx.ReadTimeout):
        bootstrap.seed(None, 'test-token', bootstrap.fixture_events(18000))
    assert len(calls) == 1


@pytest.mark.skipif(os.getenv('SPLUNK_INTEGRATION_TESTS') != '1',
                    reason='Set SPLUNK_INTEGRATION_TESTS=1 with reader credentials for live SPL tests')
@pytest.mark.parametrize('actions,ids,expected', [
    (['failure'] * 5 + ['success', 'failure'], list(range(7)), 1),
    (['failure'] * 4 + ['success', 'failure'], list(range(6)), 0),
    (['success'] + ['failure'] * 5, list(range(6)), 0),
    (['failure'] * 5 + ['success'], [1, 1, 2, 3, 4, 5], 0),
    (['failure'] * 5 + ['success'], [None] * 6, 1),
])
def test_detection_live_spl(monkeypatch, actions, ids, expected):
    # Execute the actual detection pipeline against generated events in Splunk;
    # no indexed writes or admin credentials are needed.
    real_search = splunk.search
    action_cases = ','.join(f'n={n},"{action}"' for n, action in enumerate(actions, 1))
    id_cases = ','.join(f'n={n},' + ('null()' if value is None else f'"id-{value}"')
                        for n, value in enumerate(ids, 1))
    source = (f'| makeresults count={len(actions)} | streamstats count as n '
              f'| eval _time=100+n, action=case({action_cases}), event_id=case({id_cases}), '
              'user="alex", src_ip="203.0.113.42" ')
    def generated_search(query, start, end):
        return real_search(source + query[query.index('|'):], start, end)
    monkeypatch.setattr(splunk, 'search', generated_search)
    rows = splunk.alerts(1, 1000)
    assert len(rows) == expected
    if expected:
        assert int(rows[0]['failures']) == 5
        assert float(rows[0]['last_success']) == 106
