import asyncio
import json
from types import SimpleNamespace

import httpx
import pytest

from app import engine, rag, store

PLAYBOOK = [{'id': 'brute-force:1', 'text': 'Verify event chronology.', 'source': 'brute-force.md'}]


@pytest.fixture
def investigation(tmp_path, monkeypatch):
    """Run the real engine.run with Splunk, Chroma and Ollama replaced by stubs.

    The model is stubbed at the HTTP layer, so the real prompts, schemas and
    validators run. `answer(kind, request)` returns the model's JSON for 'plan'
    or 'assessment'.
    """
    monkeypatch.setattr(store, 'ROOT', tmp_path)
    store.init()
    real_client = httpx.AsyncClient

    def go(alert, rows, answer, case_id='case-1'):
        seen = SimpleNamespace(requests=[], retrieval=[], tool_calls=[])

        def ollama(request):
            body = json.loads(request.content)
            seen.requests.append(body)
            kind = 'plan' if 'tools' in body['format'].get('properties', {}) else 'assessment'
            return httpx.Response(200, json={'message': {'content': json.dumps(answer(kind, body))}})

        async def collect(case_id, alert, tools, limitations):
            seen.tool_calls.extend(engine.bind_arguments(tool, alert) for tool in tools)
            return rows

        monkeypatch.setattr(engine.httpx, 'AsyncClient',
                            lambda **kwargs: real_client(transport=httpx.MockTransport(ollama)))
        monkeypatch.setattr(rag, 'retrieve', lambda query: seen.retrieval.append(query) or PLAYBOOK)
        monkeypatch.setattr(engine, 'collect_evidence', collect)
        with store.db() as c:
            c.execute("INSERT INTO cases(id,status,alert,created) VALUES(?,?,?,?)",
                      (case_id, 'running', json.dumps(alert), store.now()))
        asyncio.run(engine.run(case_id, alert))
        with store.db() as c:
            row = c.execute('SELECT report FROM cases WHERE id=?', (case_id,)).fetchone()
        seen.report = json.loads(row['report'])
        return seen

    return go


@pytest.fixture
def auth_events():
    return make_events


def make_events(prefix, user, src_ip, actions, start=1_000_000):
    return [{'_time': str(start + i * 30), 'event_id': f'{prefix}-{i}', 'user': user, 'src_ip': src_ip,
             'action': action, 'host': 'lab-workstation', 'synthetic': True}
            for i, action in enumerate(actions)]
