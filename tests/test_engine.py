import asyncio
import json
from datetime import timedelta
import sys

import pytest
from mcp import ClientSession, StdioServerParameters
from mcp.client.stdio import stdio_client
from mcp.types import CallToolResult, TextContent

from app import engine, mcp_server, rag, store


def test_actual_fastmcp_structured_output(monkeypatch):
    rows = [{'event_id': 'event-1', 'action': 'failure'}]
    monkeypatch.setattr(mcp_server, 'login_events', lambda *args: rows)

    async def check():
        content, structured = await mcp_server.mcp.call_tool(
            'get_user_logins', {'user': 'alex', 'start': 100, 'end': 200})
        assert structured == {'events': rows, 'limit': 200}
        result = CallToolResult(content=content, structuredContent=structured)
        assert engine.decode_tool_result(result)['events'] == rows

    asyncio.run(check())


def test_actual_stdio_server_schema_and_error():
    async def check():
        params = StdioServerParameters(command=sys.executable, args=['-m', 'app.mcp_server'])
        async with stdio_client(params) as (reader, writer):
            async with ClientSession(reader, writer, read_timeout_seconds=timedelta(seconds=15)) as session:
                await session.initialize()
                tools = (await session.list_tools()).tools
                assert {t.name for t in tools} == engine.ALLOWED_TOOLS
                assert all('events' in t.outputSchema['properties'] for t in tools)
                # Fails local validation before contacting Splunk.
                result = await session.call_tool('get_user_logins',
                                                 {'user': '*', 'start': 100, 'end': 200})
                with pytest.raises(RuntimeError):
                    engine.decode_tool_result(result)

    asyncio.run(check())


@pytest.mark.parametrize('wrapped', [False, True])
def test_structured_result_is_preferred_over_text(wrapped):
    payload = {'events': [{'event_id': 'real'}], 'limit': 200}
    result = CallToolResult(content=[TextContent(type='text', text='not JSON')],
                            structuredContent={'result': payload} if wrapped else payload)
    assert engine.decode_tool_result(result) == payload


def test_text_result_fallback_and_missing_id_rejected():
    payload = {'events': [], 'limit': 200}
    result = CallToolResult(content=[TextContent(type='text', text=json.dumps(payload))])
    assert engine.decode_tool_result(result) == payload
    result.structuredContent = {'events': [{'action': 'failure'}], 'limit': 200}
    with pytest.raises(ValueError):
        engine.decode_tool_result(result)


def test_prompt_budget_with_large_untrusted_fields():
    rows = [{'event_id': str(i), 'host': '界' * 100} for i in range(200)]
    context = [{'id': 'oversized', 'text': 'x' * 100000, 'source': 'test'}]
    limitations = []
    data, supplied = engine.assessment_input({'user': 'alex'}, context, rows, limitations)
    assert len(data.encode('utf-8')) < engine.MAX_PROMPT_BYTES - 500
    assert 0 < len(supplied) < 60
    assert json.loads(data)['evidence'] == supplied
    assert len(limitations) == 2
    assessment = {'summary': 'test', 'findings': [{'statement': 'claim', 'event_ids': ['199']}],
                  'hypotheses': [], 'unknowns': [], 'recommended_actions': []}
    with pytest.raises(ValueError):
        engine.validate_assessment(assessment, supplied)


def test_skill_cannot_expand_hardcoded_allowlist():
    skill = {'max_tools': 1, 'allowed_tools': ['disable_account'], 'required_tools': []}
    with pytest.raises(ValueError):
        engine.validate_plan({'tools': ['disable_account']}, skill)


def test_timeout_includes_semaphore_queue(tmp_path, monkeypatch):
    monkeypatch.setattr(store, 'ROOT', tmp_path)
    store.init()
    with store.db() as c:
        c.execute("INSERT INTO cases(id,status,alert,created) VALUES('queued','running','{}','now')")
    called = []

    async def fake_run(*args):
        called.append(args)

    async def check():
        monkeypatch.setattr(engine, 'LOCK', asyncio.Semaphore(0))
        monkeypatch.setattr(engine, 'INVESTIGATION_TIMEOUT', 0.01)
        monkeypatch.setattr(engine, 'run', fake_run)
        await engine.investigate('queued', {})

    asyncio.run(check())
    assert called == []
    with store.db() as c:
        row = c.execute("SELECT status,error FROM cases WHERE id='queued'").fetchone()
    assert row['status'] == 'failed'
    assert 'TimeoutError' in row['error']


def test_chroma_retrieval_explicit_embeddings(monkeypatch):
    import chromadb

    collection = chromadb.EphemeralClient().get_or_create_collection(
        'test-engine-playbooks', embedding_function=None)
    collection.upsert(ids=['one'], documents=['Check login source'],
                      metadatas=[{'source': 'auth.md'}], embeddings=[[1.0, 0.0]])
    monkeypatch.setattr(rag, 'collection', lambda: collection)
    monkeypatch.setattr(rag, 'embed', lambda texts: [[1.0, 0.0] for _ in texts])
    assert rag.retrieve('login') == [{'id': 'one', 'text': 'Check login source', 'source': 'auth.md'}]


def test_failure_handler_preserves_completed_case(tmp_path, monkeypatch):
    monkeypatch.setattr(store, 'ROOT', tmp_path)
    store.init()
    with store.db() as c:
        c.execute("INSERT INTO cases(id,status,alert,created) VALUES('done','completed','{}','now')")

    async def fake_run(*args):
        raise RuntimeError('late failure')

    async def check():
        monkeypatch.setattr(engine, 'LOCK', asyncio.Semaphore(1))
        monkeypatch.setattr(engine, 'run', fake_run)
        await engine.investigate('done', {})

    asyncio.run(check())
    with store.db() as c:
        assert c.execute("SELECT status FROM cases WHERE id='done'").fetchone()['status'] == 'completed'
        assert c.execute("SELECT COUNT(*) FROM audit WHERE case_id='done'").fetchone()[0] == 0
