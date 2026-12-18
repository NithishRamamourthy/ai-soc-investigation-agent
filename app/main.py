import asyncio
import hashlib
import hmac
import ipaddress
import json
import os
import time
import uuid
from contextlib import asynccontextmanager
from pathlib import Path
from fastapi import BackgroundTasks, Depends, FastAPI, Header, HTTPException
from fastapi.responses import FileResponse, Response
from pydantic import BaseModel, Field, field_validator, model_validator
from app import store, splunk, engine, skills


@asynccontextmanager
async def lifespan(app):
    store.init()
    yield


app = FastAPI(title='AI SOC Investigation Agent', lifespan=lifespan)


def authorized(x_api_key: str = Header(default='')):
    expected = os.getenv('AGENT_API_KEY', '')
    if not expected or not hmac.compare_digest(x_api_key.encode(), expected.encode()):
        raise HTTPException(401, 'Valid X-API-Key required')


class Alert(BaseModel):
    skill: str = 'failed-login'
    user: str | None = None
    src_ip: str
    start: int = Field(gt=0)
    end: int = Field(gt=0)

    @field_validator('skill')
    @classmethod
    def known_skill(cls, value):
        if value not in skills.available():
            raise ValueError('Unknown skill')
        return value

    @field_validator('user')
    @classmethod
    def valid_user(cls, value):
        return None if value is None else splunk.identity(value)

    @field_validator('src_ip')
    @classmethod
    def valid_ip(cls, value):
        return str(ipaddress.ip_address(value))

    @model_validator(mode='after')
    def window(self):
        if self.start >= self.end or self.end - self.start > 86400:
            raise ValueError('Window must be between 1 second and 24 hours')
        if self.skill == 'failed-login' and self.user is None:
            raise ValueError('failed-login alerts need a user')
        return self


@app.get('/', include_in_schema=False)
def home():
    return FileResponse(Path(__file__).parent / 'index.html')


@app.get('/health')
def health():
    return {'status': 'ok', 'scope': 'agent process only'}


@app.get('/api/readiness', dependencies=[Depends(authorized)])
def readiness():
    import httpx
    from app import rag
    checks = {}
    for name, action in {
        'splunk': lambda: splunk.search('search index=security | head 1', int(time.time())-3600, int(time.time())),
        'playbooks': lambda: rag.collection().count(),
        'ollama': lambda: httpx.get(os.getenv('OLLAMA_URL') + '/api/tags', timeout=10).raise_for_status().json(),
    }.items():
        try:
            value = action()
            if name == 'playbooks':
                checks[name] = 'ready' if value else 'not indexed'
            elif name == 'ollama':
                available = {m['name'] for m in value['models']}
                required = [os.getenv('LLM_MODEL'), os.getenv('EMBED_MODEL')]
                checks[name] = 'ready' if all(m in available or m + ':latest' in available for m in required) else 'models missing'
            else:
                checks[name] = 'ready'
        except Exception as exc:
            checks[name] = 'unavailable: ' + type(exc).__name__
    return checks


@app.post('/api/cases', dependencies=[Depends(authorized)], status_code=201)
def create_case(alert: Alert):
    payload = alert.model_dump()
    key = hashlib.sha256(json.dumps(payload, sort_keys=True).encode()).hexdigest()
    case_id = str(uuid.uuid4())
    with store.db() as c:
        inserted = c.execute('INSERT OR IGNORE INTO cases(id,alert_key,status,alert,created) VALUES(?,?,?,?,?)',
                             (case_id, key, 'pending_approval', json.dumps(payload), store.now()))
        if inserted.rowcount == 0:
            return dict(c.execute('SELECT id,status FROM cases WHERE alert_key=?', (key,)).fetchone())
        store.audit(case_id, 'created', {'alert': payload}, conn=c)
    return {'id': case_id, 'status': 'pending_approval'}


@app.get('/api/alerts', dependencies=[Depends(authorized)])
def get_alerts():
    # Stable minute bucket supports repeated polling without changing every second.
    end = int(time.time()) // 60 * 60
    start = end - 3600
    try:
        detections = [('failed-login', 'last_success', True, splunk.alerts(start, end)),
                      ('password-spray', 'last_failure', False, splunk.spray_alerts(start, end))]
    except Exception:
        raise HTTPException(503, 'Splunk alert retrieval unavailable')
    # Use event time to make each detection stable across polling windows.
    valid = []
    skipped = 0
    for skill, anchor, per_user, rows in detections:
        for row in rows:
            try:
                seen = int(float(row[anchor]))
                valid.append(Alert(skill=skill, user=row['user'] if per_user else None, src_ip=row['src_ip'],
                                   start=seen - 3600, end=seen + 1).model_dump())
            except (KeyError, TypeError, ValueError, OverflowError):
                skipped += 1
    if skipped:
        store.audit(None, 'invalid_alert_rows_skipped', {'count': skipped})
    return valid


@app.post('/api/alerts/collect', dependencies=[Depends(authorized)])
def collect_alerts():
    return {'cases': [create_case(Alert(**a)) for a in get_alerts()]}


@app.get('/api/cases', dependencies=[Depends(authorized)])
def cases():
    with store.db() as c:
        rows = c.execute('SELECT id,status,alert,error,created FROM cases ORDER BY created DESC LIMIT 100').fetchall()
    return [{**dict(r), 'alert': json.loads(r['alert'])} for r in rows]


@app.get('/api/reports', dependencies=[Depends(authorized)])
def completed_reports():
    with store.db() as c:
        rows = c.execute("SELECT report FROM cases WHERE status='completed' ORDER BY created DESC LIMIT 20").fetchall()
    return {'reports': [json.loads(r['report']) for r in rows],
            'delivery_note': 'Snapshot of latest 20 reports; downstream delivery must deduplicate by case_id.'}


def case(case_id):
    with store.db() as c:
        row = c.execute('SELECT * FROM cases WHERE id=?', (case_id,)).fetchone()
    if row is None:
        raise HTTPException(404, 'Case not found')
    return dict(row)


@app.get('/api/cases/{case_id}', dependencies=[Depends(authorized)])
def detail(case_id: str):
    result = case(case_id)
    result['alert'] = json.loads(result['alert'])
    result['report'] = json.loads(result['report']) if result['report'] else None
    with store.db() as c:
        result['audit'] = [dict(r) for r in c.execute('SELECT * FROM audit WHERE case_id=? ORDER BY id', (case_id,)).fetchall()]
    return result


@app.post('/api/cases/{case_id}/approve', dependencies=[Depends(authorized)])
def approve(case_id: str, tasks: BackgroundTasks):
    row = case(case_id)
    with store.db() as c:
        updated = c.execute("UPDATE cases SET status='running',error=NULL WHERE id=? AND status IN ('pending_approval','failed')", (case_id,))
        if updated.rowcount != 1:
            raise HTTPException(409, 'Case is already approved, completed or rejected')
        store.audit(case_id, 'approved', {'scope': 'read-only evidence collection and draft report', 'actor': 'local_api_key_holder'}, conn=c)
    tasks.add_task(engine.investigate, case_id, json.loads(row['alert']))
    return {'id': case_id, 'status': 'running'}


@app.post('/api/cases/{case_id}/reject', dependencies=[Depends(authorized)])
def reject(case_id: str):
    case(case_id)
    with store.db() as c:
        updated = c.execute("UPDATE cases SET status='rejected' WHERE id=? AND status='pending_approval'", (case_id,))
        if updated.rowcount != 1:
            raise HTTPException(409, 'Only pending cases can be rejected')
        store.audit(case_id, 'rejected', {'actor': 'local_api_key_holder'}, conn=c)
    return {'status': 'rejected'}


@app.get('/api/cases/{case_id}/report', dependencies=[Depends(authorized)])
def report(case_id: str):
    row = case(case_id)
    if not row['report']:
        raise HTTPException(409, 'Report not ready')
    return Response(row['report'], media_type='application/json',
                    headers={'Content-Disposition': f'attachment; filename="incident-{row["id"]}.json"'})
