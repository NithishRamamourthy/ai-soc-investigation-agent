"""Run the real investigation desk on synthetic data, with no Splunk, Chroma, Ollama or GPU.

For screenshots and quick demos. The FastAPI app, approval gate, engine, validators, count
checks and audit trail are the real code paths; only the three external services are replaced,
and only inside this process:

- Splunk detections and evidence return the lab's synthetic fixture events.
- Playbook retrieval returns real chunks from playbooks/ without Chroma.
- The model's answers are the illustrative plan and assessment from examples/build_sample_report.py,
  served at the HTTP layer so the real prompts, schemas and validators still run.

The app never imports this file. From the repository root:

    pip install -r requirements-dev.txt
    python -m scripts.demo_desk

Then open http://127.0.0.1:8090 and use the API key demo-key. The desk starts with the alex
brute-force case investigated and the password-spray case waiting for approval. Pass --empty
to start with no cases and click "Retrieve Splunk alerts" yourself. Data goes to a temporary
folder, never to ./data.
"""
import argparse
import json
import os
import tempfile
import threading
import time
from datetime import timedelta
from pathlib import Path

import httpx

from app import engine, rag, splunk, store
from examples import build_sample_report as sample

API_KEY = 'demo-key'
BRUTE_FORCE = sample.evidence()
SUCCESS = int((sample.START + timedelta(seconds=240)).timestamp())
SPRAY_IP = '198.51.100.7'
SPRAY = [{'_time': (sample.START + timedelta(minutes=8, seconds=20 * i)).isoformat(timespec='milliseconds'),
          'event_id': f'{sample.BATCH}-spray-{i}', 'user': user, 'src_ip': SPRAY_IP, 'action': 'failure',
          'host': 'lab-workstation', 'synthetic': 'true'}
         for i, user in enumerate(['jordan', 'priya', 'lee', 'morgan', 'casey', 'taylor'])]


def alerts(start, end):
    return [{'user': 'alex', 'src_ip': '203.0.113.42', 'failures': '8', 'last_success': str(SUCCESS)}]


def spray_alerts(start, end):
    last = int((sample.START + timedelta(minutes=8, seconds=100)).timestamp())
    return [{'src_ip': SPRAY_IP, 'users': '6', 'failures': '6', 'last_failure': str(last)}]


async def collect_evidence(case_id, alert, tools, limitations):
    return SPRAY if alert['skill'] == 'password-spray' else BRUTE_FORCE


def model(request):
    body = json.loads(request.content)
    if 'tools' in body['format'].get('properties', {}):
        answer = {'tools': ['get_user_logins', 'get_ip_activity']}
    else:
        answer = sample.build()['assessment']
    return httpx.Response(200, json={'message': {'content': json.dumps(answer)}})


def install(patch=setattr):
    """Swap the external services for the synthetic stand-ins. Tests pass monkeypatch.setattr."""
    real_client = httpx.AsyncClient
    patch(splunk, 'alerts', alerts)
    patch(splunk, 'spray_alerts', spray_alerts)
    patch(engine, 'collect_evidence', collect_evidence)
    patch(engine.httpx, 'AsyncClient', lambda **kwargs: real_client(transport=httpx.MockTransport(model)))
    patch(rag, 'retrieve', lambda query: sample.playbook_sources())


def seed(client, timeout=30):
    """Collect both synthetic alerts and approve the brute-force case through the real API."""
    headers = {'X-API-Key': API_KEY}
    client.post('/api/alerts/collect', headers=headers).raise_for_status()
    cases = client.get('/api/cases', headers=headers).json()
    brute = next(c for c in cases if c['alert']['skill'] == 'failed-login')
    client.post(f"/api/cases/{brute['id']}/approve", headers=headers).raise_for_status()
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        status = client.get(f"/api/cases/{brute['id']}", headers=headers).json()['status']
        if status != 'running':
            return status
        time.sleep(0.2)
    return 'running'


def main():
    import uvicorn
    from app.main import app

    parser = argparse.ArgumentParser(description=__doc__.split('\n')[0])
    parser.add_argument('--port', type=int, default=8090)
    parser.add_argument('--empty', action='store_true', help='start with no cases')
    args = parser.parse_args()

    os.environ['AGENT_API_KEY'] = API_KEY
    os.environ.setdefault('OLLAMA_URL', 'http://ollama.demo.invalid')
    store.ROOT = Path(tempfile.mkdtemp(prefix='soc-desk-demo-'))
    install()

    if not args.empty:
        def seed_when_up():
            with httpx.Client(base_url=f'http://127.0.0.1:{args.port}', timeout=10) as client:
                for _ in range(100):
                    try:
                        client.get('/health').raise_for_status()
                        break
                    except httpx.HTTPError:
                        time.sleep(0.1)
                print('Demo cases ready: alex brute-force ' + seed(client) + ', password-spray pending approval.')
        threading.Thread(target=seed_when_up, daemon=True).start()

    print(f'Synthetic demo desk at http://127.0.0.1:{args.port}  (API key: {API_KEY})')
    uvicorn.run(app, host='127.0.0.1', port=args.port, log_level='warning')


if __name__ == '__main__':
    main()
