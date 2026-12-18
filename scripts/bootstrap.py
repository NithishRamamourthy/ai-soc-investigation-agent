"""Provision the local lab and seed explicitly synthetic authentication events."""
import json
import os
import time
import uuid
from urllib.parse import quote

import httpx


def ensure(client, path, name, data):
    """Reconcile existing lab-owned settings as well as creating new objects."""
    target = f'{path}/{quote(name, safe="")}'
    response = client.get(target, params={'output_mode': 'json'})
    if response.status_code == 404:
        response = client.post(path, data={'name': name, **data})
    else:
        response.raise_for_status()
        response = client.post(target, data=data)
    response.raise_for_status()


def provision(client):
    ensure(client, '/services/data/indexes', 'security', {'maxTotalDataSizeMB': '1024'})
    ensure(client, '/services/authorization/roles', 'siem_lab_reader', {
        'capabilities': 'search', 'imported_roles': '', 'srchIndexesAllowed': 'security',
        'srchIndexesDefault': 'security', 'srchJobsQuota': '3', 'srchDiskQuota': '100'})
    ensure(client, '/services/authentication/users', 'siem_reader', {
        'password': os.environ['SPLUNK_READER_PASSWORD'], 'roles': 'siem_lab_reader',
        'force-change-pass': 'false'})
    # The reader's searches explicitly use the search app. Export the extraction
    # globally as well so searches in Splunk Web see the same fixture fields.
    props = '/servicesNS/nobody/search/configs/conf-props'
    ensure(client, props, 'siem:auth', {'KV_MODE': 'json', 'AUTO_KV_JSON': 'true'})
    client.post(props + '/siem%3Aauth/acl', data={
        'owner': 'nobody', 'sharing': 'global', 'perms.read': '*', 'perms.write': 'admin',
    }).raise_for_status()
    client.post('/services/data/inputs/http/http', data={
        'disabled': '0', 'enableSSL': '0'}).raise_for_status()
    path = '/services/data/inputs/http/siem-lab-fixtures'
    found = client.get(path, params={'output_mode': 'json'})
    settings = {'index': 'security', 'indexes': 'security', 'sourcetype': 'siem:auth',
                'disabled': '0', 'useACK': '0'}
    if found.status_code == 404:
        token = str(uuid.uuid4())
        client.post('/services/data/inputs/http', data={
            'name': 'siem-lab-fixtures', 'token': token, **settings}).raise_for_status()
    else:
        found.raise_for_status()
        token = found.json()['entry'][0]['content']['token']
        client.post(path, data=settings).raise_for_status()
    return token


def fixture_events(now):
    # Stable IDs/timestamps make reinitialization and ambiguous HEC retries
    # reconcilable. A new half-hour bucket provides fresh demonstration data.
    epoch = int(now) // 1800 * 1800 - 600
    batch = f'fixture-v2-{epoch}'
    events = []
    for kind, count, user, src_ip in [('attack', 9, 'alex', '203.0.113.42'),
                                      ('benign', 5, 'sam', '192.0.2.10')]:
        for i in range(count):
            events.append({
                'time': epoch + i * 30, 'host': 'lab-workstation', 'index': 'security',
                'sourcetype': 'siem:auth', 'event': {
                    'event_id': f'{batch}-{kind}-{i}', 'user': user, 'src_ip': src_ip,
                    'action': 'failure' if kind == 'attack' and i < 8 else 'success',
                    'synthetic': True}})
    # One failure per account from a single source: the password-spray scenario.
    for i, user in enumerate(['jordan', 'priya', 'lee', 'morgan', 'casey', 'taylor']):
        events.append({
            'time': epoch + 300 + i * 20, 'host': 'lab-workstation', 'index': 'security',
            'sourcetype': 'siem:auth', 'event': {
                'event_id': f'{batch}-spray-{i}', 'user': user, 'src_ip': '198.51.100.7',
                'action': 'failure', 'synthetic': True}})
    return events


def indexed_ids(client, events):
    ids = [event['event']['event_id'] for event in events]
    query = ('search index=security sourcetype=siem:auth '
             '| search event_id IN (' + ','.join(f'"{value}"' for value in ids) + ') '
             '| dedup event_id | table event_id')
    response = client.post('/servicesNS/admin/search/search/v2/jobs/export', data={
        'search': query, 'earliest_time': str(min(e['time'] for e in events) - 1),
        'latest_time': str(max(e['time'] for e in events) + 1),
        'output_mode': 'json', 'preview': 'false'})
    response.raise_for_status()
    found = set()
    for line in response.text.splitlines():
        item = json.loads(line)
        if any(m.get('type') in ('ERROR', 'FATAL') for m in item.get('messages', [])):
            raise RuntimeError('Splunk could not verify fixture ingestion')
        if 'result' in item and item.get('preview') not in (True, 'true', '1', 1):
            value = item['result']['event_id']
            found.update(value if isinstance(value, list) else [value])
    return found


def seed(client, token, events):
    existing = indexed_ids(client, events)
    missing = [event for event in events if event['event']['event_id'] not in existing]
    if not missing:
        return 0
    hec = os.getenv('SPLUNK_HEC_URL', 'http://splunk:8088/services/collector/event')
    for attempt in range(30):
        try:
            result = httpx.post(hec, headers={'Authorization': 'Splunk ' + token,
                                            'Content-Type': 'application/json'},
                                content='\n'.join(json.dumps(e) for e in missing), timeout=20)
            result.raise_for_status()
            if result.json().get('code') != 0:
                raise RuntimeError('HEC rejected fixture events')
            break
        except (httpx.ConnectError, httpx.ConnectTimeout):
            # Retry only failures before transmission. A read/write timeout may
            # have ingested data; a rerun reconciles it instead of blindly replaying.
            time.sleep(2)
    else:
        raise RuntimeError('HEC unavailable')
    expected = {event['event']['event_id'] for event in events}
    for attempt in range(30):
        if expected <= indexed_ids(client, events):
            return len(missing)
        time.sleep(2)
    raise RuntimeError('HEC accepted fixtures but they are not yet searchable; rerun initialization')


def main():
    base = os.getenv('SPLUNK_URL', 'https://splunk:8089')
    with httpx.Client(base_url=base, verify=False, timeout=30,
                      auth=('admin', os.environ['SPLUNK_ADMIN_PASSWORD'])) as client:
        for attempt in range(90):
            try:
                response = client.get('/services/server/info', params={'output_mode': 'json'})
                if response.status_code == 200:
                    break
            except httpx.HTTPError:
                pass
            time.sleep(5)
        else:
            raise RuntimeError('Splunk did not become ready within 450 seconds')
        token = provision(client)
        seeded = seed(client, token, fixture_events(time.time()))
    from app import rag
    print(json.dumps({'seeded_events': seeded, 'synthetic': True, 'playbooks': rag.ingest()}))


if __name__ == '__main__':
    main()
