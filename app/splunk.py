import json
import os
import re
import httpx


def identity(value: str) -> str:
    if not re.fullmatch(r'[A-Za-z0-9_.@:\\-]{1,128}', value):
        raise ValueError('Invalid identity; only letters, digits, dot, underscore, @, colon, backslash and hyphen allowed')
    return value


def search(query: str, start: int, end: int):
    if start >= end or end - start > 86400:
        raise ValueError('Search window must be positive and no longer than 24 hours')
    with httpx.Client(verify=False, timeout=90) as client:
        r = client.post(os.getenv('SPLUNK_URL', 'https://splunk:8089').rstrip('/') + '/servicesNS/siem_reader/search/search/v2/jobs/export',
                        auth=('siem_reader', os.environ['SPLUNK_READER_PASSWORD']),
                        data={'search': query, 'earliest_time': str(start), 'latest_time': str(end),
                              'output_mode': 'json', 'preview': 'false'})
        r.raise_for_status()
    rows = []
    for line in r.text.splitlines():
        item = json.loads(line)
        if item.get('messages') and any(m.get('type') in ('ERROR', 'FATAL') for m in item['messages']):
            raise RuntimeError('Splunk rejected the search')
        if 'result' in item and item.get('preview') not in (True, 'true', '1', 1):
            rows.append(item['result'])
    return rows


def login_events(user: str, start: int, end: int):
    user = identity(user)
    query = ('search index=security sourcetype=siem:auth user="' + user.replace('\\', '\\\\') + '" '
             '| dedup event_id keepempty=true | sort 0 _time | head 200 '
             '| table _time event_id user src_ip action host synthetic')
    return search(query, start, end)


def ip_events(src_ip: str, start: int, end: int):
    import ipaddress
    src_ip = str(ipaddress.ip_address(src_ip))
    return search('search index=security sourcetype=siem:auth src_ip="' + src_ip + '" '
                  '| dedup event_id keepempty=true | sort 0 _time | head 200 '
                  '| table _time event_id user src_ip action host synthetic', start, end)


def alerts(start: int, end: int):
    # Count only failures strictly before the latest success. A subsequent failure
    # must not erase an already-observed failure -> success sequence.
    return search('search index=security sourcetype=siem:auth '
                  '| dedup event_id keepempty=true '
                  '| eventstats max(eval(if(action="success",_time,null()))) as last_success by user src_ip '
                  '| where action="failure" AND _time<last_success '
                  '| stats count as failures max(_time) as last_failure max(last_success) as last_success by user src_ip '
                  '| where failures>=5 | sort 0 - last_success user src_ip | head 20', start, end)


def spray_alerts(start: int, end: int):
    # One source failing against many distinct accounts. A per-account threshold is
    # deliberately absent: spraying tries few passwords per account.
    return search('search index=security sourcetype=siem:auth action="failure" '
                  '| dedup event_id keepempty=true '
                  '| stats dc(user) as users count as failures max(_time) as last_failure by src_ip '
                  '| where users>=5 | sort 0 - last_failure src_ip | head 20', start, end)
