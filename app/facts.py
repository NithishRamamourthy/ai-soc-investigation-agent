"""Deterministic counts over collected evidence, and checks that model text agrees with them.

An 8B model can miscount. Counting is not a reasoning task, so Python does it: the
figures below are given to the model as facts, and any finding whose numbers about
failures, successes or accounts match none of them is moved out of the report.
"""
import re
from collections import Counter
from datetime import datetime

WORDS = {'no': 0, 'zero': 0, 'one': 1, 'a single': 1, 'single': 1, 'two': 2, 'three': 3,
         'four': 4, 'five': 5, 'six': 6, 'seven': 7, 'eight': 8, 'nine': 9, 'ten': 10,
         'eleven': 11, 'twelve': 12, 'thirteen': 13, 'fourteen': 14, 'fifteen': 15,
         'sixteen': 16, 'seventeen': 17, 'eighteen': 18, 'nineteen': 19, 'twenty': 20}
NUMBER = r'(\d+|' + '|'.join(sorted(map(re.escape, WORDS), key=len, reverse=True)) + r')'
# A standalone number (not part of an IP, time or decimal), up to two qualifying words ("consecutive authentication"), then the noun.
STANDALONE = r'(?<![\w.:/-])'
CLAIMS = {
    'failures': re.compile(STANDALONE + NUMBER + r'\s+((?:[a-z-]+\s+){0,2}?)(?:failed|failures?|unsuccessful)\b', re.I),
    'successes': re.compile(STANDALONE + NUMBER + r'\s+((?:[a-z-]+\s+){0,2}?)(?:successful|successes|success)\b', re.I),
    'accounts': re.compile(STANDALONE + NUMBER + r'\s+((?:[a-z-]+\s+){0,2}?)(?:users|accounts|usernames|user accounts)\b', re.I),
}
# Thresholds and bounds ("at least 5 failures", "5 or more failures") are not counts.
BOUND_BEFORE = re.compile(r'(at least|more than|fewer than|less than|threshold of|up to|over|under|minimum of|maximum of)\s*$', re.I)
BOUND_WORDS = re.compile(r'\b(or more|or fewer|more|fewer|plus)\b', re.I)


def action(row):
    value = str(row.get('action', '')).strip().lower()
    return value if value in ('failure', 'success') else 'other'


def event_time(row):
    """Splunk exports _time as epoch or ISO-8601 text; unknown values sort first."""
    value = row.get('_time')
    try:
        return float(value)
    except (TypeError, ValueError):
        pass
    try:
        return datetime.fromisoformat(str(value).replace('Z', '+00:00')).timestamp()
    except ValueError:
        return float('-inf')


def pair_key(row):
    if row.get('user') is None or row.get('src_ip') is None:
        return None
    return f"{row['user']} from {row['src_ip']}"


def compute(rows):
    """Counts over every collected event, keyed so the model and the checks share them."""
    by_user, by_ip, by_pair = {}, {}, {}
    for row in rows:
        kind = action(row)
        pair = pair_key(row)
        for table, key in ((by_user, row.get('user')), (by_ip, row.get('src_ip')), (by_pair, pair)):
            if key is None:
                continue
            table.setdefault(str(key), Counter())[kind] += 1
    pairs_before_success = {}
    for pair in by_pair:
        ordered = sorted((r for r in rows if pair_key(r) == pair),
                         key=event_time)
        successes = [i for i, r in enumerate(ordered) if action(r) == 'success']
        if successes:
            pairs_before_success[pair] = sum(action(r) == 'failure' for r in ordered[:successes[-1]])
    totals = Counter(action(r) for r in rows)
    shape = lambda table: {k: {'failures': v['failure'], 'successes': v['success']} for k, v in sorted(table.items())}
    return {
        'computed_by': 'python',
        'total_events': len(rows),
        'failures': totals['failure'],
        'successes': totals['success'],
        'other_actions': totals['other'],
        'distinct_users': len(by_user),
        'distinct_users_with_failures': sum(1 for v in by_user.values() if v['failure']),
        'distinct_users_with_successes': sum(1 for v in by_user.values() if v['success']),
        'distinct_src_ips': len(by_ip),
        'by_user': shape(by_user),
        'by_src_ip': shape(by_ip),
        'by_user_and_src_ip': shape(by_pair),
        'failures_before_last_success': pairs_before_success,
    }


def for_prompt(facts, limit=10):
    """Totals plus the busiest entries of each table, so counts never crowd out evidence."""
    compact = dict(facts)
    for table in ('by_user', 'by_src_ip', 'by_user_and_src_ip', 'failures_before_last_success'):
        items = facts[table].items()
        ranked = sorted(items, key=lambda kv: -(kv[1]['failures'] if isinstance(kv[1], dict) else kv[1]))
        compact[table] = dict(ranked[:limit])
        if len(items) > limit:
            compact[table + '_note'] = f'{limit} of {len(items)} entries shown; totals above cover all.'
    return compact


def accepted_values(facts, cited_rows):
    """Counts a statement may truthfully give: overall, for its cited events, or for the
    users, IPs and user/IP pairs those events belong to. Zero counts of unrelated groups
    are excluded so "no failed logins" cannot borrow another account's zero."""
    cited = compute(cited_rows) if cited_rows else None
    values = {'failures': {facts['failures']}, 'successes': {facts['successes']},
              'accounts': {facts['distinct_users'], facts['distinct_users_with_failures'],
                           facts['distinct_users_with_successes']}}
    for table in ('by_user', 'by_src_ip', 'by_user_and_src_ip'):
        for group, counts in facts[table].items():
            related = group in cited[table] if cited else True
            for kind in ('failures', 'successes'):
                if related and (cited or counts[kind]):
                    values[kind].add(counts[kind])
    for pair, count in facts['failures_before_last_success'].items():
        if (pair in cited['by_user_and_src_ip']) if cited else count:
            values['failures'].add(count)
    if cited:
        values['failures'].add(cited['failures'])
        values['successes'].add(cited['successes'])
        values['accounts'].update({cited['distinct_users'], cited['distinct_users_with_failures'],
                                   cited['distinct_users_with_successes']})
    return values


def claims(text):
    found = []
    for kind, pattern in CLAIMS.items():
        for match in pattern.finditer(text):
            if BOUND_BEFORE.search(text[:match.start()]) or BOUND_WORDS.search(match.group(2)):
                continue
            raw = match.group(1).lower()
            found.append((kind, int(raw) if raw.isdigit() else WORDS[raw], match.group(0)))
    return found


def contradictions(text, values):
    return [f'states "{phrase}" but code counted {sorted(values[kind])} for {kind}'
            for kind, number, phrase in claims(text) if number not in values[kind]]


def check(assessment, facts, evidence):
    """Return the assessment without contradicting findings, plus a record of what was removed."""
    by_id = {e['event_id']: e for e in evidence if e.get('event_id')}
    kept, rejected = [], []
    for finding in assessment['findings']:
        problems = contradictions(finding['statement'], accepted_values(
            facts, [by_id[i] for i in finding['event_ids'] if i in by_id]))
        if problems:
            rejected.append({**finding, 'reasons': problems})
        else:
            kept.append(finding)
    summary_flags = contradictions(assessment['summary'], accepted_values(facts, []))
    return {**assessment, 'findings': kept}, {'rejected_findings': rejected, 'summary_flags': summary_flags}
