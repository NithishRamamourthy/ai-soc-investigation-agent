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


def claim_matches(text):
    """Each stated count as (kind, number, match), skipping thresholds and bounds."""
    found = []
    for kind, pattern in CLAIMS.items():
        for match in pattern.finditer(text):
            if BOUND_BEFORE.search(text[:match.start()]) or BOUND_WORDS.search(match.group(2)):
                continue
            raw = match.group(1).lower()
            found.append((kind, int(raw) if raw.isdigit() else WORDS[raw], match))
    return found


def claims(text):
    return [(kind, number, match.group(0)) for kind, number, match in claim_matches(text)]


def contradictions(text, values):
    return [f'states "{phrase}" but code counted {sorted(values[kind])} for {kind}'
            for kind, number, phrase in claims(text) if number not in values[kind]]


# "9 failed logins preceded the success": the number is a claim about order, not a total.
BEFORE_SUCCESS = re.compile(r'^\s*(?:[\w./-]+\s+){0,4}?(?:preceded|came before|before|prior to|ahead of)\b', re.I)
MENTIONS_SUCCESS = re.compile(r'\bsuccess(?:ful|fully)?\b|\bsucceeded\b|\b(?:logg|sign)(?:ed|ing) in\b', re.I)
CLAUSE_END = re.compile(r'[;:,!?\n]|\.(?!\d)')
IP_WORD = re.compile(r'(?<![\d.])\d{1,3}(?:\.\d{1,3}){3}(?!\.?\d)')
# "alex logged in successfully": a success attributed to one account.
SUCCESS_VERB = (r'(?:\s+(?:then|later|also|eventually|finally))?\s+(?:logged in successfully|successfully logged in|'
                r'signed in successfully|successfully signed in|succeeded|authenticated successfully)')
HEDGES = re.compile(r"\b(not|no|never|cannot|can't|whether|if|may|might|could|possible|possibly|unknown|unclear|"
                    r'unverified|suspected|potentially|perhaps)\b', re.I)


def clause_before(text, index):
    start = max((m.end() for m in CLAUSE_END.finditer(text, 0, index)), default=0)
    return text[start:index]


def clause_after(text, index):
    end = CLAUSE_END.search(text, index)
    return text[index:end.start() if end else len(text)]


def sentence_of(text, index):
    start = max((m.end() for m in re.finditer(r'[;!?\n]|\.(?!\d)', text[:index])), default=0)
    end = re.search(r'[;!?\n]|\.(?!\d)', text[index:])
    return text[start:index + end.start() if end else len(text)]


# Account names that are also everyday words are not matched in prose, so "an" or "it" never
# make a sentence look like it is about an account.
COMMON_WORDS = {'a', 'i', 'an', 'as', 'at', 'be', 'by', 'do', 'if', 'in', 'is', 'it', 'me', 'my', 'no', 'of',
                'on', 'or', 'so', 'to', 'up', 'us', 'we', 'all', 'and', 'any', 'for', 'had', 'has', 'not',
                'one', 'the', 'was', 'user', 'admin', 'account', 'guest', 'test'}


def named(text, users):
    """Known account names that appear in text as whole words, case-insensitive."""
    return {u for u in users if u.lower() not in COMMON_WORDS and
            re.search(r'(?<![\w.-])' + re.escape(u) + r'(?![\w-])', text, re.I)}


def context_contradictions(text, facts, cited_rows=(), values=None):
    """Counts that are real figures but not for what the sentence says they count.

    accepted_values accepts any truthful figure related to a statement. That lets two
    errors through, which these rules catch:
    - order: "9 failed logins preceded the successful login" must give the number of
      failures before a success (failures_before_last_success), not the total;
    - subject: "alex had 12 failed logins" must give alex's own figures, not the source
      IP's total. A count whose clause names known accounts is checked against those
      accounts' counts (and their sum); one that names only a source address, against
      that address's counts. A success attributed to an account that code counted no
      successes for is a contradiction too.
    """
    users = set(facts['by_user'])
    cited = compute(list(cited_rows)) if cited_rows else None
    before = facts['failures_before_last_success']
    problems = []
    for kind, number, match in claim_matches(text):
        if values is not None and number not in values[kind]:
            continue  # contradictions() already reports this number
        tail = clause_after(text, match.end())
        subjects = named(clause_before(text, match.start()), users)
        after = re.match(r'^\s*(?:logins?|attempts?|sign-ins?|logons?)?\s*(?:(?:came|were|was|originated|seen|observed)\s+)?'
                         r'(?:for|by|against|on|from)\s+'
                         r'(?:the\s+)?(?:account\s+|user\s+)?([\w.@-]+)', tail, re.I)
        if after and after.group(1).lower() in {u.lower() for u in users}:
            subjects |= named(after.group(1), users)
        sources = set(IP_WORD.findall(clause_before(text, match.start())))
        if after:
            sources.add(after.group(1).rstrip('.'))
        sources &= set(facts['by_src_ip'])
        if kind == 'failures' and BEFORE_SUCCESS.match(tail) and MENTIONS_SUCCESS.search(sentence_of(text, match.start())):
            if subjects:
                pairs = [p for p in before if p.split(' from ')[0] in subjects]
            elif cited:
                pairs = [p for p in before if p in cited['by_user_and_src_ip']]
            else:
                pairs = list(before)
            allowed = {before[p] for p in pairs} | ({sum(before[p] for p in pairs)} if pairs else set())
            if allowed and number not in allowed:
                problems.append(f'states "{match.group(0)}" before a success but code counted '
                                f'{sorted(allowed)} failures before the last success')
            continue
        if kind in ('failures', 'successes') and subjects:
            allowed = {facts['by_user'][u][kind] for u in subjects} | \
                {sum(facts['by_user'][u][kind] for u in subjects)}
            for pair, counts in facts['by_user_and_src_ip'].items():
                if pair.split(' from ')[0] in subjects:
                    allowed.add(counts[kind])
                    if kind == 'failures' and pair in before:
                        allowed.add(before[pair])
            if number not in allowed:
                problems.append(f'states "{match.group(0)}" for {", ".join(sorted(subjects))} but code counted '
                                f'{sorted(allowed)} {kind} for that account')
        elif kind in ('failures', 'successes') and sources:
            allowed = {facts['by_src_ip'][ip][kind] for ip in sources} | \
                {sum(facts['by_src_ip'][ip][kind] for ip in sources)}
            if number not in allowed:
                problems.append(f'states "{match.group(0)}" for {", ".join(sorted(sources))} but code counted '
                                f'{sorted(allowed)} {kind} from that address')
    for user in sorted(users):
        if facts['by_user'][user]['successes']:
            continue
        name = r'(?<![\w.-])' + re.escape(user) + r'(?![\w-])'
        for match in re.finditer(name + r"(?:'s)?(?:\s+account)?" + SUCCESS_VERB + r'|successful (?:login|sign-in|logon|authentication)s?'
                                 r' (?:for|by) (?:the )?(?:account |user )?' + name, text, re.I):
            if not HEDGES.search(clause_before(text, match.start())):
                problems.append(f'attributes a successful login to {user} but code counted 0 successes for {user}')
    return problems


def check(assessment, facts, evidence):
    """Return the assessment without contradicting findings, plus a record of what was removed."""
    by_id = {e['event_id']: e for e in evidence if e.get('event_id')}
    kept, rejected = [], []
    for finding in assessment['findings']:
        cited = [by_id[i] for i in finding['event_ids'] if i in by_id]
        values = accepted_values(facts, cited)
        problems = contradictions(finding['statement'], values) + \
            context_contradictions(finding['statement'], facts, cited, values)
        if problems:
            rejected.append({**finding, 'reasons': problems})
        else:
            kept.append(finding)
    values = accepted_values(facts, [])
    summary_flags = contradictions(assessment['summary'], values) + \
        context_contradictions(assessment['summary'], facts, (), values)
    return {**assessment, 'findings': kept}, {'rejected_findings': rejected, 'summary_flags': summary_flags}
