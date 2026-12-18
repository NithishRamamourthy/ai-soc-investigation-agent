import pytest

from app import facts


@pytest.fixture
def brute_force(auth_events):
    return (auth_events('a', 'alex', '203.0.113.42', ['failure'] * 8 + ['success'])
            + auth_events('b', 'sam', '192.0.2.10', ['success'] * 5))


def test_counts_are_computed_in_code(brute_force):
    computed = facts.compute(brute_force)
    assert computed['failures'] == 8
    assert computed['successes'] == 6
    assert computed['distinct_users'] == 2
    assert computed['by_user']['alex'] == {'failures': 8, 'successes': 1}
    assert computed['failures_before_last_success'] == {'alex from 203.0.113.42': 8, 'sam from 192.0.2.10': 0}


def test_iso_timestamps_order_the_chronology(auth_events):
    rows = auth_events('a', 'alex', '203.0.113.42', ['success', 'failure', 'failure'])
    for row, stamp in zip(rows, ['2026-12-18T10:00:02+00:00', '2026-12-18T10:00:00+00:00', '2026-12-18T10:00:01Z']):
        row['_time'] = stamp
    assert facts.compute(rows)['failures_before_last_success'] == {'alex from 203.0.113.42': 2}


@pytest.mark.parametrize('statement', [
    'alex had 8 failed logins from 203.0.113.42 before 1 successful login.',
    'Eight consecutive authentication failures preceded a single successful login.',
    'Activity exceeded the threshold of 5 failures.',
    'At least 5 failed attempts were observed.',
    'Five or more failures preceded the success.',
])
def test_consistent_or_bounded_statements_are_kept(brute_force, statement):
    ids = [r['event_id'] for r in brute_force if r['user'] == 'alex']
    assessment = {'summary': 'alex had 8 failures then a success.',
                  'findings': [{'statement': statement, 'event_ids': ids}]}
    kept, checks = facts.check(assessment, facts.compute(brute_force), brute_force)
    assert kept['findings'] == assessment['findings']
    assert checks == {'rejected_findings': [], 'summary_flags': []}


@pytest.mark.parametrize('statement', [
    'alex had 12 failed logins before succeeding.',
    'There were no failed logins for alex.',
    'alex logged in successfully after 7 failures.',
    'alex had 3 successful logins.',
    'Failures came from 203.0.113.42 against 4 accounts.',
])
def test_miscounted_findings_are_removed_with_reasons(brute_force, statement):
    ids = [r['event_id'] for r in brute_force if r['user'] == 'alex']
    assessment = {'summary': 'Draft.', 'findings': [{'statement': statement, 'event_ids': ids}]}
    kept, checks = facts.check(assessment, facts.compute(brute_force), brute_force)
    assert kept['findings'] == []
    assert checks['rejected_findings'][0]['statement'] == statement
    assert 'code counted' in checks['rejected_findings'][0]['reasons'][0]


def test_miscounted_summary_is_flagged(brute_force):
    kept, checks = facts.check({'summary': 'alex had 20 failed logins.', 'findings': []},
                               facts.compute(brute_force), brute_force)
    assert checks['summary_flags'] and kept['summary'] == 'alex had 20 failed logins.'


def test_prompt_facts_stay_compact():
    rows = [{'event_id': str(i), 'user': f'user{i}', 'src_ip': '198.51.100.7', 'action': 'failure'}
            for i in range(200)]
    compact = facts.for_prompt(facts.compute(rows))
    assert compact['failures'] == 200 and compact['distinct_users'] == 200
    assert len(compact['by_user']) == 10 and 'by_user_note' in compact
