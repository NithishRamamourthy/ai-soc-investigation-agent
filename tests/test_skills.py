import json

import pytest

from app import engine, skills


def test_every_skill_file_loads_and_stays_inside_allowlist():
    assert skills.available() == ['failed-login', 'password-spray']
    for skill_id in skills.available():
        skill = skills.load(skill_id)
        assert set(skill['allowed_tools']) <= engine.ALLOWED_TOOLS
        assert skill['requires_approval'] is True


@pytest.mark.parametrize('skill_id', ['../skills/failed-login', 'FAILED-LOGIN', '', 'missing-skill', None])
def test_invalid_or_unknown_skill_id_rejected(skill_id):
    with pytest.raises(ValueError):
        skills.load(skill_id)


@pytest.mark.parametrize('change', [
    {'allowed_tools': ['get_user_logins', 'disable_account']},
    {'requires_approval': False},
    {'required_tools': ['get_ip_activity'], 'allowed_tools': ['get_user_logins']},
    {'max_tools': 5},
])
def test_skill_file_cannot_widen_controls(tmp_path, monkeypatch, change):
    skill = json.loads((skills.SKILLS_DIR / 'failed-login.json').read_text())
    (tmp_path / 'failed-login.json').write_text(json.dumps({**skill, **change}))
    monkeypatch.setattr(skills, 'SKILLS_DIR', tmp_path)
    with pytest.raises(ValueError):
        skills.load('failed-login')


def test_spray_plan_cannot_use_user_tool_without_a_user():
    skill = skills.load('password-spray')
    alert = {'skill': 'password-spray', 'user': None, 'src_ip': '198.51.100.7', 'start': 1, 'end': 2}
    assert engine.validate_plan({'tools': ['get_ip_activity']}, skill, alert) == ['get_ip_activity']
    with pytest.raises(ValueError):
        engine.validate_plan({'tools': ['get_ip_activity', 'get_user_logins']}, skill, alert)
    with pytest.raises(ValueError, match='required'):
        engine.validate_plan({'tools': ['get_user_logins']}, skill, {**alert, 'user': 'jordan'})


def test_password_spray_run_is_driven_by_its_skill(investigation, auth_events):
    alert = {'skill': 'password-spray', 'user': None, 'src_ip': '198.51.100.7', 'start': 999_000, 'end': 1_001_000}
    rows = [event for i, user in enumerate(['jordan', 'priya', 'lee', 'morgan', 'casey', 'taylor'])
            for event in auth_events(f'spray-{i}', user, '198.51.100.7', ['failure'], start=1_000_000 + i * 20)]

    def answer(kind, request):
        if kind == 'plan':
            assert request['format']['properties']['tools']['items']['enum'] == ['get_ip_activity', 'get_user_logins']
            return {'tools': ['get_ip_activity']}
        return {'summary': '198.51.100.7 failed against 6 distinct accounts with no successful login.',
                'findings': [{'statement': '6 failed logins from 198.51.100.7, one per account, across 6 accounts.',
                              'event_ids': [r['event_id'] for r in rows]}],
                'hypotheses': ['Password spraying against the lab accounts.'],
                'unknowns': ['MFA and identity-provider context'], 'recommended_actions': ['Review the source IP.']}

    seen = investigation(alert, rows, answer)
    assert seen.retrieval == [skills.load('password-spray')['retrieval_query'] + ' 198.51.100.7']
    assert seen.tool_calls == [{'src_ip': '198.51.100.7', 'start': 999_000, 'end': 1_001_000}]
    report = seen.report
    assert report['skill']['id'] == 'password-spray'
    assert report['model'] == engine.DEFAULT_MODEL
    assert report['computed_facts']['distinct_users_with_failures'] == 6
    assert report['computed_facts']['successes'] == 0
    assert len(report['assessment']['findings']) == 1
    assert report['count_checks'] == {'rejected_findings': [], 'summary_flags': []}
