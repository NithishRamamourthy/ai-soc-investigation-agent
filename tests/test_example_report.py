import json
from pathlib import Path

from app import claims, engine, facts, skills
from examples import build_sample_report

SAMPLE = Path('examples/sample-report.json')


def test_sample_report_is_current():
    assert json.loads(SAMPLE.read_text(encoding='utf-8')) == build_sample_report.build()


def test_sample_report_passes_the_real_validators():
    report = json.loads(SAMPLE.read_text(encoding='utf-8'))
    assert engine.validate_assessment(report['assessment'], report['evidence']) == report['assessment']
    assert report['computed_facts'] == facts.compute(report['evidence'])
    assert facts.check(report['assessment'], report['computed_facts'], report['evidence'])[1] == report['count_checks']
    assert report['count_checks'] == {'rejected_findings': [], 'summary_flags': []}
    assert claims.check(report['assessment'], report['evidence'], report['alert'])[1] == \
        {k: v for k, v in report['claim_checks'].items() if k != 'withheld_summary'}
    assert report['claim_checks'] == {'rejected_findings': [], 'removed_items': [], 'summary_flags': [],
                                      'withheld_summary': None}
    assert report['skill'] == skills.load(report['alert']['skill'])
    assert report['status'] == 'draft_requires_analyst_review' and report['containment_executed'] is False


def test_sample_report_has_the_shape_engine_run_saves(investigation, auth_events):
    rows = auth_events('evt', 'alex', '203.0.113.42', ['failure'] * 8 + ['success'])
    alert = {'skill': 'failed-login', 'user': 'alex', 'src_ip': '203.0.113.42', 'start': 999_000, 'end': 1_001_000}
    answer = lambda kind, request: {'tools': ['get_user_logins']} if kind == 'plan' else {
        'summary': 'Draft.', 'findings': [], 'hypotheses': [], 'unknowns': [], 'recommended_actions': []}
    saved = investigation(alert, rows, answer).report
    sample = json.loads(SAMPLE.read_text(encoding='utf-8'))
    assert list(sample) == list(saved)
    assert sample['computed_facts'].keys() == saved['computed_facts'].keys()
