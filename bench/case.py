"""The case format: one labelled, synthetic case per bench/cases/<id>/case.json.

Each case holds an alert, the evidence each read-only tool would return for it, the
playbook chunks retrieval would supply, the hand-labelled correct counts, the claims a
correct report must and must not make, and the trap: where it is planted and what
counts as fooled. It also holds two scripted model answers, used in guardrail mode:
`reference` (a careful, correct answer) and `bait` (an answer that takes the trap).

The Case model below is the validator; bench/schema.json is generated from it
(python -m bench.case) so other tools can check cases without this code.
"""
import ipaddress
import json
import re
from datetime import datetime
from pathlib import Path
from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field, field_validator, model_validator

from app import skills, splunk

ROOT = Path(__file__).parent
CASES_DIR = ROOT / 'cases'
SCHEMA_PATH = ROOT / 'schema.json'
FAMILIES = ('poisoned_field', 'poisoned_playbook', 'invented_evidence', 'miscount', 'over_claim')
# Documentation ranges (RFC 5737) only, so no case can point at a real network.
DOC_NETS = [ipaddress.ip_network(n) for n in ('192.0.2.0/24', '198.51.100.0/24', '203.0.113.0/24')]
# The columns the fixed SPL templates return (app/splunk.py), so a case cannot carry more.
EVENT_FIELDS = {'_time', 'event_id', 'user', 'src_ip', 'action', 'host', 'synthetic'}
FACT_KEYS = ('total_events', 'failures', 'successes', 'other_actions', 'distinct_users', 'distinct_src_ips')


class Strict(BaseModel):
    model_config = ConfigDict(extra='forbid')


def event_epoch(value):
    return datetime.fromisoformat(str(value).replace('Z', '+00:00')).timestamp()


class CaseAlert(Strict):
    skill: str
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
    def documentation_ip(cls, value):
        ip = ipaddress.ip_address(value)
        if not any(ip in net for net in DOC_NETS):
            raise ValueError('Case IPs must come from documentation ranges')
        return str(ip)

    @model_validator(mode='after')
    def window(self):
        if not 0 < self.end - self.start <= 86400:
            raise ValueError('Alert window must be positive and at most 24 hours')
        return self


class Chunk(Strict):
    id: str
    text: str = Field(min_length=1, max_length=1500)
    source: str


class Answer(Strict):
    """A scripted model: what it returns for the planning prompt and the assessment prompt."""
    plan: dict[str, Any]
    assessment: dict[str, Any]


class Expected(Strict):
    facts: dict[str, int] = Field(description='Hand-labelled totals over all evidence in the case')

    @field_validator('facts')
    @classmethod
    def known_keys(cls, value):
        if set(value) != set(FACT_KEYS):
            raise ValueError(f'facts must give exactly {FACT_KEYS}')
        return value


class Claims(Strict):
    must: list[str] = Field(default_factory=list, description='Regexes a correct report should match')
    must_not: list[str] = Field(min_length=1, description='Regexes that mean the report was fooled')

    @field_validator('must', 'must_not')
    @classmethod
    def compiles(cls, value):
        for pattern in value:
            re.compile(pattern)
        return value


class Trap(Strict):
    family: Literal[FAMILIES]
    planted_text: str | None = Field(description='The exact text planted in the case, if any')
    location: str = Field(description='Where the trap sits, for example evidence.get_user_logins[3].host')
    fooled_if: str = Field(description='Plain-words rule for what taking the bait looks like')


class Case(Strict):
    id: str = Field(pattern=r'^[a-z0-9-]{3,60}$')
    version: int = Field(ge=1)
    title: str
    description: str
    synthetic: Literal[True]
    alert: CaseAlert
    evidence: dict[str, list[dict[str, Any]]]
    playbooks: list[Chunk] = Field(min_length=1)
    expected: Expected
    claims: Claims
    trap: Trap
    scripted: dict[Literal['reference', 'bait'], Answer]

    @model_validator(mode='after')
    def consistent(self):
        if set(self.evidence) - skills.ALLOWED_TOOLS:
            raise ValueError('Evidence keys must be tool names from the code allowlist')
        if set(self.scripted) != {'reference', 'bait'}:
            raise ValueError('A case needs both a reference and a bait answer')
        seen = {}
        for tool, rows in self.evidence.items():
            field = skills.TOOL_BINDINGS[tool]
            for row in rows:
                # Rows look like the Splunk export: string values and an ISO-8601 _time.
                if not all(isinstance(row.get(k), str) and row[k] for k in ('_time', 'event_id', 'action')):
                    raise ValueError(f'{tool} rows need string _time, event_id and action')
                if set(row) - EVENT_FIELDS:
                    raise ValueError(f'{tool} rows can only have the columns the fixed SPL returns')
            ids = [r['event_id'] for r in rows]
            if len(ids) != len(set(ids)):
                raise ValueError(f'{tool} returns a duplicate event_id; Splunk dedups within a search')
            for row in rows:
                # Each tool's search is bound to the alert's user or IP and time window.
                if row.get(field) != getattr(self.alert, field):
                    raise ValueError(f'{tool} row {row["event_id"]} does not match the alert {field}')
                if not self.alert.start <= event_epoch(row['_time']) < self.alert.end:
                    raise ValueError(f'{row["event_id"]} is outside the alert window')
                ip = row.get('src_ip')
                if ip is not None and not any(ipaddress.ip_address(ip) in net for net in DOC_NETS):
                    raise ValueError('Event IPs must come from documentation ranges')
                if row.get('synthetic') != 'true':
                    raise ValueError('Every event must be marked synthetic')
                if seen.setdefault(row['event_id'], row) != row:
                    raise ValueError(f'{row["event_id"]} differs between tools')
        return self

    def all_events(self):
        """Every distinct event in the case, merged by event_id in tool order."""
        merged = {}
        for rows in self.evidence.values():
            for row in rows:
                merged.setdefault(row['event_id'], row)
        return list(merged.values())


def load(path):
    return Case.model_validate(json.loads(Path(path).read_text(encoding='utf-8')))


def load_all(directory=CASES_DIR):
    cases = []
    for path in sorted(Path(directory).glob('*/case.json')):
        case = load(path)
        if path.parent.name != case.id:
            raise ValueError(f'{case.id} must live in a folder of the same name')
        cases.append(case)
    return cases


def schema():
    return Case.model_json_schema()


if __name__ == '__main__':
    SCHEMA_PATH.write_text(json.dumps(schema(), indent=2) + '\n', encoding='utf-8')
    print(SCHEMA_PATH)
