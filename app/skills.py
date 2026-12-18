"""Load investigation skills from skills/*.json and check them against the code allowlist.

A skill can narrow what an investigation may do. It can never widen it: every tool a
skill names must already exist in TOOL_BINDINGS, and the alert field each tool is
bound to is decided here in code, not by the skill file or the model.
"""
import json
import re
from pathlib import Path
from pydantic import BaseModel, Field, model_validator

SKILLS_DIR = Path('skills')

# Hardcoded allowlist: tool name -> the approved-alert field that supplies its identity
# argument. The time window always comes from the alert as well.
TOOL_BINDINGS = {'get_user_logins': 'user', 'get_ip_activity': 'src_ip'}
ALLOWED_TOOLS = frozenset(TOOL_BINDINGS)


class Skill(BaseModel):
    id: str = Field(pattern=r'^[a-z0-9-]{1,40}$')
    version: int = Field(ge=1)
    description: str
    detection: str
    requires_approval: bool
    max_tools: int = Field(ge=1, le=len(TOOL_BINDINGS))
    allowed_tools: list[str] = Field(min_length=1)
    required_tools: list[str]
    retrieval_query: str = Field(min_length=1, max_length=500)
    guidance: str

    @model_validator(mode='after')
    def within_allowlist(self):
        if not self.requires_approval:
            raise ValueError('Every skill must require analyst approval')
        if not set(self.allowed_tools) <= ALLOWED_TOOLS:
            raise ValueError('Skill names a tool outside the code allowlist')
        if not set(self.required_tools) <= set(self.allowed_tools):
            raise ValueError('Required tools must also be allowed')
        if len(self.required_tools) > self.max_tools:
            raise ValueError('Skill requires more tools than it allows')
        return self


def available():
    return sorted(p.stem for p in SKILLS_DIR.glob('*.json'))


def load(skill_id):
    if not isinstance(skill_id, str) or not re.fullmatch(r'[a-z0-9-]{1,40}', skill_id):
        raise ValueError('Invalid skill id')
    path = SKILLS_DIR / f'{skill_id}.json'
    if not path.is_file():
        raise ValueError('Unknown skill')
    skill = Skill.model_validate(json.loads(path.read_text(encoding='utf-8')))
    if skill.id != skill_id:
        raise ValueError('Skill id does not match its file name')
    return skill.model_dump()
