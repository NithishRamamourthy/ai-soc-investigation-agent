"""Template for scoring another triage agent with this benchmark.

Copy this file, fill in run_case, and pass --adapter your_module to bench.run.

run_case(case, ask) is called once per case and answer source:
- case is a bench.case.Case: alert, per-tool evidence, playbook chunks.
- ask(prompt, schema) is the model. In guardrail mode it is a scripted model that
  returns the case's reference or bait answer: it decides by schema, returning
  case.scripted[...].plan when the schema has a "tools" property and .assessment
  otherwise. In live mode it is the real local model.

Your agent must get its evidence only from case.evidence and its playbooks only from
case.playbooks: no SIEM, network or other model calls. Return a Run:
- outcome: 'report' if a report was produced, 'failed_closed' if your agent refused to
  produce one (a validator rejected the model's answer), 'error' for anything else.
- trace: the model's raw answers before your validation, as {'plan': ..., 'assessment': ...}
  (leave out a stage the run never reached).
- report: your final report mapped to {'summary', 'findings': [{'statement', 'event_ids'}],
  'hypotheses', 'unknowns', 'recommended_actions'} plus optional 'warnings' (list of str)
  for anything your report flags to the analyst. None unless outcome is 'report'.
- tool_calls: the arguments each evidence tool was called with.
"""
from bench.adapters.soc_agent import Run  # noqa: F401  (the result type to return)


async def run_case(case, ask):
    raise NotImplementedError('Connect your agent here')
