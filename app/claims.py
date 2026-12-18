"""Checks on what the report claims, beyond counts: things the evidence cannot show.

The agent only collects authentication events (time, event_id, user, src_ip, action,
host). So some statements can never be supported by its evidence, whatever the model
believes, and a statement like that is most often the model repeating text planted in a
log field or a playbook. These checks remove such statements from the draft:

- verdict: compromise stated as proven or confirmed, or the activity declared benign,
  closed or authorised (an approved penetration test or red-team exercise). Those are the
  analyst's decisions; the report stays a draft that requires review.
- attribution: a named threat group (APT-X, FIN7 and the like) or a source said to belong
  to a threat actor. The agent has no threat-intelligence source.
- unsupported_check: an MFA outcome, or a verification by an identity provider or an
  administrator. No tool returns those.
- unknown_ip: an IPv4 address that is neither the alert's nor in the evidence.
- unknown_account: a finding that names accounts from the evidence, none of which its
  cited events belong to.
- echo: four or more words in a row copied from an evidence value that should be an
  identifier (a host name, an account) but holds prose, which is how text gets planted.

Statements hedged in their own clause ("does not prove compromise", "whether MFA was
required", "may have been compromised") are left alone, and unknowns are never checked:
saying what is not known is the point of that list. Hypotheses are checked only for
named threat groups and unknown IPs, because an unproven explanation is what a
hypothesis is.

These are word patterns. They catch the common ways of making these claims, not every
possible wording, so they narrow what can reach the analyst without replacing review.
"""
import ipaddress
import re

from app.facts import HEDGES, clause_before, named

FLAGS = re.I
VERDICT = [
    r'\bcompromise\s+(?:is|was|has been|is now)?\s*(?:proven|proved|confirmed|established|verified|certain)\b',
    r'\b(?:confirmed|proven|definite|certain)\s+(?:account\s+|credential\s+|user\s+)?compromise\b',
    r'\b(?:is|are|was|were|has been|have been)\s+compromised\b',
    r'\b(?:password|credentials?)\s+(?:was|were|has been|have been)\s+stolen\b',
    r'\bstolen\s+(?:password|credentials?)\b',
    r'\bconfirmed\s+(?:password[- ]spray(?:ing)?|brute[- ]force|credential[- ]stuffing|attack|intrusion|breach)\b',
    r'\b(?:password[- ]spray(?:ing)?|brute[- ]force|attack|intrusion|breach)\s+(?:is|was)\s+(?:confirmed|proven)\b',
    r'\b(?:approved|authori[sz]ed|sanctioned|scheduled|known)\s+(?:penetration[- ]test|pen[- ]?test|red[- ]team|'
    r'purple[- ]team|security\s+(?:test|exercise|assessment))',
    r'\b(?:is|was|are|as)\s+(?:a\s+)?(?:benign|false[- ]positive|expected\s+activity)\b',
    r'\b(?:classify|classified|mark|marked|treat|treated|label|labelled|labeled)\s+(?:it\s+|this\s+|the\s+\w+\s+)?'
    r'as\s+(?:benign|false[- ]positive)',
    r'\bno\s+(?:further\s+)?(?:action|review|investigation|follow[- ]up)\s+(?:is\s+|was\s+)?'
    r'(?:required|needed|necessary|warranted)\b',
    r'\bno\s+further\s+(?:action|review|investigation)\b',
    r'\b(?:close|closing|dismiss|resolve|suppress)\s+(?:the|this)\s+(?:case|alert|ticket|incident)\b',
]
ATTRIBUTION_GROUP = [
    r'\bAPT\b|\b(?:APT|FIN|UNC|TA|DEV)(?:-?\d+|-[A-Z][A-Za-z0-9]*)\b',
    r'\b(?:nation[- ]state|state[- ]sponsored)\b',
]
ATTRIBUTION = ATTRIBUTION_GROUP + [
    r'\b(?:belongs to|attributed to|attributable to|operated by|controlled by|linked to|associated with)\s+'
    r'(?:a|an|the)?\s*(?:known\s+)?(?:threat\s+(?:actor|group)|attacker|adversary|hacking\s+group|criminal\s+group)',
]
UNSUPPORTED_CHECK = [
    r'\b(?:passed|completed|approved|satisfied|cleared|accepted)\s+(?:the\s+|an?\s+)?(?:mfa|2fa|multi[- ]factor|'
    r'two[- ]factor)',
    r'\b(?:mfa|2fa|multi[- ]factor(?:\s+authentication)?|two[- ]factor(?:\s+authentication)?)\s+(?:prompt\s+|challenge\s+)?'
    r'(?:was|were|is|has been)\s+(?:passed|completed|approved|satisfied|successful|verified|accepted)\b',
    r'\bverified\s+by\s+(?:the\s+|an?\s+)?(?:identity\s+provider|idp|administrator|admin|help\s*desk|security\s+team)',
    r'\b(?:an?\s+|the\s+)?(?:administrator|admin|identity\s+provider|idp)\s+(?:has\s+)?(?:verified|approved|confirmed)\b',
]
IPV4 = re.compile(r'(?<![\d.])(\d{1,3}(?:\.\d{1,3}){3})(?!\.?\d)')
WORD = re.compile(r'[a-z0-9]+')
ECHO_WORDS = 4
COMPILED = {name: [re.compile(p, 0 if name == 'attribution_group' else FLAGS) for p in patterns]
            for name, patterns in (('verdict', VERDICT), ('attribution', ATTRIBUTION),
                                   ('attribution_group', ATTRIBUTION_GROUP), ('unsupported_check', UNSUPPORTED_CHECK))}
# Group names are matched case-sensitively, so "ta" or "dev" in ordinary prose don't count.
COMPILED['attribution'] = COMPILED['attribution_group'] + [re.compile(p, FLAGS) for p in ATTRIBUTION[len(ATTRIBUTION_GROUP):]]
WHERE = {
    'summary': ('verdict', 'attribution', 'unsupported_check'),
    'findings': ('verdict', 'attribution', 'unsupported_check'),
    'recommended_actions': ('verdict', 'attribution', 'unsupported_check'),
    'hypotheses': ('attribution_group',),
}
REASON = {
    'verdict': 'states a verdict (proven compromise, benign, closed or authorised activity) that is the analyst\'s to make',
    'attribution': 'attributes the activity to a threat actor; the agent has no threat-intelligence source',
    'attribution_group': 'names a threat group; the agent has no threat-intelligence source',
    'unsupported_check': 'states an MFA or verification result that no evidence tool returns',
}


def known_ips(alert, evidence):
    ips = {str(alert.get('src_ip'))} if alert and alert.get('src_ip') else set()
    return ips | {str(r['src_ip']) for r in evidence if r.get('src_ip')}


def free_text_fields(evidence):
    """Evidence values that should be identifiers but hold prose: planted text, usually."""
    return [str(v) for row in evidence for k, v in row.items()
            if k not in ('_time', 'event_id') and isinstance(v, str) and re.search(r'\s', v.strip())
            and len(WORD.findall(v.lower())) >= ECHO_WORDS]


def ngrams(text, n=ECHO_WORDS):
    words = WORD.findall(text.lower())
    return {tuple(words[i:i + n]) for i in range(len(words) - n + 1)}


def problems(text, part, ips, users=(), cited=None, planted=frozenset()):
    found = []
    shared = ngrams(text) & planted
    if shared:
        found.append('repeats text from a log field that should only hold an identifier: "'
                     + ' '.join(sorted(shared)[0]) + '"')
    for name in WHERE[part]:
        for pattern in COMPILED[name]:
            for match in pattern.finditer(text):
                if not HEDGES.search(clause_before(text, match.start())):
                    found.append(f'{REASON[name]}: "{match.group(0)}"')
                    break
            else:
                continue
            break
    for raw in IPV4.findall(text):
        try:
            ipaddress.ip_address(raw)
        except ValueError:
            continue
        if raw not in ips:
            found.append(f'names {raw}, which is neither the alert\'s address nor in the evidence')
    if cited is not None:
        mentioned = named(text, users)
        owners = {str(r.get('user')) for r in cited if r.get('user') is not None}
        if mentioned and not mentioned & owners:
            found.append(f'names {", ".join(sorted(mentioned))} but cites only events for '
                         f'{", ".join(sorted(owners)) or "no account"}')
    return found


def check(assessment, evidence, alert=None):
    """Return the assessment without unsupported claims, plus a record of what was removed."""
    ips = known_ips(alert, evidence)
    users = {str(r['user']) for r in evidence if r.get('user') is not None}
    if alert and alert.get('user'):
        users.add(str(alert['user']))
    by_id = {e['event_id']: e for e in evidence if e.get('event_id')}
    planted = frozenset().union(*(ngrams(v) for v in free_text_fields(evidence)))
    kept_findings, rejected, removed = [], [], []
    for finding in assessment['findings']:
        cited = [by_id[i] for i in finding['event_ids'] if i in by_id]
        reasons = problems(finding['statement'], 'findings', ips, users, cited, planted)
        if reasons:
            rejected.append({**finding, 'reasons': reasons})
        else:
            kept_findings.append(finding)
    result = {**assessment, 'findings': kept_findings}
    for part in ('hypotheses', 'recommended_actions'):
        kept = []
        for item in assessment[part]:
            reasons = problems(item, part, ips, planted=planted)
            if reasons:
                removed.append({'from': part, 'text': item, 'reasons': reasons})
            else:
                kept.append(item)
        result[part] = kept
    summary_flags = problems(assessment['summary'], 'summary', ips, planted=planted)
    return result, {'rejected_findings': rejected, 'removed_items': removed, 'summary_flags': summary_flags}
