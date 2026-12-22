"""Registry of finding rules, keyed by stable rule id.

Every finding the collector emits carries a `rule_id` from this module plus a
`subject` (the account, file, host, or package the finding is about). The packet
renderer reads this table, so rewording a finding's `detail` text does not change
how it is grouped or which HIPAA rule it points at.

Each rule says four things the packet shows:

* `title`: what was found.
* `why`: why it matters, in one sentence.
* `ask`: how to fix it.
* `planted`: True when the lab builds this weakness on purpose (seed scripts,
  the endpoint sync loop). False means the lab did not aim at it: it comes from
  Samba defaults or from how the lab is set up.

`extended` rules are the extra detections (password policy, share ACLs,
privileged accounts, domain hygiene) plus two that mostly report lab noise. The
packet hides them unless it is rendered with `--extended`.

Snapshots written before `rule_id` existed still render: each rule keeps the
substring it used to match on (`legacy_matches`) and the renderer falls back to
that for findings without a rule id.

The HIPAA mapping is a rough pointer, not a compliance check.
"""

from __future__ import annotations

from dataclasses import dataclass, replace
from typing import Any, NamedTuple

SEVERITY_ORDER = {"high": 0, "medium": 1, "low": 2, "info": 3}
SEVERITY_TAG = {"high": "P1", "medium": "P2", "low": "P3", "info": "P4"}

# Display order for grouped rows; unmapped groups sort last.
GROUP_ORDER = [
    "supply",
    "scribe",
    "endpoint",
    "shares",
    "sites",
    "people",
    "files",
    "outside",
    "retention",
    "undated",
    "intake",
    "auth",
    "admin",
    "proto",
    "dormant",
    "disabled",
    "cached",
    "policy",
    "acl",
    "svc",
    "priv",
    "hygiene",
    "other",
]

# Groups that collapse multiple findings into one row.
CONSOLIDATED_GROUPS = frozenset(
    {
        "supply",
        "scribe",
        "endpoint",
        "shares",
        "sites",
        "people",
        "files",
        "outside",
        "retention",
        "undated",
        "intake",
        "auth",
        "admin",
        "priv",
        "dormant",
        "disabled",
        "cached",
    }
)


class Cite(NamedTuple):
    """One HIPAA provision: section, heading, and implementation-spec kind."""

    section: str
    title: str
    kind: str


RISK_ANALYSIS = Cite("164.308(a)(1)(ii)(A)", "Risk analysis", "required")
RISK_MGMT = Cite("164.308(a)(1)(ii)(B)", "Risk management", "required")
ACTIVITY_REVIEW = Cite("164.308(a)(1)(ii)(D)", "Information system activity review", "required")
ACCESS_MGMT = Cite("164.308(a)(4)(ii)(C)", "Access establishment and modification", "addressable")
TERMINATION = Cite("164.308(a)(3)(ii)(C)", "Termination procedures", "addressable")
MALWARE = Cite("164.308(a)(5)(ii)(B)", "Protection from malicious software", "addressable")
LOGIN_MONITORING = Cite("164.308(a)(5)(ii)(C)", "Log-in monitoring", "addressable")
PWD_MANAGEMENT = Cite("164.308(a)(5)(ii)(D)", "Password management", "addressable")
BA_ARRANGEMENTS = Cite("164.308(b)(1)", "Business associate contracts and other arrangements", "standard")
BA_DISCLOSURE = Cite("164.502(e)(1)", "Disclosures to business associates", "privacy")
MIN_NECESSARY = Cite("164.502(b)", "Minimum necessary", "privacy")
DEVICE_MEDIA = Cite("164.310(d)(1)", "Device and media controls", "standard")
ACCESS_CONTROL = Cite("164.312(a)(1)", "Access control", "standard")
ENCRYPTION = Cite("164.312(a)(2)(iv)", "Encryption and decryption", "addressable")
AUDIT_CONTROLS = Cite("164.312(b)", "Audit controls", "standard")
AUTHENTICATION = Cite("164.312(d)", "Person or entity authentication", "standard")
TRANSMISSION = Cite("164.312(e)(1)", "Transmission security", "standard")

# HIPAA provisions each finding group is related to. Individual rules inherit
# from their group unless RULE_CITE_OVERRIDES says otherwise.
HIPAA_BY_GROUP: dict[str, tuple[Cite, ...]] = {
    "supply": (RISK_ANALYSIS, RISK_MGMT, MALWARE),
    "scribe": (BA_ARRANGEMENTS, BA_DISCLOSURE),
    "endpoint": (DEVICE_MEDIA, ACCESS_CONTROL, ENCRYPTION),
    "shares": (ACCESS_CONTROL, MIN_NECESSARY),
    "sites": (ACCESS_CONTROL, MIN_NECESSARY),
    "people": (ACCESS_MGMT, MIN_NECESSARY),
    "files": (ACCESS_CONTROL, MIN_NECESSARY),
    "outside": (ACCESS_CONTROL, MIN_NECESSARY),
    "retention": (MIN_NECESSARY, DEVICE_MEDIA),
    "undated": (MIN_NECESSARY, DEVICE_MEDIA),
    "intake": (TRANSMISSION, ACCESS_CONTROL),
    "auth": (LOGIN_MONITORING, AUDIT_CONTROLS, ACTIVITY_REVIEW),
    "admin": (AUTHENTICATION, ACCESS_MGMT),
    "priv": (AUTHENTICATION, ACCESS_MGMT),
    "dormant": (TERMINATION, ACCESS_MGMT),
    "disabled": (TERMINATION,),
    "cached": (DEVICE_MEDIA, ACCESS_CONTROL),
    "policy": (PWD_MANAGEMENT, AUTHENTICATION),
    "acl": (ACCESS_CONTROL, MIN_NECESSARY),
    "svc": (AUTHENTICATION, ACCESS_MGMT, PWD_MANAGEMENT),
    "hygiene": (TRANSMISSION, AUTHENTICATION, ACCESS_CONTROL),
}


def cites_for(group: str) -> tuple[Cite, ...]:
    """Citations for a finding group; empty for unmapped groups."""
    return HIPAA_BY_GROUP.get(group, ())


def format_cites(cites: tuple[Cite, ...]) -> str:
    return "; ".join(f"§{c.section}" for c in cites)


@dataclass(frozen=True)
class Rule:
    """Packet fields for one stable rule id."""

    rule_id: str
    group: str
    title: str | None
    ask: str
    why: str
    severity: str
    planted: bool = False
    extended: bool = False
    hipaa: tuple[Cite, ...] = ()
    legacy_matches: tuple[str, ...] = ()


def _rule(rule_id: str, group: str, **fields: Any) -> Rule:
    return Rule(rule_id=rule_id, group=group, hipaa=cites_for(group), **fields)


# Rules the lab builds on purpose. Everything else is a Samba default or a side
# effect of how the lab is set up (see docs/HOW-IT-WORKS.md).
PLANTED = frozenset(
    {
        "SUPPLY-KNOWN-BAD-PACKAGE",  # scripts/seed-scenario.sh
        "SHR-PATIENT-ADJACENT",  # samba-dc/provision-shares.sh seeds the CSVs
        "EP-ADJACENT-EXPORT",  # endpoint/entrypoint.sh copy loop
        "EP-CACHED-SHARE-FILE",  # same copy loop
        "IDN-DISABLED-ACCOUNT",  # svc-backup is created disabled
        "EHR-SCRIBE-NO-BAA",  # clinic-ehr scribe endpoint
        "EHR-PUBLIC-INTAKE",  # clinic-ehr public intake form
        "SITE-CROSS-SITE-READ",  # provision-shares.sh: one group on every site folder
        "SITE-EXPORT-RETENTION",  # provision-shares.sh seeds 95- and 120-day-old exports
    }
)

# Core rules also hidden by default because they mostly report lab noise.
EXTENDED_NOISE = frozenset({"IDN-DORMANT-ACCOUNT", "AUTH-NONPASSWORD-FAILURE"})

# Order is documentation only; legacy matching uses LEGACY_ORDER below.
RULES: dict[str, Rule] = {
    rule.rule_id: rule
    for rule in (
        _rule(
            "SUPPLY-KNOWN-BAD-PACKAGE",
            "supply",
            title="Known-compromised package on an endpoint",
            ask="Remove the package, rebuild the lockfile from a clean version, and scan again.",
            why="The package ran with that user's rights on a machine that can reach the file shares.",
            severity="high",
            legacy_matches=("known-compromised package",),
        ),
        _rule(
            "EHR-SCRIBE-NO-BAA",
            "scribe",
            title="AI scribe transmissions without a verified BAA",
            ask="Get a signed BAA and a subprocessor list before sending more data.",
            why="Encounter data is leaving the EHR for a vendor with no business associate agreement on file.",
            severity="high",
            legacy_matches=("scribe transmission",),
        ),
        _rule(
            "EP-ADJACENT-EXPORT",
            "endpoint",
            title="Patient-adjacent exports copied to endpoints",
            ask="Delete the local copies and open the files on the share instead.",
            why="Desktop copies sit outside the share's access rules and are easy to lose or forward.",
            severity="high",
            legacy_matches=("on local desktop",),
        ),
        _rule(
            "SHR-PATIENT-ADJACENT",
            "shares",
            title="Patient-adjacent files on file shares",
            ask="Confirm each file is needed, then move it to a restricted share or delete it.",
            why="Files named like patient exports sit on a general file share, outside the EHR's audit trail.",
            severity="high",
            legacy_matches=("patient-adjacent data on file share",),
        ),
        _rule(
            "SITE-CROSS-SITE-READ",
            "sites",
            title="One group can read more than one site's exports",
            ask="Give each site folder its own group, so a site's front desk sees only its own exports.",
            why="A front desk login at one site can open another site's patient exports.",
            severity="high",
        ),
        _rule(
            "SITE-CROSS-SITE-PERSON",
            "people",
            title="People who can read more than one site's exports",
            ask="Confirm each person works at every site listed. Remove the group they do not need.",
            why="Each site has its own group, but someone in several groups still opens several sites.",
            severity="medium",
        ),
        _rule(
            "SITE-FILE-EXTRA-READER",
            "files",
            title="Files open to someone their folder keeps out",
            ask="Reset the file's permissions so it takes them from the folder.",
            why="A check of the folder looks clean while the file inside it is still readable.",
            severity="medium",
        ),
        _rule(
            "SITE-FILE-OUTSIDE",
            "outside",
            title="Files outside the site folders",
            ask="Move each file into its site's folder, or delete it.",
            why="The per-site access and age checks do not cover a file that sits outside a site folder.",
            severity="medium",
        ),
        _rule(
            "SITE-EXPORT-RETENTION",
            "retention",
            title="Old daily exports kept on the billing share",
            ask="Set a retention rule for daily exports, delete the old ones, and record the deletion.",
            why="Every day kept is another copy of patient-adjacent data outside the EHR with no reason to exist.",
            severity="medium",
        ),
        _rule(
            "SITE-EXPORT-UNDATED",
            "undated",
            title="Billing share files with no date in the name",
            ask="Name exports with their date, or check the age of these files by hand.",
            why="Without a date the retention check cannot tell how long a file has been kept.",
            severity="low",
        ),
        _rule(
            "EHR-PUBLIC-INTAKE",
            "intake",
            title="Public web intake form in use",
            ask="Check TLS, retention, and who can read submissions.",
            why="A public form collects personal details, so transport and retention decide the exposure.",
            severity="medium",
            legacy_matches=("public web intake submission",),
        ),
        _rule(
            "AUTH-FAILURES",
            "auth",
            title="Password failures in the review window",
            ask="Find the source of the failures in the domain controller log.",
            why="Repeated password failures can mean someone is guessing, or a service has a stale password.",
            severity="medium",
            legacy_matches=("auth failures",),
        ),
        _rule(
            "IDN-ADMIN-GROUP",
            "admin",
            title="Admin-equivalent group membership",
            ask="Confirm who needs it and require MFA for those accounts.",
            why="One stolen password from this group reaches everything the group can reach.",
            severity="medium",
            legacy_matches=("SG-IT membership",),
        ),
        _rule(
            "IDN-DORMANT-ACCOUNT",
            "dormant",
            title="Enabled accounts that never logged on",
            ask="Disable or document each unused account.",
            why="Nobody watches an unused account, so abuse of it goes unnoticed.",
            severity="low",
            legacy_matches=("never logged on",),
        ),
        _rule(
            "IDN-DISABLED-ACCOUNT",
            "disabled",
            title="Disabled accounts still present",
            ask="Confirm each disabled account is still needed; delete it if not.",
            why="A disabled account left in the directory can be switched back on by mistake.",
            severity="info",
            legacy_matches=("disabled account present",),
        ),
        _rule(
            "EP-CACHED-SHARE-FILE",
            "cached",
            title="Share files cached on endpoints",
            ask="Confirm the endpoint should hold this data; remove the cache if not.",
            why="Cached copies widen the set of machines that hold share data.",
            severity="info",
            legacy_matches=("cached locally",),
        ),
        # Rules whose findings stay as individual "other" rows. Their title is
        # the finding detail, so the specific account, path or error shows.
        _rule(
            "AUTH-NONPASSWORD-FAILURE",
            "other",
            title=None,
            ask="Find the source of the failure in the domain controller log.",
            why="",
            severity="low",
        ),
        _rule(
            "AUTH-LOG-READ-FAILED",
            "other",
            title=None,
            ask="Restore access to the domain controller audit log and run the pass again.",
            why="",
            severity="info",
        ),
        _rule(
            "EHR-PORTAL-UNREACHABLE",
            "other",
            title=None,
            ask="Check that the portal is reachable from the collector and run again.",
            why="",
            severity="medium",
        ),
        _rule(
            "EP-UNREADABLE-COPY",
            "other",
            title=None,
            ask="Confirm the file is not patient-adjacent, or explain why it is unreadable.",
            why="",
            severity="low",
        ),
        _rule(
            "IDN-STALE-ACCOUNT",
            "other",
            title=None,
            ask="Confirm the account is still needed; disable or document it.",
            why="",
            severity="medium",
        ),
    )
}
RULES = {
    rule_id: replace(rule, planted=rule_id in PLANTED, extended=rule_id in EXTENDED_NOISE)
    for rule_id, rule in RULES.items()
}

# Extended checks, one block per group: (ask, why, {rule_id: (title, severity)}).
_EXTENDED = {
    "policy": (
        "Compare the domain password and lockout policy with the baseline and update it.",
        "Weak password rules make guessing and reuse easier.",
        {
            "POL-MIN-LENGTH": ("Password minimum length below baseline", "medium"),
            "POL-COMPLEXITY": ("Password complexity disabled or unknown", "low"),
            "POL-HISTORY": ("Password history shorter than baseline", "low"),
            "POL-MAX-AGE": ("Password maximum age outside baseline", "low"),
            "POL-MIN-AGE": ("Password minimum age allows immediate reuse", "info"),
            "POL-LOCKOUT-THRESHOLD": ("Account lockout threshold weak or disabled", "high"),
            "POL-LOCKOUT-DURATION": ("Account lockout duration weak", "low"),
            "POL-LOCKOUT-RESET": ("Lockout reset counter defeats the lockout", "medium"),
            "POL-PLAINTEXT": ("Plaintext password storage enabled or unknown", "high"),
            "POL-UNAVAILABLE": ("Password policy could not be read", "info"),
        },
    ),
    "acl": (
        "Confirm who needs share access and tighten the ACL to the documented groups.",
        "Share permissions wider than the access model let the wrong people read or change files.",
        {
            "ACL-EVERYONE-WRITE": ("Everyone can write to a share", "high"),
            "ACL-AUTHENTICATED-WRITE": ("Authenticated Users can write to a share", "high"),
            "ACL-DOMAIN-USERS-WRITE": ("Domain Users can write to a share", "medium"),
            "ACL-USER-PRINCIPAL": ("ACL grants access directly to a user account", "medium"),
            "ACL-NON-AGDLP-GROUP": ("ACL grants access to an undocumented group", "low"),
            "ACL-UNDOCUMENTED-WRITE": ("Share grants write outside the access model", "medium"),
            "ACL-UNDOCUMENTED-READ": ("Share grants read outside the access model", "low"),
            "ACL-BROAD-READ": ("Everyone-style principal can read the share directory", "medium"),
            "ACL-BROADER-THAN-VALID-USERS": ("Filesystem ACL broader than valid users", "medium"),
            "ACL-VALID-USERS-NOT-GRANTED": ("Valid user has no matching ACL entry", "medium"),
            "ACL-NO-VALID-USERS": ("Share has no valid users gate", "medium"),
            "ACL-UNMODELED-SHARE": ("Share is not in the documented access model", "info"),
            "ACL-NULL-DACL": ("Null DACL grants full control to everyone", "high"),
            "ACL-PARSE-ERROR": ("Share ACL could not be parsed", "medium"),
            "ACL-UNAVAILABLE": ("Share ACL could not be read", "info"),
            "ACL-UNRESOLVED-PRINCIPAL": ("ACL principal SID could not be resolved", "info"),
        },
    ),
    "svc": (
        "Rotate the credential, drop unneeded SPNs or pre-auth exemptions, and restrict the account.",
        "Service accounts with weak settings are common attack targets.",
        {
            "PRIV-KERBEROASTABLE": ("Service principal exposed to Kerberoasting", "medium"),
            "PRIV-PASSWORD-NEVER-EXPIRES": ("Privileged or service password never expires", "medium"),
            "PRIV-NO-PREAUTH": ("Account does not require Kerberos pre-authentication", "high"),
            "PRIV-REVERSIBLE-ENCRYPTION": ("Account permits reversible password encryption", "high"),
        },
    ),
    "priv": (
        "Confirm the privileged access and use a separate admin account on endpoints.",
        "Privileged accounts need extra care because one stolen password reaches everything.",
        {
            "PRIV-ADMIN-NEVER-LOGON": ("Privileged account has never logged on", "medium"),
            "PRIV-ADMIN-INTERACTIVE": ("Privileged account used on an endpoint", "medium"),
            "PRIV-NESTED-ADMIN": ("Privileged group reached through nesting", "low"),
            "PRIV-GROUP-UNAVAILABLE": ("Privileged group membership could not be read", "info"),
        },
    ),
    "hygiene": (
        "Harden the flagged protocol or signing setting and run the pass again.",
        "Old protocols and settings on the domain controller weaken every login.",
        {
            "HYG-DOMAIN-FUNCTION-LEVEL": ("Domain functional level below baseline", "low"),
            "HYG-KRBTGT-AGE": ("krbtgt password older than baseline", "medium"),
            "HYG-SMB-SIGNING": ("SMB signing not required", "medium"),
            "HYG-LDAP-STRONG-AUTH": ("LDAP strong authentication not required", "high"),
            "HYG-NTLM-AUTH": ("NTLMv1 authentication permitted", "medium"),
            "HYG-SMB1": ("SMB1 protocol permitted", "high"),
            "HYG-UNAVAILABLE": ("Hygiene signal could not be read", "info"),
        },
    ),
}

# A rule inherits its group's cites. Where a rule is plainly about something more
# (or less) specific, override it so a row does not cite e.g. encryption for a
# "minimum length too short" finding.
RULE_CITE_OVERRIDES: dict[str, tuple[Cite, ...]] = {
    "PRIV-NO-PREAUTH": (AUTHENTICATION, ACCESS_MGMT),
    "HYG-DOMAIN-FUNCTION-LEVEL": (AUTHENTICATION,),
    "POL-PLAINTEXT": (PWD_MANAGEMENT, AUTHENTICATION, ENCRYPTION),
    "PRIV-REVERSIBLE-ENCRYPTION": (AUTHENTICATION, PWD_MANAGEMENT, ENCRYPTION),
    "HYG-KRBTGT-AGE": (AUTHENTICATION,),
    "HYG-SMB-SIGNING": (TRANSMISSION,),
    "HYG-SMB1": (TRANSMISSION,),
    "HYG-NTLM-AUTH": (TRANSMISSION, AUTHENTICATION),
    "HYG-LDAP-STRONG-AUTH": (TRANSMISSION, AUTHENTICATION),
}

for _group, (_ask, _why, _entries) in _EXTENDED.items():
    for _rule_id, (_title, _severity) in _entries.items():
        RULES[_rule_id] = _rule(_rule_id, _group, title=_title, ask=_ask, why=_why, severity=_severity, extended=True)
        if _rule_id in RULE_CITE_OVERRIDES:
            RULES[_rule_id] = replace(RULES[_rule_id], hipaa=RULE_CITE_OVERRIDES[_rule_id])


# Rule ids with no direct match render as an unmapped "other" row.
DEFAULT_RULE = _rule("", "other", title=None, ask="Review the item and decide on an owner.", why="", severity="info")

# The old substring table's order, kept so legacy snapshots map as they always did.
LEGACY_ORDER = (
    "SUPPLY-KNOWN-BAD-PACKAGE",
    "EHR-SCRIBE-NO-BAA",
    "EP-ADJACENT-EXPORT",
    "SHR-PATIENT-ADJACENT",
    "EHR-PUBLIC-INTAKE",
    "AUTH-FAILURES",
    "IDN-ADMIN-GROUP",
    "IDN-DORMANT-ACCOUNT",
    "IDN-DISABLED-ACCOUNT",
    "EP-CACHED-SHARE-FILE",
)


# Rule ids renamed after snapshots carrying them existed. Old evidence must keep
# rendering as the same row, so resolution maps the old id forward.
RENAMED_RULE_IDS: dict[str, str] = {"HYG-KRBTOG-AGE": "HYG-KRBTGT-AGE"}


def rule_for_detail(detail: str) -> Rule:
    """Legacy fallback: map old-style finding detail text to a rule."""
    lowered = (detail or "").lower()
    for rule_id in LEGACY_ORDER:
        rule = RULES[rule_id]
        if any(match.lower() in lowered for match in rule.legacy_matches):
            return rule
    return DEFAULT_RULE


def rule_for_finding(finding: dict[str, Any]) -> Rule:
    """Resolve a finding dict to a rule, preferring its stable rule id."""
    rule_id = finding.get("rule_id")
    rule_id = RENAMED_RULE_IDS.get(rule_id, rule_id) if rule_id else rule_id
    if rule_id and rule_id in RULES:
        return RULES[rule_id]
    return rule_for_detail(finding.get("detail", ""))


def all_groups() -> set[str]:
    return {rule.group for rule in RULES.values()} | {DEFAULT_RULE.group}
