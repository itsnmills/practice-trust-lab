"""Multi-site exports: per-site folders on a central share.

A health center with several sites often has each site's front desk drop a daily
export into one central share for the billing office. Two things go wrong:

- one group can read more than one site's folder, so a login at one site opens
  another site's exports (``SITE-CROSS-SITE-READ``);
- dated exports are never deleted (``SITE-EXPORT-RETENTION``).

Read-only commands, all already on the collector allowlist::

    docker exec samba-dc find /srv/samba/shares -type f
    docker exec samba-dc samba-tool ntacl get <site folder> --as-sddl
    docker exec samba-dc wbinfo -s <SID>

The shares and the retention window live in ``config.MULTI_SITE_SHARES`` and
``config.EXPORT_RETENTION_DAYS``. Export dates come from the file name
(``encounters-2026-09-14.csv``), not from file times, so a copy or restore does not
reset the clock. A file with no date in its name is reported (``SITE-EXPORT-UNDATED``).

Anything that could not be read sets ``status`` to ``error``, which becomes a section
error. No finding plus ``status: complete`` means the folders were checked.

Limits: this compares the principals named on each site folder. It does not expand
nested groups, and it does not read the ACLs of single files.
"""

from __future__ import annotations

import re
from datetime import date, datetime, timezone
from typing import Any

from ..config import EXPORT_RETENTION_DAYS, MULTI_SITE_SHARES
from ..models import Finding, dump_findings
from ..runner import ERROR_PREFIX, dexec
from .acls import DOMAIN_RID_NAMES, parse_sddl, principal_name, resolve_sids

SITE_PREFIX = "site-"
_DATE_RE = re.compile(r"(\d{4})-(\d{2})-(\d{2})")

# FILE_READ_DATA, GENERIC_ALL, GENERIC_READ.
_READ_BITS = 0x1 | 0x10000000 | 0x80000000
EVERYONE = "S-1-1-0"

# Administrators reach every folder by design, so they are not a cross-site finding:
# built-in Administrator, Domain Admins, Enterprise Admins, SYSTEM, BUILTIN\Administrators.
_ADMIN_SIDS = {"RID:500", "RID:512", "RID:519", "S-1-5-18", "S-1-5-32-544"}
_ADMIN_RIDS = ("-500", "-512", "-519")


def site_folders(paths: list[str], share_root: str) -> dict[str, list[str]]:
    """Group file paths by their ``site-*`` folder directly under ``share_root``."""
    prefix = share_root.rstrip("/") + "/"
    sites: dict[str, list[str]] = {}
    for path in paths:
        if not path.startswith(prefix):
            continue
        site, sep, _rest = path[len(prefix) :].partition("/")
        if sep and site.startswith(SITE_PREFIX):
            sites.setdefault(site, []).append(path)
    return {site: sorted(files) for site, files in sorted(sites.items())}


def export_date(path: str) -> date | None:
    """The last ``YYYY-MM-DD`` in the file name, or None if there is none or it is not a real date."""
    matches = _DATE_RE.findall(path.rsplit("/", 1)[-1])
    if not matches:
        return None
    year, month, day = (int(part) for part in matches[-1])
    try:
        return date(year, month, day)
    except ValueError:
        return None


def _is_admin(sid: str) -> bool:
    return sid in _ADMIN_SIDS or (sid.startswith("S-1-5-21-") and sid.endswith(_ADMIN_RIDS))


def _name(sid: str, names: dict[str, str]) -> str:
    if sid.startswith("RID:"):
        return DOMAIN_RID_NAMES.get(int(sid[4:]), sid)
    return principal_name(sid, names)


def readers(sddl: str) -> set[str]:
    """SIDs, other than administrators, that a folder ACL lets read.

    Windows reads the entries in order, so for each SID the first entry that covers read
    decides. An explicit allow therefore wins over a deny inherited after it.

    Raises ``ValueError`` when the ACL is missing or has an access mask that cannot be
    parsed, so the caller reports a gap instead of guessing.
    """
    parsed = parse_sddl(sddl)
    if parsed["null_dacl"] or parsed["dacl_flags"] == "absent":
        return {EVERYONE}
    decided: dict[str, bool] = {}
    for ace in parsed["aces"]:
        if ace["type"] not in ("allow", "deny"):
            continue
        if ace["mask"] is None:
            raise ValueError("unrecognized access mask")
        if ace["mask"] & _READ_BITS:
            decided.setdefault(ace["sid"], ace["type"] == "allow")
    return {sid for sid, allow in decided.items() if allow and not _is_admin(sid)}


def cross_site_findings(
    share: str, site_readers: dict[str, set[str]], names: dict[str, str], central_readers: set[str]
) -> list[Finding]:
    """One finding per principal that can read two or more site folders."""
    central = {name.casefold() for name in central_readers}
    findings = []
    for sid in sorted(set().union(*site_readers.values())):
        name = _name(sid, names)
        reach = sorted(site for site, sids in site_readers.items() if sid in sids)
        if len(reach) < 2 or name.casefold() in central:
            continue
        findings.append(
            Finding(
                "high",
                f"{share}: {name} can read {len(reach)} site folders ({', '.join(reach)})",
                rule_id="SITE-CROSS-SITE-READ",
                subject=f"{share}/{name}",
                extra={"principal": name, "sites": reach},
            )
        )
    return findings


def retention_findings(share: str, sites: dict[str, list[str]], today: date, days: int) -> list[Finding]:
    """Per site folder: dated exports older than ``days``, and files whose age cannot be told."""
    findings = []
    for site, files in sites.items():
        dates = [export_date(f) for f in files]
        stale = sorted(d for d in dates if d is not None and (today - d).days > days)
        undated = dates.count(None)
        if stale:
            findings.append(
                Finding(
                    "medium",
                    f"{share}/{site}: {len(stale)} export(s) older than {days} days, oldest {stale[0].isoformat()}",
                    rule_id="SITE-EXPORT-RETENTION",
                    subject=f"{share}/{site}",
                    extra={"site": site, "stale_exports": len(stale), "oldest": stale[0].isoformat()},
                )
            )
        if undated:
            findings.append(
                Finding(
                    "low",
                    f"{share}/{site}: {undated} file(s) with no usable date in the name, age not checked",
                    rule_id="SITE-EXPORT-UNDATED",
                    subject=f"{share}/{site}",
                    extra={"site": site, "undated_files": undated},
                )
            )
    return findings


def _result(shares: list[dict[str, Any]], findings: list[Finding], gaps: list[str]) -> dict[str, Any]:
    return {
        "status": "error" if gaps else "complete",
        "detail": "; ".join(gaps) or None,
        "retention_days": EXPORT_RETENTION_DAYS,
        "shares": shares,
        "findings": dump_findings(findings),
    }


def collect(now: datetime | None = None) -> dict[str, Any]:
    today = (now or datetime.now(timezone.utc)).date()
    listing = dexec(["find", "/srv/samba/shares", "-type", "f"])
    if listing.startswith(ERROR_PREFIX):
        return _result([], [], ["share files could not be listed"])
    paths = [line.strip() for line in listing.splitlines() if line.strip()]
    findings: list[Finding] = []
    gaps: list[str] = []
    shares_out = []
    for share, model in MULTI_SITE_SHARES.items():
        root = model["path"]
        sites = site_folders(paths, root)
        site_readers: dict[str, set[str]] = {}
        for site in sites:
            try:
                site_readers[site] = readers(dexec(["samba-tool", "ntacl", "get", f"{root}/{site}", "--as-sddl"]))
            except ValueError:
                gaps.append(f"{share}/{site} permissions could not be read")
        sids = {sid for found in site_readers.values() for sid in found if sid.startswith("S-1-")}
        names = resolve_sids(sids)
        if site_readers:
            findings += cross_site_findings(share, site_readers, names, model["central_readers"])
        findings += retention_findings(share, sites, today, EXPORT_RETENTION_DAYS)
        shares_out.append(
            {
                "name": share,
                "path": root,
                "sites": [
                    {
                        "site": site,
                        "files": len(files),
                        "readers": sorted(_name(sid, names) for sid in site_readers[site])
                        if site in site_readers
                        else None,
                    }
                    for site, files in sites.items()
                ],
            }
        )
    return _result(shares_out, findings, gaps)
