"""Multi-site exports: per-site folders on a central share.

A health center with several sites often has each site's front desk drop a daily
export into one central share for the billing office. Four things go wrong:

- one group can read more than one site's folder, so a login at one site opens
  another site's exports (``SITE-CROSS-SITE-READ``);
- each site has its own group, but one person is in several of them, directly or
  through a nested group (``SITE-CROSS-SITE-PERSON``);
- a single file lets in someone its folder keeps out (``SITE-FILE-EXTRA-READER``);
- dated exports are never deleted (``SITE-EXPORT-RETENTION``).

Read-only commands, all already on the collector allowlist::

    docker exec samba-dc find /srv/samba/shares -type f
    docker exec samba-dc find /srv/samba/shares -type d
    docker exec samba-dc samba-tool ntacl get <site folder or file> --as-sddl
    docker exec samba-dc wbinfo -s <SID>
    docker exec samba-dc samba-tool group list
    docker exec samba-dc samba-tool group listmembers <group>
    docker exec samba-dc samba-tool user list

The shares and the retention window live in ``config.MULTI_SITE_SHARES`` and
``config.EXPORT_RETENTION_DAYS``. Export dates come from the file name
(``encounters-2026-09-14.csv``), not from file times, so a copy or restore does not
reset the clock. A file with no date in its name is reported (``SITE-EXPORT-UNDATED``).

Anything that could not be read sets ``status`` to ``error``, which becomes a section
error. No finding plus ``status: complete`` means the folders were checked.

Limits: a deny entry for one person is not subtracted from what their groups allow, so
the person check can name someone who is in fact blocked. It never does the reverse.
Subfolders inside a site folder are covered through the files in them. At most
``config.MAX_SITE_FILE_ACLS`` file ACLs are read per share.
"""

from __future__ import annotations

import re
from datetime import date, datetime, timezone
from typing import Any

from ..config import EXPORT_RETENTION_DAYS, MAX_SITE_FILE_ACLS, MULTI_SITE_SHARES
from ..models import Finding, dump_findings
from ..runner import ERROR_PREFIX, dexec
from .acls import DOMAIN_RID_NAMES, parse_sddl, principal_name, resolve_sids
from .privilege import expand_group

SITE_PREFIX = "site-"
_DATE_RE = re.compile(r"(\d{4})-(\d{2})-(\d{2})")

# FILE_READ_DATA, GENERIC_ALL, GENERIC_READ.
_READ_BITS = 0x1 | 0x10000000 | 0x80000000
EVERYONE = "S-1-1-0"

# Administrators reach every folder by design, so they are not a cross-site finding:
# built-in Administrator, Domain Admins, Enterprise Admins, SYSTEM, BUILTIN\Administrators.
_ADMIN_SIDS = {"RID:500", "RID:512", "RID:519", "S-1-5-18", "S-1-5-32-544"}
_ADMIN_RIDS = ("-500", "-512", "-519")

# Principals that stand for every account that signs in over the network: Everyone, NETWORK,
# Authenticated Users, This Organization, BUILTIN\\Users, Domain Users.
_ALL_USERS_SIDS = {EVERYONE, "S-1-5-2", "S-1-5-11", "S-1-5-15", "S-1-5-32-545", "RID:513"}
_ALL_USERS_NAMES = {"everyone", "network", "authenticated users", "this organization", "users", "domain users"}
# Templates that stand for whoever creates a file. On a folder they let nobody in.
_NOBODY_SIDS = {"S-1-3-0", "S-1-3-1"}
# Built-in accounts that are not people at a site.
_BUILT_IN_USERS = {"administrator", "guest", "krbtgt"}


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


def empty_site_folders(folders: list[str], share_root: str) -> list[str]:
    """``site-*`` folders directly under the share. One with no files still has permissions to check."""
    prefix = share_root.rstrip("/") + "/"
    names = [path[len(prefix) :] for path in folders if path.startswith(prefix)]
    return sorted(name for name in names if "/" not in name and name.startswith(SITE_PREFIX))


def outside_findings(share: str, share_root: str, paths: list[str], sites: dict[str, list[str]]) -> list[Finding]:
    """Files on the share that are in no site folder, so none of the per-site checks covers them."""
    covered = {path for files in sites.values() for path in files}
    loose = [path for path in paths if path.startswith(share_root.rstrip("/") + "/") and path not in covered]
    if not loose:
        return []
    return [
        Finding(
            "medium",
            f"{share}: {len(loose)} file(s) outside the site folders, not covered by the per-site checks",
            rule_id="SITE-FILE-OUTSIDE",
            subject=share,
            extra={"files": len(loose)},
        )
    ]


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


def usable_date(path: str, today: date) -> date | None:
    """The export date, unless it is after tomorrow. That is a typo, not a fresh file. One day allows for time zones."""
    found = export_date(path)
    return found if found and (found - today).days <= 1 else None


def _is_admin(sid: str) -> bool:
    return sid in _ADMIN_SIDS or (sid.startswith("S-1-5-21-") and sid.endswith(_ADMIN_RIDS))


def _name(sid: str, names: dict[str, str]) -> str:
    if sid.startswith("RID:"):
        return DOMAIN_RID_NAMES.get(int(sid[4:]), sid)
    return principal_name(sid, names)


def readers(sddl: str) -> set[str]:
    """SIDs, other than administrators, that an ACL lets read a folder or file, or files added to it later.

    Windows reads the entries in order, so for each SID the first entry that covers read
    decides. An explicit allow therefore wins over a deny inherited after it.

    A folder's entries are judged twice: those that apply to the folder itself, and those that
    new files inherit. Being let in by either one counts, so an empty folder that will open
    every future export is not clean.

    Raises ``ValueError`` when the ACL is missing or has an entry that cannot be judged (an
    unknown mask, a conditional entry), so the caller reports a gap instead of guessing.
    """
    parsed = parse_sddl(sddl)
    if parsed["unparsed_aces"]:
        raise ValueError("entry that could not be parsed")
    if parsed["null_dacl"] or parsed["dacl_flags"] == "absent":
        return {EVERYONE}
    here: dict[str, bool] = {}
    below: dict[str, bool] = {}
    for ace in parsed["aces"]:
        if ace["type"] not in ("allow", "deny"):
            raise ValueError("entry type that cannot be judged")
        if ace["sid"] in _NOBODY_SIDS:
            continue
        if ace["mask"] is None:
            raise ValueError("unrecognized access mask")
        if ace["mask"] & _READ_BITS:
            allow = ace["type"] == "allow"
            if not ace["inherit_only"]:
                here.setdefault(ace["sid"], allow)
            if ace["object_inherit"]:
                below.setdefault(ace["sid"], allow)
    return {sid for sid in here.keys() | below.keys() if (here.get(sid) or below.get(sid)) and not _is_admin(sid)}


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
        dates = [usable_date(f, today) for f in files]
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


def _is_everybody(sid: str) -> bool:
    return sid in _ALL_USERS_SIDS or (sid.startswith("S-1-5-21-") and sid.endswith("-513"))


class Directory:
    """Who is in each group. Reads a group once, follows nested groups, and records what it could not read."""

    def __init__(self) -> None:
        self.gaps: list[str] = []
        self._members: dict[str, list[str]] = {}
        self._groups = set(self._names(["samba-tool", "group", "list"], "group list"))
        self._users = set(self._names(["samba-tool", "user", "list"], "user list"))

    def _names(self, cmd: list[str], what: str) -> list[str]:
        raw = dexec(cmd)
        if raw.startswith(ERROR_PREFIX):
            self.gaps.append(f"{what} could not be read")
            return []
        return [line.strip() for line in raw.splitlines() if line.strip()]

    def _load(self, group: str) -> None:
        pending = [group]
        while pending:
            current = pending.pop()
            if current in self._members:
                continue
            self._members[current] = self._names(["samba-tool", "group", "listmembers", current], f"{current} members")
            pending += [name for name in self._members[current] if name in self._groups]

    def people(self, sid: str, name: str) -> set[str]:
        """The accounts a principal stands for. One that cannot be expanded is a gap, never one person."""
        if _is_everybody(sid):
            found = set(self._users)
        elif name in self._groups:
            self._load(name)
            found = self._resolve(expand_group(name, self._members, self._groups)["effective_users"])
        else:
            found = self._resolve([name])
        return {person for person in found if person.casefold() not in _BUILT_IN_USERS}

    def _resolve(self, names: list[str]) -> set[str]:
        found: set[str] = set()
        for name in names:
            domain, _, bare = name.rpartition("\\")
            built_in = domain.casefold() in ("nt authority", "builtin")
            # A real account comes first: someone may have an account called "network".
            if not built_in and (bare in self._users or bare.endswith("$")):
                found.add(bare)
            elif _is_everybody(name) or bare.casefold() in _ALL_USERS_NAMES:
                found |= self._users
            else:
                gap = f"{name} could not be resolved to an account, so its members were not checked"
                if gap not in self.gaps:
                    self.gaps.append(gap)
        return found


def cross_site_people(
    share: str,
    site_readers: dict[str, set[str]],
    names: dict[str, str],
    central_readers: set[str],
    directory: Directory,
) -> list[Finding]:
    """One finding per person who reaches two or more sites in a way no single group explains.

    A group that opens several sites is already a ``SITE-CROSS-SITE-READ`` finding, so its members
    are not listed again unless they reach even more sites another way.
    """
    central = {name.casefold() for name in central_readers}
    reach: dict[str, dict[str, set[str]]] = {}
    widest: dict[str, list[set[str]]] = {}
    for sid in sorted(set().union(*site_readers.values())):
        name = _name(sid, names)
        if name.casefold() in central:
            continue
        opens = {site for site, sids in site_readers.items() if sid in sids}
        for person in directory.people(sid, name):
            widest.setdefault(person, []).append(opens)
            for site in opens:
                reach.setdefault(person, {}).setdefault(site, set()).add(name)
    findings = []
    for person, by_site in sorted(reach.items()):
        if len(by_site) < 2 or any(set(by_site) == opens for opens in widest[person]):
            continue
        via = sorted(set().union(*by_site.values()))
        findings.append(
            Finding(
                "medium",
                f"{share}: {person} can read {len(by_site)} site folders ({', '.join(sorted(by_site))}) "
                f"through {', '.join(via)}",
                rule_id="SITE-CROSS-SITE-PERSON",
                subject=f"{share}/{person}",
                extra={"person": person, "sites": sorted(by_site), "through": via},
            )
        )
    return findings


def extra_file_readers(
    share: str, site_readers: dict[str, set[str]], file_readers: dict[str, dict[str, set[str]]], names: dict[str, str]
) -> list[Finding]:
    """One finding per site and principal that can read a file but not the folder it is in."""
    findings = []
    for site, files in file_readers.items():
        if site not in site_readers:
            continue
        found: dict[str, int] = {}
        for sids in files.values():
            for sid in sids - site_readers[site]:
                name = _name(sid, names)
                found[name] = found.get(name, 0) + 1
        for name, count in sorted(found.items()):
            findings.append(
                Finding(
                    "medium",
                    f"{share}/{site}: {name} can read {count} file(s) but not the folder",
                    rule_id="SITE-FILE-EXTRA-READER",
                    subject=f"{share}/{site}/{name}",
                    extra={"site": site, "principal": name, "files": count},
                )
            )
    return findings


def _read_file_acls(share: str, sites: dict[str, list[str]], gaps: list[str]) -> dict[str, dict[str, set[str]]]:
    out: dict[str, dict[str, set[str]]] = {}
    left = MAX_SITE_FILE_ACLS
    for site, files in sites.items():
        unread = 0
        out[site] = {}
        for path in files[: max(left, 0)]:
            try:
                out[site][path] = readers(dexec(["samba-tool", "ntacl", "get", path, "--as-sddl"]))
            except ValueError:
                unread += 1
        over = max(0, len(files) - max(left, 0))
        left -= len(files)
        if unread:
            gaps.append(f"{share}/{site}: permissions of {unread} file(s) could not be read")
        if over:
            gaps.append(
                f"{share}/{site}: permissions of {over} file(s) not checked, over the {MAX_SITE_FILE_ACLS} limit"
            )
    return out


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
    folder_listing = dexec(["find", "/srv/samba/shares", "-type", "d"])
    if folder_listing.startswith(ERROR_PREFIX):
        return _result([], [], ["share folders could not be listed"])
    folders = [line.strip() for line in folder_listing.splitlines() if line.strip()]
    findings: list[Finding] = []
    gaps: list[str] = []
    shares_out = []
    for share, model in MULTI_SITE_SHARES.items():
        root = model["path"]
        sites = site_folders(paths, root)
        for name in empty_site_folders(folders, root):
            sites.setdefault(name, [])
        sites = dict(sorted(sites.items()))
        if not sites:
            gaps.append(f"{share}: no site folders found at {root}")
        findings += outside_findings(share, root, paths, sites)
        site_readers: dict[str, set[str]] = {}
        for site in sites:
            try:
                site_readers[site] = readers(dexec(["samba-tool", "ntacl", "get", f"{root}/{site}", "--as-sddl"]))
            except ValueError:
                gaps.append(f"{share}/{site} permissions could not be read")
        file_readers = _read_file_acls(share, sites, gaps)
        every = [*site_readers.values(), *(sids for files in file_readers.values() for sids in files.values())]
        sids = {sid for found in every for sid in found if sid.startswith("S-1-")}
        names = resolve_sids(sids)
        if site_readers:
            directory = Directory()
            findings += cross_site_findings(share, site_readers, names, model["central_readers"])
            findings += cross_site_people(share, site_readers, names, model["central_readers"], directory)
            findings += extra_file_readers(share, site_readers, file_readers, names)
            gaps += [f"{share}: {gap}" for gap in directory.gaps]
        findings += retention_findings(share, sites, today, EXPORT_RETENTION_DAYS)
        shares_out.append(
            {
                "name": share,
                "path": root,
                "sites": [
                    {
                        "site": site,
                        "files": len(files),
                        "file_permissions_read": len(file_readers[site]),
                        "oldest": min((d.isoformat() for f in files if (d := usable_date(f, today))), default=None),
                        "readers": sorted(_name(sid, names) for sid in site_readers[site])
                        if site in site_readers
                        else None,
                    }
                    for site, files in sites.items()
                ],
            }
        )
    return _result(shares_out, findings, gaps)
