"""HTML fragments for each packet section.

Every value that can come from a snapshot passes through `esc()`; the only
unescaped strings are markup and CSS variables defined in this repo.
"""

from __future__ import annotations

from typing import Any

from .data import SEVERITY_TAG
from .rules import format_cites
from .text import esc, plural, prose_ts

SEVERITY_LABEL = {"high": "Priority 1", "medium": "Priority 2", "low": "Priority 3", "info": "Priority 4"}
SEVERITY_WORD = {"high": "High", "medium": "Medium", "low": "Low", "info": "Informational"}


def drift_block(drift: dict[str, Any], collected_prose: str) -> str:
    if drift.get("status") == "baseline":
        return f"First run, so there is nothing to compare with. This is the baseline ({esc(collected_prose)})."

    labels = [
        ("findings_new", "New finding"),
        ("findings_resolved", "Resolved"),
        ("findings_changed", "Changed"),
        ("user_changes", "Identity"),
        ("group_changes", "Groups"),
        ("share_changes", "Shares"),
        ("endpoint_changes", "Endpoints"),
    ]
    drift_rows = [(label, item) for key, label in labels for item in drift.get(key, [])]
    for metric, delta in drift.get("counter_deltas", {}).items():
        drift_rows.append(("Activity", f"{metric}: {'+' if delta >= 0 else ''}{delta}"))
    if not drift_rows:
        return f"No changes against the {esc(prose_ts(drift.get('compared_to', collected_prose)))} run."
    drift_list = "".join(f"<div class='drift'><dt>{esc(k)}</dt><dd>{esc(v)}</dd></div>" for k, v in drift_rows)
    return (
        f"{plural(len(drift_rows), 'change')} against the "
        f"{esc(prose_ts(drift.get('compared_to')))} run.<dl class='drift-list'>{drift_list}</dl>"
    )


def summary_section(core: list[dict[str, Any]], extended: list[dict[str, Any]], show_extended: bool) -> str:
    """Tiles count table rows, so they always match the findings table below."""
    by_severity = {k: sum(1 for r in core if r["severity"] == k) for k in SEVERITY_WORD}
    tiles = "".join(
        f'<span class="count"><span class="ck">Priority {i}<small>{SEVERITY_WORD[k]}</small></span>'
        f'<span class="cv">{by_severity[k]}</span></span>'
        for i, k in enumerate(SEVERITY_WORD, 1)
    )
    findings = sum(r["findings"] for r in core)
    planted = sum(1 for r in core if r["planted"])
    summary = (
        f"{plural(len(core), 'row')} covering {plural(findings, 'finding')}. "
        f"{planted} planted on purpose, {len(core) - planted} not planted."
    )
    hidden = sum(r["findings"] for r in extended)
    if hidden and not show_extended:
        summary += f" {plural(hidden, 'more finding')} from the extended checks {'is' if hidden == 1 else 'are'} hidden; render with --extended to see them."
    elif hidden:
        summary += f" {plural(hidden, 'more finding')} from the extended checks {'is' if hidden == 1 else 'are'} in Appendix A."
    return f"""  <section class="sec-short">
    <h2 id="summary"><span class="secnum">1</span>Summary</h2>
    <div class="counts">{tiles}</div>
    <p class="summary-sentence">{summary}</p>
  </section>"""


def drift_section(drift: str) -> str:
    return f"""  <section class="sec-short">
    <h2 id="drift"><span class="secnum">3</span>Change since the last run</h2>
    <p class="change-note">{drift}</p>
  </section>"""


def cite_html(row: dict[str, Any]) -> str:
    if not row.get("hipaa"):
        return ""
    return f"<p class='ev'>Related HIPAA rule (rough mapping, not a compliance check): {esc(format_cites(row['hipaa']))}</p>"


def _finding_row(row: dict[str, Any]) -> str:
    items = "<div class='enum'>" + "<br>".join(esc(x) for x in row["items"]) + "</div>" if row["items"] else ""
    tag = (
        '<span class="origin planted">Planted</span>'
        if row["planted"]
        else '<span class="origin unplanned">Not planted</span>'
    )
    why = f'<p class="why">{esc(row["why"])}</p>' if row["why"] else ""
    return f"""<tr id="{esc(row["ref"])}" class="severity-{esc(row["severity"])}">
        <td class="ref"><span class="mono refnum">{esc(row["ref"])}</span></td>
        <td class="finding">
          <strong>{esc(row["title"])}</strong> {tag}{items}
          {why}
          <p class="ask"><span class="plabel">Fix:</span> {esc(row["ask"])}</p>
          {cite_html(row)}
        </td>
      </tr>"""


def findings_table(rows: list[dict[str, Any]]) -> str:
    body, current = "", None
    for row in rows:
        severity = row["severity"]
        if severity != current:
            current = severity
            tag_cls = "hot" if severity == "high" else ""
            body += (
                f'<tr class="pgroup"><td colspan="2"><span class="ptag {tag_cls}">{SEVERITY_TAG.get(severity, "P4")}</span>'
                f"{esc(SEVERITY_LABEL[severity])}</td></tr>"
            )
        body += _finding_row(row)
    return f"""<table class="sched">
      <thead><tr><th scope="col">Ref</th><th scope="col">Finding</th></tr></thead>
      <tbody>{body}</tbody>
    </table>"""


def findings_section(rows: list[dict[str, Any]]) -> str:
    table = findings_table(rows) if rows else '<p class="muted">No findings in this run.</p>'
    return f"""  <section class="sec-short">
    <h2 id="findings"><span class="secnum">2</span>Findings</h2>
    <p class="sec-note">Similar findings share a row. Refs E-nn are linked from the rest of the page. "Planted" means the lab builds this weakness on purpose.</p>
    {table}
  </section>"""


def extended_section(rows: list[dict[str, Any]]) -> str:
    return f"""  <section class="sec-short">
    <h2 id="extended"><span class="secnum">A</span>Appendix: extended checks</h2>
    <p class="sec-note">Extra checks on the password policy, share ACLs, privileged accounts and domain settings, plus two that mostly report lab noise. Off by default.</p>
    {findings_table(rows)}
  </section>"""


def site_folders(snap: dict[str, Any]) -> str:
    """Who can open each site's export folder. Empty for snapshots with no per-site share."""
    section = snap.get("sites") or {}
    rows = ""
    for share in section.get("shares") or []:
        for site in share.get("sites") or []:
            who = site.get("readers")
            # None means the ACL could not be read. An empty list means only administrators.
            names = "not checked" if who is None else ", ".join(who) or "administrators only"
            rows += (
                f"<tr><td class='mono'>{esc(share.get('name'))}/{esc(site.get('site'))}</td><td>{esc(names)}</td>"
                f"<td class='mono right'>{esc(site.get('files'))}</td><td class='mono right'>{esc(site.get('oldest') or '--')}</td></tr>"
            )
    if not rows:
        return ""
    if section.get("status") != "complete":
        note = f"Check incomplete: {section.get('detail') or 'no reason recorded'}."
        rows += f"<tr><td colspan='4' class='muted'>{esc(note)}</td></tr>"
    return f"""

    <div class="subsec">
      <h3>4.8 Site export folders</h3>
      <table class="evidence-table"><thead><tr><th scope="col">Folder</th><th scope="col">Who can open it, besides administrators</th><th scope="col" class="right">Files</th><th scope="col" class="right">Oldest</th></tr></thead>
      <tbody>{rows}</tbody></table>
    </div>"""


def supporting_section(snap: dict[str, Any]) -> str:
    identity = snap.get("identity", {})
    shares = snap.get("shares", {})
    endpoints = snap.get("endpoints", {})
    supply = snap.get("supply_chain", {})
    ehr = snap.get("ehr", {})

    user_rows = "".join(
        f"<tr><td class='mono'>{esc(u.get('sam'))}</td><td>{'Enabled' if u.get('enabled') else 'Disabled'}</td>"
        f"<td class='mono'>{esc(u.get('last_logon') or '--')}</td>"
        f"<td>{esc(', '.join([x for x in (('never logged on' if u.get('never_logged_on') else ''), ('stale' if u.get('stale') else '')) if x]) or '--')}</td></tr>"
        for u in identity.get("users", [])
    )
    group_rows = "".join(
        f"<tr><td>{esc(g)}</td><td class='mono'>{esc(', '.join(m) if m else '(empty)')}</td></tr>"
        for g, m in identity.get("privileged_groups", {}).items()
    )
    policy_rows = "".join(
        f"<div><dt>{esc(k)}</dt><dd>{esc(v)}</dd></div>" for k, v in identity.get("password_policy", {}).items()
    )
    share_rows = "".join(
        f"<tr><td class='mono'>{esc(f.get('path'))}</td><td class='mono right'>{esc(f.get('sha256_16') or 'n/a')}</td></tr>"
        for f in shares.get("files", [])
    )
    share_hashes = {f.get("sha256_16") for f in shares.get("files", []) if f.get("sha256_16")}
    endpoint_rows = ""
    for host in endpoints.get("hosts", []):
        for copy in host.get("local_copies", []):
            match = " <span class='eqmark'>= share copy</span>" if copy.get("sha256_16") in share_hashes else ""
            endpoint_rows += (
                f"<tr><td><strong>{esc(host.get('name'))}</strong><span class='sub'>{esc(host.get('role'))}</span></td>"
                f"<td class='mono'>{esc(copy.get('file'))}{match}</td>"
                f"<td class='mono right'>{esc(copy.get('sha256_16') or 'hash unavailable')}</td></tr>"
            )
    endpoint_rows = endpoint_rows or "<tr><td colspan='3' class='muted'>No local copies detected.</td></tr>"
    supply_rows = "".join(
        f"<tr><td class='mono hot'>{esc((f.get('severity') or 'medium').upper())}</td>"
        f"<td class='mono'>{esc(f.get('package'))}@{esc(f.get('version'))}</td>"
        f"<td>{esc(f.get('ecosystem'))}</td><td>{esc(f.get('catalog'))}</td></tr>"
        for f in supply.get("findings", [])
    )
    # Only a complete scan may say "none found". A gap is shown even next to findings.
    supply_status = supply.get("status", "skipped")
    supply_note = ""
    if supply_status == "error":
        supply_note = f"Scan incomplete: {supply.get('detail') or 'scanner error'}."
    elif supply_status != "complete":
        supply_note = f"Not checked: {supply.get('detail') or 'the scan was skipped'}."
    elif not supply_rows:
        supply_note = "No known-bad packages found."
    if supply_note:
        supply_rows += f"<tr><td colspan='4' class='muted'>{esc(supply_note)}</td></tr>"
    scanner = esc(supply.get("scanner", "lockfile check"))

    return f"""  <section>
    <h2 id="supporting"><span class="secnum">4</span>Supporting evidence</h2>

    <div class="split">
      <div class="subsec">
        <h3>4.1 Password policy</h3>
        <dl class="policy">{policy_rows}</dl>
      </div>
      <div class="subsec">
        <h3>4.2 Privileged groups</h3>
        <table class="evidence-table"><thead><tr><th scope="col">Group</th><th scope="col">Members</th></tr></thead><tbody>{group_rows}</tbody></table>
      </div>
    </div>

    <div class="subsec">
      <h3>4.3 Accounts</h3>
      <table class="evidence-table"><thead><tr><th scope="col">Account</th><th scope="col">State</th><th scope="col">Last logon</th><th scope="col">Flags</th></tr></thead>
      <tbody>{user_rows}</tbody></table>
    </div>

    <div class="subsec">
      <h3>4.4 File shares: patient-adjacent files outside the EHR</h3>
      <table class="evidence-table"><thead><tr><th scope="col">Path</th><th scope="col" class="right">sha256 (prefix)</th></tr></thead><tbody>{share_rows}</tbody></table>
    </div>

    <div class="subsec">
      <h3>4.5 Endpoint copies</h3>
      <table class="evidence-table"><thead><tr><th scope="col">Endpoint</th><th scope="col">Local copy</th><th scope="col" class="right">sha256 (prefix)</th></tr></thead>
      <tbody>{endpoint_rows}</tbody></table>
    </div>

    <div class="subsec">
      <h3>4.6 Supply chain ({scanner}: {esc(supply.get("status", "skipped"))})</h3>
      <table class="evidence-table"><thead><tr><th scope="col">Severity</th><th scope="col">Package</th><th scope="col">Ecosystem</th><th scope="col">What it is</th></tr></thead>
      <tbody>{supply_rows}</tbody></table>
    </div>

    <div class="subsec">
      <h3>4.7 EHR portal</h3>
      <table class="evidence-table">
        <thead><tr><th scope="col">Signal</th><th scope="col" class="right">Value</th></tr></thead>
        <tbody>
          <tr><td>Portal health</td><td class="mono right">{esc(ehr.get("health", {}).get("status", "unknown"))}</td></tr>
          <tr><td>Public intake submissions (all time)</td><td class="mono right">{esc(ehr.get("intake_submissions", 0))}</td></tr>
          <tr><td>Scribe transmission events (all time)</td><td class="mono right">{esc(ehr.get("scribe_transmissions", 0))}</td></tr>
        </tbody>
      </table>
    </div>{site_folders(snap)}
  </section>"""


def ledger_line(head: dict[str, Any] | None) -> str:
    """Footer line naming the evidence ledger head, or "" when none was supplied.

    A failed verification is shown plainly rather than omitted: a packet whose
    evidence chain does not verify must not look the same as one that does.
    """
    if not head or not head.get("present"):
        return ""
    digest = esc(str(head.get("head_entry_hash") or "")[:16])
    count = int(head.get("entry_count") or 0)
    entries = f"{count} entr{'y' if count == 1 else 'ies'}"
    if head.get("ok"):
        return f"      <span>Ledger head {digest} &middot; {entries} &middot; chain verified</span>\n"
    problems = int(head.get("error_count") or 0)
    return (
        f'      <span class="ledger-fail">Ledger head {digest} &middot; {entries} &middot; '
        f"VERIFICATION FAILED ({problems} problem{'s' if problems != 1 else ''})</span>\n"
    )


def notes_section(
    snap: dict[str, Any], collected: object, generated: str, ledger_head: dict[str, Any] | None = None
) -> str:
    return f"""  <section class="sec-short">
    <h2 id="notes"><span class="secnum">5</span>Notes</h2>
    <dl class="limits">
      <div class="limit"><dt>5.1</dt><dd><strong>Synthetic data.</strong> Everything here comes from a lab with made-up people and files. No real patient information.</dd></div>
      <div class="limit"><dt>5.2</dt><dd><strong>HIPAA mapping.</strong> The HIPAA rule on each finding is a rough pointer to a related provision. It is not a compliance check or legal advice.</dd></div>
      <div class="limit"><dt>5.3</dt><dd><strong>Method.</strong> Metadata only: directory queries, share listings, file hashes, domain controller auth logs, and a lockfile check against a short known-bad list.</dd></div>
    </dl>
    <div class="stamp">
      <span>Generated {esc(generated)}</span>
      <span>Snapshot {esc(collected)}</span>
      <span>{esc(snap.get("schema"))}</span>
{ledger_line(ledger_head)}    </div>
  </section>"""
