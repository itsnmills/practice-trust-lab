"""Turn a snapshot's findings into the rows the packet shows."""

from __future__ import annotations

from typing import Any

from .rules import (
    CONSOLIDATED_GROUPS,
    GROUP_ORDER,
    SEVERITY_ORDER,
    SEVERITY_TAG,
    Rule,
    rule_for_finding,
)
from .text import extract_item


def _row(rule: Rule, severity: str, detail: str, items: list[str]) -> dict[str, Any]:
    # A titled rule that is not consolidated still needs the concrete detail
    # (observed value, principal, path) visible in the packet.
    if not items and rule.title:
        items = [detail]
    return {
        "rule_id": rule.rule_id,
        "group": rule.group,
        "title": rule.title or detail,
        "severity": severity,
        "ask": rule.ask,
        "why": rule.why,
        "planted": rule.planted,
        "extended": rule.extended,
        "items": items,
        "findings": 1,
        "hipaa": rule.hipaa,
    }


def build_rows(snap: dict[str, Any]) -> list[dict[str, Any]]:
    """One row per finding group, most severe first.

    Core rows get refs E-01, E-02, ... and extended rows get X-01, X-02, ... so
    hiding the extended rows never renumbers the core ones.
    """
    findings = sorted(
        snap.get("findings", []),
        key=lambda x: (SEVERITY_ORDER.get(x.get("severity", "info"), 9), x.get("section", "")),
    )
    consolidated: dict[tuple[str, bool], dict[str, Any]] = {}
    rows: list[dict[str, Any]] = []
    for finding in findings:
        detail = finding.get("detail", "")
        rule = rule_for_finding(finding)
        group = rule.group or "other"
        severity = finding.get("severity") or rule.severity
        if severity not in SEVERITY_ORDER:
            severity = "info"
        if group not in CONSOLIDATED_GROUPS:
            rows.append(_row(rule, severity, detail, []))
            continue
        key = (group, rule.extended)
        if key in consolidated:
            row = consolidated[key]
            row["items"].append(extract_item(group, detail))
            row["findings"] += 1
            if SEVERITY_ORDER.get(severity, 9) < SEVERITY_ORDER.get(row["severity"], 9):
                row["severity"] = severity
            continue
        row = _row(rule, severity, detail, [extract_item(group, detail)])
        consolidated[key] = row
        rows.append(row)
    rows.sort(
        key=lambda r: (
            SEVERITY_ORDER.get(r["severity"], 9),
            GROUP_ORDER.index(r["group"]) if r["group"] in GROUP_ORDER else 99,
        )
    )
    counters = {False: 0, True: 0}
    for row in rows:
        counters[row["extended"]] += 1
        row["ref"] = f"{'X' if row['extended'] else 'E'}-{counters[row['extended']]:02d}"
    return rows


__all__ = ["SEVERITY_TAG", "build_rows"]
