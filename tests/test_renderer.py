import copy
import json
import re
from datetime import datetime, timezone
from pathlib import Path

import pytest
import render_practice_snapshot as r
from practice_render import RULES, rule_for_detail, rule_for_finding
from practice_render.data import build_rows
from practice_render.rules import CONSOLIDATED_GROUPS, HIPAA_BY_GROUP

SAMPLE = Path(__file__).resolve().parent.parent / "examples" / "sample-snapshot.json"
FIXED_NOW = datetime(2026, 11, 12, 12, 0, tzinfo=timezone.utc)
PAYLOAD = "<script>alert('x')</script>"


@pytest.fixture(scope="module")
def sample():
    return json.loads(SAMPLE.read_text(encoding="utf-8"))


def test_sample_snapshot_renders(sample):
    html_out = r.render(sample, now=FIXED_NOW)
    assert html_out.startswith("<!doctype html>")
    assert "millslab.internal" in html_out
    assert html_out.rstrip().endswith("</html>")


def test_sample_has_only_lab_containers(sample):
    names = {c["name"] for c in sample["containers"]}
    assert names == {"samba-dc", "clinic-ehr", "ws-clinical-01", "fd-frontdesk-01", "msp-jump-01"}


def test_output_is_self_contained(sample):
    out = r.render(sample, now=FIXED_NOW)
    assert "<style>" in out and "packet.css" not in out
    assert not re.search(r"""(?:src|href)\s*=\s*["']https?://""", out, re.I)
    assert "<script" not in out.lower()


def test_legacy_snapshot_without_rule_ids_still_renders(sample):
    legacy = copy.deepcopy(sample)
    for finding in legacy["findings"]:
        finding.pop("rule_id", None)
        finding.pop("subject", None)
    out = r.render(legacy, now=FIXED_NOW, extended=True)
    assert "Enabled accounts that never logged on" in out
    assert "E-01" in out


def test_hostile_finding_text_is_escaped(sample):
    snap = copy.deepcopy(sample)
    snap["findings"].append({"section": "identity", "severity": "high", "detail": f"x: {PAYLOAD}"})
    out = r.render(snap, now=FIXED_NOW)
    assert PAYLOAD not in out
    assert "&lt;script&gt;" in out


def test_hostile_input_is_escaped_in_every_section(sample):
    snap = copy.deepcopy(sample)
    snap["lab"] = PAYLOAD
    snap["collector"] = PAYLOAD
    snap["schema"] = PAYLOAD
    snap["auth"]["window_hours"] = PAYLOAD
    snap["identity"]["password_policy"] = {PAYLOAD: PAYLOAD}
    snap["identity"]["users"].append(
        {"sam": PAYLOAD, "enabled": True, "last_logon": PAYLOAD, "stale": True, "never_logged_on": True}
    )
    snap["identity"]["privileged_groups"] = {PAYLOAD: [PAYLOAD]}
    snap["shares"]["files"].append({"path": f"/srv/{PAYLOAD}.csv", "sha256_16": PAYLOAD})
    snap["endpoints"]["hosts"].append(
        {
            "name": PAYLOAD,
            "role": PAYLOAD,
            "local_copies": [{"file": f"{PAYLOAD}.csv", "sha256_16": PAYLOAD, "readable": True}],
            "activity": {},
        }
    )
    snap["supply_chain"]["findings"].append(
        {
            "severity": "high",
            "detail": PAYLOAD,
            "package": PAYLOAD,
            "version": PAYLOAD,
            "ecosystem": PAYLOAD,
            "catalog": PAYLOAD,
            "project": PAYLOAD,
        }
    )
    snap["ehr"]["health"] = {"status": PAYLOAD}
    snap["drift"] = {
        "status": "compared",
        "compared_to": PAYLOAD,
        "findings_new": [PAYLOAD],
        "findings_resolved": [PAYLOAD],
        "findings_changed": [PAYLOAD],
        "user_changes": [PAYLOAD],
        "group_changes": [PAYLOAD],
        "share_changes": [PAYLOAD],
        "endpoint_changes": [PAYLOAD],
        "counter_deltas": {PAYLOAD: 1},
    }
    for rule in RULES.values():
        snap["findings"].append(
            {
                "section": "identity",
                "severity": rule.severity,
                "detail": f"{PAYLOAD} {rule.rule_id}",
                "rule_id": rule.rule_id,
                "subject": PAYLOAD,
            }
        )
    out = r.render(snap, now=FIXED_NOW, extended=True)
    assert PAYLOAD not in out
    assert "&lt;script&gt;" in out
    assert "&lt;/script&gt;" in out


def test_redact_strips_home_and_lab_paths():
    assert r.redact(f"{r.LAB_ROOT}/frontdesk-01/home/x") == "frontdesk-01/home/x"
    assert r.redact(f"{r.Path.home()}/secret") == "~/secret"


@pytest.mark.parametrize(
    "detail, group",
    [
        ("Known-compromised package node-ipc@10.1.1", "supply"),
        ("3 scribe transmission events; verify signed BAA", "scribe"),
        ("ws-clinical-01 (Clinical workstation): 2 patient-adjacent files on local desktop", "endpoint"),
        ("patient-adjacent data on file share: /x/intake.csv", "shares"),
        ("SG-IT membership = local admin equivalent", "admin"),
        ("jdoe: enabled account has never logged on", "dormant"),
        ("something unmapped", "other"),
    ],
)
def test_legacy_rule_lookup_maps_findings_to_groups(detail, group):
    assert rule_for_detail(detail).group == group
    assert r.rule_for(detail).group == group


def test_rule_id_beats_detail_text(sample):
    snap = copy.deepcopy(sample)
    for finding in snap["findings"]:
        if "never logged on" in finding["detail"]:
            finding["rule_id"] = "IDN-STALE-ACCOUNT"
            finding["subject"] = finding["detail"].split(":")[0]
            finding["detail"] = "reworded with no legacy phrase"
    rows = r.build_rows(snap)
    groups = {row["group"] for row in rows}
    assert "dormant" not in groups
    assert "other" in groups


def test_build_rows_consolidates_and_ranks(sample):
    rows = r.build_rows(sample)
    core = [row for row in rows if not row["extended"]]
    extra = [row for row in rows if row["extended"]]
    assert [row["ref"] for row in core] == [f"E-{i:02d}" for i in range(1, len(core) + 1)]
    assert [row["ref"] for row in extra] == [f"X-{i:02d}" for i in range(1, len(extra) + 1)]
    for tier in (core, extra):
        sev = [r.SEVERITY_ORDER[row["severity"]] for row in tier]
        assert sev == sorted(sev)
    groups = [row["group"] for row in rows if row["group"] in CONSOLIDATED_GROUPS]
    assert len(groups) == len(set(groups)), "grouped findings must consolidate into one row"
    assert sum(row["findings"] for row in rows) == len(sample["findings"])


def test_build_rows_uses_rule_default_severity():
    snap = {"findings": [{"detail": "reworded", "rule_id": "AUTH-FAILURES"}]}
    [row] = r.build_rows(snap)
    assert row["severity"] == "medium"
    assert row["title"] == "Password failures in the review window"


def test_prose_ts():
    assert r.prose_ts("2026-09-13T18:57:14Z") == "13 Sep 2026, 18:57 UTC"
    assert r.prose_ts(None) == "None"


def test_rows_carry_hipaa_citations_for_mapped_groups(sample):
    for row in r.build_rows(sample):
        assert bool(row["hipaa"]) == (row["group"] in HIPAA_BY_GROUP)


def test_packet_shows_one_rough_hipaa_line_per_row_and_no_crosswalk_table(sample):
    out = r.render(sample, now=FIXED_NOW)
    assert "crosswalk" not in out.lower()
    assert "Related HIPAA rule (rough mapping, not a compliance check): \u00a7164.312(a)(1)" in out


def test_packet_has_no_client_deliverable_framing(sample):
    out = r.render(sample, now=FIXED_NOW, extended=True)
    for phrase in ("Prepared for", "Prepared by", "Reviewed by", "Owner lane", "act by", "counsel", "Decision brief"):
        assert phrase not in out, phrase


def test_every_row_is_tagged_planted_or_not_planted(sample):
    out = r.render(sample, now=FIXED_NOW)
    core = [row for row in r.build_rows(sample) if not row["extended"]]
    assert out.count('class="origin planted"') == sum(1 for row in core if row["planted"])
    assert out.count('class="origin unplanned"') == sum(1 for row in core if not row["planted"])
    assert 'class="origin planted">Planted' in out


def test_tiles_count_table_rows_not_raw_findings(sample):
    out = r.render(sample, now=FIXED_NOW)
    core = [row for row in r.build_rows(sample) if not row["extended"]]
    tiles = [int(n) for n in re.findall(r'<span class="cv">(\d+)</span>', out)]
    assert sum(tiles) == len(core) == out.count('<tr id="E-')
    assert f"{len(core)} rows covering" in out


def test_extended_rows_are_hidden_unless_asked_for(sample):
    default = r.render(sample, now=FIXED_NOW)
    full = r.render(sample, now=FIXED_NOW, extended=True)
    assert "Appendix: extended checks" not in default and 'id="X-' not in default
    assert "render with --extended" in default
    assert "Appendix: extended checks" in full and 'id="X-01"' in full
    assert "Enabled accounts that never logged on" not in default


# --- accessibility ----------------------------------------------------------


def test_document_language_is_declared(sample):
    out = r.render(sample, now=FIXED_NOW)
    assert re.search(r"<html\s+lang=\"en\">", out)


def test_every_table_header_has_scope(sample):
    out = r.render(sample, now=FIXED_NOW)
    headers = re.findall(r"<th\b[^>]*>", out)
    assert headers
    assert [th for th in headers if "scope=" not in th] == []


def test_skip_link_targets_main_landmark(sample):
    out = r.render(sample, now=FIXED_NOW)
    assert 'class="skip-link" href="#main"' in out
    assert 'id="main"' in out


def test_print_structure_is_present(sample):
    out = r.render(sample, now=FIXED_NOW)
    assert "@media print" in out
    assert "page-break-after: avoid" in out
    assert 'id="summary"' in out and 'id="findings"' in out


def test_drift_changed_findings_are_shown(sample):
    snap = copy.deepcopy(sample)
    snap["drift"] = {
        "status": "compared",
        "compared_to": "2026-09-13T18:56:15Z",
        "findings_new": [],
        "findings_resolved": [],
        "findings_changed": ["[medium] 12 auth failures -> 15 auth failures"],
        "user_changes": [],
        "group_changes": [],
        "share_changes": [],
        "endpoint_changes": [],
        "counter_deltas": {"finding:AUTH-FAILURES": 3},
    }
    out = r.render(snap, now=FIXED_NOW)
    assert "<dt>Changed</dt>" in out
    assert "12 auth failures -&gt; 15 auth failures" in out
    assert "finding:AUTH-FAILURES: +3" in out


def _css_vars() -> dict[str, str]:
    css = r.read_css()
    block = re.search(r":root\s*\{(.*?)\}", css, re.S)
    assert block
    return dict(re.findall(r"--([a-z-]+):\s*(#[0-9a-fA-F]{6})", block.group(1)))


def _luminance(hex_color: str) -> float:
    channels = [int(hex_color.lstrip("#")[i : i + 2], 16) / 255 for i in (0, 2, 4)]
    linear = [c / 12.92 if c <= 0.03928 else ((c + 0.055) / 1.055) ** 2.4 for c in channels]
    return 0.2126 * linear[0] + 0.7152 * linear[1] + 0.0722 * linear[2]


def _contrast(a: str, b: str) -> float:
    high, low = sorted((_luminance(a), _luminance(b)), reverse=True)
    return (high + 0.05) / (low + 0.05)


def test_css_text_colours_meet_wcag_aa_on_paper():
    variables = _css_vars()
    paper = variables["paper"]
    for name in ("ink", "body", "muted", "faint", "hot"):
        assert _contrast(variables[name], paper) >= 4.5, name


# --- ledger head in the footer -------------------------------------------------


def _head(**over):
    base = {"present": True, "ok": True, "entry_count": 3, "head_entry_hash": "ab12" * 16, "error_count": 0}
    return {**base, **over}


def test_footer_shows_verified_ledger_head(sample):
    out = r.render(sample, ledger_head=_head())
    assert "Ledger head ab12ab12ab12ab12 &middot; 3 entries &middot; chain verified" in out


def test_footer_shows_failed_verification_loudly(sample):
    out = r.render(sample, ledger_head=_head(ok=False, error_count=2))
    assert "VERIFICATION FAILED (2 problems)" in out
    assert "chain verified" not in out


def test_footer_omits_ledger_when_absent_or_not_supplied(sample):
    assert "Ledger head" not in r.render(sample)
    assert "Ledger head" not in r.render(sample, ledger_head=_head(present=False))


def test_footer_singular_entry_wording(sample):
    assert "1 entry &middot;" in r.render(sample, ledger_head=_head(entry_count=1))


def _rendered_cites(rule_id: str) -> set[str]:
    snap = {
        "collected_at": "2026-11-12T00:00:00+00:00",
        "findings": [{"rule_id": rule_id, "severity": "low", "detail": "x"}],
    }
    [row] = build_rows(snap)
    return {c.section for c in row["hipaa"]}


def test_rendered_rows_use_per_rule_citations_not_group_defaults():
    # POL-PLAINTEXT is the policy rule that is about encryption; its group default no longer is.
    assert "164.312(a)(2)(iv)" in _rendered_cites("POL-PLAINTEXT")
    assert "164.312(a)(2)(iv)" not in _rendered_cites("POL-MIN-LENGTH")
    # HYG-SMB-SIGNING is narrowed to transmission security; the hygiene group also cites authentication.
    assert _rendered_cites("HYG-SMB-SIGNING") == {"164.312(e)(1)"}


def test_renamed_krbtgt_rule_id_still_renders_as_the_hygiene_row():
    old = {"rule_id": "HYG-KRBTOG-AGE", "severity": "medium", "detail": "krbtgt password is 400 days old"}
    new = dict(old, rule_id="HYG-KRBTGT-AGE")
    assert rule_for_finding(old) is rule_for_finding(new)
    assert rule_for_finding(old).group == "hygiene"
    assert rule_for_finding(old).extended
    assert {c.section for c in rule_for_finding(old).hipaa} == {"164.312(d)"}


def test_dark_and_badge_palettes_meet_wcag_aa():
    css = r.read_css()
    block = re.search(r"@media \(prefers-color-scheme: dark\)\s*\{\s*:root\s*\{(.*?)\}", css, re.S)
    assert block
    dark = dict(re.findall(r"--([a-z-]+):\s*(#[0-9a-fA-F]{6})", block.group(1)))
    for name in ("ink", "body", "muted", "faint", "hot"):
        assert _contrast(dark[name], dark["paper"]) >= 4.5, name
    for palette in (_css_vars(), dark):
        assert _contrast(palette["planted-text"], palette["planted-fill"]) >= 4.5
        assert _contrast(palette["ink"], palette["tag-fill"]) >= 4.5


def test_phone_layout_stacks_tiles_and_summary_columns():
    css = r.read_css()
    phone = css[css.index("@media (max-width: 760px)") :]
    assert ".counts { grid-template-columns: repeat(2" in phone
    assert ".kvb { grid-template-columns: 1fr; }" in phone
    assert ".split { grid-template-columns: 1fr;" in phone
