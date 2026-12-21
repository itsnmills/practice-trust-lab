"""Multi-site exports: who can read across sites, exports kept too long, and gaps."""

import sys
from datetime import date, datetime, timezone
from pathlib import Path

import pytest
from practice_evidence.runner import ERROR_PREFIX, FakeRunner, use_runner
from practice_evidence.sections import sites
from practice_render.rules import PLANTED, rule_for_finding

ROOT = "/srv/samba/shares/billing-exports"
DOM = "S-1-5-21-1-2-3"
FRONT, IT, MAIN, SCHOOL = f"{DOM}-1106", f"{DOM}-1107", f"{DOM}-1201", f"{DOM}-1202"
NAMES = {FRONT: "SG-FrontOffice", IT: "SG-IT", MAIN: "SG-Site-Main", SCHOOL: "SG-Site-School"}
TODAY = date(2026, 12, 21)
NOW = datetime(2026, 12, 21, tzinfo=timezone.utc)


def acl(*sids, mask="0x1301bf", extra=""):
    return "O:LAG:LAD:PAI(A;OICI;FA;;;LA)" + "".join(f"(A;OICI;{mask};;;{sid})" for sid in sids) + extra


def dexec(*cmd):
    return ("docker", "exec", "samba-dc", *cmd)


def run(acls, name="encounters-2026-12-20.csv"):
    """Collect with one file per site. An ACL of None means the read fails."""
    listing = "\n".join(f"{ROOT}/{site}/{name}" for site in acls)
    responses = {dexec("find", "/srv/samba/shares", "-type", "f"): listing}
    for site, sddl in acls.items():
        if sddl is not None:
            responses[dexec("samba-tool", "ntacl", "get", f"{ROOT}/{site}", "--as-sddl")] = sddl + "\n"
    for sid, group in NAMES.items():
        responses[dexec("wbinfo", "-s", sid)] = f"MILLSLAB\\{group} 2\n"
    with use_runner(FakeRunner(responses, default=f"{ERROR_PREFIX} denied")):
        return sites.collect(NOW)


def test_site_folders_groups_files_under_site_folders_only():
    paths = [f"{ROOT}/site-b/x.csv", f"{ROOT}/site-a/y.csv", f"{ROOT}/readme.txt", "/srv/samba/shares/clinical/z.csv"]
    assert sites.site_folders(paths, ROOT) == {"site-a": [paths[1]], "site-b": [paths[0]]}


def test_export_date_reads_the_file_name_and_rejects_bad_dates():
    assert sites.export_date(f"{ROOT}/site-main/encounters-2026-09-17.csv") == date(2026, 9, 17)
    assert sites.export_date(f"{ROOT}/site-2026-01-01/notes.txt") is None
    assert sites.export_date(f"{ROOT}/site-main/encounters-2026-02-30.csv") is None


def test_one_group_on_every_site_folder_is_flagged_by_name():
    out = run({"site-main": acl(FRONT), "site-northside": acl(FRONT), "site-school": acl(FRONT)})
    [f] = out["findings"]
    assert (f["rule_id"], f["subject"]) == ("SITE-CROSS-SITE-READ", "BillingExports/SG-FrontOffice")
    assert f["sites"] == ["site-main", "site-northside", "site-school"]
    assert out["status"] == "complete"


def test_an_extra_entry_on_one_site_does_not_hide_the_shared_group():
    out = run({"site-main": acl(FRONT), "site-school": acl(FRONT, IT, mask="0x1200a9")})
    [f] = out["findings"]
    assert f["principal"] == "SG-FrontOffice"


def test_one_group_per_site_is_clean():
    out = run({"site-main": acl(MAIN), "site-school": acl(SCHOOL)})
    assert (out["findings"], out["status"]) == ([], "complete")


def test_administrators_and_named_central_readers_are_not_findings(monkeypatch):
    admins = "(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICI;FA;;;DA)"
    both = {"site-main": acl(MAIN, IT, extra=admins), "site-school": acl(SCHOOL, IT, extra=admins)}
    assert [f["principal"] for f in run(both)["findings"]] == ["SG-IT"]
    monkeypatch.setattr(sites, "MULTI_SITE_SHARES", {"BillingExports": {"path": ROOT, "central_readers": {"SG-IT"}}})
    assert run(both)["findings"] == []


def test_everyone_null_dacl_and_domain_users_count_as_readers():
    assert sites.readers("O:LAG:LAD:") == {sites.EVERYONE}
    out = run({"site-main": acl("DU"), "site-school": acl("DU")})
    assert [f["principal"] for f in out["findings"]] == ["Domain Users"]


def test_write_only_entries_do_not_count_as_read():
    assert sites.readers(acl(FRONT, mask="0x2")) == set()


def test_the_first_entry_that_covers_read_decides():
    allow, deny = f"(A;OICI;0x1200a9;;;{FRONT})", f"(D;OICIID;0x1200a9;;;{FRONT})"
    assert sites.readers(f"O:LAG:LAD:PAI{deny}{allow}") == set()
    assert sites.readers(f"O:LAG:LAD:AI{allow}{deny}") == {FRONT}
    write_deny = f"(D;OICI;0x2;;;{FRONT})"
    assert sites.readers(f"O:LAG:LAD:PAI{write_deny}{allow}") == {FRONT}


@pytest.mark.parametrize("bad", [None, "garbage", acl(FRONT, mask="??")])
def test_an_unreadable_acl_is_a_gap_not_a_clean_result(bad):
    out = run({"site-main": acl(MAIN), "site-school": bad})
    assert out["status"] == "error"
    assert "BillingExports/site-school permissions could not be read" in out["detail"]
    assert out["shares"][0]["sites"][1]["readers"] is None


def test_readable_sites_are_still_compared_when_another_is_not():
    out = run({"site-a": acl(FRONT), "site-b": acl(FRONT), "site-c": None})
    assert [f["sites"] for f in out["findings"]] == [["site-a", "site-b"]]
    assert out["status"] == "error"


def test_collect_records_a_gap_when_the_listing_fails():
    with use_runner(FakeRunner({}, default=f"{ERROR_PREFIX} docker down")):
        out = sites.collect(NOW)
    assert (out["status"], out["findings"]) == ("error", [])


def test_a_gap_becomes_a_section_error_so_strict_fails(tmp_path, monkeypatch):
    sys.path.insert(0, str(Path(__file__).resolve().parent / "e2e"))
    from practice_evidence import snapshot
    from support import NOW as LAB_NOW
    from support import FakeLab

    lab = FakeLab(tmp_path, monkeypatch)
    lab.set_ehr("run1")
    gap = {"status": "error", "detail": "x could not be read", "retention_days": 30, "shares": [], "findings": []}
    monkeypatch.setattr(sites, "collect", lambda now=None: gap)
    with use_runner(lab.runner("run1")):
        doc = snapshot.build(LAB_NOW, hours=24)
    assert doc["section_errors"]["sites"] == "x could not be read"


def test_retention_flags_old_exports_strictly_past_the_window():
    files = {"site-main": [f"{ROOT}/site-main/encounters-{d}.csv" for d in ("2026-11-21", "2026-08-23", "2026-12-20")]}
    [f] = sites.retention_findings("BillingExports", files, TODAY, 30)
    assert (f.rule_id, f.extra["stale_exports"], f.extra["oldest"]) == ("SITE-EXPORT-RETENTION", 1, "2026-08-23")
    [f] = sites.retention_findings("BillingExports", files, TODAY, 29)
    assert f.extra["stale_exports"] == 2


def test_files_without_a_usable_date_are_reported():
    out = run({"site-main": acl(MAIN)}, name="encounters-latest.csv")
    assert [(f["rule_id"], f["severity"]) for f in out["findings"]] == [("SITE-EXPORT-UNDATED", "low")]


def test_site_rules_are_registered_and_the_built_ones_are_planted():
    for rule_id in ("SITE-CROSS-SITE-READ", "SITE-EXPORT-RETENTION", "SITE-EXPORT-UNDATED"):
        rule = rule_for_finding({"rule_id": rule_id})
        assert rule.rule_id == rule_id and rule.title and rule.hipaa
        assert rule.planted == (rule_id != "SITE-EXPORT-UNDATED") == (rule_id in PLANTED)
