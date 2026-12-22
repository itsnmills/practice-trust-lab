"""Multi-site exports: who can read across sites, exports kept too long, and gaps."""

import sys
from datetime import date, datetime, timezone
from pathlib import Path

import pytest
from practice_evidence.runner import ERROR_PREFIX, FakeRunner, use_runner
from practice_evidence.sections import sites
from practice_render.rules import PLANTED, RULES, rule_for_finding
from practice_render.sections import site_folders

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


MEMBERS = {
    "SG-FrontOffice": ["dpark", "rhayes"],
    "SG-IT": ["nmills"],
    "SG-Site-Main": ["dpark"],
    "SG-Site-School": ["rhayes"],
}


def run(
    acls,
    name="encounters-2026-12-20.csv",
    members=None,
    file_acls=None,
    empty=(),
    loose=(),
    users=("dpark", "rhayes", "nmills"),
):
    """Collect with one file per site. An ACL of None means the read fails.

    A file has its folder's ACL unless ``file_acls`` says otherwise. ``empty`` names site
    folders with no file, and ``loose`` adds paths under the share root.
    """
    members = MEMBERS if members is None else members
    files = [f"{ROOT}/{site}/{name}" for site in acls if site not in empty] + [f"{ROOT}/{path}" for path in loose]
    folders = ["/srv/samba/shares", ROOT, *(f"{ROOT}/{site}" for site in acls)]
    responses = {
        dexec("find", "/srv/samba/shares", "-type", "f"): "\n".join(files),
        dexec("find", "/srv/samba/shares", "-type", "d"): "\n".join(folders),
    }
    for site, sddl in acls.items():
        for path, value in ((f"{ROOT}/{site}", sddl), (f"{ROOT}/{site}/{name}", (file_acls or {}).get(site, sddl))):
            if value is not None:
                responses[dexec("samba-tool", "ntacl", "get", path, "--as-sddl")] = value + "\n"
    responses[dexec("samba-tool", "group", "list")] = "\n".join(members)
    responses[dexec("samba-tool", "user", "list")] = "\n".join(["Administrator", "krbtgt", *users])
    for group, people in members.items():
        if people is not None:
            responses[dexec("samba-tool", "group", "listmembers", group)] = "\n".join(people)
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


def people(out):
    return {
        f["person"]: (f["sites"], f["through"]) for f in out["findings"] if f["rule_id"] == "SITE-CROSS-SITE-PERSON"
    }


PER_SITE = {"site-main": acl(MAIN), "site-school": acl(SCHOOL)}


def test_a_person_in_two_site_groups_is_named():
    out = run(PER_SITE, members={**MEMBERS, "SG-Site-School": ["rhayes", "dpark"]})
    assert people(out) == {"dpark": (["site-main", "site-school"], ["SG-Site-Main", "SG-Site-School"])}
    assert out["status"] == "complete"


def test_a_nested_group_is_followed_and_a_loop_does_not_hang():
    nested = {"SG-Site-Main": ["dpark", "SG-IT"], "SG-Site-School": ["SG-IT"], "SG-IT": ["nmills", "SG-Site-Main"]}
    out = run(PER_SITE, members=nested)
    assert set(people(out)) == {"nmills", "dpark"}


def test_members_of_an_already_reported_group_are_not_listed_again():
    out = run({"site-main": acl(FRONT), "site-school": acl(FRONT)})
    assert [f["rule_id"] for f in out["findings"]] == ["SITE-CROSS-SITE-READ"]


def test_a_person_who_reaches_further_than_the_reported_group_is_still_named():
    acls = {"site-a": acl(FRONT), "site-b": acl(FRONT), "site-c": acl(MAIN)}
    assert people(run(acls))["dpark"][0] == ["site-a", "site-b", "site-c"]


def test_everyone_on_one_site_reaches_people_from_another():
    out = run({"site-main": acl("WD"), "site-school": acl(SCHOOL)})
    assert people(out) == {"rhayes": (["site-main", "site-school"], ["Everyone", "SG-Site-School"])}


def test_a_central_group_does_not_make_its_members_findings(monkeypatch):
    monkeypatch.setattr(sites, "MULTI_SITE_SHARES", {"BillingExports": {"path": ROOT, "central_readers": {"SG-IT"}}})
    both = {"site-main": acl(MAIN, IT), "site-school": acl(SCHOOL, IT)}
    assert run(both, members={**MEMBERS, "SG-IT": ["dpark"]})["findings"] == []


def test_unread_membership_is_a_gap():
    out = run(PER_SITE, members={**MEMBERS, "SG-Site-School": None})
    assert (out["findings"], out["status"]) == ([], "error")
    assert "SG-Site-School members could not be read" in out["detail"]


@pytest.mark.parametrize("sid", ["NU", "S-1-5-2", "S-1-5-15", "AU", "S-1-5-11", "WD", "BU"])
def test_every_way_to_say_all_logins_reaches_other_sites(sid):
    out = run({"site-main": acl(MAIN, sid), "site-school": acl(SCHOOL)})
    assert "rhayes" in people(out), sid


def test_everybody_nested_in_a_site_group_is_followed():
    for member in ("S-1-5-11", "Authenticated Users", "NT AUTHORITY\\Authenticated Users"):
        out = run(PER_SITE, members={**MEMBERS, "SG-Site-Main": ["dpark", member]})
        assert "rhayes" in people(out), member


def test_a_principal_that_cannot_be_expanded_is_a_gap():
    direct = run({"site-main": acl(MAIN, "S-1-5-4"), "site-school": acl(SCHOOL)})
    nested = run(PER_SITE, members={**MEMBERS, "SG-Site-Main": ["dpark", "S-1-5-4"]})
    for out in (direct, nested):
        assert out["status"] == "error" and "members were not checked" in out["detail"]


@pytest.mark.parametrize(
    "extra",
    ['(XA;OICI;FR;;;WD;(@User.x=="y"))', '(XA;OICI;FR;;;WD;(@User.d=="HRS:x"))', "(A;OICI;FR)", "(A;OICI;FR;;;WD"],
)
def test_an_entry_that_cannot_be_judged_is_a_gap(extra):
    out = run({"site-main": acl(MAIN, extra=extra), "site-school": acl(SCHOOL, extra=extra)})
    assert out["status"] == "error" and "permissions could not be read" in out["detail"]


def test_inherit_only_entries_do_not_apply_to_the_folder():
    deny_below = f"O:LAG:LAD:PAI(D;OICIIO;0x1200a9;;;{FRONT})(A;OICI;0x1200a9;;;{FRONT})"
    assert sites.readers(deny_below) == {FRONT}
    assert sites.readers(acl(MAIN, extra="(A;OICIIO;GA;;;CO)")) == {MAIN}
    assert sites.readers(f"O:LAG:LAD:PAI(A;CIOI;0x1200a9;;;{FRONT})") == {FRONT}  # not inherit-only


def test_who_can_open_future_files_counts_even_when_the_folder_is_empty():
    below = acl(MAIN, extra="(A;OICIIO;FR;;;WD)")
    out = run({"site-main": below, "site-school": below}, empty=["site-main", "site-school"])
    assert [f["principal"] for f in out["findings"] if f["rule_id"] == "SITE-CROSS-SITE-READ"] == [
        "Everyone",
        "SG-Site-Main",
    ]


def test_an_account_with_a_well_known_name_is_one_person():
    responses = {**MEMBERS, "SG-Site-Main": ["network"]}
    out = run(PER_SITE, members=responses, users=["dpark", "rhayes", "network"])
    assert (out["findings"], out["status"]) == ([], "complete")


def test_a_date_in_the_future_is_not_a_usable_date():
    out = run({"site-main": acl(MAIN)}, name="encounters-2062-01-05.csv")
    assert [f["rule_id"] for f in out["findings"]] == ["SITE-EXPORT-UNDATED"]
    assert out["shares"][0]["sites"][0]["oldest"] is None
    assert run({"site-main": acl(MAIN)}, name="encounters-2026-12-22.csv")["findings"] == []  # one day of clock skew


def test_an_unknown_principal_is_a_gap_not_a_person():
    out = run({"site-main": acl(f"{DOM}-9999"), "site-school": acl(SCHOOL)})
    assert out["status"] == "error" and "could not be resolved" in out["detail"]


def test_a_file_open_to_someone_the_folder_keeps_out_is_flagged():
    out = run(PER_SITE, file_acls={"site-main": acl(MAIN, SCHOOL)})
    [f] = out["findings"]
    assert (f["rule_id"], f["site"], f["principal"], f["files"]) == (
        "SITE-FILE-EXTRA-READER",
        "site-main",
        "SG-Site-School",
        1,
    )


def test_an_empty_site_folder_is_still_checked():
    both = {"site-main": acl(FRONT), "site-school": acl(FRONT)}
    for empty in (["site-school"], ["site-main", "site-school"]):
        out = run(both, empty=empty)
        assert [f["rule_id"] for f in out["findings"]] == ["SITE-CROSS-SITE-READ"], empty
    assert run({"site-main": acl(MAIN), "site-school": None}, empty=["site-school"])["status"] == "error"


def test_a_share_with_no_site_folders_is_a_gap_not_clean():
    out = run({})
    assert out["status"] == "error" and "no site folders found" in out["detail"]


def test_a_file_outside_the_site_folders_is_flagged():
    out = run(PER_SITE, loose=["all-sites-2025-01-01.csv", "old/x.csv"])
    [f] = out["findings"]
    assert (f["rule_id"], f["files"]) == ("SITE-FILE-OUTSIDE", 2)


def test_a_folder_listing_that_fails_is_a_gap():
    listing = {dexec("find", "/srv/samba/shares", "-type", "f"): f"{ROOT}/site-main/a.csv"}
    with use_runner(FakeRunner(listing, default=f"{ERROR_PREFIX} denied")):
        out = sites.collect(NOW)
    assert (out["status"], out["detail"]) == ("error", "share folders could not be listed")


def test_an_unread_or_skipped_file_acl_is_a_gap(monkeypatch):
    unread = run(PER_SITE, file_acls={"site-main": None})
    assert unread["status"] == "error" and "permissions of 1 file(s) could not be read" in unread["detail"]
    monkeypatch.setattr(sites, "MAX_SITE_FILE_ACLS", 1)
    skipped = run(PER_SITE)
    assert skipped["status"] == "error" and "site-school: permissions of 1 file(s) not checked" in skipped["detail"]


def test_the_packet_lists_who_opens_each_folder_and_says_when_it_does_not_know():
    out = run({"site-main": acl(MAIN), "site-northside": acl(), "site-school": None})
    page = site_folders({"sites": out})
    assert "SG-Site-Main" in page and "administrators only" in page and "not checked" in page
    assert "Check incomplete" in page
    assert site_folders({}) == ""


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
    sites_rules = [rule_id for rule_id in RULES if rule_id.startswith("SITE-")]
    assert len(sites_rules) == 6
    for rule_id in sites_rules:
        rule = rule_for_finding({"rule_id": rule_id})
        assert rule.rule_id == rule_id and rule.title and rule.hipaa
        assert rule.planted == (rule_id in ("SITE-CROSS-SITE-READ", "SITE-EXPORT-RETENTION")) == (rule_id in PLANTED)
