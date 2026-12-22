"""A check that could not run must never look like a check that found nothing."""

import json

import pytest
from practice_evidence.runner import ERROR_PREFIX, FakeRunner, use_runner
from practice_evidence.sections import acls, auth, ehr, endpoints, hygiene, identity, policy, privilege, shares, sites
from practice_evidence.snapshot import section_gap


@pytest.mark.parametrize(
    "collect",
    [
        identity.collect,
        policy.collect,
        shares.collect,
        acls.collect,
        auth.collect,
        lambda: privilege.collect(None),
        hygiene.collect,
        sites.collect,
    ],
    ids=["identity", "policy", "shares", "acls", "auth", "privilege", "hygiene", "sites"],
)
def test_every_docker_section_reports_a_gap_when_its_commands_fail(collect):
    with use_runner(FakeRunner({}, default=f"{ERROR_PREFIX} docker down")):
        section = collect()
    assert section_gap(section)


def test_error_text_is_never_recorded_as_a_member_or_a_file():
    with use_runner(FakeRunner({}, default=f"{ERROR_PREFIX} docker down")):
        who, files = identity.collect(), shares.collect()
    assert who["privileged_groups"] == {} and who["findings"] == []
    assert files["files"] == []
    assert ERROR_PREFIX not in json.dumps([who, files])


def test_an_unread_account_is_a_gap_not_a_dormant_account():
    listing = ("docker", "exec", "samba-dc", "samba-tool", "user", "list")
    with use_runner(FakeRunner({listing: "dpark\n"}, default=f"{ERROR_PREFIX} denied")):
        out = identity.collect()
    assert out["users"] == [] and out["findings"] == []
    assert "account dpark could not be read" in out["detail"]


def test_missing_ehr_log_and_endpoint_folder_are_gaps(tmp_path, monkeypatch):
    monkeypatch.setattr(ehr, "EHR_LOG", tmp_path / "none.jsonl")
    monkeypatch.setattr(endpoints, "LAB_ROOT", tmp_path)
    assert "audit log not found" in section_gap(ehr.collect())
    assert "ws-clinical-01 desktop folder could not be read" in section_gap(endpoints.collect())


def test_a_complete_section_has_no_gap():
    assert section_gap({"status": "complete", "findings": []}) is None
    assert section_gap({"findings": [{"rule_id": "SHR-PATIENT-ADJACENT", "detail": "x"}]}) is None
