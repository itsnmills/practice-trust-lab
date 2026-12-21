import re

import pytest
from practice_render.rules import HIPAA_BY_GROUP, RULE_CITE_OVERRIDES, RULES, Cite, cites_for, format_cites

CITE_RE = re.compile(r"^164\.\d{3}(\([A-Za-z0-9]+\))+$")


def all_cites():
    return {c for cites in HIPAA_BY_GROUP.values() for c in cites}


@pytest.mark.parametrize("cite", sorted(all_cites()))
def test_citation_is_well_formed(cite):
    assert CITE_RE.match(cite.section), cite
    assert cite.kind in {"standard", "required", "addressable", "privacy"}
    assert cite.title


def test_privacy_rule_cites_live_in_part_502():
    for c in all_cites():
        assert (c.kind == "privacy") == c.section.startswith("164.5"), c


def test_security_rule_cites_live_in_308_310_312():
    for c in all_cites():
        if c.kind != "privacy":
            assert c.section.split("(")[0] in {"164.308", "164.310", "164.312"}, c


def test_unknown_group_has_no_cites_and_formats_in_order():
    assert cites_for("nope") == ()
    assert format_cites(cites_for("scribe")) == "\u00a7164.308(b)(1); \u00a7164.502(e)(1)"


def test_every_rule_inherits_its_group_citations_unless_narrowed():
    for rule in RULES.values():
        expected = RULE_CITE_OVERRIDES.get(rule.rule_id, cites_for(rule.group))
        assert rule.hipaa == expected, rule.rule_id


def test_cite_overrides_name_real_rules_with_real_cites():
    for rule_id, cites in RULE_CITE_OVERRIDES.items():
        assert rule_id in RULES, rule_id
        assert all(isinstance(c, Cite) for c in cites), rule_id


def test_encryption_cite_only_on_endpoint_and_stored_password_rules():
    """164.312(a)(2)(iv) is about encrypting ePHI; password and protocol rules don't cite it."""
    from practice_render.rules import ENCRYPTION

    with_enc = {r.rule_id for r in RULES.values() if ENCRYPTION in r.hipaa}
    assert {r for r in with_enc if not r.startswith("EP-")} == {"POL-PLAINTEXT", "PRIV-REVERSIBLE-ENCRYPTION"}


def test_every_mapped_group_has_at_least_one_rule():
    rule_groups = {rule.group for rule in RULES.values()}
    assert set(HIPAA_BY_GROUP) <= rule_groups


def test_registry_has_no_orphan_citation_group():
    rule_groups = {rule.group for rule in RULES.values() if rule.group != "other"}
    assert rule_groups <= set(HIPAA_BY_GROUP)
