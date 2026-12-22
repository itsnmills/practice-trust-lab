"""Paths and tunables shared across the collector."""

from __future__ import annotations

import os
from pathlib import Path
from typing import Any

EVIDENCE_DIR = Path(__file__).resolve().parent.parent
LAB_ROOT = EVIDENCE_DIR.parent
ARTIFACTS = EVIDENCE_DIR / "artifacts"
LEDGER = EVIDENCE_DIR / "ledger.jsonl"

DC = "samba-dc"
EHR_CONTAINER = "clinic-ehr"
EHR_LOG = LAB_ROOT / "clinic-ehr" / "data" / "access.jsonl"
EHR_HEALTH_URL = os.environ.get("EHR_URL", "http://127.0.0.1:8095/healthz")

PRIVILEGED_GROUPS = ["Domain Admins", "Enterprise Admins", "SG-IT"]
STALE_DAYS = 45

# Role groups expanded (including nesting) by the privilege section.
ROLE_GROUPS = ["Domain Admins", "Enterprise Admins", "Schema Admins", "SG-IT"]

# Documented least-privilege model for the shares in provision-shares.sh.
# Each share lists the principals allowed to read and to write.  ACLs granting
# anything outside these sets are reported.
SHARE_ACCESS_MODEL = {
    "ClinicalShare": {"allow": {"DL-ClinicalShare-RW"}, "write": {"DL-ClinicalShare-RW"}},
    "FrontOfficeShare": {"allow": {"SG-FrontOffice", "SG-IT"}, "write": {"SG-FrontOffice"}},
    "ITShare": {"allow": {"SG-IT"}, "write": {"SG-IT"}},
    # Central billing share with one folder per site. Front desk staff at every
    # site may write here; the sites section checks that each site's folder is
    # not readable from every other site.
    "BillingExports": {"allow": {"SG-FrontOffice"}, "write": {"SG-FrontOffice"}},
}

# Shares that hold per-site export folders (site-<name>/). ``central_readers`` names
# groups meant to read every site, such as a billing office group. The lab has none.
MULTI_SITE_SHARES: dict[str, dict[str, Any]] = {
    "BillingExports": {"path": "/srv/samba/shares/billing-exports", "central_readers": set()},
}
# How long a dated export may stay before the sites section flags it.
EXPORT_RETENTION_DAYS = 30
# Single-file ACLs read per share. Each one is a separate command, so a very full share
# would stall the run. Files past the limit are reported as not checked.
MAX_SITE_FILE_ACLS = 200

# Domain hygiene baselines.  Samba AD caps the functional level at 2008 R2, so
# the lab is expected to report this one by design.
MIN_DOMAIN_FUNCTION_LEVEL = "2016"
KRBTGT_MAX_AGE_DAYS = 180

ENDPOINTS = [
    {"name": "ws-clinical-01", "dir": "workstation-01", "role": "Clinical workstation"},
    {"name": "fd-frontdesk-01", "dir": "frontdesk-01", "role": "Front office workstation"},
    {"name": "msp-jump-01", "dir": "msp-jump-01", "role": "MSP admin jump box"},
]
LAB_CONTAINERS = {DC, EHR_CONTAINER} | {e["name"] for e in ENDPOINTS}

BUMBLEBEE_DIR = Path(os.environ.get("BUMBLEBEE_DIR", Path.home() / "bumblebee"))
SCAN_ROOTS = [LAB_ROOT / e["dir"] / "home" for e in ENDPOINTS]
