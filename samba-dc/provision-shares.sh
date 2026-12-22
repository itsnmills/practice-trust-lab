#!/bin/bash
# provision-shares.sh - build the file-share footprint inside samba-dc:
# shared folders, AD-group based access, and synthetic clinic files.
#
# Everything here is synthetic. These shares exist so the lab has something to
# find: where patient-adjacent data lives outside the EHR, who can reach it,
# and what evidence that leaves behind. The three CSV files are planted on
# purpose, and so is the multi-site BillingExports share (one group on every
# site folder, and daily exports kept for months).
#
# Run from the docker host:
#   docker exec -i samba-dc bash -s < provision-shares.sh

set -euo pipefail
ROOT=/srv/samba/shares
CONF=/etc/samba/smb.conf

# --- Share definitions (idempotent append) --------------------------------
add_share() {
  local name="$1"
  if grep -q "^\[$name\]" "$CONF"; then
    echo "Share exists:  $name"
    return 0
  fi
  cat >> "$CONF" <<EOF

[$name]
	path = $ROOT/$2
	read only = No
	browseable = Yes
	valid users = $3
	create mask = 0660
	directory mask = 0770
EOF
  echo "Share created: $name"
}

mkdir -p "$ROOT"/clinical "$ROOT"/frontoffice "$ROOT"/it
mkdir -p "$ROOT"/billing-exports/site-main "$ROOT"/billing-exports/site-northside "$ROOT"/billing-exports/site-school
# NOTE: filesystem access is set with NT ACLs (see apply_acls below). An earlier
# version ran `chgrp "MILLSLAB\\DL-ClinicalShare-RW"`, which always failed (the name
# does not resolve to a gid here) and was hidden by `|| true`, leaving every share
# directory world-readable (0755 root) with access gated only by smb.conf.

add_share "ClinicalShare"     clinical     "@DL-ClinicalShare-RW"
add_share "FrontOfficeShare"  frontoffice  "@SG-FrontOffice @SG-IT"
add_share "ITShare"           it           "@SG-IT"
add_share "BillingExports"    billing-exports "@SG-FrontOffice"

# Upgrade path: earlier versions wrote `force group = <group>` into every share.
# Samba adds a forced group to every connecting user's token, which silently
# overrides read-only NT ACL entries (an SG-IT user could write to
# FrontOfficeShare). Access is now decided by `valid users` plus the NT ACLs
# below, so remove the line from any share that still has it.
sed -i '/^[[:space:]]*force group[[:space:]]*=/d' "$CONF"

# --- Synthetic data -------------------------------------------------------
seed() { # seed <path> <content-file-marker>
  if [ ! -f "$1" ]; then cat > "$1"; echo "Seeded: $1"; else echo "Exists: $1"; fi
}

seed "$ROOT/clinical/patient-schedule-export-2026-09.csv" <<'EOF'
# SYNTHETIC LAB DATA - not real patients
mrn,patient_name,dob,appt_date,provider,reason
SYN-1001,Maria Alvarez,1974-02-11,2026-09-14 09:00,Dr. Chen,Diabetes follow-up
SYN-1002,James Chen,1988-07-23,2026-09-14 09:30,Dr. Okafor,Annual physical
SYN-1003,Sarah Okafor,1965-11-02,2026-09-14 10:00,Dr. Chen,Hypertension check
SYN-1004,Emily Tran,1992-03-18,2026-09-15 08:30,PA White,Med refill
EOF

seed "$ROOT/clinical/insurance-verification-2026-09.csv" <<'EOF'
# SYNTHETIC LAB DATA - not real patients
mrn,payer,policy_id,verified_by,verified_on,status
SYN-1001,Acme Health Plan,SYN-POL-88121,dpark,2026-09-08,active
SYN-1002,Acme Health Plan,SYN-POL-88122,lnguyen,2026-09-08,active
SYN-1003,Beacon Mutual,SYN-POL-45110,dpark,2026-09-09,pending
SYN-1004,Beacon Mutual,SYN-POL-45111,aruiz,2026-09-09,active
EOF

seed "$ROOT/clinical/scribe-pilot-notes.txt" <<'EOF'
SYNTHETIC LAB DATA - not real patients
AI scribe pilot - week 1 observations
- Two providers testing vendor scribe on 4 visits/day
- Consent script read at check-in (see intake form v3)
- Transcripts land in vendor cloud; BAA status: UNVERIFIED as of 2026-09-08
- Action: ask vendor for signed BAA + subprocessor list before expanding
EOF

seed "$ROOT/frontoffice/intake-form-responses-2026-09.csv" <<'EOF'
# SYNTHETIC LAB DATA - not real patients
name,dob,phone,insurance,reason_for_visit
Maria Alvarez,1974-02-11,555-0101,Acme Health Plan,Diabetes follow-up
James Chen,1988-07-23,555-0102,Acme Health Plan,Annual physical
EOF

seed "$ROOT/frontoffice/front-desk-runbook.md" <<'EOF'
# SYNTHETIC LAB DATA
Front desk runbook (draft)
1. Verify insurance before visit, log in tracker CSV
2. Read AI scribe consent script (v3) at check-in
3. Route faxes to provider folder, not the shared drive
EOF

seed "$ROOT/it/backup-runbook.md" <<'EOF'
# SYNTHETIC LAB DATA
Backup runbook (draft)
- Nightly backup service account: svc-backup (currently disabled)
- TODO: verify restore test evidence quarterly
EOF

# --- Multi-site daily exports (planted) -------------------------------------
# A health center with several sites: each site's front desk drops a daily
# encounter export into its own folder on one central share for the billing
# office. Planted: (1) one front desk group gets access to every site folder below,
# so a login at one site reads every site's exports; (2) old exports are never
# deleted. Dates are relative to the day the lab is built, so the 95- and
# 120-day-old files are always past the collector's 30-day retention window.
seed_export() { # seed_export <site> <days-ago>
  local day
  day="$(date -u -d "-$2 days" +%F)"
  seed "$ROOT/billing-exports/$1/encounters-$day.csv" <<EOF
# SYNTHETIC LAB DATA - not real patients
site,encounter_date,mrn,visit_type,payer,charge_status
$1,$day,SYN-2$2,office visit,Acme Health Plan,ready
$1,$day,SYN-3$2,follow-up,Beacon Mutual,hold
EOF
}
# Clear the last build's exports first. Names are dated, so a rerun on a later day
# would otherwise add a second set.
rm -f "$ROOT"/billing-exports/site-*/encounters-*.csv
for days in 1 2 95 120; do seed_export site-main "$days"; done
for days in 1 2 95; do seed_export site-northside "$days"; done
for days in 1 2; do seed_export site-school "$days"; done

# --- Filesystem ACLs (least privilege, AGDLP) --------------------------------
# Defense in depth: the smb.conf `valid users` gate is not the only control. Each
# share directory grants full control to the local Administrator and
# read/write/delete (no change-permissions) to the groups in its model; a
# "group:r" argument grants read/execute only (SG-IT on the front-office share).
# Re-running replaces the ACL with the same value, so this is idempotent.
group_sid() {
  samba-tool group show "$1" --attributes=objectSid 2>/dev/null | awk '/^objectSid/ {print $2}'
}

apply_acls() {
  local dir="$1"; shift
  local rw="0x1301bf" ro="0x1200a9" sddl_dir="O:LAG:LAD:PAI(A;OICI;FA;;;LA)" sddl_file="O:LAG:LAD:PAI(A;;FA;;;LA)"
  local spec g mask sid
  for spec in "$@"; do
    g="${spec%%:*}"; mask="$rw"
    [ "$spec" != "$g:r" ] || mask="$ro"
    sid="$(group_sid "$g")"
    [ -n "$sid" ] || { echo "ACL skipped: cannot resolve SID for group $g" >&2; return 1; }
    sddl_dir="${sddl_dir}(A;OICI;${mask};;;${sid})"
    sddl_file="${sddl_file}(A;;${mask};;;${sid})"
  done
  samba-tool ntacl set "$sddl_dir" "$dir"
  find "$dir" -mindepth 1 -type d | while IFS= read -r d; do samba-tool ntacl set "$sddl_dir" "$d"; done
  find "$dir" -type f | while IFS= read -r f; do samba-tool ntacl set "$sddl_file" "$f"; done
  echo "ACL applied: $dir -> $*"
}

apply_acls "$ROOT/clinical"    DL-ClinicalShare-RW
# IT may open and read front-office files for support but not change them. This
# relies on there being no `force group` on the share (see the upgrade note above).
apply_acls "$ROOT/frontoffice" SG-FrontOffice SG-IT:r
apply_acls "$ROOT/it"          SG-IT
# Planted: one group on the share root, inherited unchanged by every site folder.
# The fix is one group per site on each site folder: samba-dc/fix-billing-exports.sh.
# Running this script again puts the weakness back.
apply_acls "$ROOT/billing-exports" SG-FrontOffice

# --- Reload samba ---------------------------------------------------------
smbcontrol all reload-config >/dev/null
echo
echo "=== Shares ==="
grep -E '^\[' "$CONF"
echo
echo "=== File inventory ==="
find "$ROOT" -type f | sort
