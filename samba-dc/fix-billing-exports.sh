#!/bin/bash
# fix-billing-exports.sh - fix the two planted BillingExports weaknesses, the way
# the packet tells you to:
#
#   1. one group per site folder, so a login at one site opens only that site;
#   2. delete exports past the retention window and record the deletion.
#
# Safe to run twice. provision-shares.sh puts the weaknesses back.
#
# Run from the docker host:
#   docker exec -i samba-dc bash -s < samba-dc/fix-billing-exports.sh

set -euo pipefail
ROOT=/srv/samba/shares/billing-exports
LOG=/srv/samba/shares/it/billing-export-deletions.csv
KEEP_DAYS="${KEEP_DAYS:-30}"  # same as EXPORT_RETENTION_DAYS in the collector
RW=0x1301bf
RO=0x1200a9

[ -d "$ROOT" ] || { echo "$ROOT not found; run provision-shares.sh first" >&2; exit 1; }

group_sid() {
  local sid
  sid="$(samba-tool group show "$1" --attributes=objectSid 2>/dev/null | awk '/^objectSid/ {print $2}')"
  [ -n "$sid" ] || { echo "cannot resolve group $1" >&2; return 1; }
  echo "$sid"
}

# --- 1. One group per site --------------------------------------------------
# folder;group;members (all already in SG-FrontOffice, which still opens the share)
SITES='site-main;SG-Site-Main;dpark,aruiz
site-northside;SG-Site-Northside;lnguyen
site-school;SG-Site-School;rhayes'

# The share root lets front desk staff list the site folders and nothing below them:
# this entry has no OI/CI flags, so no folder or file inherits it.
root_sid="$(group_sid SG-FrontOffice)"
samba-tool ntacl set "O:LAG:LAD:PAI(A;OICI;FA;;;LA)(A;;$RO;;;$root_sid)" "$ROOT"

while IFS=';' read -r folder group members; do
  if ! samba-tool group show "$group" >/dev/null 2>&1; then
    samba-tool group add "$group" --group-scope=Global --groupou="OU=Groups,OU=MillsLab" >/dev/null
  fi
  # samba-tool fails if a member is already there, so add only the missing ones.
  current="$(samba-tool group listmembers "$group")"
  for member in ${members//,/ }; do
    grep -Fxq -- "$member" <<< "$current" || samba-tool group addmembers "$group" "$member" >/dev/null
  done
  sid="$(group_sid "$group")"
  samba-tool ntacl set "O:LAG:LAD:PAI(A;OICI;FA;;;LA)(A;OICI;$RW;;;$sid)" "$ROOT/$folder"
  while IFS= read -r file; do
    samba-tool ntacl set "O:LAG:LAD:PAI(A;;FA;;;LA)(A;;$RW;;;$sid)" "$file"
  done < <(find "$ROOT/$folder" -type f)
  echo "Site folder: $folder -> $group ($members)"
done <<< "$SITES"

# --- 2. Retention -----------------------------------------------------------
# Age comes from the date in the file name, like the collector's check.
cutoff="$(date -u -d "-$KEEP_DAYS days" +%F)"
if [ ! -f "$LOG" ]; then
  echo "deleted_on,site,file,rule" > "$LOG"
  samba-tool ntacl set "O:LAG:LAD:PAI(A;;FA;;;LA)(A;;$RW;;;$(group_sid SG-IT))" "$LOG"
fi
deleted=0
while IFS= read -r file; do
  name="${file##*/}"
  day="${name#encounters-}"
  day="${day%.csv}"
  if [[ "$day" =~ ^[0-9]{4}-[0-9]{2}-[0-9]{2}$ && "$day" < "$cutoff" ]]; then
    rm -f -- "$file"
    echo "$(date -u +%F),$(basename "$(dirname "$file")"),$name,older than $KEEP_DAYS days" >> "$LOG"
    deleted=$((deleted + 1))
  fi
done < <(find "$ROOT" -type f -name 'encounters-*.csv' | sort)
echo "Retention: deleted $deleted export(s) dated before $cutoff; log: $LOG"
