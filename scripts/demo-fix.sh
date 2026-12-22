#!/usr/bin/env bash
# Find it, fix it, prove it. Runs on a lab that is already up (make demo).
#
#   1. collect evidence on the lab as built
#   2. log in as a front desk user and download another site's export
#   3. fix the share: one group per site, old exports deleted and logged
#   4. try the same download again: denied
#   5. collect again and render a packet that says what was resolved
#
# Both snapshots stay in evidence/artifacts/. Undo the fix with:
#   docker exec -i samba-dc bash -s < samba-dc/provision-shares.sh
set -euo pipefail

REPO="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$REPO"

info() { printf '\n==> %s\n' "$*"; }

if ! docker inspect samba-dc >/dev/null 2>&1; then
  echo "samba-dc is not running; start the lab with scripts/demo.sh" >&2
  exit 1
fi

newest_snapshot() { find evidence/artifacts -name 'snapshot-*.json' | sort | tail -n1; }

info "1/5 Collect evidence before the fix"
python3 evidence/collect_practice_evidence.py
before="$(newest_snapshot)"

info "2/5 Prove the weakness with a real login"
./scripts/verify-boundaries.sh

info "3/5 Fix the billing share"
docker exec -i samba-dc bash -s < samba-dc/fix-billing-exports.sh

info "4/5 Try the same login again"
./scripts/verify-boundaries.sh --sites-fixed

info "5/5 Collect evidence after the fix"
./scripts/run-evidence.sh
after="$(newest_snapshot)"

echo
python3 - "$before" "$after" <<'PY'
import json
import sys

before, after = (json.load(open(path, encoding="utf-8"))["sites"] for path in sys.argv[1:])
for label, section in (("before", before), ("after", after)):
    if section["status"] != "complete":
        sys.exit(f"site check {label} the fix did not finish: {section['detail']}")
print(f"Site findings: {len(before['findings'])} before, {len(after['findings'])} after")
for finding in before["findings"]:
    print(f"  before  [{finding['severity']}] {finding['detail']}")
for finding in after["findings"]:
    print(f"  after   [{finding['severity']}] {finding['detail']}")
sys.exit(1 if not before["findings"] or after["findings"] else 0)
PY
echo "Before: $before"
echo "After:  $after"
