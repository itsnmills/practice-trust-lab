#!/usr/bin/env bash
# Plant two things the evidence pass should find:
#
# 1. Shadow IT on the front desk endpoint: a "billing helper" app the front desk
#    downloaded, pinned to node-ipc 10.1.1 (the 2022 protestware release).
#    The collector's lockfile check flags it.
# 2. Traffic through the clinic portal: one synthetic intake submission and one
#    AI scribe run, so the packet has an intake and a scribe finding to show.
set -euo pipefail

REPO="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$REPO"

if ! docker inspect fd-frontdesk-01 >/dev/null 2>&1; then
  echo "fd-frontdesk-01 is not running; start the lab with scripts/bootstrap.sh" >&2
  exit 1
fi

docker exec fd-frontdesk-01 mkdir -p /home/staff/Desktop/Downloads/billing-helper

docker exec fd-frontdesk-01 sh -c 'cat > /home/staff/Desktop/Downloads/billing-helper/package.json <<EOF
{
  "name": "billing-helper",
  "version": "1.0.0",
  "description": "SYNTHETIC LAB DATA - front desk downloaded utility for insurance reconciliation",
  "dependencies": { "node-ipc": "10.1.1" }
}
EOF
cat > /home/staff/Desktop/Downloads/billing-helper/package-lock.json <<EOF
{
  "name": "billing-helper",
  "version": "1.0.0",
  "lockfileVersion": 3,
  "packages": {
    "": { "name": "billing-helper", "version": "1.0.0", "dependencies": { "node-ipc": "10.1.1" } },
    "node_modules/node-ipc": { "version": "10.1.1", "resolved": "https://registry.npmjs.org/node-ipc/-/node-ipc-10.1.1.tgz" }
  }
}
EOF
chmod -R a+r /home/staff/Desktop/Downloads'

echo "planted: fd-frontdesk-01:/home/staff/Desktop/Downloads/billing-helper"
echo "re-run safe: lockfile is overwritten; each re-run adds one more intake and scribe event"

# --- clinic portal traffic (synthetic) ---------------------------------------
EHR_URL="${EHR_URL:-http://127.0.0.1:8095}"
if curl -fsS --max-time 10 -o /dev/null "$EHR_URL/healthz"; then
  curl -fsS --max-time 10 -o /dev/null "$EHR_URL/intake" \
    --data-urlencode "name=Pat Example" --data-urlencode "dob=1980-01-01" \
    --data-urlencode "phone=555-0123" --data-urlencode "reason=Synthetic seed visit"
  curl -fsS --max-time 10 -o /dev/null "$EHR_URL/scribe/run" --data-urlencode "vendor=scribe-a"
  echo "planted: one intake submission and one scribe run in clinic-ehr"
else
  echo "warning: clinic-ehr is not reachable at $EHR_URL; skipped the portal traffic" >&2
fi
