#!/usr/bin/env bash
# One command from a fresh clone to a packet: start the lab, plant the scenario,
# wait for the endpoints' first file sync, run the collector, render the packet.
#
#   scripts/demo.sh            (or: make demo)
#
# Needs Docker with compose v2, openssl, python3. Tear down with scripts/teardown.sh.
set -euo pipefail

REPO="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$REPO"

info() { printf '\n==> %s\n' "$*"; }

info "1/4 Start the lab (a few minutes the first time)"
./scripts/bootstrap.sh

info "2/4 Plant the scenario"
./scripts/seed-scenario.sh

# The endpoints copy share files to their desktops right after joining the domain.
# Give that first copy up to 90 seconds so the packet shows the desktop copies.
info "3/4 Wait for the first endpoint sync"
for _ in $(seq 1 45); do
  if find workstation-01/home/Desktop/incoming msp-jump-01/home/Desktop/incoming -type f 2>/dev/null | grep -q .; then
    echo "desktop copies present"
    break
  fi
  sleep 2
done

info "4/4 Collect evidence and render the packet"
./scripts/run-evidence.sh
