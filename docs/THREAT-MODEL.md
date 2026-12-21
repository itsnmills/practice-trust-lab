# Threat model and limitations

This lab is a portfolio and practice environment. It is deliberately weak in
specific, documented ways so the evidence pipeline has real things to detect. This
page separates those planted weaknesses from the real limits of the tooling, so a
reader can tell which is which. The lab side (which weaknesses are intentional,
what hardening the containers and scripts apply, and what risk remains) is
covered in [LAB-SECURITY.md](LAB-SECURITY.md).

## Planted weaknesses (the point of the lab)

The full table, with fixes, is in [HOW-IT-WORKS.md](HOW-IT-WORKS.md). In short: patient-adjacent files on shares, copies of them on endpoint desktops, a project pinned to `node-ipc@10.1.1`, an AI scribe with an unverified BAA, a public intake form, a disabled service account left in place, and a multi-site billing share where one group reads every site's daily exports and old exports are never deleted. The packet tags each of these "Planted".

## What the collector is trusted to do

| Property | How it is enforced | Limit |
|---|---|---|
| No PHI in output | Reads metadata only; never opens share file contents except to hash them | Hash prefixes and filenames are still derived from the data. Filenames could themselves be sensitive in a real clinic. |
| Read-only | Only `docker exec` of read commands, `docker logs`, HTTP GET, local file reads | Enforced by code review and tests, not by a sandbox. A bug could add a write. |
| Lab-scoped output | `containers.parse` allowlists lab container names | Applies to the container inventory only. Other sections are scoped by their own paths. |
| Evidence integrity | Hash-chained ledger plus snapshot byte hashes | See below. |

## Known limitations

1. **Docker access is root-equivalent.** The collector shells out to `docker`. Whoever can
   run it can effectively act as root on the host. Fine for a local lab; unacceptable
   for a production collector, which would use a scoped read-only agent instead.
2. **The ledger is tamper-evident, not tamper-proof.** It catches an edited snapshot and an edited, deleted or reordered entry. It does not stop someone who can rewrite the whole file from rebuilding a consistent chain. Keeping a copy of the head hash somewhere else would close that gap. The lab does not do that. There are no signatures and no trusted timestamps.
3. **Detection of "patient-adjacent" data is a filename regex** (`patient|intake|insurance|schedule`).
   It will miss data under other names and flag benign files that happen to match. It is a
   triage heuristic, not data classification. Real work would use content-aware DLP
   run inside the data owner's boundary.
4. **Severities are fixed per rule**, not risk-scored. There is no likelihood, asset value, or
   compensating-control input. "High" means "this matters in a clinic", not a calculated risk. The packet has no due dates for the same reason.
5. **Auth analysis depends on Samba's log format.** The regex targets `auth_audit` lines
   from this Samba version. A format change would silently produce zero counts. The
   `window_hours` window is also bounded by Docker log retention.
6. **Single domain controller, no MFA, no real network segmentation.** The lab cannot
   demonstrate conditional access, EDR telemetry, patch state, backup restore tests, or
   physical safeguards. The packet does not claim to cover them.
7. **Credentials are generated per clone and kept in `samba-dc/.env`** (mode 0600, gitignored).
   Containers receive the file as a read-only compose secret mounted at
   `/run/secrets/lab_env`, not as environment variables, so lab passwords no longer
   appear in `docker inspect` or `docker ps` output (verified by
   `scripts/verify-boundaries.sh`). Anyone who can read the host file, the secret
   mount, or drive Docker can still use the lab's accounts, and every endpoint
   container can read the domain admin password from the shared secret. Acceptable
   for a synthetic lab only; see [LAB-SECURITY.md](LAB-SECURITY.md).
8. **Short hash prefixes.** File hashes are truncated to 16 hex characters (64 bits). That is
   enough to show two copies are identical in a demo and not enough for forensic use.
9. **The HIPAA line on each finding is a rough pointer.** It names a provision the finding relates to. It
   does not say the provision is violated, and it is not a gap assessment. Check the citations against the
   current text of 45 CFR Part 164 before relying on them.
10. **The supply-chain check is a short list.** It matches `package-lock.json` pins against a few known-bad
    versions in `sections/supply_chain.py`. It is not a vulnerability scanner. It does not read `yarn.lock`,
    `pnpm-lock.yaml` or `node_modules`. Bumblebee, if installed, brings real catalogs.
11. **One of the three endpoints copies nothing.** `fd-frontdesk-01` syncs as a user with a temporary password,
    so its login fails. The packet shows desktop copies on the other two.

## Out of scope

Real patient data, real clinics, remediation actions, testing of anything outside
`mills-lab`, and any compliance certification or legal determination.
