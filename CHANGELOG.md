# Changelog

Changes to Practice Trust Lab, newest first. The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/).

## [Unreleased]

### Added

- **Multi-site scenario.** A `BillingExports` share with one folder per site (`site-main`, `site-northside`, `site-school`), each holding daily encounter exports. Planted: one front desk group can read every site folder, and some exports are 95 and 120 days old. A new `sites` section reports `SITE-CROSS-SITE-READ`, `SITE-EXPORT-RETENTION` and `SITE-EXPORT-UNDATED`, using only commands already on the allowlist.

- **Site checks go down to people and files.** `SITE-CROSS-SITE-PERSON` names someone who reaches two sites through different or nested groups. `SITE-FILE-EXTRA-READER` catches a file open to someone its folder keeps out. `SITE-FILE-OUTSIDE` flags a file on the share that sits in no site folder. A site folder with no files still has its permissions checked, and a share with no site folders is a gap, not a clean result. Membership or file permissions that could not be read are reported as gaps. The packet has a new table of who can open each site folder.
- **`make demo-fix`**: collect, prove the cross-site read with a real login, fix it, prove it is denied, collect again. The fix is `samba-dc/fix-billing-exports.sh`.
- `verify-boundaries.sh` downloads exports as a front desk user (`dpark`, who now has a known lab password). Use `--sites-fixed` after the fix.

### Fixed

- **A check that could not run no longer looks like a clean result.** Every section now reports what it could not read as a section error. Before this, a failed command could leave the share section with no findings, record error text as a member of `SG-IT`, or list an unread account as one that never logged on.
- **The supply-chain scan reports folders it could not open**, and the packet shows an incomplete scan even when it also lists a bad package.
- **`docs/ARCHITECTURE.md` was committed empty.** It is rewritten to match the current code.

### Changed

- **The packet is a lab report.** It is now "Practice Trust Lab: evidence run". Each row shows what was found, where, why it matters, how to fix it, one rough HIPAA pointer, and a Planted / Not planted tag. The summary tiles count table rows. The drift section is its own section.
- **Extra detections are off by default.** Password policy, share ACLs, privileged accounts and domain hygiene still run. Their rows, plus the "never logged on" and non-password auth rows, appear only with `--extended`, in an appendix with `X-nn` refs.
- **Snapshot format renamed** to `practice-trust-lab.snapshot/1`. The loader still reads `velari.practice-snapshot/0.2` and `0.3`. Console scripts are now `ptl-collect` and `ptl-render`.
- **Supply-chain check is built in.** It reads `package-lock.json` files against a short known-bad list. Bumblebee is optional. A lockfile it cannot read is reported as not checked (status `error`, a `section_errors` entry, so `--strict` fails), never as a clean scan.
- **node-ipc 10.1.1 is described correctly:** the 2022 protestware release (CVE-2022-23812), not the May 2026 credential-stealer incident, which affected other versions.
- **Docs cut down** to ARCHITECTURE, HOW-IT-WORKS, THREAT-MODEL and LAB-SECURITY. README and CONTRIBUTING rewritten.

### Added

- `make demo` / `scripts/demo.sh`: start the lab, plant the scenario, collect, render.
- `docs/HOW-IT-WORKS.md`: start order, what is planted, what is not.
- `seed-scenario.sh` now sends one intake and one scribe request, so the EHR findings appear in a fresh run.

### Removed

- Ledger checkpoints, signing and the standalone verifier. The hash-chained ledger and `--verify-ledger` stay.
- Due dates, owner lanes, the decision brief, the HIPAA crosswalk table, and the signature line.

### Fixed

- Kerberos fallback lines (`NT_STATUS_PROTOCOL_UNREACHABLE`) no longer count as password failures.
- `teardown.sh --purge-data` removes the root-owned files the endpoints write.
- An end-to-end test no longer depends on today's date.

## [0.2.0]

- Detections for password policy, share ACLs, privileged accounts and domain hygiene.
- Stable `rule_id` on every finding. One rules table drives the packet. Drift keys on `(rule_id, subject)`.
- Read-only command allowlist with a `FakeRunner`, so the test suite needs no Docker.
- Snapshot JSON Schema with a validate-before-write step, and a no-PHI scanner.
- Hash-chained evidence ledger with `--verify-ledger`.
- Lab hardening: `teardown.sh`, `verify-boundaries.sh`, healthchecks, secrets kept out of `docker inspect`.
- `IT` is read-only on `FrontOfficeShare`: removed `force group`, which had silently overridden the read-only ACL.
- Real NT ACLs on the share directories. The old `chgrp` failed silently.
- CI matrix on Python 3.10 to 3.13, ruff, mypy, ShellCheck, Hadolint, compose validation.

## [0.1.0] - 2026-09-13

- First version: Samba AD domain with AGDLP groups and lockout policy, three domain-joined endpoints, a mock EHR with a public intake form and an AI scribe simulation, a read-only collector, and bootstrap, seed and evidence scripts.
