# Practice Trust Lab

[![CI](https://github.com/itsnmills/practice-trust-lab/actions/workflows/ci.yml/badge.svg)](https://github.com/itsnmills/practice-trust-lab/actions/workflows/ci.yml)

A fake small clinic that runs in Docker, with weaknesses I planted on purpose, and a read-only collector that finds them and writes an evidence report. Every person, file and record is synthetic.

Real clinics are off limits for practice, and healthcare security problems are easy to describe and hard to show. So I built a fake one and tested whether I could find what I put in it.

![Evidence packet](docs/packet-preview.png)

## What's in the lab

- A Samba Active Directory domain (`millslab.internal`) with OUs, AGDLP groups and a lockout policy
- Three domain-joined machines: a clinical workstation, a front desk PC and an MSP admin jump box
- Four file shares with AD-group permissions, one of them a central billing share with a folder per site
- A mock EHR with a public intake form and an AI scribe simulation
- A collector that reads all of it without changing anything
- An HTML packet of the findings, and a hash-chained ledger of each run

## What I planted and what the packet found

The packet tags each row "Planted" or "Not planted". Details are in [docs/HOW-IT-WORKS.md](docs/HOW-IT-WORKS.md).

| Planted weakness | Finding | Fix |
|---|---|---|
| Patient-adjacent CSV files on file shares | `SHR-PATIENT-ADJACENT` | Move to a restricted share, or delete |
| The sync loop copies those files to endpoint desktops (hashes match) | `EP-ADJACENT-EXPORT` | Stop the copies, use the share |
| A project pinned to `node-ipc@10.1.1`, the 2022 protestware release | `SUPPLY-KNOWN-BAD-PACKAGE` | Remove the pin, rebuild the lockfile |
| AI scribe sends data to a vendor with an unverified BAA | `EHR-SCRIBE-NO-BAA` | Get a signed BAA first |
| Public intake form with no stated retention | `EHR-PUBLIC-INTAKE` | Confirm TLS and retention |
| A disabled service account left in the directory | `IDN-DISABLED-ACCOUNT` | Delete it |
| Three sites drop daily exports on one billing share, and one front desk group can read all of them | `SITE-CROSS-SITE-READ` | One group per site folder |
| Daily exports kept for 95 and 120 days | `SITE-EXPORT-RETENTION` | Set a retention rule and delete old exports |

One row is not planted: the admin-equivalent `SG-IT` group. It exists because someone has to administer the lab. The extended checks add more findings that are not planted, such as the domain functional level.

## Run it

You need Linux with Docker Compose v2, Python 3.10+ and `openssl`. I tested on Ubuntu 24.04.

```bash
git clone https://github.com/itsnmills/practice-trust-lab.git && cd practice-trust-lab
make demo                  # start the lab, plant the scenario, collect, render
xdg-open evidence/latest.html
```

Tear down with `./scripts/teardown.sh --yes` (add `--purge-data` to remove generated files). Ports bind to `127.0.0.1`.

`./scripts/verify-boundaries.sh` checks the access rules against the running lab: clinical users can read `ClinicalShare`, IT is denied it, IT can read but not write `FrontOfficeShare`, and a user with a temporary password cannot sign in. It also proves the planted cross-site weakness with a real login.

### Find it, fix it, prove it

```bash
make demo-fix              # needs the lab from make demo
```

This collects evidence, logs in as a front desk user and downloads another site's export, fixes the share, tries the same download again, and collects a second time. From a real run, shortened:

```text
  ok    planted weakness works: front desk user can download another site's export
==> 3/5 Fix the billing share
Retention: deleted 3 export(s) dated before 2026-11-22
==> 4/5 Try the same login again
  ok    front desk user can download their own site's export
  ok    front desk user denied another site's export (NT_STATUS_ACCESS_DENIED)
Site findings: 3 before, 0 after
```

## Sample run

This is the tail of a real `make demo` on a fresh clone (about 2 minutes on my machine, longer the first time while images build):

```text
==> 2/4 Plant the scenario
planted: fd-frontdesk-01:/home/staff/Desktop/Downloads/billing-helper
planted: one intake submission and one scribe run in clinic-ehr

==> 3/4 Wait for the first endpoint sync
desktop copies present

==> 4/4 Collect evidence and render the packet
findings: high=8, info=1, low=12, medium=5

Packet: file:///.../practice-trust-lab/evidence/latest.html
```

That is 26 findings. The packet groups the core ones into 9 rows (8 planted, 1 not). The other 13 are the extended checks and are hidden.

To see drift, fix one planted issue and run again. I bumped `node-ipc` from the bad `10.1.1` to the patched `10.1.3` in the front desk lockfile, then ran `./scripts/run-evidence.sh`. The packet's "Change since the last run" section said:

```text
1 change against the 11 Dec 2026, 18:27 UTC run.
Resolved   [high] Known-compromised package node-ipc@10.1.1 (npm) in frontdesk-01/home/Desktop/Downloads/billing-helper
```

`python3 evidence/collect_practice_evidence.py --verify-ledger` then reported `ok: 2 chained entries checked`.

## How it works

1. `bootstrap.sh` starts the domain controller, populates users and groups, creates the shares, then starts the EHR and the three endpoints.
2. Each endpoint joins the domain and copies share files to its desktop every 5 minutes. That is how the desktop copies appear.
3. `seed-scenario.sh` plants the lockfile and sends one intake and one scribe request.
4. The collector runs a fixed list of read-only `docker exec`, `docker logs` and HTTP calls, plus a lockfile scan, and writes a snapshot JSON.
5. The renderer turns the snapshot into the packet. The ledger adds one line with the snapshot's hash and the previous line's hash.

More in [docs/HOW-IT-WORKS.md](docs/HOW-IT-WORKS.md) and [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md).

## What it does not do

- It has one domain controller, no MFA, no EDR, no patching and no backups, so it says nothing about those.
- "Patient-adjacent" is a filename match on `patient|intake|insurance|schedule`, not content analysis.
- Severities are fixed per rule. They are not risk scores. The packet has no due dates.
- The HIPAA line on each finding is a rough pointer to a related rule. It is not a compliance check.
- The supply-chain check compares `package-lock.json` pins with a short list in the code. It is not a vulnerability scanner.
- The ledger shows edits. Someone who can rewrite the whole file can rebuild it.
- The collector needs the Docker socket, which is root-equivalent on the host. Run it only on a machine you own.
- The front desk PC copies nothing. Its sync user has a temporary password, so the login fails.

Details are in [docs/THREAT-MODEL.md](docs/THREAT-MODEL.md).

## Develop

```bash
make setup       # venv and editable install
make test        # unit and end-to-end tests, no Docker needed
make lint        # ruff
make typecheck   # mypy
```

The tests use a fake runner that replays recorded command output, so they run without Docker. See [CONTRIBUTING.md](CONTRIBUTING.md).

## Docs

- [How it works](docs/HOW-IT-WORKS.md): start order, what is planted, what is not
- [What I would tell the practice owner](docs/PLAIN-SUMMARY.md): the top three findings in plain words
- [Architecture](docs/ARCHITECTURE.md): modules, snapshot and ledger formats
- [Threat model](docs/THREAT-MODEL.md): what the collector can and cannot promise
- [Lab security](docs/LAB-SECURITY.md): intentional weaknesses and real hardening

## License

MIT. The optional [Bumblebee](https://github.com/perplexityai/bumblebee) scanner is a separate project under its own license and is not included.
