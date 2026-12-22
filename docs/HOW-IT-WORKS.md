# How it works

The lab is a fake clinic with weaknesses I planted. A read-only collector finds them and writes a packet. This page says what runs, in what order, and which findings are planted.

## The flow

```mermaid
flowchart LR
  DC["samba-dc<br/>AD domain + 4 shares"] -->|"sync loop, every 300 s"| EP["3 endpoints<br/>ws-clinical-01, fd-frontdesk-01, msp-jump-01"]
  EHR["clinic-ehr<br/>mock EHR + audit log"]
  DC --> COL
  EP --> COL
  EHR --> COL
  COL["collector<br/>docker exec, logs, HTTP, lockfiles"] --> SNAP["snapshot JSON + Markdown"]
  SNAP --> PKT["packet HTML"]
  SNAP --> LED["ledger.jsonl<br/>hash chain"]
```

## Start order

`scripts/bootstrap.sh` runs these steps. Each step waits for the one before it.

1. Create the `mills-lab` network and the share volume.
2. Write `samba-dc/.env` with random passwords (mode 0600, not in git).
3. Start `samba-dc` and wait until it is healthy.
4. Run `populate-domain.sh`: OUs, groups, users, lockout policy.
5. Run `provision-shares.sh`: the four shares, the synthetic CSV files, and the per-site daily exports.
6. Start `clinic-ehr`.
7. Start the three endpoints. Each one joins the domain, then starts its sync loop.

Then `scripts/seed-scenario.sh` plants the supply-chain lockfile and sends one intake and one scribe request to the EHR. `make demo` runs all of this plus one evidence pass.

## What is planted

I built these on purpose. The packet tags them "Planted".

| Planted weakness | Where it lives | Finding that catches it | How to fix it |
|---|---|---|---|
| Three patient-adjacent CSV files on shares (schedule and insurance in `ClinicalShare`, intake in `FrontOfficeShare`) | `samba-dc/provision-shares.sh` | `SHR-PATIENT-ADJACENT` | Move to a restricted share or delete |
| Share files copied to endpoint desktops | `endpoint/entrypoint.sh`, an `smbclient mget` loop | `EP-ADJACENT-EXPORT` | Stop the copy loop, delete the copies |
| A project pinned to `node-ipc@10.1.1` | `scripts/seed-scenario.sh` writes a `package-lock.json` on `fd-frontdesk-01` | `SUPPLY-KNOWN-BAD-PACKAGE` | Remove the pin, rebuild the lockfile |
| AI scribe sends encounter fields to a vendor with an unverified BAA | `clinic-ehr/app.py` `/scribe/run`, called by the seed script | `EHR-SCRIBE-NO-BAA` | Get a signed BAA or stop sending |
| Public intake form with no stated retention | `clinic-ehr/app.py` `/intake`, called by the seed script | `EHR-PUBLIC-INTAKE` | Confirm TLS, retention, access |
| A disabled service account left in the directory | `samba-dc/populate-domain.sh` (`svc-backup`) | `IDN-DISABLED-ACCOUNT` | Delete the account |
| Three sites (`site-main`, `site-northside`, `site-school`) export daily to one `BillingExports` share, and `SG-FrontOffice` can read every site folder | `samba-dc/provision-shares.sh` | `SITE-CROSS-SITE-READ` | One group per site folder |
| Daily exports 95 and 120 days old, past the 30-day retention window | `samba-dc/provision-shares.sh` (dates relative to build day) | `SITE-EXPORT-RETENTION` | Set a retention rule, delete old exports, record the deletion |

## Find it, fix it, prove it

With the lab up, `make demo-fix` runs the whole loop on the billing share:

1. Collect evidence. The packet shows three site findings.
2. Log in as `dpark` and download another site's export. It works.
3. Run `samba-dc/fix-billing-exports.sh`: one group per site folder, exports past 30 days deleted, and each deletion written to `billing-export-deletions.csv` on `ITShare`.
4. Try the same download. It is denied, and `dpark` can still open their own site's export.
5. Collect again. The packet shows no site findings and lists the three as resolved.

The fix is safe to run twice. To put the weakness back, run `docker exec -i samba-dc bash -s < samba-dc/provision-shares.sh`.

The collector stays read-only. The fix is a separate script that the collector never calls.

## What is not planted

These show up too. I did not aim at them.

- `SG-IT` is an admin-equivalent group because `nmills` has to administer something. The collector flags it.
- Password minimum length 10 is the value I set in `populate-domain.sh`. Maximum age 42 days is the Samba default. Both appear in the extended appendix.
- Domain functional level 2008 R2 is the highest Samba AD supports.
- SMB signing is not set in `smb.conf` (`server signing = default`). The collector flags that it is not explicitly required.
- Enabled accounts that never logged on: the seeded users. Hidden by default as lab noise.

## Things that are true by construction

- **Desktop copies match the share files by hash.** The sync loop copies them, so they must match. The packet shows `= share copy` next to each hash. That is the lab working, not a clever detection.
- **The front desk endpoint copies nothing.** Its user `lnguyen` has a temporary password, so the sync login fails with `NT_STATUS_LOGON_FAILURE`. `verify-boundaries.sh` tests that a temporary-password user cannot log in, so I left it.
- **Kerberos fallback is not a failed login.** Each machine and Administrator tries Kerberos first and falls back to NTLM. The domain controller logs `NT_STATUS_PROTOCOL_UNREACHABLE` for the first try. The collector does not count these toward the "password failures" finding.
- **Cross-site read comes from the ACLs, not from a login.** The collector lists who each site folder lets read, then flags any group that reaches two or more. It also follows nested groups to name a person who reaches two sites through different groups (`SITE-CROSS-SITE-PERSON`), and reads each file's ACL to catch one that is open to someone its folder keeps out (`SITE-FILE-EXTRA-READER`). A site folder with no files is still checked, and a file that sits in no site folder is reported as `SITE-FILE-OUTSIDE`. Administrators and groups named in `central_readers` are left out. `verify-boundaries.sh` is the login side: `dpark`, who works at `site-main`, downloads a `site-school` export.
- **Export age comes from the file name** (`encounters-2026-09-17.csv`), not from file times, so a copy or restore does not reset it. A file with no date in its name is reported as `SITE-EXPORT-UNDATED`.
- **"Patient-adjacent" is a filename match** on `patient|intake|insurance|schedule`. It is not content analysis.

## Extended checks

The collector also checks the password policy, share ACLs, privileged accounts and domain settings (SMB signing, LDAP, NTLM, krbtgt age). They produce more findings than a small lab needs. The packet hides them. Render with `--extended` to add an appendix:

```bash
python3 evidence/render_practice_snapshot.py --latest --extended
```

## When a check cannot run

A section that could not read its source says so. The packet gets a row that starts with the section name and "section failed", `section_errors` in the snapshot names what was not read, and `--strict` exits 3. So an empty section means the collector looked and found nothing. `tests/test_gaps.py` holds every section to that.

## The ledger

Each run appends one line to `evidence/ledger.jsonl`. The line holds the SHA-256 of the snapshot file and the hash of the previous line. If someone edits a snapshot or an old line, `--verify-ledger` fails. The ledger is tamper-evident, not tamper-proof: someone who can rewrite the whole file can rebuild the chain.

## Where things are

| Path | What |
|---|---|
| `samba-dc/`, `clinic-ehr/`, `endpoint/`, `workstation-01/`, `frontdesk-01/`, `msp-jump-01/` | The lab containers |
| `scripts/` | bootstrap, seed, run, fix demo, verify-boundaries, teardown |
| `evidence/practice_evidence/` | The collector, one module per section in `sections/` |
| `evidence/practice_render/` | Rules table, packet HTML and CSS |
| `tests/` | Unit tests. They need no Docker. A fake runner replays recorded command output. |
