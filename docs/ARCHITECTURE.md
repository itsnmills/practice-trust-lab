# Architecture

Practice Trust Lab has two halves: a **synthetic clinic** that runs in Docker, and
an **evidence pipeline** that reads it and produces a dated packet. For the planted
weaknesses and the start order, see [HOW-IT-WORKS.md](HOW-IT-WORKS.md).

```
                       ┌───────────────────────── mills-lab (172.31.13.0/24) ─────────────────────────┐
                       │                                                                              │
 synthetic clinic      │  samba-dc  (AD DC, millslab.internal)                                        │
                       │   ├─ OUs / AGDLP groups / lockout policy                                     │
                       │   ├─ shares: ClinicalShare · FrontOfficeShare · ITShare  (AD-group ACLs)     │
                       │   └─ BillingExports: site-main/ site-northside/ site-school/ daily exports   │
                       │                                                                              │
                       │  ws-clinical-01   ─┐                                                         │
                       │  fd-frontdesk-01  ─┼─ domain-joined; sync loop copies share files to a       │
                       │  msp-jump-01      ─┘  local desktop every 300 s, like a real clinic machine  │
                       │                                                                              │
                       │  clinic-ehr  (mock EHR: roster, public intake form, AI-scribe egress sim)    │
                       └──────────────────────────────────────────────────────────────────────────────┘
                                   │ read-only: docker exec / docker logs / bind-mounted dirs / HTTP
                                   ▼
 evidence pipeline     ptl-collect ──► snapshot-*.json + .md ──► ledger.jsonl (hash chain)
                                              │
                                              ▼
                       ptl-render ──► single-file HTML packet (Planted / Not planted rows)
```

## Lab runtime

`scripts/bootstrap.sh` owns the lab lifecycle and is idempotent. It creates the
`mills-lab` network (`172.31.13.0/24`), the `mills-lab-shares` volume, runtime
directories and a 0600 `samba-dc/.env`, then brings each compose project up with
`docker compose up --build --wait`. Order matters: DC healthy, domain populated,
shares provisioned, then EHR and endpoints. `scripts/teardown.sh` is the inverse. It
supports `--dry-run`, `--yes` and `--purge-data`, and removes only lab-named resources.
`scripts/verify-boundaries.sh` checks the documented SMB boundaries and the
credential-exposure check in [LAB-SECURITY.md](LAB-SECURITY.md).

| Project | Container | Notes |
|---|---|---|
| `samba-dc/` | `samba-dc` | AD DC on a pinned `ubuntu:24.04` digest; allow-listed capabilities; healthcheck on `samba-tool domain info`; publishes 88/389/636/464/3268 on `LAB_BIND_IP` (loopback by default) |
| `clinic-ehr/` | `clinic-ehr` | stdlib mock EHR; non-root, read-only rootfs, all capabilities dropped; publishes 8095 on `LAB_BIND_IP` |
| `workstation-01/`, `frontdesk-01/`, `msp-jump-01/` | one each | share the `endpoint/` image; root inside the container for domain join and winbind; healthcheck on the join marker |

Passwords are generated per clone into `samba-dc/.env` (0600, gitignored) and mounted
as the read-only compose secret `lab_env` at `/run/secrets/lab_env`, so they never show
in `docker inspect` or `docker ps`. Healthchecks are liveness checks only.
`verify-boundaries.sh` proves the access rules, not the health status.

## Evidence pipeline

`ptl-collect` (or `python3 evidence/collect_practice_evidence.py`) runs the
`evidence/practice_evidence/` package:

| Module | Responsibility |
|---|---|
| `config.py` | Paths, container names, thresholds (`STALE_DAYS`, `PRIVILEGED_GROUPS`, `ROLE_GROUPS`, `EXPORT_RETENTION_DAYS`), the documented `SHARE_ACCESS_MODEL` and `MULTI_SITE_SHARES` |
| `runner.py` | `Runner` protocol, the real `DockerRunner` with the read-only command allowlist, `FakeRunner` for tests, and the Docker/DC preflight |
| `models.py` | `Finding` (severity, detail, stable `rule_id`, `subject`) and severity order |
| `sections/identity.py` | Users, logon times, privileged groups |
| `sections/policy.py` | Password and lockout settings against `PolicyBaseline` |
| `sections/acls.py` | `ntacl --as-sddl` collection, SDDL parser, least-privilege and `valid users` comparison |
| `sections/privilege.py` | Role-group nesting (cycle-safe), UAC flags, service-account and admin hygiene |
| `sections/hygiene.py` | Functional level, krbtgt age, SMB signing, LDAP strong auth, NTLMv1 and SMB1 settings |
| `sections/shares.py` | `smb.conf` parse, file inventory with SHA-256 prefixes, patient-adjacent filename match |
| `sections/auth.py` | DC audit log into success and failure counts; Kerberos fallback lines are not failures |
| `sections/ehr.py` | Portal health, intake and scribe-transmission counts |
| `sections/endpoints.py` | Local copies per endpoint, hash-matched against the shares |
| `sections/sites.py` | Per-site folders on `MULTI_SITE_SHARES`: groups and people that can read more than one site (nested groups included), files open to someone their folder keeps out, dated exports older than `EXPORT_RETENTION_DAYS`, and files with no date |
| `sections/supply_chain.py` | Built-in `package-lock.json` check against a short cited known-bad list; Bumblebee when installed |
| `sections/containers.py` | Lab container inventory |
| `snapshot.py` | Run every section, catch failures into `section_errors`, merge and rank findings |
| `drift.py` | Diff against the previous snapshot, keyed by `(rule_id, subject)` |
| `ledger.py` | Hash-chained ledger: locking, fsync, torn-tail repair, verification report, `head_summary` |
| `report.py` | Markdown snapshot |
| `schema.py` | Snapshot contract: stdlib validator, version check, migration from old names, `load_snapshot` |
| `redaction.py` | No-PHI and no-credential scan of generated JSON, Markdown and HTML |

Each section is a pure parse function plus a thin `collect()` that does the I/O. The
tests exercise the parse functions, so the suite needs no Docker.

The only path from the collector to the operating system is a `runner.Runner`.
`DockerRunner` checks every argv against a read-only allowlist before it calls
`subprocess.run`, never through a shell. The allowlist covers `docker info/ps/inspect/logs`
on lab containers and the read commands the sections use inside `samba-dc`. Anything
else raises `CommandRefused` without running and comes back as an `__ERROR__` string,
so the section records a gap instead of crashing. `FakeRunner` replays recorded stdout
keyed by exact argv. `tests/e2e/` drives `snapshot.build()` and `cli.main()` end to end
against it, with two recorded lab states to exercise drift.

### CLI contract

`ptl-collect` takes `--artifacts-dir` and `--ledger`, or `EVIDENCE_ARTIFACTS_DIR` and
`EVIDENCE_LEDGER`. Exit codes:

| Code | Meaning |
|---|---|
| `0` | Snapshot written, or ledger verified |
| `1` | Ledger verification failed |
| `2` | Preflight failed, nothing collected |
| `3` | Only with `--strict`: the snapshot was written but a section failed |

A section that raises does not stop the pass. The snapshot is still written and the
failure goes into `section_errors`. A section that ran but could not read everything
counts too: it returns `status: error` with a `detail`, or a finding whose rule id ends
in `-UNAVAILABLE` or `-READ-FAILED`. `snapshot.section_gap()` turns either into a
section error, so the packet shows it and `--strict` catches it.

`ptl-render` (or `python3 evidence/render_practice_snapshot.py`) runs
`evidence/practice_render/`:

| Module | Responsibility |
|---|---|
| `rules.py` | One registry: `rule_id` to title, owner lane, fix, due date, one HIPAA pointer, planted flag, and legacy substring aliases |
| `data.py` | Shape findings into packet rows |
| `sections.py` | One small HTML function per packet section |
| `text.py` | Escaping, path redaction, date and number formatting |
| `render.py` | Document assembly and the injectable clock used by the golden tests |
| `assets/packet.css` | Print stylesheet, embedded into the single-file output |

The extended detections (policy, ACLs, privilege, hygiene) always run. Their rows
appear only with `ptl-render --extended`, in an appendix with `X-nn` refs.

## Snapshot schema

The current format is `practice-trust-lab.snapshot/1`. Version policy is MAJOR.MINOR:
a newer MINOR validates with a warning, an unknown MAJOR is refused, and the old
`velari.practice-snapshot/0.2` and `0.3` names still load and migrate. Top-level keys
are `containers`, `identity`, `policy`, `shares`, `acls`, `auth`, `ehr`, `endpoints`,
`privilege`, `hygiene`, `sites`, `supply_chain`, then the derived `findings`, `finding_counts`
and `drift`. Every finding is `{severity, detail, section}` plus optional `rule_id`,
`subject` and section-specific fields.

See [`examples/sample-snapshot.json`](../examples/sample-snapshot.json) and the
machine-readable contract in
[`evidence/practice_evidence/data/practice-snapshot.schema.json`](../evidence/practice_evidence/data/practice-snapshot.schema.json).
`ptl-collect --validate FILE` checks a snapshot against it.

## Password policy baseline

`PolicyBaseline` is a conventional Windows and insurer-style baseline: minimum length
12, complexity on, expiry between 90 and 365 days, history 24, lockout after at most
10 failures. It is not a
NIST baseline. NIST SP 800-63B-4 says verifiers shall not impose composition rules or
periodic changes, and requires 15 characters for single-factor passwords. So
`POL-COMPLEXITY` and `POL-MAX-AGE` can flag settings NIST would accept. Keep the
defaults if your insurer or auditor expects them. Override the dataclass if you follow
NIST.

## Ledger format

One JSON object per line in `evidence/ledger.jsonl`:

```json
{"v": 1, "ts": "...", "json": "artifacts/2026-11-12/snapshot-....json", "md": "...",
 "findings": {"high": 8}, "snapshot_sha256": "<sha256 of the JSON bytes>",
 "prev": "<entry_hash of the previous line, or 64 zeros>", "entry_hash": "<sha256 of this entry>"}
```

`--verify-ledger` recomputes every `entry_hash`, checks each `prev` link, and re-hashes
each snapshot file. A partial final line from a crash is a warning, and the next append
repairs it. Appends hold an exclusive `flock` and are fsynced. The ledger is
tamper-evident, not tamper-proof: someone who can rewrite the whole file can rebuild
the chain.

## Design constraints

- **Metadata only.** Counts, hashes, group membership and settings. Never file
  contents, credentials or message bodies.
- **Read-only.** The collector never changes the lab. It states the ask and the proof
  that would close it.
- **Lab-scoped output.** Only the lab's own containers appear in a snapshot.
