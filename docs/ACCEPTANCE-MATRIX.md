# Acceptance matrix and evidence ledger

Status: **proposed release criteria, not passed tests**. Last code-only audit: 2026-11-29 at 65287ff. No hardware tests, signed build verification or long-run results have been performed by this audit.

## Evidence levels

- E0: design proposal / unverified assumption
- E1: implementation and file/line code review
- E2: reproducible automated local test (with run URL, test name, SHA, output)
- E3: real Mac mini + UNAS Pro test (firmware, macOS, storage, topology, redacted logs)
- E4: staged long-run and disaster recovery rehearsal
- E5: security review including penetration tests and independent challenge

A ticket closes only with its required evidence, including exact commit and tests. A source file existing is not proof of functional compliance. CI green alone does not prove E3/E4.

## Release-blocking invariants

| ID | Test / fault | Expected proof | Required evidence |
|---|---|---|---|
| SAFE-01 | Rename to Trash/archive fails (different device, permission denied, full filesystem) | Original data retained and actionable error shown, no remove_file fallback | E2 |
| SAFE-02 | Filesystem walk returns error on a child or directory | Incomplete scan flagged; no remote/local deletes planned | E2 |
| SAFE-03 | NAS mount disappears, remounts wrong volume, or path becomes local empty directory | Core refuses all content writes, changes remain pending; recovered mount must pass ID/fencing checks | E3 |
| SAFE-04 | Same length and mtime but changed bytes | Detected via revision/hash, no skipped edit | E2 |
| SAFE-05 | Two Macs update same revision and upload simultaneously | Exactly one conditional revision accepted; other gets conflict, both original contents recoverable | E2/E3 |
| SAFE-06 | Upload ack response lost, client retries same op_id | One logical version and one journal entry, no duplication | E2 |
| SAFE-07 | Kill server at each upload stage, including before/after durable flush and DB commit | All acknowledged versions still present; no phantom committed content; safe cleanup of orphans | E2/E3 |
| SAFE-08 | Client loses remote state, corrupt client DB or expires cursor | Reconstruct/reconcile without inferring deletes; dirty changes retained | E2/E3 |
| SAFE-09 | Server metadata corrupt, DB disk full, failure to fsync | Stop writes and surface error; never silently load empty truth | E2/E3 |
| SAFE-10 | Delete a directory with unsynced/excluded descendants | Tombstone only explicitly authorized objects, no unintended subtree deletion | E2 |
| SAFE-11 | Client download data changes mid-stream / resumes stale version | ETag/revision/hash mismatch rejected, no corrupt materialization | E2 |
| SAFE-12 | Unicode normalization, case-fold collisions, symlinks, hardlinks, sparse and package files | Stable behavior or explicit unsupported-without-data-loss; deny path escape/races | E2/E3 |

## Selective sync / Apple File Provider

| ID | Scenario | Acceptance | Evidence |
|---|---|---|---|
| SEL-01 | Device A excluded / device B pinned | A sees no item; B has full content; server version unchanged | E2/E3 |
| SEL-02 | Online-only 1 TB tree | Finder shows metadata without downloading all content; actual bytes measured | E3 |
| SEL-03 | Open online-only file | On-demand hydration, exact content checksum, visible status | E3 |
| SEL-04 | Offline pin 100 GiB folder | All selected files downloaded within available space; resumable, hash-checked | E3 |
| SEL-05 | Exclude dirty file with network offline | Dirty file remains safe; policy indicates pending, remote unchanged | E2/E3 |
| SEL-06 | Change policy while upload/download active; kill app at each transition step | Deterministic completion/recovery with no data loss | E2/E3 |
| SEL-07 | Excluded -> online-only | Lazy metadata-only enumeration and placeholder hydration; no full download | E3 |
| SEL-08 | Nested policy override; inherited future child files; move between trees | Correct resolved policy and parent/child identity | E2/E3 |
| SEL-09 | sleep/wake, extension restart, low disk, Finder eviction | Local unsynced edits preserved, no stuck placeholder, clear user error | E3 |
| SEL-10 | Rapid change notifications, stale anchor, pagination, duplicate events | Correct eventual revision set, bounded enumeration | E2/E3 |

## Pairing, 2FA, authorization, transport

| ID | Scenario | Acceptance | Evidence |
|---|---|---|---|
| AUTH-01 | Six-digit pairing code expiry and one-time use | <=5 minutes; expired/replayed code rejected | E2 |
| AUTH-02 | Guess attempts from multiple sources; two candidate devices race | Global/session rate limit, only approved key paired, no enumeration | E2/E5 |
| AUTH-03 | Pair without owner TOTP or explicit device approval | No device token issued | E2/E5 |
| AUTH-04 | TOTP wrong/expired/reused, recovery code reused, clock skew | Fail closed; bounded grace; recovery single-use | E2/E5 |
| AUTH-05 | Lost Mac device revoked | Refresh sessions blocked, API/MCP requests denied immediately per policy | E2/E3 |
| AUTH-06 | Cross-account, direct object ID guessing, symlink path traversal, expired share | No unauthorized file or metadata disclosure | E2/E5 |
| NET-01 | Direct QUIC at home and external | Secure identity and correct revisions | E3 |
| NET-02 | QUIC blocked, UDP blocked, CGNAT, captive/proxy networks | Automatic independent HTTPS/TCP 443 gateway route, no WireGuard or SMB | E3 |
| NET-03 | Switch WiFi -> hotspot -> WiFi mid-upload | Idempotent resume, no duplicate/delete, eventual convergence | E3 |
| NET-04 | Relay unavailable, public gateway restart, server network outage | Clear offline state, pending edits preserved and recovery after return | E3 |
| NET-05 | Client receives spoofed server or TLS identity, replay or token copied to unrelated audience | Connection/session rejected and auditable | E2/E5 |

## Secure Transfer / Search / CLI / MCP

| ID | Scenario | Acceptance | Evidence |
|---|---|---|---|
| TRANS-01 | Share file then change original | Link returns original revision, never silently switches | E2/E3 |
| TRANS-02 | Revoke/expire/password/recipient OTP | Access denied as configured, including cached sessions after revocation | E2/E5 |
| TRANS-03 | 100 GiB+ browser download interrupted and resumed with Range/If-Range | Exact checksum, no 2x transfer charge/count | E3 |
| TRANS-04 | Concurrent large downloads, bandwidth throttling, home upload saturation | Sync priority preserved and bounded resource use | E3 |
| TRANS-05 | Download counts for partial, repeated range and completed transfer | Metrics reflect completed transfers, not unlocks | E2 |
| SEARCH-01 | File excluded on one Mac, present on NAS | Authorized CLI/MCP search still finds exact server revision | E2/E3 |
| SEARCH-02 | Search immediately after commit, indexer failure and restart | Correct indexed_sequence and stale/incomplete indication; eventual replay | E2/E3 |
| SEARCH-03 | Malformed PDF/DOCX, decompression bomb, active script | Extractor bounded and isolated; no core instability or execution | E2/E5 |
| SEARCH-04 | User A queries file belonging to user B | No names, snippets, previews or counts leak | E2/E5 |
| CLI-01 | Non-interactive CLI JSON, pagination, exit status, auth expiration | Stable schema and proper nonzero errors, no credential leakage | E2 |
| MCP-01 | Valid OAuth PKCE, metadata, audience, scopes and revocation | Verified token and read-only permission enforced per tool | E2/E5 |
| MCP-02 | 2026-07-28 stateless protocol, negotiated legacy client version | Standards validator and real connected ChatGPT/Claude tests pass or incompatibility documented | E2/E3 |
| MCP-03 | Embedded prompt injection, huge tool result, phishing links in file contents | Treated as untrusted data; bounded excerpts, no unauthorized tool action | E2/E5 |
| MCP-04 | Remote AI provider offline/unavailable | Core sync and CLI remain healthy; no index corruption | E3 |

## Recovery, performance and deployment

| ID | Scenario | Acceptance | Evidence |
|---|---|---|---|
| OPS-01 | Back up metadata+objects at coherent checkpoint, restore on clean Mac+NAS | All checked revisions, ACLs, devices, policies and links recover or rotate safely | E3/E4 |
| OPS-02 | Restore old schema on newer code / attempted downgrade | Guarded; no silent database corruption; defined rollback strategy | E2/E3 |
| OPS-03 | Server GUI exits / user logs out / reboot | Managed service remains running and discovers genuine mount on startup | E3 |
| OPS-04 | 30-day staging soak on at least 3 Macs and UNAS, controlled intermittent failures | No acknowledged-version loss or unresolved P0/P1; telemetry attached | E4 |
| OPS-05 | Minimum 100k randomized ops with reproducible seed, mutation and crash injection | No invariant violation; failing seed persisted as regression | E2 |
| OPS-06 | 1m metadata entries / 100+ GiB transfers / 3 concurrent clients | Benchmarks recorded: CPU, RAM, index latency, file hydration latency, throughput, reconnect time | E2/E3 |
| OPS-07 | Apple signed/notarized app, File Provider entitlement, clean-machine installer and safe updater | Installs/upgrades with no Gatekeeper bypass, no data reset | E3 |
| OPS-08 | Build pipeline, dependency audit, security scans, release provenance | Required checks on every merge, no production release without evidence | E2 |
| OPS-09 | Simulated second-server takeover | No two concurrent writers; fencing verified before enabling active-passive (v1 optional) | E3/E4 |
| OPS-10 | Offsite backups, NAS snapshots and ransomware/accidental delete | Recovery within declared RPO/RTO, demonstrated not just documented | E3/E4 |

## Deployment gates (strict)

- **Gate 0: no sole-copy data.** All SAFE-01..03 fail-case tests have reproduced old bugs and pass in patched code; root mount protected.
- **Gate 1: versioned core.** SAFE-04..11 + transaction and migration tests pass with instrumentation; old path overwrite disabled.
- **Gate 2: selective sync.** SEL-01..10 pass including real Apple File Provider behaviours.
- **Gate 3: network and security.** AUTH-01..06 and NET-01..05 pass; externally operated relay/gateway is available without WireGuard/SMB.
- **Gate 4: transfer and tools.** TRANS/SEARCH/CLI/MCP cases pass, including real client interoperability and ACL review.
- **Gate 5: GA.** OPS-01..08 pass, long-run OPS-04 completed, no unreviewed P0/P1, backup restore proven; product-owner signs off.

## Evidence capture format per ticket

Required closeout comment:

~~~text
Commit/PR:
Test environment: OS version, device class, UNAS firmware, NFS mode (redacted)
Tests (name + command / CI run):
Failing-before / passing-after proof:
Fault-injection seed(s):
Integrity proof (counts + SHA-256 comparisons):
Result: PASS / FAIL / BLOCKED
Known remaining risk:
Rollback plan and validation:
~~~

Never post access tokens, passwords, server IDs, IP addresses, private file paths or production content to public GitHub issues.

## Notes on goals vs guarantees

"Zero lost acknowledged versions" is a scoped safety invariant tested under declared faults, not a claim that any hardware is infallible. 99.9% availability is a *measured target*, constrained by home electricity/ISP and single-NAS infrastructure. RPO/RTO are design choices to decide and measure, not fabricated numbers. If a test requires destructive fault injection, perform it only on isolated staging data and a restorable storage setup.
