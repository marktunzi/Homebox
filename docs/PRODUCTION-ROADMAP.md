# HomeBox production roadmap

Status: **VALIDATED DESIGN, NOT PRODUCTION-READY**  
Reviewed: 2026-11-29  
Audited code baseline: [main @ 65287ff](https://github.com/marktunzi/Homebox/commit/65287ff3da5e2f39cd06a8e172afc48d352b3a38)  
Scope: macOS clients + always-on Mac mini HomeBox service + UniFi UNAS Pro as authoritative content storage.

> Safety notice: Do not point the current build at the only copy of valuable files. The existing sync implementation has known destructive-fallback and lost-update risks. This document is a source/design audit, **not** proof of compiled code, real-NAS behaviour, security hardening or 24/7 operation. No 100% reliability claim is possible without the acceptance evidence below.

## Product contract

HomeBox is a self-hosted Dropbox-like service. No Dropbox dependency, no SMB or WireGuard in the client path, no mandatory manual VPN, no public exposure of the UNAS.

Four first-class pillars:

1. **Sync:** reliable two-way changes, moves, tombstones, conflicts, immutable historical versions, resumable uploads/downloads, offline edits, crash recovery.
2. **Selective Sync:** device-specific, recursive policies for offline-pinned, online-only (File Provider placeholders), excluded/hidden. An exclude/evict action must never mean server delete. Dirty data is non-evictable.
3. **Secure Transfer:** share an exact immutable file/folder snapshot from the NAS with a stable browser URL, password/optional OTP, expiry, revocation, range-resume, audit and rate limits. No recipient account required.
4. **Search & Access:** shared version-aware read API, CLI and remotely accessible, read-only MCP endpoint for ChatGPT/Claude. Search all authorized server files, including ones excluded from a Mac; return file IDs, paths, revision references and index-freshness information.

Device onboarding: one-time **six-digit pairing code**, server-side owner approval and **TOTP-based step-up**; per-device asymmetric identity, revocation, refresh/session security. A code is only an ephemeral locator/challenge, never a permanent credential.

Non-goals for v1: Windows/iOS clients, simultaneous active-active writers on two servers, LAN SMB clients, external Dropbox compatibility, arbitrary live edits directly in UniFi Drive, write/delete AI tools, and a full offline semantic/LLM search stack.

## Verified baseline (code at audited SHA)

| Finding | Current implementation | Consequence / action |
|---|---|---|
| F01 | src/sync.rs:852-866 and src/server.rs:1199 fall back from failed Trash/archive move to permanent removal | **P0:** fail closed; preserve source and report |
| F02 | src/server.rs:1423-1436 moves completed upload onto path with no expected-revision compare-and-swap | **P0:** concurrent writers can lose updates |
| F03 | src/remote.rs:107-129 and src/server.rs:1109-1137 drop walk errors; src/sync.rs:530+ only guards fully empty trees | **P0:** partial scans can appear as deletions |
| F04 | src/sync.rs:179 compares size + seconds-rounded mtime; src/proto.rs Meta lacks server revision and stable ID | **P0:** missed edits and ambiguous renames |
| F05 | src/sync.rs:352-435 removes base entries at exclude time and later trashes a folder | **P0:** no durable, safe policy transition |
| F06 | src/server.rs:297-310 and src/sync.rs:260-272 silently default missing/corrupt JSON and lack a verified fsync/commit barrier | **P0:** metadata recovery uncertain |
| F07 | src/server.rs:421-429 creates configured root if missing without validating mounted UNAS volume identity | **P0:** mount loss can redirect writes |
| F08 | src/config.rs:16 tracks only top-level excluded folders; src/ui.rs:988+ exposes checkbox selector | **P1:** no online-only or nested policy |
| F09 | Cargo.toml and build-mac-apps.sh use egui app bundles with ad-hoc signing | **P1:** no native File Provider extension, production signing or notarization |
| F10 | src/net.rs:89-98 selects iroh P2P exclusively when a node ID is present | **P1:** independent TCP/443 fallback not available in normal mode |
| F11 | src/tunnel.rs uses Tailscale Funnel / Cloudflare Quick Tunnel | **P1:** not the required no-WireGuard, fixed-URL production gateway |
| F12 | src/server.rs:1485-1518 stores share path instead of immutable file revision; count increments on unlock | **P1:** link contents can change; download statistics are misleading |
| F13 | src/bin/homebox-server.rs is admin-only CLI; repository has no MCP implementation nor server search index | **P1:** Search & Access missing |
| F14 | src/server.rs:803-924 supports username/password and bootstrap code, not six-digit per-device pairing or TOTP | **P1:** onboarding/authentication missing |
| F15 | tests/server_e2e.rs covers HTTP/3/TCP, P2P and ~9 MiB upload, not crash/chaos/large-file/real NAS | **P0 release gate:** insufficient evidence |
| F16 | Repo currently has no CI workflow files and no reported commit status checks | **P0 release gate:** no enforced quality process |

Code review identifies dangerous *paths*, not measured failure rates. Some security edge cases (symlink races, incomplete upload persistence, stale source during download, test process global env) require dedicated proof-of-failure tests. Do not mark them confirmed exploits without reproduction.

## Architectural decisions (binding for implementation)

**A1. One authority:** server metadata database is authoritative for namespace, per-file revision, tombstones, permissions and monotonic change sequence. Clients keep durable local/remote/last-acknowledged views. Changes to missing server items are NOT inferred solely from absent local files.

**A2. Storage split:** metadata database (SQLite, WAL with appropriate durable sync settings) on Mac mini **local SSD**. Immutable/versioned content on dedicated UNAS NFS export accessible **only to HomeBox backend**. Never put SQLite WAL on NFS. The NFS data-durability contract, cross-directory rename guarantees, volume identity and restore workflow must be measured on real firmware; if unproven, release blocks.

**A3. Commit protocol:** uploaded chunks land in private staging. Validate complete bytes/hash, reserve stable object identity, persist and verify storage, then publish a new revision + change-journal entry atomically in database conditional on expected parent/file revision. Crash recovery reconciles staged objects and transaction intent. Acknowledged writes must survive restart. No copy/overwrite of live path without CAS.

**A4. Isolation:** shared directory tree is logical (file_id, parent_id, name, content object ID). Raw object storage cannot be edited externally. Optional UniFi Drive browse/export must be read-only/materialized and explicitly non-authoritative, otherwise external mutation bypasses the journal.

**A5. Deletion:** delete is a versioned tombstone with retention, never an immediate content wipe. Exclude, OS eviction, unavailable mount and unscanned entries are distinct operations and never become tombstones. Garbage collection requires referenced-version and backup safety checks.

**A6. Selective Sync:** explicit per-device per-path policy; inherit recursively with overrides. Offline pinned, online-only placeholder and excluded hidden are distinct. Pending local edits block eviction/exclusion completion. File Provider is the macOS namespace owner for cloud files.

**A7. Networking:** preserve the existing iroh QUIC/direct+relay path, but add an independent standard HTTPS/TCP 443 route through a fixed-domain, production-managed **outbound** gateway/relay, no inbound home port. All routes must share identical auth and revision semantics. Avoid Tailscale/WireGuard and Cloudflare Quick Tunnels as production dependencies. Do not use standard Cloudflare public proxy as the default large-file delivery path without explicit terms/limits review.

**A8. Auth:** initial owner bootstrap locally only. Pairing uses random 000000-999999 code with 5-minute expiry, one-use and <=5 total attempts per invitation, bound to pending server-side session and requesting device key. TOTP step-up plus visible owner approval and independent verified server identity are mandatory. Rate-limit per account/source globally. Long-lived device secrets in macOS Keychain/Secure Enclave where appropriate; cryptographic device key proof; revocable server records. Pairing rendezvous must not leak server addresses or account existence.

**A9. API:** define one versioned internal service contract for app, CLI, search and MCP, with ACL checked server-side on every request. CLI has stable JSON output and exit codes. MCP offers **read-only tools**; OAuth authorization code + PKCE, issuer/audience/scope verification, metadata endpoints and rate budgets. Prefer current MCP 2026-07-28 with compatibility negotiation against real ChatGPT/Claude clients; SDK support does not prove client interop.

**A10. Search:** index only committed authorized file revisions; metadata search first, SQLite FTS5 text extraction second, optional semantic search later. Extraction sandboxed with CPU/memory/size and parser limits; never trust document contents as tool instructions. Expose indexing lag/incomplete extraction; do not promise full-content indexing for unsupported formats.

**A11. Transfer:** links bind immutable snapshot (revision IDs + manifest), do not expose raw NAS paths; allow HTTP Range/ETag/If-Range, max bandwidth/concurrency, expiry, revocation, brute-force protection and optional recipient verification. Download counts mean completed transfers, not unlock events. Large-file tunnel terms/costs and home egress limitations must be validated.

**A12. Operations:** single server writer; backup the metadata and content at a consistent checkpoint; encrypted off-site backup + tested restore. Optional second Mac mini is passive **only** after fencing/leader ownership is implemented. Signed/notarized macOS apps, update rollback and schema migration safety required before GA.

## Execution order and quality gates

| Stage | Scope | Exit conditions |
|---|---|---|
| G0 / safety freeze | Reproducible tests for F01-F07, no unsafe fallbacks, mount identity, fail-closed scans, recovery fixtures | All known unsafe paths either fixed or disabled; no sole-copy user data |
| G1 / persistence | SQLite schema, migrations, immutable content, revisions, CAS, journal, tombstones, replay/reconcile | Concurrent edit, duplicate request, simulated crash and storage failure preserve all acknowledged versions |
| G2 / sync policies | Deterministic three-tree planner, conflict resolution, rename IDs, offline queue, per-device policies | Selective sync matrix + crash tests pass; no exclude-as-delete |
| G3 / macOS integration | Native File Provider extension, online-only hydration, eviction, pinning, signing prerequisites | Finder placeholders/hydration and pending edits robust across sleep/crash |
| G4 / access & transport | Six-digit pairing + TOTP, device keys, independent TCP/443 fallback, HTTPS gateway, immutable transfers | Security tests, NAT/UDP-block tests, token revoke and long download resumes pass |
| G5 / search & tools | Read API, CLI, FTS index and parser sandbox, MCP OAuth and real client interoperability | Version-aware searches include excluded items; no cross-account leaks; ChatGPT+Claude tests evidenced |
| G6 / ops/GA | Automated CI, observability, backups/restore, staging soak, Mac+UNAS hardware test, signed release | Every item in ACCEPTANCE-MATRIX.md documented with evidence, no open release-blocking P0 |

Dependencies: G0 -> G1 -> G2 -> G3. Storage semantics from G1 gate all later stages. G4 and G5 can be built in parallel after stable API/auth contracts but cannot ship before G6. Do not start broad redesign before a minimal isolated failing test exists for the affected invariants.

## Definition of production ready

- **Safety:** zero loss of acknowledged revisions and zero unintentional remote deletes across the prescribed test suite; every crash point recoverable deterministically. This is a measured gate, not a perpetual guarantee.
- **Durability:** verified stable-write semantics on the actual Mac mini + UNAS mount, journal replay, integrity check, and full backup restore.
- **Availability:** target 99.9% service reachability subject to actual home power/internet/NAS availability. Measure external health checks and disclose topology limits.
- **Scale:** test 100+ GiB files, at least 3 concurrent Macs, 100k randomized operations, up to 1m indexed metadata items as separate capacity target; no unsupported unbounded-memory process.
- **Soak:** 30 days on test/staging dataset with network disruptions, process restarts, NAS restart, volume disconnect, sleep/wake and software updates. No unresolved P0/P1 incidents.
- **Security:** threat model and independent review of authorization, TOTP/pairing, path/ACL isolation, relay, TLS, MCP and share links; recovery and revocation exercises; no tokens/secrets in Git or telemetry.
- **Rollout:** feature flags/read-only pilot -> canary on backup-only dataset -> staged rollout, rollback drill. No silent import of existing data without migration proof.

All metrics and thresholds are **proposed targets**, not measurements currently achieved. See [ACCEPTANCE-MATRIX.md](ACCEPTANCE-MATRIX.md) and [ARCHITECTURE-AND-SECURITY.md](ARCHITECTURE-AND-SECURITY.md).

## Evidence and references

- Apple File Provider: https://developer.apple.com/documentation/fileprovider/replicated-file-provider-extension
- Apple change tracking: https://developer.apple.com/documentation/fileprovider/synchronizing-the-file-provider-extension
- Ubiquiti UNAS NFS: https://help.ui.com/hc/en-us/articles/39670142044567-Accessing-UniFi-NAS-UNAS-Drives
- MCP 2026 release: https://blog.modelcontextprotocol.io/posts/2026-07-28/
- NIST 800-63B: https://pages.nist.gov/800-63-4/sp800-63b.html
- Cloudflare Quick Tunnel warning: https://developers.cloudflare.com/tunnel/get-started/quick-tunnels/
- Cloudflare published large-file routes warning: https://developers.cloudflare.com/tunnel/concepts/routing/

This plan is committed to a public repository. Never put private addresses, passwords, device IDs, tokens, personal document names or secrets here.
