# Architecture, protocol and security contracts

Status: design baseline, NOT implemented. Depends on [PRODUCTION-ROADMAP.md](PRODUCTION-ROADMAP.md). No private endpoints or keys belong in this public file.

## Trust boundaries

1. **Mac client:** untrusted/offline replica, supports Apple File Provider and a Rust sync core; may contain unsynced user changes. A client is never authorized to decide the global truth.
2. **Core server (Mac mini):** only writer to authoritative metadata journal and private blob storage, verifies device-bound identity and revision preconditions. May be down or restart.
3. **UNAS Pro:** private NFS export for content objects only. Treat NFS success semantics as unproven until storage tests. Mount failure must not create local fallback storage silently.
4. **Public gateway:** fixed HTTPS 443 endpoint (VPS or other controlled reverse relay) for browser share downloads, OAuth/MCP and TCP fallback. The home service maintains an outbound authenticated connection. This gateway has no raw filesystem access and must not be permitted to issue metadata writes without Core authorization.
5. **AI clients:** third-party, read-only OAuth subjects. Search/read may send selected file content to the connected AI provider. Never expose broad filesystem access.
6. **Recipient browser:** not trusted. Share-link capability is narrowly scoped to a frozen snapshot.

## Encryption and privacy choice

The owner requires a secure connection, not explicitly a zero-knowledge storage system. **HomeBox sync and external gateway traffic is encrypted in transit**, and intermediary relays must not have access to the plaintext session. The **trusted HomeBox Core server can read file contents** so that server-side FTS indexing, previews and Secure Transfer work. This must be disclosed plainly to users: it is not end-to-end encrypted from the file owner against the HomeBox server.

At-rest confidentiality is a separate architecture decision: define UNAS volume/storage encryption support, Core spool/SQLite/index encryption, backup encryption, key lifecycle and recovery. Never claim encrypted-at-rest protection until deployment tests verify it. A future client-only zero-knowledge mode would invalidate current server indexing and must be designed as an explicit alternate mode rather than implied.

## Authoritative server tables (minimum conceptual schema)

- accounts(id, status, owner, password_verifier, created_at)
- authenticators(id, account_id, type, encrypted_secret_or_public_key, last_used_step, status)
- devices(id, account_id, public_key, display_name, status, created_at, last_seen_at)
- pairing_invites(id, owner_id, verifier_hash, candidate_key_hash, expires_at, attempt_count, consumed_at)
- files(file_id, parent_id, normalized_name, kind, current_revision, deleted_at)
- revisions(file_id, revision, content_object_id, size, checksum, mtime_ns, origin_device, created_sequence, state)
- content_objects(object_id, checksum, size, storage_key, durable_state, ref_count)
- change_journal(sequence INTEGER PRIMARY KEY, op_id UNIQUE, actor_id, file_id, operation, revision, parent_id, timestamp)
- client_cursors(device_id, last_acked_sequence, policy_epoch)
- transfer_links(link_id_hash, owner_id, snapshot_manifest_id, expires_at, revoked_at, credential_verifier, otp_config, limits)
- search_docs(file_id, revision, extraction_status, indexed_sequence, searchable_text_ref)

Use SQLite local-SSD WAL, schema versioning, foreign keys and explicit integrity checks; coordinate DB checkpoint and UNAS version snapshots during backup. The precise SQL schema should be finalized with executable migration tests, not copied literally from this table.

## Required invariants

- S1: acknowledged version => immutable content object present and verified, plus durable journal reference recoverable after crash.
- S2: old expected revision => no overwrite; preserve original and create explicit conflict/merge flow.
- S3: a missing/unmounted/incompletely scanned directory never implies delete.
- S4: exclude, File Provider eviction and local cache cleanup never emit a server tombstone.
- S5: dirty/pending local content cannot be evicted or removed before server acknowledgment and policy transition commit.
- S6: delete creates a retained tombstone; historical referenced versions remain readable until explicit retention/GC conditions.
- S7: reprocessing any operation ID is idempotent, including after client retries/timeouts.
- S8: ACLs and item scope are enforced after identity authentication for **every** Core API, CLI, share, and MCP request.
- S9: a share link resolves to an immutable manifest/revision set, not a mutable filesystem path.
- S10: search response reports indexed_sequence and incomplete/unindexed items; never misrepresents partial results as exhaustive.

## Transaction protocol and crash matrix

1. Client sends expected_revision, op_id, item ID + normalized name, device identity, size, content digest.
2. Server authenticates + ACL validates, checks current expected revision without locking out unrelated objects.
3. Upload into a private per-operation staging object, supporting resumed chunks and content-length limits. Never write over an existing committed content object.
4. Verify final digest and length; require local durable spool + UNAS durable persistence confirmation according to measured storage contract.
5. Single metadata writer performs conditional revision commit + journal append and returns committed revision/sequence. If expected revision is stale, return conflict without deleting either content version.
6. On process restart, replay unfinished operations. Safe to retry op_id, reconcile staged objects, orphan manifests and incomplete journal entries. Never declare success solely from a temporary file name.
7. GC scans ref counts and retention checkpoints only after backup and journal-consistency validation.

Fault injection at every step: kill -9, power loss simulation, NFS ESTALE/EIO/ENOSPC, TCP disconnection, duplicate/resorted chunks, concurrent edits from 2+ clients, database crash and fsync failures.

## Client sync planner and selective sync

Maintain durable client-side representation of:
- remote authoritative tree by file_id and revision
- local File Provider identities, materialization and pending edits
- last-acknowledged remote/local common ancestor and policy_epoch

Client planner must distinguish: remote add/modify/delete/move; local add/modify/delete/move; concurrent updates; offline locally dirty; missing enumeration page; excluded subtree; and nonexistent content due to online-only placeholders.

Policy resolution: device-specific rules tree, inheritance by ancestor with most-specific override. The server always holds authoritative content; a policy affects client appearance and local availability only.

Transitions:
- offline -> online-only: first commit all edits; then File Provider-managed eviction only after confirmation.
- offline/online-only -> excluded: first drain/record pending changes or abort; atomically persist new policy_epoch; hide/remove clean local materialization through File Provider, **never** server delete.
- excluded -> online-only: enumerate committed metadata/placeholders, do not hydrate all data.
- online-only -> pinned offline: hydrate and hash-check the requested object; report ENOSPC cleanly and preserve existing data.
- network offline: queue local op_ids durably and never turn unknown remote state into delete.
- move/rename: retain stable file_id and preserve historical versions.

File Provider implementation must support enumerators, sync anchors, working set, placeholder materialization, pinning/eviction, conflict/error states, sleep/wake and extension restart. Rust owns shared business logic; Swift hosts native File Provider and UI. Validate macOS permission/entitlement/signing requirements on test device.

## Security

### Pairing & 2FA

First owner can be claimed only through local physical/admin bootstrap on server. After that, new device:
1. Owner signs in and completes TOTP (or approved stronger authenticator step-up).
2. Backend creates one-use, random six-digit invitation valid <=5 minutes; server owns session and hashed verifier.
3. Candidate resolves the correct server using authenticated rendezvous or an explicit server identity; the six digits alone are insufficient for secure global discovery.
4. Candidate generates public/private key pair locally; submits ephemeral candidate public key + code, without leaking identity or keys in telemetry.
5. Owner sees candidate name/fingerprint and confirms; endpoint binds approval to invite, candidate public key and server identity.
6. Issue short-lived device session and scoped refresh credentials; revoke code immediately, record audit event.
7. Apply <=5 tries per invite plus global rate limits by account/source/network; constant-time secret checks; prevent replay, parallel redemption and enumeration.
8. Device revocation immediately invalidates refresh and privileged sessions. Keychain storage and key rotation are required.

TOTP: RFC 6238, encrypted secrets, bounded clock skew, replay detection, recovery codes hashed and single-use, recovery and lost-device workflow tests. Device pairing codes are distinct from TOTP codes; neither is a master password.

### Remote APIs & MCP

API logical resources: /api/v1/files, /api/v1/changes, /api/v1/objects, /api/v1/search, /api/v1/transfers, /api/v1/devices, /health (restricted), /mcp.

CLI supports local device auth or explicit interactive browser OAuth, JSON output, pagination, bounded sizes, deterministic exit codes, no shell injection, and never returns long-lived secrets in output.

Remote MCP is a resource server, not an authentication provider. Support:
- OAuth Authorization Code + PKCE S256; issuer validation, RFC 9728 protected resource metadata, RFC 8414 authorization server metadata, resource/audience checking, least privilege scopes, token revocation.
- Current MCP protocol version 2026-07-28 using server/discover, stateless calls, proper headers and request context. Support a legacy interoperable version such as 2025-11-25 **only where actual client negotiation tests require it**. Do not falsely equate an SDK implementation with demonstrated ChatGPT/Claude compatibility.
- Tools: search_files, list_files, get_file_info, read_file (strict byte/char caps), get_file_versions, get_sync_status. No mutable tools in v1.
- Quotas: request count, bytes, extraction time, concurrency and result count; cursor pagination; no unrestricted recursive dumps. Log file IDs, not document bodies.
- Threats: prompt injection in file contents, SSRF, confused deputy, cross-account access, token forwarding, replay, excessive output, API origin spoofing. Treat indexed file text as untrusted data.

Search: one durable indexing queue keyed by (file_id,revision), not ad-hoc scanning per request; JSON-safe sanitized excerpts and authoritative revision links. Extraction sandbox: limit CPU, memory, zip bombs, malicious PDFs, embedded scripts and oversized office files. Unsupported formats reported as metadata-only.

### Sharing large files

Share URLs are random capabilities bound to a frozen immutable revision manifest. Browser access: password/optional recipient OTP, expiry, maximum downloads if configured, revoke, rate limiting, HttpOnly/Secure cookie, no direct NAS URL, Range/If-Range, ETag and Content-Length for resumes. Max-download count increments on *completed* transfer; partial ranges/retries must not exhaust counts. Overlapping ranges and large folders require explicit accounting and streaming design. Fixed HTTPS domain via an operator-controlled gateway; test against home upload capacity and gateway cost/limits.

## Deployment and continuity

- Mac mini Core service launches under managed launchd daemon independent of GUI; least privilege; no sleep; watchdog, graceful drain and boot-start safety.
- Track health: version journal age, queued changes, uncommitted ops, hash mismatches, NFS mount identity, storage free/IO, backup age, relay errors, search index lag, 2FA failures, share bandwidth.
- Stop writes on missing or changed UNAS mount, unexpected read-only state, metadata corruption, failed durable persistence or expired storage lease.
- Local SSD carries metadata, search index and spool; UNAS carries immutable data. Both need coherent backup/restore manifest and periodic recovery drill to a separate clean instance.
- Optional secondary Mac mini: **active-passive** with explicit lease/fencing only. Two simultaneously writable servers are forbidden.
- Release pipeline: fmt, clippy, unit/property/fuzz/integration/security testing, clean macOS build, signed and notarized binaries, staged updater, migration rehearsals, anti-rollback data guards, release provenance.

## External standards checked on 2026-11-29

- https://developer.apple.com/documentation/fileprovider/replicated-file-provider-extension
- https://developer.apple.com/documentation/fileprovider/synchronizing-the-file-provider-extension
- https://help.ui.com/hc/en-us/articles/39670142044567-Accessing-UniFi-NAS-UNAS-Drives
- https://blog.modelcontextprotocol.io/posts/2026-07-28/
- https://ts.sdk.modelcontextprotocol.io/v2/migration/support-2026-07-28
- https://pages.nist.gov/800-63-4/sp800-63b.html
- https://developers.cloudflare.com/tunnel/get-started/quick-tunnels/
- https://developers.cloudflare.com/tunnel/concepts/routing/
