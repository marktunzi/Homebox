# HomeBox implementation tracker

Parent epic: [#1](https://github.com/marktunzi/Homebox/issues/1)  
Source baseline: 65287ff (2026-11-29). Design docs: [roadmap](PRODUCTION-ROADMAP.md) | [architecture & security](ARCHITECTURE-AND-SECURITY.md) | [acceptance](ACCEPTANCE-MATRIX.md).

All items are **OPEN / not implemented** when this tracker was created. GitHub issue status is authoritative, not this static table.

## Start now: safety first

1. [#8 test harness + CI baseline](https://github.com/marktunzi/Homebox/issues/8): instrument a small deterministic failing case BEFORE modifying the affected code.
2. [#2 destructive fallbacks](https://github.com/marktunzi/Homebox/issues/2): stop permanent deletion when Trash/archive fails.
3. [#3 incomplete scans](https://github.com/marktunzi/Homebox/issues/3): never derive deletion from partial/unknown inventory.
4. [#4 UNAS volume identity + durability](https://github.com/marktunzi/Homebox/issues/4): block writes when mount/storage guarantees are unknown.
5. [#5 path, symlink and isolation](https://github.com/marktunzi/Homebox/issues/5): harden external inputs and filesystem boundaries.

All five can start as **small isolated tests**. Do not try to solve every subsystem in one PR.

## Dependency graph

~~~text
G0: #8 harness starts immediately
    #2 safety deletes ─┐
    #3 scan validity ──┼─> #6 durable metadata ──> #7 immutable revisions/CAS ─┐
    #4 UNAS durability┤                                             │
    #5 path security ─┘                                             ├─> #9 sync planner ─> #10 selective policy ─> #11 File Provider
                                                                    ├─> #14 Secure Transfer (requires #13)
                                                                    └─> #15 Core API ─> #16 Search ─> #17 Remote MCP
#6 + #5 ─> #12 6-digit pairing/TOTP ─> #13 QUIC/TCP 443 gateway ───┘                         └─> #17 (requires #12/#13)
#4/#6/#7 ─> #18 backup/restore
#8 + all required gates ─> #19 release engineering + 30-day soak
#21 security/licensing/privacy gates #13/#14/#16/#17/#19
#20 active-passive optional after #18/#19; never a v1 prerequisite.
~~~

## Grouped issues

| Gate | Priority | Issue | Depends on | Required proof |
|---|---|---|---|---|
| G0 | P0 | [#2 Destructive fallbacks](https://github.com/marktunzi/Homebox/issues/2) | #8 harness | SAFE-01 E2 |
| G0 | P0 | [#3 Fail-closed scans](https://github.com/marktunzi/Homebox/issues/3) | #8 harness | SAFE-02,08 E2 |
| G0 | P0 | [#4 UNAS NFS/mount durability](https://github.com/marktunzi/Homebox/issues/4) | real test rig | SAFE-03,07 E3 |
| G0 | P0 | [#5 Filesystem/account isolation](https://github.com/marktunzi/Homebox/issues/5) | #8 harness | SAFE-12, AUTH-06 E2/E5 |
| G1 | P0 | [#6 Durable metadata SQLite](https://github.com/marktunzi/Homebox/issues/6) | #4, safety baseline | SAFE-07..09 E2/E3 |
| G1 | P0 | [#7 Immutable revisions + CAS](https://github.com/marktunzi/Homebox/issues/7) | #6, #4 | SAFE-04..07,11 E2/E3 |
| G2 | P0 | [#9 Deterministic sync planner](https://github.com/marktunzi/Homebox/issues/9) | #6, #7 | SAFE-04..11, OPS-05 |
| G2 | P0 | [#10 Selective Sync policies](https://github.com/marktunzi/Homebox/issues/10) | #7, #9 | SEL-01,05..10 |
| G3 | P1 | [#11 Apple File Provider](https://github.com/marktunzi/Homebox/issues/11) | #10 | SEL-02..04,07..10 E3 |
| G4 | P1 | [#12 Pairing/TOTP](https://github.com/marktunzi/Homebox/issues/12) | #5, #6 | AUTH-01..05 E2/E5 |
| G4 | P1 | [#13 QUIC + TCP 443 gateway](https://github.com/marktunzi/Homebox/issues/13) | #12, #7 | NET-01..05 E3 |
| G4 | P1 | [#14 Immutable Secure Transfer](https://github.com/marktunzi/Homebox/issues/14) | #7, #13 | TRANS-01..05 E3 |
| G5 | P1 | [#15 Core API + CLI](https://github.com/marktunzi/Homebox/issues/15) | #7, #5, #12 | CLI-01, AUTH-06 |
| G5 | P1 | [#16 Search index + FTS5](https://github.com/marktunzi/Homebox/issues/16) | #7, #15 | SEARCH-01..04 |
| G5 | P1 | [#17 Remote MCP OAuth](https://github.com/marktunzi/Homebox/issues/17) | #12, #13, #15, #16 | MCP-01..04 E2/E5 |
| G6 | P0 | [#8 Fault-injection/CI baseline](https://github.com/marktunzi/Homebox/issues/8) | starts now, ongoing | SAFE/SEL seeded tests |
| G6 | P0 | [#18 Coherent backup/restore](https://github.com/marktunzi/Homebox/issues/18) | #4, #6, #7 | OPS-01/02/10 E3/E4 |
| G6 | P0 | [#19 Signed releases/soak/observability](https://github.com/marktunzi/Homebox/issues/19) | all required gates | OPS-03..08 E3/E4 |
| G6 | P1 | [#21 Licensing/privacy/provider review](https://github.com/marktunzi/Homebox/issues/21) | #13/14/16/17 design | documented release sign-off |
| G6+ | P2 | [#20 Active-passive second server](https://github.com/marktunzi/Homebox/issues/20) | #18, #19 | OPS-09 E3/E4 |

## Rules for work and completion

- Always use a small failing-before test tied to an invariant. Avoid broad, long-running tests in the middle of the daily workflow; reserve nightly/staging/soak for dedicated gates.
- Preserve current code until replaced incrementally behind versioned boundaries/feature flags; no parallel incompatible sync writers.
- Every PR links a specific issue, evidence level, exact tests, protected data paths, upgrade and rollback plan.
- Mark an issue BLOCKED, not DONE, if actual UNAS durability, macOS File Provider, security, real Claude/ChatGPT interoperability or backup/restore evidence is absent.
- **Never run fault injection on the user's only or production copy**. No release until all gates pass; no exceptions based on "seems stable".
- Public repo: do not post secrets, private file names, host IPs, user tokens or screenshots of private data.

## Next isolated prompt / task

Work only on #8 + #2 initially. Reproduce the specific existing fail-to-Trash fallback in a test, then remove the destructive fallback with the smallest possible patch. Run only related tests and report the exact red/green result and commit. Do **not** touch the other issues, public server, live NAS data or deployment.
