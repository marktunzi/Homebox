# HomeBox — mechanics sheet

What the original desktop sync client does, as read from its files, and how this
rebuild applies it to a folder on the person's own UniFi NAS.

Sources: the Electron UI bundle (`Resources/app.asar`, tray view, sync dashboard,
selective sync, sync issues views) and the Rust sync core
(`Frameworks/DropboxCore.framework`). Ghidra's decompiler could not run on this
Mac (its macOS download ships without the decompiler program), so the core was
read with the built-in decompiler and string table; Rust constants that are
inlined into code could not be recovered and are marked **estimated**.

## Panel (tray view)

| Rule | Value | Source |
|---|---|---|
| Panel size | 400 × 600 | `trayDimensions={w:400,h:600}` in main/main.js (evidence ev_ec23…) |
| Status: idle | "Up to date" / "Everything is up to date" | trayView strings |
| Status: busy | "Syncing {filesRemaining} files" | trayView strings |
| Status: scanning | "Indexing..." | trayView strings |
| Status: paused | "Syncing paused" / "Syncing paused until {endTime}" | trayView strings |
| Transfer line | "Uploading/Downloading {done} of {total}" | trayView strings |
| Pause choices | 30 minutes, 1 hour, Until afternoon, Until end of day, Until tomorrow | enum THIRTY_MINUTES..UNTIL_TOMORROW, trayView |
| "Until afternoon" shown | only when current hour < 13 | `t<13&&` in trayView renderer |
| "Until end of day" shown | only when current hour < 17 | `t<17&&` in trayView renderer |
| Afternoon ends at | 13:00 | **estimated** (matches the 13 cut-off) |
| End of day ends at | 17:00 | **estimated** (matches the 17 cut-off) |
| Tomorrow ends at | 08:00 next day | **estimated** |
| Sync issues empty text | "You don't have any sync issues." | syncErrorsView strings |
| Colours | bg #ffffff, subtle #f7f5f2, primary #0061fe, text #050505, subtle text #65696e, border #00000024, success #0f503c, alert #9b0032, warning #845909 | dig design tokens (6306/7501 main_style.css) |

## Files that are never synced (UNSYNCED_REGEX, case-insensitive)

String table at 0x36f9634 (referenced from 0x43c19f0), evidence ev_d691…:

`^icon\r$`, `^\.dropbox$`, `^\.dropbox.attr$`, `^desktop\.ini$`, `^\.~.*$`,
`^~.*\.tmp$`, `^~\$.*$`, plus `.DS_Store` and `.localized` (same pool).
The rebuild also skips its own `.homebox` bookkeeping names.

## Files whose sync is delayed (DELAYED_REGEX)

Same string pool: `\.(tmp|TMP|bak|BAK)$`, `^(A|a)bleton(T|t)mp-[0-9]{4}$`,
`^sw[0-9]{4}$`, `~$`, `\.(pwb|pwd|PWB|PWD)$`, `^(aa[a-z]|AA[A-Z])[0-9]{5}$`,
`\.HistoryToken(-tmp)?\.plist$`, `\.download$`, `\.part$`, `\.partial$`,
`\.\$\$\$$`, `\.idlk$`, `\.xd\.~tmp$`.
(The pool also lists `\.(pdf|PDF|ai|AI)$` and `\.(psd|PSD)$`, which belong to a
different, app-specific rule; the rebuild does not delay those.)

Delay before a delayed file is synced: 30 s since its last change — **estimated**.

## Conflicts

- When both sides changed the same file, the original "forks a conflicted copy"
  (`modify_item - forking a conflicted copy`, string at 0x36696dc, referenced
  from sub_1803d68 / sub_1867b44 / sub_18a8b48).
- Name pattern: `<name> (<Device>'s conflicted copy YYYY-MM-DD).<ext>`
  (sample string "Euphrasie Laptop's conflicted copy" + "2016-05-25" at 0x36d3908;
  date regex `[0-9]{4}-[0-9]{2}-[0-9]{2}` in nucleus/fs).
- If that name is taken, a number is added: `(… conflicted copy YYYY-MM-DD 1)`;
  the original gives up with "Conflicted copy possibilites exhausted" — limit
  **estimated** at 100.
- Same content on both sides is not a conflict (the original compares
  blocklists/content hashes before forking).

## Sync rules (rebuild)

Three-way compare per file of: local now, NAS now, last synced state (size + mtime).

| Local | NAS | Action |
|---|---|---|
| changed | unchanged | upload |
| unchanged | changed | download |
| changed | changed | same content → record; else conflicted copy of local, NAS version wins the name |
| deleted | unchanged | delete on NAS (moved into `.homebox-deleted/YYYY-MM-DD/` on the NAS so it can be restored) |
| unchanged | deleted | move local file to the macOS Trash |
| deleted | changed | download again (revive) |
| changed | deleted | upload again (revive) |
| new | new | same content → record; else conflict |

- Copies go to a temp name and are renamed into place, then the modification
  time is copied, so a half-written file is never seen.
- Content comparison: SHA-256 over 4 MiB blocks — block size **estimated**
  (string `block_size` exists, value is not in the string table).
- Rescan interval: 10 s — **estimated** (the original uses file-system events;
  network shares don't send them reliably, so the rebuild polls).
- Selective sync: folders unticked in "Choose folders" are left on the NAS and
  never downloaded; their absence locally is not a delete.

## Away from home (added in round 2)

These are HomeBox's own design choices (the original syncs through Dropbox's
cloud, so there is nothing to read from it here).

**Network share mode** (home or VPN): when the share isn't mounted, HomeBox checks
whether the NAS answers on port 445 and mounts it quietly with the keychain
password, at most once a minute, trying the home address and then the "away"
address. While unreachable, changes are counted and wait; nothing is deleted.

**HomeBox server mode** (anywhere, no VPN), with `homebox-server` on the NAS:

| Rule | Value |
|---|---|
| Transport | HTTP/3 over QUIC first, HTTPS (HTTP/1.1, HTTP/2) over TCP as fallback, same port |
| Default port | 8443 (TCP and UDP) |
| TLS | 1.3 only; the app pins the server's certificate by SHA-256 fingerprint |
| Device access | 256-bit random token per device; server stores only its SHA-256; `revoke` removes it |
| Public address | found with a STUN binding request (Cloudflare, Google), or a fixed DDNS name |
| Downloads | HTTP Range requests; an interrupted download continues from its last byte if the file didn't change |
| Uploads | tus 1.0 (creation, expiration, termination), 8 MiB pieces, unfinished uploads kept 24 h and continued after restarts |
| Share links | 22-character random id, expiry (1, 7, 30 days or none), turned off on the server |
| Link access | password (at least 8 characters, stored as Argon2id) plus optional 6-digit email code (10 minutes, 5 tries) |
| Guessing limit | 5 wrong tries lock a link for 15 minutes |
| Link session | 12 hours, HttpOnly + Secure + SameSite=Strict cookie |

## Accounts (round 3)

Signing in uses only a user name and password (HomeBox design, not from the original):

| Rule | Value |
|---|---|
| User name | 3–32 characters: a–z, 0–9, `.`, `-`, `_` |
| Password | at least 10 characters, stored as Argon2id |
| First account | becomes the owner and is signed in at once |
| Later accounts | wait until the owner approves them in the app (at most 20 waiting) |
| Wrong passwords | 5 tries, then 15 minutes locked |
| Device sign-in | 256-bit token in the macOS keychain; Sign out revokes it on the server |
| Server identity | certificate remembered at first sign-in, refused if it changes |
| Files | one folder per account on the NAS |

## Connection without open ports (round 5)

| Rule | Value |
|---|---|
| Transport | iroh peer-to-peer QUIC (TLS 1.3), ALPN `homebox/1`, HTTP/1.1 API over QUIC streams |
| Server identity | Server ID = the server's Ed25519 public key (kept in `node.key`) |
| NAT traversal | address discovery + UDP hole punching; encrypted relay as fallback (n0 public relays) |
| Ports on the router | none (no port forwarding, UPnP/port mapping switched off) |
| Home discovery | UDP broadcast "HOMEBOX?" on port 8442, home network only |
| Server app | HomeBox Server.app on the Mac mini: Server ID, live statistics, approvals, activity |

## Public share links (round 7)

| Rule | Value |
|---|---|
| Share pages for the tunnel | separate listener on 127.0.0.1:8444 with only /s/... routes |
| Tunnel | Tailscale Funnel (fixed ts.net name) preferred; Cloudflare quick tunnel otherwise |
| Ports on the router | still none (both tunnels are outgoing) |
| Link address | follows the tunnel address live; falls back to the home address when off |
