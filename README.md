# HomeBox

> **Production status (2026-11-29):** HomeBox is a prototype with known data-integrity risks. **Do not use it as the sole copy of important files.** The audited production architecture, safety fixes and validation gates are tracked in [production roadmap](docs/PRODUCTION-ROADMAP.md), [architecture/security](docs/ARCHITECTURE-AND-SECURITY.md), [acceptance matrix](docs/ACCEPTANCE-MATRIX.md), [issue index](docs/ISSUE-INDEX.md) and [epic #1](https://github.com/marktunzi/Homebox/issues/1). The features below describe the **current prototype**, not release-approved production functionality.


Your own synced cloud folder, kept on your own Mac mini at home.
No cloud account and no open ports on your router.

HomeBox is two Mac apps:

| App | Runs on | What it does |
|---|---|---|
| **HomeBox Server** | the Mac mini at home | Keeps everyone's files. Shows its Server ID, live statistics, accounts waiting for approval and recent activity |
| **HomeBox** | every Mac that syncs | Keeps a folder in sync with the server, shows activity and sync issues, lets you pause syncing, choose folders and make share links |

## Features

- Two-way sync with conflict copies ("name (Device's conflicted copy YYYY-MM-DD)"),
  ignored system files, and delayed syncing of temporary files.
- Deleted files are kept on the server in `.homebox-deleted`; files deleted on the
  server go to this Mac's Trash.
- Selective sync: unticked folders stay on the server only.
- Changes made while offline wait and sync later.
- Uploads resume after an interruption (tus 1.0). Downloads resume with HTTP Range.
- Accounts with a user name and password (Argon2id). The first account becomes the
  owner and needs the one-time setup code shown in the server app, so nobody else
  can claim a new server. The owner approves everyone after that. Removing an
  account signs out its devices and turns off its share links.
- Share links with a password, an expiry date, revoking, and an optional email code.
  Turn on **public links** in HomeBox Server and the links open from anywhere
  through an outgoing tunnel, still with no open ports. It uses Tailscale Funnel
  (fixed address, encrypted all the way to the Mac mini), or a Cloudflare quick
  tunnel when Tailscale isn't installed. The tunnel only reaches the share pages,
  never the sign-in or file API.

## Connection and security

- The app and the server both connect outward only. They reach each other with
  peer-to-peer QUIC ([iroh](https://iroh.computer)): address discovery and UDP hole
  punching first, then an end-to-end encrypted relay if no direct path works.
  Nothing has to be opened or forwarded on the router.
- The **Server ID** is the server's public key, so a device can only ever connect to
  the real server. Traffic uses TLS 1.3.
- At home the app lists servers it finds on the local network. Check that the ID
  matches the one in the server app before you sign in. Paths from the other side
  are checked, so they can never point outside the HomeBox folder.
- Each device gets its own 256-bit sign-in token, stored in the macOS keychain.

## Build

Requires Rust (stable) on macOS.

```sh
./build-mac-apps.sh        # builds dist/HomeBox.app and dist/HomeBox Server.app
cargo test                 # sync engine, server, and end-to-end tests
```

Command-line server (no window): `cargo run --bin homebox-server -- help`.

See [SERVER.md](SERVER.md) for setup steps (in Dutch) and [MECHANICS.md](MECHANICS.md)
for the sync rules.

## Known limits

- Relaying uses n0's public relay servers. They only see encrypted data.
- The apps aren't signed by Apple. The first time you open them, right-click and
  choose *Open*.
