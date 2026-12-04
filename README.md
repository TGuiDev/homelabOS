# homelabOS

A tiny, dependency-free control panel for a home server, written in C. Two programs, no frameworks, no database, no JavaScript build step.

- **homelabOS**: live CPU / memory / temperature / network / power metrics (with electricity cost), 30-day trend charts of power, CPU and temperature kept in a fixed-size ring file (`data/trend.bin`, ~310 KB) plus the energy cost of each month, a file manager for a shared folder, a shortcuts launcher, and a login with optional two-factor (TOTP) and an optional second "manager" account. Logins, deploys, deletions and other changes go to an audit log shown in the panel.
- **Hosting** (`hosting/`): a self-hosted app platform in the spirit of Dokploy. Deploy from GitHub (webhook or polling) or by uploading a zip/tar.gz with zero downtime (health-checked swap) and one-click rollback to the last 3 releases, follow build and app logs live (SSE), run as a container (Podman, rootless) or a sandboxed process, attach PostgreSQL/MariaDB databases, publish through a Cloudflare Tunnel, and see visitor statistics without storing IPs.

> The UI is in Brazilian Portuguese. The code comments are too. Issues and PRs in English or Portuguese are welcome.

| Overview | Hosting: apps |
|---|---|
| ![Overview](docs/screens/os-geral.png) | ![Apps](docs/screens/hosting-apps.png) |
| ![Files](docs/screens/os-arquivos.png) | ![Statistics](docs/screens/hosting-stats.png) |

More: [login](docs/screens/login.png) · [system](docs/screens/os-sistema.png) · [power](docs/screens/os-energia.png) · [shortcuts](docs/screens/os-atalhos.png) · [mobile](docs/screens/os-mobile.png) · [new app](docs/screens/hosting-nova.png) · [domains](docs/screens/hosting-dominios.png)

## Quick start

**Let an AI agent do it.** Paste this link into your coding agent (Claude Code, Codex, etc.) on the machine you want to install on. It inspects the hardware, asks a few questions, then builds, installs and tunes the configuration for that machine. Passwords and `sudo` stay with you.

```
https://raw.githubusercontent.com/joaoaugusto-dev/homelabOS/main/INSTALL-AGENT.md
```

Or download a release: every `vX.Y.Z` tag publishes static binaries for **x86_64** and **arm64** (Raspberry Pi 3/4/5 with a 64-bit OS) on the [releases page](../../releases), with the web files, `deploy/` and a `SHA256SUMS`. Unpack it and run `sudo bash deploy/install.sh [--hosting]`; no compiler needed. `homelabos --version` and `hosting --version` print the version.

Or build by hand:

Requirements: Linux, `gcc`, `make`. Hosting also uses `git`, `curl`, `python3`, and optionally `podman`, PostgreSQL, MariaDB and `cloudflared`.

```sh
make                 # builds homelabos/homelabos and hosting/hosting
make test            # hermetic test suites + fuzz corpus replay (nothing touches your system)
make fuzz-run        # optional: libFuzzer on the HTTP parsers (needs clang), see fuzz/README.md

# try it locally, no root needed
cp homelabos/homelab.conf.example homelabos/homelab.conf
./homelabos/homelabos --hash          # type a password, paste the password_hash line into homelab.conf
(cd homelabos && ./homelabos -c homelab.conf)     # http://127.0.0.1:8080
```

Install both as systemd services (code in `/opt`, owned by root; data in `/var/lib/homelabos`, owned by a dedicated user):

```sh
sudo bash deploy/install.sh --hosting
```

By default the panels listen on `127.0.0.1`. To reach them from your LAN, set `bind=<server ip>` in the config. The panel itself speaks plain HTTP: put it behind HTTPS before exposing it beyond a trusted network. [`docs/HTTPS.md`](docs/HTTPS.md) explains Tailscale Serve and Caddy, and `sudo bash deploy/https.sh tailscale` (or `caddy <name>`) sets it up, including the `Secure` cookie flag.

Hosting authenticates through homelabOS: it asks the homelabOS port who owns the login cookie and with which role. See [`hosting/README.md`](hosting/README.md).

## Security model, in short

Both programs were hardened with the assumption that the source is public and that an attacker can read it. Read [`SECURITY.md`](SECURITY.md) for the threat model, what is protected, what is **not**, and how to report a vulnerability. Highlights:

- Passwords: PBKDF2-HMAC-SHA256 (600k iterations), constant-time checks, per-IP login throttling, 7-day sessions, `HttpOnly; SameSite=Strict` cookies (`Secure` behind HTTPS), optional TOTP two-factor.
- CSRF: every `POST` needs a custom header that cross-origin pages cannot send; hosted apps never receive the panel session cookie.
- Panels refuse to start without a password on a non-loopback address; no "first visitor sets the password" flows.
- Hosting: secrets never in `argv`, sandboxed native apps (Landlock + `no_new_privs`), containers with a PID limit and dropped `NET_RAW`, strict validation of everything that reaches the Cloudflare tunnel config, `curl` config and git commands.
- Audit log of who logged in, deployed, deleted a database, etc., visible in the panel (*Atividade*).
- HTTP parsers and the upload extractor are fuzzed (libFuzzer + ASan/UBSan); `make test` replays the corpus.
- Only the administrator can run build/start commands directly on the server; other users are limited to containers.

## Versions and releases

The version lives in [`VERSION`](VERSION) and is compiled into both binaries (`--version`; builds outside a tag add the commit, e.g. `0.1.0+bf11b80`). To cut a release, bump the file, tag and push: the [`release`](.github/workflows/release.yml) workflow runs the tests, cross-compiles static x86_64/arm64 binaries (checking the arm64 one under QEMU), and publishes the tarballs with the commit list since the previous tag. The [`ci`](.github/workflows/ci.yml) workflow runs `make test` on every push and pull request. Locally, `make dist` builds the same tarball (`make dist ARCH=arm64 CC=aarch64-linux-gnu-gcc LDFLAGS=-static` to cross-compile).

```sh
echo 0.2.0 > VERSION && git commit -am "versão 0.2.0" && git tag v0.2.0 && git push origin main v0.2.0
```

## Repository layout

```
homelabos/   dashboard + file manager (server.c, web/, test.sh)
hosting/     app platform (one module per area: http.c, api.c, deploy.c, proxy.c, stats.c, db.c... see hosting.h; web/, test.sh)
deploy/      systemd units, installer, database-admin helper, HTTPS setup (https.sh)
fuzz/        fuzz harnesses and corpus (make fuzz-check / fuzz-run)
docs/        HTTPS guide, screenshots
.github/     CI (make test) and release workflows
```

## License

MIT. See [`LICENSE`](LICENSE).
