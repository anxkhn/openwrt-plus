# Lightweight Self-Hosted Apps for Low-RAM ARM64 Routers

Target hardware and OS (see [HARDWARE.md](./HARDWARE.md) and [ARCHITECTURE.md](./ARCHITECTURE.md)):

- **CPU:** 2x ARM Cortex-A55 @ 1.20 GHz (`aarch64`)
- **RAM:** 512 MiB DDR (~200–230 MiB free at idle)
- **Internal Flash:** 180 MiB UBIFS (`ubi_apps`, ~146 MiB free out of the box)
- **External Storage:** USB 3.0 (`ext4`, `exFAT`, `vfat`, and `swap` supported by stock kernel)
- **Userspace:** Alpine Linux 3.25 `aarch64` (musl libc, OpenRC, **no Docker**)

## Operating Rules for 200 MiB Free RAM

1. **Keep total daemon RSS under ~120 MiB** so the router's GPON, Wi-Fi 6, and kernel page cache keep at least ~80–100 MiB of breathing room.
2. **Use `apk` packages or `aarch64-unknown-linux-musl` static binaries.** GitHub releases built against `glibc` (`aarch64-unknown-linux-gnu`) will not run natively on Alpine without `gcompat` and often fail on newer glibc symbols.
3. **Keep large binaries, caches, and databases on USB 3.0.** Several `apk` packages (such as `vaultwarden-web-vault` at 166 MiB, `gitea` at 148 MiB, `rclone` at 110 MiB, or `forgejo` at 109 MiB) will fill the 180 MiB `ubi_apps` NAND partition if installed directly to internal flash.
4. **Add a 512 MiB–1 GiB swapfile on USB 3.0** (`CONFIG_SWAP=y` is enabled in the stock kernel) if you run thumbnail generators (`py3-pillow`, `ffmpeg`) or Go daemons with bursty memory spikes.
5. **Cap Go daemons with `GOMEMLIMIT`.** Setting `GOMEMLIMIT=64MiB` (or `48MiB`) in OpenRC init scripts forces Go's garbage collector to stay aggressive instead of tripping the Linux OOM killer.

---

## 1. Lightweight Immich Alternatives, Photo Galleries & Phone Backup

Full photo platforms (Immich, PhotoPrism, Nextcloud) require gigabytes of RAM and multi-container stacks. On a 512 MiB ARM64 router without Docker, the proven `r/selfhosted` / `r/homelab` approach is to **split phone backup from gallery viewing**, or use a single low-memory file server with built-in thumbnails.

### Recommended Combos (<80 MiB RAM Total)

- **All-in-one (simplest): `copyparty` + PhotoSync / FolderSync**
  - Run `copyparty` (~25–50 MiB idle RAM) pointing at your USB 3.0 drive with WebDAV and thumbnails enabled.
  - Point **PhotoSync** (iOS/Android, WebDAV or SFTP) or **FolderSync** (Android) at `copyparty` for automatic background camera-roll uploads.
- **Encrypted continuous sync + fast gallery: `syncthing` + `photofield` (or `copyparty`)**
  - `syncthing` handles peer-to-peer phone-to-USB camera backup with conflict handling and resume (~35–60 MiB RAM with `GOMEMLIMIT=64MiB`).
  - `photofield` (or `copyparty`) serves a fast, read-only directory-first web gallery directly from the synced USB folder.
- **Off-site / encrypted USB backups: `rclone` + `restic`**
  - Both are on-demand CLI tools (0 MiB idle RAM). Schedule nightly `restic` snapshots or `rclone sync` to B2/S3/another NAS via `crond`.

### Photo Gallery & Backup Comparison

| App | Repo | Lang | Approx. Idle RAM | Binary / Disk Size | Alpine 3.25 `aarch64` Install | Verdict for 200 MiB Free |
| :--- | :--- | :--- | :--- | :--- | :--- | :--- |
| **copyparty** | [9001/copyparty](https://github.com/9001/copyparty) | Python | 25–50 MiB | 1.15 MiB (`copyparty-sfx.py`) + Python/Pillow | `apk add python3 py3-pillow ffmpeg` + download `copyparty-sfx.py` (or `copyparty@testing` from `edge/testing`, 2.6 MiB). Ships an OpenRC script in `contrib/openrc/copyparty`. | **Best all-rounder.** Resumable uploads, dedup, WebDAV, SFTP, media indexer, thumbnails, audio/video streaming. |
| **Syncthing** | [syncthing/syncthing](https://github.com/syncthing/syncthing) | Go | 35–70 MiB | 33.1 MiB installed (`apk`) / 12.3 MiB tarball | `apk add syncthing syncthing-openrc` (`v3.25/community`). Set `GOMEMLIMIT=64MiB`. | **Best phone backup engine.** Reliable continuous sync with Android (Syncthing-Fork) and iOS (Möbius Sync). |
| **Photofield** | [SmilyOrg/photofield](https://github.com/SmilyOrg/photofield) | Go | 20–50 MiB | ~15 MiB single binary | Download `photofield_*_linux_arm64.zip` from GitHub releases (not in `apk`). | **Best dedicated viewer.** Non-invasive, fast timeline UI over existing folders; no DB server required. |
| **FileBrowser Quantum** | [gtsteffaniak/filebrowser](https://github.com/gtsteffaniak/filebrowser) | Go | 30–60 MiB | 26.2 MiB binary | Download `linux-arm64-filebrowser` from GitHub releases (not in `apk`; Alpine's `filebrowser@testing` is the old archived v2.27). | **Good web file manager + previews.** Active fork replacing archived `filebrowser/filebrowser` (archived Jul 2026). |
| **rclone** | [rclone/rclone](https://github.com/rclone/rclone) | Go | 0 MiB idle (20–50 MiB active) | 109.7 MiB installed (`apk`) / 27.9 MiB zip | `apk add rclone` (`v3.25/community`) or place binary on USB 3.0. | **Essential CLI.** Syncs USB to cloud; `rclone serve webdav` or `sftp` also works as a lightweight upload target. |
| **restic** | [restic/restic](https://github.com/restic/restic) | Go | 0 MiB idle (40–90 MiB active) | 51.9 MiB installed (`apk`) / 10.8 MiB `.bz2` | `apk add restic` (`v3.25/community`). Run with `GOGC=20 GOMEMLIMIT=96MiB`. | **Essential encrypted backup.** Deduplicated, encrypted snapshots to USB or remote S3/SFTP/rclone backends. |
| **PiGallery2** | [bpatrik/pigallery2](https://github.com/bpatrik/pigallery2) | TypeScript (Node.js) | 70–130 MiB | Release zip + Node.js + `vips` | Not in `apk`; requires `nodejs`, `npm`, `vips`, and `pigallery2-release.zip` from GitHub. | **Borderline.** Built for Raspberry Pi, but Node.js baseline + sharp thumbnailing spikes can push past 150 MiB. |
| **Photoview** | [photoview/photoview](https://github.com/photoview/photoview) | Go + CGo | 100–250+ MiB | No prebuilt ARM64 musl binary | Docker-first; requires ImageMagick (`imagick`) and `dlib` (`go-face`) CGo builds. | **Skip.** Too heavy and painful to build without Docker on Alpine musl. |

### Apps Too Heavy for This Router (Do Not Install)

- **Immich** ([immich-app/immich](https://github.com/immich-app/immich)): Officially requires **6 GiB RAM minimum (8 GiB recommended)**, or 4 GiB with ML disabled, plus PostgreSQL, Redis/Valkey, and Node/Python services.
- **Dawarich** ([Freika/dawarich](https://github.com/Freika/dawarich)): A self-hosted Google Timeline / location history tracker (not a photo gallery). Runs Ruby on Rails + Sidekiq + Redis 8 + PostgreSQL/PostGIS 17, with a default `APP_MEMORY_LIMIT` of **4 GiB**.
- **Nextcloud** ([nextcloud/server](https://github.com/nextcloud/server)) & **ownCloud Infinite Scale** ([owncloud/ocis](https://github.com/owncloud/ocis)): Nextcloud's PHP-FPM + database stack comfortably consumes 250–512+ MiB RAM under light use. `ocis` is written in Go and drops PHP/SQL, but still targets 512 MiB–1 GiB+ RAM and a multi-service runtime.
- **PhotoPrism** ([photoprism/photoprism](https://github.com/photoprism/photoprism)): Recommends 2–4 GiB RAM (TensorFlow indexing + MariaDB/SQLite).

---

## 2. Tiny-Footprint Rust & Go Self-Hosted Services

Rust binaries linked against `musl` typically idle at **3–20 MiB RAM** with zero garbage-collector spikes, making them ideal for a 512 MiB router.

### File Sharing, Pastebins & URL Shorteners (Rust)

| App | Repo | Approx. Idle RAM | Binary / Installed Size | Alpine 3.25 `aarch64` / Release Availability | Notes |
| :--- | :--- | :--- | :--- | :--- | :--- |
| **dufs** | [sigoden/dufs](https://github.com/sigoden/dufs) | 3–8 MiB | 3.3 MiB (`apk`) / 1.8 MiB `.tar.gz` | `apk add dufs` (`v3.25/community`) or GitHub `aarch64-unknown-linux-musl` | Static files, uploads, search, basic/digest auth, and full **WebDAV** in one tiny Rust binary. |
| **miniserve** | [svenstaro/miniserve](https://github.com/svenstaro/miniserve) | 3–8 MiB | 6.6 MiB (`apk`) / 2.1 MiB binary | `apk add miniserve` (`v3.25/community`) or GitHub `aarch64-unknown-linux-musl` | Fast LAN file sharing with uploads, QR codes, auth, and on-the-fly `.tar.gz`/`.zip` downloads. |
| **rustypaste** | [orhun/rustypaste](https://github.com/orhun/rustypaste) | 5–12 MiB | 5.7 MiB (`apk`) | `apk add rustypaste` (`v3.25/community`). GitHub releases are `x86_64` only, so use `apk`. | Minimal HTTP file upload and CLI pastebin with expiring links and token auth. |
| **microbin** | [szabodanika/microbin](https://github.com/szabodanika/microbin) | 8–15 MiB | 6.3 MiB `.tar.gz` | GitHub `aarch64-unknown-linux-musl` tarball (not in `apk`). | Self-hosted pastebin, file sharing, QR codes, and URL shortener backed by SQLite or JSON. |
| **chhoto-url** | [SinTan1729/chhoto-url](https://github.com/SinTan1729/chhoto-url) | 8–15 MiB | <6 MiB binary | Not in `apk`; no raw ARM64 tarball (build with Cargo or extract static binary from `arm64` OCI image). | Minimal SQLite-backed URL shortener designed for <15 MiB RAM. |

### Passwords, Chat, S3 Object Storage & Static Sites (Rust)

| App | Repo | Approx. Idle RAM | Binary / Installed Size | Alpine 3.25 `aarch64` / Release Availability | Notes |
| :--- | :--- | :--- | :--- | :--- | :--- |
| **Vaultwarden** | [dani-garcia/vaultwarden](https://github.com/dani-garcia/vaultwarden) | 15–25 MiB | 19.4 MiB (`apk`) | `apk add vaultwarden vaultwarden-openrc` (`v3.25/community`). | Bitwarden-compatible server with SQLite. **NAND warning:** `vaultwarden-web-vault` is **165.8 MiB** installed; either omit it (Bitwarden mobile/browser/desktop apps only need the API) or move the web vault to USB 3.0. |
| **Tuwunel** | [matrix-construct/tuwunel](https://github.com/matrix-construct/tuwunel) | 25–60 MiB | 31.3 MiB (`edge/testing`) | `apk add tuwunel@testing` (`edge/testing`). GitHub releases are `gnu`, so use Alpine `apk`. | Active Rust Matrix homeserver (official successor to `conduwuit`; replaces older `conduit` in `v3.25/community`). Keep federation small to stay under 80 MiB RAM. |
| **Garage** | [deuxfleurs-org/garage](https://github.com/deuxfleurs-org/garage) | 20–50 MiB | 19.5 MiB (`apk`) | `apk add garage` (`v3.25/community`). | Lightweight S3-compatible object store in Rust. Pairs well with USB 3.0 storage as a local `restic` or static-site backend. |
| **Zola** | [getzola/zola](https://github.com/getzola/zola) | 0 MiB idle (CLI) | 32.5 MiB (`apk`) | `apk add zola` (`v3.25/community`). GitHub release is `gnu`, so use `apk`. | Single-binary static site generator; pair output with `nginx` or `darkhttpd`. |
| **mCaptcha** | [mCaptcha/mCaptcha](https://github.com/mCaptcha/mCaptcha) | 10–20 MiB (app only) | Build from source | Not in `apk`; no prebuilt ARM64 musl binary. | Proof-of-work CAPTCHA. Full stack requires Redis/Valkey + PostgreSQL, so better hosted on a VPS unless DBs run elsewhere. |

### Tunnels, Proxies & Reverse Proxies (Rust & Go)

| App | Repo | Lang | Approx. Idle RAM | Binary / Installed Size | Alpine 3.25 `aarch64` / Release Availability | Notes |
| :--- | :--- | :--- | :--- | :--- | :--- | :--- |
| **rathole** | [rathole-org/rathole](https://github.com/rathole-org/rathole) | Rust | 5–15 MiB | 0.98 MiB zip / 3.2 MiB (`apk`) | GitHub `rathole-aarch64-unknown-linux-musl.zip` or `rathole@testing`. | Fast NAT traversal reverse proxy (lower RAM than `frp`). Great for exposing router services via a cheap VPS. |
| **bore** | [ekzhang/bore](https://github.com/ekzhang/bore) | Rust | 3–8 MiB | 1.02 MiB `.tar.gz` / 1.0 MiB (`apk`) | GitHub `aarch64-unknown-linux-musl.tar.gz` or `bore@testing`. | Minimal TCP tunnel with zero config bloat. |
| **shadowsocks-rust** | [shadowsocks/shadowsocks-rust](https://github.com/shadowsocks/shadowsocks-rust) | Rust | 5–15 MiB | 3.9 MiB (`ssserver`) / 4.9 MiB (`sslocal`) | `apk add shadowsocks-rust-ssserver` (`v3.25/community`) or GitHub `aarch64-unknown-linux-musl.tar.xz`. | Very low-CPU encrypted SOCKS5/tunnel proxy. |
| **gost** | [go-gost/gost](https://github.com/go-gost/gost) | Go | 15–30 MiB | 38.4 MiB (`apk`) / 15.3 MiB `.tar.gz` | `apk add gost` (`v3.25/community`) or GitHub `linux_arm64.tar.gz`. | Swiss-army tunnel/proxy (HTTP, SOCKS5, TLS, WebSocket, QUIC, port forwarding). |
| **chisel** | [jpillora/chisel](https://github.com/jpillora/chisel) | Go | 10–20 MiB | 4.2 MiB `.apk` / 4.1 MiB `.gz` | GitHub releases ship `chisel_*_linux_arm64.apk` and static binary directly. | Fast TCP/UDP tunnel over HTTP/WebSocket, SSH-encrypted. |
| **Ferron** | [ferronweb/ferron](https://github.com/ferronweb/ferron) | Rust | 10–20 MiB | 11.0 MiB zip | GitHub `ferron-*-aarch64-unknown-linux-musl.zip` (not in `apk`). | Modern Rust web server and reverse proxy with automatic TLS. |
| **Sōzu** | [sozu-proxy/sozu](https://github.com/sozu-proxy/sozu) | Rust | 10–25 MiB | ~6.5 MiB `.tar.gz` | GitHub releases are `aarch64-unknown-linux-gnu` only (not in `apk`); requires musl build. | Hot-reconfigurable reverse proxy. Use `nginx` or `ferron` unless you specifically need Sōzu's runtime API. |
| **Pingora** | [cloudflare/pingora](https://github.com/cloudflare/pingora) | Rust | Library | N/A | Rust crate only — **not a turnkey binary**. | Framework for building custom Rust proxies; skip unless writing your own proxy service. |
| **nginx / lighttpd / darkhttpd** | Alpine `main` | C | 2–10 MiB | 1.3 MiB / 1.8 MiB / 65 KiB | `apk add nginx` (or `lighttpd` / `darkhttpd`) in `v3.25/main`. | Smallest reverse proxy / static web server baseline on Alpine. (`caddy` is also in `v3.25/community`, 58 MiB installed, ~25–45 MiB RAM.) |

### Git Hosting: `gitea` vs `forgejo` vs `soft-serve` vs `cgit`

| App | Repo | Lang | Approx. Idle RAM | Installed Size | Alpine 3.25 `aarch64` | Verdict |
| :--- | :--- | :--- | :--- | :--- | :--- | :--- |
| **cgit + gitolite** (or **stagit**) | Alpine `main` / `community` | C / Perl | 2–10 MiB | `cgit` 2.5 MiB, `gitolite` 302 KiB, `stagit` 133 KiB | `apk add cgit gitolite` or `apk add stagit` | **Best fit for 512 MiB RAM.** Near-zero idle memory and instant page loads over `nginx` or `lighttpd`. |
| **Forgejo** | [codeberg.org/forgejo/forgejo](https://codeberg.org/forgejo/forgejo) | Go | 80–140 MiB | 108.8 MiB (`apk`) | `apk add forgejo` (`v3.25/community`) | **Usable with caveats.** Community-governed Gitea fork, smaller binary than Gitea, supports SQLite. Install/store data on USB 3.0 + add swap + set `GOMEMLIMIT=100MiB`. |
| **Gitea** | [go-gitea/gitea](https://github.com/go-gitea/gitea) | Go | 90–150 MiB | 148.4 MiB (`apk`) | `apk add gitea` (`v3.25/community`) | **Tight.** Larger binary than Forgejo and same Go memory footprint; prefer Forgejo if you need a GitHub-style web UI. |
| **Soft Serve** | [charmbracelet/soft-serve](https://github.com/charmbracelet/soft-serve) | Go | 20–40 MiB | N/A | Not in `apk` | **Archived** (Oct 2026, read-only). Skip for new deployments. |

### Bonus Low-RAM Services in Alpine 3.25 `aarch64`

- **DNS ad-blocking:** [AdGuardHome](https://github.com/AdguardTeam/AdGuardHome) (`apk add adguardhome`, 33 MiB, ~30–60 MiB RAM) or [blocky](https://github.com/0xERR0R/blocky) (`apk add blocky`, 35 MiB, ~25–45 MiB RAM).
- **Web terminal:** [ttyd](https://github.com/tsl0922/ttyd) (`apk add ttyd`, 253 KiB, ~3–6 MiB RAM).
- **Push notifications:** [ntfy](https://github.com/binwiederhier/ntfy) (`apk add ntfy`, 71 MiB, ~15–30 MiB RAM).
- **Lightweight monitoring:** [Beszel](https://github.com/henrygd/beszel) agent (`apk add beszel`, or 3.9 MiB `arm64` agent binary, ~8–15 MiB RAM).
- **Dashboard:** [Glance](https://github.com/glanceapp/glance) (`glance@testing` or 5.6 MiB `linux-arm64` tarball, ~15–25 MiB RAM).
- **Music streaming:** [Navidrome](https://github.com/navidrome/navidrome) (`apk add navidrome`, 75 MiB, ~30–60 MiB RAM, Subsonic-compatible).

---

## 3. Practical Alpine 3.25 Deployment Tips

### Pinning `edge/testing` Packages Safely

Do **not** add unpinned `edge/testing` globally (it can pull incompatible edge libraries). Tag it as `@testing` in `/etc/apk/repositories`:

```sh
echo "@testing https://dl-cdn.alpinelinux.org/alpine/edge/testing" >> /etc/apk/repositories
apk update
apk add copyparty@testing rathole@testing bore@testing
```

### USB 3.0 Swapfile (Recommended for Thumbnailing & Go Daemons)

```sh
# Assuming USB 3.0 ext4 drive is mounted at /mnt/usb
dd if=/dev/zero of=/mnt/usb/swapfile bs=1M count=512
chmod 600 /mnt/usb/swapfile
mkswap /mnt/usb/swapfile
swapon /mnt/usb/swapfile
```

### Example Combined Memory Budget (All Running Simultaneously)

| Service | Role | Est. Idle RAM |
| :--- | :--- | :--- |
| `copyparty` | Photo gallery, WebDAV phone backup, media server | ~35 MiB |
| `vaultwarden` (API-only, SQLite) | Bitwarden password manager | ~20 MiB |
| `rathole` | Encrypted tunnel to VPS | ~8 MiB |
| `dufs` | Fast LAN static/WebDAV share | ~5 MiB |
| `nginx` | Local TLS reverse proxy | ~8 MiB |
| **Total** | | **~76 MiB** (~125+ MiB free headroom) |
