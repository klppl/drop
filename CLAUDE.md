# CLAUDE.md

This file provides guidance to Claude Code (claude.ai/code) when working with code in this repository.

## What this is

`drop` is a self-hosted file-sharing service: a single Go binary with no external dependencies, fronted by nginx in Docker. Users upload files via `curl` or browser and get back a short URL.

## Commands

```bash
# Build the binary locally
go build -o drop .

# Run locally (DATA_DIR defaults to /data: files in files/, metadata in meta/, log uploads.log)
DATA_DIR=./data go run .

# Run in purge mode (age-expires files on demand)
go run . purge

# Health check (what the Docker HEALTHCHECK runs)
go run . health

# Tests
go vet ./... && go test -race ./...

# Docker (production)
cp .env.example .env
# Edit .env — set UPLOAD_TOKEN and ADMIN_PASSWORD
docker compose up -d --build

# Manually trigger a purge inside the running container
docker compose exec drop /app/drop purge
```

Tests live in `main_test.go` and drive the real handler from `newMux()` against a temp `DATA_DIR`. CI runs them (`.github/workflows/test.yml`).

## Architecture

All code lives in a single file: `main.go` (tests in `main_test.go`). The binary runs as an HTTP server (default port 8080) behind nginx.

**Request flow:**
- `POST /` (multipart) → `handleUpload` — authenticates, validates the extension and checks known file signatures, re-encodes JPEG/PNG/GIF to strip EXIF, writes to a `.upload-*` staging file, then `publishUnique` claims an ID by creating `/data/meta/<name>.json` with `O_EXCL` and hard-links the file into place (never half-written, never without metadata), logs to `/data/uploads.log`. Optional fields: `id_length`, `expires`, `burn`. Response headers: `X-Delete-Token`, `X-Expires`
- `POST /` (urlencoded) → `action=login` / `action=logout` for upload-token browser sessions (body capped at 64 KiB; multipart bodies must never be parsed here, before auth)
- `GET|HEAD /f/<id>.<ext>` → `handleFiles` — serves supported images, video, audio, and plain text inline with range support. Expired files return 404 and are removed. Burn files are full-file downloads claimed by atomic rename into `/data/burn/` on the first non-admin GET
- `DELETE /f/<id>.<ext>` → `handleDelete` — requires `X-Delete-Token` matching the stored sha256 hash
- `GET /healthz` → `handleHealth`
- `GET|POST /admin` → `handleAdmin` — session-based admin panel (list/delete files, bulk purge, view log)
- `GET /?sharex` / `GET /?hupl` → `serveShareX` / `serveHupl` — download pre-filled uploader config files (token baked in only for logged-in sessions; upload sessions always get their own token)

**Background goroutines:**
- `startCleaner` runs `cleanOnce` at startup and hourly: expiry purge via `purgeDecay` (retention formula or the uploader's earlier `expires`), `sweepMeta` (orphan metadata, stale burn files), disk-pressure eviction (`evictOldest`) if disk > 90%. Eviction targets 80%, or only 90% when other data on the volume makes 80% unreachable, and evicts nothing if deleting every upload would not get under 90%
- Session/login-fail janitor (every 30 min)

**Storage:**
- Files: `/data/files/<randomID>.<ext>` (4–24 char alphanum IDs); always delete via `removeStored` so metadata goes too. Dotfiles there are staged uploads: never listed or served, swept after 1h
- Metadata: `/data/meta/<name>.json` (`fileMeta`: delete-token hash, expires, burn); missing = zero value
- App tokens: `/data/tokens.json` (plaintext so per-token configs can be re-downloaded; written 0600 via `writeFileAtomic`)
- Log: `/data/uploads.log` (TSV: timestamp, IP, size, original name, stored name)
- Sessions: in-memory `sync.Map` (not persistent across restarts); upload sessions keep the token they logged in with and die when it is revoked

**File retention formula:**
```
days = MIN_FILE_AGE + (MAX_FILE_AGE − MIN_FILE_AGE) × (1 − size ÷ MAX_FILESIZE)²
```

**Security properties to preserve:**
- JPEG/PNG/GIF are decoded to pixels and re-encoded to strip EXIF and active content. WebP and AVIF are stored as uploaded. Admin thumbnails are limited to re-encoded images
- Inline responses use fixed content types, `nosniff`, `X-Frame-Options: DENY`, and a sandboxed CSP that blocks scripts, framing, base URLs, and form submissions. The CSP permits same-origin images for image viewers and same-origin media for audio and video players. Audio and video use `allow-same-origin` so Chrome's built-in player can fetch the file. All inline text is served as `text/plain; charset=utf-8`
- PDF, HEIC, extensions outside the built-in inline list, and burn files are served as `application/octet-stream` attachments with `default-src 'none'; frame-ancestors 'none'; sandbox`
- SVG, HTML, XML are intentionally not in the allowlist (XSS risk)
- Upload token auth checked via `Authorization: Bearer` header, `X-Upload-Token` header, or form field
- Admin password compared with `subtle.ConstantTimeCompare`; login rate-limited per IP (10 failures/hour). `tryLogin` verifies and counts in one locked step, with separate `admin` and `upload` counters so a valid upload token cannot reset admin failures
- Upload-token checks (header or form field) share the `upload` login counter via `checkUploadToken`; a locked-out IP gets 429 before its multipart body is parsed
- `X-Real-IP` (set by nginx from `$remote_addr`) is trusted over `X-Forwarded-For` (client-controlled)
- Decompression-bomb guard: image dimensions checked via `image.DecodeConfig` before full decode (50 MP cap); GIF frames summed by `gifTotalPixels` (200 MP and 10,000-frame caps)
- JPEG/PNG/GIF uploads that fail to decode are rejected
- ShareX/Hupl configs only embed a token for logged-in sessions; anonymous downloads (auth off) get none
- Upload sessions keep their token in memory only, and die when it is revoked
- Rate limits key on `clientIP`, which strips the port from `RemoteAddr`

## Environment variables

| Variable | Default | Notes |
|---|---|---|
| `UPLOAD_TOKEN` | *(empty)* | Required for auth; empty = open uploads |
| `REQUIRE_AUTH` | `true` if token set | Override auth behaviour |
| `UPLOAD_RATE_LIMIT` | `60` | Anonymous uploads/IP/hour (auth off only); `0` = unlimited |
| `MAX_FILESIZE` | `256` | MiB; also update `NGINX_MAX_BODY_MIB` to `MAX_FILESIZE + 2` |
| `NGINX_MAX_BODY_MIB` | `258` | nginx `client_max_body_size`; must stay in sync |
| `TMPFS_SIZE` | `1g` | Docker `/tmp` tmpfs cap (upload spool); ~4 concurrent max-size uploads |
| `MAX_FILE_AGE` | `30` | Days (smallest files) |
| `MIN_FILE_AGE` | `3` | Days (largest files) |
| `ADMIN_PASSWORD` | `changeme` | `/admin` panel password |
| `ADMIN_EMAIL` | `admin@example.com` | Shown on index page |
| `TZ` | `UTC` | Log timestamps |
| `PORT` | `8080` | Listening port |
| `DATA_DIR` | `/data` | Storage root |

## nginx / Docker notes

- nginx uses `envsubst` templating — the active config template is `nginx/templates/default.conf.template`; `nginx/default.conf` is a static fallback
- The `drop` container runs as non-root user `drop`, with `read_only: true` filesystem and a `/tmp` tmpfs (Go multipart temp files) capped by `TMPFS_SIZE` (default `1g`, `noexec,nosuid,nodev`); a full spool returns 503 with `Retry-After`. Use `docker compose run --rm --no-deps --entrypoint id drop` to check the image's UID and GID
- The Docker healthcheck (`--interval=30s`) runs `/app/drop health`, which GETs `/healthz`
