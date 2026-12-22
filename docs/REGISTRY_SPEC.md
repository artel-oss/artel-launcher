# Artel Registry & Release Manifest Spec (v1)

## Problem

Parsing arbitrary GitHub release asset names in the launcher breaks whenever a project changes naming, omits OS/arch, or skips checksums. Calling the GitHub REST API directly from each user's client triggers the 60 req/h unauthenticated rate limit.

## Solution (2 files)

1. **`artel-manifest.json`** — uploaded as a release asset by each product's CI alongside its archives.
2. **`registry.json`** — aggregated static feed hosted on GitHub Pages (e.g. `artel-oss/.github` or `artel-oss/artel-registry`). Built by GitHub Actions on release dispatch or cron.

The launcher performs **one GET request** to `registry.json`.

## Tag & Naming Rules

- Git tags: strict SemVer (`vX.Y.Z`, optional prerelease `vX.Y.Z-alpha.1`).
- Release archives: `<id>-<version>-<os>-<arch>.<zip|tar.gz>`
- Checksums: SHA-256 hex digest embedded inside `artel-manifest.json` (and optionally `*.sha256`).
- Java apps: ship self-contained `jlink`/`jpackage` bundles per OS/arch (like `VodianoyBase`).

## Fields (`registry.json`)

- `schema_version`: integer (`1`).
- `generated_at`: RFC 3339 timestamp.
- `apps[]`:
  - `id`: kebab-case identifier (matches directory name under `apps/`).
  - `name`: display name.
  - `tagline`: short 1-line summary.
  - `repo`: GitHub `owner/repo`.
  - `runtime`: `"native"` | `"bundled-jvm"` | `"jvm"`.
  - `preserve_files[]`: relative paths copied forward across updates (e.g. `pgvc-environments.json`).
  - `default_args[]`: default CLI flags passed on launch.
  - `health_url`: optional local URL (e.g. `http://127.0.0.1:8765`) for web-UI tools.
  - `versions[]`: newest first.
    - `version`: SemVer without leading `v`.
    - `released_at`: RFC 3339 date/time.
    - `notes`: short Markdown release notes (avoids GitHub API fetch on client).
    - `artifacts[]`:
      - `os`: `"windows"` | `"linux"` | `"macos"` | `"any"`.
      - `arch`: `"x64"` | `"arm64"` | `"any"`.
      - `type`: `"zip"` | `"tar.gz"` | `"binary"` | `"jar"`.
      - `url`: direct HTTPS download URL.
      - `sha256`: 64-char lowercase hex digest (nullable only during migration).
      - `size`: size in bytes.
      - `entry`: executable path relative to extracted version folder.
