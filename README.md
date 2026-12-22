# Artel Launcher

Unified desktop launcher for **[Artel OSS](https://github.com/artel-oss)** tools.
Installs, updates, rolls back, starts, and stops Artel applications from a single static `registry.json` feed without hitting GitHub API rate limits.

## Architecture

- **`crates/artel-core`** — platform-independent Rust library:
  - Fetches and caches `registry.json` (1 HTTP request, no GitHub REST API rate limits).
  - Side-by-side versioned storage (`apps/<id>/<version>/`) + `current_version` pointer (safe on Windows, no `Access Denied` on locked `.exe`).
  - SHA-256 verification before extraction.
  - Preserves user config files listed in `preserve_files[]` across updates.
  - PID tracking (`Running` status, `Stop` with graceful termination before force kill).
- **`src-tauri`** — thin Tauri v2 desktop shell exposing `artel-core` commands.
- **`src/`** — lightweight dark card UI (`All apps`, `Installed`, `Install`, `Open`, `Stop`, `Update`, `Uninstall`, `Choose version`, `Launch options`, `Release notes`).
- **`registry/`** — JSON Schema and starter example for `registry.json` / `artel-manifest.json`.
- **`docs/REGISTRY_SPEC.md`** — release contract every `artel-oss` repository should emit.

## Why Apache-2.0

Matches `VodianoyBase` (`Apache License 2.0`) and includes a `NOTICE` file requiring attribution to Artel OSS on redistribution or forks.

## Prerequisites (local build)

- Rust (`rustup`, stable toolchain) — **required for `artel-core` and Tauri backend**
- Windows: Microsoft C++ Build Tools (Desktop development with C++) & WebView2
- Node.js 20+ and npm (already used for Tauri CLI and UI bundling)

## Commands

```powershell
# check Rust library
cargo check -p artel-core

# run launcher in dev mode (after installing Rust)
npm install
npm run tauri dev
```

## License

Licensed under [Apache License 2.0](LICENSE). See [NOTICE](NOTICE).
