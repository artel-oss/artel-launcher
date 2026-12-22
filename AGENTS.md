# AGENTS.md — Artel Launcher

Follow all shared organization rules in **[artel-oss/.github/ECOSYSTEM_RULES.md](https://github.com/artel-oss/.github/blob/main/ECOSYSTEM_RULES.md)**.

## Project Identity
- Display name: `Artel Launcher`
- Repository: `artel-oss/artel-launcher`
- License: Apache-2.0 (+ `NOTICE`)

## Build & Verify
- Core tests: `cargo test -p artel-core --test mirror_offline`
- Live E2E (downloads real VodianoyBase): `cargo test -p artel-core --test e2e_live -- --ignored --nocapture`
- Desktop exe (no installer): `npx tauri build --debug --no-bundle`
- Never commit `docs/references/` (gitignored local screenshots) or private updater keys.
