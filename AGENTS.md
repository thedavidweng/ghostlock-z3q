# ghostlock-z3q

- Run `mise run gate` before every push (`hk.pkl` enforces this on `pre-push`).
- Keep this single root `AGENTS.md`; never add `CLAUDE.md`, `GEMINI.md`, `.cursorrules`, `.windsurfrules`, or `.clinerules`.
- Standards baseline: `thedavidweng/home` (`docs/standards.md`).
- Local adapters: [domain](docs/agents/domain.md) · [issue tracker](docs/agents/issue-tracker.md) · [triage labels](docs/agents/triage-labels.md).
- Skills (reference only; install project-level via `npx skills add <pkg> -a codex`): `mattpocock/skills` (engineering/review), `emilkowalski/skills` (design/UI/motion), `thedavidweng/skills` (maintenance).

## Build

- `make PROJECT=z3q-4.19.113 NDK_TOOLCHAIN=$NDK/toolchains/llvm/prebuilt/darwin-x86_64` (produces `build/z3q-4.19.113/bin/preload.so`).
- `./build.sh` builds for `oplus-4.19.157-perf` with Android NDK.
