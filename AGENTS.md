# AGENTS.md

Guidance for AI agents and automated reviewers working in this repository. PR-Agent reads this file from the default branch (`master`) as repository context for every command, so keep it accurate and short.

## Project

RustyFile (also referred to as RustyDrive) is a self-hosted file server: a Rust backend (axum, SQLite via `rusqlite`, tokio) with a React + Vite frontend in `frontend/` managed with pnpm. Recent work added RFENC1 chunked AEAD encryption for core file I/O, ranges, shares, TUS staging, copies, WebDAV, and archives.

## Commands

Run these before opening or updating a PR:

```bash
cargo fmt --check
cargo clippy -- -D warnings
cargo test
```

Frontend (from `frontend/`):

```bash
pnpm lint
pnpm test
pnpm build
```

CI (`.github/workflows/ci.yml`) runs the same checks; warnings are errors.

## Code Conventions

- Use `AppError` variants in handlers; never `.unwrap()` in request handlers.
- Access the database through `db::interact(pool, |conn| { ... }).await?`.
- Resolve every user-supplied path with `file_ops::safe_resolve()`. Never build filesystem paths manually.
- Use `tokio::fs` for file I/O; use `spawn_blocking` for CPU-bound or synchronous work.
- Keep layering strict: `src/api/` handlers extract and respond, `src/services/` holds logic, `src/db/` holds queries. Handlers contain no SQL and no filesystem logic.
- Comments only where the "why" is not obvious.
- New database tables: add `migrations/V<n>__<name>.sql`, register it in `run_migrations` in `src/db/mod.rs`, and add a repo module.
- Integration tests live in `tests/` and use the `TestApp` helper; each test gets isolated temp dirs and its own database.

## Review Requirements

- Every PR must link an issue in its description (`Closes #N` or `Fixes #N`). Flag a PR that does not link one, or whose diff does not match the linked issue's scope.
- Report concrete failure modes, security issues, data-loss or corruption risks, and persistence or encryption regressions before style nits.
- Assess overall risk (low/medium/high) and list the files a human should inspect first.
- Include committable suggestions when a finding has a clear fix.
- Minimum finding confidence is 6/10; do not report speculative or stylistic findings.
- Cap at 6 findings per review. Prefer fewer, higher-impact findings.
- Ignore generated and noise files: `frontend/dist/**`, minified assets, source maps, snapshots. Lockfiles, `Cargo.toml`, migrations, and workflow files are in scope and sensitive.
- Large PRs are chunked rather than partially dropped; report when a file was clipped or skipped.

## Security Notes

- All file paths are validated; all downloads set CSP headers; API responses set no-cache.
- Authentication uses JWT middleware (`src/api/middleware/auth.rs`); protected routes need `route_layer(middleware::from_fn_with_state(state, require_auth))`.
- Crypto code (RFENC1) and key management are security-critical. Review changes there for nonce reuse, key handling, and downgrade paths.

## Pull Requests

- Use Conventional Commits (`feat:`, `fix:`, `refactor:`, `test:`, `docs:`).
- Fill out `.github/pull_request_template.md`, including the linked issue and test plan.
- PR-Agent commands can be invoked by commenting on a PR: `/review`, `/describe`, `/ask <question>`. Override the model per command with `--config.model=...`, for example `/review --config.model=openrouter/nvidia/nemotron-3.5-super-vl:free`.
