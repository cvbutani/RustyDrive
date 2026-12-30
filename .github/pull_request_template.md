<!--
  PR-Agent automatically reviews this PR on open/sync and responds to /review,
  /describe, and /ask <question> comments. See .github/PR_AGENT_SETUP.md.
-->

## Summary

<!-- What changed and why. -->

## Linked Issue

<!-- Required. PR-Agent checks scope against the linked issue. -->

Closes #

## Type of Change

- [ ] Bug fix
- [ ] New feature
- [ ] Refactor
- [ ] Documentation
- [ ] Test-only change

## Risk and Rollback

<!-- Risk level (low/medium/high), user-visible impact, migration or config changes, rollback plan. -->

## Test Plan

<!-- Commands run and scenarios covered. -->

- [ ] `cargo fmt --check`
- [ ] `cargo clippy -- -D warnings`
- [ ] `cargo test`
- [ ] Frontend checks (`pnpm lint`, `pnpm test`, `pnpm build`) if `frontend/` changed

## Checklist

- [ ] Linked issue added above
- [ ] No `.unwrap()` added in request handlers
- [ ] User-supplied paths go through `file_ops::safe_resolve()`
- [ ] New tests added for new behavior
- [ ] Docs updated if config, API, or storage behavior changed
