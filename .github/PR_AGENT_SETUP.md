# PR-Agent Setup

This repository uses [The-PR-Agent/pr-agent](https://github.com/The-PR-Agent/pr-agent) as a GitHub Action (`.github/workflows/pr-agent.yml`), configured by `.pr_agent.toml` and `AGENTS.md`.

## Provider Options

Two LLM providers are wired in. Both API keys are passed to the action, and the model is chosen per run with the `--config.model` comment argument. No repository variable or code change is needed to switch.

| Provider | Model | Default |
| --- | --- | --- |
| OpenCode Go | `opencode_go/deepseek-v4.1-flash` | Yes (`.pr_agent.toml`) |
| OpenRouter | `openrouter/nvidia/nemotron-3.5-super-vl:free` | Per-command override |

### One-time setup (GitHub UI)

Add both API keys under Settings -> Secrets and variables -> Actions -> Secrets:

- `OPENCODE_API_KEY`: OpenCode Go key (create at https://opencode.ai/docs/console/go/)
- `OPENROUTER_API_KEY`: OpenRouter key (create at https://openrouter.ai/settings/keys)

### Switching model per command

Comment on a PR:

```
/review --config.model=openrouter/nvidia/nemotron-3.5-super-vl:free
```

Bare `/review` and automatic runs use the default model from `.pr_agent.toml` (`opencode_go/deepseek-v4.1-flash`). Other overrides work the same way, for example `--config.custom_model_max_tokens=131072` when an OpenRouter `:free` variant reports an unknown context window.

`config.model` is accepted in comment arguments. `config.fallback_models` is host-only and stays in `.pr_agent.toml`, so an overridden model has no fallback chain unless the repo config sets one.

## How It Runs

- Trigger events: `pull_request_target` (opened, reopened, synchronize, ready_for_review, review_requested) and `issue_comment`.
- `pull_request_target` is used so PRs from forks receive repository secrets. PR-Agent fetches the diff through the GitHub API and never checks out PR code in the job.
- The workflow posts an automatic review and description, and listens for comment commands: `/review`, `/describe`, `/ask <question>`.
- Auto-approval and code pushing are not enabled; permissions are `contents: read`, `issues: write`, `pull-requests: write`.

## Configuration Summary

`.pr_agent.toml` sets:

- `pr_code_suggestions.committable_code_suggestions = true`: findings with fixes become inline GitHub suggestions.
- `pr_reviewer.min_finding_confidence = 6` and `num_max_findings = 6`.
- `pr_reviewer.enable_large_pr_chunking = true` with `max_number_of_calls = 4` (roughly 3x calls when chunking triggers on a large diff).
- `pr_reviewer.require_failure_modes`, `require_priority_files`, `require_risk_assessment`, `require_ticket_analysis_review` all `true`.
- `ignore.glob` excludes generated and noise files (`frontend/dist/**`, minified assets, maps, snapshots).
- `config.skip_unchanged_diff = true`: unchanged PR diffs do not re-run automatic `/review` or `/describe`.
- `repo_context_files = ["AGENTS.md"]`: review instructions come from `AGENTS.md` on the default branch.
- `litellm.add_session_id_to_requests = true`: required by OpenCode Go (`x-opencode-session` header).

## Linking Issues

- `.github/pull_request_template.md` requires a `Closes #N` line.
- `pr_reviewer.require_ticket_analysis_review = true` and `config.extract_issue_from_branch = true` make the reviewer compare the diff against the linked issue and flag scope drift.
- `AGENTS.md` instructs reviewers to flag PRs without a linked issue.

## Observability and Cost Controls

Built in, active via `.pr_agent.toml`:

- `output_run_details = true` and `output_run_cost = true`: every generated comment appends model, token counts, wall time, AI call count, and estimated LiteLLM cost.
- `max_model_tokens = 256000`, `large_patch_policy = "clip"`, `skip_unchanged_diff = true`, and the chunking call cap bound token spend per PR.
- `min_finding_confidence = 6` and `num_max_findings = 6` bound output size and noise.

Optional, process-level (set as workflow `env` entries; repository `.pr_agent.toml` cannot set these):

- OpenTelemetry: `OTEL.IS_ENABLED: "true"` plus OTLP exporter settings (`OTEL.EXPORTER_TYPE`, endpoint env vars).
- LiteLLM callbacks (LangSmith, etc.): uncomment `LITELLM.ENABLE_CALLBACKS`, `LITELLM.SUCCESS_CALLBACK`, `LITELLM.FAILURE_CALLBACK`, and set `LITELLM.TURN_OFF_MESSAGE_LOGGING: "true"` so prompts are not forwarded to the callback.
- LiteLLM session grouping: `LITELLM.ADD_SESSION_ID_TO_REQUESTS: "true"` is already set in the workflow; all commands for one PR share a session id in LiteLLM spend logs.

## Optional Cross-Repo Context

Sibling repositories are host-approved only (repository settings cannot widen the allowlist):

1. Uncomment `CONFIG.REPO_CONTEXT_SIBLING_REPOS: '["owner/repo"]'` in `.github/workflows/pr-agent.yml`. Repos must share the owning namespace.
2. Add structured entries to `config.repo_context_files` in `.pr_agent.toml`, for example `{repo_id = "owner/repo", file_path = "AGENTS.md"}`.
3. Limits: `repo_context_max_sibling_files = 5` (hard cap 20), shared `repo_context_max_lines = 500` budget.

Leave this off unless a sibling repo genuinely informs reviews; approved repo content is sent to the LLM provider.

## Local CLI Run

```bash
pip install "pr-agent[github]"
export GITHUB__USER__TOKEN=<github token>
export OPENCODE_API_KEY=<key>   # or OPENROUTER__KEY=<key> and pass --config.model
pr-agent --pr_url https://github.com/cvbutani/RustyFile/pull/<N> review
```

The CLI reads `.pr_agent.toml`; `model` there defaults to OpenCode Go. Override with the `CONFIG.MODEL` environment variable or a config override when using OpenRouter locally.

## Troubleshooting

- `MissingSessionID` from OpenCode Go: `litellm.add_session_id_to_requests` must be `true` (set in both `.pr_agent.toml` and workflow env).
- Timeouts on large PRs with `deepseek-v4.1-flash`: the upstream docs note this model can stream reasoning for over 10 minutes. Pass `--config.reasoning_effort=none` with `/review`, or switch the command to the OpenRouter model.
- Unknown token limit for `openrouter/nvidia/nemotron-3.5-super-vl:free`: pass `--config.custom_model_max_tokens=<context window>` with `/review`.
- Action silently skips re-pushes: `config.skip_unchanged_diff = true` skips only when the diff is unchanged since the last successful run; a new diff triggers a review.
