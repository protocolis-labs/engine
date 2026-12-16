# Hermes observer evidence

Inspected locally on 2026-10-06, without running Hermes or making requests.
All source paths below are relative to
`~/System Tools/Hermes Runtime/hermes-agent/`.

- `LICENSE:1-21` is the MIT License, copyright 2025 Nous Research. The new
  observer is independently implemented; only the callback registration and
  fail-open observer pattern is reused from
  `plugins/observability/langfuse/__init__.py:994-1044`. No Langfuse imports,
  content-capture code, dependencies or other host source are copied.
- `agent/turn_api_request.py:42-89` emits `pre_api_request` with `session_id`,
  selected `model`, and `request`. `agent/api_request_hooks.py:135-141` proves
  `request` is `{method: "POST", body: api_kwargs}`. Only selected model and
  recognized effort tokens from that body cross the bridge; messages, system
  prompts, tool inputs, URLs, usage and error messages never do.
- `agent/reasoning_effort.py:25-28` names the widest supported wire vocabulary:
  `none|minimal|low|medium|high|xhigh|max`. The adapter calls this closed
  vocabulary `hermes-wire`. `ultra` is explicitly internal, not a wire level.
  `agent/transports/chat_completions.py:507-540` uses `reasoning_effort` and
  `extra_body.reasoning.effort`; `agent/transports/codex.py:588-599` uses
  `reasoning.effort`; `agent/anthropic_adapter.py:576-592` uses
  `output_config.effort`. A budget, absent/truncated request, unknown token,
  or unrecognized provider shape produces null. No budget-to-level guess.
- `agent/turn_response_intake.py:58-103` emits `post_api_request` with
  `response_model`. The observer records it verbatim; only the engine reader
  may apply the downgrade-only policy. This is not proof of reasoning actually
  delivered or that every backend reports a response model.
- `agent/api_request_hooks.py:161-203` emits `api_request_error` with
  `status_code` and `retry_count`. These map to string `condition.lastError`
  and integer `condition.retry`; there is no permitted status_code field in
  hostfacts v1. `condition.limitPct` is null. Exception text is discarded.
- `tools/delegate_tool.py:344-352` and
  `tools/delegate_tool_results.py:363-373` emit `subagent_start` and
  `subagent_stop` with `parent_session_id` and `child_session_id`. An in-memory
  per-parent child set handles overlapping children. No child goal, summary,
  tool history or role is serialized.
- `tools/environments/local.py:224-241` injects context-local session variables
  into each command; `gateway/session_context.py:44,82-92` includes and binds
  `HERMES_SESSION_ID`. `tools/environments/base_session_env.py:12-29` excludes
  those variables from shared shell snapshots to prevent stale identities.
  Event `session_id` (or `parent_session_id`) is authoritative in the observer;
  process `HERMES_SESSION_ID` is only its fallback. APC hashes that session id.

The observed API events have task/turn/request identifiers, but no per-agent
consumer id propagated to commands. A parent's `subagent_start` has
`child_subagent_id`, but that does not prove a matching APC consumer binding.
This installed version therefore writes **session binding**, `agentId: null`;
it never relabels a task or turn id as an agent id. Per-agent call binding is
unverified and unsupported in this adapter version. Child sessions still have
their own session keys. Limit percentage, actual delivered effort and a
provider model-switch reason cannot be supplied. Model changes can be inferred
by the shared writer, but no `lastSwitch.source` may claim a host event.

## Opt-in installation contract

`hermes_cli/plugins_discovery.py:100-115,118-157,165-194` verifies user plugins
under `get_hermes_home()/plugins`, a `plugin.yaml` manifest, and the
`plugins.enabled` list in config. `plugins.disabled` takes precedence.
`hermes_constants.py:109-114` resolves the home using a context override,
`HERMES_HOME`, then its platform default. Setup operates on the explicit
`HERMES_HOME` or default profile; it does not change another active profile.

Install `plugins/apc-hostfacts-v1/__init__.py` from `hermes_plugin.py`, replacing
the quoted `"__APC_HOSTFACTS_NODE__"` and `"__APC_HOSTFACTS_BRIDGE__"` literals
with JSON-quoted absolute paths to Node and `hermes-hook.mjs`. Install manifest:

```yaml
name: apc-hostfacts-v1
version: "1.0.0"
description: Optional content-free APC host facts
provides_hooks:
  - pre_api_request
  - post_api_request
  - api_request_error
  - subagent_start
  - subagent_stop
```

Append only `apc-hostfacts-v1` to `plugins.enabled`, preserving other entries.
Do not silently remove an existing explicit disable. Nothing executes on module
import and nothing is installed by default. The registered observers invoke the
local Node bridge with a whitelist-only patch on stdin; stdout is discarded,
stderr is discarded unless `APC_HOSTFACTS_DEBUG=1`, and failures return normally.
No live plugin loading, network or model-call verification was performed.

`tests/fixtures/hostfacts/hermes.json` contains synthetic recorded schema
examples from these emission sites, not captured owner conversations.

Native setup defaults additionally verified at `hermes_constants.py:48-60`:
Hermes home overrides expand variables and `~`; Windows uses LOCALAPPDATA/hermes
(or home/AppData/Local/hermes), Unix uses home/.hermes.
