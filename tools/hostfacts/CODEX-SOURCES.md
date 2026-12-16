# Codex hostfacts adapter evidence

Read locally on 2026-10-06. No network, host session, or model was launched.
These are binary-schema observations, not end-to-end host execution proof.
No vendor implementation was copied; the adapter and synthetic fixtures are APC code.

## Binaries and versions

- **A / 0.160.0**: `/Applications/ChatGPT.app/Contents/Resources/codex-cli/CodexCLI.app/Contents/MacOS/codex`.
  Version confirmed in adjacent `codex-cli/codex-package.json` (`version`) and binary string at byte 182743806.
- **B / npm 0.154.0**: `~/.local/lib/node_modules/@openai/codex/node_modules/@openai/codex-darwin-arm64/vendor/aarch64-apple-darwin/bin/codex`.
  Version confirmed in `~/.local/lib/node_modules/@openai/codex/package.json` (`version`; Apache-2.0) and binary string at byte 167722577.

Offsets below are zero-based byte offsets in these installed files. Each input
offset points at `{` starting the embedded draft-07 JSON schema; parse one JSON
object from that offset. Fixtures in `tests/fixtures/hostfacts/codex.json` are
synthetic records formed from required fields of A's corresponding schema.

| Input schema | A offset | B offset |
| --- | ---: | ---: |
| PostToolUse | 184925468 | 169544236 |
| PermissionRequest | 184928355 | 169547123 |
| PostCompact | 184932039 | 169550807 |
| PreToolUse | 184933638 | 169552406 |
| PreCompact | 184936933 | 169555701 |
| SessionStart | 184938529 | 169557297 |
| SessionEnd | 184940719 | 169559471 |
| SubagentStart | 184941464 | 169560216 |
| SubagentStop | 184943782 | 169562534 |
| UserPromptSubmit | 184946316 | 169565068 |
| Stop | 184948987 | 169567739 |
| Interrupt | 184951233 | 169569985 |

All twelve schemas were parsed. `model` is required in all eleven non-SessionEnd
inputs and absent from SessionEnd. `turn_id` is required except SessionStart and
SessionEnd. `agent_id` is required in subagent lifecycle inputs and optional in
tool, compact, and prompt-submit inputs. No input schema has an effort property.
The adapter gets effort only from the launcher's `APC_AGENT_EFFORT`, constrained
to the common module's Codex `reasoning-effort` vocabulary. SessionEnd preserves
the prior model. No response model, routing event, retry, limit, or provider error
is exposed in these input schemas; the writer does not infer them.

## Rewrite support and binding limit

PreToolUse output schemas at A **184935001**, B **169553769** include
`hookSpecificOutput.updatedInput`. However, both binaries contain the exact
runtime diagnostic `PreToolUse hook returned updatedInput without permissionDecision:allow`
at A **184924941**, B **169543709**, and reject `permissionDecision:ask` at
A **184925087**, B **169543855**. Thus schema presence is not permission-neutral
rewrite support. This observer does **not** emit `permissionDecision:allow` or
change command inputs. It remains stdout-silent and **session-bound**, using
`session_id`; it does not claim per-agent binding merely because `agent_id` or
`turn_id` is available. This is a known capability limit, not missing effort.

## Registration evidence and remaining uncertainty

Both installed binaries contain the hooks loader filename `hooks.json` beside
event names and `config.toml` (A **184956987**, B **169539101**), hook group
`matcher`/`hooks` fields, and command handler fields `command`, `commandWindows`,
`timeout`, `async`, `statusMessage`, `additionalContextLimit` (A **182921705**,
B **167643671**). Both contain `HookEventsToml` (A **184056318**,
B **167986635**) and `loading hooks from both` (A **181731936**,
B **166596086**), establishing JSON and TOML representations. `hooks/hooks.json`
elsewhere in the binaries is plugin-relative and must not be mistaken for the
user config path.

**U / not verified without executing the host:** these strings alone do not
prove that `$CODEX_HOME/hooks.json` is the user-layer lookup path, nor activation
and trust requirements in either installed build. No owner config was inspected
or altered. A setup writer targeting that conventional path must describe this
registration-path inference and must not claim successful host activation from
a configuration round-trip test.
