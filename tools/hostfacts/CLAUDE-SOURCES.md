# Claude Code hook evidence (local, 2026-10-06)

No network or host launched. Installed binary: `~/.local/lib/node_modules/@anthropic-ai/claude-code/bin/claude.exe`.
Zero-based byte offsets in the installed binary (read as bytes; source/schema strings only):

- 180707731: common `agent_id` is optional, subagent identifier, absent main thread.
- 180708277: effort.level active level after silent downgrade; optional in tool contexts.
- 180711397: SessionStart model optional.
- 180714473: SubagentStart agent_id and agent_type; adjacent SubagentStop schema.
- 180715941: from_model/to_model/source switch fields.
- 180721431: PreToolUse hookSpecificOutput has optional updatedInput, optional permissionDecision. Writer never supplies permissionDecision.

Fixture events are synthetic recorded examples of these schema shapes, not captured conversations. StopFailure error enum additionally follows director's fully supplied HOST-BRIDGE-FACTS (D, vendor hook docs read 2026-10-06).

Unverified: Claude Desktop execution of CLI hooks/updatedInput and status-line availability. No status-line adapter or transcript reader is built. The command hook stdout exception is only the requested structured updatedInput response; lifecycle and unchanged commands emit nothing.

Rewrite boundary: a single command with a literal unquoted `apc`, `apc.mjs`,
`apc.cmd`, or `apc.exe` executable, optionally an absolute/relative literal path
and leading environment assignments. Quotes/backslashes/expansions in the
executable fail closed; compound commands and substitutions are left unchanged.
See [the exact grammar and regression boundaries](README.md#claude-command-grammar).
Agent ids are restricted to shell-safe identity tokens, never interpolated unchecked.
