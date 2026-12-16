# OpenCode adapter source verification

Verified locally, without network, host launch, model calls, or owner configuration reads.
The source is a new APC implementation; no OpenCode source was copied.

- Installed `~/.config/opencode/node_modules/@opencode-ai/plugin/package.json`:
  version `1.18.4`, license `MIT`.
- `~/.config/opencode/node_modules/@opencode-ai/plugin/dist/index.d.ts:47-55`:
  plugin configuration accepts string entries or `[string, options]`; a plugin is
  an async factory returning hooks. `dist/example.js:2-16` demonstrates the factory.
- Same `index.d.ts:187-199`: `chat.message` supplies `sessionID`, optional selected
  model `{providerID, modelID}`, and optional arbitrary `variant`; output includes
  the resolved user message. `:203-215`: `chat.params` supplies model and session,
  and output includes provider `options`. `:242-248`: `shell.env` supplies optional
  `sessionID` and `callID`, and an environment map to mutate.
- `~/.config/opencode/node_modules/@opencode-ai/sdk/dist/gen/types.gen.d.ts:39-55`:
  user message model has `providerID` and `modelID`; `:1278-1284`: selected Model has
  `id`, `providerID`, and separate API identity. APC records the selected `id`.

The installed `~/.opencode/bin/opencode` (144074210 bytes) contains readable
bundled implementation. These are zero-based byte offsets from a binary read:

| Offset | Verified behavior |
| --- | --- |
| 66078218 | `ShellTool.shellEnv` triggers `shell.env` with the executing session/call IDs and merges its returned env over `process.env`. |
| 66020112 | The session shell path also triggers `shell.env` with session/call IDs before spawning. |
| 65591830, 65733043 | PTY environment paths can omit sessionID; the adapter makes no identity assertion there. |
| 65953147 | `chat.params` receives resolved request options after model, agent, and selected variant merges. |
| 66028745 | `chat.message` receives the selected session/model and resolved user message. |
| 64085493 | `reasoningEffort` provider schema enumerates `none`, `minimal`, `low`, `medium`, `high`, `xhigh`, `max`. |
| 67510598 onward | Variant resolution produces `reasoningEffort`, `reasoning.effort`, `effort`, or `reasoningConfig.maxReasoningEffort` for the corresponding providers. |

APC uses the closed `reasoning-effort` scale above, host `opencode`. Other options,
arbitrary variant names, and numeric thinking budgets yield null effort. No message
content, token usage, provider configuration, credentials, or raw options are stored.
Model and effort remain declarations at this hook point: a later plugin or provider
may change a request. They are not proof of the actual response model.

Binding is `call`, keyed by the exact shell session ID (`agentId` and `hostSession`
both contain that ID), with an independent cache per session. Child IDs cannot
inherit their parent's cached model or effort. Before this plugin has seen a model
for a session, shell env gets empty model/effort values to shadow inherited values.
After plugin restart, a new chat event is required to restore these cached facts.

Limits: no response model, error/retry/limit condition, or subagent activity is
captured by these three hooks. No live-host execution was performed; child-session
separation is established by the source's session binding and offline fixtures.
The optional PTY session ID cannot be strengthened into a per-call identity claim.

Setup file-URL registration is also verified in that binary: byte 72738026
contains the documented `file:///abs/path/plugin.js` config example; 72877331
preserves/resolves file URLs; 72654564 converts a file URL plugin to its path.
The installer supports JSON config; it refuses malformed/commented JSON rather
than rewriting a configuration whose syntax it cannot preserve.
