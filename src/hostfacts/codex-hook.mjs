#!/usr/bin/env node
// apc-hostfacts-v1 — optional, silent Codex observer. See CODEX-SOURCES.md.
import { pathToFileURL } from 'node:url';
import { effortValue, runHook, writeFacts, identity, token } from './common.mjs';

export const CODEX_EVENTS = Object.freeze([
  'SessionStart', 'SessionEnd', 'PreToolUse', 'PostToolUse',
  'PermissionRequest', 'PreCompact', 'PostCompact', 'UserPromptSubmit',
  'SubagentStart', 'SubagentStop', 'Stop', 'Interrupt',
]);

export async function handleCodexHook(input, options = {}) {
  const env = options.env ?? process.env;
  if (!input || typeof input !== 'object' || Array.isArray(input)) return;
  const event = input.hook_event_name;
  if (!CODEX_EVENTS.includes(event)) return;
  if (typeof input.session_id !== 'string' || !input.session_id.trim()) return;
  const lifecycle = event === 'SubagentStart' || event === 'SubagentStop';
  const agentId = lifecycle ? null : identity(input.agent_id);
  // Missing child model means unknown, never the parent session or inherited env.
  // Lifecycle model fields describe the parent, not the named child.
  if (!agentId && event !== 'SessionEnd' && !token(input.model)) return;
  const update = {
    host: 'codex', hostSession: input.session_id, agentId, binding: agentId ? 'call' : 'session',
    effort: effortValue('codex', 'reasoning-effort', env.APC_AGENT_EFFORT),
  };
  if (event !== 'SessionEnd' && token(input.model)) update.requestModel = input.model;
  if (event === 'SessionStart') Object.assign(update, { resetActivity: true, subagentActive: false });
  if (event === 'SubagentStart' || event === 'SubagentStop') update.activity = { agentId: identity(input.agent_id), delta: event === 'SubagentStart' ? 1 : -1 };
  // Do not copy turn_id, prompt, tool input, transcripts, usage, or errors.
  // Although updatedInput exists, both installed runtimes require an explicit
  // permissionDecision:allow with it. An observer must not grant tool approval.
  return writeFacts(update, options);
}

if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) {
  await runHook(handleCodexHook);
}
