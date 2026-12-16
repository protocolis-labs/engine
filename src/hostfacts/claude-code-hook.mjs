#!/usr/bin/env node
// Schema provenance: tools/hostfacts/CLAUDE-SOURCES.md. Protocol JSON only on rewrite.
import { pathToFileURL } from 'node:url';
import { writeFacts, runHook, identity, effortValue } from './common.mjs';
const events = new Set(['SessionStart', 'PostModelSwitch', 'PreToolUse', 'SubagentStart', 'SubagentStop', 'StopFailure']);
const errors = new Set(['rate_limit', 'overloaded', 'authentication_failed', 'oauth_org_not_allowed', 'account_on_hold', 'billing_error', 'invalid_request', 'model_not_found', 'server_error', 'max_output_tokens', 'cloud_credential_error', 'unknown']);
// Deliberately small shell grammar: one simple command, literal executable.
// Quoting is supported in assignments/arguments, never in the executable word.
export function tagApcCommand(command, id) {
  if (!identity(id) || typeof command !== 'string' || command.includes('APC_CONSUMER_ID=') || /[\r\n]/.test(command)) return command;
  const words = [];
  let quote = null, word = '';
  for (const c of command) {
    if (c === quote) { quote = null; word += c; continue; }
    if (!quote && (c === "'" || c === '"')) { quote = c; word += c; continue; }
    if (quote !== "'" && /[\\$`]/.test(c)) return command;
    if (!quote && /[;|&<>(){}#]/.test(c)) return command;
    if (!quote && /[ \t]/.test(c)) { if (word) words.push(word); word = ''; }
    else word += c;
  }
  if (quote) return command;
  if (word) words.push(word);
  let i = 0;
  while (/^[A-Za-z_][A-Za-z0-9_]*=/.test(words[i] ?? '')) i++;
  const executable = words[i] ?? '';
  if (!/^[A-Za-z0-9_./:+-]+$/.test(executable) || !/^(?:.*\/)?apc(?:\.mjs|\.cmd|\.exe)?$/.test(executable)) return command;
  return `APC_CONSUMER_ID=${id} ${command}`;
}
export function handleClaude(event, options = {}) {
  const name = event.hook_event_name;
  if (!events.has(name) || !identity(event.session_id)) return;
  if (name === 'PreToolUse' && event.tool_name !== 'Bash') return;
  const lifecycle = name === 'SubagentStart' || name === 'SubagentStop';
  const agentId = lifecycle ? null : identity(event.agent_id);
  const command = event.tool_input?.command;
  const tagged = name === 'PreToolUse' ? tagApcCommand(command, agentId) : command;
  // Only this agent's key is merged; absence of its own model stays null.
  // Never obtain host/model from inherited environment or the parent record.
  const patch = { host: 'claude-code', hostSession: event.session_id, agentId, binding: agentId ? 'call' : 'session' };
  if (name === 'SessionStart') Object.assign(patch, { resetActivity: true, requestModel: event.model ?? null, epoch: 0, responseModel: null, lastSwitch: null, effort: null, condition: null, subagentActive: false });
  if (name === 'PostModelSwitch') Object.assign(patch, { requestModel: event.to_model, responseModel: null, effort: null, lastSwitch: { from: event.from_model, to: event.to_model, source: event.source, at: new Date().toISOString() } });
  if (name === 'PreToolUse') patch.effort = effortValue('claude-code', 'claude-effort', event.effort?.level);
  if (lifecycle) patch.activity = { agentId: identity(event.agent_id), delta: name === 'SubagentStart' ? 1 : -1 };
  if (name === 'StopFailure') patch.condition = { lastError: errors.has(event.error_type) ? event.error_type : 'unknown', at: new Date().toISOString() };
  const facts = writeFacts(patch, options);
  if (facts && tagged !== command) return { hookSpecificOutput: { hookEventName: 'PreToolUse', updatedInput: { ...event.tool_input, command: tagged } } };
}
if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) await runHook(handleClaude, { protocolOutput: true });
