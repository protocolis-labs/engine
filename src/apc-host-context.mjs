import { createHash } from 'node:crypto';

// Names only in diagnostic output. Values are envelope-private, never log data.
// APC_HOST/APC_HOST_SESSION are an explicit integration fallback. Native
// markers identify host context only and never anchor model capability.
export const HOST_MARKERS = Object.freeze([
  { host: 'claude-code', markers: ['CLAUDECODE', 'CLAUDE_CODE_SESSION_ID', 'CLAUDE_CODE_CHILD_SESSION', 'CLAUDE_CODE_ENTRYPOINT', 'CLAUDE_EFFORT', 'AI_AGENT'],
    markerValues: { AI_AGENT: ['claude-code'] }, markerPrefixes: { AI_AGENT: ['claude-code_', 'claude-code/'] }, subagentMarkers: ['CLAUDE_CODE_CHILD_SESSION'],
    session: ['CLAUDE_CODE_SESSION_ID'], effort: ['CLAUDE_EFFORT'],
    source: '~/.local/lib/node_modules/@anthropic-ai/claude-code/bin/claude.exe bundled JS: Y1e exports session/child/effort markers; Uxn checks AI_AGENT prefixes (inspected 2026-10-06)',
    note: 'CLAUDE_CODE_CHILD_SESSION is the constant 1 in Y1e, not a per-agent id; never use it to claim subagent isolation.' },
  { host: 'codex', markers: ['CODEX_SESSION_ID', 'CODEX_THREAD_ID', 'CODEX_VERSION', 'CODEX_PERMISSION_PROFILE', 'CODEX_SANDBOX'],
    session: ['CODEX_THREAD_ID', 'CODEX_SESSION_ID'], version: ['CODEX_VERSION'],
    source: 'https://github.com/openai/codex/blob/main/codex-rs/core/src/exec_env.rs:13-20,41-50 and protocol/src/shell_environment.rs:6-7,140-160; local source census Project Support/war-room-2026-10-02-model-aware/evidence/R2.md:150; exact names corroborated in installed @openai/codex-darwin-arm64 vendor binary (2026-10-06)' },
  { host: 'opencode', markers: ['OPENCODE', 'OPENCODE_CLIENT'], markerValues: { OPENCODE_CLIENT: ['acp'] }, session: [],
    source: '~/.opencode/bin/opencode bundled JS: global yargs middleware exports OPENCODE=1 (offset 65316329), ShellTool inherits env (66078292); ACP handler exports OPENCODE_CLIENT=acp (65304950) (inspected 2026-10-06)',
    todo: 'OPENCODE_CLIENT alone is verified only for ACP; cli is a read default, not an export. OPENCODE=1 is verified for run/TUI. No native session marker; use APC_HOST_SESSION.' },
  { host: 'hermes', markers: ['HERMES_AGENT', 'HERMES_SESSION_ID'], session: ['HERMES_SESSION_ID'],
    subagentMarkers: ['HERMES_DELEGATED_CHILD_CONTEXT'],
    source: 'Hermes tools/environments/base_session_env.py:132,147; agent/delegation_context.py:20,34-43; verified host census 2026-10-06 (CAPABILITY-DESIGN-OPUS-2026-10-06.raw.md §4)',
    note: 'HERMES_AGENT marks the host, not a unique agent. Session markers alone do not claim per-agent isolation.' },
  { host: 'goose', markers: [], session: [],
    source: 'APC v2 host census 2026-10-06; no local vendor documentation/source verified',
    todo: 'Verify native Goose marker exports from vendor documentation/source before adding names.' },
  { host: 'gemini-cli', markers: [], session: [],
    source: 'APC v2 host census 2026-10-06; no local vendor documentation/source verified',
    todo: 'Verify native Gemini CLI marker exports from vendor documentation/source before adding names.' },
  { host: 'cursor', markers: ['CURSOR_AGENT'], session: [],
    source: '~/.local/share/cursor-agent/versions/2026.01.23-916f423/index.js: executor.execute env CURSOR_AGENT:1 (inspected 2026-10-06)',
    todo: 'No verified session or per-agent export; do not guess CURSOR_TRACE_ID.' },
  { host: 'apc-harness', markers: ['APC_HARNESS_PROTOCOL'], session: ['H2H_OWNER_ROOT'], version: ['APC_HARNESS_PROTOCOL'],
    source: 'Research/head-to-head-2026-09-25/harness/ab_run_support.py:264-268 exports protocol and per-tag/pass/chunk owner root; shell_agent_v3.py:90 inherits environment',
    note: 'Owner root plus APC session label identifies caller lifetime; APC_HOST_SESSION is an explicit integration fallback.' },
].map(row => Object.freeze({ ...row, markers: Object.freeze(row.markers), session: Object.freeze(row.session),
  agent: Object.freeze(row.agent ?? []),
  ...(row.subagentMarkers ? { subagentMarkers: Object.freeze(row.subagentMarkers) } : {}),
  ...(row.markerValues ? { markerValues: Object.freeze(Object.fromEntries(Object.entries(row.markerValues).map(([name, values]) => [name, Object.freeze(values)]))) } : {}),
  ...(row.markerPrefixes ? { markerPrefixes: Object.freeze(Object.fromEntries(Object.entries(row.markerPrefixes).map(([name, prefixes]) => [name, Object.freeze(prefixes)]))) } : {}),
  ...(row.version ? { version: Object.freeze(row.version) } : {}), ...(row.effort ? { effort: Object.freeze(row.effort) } : {}) })));

const nonempty = value => typeof value === 'string' && value.trim() !== '';
const bounded = value => nonempty(value) && value.length <= 256;
const first = (env, names = []) => names.map(name => env[name]).find(bounded);
const known = new Set(HOST_MARKERS.map(row => row.host));

export function normalizeHostContext(value) {
  if (!value || typeof value !== 'object' || !known.has(value.host)) return { host: 'unknown' };
  return { host: value.host, ...Object.fromEntries(['version', 'sessionKey', 'agentKey', 'effort', 'declared', 'subagent']
    .filter(key => ['declared', 'subagent'].includes(key) ? value[key] === 'true' : bounded(value[key])).map(key => [key, value[key]])) };
}

export function detectHostContext(env = {}) {
  const declared = nonempty(env.APC_HOST) ? env.APC_HOST : null;
  if (declared !== null && !known.has(declared)) return { host: 'unknown' };
  const matched = HOST_MARKERS.filter(row => row.host === declared || row.markers.some(name => nonempty(env[name])
    && ((!row.markerValues?.[name] && !row.markerPrefixes?.[name])
      || row.markerValues?.[name]?.includes(env[name])
      || row.markerPrefixes?.[name]?.some(prefix => env[name].startsWith(prefix)))));
  if (matched.length !== 1) return { host: 'unknown' };
  const row = matched[0];
  const fields = { sessionKey: first(env, row.session) ?? first(env, ['APC_HOST_SESSION']),
    agentKey: first(env, row.agent), version: first(env, row.version), effort: first(env, row.effort),
    declared: declared === row.host ? 'true' : undefined,
    subagent: row.subagentMarkers?.some(name => Object.hasOwn(env, name)) ? 'true' : undefined };
  return { host: row.host, ...Object.fromEntries(Object.entries(fields).filter(([, value]) => value !== undefined)) };
}

// Host session markers and label fallback are NOT per-agent identities. Subagents
// can inherit both session ids and APC_AGENT_MODEL. Callers should set distinct
// APC_CONSUMER_ID values (every host), or separate lease tokens. A consumer
// id is an assertion, never evidence that a host process is a unique agent.
// Values are hashed here; never journal hostCtx/session/lease marker values.
export function callerKeyOf({ hostCtx, sessionLabel = 'default', consumerId, leaseToken, lease } = {}) {
  if (nonempty(consumerId) && consumerId.length <= 128) return consumerId;
  const digest = parts => createHash('sha256').update(JSON.stringify(parts)).digest('hex');
  const token = bounded(leaseToken) ? leaseToken : bounded(lease) ? lease : null;
  if (token) return `lease:${digest([token, sessionLabel])}`;
  const context = normalizeHostContext(hostCtx);
  if (context.sessionKey) return `auto:${digest([context.host, context.sessionKey, sessionLabel])}`;
  return `label:${digest([sessionLabel])}`;
}

const AGENT_LABELS = Object.freeze({ 'claude-code': 'Claude Code', codex: 'Codex', hermes: 'Hermes', opencode: 'OpenCode' });
// A key is not a name: the openings of known keys, and any run of 20 or more letters and digits that mixes both,
// wherever it stands in the text (History never holds a secret).
const KEY_OPENING = /(?:^|[ ._-])(?:sk|pk|rk|gh[pousr]|github_pat|glpat|xox[a-z]|AKIA|AIza)[_-]?[A-Za-z0-9_-]{8,}/u;
const keyRun = value => (value.match(/[A-Za-z0-9]{16,}/gu) ?? []).some(run => /^[0-9a-f]+$/iu.test(run) || (run.length >= 20 && /[A-Za-z]/u.test(run) && /\d/u.test(run)));
export const validAgentName = value => typeof value === 'string' && value.trim() !== '' && /^[A-Za-z0-9 ._-]{1,64}$/u.test(value)
  && !/^[0-9a-f]{8}-[0-9a-f-]{27,}$/iu.test(value) && !KEY_OPENING.test(value) && !keyRun(value);
// The programs we know by the name they give themselves, whatever version stands behind it ("claude-code/2.1.0/agent").
const knownAgent = value => { const said = /^(claude-code|codex|hermes|opencode)(?:-agent)?(?:[_/ ].*)?$/iu.exec(value ?? ''); return said ? AGENT_LABELS[said[1].toLowerCase()] : null; };
const nameSaid = value => (typeof value === 'string' && value.length <= 256 ? knownAgent(value.trim()) : null) ?? (validAgentName(value) ? value.trim() : null);

// Caller identity is an assertion supplied beside each command. It is bounded,
// never inferred from a path/process, and absent when host marks are ambiguous.
export function declaredAgentName(env = {}) {
  if (env.APC_AGENT_NAME !== undefined) return nameSaid(env.APC_AGENT_NAME);
  const context = detectHostContext(env);
  if (env.AI_AGENT !== undefined) {
    const otherMarker = HOST_MARKERS.some(row => row.markers.filter(name => name !== 'AI_AGENT').some(name => nonempty(env[name])));
    return context.host === 'unknown' && otherMarker ? null : nameSaid(env.AI_AGENT);
  }
  return AGENT_LABELS[context.host] ?? null;
}

export const callerKey = callerKeyOf;
