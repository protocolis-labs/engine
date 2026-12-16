import { createReadStream } from 'node:fs';
import { createInterface } from 'node:readline';
import path from 'node:path';
import { normalizeDriveMode } from './apc-capability-profile.mjs';
import { DRIVE_POLICY_REASONS } from './apc-lever-policy.mjs';
import { DRIVE_RULE_REASONS, MODEL_RULES } from './apc-capability-model-rules.mjs';

const classes = new Set(['strong', 'standard', 'light', 'unknown']);
const sources = new Set(['harness', 'bridge-call', 'bridge-session', 'env-scoped', 'env', 'settings',
  'inherited', 'self-report', 'response', 'veto', 'quarantine', 'none']);
const bindings = new Set(['arm', 'lease', 'call', 'asserted', 'shared']);
const provenances = new Set(['harness', 'bridge-call', 'bridge-session', 'env-scoped', 'env', 'settings', 'inherited', 'self-report', 'none']);

// Closed vocabularies come from the emitters, never from a reply's spelling.
const reasons = new Set([...Object.values(DRIVE_POLICY_REASONS), ...Object.values(DRIVE_RULE_REASONS)]);
const ruleIds = new Set(MODEL_RULES.map(row => row.id));
const choiceSource = source => source === 'caller' || MODEL_RULES.some(row => source === `rule:${row.id}`);
const ordinal = value => Number.isSafeInteger(value) && value >= 0 ? value : null;

export function projectDriveChoice(value) {
  const mode = normalizeDriveMode(value?.mode);
  if (!mode) return null;
  const choice = { mode };
  if (value.reason !== undefined) choice.reason = reasons.has(value.reason) ? value.reason : null;
  if (value.evidence !== undefined) choice.evidence = Array.isArray(value.evidence)
    && [...value.evidence].every(id => ruleIds.has(id)) ? [...value.evidence] : null;
  return choice;
}

export function projectDriveHandshake(hello, { now = Date.now } = {}) {
  const handshake = {};
  if (hello?.modeChoice !== undefined) handshake.modeChoice = projectDriveChoice(hello.modeChoice);
  // The current owner has no string protocol tag. Only numeric protocol/ordinal
  // values are meaningful here; a future string tag must use its defining constant.
  for (const field of ['protocol', 'version', 'sequence', 'number']) {
    if (hello?.[field] !== undefined) handshake[field] = ordinal(hello[field]);
  }
  // A reply's time is untrusted even if it parses as ISO. Stamp with our clock.
  if (hello?.at !== undefined) handshake.at = new Date(now()).toISOString();
  return handshake;
}

// The transient transport additionally needs success, choice provenance and
// the availability retry choice. None belongs in retained revocation evidence.
export function projectDriveHello(hello) {
  const wire = projectDriveHandshake(hello);
  wire.ok = hello?.ok === true;
  for (const field of ['modeChoice', 'routedModeChoice']) {
    const choice = projectDriveChoice(hello?.[field]);
    if (!choice) continue;
    if (hello[field].source !== undefined) choice.source = choiceSource(hello[field].source) ? hello[field].source : null;
    if (['short', 'medium', 'long'].includes(hello[field].complexity)) choice.complexity = hello[field].complexity;
    wire[field] = choice;
  }
  return wire;
}

// Revocation is independent of capability admission, including quarantine.
function projectDriveRevocation(value) {
  if (value?.reason !== 'owner_revoked' || !value.handshake || typeof value.handshake !== 'object') return null;
  return { reason: 'owner_revoked', handshake: projectDriveHandshake(value.handshake) };
}

// The single allowlist used by passive status and offline reports. Never copy
// command content, marker values, arbitrary diagnostic fields or model strings.
export function projectCapabilityRow(input, { current = true } = {}) {
  const row = input?.capability ?? input;
  if (!row || typeof row !== 'object') return null;
  const caller = row.caller ?? row.collision?.caller;
  const p = (current ? row.current ?? row.profile : row.profile ?? row.current)
    ?? (row.collision ? { class: 'unknown', boundBy: 'quarantine', binding: row.binding,
      provenance: row.provenance, mode: row.mode, epoch: row.epoch, ambiguous: true } : null);
  if (!/^[a-f0-9]{64}$/u.test(caller ?? '') || !p || !classes.has(p.class) || !sources.has(p.boundBy)
    || !Number.isSafeInteger(p.epoch) || p.epoch < 0) return null;
  const driveRevocation = projectDriveRevocation(row.driveRevocation);
  const modeChoice = projectDriveHello({ modeChoice: row.modeChoice }).modeChoice;
  return { caller, class: p.class, boundBy: p.boundBy,
    ...(driveRevocation ? { routing: 'revoked', driveRevocation } : {}),
    ...(bindings.has(p.binding) ? { binding: p.binding } : {}),
    ...(p.provenance === null || provenances.has(p.provenance) ? { provenance: p.provenance } : {}),
    epoch: p.epoch, ...(p.mode === 'ARM' || p.mode === 'PRODUCT' ? { mode: p.mode } : {}), ambiguous: p.ambiguous === true,
    ...((p.ambiguous !== true || modeChoice?.source === 'caller') && modeChoice && choiceSource(modeChoice.source)
      ? { modeChoice } : {}) };
}

async function visitJournal(file, visit) {
  const input = createReadStream(file, { encoding: 'utf8' });
  const lines = createInterface({ input, crlfDelay: Infinity });
  try {
    for await (const line of lines) {
      let row;
      try { row = JSON.parse(line); } catch { continue; }
      visit(row?.capability ?? row);
    }
  } catch { /* optional diagnostics never prevent status or explanation */ }
  finally { lines.close(); input.destroy(); }
}

export async function readCapabilityStatus(sessionDirectory) {
  if (typeof sessionDirectory !== 'string' || !path.isAbsolute(sessionDirectory)) return [];
  const callers = new Map();
  await visitJournal(path.join(sessionDirectory, 'journal.jsonl'), row => {
    const p = projectCapabilityRow(row);
    if (!p || (callers.get(p.caller)?.epoch ?? -1) > p.epoch) return;
    const previous = { ...callers.get(p.caller) };
    delete previous.modeChoice;
    delete previous.driveRevocation;
    delete previous.routing;
    callers.set(p.caller, { ...previous, ...p });
  });
  return [...callers.values()];
}

export async function explainCapabilityJournals(files) {
  const callers = new Map();
  let replies = 0, unknown = 0, collisions = 0;
  const count = (counts, name) => { counts[name] = (counts[name] ?? 0) + 1; };
  for (const file of files) await visitJournal(file, row => {
    const p = projectCapabilityRow(row, { current: false });
    if (!p) return;
    let report = callers.get(p.caller);
    if (!report) callers.set(p.caller, report = { caller: p.caller, replies: 0, classes: {}, boundBy: {}, binding: {}, highestEpoch: 0, collisions: 0 });
    report.highestEpoch = Math.max(report.highestEpoch, p.epoch);
    if (row.collision) { report.collisions++; collisions++; }
    if (row.kind !== 'reply') return;
    report.replies++; replies++;
    count(report.classes, p.class); count(report.boundBy, p.boundBy); count(report.binding, p.binding ?? 'none');
    if (p.class === 'unknown') unknown++;
  });
  return { callers: [...callers.values()], totals: { callers: callers.size, replies, collisions,
    unknown, unknownShare: replies ? unknown / replies : 0 } };
}
