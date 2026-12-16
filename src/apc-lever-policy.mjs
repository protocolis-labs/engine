// Capability policies are presentation/ergonomics decisions, never authority.
// Keyed deltas and declared class cells; no lever is pre-expanded for every
// caller (D-378). Evidence labels are not measured results.
export const CAPABILITY_CLASSES = Object.freeze(['strong', 'standard', 'light', 'unknown']);
const rows = [
  ['TU-EVAL1', 'The same expression explicitly prefixed with return.', 'eval value/error parity; no changed execution authority'],
  ['TU-OBS1', 'Already visible foreground controls reachable by a bounded describe query.', 'wrong targets; incomplete omission accounting'],
  ['TU-OBS2', 'Visible nearby words reachable by read/find; candidates never establish a match.', 'false found; candidate or coverage overflow'],
  ['TU-OBS3', 'Visible grid row positions and declared totals reachable by extract/read.', 'incorrect final-row claim; virtual-window completeness'],
  ['TU-OBS4', 'Visible frame names, titles and projected addresses reachable by describe/read.', 'wrong frame; raw query disclosure; ambiguous selection'],
  ['describe-deltas', 'A compact difference from a named base view; full:true recovers the full legal view.', 'wrong target; missing base; deltaNotCoping causes sticky full-view downgrade'],
];

// Class-driven adaptation is admitted only for these public observation roots
// and explicit follow-up views. Integrity and account/broker wrapper roots are
// deliberately absent; a nested view must never promote the enclosing request.
export const LEVER_OPERATION_TABLE = Object.freeze({
  'TU-EVAL1': Object.freeze(['eval']),
  'TU-OBS1': Object.freeze(['describe']),
  'TU-OBS2': Object.freeze(['find']),
  'TU-OBS3': Object.freeze(['extract', 'scroll']),
  'TU-OBS4': Object.freeze(['describe', 'find', 'read']),
  'describe-deltas': Object.freeze(['describe']),
});
export const LEVER_FOLLOWUP_ROOTS = Object.freeze(['navigate', 'clickPhrase', 'check', 'fill', 'submit',
  'press', 'back', 'forward', 'search', 'hover', 'scroll', 'refine', 'upload', 'drag',
  'dismiss', 'dismissConsent', 'advance', 'eval']);
const followupViews = Object.freeze(['describe', 'read', 'extract', 'find']);
function admittedOperation(id, command) {
  if (command === null || typeof command !== 'object' || command.identityId !== undefined) return false;
  const allowed = LEVER_OPERATION_TABLE[id];
  if (allowed.includes(command.op)) return true;
  if (!LEVER_FOLLOWUP_ROOTS.includes(command.op)) return false;
  const then = command.then === true ? 'describe' : command.then;
  const view = typeof then === 'string' ? then : then && typeof then === 'object'
    ? followupViews.find(name => Object.hasOwn(then, name)) : null;
  return followupViews.includes(view) && allowed.includes(view);
}

export const BOOLEAN_REQUEST_LEVERS = Object.freeze({ autoreturn: 'TU-EVAL1', more: 'TU-OBS1', near: 'TU-OBS2',
  positions: 'TU-OBS3', frames: 'TU-OBS4' });
function requestLeverOptOuts(command) {
  if (!command || command.identityId !== undefined) return new Set();
  return new Set(Object.entries(BOOLEAN_REQUEST_LEVERS).filter(([option, lever]) =>
    command[option] === false && LEVER_OPERATION_TABLE[lever].includes(command.op)).map(([, lever]) => lever));
}

// Options select an existing treatment for this request, without declaring identity.
export function requestLeverOptions(command) {
  const selected = new Set();
  if (!command || command.identityId !== undefined) return selected;
  const { op } = command;
  if (op === 'eval' && command.autoreturn === true) selected.add('TU-EVAL1');
  if (op === 'describe' && (command.more === true || command.full === 'controls')) selected.add('TU-OBS1');
  if (op === 'find' && (command.near === true || typeof command.near === 'string')) selected.add('TU-OBS2');
  if (['scroll', 'extract'].includes(op) && command.positions === true) selected.add('TU-OBS3');
  if (['read', 'describe', 'find'].includes(op) && command.frames === true) selected.add('TU-OBS4');
  if (op === 'describe' && command.delta === true) selected.add('describe-deltas');
  return selected;
}

// D-378: TU-EVAL1, TU-OBS1, TU-OBS3 and TU-OBS4 have no cell in any class, so
// they are request-only for every caller, as TU-OBS2 is for undeclared ones:
// autoreturn, more, positions and frames select them for one request (or, kept
// true, for later ones).
const keyedDeltas = Object.freeze({ on: true, evidence: 'C1: per-agent key; deltaNotCoping recovery' });
const fixed = Object.fromEntries(CAPABILITY_CLASSES.map(cls => [cls, {
  'describe-deltas': keyedDeltas,
}]));
// V1: the first class treatment remains provisional on the declared benchmark.
// The one list of declarations a product condition may act on: this cell's, and the
// model rules' (src/apc-capability-model-rules.mjs).
export const DECLARED_ADMITS = Object.freeze([
  Object.freeze({ provenance: 'harness', binding: 'arm' }),
  Object.freeze({ provenance: 'bridge-call', binding: 'call' }),
]);
fixed.strong['TU-OBS2'] = { on: true, evidence: 'pending BA-1 D', admits: DECLARED_ADMITS };
for (const row of Object.values(fixed)) {
  for (const cell of Object.values(row)) { cell.admits?.forEach(Object.freeze); if (cell.admits) Object.freeze(cell.admits); Object.freeze(cell); }
  Object.freeze(row);
}
export const LEVER_POLICY_TABLE = Object.freeze(fixed);
const capabilityClass = profile => CAPABILITY_CLASSES.includes(profile?.class)
  ? profile.class : 'unknown';
export const STATEFUL_BINDINGS = Object.freeze(['asserted', 'arm', 'lease', 'call']);
export function declarationAdmitted(profile, admits = DECLARED_ADMITS) {
  if (profile?.ambiguous === true) return false;
  // V5: a keyed PRODUCT environment declaration exercises the same class
  // cells as that declaration in the harness. Keep its real provenance and
  // binding in the profile/journal; this equivalence grants no state or authority.
  const productEnvironment = profile?.mode === 'PRODUCT'
    && ['env', 'env-scoped'].includes(profile?.provenance)
    && ['asserted', 'lease'].includes(profile?.binding);
  return profile?.declared === true && admits?.some(pair =>
    pair.provenance === profile?.provenance && pair.binding === profile?.binding
    || productEnvironment && pair.provenance === 'harness' && pair.binding === 'arm') === true;
}
function admittedCell(cell, profile, stateful) {
  if (!cell || cell.on !== true) return false;
  if (profile?.ambiguous === true) return false;
  // A key licenses deltas, independent of class or provenance.
  if (stateful) return STATEFUL_BINDINGS.includes(profile?.binding);
  return declarationAdmitted(profile, cell.admits);
}

// Retained export for source compatibility; injected masks cannot alter the landing.
export function loadLeverPolicy() { return LEVER_POLICY_TABLE; }

// Orchestration lever: selects an existing mode, never changes its implementation.
// Explicit caller choice stands above a measured rule, as request options do.
export const DRIVE_POLICY_REASONS = Object.freeze({ caller: 'explicit caller mode',
  unavailable: 'routed Fast unavailable (no chooser)' });
export function resolveDriveMode(profile, ruled, { gearbox = false } = {}) {
  if (profile?.driveMode) return Object.freeze({ mode: profile.driveMode, source: 'caller',
    reason: DRIVE_POLICY_REASONS.caller, ...(profile.complexity ? { complexity: profile.complexity } : {}),
    ...(gearbox && profile.driveMode === 'auto' && ruled?.gearPolicy ? { gearPolicy: ruled.gearPolicy, gearPolicySource: ruled.gearPolicySource } : {}) });
  if (gearbox && ruled?.gearPolicy) return Object.freeze({ ...ruled.driveMode, gearPolicy: ruled.gearPolicy,
    ...(ruled.driveMode?.mode === 'auto' ? { gearPolicySource: ruled.gearPolicySource } : {}) });
  return ruled?.driveMode ?? null;
}

export const LEVER_REGISTRY = Object.freeze(rows.map(([id, legalReach, kills]) => Object.freeze({
  id, direction: 'unlock', scope: 'request', stateful: id === 'describe-deltas', legalReach,
  operations: LEVER_OPERATION_TABLE[id],
  kills: Object.freeze([kills, 'R-A byte equality; per-class measured success/bytes regression']),
  enabledFor(profile, command) {
    return admittedOperation(id, command) && admittedCell(LEVER_POLICY_TABLE[capabilityClass(profile)]?.[id], profile, id === 'describe-deltas');
  },
})));

// `ruled` (MODELRULES32): the session's model rule choices, { [lever]: { on, rule } }. A choice takes the class cell's
// place and nothing else: the lever's operation scope, a request option and the coping breaker all stand above it.
export function resolveLeverDecisions(profile, command, ruled = null) {
  const cls = capabilityClass(profile);
  const requested = requestLeverOptions(command), disabled = requestLeverOptOuts(command);
  return Object.freeze(LEVER_REGISTRY.map(lever => {
    const broken = lever.id === 'describe-deltas' && (profile?.deltaNotCoping === true
      || profile?.demonstrated?.deltaNotCoping === true || profile?.breakers?.deltaNotCoping === true);
    const choice = ruled?.[lever.id];
    const policy = lever.enabledFor(profile, command);
    const chosen = choice ? choice.on === true && admittedOperation(lever.id, command) : policy;
    const standing = requested.has(lever.id) || disabled.has(lever.id) || broken;
    // The rule decided otherwise than the class cell on this request; whether that reached a reply, delivery measures.
    return Object.freeze({ lever: lever.id, enabled: !disabled.has(lever.id) && (requested.has(lever.id) || !broken && chosen),
      trigger: requested.has(lever.id) || disabled.has(lever.id) ? 'request-option' : broken ? 'breaker:deltaNotCoping' : choice ? `rule:${choice.rule}` : `policy:${cls}`, class: cls,
      ...(choice && !standing && policy !== chosen ? { ruleChanged: true } : {}) });
  }));
}

const byteSize = value => Number.isSafeInteger(value) && value >= 0 ? value : null;

// Shadow eligibility uses only observations already present in a control reply.
// Ineligible/unobserved reply structure is false; never run an extra browser read for telemetry.
export function shadowLeverTriggers(command, reply) {
  const triggers = new Map();
  const visit = value => {
    if (!value || typeof value !== 'object') return;
    for (const [id, reason] of value[Symbol.for('apc.lever.reply-shadows')] ?? []) triggers.set(id, reason);
    for (const child of Object.values(value)) visit(child);
  };
  visit(reply);
  const view = reply?.view;
  const observations = [[command?.op, reply], ...(view ? [[view.op, view]] : [])];
  for (const [op, answer] of observations) {
    if (!answer) continue;
    if (op === 'find' && (answer.matches === 0 || answer.found === false)) triggers.set('TU-OBS2', 'shadow:find-miss-near-coverage');
    if (answer.ok === false) continue;
    if (op === 'extract' && Number.isSafeInteger(answer.renderedRows)) triggers.set('TU-OBS3', 'shadow:grid-surface-present');
    if (op === 'scroll' && answer.gridObserved === true) triggers.set('TU-OBS3', 'shadow:grid-surface-present');
    if (['describe', 'find', 'read'].includes(op) && (answer.model?.frames?.length || answer.frames?.length
      || answer.frame !== undefined || answer.hits?.some(hit => hit.frame !== undefined))) triggers.set('TU-OBS4', 'shadow:frames-observed');
    const model = answer.model ?? answer;
    if (op === 'describe' && model.activationsCapped === true) triggers.set('TU-OBS1', 'shadow:foreground-notice-change');
  }
  return triggers;
}

export function leverReplyJournal(decisions, fires, bytes, options = {}) {
  const { delivered = true, triggers = new Map() } = options;
  return decisions.map(decision => ({ lever: decision.lever, fired: delivered === true && fires.has(decision.lever),
    trigger: fires.get(decision.lever) ?? triggers.get(decision.lever) ?? false, class: decision.class,
    bytes: byteSize(bytes),
    ...(Object.hasOwn(options, 'delivered') ? { delivered: delivered === true, prepared: fires.has(decision.lever), deliveredAt: options.deliveredAt ?? null } : {}),
    ...(Object.hasOwn(options, 'wireBytes') ? { wireBytes: byteSize(options.wireBytes) } : {}),
    ...(decision.lever === 'describe-deltas' && Object.hasOwn(options, 'fullRenderBytes')
      ? { fullRenderBytes: byteSize(options.fullRenderBytes), deltaDeliveredBytes: byteSize(options.deltaDeliveredBytes) } : {}) }));
}

// Context-free readers use the explicitly adjudicated unknown row.
export function defaultLeverEnabled(id) {
  const lever = LEVER_REGISTRY.find(row => row.id === id);
  if (!lever) return false; // Implementation absent under the verdict.
  return lever.enabledFor({ class: 'unknown', mode: 'PRODUCT', provenance: 'none', binding: 'shared' }, { op: lever.operations[0] });
}
