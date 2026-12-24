import { createHash } from 'node:crypto';

export const CAPABILITY_EVENTS = Object.freeze(['overcapRead', 'help', 'fullView', 'repeatAfterRefusal',
  'overlongFinish', 'deltaNotCoping', 'firstActIndex', 'helpBeforeFirstAct',
  'correctMultiActBatch', 'compactCoping', 'recoveryAfterRefusal', 'malformedCommand', 'malformedBatch']);
// Action names from AGENT_OP_PARAMETERS. Read-only observations never count.
const ACTS = new Set(['navigate', 'identityNavigate', 'clickPhrase', 'fill', 'press', 'check',
  'hover', 'drag', 'scroll', 'back', 'forward', 'eval', 'runFlow', 'submit', 'search', 'refine',
  'upload', 'dispatch', 'dismissConsent', 'dismiss', 'advance']);
const CLIENT_OPS = new Set(['hello', 'status', 'ping', 'recipe']);
const TARGET_ACTS = new Set(['clickPhrase', 'fill', 'press', 'check', 'hover', 'drag', 'upload', 'submit']);
const attributableRefusal = (command, reply) => reply?.ok === false
  && (reply.code === 'invalid_parameters' || reply.code === 'not_found' && TARGET_ACTS.has(command.op));
// Only target references are evidence of using an observation. Typed values,
// key names, URLs and free-form code are not references to observed content.
const REFERENCE_FIELDS = new Set(['phrase', 'label', 'within', 'to', 'targetId', 'nodeId', 'elementId', 'identityId']);
const referencesCompact = (command, text) => Object.entries(command).some(([key, value]) => {
  if (!REFERENCE_FIELDS.has(key) || typeof value !== 'string' || !value.trim()) return false;
  const escaped = value.trim().replace(/[.*+?^${}()|[\]\\]/gu, '\\$&');
  return new RegExp(`(^|[^\\p{L}\\p{N}_])${escaped}($|[^\\p{L}\\p{N}_])`, 'iu').test(text);
});
const ENVELOPE = new Set(['id', 'presentation', 'consumerId', 'agentName', 'clientAgentId', 'invocationId', 'agentModel', 'hostCtx', 'environmentModel', 'settingsModel', 'agentEffort', 'arrivalMotion', 'windowGrow', 'hostfacts', 'metaDropped', 'metadataReasons', 'batchIndex', 'batchSize', 'outputPrefix', 'lease']);
const canonical = value => Array.isArray(value) ? value.map(canonical)
  : value && typeof value === 'object' ? Object.fromEntries(Object.keys(value).sort()
    .filter(key => !ENVELOPE.has(key)).map(key => [key, canonical(value[key])])) : value;
const digest = value => createHash('sha256').update(JSON.stringify(canonical(value))).digest('hex');

// One ledger per caller, owned in memory by one warm owner. It holds observations
// only; model, host, timing, styles, targets and reply text never enter events.
export function createCapabilityLedger() {
  const events = [];
  const counts = Object.fromEntries(CAPABILITY_EVENTS.map(type => [type, 0]));
  let commands = 0, firstActIndex = null, previous = null, previousDescribeUrl = null;
  let deltaSeen = false, deltaNotCoping = false, compactPending = null, firstNavigateSeen = false;
  let repeatAfterRefusalStreak = 0, repeatAfterRefusalMaxStreak = 0;
  const batches = new Map();
  const append = (type, fields = {}) => {
    events.push(Object.freeze({ type, index: commands, ...fields }));
    counts[type]++;
  };
  const downgrade = reason => {
    if (!deltaNotCoping) append('deltaNotCoping', { reason });
    deltaNotCoping = true;
  };
  const summary = () => Object.freeze({ commands, counts: Object.freeze({ ...counts }), firstActIndex, deltaNotCoping, repeatAfterRefusalMaxStreak });
  return Object.freeze({
    events: () => Object.freeze([...events]),
    summary,
    record(command, reply, { validated = false, url = null, delta = false, elidedTargetNotFound = false,
      targetNotFoundAfterDelta = false, compact = false, compactText = null, malformed = false, harnessIssued = false,
      invocationId, batchIndex, batchSize } = {}) {
      // `validated` means validation completed, including refusals. Metadata
      // must independently validate before attributing malformed operations.
      if (!validated || !command || typeof command.op !== 'string') return summary();
      const op = command.op;
      const firstNavigate = !firstNavigateSeen && (op === 'navigate' || op === 'identityNavigate');
      if (firstNavigate) firstNavigateSeen = true;
      // The existing harness bootstrap has no origin marker. Exclude the first
      // navigation conservatively; later navigation remains model evidence.
      if (CLIENT_OPS.has(op) || firstNavigate || harnessIssued || command.replay !== undefined) {
        previous = null; compactPending = null; return summary();
      }
      commands++;
      const signature = digest(command);
      const lengthRefusal = op === 'finish' && reply?.ok === false && reply?.code === 'invalid_parameters'
        && (typeof command.text === 'string' && command.text.trim().length > 200
        || Array.isArray(command.text) && (command.text.length > 10
          || command.text.some(item => typeof item === 'string' && item.trim().length > 200)));
      if (lengthRefusal) append('overlongFinish');
      // STATEDOP (0.10.4): `malformed` is the ingress's word at arrival: validation refused the command. One the ingress then
      // HEARD and answered ok (a statement sent as a command of its own: owner.mjs callerStatementHeard) was accepted, not
      // refused: an ordinary command here, no malformed command and no malformed batch, and its batch is not failed by it.
      // One answered not ok (a statement refused for its list, an unknown op, bad parameters) is counted as before.
      const heard = malformed && reply?.ok === true;
      // A well-shaped answer refused only for length is its own event.
      const malformedCommand = malformed && !lengthRefusal && !heard;
      if (op === 'read' && Number.isFinite(command.limit) && command.limit > 16_384) append('overcapRead', { asked: command.limit });
      if (op === 'help') {
        append('help', { topic: typeof command.topic === 'string' ? command.topic : null, beforeFirstAct: firstActIndex === null });
        if (firstActIndex === null) append('helpBeforeFirstAct');
      }
      if (op === 'describe' && command.full === true) {
        append('fullView');
        if (deltaSeen) downgrade('fullAfterDelta');
      }
      if (previous?.refused && previous.signature === signature) {
        append('repeatAfterRefusal', { op });
        repeatAfterRefusalStreak++;
        repeatAfterRefusalMaxStreak = Math.max(repeatAfterRefusalMaxStreak, repeatAfterRefusalStreak);
      } else {
        repeatAfterRefusalStreak = 0;
        if (previous?.refused && previous.op === op && ACTS.has(op) && !malformed && reply?.ok === true) append('recoveryAfterRefusal');
      }
      if (malformedCommand) append('malformedCommand');
      if (compactPending && ACTS.has(op) && !malformed && reply?.ok === true
        && referencesCompact(command, compactPending)) append('compactCoping');
      // Evidence must be the immediately following command, not an arbitrary
      // future act after help/status/read calls or an unsuccessful attempt.
      compactPending = null;
      if (typeof invocationId === 'string' && Number.isSafeInteger(batchSize) && batchSize > 1) {
        let batch = batches.get(invocationId);
        if (!batch && batchIndex === 0) {
          batch = { next: 0, acts: 0, size: batchSize, failed: false, malformed: false };
          batches.set(invocationId, batch);
        }
        if (batch) {
          if (batchIndex !== batch.next || batchSize !== batch.size) batch.failed = true;
          batch.next++;
          if (reply?.ok !== true || (malformed && !heard)) batch.failed = true;
          if (malformedCommand && !batch.malformed) { append('malformedBatch'); batch.malformed = true; }
          if (ACTS.has(op) && reply?.ok === true) batch.acts++;
          if (batchIndex === batchSize - 1 || reply?.ok !== true) {
            if (!batch.failed && batch.acts >= 2) append('correctMultiActBatch');
            batches.delete(invocationId);
          }
        }
        // Bounded abandoned invocation bookkeeping; no cross-caller pooling.
        if (batches.size > 128) batches.delete(batches.keys().next().value);
      }
      if (ACTS.has(op)) {
        if (firstActIndex === null) { firstActIndex = commands; append('firstActIndex', { value: commands }); }
        previousDescribeUrl = null;
      }
      if (op === 'describe') {
        if (deltaSeen && typeof url === 'string' && url && previousDescribeUrl === url) downgrade('repeatDescribeWithoutAct');
        previousDescribeUrl = typeof url === 'string' && url ? url : null;
      }
      if (elidedTargetNotFound === true && deltaSeen) downgrade('elidedTargetNotFound');
      if (targetNotFoundAfterDelta === true && deltaSeen) downgrade('targetNotFoundAfterDelta');
      if (delta === true) deltaSeen = true;
      if ((delta === true || compact === true) && reply?.ok === true
        && typeof compactText === 'string' && compactText.length > 0) compactPending = compactText;
      previous = { signature, op, refused: attributableRefusal(command, reply) };
      return summary();
    },
  });
}
