// Length-bounded private metadata outside the native command and page reply.
// The owner compares the generation, process and id with its own before admission.
const REQUEST = '\x1eAPC-WARM-DRIVE-REQUEST/2 ';
const REPLY = '\x1eAPC-WARM-DRIVE-REPLY/2 ';
const receipt = Symbol('warm drive candidate');
const kinds = new Set(['ordinary', 'register', 'look', 'admit', 'step', 'handback', 'view', 'negotiate']);
const record = value => value !== null && typeof value === 'object' && !Array.isArray(value);
const bounded = (value, max) => typeof value === 'string' && value.length > 0 && value.length <= max;
const exact = (value, keys) => record(value) && Object.keys(value).length === keys.length && keys.every(key => Object.hasOwn(value, key));

export function warmDriveContext(value) {
  const keys = ['invocation', 'owner', 'deadlineAtMs', 'kind'];
  if (value?.kind === 'look') keys.push('lookId', 'lookIndex', 'lookPart');
  if (!exact(value, keys) || (value.kind === 'look' && (!/^[a-f0-9-]{36}$/u.test(value.lookId) || !Number.isSafeInteger(value.lookIndex) || value.lookIndex < 0 || !['describe', 'read'].includes(value.lookPart)))
      || !/^[a-f0-9-]{32,64}$/u.test(value.invocation) || !kinds.has(value.kind) || !Number.isSafeInteger(value.deadlineAtMs)
      || !exact(value.owner, ['id', 'pid', 'generation']) || !bounded(value.owner.id, 256)
      || !Number.isSafeInteger(value.owner.generation) || value.owner.generation < 1
      || !Number.isSafeInteger(value.owner.pid) || value.owner.pid < 1) return null;
  return value;
}

// The two trailing operations of the gear's own LOOK. Check the original batch,
// before the client adds its transport envelope. Other page options change its meaning.
const lookEnvelope = new Set(['gear', 'decider', 'documentIdentity', 'driveStart', 'consumerId', 'hostCtx',
  'complexity', 'driveMode', 'agentModel', 'gearbox', 'gearboxDoneToAgent', 'driveAvailable',
  'driveExpectedMode', '_driveConfiguredMode']);
export function warmLookOrdinal(commands, index) {
  const describe = commands.at(-2), read = commands.at(-1);
  if (index < 0 || index < commands.length - 2 || index >= commands.length
      || describe?.op !== 'describe' || describe.full !== true || describe.links !== 300
      || read?.op !== 'read' || read.limit !== 60
      || describe.facetsAfter !== undefined && describe.facetsAfter !== true
      || Object.keys(describe).some(key => !lookEnvelope.has(key) && !['op', 'full', 'links', 'facetsAfter'].includes(key))
      || Object.keys(read).some(key => !lookEnvelope.has(key) && !['op', 'limit'].includes(key))) return null;
  return commands[index].op;
}

export function warmDriveContextFor(context, command, look) {
  if (!context) return null;
  let kind = 'ordinary';
  if (command.op === 'hello' && ['admit', 'step', 'handback', 'view'].includes(context.kind)) kind = 'negotiate';
  else if (context.kind === 'step' && command.op === 'warmRoute') kind = 'step';
  else if (['admit', 'handback'].includes(context.kind) && command.op === 'warmRoute') kind = context.kind;
  else if (context.kind === 'view' && ['describe', 'read'].includes(command.op)) kind = 'view';
  else if (context.kind === 'register' && command.op === 'navigate' && ['drive', 'drive-run'].includes(command.taskBy)) kind = 'register';
  else if (look && look.lookPart === command.op && ['ordinary', 'register'].includes(context.kind))
    return { ...context, kind: 'look', ...look };
  return { ...context, kind };
}

export function encodeWarmDriveRequest(wire, context) {
  return warmDriveContext(context) ? REQUEST + JSON.stringify({ wire, context }) : wire;
}

export function decodeWarmDriveRequest(line) {
  if (typeof line !== 'string' || !line.startsWith('\x1eAPC-WARM-DRIVE-REQUEST')) return null;
  try {
    if (!line.startsWith(REQUEST)) return { error: true };
    const frame = JSON.parse(line.slice(REQUEST.length));
    return exact(frame, ['wire', 'context']) && typeof frame.wire === 'string' && warmDriveContext(frame.context) ? frame : { error: true };
  } catch { return { error: true }; }
}

export function validWarmDriveCandidate(candidate) {
  return exact(candidate, ['id', 'nonce', 'selectedAtMs']) && bounded(candidate.id, 128)
    && bounded(candidate.nonce, 256) && Number.isSafeInteger(candidate.selectedAtMs);
}

export function encodeWarmDriveReply(wire, candidate) {
  return validWarmDriveCandidate(candidate) ? REPLY + JSON.stringify({ wire, candidate }) : wire;
}

export function decodeWarmDriveReply(line) {
  if (typeof line !== 'string' || !line.startsWith('\x1eAPC-WARM-DRIVE-REPLY')) return null;
  try {
    if (!line.startsWith(REPLY)) return { error: true };
    const frame = JSON.parse(line.slice(REPLY.length));
    return exact(frame, ['wire', 'candidate']) && typeof frame.wire === 'string' && validWarmDriveCandidate(frame.candidate) ? frame : { error: true };
  } catch { return { error: true }; }
}

export function attachWarmDriveCandidate(result, candidate) {
  if (record(result) && validWarmDriveCandidate(candidate)) result[receipt] = candidate;
  return result;
}

export function warmDriveCandidate(result) {
  return result?.[receipt] ?? null;
}
