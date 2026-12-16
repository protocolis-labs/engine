// HANDSHAKE35: recognize only the drive's startup envelope, never an agent's chain.
import { projectDriveHello } from './apc-capability-status.mjs';
import { projectGearboxHandshake } from './pure/gearbox-handshake.mjs';
import { documentGate, documentIdentityOf } from './pure/look-skip.mjs';
import { gearStart } from './pure/gearbox.mjs';

export function isDriveStartBatch(commands) {
  if (!Array.isArray(commands) || commands[0]?.op !== 'hello'
    || commands[0].drive !== true || commands[0].driveMode !== 'auto') return false;
  let index = 1;
  if (commands[index]?.op === 'status' && commands[index].drive === true) index++;
  if (commands[index]?.op === 'navigate' && commands[index].taskBy === 'drive') index++;
  return commands.length === index + 2 && commands[index]?.op === 'describe'
    && commands[index].full === true && commands[index].links === 300
    && commands[index + 1]?.op === 'read' && commands[index + 1].limit === 60;
}

// Receipt metadata follows the owner's resolved declaration, exactly as the
// driver's initial controller does. It never selects a provider or a route.
export function driveStartMetadata(hello) {
  const projection = projectDriveHello(hello);
  if (!projection.ok || projection.modeChoice?.mode !== 'auto' || hello?.routing === 'revoked') return null;
  const gear = projectGearboxHandshake(hello);
  if (['off', 'shadow'].includes(gear.gearbox)) return null;
  const start = gearStart({ declared: {
    ...(projection.modeChoice.complexity ? { complexity: projection.modeChoice.complexity } : {}),
    ...(gear.gearPolicy ? { gearPolicy: gear.gearPolicy } : {}),
    ...(gear.gearboxDoneToAgent !== undefined ? { doneToAgent: gear.gearboxDoneToAgent === 'on' } : {}) } });
  return { gear: start.gear, decider: start.gear === 'standard' ? 'agent' : 'chooser' };
}

// HANDSHAKE35 fix-r9: the ONE start gate. A drive-start batch's page suffix runs only when every
// hello reply this client process received (its implicit transport hello and the requested drive
// hello) is an owner-routed, unrevoked Auto with the gearbox on (driveStartMetadata non-null), the
// client's own routing is not revoked (a CLI-flagged revocation or a hello mismatch it detected),
// and the client's declared availability is not false. A transition (fixed, none or error before an
// Auto answer, or Auto before anything else) is never admitted: the client trims after the hellos
// and the drive runs main's own path from them. Pure; the client calls it once, after the last hello.
export function startSuffixAdmitted({ hellos, revoked, available } = {}) {
  return Array.isArray(hellos) && hellos.length > 0 && revoked === false && available === true
    && hellos.every(hello => driveStartMetadata(hello) !== null);
}

// The owner's document proof omits since. Only a positive, equal epoch and
// generation carries the reference's since (Rule A: absent never inherits).
// One rule for client admission, the held entry and the restore gate.
export function inheritedSince(current, reference) {
  if (!current || !reference || current.since !== null || current.kernelEpoch === null || current.documentGeneration === null
    || current.kernelEpoch !== reference.kernelEpoch || current.documentGeneration !== reference.documentGeneration) return current;
  return { ...current, since: reference.since };
}

// H6 uses only an admitted owner snapshot. No LOOK or chooser consumes the saved
// page words; retaining the continuation leaves agent progress counted exactly once.
export function heldDriveState(hello) {
  const projection = projectDriveHello(hello);
  if (!projection.ok || projection.modeChoice?.mode !== 'auto' || hello?.routing === 'revoked') return null;
  const gear = projectGearboxHandshake(hello), state = gear.driveState;
  if (['off', 'shadow'].includes(gear.gearbox) || state?.gear !== 'standard' || state.upshiftArmed === true) return null;
  const expected = documentIdentityOf(state);
  const current = inheritedSince(documentIdentityOf(gear.driveDocument), expected);
  if (!documentGate({ current, items: [{ value: state, documentIdentity: expected }] }).complete) return null;
  // An older continuation may omit the arm flag. Do not suppress a possible upshift.
  if (state.agentSteps > 0 && state.chooserPresent && state.counters.pin === 0
    && state.counters.clean >= state.policy.upshiftAfter) return null;
  return state;
}
