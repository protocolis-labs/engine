// Pure data adapter: the owner supplies resolved decisions, while context-free
// consumers get no pre-expansion (D-378: no lever has an every-caller default).
// No capability imports enter integrity code.
const SURFACE_LEVERS = Object.freeze({ foregroundControls: 'TU-OBS1', findNear: 'TU-OBS2',
  gridRowPositions: 'TU-OBS3', frameIdentity: 'TU-OBS4' });
export function surfaceOptionsFromPolicy(command, decisions) {
  const publicObservation = command?.identityId === undefined;
  const enabled = decisions === undefined ? null : new Map(decisions.map(row => [row.lever, row.enabled === true]));
  return Object.fromEntries(Object.entries(SURFACE_LEVERS).map(([option, lever]) =>
    [option, publicObservation && enabled?.get(lever) === true]));
}

// Explicit public observation options are request-local. Keep this adapter
// independent of capability profiles so direct runtime/helper callers have the
// same lever as owner callers, without affecting integrity helper consumers.
export function surfaceOptionsForCommand(command, options = {}, op = command?.op) {
  // Literal mirror of LEVER_OPERATION_TABLE: importing policy here would pull
  // capability code into the integrity runtime graph. Tests check table parity.
  const selected = { ...options,
    foregroundControls: op === 'describe' && options.foregroundControls === true,
    findNear: op === 'find' && options.findNear === true,
    gridRowPositions: ['extract', 'scroll'].includes(op) && options.gridRowPositions === true,
    frameIdentity: ['describe', 'find', 'read'].includes(op) && options.frameIdentity === true,
  };
  if (command?.identityId !== undefined) return { ...selected, ...surfaceOptionsFromPolicy(command) };
  if (op === 'describe' && (command.more === true || command.full === 'controls')) selected.foregroundControls = true;
  if (op === 'find' && (command.near === true || typeof command.near === 'string')) selected.findNear = true;
  if (['extract', 'scroll'].includes(op) && command.positions === true) selected.gridRowPositions = true;
  if (['read', 'describe', 'find'].includes(op) && command.frames === true) selected.frameIdentity = true;
  // Explicit false is an opt-out even when the policy admitted the treatment.
  for (const [option, key] of [['more', 'foregroundControls'], ['near', 'findNear'],
    ['positions', 'gridRowPositions'], ['frames', 'frameIdentity']]) {
    if (command[option] === false) selected[key] = false;
  }
  return selected;
}
