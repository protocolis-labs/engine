// The account lane's ops (account, broker, identity): the one rule. Pure, no import. src/pure/once-per-reader.mjs gives it
// to the owner and the client (such an op neither carries nor honours the reader stamp); the drive reads it here (STATEDJOIN:
// no statement rides on a private-lane command), and so names nothing of the reader stamp.
export function isPrivateLaneOp(command) {
  if (command === null || typeof command !== 'object') return false;
  if (typeof command.op === 'string' && /^(broker|identity)/u.test(command.op)) return true;
  return command.identityId !== undefined || command.source?.identityId !== undefined || command.target?.identityId !== undefined;
}
