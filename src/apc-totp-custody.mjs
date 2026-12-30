// The only custody mark that may reveal a TOTP seed. It is process-local and
// cannot be supplied by an agent or a serialized request.
export const TOTP_SEED_DERIVE = Symbol('apc.totp.seed.derive');
