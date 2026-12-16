// Closed semantic kinds shared by display projection and private discovery.
// Dependency-free and Rust-portable; src/*.mjs is included in the package.
// Values and release authority never belong in this vocabulary.
export const SENSITIVE_KINDS = Object.freeze(['password', 'api-key', 'access-token', 'refresh-token', 'client-secret',
  'private-key', 'secret', 'credential', 'payment-card', 'personal-address', 'bank-account', 'one-time-code']);
