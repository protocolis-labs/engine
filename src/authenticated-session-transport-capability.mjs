import { createHash } from 'node:crypto';

import { canonicalJson } from './canonical-json.mjs';

export const AUTHENTICATED_SESSION_TRANSPORT_CAPABILITY_SCHEMA =
  'apc-authenticated-session-transport-capability.v1';

export const AUTHENTICATED_SESSION_TRANSPORT_CAPABILITIES = Object.freeze({
  ARTIFACT_ACQUISITION: 'authenticated_artifact_acquisition',
  REQUEST_DISPATCH: 'authenticated_request_dispatch',
  APPLICATION_SECURITY: 'application_security_binding_and_dispatch',
  AUTHORITY_ERASURE: 'transport_authority_erasure',
  PUBLIC_OMIT_LIFECYCLE: 'public_omit_lifecycle_conformance',
});

export const AUTHENTICATED_SESSION_TRANSPORT_KINDS = Object.freeze({
  AMBIENT_COOKIE: 'ambient_cookie',
  BROKER_BEARER: 'broker_bearer',
});

const CAPABILITY_DOMAIN = Buffer.from(
  'APC-AUTHENTICATED-SESSION-TRANSPORT-CAPABILITY-V1\0',
  'utf8',
);
const PROFILE_DOMAIN = Buffer.from(
  'APC-AUTHENTICATED-SESSION-TRANSPORT-PROFILE-V1\0',
  'utf8',
);
const SESSION_SCOPE_DOMAIN = Buffer.from(
  'APC-AUTHENTICATED-SESSION-TRANSPORT-SCOPE-V1\0',
  'utf8',
);
const SHA256_HEX = /^[a-f0-9]{64}$/u;
const KNOWN_CAPABILITIES = new Set(
  Object.values(AUTHENTICATED_SESSION_TRANSPORT_CAPABILITIES),
);
const TRANSPORT_AUTHORITY = Object.freeze({
  [AUTHENTICATED_SESSION_TRANSPORT_KINDS.AMBIENT_COOKIE]: 'ambient_cookie',
  [AUTHENTICATED_SESSION_TRANSPORT_KINDS.BROKER_BEARER]: 'broker_bearer_header',
});
const REQUIRED_METHODS = Object.freeze({
  [AUTHENTICATED_SESSION_TRANSPORT_CAPABILITIES.ARTIFACT_ACQUISITION]: [
    'acquire',
  ],
  [AUTHENTICATED_SESSION_TRANSPORT_CAPABILITIES.REQUEST_DISPATCH]: [
    'dispatch',
  ],
  [AUTHENTICATED_SESSION_TRANSPORT_CAPABILITIES.APPLICATION_SECURITY]: [
    'attestApplicationSecurityMaterialization',
    'dispatchWithApplicationSecurity',
    'preflightApplicationSecurityIntent',
    'revalidateApplicationSecurityMaterialization',
    'sealApplicationSecurityMaterialization',
  ],
  [AUTHENTICATED_SESSION_TRANSPORT_CAPABILITIES.AUTHORITY_ERASURE]: [
    'assertNoTransportAuthorityInPublicValue',
  ],
  [AUTHENTICATED_SESSION_TRANSPORT_CAPABILITIES.PUBLIC_OMIT_LIFECYCLE]: [
    'createPublicOmitLifecycleSession',
  ],
});
const EXACT_CONTRACT_KEYS = [
  'authorityCarrier',
  'binding',
  'capabilities',
  'capabilityDigest',
  'schema',
  'transportKind',
  'transportProfileDigest',
].sort();
const EXACT_BINDING_KEYS = [
  'accountBindingSha256',
  'originSha256',
  'sessionScopeSha256',
].sort();

const sha256 = value => createHash('sha256').update(value).digest('hex');

export class AuthenticatedSessionTransportCapabilityError extends Error {
  constructor(code, message) {
    super(message);
    this.name = 'AuthenticatedSessionTransportCapabilityError';
    this.code = code;
  }
}

function exactKeys(value, expected) {
  return value && typeof value === 'object' && !Array.isArray(value)
    && canonicalJson(Object.keys(value).sort()) === canonicalJson(expected);
}

function checkedSessionBinding({ origin, sessionScopeId, accountBinding } = {}) {
  if (typeof origin !== 'string' || typeof sessionScopeId !== 'string'
    || sessionScopeId.length < 8 || !accountBinding
    || typeof accountBinding !== 'object' || Array.isArray(accountBinding)) {
    throw new AuthenticatedSessionTransportCapabilityError(
      'authenticated_session_transport_binding_invalid',
      'authenticated transport capability requires one bounded session binding',
    );
  }
  let parsedOrigin;
  try {
    parsedOrigin = new URL(origin);
  } catch {
    throw new AuthenticatedSessionTransportCapabilityError(
      'authenticated_session_transport_binding_invalid',
      'authenticated transport capability origin is invalid',
    );
  }
  if (parsedOrigin.origin !== origin || parsedOrigin.username || parsedOrigin.password
    || parsedOrigin.search || parsedOrigin.hash) {
    throw new AuthenticatedSessionTransportCapabilityError(
      'authenticated_session_transport_binding_invalid',
      'authenticated transport capability requires one exact origin',
    );
  }
  return {
    originSha256: sha256(canonicalJson(origin)),
    sessionScopeSha256: sha256(sessionScopeId),
    accountBindingSha256: sha256(canonicalJson(accountBinding)),
  };
}

function checkedCapabilities(capabilities) {
  if (!Array.isArray(capabilities) || capabilities.length < 1
    || capabilities.length > KNOWN_CAPABILITIES.size
    || capabilities.some(value => typeof value !== 'string'
      || !KNOWN_CAPABILITIES.has(value))
    || new Set(capabilities).size !== capabilities.length) {
    throw new AuthenticatedSessionTransportCapabilityError(
      'authenticated_session_transport_capabilities_invalid',
      'authenticated transport capability list is invalid',
    );
  }
  const sorted = [...capabilities].sort();
  if (canonicalJson(capabilities) !== canonicalJson(sorted)) {
    throw new AuthenticatedSessionTransportCapabilityError(
      'authenticated_session_transport_capabilities_invalid',
      'authenticated transport capabilities must be unique and canonically ordered',
    );
  }
  return sorted;
}

function checkedRequiredCapabilities(capabilities) {
  if (!Array.isArray(capabilities) || capabilities.length > KNOWN_CAPABILITIES.size
    || capabilities.some(value => typeof value !== 'string'
      || !KNOWN_CAPABILITIES.has(value))
    || new Set(capabilities).size !== capabilities.length) {
    throw new AuthenticatedSessionTransportCapabilityError(
      'authenticated_session_transport_capabilities_invalid',
      'required authenticated transport capability list is invalid',
    );
  }
  return [...capabilities].sort();
}

function capabilityDigest(core) {
  return sha256(Buffer.concat([
    CAPABILITY_DOMAIN,
    Buffer.from(canonicalJson(core), 'utf8'),
  ]));
}

function transportProfile({ transportKind, capabilities }) {
  const authorityCarrier = TRANSPORT_AUTHORITY[transportKind];
  if (!authorityCarrier) {
    throw new AuthenticatedSessionTransportCapabilityError(
      'authenticated_session_transport_kind_unsupported',
      'authenticated session transport kind is unsupported',
    );
  }
  const normalizedCapabilities = checkedCapabilities(Array.isArray(capabilities)
    ? [...capabilities].sort()
    : capabilities);
  return {
    schema: 'apc-authenticated-session-transport-profile.v1',
    transportKind,
    authorityCarrier,
    capabilities: normalizedCapabilities,
  };
}

export function authenticatedSessionTransportProfileDigest(input = {}) {
  const profile = transportProfile(input);
  return sha256(Buffer.concat([
    PROFILE_DOMAIN,
    Buffer.from(canonicalJson(profile), 'utf8'),
  ]));
}

export function deriveAuthenticatedSessionTransportScopeId({
  sessionRef,
  transportKind,
  capabilities,
} = {}) {
  if (typeof sessionRef !== 'string' || sessionRef.length < 8) {
    throw new AuthenticatedSessionTransportCapabilityError(
      'authenticated_session_transport_binding_invalid',
      'authenticated transport scope requires one opaque session reference',
    );
  }
  const profileDigest = authenticatedSessionTransportProfileDigest({
    transportKind,
    capabilities,
  });
  return sha256(Buffer.concat([
    SESSION_SCOPE_DOMAIN,
    Buffer.from(sessionRef, 'utf8'),
    Buffer.from(profileDigest, 'hex'),
  ])).slice(0, 24);
}

export function compileAuthenticatedSessionTransportCapability({
  transportKind,
  capabilities,
  origin,
  sessionScopeId,
  accountBinding,
} = {}) {
  const profile = transportProfile({ transportKind, capabilities });
  const core = {
    schema: AUTHENTICATED_SESSION_TRANSPORT_CAPABILITY_SCHEMA,
    transportKind: profile.transportKind,
    authorityCarrier: profile.authorityCarrier,
    capabilities: profile.capabilities,
    transportProfileDigest: authenticatedSessionTransportProfileDigest(profile),
    binding: checkedSessionBinding({ origin, sessionScopeId, accountBinding }),
  };
  const contract = {
    ...core,
    capabilityDigest: capabilityDigest(core),
  };
  Object.freeze(contract.binding);
  Object.freeze(contract.capabilities);
  return Object.freeze(contract);
}

export function validateAuthenticatedSessionTransportCapability(
  input,
  {
    session = null,
    requiredCapabilities = [],
    expectedCapabilityDigest = null,
  } = {},
) {
  if (!exactKeys(input, EXACT_CONTRACT_KEYS)
    || input.schema !== AUTHENTICATED_SESSION_TRANSPORT_CAPABILITY_SCHEMA
    || !exactKeys(input.binding, EXACT_BINDING_KEYS)
    || !SHA256_HEX.test(input.capabilityDigest ?? '')
    || !SHA256_HEX.test(input.transportProfileDigest ?? '')
    || !SHA256_HEX.test(input.binding.originSha256 ?? '')
    || !SHA256_HEX.test(input.binding.sessionScopeSha256 ?? '')
    || !SHA256_HEX.test(input.binding.accountBindingSha256 ?? '')) {
    throw new AuthenticatedSessionTransportCapabilityError(
      'authenticated_session_transport_contract_invalid',
      'authenticated session transport contract has an invalid fixed shape',
    );
  }
  const authorityCarrier = TRANSPORT_AUTHORITY[input.transportKind];
  if (!authorityCarrier || input.authorityCarrier !== authorityCarrier) {
    throw new AuthenticatedSessionTransportCapabilityError(
      'authenticated_session_transport_contract_invalid',
      'authenticated session transport kind and authority carrier disagree',
    );
  }
  const capabilities = checkedCapabilities(input.capabilities);
  if (input.transportProfileDigest !== authenticatedSessionTransportProfileDigest({
    transportKind: input.transportKind,
    capabilities,
  })) {
    throw new AuthenticatedSessionTransportCapabilityError(
      'authenticated_session_transport_contract_digest_mismatch',
      'authenticated session transport profile digest is invalid',
    );
  }
  if (input.transportKind === AUTHENTICATED_SESSION_TRANSPORT_KINDS.BROKER_BEARER
    && capabilities.includes(
      AUTHENTICATED_SESSION_TRANSPORT_CAPABILITIES.PUBLIC_OMIT_LIFECYCLE,
    )) {
    throw new AuthenticatedSessionTransportCapabilityError(
      'authenticated_session_transport_contract_invalid',
      'bearer transport cannot claim the ambient-cookie public-omit lifecycle capability',
    );
  }
  const core = {
    schema: input.schema,
    transportKind: input.transportKind,
    authorityCarrier: input.authorityCarrier,
    capabilities,
    transportProfileDigest: input.transportProfileDigest,
    binding: input.binding,
  };
  if (input.capabilityDigest !== capabilityDigest(core)
    || expectedCapabilityDigest !== null
      && input.capabilityDigest !== expectedCapabilityDigest) {
    throw new AuthenticatedSessionTransportCapabilityError(
      'authenticated_session_transport_contract_digest_mismatch',
      'authenticated session transport contract failed its binding digest',
    );
  }
  const required = checkedRequiredCapabilities(requiredCapabilities);
  if (required.some(capability => !capabilities.includes(capability))) {
    throw new AuthenticatedSessionTransportCapabilityError(
      'authenticated_session_transport_capability_missing',
      'authenticated session transport lacks a required capability',
    );
  }
  if (session !== null) {
    if (!session || typeof session !== 'object' || session.closed === true
      || session.authenticatedTransportCapability !== input) {
      throw new AuthenticatedSessionTransportCapabilityError(
        'authenticated_session_transport_owner_invalid',
        'authenticated transport contract is detached from its live owner',
      );
    }
    const binding = checkedSessionBinding(session);
    if (canonicalJson(binding) !== canonicalJson(input.binding)) {
      throw new AuthenticatedSessionTransportCapabilityError(
        'authenticated_session_transport_binding_mismatch',
        'authenticated transport contract does not match its live owner binding',
      );
    }
    for (const capability of capabilities) {
      for (const method of REQUIRED_METHODS[capability]) {
        if (typeof session[method] !== 'function') {
          throw new AuthenticatedSessionTransportCapabilityError(
            'authenticated_session_transport_method_missing',
            `authenticated transport capability is missing method ${method}`,
          );
        }
      }
    }
  }
  return input;
}

export function requireAuthenticatedSessionTransport(session, options = {}) {
  return validateAuthenticatedSessionTransportCapability(
    session?.authenticatedTransportCapability,
    { ...options, session },
  );
}
