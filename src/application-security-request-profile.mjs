import { createHash } from 'node:crypto';

import { canonicalJson } from './canonical-json.mjs';

const SHA256_HEX = /^[a-f0-9]{64}$/u;
const HEADER_NAME = /^[a-z0-9!#$%&'*+.^_`|~-]{1,64}$/u;
const AUTHORITY_HEADER = /^(?:authorization|authentication|proxy-authorization|cookie|set-cookie)$|(?:^|[-_])(?:assertion|auth(?:entication|orization)?|cert(?:ificate)?|credential(?:s)?|key|oauth|pass(?:word|wd)?|principal|secret|session|sid|signature|token)(?:$|[-_])|(?:csrf|xsrf)/iu;
const D1A_PUBLIC_HEADER = new Set([
  'accept',
  'content-type',
]);
const TRANSPORT_OR_FRAMING_HEADER = new Set([
  'connection',
  'content-length',
  'host',
  'keep-alive',
  'proxy-connection',
  'te',
  'trailer',
  'transfer-encoding',
  'upgrade',
]);
const MAX_HEADER_VALUE_BYTES = 8_192;
const MAX_HEADERS = 64;
const sha256 = value => createHash('sha256').update(value).digest('hex');
const compareAscii = (left, right) => left < right ? -1 : left > right ? 1 : 0;

export class ApplicationSecurityRequestProfileError extends Error {
  constructor(code, message) {
    super(message);
    this.name = 'ApplicationSecurityRequestProfileError';
    this.code = code;
  }
}

export function isApplicationAuthorityHeaderName(input) {
  return typeof input === 'string' && AUTHORITY_HEADER.test(input.toLowerCase());
}

export function isApplicationD1aPublicHeaderName(input) {
  return typeof input === 'string' && D1A_PUBLIC_HEADER.has(input.toLowerCase());
}

function checkedTarget(input) {
  let target;
  try {
    target = new URL(input);
  } catch {
    throw new ApplicationSecurityRequestProfileError(
      'application_security_request_target_invalid',
      'application security request target is invalid',
    );
  }
  const numericLoopback = target.protocol === 'http:'
    && ['127.0.0.1', '[::1]'].includes(target.hostname);
  if (!(target.protocol === 'https:' || numericLoopback)
    || target.href !== input || target.username || target.password || target.hash) {
    throw new ApplicationSecurityRequestProfileError(
      'application_security_request_target_invalid',
      'application security request target must be canonical public HTTPS or numeric loopback',
    );
  }
  const requestTarget = input.slice(target.origin.length);
  if (!requestTarget.startsWith('/')) {
    throw new ApplicationSecurityRequestProfileError(
      'application_security_request_target_invalid',
      'application security request target lacks one exact path/query projection',
    );
  }
  return {
    scheme: target.protocol.slice(0, -1),
    authority: target.host,
    targetOrigin: target.origin,
    requestTarget,
  };
}

function checkedSlots(input) {
  if (!Array.isArray(input) || input.length < 1 || input.length > MAX_HEADERS) {
    throw new ApplicationSecurityRequestProfileError(
      'application_security_authority_slots_invalid',
      'application security request requires a bounded authority-slot set',
    );
  }
  const slots = input.map((slot) => {
    const headerName = String(slot?.headerName ?? '').toLowerCase();
    if (slot?.headerName !== headerName || !HEADER_NAME.test(headerName)
      || TRANSPORT_OR_FRAMING_HEADER.has(headerName)
      || !SHA256_HEX.test(slot?.recipeSha256 ?? '')) {
      throw new ApplicationSecurityRequestProfileError(
        'application_security_authority_slots_invalid',
        'application security authority slot is invalid',
      );
    }
    return { headerName, recipeSha256: slot.recipeSha256 };
  }).sort((left, right) => compareAscii(left.headerName, right.headerName));
  if (new Set(slots.map(slot => slot.headerName)).size !== slots.length
    || canonicalJson(slots) !== canonicalJson(input)) {
    throw new ApplicationSecurityRequestProfileError(
      'application_security_authority_slots_invalid',
      'application security authority slots must be unique and canonically ordered',
    );
  }
  return slots;
}

export function validateApplicationSecurityPublicHeaderProofs(input) {
  if (!Array.isArray(input) || input.length > 1) {
    throw new ApplicationSecurityRequestProfileError(
      'application_security_public_header_proof_invalid',
      'application security request public-header proofs are invalid',
    );
  }
  const proofs = input.map((proof) => {
    if (!proof || typeof proof !== 'object' || Array.isArray(proof)
      || canonicalJson(Object.keys(proof).sort())
        !== canonicalJson(['headerName', 'kind', 'valueSha256'].sort())) {
      throw new ApplicationSecurityRequestProfileError(
        'application_security_public_header_proof_invalid',
        'application security request public-header proof has an invalid fixed shape',
      );
    }
    const headerName = String(proof.headerName ?? '').toLowerCase();
    if (proof.headerName !== headerName || headerName !== 'idempotency-key'
      || proof.kind !== 'provider_idempotency_header'
      || !SHA256_HEX.test(proof.valueSha256 ?? '')) {
      throw new ApplicationSecurityRequestProfileError(
        'application_security_public_header_proof_invalid',
        'only one exact provider Idempotency-Key augmentation may be proved public',
      );
    }
    return {
      kind: proof.kind,
      headerName,
      valueSha256: proof.valueSha256,
    };
  });
  if (canonicalJson(proofs) !== canonicalJson(input)) {
    throw new ApplicationSecurityRequestProfileError(
      'application_security_public_header_proof_invalid',
      'application security request public-header proofs are not canonical',
    );
  }
  return proofs;
}

function checkedHeaderEntries(input) {
  const entries = Array.isArray(input)
    ? input
    : input && typeof input === 'object'
      ? Object.entries(input)
      : null;
  if (!entries || entries.length > MAX_HEADERS) {
    throw new ApplicationSecurityRequestProfileError(
      'application_security_request_headers_invalid',
      'application security request headers are invalid',
    );
  }
  const seen = new Set();
  const output = entries.map((entry) => {
    if (!Array.isArray(entry) || entry.length !== 2) {
      throw new ApplicationSecurityRequestProfileError(
        'application_security_request_headers_invalid',
        'application security request header entry is invalid',
      );
    }
    const name = String(entry[0] ?? '').toLowerCase();
    const value = entry[1];
    if (!HEADER_NAME.test(name) || seen.has(name)
      || typeof value !== 'string' || Buffer.byteLength(value, 'utf8') > MAX_HEADER_VALUE_BYTES
      || /[\r\n]/u.test(value) || TRANSPORT_OR_FRAMING_HEADER.has(name)) {
      throw new ApplicationSecurityRequestProfileError(
        TRANSPORT_OR_FRAMING_HEADER.has(name)
          ? 'application_security_transport_header_refused'
          : 'application_security_request_headers_invalid',
        'application security request contains a duplicate, invalid, or transport-owned header',
      );
    }
    seen.add(name);
    return [name, value];
  });
  return output.sort(([left], [right]) => compareAscii(left, right));
}

export function compileApplicationSecurityErasedRequestProfile({
  method,
  url,
  headers = {},
  bodySha256,
  bodyBytes,
  authoritySlots,
  publicHeaderProofs = [],
  mode = 'public',
} = {}) {
  if (!/^[A-Z]+$/u.test(method ?? '') || !SHA256_HEX.test(bodySha256 ?? '')
    || !Number.isSafeInteger(bodyBytes) || bodyBytes < 0 || bodyBytes > 64 * 1024
    || !['private', 'public'].includes(mode)) {
    throw new ApplicationSecurityRequestProfileError(
      'application_security_request_profile_invalid',
      'application security request profile inputs are invalid',
    );
  }
  const target = checkedTarget(url);
  const slots = checkedSlots(authoritySlots);
  const proofs = validateApplicationSecurityPublicHeaderProofs(publicHeaderProofs);
  const slotByName = new Map(slots.map(slot => [slot.headerName, slot]));
  const proofByName = new Map(proofs.map(proof => [proof.headerName, proof]));
  const entries = checkedHeaderEntries(headers);
  if (entries.length + (mode === 'public' ? slots.length : 0) > MAX_HEADERS) {
    throw new ApplicationSecurityRequestProfileError(
      'application_security_request_headers_invalid',
      'application security request profile exceeds its combined field budget',
    );
  }
  const fields = [];
  const observedSlots = new Set();
  const observedProofs = new Set();
  for (const [name, value] of entries) {
    const slot = slotByName.get(name);
    if (slot) {
      if (mode !== 'private') {
        throw new ApplicationSecurityRequestProfileError(
          'application_security_public_authority_value_refused',
          'public application request contains a broker-owned authority value',
        );
      }
      observedSlots.add(name);
      fields.push({ kind: 'authority_slot', name, recipeSha256: slot.recipeSha256 });
      continue;
    }
    const publicProof = proofByName.get(name);
    if (isApplicationAuthorityHeaderName(name)
      && (!publicProof || sha256(value) !== publicProof.valueSha256)) {
      throw new ApplicationSecurityRequestProfileError(
        'application_security_unclaimed_authority_header',
        'application request contains an authority-looking header without one exact recipe',
      );
    }
    if (!publicProof && !isApplicationD1aPublicHeaderName(name)) {
      throw new ApplicationSecurityRequestProfileError(
        'application_security_public_header_unclassified',
        'application request header lacks an explicit D1a public semantic classification',
      );
    }
    if (publicProof) observedProofs.add(name);
    fields.push({ kind: 'public', name, value });
  }
  if (mode === 'private' && slots.some(slot => !observedSlots.has(slot.headerName))) {
    throw new ApplicationSecurityRequestProfileError(
      'application_security_private_authority_missing',
      'private application request did not materialize every declared authority slot',
    );
  }
  if (proofs.some(proof => !observedProofs.has(proof.headerName))) {
    throw new ApplicationSecurityRequestProfileError(
      'application_security_public_header_proof_mismatch',
      'proved public authority-looking header is absent or has different bytes',
    );
  }
  if (mode === 'public') {
    for (const slot of slots) {
      fields.push({
        kind: 'authority_slot',
        name: slot.headerName,
        recipeSha256: slot.recipeSha256,
      });
    }
    fields.sort((left, right) => compareAscii(left.name, right.name));
  }
  const profile = {
    schema: 'apc-http-application-request.v1',
    profile: 'apc_semantic_security_erasure_v1',
    method,
    scheme: target.scheme,
    authority: target.authority,
    requestTarget: target.requestTarget,
    fields,
    bodySha256,
    bodyBytes,
    authoritySlots: slots,
    publicHeaderProofs: proofs,
    implicitTransportHeadersCompared: false,
    wireBytesCompared: false,
  };
  return {
    profile,
    targetOrigin: target.targetOrigin,
    targetUrlSha256: sha256(url),
    publicHeadersSha256: sha256(canonicalJson(entries
      .filter(([name]) => !slotByName.has(name))
      .map(([name, value]) => ({ name, value })))),
    erasedRequestSha256: sha256(canonicalJson(profile)),
  };
}

export const applicationSecurityRequestProfileConstants = Object.freeze({
  authorityHeaderPattern: AUTHORITY_HEADER,
  publicHeaderNames: Object.freeze([...D1A_PUBLIC_HEADER].sort(compareAscii)),
  maximumHeaders: MAX_HEADERS,
  maximumHeaderValueBytes: MAX_HEADER_VALUE_BYTES,
  profile: 'apc_semantic_security_erasure_v1',
});
