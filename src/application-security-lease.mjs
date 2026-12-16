import {
  createHash,
  createHmac,
  hkdfSync,
  randomBytes,
  timingSafeEqual,
} from 'node:crypto';

import { Parser } from 'htmlparser2';

import { canonicalJson } from './canonical-json.mjs';
import {
  compileApplicationSecurityErasedRequestProfile,
  validateApplicationSecurityPublicHeaderProofs,
} from './application-security-request-profile.mjs';
import {
  destinationTransportWitnessSha256,
  validateDestinationTransportWitness,
} from './destination-fault-adapter.mjs';

const SHA256_HEX = /^[a-f0-9]{64}$/u;
const HEADER_NAME = /^[a-z0-9!#$%&'*+.^_`|~-]{1,64}$/u;
const META_NAME = /^[A-Za-z0-9_.:-]{1,128}$/u;
const SESSION_SCOPE_ID = /^[a-f0-9]{24}$/u;
const MAX_MATERIAL_BYTES = 8_192;
const CUSTODY_DOMAIN = Buffer.from('APC-APPLICATION-SECURITY-CUSTODY-V1\0', 'utf8');
const EPOCH_DOMAIN = Buffer.from('APC-APPLICATION-SECURITY-EPOCH-V1\0', 'utf8');
const MATERIALIZATION_DOMAIN = Buffer.from('APC-APPLICATION-SECURITY-MATERIALIZATION-V1\0', 'utf8');
const MATERIAL_SET_DOMAIN = Buffer.from('APC-D1-FULL-REQUEST-COMMITMENT-V1\0', 'utf8');
const MATERIAL_SET_KEY_DOMAIN = Buffer.from('APC-D1-RECEIPT-KEY-V1\0', 'utf8');
const MATERIAL_SET_EPOCH_DOMAIN = Buffer.from('APC-D1-KEY-EPOCH-V1\0', 'utf8');
const sha256 = value => createHash('sha256').update(value).digest('hex');
const compareAscii = (left, right) => left < right ? -1 : left > right ? 1 : 0;

export class ApplicationSecurityLeaseError extends Error {
  constructor(code, message) {
    super(message);
    this.name = 'ApplicationSecurityLeaseError';
    this.code = code;
  }
}

function exactKeys(value, expected, field) {
  if (!value || typeof value !== 'object' || Array.isArray(value)
    || canonicalJson(Object.keys(value).sort()) !== canonicalJson([...expected].sort())) {
    throw new ApplicationSecurityLeaseError(
      'application_security_materialization_invalid',
      `${field} has an invalid fixed shape`,
    );
  }
}

function commitmentKey(value) {
  if (!Buffer.isBuffer(value) || value.length !== 32) {
    throw new ApplicationSecurityLeaseError(
      'application_security_commitment_key_invalid',
      'application security material requires one private 256-bit commitment key',
    );
  }
  return value;
}

function boundedValue(input) {
  if (typeof input !== 'string' || input.length < 1
    || Buffer.byteLength(input, 'utf8') > MAX_MATERIAL_BYTES || /[\r\n]/u.test(input)) {
    throw new ApplicationSecurityLeaseError(
      'application_security_document_token_invalid',
      'session-derived document material is not a bounded HTTP field value',
    );
  }
  return input;
}

function updatePrivateHmacField(hmac, value) {
  const bytes = Buffer.isBuffer(value) ? Buffer.from(value) : Buffer.from(String(value ?? ''), 'utf8');
  const length = Buffer.alloc(4);
  length.writeUInt32BE(bytes.length);
  try {
    hmac.update(length);
    hmac.update(bytes);
  } finally {
    length.fill(0);
    bytes.fill(0);
  }
}

function checkedMaterialSetSlots(input) {
  if (!Array.isArray(input) || input.length < 1 || input.length > 64) {
    throw new ApplicationSecurityLeaseError(
      'application_security_material_set_invalid',
      'application security material set lacks a bounded recipe set',
    );
  }
  const slots = input.map((slot) => ({
    headerName: String(slot?.headerName ?? '').toLowerCase(),
    recipeSha256: slot?.recipeSha256,
  })).sort((left, right) => compareAscii(left.headerName, right.headerName));
  if (slots.some(slot => !HEADER_NAME.test(slot.headerName)
      || !SHA256_HEX.test(slot.recipeSha256 ?? ''))
    || new Set(slots.map(slot => slot.headerName)).size !== slots.length
    || canonicalJson(slots) !== canonicalJson(input)) {
    throw new ApplicationSecurityLeaseError(
      'application_security_material_set_invalid',
      'application security material slots are invalid, collide, or are not canonical',
    );
  }
  return slots;
}

function materialSetSlots(receipt) {
  if (!Array.isArray(receipt?.recipes)) return checkedMaterialSetSlots(null);
  return checkedMaterialSetSlots(receipt.recipes.map((recipe) => ({
    headerName: String(recipe?.headerName ?? '').toLowerCase(),
    recipeSha256: sha256(canonicalJson(recipe)),
  })).sort((left, right) => compareAscii(left.headerName, right.headerName)));
}

function privateMaterialEntries(input) {
  if (!Array.isArray(input) || input.length < 1 || input.length > 64) {
    throw new ApplicationSecurityLeaseError(
      'application_security_material_set_invalid',
      'application security private header set is invalid',
    );
  }
  const copies = [];
  try {
    const entries = input.map((entry) => {
      if (!Array.isArray(entry) || entry.length !== 2 || !Buffer.isBuffer(entry[1])) {
        throw new ApplicationSecurityLeaseError(
          'application_security_material_set_invalid',
          'application security private header entry must be broker-owned bytes',
        );
      }
      const name = String(entry[0] ?? '').toLowerCase();
      const bytes = Buffer.from(entry[1]);
      copies.push(bytes);
      let value;
      try {
        value = new TextDecoder('utf-8', { fatal: true }).decode(bytes);
      } catch {
        throw new ApplicationSecurityLeaseError(
          'application_security_material_set_invalid',
          'application security private header value is not UTF-8',
        );
      }
      if (entry[0] !== name || !HEADER_NAME.test(name) || value.length < 1
        || Buffer.byteLength(value, 'utf8') > MAX_MATERIAL_BYTES || /[\r\n]/u.test(value)) {
        throw new ApplicationSecurityLeaseError(
          'application_security_material_set_invalid',
          'application security private header entry is invalid',
        );
      }
      return { name, bytes, value };
    }).sort((left, right) => compareAscii(left.name, right.name));
    if (new Set(entries.map(entry => entry.name)).size !== entries.length) {
      throw new ApplicationSecurityLeaseError(
        'application_security_material_set_invalid',
        'application security private header names collide',
      );
    }
    return { entries, copies };
  } catch (error) {
    for (const copy of copies) copy.fill(0);
    throw error;
  }
}

export function normalizeSessionDocumentTokenRecipe(input) {
  const headerName = String(input?.headerName ?? '').toLowerCase();
  const methods = [...new Set(input?.methods ?? [])].sort();
  if (input?.kind !== 'session_document_token_echo' || !HEADER_NAME.test(headerName)
    || input.sameOriginOnly !== true || !Array.isArray(input.methods)
    || canonicalJson(methods) !== canonicalJson(input.methods)
    || methods.length < 1
    || methods.some(method => !['DELETE', 'PATCH', 'POST', 'PUT'].includes(method))
    || input.source?.kind !== 'html_meta' || !META_NAME.test(input.source?.name ?? '')
    || input.source?.attribute !== 'content') {
    throw new ApplicationSecurityLeaseError(
      'application_security_document_recipe_invalid',
      'session-derived document security recipe is unsupported',
    );
  }
  return {
    kind: 'session_document_token_echo',
    headerName,
    source: {
      kind: 'html_meta',
      name: input.source.name,
      attribute: 'content',
    },
    sameOriginOnly: true,
    methods,
  };
}

export function extractSessionDocumentToken({ recipe, body } = {}) {
  const checked = normalizeSessionDocumentTokenRecipe(recipe);
  if (!Buffer.isBuffer(body) || body.length < 1 || body.length > 2 * 1024 * 1024) {
    throw new ApplicationSecurityLeaseError(
      'application_security_document_invalid',
      'session material source document is missing or exceeds its byte budget',
    );
  }
  let html;
  try {
    html = new TextDecoder('utf-8', { fatal: true }).decode(body);
  } catch {
    throw new ApplicationSecurityLeaseError(
      'application_security_document_invalid',
      'session material source document must be valid UTF-8 HTML',
    );
  }
  const matches = [];
  const parser = new Parser({
    onopentag(name, attributes) {
      if (name === 'meta' && attributes.name === checked.source.name) {
        matches.push(Object.hasOwn(attributes, 'content') ? attributes.content : null);
      }
    },
  }, {
    decodeEntities: true,
    lowerCaseTags: true,
    lowerCaseAttributeNames: true,
  });
  parser.end(html);
  if (matches.length !== 1 || typeof matches[0] !== 'string') {
    throw new ApplicationSecurityLeaseError(
      matches.length > 1
        ? 'application_security_document_token_ambiguous'
        : 'application_security_document_token_missing',
      matches.length > 1
        ? 'session material source contains multiple matching metadata elements'
        : 'session material source does not contain one matching metadata value',
    );
  }
  return boundedValue(matches[0]);
}

export function deriveApplicationSecurityCustodyKey(keySource) {
  let privateBytes;
  if (Buffer.isBuffer(keySource)) {
    if (keySource.length < 32) {
      throw new ApplicationSecurityLeaseError(
        'application_security_custody_key_invalid',
        'application security custody key source is too short',
      );
    }
    privateBytes = Buffer.from(keySource);
  } else {
    if (!keySource?.privateKey || keySource.privateKey.asymmetricKeyType !== 'ed25519') {
      throw new ApplicationSecurityLeaseError(
        'application_security_custody_key_invalid',
        'application security custody requires the private APC capability signer',
      );
    }
    try {
      privateBytes = Buffer.from(keySource.privateKey.export({ format: 'der', type: 'pkcs8' }));
    } catch {
      throw new ApplicationSecurityLeaseError(
        'application_security_custody_key_invalid',
        'application security custody key could not be derived',
      );
    }
  }
  try {
    return createHash('sha256').update(CUSTODY_DOMAIN).update(privateBytes).digest();
  } finally {
    privateBytes.fill(0);
  }
}

export function compileApplicationSecurityMaterialEpoch({
  key,
  recipe,
  sourceUrl,
  value,
} = {}) {
  const privateKey = commitmentKey(key);
  const checked = normalizeSessionDocumentTokenRecipe(recipe);
  const material = boundedValue(value);
  let source;
  try {
    source = new URL(sourceUrl);
  } catch {
    throw new ApplicationSecurityLeaseError(
      'application_security_material_source_invalid',
      'application security material source URL is invalid',
    );
  }
  const numericLoopback = source.protocol === 'http:'
    && ['127.0.0.1', '[::1]'].includes(source.hostname);
  if ((source.protocol !== 'https:' && !numericLoopback)
    || source.username || source.password || source.hash) {
    throw new ApplicationSecurityLeaseError(
      'application_security_material_source_invalid',
      'application security material source must be public HTTPS or numeric-loopback conformance',
    );
  }
  const recipeSha256 = sha256(canonicalJson(checked));
  const sourceUrlSha256 = sha256(source.href);
  const materialEpochId = createHmac('sha256', privateKey)
    .update(EPOCH_DOMAIN)
    .update(canonicalJson({ recipeSha256, sourceUrlSha256 }))
    .update('\0')
    .update(material)
    .digest('hex');
  return { recipeSha256, sourceUrlSha256, materialEpochId };
}

export function compileApplicationSecurityMaterializationCommitment({
  key,
  bindingReceipt,
  request,
} = {}) {
  const privateKey = commitmentKey(key);
  const epochs = bindingReceipt?.materialEpochs;
  if (!bindingReceipt || !SHA256_HEX.test(bindingReceipt.bindingReceiptSha256 ?? '')
    || !SESSION_SCOPE_ID.test(bindingReceipt.sessionScopeId ?? '')
    || !Array.isArray(epochs) || epochs.length < 1
    || epochs.some(epoch => !SHA256_HEX.test(epoch?.recipeSha256 ?? '')
      || !SHA256_HEX.test(epoch?.sourceUrlSha256 ?? '')
      || !SHA256_HEX.test(epoch?.materialEpochId ?? ''))
    || !request || !/^[A-Z]+$/u.test(request.method ?? '')
    || typeof request.url !== 'string' || !SHA256_HEX.test(request.headersDigest ?? '')
    || !SHA256_HEX.test(request.bodySha256 ?? '') || !SHA256_HEX.test(request.requestDigest ?? '')) {
    throw new ApplicationSecurityLeaseError(
      'application_security_materialization_invalid',
      'application security materialization inputs are invalid',
    );
  }
  const materialEpochDigest = sha256(canonicalJson(epochs));
  const core = {
    schema: 'apc-application-security-materialization-commitment.v1',
    sessionScopeId: bindingReceipt.sessionScopeId,
    bindingReceiptSha256: bindingReceipt.bindingReceiptSha256,
    method: request.method,
    targetUrlSha256: sha256(request.url),
    headersDigest: request.headersDigest,
    bodySha256: request.bodySha256,
    requestDigest: request.requestDigest,
    materialEpochDigest,
    authorityValuesPresent: false,
  };
  const materializationCommitment = createHmac('sha256', privateKey)
    .update(MATERIALIZATION_DOMAIN)
    .update(canonicalJson(core))
    .digest('hex');
  return { ...core, materializationCommitment };
}

export function validateApplicationSecurityMaterializationCommitment(input) {
  let value;
  try {
    value = JSON.parse(canonicalJson(input));
  } catch (error) {
    throw new ApplicationSecurityLeaseError(
      'application_security_materialization_invalid',
      `application security materialization is not canonical JSON: ${error.message}`,
    );
  }
  exactKeys(value, [
    'authorityValuesPresent', 'bindingReceiptSha256', 'bodySha256', 'headersDigest',
    'materialEpochDigest', 'materializationCommitment', 'method', 'requestDigest',
    'schema', 'sessionScopeId', 'targetUrlSha256',
  ], 'application security materialization commitment');
  if (value.schema !== 'apc-application-security-materialization-commitment.v1'
    || !SESSION_SCOPE_ID.test(value.sessionScopeId ?? '')
    || !/^[A-Z]+$/u.test(value.method ?? '') || value.authorityValuesPresent !== false
    || [
      value.bindingReceiptSha256, value.targetUrlSha256, value.headersDigest,
      value.bodySha256, value.requestDigest, value.materialEpochDigest,
      value.materializationCommitment,
    ].some(item => !SHA256_HEX.test(item ?? ''))) {
    throw new ApplicationSecurityLeaseError(
      'application_security_materialization_invalid',
      'application security materialization commitment envelope is invalid',
    );
  }
  return value;
}

export function compileApplicationSecurityMaterialSetAttestation({
  key,
  bindingReceipt,
  request,
  privateHeaders,
  publicHeaderProofs = [],
  destinationTransportWitness,
  expectedErasedRequestSha256,
  salt = null,
} = {}) {
  const privateKey = commitmentKey(key);
  const receipt = bindingReceipt;
  const d1a = receipt?.schema === 'apc-application-security-binding-receipt.v1';
  const d1b = receipt?.schema === 'apc-application-security-binding-receipt.v2';
  const ambientRecipes = Array.isArray(receipt?.recipes)
    ? receipt.recipes.filter(recipe => recipe?.kind === 'ambient_session_cookie_transport')
    : [];
  const bearerRecipes = Array.isArray(receipt?.recipes)
    ? receipt.recipes.filter(recipe => recipe?.kind === 'broker_bearer')
    : [];
  if (!(d1a || d1b)
    || receipt.status !== 'ready' || !/^application-protocol-[a-f0-9]{16}$/u.test(receipt.candidateId ?? '')
    || !SHA256_HEX.test(receipt.hypothesisSha256 ?? '')
    || !SHA256_HEX.test(receipt.intentSha256 ?? '')
    || !SHA256_HEX.test(receipt.bindingReceiptSha256 ?? '')
    || !SESSION_SCOPE_ID.test(receipt.sessionScopeId ?? '')
    || !SHA256_HEX.test(receipt.accountBindingSha256 ?? '')
    || !/^[A-Z]+$/u.test(receipt.method ?? '')
    || typeof receipt.targetOrigin !== 'string'
    || !SHA256_HEX.test(receipt.targetUrlSha256 ?? '')
    || d1a && ambientRecipes.length !== 0
    || d1b && (receipt.securityTransportMode !== 'ambient_cookie'
      || !SHA256_HEX.test(receipt.ambientTransportProofSha256 ?? '')
      || ambientRecipes.length !== 1 || bearerRecipes.length !== 0
      || ambientRecipes[0].transportProofSha256
        !== receipt.ambientTransportProofSha256)
    || !request || request.method !== receipt.method || typeof request.url !== 'string'
    || !request.headers || typeof request.headers !== 'object' || Array.isArray(request.headers)
    || !SHA256_HEX.test(request.bodySha256 ?? '')
    || !Number.isSafeInteger(request.bodyBytes) || request.bodyBytes < 0
    || !SHA256_HEX.test(request.requestDigest ?? '')
    || !SHA256_HEX.test(expectedErasedRequestSha256 ?? '')) {
    throw new ApplicationSecurityLeaseError(
      'application_security_material_set_invalid',
      'application security material-set attestation inputs are invalid',
    );
  }
  const witness = validateDestinationTransportWitness(destinationTransportWitness);
  const witnessSha256 = destinationTransportWitnessSha256(witness);
  if (witness.targetOrigin !== receipt.targetOrigin) {
    throw new ApplicationSecurityLeaseError(
      'application_security_material_set_destination_mismatch',
      'application security material set and destination witness differ',
    );
  }
  const authoritySlots = materialSetSlots(receipt);
  const checkedPublicProofs = validateApplicationSecurityPublicHeaderProofs(
    publicHeaderProofs,
  );
  const privateSet = privateMaterialEntries(privateHeaders);
  let receiptSalt;
  let receiptKey;
  try {
    if (salt === null) receiptSalt = randomBytes(32);
    else if (Buffer.isBuffer(salt) && salt.length === 32) receiptSalt = Buffer.from(salt);
    else {
      throw new ApplicationSecurityLeaseError(
        'application_security_material_set_salt_invalid',
        'application security material set requires one 256-bit salt',
      );
    }
    const privateNames = privateSet.entries.map(entry => entry.name);
    if (canonicalJson(privateNames) !== canonicalJson(authoritySlots.map(slot => slot.headerName))) {
      throw new ApplicationSecurityLeaseError(
        'application_security_material_set_recipe_mismatch',
        'private application security headers do not exactly match their declared recipes',
      );
    }
    const publicProfile = compileApplicationSecurityErasedRequestProfile({
      method: request.method,
      url: request.url,
      headers: request.headers,
      bodySha256: request.bodySha256,
      bodyBytes: request.bodyBytes,
      authoritySlots,
      publicHeaderProofs: checkedPublicProofs,
      mode: 'public',
    });
    const fullHeaders = [
      ...Object.entries(request.headers),
      ...privateSet.entries.map(entry => [entry.name, entry.value]),
    ];
    const brokerProfile = compileApplicationSecurityErasedRequestProfile({
      method: request.method,
      url: request.url,
      headers: fullHeaders,
      bodySha256: request.bodySha256,
      bodyBytes: request.bodyBytes,
      authoritySlots,
      publicHeaderProofs: checkedPublicProofs,
      mode: 'private',
    });
    const expectedDigest = Buffer.from(expectedErasedRequestSha256, 'hex');
    const publicDigest = Buffer.from(publicProfile.erasedRequestSha256, 'hex');
    const brokerDigest = Buffer.from(brokerProfile.erasedRequestSha256, 'hex');
    try {
      if (!timingSafeEqual(expectedDigest, publicDigest)
        || !timingSafeEqual(publicDigest, brokerDigest)
        || publicProfile.targetOrigin !== receipt.targetOrigin
        || publicProfile.targetUrlSha256 !== receipt.targetUrlSha256) {
        throw new ApplicationSecurityLeaseError(
          'application_security_material_set_erasure_mismatch',
          'broker-private and public authority erasure do not produce one exact request',
        );
      }
    } finally {
      expectedDigest.fill(0);
      publicDigest.fill(0);
      brokerDigest.fill(0);
    }
    const context = {
      schema: 'apc-application-security-material-set-context.v1',
      profile: 'apc_semantic_security_erasure_v1',
      candidateId: receipt.candidateId,
      hypothesisSha256: receipt.hypothesisSha256,
      intentSha256: receipt.intentSha256,
      bindingReceiptSha256: receipt.bindingReceiptSha256,
      sessionScopeId: receipt.sessionScopeId,
      accountBindingSha256: receipt.accountBindingSha256,
      method: request.method,
      targetOrigin: receipt.targetOrigin,
      targetUrlSha256: publicProfile.targetUrlSha256,
      publicHeadersSha256: publicProfile.publicHeadersSha256,
      bodySha256: request.bodySha256,
      bodyBytes: request.bodyBytes,
      requestDigest: request.requestDigest,
      erasedRequestSha256: publicProfile.erasedRequestSha256,
      authoritySlots,
      publicHeaderProofs: checkedPublicProofs,
      destinationTransportWitnessSha256: witnessSha256,
    };
    const contextSha256 = sha256(canonicalJson(context));
    const info = Buffer.concat([MATERIAL_SET_KEY_DOMAIN, Buffer.from(contextSha256, 'hex')]);
    try {
      receiptKey = Buffer.from(hkdfSync('sha256', privateKey, receiptSalt, info, 32));
    } finally {
      info.fill(0);
    }
    const commitment = createHmac('sha256', receiptKey);
    updatePrivateHmacField(commitment, MATERIAL_SET_DOMAIN);
    updatePrivateHmacField(commitment, contextSha256);
    updatePrivateHmacField(commitment, request.method);
    updatePrivateHmacField(commitment, request.url);
    for (const [name, value] of Object.entries(request.headers)
      .map(([name, value]) => [name.toLowerCase(), value])
      .sort(([left], [right]) => compareAscii(left, right))) {
      updatePrivateHmacField(commitment, name);
      updatePrivateHmacField(commitment, value);
    }
    for (const entry of privateSet.entries) {
      updatePrivateHmacField(commitment, entry.name);
      updatePrivateHmacField(commitment, entry.bytes);
    }
    updatePrivateHmacField(commitment, request.bodySha256);
    updatePrivateHmacField(commitment, request.bodyBytes);
    const materialSetCommitment = commitment.digest('hex');
    const keyEpochId = createHmac('sha256', privateKey)
      .update(MATERIAL_SET_EPOCH_DOMAIN)
      .update(receipt.sessionScopeId)
      .update('\0')
      .update(receipt.accountBindingSha256)
      .digest('hex');
    const core = {
      schema: 'apc-application-security-material-set-attestation.v1',
      status: 'broker_material_set_attested',
      profile: 'apc_semantic_security_erasure_v1',
      candidateId: receipt.candidateId,
      hypothesisSha256: receipt.hypothesisSha256,
      intentSha256: receipt.intentSha256,
      bindingReceiptSha256: receipt.bindingReceiptSha256,
      sessionScopeId: receipt.sessionScopeId,
      accountBindingSha256: receipt.accountBindingSha256,
      method: request.method,
      targetOrigin: receipt.targetOrigin,
      targetUrlSha256: publicProfile.targetUrlSha256,
      publicHeadersSha256: publicProfile.publicHeadersSha256,
      bodySha256: request.bodySha256,
      bodyBytes: request.bodyBytes,
      requestDigest: request.requestDigest,
      erasedRequestSha256: publicProfile.erasedRequestSha256,
      authoritySlots,
      publicHeaderProofs: checkedPublicProofs,
      destinationTransportWitnessSha256: witnessSha256,
      contextSha256,
      keyDerivation: 'hkdf_sha256_receipt_salt_v1',
      keyEpochId,
      receiptSalt: receiptSalt.toString('base64'),
      privateHeaderNames: privateNames,
      privateHeaderCount: privateNames.length,
      materialSetCommitment,
      brokerErasureCompared: true,
      authorityValuesPresent: false,
      brokerOwnedCopiesZeroed: true,
      sourceStringsZeroizationVerified: false,
      runtimeInternalCopiesZeroed: false,
      implicitTransportHeadersCompared: false,
      wireBytesCompared: false,
      providerAcceptanceProved: false,
      targetRequests: 0,
      mutationDispatches: 0,
      materializationAuthority: false,
      dispatchAuthority: false,
    };
    return { ...core, attestationSha256: sha256(canonicalJson(core)) };
  } finally {
    for (const copy of privateSet.copies) copy.fill(0);
    if (receiptSalt) receiptSalt.fill(0);
    if (receiptKey) receiptKey.fill(0);
  }
}

export function validateApplicationSecurityMaterialSetAttestation(input) {
  let value;
  try {
    value = JSON.parse(canonicalJson(input));
  } catch (error) {
    throw new ApplicationSecurityLeaseError(
      'application_security_material_set_invalid',
      `application security material-set attestation is not canonical JSON: ${error.message}`,
    );
  }
  exactKeys(value, [
    'accountBindingSha256', 'attestationSha256', 'authoritySlots',
    'authorityValuesPresent', 'bindingReceiptSha256', 'bodyBytes', 'bodySha256',
    'brokerErasureCompared', 'brokerOwnedCopiesZeroed', 'candidateId',
    'contextSha256', 'destinationTransportWitnessSha256', 'dispatchAuthority',
    'erasedRequestSha256', 'hypothesisSha256', 'implicitTransportHeadersCompared',
    'intentSha256', 'keyDerivation', 'keyEpochId', 'materialSetCommitment',
    'materializationAuthority', 'method', 'mutationDispatches',
    'privateHeaderCount', 'privateHeaderNames', 'profile', 'providerAcceptanceProved',
    'publicHeaderProofs', 'publicHeadersSha256', 'receiptSalt', 'requestDigest',
    'runtimeInternalCopiesZeroed',
    'schema', 'sessionScopeId', 'sourceStringsZeroizationVerified', 'status',
    'targetOrigin', 'targetRequests', 'targetUrlSha256', 'wireBytesCompared',
  ], 'application security material-set attestation');
  const slots = checkedMaterialSetSlots(value.authoritySlots);
  let publicHeaderProofs;
  try {
    publicHeaderProofs = validateApplicationSecurityPublicHeaderProofs(
      value.publicHeaderProofs,
    );
  } catch (error) {
    throw new ApplicationSecurityLeaseError(
      'application_security_material_set_invalid',
      `application security material-set public-header proof is invalid: ${error.message}`,
    );
  }
  let salt;
  try {
    salt = Buffer.from(value.receiptSalt ?? '', 'base64');
  } catch {
    salt = Buffer.alloc(0);
  }
  const commonDigests = [
    value.accountBindingSha256, value.attestationSha256, value.bindingReceiptSha256,
    value.bodySha256, value.contextSha256, value.destinationTransportWitnessSha256,
    value.erasedRequestSha256, value.hypothesisSha256, value.intentSha256,
    value.keyEpochId, value.materialSetCommitment, value.publicHeadersSha256,
    value.requestDigest, value.targetUrlSha256,
  ];
  let canonicalTargetOrigin = false;
  try {
    const target = new URL(value.targetOrigin);
    const numericLoopback = target.protocol === 'http:'
      && ['127.0.0.1', '[::1]'].includes(target.hostname);
    canonicalTargetOrigin = (target.protocol === 'https:' || numericLoopback)
      && target.origin === value.targetOrigin && target.href === `${value.targetOrigin}/`
      && !target.username && !target.password && !target.search && !target.hash;
  } catch {
    canonicalTargetOrigin = false;
  }
  if (value.schema !== 'apc-application-security-material-set-attestation.v1'
    || value.status !== 'broker_material_set_attested'
    || value.profile !== 'apc_semantic_security_erasure_v1'
    || !/^application-protocol-[a-f0-9]{16}$/u.test(value.candidateId ?? '')
    || !SESSION_SCOPE_ID.test(value.sessionScopeId ?? '') || !/^[A-Z]+$/u.test(value.method ?? '')
    || commonDigests.some(digest => !SHA256_HEX.test(digest ?? ''))
    || canonicalTargetOrigin !== true || salt.length !== 32
    || salt.toString('base64') !== value.receiptSalt
    || value.keyDerivation !== 'hkdf_sha256_receipt_salt_v1'
    || canonicalJson(slots) !== canonicalJson(value.authoritySlots)
    || !Array.isArray(value.privateHeaderNames)
    || canonicalJson(value.privateHeaderNames) !== canonicalJson(slots.map(slot => slot.headerName))
    || value.privateHeaderCount !== value.privateHeaderNames.length
    || !Number.isSafeInteger(value.bodyBytes) || value.bodyBytes < 0 || value.bodyBytes > 64 * 1024
    || value.brokerErasureCompared !== true || value.authorityValuesPresent !== false
    || value.brokerOwnedCopiesZeroed !== true
    || value.sourceStringsZeroizationVerified !== false
    || value.runtimeInternalCopiesZeroed !== false
    || value.implicitTransportHeadersCompared !== false || value.wireBytesCompared !== false
    || value.providerAcceptanceProved !== false || value.targetRequests !== 0
    || value.mutationDispatches !== 0 || value.materializationAuthority !== false
    || value.dispatchAuthority !== false) {
    throw new ApplicationSecurityLeaseError(
      'application_security_material_set_invalid',
      'application security material-set attestation envelope is invalid',
    );
  }
  salt.fill(0);
  const context = {
    schema: 'apc-application-security-material-set-context.v1',
    profile: value.profile,
    candidateId: value.candidateId,
    hypothesisSha256: value.hypothesisSha256,
    intentSha256: value.intentSha256,
    bindingReceiptSha256: value.bindingReceiptSha256,
    sessionScopeId: value.sessionScopeId,
    accountBindingSha256: value.accountBindingSha256,
    method: value.method,
    targetOrigin: value.targetOrigin,
    targetUrlSha256: value.targetUrlSha256,
    publicHeadersSha256: value.publicHeadersSha256,
    bodySha256: value.bodySha256,
    bodyBytes: value.bodyBytes,
    requestDigest: value.requestDigest,
    erasedRequestSha256: value.erasedRequestSha256,
    authoritySlots: value.authoritySlots,
    publicHeaderProofs,
    destinationTransportWitnessSha256: value.destinationTransportWitnessSha256,
  };
  const { attestationSha256, ...core } = value;
  if (sha256(canonicalJson(context)) !== value.contextSha256
    || sha256(canonicalJson(core)) !== attestationSha256) {
    throw new ApplicationSecurityLeaseError(
      'application_security_material_set_invalid',
      'application security material-set attestation digest is invalid',
    );
  }
  return value;
}

export const applicationSecurityLeaseLimits = Object.freeze({
  maxMaterialBytes: MAX_MATERIAL_BYTES,
});
