import { createHash } from 'node:crypto';
import { canonicalJson } from './canonical-json.mjs';
import { HtmlDocumentRepresentationError, parseHtmlDocumentRepresentation } from './html-document-representation.mjs';
import { APPLICATION_CHALLENGE_RECOVERY, isApplicationMitigationChallenge } from './application-response-challenge.mjs';

const hash = value => createHash('sha256').update(value).digest('hex');
const fail = () => { throw Object.assign(new Error('document read evidence or transport commitment is invalid'),
  { code: 'app_document_read_evidence_invalid' }); };
const exact = (a, b) => canonicalJson(a ?? null) === canonicalJson(b ?? null);
const media = value => String(value ?? '').split(';', 1)[0].trim().toLowerCase();
const SCHEMA = 'apc-document-read-contract.v1';
const CHALLENGE_CODE = 'app_document_read_challenge_recovery_unavailable';

function challengeDiagnostic(response, stage) {
  const bytes = Buffer.isBuffer(response?.body) ? response.body : null;
  return Object.freeze({ schema: 'apc-application-document-read-failure.v1', stage,
    ...APPLICATION_CHALLENGE_RECOVERY,
    status: Number.isInteger(response?.status) && response.status >= 100 && response.status <= 599
      ? response.status : null,
    finalUrlSha256: typeof response?.finalUrl === 'string' ? hash(response.finalUrl) : null,
    bodySha256: bytes === null ? null : hash(bytes), decodedBytes: bytes?.length ?? null,
  });
}

function rejectChallenge(response, stage) {
  if (isApplicationMitigationChallenge(response?.headers)) {
    throw Object.assign(new Error('document is challenge content; application recovery is required but unavailable'),
      { code: CHALLENGE_CODE, diagnostic: challengeDiagnostic(response, stage) });
  }
}

function acquisitionPath(requestedUrl, finalUrl, redirects) {
  if (!Array.isArray(redirects) || redirects.length > 4) fail();
  const checkedUrl = value => {
    let parsed;
    try { parsed = new URL(value); } catch { fail(); }
    if (parsed.href !== value || parsed.username || parsed.password || parsed.hash
      || !['http:', 'https:'].includes(parsed.protocol)) fail();
    return parsed.href;
  };
  let previous = checkedUrl(requestedUrl);
  for (const step of redirects) {
    if (!exact(Object.keys(step ?? {}).sort(), ['from', 'status', 'to']) || step.from !== previous
      || ![301, 302, 303, 307, 308].includes(step.status)) fail();
    previous = checkedUrl(step.to);
  }
  if (previous !== checkedUrl(finalUrl)) fail();
  return { requestedUrl, redirects: JSON.parse(canonicalJson(redirects)) };
}

function checkedVariant(variant) {
  if (!variant || variant.credentialAccess === true
    || variant.schema === 'apc-authenticated-acquisition-request-variant.v1'
    || !/^[a-f0-9]{64}$/u.test(variant.requestVariantSha256 ?? '')) fail();
  const { requestVariantSha256, ...core } = variant;
  if (core.method !== 'GET' || hash(canonicalJson(core)) !== requestVariantSha256) fail();
  return JSON.parse(canonicalJson(variant));
}

// This optional discovery lane must not disable independently compiled API
// operations. Authenticated acquisition commitments currently bind the
// application-artifact request, not the separately permitted application-read
// dispatch. Until that custody join exists, report the missing proof explicitly;
// never reinterpret an opaque HMAC as a public hash or substitute an anonymous
// request profile. This is a transport capability gap, not a site policy.
export async function compileDocumentReadCandidate({ entry, client }) {
  const result = (status, reasonCode, operation = null, diagnostic = null) => ({ operation, report: {
    schema: 'apc-document-read-compilation.v1', status, reasonCode,
    authority: false, dispatchAuthority: false,
    ...(diagnostic ? { diagnostic } : {}),
  } });
  if (isApplicationMitigationChallenge(entry?.headers)) {
    return result('unavailable', CHALLENGE_CODE, null, challengeDiagnostic(entry, 'document_compilation'));
  }
  if (!['text/html', 'application/xhtml+xml'].includes(media(entry?.headers?.['content-type']))) {
    return result('not_applicable', 'app_document_read_non_html');
  }
  if (entry?.credentialAccess === true || client?.credentialAccess === true) {
    return result('unavailable', 'app_document_read_authenticated_dispatch_binding_unavailable');
  }
  if (typeof client?.describeAcquisitionRequestVariant !== 'function') {
    return result('unavailable', 'app_document_read_request_variant_unavailable');
  }
  const requestVariant = await client.describeAcquisitionRequestVariant(entry.finalUrl);
  let operation;
  try { operation = compileDocumentReadOperation({ entry, requestVariant }); }
  catch (error) {
    if (!(error instanceof HtmlDocumentRepresentationError) || ![
      'html_document_input_limit', 'html_document_input_invalid',
      'html_document_tree_limit', 'html_document_parse_invalid',
    ].includes(error.code)) throw error;
    return result('unavailable', error.code);
  }
  return operation ? result('compiled', null, operation)
    : result('not_applicable', 'app_document_read_empty_representation');
}

// A catalog name is a stable selection handle, never authority. The exact
// current document evidence and transport commitment are re-derived and signed
// on every invocation, including when document bytes change between calls.
export function documentReadSelectionIdentity(operation) {
  const contract = operation?.response?.documentReadContract;
  if (!contract || contract.schema !== SCHEMA) return null;
  return { schema: 'apc-document-read-selection.v1', method: 'GET',
    url: contract.url, representation: 'apc-html-document-representation.v1' };
}

function evidenceFor(contract) {
  return [{ role: 'acquired-entry-document', sourceUrl: contract.url,
    representation: 'html-document', sha256: contract.acquiredBodySha256,
    provenance: { mode: 'document-acquisition', bodySha256: contract.acquiredBodySha256,
      contentType: contract.contentType, acquisitionPathSha256: hash(canonicalJson(contract.acquisition)),
      requestVariantSha256: contract.requestVariant.requestVariantSha256 } }];
}

export function compileDocumentReadOperation({ entry, requestVariant }) {
  rejectChallenge(entry, 'document_compilation');
  if (!['text/html', 'application/xhtml+xml'].includes(media(entry?.headers?.['content-type']))) return null;
  if (entry.status !== 200 || !Buffer.isBuffer(entry.body) || hash(entry.body) !== entry.bodySha256) fail();
  const url = new URL(entry.finalUrl);
  if (url.href !== entry.finalUrl || url.username || url.password || url.hash || !['https:', 'http:'].includes(url.protocol)) fail();
  // Check source and transport evidence before any optional representation
  // limit, so the candidate wrapper cannot hide a malformed commitment.
  const variant = checkedVariant(requestVariant);
  const acquisition = acquisitionPath(entry.requestedUrl ?? entry.finalUrl, entry.finalUrl, entry.redirects ?? []);
  const representation = parseHtmlDocumentRepresentation({ body: entry.body, url: url.href,
    contentType: entry.headers['content-type'] });
  if (!representation.text && !representation.title && !representation.links.length) return null;
  const core = { schema: SCHEMA, url: url.href, acquiredBodySha256: entry.bodySha256,
    acquisition,
    contentType: media(entry.headers['content-type']),
    representation: 'apc-html-document-representation.v1', requestVariant: variant };
  const contract = { ...core, contractSha256: hash(canonicalJson(core)) };
  const evidence = evidenceFor(contract);
  return { id: `document-read:${hash(url.href)}`, protocol: url.protocol.slice(0, -1), method: 'GET', effectClass: 'read',
    functionHint: 'readDocument', operationName: 'document.read', urlTemplate: url.href,
    baseResolution: 'acquired-document', representation: 'html-document', parameterNames: [],
    response: { decoder: 'html-document', projections: [], documentReadContract: contract }, evidence,
    destinationProof: { schema: 'apc-destination-proof.v1', status: 'proved', kind: 'document-acquisition',
      transport: 'http-document', targetOrigin: url.origin, sourceClass: 'current-entry-document',
      evidenceDigest: hash(canonicalJson(evidence)) } };
}

export function validateDocumentReadContract(operation) {
  const contract = operation?.response?.documentReadContract;
  if (!contract || contract.schema !== SCHEMA) fail();
  const { contractSha256, ...core } = contract;
  if (!exact(Object.keys(core).sort(), ['acquiredBodySha256', 'acquisition', 'contentType', 'representation', 'requestVariant', 'schema', 'url'])
    || hash(canonicalJson(core)) !== contractSha256 || !/^[a-f0-9]{64}$/u.test(core.acquiredBodySha256 ?? '')
    || !['text/html', 'application/xhtml+xml'].includes(core.contentType)
    || core.representation !== 'apc-html-document-representation.v1') fail();
  checkedVariant(core.requestVariant);
  if (!exact(core.acquisition, acquisitionPath(core.acquisition?.requestedUrl, core.url, core.acquisition?.redirects))) fail();
  let url;
  try { url = new URL(core.url); } catch { fail(); }
  if (url.href !== core.url || url.username || url.password || url.hash || !['http:', 'https:'].includes(url.protocol)
    || operation.id !== `document-read:${hash(url.href)}` || operation.method !== 'GET'
    || operation.urlTemplate !== core.url || operation.baseResolution !== 'acquired-document'
    || operation.representation !== 'html-document'
    || (operation.protocol !== undefined && operation.protocol !== url.protocol.slice(0, -1))
    || !exact(operation.response, { decoder: 'html-document', projections: [], documentReadContract: contract })
    || operation.destinationProof?.kind !== 'document-acquisition'
    || operation.destinationProof?.transport !== 'http-document'
    || operation.destinationProof?.targetOrigin !== url.origin
    || operation.destinationProof?.evidenceDigest !== hash(canonicalJson(evidenceFor(contract)))
    || (operation.evidence !== undefined && !exact(operation.evidence, evidenceFor(contract)))
    || (operation.bindings !== undefined && !exact(operation.bindings, []))
    || (operation.parameterNames !== undefined && !exact(operation.parameterNames, []))
    || (operation.headers !== undefined && !exact(operation.headers, {}))
    || operation.readCachePolicy || operation.requestTemplate || operation.fetchContract
    || operation.formRequestFlow || operation.pageDataReadFlow || operation.interactionRequestFlow) fail();
  return contract;
}

export function validateDocumentReadSource(operation, sourceArtifacts) {
  const contract = validateDocumentReadContract(operation);
  const matches = sourceArtifacts.filter(item => item?.url === contract.url);
  if (matches.length !== 1) fail();
  const source = matches[0];
  const rebuilt = compileDocumentReadOperation({ entry: { status: 200, finalUrl: source.url,
    requestedUrl: source.requestedUrl ?? source.url, redirects: source.redirects ?? [],
    body: source.body, bodySha256: source.bodySha256, headers: source.headers }, requestVariant: contract.requestVariant });
  if (!rebuilt || !exact(rebuilt.evidence, operation.evidence) || !exact(rebuilt.response, operation.response)) fail();
  return { schema: 'apc-read-source-validation.v1', sourceKind: 'acquired_html_document',
    operationId: operation.id, sourceSha256: source.bodySha256,
    contractSha256: contract.contractSha256, requestVariantSha256: contract.requestVariant.requestVariantSha256 };
}

export async function assertDocumentReadTransport(operation, client) {
  const contract = validateDocumentReadContract(operation);
  if (typeof client.describeAcquisitionRequestVariant !== 'function') fail();
  const current = await client.describeAcquisitionRequestVariant(contract.url);
  if (!exact(checkedVariant(current), contract.requestVariant)) {
    throw Object.assign(new Error('document read transport changed after compilation'),
      { code: 'app_document_read_transport_mismatch' });
  }
}

export function verifyDocumentReadResponse(response, operation) {
  const contract = validateDocumentReadContract(operation);
  rejectChallenge(response, 'selected_document_read');
  if (response.status !== 200 || response.finalUrl !== contract.url
    || !Array.isArray(response.redirects) || response.redirects.length
    || media(response.headers?.['content-type']) !== contract.contentType) fail();
  return parseHtmlDocumentRepresentation({ body: response.body, url: contract.url,
    contentType: response.headers['content-type'] });
}
