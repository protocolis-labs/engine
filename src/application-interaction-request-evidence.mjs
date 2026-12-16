import { createHash } from 'node:crypto';

import { canonicalJson } from './canonical-json.mjs';
import { analyzeApplicationInteractionRequestFlows } from './application-interaction-request-flow.mjs';
import { deriveApplicationInteractionPresentation } from './application-form-presentation.mjs';

const SHA256 = /^[a-f0-9]{64}$/u;
const MAX_SOURCE_BYTES = 4 * 1024 * 1024;
const hash = value => createHash('sha256').update(value).digest('hex');
const fail = code => { throw Object.assign(new Error(code), { code }); };

function exactBytes(item, { url, bodySha256 }) {
  if (!item || item.url !== url || !Buffer.isBuffer(item.body) || item.body.length > MAX_SOURCE_BYTES
    || item.bodySha256 !== bodySha256 || !SHA256.test(bodySha256 ?? '') || hash(item.body) !== bodySha256) {
    return null;
  }
  const text = item.body.toString('utf8');
  return Buffer.from(text).equals(item.body) ? text : null;
}

function exactUrl(value) {
  try {
    const parsed = new URL(value);
    return ['http:', 'https:'].includes(parsed.protocol) && !parsed.username && !parsed.password && !parsed.hash
      ? parsed.href : null;
  } catch { return null; }
}

function networkEvidence(operation, flow) {
  const matches = operation?.evidence?.filter(item => item?.role === 'network-call'
    && item.provenance?.mode === 'direct' && item.provenance?.bundleUrl === item.sourceUrl
    && item.provenance?.bundleSha256 === flow.sourceSha256
    && Number.isInteger(item.byteStart) && Number.isInteger(item.byteEnd) && item.byteEnd > item.byteStart
    && SHA256.test(item.sha256 ?? '')) ?? [];
  const anchor = flow.anchors?.filter(item => item?.role === 'network'
    && Number.isInteger(item.byteStart) && Number.isInteger(item.byteEnd) && SHA256.test(item.sha256 ?? '')) ?? [];
  if (matches.length !== 1 || anchor.length !== 1
    || matches[0].byteStart !== anchor[0].byteStart || matches[0].byteEnd !== anchor[0].byteEnd
    || matches[0].sha256 !== anchor[0].sha256) fail('interaction_request_network_evidence_mismatch');
  return matches[0];
}

// Re-derives source, exact document presentation, operation URL materialization,
// request shape, and the network byte anchor. It grants neither selection nor
// dispatch authority; callers use the returned facts only as current evidence.
export function validateInteractionRequestSource(operation, sourceArtifacts = []) {
  const flow = operation?.interactionRequestFlow;
  const document = operation?.interactionRequestDocument;
  if (!flow || flow.schema !== 'apc-application-interaction-request-flow.v1'
    || !document || typeof document.url !== 'string' || !SHA256.test(document.bodySha256 ?? '')
    || operation.interactionRequestBaseUrl !== document.url || !Array.isArray(sourceArtifacts)) {
    fail('interaction_request_evidence_shape_invalid');
  }
  const sourceNetwork = networkEvidence(operation, flow);
  const sourceUrl = sourceNetwork.sourceUrl;
  const sourceMatches = sourceArtifacts.filter(item => item?.url === sourceUrl);
  const documentMatches = sourceArtifacts.filter(item => item?.url === document.url);
  if (sourceMatches.length !== 1 || documentMatches.length !== 1) fail('interaction_request_source_artifact_ambiguous');
  const source = exactBytes(sourceMatches[0], { url: sourceUrl, bodySha256: flow.sourceSha256 });
  const entrySource = exactBytes(documentMatches[0], document);
  if (source === null || entrySource === null) fail('interaction_request_source_bytes_invalid');
  const rederived = analyzeApplicationInteractionRequestFlows({ source }).flows
    .find(item => item.fetchStart === flow.fetchStart);
  if (!rederived || canonicalJson(rederived) !== canonicalJson(flow)) {
    fail('interaction_request_flow_retranslation_mismatch');
  }
  const baseUrl = exactUrl(operation.interactionRequestBaseUrl);
  let normalized;
  try { normalized = new URL(flow.request.template, baseUrl).href; } catch { fail('interaction_request_base_invalid'); }
  if (normalized !== operation.urlTemplate
    || canonicalJson(operation.urlBindings) !== canonicalJson(flow.request.urlBindings)
    || canonicalJson(operation.parameterNames) !== canonicalJson(flow.request.symbols)
    || canonicalJson(operation.requestTemplate) !== canonicalJson(flow.request.requestTemplate)
    || canonicalJson(operation.fetchContract) !== canonicalJson(flow.request.fetchContract)) {
    fail('interaction_request_operation_mismatch');
  }
  const presentation = deriveApplicationInteractionPresentation({
    entry: { url: document.url, body: documentMatches[0].body, bodySha256: document.bodySha256 },
    flow,
    sourceUrl,
  });
  if (!presentation || canonicalJson(operation.interactionPresentation) !== canonicalJson(presentation)) {
    fail('interaction_request_presentation_mismatch');
  }
  return { flow, presentation, networkEvidence: sourceNetwork };
}
