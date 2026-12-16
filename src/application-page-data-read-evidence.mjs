import { createHash } from 'node:crypto';

import { canonicalJson } from './canonical-json.mjs';
import { compileApplicationPageDataReadFlows } from './application-page-data-read-flow.mjs';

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
  return Buffer.from(text, 'utf8').equals(item.body) ? text : null;
}

function exactDocument(value) {
  if (!value || canonicalJson(Object.keys(value).sort()) !== canonicalJson(['bodySha256', 'url'])
    || typeof value.url !== 'string' || !SHA256.test(value.bodySha256 ?? '')) {
    return null;
  }
  return value;
}

function networkEvidence(operation, flow) {
  if (!Array.isArray(operation?.evidence)) fail('page_data_read_evidence_shape_invalid');
  if (operation.evidence.filter(item => item?.role === 'network-call').length !== 1) {
    fail('page_data_read_network_evidence_mismatch');
  }
  const directSourceCalls = operation.evidence.filter(item => item?.role === 'network-call'
    && item.provenance?.mode === 'direct' && item.sourceUrl === flow.source.url
    && item.provenance?.bundleUrl === flow.source.url
    && item.provenance?.bundleSha256 === flow.source.bodySha256
    && Number.isInteger(item.byteStart) && Number.isInteger(item.byteEnd) && item.byteEnd > item.byteStart
    && SHA256.test(item.sha256 ?? ''));
  const anchors = flow.anchors?.filter(item => item?.role === 'network-call'
    && Number.isInteger(item.byteStart) && Number.isInteger(item.byteEnd) && item.byteEnd > item.byteStart
    && SHA256.test(item.sha256 ?? '')) ?? [];
  if (directSourceCalls.length !== 1 || anchors.length !== 1
    || directSourceCalls[0].byteStart !== anchors[0].byteStart
    || directSourceCalls[0].byteEnd !== anchors[0].byteEnd
    || directSourceCalls[0].sha256 !== anchors[0].sha256) {
    fail('page_data_read_network_evidence_mismatch');
  }
  return directSourceCalls[0];
}

function operationFacts(operation, flow, document) {
  if (!operation || operation.pageDataReadBaseUrl !== flow.document.url
    || canonicalJson(operation.pageDataReadDocument ?? null) !== canonicalJson(document)
    || operation.method !== 'GET' || operation.urlTemplate !== flow.request.url
    || canonicalJson(operation.urlBindings) !== canonicalJson([])
    || canonicalJson(operation.parameterNames) !== canonicalJson([])
    || canonicalJson(operation.requestTemplate) !== canonicalJson(flow.request.requestTemplate)
    || canonicalJson(operation.fetchContract) !== canonicalJson(flow.request.fetchContract)) {
    fail('page_data_read_operation_mismatch');
  }
}

// Re-derives the closed page-data flow against exact current source and entry
// bytes. The result is source evidence only: it neither selects an output nor
// authorizes dispatch or establishes application truth.
export function validateApplicationPageDataReadSource(operation, sourceArtifacts = []) {
  const flow = operation?.pageDataReadFlow;
  const document = exactDocument(operation?.pageDataReadDocument);
  if (!flow || flow.schema !== 'apc-application-page-data-read-flow.v1'
    || !flow.source || typeof flow.source.url !== 'string' || !SHA256.test(flow.source.bodySha256 ?? '')
    || !flow.document || typeof flow.document.url !== 'string' || !SHA256.test(flow.document.bodySha256 ?? '')
    || !document || canonicalJson(document) !== canonicalJson(flow.document) || !Array.isArray(sourceArtifacts)) {
    fail('page_data_read_evidence_shape_invalid');
  }
  const anchor = networkEvidence(operation, flow);
  const sourceMatches = sourceArtifacts.filter(item => item?.url === flow.source.url);
  const documentMatches = sourceArtifacts.filter(item => item?.url === document.url);
  if (sourceMatches.length !== 1 || documentMatches.length !== 1) fail('page_data_read_source_artifact_ambiguous');
  const source = exactBytes(sourceMatches[0], flow.source);
  const entryText = exactBytes(documentMatches[0], document);
  if (source === null || entryText === null) fail('page_data_read_source_bytes_invalid');
  const entry = { url: document.url, body: documentMatches[0].body, bodySha256: document.bodySha256 };
  const rederived = compileApplicationPageDataReadFlows({ source, sourceUrl: flow.source.url, entry }).flows
    .filter(item => item.fetchStart === flow.fetchStart);
  if (rederived.length !== 1 || canonicalJson(rederived[0]) !== canonicalJson(flow)) {
    fail('page_data_read_flow_retranslation_mismatch');
  }
  operationFacts(operation, flow, document);
  return { flow, networkEvidence: anchor };
}
