// REQUEST33: what the request lane says in public. The approval challenge of a human-bound request never appears; an
// operation is listed as an inference. Exact private requests appear only in the human approval view.
import { authorityQueryEntry } from './request-query-authority.mjs';

export function publicSourceActionChild(child) {
  if (!child?.approval?.humanBound) return child;
  const { challenge: _challenge, ...approval } = child.approval;
  return { ...child, approval };
}
const CLOSED_QUERY_KEY = /^[A-Za-z0-9_$-]{1,64}$/u;
function publicTemplate(template) {
  if (typeof template !== 'string' || !template.includes('?')) return { template, authority: false };
  const index = template.indexOf('?');
  const prefix = template.slice(0, index);
  let authority = false;
  const query = template.slice(index + 1).split('&').map(part => {
    const equals = part.indexOf('=');
    const rawKey = equals < 0 ? part : part.slice(0, equals);
    let key;
    try { key = decodeURIComponent(rawKey.replace(/\+/gu, ' ')); } catch { key = ''; }
    const value = equals < 0 ? '' : part.slice(equals + 1);
    let decodedValue;
    try { decodedValue = decodeURIComponent(value.replace(/\+/gu, ' ')); } catch { decodedValue = ''; }
    if (authorityQueryEntry(key, decodedValue)) authority = true;
    const safeKey = CLOSED_QUERY_KEY.test(key) ? key : '[field]';
    return `${safeKey}=${/^\{id\d+\}$/u.test(value) ? value : '[redacted]'}`;
  }).join('&');
  return { template: authority ? null : `${prefix}?${query}`, authority };
}
export function requestCatalogListing(envelope, rawOperations = []) {
  const body = JSON.parse(Buffer.from(envelope.envelope.payload, 'base64').toString('utf8'));
  const raw = new Map(rawOperations.map(item => [item.id, item]));
  const operations = (body.operations ?? []).map(item => {
    const operation = { ...item.publicOperation, ...(raw.get(item.rawOperationId)?.clientCall ? { clientCall: raw.get(item.rawOperationId).clientCall } : {}) };
    const publicUrl = publicTemplate(operation.urlTemplate ?? null);
    return { token: publicUrl.authority ? null : item.operationId, status: publicUrl.authority ? 'refused' : item.status, ...(publicUrl.authority ? { reasonCode: 'authority_query' } : item.reasonCode ? { reasonCode: item.reasonCode } : {}),
      method: operation.method ?? null, urlTemplate: publicUrl.template, effectClass: operation.effectClass ?? null,
      ...(['open', 'closed'].includes(operation.artifactSet ?? operation.clientCall?.artifactSet)
        ? { artifactSet: operation.artifactSet ?? operation.clientCall.artifactSet } : {}),
      argumentNames: operation.parameterNames ?? [], ...(operation.clientCall || operation.inferenceStatus ? { inferenceStatus: 'inferred_from_client_code' } : {}),
      bodyEncoding: operation.clientCall?.bodyEncoding ?? operation.bodyEncoding ?? null, bodyFields: (operation.clientCall?.bodyFields ?? operation.bodyFields ?? []).filter(name => typeof name === 'string' && CLOSED_QUERY_KEY.test(name)).slice(0, 32) };
  });
  return { schema: 'apc-request-catalog.v1', operations };
}
