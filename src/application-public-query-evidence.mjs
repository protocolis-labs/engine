import { createHash } from 'node:crypto';
import { canonicalJson } from './canonical-json.mjs';

const hash = value => createHash('sha256').update(value).digest('hex');
const digest = value => hash(canonicalJson(value));
const hex = value => /^[a-f0-9]{64}$/u.test(value ?? '');
const keys = (value, expected) => value && typeof value === 'object' && !Array.isArray(value)
  && canonicalJson(Object.keys(value).sort()) === canonicalJson([...expected].sort());
const httpsUrl = (value, fragment = false) => {
  if (typeof value !== 'string' || Buffer.byteLength(value) > 8192) return false;
  try { const url = new URL(value); return url.protocol === 'https:' && !url.username && !url.password
    && (fragment || !url.hash) && url.href === value; } catch { return false; }
};
const forbiddenPathPart = value => ['__proto__', 'prototype', 'constructor'].includes(value);
const ownStringKey = value => typeof value === 'string' && value.length > 0
  && Buffer.byteLength(value, 'utf8') <= 256 && !forbiddenPathPart(value);
const ownStringPath = value => Array.isArray(value) && value.length >= 1 && value.length <= 8
  && value.every(ownStringKey);

// A signed evidence envelope is not fresh source translation. The application
// compiler must retranslate current bytes before issuing this exact capability.
export function validApplicationPublicQueryEvidence(body) {
  const p = body?.provenance;
  if (!keys(p, ['schema', 'entryUrl', 'entrySha256', 'sourceEvidence', 'sourceEvidenceDigest',
    'argumentConstraints', 'argumentConstraintDigest']) || p.schema !== 'apc-application-public-query-evidence.v1') return false;
  const e = p.sourceEvidence;
  if (!keys(e, ['planDigest', 'intentSha256', 'candidateDigest', 'artifactSetSha256', 'flowDigest',
    'presentationDigest', 'inputBindingDigest', 'outputSelectionDigest', 'entry', 'source', 'qualification'])
    || e.qualification !== 'current_source_translation_not_application_truth'
    || !keys(e.entry, ['url', 'bodySha256', 'responseReferrerPolicy'])
    || !keys(e.source, ['url', 'bodySha256']) || !httpsUrl(e.entry.url) || !httpsUrl(e.source.url, true)
    || !(e.entry.responseReferrerPolicy === null || (typeof e.entry.responseReferrerPolicy === 'string'
      && Buffer.byteLength(e.entry.responseReferrerPolicy) <= 4096))) return false;
  for (const field of ['planDigest', 'intentSha256', 'candidateDigest', 'artifactSetSha256', 'flowDigest',
    'presentationDigest', 'inputBindingDigest', 'outputSelectionDigest']) if (!hex(e[field])) return false;
  if (![e.entry.bodySha256, e.source.bodySha256, p.sourceEvidenceDigest, p.argumentConstraintDigest].every(hex)
    || p.sourceEvidenceDigest !== digest(e) || e.entry.url !== p.entryUrl || e.entry.bodySha256 !== p.entrySha256
    || e.artifactSetSha256 !== body.artifactDigest || e.planDigest !== body.candidateDigest
    || body.invalidationKeys?.sourceEvidenceDigest !== p.sourceEvidenceDigest
    || body.invalidationKeys?.candidateDigest !== body.candidateDigest
    || body.invalidationKeys?.artifactDigest !== body.artifactDigest
    || body.invalidationKeys?.authorizationInstanceId !== body.authorizationInstanceId
    || !Array.isArray(p.argumentConstraints) || !p.argumentConstraints.length || p.argumentConstraints.length > 16
    || p.argumentConstraints.some(item => item?.schema !== 'apc-public-control-constraint.v1' || item.status !== 'satisfied')
    || p.argumentConstraintDigest !== digest(p.argumentConstraints)) return false;
  const verifier = body.verifierPlan;
  if (verifier?.projectionValueType !== 'string' || !Array.isArray(verifier.projections)
    || verifier.projections.length === 0 || verifier.projections.length > 32) return false;
  if (verifier.projectionEncoding === 'own_string_key') {
    return new Set(verifier.projections).size === verifier.projections.length
      && verifier.projections.every(ownStringKey);
  }
  return verifier.projectionEncoding === 'own_string_path'
    && new Set(verifier.projections.map(path => canonicalJson(path))).size === verifier.projections.length
    && verifier.projections.every(ownStringPath);
}
