import { createHash } from 'node:crypto';

import { canonicalJson } from './canonical-json.mjs';
import { createDestinationProof } from './destination-proof.mjs';

const PLACEHOLDER = /\{([^}]+)\}/gu;
const SHA256_HEX = /^[a-f0-9]{64}$/u;
const GENERIC_IDENTIFIERS = new Set(['anonymous', 'fetch', 'get', 'module', 'request']);

const sha256 = value => createHash('sha256').update(value).digest('hex');

function uniqueSorted(values) {
  return [...new Set(values.filter(value => value !== null && value !== undefined && value !== ''))].sort();
}

function canonicalInputLocations(values) {
  const byKey = new Map();
  for (const item of values) byKey.set(`${item.location}\0${item.name}`, item);
  return [...byKey.values()].sort((left, right) => left.location.localeCompare(right.location) || left.name.localeCompare(right.name));
}

function protectedTarget(template) {
  const placeholders = [];
  const protectedTemplate = String(template ?? '').replace(PLACEHOLDER, (_match, name) => {
    const token = `apcinput${placeholders.length}x`;
    placeholders.push({ name, token });
    return token;
  });
  let parsed;
  try {
    parsed = new URL(protectedTemplate);
  } catch {
    return null;
  }
  const restore = value => {
    let result = value;
    for (const placeholder of placeholders) result = result.replaceAll(placeholder.token, `{${placeholder.name}}`);
    return result;
  };
  const query = [...parsed.searchParams.entries()]
    .map(([name, value]) => [restore(name), restore(value)])
    .sort((left, right) => left[0].localeCompare(right[0]) || left[1].localeCompare(right[1]));
  const queryTemplate = query.length === 0
    ? ''
    : `?${query.map(([name, value]) => `${encodeURIComponent(name).replaceAll('%7B', '{').replaceAll('%7D', '}')}=${encodeURIComponent(value).replaceAll('%7B', '{').replaceAll('%7D', '}')}`).join('&')}`;
  const inputLocations = [];
  for (const placeholder of placeholders) {
    const inPath = parsed.pathname.includes(placeholder.token);
    const inQuery = [...parsed.searchParams.entries()].some(([name, value]) => name.includes(placeholder.token) || value.includes(placeholder.token));
    if (inPath) inputLocations.push({ name: placeholder.name, location: 'path' });
    if (inQuery) inputLocations.push({ name: placeholder.name, location: 'query' });
  }
  return {
    origin: parsed.origin,
    pathTemplate: `${restore(parsed.pathname)}${queryTemplate}`,
    inputLocations: canonicalInputLocations(inputLocations),
  };
}

function evidenceSecurityMode(operation) {
  if (typeof operation.securityMode === 'string' && operation.securityMode.length > 0) return operation.securityMode;
  const values = uniqueSorted((operation.evidence ?? []).map(item => item.provenance?.securityMode));
  return values.length === 1 ? values[0] : null;
}

function responseRepresentation(operation) {
  const decoder = operation.response?.decoder;
  if (decoder === 'json') return 'application/json';
  if (decoder === 'text') return 'text/plain';
  return null;
}

function evidenceSubject(item) {
  const provenance = item?.provenance ?? {};
  if (provenance.mode === 'api-description' && SHA256_HEX.test(provenance.descriptionSha256 ?? '')) {
    return { sourceClass: 'api-description', digest: provenance.descriptionSha256 };
  }
  if (provenance.mode === 'runtime-capture' && SHA256_HEX.test(provenance.captureSha256 ?? '')) {
    return { sourceClass: 'runtime-capture', digest: provenance.captureSha256 };
  }
  const digest = provenance.bundleSha256 ?? provenance.artifactSha256;
  if (SHA256_HEX.test(digest ?? '')) return { sourceClass: 'shipped-artifact', digest };
  return null;
}

function evidenceSubjects(operation) {
  const grouped = new Map();
  for (const item of operation.evidence ?? []) {
    const subject = evidenceSubject(item);
    if (!subject) continue;
    if (!grouped.has(subject.sourceClass)) grouped.set(subject.sourceClass, new Set());
    grouped.get(subject.sourceClass).add(subject.digest);
  }
  return [...grouped.entries()]
    .map(([sourceClass, digests]) => ({ sourceClass, digests: [...digests].sort() }))
    .sort((left, right) => left.sourceClass.localeCompare(right.sourceClass));
}

function semanticIdentifier(operation) {
  const raw = operation.operationName ?? operation.functionHint ?? null;
  if (typeof raw !== 'string') return null;
  const normalized = raw.toLowerCase().replace(/[^a-z0-9]/gu, '');
  return normalized.length >= 4 && !GENERIC_IDENTIFIERS.has(normalized) ? normalized : null;
}

export function canonicalizeOperationEvidence(operation) {
  const target = protectedTarget(operation?.urlTemplate);
  if (!target || typeof operation?.method !== 'string') return null;
  const explicitInputLocations = Array.isArray(operation.inputLocations)
    ? operation.inputLocations
      .filter(item => item && typeof item.name === 'string' && typeof item.location === 'string')
      .map(item => ({ name: item.name, location: item.location }))
      .sort((left, right) => left.location.localeCompare(right.location) || left.name.localeCompare(right.name))
    : null;
  const claim = {
    method: operation.method.toUpperCase(),
    origin: target.origin,
    pathTemplate: target.pathTemplate,
    inputLocations: explicitInputLocations ? canonicalInputLocations(explicitInputLocations) : target.inputLocations,
    securityMode: evidenceSecurityMode(operation),
    responseRepresentation: responseRepresentation(operation),
  };
  return {
    schema: 'apc-operation-evidence-claim.v1',
    claim,
    claimDigest: sha256(canonicalJson(claim)),
    semanticIdentifier: semanticIdentifier(operation),
    subjects: evidenceSubjects(operation),
  };
}

function claimsLinked(left, right) {
  if (left.claim.method === right.claim.method
    && left.claim.origin === right.claim.origin
    && left.claim.pathTemplate === right.claim.pathTemplate) return true;
  return left.semanticIdentifier !== null && left.semanticIdentifier === right.semanticIdentifier;
}

function claimConflicts(left, right) {
  const fields = ['method', 'origin', 'pathTemplate', 'inputLocations', 'securityMode', 'responseRepresentation'];
  const conflicts = [];
  for (const field of fields) {
    const leftValue = left.claim[field];
    const rightValue = right.claim[field];
    if (leftValue === null || rightValue === null) continue;
    if (canonicalJson(leftValue) !== canonicalJson(rightValue)) {
      conflicts.push({ field, artifact: leftValue, description: rightValue });
    }
  }
  return conflicts;
}

function conflictReason(field) {
  return `operation_evidence_${field.replace(/[A-Z]/gu, match => `_${match.toLowerCase()}`)}_conflict`;
}

function mergeEvidence(...groups) {
  const byDigest = new Map();
  for (const item of groups.flat()) byDigest.set(canonicalJson(item), item);
  return [...byDigest.entries()].sort(([left], [right]) => left.localeCompare(right)).map(([, item]) => item);
}

function corroboratedOperation(artifactOperation, descriptionOperations, artifactClaim, descriptionClaims) {
  const evidence = mergeEvidence(artifactOperation.evidence, descriptionOperations.flatMap(operation => operation.evidence ?? []));
  const subjects = evidenceSubjects({ evidence });
  const securityModes = uniqueSorted([artifactClaim.claim.securityMode, ...descriptionClaims.map(item => item.claim.securityMode)]);
  const responseRepresentations = uniqueSorted([
    artifactClaim.claim.responseRepresentation,
    ...descriptionClaims.map(item => item.claim.responseRepresentation),
  ]);
  const reconciliation = {
    schema: 'apc-operation-reconciliation.v1',
    status: subjects.map(subject => subject.sourceClass).includes('shipped-artifact')
      && subjects.map(subject => subject.sourceClass).includes('api-description')
      ? 'independently-corroborated'
      : 'consistent',
    authorityClaim: {
      ...artifactClaim.claim,
      securityMode: securityModes[0] ?? null,
      responseRepresentation: responseRepresentations[0] ?? null,
    },
    claimDigests: uniqueSorted([artifactClaim.claimDigest, ...descriptionClaims.map(item => item.claimDigest)]),
    subjects,
    independentSourceClasses: uniqueSorted(subjects.map(subject => subject.sourceClass)),
  };
  reconciliation.reconciliationDigest = sha256(canonicalJson(reconciliation));
  return {
    ...artifactOperation,
    securityMode: reconciliation.authorityClaim.securityMode,
    evidence,
    reconciliation,
    destinationProof: createDestinationProof({
      kind: artifactOperation.destinationProof.kind,
      transport: artifactOperation.destinationProof.transport,
      urlTemplate: artifactOperation.urlTemplate,
      evidence,
      sourceClass: 'independently-reconciled-operation',
    }),
  };
}

function quarantinedDescriptionOperation(artifactOperation, artifactClaim, conflict) {
  const subjects = evidenceSubjects(artifactOperation);
  const reconciliation = {
    schema: 'apc-operation-reconciliation.v1',
    status: 'description-conflict-quarantined',
    authorityClaim: artifactClaim.claim,
    claimDigests: [artifactClaim.claimDigest],
    subjects,
    independentSourceClasses: uniqueSorted(subjects.map(subject => subject.sourceClass)),
    quarantinedDescriptionClaimDigests: conflict.descriptionClaimDigests,
    conflictDigests: [conflict.conflictDigest],
    precedence: [
      'verified-live-behavior',
      'shipped-artifact',
      'api-description',
      'heuristic-inference',
    ],
    authorityDecision: 'preserve-complete-shipped-artifact-quarantine-description',
  };
  reconciliation.reconciliationDigest = sha256(canonicalJson(reconciliation));
  return { ...artifactOperation, reconciliation };
}

export function reconcileOperationEvidence({ artifactOperations = [], descriptionOperations = [] } = {}) {
  const artifactEntries = artifactOperations.map(operation => ({ operation, canonical: canonicalizeOperationEvidence(operation) }));
  const descriptionEntries = descriptionOperations.map(operation => ({ operation, canonical: canonicalizeOperationEvidence(operation) }));
  const consumedDescriptions = new Set();
  const operations = [];
  const corroborated = [];
  const conflicts = [];
  const quarantined = [];

  for (const artifactEntry of artifactEntries) {
    if (!artifactEntry.canonical) {
      operations.push(artifactEntry.operation);
      continue;
    }
    const matches = descriptionEntries
      .map((entry, index) => ({ ...entry, index }))
      .filter(entry => entry.canonical && claimsLinked(artifactEntry.canonical, entry.canonical));
    if (matches.length === 0) {
      operations.push(artifactEntry.operation);
      continue;
    }
    const disagreements = matches.flatMap(match => claimConflicts(artifactEntry.canonical, match.canonical)
      .map(conflict => ({ ...conflict, descriptionClaimDigest: match.canonical.claimDigest })));
    for (const match of matches) consumedDescriptions.add(match.index);
    if (disagreements.length > 0) {
      const reasonCodes = uniqueSorted(disagreements.map(item => conflictReason(item.field)));
      const conflict = {
        schema: 'apc-operation-evidence-conflict.v1',
        reasonCode: reasonCodes[0],
        reasonCodes,
        semanticIdentifier: artifactEntry.canonical.semanticIdentifier,
        artifactClaimDigest: artifactEntry.canonical.claimDigest,
        descriptionClaimDigests: uniqueSorted(matches.map(match => match.canonical.claimDigest)),
        disagreements,
      };
      conflict.resolution = {
        outcome: 'preserved_stronger_artifact',
        preservedOperationId: artifactEntry.operation.id,
        quarantinedSourceClass: 'api-description',
      };
      conflict.conflictDigest = sha256(canonicalJson(conflict));
      conflicts.push(conflict);
      const preserved = quarantinedDescriptionOperation(
        artifactEntry.operation,
        artifactEntry.canonical,
        conflict,
      );
      operations.push(preserved);
      quarantined.push({
        operationId: preserved.id,
        reconciliationDigest: preserved.reconciliation.reconciliationDigest,
        conflictDigest: conflict.conflictDigest,
        quarantinedDescriptionClaimDigests: conflict.descriptionClaimDigests,
      });
      continue;
    }
    const merged = corroboratedOperation(
      artifactEntry.operation,
      matches.map(match => match.operation),
      artifactEntry.canonical,
      matches.map(match => match.canonical),
    );
    operations.push(merged);
    corroborated.push({
      operationId: merged.id,
      reconciliationDigest: merged.reconciliation.reconciliationDigest,
      independentSourceClasses: merged.reconciliation.independentSourceClasses,
      subjects: merged.reconciliation.subjects,
    });
  }

  for (let index = 0; index < descriptionEntries.length; index += 1) {
    if (!consumedDescriptions.has(index)) operations.push(descriptionEntries[index].operation);
  }
  return {
    schema: 'apc-operation-evidence-reconciliation-report.v1',
    operations,
    corroborated,
    conflicts,
    quarantined,
    artifactOperationCount: artifactOperations.length,
    descriptionOperationCount: descriptionOperations.length,
    executorOperationCount: operations.length,
  };
}

export function detectOperationEvidenceConflicts({
  trustedOperations = [],
  candidateOperations = [],
  candidateClass = 'candidate',
} = {}) {
  const conflicts = [];
  for (const trustedOperation of trustedOperations) {
    const trusted = canonicalizeOperationEvidence(trustedOperation);
    if (!trusted) continue;
    for (const candidateOperation of candidateOperations) {
      const candidate = canonicalizeOperationEvidence(candidateOperation);
      if (!candidate || !claimsLinked(trusted, candidate)) continue;
      const disagreements = claimConflicts(trusted, candidate).map(item => ({
        field: item.field,
        trusted: item.artifact,
        candidate: item.description,
      }));
      if (disagreements.length === 0) continue;
      const reasonCodes = uniqueSorted(disagreements.map(item => conflictReason(item.field)));
      const conflict = {
        schema: 'apc-operation-evidence-conflict.v1',
        reasonCode: reasonCodes[0],
        reasonCodes,
        candidateClass,
        operationId: trustedOperation.id,
        semanticIdentifier: trusted.semanticIdentifier,
        trustedClaimDigest: trusted.claimDigest,
        candidateClaimDigest: candidate.claimDigest,
        disagreements,
      };
      conflict.conflictDigest = sha256(canonicalJson(conflict));
      conflicts.push(conflict);
    }
  }
  return conflicts.sort((left, right) => left.conflictDigest.localeCompare(right.conflictDigest));
}
