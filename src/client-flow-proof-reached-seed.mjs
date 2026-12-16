import { isClientCallSiteInference } from './application-call-site-inference.mjs';
import { createHash } from 'node:crypto';

import { canonicalJson } from './canonical-json.mjs';
import {
  validateApplicationAmbientSessionTransportProof,
  validateApplicationFetchContract,
  verifyApplicationAmbientSessionTransportProofSource,
} from './application-ambient-session-transport.mjs';

const MAX_SEED_ARTIFACTS = 24;
const MAX_SEED_OPERATIONS = 512;
const SHA256_RE = /^[a-f0-9]{64}$/u;
const sha256 = value => createHash('sha256').update(value).digest('hex');
const IMPLEMENTATION_SHA256 = sha256([
  'APC-CLIENT-FLOW-PROOF-REACHED-SEED-V1',
  'artifact=url+body-sha256',
  'module=positive-summary+query-leaf-root+anchor-selectors',
  'operation=proved-request-semantics+evidence-dependency-roots',
  'ambient-session-transport=current-artifact-source-replay+closed-source-set',
  'evidence=seed-global-deduplicated-artifact-bound-table',
  'authority=false',
].join('\0'));

function productJson(value) {
  return canonicalJson(value, {
    maxDepth: 256,
    maxNodes: 1_000_000,
    maxBytes: 32 * 1024 * 1024,
  });
}

function detached(value) {
  return JSON.parse(productJson(value));
}

function artifactEntries(artifacts, { verifyBytes = true } = {}) {
  if (!Array.isArray(artifacts) || artifacts.length === 0
    || artifacts.length > MAX_SEED_ARTIFACTS) {
    throw new TypeError('proof-reached seed artifact set is invalid');
  }
  const entries = artifacts.map(artifact => {
    if (!artifact || typeof artifact.url !== 'string' || typeof artifact.source !== 'string') {
      throw new TypeError('proof-reached seed artifact is invalid');
    }
    const artifactUrl = new URL(artifact.url).href;
    if (artifactUrl !== artifact.url || !['https:', 'http:'].includes(new URL(artifactUrl).protocol)) {
      throw new TypeError('proof-reached seed artifact URL is invalid');
    }
    if (!SHA256_RE.test(artifact.bodySha256 ?? '')) {
      throw new TypeError('proof-reached seed artifact digest is unavailable');
    }
    const artifactBodySha256 = verifyBytes
      ? sha256(Buffer.from(artifact.source, 'utf8'))
      : artifact.bodySha256;
    if (artifact.bodySha256 !== artifactBodySha256) {
      throw new TypeError('proof-reached seed artifact digest does not match source');
    }
    return { artifactUrl, artifactBodySha256 };
  }).sort((left, right) => left.artifactUrl.localeCompare(right.artifactUrl));
  if (new Set(entries.map(item => item.artifactUrl)).size !== entries.length) {
    throw new TypeError('proof-reached seed artifact URLs must be unique');
  }
  return entries;
}

function artifactSetSha256(entries) {
  return sha256(`APC-CLIENT-FLOW-PROOF-REACHED-ARTIFACT-SET-V1\0${productJson(entries)}`);
}

function queryRootSha256(moduleSummaries) {
  const leaves = moduleSummaries.map(summary => ({
    artifactUrl: summary.artifactUrl,
    localQuerySha256: summary.queryLeaf?.localQuerySha256,
    status: summary.status,
    dependencyUrls: summary.dependencyUrls,
    reasonCodes: summary.reasonCodes,
  }));
  return sha256(`APC-CLIENT-FLOW-QUERY-ROOT-SEMANTIC-V1\0${productJson({
    schema: 'apc-client-flow-query-root-semantic.v1',
    leaves,
  })}`);
}

function anchorProjection(selector) {
  const semantic = {
    schema: 'apc-client-flow-anchor-selector-semantic.v1',
    astPath: selector.astPath,
    nodeType: selector.nodeType,
    nodeSemanticSha256: selector.nodeSemanticSha256,
    role: selector.role,
  };
  if (selector.selectorSha256 !== sha256(
    `APC-CLIENT-FLOW-ANCHOR-SELECTOR-SEMANTIC-V1\0${productJson(semantic)}`,
  )) throw new TypeError('proof-reached seed anchor selector is invalid');
  return {
    astPath: detached(selector.astPath),
    nodeType: selector.nodeType,
    nodeSemanticSha256: selector.nodeSemanticSha256,
    role: selector.role,
    selectorSha256: selector.selectorSha256,
    priorEvidence: detached(selector.priorEvidence),
  };
}

function moduleProjection(summary, artifactsByUrl) {
  const artifact = artifactsByUrl.get(summary.artifactUrl);
  if (!artifact || artifact.artifactBodySha256 !== summary.artifactBodySha256
    || summary.status !== 'positive_or_connected'
    || !SHA256_RE.test(summary.semanticSha256 ?? '')
    || !SHA256_RE.test(summary.queryLeaf?.localQuerySha256 ?? '')
    || !Array.isArray(summary.dependencyUrls) || !Array.isArray(summary.reasonCodes)
    || !Array.isArray(summary.anchorSelectors)
    || !['eligible_current_rebind', 'exact_only'].includes(summary.positiveReuse?.status)) {
    throw new TypeError('proof-reached seed positive module summary is invalid');
  }
  const anchors = summary.anchorSelectors.map(anchorProjection);
  const core = {
    artifactUrl: summary.artifactUrl,
    artifactBodySha256: summary.artifactBodySha256,
    semanticSha256: summary.semanticSha256,
    localQuerySha256: summary.queryLeaf.localQuerySha256,
    dependencyUrls: detached(summary.dependencyUrls),
    reasonCodes: detached(summary.reasonCodes),
    positiveReuseStatus: summary.positiveReuse.status,
    positiveReuseRefusalCodes: detached(summary.positiveReuse.refusalCodes ?? []),
    anchors,
  };
  return {
    ...core,
    moduleProjectionSha256: sha256(
      `APC-CLIENT-FLOW-PROOF-REACHED-MODULE-V1\0${productJson(core)}`,
    ),
  };
}

const OPERATION_SEMANTIC_KEYS = [
  'inferenceStatus', 'clientCall', 'sourceBinding', 'publicUrlTemplate',
  'method',
  'urlTemplate',
  'sourceUrlTemplate',
  'clientUrlTemplate',
  'parameterNames',
  'requestTemplate',
  'urlBindings',
  'queryFlowProof',
  'payloadFlowProof',
  'headerFlowProof',
  'fetchContract',
  'ambientSessionTransportProof',
  'headerSecurityIntent',
  'securityMode',
];

function operationProjection(
  operation,
  artifactsByUrl,
  evidenceDependenciesByDigest,
  { verifyEvidenceDigest = true, artifacts = [] } = {},
) {
  if (!operation || typeof operation.id !== 'string' || typeof operation.method !== 'string'
    || !(operation.destinationProof?.status === 'proved' && !operation.clientCall || isClientCallSiteInference(operation)) || !Array.isArray(operation.evidence)) {
    throw new TypeError('proof-reached seed operation is invalid');
  }
  const evidenceDigest = verifyEvidenceDigest
    ? sha256(productJson(operation.evidence))
    : operation.destinationProof.evidenceDigest;
  if (!SHA256_RE.test(evidenceDigest ?? '')
    || verifyEvidenceDigest && operation.destinationProof.evidenceDigest !== evidenceDigest) {
    throw new TypeError('proof-reached seed destination evidence digest is invalid');
  }
  const evidenceDependencySha256s = operation.evidence.map(evidence => {
    const artifact = artifactsByUrl.get(evidence.sourceUrl);
    const provenanceDigests = [
      evidence.provenance?.artifactSha256,
      evidence.provenance?.bundleSha256,
      evidence.provenance?.mapSha256,
    ];
    if (!artifact || !SHA256_RE.test(evidence.sha256 ?? '')
      || !provenanceDigests.includes(artifact.artifactBodySha256)
      || typeof evidence.role !== 'string') {
      throw new TypeError('proof-reached seed operation evidence is invalid');
    }
    const core = {
      artifactUrl: evidence.sourceUrl,
      artifactBodySha256: artifact.artifactBodySha256,
      role: evidence.role,
      evidenceSha256: evidence.sha256,
    };
    const evidenceDependencySha256 = sha256(
      `APC-CLIENT-FLOW-PROOF-REACHED-EVIDENCE-V1\0${productJson(core)}`,
    );
    evidenceDependenciesByDigest.set(evidenceDependencySha256, {
      ...core,
      evidenceDependencySha256,
    });
    return evidenceDependencySha256;
  }).sort();
  const requestSemantics = {};
  for (const key of OPERATION_SEMANTIC_KEYS) {
    if (operation[key] !== undefined) requestSemantics[key] = detached(operation[key]);
  }
  if (requestSemantics.ambientSessionTransportProof) {
    verifyApplicationAmbientSessionTransportProofSource({
      proof: requestSemantics.ambientSessionTransportProof,
      operation,
      artifacts,
    });
  }
  if (requestSemantics.fetchContract) {
    const fetchContract = validateApplicationFetchContract(requestSemantics.fetchContract, {
      method: requestSemantics.method,
    });
    if (requestSemantics.ambientSessionTransportProof
      && productJson(fetchContract)
        !== productJson(requestSemantics.ambientSessionTransportProof.fetchContract)) {
      throw new TypeError('proof-reached seed Fetch contract is detached from its ambient proof');
    }
  }
  const core = {
    operationId: operation.id,
    requestSemantics,
    destinationProof: {
      kind: operation.destinationProof.kind,
      transport: operation.destinationProof.transport,
      sourceClass: operation.destinationProof.sourceClass,
      evidenceDigest,
    },
    evidenceDependencySha256s,
  };
  return {
    ...core,
    operationProjectionSha256: sha256(
      `APC-CLIENT-FLOW-PROOF-REACHED-OPERATION-V1\0${productJson(core)}`,
    ),
  };
}

function compileSeed({ artifacts, result, verifySource }) {
  const entries = artifactEntries(artifacts, { verifyBytes: verifySource });
  const artifactsByUrl = new Map(entries.map(item => [item.artifactUrl, item]));
  const summaries = result?.report?.moduleSummaries;
  if (result?.report?.schema !== 'apc-client-flow-report.v1'
    || !Array.isArray(result.operations) || result.operations.length > MAX_SEED_OPERATIONS
    || !Array.isArray(summaries) || summaries.length !== entries.length
    || result.report.queryRoot?.queryRootSha256 !== queryRootSha256(summaries)) {
    throw new TypeError('proof-reached seed client-flow result is invalid');
  }
  const summaryUrls = summaries.map(item => item.artifactUrl).sort();
  if (productJson(summaryUrls) !== productJson(entries.map(item => item.artifactUrl))) {
    throw new TypeError('proof-reached seed summaries do not cover the artifact set');
  }
  const modules = summaries.filter(item => item.status === 'positive_or_connected')
    .map(summary => moduleProjection(summary, artifactsByUrl))
    .sort((left, right) => left.artifactUrl.localeCompare(right.artifactUrl));
  const evidenceDependenciesByDigest = new Map();
  const operations = result.operations.filter(item => item.destinationProof?.status === 'proved' && !item.clientCall || isClientCallSiteInference(item))
    .map(operation => operationProjection(operation, artifactsByUrl, evidenceDependenciesByDigest, {
      verifyEvidenceDigest: verifySource,
      artifacts,
    }))
    .sort((left, right) => left.operationId.localeCompare(right.operationId));
  const evidenceDependencies = [...evidenceDependenciesByDigest.values()]
    .sort((left, right) => left.evidenceDependencySha256.localeCompare(right.evidenceDependencySha256));
  const core = {
    schema: 'apc-client-flow-proof-reached-seed.v1',
    implementationSha256: IMPLEMENTATION_SHA256,
    artifactSet: entries,
    artifactSetSha256: artifactSetSha256(entries),
    queryRootSha256: result.report.queryRoot.queryRootSha256,
    frameworks: detached(result.report.frameworks),
    modules,
    evidenceDependencies,
    operations,
    promotionStatus: 'candidate',
    sourceVerificationRequired: true,
    authority: false,
  };
  return {
    ...core,
    seedSha256: sha256(`APC-CLIENT-FLOW-PROOF-REACHED-SEED-V1\0${productJson(core)}`),
  };
}

export function compileClientFlowProofReachedSeed({ artifacts, result } = {}) {
  return compileSeed({ artifacts, result, verifySource: true });
}

export function compileClientFlowProofReachedSeedCandidate({ artifacts, result } = {}) {
  return compileSeed({ artifacts, result, verifySource: false });
}

export function validateClientFlowProofReachedSeed(seed) {
  const fail = () => { throw new TypeError('client-flow proof-reached seed is invalid'); };
  let detachedSeed;
  try {
    detachedSeed = detached(seed);
  } catch {
    fail();
  }
  if (detachedSeed?.schema !== 'apc-client-flow-proof-reached-seed.v1'
    || detachedSeed.implementationSha256 !== IMPLEMENTATION_SHA256
    || detachedSeed.authority !== false || detachedSeed.promotionStatus !== 'candidate'
    || detachedSeed.sourceVerificationRequired !== true
    || !SHA256_RE.test(detachedSeed.seedSha256 ?? '')
    || !SHA256_RE.test(detachedSeed.artifactSetSha256 ?? '')
    || !SHA256_RE.test(detachedSeed.queryRootSha256 ?? '')
    || !Array.isArray(detachedSeed.artifactSet)
    || detachedSeed.artifactSet.length < 1 || detachedSeed.artifactSet.length > MAX_SEED_ARTIFACTS
    || !Array.isArray(detachedSeed.frameworks) || !Array.isArray(detachedSeed.modules)
    || !Array.isArray(detachedSeed.evidenceDependencies)
    || !Array.isArray(detachedSeed.operations) || detachedSeed.operations.length > MAX_SEED_OPERATIONS
    || detachedSeed.artifactSet.some(item => typeof item.artifactUrl !== 'string'
      || !SHA256_RE.test(item.artifactBodySha256 ?? ''))
    || artifactSetSha256(detachedSeed.artifactSet) !== detachedSeed.artifactSetSha256
    || detachedSeed.modules.some(item => !SHA256_RE.test(item.moduleProjectionSha256 ?? '')
      || item.moduleProjectionSha256 !== sha256(
        `APC-CLIENT-FLOW-PROOF-REACHED-MODULE-V1\0${productJson({
          artifactUrl: item.artifactUrl,
          artifactBodySha256: item.artifactBodySha256,
          semanticSha256: item.semanticSha256,
          localQuerySha256: item.localQuerySha256,
          dependencyUrls: item.dependencyUrls,
          reasonCodes: item.reasonCodes,
          positiveReuseStatus: item.positiveReuseStatus,
          positiveReuseRefusalCodes: item.positiveReuseRefusalCodes,
          anchors: item.anchors,
        })}`,
      ))
    || detachedSeed.evidenceDependencies.some(item => !SHA256_RE.test(item.evidenceDependencySha256 ?? '')
      || item.evidenceDependencySha256 !== sha256(
        `APC-CLIENT-FLOW-PROOF-REACHED-EVIDENCE-V1\0${productJson({
          artifactUrl: item.artifactUrl,
          artifactBodySha256: item.artifactBodySha256,
          role: item.role,
          evidenceSha256: item.evidenceSha256,
        })}`,
      ))
    || new Set(detachedSeed.evidenceDependencies.map(item => item.evidenceDependencySha256)).size
      !== detachedSeed.evidenceDependencies.length
    || detachedSeed.operations.some(item => {
      if (!item.requestSemantics || typeof item.requestSemantics !== 'object'
        || Array.isArray(item.requestSemantics)
        || Object.keys(item.requestSemantics).some(key => !OPERATION_SEMANTIC_KEYS.includes(key))) {
        return true;
      }
      if (item.requestSemantics?.ambientSessionTransportProof) {
        try {
          const proof = validateApplicationAmbientSessionTransportProof(
            item.requestSemantics.ambientSessionTransportProof,
            {
              operation: {
                method: item.requestSemantics.method,
                urlTemplate: item.requestSemantics.urlTemplate,
                requestTemplate: item.requestSemantics.requestTemplate,
                destinationProof: {
                  ...item.destinationProof,
                  status: 'proved',
                },
              },
            },
          );
          const expectedSourceSet = detachedSeed.artifactSet.map(entry => ({
            artifactUrl: entry.artifactUrl,
            artifactBodySha256: entry.artifactBodySha256,
          }));
          const evidenceDependencies = item.evidenceDependencySha256s.map(digest =>
            detachedSeed.evidenceDependencies.find(dependency =>
              dependency.evidenceDependencySha256 === digest));
          if (productJson(proof.sourceSet) !== productJson(expectedSourceSet)
            || !evidenceDependencies.some(dependency =>
              dependency?.artifactUrl === proof.sourceArtifactUrl
              && dependency.artifactBodySha256 === proof.sourceArtifactBodySha256
              && dependency.evidenceSha256 === proof.sourceCall.sha256)) return true;
        } catch {
          return true;
        }
      }
      if (item.requestSemantics?.fetchContract) {
        try {
          const fetchContract = validateApplicationFetchContract(
            item.requestSemantics.fetchContract,
            { method: item.requestSemantics.method },
          );
          if (item.requestSemantics.ambientSessionTransportProof
            && productJson(fetchContract)
              !== productJson(item.requestSemantics.ambientSessionTransportProof.fetchContract)) {
            return true;
          }
        } catch {
          return true;
        }
      }
      return !SHA256_RE.test(item.operationProjectionSha256 ?? '')
      || !Array.isArray(item.evidenceDependencySha256s)
      || item.evidenceDependencySha256s.some(digest => !detachedSeed.evidenceDependencies
        .some(dependency => dependency.evidenceDependencySha256 === digest))
      || item.operationProjectionSha256 !== sha256(
        `APC-CLIENT-FLOW-PROOF-REACHED-OPERATION-V1\0${productJson({
          operationId: item.operationId,
          requestSemantics: item.requestSemantics,
          destinationProof: item.destinationProof,
          evidenceDependencySha256s: item.evidenceDependencySha256s,
        })}`,
      );
    })) fail();
  const core = { ...detachedSeed };
  delete core.seedSha256;
  if (sha256(`APC-CLIENT-FLOW-PROOF-REACHED-SEED-V1\0${productJson(core)}`)
      !== detachedSeed.seedSha256) fail();
  return detachedSeed;
}

export function verifyClientFlowProofReachedSeedSource({ seed, artifacts, result } = {}) {
  let validated;
  let strict;
  try {
    validated = validateClientFlowProofReachedSeed(seed);
    strict = compileClientFlowProofReachedSeed({ artifacts, result });
  } catch {
    return {
      schema: 'apc-client-flow-proof-reached-seed-source-verification.v1',
      status: 'refused',
      reasonCode: 'proof_reached_seed_source_verification_input_invalid',
      promotionEligible: false,
      authority: false,
    };
  }
  const matched = validated.seedSha256 === strict.seedSha256;
  return {
    schema: 'apc-client-flow-proof-reached-seed-source-verification.v1',
    status: matched ? 'verified' : 'red',
    reasonCode: matched ? null : 'proof_reached_seed_source_verification_mismatch',
    seedSha256: validated.seedSha256,
    artifactSetSha256: strict.artifactSetSha256,
    operationCount: strict.operations.length,
    moduleCount: strict.modules.length,
    promotionEligible: matched,
    authority: false,
  };
}

export function replayClientFlowProofReachedSeed({ seed, artifacts } = {}) {
  let validated;
  let entries;
  try {
    validated = validateClientFlowProofReachedSeed(seed);
    entries = artifactEntries(artifacts);
  } catch {
    return {
      schema: 'apc-client-flow-proof-reached-seed-replay.v1',
      status: 'refused',
      reasonCode: 'proof_reached_seed_replay_input_invalid',
      authority: false,
    };
  }
  const currentArtifactSetSha256 = artifactSetSha256(entries);
  return {
    schema: 'apc-client-flow-proof-reached-seed-replay.v1',
    status: currentArtifactSetSha256 === validated.artifactSetSha256 ? 'green' : 'red',
    reasonCode: currentArtifactSetSha256 === validated.artifactSetSha256
      ? null
      : 'proof_reached_seed_artifact_set_changed',
    seedSha256: validated.seedSha256,
    currentArtifactSetSha256,
    operationCount: validated.operations.length,
    moduleCount: validated.modules.length,
    promotionEligible: false,
    authority: false,
  };
}

export const clientFlowProofReachedSeedLimits = Object.freeze({
  maxArtifacts: MAX_SEED_ARTIFACTS,
  maxOperations: MAX_SEED_OPERATIONS,
  implementationSha256: IMPLEMENTATION_SHA256,
});
