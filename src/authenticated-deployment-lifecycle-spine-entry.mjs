import {
  createHash,
  createPublicKey,
  sign,
  verify,
} from 'node:crypto';

import { canonicalJson } from './canonical-json.mjs';
import {
  validateAuthenticatedDeploymentForgeInput,
} from './authenticated-deployment-forge-input.mjs';
import {
  validateAuthenticatedDeploymentRevalidationReceipt,
  validateAuthenticatedDeploymentWitness,
} from './authenticated-deployment-witness.mjs';
import {
  compileClientFlowLifecycleEvidenceBridge,
  deriveClientFlowLifecycleOperationBindings,
  validateClientFlowLifecycleEvidenceBridgeResult,
} from './client-flow-lifecycle-evidence-bridge.mjs';
import {
  compileClientFlowLifecycleSpineEntry,
  validateClientFlowLifecycleSpineEntry,
} from './client-flow-lifecycle-spine-entry.mjs';
import {
  validateOperationGraphLifecycleRunRecord,
} from './operation-graph-lifecycle-run.mjs';
import {
  validateBrokerAccountEquivalenceAttestation,
} from './broker-account-equivalence-attestation.mjs';

const MINIMUM_SOURCES = 2;
const MAXIMUM_SOURCES = 16;
const SHA256_RE = /^[a-f0-9]{64}$/u;
const KEY_ID_RE = /^uwc-ed25519:[a-f0-9]{32}$/u;
const UUID_RE = /^[a-f0-9]{8}-[a-f0-9]{4}-[1-8][a-f0-9]{3}-[89ab][a-f0-9]{3}-[a-f0-9]{12}$/iu;
const ENTRY_VERSION = 'r44g-e-b5i1b1-c2-authenticated-source-spine-entry-v1';
const ENTRY_VERSION_V2 =
  'r44g-e-b5i1b1-c2-authenticated-source-spine-entry-v2';
const OUTER_STATUS = 'authenticated_http_protocol_shape_admitted_non_authoritative';
const SIGNING_DOMAIN = Buffer.from(
  'APC-AUTHENTICATED-DEPLOYMENT-LIFECYCLE-SPINE-ENTRY-SIGNATURE-V1\0',
  'utf8',
);
const SIGNING_DOMAIN_V2 = Buffer.from(
  'APC-AUTHENTICATED-DEPLOYMENT-LIFECYCLE-SPINE-ENTRY-SIGNATURE-V2\0',
  'utf8',
);
const sha256 = value => createHash('sha256').update(value).digest('hex');

function compareCodeUnits(left, right) {
  return left < right ? -1 : left > right ? 1 : 0;
}

function productJson(value) {
  return canonicalJson(value, {
    maxDepth: 256,
    maxNodes: 2_000_000,
    maxBytes: 128 * 1024 * 1024,
  });
}

function clone(value) {
  return JSON.parse(productJson(value));
}

function sameJson(left, right) {
  return productJson(left) === productJson(right);
}

function exactKeys(value, expected, field) {
  if (!value || typeof value !== 'object' || Array.isArray(value)
    || !sameJson(Object.keys(value).sort(), [...expected].sort())) {
    throw new AuthenticatedDeploymentLifecycleSpineEntryError(
      'authenticated_deployment_lifecycle_spine_shape_invalid',
      `${field} has an invalid fixed shape`,
    );
  }
}

function digestCore(domain, value) {
  return sha256(`${domain}\0${productJson(value)}`);
}

function authorityBoundary() {
  return {
    dispatchAuthority: false,
    capabilityAuthority: false,
    warmInstallationAuthority: false,
    promotionAuthority: false,
    liveShadowAuthority: false,
    realOriginQualificationAuthority: false,
  };
}

function checkedSigner(signer) {
  if (!signer?.privateKey || !signer?.publicKey
    || signer.privateKey.asymmetricKeyType !== 'ed25519'
    || signer.publicKey.asymmetricKeyType !== 'ed25519'
    || !KEY_ID_RE.test(signer.keyId ?? '')
    || typeof signer.publicKeySpki !== 'string'
    || !createPublicKey(signer.privateKey).equals(signer.publicKey)) {
    throw new AuthenticatedDeploymentLifecycleSpineEntryError(
      'authenticated_deployment_lifecycle_spine_signer_invalid',
      'authenticated deployment lifecycle spine signer is invalid',
    );
  }
  const publicDer = signer.publicKey.export({ format: 'der', type: 'spki' });
  if (signer.keyId !== `uwc-ed25519:${sha256(publicDer).slice(0, 32)}`
    || signer.publicKeySpki !== publicDer.toString('base64')) {
    throw new AuthenticatedDeploymentLifecycleSpineEntryError(
      'authenticated_deployment_lifecycle_spine_signer_invalid',
      'authenticated deployment lifecycle spine signer identity is stale',
    );
  }
  return signer;
}

function signatureBytes(body) {
  return Buffer.concat([SIGNING_DOMAIN, Buffer.from(productJson(body), 'utf8')]);
}

function signedEnvelope(body, signer) {
  const checked = checkedSigner(signer);
  return {
    schema: 'apc-authenticated-deployment-lifecycle-spine-entry-envelope.v1',
    payloadType:
      'application/vnd.apc.authenticated-deployment-lifecycle-spine-entry.v1+json',
    body,
    signature: {
      algorithm: 'Ed25519',
      keyId: checked.keyId,
      publicKeySpki: checked.publicKeySpki,
      value: sign(null, signatureBytes(body), checked.privateKey).toString('base64'),
    },
  };
}

function signatureBytesV2(body) {
  return Buffer.concat([SIGNING_DOMAIN_V2, Buffer.from(productJson(body), 'utf8')]);
}

function signedEnvelopeV2(body, signer) {
  const checked = checkedSigner(signer);
  return {
    schema: 'apc-authenticated-deployment-lifecycle-spine-entry-envelope.v2',
    payloadType:
      'application/vnd.apc.authenticated-deployment-lifecycle-spine-entry.v2+json',
    body,
    signature: {
      algorithm: 'Ed25519',
      keyId: checked.keyId,
      publicKeySpki: checked.publicKeySpki,
      value: sign(null, signatureBytesV2(body), checked.privateKey).toString('base64'),
    },
  };
}

function requireCount(values, field) {
  if (!Array.isArray(values) || values.length < MINIMUM_SOURCES
    || values.length > MAXIMUM_SOURCES) {
    throw new AuthenticatedDeploymentLifecycleSpineEntryError(
      'authenticated_deployment_lifecycle_spine_source_count_invalid',
      `${field} requires ${MINIMUM_SOURCES}-${MAXIMUM_SOURCES} records`,
    );
  }
}

function requireDistinct(records, selector, code, message) {
  if (new Set(records.map(selector)).size !== records.length) {
    throw new AuthenticatedDeploymentLifecycleSpineEntryError(code, message);
  }
}

function sourceAdmission({
  forgeInput,
  bridgeResult,
  historicalLifecycleAccountBindingSha256,
  trustedKeyIds,
  nowMs,
}) {
  const checkedInput = validateAuthenticatedDeploymentForgeInput(forgeInput, {
    trustedKeyIds,
    nowMs,
  });
  const witness = validateAuthenticatedDeploymentWitness(
    checkedInput.body.provenance.witness,
    { trustedKeyIds, nowMs },
  );
  const receipt = validateAuthenticatedDeploymentRevalidationReceipt(
    checkedInput.body.provenance.revalidationReceipt,
    {
      witness: checkedInput.body.provenance.witness,
      trustedKeyIds,
      nowMs,
    },
  );
  const bridge = validateClientFlowLifecycleEvidenceBridgeResult(bridgeResult, {
    trustedKeyIds,
  });
  const sourcePredicate = witness.statement.predicate;
  const revalidationPredicate = receipt.statement.predicate;
  const bridgeBody = bridge.bridge.body;
  if (checkedInput.body.provenance.sourceClass
      !== 'authenticated_deployment_public_refetch'
    || checkedInput.body.candidateSha256 !== bridgeBody.subject.cold.candidateSha256
    || checkedInput.body.artifactSetSha256 !== bridgeBody.subject.cold.artifactSetSha256
    || checkedInput.body.proposalSha256
      !== bridgeBody.subject.cold.promotionProposalSha256
    || checkedInput.body.applicationOrigin !== sourcePredicate.applicationOrigin
    || checkedInput.body.provenance.witnessSha256 !== witness.witnessSha256
    || checkedInput.body.provenance.revalidationReceiptSha256 !== receipt.receiptSha256
    || revalidationPredicate.sourceWitnessSha256 !== witness.witnessSha256) {
    throw new AuthenticatedDeploymentLifecycleSpineEntryError(
      'authenticated_deployment_lifecycle_spine_source_detached',
      'authenticated source capsule is detached from its lifecycle bridge',
    );
  }
  return {
    schema: 'apc-authenticated-deployment-lifecycle-source-admission.v1',
    sourceClass: 'authenticated_deployment_public_refetch',
    forgeInputId: checkedInput.body.inputId,
    forgeInputSignerKeyId: checkedInput.signature.keyId,
    applicationOrigin: checkedInput.body.applicationOrigin,
    artifactSetSha256: checkedInput.body.artifactSetSha256,
    candidateSha256: checkedInput.body.candidateSha256,
    proposalSha256: checkedInput.body.proposalSha256,
    witnessSha256: witness.witnessSha256,
    witnessSignerKeyId: witness.keyId,
    revalidationReceiptSha256: receipt.receiptSha256,
    revalidationSignerKeyId: receipt.keyId,
    sessionBindingSha256: sourcePredicate.sessionBindingSha256,
    accountBindingSha256: sourcePredicate.accountBindingSha256,
    historicalLifecycleAccountBindingSha256,
    authenticatedEntryBodySha256: sourcePredicate.authenticatedEntry.bodySha256,
    observationSetSha256: revalidationPredicate.observationSetSha256,
    sourceCreatedAtMs: checkedInput.body.createdAtMs,
    sourceExpiresAtMs: checkedInput.body.expiresAtMs,
    sourceRevalidationRequests: checkedInput.body.sourceRevalidationRequests,
    runId: bridgeBody.subject.mature.runId,
    bridgeEnvelopeSha256: digestCore(
      'APC-CLIENT-FLOW-LIFECYCLE-EVIDENCE-BRIDGE-ENVELOPE-V1',
      bridge.bridge,
    ),
    bridgeStatementSha256: bridgeBody.bridgeStatementSha256,
    coldAdapterSha256: bridgeBody.subject.cold.adapterSha256,
    topologyBindingSha256: bridgeBody.predicate.topologyBindingSha256,
    matureCandidateDigest: bridgeBody.subject.mature.candidateDigest,
    exactPublicBytesRevalidated: true,
    fullColdOracleReplayed: true,
    rawPublicSourceIncluded: false,
    rawAuthenticatedTranscriptIncluded: false,
    credentialValuesIncluded: false,
    sessionValuesIncluded: false,
  };
}

function validateSourceAdmission(value) {
  exactKeys(value, [
    'accountBindingSha256', 'applicationOrigin', 'artifactSetSha256',
    'authenticatedEntryBodySha256', 'bridgeEnvelopeSha256', 'bridgeStatementSha256',
    'candidateSha256', 'coldAdapterSha256', 'credentialValuesIncluded',
    'exactPublicBytesRevalidated', 'forgeInputId', 'forgeInputSignerKeyId',
    'fullColdOracleReplayed', 'historicalLifecycleAccountBindingSha256',
    'matureCandidateDigest', 'observationSetSha256',
    'proposalSha256', 'rawAuthenticatedTranscriptIncluded', 'rawPublicSourceIncluded',
    'revalidationReceiptSha256', 'revalidationSignerKeyId', 'runId', 'schema',
    'sessionBindingSha256', 'sessionValuesIncluded', 'sourceClass',
    'sourceCreatedAtMs', 'sourceExpiresAtMs', 'sourceRevalidationRequests',
    'topologyBindingSha256', 'witnessSha256', 'witnessSignerKeyId',
  ], 'authenticated deployment lifecycle source admission');
  let origin;
  try {
    origin = new URL(`${value.applicationOrigin}/`);
  } catch {
    origin = null;
  }
  const digests = [
    value.accountBindingSha256,
    value.artifactSetSha256,
    value.authenticatedEntryBodySha256,
    value.bridgeEnvelopeSha256,
    value.bridgeStatementSha256,
    value.candidateSha256,
    value.coldAdapterSha256,
    value.forgeInputId,
    value.historicalLifecycleAccountBindingSha256,
    value.matureCandidateDigest,
    value.observationSetSha256,
    value.proposalSha256,
    value.revalidationReceiptSha256,
    value.sessionBindingSha256,
    value.topologyBindingSha256,
    value.witnessSha256,
  ];
  if (value.schema !== 'apc-authenticated-deployment-lifecycle-source-admission.v1'
    || value.sourceClass !== 'authenticated_deployment_public_refetch'
    || !origin || origin.origin !== value.applicationOrigin
    || (origin.protocol !== 'https:'
      && !(origin.protocol === 'http:' && ['127.0.0.1', '[::1]'].includes(origin.hostname)))
    || digests.some(item => !SHA256_RE.test(item ?? ''))
    || ![value.forgeInputSignerKeyId, value.witnessSignerKeyId,
      value.revalidationSignerKeyId].every(item => KEY_ID_RE.test(item ?? ''))
    || !UUID_RE.test(value.runId ?? '')
    || !Number.isSafeInteger(value.sourceCreatedAtMs) || value.sourceCreatedAtMs < 0
    || !Number.isSafeInteger(value.sourceExpiresAtMs)
    || value.sourceExpiresAtMs <= value.sourceCreatedAtMs
    || !Number.isSafeInteger(value.sourceRevalidationRequests)
    || value.sourceRevalidationRequests < 1
    || value.exactPublicBytesRevalidated !== true
    || value.fullColdOracleReplayed !== true
    || value.rawPublicSourceIncluded !== false
    || value.rawAuthenticatedTranscriptIncluded !== false
    || value.credentialValuesIncluded !== false || value.sessionValuesIncluded !== false) {
    throw new AuthenticatedDeploymentLifecycleSpineEntryError(
      'authenticated_deployment_lifecycle_spine_source_invalid',
      'authenticated deployment lifecycle source admission is invalid',
    );
  }
  return value;
}

function bridgeByRun(spineEntry) {
  return new Map(spineEntry.admittedBridges.map(bridge => [
    bridge.body.subject.mature.runId,
    bridge,
  ]));
}

export class AuthenticatedDeploymentLifecycleSpineEntryError extends Error {
  constructor(code, message) {
    super(message);
    this.name = 'AuthenticatedDeploymentLifecycleSpineEntryError';
    this.code = code;
  }
}

function compileAuthenticatedDeploymentLifecycleSpineEntryV1({
  forgeInputs,
  runIds,
  graph,
  lifecycle,
  journal,
  currentGraph,
  currentLifecycle,
  signer,
  nowMs = Date.now(),
} = {}) {
  requireCount(forgeInputs, 'authenticated deployment forge inputs');
  requireCount(runIds, 'authenticated deployment lifecycle run IDs');
  if (forgeInputs.length !== runIds.length) {
    throw new AuthenticatedDeploymentLifecycleSpineEntryError(
      'authenticated_deployment_lifecycle_spine_pairing_invalid',
      'authenticated deployment sources require one run each and one declared topology',
    );
  }
  if (!Number.isSafeInteger(nowMs) || nowMs < 0) {
    throw new AuthenticatedDeploymentLifecycleSpineEntryError(
      'authenticated_deployment_lifecycle_spine_time_invalid',
      'authenticated deployment lifecycle spine time is invalid',
    );
  }
  if (!journal || typeof journal.readLifecycleRun !== 'function') {
    throw new AuthenticatedDeploymentLifecycleSpineEntryError(
      'authenticated_deployment_lifecycle_spine_journal_invalid',
      'authenticated deployment lifecycle spine requires one readable APC journal',
    );
  }
  const checkedSignerValue = checkedSigner(signer);
  const trustedKeyIds = [checkedSignerValue.keyId];
  const pairs = forgeInputs.map((forgeInput, index) => {
    const checkedInput = validateAuthenticatedDeploymentForgeInput(forgeInput, {
      trustedKeyIds,
      nowMs,
    });
    const payload = checkedInput.body.payload;
    const runId = runIds[index];
    const row = journal.readLifecycleRun(runId);
    if (!row) {
      throw new AuthenticatedDeploymentLifecycleSpineEntryError(
        'authenticated_deployment_lifecycle_spine_run_missing',
        `authenticated deployment lifecycle run ${runId} does not exist`,
      );
    }
    let historicalRun;
    try {
      historicalRun = validateOperationGraphLifecycleRunRecord(row);
    } catch (error) {
      throw new AuthenticatedDeploymentLifecycleSpineEntryError(
        error.code ?? 'authenticated_deployment_lifecycle_spine_run_invalid',
        `authenticated deployment lifecycle run ${runId} is invalid: ${error.message}`,
      );
    }
    const historicalLifecycleAccountBindingSha256 = digestCore(
      'APC-AUTHENTICATED-DEPLOYMENT-ACCOUNT-BINDING-V1',
      historicalRun.graph.accountBinding,
    );
    const operationBindings = deriveClientFlowLifecycleOperationBindings({
      coldCandidate: payload.candidate,
      graph,
      lifecycle,
    });
    const bridgeResult = compileClientFlowLifecycleEvidenceBridge({
      coldCandidate: payload.candidate,
      artifacts: payload.artifacts,
      result: payload.result,
      seed: payload.seed,
      graph,
      lifecycle,
      operationBindings,
      journal,
      runId,
      signer: checkedSignerValue,
    });
    const source = sourceAdmission({
      forgeInput: checkedInput,
      bridgeResult,
      historicalLifecycleAccountBindingSha256,
      trustedKeyIds,
      nowMs,
    });
    if (source.accountBindingSha256 !== historicalLifecycleAccountBindingSha256) {
      throw new AuthenticatedDeploymentLifecycleSpineEntryError(
        'authenticated_deployment_lifecycle_spine_historical_account_mismatch',
        'authenticated source account is detached from its settled historical lifecycle run',
      );
    }
    return {
      forgeInput: checkedInput,
      bridgeResult,
      source,
    };
  }).sort((left, right) => left.source.runId.localeCompare(right.source.runId));

  requireDistinct(pairs, item => item.source.runId,
    'authenticated_deployment_lifecycle_spine_run_duplicate',
    'authenticated deployment lifecycle spine requires distinct completed runs');
  requireDistinct(pairs, item => item.source.forgeInputId,
    'authenticated_deployment_lifecycle_spine_source_duplicate',
    'authenticated deployment lifecycle spine requires distinct forge inputs');
  requireDistinct(pairs, item => item.source.witnessSha256,
    'authenticated_deployment_lifecycle_spine_witness_duplicate',
    'authenticated deployment lifecycle spine requires distinct authenticated witnesses');
  requireDistinct(pairs, item => item.source.revalidationReceiptSha256,
    'authenticated_deployment_lifecycle_spine_revalidation_duplicate',
    'authenticated deployment lifecycle spine requires distinct public revalidations');
  requireDistinct(pairs, item => item.source.sessionBindingSha256,
    'authenticated_deployment_lifecycle_spine_session_duplicate',
    'authenticated deployment lifecycle spine requires distinct authenticated sessions');
  const applicationOrigins = new Set(pairs.map(item => item.source.applicationOrigin));
  if (applicationOrigins.size !== 1) {
    throw new AuthenticatedDeploymentLifecycleSpineEntryError(
      'authenticated_deployment_lifecycle_spine_family_mismatch',
      'authenticated deployment lifecycle sources must come from one application origin',
    );
  }
  const lifecycleAccountBindingSha256 = digestCore(
    'APC-AUTHENTICATED-DEPLOYMENT-ACCOUNT-BINDING-V1',
    currentGraph?.accountBinding,
  );
  if (pairs.some(item => item.source.accountBindingSha256
    !== lifecycleAccountBindingSha256)) {
    throw new AuthenticatedDeploymentLifecycleSpineEntryError(
      'authenticated_deployment_lifecycle_spine_account_mismatch',
      'authenticated source account is detached from the settled lifecycle account',
    );
  }

  const spineEntry = compileClientFlowLifecycleSpineEntry({
    bridgeResults: pairs.map(item => item.bridgeResult),
    journal,
    currentGraph,
    currentLifecycle,
    trustedKeyIds,
  });
  const sourceAdmissions = pairs.map(item => item.source);
  const admission = {
    schema: 'apc-authenticated-deployment-lifecycle-spine-admission.v1',
    status: 'independent_authenticated_sources_admitted',
    applicationOrigin: sourceAdmissions[0].applicationOrigin,
    sourceClass: 'authenticated_deployment_public_refetch',
    lifecycleAccountBindingSha256,
    sourceCount: sourceAdmissions.length,
    runIds: sourceAdmissions.map(item => item.runId),
    forgeInputIds: sourceAdmissions.map(item => item.forgeInputId),
    witnessSha256s: sourceAdmissions.map(item => item.witnessSha256),
    revalidationReceiptSha256s:
      sourceAdmissions.map(item => item.revalidationReceiptSha256),
    artifactSetSha256s: sourceAdmissions.map(item => item.artifactSetSha256),
    sourceExpiresAtMs: Math.min(...sourceAdmissions.map(item => item.sourceExpiresAtMs)),
    pairingKind: 'same_account_independent_source_and_settled_run',
    sourceRunSessionCausalityClaimed: false,
    historicalLifecycleAccountsMatched: true,
    historicalAccountJoinVerification:
      'compile_time_journal_replay_outer_signer_attested',
    independence: {
      distinctAuthenticatedSources: sourceAdmissions.length,
      distinctAuthenticatedSessions: sourceAdmissions.length,
      distinctPublicRevalidations: sourceAdmissions.length,
      distinctLifecycleRuns: spineEntry.admission.independence.distinctLifecycleRuns,
      distinctMatureEvidenceSources:
        spineEntry.admission.independence.distinctMatureEvidenceSources,
      distinctPrivateInputBindings:
        spineEntry.admission.independence.distinctPrivateInputBindings,
    },
    authenticatedProvenanceCarriedOutsideMatureSpine: true,
    matureBridgeImplementationUnchanged: true,
    matureSpineImplementationUnchanged: true,
    singleSignerLineageVerified: true,
    topologyBindingsDerived: true,
    topologyBindingScope: 'http_protocol_operation_shape_only_graph_owns_value_flow',
    urlSlotCodecCompared: true,
    urlBindingValueFlowCompared: false,
    unrepresentedMappedColdFlowSemanticsRefused: true,
    mappingAuthority: false,
    realOriginQualificationClaimed: false,
  };
  const decision = {
    schema: 'apc-authenticated-deployment-lifecycle-spine-decision.v1',
    status: OUTER_STATUS,
    authenticatedSourceProvenanceAdmitted: true,
    historicalReplayPassed: true,
    currentEvidenceMatched: spineEntry.decision.currentEvidenceMatched,
    innerSpineStatus: spineEntry.status,
    innerSpineMayProceedToLiveShadow: spineEntry.decision.mayProceedToLiveShadow,
    mayProceedToLiveShadow: false,
    realOriginQualified: false,
    mayIssueCapability: false,
    mayInstallWarmAdapter: false,
    mayDispatch: false,
  };
  const core = {
    schema: 'apc-authenticated-deployment-lifecycle-spine-entry.v1',
    status: OUTER_STATUS,
    entryVersion: ENTRY_VERSION,
    createdAtMs: nowMs,
    expiresAtMs: admission.sourceExpiresAtMs,
    admission,
    sourceAdmissions,
    spineEntry,
    decision,
    targetRequests: 0,
    authority: authorityBoundary(),
  };
  const body = {
    ...core,
    entrySha256: digestCore(
      'APC-AUTHENTICATED-DEPLOYMENT-LIFECYCLE-SPINE-ENTRY-V1',
      core,
    ),
  };
  const envelope = signedEnvelope(body, checkedSignerValue);
  return validateAuthenticatedDeploymentLifecycleSpineEntryV1(envelope, {
    trustedKeyIds,
    nowMs,
  });
}

function validateAuthenticatedDeploymentLifecycleSpineEntryV1(envelope, {
  trustedKeyIds,
  nowMs = Date.now(),
  allowExpired = false,
} = {}) {
  const value = clone(envelope);
  exactKeys(value, ['body', 'payloadType', 'schema', 'signature'],
    'authenticated deployment lifecycle spine envelope');
  exactKeys(value.signature, ['algorithm', 'keyId', 'publicKeySpki', 'value'],
    'authenticated deployment lifecycle spine signature');
  const body = value.body;
  exactKeys(body, [
    'admission', 'authority', 'createdAtMs', 'decision', 'entrySha256',
    'entryVersion', 'expiresAtMs', 'schema', 'sourceAdmissions', 'spineEntry',
    'status', 'targetRequests',
  ], 'authenticated deployment lifecycle spine entry');
  exactKeys(body.admission, [
    'applicationOrigin', 'artifactSetSha256s',
    'authenticatedProvenanceCarriedOutsideMatureSpine', 'forgeInputIds',
    'independence', 'lifecycleAccountBindingSha256', 'matureBridgeImplementationUnchanged',
    'matureSpineImplementationUnchanged', 'realOriginQualificationClaimed',
    'historicalAccountJoinVerification', 'historicalLifecycleAccountsMatched',
    'pairingKind',
    'mappingAuthority',
    'revalidationReceiptSha256s', 'runIds', 'schema', 'sourceClass',
    'sourceCount', 'sourceExpiresAtMs', 'sourceRunSessionCausalityClaimed',
    'singleSignerLineageVerified', 'status', 'topologyBindingScope',
    'topologyBindingsDerived',
    'unrepresentedMappedColdFlowSemanticsRefused', 'urlBindingValueFlowCompared',
    'urlSlotCodecCompared',
    'witnessSha256s',
  ], 'authenticated deployment lifecycle spine admission');
  exactKeys(body.admission.independence, [
    'distinctAuthenticatedSessions', 'distinctAuthenticatedSources',
    'distinctLifecycleRuns', 'distinctMatureEvidenceSources',
    'distinctPrivateInputBindings', 'distinctPublicRevalidations',
  ], 'authenticated deployment lifecycle spine independence');
  exactKeys(body.decision, [
    'authenticatedSourceProvenanceAdmitted', 'currentEvidenceMatched',
    'historicalReplayPassed', 'innerSpineMayProceedToLiveShadow', 'innerSpineStatus',
    'mayDispatch', 'mayInstallWarmAdapter',
    'mayIssueCapability', 'mayProceedToLiveShadow', 'realOriginQualified',
    'schema', 'status',
  ], 'authenticated deployment lifecycle spine decision');
  requireCount(body.sourceAdmissions, 'authenticated deployment source admissions');
  const sources = body.sourceAdmissions.map(validateSourceAdmission)
    .sort((left, right) => left.runId.localeCompare(right.runId));
  const spine = validateClientFlowLifecycleSpineEntry(body.spineEntry, { trustedKeyIds });
  const bridges = bridgeByRun(spine);
  for (const source of sources) {
    const bridge = bridges.get(source.runId);
    if (!bridge
      || source.forgeInputSignerKeyId !== value.signature.keyId
      || source.witnessSignerKeyId !== value.signature.keyId
      || source.revalidationSignerKeyId !== value.signature.keyId
      || bridge.signature.keyId !== value.signature.keyId
      || source.bridgeEnvelopeSha256 !== digestCore(
        'APC-CLIENT-FLOW-LIFECYCLE-EVIDENCE-BRIDGE-ENVELOPE-V1',
        bridge,
      )
      || source.bridgeStatementSha256 !== bridge.body.bridgeStatementSha256
      || source.candidateSha256 !== bridge.body.subject.cold.candidateSha256
      || source.artifactSetSha256 !== bridge.body.subject.cold.artifactSetSha256
      || source.proposalSha256 !== bridge.body.subject.cold.promotionProposalSha256
      || source.coldAdapterSha256 !== bridge.body.subject.cold.adapterSha256
      || source.topologyBindingSha256 !== bridge.body.predicate.topologyBindingSha256
      || source.matureCandidateDigest !== bridge.body.subject.mature.candidateDigest) {
      throw new AuthenticatedDeploymentLifecycleSpineEntryError(
        'authenticated_deployment_lifecycle_spine_bridge_detached',
        'authenticated source admission is detached from the mature spine bridge',
      );
    }
  }
  requireDistinct(sources, item => item.forgeInputId,
    'authenticated_deployment_lifecycle_spine_source_duplicate',
    'authenticated deployment lifecycle spine requires distinct forge inputs');
  requireDistinct(sources, item => item.witnessSha256,
    'authenticated_deployment_lifecycle_spine_witness_duplicate',
    'authenticated deployment lifecycle spine requires distinct authenticated witnesses');
  requireDistinct(sources, item => item.revalidationReceiptSha256,
    'authenticated_deployment_lifecycle_spine_revalidation_duplicate',
    'authenticated deployment lifecycle spine requires distinct public revalidations');
  requireDistinct(sources, item => item.sessionBindingSha256,
    'authenticated_deployment_lifecycle_spine_session_duplicate',
    'authenticated deployment lifecycle spine requires distinct authenticated sessions');
  requireDistinct(sources, item => item.runId,
    'authenticated_deployment_lifecycle_spine_run_duplicate',
    'authenticated deployment lifecycle spine requires distinct completed runs');
  const runIds = sources.map(item => item.runId);
  const forgeInputIds = sources.map(item => item.forgeInputId);
  const witnessSha256s = sources.map(item => item.witnessSha256);
  const receipts = sources.map(item => item.revalidationReceiptSha256);
  const artifactSets = sources.map(item => item.artifactSetSha256);
  const expiration = Math.min(...sources.map(item => item.sourceExpiresAtMs));
  const latestSourceCreation = Math.max(...sources.map(item => item.sourceCreatedAtMs));
  const independence = body.admission.independence;
  if (value.schema !== 'apc-authenticated-deployment-lifecycle-spine-entry-envelope.v1'
    || value.payloadType
      !== 'application/vnd.apc.authenticated-deployment-lifecycle-spine-entry.v1+json'
    || body.schema !== 'apc-authenticated-deployment-lifecycle-spine-entry.v1'
    || body.entryVersion !== ENTRY_VERSION || body.status !== OUTER_STATUS
    || body.targetRequests !== 0 || !sameJson(body.authority, authorityBoundary())
    || !Number.isSafeInteger(body.createdAtMs) || body.createdAtMs < 0
    || body.createdAtMs < latestSourceCreation
    || body.expiresAtMs !== expiration || body.createdAtMs > body.expiresAtMs
    || !Number.isSafeInteger(nowMs) || nowMs < body.createdAtMs
    || (!allowExpired && nowMs > body.expiresAtMs)
    || body.admission.schema
      !== 'apc-authenticated-deployment-lifecycle-spine-admission.v1'
    || body.admission.status !== 'independent_authenticated_sources_admitted'
    || body.admission.applicationOrigin !== sources[0].applicationOrigin
    || sources.some(item => item.applicationOrigin !== sources[0].applicationOrigin)
    || body.admission.sourceClass !== 'authenticated_deployment_public_refetch'
    || !SHA256_RE.test(body.admission.lifecycleAccountBindingSha256 ?? '')
    || sources.some(item => item.accountBindingSha256
      !== body.admission.lifecycleAccountBindingSha256)
    || sources.some(item => item.historicalLifecycleAccountBindingSha256
      !== item.accountBindingSha256)
    || body.admission.sourceCount !== sources.length || bridges.size !== sources.length
    || !sameJson(body.sourceAdmissions, sources)
    || !sameJson(body.admission.runIds, runIds)
    || !sameJson(body.admission.forgeInputIds, forgeInputIds)
    || !sameJson(body.admission.witnessSha256s, witnessSha256s)
    || !sameJson(body.admission.revalidationReceiptSha256s, receipts)
    || !sameJson(body.admission.artifactSetSha256s, artifactSets)
    || body.admission.sourceExpiresAtMs !== expiration
    || body.admission.pairingKind !== 'same_account_independent_source_and_settled_run'
    || body.admission.sourceRunSessionCausalityClaimed !== false
    || body.admission.historicalLifecycleAccountsMatched !== true
    || body.admission.historicalAccountJoinVerification
      !== 'compile_time_journal_replay_outer_signer_attested'
    || independence.distinctAuthenticatedSources !== sources.length
    || independence.distinctAuthenticatedSessions !== sources.length
    || independence.distinctPublicRevalidations !== sources.length
    || independence.distinctLifecycleRuns
      !== spine.admission.independence.distinctLifecycleRuns
    || independence.distinctMatureEvidenceSources
      !== spine.admission.independence.distinctMatureEvidenceSources
    || independence.distinctPrivateInputBindings
      !== spine.admission.independence.distinctPrivateInputBindings
    || body.admission.authenticatedProvenanceCarriedOutsideMatureSpine !== true
    || body.admission.matureBridgeImplementationUnchanged !== true
    || body.admission.matureSpineImplementationUnchanged !== true
    || body.admission.singleSignerLineageVerified !== true
    || body.admission.topologyBindingsDerived !== true
    || body.admission.topologyBindingScope
      !== 'http_protocol_operation_shape_only_graph_owns_value_flow'
    || body.admission.urlSlotCodecCompared !== true
    || body.admission.urlBindingValueFlowCompared !== false
    || body.admission.unrepresentedMappedColdFlowSemanticsRefused !== true
    || body.admission.mappingAuthority !== false
    || body.admission.realOriginQualificationClaimed !== false
    || body.decision.schema
      !== 'apc-authenticated-deployment-lifecycle-spine-decision.v1'
    || body.decision.status !== OUTER_STATUS
    || body.decision.authenticatedSourceProvenanceAdmitted !== true
    || body.decision.historicalReplayPassed !== true
    || body.decision.currentEvidenceMatched !== spine.decision.currentEvidenceMatched
    || body.decision.innerSpineStatus !== spine.status
    || body.decision.innerSpineMayProceedToLiveShadow
      !== spine.decision.mayProceedToLiveShadow
    || body.decision.mayProceedToLiveShadow !== false
    || body.decision.realOriginQualified !== false
    || body.decision.mayIssueCapability !== false
    || body.decision.mayInstallWarmAdapter !== false
    || body.decision.mayDispatch !== false) {
    throw new AuthenticatedDeploymentLifecycleSpineEntryError(
      !allowExpired && nowMs > body.expiresAtMs
        ? 'authenticated_deployment_lifecycle_spine_expired'
        : 'authenticated_deployment_lifecycle_spine_invalid',
      !allowExpired && nowMs > body.expiresAtMs
        ? 'authenticated deployment lifecycle spine entry expired'
        : 'authenticated deployment lifecycle spine entry is invalid or stale',
    );
  }
  const core = { ...body };
  delete core.entrySha256;
  if (!SHA256_RE.test(body.entrySha256 ?? '') || body.entrySha256 !== digestCore(
    'APC-AUTHENTICATED-DEPLOYMENT-LIFECYCLE-SPINE-ENTRY-V1',
    core,
  )) {
    throw new AuthenticatedDeploymentLifecycleSpineEntryError(
      'authenticated_deployment_lifecycle_spine_digest_invalid',
      'authenticated deployment lifecycle spine entry digest is invalid',
    );
  }
  if (!Array.isArray(trustedKeyIds) || !trustedKeyIds.includes(value.signature.keyId)
    || value.signature.algorithm !== 'Ed25519'
    || !KEY_ID_RE.test(value.signature.keyId ?? '')) {
    throw new AuthenticatedDeploymentLifecycleSpineEntryError(
      'authenticated_deployment_lifecycle_spine_signature_untrusted',
      'authenticated deployment lifecycle spine signature is untrusted',
    );
  }
  let publicDer;
  let publicKey;
  let signature;
  try {
    publicDer = Buffer.from(value.signature.publicKeySpki, 'base64');
    publicKey = createPublicKey({ key: publicDer, format: 'der', type: 'spki' });
    signature = Buffer.from(value.signature.value, 'base64');
  } catch {
    throw new AuthenticatedDeploymentLifecycleSpineEntryError(
      'authenticated_deployment_lifecycle_spine_signature_invalid',
      'authenticated deployment lifecycle spine signature encoding is invalid',
    );
  }
  if (publicKey.asymmetricKeyType !== 'ed25519'
    || !publicKey.export({ format: 'der', type: 'spki' }).equals(publicDer)
    || publicDer.toString('base64') !== value.signature.publicKeySpki
    || signature.toString('base64') !== value.signature.value
    || value.signature.keyId !== `uwc-ed25519:${sha256(publicDer).slice(0, 32)}`
    || !verify(null, signatureBytes(body), publicKey, signature)) {
    throw new AuthenticatedDeploymentLifecycleSpineEntryError(
      'authenticated_deployment_lifecycle_spine_signature_invalid',
      'authenticated deployment lifecycle spine signature is invalid',
    );
  }
  return value;
}

function lifecycleSessionBindingSha256(sessionScopeId) {
  return digestCore(
    'APC-AUTHENTICATED-DEPLOYMENT-SESSION-BINDING-V1',
    sessionScopeId,
  );
}

function compileAuthenticatedDeploymentLifecycleSpineEntryV2({
  forgeInputs,
  runIds,
  accountEquivalenceAttestations,
  graph,
  lifecycle,
  journal,
  currentGraph,
  currentLifecycle,
  signer,
  trustedBrokerKeyIds,
  nowMs = Date.now(),
} = {}) {
  requireCount(forgeInputs, 'authenticated deployment forge inputs');
  requireCount(runIds, 'authenticated deployment lifecycle run IDs');
  requireCount(accountEquivalenceAttestations, 'broker account-equivalence attestations');
  if (forgeInputs.length !== runIds.length
    || forgeInputs.length !== accountEquivalenceAttestations.length) {
    throw new AuthenticatedDeploymentLifecycleSpineEntryError(
      'authenticated_deployment_lifecycle_spine_pairing_invalid',
      'authenticated sources, lifecycle runs, and direct account proofs require exact positional tuples',
    );
  }
  if (!Number.isSafeInteger(nowMs) || nowMs < 0) {
    throw new AuthenticatedDeploymentLifecycleSpineEntryError(
      'authenticated_deployment_lifecycle_spine_time_invalid',
      'authenticated deployment lifecycle spine time is invalid',
    );
  }
  if (!journal || typeof journal.readLifecycleRun !== 'function') {
    throw new AuthenticatedDeploymentLifecycleSpineEntryError(
      'authenticated_deployment_lifecycle_spine_journal_invalid',
      'authenticated deployment lifecycle spine requires one readable APC journal',
    );
  }
  if (!Array.isArray(trustedBrokerKeyIds) || trustedBrokerKeyIds.length < 1
    || trustedBrokerKeyIds.some(keyId => !KEY_ID_RE.test(keyId ?? ''))) {
    throw new AuthenticatedDeploymentLifecycleSpineEntryError(
      'authenticated_deployment_lifecycle_spine_broker_trust_invalid',
      'broker-equivalent lifecycle admission requires a separate trusted broker key set',
    );
  }
  const checkedSignerValue = checkedSigner(signer);
  if (trustedBrokerKeyIds.includes(checkedSignerValue.keyId)) {
    throw new AuthenticatedDeploymentLifecycleSpineEntryError(
      'authenticated_deployment_lifecycle_spine_broker_trust_not_separate',
      'the APC spine signer cannot issue broker account-equivalence claims',
    );
  }
  const trustedKeyIds = [checkedSignerValue.keyId];
  const pairs = forgeInputs.map((forgeInput, index) => {
    const checkedInput = validateAuthenticatedDeploymentForgeInput(forgeInput, {
      trustedKeyIds,
      nowMs,
    });
    const payload = checkedInput.body.payload;
    const runId = runIds[index];
    const row = journal.readLifecycleRun(runId);
    if (!row) {
      throw new AuthenticatedDeploymentLifecycleSpineEntryError(
        'authenticated_deployment_lifecycle_spine_run_missing',
        `authenticated deployment lifecycle run ${runId} does not exist`,
      );
    }
    let historicalRun;
    try {
      historicalRun = validateOperationGraphLifecycleRunRecord(row);
    } catch (error) {
      throw new AuthenticatedDeploymentLifecycleSpineEntryError(
        error.code ?? 'authenticated_deployment_lifecycle_spine_run_invalid',
        `authenticated deployment lifecycle run ${runId} is invalid: ${error.message}`,
      );
    }
    const historicalLifecycleAccountBindingSha256 = digestCore(
      'APC-AUTHENTICATED-DEPLOYMENT-ACCOUNT-BINDING-V1',
      historicalRun.graph.accountBinding,
    );
    const operationBindings = deriveClientFlowLifecycleOperationBindings({
      coldCandidate: payload.candidate,
      graph,
      lifecycle,
    });
    const bridgeResult = compileClientFlowLifecycleEvidenceBridge({
      coldCandidate: payload.candidate,
      artifacts: payload.artifacts,
      result: payload.result,
      seed: payload.seed,
      graph,
      lifecycle,
      operationBindings,
      journal,
      runId,
      signer: checkedSignerValue,
    });
    const source = sourceAdmission({
      forgeInput: checkedInput,
      bridgeResult,
      historicalLifecycleAccountBindingSha256,
      trustedKeyIds,
      nowMs,
    });
    let equivalence;
    try {
      equivalence = validateBrokerAccountEquivalenceAttestation(
        accountEquivalenceAttestations[index],
        { trustedBrokerKeyIds, nowMs },
      );
    } catch (error) {
      throw new AuthenticatedDeploymentLifecycleSpineEntryError(
        error.code ?? 'authenticated_deployment_lifecycle_spine_account_proof_invalid',
        `broker account proof for lifecycle run ${runId} is invalid: ${error.message}`,
      );
    }
    const predicate = equivalence.predicate;
    const applicationMember = predicate.authenticatedApplication;
    const lifecycleMember = predicate.lifecycleOperation;
    const historicalSessionBindingSha256 = lifecycleSessionBindingSha256(
      historicalRun.sessionScopeId,
    );
    if (equivalence.keyId === checkedSignerValue.keyId
      || applicationMember.origin !== source.applicationOrigin
      || applicationMember.accountBindingSha256 !== source.accountBindingSha256
      || applicationMember.sessionBindingSha256 !== source.sessionBindingSha256
      || lifecycleMember.origin !== historicalRun.graph.origin
      || lifecycleMember.accountBindingSha256
        !== historicalLifecycleAccountBindingSha256
      || lifecycleMember.sessionBindingSha256 !== historicalSessionBindingSha256
      || source.accountBindingSha256 === historicalLifecycleAccountBindingSha256) {
      throw new AuthenticatedDeploymentLifecycleSpineEntryError(
        'authenticated_deployment_lifecycle_spine_account_proof_detached',
        'broker account proof is detached from its exact authenticated source and lifecycle run',
      );
    }
    const accountJoin = {
      schema: 'apc-authenticated-deployment-account-join.v2',
      kind: 'broker_attested_pairwise_equivalence',
      runId: source.runId,
      forgeInputId: source.forgeInputId,
      witnessSha256: source.witnessSha256,
      applicationOrigin: source.applicationOrigin,
      applicationAccountBindingSha256: source.accountBindingSha256,
      applicationSessionBindingSha256: source.sessionBindingSha256,
      lifecycleOrigin: historicalRun.graph.origin,
      lifecycleAccountBindingSha256: historicalLifecycleAccountBindingSha256,
      lifecycleSessionBindingSha256: historicalSessionBindingSha256,
      principalNamespace: predicate.principalNamespace,
      attestation: equivalence.artifact,
      attestationSha256: equivalence.attestationSha256,
      brokerSignerKeyId: equivalence.keyId,
      expiresAtMs: predicate.expiresAtMs,
      directPairOnly: true,
      transitiveClosureUsed: false,
      privateAccountValuesIncluded: false,
      accountAuthority: false,
    };
    return {
      forgeInput: checkedInput,
      bridgeResult,
      source,
      accountJoin,
    };
  }).sort((left, right) => compareCodeUnits(left.source.runId, right.source.runId));

  requireDistinct(pairs, item => item.source.runId,
    'authenticated_deployment_lifecycle_spine_run_duplicate',
    'authenticated deployment lifecycle spine requires distinct completed runs');
  requireDistinct(pairs, item => item.source.forgeInputId,
    'authenticated_deployment_lifecycle_spine_source_duplicate',
    'authenticated deployment lifecycle spine requires distinct forge inputs');
  requireDistinct(pairs, item => item.source.witnessSha256,
    'authenticated_deployment_lifecycle_spine_witness_duplicate',
    'authenticated deployment lifecycle spine requires distinct authenticated witnesses');
  requireDistinct(pairs, item => item.source.revalidationReceiptSha256,
    'authenticated_deployment_lifecycle_spine_revalidation_duplicate',
    'authenticated deployment lifecycle spine requires distinct public revalidations');
  requireDistinct(pairs, item => item.source.sessionBindingSha256,
    'authenticated_deployment_lifecycle_spine_session_duplicate',
    'authenticated deployment lifecycle spine requires distinct authenticated sessions');
  requireDistinct(pairs, item => item.accountJoin.lifecycleSessionBindingSha256,
    'authenticated_deployment_lifecycle_spine_lifecycle_session_duplicate',
    'broker account proofs require distinct lifecycle sessions');
  requireDistinct(pairs, item => item.accountJoin.attestationSha256,
    'authenticated_deployment_lifecycle_spine_account_proof_duplicate',
    'broker account proofs must be independently issued');
  if (new Set(pairs.map(item => item.source.applicationOrigin)).size !== 1
    || new Set(pairs.map(item => item.source.accountBindingSha256)).size !== 1
    || new Set(pairs.map(item => item.accountJoin.lifecycleOrigin)).size !== 1
    || new Set(pairs.map(item => item.source.historicalLifecycleAccountBindingSha256)).size !== 1
    || new Set(pairs.map(item => item.accountJoin.principalNamespace)).size !== 1) {
    throw new AuthenticatedDeploymentLifecycleSpineEntryError(
      'authenticated_deployment_lifecycle_spine_account_family_mismatch',
      'broker-equivalent sources and runs must form one exact application/account family',
    );
  }
  const lifecycleAccountBindingSha256 = digestCore(
    'APC-AUTHENTICATED-DEPLOYMENT-ACCOUNT-BINDING-V1',
    currentGraph?.accountBinding,
  );
  if (pairs.some(item => item.source.historicalLifecycleAccountBindingSha256
      !== lifecycleAccountBindingSha256)) {
    throw new AuthenticatedDeploymentLifecycleSpineEntryError(
      'authenticated_deployment_lifecycle_spine_current_account_mismatch',
      'historical broker-equivalent runs are detached from the current lifecycle account',
    );
  }

  const spineEntry = compileClientFlowLifecycleSpineEntry({
    bridgeResults: pairs.map(item => item.bridgeResult),
    journal,
    currentGraph,
    currentLifecycle,
    trustedKeyIds,
  });
  const sourceAdmissions = pairs.map(item => item.source);
  const accountJoins = pairs.map(item => item.accountJoin);
  const evidenceExpiresAtMs = Math.min(
    ...sourceAdmissions.map(item => item.sourceExpiresAtMs),
    ...accountJoins.map(item => item.expiresAtMs),
  );
  const admission = {
    schema: 'apc-authenticated-deployment-lifecycle-spine-admission.v2',
    status: 'independent_broker_equivalent_authenticated_sources_admitted',
    applicationOrigin: sourceAdmissions[0].applicationOrigin,
    lifecycleOrigin: accountJoins[0].lifecycleOrigin,
    sourceClass: 'authenticated_deployment_public_refetch',
    applicationAccountBindingSha256: sourceAdmissions[0].accountBindingSha256,
    lifecycleAccountBindingSha256,
    accountJoinKind: 'broker_attested_pairwise_equivalence',
    principalNamespace: accountJoins[0].principalNamespace,
    sourceCount: sourceAdmissions.length,
    runIds: sourceAdmissions.map(item => item.runId),
    forgeInputIds: sourceAdmissions.map(item => item.forgeInputId),
    witnessSha256s: sourceAdmissions.map(item => item.witnessSha256),
    revalidationReceiptSha256s:
      sourceAdmissions.map(item => item.revalidationReceiptSha256),
    artifactSetSha256s: sourceAdmissions.map(item => item.artifactSetSha256),
    accountEquivalenceAttestationSha256s:
      accountJoins.map(item => item.attestationSha256),
    brokerSignerKeyIds: accountJoins.map(item => item.brokerSignerKeyId),
    evidenceExpiresAtMs,
    pairingKind:
      'broker_attested_same_account_independent_source_and_settled_run',
    sourceRunSessionCausalityClaimed: false,
    historicalLifecycleAccountEquivalenceVerified: true,
    accountJoinVerification:
      'broker_pair_attestation_plus_compile_time_journal_replay',
    directAccountPairsOnly: true,
    transitiveAccountEquivalenceAccepted: false,
    independence: {
      distinctAuthenticatedSources: sourceAdmissions.length,
      distinctAuthenticatedSessions: sourceAdmissions.length,
      distinctLifecycleSessions: accountJoins.length,
      distinctAccountEquivalenceAttestations: accountJoins.length,
      distinctPublicRevalidations: sourceAdmissions.length,
      distinctLifecycleRuns: spineEntry.admission.independence.distinctLifecycleRuns,
      distinctMatureEvidenceSources:
        spineEntry.admission.independence.distinctMatureEvidenceSources,
      distinctPrivateInputBindings:
        spineEntry.admission.independence.distinctPrivateInputBindings,
    },
    authenticatedProvenanceCarriedOutsideMatureSpine: true,
    matureBridgeImplementationUnchanged: true,
    matureSpineImplementationUnchanged: true,
    singleApcSignerLineageVerified: true,
    separateBrokerSignerLineageVerified: true,
    topologyBindingsDerived: true,
    topologyBindingScope: 'http_protocol_operation_shape_only_graph_owns_value_flow',
    urlSlotCodecCompared: true,
    urlBindingValueFlowCompared: false,
    unrepresentedMappedColdFlowSemanticsRefused: true,
    mappingAuthority: false,
    realOriginQualificationClaimed: false,
  };
  const decision = {
    schema: 'apc-authenticated-deployment-lifecycle-spine-decision.v2',
    status: OUTER_STATUS,
    authenticatedSourceProvenanceAdmitted: true,
    brokerAccountEquivalenceVerified: true,
    historicalReplayPassed: true,
    currentEvidenceMatched: spineEntry.decision.currentEvidenceMatched,
    innerSpineStatus: spineEntry.status,
    innerSpineMayProceedToLiveShadow: spineEntry.decision.mayProceedToLiveShadow,
    mayProceedToLiveShadow: false,
    realOriginQualified: false,
    mayIssueCapability: false,
    mayInstallWarmAdapter: false,
    mayDispatch: false,
  };
  const core = {
    schema: 'apc-authenticated-deployment-lifecycle-spine-entry.v2',
    status: OUTER_STATUS,
    entryVersion: ENTRY_VERSION_V2,
    createdAtMs: nowMs,
    expiresAtMs: evidenceExpiresAtMs,
    admission,
    sourceAdmissions,
    accountJoins,
    spineEntry,
    decision,
    targetRequests: 0,
    authority: authorityBoundary(),
  };
  const body = {
    ...core,
    entrySha256: digestCore(
      'APC-AUTHENTICATED-DEPLOYMENT-LIFECYCLE-SPINE-ENTRY-V2',
      core,
    ),
  };
  return validateAuthenticatedDeploymentLifecycleSpineEntryV2(
    signedEnvelopeV2(body, checkedSignerValue),
    { trustedKeyIds, trustedBrokerKeyIds, nowMs },
  );
}

function validateAccountJoinV2(value, {
  source,
  trustedBrokerKeyIds,
  apcSignerKeyId,
  nowMs,
  allowExpired,
}) {
  exactKeys(value, [
    'accountAuthority', 'applicationAccountBindingSha256', 'applicationOrigin',
    'applicationSessionBindingSha256', 'attestation', 'attestationSha256',
    'brokerSignerKeyId', 'directPairOnly', 'expiresAtMs', 'forgeInputId', 'kind',
    'lifecycleAccountBindingSha256', 'lifecycleOrigin',
    'lifecycleSessionBindingSha256', 'principalNamespace',
    'privateAccountValuesIncluded', 'runId', 'schema', 'transitiveClosureUsed',
    'witnessSha256',
  ], 'authenticated deployment account join');
  let equivalence;
  try {
    equivalence = validateBrokerAccountEquivalenceAttestation(value.attestation, {
      trustedBrokerKeyIds,
      nowMs,
      allowExpired,
    });
  } catch (error) {
    throw new AuthenticatedDeploymentLifecycleSpineEntryError(
      error.code ?? 'authenticated_deployment_lifecycle_spine_account_proof_invalid',
      `embedded broker account proof is invalid: ${error.message}`,
    );
  }
  const applicationMember = equivalence.predicate.authenticatedApplication;
  const lifecycleMember = equivalence.predicate.lifecycleOperation;
  if (value.schema !== 'apc-authenticated-deployment-account-join.v2'
    || value.kind !== 'broker_attested_pairwise_equivalence'
    || value.runId !== source.runId || value.forgeInputId !== source.forgeInputId
    || value.witnessSha256 !== source.witnessSha256
    || value.applicationOrigin !== source.applicationOrigin
    || value.applicationAccountBindingSha256 !== source.accountBindingSha256
    || value.applicationSessionBindingSha256 !== source.sessionBindingSha256
    || value.lifecycleAccountBindingSha256
      !== source.historicalLifecycleAccountBindingSha256
    || value.attestationSha256 !== equivalence.attestationSha256
    || value.brokerSignerKeyId !== equivalence.keyId
    || value.brokerSignerKeyId === apcSignerKeyId
    || value.applicationOrigin !== applicationMember.origin
    || value.applicationAccountBindingSha256
      !== applicationMember.accountBindingSha256
    || value.applicationSessionBindingSha256
      !== applicationMember.sessionBindingSha256
    || value.lifecycleOrigin !== lifecycleMember.origin
    || value.lifecycleAccountBindingSha256 !== lifecycleMember.accountBindingSha256
    || value.lifecycleSessionBindingSha256 !== lifecycleMember.sessionBindingSha256
    || value.principalNamespace !== equivalence.predicate.principalNamespace
    || value.expiresAtMs !== equivalence.predicate.expiresAtMs
    || value.directPairOnly !== true || value.transitiveClosureUsed !== false
    || value.privateAccountValuesIncluded !== false || value.accountAuthority !== false) {
    throw new AuthenticatedDeploymentLifecycleSpineEntryError(
      'authenticated_deployment_lifecycle_spine_account_proof_detached',
      'embedded broker account proof is detached from its source/run tuple',
    );
  }
  return value;
}

function validateAuthenticatedDeploymentLifecycleSpineEntryV2(envelope, {
  trustedKeyIds,
  trustedBrokerKeyIds,
  nowMs = Date.now(),
  allowExpired = false,
} = {}) {
  const value = clone(envelope);
  exactKeys(value, ['body', 'payloadType', 'schema', 'signature'],
    'authenticated deployment lifecycle spine envelope');
  exactKeys(value.signature, ['algorithm', 'keyId', 'publicKeySpki', 'value'],
    'authenticated deployment lifecycle spine signature');
  const body = value.body;
  exactKeys(body, [
    'accountJoins', 'admission', 'authority', 'createdAtMs', 'decision',
    'entrySha256', 'entryVersion', 'expiresAtMs', 'schema', 'sourceAdmissions',
    'spineEntry', 'status', 'targetRequests',
  ], 'authenticated deployment lifecycle spine entry');
  exactKeys(body.admission, [
    'accountEquivalenceAttestationSha256s', 'accountJoinKind',
    'accountJoinVerification', 'applicationAccountBindingSha256',
    'applicationOrigin', 'artifactSetSha256s',
    'authenticatedProvenanceCarriedOutsideMatureSpine', 'brokerSignerKeyIds',
    'directAccountPairsOnly', 'evidenceExpiresAtMs', 'forgeInputIds',
    'historicalLifecycleAccountEquivalenceVerified', 'independence',
    'lifecycleAccountBindingSha256', 'lifecycleOrigin', 'mappingAuthority',
    'matureBridgeImplementationUnchanged', 'matureSpineImplementationUnchanged',
    'pairingKind', 'principalNamespace', 'realOriginQualificationClaimed',
    'revalidationReceiptSha256s', 'runIds', 'schema',
    'separateBrokerSignerLineageVerified', 'singleApcSignerLineageVerified',
    'sourceClass', 'sourceCount', 'sourceRunSessionCausalityClaimed', 'status',
    'topologyBindingScope', 'topologyBindingsDerived',
    'transitiveAccountEquivalenceAccepted',
    'unrepresentedMappedColdFlowSemanticsRefused', 'urlBindingValueFlowCompared',
    'urlSlotCodecCompared', 'witnessSha256s',
  ], 'authenticated deployment lifecycle spine admission');
  exactKeys(body.admission.independence, [
    'distinctAccountEquivalenceAttestations', 'distinctAuthenticatedSessions',
    'distinctAuthenticatedSources', 'distinctLifecycleRuns',
    'distinctLifecycleSessions', 'distinctMatureEvidenceSources',
    'distinctPrivateInputBindings', 'distinctPublicRevalidations',
  ], 'authenticated deployment lifecycle spine independence');
  exactKeys(body.decision, [
    'authenticatedSourceProvenanceAdmitted', 'brokerAccountEquivalenceVerified',
    'currentEvidenceMatched', 'historicalReplayPassed',
    'innerSpineMayProceedToLiveShadow', 'innerSpineStatus', 'mayDispatch',
    'mayInstallWarmAdapter', 'mayIssueCapability', 'mayProceedToLiveShadow',
    'realOriginQualified', 'schema', 'status',
  ], 'authenticated deployment lifecycle spine decision');
  requireCount(body.sourceAdmissions, 'authenticated deployment source admissions');
  requireCount(body.accountJoins, 'broker account-equivalence joins');
  if (body.sourceAdmissions.length !== body.accountJoins.length) {
    throw new AuthenticatedDeploymentLifecycleSpineEntryError(
      'authenticated_deployment_lifecycle_spine_pairing_invalid',
      'every authenticated source requires one direct broker account join',
    );
  }
  if (!Array.isArray(trustedBrokerKeyIds) || trustedBrokerKeyIds.length < 1
    || trustedBrokerKeyIds.includes(value.signature.keyId)) {
    throw new AuthenticatedDeploymentLifecycleSpineEntryError(
      'authenticated_deployment_lifecycle_spine_broker_trust_not_separate',
      'broker account proof trust must be non-empty and separate from APC trust',
    );
  }
  const sources = body.sourceAdmissions.map(validateSourceAdmission)
    .sort((left, right) => compareCodeUnits(left.runId, right.runId));
  if (!sameJson(body.sourceAdmissions, sources)) {
    throw new AuthenticatedDeploymentLifecycleSpineEntryError(
      'authenticated_deployment_lifecycle_spine_order_invalid',
      'broker-equivalent source tuples are not in deterministic code-unit order',
    );
  }
  const joins = body.accountJoins.map((join, index) => validateAccountJoinV2(join, {
    source: sources[index],
    trustedBrokerKeyIds,
    apcSignerKeyId: value.signature.keyId,
    nowMs,
    allowExpired,
  }));
  const spine = validateClientFlowLifecycleSpineEntry(body.spineEntry, { trustedKeyIds });
  const bridges = bridgeByRun(spine);
  for (const source of sources) {
    const bridge = bridges.get(source.runId);
    if (!bridge
      || source.forgeInputSignerKeyId !== value.signature.keyId
      || source.witnessSignerKeyId !== value.signature.keyId
      || source.revalidationSignerKeyId !== value.signature.keyId
      || bridge.signature.keyId !== value.signature.keyId
      || source.bridgeEnvelopeSha256 !== digestCore(
        'APC-CLIENT-FLOW-LIFECYCLE-EVIDENCE-BRIDGE-ENVELOPE-V1',
        bridge,
      )
      || source.bridgeStatementSha256 !== bridge.body.bridgeStatementSha256
      || source.candidateSha256 !== bridge.body.subject.cold.candidateSha256
      || source.artifactSetSha256 !== bridge.body.subject.cold.artifactSetSha256
      || source.proposalSha256 !== bridge.body.subject.cold.promotionProposalSha256
      || source.coldAdapterSha256 !== bridge.body.subject.cold.adapterSha256
      || source.topologyBindingSha256 !== bridge.body.predicate.topologyBindingSha256
      || source.matureCandidateDigest !== bridge.body.subject.mature.candidateDigest) {
      throw new AuthenticatedDeploymentLifecycleSpineEntryError(
        'authenticated_deployment_lifecycle_spine_bridge_detached',
        'authenticated source admission is detached from the mature spine bridge',
      );
    }
  }
  requireDistinct(sources, item => item.forgeInputId,
    'authenticated_deployment_lifecycle_spine_source_duplicate',
    'authenticated deployment lifecycle spine requires distinct forge inputs');
  requireDistinct(sources, item => item.witnessSha256,
    'authenticated_deployment_lifecycle_spine_witness_duplicate',
    'authenticated deployment lifecycle spine requires distinct authenticated witnesses');
  requireDistinct(sources, item => item.revalidationReceiptSha256,
    'authenticated_deployment_lifecycle_spine_revalidation_duplicate',
    'authenticated deployment lifecycle spine requires distinct public revalidations');
  requireDistinct(sources, item => item.sessionBindingSha256,
    'authenticated_deployment_lifecycle_spine_session_duplicate',
    'authenticated deployment lifecycle spine requires distinct authenticated sessions');
  requireDistinct(sources, item => item.runId,
    'authenticated_deployment_lifecycle_spine_run_duplicate',
    'authenticated deployment lifecycle spine requires distinct completed runs');
  requireDistinct(joins, item => item.lifecycleSessionBindingSha256,
    'authenticated_deployment_lifecycle_spine_lifecycle_session_duplicate',
    'broker account proofs require distinct lifecycle sessions');
  requireDistinct(joins, item => item.attestationSha256,
    'authenticated_deployment_lifecycle_spine_account_proof_duplicate',
    'broker account proofs must be independently issued');
  const runIds = sources.map(item => item.runId);
  const forgeInputIds = sources.map(item => item.forgeInputId);
  const witnessSha256s = sources.map(item => item.witnessSha256);
  const receipts = sources.map(item => item.revalidationReceiptSha256);
  const artifactSets = sources.map(item => item.artifactSetSha256);
  const attestationDigests = joins.map(item => item.attestationSha256);
  const brokerSignerKeyIds = joins.map(item => item.brokerSignerKeyId);
  const expiration = Math.min(
    ...sources.map(item => item.sourceExpiresAtMs),
    ...joins.map(item => item.expiresAtMs),
  );
  const latestSourceCreation = Math.max(...sources.map(item => item.sourceCreatedAtMs));
  const independence = body.admission.independence;
  const admission = body.admission;
  const decision = body.decision;
  const applicationOrigin = sources[0].applicationOrigin;
  const applicationAccount = sources[0].accountBindingSha256;
  const lifecycleOrigin = joins[0].lifecycleOrigin;
  const lifecycleAccount = sources[0].historicalLifecycleAccountBindingSha256;
  if (value.schema !== 'apc-authenticated-deployment-lifecycle-spine-entry-envelope.v2'
    || value.payloadType
      !== 'application/vnd.apc.authenticated-deployment-lifecycle-spine-entry.v2+json'
    || body.schema !== 'apc-authenticated-deployment-lifecycle-spine-entry.v2'
    || body.entryVersion !== ENTRY_VERSION_V2 || body.status !== OUTER_STATUS
    || body.targetRequests !== 0 || !sameJson(body.authority, authorityBoundary())
    || !Number.isSafeInteger(body.createdAtMs) || body.createdAtMs < latestSourceCreation
    || body.expiresAtMs !== expiration || body.createdAtMs > body.expiresAtMs
    || !Number.isSafeInteger(nowMs) || nowMs < body.createdAtMs
    || (!allowExpired && nowMs > body.expiresAtMs)
    || admission.schema !== 'apc-authenticated-deployment-lifecycle-spine-admission.v2'
    || admission.status
      !== 'independent_broker_equivalent_authenticated_sources_admitted'
    || admission.applicationOrigin !== applicationOrigin
    || sources.some(item => item.applicationOrigin !== applicationOrigin)
    || admission.lifecycleOrigin !== lifecycleOrigin
    || joins.some(item => item.lifecycleOrigin !== lifecycleOrigin)
    || admission.sourceClass !== 'authenticated_deployment_public_refetch'
    || admission.applicationAccountBindingSha256 !== applicationAccount
    || sources.some(item => item.accountBindingSha256 !== applicationAccount)
    || admission.lifecycleAccountBindingSha256 !== lifecycleAccount
    || sources.some(item => item.historicalLifecycleAccountBindingSha256
      !== lifecycleAccount)
    || applicationAccount === lifecycleAccount
    || admission.accountJoinKind !== 'broker_attested_pairwise_equivalence'
    || admission.principalNamespace !== joins[0].principalNamespace
    || joins.some(item => item.principalNamespace !== admission.principalNamespace)
    || admission.sourceCount !== sources.length || bridges.size !== sources.length
    || !sameJson(admission.runIds, runIds)
    || !sameJson(admission.forgeInputIds, forgeInputIds)
    || !sameJson(admission.witnessSha256s, witnessSha256s)
    || !sameJson(admission.revalidationReceiptSha256s, receipts)
    || !sameJson(admission.artifactSetSha256s, artifactSets)
    || !sameJson(admission.accountEquivalenceAttestationSha256s,
      attestationDigests)
    || !sameJson(admission.brokerSignerKeyIds, brokerSignerKeyIds)
    || admission.evidenceExpiresAtMs !== expiration
    || admission.pairingKind
      !== 'broker_attested_same_account_independent_source_and_settled_run'
    || admission.sourceRunSessionCausalityClaimed !== false
    || admission.historicalLifecycleAccountEquivalenceVerified !== true
    || admission.accountJoinVerification
      !== 'broker_pair_attestation_plus_compile_time_journal_replay'
    || admission.directAccountPairsOnly !== true
    || admission.transitiveAccountEquivalenceAccepted !== false
    || independence.distinctAuthenticatedSources !== sources.length
    || independence.distinctAuthenticatedSessions !== sources.length
    || independence.distinctLifecycleSessions !== joins.length
    || independence.distinctAccountEquivalenceAttestations !== joins.length
    || independence.distinctPublicRevalidations !== sources.length
    || independence.distinctLifecycleRuns
      !== spine.admission.independence.distinctLifecycleRuns
    || independence.distinctMatureEvidenceSources
      !== spine.admission.independence.distinctMatureEvidenceSources
    || independence.distinctPrivateInputBindings
      !== spine.admission.independence.distinctPrivateInputBindings
    || admission.authenticatedProvenanceCarriedOutsideMatureSpine !== true
    || admission.matureBridgeImplementationUnchanged !== true
    || admission.matureSpineImplementationUnchanged !== true
    || admission.singleApcSignerLineageVerified !== true
    || admission.separateBrokerSignerLineageVerified !== true
    || admission.topologyBindingsDerived !== true
    || admission.topologyBindingScope
      !== 'http_protocol_operation_shape_only_graph_owns_value_flow'
    || admission.urlSlotCodecCompared !== true
    || admission.urlBindingValueFlowCompared !== false
    || admission.unrepresentedMappedColdFlowSemanticsRefused !== true
    || admission.mappingAuthority !== false
    || admission.realOriginQualificationClaimed !== false
    || decision.schema !== 'apc-authenticated-deployment-lifecycle-spine-decision.v2'
    || decision.status !== OUTER_STATUS
    || decision.authenticatedSourceProvenanceAdmitted !== true
    || decision.brokerAccountEquivalenceVerified !== true
    || decision.historicalReplayPassed !== true
    || decision.currentEvidenceMatched !== spine.decision.currentEvidenceMatched
    || decision.innerSpineStatus !== spine.status
    || decision.innerSpineMayProceedToLiveShadow
      !== spine.decision.mayProceedToLiveShadow
    || decision.mayProceedToLiveShadow !== false
    || decision.realOriginQualified !== false
    || decision.mayIssueCapability !== false
    || decision.mayInstallWarmAdapter !== false || decision.mayDispatch !== false) {
    throw new AuthenticatedDeploymentLifecycleSpineEntryError(
      !allowExpired && nowMs > body.expiresAtMs
        ? 'authenticated_deployment_lifecycle_spine_expired'
        : 'authenticated_deployment_lifecycle_spine_invalid',
      !allowExpired && nowMs > body.expiresAtMs
        ? 'authenticated deployment lifecycle spine entry expired'
        : 'authenticated deployment lifecycle spine entry is invalid or stale',
    );
  }
  const core = { ...body };
  delete core.entrySha256;
  if (!SHA256_RE.test(body.entrySha256 ?? '') || body.entrySha256 !== digestCore(
    'APC-AUTHENTICATED-DEPLOYMENT-LIFECYCLE-SPINE-ENTRY-V2',
    core,
  )) {
    throw new AuthenticatedDeploymentLifecycleSpineEntryError(
      'authenticated_deployment_lifecycle_spine_digest_invalid',
      'authenticated deployment lifecycle spine v2 digest is invalid',
    );
  }
  if (!Array.isArray(trustedKeyIds) || !trustedKeyIds.includes(value.signature.keyId)
    || value.signature.algorithm !== 'Ed25519'
    || !KEY_ID_RE.test(value.signature.keyId ?? '')) {
    throw new AuthenticatedDeploymentLifecycleSpineEntryError(
      'authenticated_deployment_lifecycle_spine_signature_untrusted',
      'authenticated deployment lifecycle spine signature is untrusted',
    );
  }
  let publicDer;
  let publicKey;
  let signature;
  try {
    publicDer = Buffer.from(value.signature.publicKeySpki, 'base64');
    publicKey = createPublicKey({ key: publicDer, format: 'der', type: 'spki' });
    signature = Buffer.from(value.signature.value, 'base64');
  } catch {
    throw new AuthenticatedDeploymentLifecycleSpineEntryError(
      'authenticated_deployment_lifecycle_spine_signature_invalid',
      'authenticated deployment lifecycle spine signature encoding is invalid',
    );
  }
  if (publicKey.asymmetricKeyType !== 'ed25519'
    || !publicKey.export({ format: 'der', type: 'spki' }).equals(publicDer)
    || publicDer.toString('base64') !== value.signature.publicKeySpki
    || signature.toString('base64') !== value.signature.value
    || value.signature.keyId !== `uwc-ed25519:${sha256(publicDer).slice(0, 32)}`
    || !verify(null, signatureBytesV2(body), publicKey, signature)) {
    throw new AuthenticatedDeploymentLifecycleSpineEntryError(
      'authenticated_deployment_lifecycle_spine_signature_invalid',
      'authenticated deployment lifecycle spine v2 signature is invalid',
    );
  }
  return value;
}

export function compileAuthenticatedDeploymentLifecycleSpineEntry(options = {}) {
  if (options.accountEquivalenceAttestations === undefined
    || options.accountEquivalenceAttestations === null) {
    return compileAuthenticatedDeploymentLifecycleSpineEntryV1(options);
  }
  return compileAuthenticatedDeploymentLifecycleSpineEntryV2(options);
}

export function validateAuthenticatedDeploymentLifecycleSpineEntry(envelope, options = {}) {
  if (envelope?.schema === 'apc-authenticated-deployment-lifecycle-spine-entry-envelope.v1') {
    return validateAuthenticatedDeploymentLifecycleSpineEntryV1(envelope, options);
  }
  if (envelope?.schema === 'apc-authenticated-deployment-lifecycle-spine-entry-envelope.v2') {
    return validateAuthenticatedDeploymentLifecycleSpineEntryV2(envelope, options);
  }
  throw new AuthenticatedDeploymentLifecycleSpineEntryError(
    'authenticated_deployment_lifecycle_spine_version_unsupported',
    'authenticated deployment lifecycle spine version is unsupported',
  );
}

export const authenticatedDeploymentLifecycleSpineEntryVersion = () => ENTRY_VERSION_V2;
export const authenticatedDeploymentLifecycleSpineEntrySupportedVersions = () => [
  ENTRY_VERSION,
  ENTRY_VERSION_V2,
];
