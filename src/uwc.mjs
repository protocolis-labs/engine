#!/usr/bin/env -S node --disable-warning=ExperimentalWarning

import { createHash, randomUUID } from 'node:crypto';
import {
  closeSync,
  existsSync,
  fchmodSync,
  fstatSync,
  mkdirSync,
  openSync,
  readFileSync,
  readSync,
  unlinkSync,
} from 'node:fs';
import { access, lstat, readFile, readdir, stat, writeFile } from 'node:fs/promises';
import { spawn, spawnSync } from 'node:child_process';
import path from 'node:path';
import { createInterface } from 'node:readline/promises';
import { fileURLToPath } from 'node:url';

import { request as undiciRequest } from 'undici';
import {
  captureStructuredOperationSelection,
  captureStructuredSourceActionOperation,
  captureStructuredSourceReadOperation,
} from './structured-operation-selection.mjs';

import { runProofVoiEquivalence } from '../research/experiments/exp11-reactive-safe-probing/posthoc/controllers/proof-voi-equivalence/proof-voi-equivalence.mjs';
import { analyzeBundle, componentInventory, ComponentAnalysisError } from './analyze.mjs';
import {
  AdapterCandidateError,
  compileEvidenceBackedApplicationActionAdapterCandidate,
  compileEvidenceBackedAdapterCandidate,
} from './adapter-candidate.mjs';
import {
  AdapterCurrentEvidenceError,
  checkAdapterCurrentEvidence,
} from './adapter-current-evidence.mjs';
import {
  AdapterLiveShadowError,
  executePreparedAdapterLiveShadowEdge,
  prepareAdapterLiveShadowEdge,
} from './adapter-live-shadow.mjs';
import {
  accumulateAdapterLiveShadowLifecycle,
  AdapterLiveShadowLifecycleError,
  recordAdapterLiveShadowReceipt,
} from './adapter-live-shadow-lifecycle.mjs';
import {
  accumulateApplicationActionLiveShadowTrial,
  ApplicationActionLiveShadowEvidenceError,
} from './application-action-live-shadow-evidence.mjs';
import {
  AdapterIndependentTrialError,
  proposeAdapterPromotion,
  validateIndependentTrialDescriptor,
} from './adapter-independent-trial.mjs';
import {
  AdapterPromotionError,
  createAdapterPromotionTrust,
  applicationActionAdapterPromotionVerifierVersion,
  declaredAdapterPromotionVerifierVersion,
  loadAdapterPromotionSigner,
  loadOrCreateAdapterPromotionSigner,
  promoteAdapter,
  validateAdapterPromotionDriftDescriptor,
  verifyPromotedAdapter,
} from './adapter-promotion.mjs';
import {
  AdapterFalsificationError,
  falsifyEvidenceBackedApplicationActionAdapter,
  falsifyEvidenceBackedAdapter,
} from './adapter-falsification.mjs';
import {
  AdapterMinimizationError,
  minimizeEvidenceBackedApplicationActionAdapter,
  minimizeEvidenceBackedAdapter,
} from './adapter-minimization.mjs';
import {
  AdapterReconciliationError,
  reconcileEvidenceBackedApplicationActionAdapterCandidates,
  reconcileEvidenceBackedAdapterCandidates,
} from './adapter-reconciliation.mjs';
import { ApiDescriptionGraphError, compileApiDescriptionReadGraph } from './api-description-graph.mjs';
import { ApplicationGraphBridgeError, compileApplicationProposalGraph } from './application-graph-bridge.mjs';
import {
  ApplicationHypothesisLoweringError,
  compileApplicationEffectPolicy,
  lowerApplicationProtocolHypothesis,
} from './application-hypothesis-lowering.mjs';
import {
  ApplicationProviderEffectPolicyError,
  compileApplicationProviderEffectPolicy,
} from './application-provider-effect-policy.mjs';
import {
  ApplicationOperationRelationshipError,
  compileApplicationOperationRelationshipSet,
  projectArazzoOperationRelationships,
  projectOpenApiOperationRelationships,
} from './application-operation-relationship.mjs';
import {
  ApplicationDevActionPackageError,
  compileApplicationDevActionPackage,
  validateApplicationDevActionPackage,
  validateApplicationDevActionPackageForRecovery,
} from './application-dev-action-package.mjs';
import { ApplicationActionBrokerSessionError } from './application-action-broker-session.mjs';
import {
  ApplicationActionLaunchError,
  executeApplicationActionPreflight,
  locateApplicationActionRecovery,
  prepareApplicationActionPreflight,
  resumeApplicationActionRecovery,
  validateApplicationActionPreflight,
} from './application-action-launch.mjs';
import { projectApiDescriptionProtocolClaims } from './api-description-protocol-claims.mjs';
import { ApplicationCompilerError, compileApplication } from './application-compiler.mjs';
import {
  compileClientFlowAdapterCandidate,
  compileClientFlowAdapterPromotionProposal,
  replayClientFlowAdapterCandidate,
} from './client-flow-adapter-forge.mjs';
import {
  ClientFlowLifecycleMotifError,
  compileAuthenticatedClientFlowLifecycleMotifSet,
  validateAuthenticatedClientFlowLifecycleMotifSet,
} from './client-flow-lifecycle-motif.mjs';
import {
  ClientFlowLifecycleBaselineError,
  observeAuthenticatedClientFlowLifecycleBaseline,
} from './client-flow-lifecycle-baseline.mjs';
import {
  ClientFlowLifecycleLoweringError,
  compileAuthenticatedClientFlowLifecycleTopology,
  compileClientFlowLifecycleDevManifests,
  validateAuthenticatedClientFlowLifecycleTopology,
} from './client-flow-lifecycle-lowering.mjs';
import {
  AuthenticatedDeploymentWitnessError,
  compileAuthenticatedDeploymentWitness,
} from './authenticated-deployment-witness.mjs';
import {
  AuthenticatedDeploymentRefetchError,
  acquireAuthenticatedDeploymentPublicArtifacts,
  revalidateAuthenticatedDeploymentArtifacts,
} from './authenticated-deployment-refetch.mjs';
import {
  AuthenticatedDeploymentForgeInputError,
  AuthenticatedDeploymentForgeInputStore,
  compileAuthenticatedDeploymentForgeInput,
} from './authenticated-deployment-forge-input.mjs';
import {
  ApplicationSecurityForgeConsumerError,
  consumeApplicationSecurityForgeInput,
} from './application-security-forge-consumer.mjs';
import { compileClientFlowEvidenceBridge } from './client-flow-evidence-bridge.mjs';
import {
  ClientFlowLifecycleEvidenceBridgeError,
  compileClientFlowLifecycleEvidenceBridge,
} from './client-flow-lifecycle-evidence-bridge.mjs';
import {
  ApplicationBrokerLifecycleAdmissionPlanError,
  compileApplicationBrokerLifecycleAdmissionPlan,
} from './application-broker-lifecycle-admission-plan.mjs';
import {
  ClientFlowForgeInputStore,
  ClientFlowForgeInputStoreError,
  compileClientFlowForgeInput,
} from './client-flow-forge-input-store.mjs';
import {
  ClientFlowSpineEntryError,
  compileClientFlowSpineEntry,
} from './client-flow-spine-entry.mjs';
import {
  ClientFlowLifecycleSpineEntryError,
  compileClientFlowLifecycleSpineEntry,
} from './client-flow-lifecycle-spine-entry.mjs';
import {
  AuthenticatedDeploymentLifecycleSpineEntryError,
  compileAuthenticatedDeploymentLifecycleSpineEntry,
} from './authenticated-deployment-lifecycle-spine-entry.mjs';
import {
  AuthenticatedDeploymentLifecycleValueFlowEntryError,
  compileAuthenticatedDeploymentLifecycleValueFlowEntry,
} from './authenticated-deployment-lifecycle-value-flow-entry.mjs';
import { ClientFlowLifecycleValueFlowError } from './client-flow-lifecycle-value-flow.mjs';
import { DsseEd25519Error } from './dsse-ed25519.mjs';
import {
  assertBrokerAccountEquivalenceIssuer,
  BrokerAccountEquivalenceTrustError,
  loadBrokerAccountEquivalenceTrust,
} from './broker-account-equivalence-trust.mjs';
import {
  compilePublisherProtocolLifecycleEvidenceBridge,
  ProtocolLifecycleEvidenceBridgeError,
} from './protocol-lifecycle-evidence-bridge.mjs';
import {
  compileProtocolLifecycleSpineEntry,
  ProtocolLifecycleSpineEntryError,
} from './protocol-lifecycle-spine-entry.mjs';
import {
  compileWarmApplication,
  WarmApplicationCompilerError,
} from './warm-application-compiler.mjs';
import { WarmEvidenceStoreError } from './warm-evidence-store.mjs';
import { WarmPlanningRecordError } from './warm-planning-record.mjs';
import {
  buildReliabilityTrace,
  normalizeOptionalEvidenceAudits,
  normalizeReliabilityMode,
  RELIABILITY_MODES,
  ReliabilityRuntimeError,
} from './reliability-runtime.mjs';
import { AuthenticatedApplicationClient, ApplicationSessionClientError } from './application-session-client.mjs';
import { compileUrl, UrlCompilationError } from './compile.mjs';
import { ColdLifecyclePlanError, compileColdLifecyclePlan } from './cold-lifecycle-plan.mjs';
import { AttemptJournal, AttemptJournalError } from './attempt-journal.mjs';
import {
  AuthenticatedFreshCaptureCoordinatorError,
  executeAuthenticatedFreshCaptureLifecycle,
} from './authenticated-fresh-capture-coordinator.mjs';
import {
  AuthenticatedBrokerFreshCaptureCoordinatorError,
  executeAuthenticatedBrokerFreshCaptureLifecycle,
} from './authenticated-broker-fresh-capture-coordinator.mjs';
import {
  AuthenticatedApplicationFamilyQualificationError,
  compileAuthenticatedApplicationFamilyQualification,
} from './authenticated-application-family-qualification.mjs';
import {
  CapabilityArtifactError,
  defaultCapabilityKeyPath,
  loadCapabilitySigner,
  loadOrCreateCapabilitySigner,
} from './capability-artifact.mjs';
import { createConnection as netCreateConnection } from 'node:net';
import { canonicalJson } from './canonical-json.mjs';
import {
  BrowserKernelLoginCommandError,
  runBrowserKernelLoginCommand,
} from './browser-kernel-login-command.mjs';
import { BrowserKernelCommittedLoginClientError, runBrowserKernelCommittedLoginCommand, runBrowserKernelCommittedApplicationCommand }
  from './browser-kernel-committed-login-client.mjs';
import { browserKernelDiscoveryParameterName } from './browser-kernel-discovery-result.mjs';
import { DeclaredInvocationContractError } from './declared-invocation-contract.mjs';
import {
  assertColdActionConformance,
  assertColdSessionPolicy,
  coldApplicationActionRequiresAmbientCompilerLineage,
  ColdFlowError,
  validateColdApplicationActionPackage,
} from './cold-flow.mjs';
import {
  brokerAccountBinding,
  CredentialPacketError,
  readBrokerBearerCredential,
  readBrokerCredential,
  readBrokerFormCredential,
} from './credential-packet.mjs';
import {
  BearerMediatedSessionError,
  BrokerBearerMediatedSession,
} from './bearer-mediated-session.mjs';
import {
  GitHubKeyringBrokerError,
  openGitHubKeyringBrokerSession,
} from './github-keyring-broker.mjs';
import { DestinationFaultError, DestinationPinnedFaultAdapter } from './destination-fault-adapter.mjs';
import { DevActionManifestError } from './dev-action-manifest.mjs';
import { DeploymentWitnessError } from './deployment-witness.mjs';
import {
  acquireApiDescriptionOperations,
  DestinationProofError,
} from './destination-proof.mjs';
import { executeDevReadManifest } from './dev-execution-lane.mjs';
import {
  certifyIdempotency,
  IdempotencyCertificationError,
} from './idempotency-certifier.mjs';
import {
  IdempotencyContractError,
  issueIdempotencyContractProof,
  verifyIdempotencyContractProof,
} from './idempotency-contract.mjs';
import {
  IdempotencyProofTrustError,
  validateIdempotencyProofTrust,
} from './idempotency-proof-trust.mjs';
import {
  createPinnedPublicDispatcher,
  PublicHttpsClient,
  PublicInteractionError,
  runPublicInteraction,
} from './public-interaction.mjs';
import { PublicProtocolError, runPublicProtocolDerivation } from './public-protocol.mjs';
import {
  PublicProtocolExecutionError,
  runPublicProtocolQueryExecution,
} from './public-protocol-execution.mjs';
import {
  compilePublicCounterexampleRefinement,
  PublicProtocolRefinementError,
} from './public-protocol-refinement.mjs';
import { prepareProviderPreflight, ProviderPreflightError } from './provider-preflight.mjs';
import {
  executeProviderCleanup,
  executeProviderFirstEffect,
  ProviderFirstEffectError,
} from './provider-first-effect.mjs';
import {
  executePublisherLifecycleCleanup,
  executePublisherLifecycleProvision,
  preparePublisherLifecyclePreflight,
  PublisherLifecycleRunError,
} from './publisher-lifecycle-run.mjs';
import {
  createCredentialFreeMediatedSession,
  MediatedSessionError,
} from './mediated-session.mjs';
import { compileOperationGraphCandidate, OperationGraphError } from './operation-graph.mjs';
import {
  OperationGraphActionLoweringError,
} from './operation-graph-action-lowering.mjs';
import { DeclaredPhaseLifecycleError } from './declared-phase-lifecycle.mjs';
import {
  compileOperationGraphLifecycleCandidate,
  OperationGraphLifecycleError,
} from './operation-graph-lifecycle.mjs';
import {
  OperationGraphLifecycleRunEngine,
  OperationGraphLifecycleRunError,
  validateOperationGraphLifecycleRunRecord,
} from './operation-graph-lifecycle-run.mjs';
import {
  compileOperationGraphSettlementCandidate,
  OperationGraphSettlementError,
} from './operation-graph-settlement.mjs';
import { OperationGraphStatusSettlementError } from './operation-graph-status-settlement.mjs';
import {
  executeReadOperationGraph,
  OperationGraphReadLoweringError,
} from './operation-graph-read-lowering.mjs';
import { ReadCapabilityError } from './read-capability.mjs';
import { ReadProofStateError } from './read-proof-state.mjs';
import { SessionProviderError } from './session-provider.mjs';
import { VerifiedActionEngine, VerifiedActionEngineError } from './verified-action-engine.mjs';
import { approveStandaloneJobWithGrant, waitForStandaloneRelay } from './request-standalone-relay.mjs';
import { VerifiedReadEngine, VerifiedReadEngineError } from './verified-read-engine.mjs';
import {
  authenticateRendererless,
  AuthenticatedMediatedSession,
  AuthenticatedSessionProvider,
  WebAuthError,
} from './web-auth.mjs';
import {
  defaultCoordinatorDirectory,
  defaultCoordinatorSocketPath,
  JobCoordinatorError,
  requestCoordinator,
  sessionResultSpoolDirectory,
  startJobCoordinator,
} from './job-coordinator.mjs';

const here = path.dirname(fileURLToPath(import.meta.url));
const projectRoot = path.resolve(here, '..');
const experimentRoot = path.join(projectRoot, 'research', 'experiments', 'exp11-reactive-safe-probing');
const semanticExperimentRoot = path.join(projectRoot, 'research', 'experiments', 'exp14-semantic-delta-corrected');
const provenanceExperimentRoot = path.join(projectRoot, 'research', 'experiments', 'exp15-provenance-torture');
const effectExperimentRoot = path.join(projectRoot, 'research', 'experiments', 'exp16-effect-verifier');
const urlCompileExperimentRoot = path.join(projectRoot, 'research', 'experiments', 'exp18-url-compile');
const ownedAuthExperimentRoot = path.join(projectRoot, 'research', 'experiments', 'exp19-uwc-owned-auth');
const runtimeDemandExperimentRoot = path.join(projectRoot, 'research', 'experiments', 'exp20-runtime-demand');
const verifiedActionExperimentRoot = path.join(projectRoot, 'research', 'experiments', 'exp26-verified-action-engine');
const coldActionExperimentRoot = path.join(projectRoot, 'research', 'experiments', 'exp27-cold-action-continuation');
const publicInteractionExperimentRoot = path.join(projectRoot, 'research', 'experiments', 'exp28-real-public-interactions');
const publicProtocolExperimentRoot = path.join(projectRoot, 'research', 'experiments', 'exp29-shipped-javascript-protocol');
const version = '0.8.0';
const MAX_STATE_BYTES = 4 * 1024 * 1024;

function recordedInstalledWrapper(value) {
  // These checks verify immutable historical evidence, not the live installation.
  return typeof value === 'string' && /^\/Users\/[^/\\\r\n\0]+\/\.local\/bin\/apc$/u.test(value);
}

function sourceActionIpcTimeoutMs() {
  const value = process.env.APC_SOURCE_ACTION_IPC_TIMEOUT_MS;
  if (!/^[1-9][0-9]*$/u.test(value ?? '')) return 10_000;
  const timeoutMs = Number(value);
  return Number.isSafeInteger(timeoutMs) && timeoutMs <= 2_147_483_647
    ? timeoutMs : 10_000;
}

const conformanceLoopbackEnabled = () => process.env.APC_CONFORMANCE_LOOPBACK === '1'
  || process.env.UWC_CONFORMANCE_LOOPBACK === '1';
const numericLoopbackOrigin = input => {
  try {
    const value = new URL(input);
    return value.protocol === 'http:' && value.origin === input
      && ['127.0.0.1', '[::1]'].includes(value.hostname);
  } catch {
    return false;
  }
};

export async function createGraphCredentialFreeMediatedSession(origin, {
  createSession = createCredentialFreeMediatedSession,
  ...options
} = {}) {
  if (typeof createSession !== 'function' || Object.hasOwn(options, 'allowLoopbackHttp')) {
    throw new UwcCliError(
      'credential_free_session_factory_invalid',
      'graph credential-free session factory options are invalid',
      12,
    );
  }
  return await createSession(origin, {
    ...options,
    allowLoopbackHttp: conformanceLoopbackEnabled(),
  });
}

async function closeGraphActionResources({ engine, session, primaryError }) {
  let closeError = null;
  try {
    await engine?.close();
  } catch (error) {
    closeError ??= error;
  }
  try {
    await session?.close?.();
  } catch (error) {
    closeError ??= error;
  }
  if (primaryError === null && closeError !== null) throw closeError;
}

async function closeGraphLifecycleResources({ parent, shadowReadEngine, session, journal, primaryError }) {
  let closeError = null;
  for (const close of [
    () => shadowReadEngine?.close(),
    () => parent?.close(),
    () => session?.close?.(),
    () => journal.close(),
  ]) {
    try {
      await close();
    } catch (error) {
      closeError ??= error;
    }
  }
  if (primaryError === null && closeError !== null) throw closeError;
}

function brokerAccountEquivalenceTrustPath({ forgeInputs, topology, currentGraph }) {
  const override = process.env.APC_CONFORMANCE_BROKER_ACCOUNT_EQUIVALENCE_TRUST;
  if (override === undefined) return undefined;
  const origins = [
    ...forgeInputs.map(input => input?.body?.applicationOrigin),
    topology?.graph?.origin,
    currentGraph?.origin,
  ];
  if (!path.isAbsolute(override) || !conformanceLoopbackEnabled()
    || origins.some(origin => !numericLoopbackOrigin(origin))) {
    throw new BrokerAccountEquivalenceTrustError(
      'broker_account_equivalence_conformance_trust_forbidden',
      'broker trust override is restricted to explicit all-numeric-loopback conformance',
    );
  }
  return override;
}

class UwcCliError extends Error {
  constructor(code, message, exitCode, diagnostic = null) {
    super(message);
    this.name = 'UwcCliError';
    this.code = code;
    this.exitCode = exitCode;
    if (diagnostic) this.diagnostic = diagnostic;
  }
}

const sha256 = bytes => createHash('sha256').update(bytes).digest('hex');

async function readJson(file) {
  return JSON.parse(await readFile(file, 'utf8'));
}

export async function verifyCurrentIdempotencySources(sourceArtifacts, {
  retrievedAtMs,
  createDispatcher = createPinnedPublicDispatcher,
  requestTransport = undiciRequest,
} = {}) {
  if (!Array.isArray(sourceArtifacts) || sourceArtifacts.length < 1 || sourceArtifacts.length > 8) {
    throw new UwcCliError('idempotency_source_invalid', 'issuance requires 1-8 current source artifacts', 4);
  }
  if (typeof createDispatcher !== 'function' || typeof requestTransport !== 'function') {
    throw new UwcCliError('idempotency_source_invalid', 'source acquisition transport is unavailable', 4);
  }
  const verified = [];
  for (const [index, item] of sourceArtifacts.entries()) {
    let source;
    try {
      source = new URL(item?.sourceUrl);
    } catch {
      throw new UwcCliError('idempotency_source_invalid', `source ${index + 1} URL is invalid`, 4);
    }
    const numericLoopback = source.protocol === 'http:'
      && (source.hostname === '127.0.0.1' || source.hostname === '[::1]');
    if (source.protocol !== 'https:' && !(numericLoopback && conformanceLoopbackEnabled())) {
      throw new UwcCliError('idempotency_source_transport_refused', 'publisher evidence requires HTTPS outside conformance loopback', 4);
    }
    let dispatcher;
    let primaryError = null;
    try {
      if (source.protocol === 'https:') {
        ({ dispatcher } = await createDispatcher(source, { connectTimeoutMs: 5_000 }));
      }
      const response = await requestTransport(source, {
        ...(dispatcher ? { dispatcher } : {}),
        method: 'GET',
        maxRedirections: 0,
        maxResponseSize: 2 * 1024 * 1024,
        headersTimeout: 5_000,
        bodyTimeout: 5_000,
        headers: {
          accept: 'application/json, text/plain, application/yaml, text/yaml, */*;q=0.1',
          'accept-encoding': 'identity',
          'user-agent': 'APC-Idempotency-Evidence/0.8',
        },
      });
      if (response.statusCode !== 200 || (response.statusCode >= 300 && response.statusCode < 400)) {
        try { response.body.destroy(); } catch {}
        throw new UwcCliError('idempotency_source_response_refused', `source ${index + 1} returned HTTP ${response.statusCode}`, 4);
      }
      const declaredLength = Number(response.headers['content-length']);
      if (Number.isFinite(declaredLength) && declaredLength > 2 * 1024 * 1024) {
        try { response.body.destroy(); } catch {}
        throw new UwcCliError('idempotency_source_too_large', `source ${index + 1} exceeds 2 MiB`, 4);
      }
      const chunks = [];
      let receivedBytes = 0;
      try {
        for await (const chunk of response.body) {
          const bytes = Buffer.from(chunk);
          receivedBytes += bytes.length;
          if (receivedBytes > 2 * 1024 * 1024) {
            try { response.body.destroy(); } catch {}
            throw new UwcCliError('idempotency_source_too_large', `source ${index + 1} exceeds 2 MiB`, 4);
          }
          chunks.push(bytes);
        }
      } catch (error) {
        if (error instanceof UwcCliError) throw error;
        if (error instanceof IdempotencyProofTrustError) {
          throw new UwcCliError(error.code, error.message, 8);
        }
        if (error.code === 'UND_ERR_RES_EXCEEDED') {
          throw new UwcCliError('idempotency_source_too_large', `source ${index + 1} exceeds 2 MiB`, 4);
        }
        throw new UwcCliError('idempotency_source_fetch_failed', `source ${index + 1} body acquisition failed: ${error.code ?? error.name}`, 4);
      }
      const bytes = Buffer.concat(chunks, receivedBytes);
      if (bytes.length === 0) {
        throw new UwcCliError('idempotency_source_too_large', `source ${index + 1} must be 1 byte to 2 MiB`, 4);
      }
      const actual = sha256(bytes);
      if (actual !== item.bodySha256) {
        throw new UwcCliError('idempotency_source_digest_mismatch', `source ${index + 1} no longer matches its asserted digest`, 4);
      }
      verified.push({ ...item, sourceUrl: source.href, bodySha256: actual, retrievedAtMs });
    } catch (error) {
      primaryError = error instanceof UwcCliError
        ? error
        : new UwcCliError(
          'idempotency_source_fetch_failed',
          `source ${index + 1} acquisition failed: ${error.code ?? error.name}`,
          4,
        );
      throw primaryError;
    } finally {
      try {
        await dispatcher?.close();
      } catch (error) {
        if (primaryError === null) {
          throw new UwcCliError(
            'idempotency_source_cleanup_failed',
            `source ${index + 1} dispatcher teardown failed: ${error.code ?? error.name}`,
            4,
          );
        }
      }
    }
  }
  return verified;
}

function parseFlags(argv, allowed, repeatable = new Set(), switchFlags = new Set(['--json'])) {
  const values = {};
  const switches = new Set();
  for (let index = 0; index < argv.length; index += 1) {
    const flag = argv[index];
    if (!allowed.has(flag)) throw new UwcCliError('usage_error', `unknown argument: ${flag}`, 2);
    if (switchFlags.has(flag)) {
      if (switches.has(flag)) throw new UwcCliError('usage_error', `duplicate argument: ${flag}`, 2);
      switches.add(flag);
      continue;
    }
    const value = argv[index + 1];
    if (!value || value.startsWith('--')) throw new UwcCliError('usage_error', `missing value for ${flag}`, 2);
    if (repeatable.has(flag)) {
      values[flag] ??= [];
      values[flag].push(value);
    } else {
      if (values[flag]) throw new UwcCliError('usage_error', `duplicate argument: ${flag}`, 2);
      values[flag] = value;
    }
    index += 1;
  }
  return { values, switches };
}

function parseTypedArguments(items = [], flag = '--set') {
  const result = {};
  for (const item of items) {
    const separator = item.indexOf('=');
    const name = separator > 0 ? item.slice(0, separator) : '';
    const value = separator > 0 ? item.slice(separator + 1) : '';
    if (!/^[A-Za-z_][A-Za-z0-9_.-]{0,63}$/u.test(name)) {
      throw new UwcCliError('usage_error', `${flag} requires name=value with a valid 1-64 character name`, 2);
    }
    if (Object.hasOwn(result, name)) throw new UwcCliError('usage_error', `duplicate typed argument: ${name}`, 2);
    if (Buffer.byteLength(value, 'utf8') > 4096) throw new UwcCliError('usage_error', `${flag} typed argument is too large: ${name}`, 2);
    Object.defineProperty(result, name, {
      value, enumerable: true, writable: true, configurable: true,
    });
  }
  return result;
}

function parseCommittedApplicationArguments(items = []) {
  const result = {};
  if (items.length > 64) throw new UwcCliError('usage_error', 'committed app accepts at most 64 named arguments', 2);
  for (const item of items) {
    const separator = item.indexOf('=');
    const name = separator > 0 ? item.slice(0, separator) : '';
    const value = separator > 0 ? item.slice(separator + 1) : '';
    if (!browserKernelDiscoveryParameterName(name) || Object.hasOwn(result, name)
      || Buffer.byteLength(value) > 4096) {
      throw new UwcCliError('usage_error', 'committed app --set requires a unique discovered parameter name and bounded string value', 2);
    }
    Object.defineProperty(result, name, { value, enumerable: true, configurable: true, writable: true });
  }
  return result;
}

async function verifyFreeze(root, relative) {
  const freezePath = path.join(root, relative);
  const freeze = await readJson(freezePath);
  const checks = [];
  for (const [file, expected] of Object.entries(freeze.files ?? {})) {
    const absolute = path.resolve(root, file);
    let actual = null;
    try {
      actual = sha256(await readFile(absolute));
    } catch {}
    checks.push({ file, expected, actual, pass: actual === expected });
  }
  return {
    schema: freeze.schema ?? null,
    revision: freeze.revision ?? null,
    checks: checks.length,
    pass: checks.length > 0 && checks.every(check => check.pass),
    failures: checks.filter(check => !check.pass),
  };
}

export async function doctorReport() {
  const [
    ablationFreeze,
    implementationFreeze,
    semanticFreeze,
    provenanceFreeze,
    effectFreeze,
    ownedAuthFreeze,
    runtimeDemandFreeze,
    verifiedActionFreeze,
    coldActionFreeze,
    publicInteractionFreeze,
    publicProtocolFreeze,
    appCompilerFreeze,
    currentImplementationFreeze,
    graphActionFreeze,
    lifecycleFreeze,
    lifecycleActionFreeze,
    lifecycleParentFreeze,
    adapterCandidateFreeze,
    adapterReplayFreeze,
    adapterMinimizationFreeze,
    adapterFalsificationFreeze,
    adapterCurrentEvidenceFreeze,
    adapterLiveShadowFreeze,
    adapterLifecycleShadowFreeze,
    adapterIndependentTrialFreeze,
    adapterPromotionFreeze,
    authenticatedAdapterValidationFreeze,
    authenticatedAdapterAdmissionFreeze,
    authenticatedAdapterExecutionFreeze,
    coldProviderCompilerFreeze,
    warmPlanningFreeze,
    angularQueryClientFreeze,
    closedClientFlowResult,
    independentEvidenceResult,
    devExecutionResult,
    idempotencyResult,
    idempotencyCertifierResult,
    authenticatedFaultResult,
    operationGraphResult,
    graphActionResult,
    lifecycleResult,
    lifecycleActionResult,
    lifecycleParentResult,
    adapterCandidateResult,
    adapterReplayResult,
    adapterMinimizationResult,
    adapterFalsificationResult,
    adapterCurrentEvidenceResult,
    adapterLiveShadowResult,
    adapterLifecycleShadowResult,
    adapterIndependentTrialResult,
    adapterPromotionResult,
    authenticatedAdapterValidationResult,
    authenticatedAdapterAdmissionResult,
    authenticatedAdapterExecutionResult,
    coldProviderInventoryResult,
    coldLifecyclePlanResult,
    declaredLifecycleRuntimeResult,
    providerPreflightResult,
    providerFirstEffectResult,
    providerCleanupResult,
    declaredAdapterByproductResult,
    declaredAdapterReplayResult,
    serverIdentityCorrelationResult,
    correlationAdapterFalsificationResult,
    declaredCorrelationCurrentEvidenceResult,
    declaredCorrelationLiveShadowResult,
    mixedSettlementLifecycleShadowResult,
    declaredIndependentTrialResult,
    declaredCartesianPromotionResult,
    declaredAuthenticatedContinuationResult,
    declaredCapabilityAdmissionResult,
    declaredFirstEffectExecutionResult,
    declaredLifecycleContinuationResult,
    realProviderRequalificationResult,
    applicationActionLiveShadowResult,
    applicationActionIndependentTrialResult,
    applicationActionCartesianPromotionResult,
    applicationActionAuthenticatedContinuationResult,
    applicationActionProviderRequalificationResult,
    applicationActionOneShotExecutionResult,
    applicationActionInstalledBrokerCliResult,
    applicationActionReconciliationFamilyGateResult,
    applicationActionRealOriginF1Result,
    applicationActionServerIdentityInstalledResult,
    applicationActionSecurityMaterialEpochResult,
    applicationActionColdMfaSecurityResult,
    responseDerivedAuthContinuationResult,
    metadataFactorContinuationResult,
    responseDescribedReturnFormResult,
    helperReturnedFormContinuationResult,
    sameOriginReturnReconciliationResult,
    warmPlanningResult,
    warmPlanningVerification,
    angularDiRealSiteResult,
    angularQueryRealSiteResult,
    transitiveWarmEquivalenceResult,
    singleSnapshotReconciliationResult,
    proofCausalArtifactFactsResult,
    proofCausalClientFlowResult,
    deterministicAcquisitionResult,
    selectiveClientFlowResult,
    positiveClientFlowResult,
    tacticQueryProductsResult,
    angularTacticQueryProductsResult,
    angularCandidateFrontierResult,
    angularCandidateResolutionResult,
    angularDownstreamCompositionResult,
    snapshotAnalysisArenaResult,
    clientFlowProducerProfileResult,
    semanticMerkleClassificationResult,
    proofReachedCandidateSeedResult,
    clientFlowAdapterForgeResult,
    clientFlowEvidenceBridgeResult,
    clientFlowSpineEntryResult,
    clientFlowLifecycleSpineCompatibilityResult,
    federatedArtifactClosureResult,
    publisherSdkLifecycleResult,
    protocolLifecycleSourceBridgeResult,
    publisherProtocolDialectResult,
    publisherSemanticAbsenceLifecycleResult,
    contractEvidencePrecedenceResult,
    authenticatedDeploymentWitnessResult,
    authenticatedDeploymentLifecycleBridgeResult,
    authenticatedLifecycleSpineAdmissionResult,
    authenticatedRequestValueFlowResult,
    brokerAccountEquivalenceResult,
    applicationSecuritySplitMaterializationResult,
    applicationAmbientCookieLineageResult,
    applicationAmbientCookieDispatchResult,
    applicationInstalledAmbientCookieDispatchResult,
    applicationDurablePhaseSecurityResult,
    authenticatedSourceSandwichResult,
    authenticatedSourceSecurityClosureResult,
    authenticatedFreshCaptureResult,
    brokerLifecycleValueFlowResult,
    authenticatedApplicationFamilyQualificationResult,
    firstFamilyLifecycleAdmissionResult,
    authenticatedLifecycleReadSecurityResult,
    sourceDerivedLifecycleMotifResult,
    metamorphicBaselineObservationResult,
    sourceDerivedLifecycleLoweringResult,
    installedBrokerLifecycleGrammarResult,
    metamorphicReadbackContractRecoveryResult,
    argumentParametricTopologyReuseResult,
    scoreboard,
    audit,
    semanticResult,
    provenanceResult,
    effectResult,
    urlCompileResult,
    ownedAuthResult,
    runtimeDemandResult,
    verifiedActionResult,
    coldActionResult,
    publicInteractionResult,
    publicProtocolResult,
    appCompilerResult,
    components,
  ] = await Promise.all([
    verifyFreeze(experimentRoot, path.join('posthoc', 'ablation-freeze.json')),
    verifyFreeze(experimentRoot, path.join('posthoc', 'implementation-freeze.json')),
    verifyFreeze(semanticExperimentRoot, 'freeze.json'),
    verifyFreeze(provenanceExperimentRoot, 'freeze.json'),
    verifyFreeze(effectExperimentRoot, 'freeze.json'),
    verifyFreeze(projectRoot, path.join('research', 'evidence', 'r10-uwc-owned-auth-freeze.json')),
    verifyFreeze(projectRoot, path.join('research', 'evidence', 'r11-runtime-demand-freeze.json')),
    verifyFreeze(projectRoot, path.join('research', 'evidence', 'r14-verified-action-freeze.json')),
    verifyFreeze(projectRoot, path.join('research', 'evidence', 'r15-cold-action-implementation-freeze.json')),
    verifyFreeze(projectRoot, path.join('research', 'evidence', 'r16-real-public-interaction-freeze.json')),
    verifyFreeze(projectRoot, path.join('research', 'evidence', 'r17-shipped-javascript-protocol-freeze.json')),
    verifyFreeze(projectRoot, path.join('research', 'evidence', 'r18-public-app-compiler-freeze.json')),
    verifyFreeze(projectRoot, path.join('research', 'evidence', 'apc-current-freeze.json')),
    verifyFreeze(projectRoot, path.join('research', 'evidence', 'r28-graph-settlement-action-freeze.json')),
    verifyFreeze(projectRoot, path.join('research', 'evidence', 'r29-generation-guarded-lifecycle-freeze.json')),
    verifyFreeze(projectRoot, path.join('research', 'evidence', 'r29b-generation-guarded-mutation-freeze.json')),
    verifyFreeze(projectRoot, path.join('research', 'evidence', 'r30-durable-lifecycle-parent-freeze.json')),
    verifyFreeze(projectRoot, path.join('research', 'evidence', 'r31-adapter-candidate-forge-freeze.json')),
    verifyFreeze(projectRoot, path.join('research', 'evidence', 'r32-projection-replay-freeze.json')),
    verifyFreeze(projectRoot, path.join('research', 'evidence', 'r33-replay-backed-minimization-freeze.json')),
    verifyFreeze(projectRoot, path.join('research', 'evidence', 'r34-targeted-adapter-falsification-freeze.json')),
    verifyFreeze(projectRoot, path.join('research', 'evidence', 'r35-current-evidence-compatibility-freeze.json')),
    verifyFreeze(projectRoot, path.join('research', 'evidence', 'r36-signed-live-shadow-edge-freeze.json')),
    verifyFreeze(projectRoot, path.join('research', 'evidence', 'r37-durable-lifecycle-shadow-freeze.json')),
    verifyFreeze(projectRoot, path.join('research', 'evidence', 'r38-independent-session-deployment-trial-freeze.json')),
    verifyFreeze(projectRoot, path.join('research', 'evidence', 'r39-cartesian-adapter-promotion-freeze.json')),
    verifyFreeze(projectRoot, path.join('research', 'evidence', 'r40-authenticated-adapter-continuation-freeze.json')),
    verifyFreeze(projectRoot, path.join('research', 'evidence', 'r41-authenticated-first-edge-capability-admission-freeze.json')),
    verifyFreeze(projectRoot, path.join('research', 'evidence', 'r42-authenticated-first-edge-execution-freeze.json')),
    verifyFreeze(projectRoot, path.join('research', 'evidence', 'r43-cold-provider-compiler-freeze.json')),
    verifyFreeze(projectRoot, path.join('research', 'evidence', 'r44-warm-planning-freeze.json')),
    verifyFreeze(projectRoot, path.join('research', 'evidence', 'r44d-angular-query-optional-auth-freeze.json')),
    readJson(path.join(projectRoot, 'research', 'experiments', 'exp42-closed-client-flow', 'result.json')),
    readJson(path.join(projectRoot, 'research', 'experiments', 'exp43-independent-evidence-reconciliation', 'result.json')),
    readJson(path.join(projectRoot, 'research', 'experiments', 'exp44-dev-execution-lane', 'result.json')),
    readJson(path.join(projectRoot, 'research', 'experiments', 'exp45-proof-gated-idempotency', 'result.json')),
    readJson(path.join(projectRoot, 'research', 'experiments', 'exp46-raw-idempotency-certifier', 'result.json')),
    readJson(path.join(projectRoot, 'research', 'experiments', 'exp47-authenticated-destination-fault-seam', 'result.json')),
    readJson(path.join(projectRoot, 'research', 'experiments', 'exp48-operation-graph', 'result.json')),
    readJson(path.join(projectRoot, 'research', 'experiments', 'exp49-graph-settlement-action', 'result.json')),
    readJson(path.join(projectRoot, 'research', 'experiments', 'exp50-generation-guarded-lifecycle', 'result.json')),
    readJson(path.join(projectRoot, 'research', 'experiments', 'exp51-generation-guarded-mutation', 'result.json')),
    readJson(path.join(projectRoot, 'research', 'experiments', 'exp52-durable-lifecycle-parent', 'result.json')),
    readJson(path.join(projectRoot, 'research', 'experiments', 'exp53-evidence-backed-adapter-forge', 'result.json')),
    readJson(path.join(projectRoot, 'research', 'experiments', 'exp54-projection-replay-reconciliation', 'result.json')),
    readJson(path.join(projectRoot, 'research', 'experiments', 'exp55-replay-backed-adapter-minimization', 'result.json')),
    readJson(path.join(projectRoot, 'research', 'experiments', 'exp56-targeted-adapter-falsification', 'result.json')),
    readJson(path.join(projectRoot, 'research', 'experiments', 'exp57-current-evidence-compatibility', 'result.json')),
    readJson(path.join(projectRoot, 'research', 'experiments', 'exp58-signed-live-shadow-edge', 'result.json')),
    readJson(path.join(projectRoot, 'research', 'experiments', 'exp59-durable-lifecycle-shadow-accumulator', 'result.json')),
    readJson(path.join(projectRoot, 'research', 'experiments', 'exp60-independent-session-deployment-trial', 'result.json')),
    readJson(path.join(projectRoot, 'research', 'experiments', 'exp61-cartesian-adapter-promotion', 'result.json')),
    readJson(path.join(projectRoot, 'research', 'experiments', 'exp62-authenticated-adapter-continuation', 'result.json')),
    readJson(path.join(projectRoot, 'research', 'experiments', 'exp63-authenticated-first-edge-capability-admission', 'result.json')),
    readJson(path.join(projectRoot, 'research', 'experiments', 'exp64-authenticated-first-edge-execution', 'result.json')),
    readJson(path.join(projectRoot, 'research', 'experiments', 'exp65-pinned-api-description', 'results', 'digitalocean-tag-inventory.json')),
    readJson(path.join(projectRoot, 'research', 'experiments', 'exp66-cold-lifecycle-plan', 'result.json')),
    readJson(path.join(projectRoot, 'research', 'experiments', 'exp67-declared-lifecycle-runtime', 'result.json')),
    readJson(path.join(projectRoot, 'research', 'experiments', 'exp68-provider-preflight', 'result.json')),
    readJson(path.join(projectRoot, 'research', 'experiments', 'exp69-provider-first-effect', 'result.json')),
    readJson(path.join(projectRoot, 'research', 'experiments', 'exp70-provider-cleanup', 'result.json')),
    readJson(path.join(projectRoot, 'research', 'experiments', 'exp71-declared-lifecycle-adapter-byproduct', 'result.json')),
    readJson(path.join(projectRoot, 'research', 'experiments', 'exp72-declared-projection-replay', 'result.json')),
    readJson(path.join(projectRoot, 'research', 'experiments', 'exp73-server-identity-correlation', 'result.json')),
    readJson(path.join(
      projectRoot,
      'research',
      'experiments',
      'exp74-correlation-aware-adapter-falsification',
      'result.json',
    )),
    readJson(path.join(
      projectRoot,
      'research',
      'experiments',
      'exp75-declared-correlation-current-evidence',
      'result.json',
    )),
    readJson(path.join(
      projectRoot,
      'research',
      'experiments',
      'exp76-declared-correlation-live-shadow',
      'result.json',
    )),
    readJson(path.join(
      projectRoot,
      'research',
      'experiments',
      'exp77-mixed-settlement-lifecycle-shadow',
      'result.json',
    )),
    readJson(path.join(
      projectRoot,
      'research',
      'experiments',
      'exp78-declared-independent-trial',
      'result.json',
    )),
    readJson(path.join(
      projectRoot,
      'research',
      'experiments',
      'exp79-declared-cartesian-promotion',
      'result.json',
    )),
    readJson(path.join(
      projectRoot,
      'research',
      'experiments',
      'exp80-declared-authenticated-continuation',
      'result.json',
    )),
    readJson(path.join(
      projectRoot,
      'research',
      'experiments',
      'exp81-declared-capability-admission',
      'result.json',
    )),
    readJson(path.join(
      projectRoot,
      'research',
      'experiments',
      'exp82-declared-first-effect-execution',
      'result.json',
    )),
    readJson(path.join(
      projectRoot,
      'research',
      'experiments',
      'exp83-declared-lifecycle-continuation',
      'result.json',
    )),
    readJson(path.join(
      projectRoot,
      'research',
      'experiments',
      'exp84-real-provider-requalification',
      'result.json',
    )),
    readJson(path.join(
      projectRoot,
      'research',
      'experiments',
      'exp101-application-action-live-shadow',
      'result.json',
    )),
    readJson(path.join(
      projectRoot,
      'research',
      'experiments',
      'exp102-application-action-independent-trial',
      'result.json',
    )),
    readJson(path.join(
      projectRoot,
      'research',
      'experiments',
      'exp103-application-action-cartesian-promotion',
      'result.json',
    )),
    readJson(path.join(
      projectRoot,
      'research',
      'experiments',
      'exp104-application-action-authenticated-continuation',
      'result.json',
    )),
    readJson(path.join(
      projectRoot,
      'research',
      'experiments',
      'exp105-application-action-provider-requalification',
      'result.json',
    )),
    readJson(path.join(
      projectRoot,
      'research',
      'experiments',
      'exp106-application-action-one-shot-execution',
      'result.json',
    )),
    readJson(path.join(
      projectRoot,
      'research',
      'experiments',
      'exp107-installed-action-broker-cli',
      'result.json',
    )),
    readJson(path.join(
      projectRoot,
      'research',
      'experiments',
      'exp108-action-reconciliation-family-gate',
      'result.json',
    )),
    readJson(path.join(
      projectRoot,
      'research',
      'experiments',
      'exp109-digitalocean-f1-real-origin',
      'result.json',
    )),
    readJson(path.join(
      projectRoot,
      'research',
      'experiments',
      'exp110-installed-server-identity-correlation',
      'result.json',
    )),
    readJson(path.join(
      projectRoot,
      'research',
      'experiments',
      'exp111-broker-session-material-epoch',
      'result.json',
    )),
    readJson(path.join(
      projectRoot,
      'research',
      'experiments',
      'exp112-cold-mfa-application-security',
      'result.json',
    )),
    readJson(path.join(
      projectRoot,
      'research',
      'experiments',
      'exp113-evidence-backed-json-auth-continuation',
      'result.json',
    )),
    readJson(path.join(
      projectRoot,
      'research',
      'experiments',
      'exp114-metadata-factor-continuation',
      'result.json',
    )),
    readJson(path.join(
      projectRoot,
      'research',
      'experiments',
      'exp115-response-described-return-form',
      'result.json',
    )),
    readJson(path.join(
      projectRoot,
      'research',
      'experiments',
      'exp116-helper-returned-auth-form',
      'result.json',
    )),
    readJson(path.join(
      projectRoot,
      'research',
      'experiments',
      'exp116b-same-origin-return-reconciliation',
      'result.json',
    )),
    readJson(path.join(
      projectRoot,
      'research',
      'experiments',
      'exp118-signed-warm-planning-settled-read',
      'result.json',
    )),
    readJson(path.join(
      projectRoot,
      'research',
      'experiments',
      'exp118-signed-warm-planning-settled-read',
      'raw-results',
      '2026-08-07T23-55-49Z',
      'verification.json',
    )),
    readJson(path.join(
      projectRoot,
      'research',
      'experiments',
      'exp119-angular-di-real-site-read',
      'result.json',
    )),
    readJson(path.join(
      projectRoot,
      'research',
      'experiments',
      'exp120-angular-query-optional-auth',
      'result.json',
    )),
    readJson(path.join(
      projectRoot,
      'research',
      'experiments',
      'exp121-transitive-warm-equivalence',
      'result.json',
    )),
    readJson(path.join(
      projectRoot,
      'research',
      'experiments',
      'exp122-single-snapshot-reconciliation',
      'result.json',
    )),
    readJson(path.join(
      projectRoot,
      'research',
      'experiments',
      'exp123-proof-causal-artifact-facts',
      'result.json',
    )),
    readJson(path.join(
      projectRoot,
      'research',
      'experiments',
      'exp124-real-compiler-stage-attribution',
      'result.json',
    )),
    readJson(path.join(
      projectRoot,
      'research',
      'experiments',
      'exp125-deterministic-acquisition-session',
      'result.json',
    )),
    readJson(path.join(
      projectRoot,
      'research',
      'experiments',
      'exp126-selective-client-flow-modules',
      'result.json',
    )),
    readJson(path.join(
      projectRoot,
      'research',
      'experiments',
      'exp127-positive-client-flow-queries',
      'result.json',
    )),
    readJson(path.join(
      projectRoot,
      'research',
      'experiments',
      'exp128-tactic-query-products',
      'result.json',
    )),
    readJson(path.join(
      projectRoot,
      'research',
      'experiments',
      'exp129-angular-tactic-query-products',
      'result.json',
    )),
    readJson(path.join(
      projectRoot,
      'research',
      'experiments',
      'exp130-angular-candidate-frontier',
      'result.json',
    )),
    readJson(path.join(
      projectRoot,
      'research',
      'experiments',
      'exp131-angular-candidate-resolution',
      'result.json',
    )),
    readJson(path.join(
      projectRoot,
      'research',
      'experiments',
      'exp132-angular-downstream-composition',
      'result.json',
    )),
    readJson(path.join(
      projectRoot,
      'research',
      'experiments',
      'exp134-snapshot-analysis-arena',
      'result.json',
    )),
    readJson(path.join(
      projectRoot,
      'research',
      'experiments',
      'exp135-client-flow-producer-profile',
      'result.json',
    )),
    readJson(path.join(
      projectRoot,
      'research',
      'experiments',
      'exp136-babel-ast-semantic-merkle',
      'result.json',
    )),
    readJson(path.join(
      projectRoot,
      'research',
      'experiments',
      'exp137-proof-reached-candidate-seed',
      'result.json',
    )),
    readJson(path.join(
      projectRoot,
      'research',
      'experiments',
      'exp138-client-flow-adapter-forge',
      'result.json',
    )),
    readJson(path.join(
      projectRoot,
      'research',
      'experiments',
      'exp139-client-flow-evidence-bridge',
      'result.json',
    )),
    readJson(path.join(
      projectRoot,
      'research',
      'experiments',
      'exp140-client-flow-spine-entry',
      'result.json',
    )),
    readJson(path.join(
      projectRoot,
      'research',
      'experiments',
      'exp141-client-flow-lifecycle-spine-compatibility',
      'result.json',
    )),
    readJson(path.join(
      projectRoot,
      'research',
      'experiments',
      'exp142-federated-artifact-closure',
      'raw-results',
      '2026-08-08T15-01-39Z.json',
    )),
    readJson(path.join(
      projectRoot,
      'research',
      'experiments',
      'exp143-publisher-sdk-lifecycle',
      'result.json',
    )),
    readJson(path.join(
      projectRoot,
      'research',
      'experiments',
      'exp144-protocol-lifecycle-source-bridge',
      'result.json',
    )),
    readJson(path.join(
      projectRoot,
      'research',
      'experiments',
      'exp145-publisher-protocol-dialect',
      'result.json',
    )),
    readJson(path.join(
      projectRoot,
      'research',
      'experiments',
      'exp146-publisher-semantic-absence-lifecycle',
      'result.json',
    )),
    readJson(path.join(
      projectRoot,
      'research',
      'experiments',
      'exp147-contract-evidence-precedence',
      'result.json',
    )),
    readJson(path.join(
      projectRoot,
      'research',
      'experiments',
      'exp148-authenticated-deployment-witness',
      'result.json',
    )),
    readJson(path.join(
      projectRoot,
      'research',
      'experiments',
      'exp149-authenticated-deployment-lifecycle-bridge',
      'result.json',
    )),
    readJson(path.join(
      projectRoot,
      'research',
      'experiments',
      'exp150-authenticated-lifecycle-spine-admission',
      'result.json',
    )),
    readJson(path.join(
      projectRoot,
      'research',
      'experiments',
      'exp151-authenticated-request-value-flow',
      'result.json',
    )),
    readJson(path.join(
      projectRoot,
      'research',
      'experiments',
      'exp152-broker-account-equivalence',
      'result.json',
    )),
    readJson(path.join(
      projectRoot,
      'research',
      'experiments',
      'exp153-application-security-split-materialization',
      'result.json',
    )),
    readJson(path.join(
      projectRoot,
      'research',
      'experiments',
      'exp154-ambient-cookie-lineage',
      'result.json',
    )),
    readJson(path.join(
      projectRoot,
      'research',
      'experiments',
      'exp155-ambient-cookie-dispatch',
      'result.json',
    )),
    readJson(path.join(
      projectRoot,
      'research',
      'experiments',
      'exp156-installed-ambient-cookie-dispatch',
      'result.json',
    )),
    readJson(path.join(
      projectRoot,
      'research',
      'experiments',
      'exp157-durable-phase-security-evidence',
      'result.json',
    )),
    readJson(path.join(
      projectRoot,
      'research',
      'experiments',
      'exp158-authenticated-source-sandwich',
      'result.json',
    )),
    readJson(path.join(
      projectRoot,
      'research',
      'experiments',
      'exp159-authenticated-source-security-closure',
      'result.json',
    )),
    readJson(path.join(
      projectRoot,
      'research',
      'experiments',
      'exp160-installed-authenticated-fresh-capture',
      'result.json',
    )),
    readJson(path.join(
      projectRoot,
      'research',
      'experiments',
      'exp162-broker-lifecycle-value-flow',
      'result.json',
    )),
    readJson(path.join(
      projectRoot,
      'research',
      'experiments',
      'exp163-authenticated-application-family-qualification',
      'result.json',
    )),
    readJson(path.join(
      projectRoot,
      'research',
      'experiments',
      'exp164-first-family-lifecycle-admission',
      'result.json',
    )),
    readJson(path.join(
      projectRoot,
      'research',
      'experiments',
      'exp165-authenticated-lifecycle-read-security',
      'result.json',
    )),
    readJson(path.join(
      projectRoot,
      'research',
      'experiments',
      'exp166-source-derived-lifecycle-motif',
      'result.json',
    )),
    readJson(path.join(
      projectRoot,
      'research',
      'experiments',
      'exp167-metamorphic-baseline-observation',
      'result.json',
    )),
    readJson(path.join(
      projectRoot,
      'research',
      'experiments',
      'exp168-source-derived-lifecycle-lowering',
      'result.json',
    )),
    readJson(path.join(
      projectRoot,
      'research',
      'experiments',
      'exp169-installed-broker-lifecycle-grammar',
      'result.json',
    )),
    readJson(path.join(
      projectRoot,
      'research',
      'experiments',
      'exp170-metamorphic-readback-contract-recovery',
      'result.json',
    )),
    readJson(path.join(
      projectRoot,
      'research',
      'experiments',
      'exp171-argument-parametric-topology-reuse',
      'result.json',
    )),
    readJson(path.join(experimentRoot, 'raw-results', 'posthoc-equivalence-v1', 'evaluation', 'scoreboard.json')),
    readJson(path.join(experimentRoot, 'raw-results', 'posthoc-equivalence-v1', 'evaluation', 'posthoc-independent-audit.json')),
    readJson(path.join(semanticExperimentRoot, 'results.json')),
    readJson(path.join(provenanceExperimentRoot, 'results.json')),
    readJson(path.join(effectExperimentRoot, 'results.json')),
    readJson(path.join(urlCompileExperimentRoot, 'raw-results', 'first-pass-2026-08-04.json')),
    readJson(path.join(ownedAuthExperimentRoot, 'raw-results', 'r17-final-javascript-protocol-regression-2026-08-05.json')),
    readJson(path.join(runtimeDemandExperimentRoot, 'raw-results', 'r17-final-javascript-protocol-regression-2026-08-05.json')),
    readJson(path.join(verifiedActionExperimentRoot, 'raw-results', 'r17-final-javascript-protocol-regression-2026-08-05.json')),
    readJson(path.join(coldActionExperimentRoot, 'raw-results', 'r17-final-javascript-protocol-regression-2026-08-05.json')),
    readJson(path.join(publicInteractionExperimentRoot, 'raw-results', 'live-2026-08-05T18-27-37-697Z.json')),
    readJson(path.join(publicProtocolExperimentRoot, 'raw-results', 'live-2026-08-05T18-27-36-640Z.json')),
    readJson(path.join(projectRoot, 'research', 'experiments', 'exp36-public-app-cli', 'raw-results', '2026-08-06T00-40-01Z', 'evaluation.json')),
    componentInventory(),
  ]);
  const architecture = scoreboard.architectures?.['proof-voi-equivalence'];
  const nodeMajor = Number(process.versions.node.split('.')[0]);
  const checks = {
    node_runtime_supported: Number.isInteger(nodeMajor) && nodeMajor >= 20,
    ablation_freeze_exact: ablationFreeze.pass,
    implementation_freeze_exact: implementationFreeze.pass,
    exploratory_score_exact: architecture?.totalScore === 100,
    independent_audit_passed: audit.status === 'pass' && audit.checks?.length === 37 && audit.failures?.length === 0,
    claim_boundary_preserved: architecture?.counterfactualGatePass === true && architecture?.selectable === false
      && audit.confirmatory === false && audit.recomputed?.selectable === false,
    wakaru_exact_component_available: components.wakaru.available && components.wakaru.version === '1.8.0',
    jelly_exact_component_available: components.jelly.available && components.jelly.version === '0.13.0',
    semantic_delta_freeze_exact: semanticFreeze.pass,
    semantic_delta_developmental_passed: semanticResult.status === 'pass' && semanticResult.cases?.length === 5
      && semanticResult.cases.filter(item => item.status === 'selected').length === 4
      && semanticResult.cases.filter(item => item.status === 'ambiguous').length === 1,
    byte_provenance_freeze_exact: provenanceFreeze.pass,
    byte_provenance_torture_passed: provenanceResult.status === 'pass' && provenanceResult.exactAnchors === 14
      && provenanceResult.multibyteAnchors >= 2 && provenanceResult.escapedAnchors >= 1,
    effect_verifier_freeze_exact: effectFreeze.pass,
    disposable_effect_verifier_passed: effectResult.status === 'pass'
      && effectResult.target?.stateChanged === true && effectResult.target?.verifierResult === true
      && effectResult.noOpControl?.selfAttestation === true && effectResult.noOpControl?.stateChanged === false
      && effectResult.noOpControl?.independentVerifier === false
      && effectResult.deceptiveGetControl?.method === 'GET' && effectResult.deceptiveGetControl?.stateChanged === true
      && effectResult.productionAuthority === false && effectResult.targetCodeExecuted === false,
    r9_url_compile_smoke_passed: urlCompileResult.status === 'pass'
      && urlCompileResult.runs?.length === 2
      && urlCompileResult.runs[0]?.compilationSha256 === urlCompileResult.runs[1]?.compilationSha256
      && urlCompileResult.runs.every(run => run.status === 'partial'
        && run.dispatched === false && run.targetCodeExecuted === false
        && run.credentialAccess === false && run.executableCapability === false)
      && urlCompileResult.serverObservations?.credentialHeaders === 0,
    r10_uwc_owned_auth_conformance_passed: ownedAuthResult.status === 'pass'
      && ownedAuthResult.exitCode === 0
      && ownedAuthResult.report?.status === 'partial'
      && ownedAuthResult.report?.authenticationStatus === 'authenticated_unverified_principal'
      && ownedAuthResult.report?.credentialAccess === true
      && ownedAuthResult.report?.credentialReturned === false
      && ownedAuthResult.report?.sessionExported === false
      && ownedAuthResult.report?.dispatched === false
      && ownedAuthResult.report?.targetCodeExecuted === false
      && ownedAuthResult.report?.executableCapability === false
      && ownedAuthResult.secretIsolation?.privateDescriptorWiped === true
      && ownedAuthResult.secretIsolation?.noSecretOutput === true
      && ownedAuthResult.secretIsolation?.credentialsReachedTarget === false
      && ownedAuthResult.secretIsolation?.identityCookieReachedTarget === false
      && ownedAuthResult.secretIsolation?.applicationCookieReachedIdentity === false,
    r11_runtime_demand_developmental_passed: runtimeDemandResult.status === 'pass'
      && runtimeDemandResult.deterministic === true
      && runtimeDemandResult.shadowedLocalNamesExcluded === true
      && runtimeDemandResult.runtimeDemand?.source?.webref?.version === '3.82.1'
      && runtimeDemandResult.runtimeDemand?.summary?.web === 7
      && runtimeDemandResult.runtimeDemand?.summary?.host === 1
      && runtimeDemandResult.runtimeDemand?.summary?.forbiddenAmbient === 1
      && runtimeDemandResult.runtimeDemand?.summary?.unresolved === 1
      && runtimeDemandResult.runtimeDemand?.summary?.runtimeReady === false
      && runtimeDemandResult.ambientAuthorityGranted === false
      && runtimeDemandResult.targetCodeExecuted === false
      && runtimeDemandResult.dispatched === false,
    r14_verified_action_loopback_passed: verifiedActionResult.status === 'pass'
      && verifiedActionResult.summary?.passed === 8
      && verifiedActionResult.summary?.failed === 0
      && verifiedActionResult.cases?.find(item => item.id === 'cli_reconnect_verified')?.observations?.mutationCount === 1
      && verifiedActionResult.cases?.find(item => item.id === 'lost_mutation_response_after_commit')?.observations?.settlement === 'verified'
      && verifiedActionResult.cases?.find(item => item.id === 'honest_no_effect')?.observations?.settlement === 'verified_no_effect'
      && verifiedActionResult.cases?.find(item => item.id === 'wrong_identity')?.observations?.settlement === 'unknown_outcome'
      && verifiedActionResult.boundaries?.loopbackOnly === true
      && verifiedActionResult.boundaries?.credentialsUsed === false
      && verifiedActionResult.boundaries?.browserUsed === false
      && verifiedActionResult.boundaries?.productionAuthority === false,
    r15_cold_action_loopback_passed: coldActionResult.status === 'pass'
      && coldActionResult.summary?.passed === 8
      && coldActionResult.summary?.failed === 0
      && coldActionResult.cases?.find(item => item.id === 'fd_detach_mfa_reconnect_verified')?.observations?.mutationCount === 1
      && coldActionResult.cases?.find(item => item.id === 'mfa_challenge_wrong_expired_reused')?.observations?.expired?.mutationCount === 0
      && coldActionResult.cases?.find(item => item.id === 'owner_loss_before_continuation')?.observations?.status === 'reauth_required'
      && coldActionResult.cases?.find(item => item.id === 'authenticated_ambiguous_commit_readback')?.observations?.mutationTransport === 'ambiguous_error'
      && coldActionResult.cases?.find(item => item.id === 'authenticated_ambiguous_commit_readback')?.observations?.mutationCount === 1
      && coldActionResult.cases?.find(item => item.id === 'factor_screen_typed_pause_no_guess')?.observations?.factorGuessRequests === 0
      && coldActionResult.boundaries?.numericLoopbackOnly === true
      && coldActionResult.boundaries?.brokerProductionGrammarChanged === false
      && coldActionResult.boundaries?.cookieCheckpointed === false
      && coldActionResult.boundaries?.productionAuthority === false,
    r16_real_public_interaction_passed: publicInteractionResult.status === 'pass'
      && publicInteractionResult.summary?.total === 3
      && publicInteractionResult.summary?.passed === 3
      && publicInteractionResult.summary?.verifiedResponses === 2
      && publicInteractionResult.summary?.honestUnsupported === 1
      && publicInteractionResult.boundaries?.independentlyOperatedHttps === true
      && publicInteractionResult.boundaries?.credentialsProvided === false
      && publicInteractionResult.boundaries?.credentialVariablesInherited === false
      && publicInteractionResult.boundaries?.browserUsed === false
      && publicInteractionResult.boundaries?.domUsed === false
      && publicInteractionResult.boundaries?.targetCodeExecuted === false
      && publicInteractionResult.boundaries?.postDispatched === false
      && publicInteractionResult.boundaries?.mutationAuthority === false
      && publicInteractionResult.boundaries?.targetSpecificAdapter === false
      && publicInteractionResult.cases?.find(item => item.id === 'wikipedia_native_search')?.observedClass === 'verified_response'
      && publicInteractionResult.cases?.find(item => item.id === 'weather_native_forecast')?.observedClass === 'verified_response'
      && publicInteractionResult.cases?.find(item => item.id === 'shipstation_javascript_quote')?.report?.reasonCode === 'public_response_not_input_dependent',
    r17_shipped_javascript_protocol_passed: publicProtocolResult.status === 'pass'
      && publicProtocolResult.summary?.checks === 28
      && publicProtocolResult.summary?.passed === 28
      && publicProtocolResult.summary?.failed === 0
      && publicProtocolResult.compilerExitCode === 0
      && publicProtocolResult.report?.status === 'derived'
      && publicProtocolResult.report?.capability?.operation?.method === 'POST'
      && publicProtocolResult.report?.capability?.operation?.bodyEncoding === 'json'
      && publicProtocolResult.report?.capability?.operation?.boundArguments?.length === 3
      && publicProtocolResult.report?.capability?.operation?.bodyTemplate?.conditionalAssignments
        ?.some(item => item.path === 'dimensions' && item.guardStatus === 'not_taken')
      && publicProtocolResult.report?.capability?.response?.decoder === 'json'
      && publicProtocolResult.report?.derivation?.completeCandidates === 1
      && publicProtocolResult.report?.derivation?.equivalentArtifactDerivations?.length === 2
      && publicProtocolResult.report?.derivation?.evidence?.length > 0
      && publicProtocolResult.boundaries?.realPublicHttps === true
      && publicProtocolResult.boundaries?.hiddenOraclePassedToCompiler === false
      && publicProtocolResult.boundaries?.thirdPartySourceBodiesRetained === false
      && publicProtocolResult.boundaries?.targetSpecificAdapter === false
      && publicProtocolResult.boundaries?.credentialsUsed === false
      && publicProtocolResult.boundaries?.browserUsed === false
      && publicProtocolResult.boundaries?.domUsed === false
      && publicProtocolResult.boundaries?.targetCodeExecuted === false
      && publicProtocolResult.boundaries?.derivedPostDispatched === false
      && publicProtocolResult.boundaries?.productionEffectAuthority === false,
    r18_public_app_compiler_passed: appCompilerResult.status === 'pass'
      && appCompilerResult.summary?.sites === 3
      && appCompilerResult.summary?.executedReadSites === 1
      && appCompilerResult.summary?.honestUnsupportedSites === 2
      && appCompilerResult.summary?.executedGetSteps === 2
      && appCompilerResult.summary?.mappedOperationsAccepted === 4
      && appCompilerResult.summary?.falseCapabilityProposals === 0
      && appCompilerResult.checks?.length === 16
      && appCompilerResult.failures?.length === 0,
    current_implementation_freeze_exact: currentImplementationFreeze.pass,
    r36_adapter_live_shadow_freeze_recorded:
      adapterLiveShadowFreeze.schema === 'apc-r36-signed-live-shadow-edge-freeze.v1'
      && adapterLiveShadowFreeze.revision === 'R36'
      && adapterLiveShadowFreeze.checks === 21,
    r37_adapter_lifecycle_shadow_freeze_recorded:
      adapterLifecycleShadowFreeze.schema === 'apc-r37-durable-lifecycle-shadow-freeze.v1'
      && adapterLifecycleShadowFreeze.revision === 'R37'
      && adapterLifecycleShadowFreeze.checks === 16,
    r38_adapter_independent_trial_freeze_recorded:
      adapterIndependentTrialFreeze.schema
        === 'apc-r38-independent-session-deployment-trial-freeze.v1'
      && adapterIndependentTrialFreeze.revision === 'R38'
      && adapterIndependentTrialFreeze.checks === 15,
    r39_adapter_promotion_freeze_recorded:
      adapterPromotionFreeze.schema === 'apc-r39-cartesian-adapter-promotion-freeze.v1'
      && adapterPromotionFreeze.revision === 'R39'
      && adapterPromotionFreeze.checks === 16,
    r40_authenticated_adapter_validation_freeze_recorded:
      authenticatedAdapterValidationFreeze.schema
        === 'apc-r40-authenticated-adapter-continuation-freeze.v1'
      && authenticatedAdapterValidationFreeze.revision === 'R40',
    r41_authenticated_adapter_admission_freeze_recorded:
      authenticatedAdapterAdmissionFreeze.schema
        === 'apc-r41-authenticated-first-edge-capability-admission-freeze.v1'
      && authenticatedAdapterAdmissionFreeze.revision === 'R41'
      && authenticatedAdapterAdmissionFreeze.checks === 21,
    r42_authenticated_adapter_execution_freeze_recorded:
      authenticatedAdapterExecutionFreeze.schema
        === 'apc-r42-authenticated-first-edge-execution-freeze.v1'
      && authenticatedAdapterExecutionFreeze.revision === 'R42',
    r43_cold_provider_compiler_freeze_exact: coldProviderCompilerFreeze.pass,
    r44_warm_planning_freeze_exact: warmPlanningFreeze.pass,
    r44d_angular_query_optional_auth_freeze_exact: angularQueryClientFreeze.pass,
    r44_signed_warm_planning_settled_read_passed:
      warmPlanningResult.schema === 'apc-exp118-result.v1'
      && warmPlanningResult.revision === 'R44B'
      && warmPlanningResult.status === 'passed_signed_warm_planning_settled_read'
      && warmPlanningResult.target?.publicRealSite === true
      && warmPlanningResult.target?.authenticated === false
      && warmPlanningResult.cold?.status === 'verified_read'
      && warmPlanningResult.warm?.status === 'verified_read'
      && warmPlanningResult.warm?.planningStatus === 'warm_planning_reused'
      && warmPlanningResult.warm?.verifiedCasHits >= 1
      && warmPlanningResult.settlement?.sameResultDigest === true
      && warmPlanningResult.settlement?.sameDeterministicCapabilityId === true
      && warmPlanningResult.settlement?.distinctAttemptIds === 2
      && warmPlanningResult.settlement?.distinctPermitDigests === 2
      && warmPlanningResult.settlement?.distinctCapabilityIds === 1
      && warmPlanningResult.planningRecord?.signed === true
      && warmPlanningResult.planningRecord?.authority === false
      && warmPlanningResult.planningRecord?.dispatchAuthority === false
      && warmPlanningResult.planningRecord?.executionCapabilityIncluded === false
      && warmPlanningResult.planningRecord?.tamperedSignatureRefused === true
      && warmPlanningResult.planningRecord?.tamperExecutionCount === 0
      && warmPlanningResult.reuseAuthority?.planningAuthorityReused === false
      && warmPlanningResult.reuseAuthority?.executionCapabilityReused === false
      && warmPlanningResult.reuseAuthority?.executionPermitReused === false
      && warmPlanningResult.conformance?.authenticatedSessionVariantBindingPassed === true
      && warmPlanningResult.conformance?.crossAccountReuseRefused === true
      && warmPlanningResult.conformance?.expiredRecordRefused === true
      && warmPlanningResult.conformance?.signerRotationRefused === true
      && warmPlanningResult.conformance?.boundedRetentionPassed === true
      && warmPlanningResult.conformance?.fullTests === 398
      && warmPlanningResult.conformance?.fullPassed === 398
      && warmPlanningResult.boundaries?.browserUsed === false
      && warmPlanningResult.boundaries?.domUsed === false
      && warmPlanningResult.boundaries?.targetCodeExecuted === false
      && warmPlanningResult.boundaries?.credentialAccess === false
      && warmPlanningResult.boundaries?.mutationAuthority === false
      && warmPlanningResult.boundaries?.warmExecutionCapabilityReusePromoted === false
      && warmPlanningResult.boundaries?.warmAdapterReusePromoted === false
      && warmPlanningVerification.schema === 'apc-exp118-verification.v1'
      && warmPlanningVerification.status === 'passed'
      && warmPlanningVerification.checks === 46
      && warmPlanningVerification.passed === 46
      && warmPlanningVerification.failures?.length === 0,
    r44c_angular_di_real_site_read_passed:
      angularDiRealSiteResult.schema === 'apc-exp119-result.v1'
      && angularDiRealSiteResult.revision === 'R44C'
      && angularDiRealSiteResult.status === 'passed'
      && angularDiRealSiteResult.family === 'rolldown-esm-angular-di-http-client'
      && angularDiRealSiteResult.acquisition?.artifacts === 8
      && angularDiRealSiteResult.acquisition?.parseFailures === 0
      && angularDiRealSiteResult.compilation?.destinationProved === 48
      && angularDiRealSiteResult.compilation?.framework === 'angular-di-class-interceptors'
      && angularDiRealSiteResult.compilation?.headerFlowClosed === false
      && angularDiRealSiteResult.compilation?.headerBarrierCodes
        ?.includes('angular_interceptor_header_flow_unclosed')
      && angularDiRealSiteResult.compilation?.candidateBudget === 32
      && angularDiRealSiteResult.execution?.status === 'verified_read'
      && angularDiRealSiteResult.execution?.responseStatus === 200
      && angularDiRealSiteResult.execution?.dispatchCount === 1
      && angularDiRealSiteResult.execution?.replayCount === 0
      && angularDiRealSiteResult.execution?.credentialAccess === false
      && angularDiRealSiteResult.execution?.mutationAuthority === false
      && angularDiRealSiteResult.verification?.status === 'passed'
      && angularDiRealSiteResult.verification?.passed === 48
      && angularDiRealSiteResult.verification?.failed === 0
      && angularDiRealSiteResult.boundaries?.browserUsed === false
      && angularDiRealSiteResult.boundaries?.targetCodeExecuted === false,
    r44d_angular_query_optional_auth_read_passed:
      angularQueryRealSiteResult.schema === 'apc-exp120-result.v1'
      && angularQueryRealSiteResult.revision === 'R44D'
      && angularQueryRealSiteResult.status
        === 'passed_independent_angular_query_optional_auth_read'
      && angularQueryRealSiteResult.family
        === 'esbuild-angular-functional-interceptors-http-params'
      && angularQueryRealSiteResult.sourceIdentity?.framework
        === 'angular-functional-interceptors'
      && angularQueryRealSiteResult.sourceIdentity?.frameworkVersion === '21.2.12'
      && angularQueryRealSiteResult.acquisition?.artifacts === 22
      && angularQueryRealSiteResult.acquisition?.parseFailures === 0
      && angularQueryRealSiteResult.compilation?.operations === 18
      && angularQueryRealSiteResult.compilation?.destinationProved === 17
      && angularQueryRealSiteResult.compilation?.destinationUnproved === 1
      && angularQueryRealSiteResult.compilation?.closedReadRequests === 6
      && canonicalJson(angularQueryRealSiteResult.compilation?.urlBindingKinds)
        === canonicalJson([
          'strict-equality-choice',
          'angular-query-value',
          'angular-query-value',
        ])
      && angularQueryRealSiteResult.compilation?.optionalAnonymousAuthorization === true
      && angularQueryRealSiteResult.execution?.status === 'verified_read'
      && angularQueryRealSiteResult.execution?.requestUrl
        === 'https://api.realworld.show/api/articles?limit=20&offset=0'
      && angularQueryRealSiteResult.execution?.responseStatus === 200
      && angularQueryRealSiteResult.execution?.dispatchCount === 1
      && angularQueryRealSiteResult.execution?.replayCount === 0
      && angularQueryRealSiteResult.execution?.credentialAccess === false
      && angularQueryRealSiteResult.execution?.mutationAuthority === false
      && angularQueryRealSiteResult.verification?.status === 'passed'
      && angularQueryRealSiteResult.verification?.passed === 84
      && angularQueryRealSiteResult.verification?.failed === 0
      && angularQueryRealSiteResult.boundaries?.browserUsed === false
      && angularQueryRealSiteResult.boundaries?.domUsed === false
      && angularQueryRealSiteResult.boundaries?.targetCodeExecuted === false
      && angularQueryRealSiteResult.boundaries
        ?.authenticatedHeaderMaterializationPromoted === false,
    r44e_transitive_warm_equivalence_passed:
      transitiveWarmEquivalenceResult.schema === 'apc-exp121-result.v1'
      && transitiveWarmEquivalenceResult.revision === 'R44E'
      && transitiveWarmEquivalenceResult.status
        === 'passed_transitive_warm_equivalence_and_storage_boundary'
      && transitiveWarmEquivalenceResult.publicWarm?.coldStatus
        === 'cold_compiled_and_recorded'
      && transitiveWarmEquivalenceResult.publicWarm?.warmStatus
        === 'warm_planning_reused'
      && transitiveWarmEquivalenceResult.publicWarm?.casHits === 8
      && transitiveWarmEquivalenceResult.publicWarm?.distinctAttempts === 2
      && transitiveWarmEquivalenceResult.publicWarm?.distinctPermits === 2
      && transitiveWarmEquivalenceResult.angularColdOnly?.coldStatus
        === 'warm_planning_unavailable'
      && transitiveWarmEquivalenceResult.angularColdOnly?.repeatStatus
        === 'warm_planning_unavailable'
      && transitiveWarmEquivalenceResult.angularColdOnly?.reasonCode
        === 'warm_entry_not_storable'
      && transitiveWarmEquivalenceResult.angularColdOnly?.storageReasonCode
        === 'response_no_store'
      && transitiveWarmEquivalenceResult.angularColdOnly?.secondaryCasHits === 22
      && transitiveWarmEquivalenceResult.angularColdOnly?.planningRecords === 0
      && transitiveWarmEquivalenceResult.angularColdOnly?.distinctAttempts === 2
      && transitiveWarmEquivalenceResult.angularColdOnly?.distinctPermits === 2
      && transitiveWarmEquivalenceResult.drift?.copiedBuildMatchesActive === true
      && transitiveWarmEquivalenceResult.drift?.buildChanged === true
      && transitiveWarmEquivalenceResult.drift?.tacticsChanged === true
      && transitiveWarmEquivalenceResult.drift?.verifierChanged === true
      && transitiveWarmEquivalenceResult.drift?.policyChanged === true
      && transitiveWarmEquivalenceResult.drift?.refusalCode
        === 'warm_planning_input_drift'
      && transitiveWarmEquivalenceResult.boundaries?.browserUsed === false
      && transitiveWarmEquivalenceResult.boundaries?.domUsed === false
      && transitiveWarmEquivalenceResult.boundaries?.targetCodeExecuted === false
      && transitiveWarmEquivalenceResult.boundaries?.credentialAccess === false
      && transitiveWarmEquivalenceResult.boundaries?.mutationAuthority === false
      && transitiveWarmEquivalenceResult.boundaries?.planningAuthorityReused === false
      && transitiveWarmEquivalenceResult.boundaries?.executionCapabilityReused === false
      && transitiveWarmEquivalenceResult.boundaries?.executionPermitReused === false
      && transitiveWarmEquivalenceResult.verification?.status === 'passed'
      && transitiveWarmEquivalenceResult.verification?.passed === 57
      && transitiveWarmEquivalenceResult.verification?.failed === 0,
    r44f_single_snapshot_semantic_reconciliation_passed:
      singleSnapshotReconciliationResult.schema === 'apc-exp122-result.v1'
      && singleSnapshotReconciliationResult.revision === 'R44F'
      && singleSnapshotReconciliationResult.status
        === 'passed_single_snapshot_semantic_reconciliation'
      && singleSnapshotReconciliationResult.realSite?.coldStatus
        === 'cold_compiled_and_recorded'
      && singleSnapshotReconciliationResult.realSite?.currentStatus
        === 'warm_snapshot_recompiled_and_recorded'
      && singleSnapshotReconciliationResult.realSite?.semanticStatus === 'equivalent'
      && singleSnapshotReconciliationResult.realSite?.changedCompilerInputUrls?.length >= 1
      && singleSnapshotReconciliationResult.realSite?.logicalCurrentAcquisitions === 5
      && singleSnapshotReconciliationResult.realSite?.snapshotRequests === 5
      && singleSnapshotReconciliationResult.realSite?.snapshotReplayHits === 5
      && singleSnapshotReconciliationResult.realSite?.expansionRequests === 0
      && singleSnapshotReconciliationResult.realSite?.requestUrl
        === 'https://jsonplaceholder.typicode.com/todos/1'
      && singleSnapshotReconciliationResult.realSite?.priorRecordId
        !== singleSnapshotReconciliationResult.realSite?.currentRecordId
      && singleSnapshotReconciliationResult.realSite?.distinctAttempts === 2
      && singleSnapshotReconciliationResult.realSite?.distinctPermits === 2
      && singleSnapshotReconciliationResult.unchangedControl?.coldStatus
        === 'cold_compiled_and_recorded'
      && singleSnapshotReconciliationResult.unchangedControl?.warmStatus
        === 'warm_planning_reused'
      && singleSnapshotReconciliationResult.unchangedControl?.casHits === 8
      && singleSnapshotReconciliationResult.unchangedControl?.distinctAttempts === 2
      && singleSnapshotReconciliationResult.unchangedControl?.distinctPermits === 2
      && singleSnapshotReconciliationResult.focusedTests?.tests === 11
      && singleSnapshotReconciliationResult.focusedTests?.passed === 11
      && singleSnapshotReconciliationResult.focusedTests?.failed === 0
      && singleSnapshotReconciliationResult.boundaries?.browserUsed === false
      && singleSnapshotReconciliationResult.boundaries?.domUsed === false
      && singleSnapshotReconciliationResult.boundaries?.targetCodeExecuted === false
      && singleSnapshotReconciliationResult.boundaries?.credentialAccess === false
      && singleSnapshotReconciliationResult.boundaries?.credentialMaterialExposed === false
      && singleSnapshotReconciliationResult.boundaries?.mutationAuthority === false
      && singleSnapshotReconciliationResult.boundaries?.planningAuthorityReused === false
      && singleSnapshotReconciliationResult.boundaries?.executionCapabilityReused === false
      && singleSnapshotReconciliationResult.boundaries?.executionPermitReused === false
      && singleSnapshotReconciliationResult.verification?.status === 'passed'
      && singleSnapshotReconciliationResult.verification?.passed === 42
      && singleSnapshotReconciliationResult.verification?.failures?.length === 0,
    r44g_a_proof_causal_direct_artifact_facts_passed:
      proofCausalArtifactFactsResult.schema === 'apc-exp123-result.v1'
      && proofCausalArtifactFactsResult.revision === 'R44G-A'
      && proofCausalArtifactFactsResult.status
        === 'passed_proof_causal_direct_artifact_facts'
      && proofCausalArtifactFactsResult.realSite?.coldStatus
        === 'cold_compiled_and_recorded'
      && proofCausalArtifactFactsResult.realSite?.currentStatus
        === 'warm_snapshot_recompiled_and_recorded'
      && proofCausalArtifactFactsResult.realSite?.semanticStatus === 'equivalent'
      && proofCausalArtifactFactsResult.realSite?.changedCompilerInputUrls?.length === 1
      && proofCausalArtifactFactsResult.realSite?.factRequests === 6
      && proofCausalArtifactFactsResult.realSite?.factHits === 5
      && proofCausalArtifactFactsResult.realSite?.factRecomputed === 1
      && proofCausalArtifactFactsResult.realSite?.capsuleCount === 7
      && proofCausalArtifactFactsResult.realSite?.requestUrl
        === 'https://jsonplaceholder.typicode.com/todos/1'
      && proofCausalArtifactFactsResult.focusedTests?.tests === 15
      && proofCausalArtifactFactsResult.focusedTests?.passed === 15
      && proofCausalArtifactFactsResult.focusedTests?.failed === 0
      && proofCausalArtifactFactsResult.authority?.credentialAccess === false
      && proofCausalArtifactFactsResult.authority?.browserUsed === false
      && proofCausalArtifactFactsResult.authority?.domUsed === false
      && proofCausalArtifactFactsResult.authority?.targetCodeExecuted === false
      && proofCausalArtifactFactsResult.authority?.mutationAuthority === false
      && proofCausalArtifactFactsResult.authority?.planningAuthorityReused === false
      && proofCausalArtifactFactsResult.authority?.executionCapabilityReused === false
      && proofCausalArtifactFactsResult.authority?.executionPermitReused === false
      && proofCausalArtifactFactsResult.verification?.status === 'passed'
      && proofCausalArtifactFactsResult.verification?.passed === 21
      && proofCausalArtifactFactsResult.verification?.failures?.length === 0,
    r44g_b_exact_root_client_flow_link_passed:
      proofCausalClientFlowResult.schema === 'apc-exp124-result.v1'
      && proofCausalClientFlowResult.revision === 'R44G-B'
      && proofCausalClientFlowResult.status
        === 'passed_exact_root_client_flow_link_with_real_boundaries'
      && proofCausalClientFlowResult.decision
        === 'exact_root_link_proven_selective_client_flow_required_next'
      && proofCausalClientFlowResult.targets?.length === 3
      && proofCausalClientFlowResult.targets.some(target =>
        target.id === 'owasp-juice-shop-preview'
        && target.totalClientFlowHits === 3
        && target.semanticEquivalentTrials === 3
        && target.medians?.cold?.stages?.client_flow_reconciliation > 1_000
        && target.medians?.factReuse?.stages?.client_flow_reconciliation < 100
        && target.medians?.factReuse?.wallMs < target.medians?.cold?.wallMs)
      && proofCausalClientFlowResult.targets.some(target =>
        target.totalClientFlowStorageRefusals > 0 && target.totalClientFlowHits === 0)
      && proofCausalClientFlowResult.targets.some(target =>
        target.exactArtifactSetTrials < target.trialCount
        && target.totalClientFlowRecomputed > 0)
      && proofCausalClientFlowResult.decisionContext?.provenClientFlowFamilies >= 1
      && proofCausalClientFlowResult.decisionContext?.storageRefusalFamilies >= 1
      && proofCausalClientFlowResult.decisionContext?.driftMissFamilies >= 1
      && proofCausalClientFlowResult.authority?.credentialAccess === false
      && proofCausalClientFlowResult.authority?.browserUsed === false
      && proofCausalClientFlowResult.authority?.domUsed === false
      && proofCausalClientFlowResult.authority?.targetCodeExecuted === false
      && proofCausalClientFlowResult.authority?.mutationAuthority === false
      && proofCausalClientFlowResult.authority?.planningAuthorityReused === false
      && proofCausalClientFlowResult.authority?.executionCapabilityReused === false
      && proofCausalClientFlowResult.authority?.executionPermitReused === false
      && proofCausalClientFlowResult.verification?.status === 'passed'
      && proofCausalClientFlowResult.verification?.passed === 13
      && proofCausalClientFlowResult.verification?.failed === 0,
    r44g_c_deterministic_acquisition_session_passed:
      deterministicAcquisitionResult.schema === 'apc-exp125-result.v1'
      && deterministicAcquisitionResult.revision === 'R44G-C'
      && deterministicAcquisitionResult.status
        === 'passed_deterministic_pinned_acquisition_session'
      && deterministicAcquisitionResult.decision
        === 'promote_sequential_connection_reuse_selective_client_flow_next'
      && deterministicAcquisitionResult.targets?.length === 3
      && deterministicAcquisitionResult.targets.every(target =>
        target.trialCount === 3
        && target.comparableTrials >= 1
        && target.semanticEquivalentTrials === target.comparableTrials
        && target.exactRequestCountTrials === target.trialCount)
      && deterministicAcquisitionResult.targets
        .filter(target => target.totalDispatcherHits > 0).length >= 2
      && deterministicAcquisitionResult.targets.some(target =>
        target.id === 'jsonplaceholder' && target.totalDispatcherHits === 0)
      && deterministicAcquisitionResult.targets.some(target =>
        target.id === 'owasp-juice-shop-preview'
        && target.medians?.acquisitionReductionPercent > 20
        && target.medians?.wallReductionPercent > 10)
      && deterministicAcquisitionResult.targets.some(target =>
        target.id === 'realworld-angular'
        && target.medians?.acquisitionReductionPercent > 40
        && target.medians?.wallReductionPercent > 30)
      && deterministicAcquisitionResult.decisionContext
        ?.aggregateAcquisitionReductionPercent > 30
      && deterministicAcquisitionResult.decisionContext?.exactLifecycle === true
      && deterministicAcquisitionResult.installedCli?.path != null
      && recordedInstalledWrapper(deterministicAcquisitionResult.installedCli?.path)
      && deterministicAcquisitionResult.installedCli?.status === 'compiled'
      && deterministicAcquisitionResult.installedCli?.artifactCount === 8
      && deterministicAcquisitionResult.installedCli?.operationCount === 53
      && deterministicAcquisitionResult.installedCli?.credentialAccess === false
      && deterministicAcquisitionResult.installedCli?.mutationAuthority === false
      && Object.values(deterministicAcquisitionResult.authority ?? {})
        .every(value => value === false)
      && deterministicAcquisitionResult.verification?.status === 'passed'
      && deterministicAcquisitionResult.verification?.passed === 15
      && deterministicAcquisitionResult.verification?.failed === 0,
    r44g_d_selective_client_flow_modules_passed:
      selectiveClientFlowResult.schema === 'apc-exp126-summary.v1'
      && selectiveClientFlowResult.status
        === 'passed_selective_client_flow_module_reuse'
      && selectiveClientFlowResult.decision
        === 'promote_red_green_isolated_module_reuse_keep_positive_summaries_exact'
      && selectiveClientFlowResult.targets?.length === 3
      && selectiveClientFlowResult.pairFiles?.length === 9
      && selectiveClientFlowResult.targets.some(target =>
        target.id === 'jsonplaceholder'
        && target.driftPairs >= 1
        && target.selectiveHits >= 1
        && target.moduleSummariesRecomputed >= 1
        && target.performanceMedians?.currentClientFlowMs
          < target.performanceMedians?.coldClientFlowMs)
      && selectiveClientFlowResult.targets.some(target =>
        target.id === 'owasp-juice-shop-preview' && target.exactHits >= 1)
      && selectiveClientFlowResult.targets.some(target =>
        target.id === 'realworld-angular'
        && target.storageRefusals >= 1
        && target.exactHits === 0
        && target.selectiveHits === 0)
      && Object.values(selectiveClientFlowResult.authority ?? {})
        .every(value => value === false)
      && selectiveClientFlowResult.verification?.status === 'passed'
      && selectiveClientFlowResult.verification?.passed === 14
      && selectiveClientFlowResult.verification?.failed === 0
      && /^[a-f0-9]{64}$/u.test(selectiveClientFlowResult.integrityManifestSha256 ?? ''),
    r44g_e_dependency_sensitive_positive_queries_passed:
      positiveClientFlowResult.schema === 'apc-exp127-summary.v1'
      && positiveClientFlowResult.status
        === 'passed_dependency_sensitive_positive_query_reuse'
      && positiveClientFlowResult.decision
        === 'promote_lossless_positive_query_rebind_keep_tactic_local_minimization_gated'
      && positiveClientFlowResult.topologies?.length === 3
      && positiveClientFlowResult.positive?.targetId === 'owasp-juice-shop-preview'
      && positiveClientFlowResult.positive?.audit?.oracleEqual === true
      && positiveClientFlowResult.positive?.audit?.positiveQueryHits === 1
      && positiveClientFlowResult.positive?.audit?.auditedReuses === 1
      && positiveClientFlowResult.positive?.audit?.anchorsRematerialized >= 1
      && positiveClientFlowResult.positive?.performance?.compileCount === 1
      && positiveClientFlowResult.positive?.performance?.positiveQueryHits === 1
      && positiveClientFlowResult.positiveReductionPercent >= 30
      && positiveClientFlowResult.red?.length === 3
      && positiveClientFlowResult.red.every(item => item.oracleEqual === true
        && item.compileCount === 2 && item.positiveQueryHits === 0)
      && positiveClientFlowResult.cycle?.affectedModuleCount >= 1
      && positiveClientFlowResult.cycle?.positiveQueryHits === 0
      && positiveClientFlowResult.cycle?.oracleEqual === true
      && positiveClientFlowResult.tamper?.quarantined === 1
      && positiveClientFlowResult.tamper?.positiveQueryHits === 0
      && positiveClientFlowResult.tamper?.oracleEqual === true
      && positiveClientFlowResult.noStore?.storageRefusals >= 1
      && positiveClientFlowResult.noStore?.positiveQueryHits === 0
      && Object.values(positiveClientFlowResult.authority ?? {}).every(value => value === false)
      && positiveClientFlowResult.verification?.status === 'passed'
      && positiveClientFlowResult.verification?.passed === 14
      && positiveClientFlowResult.verification?.failed === 0
      && /^[a-f0-9]{64}$/u.test(positiveClientFlowResult.integrityManifestSha256 ?? ''),
    r44g_e_b_tactic_query_kernel_passed:
      tacticQueryProductsResult.schema === 'apc-exp128-summary.v1'
      && tacticQueryProductsResult.status
        === 'passed_tactic_query_kernel_and_module_interface_slice'
      && tacticQueryProductsResult.decision
        === 'promote_query_witness_kernel_and_module_interface_product_keep_composed_reuse_gated'
      && tacticQueryProductsResult.topologies?.length === 3
      && tacticQueryProductsResult.topologies.every(target =>
        target.boundedProductCount >= 1
        && target.closedProductCount >= 1
        && target.witnessEntryCount >= 1)
      && tacticQueryProductsResult.realArtifactMetamorphic?.greenStatus === 'green'
      && tacticQueryProductsResult.realArtifactMetamorphic?.cleanResultEqual === true
      && Object.values(tacticQueryProductsResult.red ?? {})
        .every(value => value === 'red' || value === 'refused')
      && Object.values(tacticQueryProductsResult.authority ?? {})
        .every(value => value === false)
      && tacticQueryProductsResult.verification?.status === 'passed'
      && tacticQueryProductsResult.verification?.passed === 14
      && tacticQueryProductsResult.verification?.failed === 0
      && /^[a-f0-9]{64}$/u.test(tacticQueryProductsResult.integrityManifestSha256 ?? ''),
    r44g_e_b1_angular_tactic_products_passed:
      angularTacticQueryProductsResult.schema === 'apc-exp129-summary.v1'
      && angularTacticQueryProductsResult.status
        === 'passed_actual_angular_registration_and_sink_tactic_products'
      && angularTacticQueryProductsResult.decision
        === 'promote_actual_registration_and_sink_decision_products_keep_upstream_discovery_and_composed_reuse_gated'
      && angularTacticQueryProductsResult.targets?.length === 3
      && angularTacticQueryProductsResult.targets.every(target => target.oracleEqual === true)
      && angularTacticQueryProductsResult.targets.some(target =>
        target.registrationFramework === 'angular-di-class-interceptors'
        && target.registrationStatus === 'selected'
        && target.sinkMatchCount >= 1)
      && angularTacticQueryProductsResult.targets.some(target =>
        target.registrationFramework === 'angular-functional-interceptors'
        && target.registrationStatus === 'selected'
        && target.sinkMatchCount >= 1)
      && angularTacticQueryProductsResult.targets.some(target =>
        target.id === 'jsonplaceholder' && target.registrationStatus === 'absent'
        && target.sinkCandidateCount === 0 && target.sinkMatchCount === 0)
      && angularTacticQueryProductsResult.falsifiers?.registrationProjection === 'red'
      && angularTacticQueryProductsResult.falsifiers?.sinkSelectedProjection === 'red'
      && angularTacticQueryProductsResult.falsifiers?.tamper === 'refused'
      && angularTacticQueryProductsResult.execution?.defaultCompilerTracingEnabled === false
      && angularTacticQueryProductsResult.execution?.targetRequestsAddedByProductAudit === 0
      && Object.values(angularTacticQueryProductsResult.authority ?? {})
        .every(value => value === false)
      && angularTacticQueryProductsResult.verification?.status === 'passed'
      && angularTacticQueryProductsResult.verification?.passed === 17
      && angularTacticQueryProductsResult.verification?.failed === 0
      && /^[a-f0-9]{64}$/u.test(angularTacticQueryProductsResult.integrityManifestSha256 ?? ''),
    r44g_e_b2_candidate_frontier_passed:
      angularCandidateFrontierResult.schema === 'apc-exp130-summary.v1'
      && angularCandidateFrontierResult.status === 'passed_content_keyed_candidate_frontier'
      && angularCandidateFrontierResult.decision
        === 'promote_per_artifact_candidate_frontier_product_keep_resolution_and_compiler_reuse_gated'
      && angularCandidateFrontierResult.targets?.length === 3
      && angularCandidateFrontierResult.targets.filter(target => target.coldSinkCount > 0).length === 2
      && angularCandidateFrontierResult.targets.filter(target => target.coldSinkCount > 0)
        .every(target => target.coldCoverage?.registrations === true
          && target.coldCoverage?.sinks === true
          && target.addedSink?.comparison?.sinkStatus === 'red'
          && target.addedSink?.comparison?.registrationStatus === 'green'
          && target.addedSink?.currentColdCount === target.addedSink?.priorColdCount + 1
          && target.addedRegistration?.comparison?.registrationStatus === 'red'
          && target.addedRegistration?.comparison?.sinkStatus === 'green'
          && target.addedRegistration?.currentColdCount
            === target.addedRegistration?.priorColdCount + 1)
      && angularCandidateFrontierResult.targets.every(target =>
        target.allExactReplayGreen === true
        && target.commentDrift?.replayRed === 1
        && target.commentDrift?.replayGreen === target.artifactCount - 1
        && target.commentDrift?.comparison?.status === 'green')
      && angularCandidateFrontierResult.targets.some(target =>
        target.id === 'jsonplaceholder' && target.coldRegistrationCount === 0
        && target.coldSinkCount === 0)
      && angularCandidateFrontierResult.fable?.costUsd === 1.2088609999999997
      && angularCandidateFrontierResult.fable?.changedImplementationOrder === true
      && angularCandidateFrontierResult.authority?.credentialAccess === false
      && angularCandidateFrontierResult.authority?.targetCodeExecuted === false
      && angularCandidateFrontierResult.authority?.mutationAuthority === false
      && angularCandidateFrontierResult.authority?.dispatchAuthority === false
      && angularCandidateFrontierResult.authority?.warmGlobalReuseAuthority === false
      && angularCandidateFrontierResult.verification?.status === 'passed'
      && angularCandidateFrontierResult.verification?.passed === 18
      && angularCandidateFrontierResult.verification?.failed === 0
      && /^[a-f0-9]{64}$/u.test(angularCandidateFrontierResult.integrityManifestSha256 ?? ''),
    r44g_e_b2_candidate_resolution_passed:
      angularCandidateResolutionResult.schema === 'apc-exp131-summary.v1'
      && angularCandidateResolutionResult.status
        === 'passed_sparse_cross_module_resolution_and_compiler_consumption'
      && angularCandidateResolutionResult.decision
        === 'promote_sparse_candidate_resolution_and_b1_consumption_keep_downstream_composition_gated'
      && angularCandidateResolutionResult.targets?.length === 3
      && angularCandidateResolutionResult.targets.filter(target => target.bindingPathCount > 0)
        .length === 2
      && angularCandidateResolutionResult.targets.every(target =>
        target.exactReplayStatus === 'green'
        && target.rematerializationStatus === 'green'
        && target.compilerReuseStatus === 'reused'
        && target.coldOracleEqual === true
        && target.commentRebindStatus === 'rebound'
        && target.commentRecomputedArtifactCount === 1
        && target.commentOracleEqual === true
        && target.commentCompilerReuseStatus === 'reused')
      && angularCandidateResolutionResult.targets.filter(target => target.bindingPathCount > 0)
        .every(target => target.reconciliationSpeedup > 1.1
          && target.newSinkRebindStatus === 'red'
          && target.selectedDefinitionRebindStatus === 'red')
      && angularCandidateResolutionResult.targets.some(target =>
        target.id === 'jsonplaceholder' && target.registrationCount === 0
        && target.sinkCount === 0 && target.bindingPathCount === 0)
      && angularCandidateResolutionResult.componentResearch?.directImport === false
      && angularCandidateResolutionResult.componentResearch?.leanInterfaceProductAdded === true
      && angularCandidateResolutionResult.authority?.credentialAccess === false
      && angularCandidateResolutionResult.authority?.targetCodeExecuted === false
      && angularCandidateResolutionResult.authority?.mutationAuthority === false
      && angularCandidateResolutionResult.authority?.dispatchAuthority === false
      && angularCandidateResolutionResult.authority?.warmGlobalReuseAuthority === false
      && angularCandidateResolutionResult.verification?.status === 'passed'
      && angularCandidateResolutionResult.verification?.passed === 23
      && angularCandidateResolutionResult.verification?.failed === 0
      && /^[a-f0-9]{64}$/u.test(angularCandidateResolutionResult.integrityManifestSha256 ?? ''),
    r44g_e_b3_downstream_composition_passed:
      angularDownstreamCompositionResult.schema === 'apc-exp132-summary.v1'
      && angularDownstreamCompositionResult.status
        === 'passed_deterministic_composition_without_latency_claim'
      && angularDownstreamCompositionResult.decision
        === 'promote_explicit_deterministic_composition_product_keep_automatic_reuse_gated'
      && angularDownstreamCompositionResult.targets?.length === 3
      && angularDownstreamCompositionResult.targets.filter(target => target.chainStatus === 'closed')
        .length === 2
      && angularDownstreamCompositionResult.targets.every(target =>
        target.exactReplayStatus === 'green'
        && target.candidateResolutionReuseStatus === 'reused'
        && target.downstreamCompositionReuseStatus === 'reused'
        && target.coldOracleEqual === true
        && target.candidateRootDriftStatus === 'red'
        && target.b3CausalSpeedup > 0.9)
      && angularDownstreamCompositionResult.targets.filter(target => target.chainStatus === 'closed')
        .every(target => target.interceptorFactCount > 0
          && target.closedFlowFactCount > 0
          && target.optionFactCount > 0
          && target.interceptorDriftStatus === 'red'
          && target.destinationDriftStatus === 'red'
          && target.optionDriftStatus === 'red')
      && angularDownstreamCompositionResult.targets.some(target =>
        target.id === 'jsonplaceholder' && target.chainStatus === 'absent'
        && target.flowFactCount === 0)
      && angularDownstreamCompositionResult.performanceConclusion
        === 'no_reliable_cross_family_end_to_end_speedup_module_summary_and_evidence_recomposition_dominate'
      && angularDownstreamCompositionResult.componentResearch?.directRuntimeImport === false
      && angularDownstreamCompositionResult.authority?.credentialAccess === false
      && angularDownstreamCompositionResult.authority?.targetCodeExecuted === false
      && angularDownstreamCompositionResult.authority?.mutationAuthority === false
      && angularDownstreamCompositionResult.authority?.dispatchAuthority === false
      && angularDownstreamCompositionResult.authority?.warmGlobalReuseAuthority === false
      && angularDownstreamCompositionResult.verification?.status === 'passed'
      && angularDownstreamCompositionResult.verification?.passed === 23
      && angularDownstreamCompositionResult.verification?.failed === 0
      && /^[a-f0-9]{64}$/u.test(angularDownstreamCompositionResult.integrityManifestSha256 ?? ''),
    r44g_e_b4_snapshot_analysis_arena_passed:
      snapshotAnalysisArenaResult.schema === 'apc-exp134-snapshot-analysis-arena.v1'
      && snapshotAnalysisArenaResult.status === 'snapshot_arena_not_promoted'
      && snapshotAnalysisArenaResult.retainedRun === '2026-08-08T22-30-00Z'
      && snapshotAnalysisArenaResult.gates?.mechanismPass === true
      && snapshotAnalysisArenaResult.gates?.localPerformancePass === true
      && snapshotAnalysisArenaResult.gates?.installedColdPass === false
      && snapshotAnalysisArenaResult.gates?.retainedMemoryPass === true
      && snapshotAnalysisArenaResult.gates?.defaultProductInstallationEligible === false
      && snapshotAnalysisArenaResult.targets?.length === 3
      && snapshotAnalysisArenaResult.targets.every(target =>
        Object.values(target.oracleEquality ?? {}).every(Boolean)
        && target.arena?.recordEntries === target.artifactCount + 1
        && target.arena?.ineligibleArtifacts === 0
        && target.arena?.capacityRefusals === 0
        && target.drift?.candidateResolutionStatus === 'cold_fallback'
        && target.drift?.downstreamCompositionStatus === 'cold_fallback'
        && target.retainedMemory?.rssRatio <= 1.3)
      && snapshotAnalysisArenaResult.targets.filter(target =>
        target.family !== 'non-angular-native-fetch-control').every(target =>
        target.timing?.repeatedSpeedup
          >= (target.id === 'owasp-juice-shop-preview' ? 1.25 : 1.15)
        && target.timing?.combinedFirstUseRatio > 1.01)
      && snapshotAnalysisArenaResult.authority?.credentialAccess === false
      && snapshotAnalysisArenaResult.authority?.targetCodeExecuted === false
      && snapshotAnalysisArenaResult.authority?.mutationAuthority === false
      && snapshotAnalysisArenaResult.authority?.applicationOperationDispatches === 0
      && snapshotAnalysisArenaResult.authority?.cacheInstallationAuthority === false
      && snapshotAnalysisArenaResult.verification?.status === 'passed'
      && snapshotAnalysisArenaResult.verification?.passed === 20
      && snapshotAnalysisArenaResult.verification?.failed === 0
      && /^[a-f0-9]{64}$/u.test(snapshotAnalysisArenaResult.integrityManifestSha256 ?? ''),
    r44g_e_b5_producer_profile_passed:
      clientFlowProducerProfileResult.schema === 'apc-exp135-client-flow-producer-profile.v1'
      && clientFlowProducerProfileResult.status === 'producer_profiled_without_promotion'
      && clientFlowProducerProfileResult.retainedRun === '2026-08-08T23-00-00Z'
      && clientFlowProducerProfileResult.targets?.length === 2
      && clientFlowProducerProfileResult.targets.every(target =>
        target.parseTopology?.currentIndependentParseFamilies === 3
        && target.parseTopology?.expectedArtifactParsesBeforeResolution
          === target.artifactCount * 3
        && target.timing?.producerToColdRatio > 3.5
        && target.products?.bundleBytes > 1_000_000
        && Object.values(target.equality ?? {}).every(Boolean))
      && clientFlowProducerProfileResult.verification?.status === 'passed'
      && clientFlowProducerProfileResult.verification?.passed === 10
      && clientFlowProducerProfileResult.verification?.failed === 0
      && /^[a-f0-9]{64}$/u.test(
        clientFlowProducerProfileResult.integrityManifestSha256 ?? '',
      ),
    r44g_e_b5_semantic_merkle_classified:
      semanticMerkleClassificationResult.schema === 'apc-exp136-babel-ast-semantic-merkle.v1'
      && semanticMerkleClassificationResult.status === 'semantic_merkle_primitive_not_promoted'
      && semanticMerkleClassificationResult.retainedRun === '2026-08-08T23-50-00Z'
      && semanticMerkleClassificationResult.gates?.correctnessPass === true
      && semanticMerkleClassificationResult.gates?.performancePass === false
      && semanticMerkleClassificationResult.gates?.memoryPass === true
      && semanticMerkleClassificationResult.targets?.length === 2
      && semanticMerkleClassificationResult.targets.every(target =>
        target.timing?.v2ToV1Ratio > 1
        && target.memory?.rssRatio <= 1.3
        && target.index?.allAuthorityFalse === true)
      && semanticMerkleClassificationResult.verification?.status === 'passed'
      && semanticMerkleClassificationResult.verification?.passed === 11
      && semanticMerkleClassificationResult.verification?.failed === 0
      && /^[a-f0-9]{64}$/u.test(
        semanticMerkleClassificationResult.integrityManifestSha256 ?? '',
      ),
    r44g_e_b5_proof_reached_candidate_seed_passed:
      proofReachedCandidateSeedResult.schema === 'apc-exp137-proof-reached-candidate-seed.v1'
      && proofReachedCandidateSeedResult.status === 'proof_reached_seed_promoted'
      && proofReachedCandidateSeedResult.retainedRun === '2026-08-09T01-00-00Z'
      && Object.values(proofReachedCandidateSeedResult.gates ?? {}).every(Boolean)
      && proofReachedCandidateSeedResult.targets?.length === 3
      && new Set(proofReachedCandidateSeedResult.targets.map(target => target.family)).size === 3
      && proofReachedCandidateSeedResult.targets.every(target =>
        target.seedOperationCount > 0
        && target.timing?.coldPlusSeedRatio <= 1.01
        && Object.values(target.controls ?? {}).every(Boolean))
      && proofReachedCandidateSeedResult.targets
        .filter(target => target.family !== 'non-angular-native-fetch-control')
        .every(target => target.size?.seedToBundleRatio <= 0.1)
      && proofReachedCandidateSeedResult.authority?.credentialAccess === false
      && proofReachedCandidateSeedResult.authority?.targetCodeExecuted === false
      && proofReachedCandidateSeedResult.authority?.mutationAuthority === false
      && proofReachedCandidateSeedResult.authority?.applicationOperationDispatches === 0
      && proofReachedCandidateSeedResult.authority?.cacheInstallationAuthority === false
      && proofReachedCandidateSeedResult.verification?.status === 'passed'
      && proofReachedCandidateSeedResult.verification?.passed === 11
      && proofReachedCandidateSeedResult.verification?.failed === 0
      && /^[a-f0-9]{64}$/u.test(
        proofReachedCandidateSeedResult.integrityManifestSha256 ?? '',
      ),
    r44g_e_b5_client_flow_adapter_forge_passed:
      clientFlowAdapterForgeResult.schema === 'apc-exp138-client-flow-adapter-forge.v1'
      && clientFlowAdapterForgeResult.status === 'client_flow_adapter_forge_promoted'
      && clientFlowAdapterForgeResult.retainedRun === '2026-08-09T02-45-00Z'
      && Object.values(clientFlowAdapterForgeResult.gates ?? {}).every(Boolean)
      && clientFlowAdapterForgeResult.targets?.length === 3
      && new Set(clientFlowAdapterForgeResult.targets.map(target => target.family)).size === 3
      && clientFlowAdapterForgeResult.targets.every(target =>
        target.provedOperationCount > 0
        && target.operationAliasCount === target.provedOperationCount
        && target.timing?.forgeToColdRatio <= 0.25
        && target.size?.candidateToBundleRatio <= 0.15
        && Object.values(target.controls ?? {}).every(Boolean))
      && clientFlowAdapterForgeResult.authority?.forgeTargetRequests === 0
      && clientFlowAdapterForgeResult.authority?.credentialAccess === false
      && clientFlowAdapterForgeResult.authority?.targetCodeExecuted === false
      && clientFlowAdapterForgeResult.authority?.mutationAuthority === false
      && clientFlowAdapterForgeResult.authority?.applicationOperationDispatches === 0
      && clientFlowAdapterForgeResult.authority?.cacheInstallationAuthority === false
      && clientFlowAdapterForgeResult.authority?.warmReuseAuthority === false
      && clientFlowAdapterForgeResult.authority?.capabilityAuthority === false
      && clientFlowAdapterForgeResult.authority?.executionAuthority === false
      && clientFlowAdapterForgeResult.verification?.status === 'passed'
      && clientFlowAdapterForgeResult.verification?.passed === 12
      && clientFlowAdapterForgeResult.verification?.failed === 0
      && /^[a-f0-9]{64}$/u.test(
        clientFlowAdapterForgeResult.integrityManifestSha256 ?? '',
      ),
    r44g_e_b5g_client_flow_evidence_bridge_passed:
      clientFlowEvidenceBridgeResult.schema === 'apc-exp139-client-flow-evidence-bridge.v1'
      && clientFlowEvidenceBridgeResult.status
        === 'client_flow_evidence_bridge_promoted_in_conformance'
      && clientFlowEvidenceBridgeResult.retainedRun === clientFlowEvidenceBridgeResult.runId
      && /^\d{4}-\d{2}-\d{2}T\d{2}-\d{2}-\d{2}Z$/u.test(
        clientFlowEvidenceBridgeResult.retainedRun ?? '',
      )
      && Object.values(clientFlowEvidenceBridgeResult.checks ?? {}).every(Boolean)
      && clientFlowEvidenceBridgeResult.failures?.length === 0
      && clientFlowEvidenceBridgeResult.publicProducer?.semanticTaskSucceeded === false
      && clientFlowEvidenceBridgeResult.publicProducer?.candidateStatus
        === 'cold_oracle_verified_candidate'
      && clientFlowEvidenceBridgeResult.publicProducer?.artifactCount === 6
      && clientFlowEvidenceBridgeResult.publicProducer?.coldOperationCount === 1
      && clientFlowEvidenceBridgeResult.publicProducer?.restartLoadMedianMs <= 100
      && clientFlowEvidenceBridgeResult.negativeControl?.reasonCode
        === 'client_flow_forge_input_storage_refused'
      && clientFlowEvidenceBridgeResult.negativeControl?.candidatePersisted === false
      && clientFlowEvidenceBridgeResult.settledActionBridge?.focusedTestsPassed === 4
      && clientFlowEvidenceBridgeResult.settledActionBridge?.focusedTestsFailed === 0
      && clientFlowEvidenceBridgeResult.settledActionBridge?.effectDispatches === 1
      && clientFlowEvidenceBridgeResult.settledActionBridge?.independentReadbacks === 2
      && clientFlowEvidenceBridgeResult.settledActionBridge?.bridgeTargetRequests === 0
      && clientFlowEvidenceBridgeResult.authority?.realOriginMutationExecuted === false
      && clientFlowEvidenceBridgeResult.authority?.bridgeTargetRequests === 0
      && clientFlowEvidenceBridgeResult.authority?.dispatchAuthority === false
      && clientFlowEvidenceBridgeResult.authority?.capabilityAuthority === false
      && clientFlowEvidenceBridgeResult.authority?.warmInstallationAuthority === false
      && clientFlowEvidenceBridgeResult.authority?.promotionAuthority === false
      && clientFlowEvidenceBridgeResult.verification?.status === 'passed'
      && clientFlowEvidenceBridgeResult.verification?.passed === 11
      && clientFlowEvidenceBridgeResult.verification?.failed === 0
      && /^[a-f0-9]{64}$/u.test(
        clientFlowEvidenceBridgeResult.integrityManifestSha256 ?? '',
      ),
    r44g_e_b5h_client_flow_spine_entry_passed:
      clientFlowSpineEntryResult.schema === 'apc-exp140-client-flow-spine-entry.v1'
      && clientFlowSpineEntryResult.status
        === 'client_flow_spine_entry_promoted_in_conformance'
      && clientFlowSpineEntryResult.baselineCommit === 'a504b16'
      && clientFlowSpineEntryResult.retainedRun === clientFlowSpineEntryResult.runId
      && /^\d{4}-\d{2}-\d{2}T\d{2}-\d{2}-\d{2}Z$/u.test(
        clientFlowSpineEntryResult.retainedRun ?? '',
      )
      && Object.values(clientFlowSpineEntryResult.checks ?? {}).every(Boolean)
      && clientFlowSpineEntryResult.failures?.length === 0
      && clientFlowSpineEntryResult.metrics?.bridgeCount === 2
      && clientFlowSpineEntryResult.metrics?.distinctSessionBindings === 2
      && clientFlowSpineEntryResult.metrics?.distinctPrivateInputBindings === 2
      && clientFlowSpineEntryResult.metrics?.directNativeProductsEqual === true
      && clientFlowSpineEntryResult.metrics?.orderInvariant === true
      && clientFlowSpineEntryResult.metrics?.privateValuesAbsent === true
      && clientFlowSpineEntryResult.metrics?.duplicateAndTamperControlsRefused === true
      && clientFlowSpineEntryResult.metrics?.currentDriftStatus
        === 'invalidated_current_evidence'
      && clientFlowSpineEntryResult.metrics?.currentDriftMayProceedToLiveShadow === false
      && clientFlowSpineEntryResult.metrics?.freshProcessCliEquivalent === true
      && clientFlowSpineEntryResult.metrics?.bridgeAndSpineTargetRequests === 0
      && clientFlowSpineEntryResult.nativeModules?.length === 4
      && clientFlowSpineEntryResult.nativeModules.every(item =>
        item.byteIdenticalToB5GBaseline === true)
      && clientFlowSpineEntryResult.authority?.independentlyOperatedRealOriginMutation === false
      && clientFlowSpineEntryResult.authority?.dispatchAuthority === false
      && clientFlowSpineEntryResult.authority?.capabilityAuthority === false
      && clientFlowSpineEntryResult.authority?.warmInstallationAuthority === false
      && clientFlowSpineEntryResult.authority?.promotionAuthority === false
      && clientFlowSpineEntryResult.verification?.status === 'passed'
      && clientFlowSpineEntryResult.verification?.passed === 12
      && clientFlowSpineEntryResult.verification?.failed === 0
      && /^[a-f0-9]{64}$/u.test(
        clientFlowSpineEntryResult.integrityManifestSha256 ?? '',
      ),
    r44g_e_b5i0_client_flow_lifecycle_spine_compatibility_passed:
      clientFlowLifecycleSpineCompatibilityResult.schema
        === 'apc-exp141-client-flow-lifecycle-spine-compatibility.v1'
      && clientFlowLifecycleSpineCompatibilityResult.status
        === 'client_flow_lifecycle_spine_compatibility_promoted_in_conformance'
      && clientFlowLifecycleSpineCompatibilityResult.baselineCommit === '4d244b3'
      && clientFlowLifecycleSpineCompatibilityResult.retainedRun
        === clientFlowLifecycleSpineCompatibilityResult.runId
      && /^\d{4}-\d{2}-\d{2}T\d{2}-\d{2}-\d{2}Z$/u.test(
        clientFlowLifecycleSpineCompatibilityResult.retainedRun ?? '',
      )
      && Object.values(clientFlowLifecycleSpineCompatibilityResult.checks ?? {}).every(Boolean)
      && clientFlowLifecycleSpineCompatibilityResult.failures?.length === 0
      && clientFlowLifecycleSpineCompatibilityResult.metrics?.bridgeCount === 2
      && clientFlowLifecycleSpineCompatibilityResult.metrics?.coldOperations === 3
      && clientFlowLifecycleSpineCompatibilityResult.metrics?.lifecyclePhases === 2
      && clientFlowLifecycleSpineCompatibilityResult.metrics?.mappedTopologyNodes === 6
      && clientFlowLifecycleSpineCompatibilityResult.metrics?.reusedColdAliases === 3
      && clientFlowLifecycleSpineCompatibilityResult.metrics?.distinctSessionBindings === 2
      && clientFlowLifecycleSpineCompatibilityResult.metrics?.distinctPrivateInputBindings === 2
      && clientFlowLifecycleSpineCompatibilityResult.metrics?.directNativeProductsEqual === true
      && clientFlowLifecycleSpineCompatibilityResult.metrics?.orderInvariant === true
      && clientFlowLifecycleSpineCompatibilityResult.metrics?.privateValuesAbsent === true
      && clientFlowLifecycleSpineCompatibilityResult.metrics
        ?.duplicateTamperMappingControlsRefused === true
      && clientFlowLifecycleSpineCompatibilityResult.metrics?.privateBindingControlsRefused === true
      && clientFlowLifecycleSpineCompatibilityResult.metrics?.invalidLifecycleControlsRefused
        === true
      && clientFlowLifecycleSpineCompatibilityResult.metrics?.negativeControlProviderRequests === 6
      && clientFlowLifecycleSpineCompatibilityResult.metrics?.currentDriftStatus
        === 'invalidated_current_evidence'
      && clientFlowLifecycleSpineCompatibilityResult.metrics?.freshProcessCliEquivalent === true
      && clientFlowLifecycleSpineCompatibilityResult.metrics?.bridgeAndSpineTargetRequests === 0
      && clientFlowLifecycleSpineCompatibilityResult.nativeModules?.length === 5
      && clientFlowLifecycleSpineCompatibilityResult.nativeModules.every(item =>
        item.byteIdenticalToB5HBaseline === true)
      && clientFlowLifecycleSpineCompatibilityResult.authority
        ?.independentlyOperatedRealOriginMutation === false
      && clientFlowLifecycleSpineCompatibilityResult.authority?.bridgeAndSpineTargetRequests === 0
      && clientFlowLifecycleSpineCompatibilityResult.authority?.dispatchAuthority === false
      && clientFlowLifecycleSpineCompatibilityResult.authority?.capabilityAuthority === false
      && clientFlowLifecycleSpineCompatibilityResult.authority?.warmInstallationAuthority === false
      && clientFlowLifecycleSpineCompatibilityResult.authority?.promotionAuthority === false
      && clientFlowLifecycleSpineCompatibilityResult.verification?.status === 'passed'
      && clientFlowLifecycleSpineCompatibilityResult.verification?.passed === 13
      && clientFlowLifecycleSpineCompatibilityResult.verification?.failed === 0
      && /^[a-f0-9]{64}$/u.test(
        clientFlowLifecycleSpineCompatibilityResult.integrityManifestSha256 ?? '',
      ),
    r44g_e_b5i1a_federated_artifact_closure_passed:
      federatedArtifactClosureResult.schema
        === 'apc-exp142-federated-artifact-closure-result.v1'
      && federatedArtifactClosureResult.status === 'passed'
      && Object.values(federatedArtifactClosureResult.checks ?? {}).every(Boolean)
      && federatedArtifactClosureResult.first?.activeRegistrationCount === 1
      && federatedArtifactClosureResult.first?.registrationCount === 15
      && federatedArtifactClosureResult.first?.activeRemote?.index === 3
      && federatedArtifactClosureResult.first?.exposedChunks?.length === 1
      && federatedArtifactClosureResult.first?.exposedChunks?.[0]?.index === 4
      && federatedArtifactClosureResult.first?.artifactCount === 24
      && federatedArtifactClosureResult.first?.operationCount === 7
      && federatedArtifactClosureResult.first?.readCount === 5
      && federatedArtifactClosureResult.first?.mutationCount === 2
      && federatedArtifactClosureResult.first?.status === 'unsupported'
      && federatedArtifactClosureResult.first?.credentialAccess === false
      && federatedArtifactClosureResult.first?.browserUsed === false
      && federatedArtifactClosureResult.first?.domUsed === false
      && federatedArtifactClosureResult.first?.targetCodeExecuted === false
      && federatedArtifactClosureResult.first?.mutationAuthority === false
      && federatedArtifactClosureResult.observations?.entryByteDriftObserved === true
      && federatedArtifactClosureResult.observations?.fullExactRootDriftObserved === true
      && federatedArtifactClosureResult.first?.artifactFrontierSha256
        === federatedArtifactClosureResult.second?.artifactFrontierSha256
      && federatedArtifactClosureResult.first?.operationCount
        === federatedArtifactClosureResult.second?.operationCount,
    r44g_e_b5i1_publisher_sdk_lifecycle_passed:
      publisherSdkLifecycleResult.schema === 'apc-exp143-result.v1'
      && publisherSdkLifecycleResult.status === 'bounded_real_origin_lifecycle_verified'
      && publisherSdkLifecycleResult.compiler?.motif
        === 'publisher_collection_item_reversible_crud'
      && publisherSdkLifecycleResult.compiler?.graphNodes === 6
      && publisherSdkLifecycleResult.compiler?.lifecyclePhases === 2
      && publisherSdkLifecycleResult.compiler?.targetCodeExecuted === false
      && publisherSdkLifecycleResult.compiler?.dispatchAuthority === false
      && publisherSdkLifecycleResult.realOrigin?.completedRuns === 2
      && publisherSdkLifecycleResult.realOrigin?.distinctInputBindings === 2
      && publisherSdkLifecycleResult.realOrigin?.distinctSessionBindings === 2
      && publisherSdkLifecycleResult.realOrigin?.provisionMutationDispatches === 2
      && publisherSdkLifecycleResult.realOrigin?.cleanupMutationDispatches === 2
      && publisherSdkLifecycleResult.realOrigin?.independentPresentReadbacks === 2
      && publisherSdkLifecycleResult.realOrigin?.independentTerminalAbsenceReadbacks === 2
      && publisherSdkLifecycleResult.realOrigin?.terminalResourcesAbsent === true
      && publisherSdkLifecycleResult.realOrigin?.automaticRedispatch === false
      && publisherSdkLifecycleResult.realOrigin?.credentialMaterialExposed === false
      && publisherSdkLifecycleResult.adapter?.zeroDeletionFixedPoint === true
      && publisherSdkLifecycleResult.adapter?.assertionMutantsKilled === 4
      && publisherSdkLifecycleResult.adapter?.requestDependencyMutantsKilled === 4
      && publisherSdkLifecycleResult.adapter?.currentEvidenceMatched === true
      && publisherSdkLifecycleResult.adapter?.targetRequestsAfterSettlement === 0
      && publisherSdkLifecycleResult.adapter?.dispatchAuthority === false,
    r44g_e_b5i1p1_protocol_lifecycle_source_bridge_passed:
      protocolLifecycleSourceBridgeResult.schema
        === 'apc-exp144-protocol-lifecycle-source-bridge-result.v1'
      && protocolLifecycleSourceBridgeResult.status === 'passed'
      && protocolLifecycleSourceBridgeResult.sourceClass === 'publisher_sdk'
      && /^[a-f0-9]{64}$/u.test(
        protocolLifecycleSourceBridgeResult.sourceProtocolSha256 ?? '',
      )
      && protocolLifecycleSourceBridgeResult.independentLifecycleRuns === 2
      && protocolLifecycleSourceBridgeResult.sourceOperations === 3
      && protocolLifecycleSourceBridgeResult.mappedLifecycleNodes === 6
      && protocolLifecycleSourceBridgeResult.bridgeStatementSha256s?.length === 2
      && protocolLifecycleSourceBridgeResult.bridgeStatementSha256s.every(value =>
        /^[a-f0-9]{64}$/u.test(value))
      && protocolLifecycleSourceBridgeResult.installedCliCommandsExercised === 2
      && protocolLifecycleSourceBridgeResult.targetRequestsDuringBridgeAndAdmission === 0
      && protocolLifecycleSourceBridgeResult.currentEvidenceMatched === true
      && protocolLifecycleSourceBridgeResult.mayProceedToLiveShadow === true
      && protocolLifecycleSourceBridgeResult.mayIssueCapability === false
      && protocolLifecycleSourceBridgeResult.mayInstallWarmAdapter === false
      && protocolLifecycleSourceBridgeResult.mayDispatch === false
      && Object.values(protocolLifecycleSourceBridgeResult.negativeControls ?? {}).every(Boolean)
      && protocolLifecycleSourceBridgeResult.test?.passed === 1
      && protocolLifecycleSourceBridgeResult.test?.failed === 0,
    r44g_e_b5i1p2a_publisher_protocol_dialect_passed:
      publisherProtocolDialectResult.schema
        === 'apc-exp145-publisher-protocol-dialect-result.v1'
      && publisherProtocolDialectResult.status === 'passed'
      && publisherProtocolDialectResult.coldCompile?.status === 'compiled'
      && publisherProtocolDialectResult.coldCompile?.artifactCount === 24
      && publisherProtocolDialectResult.coldCompile?.productArtifactFound === true
      && publisherProtocolDialectResult.coldCompile?.destinationReconciliations === 4
      && publisherProtocolDialectResult.coldCompile?.requestMaterializations === 4
      && publisherProtocolDialectResult.coldCompile?.requestContracts === 4
      && publisherProtocolDialectResult.coldCompile?.responseContracts === 4
      && publisherProtocolDialectResult.coldCompile?.securityIntents === 4
      && publisherProtocolDialectResult.coldCompile?.evidenceConflicts === 0
      && publisherProtocolDialectResult.dialect?.status === 'compiled_nonauthoritative'
      && publisherProtocolDialectResult.dialect?.operationCount === 4
      && publisherProtocolDialectResult.dialect?.targetOrigin === 'https://api.stripe.com'
      && publisherProtocolDialectResult.dialect?.targetCodeExecuted === false
      && publisherProtocolDialectResult.dialect?.dispatchAuthority === false
      && publisherProtocolDialectResult.targetRequestsDuringCompilation === 0
      && publisherProtocolDialectResult.credentialAccess === false
      && publisherProtocolDialectResult.providerMutation === false
      && publisherProtocolDialectResult.focusedTests?.failed === 0,
    r44g_e_b5i1p2b_publisher_semantic_absence_lifecycle_passed:
      publisherSemanticAbsenceLifecycleResult.schema
        === 'apc-exp146-publisher-semantic-absence-lifecycle-result.v1'
      && publisherSemanticAbsenceLifecycleResult.revision === 'R44G-E-B5I1P2B'
      && publisherSemanticAbsenceLifecycleResult.status === 'conformance_pass'
      && publisherSemanticAbsenceLifecycleResult.synthesis?.lifecycleStatus
        === 'candidate_emitted'
      && publisherSemanticAbsenceLifecycleResult.synthesis?.selectedOperations === 4
      && publisherSemanticAbsenceLifecycleResult.synthesis?.motifMatches === 1
      && publisherSemanticAbsenceLifecycleResult.synthesis?.graphNodes === 6
      && publisherSemanticAbsenceLifecycleResult.synthesis?.lifecyclePhases === 2
      && publisherSemanticAbsenceLifecycleResult.synthesis?.motif?.class
        === 'publisher_collection_item_semantic_absence_crud'
      && publisherSemanticAbsenceLifecycleResult.synthesis?.motif?.absence?.mode
        === 'exact_zero_filtered_complete_collection'
      && publisherSemanticAbsenceLifecycleResult.materialization?.provision?.contentType
        === 'application/x-www-form-urlencoded'
      && publisherSemanticAbsenceLifecycleResult.authority?.targetRequests === 0
      && publisherSemanticAbsenceLifecycleResult.authority?.providerMutations === 0
      && publisherSemanticAbsenceLifecycleResult.authority?.credentialAccess === false
      && publisherSemanticAbsenceLifecycleResult.authority?.dispatchAuthority === false,
    r44g_e_b5i1p3_contract_evidence_precedence_passed:
      contractEvidencePrecedenceResult.schema
        === 'apc-exp147-contract-evidence-precedence-result.v1'
      && contractEvidencePrecedenceResult.revision === 'R44G-E-B5I1P3'
      && contractEvidencePrecedenceResult.status === 'passed'
      && canonicalJson(contractEvidencePrecedenceResult.policy?.precedence)
        === canonicalJson([
          'verified-live-behavior',
          'shipped-artifact',
          'api-description',
          'heuristic-inference',
        ])
      && contractEvidencePrecedenceResult.policy?.descriptionOnlyDisposition
        === 'provisional_pending_bounded_live_contract_validation'
      && contractEvidencePrecedenceResult.policy?.mixedEvidenceStrongestClass
        === 'shipped-artifact'
      && contractEvidencePrecedenceResult.policy?.mutationAuthority === false
      && contractEvidencePrecedenceResult.policy?.authenticationAuthority === false
      && contractEvidencePrecedenceResult.policy?.lifecycleAuthority === false
      && Object.values(contractEvidencePrecedenceResult.coverage ?? {}).every(value =>
        typeof value === 'boolean')
      && contractEvidencePrecedenceResult.coverage?.strongerArtifactPreservedOnDescriptionConflict
        === true
      && contractEvidencePrecedenceResult.coverage?.weakerDescriptionQuarantined === true
      && contractEvidencePrecedenceResult.coverage?.specOnlyLiveStatusValidated === true
      && contractEvidencePrecedenceResult.coverage?.specOnlyLiveMediaValidated === true
      && contractEvidencePrecedenceResult.coverage?.specOnlyRequiredFieldsValidated === true
      && contractEvidencePrecedenceResult.coverage?.specOnlyFieldTypesValidated === true
      && contractEvidencePrecedenceResult.coverage?.provenanceAwareEqualScoreTieBreak === true
      && contractEvidencePrecedenceResult.coverage?.semanticSelectionThresholdUnchanged === true
      && contractEvidencePrecedenceResult.coverage?.swagger2TypedUnsupported === true
      && contractEvidencePrecedenceResult.coverage?.swagger2NormalizerImported === false
      && contractEvidencePrecedenceResult.focusedTests?.passed === 88
      && contractEvidencePrecedenceResult.focusedTests?.failed === 0
      && contractEvidencePrecedenceResult.authority?.targetRequests === 0
      && contractEvidencePrecedenceResult.authority?.credentialAccess === false
      && contractEvidencePrecedenceResult.authority?.providerMutations === 0
      && contractEvidencePrecedenceResult.authority?.targetCodeExecuted === false
      && contractEvidencePrecedenceResult.authority?.dispatchAuthority === false,
    r44g_e_b5i1b1_authenticated_deployment_witness_passed:
      authenticatedDeploymentWitnessResult.schema
        === 'apc-exp148-authenticated-deployment-witness-result.v1'
      && authenticatedDeploymentWitnessResult.revision === 'R44G-E-B5I1B1-A-B'
      && authenticatedDeploymentWitnessResult.status === 'passed'
      && authenticatedDeploymentWitnessResult.capture?.envelope === 'DSSE'
      && authenticatedDeploymentWitnessResult.capture?.statementType
        === 'https://in-toto.io/Statement/v1'
      && authenticatedDeploymentWitnessResult.capture?.brokerColdCliExercised === true
      && authenticatedDeploymentWitnessResult.capture?.credentialValuesIncluded === false
      && authenticatedDeploymentWitnessResult.capture?.sessionValuesIncluded === false
      && authenticatedDeploymentWitnessResult.capture?.rawAuthenticatedTranscriptIncluded === false
      && authenticatedDeploymentWitnessResult.revalidation?.installedCliExercised === true
      && authenticatedDeploymentWitnessResult.revalidation?.exactByteMatchRequired === true
      && authenticatedDeploymentWitnessResult.revalidation?.redirectsAllowed === false
      && authenticatedDeploymentWitnessResult.revalidation?.requestCookiesAllowed === false
      && authenticatedDeploymentWitnessResult.revalidation?.reuseEligibility
        === 'candidate_input_only'
      && authenticatedDeploymentWitnessResult.focusedTests?.passed === 7
      && authenticatedDeploymentWitnessResult.focusedTests?.failed === 0
      && authenticatedDeploymentWitnessResult.boundary?.realOriginQualified === false
      && authenticatedDeploymentWitnessResult.boundary?.reversibleLifecycleQualified === false
      && authenticatedDeploymentWitnessResult.boundary?.applicationOperationRequests === 0
      && authenticatedDeploymentWitnessResult.boundary?.providerMutations === 0
      && authenticatedDeploymentWitnessResult.boundary?.targetCodeExecuted === false
      && authenticatedDeploymentWitnessResult.boundary?.dispatchAuthority === false
      && authenticatedDeploymentWitnessResult.boundary?.capabilityAuthority === false
      && authenticatedDeploymentWitnessResult.boundary?.promotionAuthority === false
      && authenticatedDeploymentWitnessResult.boundary?.warmInstallationAuthority === false
      && authenticatedDeploymentWitnessResult.boundary?.lifecycleAuthority === false,
    r44g_e_b5i1b1_authenticated_deployment_lifecycle_bridge_passed:
      authenticatedDeploymentLifecycleBridgeResult.schema
        === 'apc-exp149-authenticated-deployment-lifecycle-bridge-result.v1'
      && authenticatedDeploymentLifecycleBridgeResult.revision === 'R44G-E-B5I1B1-C'
      && authenticatedDeploymentLifecycleBridgeResult.status === 'passed'
      && authenticatedDeploymentLifecycleBridgeResult.producer?.brokeredColdCliExercised === true
      && authenticatedDeploymentLifecycleBridgeResult.producer?.authenticatedTranscriptPersisted
        === false
      && authenticatedDeploymentLifecycleBridgeResult.producer?.anonymousExactByteRefetch === true
      && authenticatedDeploymentLifecycleBridgeResult.producer?.contentAddressedPrivateStore
        === true
      && authenticatedDeploymentLifecycleBridgeResult.producer?.publisherStoragePolicyEnforced
        === true
      && authenticatedDeploymentLifecycleBridgeResult.consumer?.freshProcessCliExercised === true
      && authenticatedDeploymentLifecycleBridgeResult.consumer?.sourceClass
        === 'authenticated_deployment_public_refetch'
      && authenticatedDeploymentLifecycleBridgeResult.consumer?.exactCandidateJoin === true
      && authenticatedDeploymentLifecycleBridgeResult.consumer?.exactOperationTopologyJoin === true
      && authenticatedDeploymentLifecycleBridgeResult.consumer
        ?.matureLifecycleBridgeImplementationChanged === false
      && authenticatedDeploymentLifecycleBridgeResult.consumer?.legacyAndAdaptedBridgeProductsEqual
        === true
      && authenticatedDeploymentLifecycleBridgeResult.consumer?.bridgeTargetRequests === 0
      && authenticatedDeploymentLifecycleBridgeResult.focusedTests?.passed === 2
      && authenticatedDeploymentLifecycleBridgeResult.focusedTests?.skipped === 16
      && authenticatedDeploymentLifecycleBridgeResult.focusedTests?.failed === 0
      && authenticatedDeploymentLifecycleBridgeResult.boundary?.realOriginQualified === false
      && authenticatedDeploymentLifecycleBridgeResult.boundary?.independentlyOperatedRealTasks === 0
      && authenticatedDeploymentLifecycleBridgeResult.boundary?.targetCodeExecuted === false
      && authenticatedDeploymentLifecycleBridgeResult.boundary?.dispatchAuthority === false
      && authenticatedDeploymentLifecycleBridgeResult.boundary?.capabilityAuthority === false
      && authenticatedDeploymentLifecycleBridgeResult.boundary?.promotionAuthority === false
      && authenticatedDeploymentLifecycleBridgeResult.boundary?.warmInstallationAuthority === false
      && authenticatedDeploymentLifecycleBridgeResult.boundary
        ?.lifecycleAuthorityFromSourceCapsule === false,
    r44g_e_b5i1b1_authenticated_lifecycle_spine_admission_passed:
      authenticatedLifecycleSpineAdmissionResult.schema
        === 'apc-exp150-authenticated-lifecycle-spine-admission-result.v1'
      && authenticatedLifecycleSpineAdmissionResult.revision === 'R44G-E-B5I1B1-C2'
      && authenticatedLifecycleSpineAdmissionResult.status === 'passed'
      && authenticatedLifecycleSpineAdmissionResult.admission?.freshProcessCliExercised === true
      && authenticatedLifecycleSpineAdmissionResult.admission?.sourceClass
        === 'authenticated_deployment_public_refetch'
      && authenticatedLifecycleSpineAdmissionResult.admission?.authenticatedSourceCaptures === 2
      && authenticatedLifecycleSpineAdmissionResult.admission?.distinctForgeInputs === 2
      && authenticatedLifecycleSpineAdmissionResult.admission?.distinctWitnesses === 2
      && authenticatedLifecycleSpineAdmissionResult.admission?.distinctAuthenticatedSessions === 2
      && authenticatedLifecycleSpineAdmissionResult.admission?.distinctPublicRevalidations === 2
      && authenticatedLifecycleSpineAdmissionResult.admission?.distinctLifecycleRuns === 2
      && authenticatedLifecycleSpineAdmissionResult.admission?.distinctPrivateInputBindings === 2
      && authenticatedLifecycleSpineAdmissionResult.admission
        ?.accountCommitmentJoinedToLifecycleGraph === true
      && authenticatedLifecycleSpineAdmissionResult.admission
        ?.accountCommitmentJoinedToHistoricalRuns === true
      && authenticatedLifecycleSpineAdmissionResult.admission
        ?.historicalAccountJoinVerification
          === 'compile_time_journal_replay_outer_signer_attested'
      && authenticatedLifecycleSpineAdmissionResult.admission?.pairingKind
        === 'same_account_independent_source_and_settled_run'
      && authenticatedLifecycleSpineAdmissionResult.admission
        ?.sourceRunSessionCausalityClaimed === false
      && authenticatedLifecycleSpineAdmissionResult.admission
        ?.topologyBindingsDerivedByExactOneProtocolShapeCompatibility === true
      && authenticatedLifecycleSpineAdmissionResult.admission?.topologyBindingScope
        === 'http_protocol_operation_shape_only_graph_owns_value_flow'
      && authenticatedLifecycleSpineAdmissionResult.admission?.urlSlotCodecCompared === true
      && authenticatedLifecycleSpineAdmissionResult.admission
        ?.urlBindingValueFlowCompared === false
      && authenticatedLifecycleSpineAdmissionResult.admission?.mappingAuthority === false
      && authenticatedLifecycleSpineAdmissionResult.admission
        ?.singleSignerLineageVerified === true
      && authenticatedLifecycleSpineAdmissionResult.admission
        ?.matureLifecycleBridgeImplementationChanged === false
      && authenticatedLifecycleSpineAdmissionResult.admission
        ?.matureLifecycleSpineImplementationChanged === false
      && authenticatedLifecycleSpineAdmissionResult.admission?.innerSpineProductEqual === true
      && authenticatedLifecycleSpineAdmissionResult.admission?.targetRequests === 0
      && authenticatedLifecycleSpineAdmissionResult.adversarial
        ?.duplicateForgeInputRefused === true
      && authenticatedLifecycleSpineAdmissionResult.adversarial
        ?.crossAccountSourceRefused === true
      && authenticatedLifecycleSpineAdmissionResult.adversarial
        ?.signedEnvelopeTamperRefused === true
      && authenticatedLifecycleSpineAdmissionResult.adversarial
        ?.legacyExplicitBindingCliPreserved === true
      && authenticatedLifecycleSpineAdmissionResult.adversarial
        ?.unrepresentableFlowOrSecuritySemanticsRefused === true
      && authenticatedLifecycleSpineAdmissionResult.adversarial
        ?.unrepresentableUrlBindingSemanticsRefused === true
      && authenticatedLifecycleSpineAdmissionResult.adversarial
        ?.mappedUrlValueFlowNotClaimed === true
      && authenticatedLifecycleSpineAdmissionResult.adversarial
        ?.crossTrustedKeySignerLineageRefused === true
      && authenticatedLifecycleSpineAdmissionResult.adversarial
        ?.ambiguousOperationAliasRefused === true
      && authenticatedLifecycleSpineAdmissionResult.adversarial
        ?.excessiveSourceListRefusedBeforeLoad === true
      && authenticatedLifecycleSpineAdmissionResult.focusedTests?.passed === 1
      && authenticatedLifecycleSpineAdmissionResult.focusedTests?.skipped === 16
      && authenticatedLifecycleSpineAdmissionResult.focusedTests?.failed === 0
      && authenticatedLifecycleSpineAdmissionResult.boundary?.realOriginQualified === false
      && authenticatedLifecycleSpineAdmissionResult.boundary?.independentlyOperatedRealTasks === 0
      && authenticatedLifecycleSpineAdmissionResult.boundary?.dispatchAuthority === false
      && authenticatedLifecycleSpineAdmissionResult.boundary?.capabilityAuthority === false
      && authenticatedLifecycleSpineAdmissionResult.boundary?.promotionAuthority === false
      && authenticatedLifecycleSpineAdmissionResult.boundary?.warmInstallationAuthority === false
      && authenticatedLifecycleSpineAdmissionResult.boundary?.mayProceedToLiveShadow === false
      && authenticatedLifecycleSpineAdmissionResult.boundary?.liveShadowAuthority === false,
    r44g_e_b5i1b1_authenticated_request_value_flow_passed:
      authenticatedRequestValueFlowResult.schema
        === 'apc-exp151-authenticated-request-value-flow-result.v1'
      && authenticatedRequestValueFlowResult.revision === 'R44G-E-B5I1B1-C3'
      && authenticatedRequestValueFlowResult.status === 'passed'
      && authenticatedRequestValueFlowResult.admission?.installedCliExercised === true
      && authenticatedRequestValueFlowResult.admission?.independentAuthenticatedSources === 2
      && authenticatedRequestValueFlowResult.admission?.mappedLifecycleRequestsPerSource === 6
      && authenticatedRequestValueFlowResult.admission
        ?.responseToArgumentAdaptationsPerSource === 3
      && authenticatedRequestValueFlowResult.admission
        ?.valueFlowSemanticsExactAcrossSources === true
      && authenticatedRequestValueFlowResult.admission?.directArgumentBindingsCompared === true
      && authenticatedRequestValueFlowResult.admission
        ?.priorSettlementEqualitiesCompared === true
      && authenticatedRequestValueFlowResult.admission
        ?.currentFreshGuardEqualitiesCompared === true
      && authenticatedRequestValueFlowResult.admission?.uriComponentCodecSemantics
        === 'ecmascript_encodeURIComponent'
      && authenticatedRequestValueFlowResult.admission?.jsonSemanticTreeCompared === true
      && authenticatedRequestValueFlowResult.admission?.requestBodyBytesCompared === false
      && authenticatedRequestValueFlowResult.admission
        ?.implicitTransportHeadersCompared === false
      && authenticatedRequestValueFlowResult.admission
        ?.responseSourceCausalityCompared === false
      && authenticatedRequestValueFlowResult.admission
        ?.securityMaterializationCompared === false
      && authenticatedRequestValueFlowResult.admission?.mappingAuthority === true
      && authenticatedRequestValueFlowResult.admission?.mappingAuthorityScope
        === 'typed_request_value_flow_only'
      && authenticatedRequestValueFlowResult.admission
        ?.liveShadowPreconditionsSatisfiedAtCompilation === true
      && authenticatedRequestValueFlowResult.admission
        ?.requiresFreshLiveShadowAdmission === true
      && authenticatedRequestValueFlowResult.admission?.targetRequests === 0
      && authenticatedRequestValueFlowResult.hardenedComponents
        ?.localeDependentProofOrdering === false
      && authenticatedRequestValueFlowResult.adversarial?.unboundFormalRefused === true
      && authenticatedRequestValueFlowResult.adversarial?.swappedFormalRefused === true
      && authenticatedRequestValueFlowResult.adversarial?.unusedFormalRefused === true
      && authenticatedRequestValueFlowResult.adversarial
        ?.indirectConflictingAnchorRefused === true
      && authenticatedRequestValueFlowResult.adversarial?.unavailableResponseRefused === true
      && authenticatedRequestValueFlowResult.adversarial?.userinfoUrlRefused === true
      && authenticatedRequestValueFlowResult.adversarial?.fragmentUrlRefused === true
      && authenticatedRequestValueFlowResult.adversarial
        ?.expiredArtifactRequiresFreshAdmission === true
      && authenticatedRequestValueFlowResult.adversarial
        ?.omittedOrExtraProofRefused === true
      && authenticatedRequestValueFlowResult.adversarial?.swappedProofRefused === true
      && authenticatedRequestValueFlowResult.adversarial
        ?.oversizedDsseFieldsRefusedBeforeDecode === true
      && authenticatedRequestValueFlowResult.focusedTests?.passed === 7
      && authenticatedRequestValueFlowResult.focusedTests?.skipped === 16
      && authenticatedRequestValueFlowResult.focusedTests?.failed === 0
      && authenticatedRequestValueFlowResult.boundary?.numericLoopbackConformance === true
      && authenticatedRequestValueFlowResult.boundary?.realOriginQualified === false
      && authenticatedRequestValueFlowResult.boundary?.independentlyOperatedRealTasks === 0
      && authenticatedRequestValueFlowResult.boundary?.liveShadowAuthority === false
      && authenticatedRequestValueFlowResult.boundary?.dispatchAuthority === false
      && authenticatedRequestValueFlowResult.boundary?.capabilityAuthority === false
      && authenticatedRequestValueFlowResult.boundary?.promotionAuthority === false
      && authenticatedRequestValueFlowResult.boundary?.warmInstallationAuthority === false,
    r44g_e_b5i1b1_broker_account_equivalence_passed:
      brokerAccountEquivalenceResult.schema
        === 'apc-exp152-broker-account-equivalence-result.v1'
      && brokerAccountEquivalenceResult.revision === 'R44G-E-B5I1B1-D0'
      && brokerAccountEquivalenceResult.status === 'passed'
      && brokerAccountEquivalenceResult.admission?.installedCliExercised === true
      && brokerAccountEquivalenceResult.admission?.additiveC2AndC3V2 === true
      && brokerAccountEquivalenceResult.admission
        ?.legacyNullAndOmittedByteIdentical === true
      && brokerAccountEquivalenceResult.admission
        ?.legacyV1PreD0SourceBodyPreserved === true
      && brokerAccountEquivalenceResult.admission?.legacyBaselineCommit === '5f934fd'
      && brokerAccountEquivalenceResult.admission?.directPairAttestations === 2
      && brokerAccountEquivalenceResult.admission?.authenticatedSources === 2
      && brokerAccountEquivalenceResult.admission?.lifecycleRuns === 2
      && brokerAccountEquivalenceResult.admission
        ?.brokerPrivateExactPrincipalBytesMatch === true
      && brokerAccountEquivalenceResult.admission?.identityObservationRequests === 0
      && brokerAccountEquivalenceResult.admission
        ?.identityObservationDigestsIncluded === true
      && brokerAccountEquivalenceResult.admission
        ?.principalAcquisitionReceiptsVerified === false
      && brokerAccountEquivalenceResult.admission
        ?.callerOwnedPrincipalZeroizationVerified === false
      && brokerAccountEquivalenceResult.admission?.accountCommitmentsRewritten === false
      && brokerAccountEquivalenceResult.admission?.transitiveClosureAccepted === false
      && brokerAccountEquivalenceResult.admission?.tupleOrderInvariant === true
      && brokerAccountEquivalenceResult.admission?.installedCliSemanticsEquivalent === true
      && brokerAccountEquivalenceResult.admission?.securityMaterializationCompared === false
      && brokerAccountEquivalenceResult.admission?.targetRequests === 0
      && brokerAccountEquivalenceResult.trust?.brokerSignerSeparateFromApcSigner === true
      && brokerAccountEquivalenceResult.trust
        ?.fixedPasswdHomeOwnerModeCheckedTrustRoot === true
      && brokerAccountEquivalenceResult.trust
        ?.callerSuppliedProductionTrustPathAccepted === false
      && brokerAccountEquivalenceResult.trust
        ?.numericLoopbackConformanceTrustOverride === true
      && brokerAccountEquivalenceResult.trust
        ?.homeEnvironmentTrustSubstitutionRefused === true
      && brokerAccountEquivalenceResult.trust?.exactEd25519SpkiPinned === true
      && brokerAccountEquivalenceResult.trust
        ?.stableDoubleReadAndMetadataCheck === true
      && brokerAccountEquivalenceResult.trust?.hardLinkAccepted === false
      && brokerAccountEquivalenceResult.trust
        ?.sameUidHostileFilesystemBoundary === false
      && brokerAccountEquivalenceResult.adversarial?.unequalPrivatePrincipalsRefused === true
      && brokerAccountEquivalenceResult.adversarial?.pairSwapRefused === true
      && brokerAccountEquivalenceResult.adversarial?.mismatchWithoutProofRefused === true
      && brokerAccountEquivalenceResult.adversarial?.ordinaryApcSignerAsBrokerRefused === true
      && brokerAccountEquivalenceResult.adversarial?.foreignIssuerRefused === true
      && brokerAccountEquivalenceResult.adversarial?.unsafeTrustModeRefused === true
      && brokerAccountEquivalenceResult.adversarial?.finalPathSymlinkRefused === true
      && brokerAccountEquivalenceResult.adversarial?.hardLinkRefused === true
      && brokerAccountEquivalenceResult.adversarial
        ?.homeEnvironmentTrustSubstitutionRefused === true
      && brokerAccountEquivalenceResult.adversarial?.privatePrincipalAbsent === true
      && brokerAccountEquivalenceResult.focusedTests?.passed === 8
      && brokerAccountEquivalenceResult.focusedTests?.failed === 0
      && brokerAccountEquivalenceResult.boundary?.brokerIssuanceCommandIntegrated === false
      && brokerAccountEquivalenceResult.boundary
        ?.brokerPrincipalAcquisitionIntegrated === false
      && brokerAccountEquivalenceResult.boundary
        ?.operationalBrokerTrustChannelIntegrated === false
      && brokerAccountEquivalenceResult.boundary?.securityIntentErasureProved === false
      && brokerAccountEquivalenceResult.boundary?.durablePhaseSecurityEvidence === false
      && brokerAccountEquivalenceResult.boundary?.authenticatedPrePostSourceSandwich === false
      && brokerAccountEquivalenceResult.boundary?.realOriginQualified === false
      && brokerAccountEquivalenceResult.boundary?.liveShadowAuthority === false
      && brokerAccountEquivalenceResult.boundary?.dispatchAuthority === false
      && brokerAccountEquivalenceResult.boundary?.capabilityAuthority === false
      && brokerAccountEquivalenceResult.boundary?.promotionAuthority === false
      && brokerAccountEquivalenceResult.boundary?.warmInstallationAuthority === false,
    r44g_e_b5i1b1_d1a_security_split_materialization_passed:
      applicationSecuritySplitMaterializationResult.schema
        === 'apc-exp153-application-security-split-materialization-result.v1'
      && applicationSecuritySplitMaterializationResult.revision === 'R44G-E-B5I1B1-D1a'
      && applicationSecuritySplitMaterializationResult.status === 'passed'
      && applicationSecuritySplitMaterializationResult.proof?.coldCandidateJoined === true
      && applicationSecuritySplitMaterializationResult.proof
        ?.directBearerCandidateShapeJoined === true
      && applicationSecuritySplitMaterializationResult.proof?.distinctSignerRolesJoined === true
      && applicationSecuritySplitMaterializationResult.proof?.compilerLineageSigned === true
      && applicationSecuritySplitMaterializationResult.proof?.sameLiveSession === true
      && applicationSecuritySplitMaterializationResult.proof?.baseGraphRequestBound === true
      && applicationSecuritySplitMaterializationResult.proof?.exactExecutionRequestBound === true
      && applicationSecuritySplitMaterializationResult.proof
        ?.providerIdempotencyAugmentationProved === true
      && applicationSecuritySplitMaterializationResult.proof?.engineJobAttestationSigned === true
      && applicationSecuritySplitMaterializationResult.proof?.d1TargetRequests === 0
      && applicationSecuritySplitMaterializationResult.proof?.d1MutationDispatches === 0
      && applicationSecuritySplitMaterializationResult.adversarial
        ?.staleColdArtifactBytesRefusedBeforeBrokerPreflight === true
      && applicationSecuritySplitMaterializationResult.adversarial
        ?.exactAttestedRequestBoundAtBothBrokerLayers === true
      && applicationSecuritySplitMaterializationResult.adversarial
        ?.callerBodyMutationIsolated === true
      && applicationSecuritySplitMaterializationResult.adversarial
        ?.pendingAndConsumedDispatchRefusedAtBothBrokerLayers === true
      && applicationSecuritySplitMaterializationResult.compatibility
        ?.matureBrokerActionRegressionPassed === true
      && applicationSecuritySplitMaterializationResult.boundary
        ?.syntheticConformanceOrigin === true
      && applicationSecuritySplitMaterializationResult.boundary
        ?.coldSourceExtractionReexecuted === false
      && applicationSecuritySplitMaterializationResult.boundary?.bearerOnlyD1a === true
      && applicationSecuritySplitMaterializationResult.boundary?.cookieTransportModeled === false
      && applicationSecuritySplitMaterializationResult.boundary
        ?.freshProcessCompilerLineageIntegrated === false
      && applicationSecuritySplitMaterializationResult.boundary?.installedCliIntegrated === false
      && applicationSecuritySplitMaterializationResult.boundary?.dispatchRequiresJoin === false
      && applicationSecuritySplitMaterializationResult.boundary?.realOriginQualified === false
      && applicationSecuritySplitMaterializationResult.boundary?.dispatchAuthority === false
      && applicationSecuritySplitMaterializationResult.boundary?.capabilityAuthority === false
      && applicationSecuritySplitMaterializationResult.boundary?.promotionAuthority === false
      && applicationSecuritySplitMaterializationResult.boundary
        ?.warmInstallationAuthority === false
      && applicationSecuritySplitMaterializationResult.focusedTests?.d1Passed === 10
      && applicationSecuritySplitMaterializationResult.focusedTests?.matureRegressionPassed === 33
      && applicationSecuritySplitMaterializationResult.focusedTests?.failed === 0,
    r44g_e_b5i1b1_d1b_ambient_cookie_lineage_passed:
      applicationAmbientCookieLineageResult.schema
        === 'apc-exp154-ambient-cookie-lineage-result.v1'
      && applicationAmbientCookieLineageResult.revision === 'R44G-E-B5I1B1-D1b'
      && applicationAmbientCookieLineageResult.status === 'passed'
      && applicationAmbientCookieLineageResult.proof
        ?.shippedAmbientFetchSourceReplayed === true
      && applicationAmbientCookieLineageResult.proof
        ?.postSecurityColdSeedAndForgeJoined === true
      && applicationAmbientCookieLineageResult.proof?.exactCookieSnapshots === 1
      && applicationAmbientCookieLineageResult.proof?.compilerLineageV2Signed === true
      && applicationAmbientCookieLineageResult.proof?.jobAttestationV2Signed === true
      && applicationAmbientCookieLineageResult.proof?.splitJoinV2Signed === true
      && applicationAmbientCookieLineageResult.proof
        ?.crossVersionSubstitutionRefused === true
      && applicationAmbientCookieLineageResult.proof
        ?.attestationJoinTargetRequests === 0
      && applicationAmbientCookieLineageResult.proof?.mutationDispatches === 0
      && applicationAmbientCookieLineageResult.proof?.dispatchAuthority === false
      && applicationAmbientCookieLineageResult.compatibility
        ?.bearerD1aStillV1AndGreen === true
      && applicationAmbientCookieLineageResult.compatibility
        ?.genericMaterialSetPrimitiveRemainsV1 === true
      && applicationAmbientCookieLineageResult.adversarial
        ?.computedDynamicImportRefused === true
      && applicationAmbientCookieLineageResult.adversarial
        ?.unacquiredLiteralDynamicImportRefused === true
      && applicationAmbientCookieLineageResult.adversarial
        ?.acquiredLiteralDynamicImportAdmitted === true
      && applicationAmbientCookieLineageResult.adversarial
        ?.mixedBearerAmbientReceiptRefused === true
      && applicationAmbientCookieLineageResult.adversarial
        ?.correctlyResignedLineageVersionSwapRefused === true
      && applicationAmbientCookieLineageResult.adversarial
        ?.correctlyResignedJobVersionSwapRefused === true
      && applicationAmbientCookieLineageResult.adversarial
        ?.staleCookieSnapshotReuseRefused === true
      && applicationAmbientCookieLineageResult.adversarial
        ?.terminalAttestationCannotRearm === true
      && applicationAmbientCookieLineageResult.adversarial
        ?.freshnessRemainsD1cGated === true
      && applicationAmbientCookieLineageResult.adversarial
        ?.privateCookieValueAndBareHashAbsent === true
      && applicationAmbientCookieLineageResult.boundary
        ?.syntheticConformanceOrigin === true
      && applicationAmbientCookieLineageResult.boundary?.mandatoryBeforeReadbackGets === 1
      && applicationAmbientCookieLineageResult.boundary?.ambientDispatchImplemented === false
      && applicationAmbientCookieLineageResult.boundary
        ?.exactDispatchSnapshotLeaseImplemented === false
      && applicationAmbientCookieLineageResult.boundary?.wireBytesCompared === false
      && applicationAmbientCookieLineageResult.boundary?.realOriginQualified === false
      && applicationAmbientCookieLineageResult.boundary?.dispatchAuthority === false
      && applicationAmbientCookieLineageResult.focusedTests?.passed === 105
      && applicationAmbientCookieLineageResult.focusedTests?.failed === 0,
    r44g_e_b5i1b1_d1c_ambient_cookie_dispatch_passed:
      applicationAmbientCookieDispatchResult.schema
        === 'apc-exp155-ambient-cookie-dispatch-result.v1'
      && applicationAmbientCookieDispatchResult.revision === 'R44G-E-B5I1B1-D1c'
      && applicationAmbientCookieDispatchResult.status === 'passed'
      && applicationAmbientCookieDispatchResult.proof
        ?.realCompilerPipelineReexecuted === true
      && applicationAmbientCookieDispatchResult.proof
        ?.shippedAmbientFetchSourceReplayed === true
      && applicationAmbientCookieDispatchResult.proof?.compilerLineageV2Signed === true
      && applicationAmbientCookieDispatchResult.proof?.jobAttestationV2Signed === true
      && applicationAmbientCookieDispatchResult.proof?.splitJoinV2Signed === true
      && applicationAmbientCookieDispatchResult.proof?.attestationCookieSnapshots === 1
      && applicationAmbientCookieDispatchResult.proof?.dispatchCookieSnapshots === 1
      && applicationAmbientCookieDispatchResult.proof
        ?.getCookieStringReadsDuringLeaseSend === 0
      && applicationAmbientCookieDispatchResult.proof
        ?.exactRfc6265DuplicatePathOrdering === true
      && applicationAmbientCookieDispatchResult.proof?.callerBodyMutationIsolated === true
      && applicationAmbientCookieDispatchResult.proof?.callerHeaderMutationIsolated === true
      && applicationAmbientCookieDispatchResult.proof?.concurrentCookieReadersRefused === 3
      && applicationAmbientCookieDispatchResult.proof?.mutationDispatches === 1
      && applicationAmbientCookieDispatchResult.proof?.independentReadback === 'effect'
      && applicationAmbientCookieDispatchResult.proof?.terminalResumeRequests === 0
      && applicationAmbientCookieDispatchResult.proof?.verifiedSettlement === true
      && applicationAmbientCookieDispatchResult.proof
        ?.d1bEngineAttestationRequired === true
      && applicationAmbientCookieDispatchResult.proof
        ?.approvalBeforeAggregateJoinRefused === true
      && applicationAmbientCookieDispatchResult.proof
        ?.aggregateJoinDigestDurable === true
      && applicationAmbientCookieDispatchResult.proof
        ?.aggregateJoinPendingOvertakeRefused === true
      && applicationAmbientCookieDispatchResult.proof
        ?.aggregateJoinReplayRefused === true
      && applicationAmbientCookieDispatchResult.proof
        ?.callerJoinMutationIsolated === true
      && applicationAmbientCookieDispatchResult.proof
        ?.verifiedActionRuntimeDispatchAuthority === true
      && applicationAmbientCookieDispatchResult.proof
        ?.atomicSettlementCommitAndReplay === true
      && applicationAmbientCookieDispatchResult.proof
        ?.durableOutcomeImportWithoutTargetIo === true
      && applicationAmbientCookieDispatchResult.proof
        ?.settlementFinalizationSecurityPreflights === 0
      && applicationAmbientCookieDispatchResult.adversarial
        ?.requestSubstitutionRefusedBeforeTraffic === true
      && applicationAmbientCookieDispatchResult.adversarial?.substitutedLeaseBurned === true
      && applicationAmbientCookieDispatchResult.adversarial
        ?.lowerLayerSubstitutionVariantsBurned === 4
      && applicationAmbientCookieDispatchResult.adversarial
        ?.revalidationReplayBurnsExistingLease === true
      && applicationAmbientCookieDispatchResult.adversarial
        ?.malformedRevalidationConsumesBinding === true
      && applicationAmbientCookieDispatchResult.adversarial
        ?.boundLayerSubstitutionBurnsLease === true
      && applicationAmbientCookieDispatchResult.adversarial
        ?.exactReplayAfterBoundSubstitutionRefused === true
      && applicationAmbientCookieDispatchResult.adversarial
        ?.dispatchWithoutLeaseRefused === true
      && applicationAmbientCookieDispatchResult.adversarial
        ?.consumedBindingCannotRearm === true
      && applicationAmbientCookieDispatchResult.adversarial
        ?.replayRefusedWithoutTraffic === true
      && applicationAmbientCookieDispatchResult.adversarial
        ?.cookieRotationRefusedBeforeTraffic === true
      && applicationAmbientCookieDispatchResult.adversarial
        ?.rotatedCookieValueAndBareHashAbsent === true
      && applicationAmbientCookieDispatchResult.adversarial
        ?.closeDuringSnapshotRefused === true
      && applicationAmbientCookieDispatchResult.adversarial
        ?.pendingSnapshotCancellationHonored === true
      && applicationAmbientCookieDispatchResult.adversarial
        ?.closeAfterReservationRefused === true
      && applicationAmbientCookieDispatchResult.adversarial
        ?.preNetworkRefusalBurnsLease === true
      && applicationAmbientCookieDispatchResult.adversarial
        ?.ambiguousNetworkLossBurnsLease === true
      && applicationAmbientCookieDispatchResult.adversarial
        ?.ambiguousAutomaticRedispatches === 0
      && applicationAmbientCookieDispatchResult.adversarial
        ?.inFlightCancellationRefused === true
      && applicationAmbientCookieDispatchResult.adversarial
        ?.concurrentLeaseWhileNetworkStartedRefused === true
      && applicationAmbientCookieDispatchResult.adversarial
        ?.approvalBeforeAttestationRefused === true
      && applicationAmbientCookieDispatchResult.adversarial
        ?.postIntentPreEffectLeaseCancelled === true
      && applicationAmbientCookieDispatchResult.adversarial
        ?.postReservationStateCheckLeaseCancelled === true
      && applicationAmbientCookieDispatchResult.adversarial
        ?.restartRecoveryReadbackOnly === true
      && applicationAmbientCookieDispatchResult.adversarial
        ?.automaticMutationRedispatches === 0
      && applicationAmbientCookieDispatchResult.boundary
        ?.numericLoopbackConformanceOrigin === true
      && applicationAmbientCookieDispatchResult.boundary?.ambientDispatchImplemented === true
      && applicationAmbientCookieDispatchResult.boundary
        ?.exactDispatchSnapshotLeaseImplemented === true
      && applicationAmbientCookieDispatchResult.boundary
        ?.dispatchRequiresD1bEngineAttestation === true
      && applicationAmbientCookieDispatchResult.boundary
        ?.signedAggregateJoinConsumedByDispatch === true
      && applicationAmbientCookieDispatchResult.boundary
        ?.inProcessVerifiedActionEngineIntegrated === true
      && applicationAmbientCookieDispatchResult.boundary
        ?.freshProcessMutationConsumptionIntegrated === false
      && applicationAmbientCookieDispatchResult.boundary?.installedCliIntegrated === false
      && applicationAmbientCookieDispatchResult.boundary?.wireBytesCompared === false
      && applicationAmbientCookieDispatchResult.boundary?.realOriginQualified === false
      && applicationAmbientCookieDispatchResult.boundary?.globalCapabilityAuthority === false
      && applicationAmbientCookieDispatchResult.boundary?.productionAuthority === false
      && applicationAmbientCookieDispatchResult.focusedTests?.passed === 84
      && applicationAmbientCookieDispatchResult.focusedTests?.failed === 0
      && applicationInstalledAmbientCookieDispatchResult.schema
        === 'apc-exp156-installed-ambient-cookie-dispatch-result.v1'
      && applicationInstalledAmbientCookieDispatchResult.revision
        === 'R44G-E-B5I1B1-D1C-BROKER'
      && applicationInstalledAmbientCookieDispatchResult.status === 'passed'
      && applicationInstalledAmbientCookieDispatchResult.proof
        ?.installedWrapper != null
      && recordedInstalledWrapper(applicationInstalledAmbientCookieDispatchResult.proof
        ?.installedWrapper)
      && applicationInstalledAmbientCookieDispatchResult.proof
        ?.detachedCoordinatorSurvivedLauncherExit === true
      && applicationInstalledAmbientCookieDispatchResult.proof
        ?.rendererlessMfaPauseContinued === true
      && applicationInstalledAmbientCookieDispatchResult.proof
        ?.signedAggregateJoinRequiredAndBound === true
      && JSON.stringify(applicationInstalledAmbientCookieDispatchResult.proof
        ?.operationalSequence) === JSON.stringify(['GET', 'POST', 'GET'])
      && JSON.stringify(applicationInstalledAmbientCookieDispatchResult.proof
        ?.anonymousReadCookies) === JSON.stringify(['', ''])
      && applicationInstalledAmbientCookieDispatchResult.proof
        ?.mutationDispatches === 1
      && applicationInstalledAmbientCookieDispatchResult.proof
        ?.independentReadback === 'effect'
      && applicationInstalledAmbientCookieDispatchResult.proof
        ?.terminalReplayRequests === 0
      && applicationInstalledAmbientCookieDispatchResult.proof
        ?.verifiedSettlement === true
      && applicationInstalledAmbientCookieDispatchResult.proof
        ?.secretValuesAndBareHashesAbsent === true
      && applicationInstalledAmbientCookieDispatchResult.proof
        ?.compilerReconciliationBeforeCredentialRead === true
      && applicationInstalledAmbientCookieDispatchResult.proof
        ?.detachedEvidenceTargetRequests === 0
      && applicationInstalledAmbientCookieDispatchResult.proof
        ?.exactSourceAccountBindingRefusedBeforeCredentialRead === true
      && applicationInstalledAmbientCookieDispatchResult.proof
        ?.crossAccountTargetRequests === 0
      && applicationInstalledAmbientCookieDispatchResult.proof
        ?.forgeExpiryClampsAggregateJoin === true
      && applicationInstalledAmbientCookieDispatchResult.proof
        ?.expiredJoinMutationDispatches === 0
      && applicationInstalledAmbientCookieDispatchResult.proof
        ?.atomicSettlementCommitAndReplay === true
      && applicationInstalledAmbientCookieDispatchResult.proof
        ?.durableOutcomeImportWithoutTargetIo === true
      && applicationInstalledAmbientCookieDispatchResult.proof
        ?.settlementFinalizationSecurityPreflights === 0
      && applicationInstalledAmbientCookieDispatchResult.proof
        ?.lifecycleProjectionRecoveryCasesPassed === 3
      && applicationInstalledAmbientCookieDispatchResult.proof
        ?.fixedBrokerGrammarTestsPassed === 2
      && applicationInstalledAmbientCookieDispatchResult.proof
        ?.fullBrokerTestsPassed === 13
      && applicationInstalledAmbientCookieDispatchResult.proof
        ?.signedBrokerBundleVerified === true
      && applicationInstalledAmbientCookieDispatchResult.proof
        ?.installedBrokerArtifactHashesCurrent === true
      && applicationInstalledAmbientCookieDispatchResult.boundary
        ?.numericLoopbackConformanceOrigin === true
      && applicationInstalledAmbientCookieDispatchResult.boundary
        ?.installedCliIntegrated === true
      && applicationInstalledAmbientCookieDispatchResult.boundary
        ?.detachedCoordinatorIntegrated === true
      && applicationInstalledAmbientCookieDispatchResult.boundary
        ?.signedAggregateJoinConsumedByDispatch === true
      && applicationInstalledAmbientCookieDispatchResult.boundary
        ?.compilerEvidenceValidatedBeforeCredentialConsumption === true
      && applicationInstalledAmbientCookieDispatchResult.boundary
        ?.fetchCredentialModesBoundEndToEnd === true
      && applicationInstalledAmbientCookieDispatchResult.boundary
        ?.ownerRestartMutationReconstruction === false
      && applicationInstalledAmbientCookieDispatchResult.boundary
        ?.restartRecoveryReadbackOnly === true
      && applicationInstalledAmbientCookieDispatchResult.boundary
        ?.postReadbackSettlementImportTargetRequests === 0
      && applicationInstalledAmbientCookieDispatchResult.boundary
        ?.authenticatedPrivateProjectionRestartSeamless === false
      && applicationInstalledAmbientCookieDispatchResult.boundary
        ?.fixedKeeVaultColdJobGrammarSourceAndSignedInstallIntegrated === true
      && applicationInstalledAmbientCookieDispatchResult.boundary
        ?.brokerToApcColdJobExecuted === false
      && applicationInstalledAmbientCookieDispatchResult.boundary
        ?.productionKeeVaultColdJobEndToEndQualified === false
      && applicationInstalledAmbientCookieDispatchResult.boundary
        ?.wireBytesCompared === false
      && applicationInstalledAmbientCookieDispatchResult.boundary
        ?.realOriginQualified === false
      && applicationInstalledAmbientCookieDispatchResult.boundary
        ?.globalCapabilityAuthority === false
      && applicationInstalledAmbientCookieDispatchResult.boundary
        ?.productionAuthority === false
      && applicationInstalledAmbientCookieDispatchResult.focusedTests
        ?.installedPassed === 3
      && applicationInstalledAmbientCookieDispatchResult.focusedTests
        ?.freshnessPassed === 2
      && applicationInstalledAmbientCookieDispatchResult.focusedTests
        ?.aggregateJoinAndRecoveryPassed === 15
      && applicationInstalledAmbientCookieDispatchResult.focusedTests
        ?.lifecycleProjectionRecoveryPassed === 3
      && applicationInstalledAmbientCookieDispatchResult.focusedTests
        ?.brokerGrammarPassed === 2
      && applicationInstalledAmbientCookieDispatchResult.focusedTests
        ?.brokerFullSuitePassed === 13
      && applicationInstalledAmbientCookieDispatchResult.focusedTests?.failed === 0,
    r44g_e_b5i1b1_d2_durable_phase_security_evidence_passed:
      applicationDurablePhaseSecurityResult.schema
        === 'apc-exp157-durable-phase-security-evidence-result.v1'
      && applicationDurablePhaseSecurityResult.revision
        === 'R44G-E-B5I1B1-D2-DURABLE-PHASE-SECURITY'
      && applicationDurablePhaseSecurityResult.status === 'passed'
      && applicationDurablePhaseSecurityResult.proof
        ?.installedWrapper != null
      && recordedInstalledWrapper(applicationDurablePhaseSecurityResult.proof
        ?.installedWrapper)
      && applicationDurablePhaseSecurityResult.proof
        ?.signedPhaseIntentPersistedBeforeDispatch === true
      && applicationDurablePhaseSecurityResult.proof
        ?.phaseIntentAtomicWithAttemptIntent === true
      && applicationDurablePhaseSecurityResult.proof
        ?.exactRequestAttemptApprovalAndSecurityBindingJoined === true
      && applicationDurablePhaseSecurityResult.proof
        ?.ambientAggregateJoinAndOneUseLeaseFreshnessBound === true
      && applicationDurablePhaseSecurityResult.proof
        ?.bearerLiveOwnershipAndFreshnessBound === true
      && applicationDurablePhaseSecurityResult.proof
        ?.signedSettlementClosesEvidenceLoopRoot === true
      && applicationDurablePhaseSecurityResult.proof
        ?.phaseDigestsRepeatedThroughDurableLifecycle === true
      && applicationDurablePhaseSecurityResult.proof
        ?.missingOrSubstitutedEvidenceRefusedBeforeReadback === true
      && applicationDurablePhaseSecurityResult.proof
        ?.splitRecoveryReadbackOnly === true
      && applicationDurablePhaseSecurityResult.proof
        ?.preCommitRecoveryOneSafeReadback === true
      && applicationDurablePhaseSecurityResult.proof
        ?.postCommitReplayTargetRequests === 0
      && applicationDurablePhaseSecurityResult.proof?.mutationDispatches === 1
      && applicationDurablePhaseSecurityResult.proof?.independentReadback === 'effect'
      && applicationDurablePhaseSecurityResult.proof?.terminalReplayRequests === 0
      && applicationDurablePhaseSecurityResult.proof?.verifiedSettlement === true
      && applicationDurablePhaseSecurityResult.proof
        ?.secretValuesAndBareHashesAbsent === true
      && applicationDurablePhaseSecurityResult.boundary
        ?.numericLoopbackConformanceOrigin === true
      && applicationDurablePhaseSecurityResult.boundary?.installedCliIntegrated === true
      && applicationDurablePhaseSecurityResult.boundary
        ?.durablePhaseIntentIntegrated === true
      && applicationDurablePhaseSecurityResult.boundary
        ?.durablePhaseSettlementIntegrated === true
      && applicationDurablePhaseSecurityResult.boundary
        ?.ambientCookieRecipeExercisedEndToEnd === true
      && applicationDurablePhaseSecurityResult.boundary
        ?.bearerRecipeExercisedEndToEnd === true
      && applicationDurablePhaseSecurityResult.boundary
        ?.cookieEchoRecipeExercisedEndToEnd === false
      && applicationDurablePhaseSecurityResult.boundary
        ?.documentTokenRecipeExercisedEndToEnd === false
      && applicationDurablePhaseSecurityResult.boundary
        ?.authenticatedSourceSandwichIntegrated === false
      && applicationDurablePhaseSecurityResult.boundary?.wireBytesCompared === false
      && applicationDurablePhaseSecurityResult.boundary?.realOriginQualified === false
      && applicationDurablePhaseSecurityResult.boundary
        ?.globalCapabilityAuthority === false
      && applicationDurablePhaseSecurityResult.boundary?.productionAuthority === false
      && applicationDurablePhaseSecurityResult.focusedTests?.totalPassed === 9
      && applicationDurablePhaseSecurityResult.focusedTests?.failed === 0,
    r44g_e_b5i1b1_d3a_authenticated_source_sandwich_passed:
      authenticatedSourceSandwichResult.schema
        === 'apc-exp158-authenticated-source-sandwich-result.v1'
      && authenticatedSourceSandwichResult.revision
        === 'R44G-E-B5I1B1-D3A-AUTHENTICATED-SOURCE-SANDWICH'
      && authenticatedSourceSandwichResult.status === 'passed'
      && authenticatedSourceSandwichResult.proof?.realLifecycleExecuted === true
      && authenticatedSourceSandwichResult.proof
        ?.preAcceptedBeforeFirstMutationIntent === true
      && authenticatedSourceSandwichResult.proof
        ?.mutationIntentsAtomicallyChronologized === 2
      && authenticatedSourceSandwichResult.proof
        ?.cleanupAbsenceAtomicallyChronologized === true
      && authenticatedSourceSandwichResult.proof
        ?.postAcceptedAfterCleanupAbsence === true
      && authenticatedSourceSandwichResult.proof?.chronologyDigestChained === true
      && authenticatedSourceSandwichResult.proof
        ?.exactSourceAndProtocolProjectionMatched === true
      && authenticatedSourceSandwichResult.proof
        ?.exactCompilerProtocolToLifecycleMappingMatched === true
      && authenticatedSourceSandwichResult.proof?.evidenceLoopRootsBound === 2
      && authenticatedSourceSandwichResult.proof?.earlyPostRefused === true
      && authenticatedSourceSandwichResult.proof?.sourceDriftRefused === true
      && authenticatedSourceSandwichResult.proof?.latePreRefused === true
      && authenticatedSourceSandwichResult.proof?.duplicateClosureRefused === true
      && authenticatedSourceSandwichResult.proof?.chronologyTamperRefused === true
      && authenticatedSourceSandwichResult.boundary
        ?.sourceProtocolSandwichComplete === true
      && authenticatedSourceSandwichResult.boundary
        ?.securityProjectionSandwichComplete === false
      && authenticatedSourceSandwichResult.boundary
        ?.valueFlowProjectionSandwichComplete === false
      && authenticatedSourceSandwichResult.boundary
        ?.installedFreshCaptureComplete === false
      && authenticatedSourceSandwichResult.boundary?.completeD3 === false
      && authenticatedSourceSandwichResult.boundary?.realOriginQualified === false
      && authenticatedSourceSandwichResult.boundary?.dispatchAuthority === false
      && authenticatedSourceSandwichResult.boundary?.capabilityAuthority === false
      && authenticatedSourceSandwichResult.boundary?.promotionAuthority === false
      && authenticatedSourceSandwichResult.boundary
        ?.warmInstallationAuthority === false
      && authenticatedSourceSandwichResult.focusedTests?.totalPassed === 4
      && authenticatedSourceSandwichResult.focusedTests?.failed === 0,
    r44g_e_b5i1b1_d3b_phase_projection_join_passed:
      authenticatedSourceSecurityClosureResult.schema
        === 'apc-exp159-authenticated-source-security-closure-result.v1'
      && authenticatedSourceSecurityClosureResult.revision
        === 'R44G-E-B5I1B1-D3B-PHASE-PROJECTION-JOIN'
      && authenticatedSourceSecurityClosureResult.status === 'passed'
      && authenticatedSourceSecurityClosureResult.proof?.realLifecycleExecuted === true
      && authenticatedSourceSecurityClosureResult.proof?.phaseFamily
        === 'public_authority_absent'
      && authenticatedSourceSecurityClosureResult.proof?.lifecycleChildrenClosed === 2
      && authenticatedSourceSecurityClosureResult.proof
        ?.c3PhaseProjectionBoundPerChild === true
      && authenticatedSourceSecurityClosureResult.proof
        ?.explicitRequestAuthorityComparedAbsent === true
      && authenticatedSourceSecurityClosureResult.proof
        ?.implicitTransportAuthorityComparedAbsent === true
      && authenticatedSourceSecurityClosureResult.proof
        ?.transportFreshnessTargetRequests === 0
      && authenticatedSourceSecurityClosureResult.proof
        ?.d2v2IntentAtomicWithAttemptIntent === true
      && authenticatedSourceSecurityClosureResult.proof
        ?.d2v2SettlementAtomicWithEvidenceLoop === true
      && authenticatedSourceSecurityClosureResult.proof
        ?.mutationDispatchesPerSettledChild === 1
      && authenticatedSourceSecurityClosureResult.proof?.automaticRedispatch === false
      && authenticatedSourceSecurityClosureResult.proof
        ?.exactD3aSourceCandidateBound === true
      && authenticatedSourceSecurityClosureResult.proof
        ?.exactValueFlowAttestationSharedAcrossPhases === true
      && authenticatedSourceSecurityClosureResult.proof?.singleSignerLineage === true
      && authenticatedSourceSecurityClosureResult.proof
        ?.outerClosureChronologizedAfterD3aPost === true
      && authenticatedSourceSecurityClosureResult.proof
        ?.wrongPhaseRefusedBeforeGuardRequest === true
      && authenticatedSourceSecurityClosureResult.proof?.authorityTamperRefused === true
      && authenticatedSourceSecurityClosureResult.proof?.missingPhaseRefused === true
      && authenticatedSourceSecurityClosureResult.proof?.duplicateClosureRefused === true
      && authenticatedSourceSecurityClosureResult.proof
        ?.postIntentRecoveryMutationDispatches === 0
      && authenticatedSourceSecurityClosureResult.proof
        ?.postIntentRecoveryReadbacks === 1
      && authenticatedSourceSecurityClosureResult.proof?.outerClosureTargetRequests === 0
      && authenticatedSourceSecurityClosureResult.boundary
        ?.publicAuthorityAbsentFamilyComplete === true
      && authenticatedSourceSecurityClosureResult.boundary
        ?.brokerMaterializedFamilyComplete === false
      && authenticatedSourceSecurityClosureResult.boundary
        ?.sourceProtocolSandwichComplete === true
      && authenticatedSourceSecurityClosureResult.boundary
        ?.securityProjectionSandwichComplete === true
      && authenticatedSourceSecurityClosureResult.boundary
        ?.valueFlowProjectionSandwichComplete === true
      && authenticatedSourceSecurityClosureResult.boundary
        ?.installedFreshCaptureComplete === false
      && authenticatedSourceSecurityClosureResult.boundary?.completeD3 === false
      && authenticatedSourceSecurityClosureResult.boundary?.realOriginQualified === false
      && authenticatedSourceSecurityClosureResult.boundary?.dispatchAuthority === false
      && authenticatedSourceSecurityClosureResult.boundary?.capabilityAuthority === false
      && authenticatedSourceSecurityClosureResult.boundary?.promotionAuthority === false
      && authenticatedSourceSecurityClosureResult.boundary
        ?.warmInstallationAuthority === false
      && authenticatedSourceSecurityClosureResult.focusedTests
        ?.lifecycleAndClosurePassed === 1
      && authenticatedSourceSecurityClosureResult.focusedTests?.phaseRegressionPassed === 46
      && authenticatedSourceSecurityClosureResult.focusedTests?.totalPassed === 47
      && authenticatedSourceSecurityClosureResult.focusedTests?.failed === 0,
    r44g_e_b5i1b1_d3c_installed_fresh_capture_passed:
      authenticatedFreshCaptureResult.schema
        === 'apc-exp160-installed-authenticated-fresh-capture-result.v1'
      && authenticatedFreshCaptureResult.revision
        === 'R44G-E-B5I1B1-D3C-INSTALLED-FRESH-CAPTURE'
      && authenticatedFreshCaptureResult.status === 'passed'
      && authenticatedFreshCaptureResult.proof?.installedWrapper != null
      && recordedInstalledWrapper(authenticatedFreshCaptureResult.proof?.installedWrapper)
      && authenticatedFreshCaptureResult.proof?.installedCliExercised === true
      && authenticatedFreshCaptureResult.proof
        ?.brokerCredentialFdConsumedEphemerally === true
      && authenticatedFreshCaptureResult.proof?.oneLiveAuthenticatedOwner === true
      && authenticatedFreshCaptureResult.proof?.freshPreAndPostCapture === true
      && authenticatedFreshCaptureResult.proof
        ?.sourceCandidateCurrentMatchedC3 === true
      && authenticatedFreshCaptureResult.proof
        ?.publicOmitFetchContractReconciled === true
      && authenticatedFreshCaptureResult.proof
        ?.defaultAndCredentialBearingFetchRefused === true
      && authenticatedFreshCaptureResult.proof?.cookieFreeLifecycleChild === true
      && authenticatedFreshCaptureResult.proof?.lifecycleChildrenClosed === 2
      && authenticatedFreshCaptureResult.proof?.mutationDispatchesPerChild === 1
      && authenticatedFreshCaptureResult.proof?.independentReadbackPerChild === true
      && authenticatedFreshCaptureResult.proof?.cleanupTerminalAbsence === true
      && authenticatedFreshCaptureResult.proof?.d3aD3bD3cDurablyOrdered === true
      && authenticatedFreshCaptureResult.proof?.credentialReturned === false
      && authenticatedFreshCaptureResult.proof?.sessionExported === false
      && authenticatedFreshCaptureResult.proof
        ?.credentialCookieAndSessionValuesAbsentFromOutput === true
      && authenticatedFreshCaptureResult.proof?.targetCodeExecuted === false
      && authenticatedFreshCaptureResult.proof?.automaticRedispatch === false
      && authenticatedFreshCaptureResult.boundary
        ?.numericLoopbackConformanceOrigin === true
      && authenticatedFreshCaptureResult.boundary
        ?.publicAuthorityAbsentFamilyComplete === true
      && authenticatedFreshCaptureResult.boundary
        ?.brokerMaterializedFamilyComplete === false
      && authenticatedFreshCaptureResult.boundary
        ?.sourceProtocolSandwichComplete === true
      && authenticatedFreshCaptureResult.boundary
        ?.securityProjectionSandwichComplete === true
      && authenticatedFreshCaptureResult.boundary
        ?.valueFlowProjectionSandwichComplete === true
      && authenticatedFreshCaptureResult.boundary
        ?.installedFreshCaptureComplete === true
      && authenticatedFreshCaptureResult.boundary?.completeD3 === true
      && authenticatedFreshCaptureResult.boundary?.realOriginQualified === false
      && authenticatedFreshCaptureResult.boundary?.dispatchAuthority === false
      && authenticatedFreshCaptureResult.boundary?.capabilityAuthority === false
      && authenticatedFreshCaptureResult.boundary?.promotionAuthority === false
      && authenticatedFreshCaptureResult.boundary
        ?.warmInstallationAuthority === false
      && authenticatedFreshCaptureResult.boundary?.productionAuthority === false
      && authenticatedFreshCaptureResult.focusedTests?.installedLifecyclePassed === 1
      && authenticatedFreshCaptureResult.focusedTests
        ?.captureAndChildBoundaryPassed === 12
      && authenticatedFreshCaptureResult.focusedTests
        ?.publicOmitReconciliationPassed === 3
      && authenticatedFreshCaptureResult.focusedTests?.totalPassed === 16
      && authenticatedFreshCaptureResult.focusedTests?.failed === 0,
    r44g_e_b5i1b1_d3b2_installed_broker_d3_passed:
      brokerLifecycleValueFlowResult.schema
        === 'apc-exp162-broker-lifecycle-value-flow-result.v1'
      && brokerLifecycleValueFlowResult.revision
        === 'R44G-E-B5I1B1-D3B2-INSTALLED-BROKER-D3'
      && brokerLifecycleValueFlowResult.status === 'passed'
      && brokerLifecycleValueFlowResult.proof?.currentColdCandidateValidated === true
      && brokerLifecycleValueFlowResult.proof?.twoPhaseDeclaredLifecycleValidated === true
      && brokerLifecycleValueFlowResult.proof?.allSixTopologyMappingsCompared === true
      && brokerLifecycleValueFlowResult.proof?.bothSecurityBearingEffectsBrokerErased
        === true
      && brokerLifecycleValueFlowResult.proof?.signedOperationAttestations === 2
      && brokerLifecycleValueFlowResult.proof?.signedLifecycleAggregate === true
      && brokerLifecycleValueFlowResult.proof?.durableLifecycleAggregate === true
      && brokerLifecycleValueFlowResult.proof?.independentJournalRestartRead === true
      && brokerLifecycleValueFlowResult.proof?.oneAuthenticatedOwnerAcrossPhases === true
      && brokerLifecycleValueFlowResult.proof?.distinctExactApprovals === true
      && brokerLifecycleValueFlowResult.proof?.oneUseBrokerLeasePerEffect === true
      && brokerLifecycleValueFlowResult.proof?.runtimeBrokerMaterializedEffects === 2
      && brokerLifecycleValueFlowResult.proof?.everyChildHasSettledD2v1 === true
      && brokerLifecycleValueFlowResult.proof?.everyChildD2RestartValidated === true
      && brokerLifecycleValueFlowResult.proof?.authenticatedPrePostSourceAdmissions === 2
      && brokerLifecycleValueFlowResult.proof?.brokerD3ClosureDurable === true
      && brokerLifecycleValueFlowResult.proof?.installedFreshCaptureCoordinator === true
      && brokerLifecycleValueFlowResult.proof?.installedColdLifecycleCli === true
      && brokerLifecycleValueFlowResult.proof?.rawAuthorityValuesIncluded === false
      && brokerLifecycleValueFlowResult.proof?.targetRequestsDuringProof === 0
      && brokerLifecycleValueFlowResult.proof?.dispatchAuthority === false
      && brokerLifecycleValueFlowResult.falsification?.ordinaryC3SecuritySemanticsRefused
        === true
      && brokerLifecycleValueFlowResult.falsification?.missingCleanupErasureRefused
        === true
      && brokerLifecycleValueFlowResult.falsification?.wrongPhaseOperationRefused === true
      && brokerLifecycleValueFlowResult.falsification?.tamperedOperationAttestationRefused
        === true
      && brokerLifecycleValueFlowResult.falsification?.tamperedLifecycleAttestationRefused
        === true
      && brokerLifecycleValueFlowResult.falsification?.duplicateDurableAggregateRefused
        === true
      && brokerLifecycleValueFlowResult.falsification?.missingOperationClosureInputRefused
        === true
      && brokerLifecycleValueFlowResult.falsification?.duplicateBrokerD3ClosureRefused
        === true
      && brokerLifecycleValueFlowResult.falsification?.consumedAuthorityReceiptRearmRefused
        === true
      && brokerLifecycleValueFlowResult.hardenedComponents?.credentialStoreAdded === false
      && brokerLifecycleValueFlowResult.hardenedComponents?.executorAdded === false
      && brokerLifecycleValueFlowResult.hardenedComponents?.existingExecutorAdapted === true
      && brokerLifecycleValueFlowResult.boundary?.independentColdSourceAgreement === true
      && brokerLifecycleValueFlowResult.boundary?.brokerD3ClosureArtifact === true
      && brokerLifecycleValueFlowResult.boundary?.installedCliIntegrated === true
      && brokerLifecycleValueFlowResult.boundary?.completeD3B2 === true
      && brokerLifecycleValueFlowResult.boundary?.completeD3 === true
      && brokerLifecycleValueFlowResult.boundary?.realOriginQualified === false
      && brokerLifecycleValueFlowResult.boundary?.productionAuthority === false
      && brokerLifecycleValueFlowResult.measurements?.testsPassed === 1
      && brokerLifecycleValueFlowResult.measurements?.testsFailed === 0,
    r44g_e_b5i1b1_d4_qualification_gate_passed:
      authenticatedApplicationFamilyQualificationResult.schema
        === 'apc-exp163-authenticated-application-family-qualification-result.v1'
      && authenticatedApplicationFamilyQualificationResult.revision
        === 'R44G-E-B5I1B1-D4-QUALIFICATION-GATE'
      && authenticatedApplicationFamilyQualificationResult.status
        === 'passed_bounded_gate_real_trials_pending'
      && authenticatedApplicationFamilyQualificationResult.proof
        ?.publicHttpsColdLifecycleEntryCallable === true
      && authenticatedApplicationFamilyQualificationResult.proof
        ?.strictFreshJournalTrialLoader === true
      && authenticatedApplicationFamilyQualificationResult.proof
        ?.completeD3aD3bD3cRevalidation === true
      && authenticatedApplicationFamilyQualificationResult.proof
        ?.publicHttpsTransportWitnessRequired === true
      && authenticatedApplicationFamilyQualificationResult.proof
        ?.crossTrialExecutionIndependenceRequired === true
      && authenticatedApplicationFamilyQualificationResult.proof
        ?.signedQualificationOnlyAggregateCompiler === true
      && authenticatedApplicationFamilyQualificationResult.proof
        ?.fullValidatorRequiresFreshJournals === true
      && authenticatedApplicationFamilyQualificationResult.proof
        ?.installedQualifyFamilyCli === true
      && authenticatedApplicationFamilyQualificationResult.proof
        ?.targetRequestsDuringGateVerification === 0
      && authenticatedApplicationFamilyQualificationResult.proof
        ?.providerMutationsDuringGateVerification === 0
      && authenticatedApplicationFamilyQualificationResult.falsification
        ?.completeNumericLoopbackD3Refused === true
      && authenticatedApplicationFamilyQualificationResult.falsification
        ?.missingFreshJournalContextsRefused === true
      && authenticatedApplicationFamilyQualificationResult.boundary
        ?.realTrialsCompleted === 0
      && authenticatedApplicationFamilyQualificationResult.boundary
        ?.qualificationArtifactEmitted === false
      && authenticatedApplicationFamilyQualificationResult.boundary
        ?.realOriginQualified === false
      && authenticatedApplicationFamilyQualificationResult.boundary
        ?.dispatchAuthority === false
      && authenticatedApplicationFamilyQualificationResult.boundary
        ?.productionAuthority === false
      && authenticatedApplicationFamilyQualificationResult.measurements
        ?.focusedTestsPassed === 4
      && authenticatedApplicationFamilyQualificationResult.measurements
        ?.focusedTestsFailed === 0
      && authenticatedApplicationFamilyQualificationResult.measurements
        ?.repositoryTestsPassed === 646
      && authenticatedApplicationFamilyQualificationResult.measurements
        ?.repositoryTestsFailed === 0,
    r44g_e_b5i1b1_d3b3_first_family_plan_apply_passed:
      firstFamilyLifecycleAdmissionResult.schema
        === 'apc-exp164-first-family-lifecycle-admission-result.v1'
      && firstFamilyLifecycleAdmissionResult.revision
        === 'R44G-E-B5I1B1-D3B3-FIRST-FAMILY-PLAN-APPLY'
      && firstFamilyLifecycleAdmissionResult.status
        === 'passed_zero_mutation_plan_apply_seam'
      && firstFamilyLifecycleAdmissionResult.proof
        ?.historicalSettlementBootstrapCircularityRemoved === true
      && firstFamilyLifecycleAdmissionResult.proof
        ?.currentAuthenticatedPublicRefetchForgeInputConsumed === true
      && firstFamilyLifecycleAdmissionResult.proof
        ?.signedZeroMutationAdmissionBridge === true
      && firstFamilyLifecycleAdmissionResult.proof
        ?.existingBrokerLifecycleValueFlowAttestationPreserved === true
      && firstFamilyLifecycleAdmissionResult.proof
        ?.existingBrokerJournalExecutorVerifierReused === true
      && firstFamilyLifecycleAdmissionResult.proof
        ?.installedPlanCliExercised === true
      && firstFamilyLifecycleAdmissionResult.proof
        ?.installedColdLifecyclePlanWrapperExercised === true
      && firstFamilyLifecycleAdmissionResult.proof
        ?.freshAuthenticatedSourceRevalidatedBeforeLifecycle === true
      && firstFamilyLifecycleAdmissionResult.proof
        ?.typedArgumentsCommittedWithoutRawValues === true
      && firstFamilyLifecycleAdmissionResult.proof
        ?.oneSignedD1bEffectAdmissionPerPhase === 2
      && firstFamilyLifecycleAdmissionResult.proof
        ?.mappedGuardEffectReadbackNodes === 6
      && firstFamilyLifecycleAdmissionResult.proof
        ?.targetRequestsDuringPlan === 0
      && firstFamilyLifecycleAdmissionResult.proof
        ?.providerMutationsDuringPlan === 0
      && firstFamilyLifecycleAdmissionResult.proof
        ?.completeD3AfterPlanAdmission === true
      && firstFamilyLifecycleAdmissionResult.proof
        ?.terminalCleanupAbsence === true
      && firstFamilyLifecycleAdmissionResult.falsification
        ?.typedArgumentDriftRefused === true
      && firstFamilyLifecycleAdmissionResult.falsification
        ?.expiredPlanRefused === true
      && firstFamilyLifecycleAdmissionResult.falsification
        ?.swappedEffectOperationRefused === true
      && firstFamilyLifecycleAdmissionResult.falsification
        ?.signedAdmissionBridgeTamperRefused === true
      && firstFamilyLifecycleAdmissionResult.boundary
        ?.firstFamilyPlanCompilerCallable === true
      && firstFamilyLifecycleAdmissionResult.boundary
        ?.coldLifecyclePlanConsumerCallable === true
      && firstFamilyLifecycleAdmissionResult.boundary
        ?.authenticatedGuardReadbackSecurityPlane === false
      && firstFamilyLifecycleAdmissionResult.boundary
        ?.realTrialsCompleted === 0
      && firstFamilyLifecycleAdmissionResult.boundary
        ?.realOriginQualified === false
      && firstFamilyLifecycleAdmissionResult.boundary
        ?.dispatchAuthority === false
      && firstFamilyLifecycleAdmissionResult.boundary
        ?.productionAuthority === false
      && firstFamilyLifecycleAdmissionResult.measurements
        ?.focusedTestsPassed === 1
      && firstFamilyLifecycleAdmissionResult.measurements
        ?.focusedTestsFailed === 0
      && firstFamilyLifecycleAdmissionResult.measurements
        ?.repositoryTestsPassed === 646
      && firstFamilyLifecycleAdmissionResult.measurements
        ?.repositoryTestsFailed === 0,
    r44g_e_b5i1b1_d3b4_authenticated_read_security_passed:
      authenticatedLifecycleReadSecurityResult.schema
        === 'apc-exp165-authenticated-lifecycle-read-security-result.v1'
      && authenticatedLifecycleReadSecurityResult.revision
        === 'R44G-E-B5I1B1-D3B4-AUTHENTICATED-READ-SECURITY'
      && authenticatedLifecycleReadSecurityResult.status
        === 'passed_authenticated_lifecycle_read_security'
      && authenticatedLifecycleReadSecurityResult.proof
        ?.existingAuthenticatedMediatedSessionReused === true
      && authenticatedLifecycleReadSecurityResult.proof
        ?.newExecutorIntroduced === false
      && authenticatedLifecycleReadSecurityResult.proof
        ?.signedD1rReadSecurityAttestations === 4
      && authenticatedLifecycleReadSecurityResult.proof
        ?.mappedGuardReadbackNodes === 4
      && authenticatedLifecycleReadSecurityResult.proof
        ?.exactCurrentColdAliasBound === true
      && authenticatedLifecycleReadSecurityResult.proof
        ?.symbolicGraphRequestBound === true
      && authenticatedLifecycleReadSecurityResult.proof
        ?.ambientFetchContractBound === true
      && authenticatedLifecycleReadSecurityResult.proof
        ?.privateCookieJarRemainedTransportOwner === true
      && authenticatedLifecycleReadSecurityResult.proof
        ?.installedColdLifecycleExercised === true
      && authenticatedLifecycleReadSecurityResult.proof
        ?.targetRequestsDuringPlan === 0
      && authenticatedLifecycleReadSecurityResult.proof
        ?.credentialedReadRequests === 4
      && authenticatedLifecycleReadSecurityResult.proof
        ?.anonymousReadRequests === 0
      && authenticatedLifecycleReadSecurityResult.proof
        ?.terminalCleanupAbsence === true
      && authenticatedLifecycleReadSecurityResult.proof
        ?.publicOmitCompatibilityPreserved === true
      && authenticatedLifecycleReadSecurityResult.hardenedReuse
        ?.newDependencyAdded === false
      && authenticatedLifecycleReadSecurityResult.falsification
        ?.missingReadSecuritySetRefused === true
      && authenticatedLifecycleReadSecurityResult.falsification
        ?.tamperedReadAttestationRefused === true
      && authenticatedLifecycleReadSecurityResult.boundary
        ?.authenticatedGuardReadbackSecurityPlane === true
      && authenticatedLifecycleReadSecurityResult.boundary
        ?.genericPlanCompilerIntegration === true
      && authenticatedLifecycleReadSecurityResult.boundary
        ?.genericLifecycleBinderIntegration === true
      && authenticatedLifecycleReadSecurityResult.boundary
        ?.installedColdLifecycleConsumerIntegration === true
      && authenticatedLifecycleReadSecurityResult.boundary
        ?.realTrialsCompleted === 0
      && authenticatedLifecycleReadSecurityResult.boundary
        ?.realOriginQualified === false
      && authenticatedLifecycleReadSecurityResult.boundary
        ?.productionAuthority === false
      && authenticatedLifecycleReadSecurityResult.measurements
        ?.focusedTestsPassed === 1
      && authenticatedLifecycleReadSecurityResult.measurements
        ?.focusedTestsFailed === 0
      && authenticatedLifecycleReadSecurityResult.measurements
        ?.repositoryTestsPassed === 647
      && authenticatedLifecycleReadSecurityResult.measurements
        ?.repositoryTestsFailed === 0,
    r44g_e_b5i1b1_d3b5a_source_derived_lifecycle_motif_passed:
      sourceDerivedLifecycleMotifResult.schema
        === 'apc-exp166-source-derived-lifecycle-motif-result.v1'
      && sourceDerivedLifecycleMotifResult.revision
        === 'R44G-E-B5I1B1-D3B5A-SOURCE-DERIVED-LIFECYCLE-MOTIF'
      && sourceDerivedLifecycleMotifResult.status
        === 'passed_first_source_derived_lifecycle_motif_cut'
      && sourceDerivedLifecycleMotifResult.proof
        ?.currentAuthenticatedForgeInputConsumed === true
      && sourceDerivedLifecycleMotifResult.proof
        ?.candidateResultExactOperationReconciliation === true
      && sourceDerivedLifecycleMotifResult.proof
        ?.boundedReversibleTripletCensus === true
      && sourceDerivedLifecycleMotifResult.proof
        ?.deterministicIntentRanking === true
      && sourceDerivedLifecycleMotifResult.proof
        ?.selectedCandidates === 1
      && sourceDerivedLifecycleMotifResult.proof
        ?.requestDerivedRecovery === true
      && sourceDerivedLifecycleMotifResult.proof
        ?.publisherResponseIdentityStateReconciled === true
      && sourceDerivedLifecycleMotifResult.proof
        ?.emptyCleanupOutcomeReconciled === true
      && sourceDerivedLifecycleMotifResult.proof
        ?.declaredNonSuccessOutcomeRemainsObservationOnly === true
      && sourceDerivedLifecycleMotifResult.proof
        ?.metamorphicBaselineProbeEmitted === true
      && sourceDerivedLifecycleMotifResult.proof
        ?.installedCliCallable === true
      && sourceDerivedLifecycleMotifResult.proof?.targetRequests === 0
      && sourceDerivedLifecycleMotifResult.proof?.topologyEmitted === false
      && sourceDerivedLifecycleMotifResult.hardenedReuse
        ?.newDependencyAdded === false
      && sourceDerivedLifecycleMotifResult.falsification
        ?.genericActionOnlyIntentAmbiguous === true
      && sourceDerivedLifecycleMotifResult.falsification
        ?.expiredSourceRefused === true
      && sourceDerivedLifecycleMotifResult.falsification
        ?.detachedSourceRefused === true
      && sourceDerivedLifecycleMotifResult.falsification
        ?.authorityMutationWithRecomputedDigestsRefused === true
      && sourceDerivedLifecycleMotifResult.falsification
        ?.rawArgumentValueAbsent === true
      && sourceDerivedLifecycleMotifResult.boundary
        ?.sourceDerivedMotifCompilerCallable === true
      && sourceDerivedLifecycleMotifResult.boundary
        ?.brokerBoundBaselineObservation === false
      && sourceDerivedLifecycleMotifResult.boundary
        ?.declaredLifecycleLowererCallable === false
      && sourceDerivedLifecycleMotifResult.boundary
        ?.positiveResourceFamilies === 1
      && sourceDerivedLifecycleMotifResult.boundary?.realTrialsCompleted === 0
      && sourceDerivedLifecycleMotifResult.boundary
        ?.realOriginQualified === false
      && sourceDerivedLifecycleMotifResult.boundary?.applyAuthority === false
      && sourceDerivedLifecycleMotifResult.boundary?.dispatchAuthority === false
      && sourceDerivedLifecycleMotifResult.boundary
        ?.productionAuthority === false
      && sourceDerivedLifecycleMotifResult.measurements?.focusedTestsPassed === 85
      && sourceDerivedLifecycleMotifResult.measurements?.focusedTestsFailed === 0
      && sourceDerivedLifecycleMotifResult.measurements?.repositoryTestsPassed > 0
      && sourceDerivedLifecycleMotifResult.measurements?.repositoryTestsFailed === 0,
    r44g_e_b5i1b1_d3b5b_metamorphic_baseline_observation_passed:
      metamorphicBaselineObservationResult.schema
        === 'apc-exp167-metamorphic-baseline-observation-result.v1'
      && metamorphicBaselineObservationResult.revision
        === 'R44G-E-B5I1B1-D3B5B-METAMORPHIC-BASELINE-OBSERVATION'
      && metamorphicBaselineObservationResult.status
        === 'passed_broker_bound_value_free_baseline'
      && metamorphicBaselineObservationResult.proof?.selectedMotifConsumed === true
      && metamorphicBaselineObservationResult.proof?.currentForgeInputConsumed === true
      && metamorphicBaselineObservationResult.proof?.brokerAccountBound === true
      && metamorphicBaselineObservationResult.proof?.exactAuthenticatedReads === 1
      && metamorphicBaselineObservationResult.proof?.mutationRequests === 0
      && metamorphicBaselineObservationResult.proof?.signedValueFreeReceipt === true
      && metamorphicBaselineObservationResult.proof
        ?.statusMediaRepresentationShapeFingerprint === true
      && metamorphicBaselineObservationResult.falsification
        ?.authenticationOutcomeRefused === true
      && metamorphicBaselineObservationResult.falsification
        ?.permissionOutcomeRefused === true
      && metamorphicBaselineObservationResult.falsification
        ?.foreignAccountRefusedBeforeRead === true
      && metamorphicBaselineObservationResult.falsification
        ?.authorityTamperRefused === true
      && metamorphicBaselineObservationResult.boundary
        ?.baselineObservationCallable === true
      && metamorphicBaselineObservationResult.boundary?.realTrialsCompleted === 0
      && metamorphicBaselineObservationResult.boundary?.realOriginQualified === false
      && metamorphicBaselineObservationResult.boundary?.dispatchAuthority === false
      && metamorphicBaselineObservationResult.boundary?.productionAuthority === false
      && metamorphicBaselineObservationResult.measurements?.focusedTestsPassed === 6
      && metamorphicBaselineObservationResult.measurements?.focusedTestsFailed === 0
      && metamorphicBaselineObservationResult.measurements?.repositoryTestsPassed > 0
      && metamorphicBaselineObservationResult.measurements?.repositoryTestsFailed === 0,
    r44g_e_b5i1b1_d3b5c_source_derived_lifecycle_lowering_passed:
      sourceDerivedLifecycleLoweringResult.schema
        === 'apc-exp168-source-derived-lifecycle-lowering-result.v1'
      && sourceDerivedLifecycleLoweringResult.revision
        === 'R44G-E-B5I1B1-D3B5C-SOURCE-DERIVED-LIFECYCLE-LOWERING'
      && sourceDerivedLifecycleLoweringResult.status
        === 'passed_installed_source_derived_reversible_lifecycle'
      && sourceDerivedLifecycleLoweringResult.proof?.fullColdReplayPreserved === true
      && sourceDerivedLifecycleLoweringResult.proof
        ?.currentSameOriginContractReconciled === true
      && sourceDerivedLifecycleLoweringResult.proof?.sourceDerivedTopologyCompiled === true
      && sourceDerivedLifecycleLoweringResult.proof?.topologyNodes === 6
      && sourceDerivedLifecycleLoweringResult.proof?.declaredLifecyclePhases === 2
      && sourceDerivedLifecycleLoweringResult.proof?.phaseManifestsSynthesized === 2
      && sourceDerivedLifecycleLoweringResult.proof?.existingPlanCompilerConsumed === true
      && sourceDerivedLifecycleLoweringResult.proof?.existingBrokerEngineConsumed === true
      && sourceDerivedLifecycleLoweringResult.proof?.provisionMutationRequests === 1
      && sourceDerivedLifecycleLoweringResult.proof?.cleanupMutationRequests === 1
      && sourceDerivedLifecycleLoweringResult.proof?.independentReadbackSettlement === true
      && sourceDerivedLifecycleLoweringResult.proof?.terminalBaselineRestored === true
      && sourceDerivedLifecycleLoweringResult.proof?.terminalResourceAbsent === true
      && sourceDerivedLifecycleLoweringResult.proof
        ?.mutationResponseUsedForSettlement === false
      && sourceDerivedLifecycleLoweringResult.falsification
        ?.accountSubstitutionRefused === true
      && sourceDerivedLifecycleLoweringResult.falsification
        ?.argumentSubstitutionRefused === true
      && sourceDerivedLifecycleLoweringResult.falsification
        ?.authorityTamperRefused === true
      && sourceDerivedLifecycleLoweringResult.boundary
        ?.installedCliEndToEndCallable === true
      && sourceDerivedLifecycleLoweringResult.boundary?.positiveResourceFamilies === 1
      && sourceDerivedLifecycleLoweringResult.boundary?.realTrialsCompleted === 0
      && sourceDerivedLifecycleLoweringResult.boundary?.realOriginQualified === false
      && sourceDerivedLifecycleLoweringResult.boundary?.automaticEffectRetry === false
      && sourceDerivedLifecycleLoweringResult.boundary?.productionAuthority === false
      && sourceDerivedLifecycleLoweringResult.measurements?.focusedTestsPassed === 9
      && sourceDerivedLifecycleLoweringResult.measurements?.focusedTestsFailed === 0
      && sourceDerivedLifecycleLoweringResult.measurements?.repositoryTestsPassed > 0
      && sourceDerivedLifecycleLoweringResult.measurements?.repositoryTestsFailed === 0,
    r44g_e_b5i1b1_d3b5d_installed_broker_lifecycle_grammar_passed:
      installedBrokerLifecycleGrammarResult.schema
        === 'apc-exp169-installed-broker-lifecycle-grammar-result.v1'
      && installedBrokerLifecycleGrammarResult.revision
        === 'R44G-E-B5I1B1-D3B5D-INSTALLED-BROKER-LIFECYCLE-GRAMMAR'
      && installedBrokerLifecycleGrammarResult.status
        === 'passed_fixed_broker_source_derived_lifecycle'
      && installedBrokerLifecycleGrammarResult.proof?.baselineGrammarCallable === true
      && installedBrokerLifecycleGrammarResult.proof?.lifecycleGrammarCallable === true
      && installedBrokerLifecycleGrammarResult.proof
        ?.credentialFreeDiscoveryPlanningDirect === true
      && installedBrokerLifecycleGrammarResult.proof?.derivedCredentialOriginFlags === true
      && installedBrokerLifecycleGrammarResult.proof?.descriptor3FormPacket === true
      && installedBrokerLifecycleGrammarResult.proof?.exactDerivedArgv === true
      && installedBrokerLifecycleGrammarResult.proof?.baselineMutationRequests === 0
      && installedBrokerLifecycleGrammarResult.proof?.lifecycleApprovalRequired === true
      && installedBrokerLifecycleGrammarResult.proof?.callerCredentialFlagsAccepted === false
      && installedBrokerLifecycleGrammarResult.proof?.callerManifestAccepted === false
      && installedBrokerLifecycleGrammarResult.proof?.usernameReturned === false
      && installedBrokerLifecycleGrammarResult.proof?.passwordReturned === false
      && installedBrokerLifecycleGrammarResult.proof?.installedEngineRebuilt === true
      && installedBrokerLifecycleGrammarResult.proof
        ?.installedAppCodeSignatureValid === true
      && installedBrokerLifecycleGrammarResult.boundary?.newCompilerAuthority === false
      && installedBrokerLifecycleGrammarResult.boundary?.newDispatchAuthority === false
      && installedBrokerLifecycleGrammarResult.boundary?.automaticEffectRetry === false
      && installedBrokerLifecycleGrammarResult.boundary?.realTrialsCompleted === 0
      && installedBrokerLifecycleGrammarResult.boundary?.realOriginQualified === false
      && installedBrokerLifecycleGrammarResult.boundary?.productionAuthority === false
      && installedBrokerLifecycleGrammarResult.measurements?.keevaultTestsPassed === 12
      && installedBrokerLifecycleGrammarResult.measurements?.keevaultTestsFailed === 0
      && installedBrokerLifecycleGrammarResult.measurements?.keevaultAssertions === 239
      && installedBrokerLifecycleGrammarResult.measurements?.repositoryTestsPassed > 0
      && installedBrokerLifecycleGrammarResult.measurements?.repositoryTestsFailed === 0,
    r44g_e_b5i1b1_d3b6_metamorphic_readback_contract_recovery_passed:
      metamorphicReadbackContractRecoveryResult.schema
        === 'apc-exp170-metamorphic-readback-contract-recovery-result.v1'
      && metamorphicReadbackContractRecoveryResult.revision
        === 'R44G-E-B5I1B1-D3B6-METAMORPHIC-READBACK-CONTRACT-RECOVERY'
      && metamorphicReadbackContractRecoveryResult.status
        === 'passed_installed_no_description_metamorphic_lifecycle'
      && metamorphicReadbackContractRecoveryResult.proof
        ?.publisherDescriptionRequired === false
      && metamorphicReadbackContractRecoveryResult.proof
        ?.requestDerivedWitnessCompiled === true
      && metamorphicReadbackContractRecoveryResult.proof
        ?.objectWitnessCardinality === 'exactly_one'
      && metamorphicReadbackContractRecoveryResult.proof?.readbackMethod === 'GET'
      && metamorphicReadbackContractRecoveryResult.proof?.readbackStatus === 200
      && metamorphicReadbackContractRecoveryResult.proof
        ?.opaqueMutationResponses === true
      && metamorphicReadbackContractRecoveryResult.proof
        ?.mutationResponseStatusesTrusted === false
      && metamorphicReadbackContractRecoveryResult.proof
        ?.provisionObservedStatus === 503
      && metamorphicReadbackContractRecoveryResult.proof
        ?.cleanupObservedStatus === 500
      && metamorphicReadbackContractRecoveryResult.proof
        ?.provisionMutationRequests === 1
      && metamorphicReadbackContractRecoveryResult.proof
        ?.cleanupMutationRequests === 1
      && metamorphicReadbackContractRecoveryResult.proof
        ?.terminalStructuralBaselineRestored === true
      && metamorphicReadbackContractRecoveryResult.proof
        ?.existingBrokerJournalExecutorConsumed === true
      && metamorphicReadbackContractRecoveryResult.falsification
        ?.publisherConflictFallbackRefused === true
      && metamorphicReadbackContractRecoveryResult.falsification
        ?.multipleMatchesRefused === true
      && metamorphicReadbackContractRecoveryResult.falsification
        ?.freshGuardDriftRefusedBeforeDelete === true
      && metamorphicReadbackContractRecoveryResult.falsification
        ?.cleanupNoEffectRefusedAfterOneDelete === true
      && metamorphicReadbackContractRecoveryResult.falsification
        ?.automaticMutationRedispatches === 0
      && metamorphicReadbackContractRecoveryResult.boundary
        ?.positiveResourceFamilies === 1
      && metamorphicReadbackContractRecoveryResult.boundary
        ?.realOriginQualified === false
      && metamorphicReadbackContractRecoveryResult.boundary
        ?.crossFamilyGeneralizationProved === false
      && metamorphicReadbackContractRecoveryResult.boundary
        ?.generic404SemanticAbsenceProved === false
      && metamorphicReadbackContractRecoveryResult.boundary
        ?.productionAuthority === false
      && metamorphicReadbackContractRecoveryResult.measurements
        ?.focusedTestsPassed === 31
      && metamorphicReadbackContractRecoveryResult.measurements
        ?.focusedTestsFailed === 0
      && metamorphicReadbackContractRecoveryResult.measurements
        ?.repositoryTestsPassed > 0
      && metamorphicReadbackContractRecoveryResult.measurements
        ?.repositoryTestsFailed === 0,
    r44g_e_b5i1b1_d3b7_argument_parametric_topology_reuse_passed:
      argumentParametricTopologyReuseResult.schema
        === 'apc-exp171-argument-parametric-topology-reuse-result.v1'
      && argumentParametricTopologyReuseResult.revision
        === 'R44G-E-B5I1B1-D3B7-ARGUMENT-PARAMETRIC-TOPOLOGY-REUSE'
      && argumentParametricTopologyReuseResult.status
        === 'passed_installed_two_value_topology_reuse'
      && argumentParametricTopologyReuseResult.proof
        ?.oneSourceDerivedTopology === true
      && argumentParametricTopologyReuseResult.proof
        ?.topologyInputContractEnforced === true
      && argumentParametricTopologyReuseResult.proof
        ?.discoveryArgumentDigestRetainedAsProvenance === true
      && argumentParametricTopologyReuseResult.proof?.concreteValuesTested === 2
      && argumentParametricTopologyReuseResult.proof?.distinctArgumentDigests === true
      && argumentParametricTopologyReuseResult.proof?.freshAdmissionPlanPerValue === true
      && argumentParametricTopologyReuseResult.proof?.distinctPlanDigests === true
      && argumentParametricTopologyReuseResult.proof?.equalGraphDigest === true
      && argumentParametricTopologyReuseResult.proof?.equalLifecycleDigest === true
      && argumentParametricTopologyReuseResult.proof
        ?.equalValueFlowSemanticsSha256 === true
      && argumentParametricTopologyReuseResult.proof?.freshRuntimeGuardPerValue === true
      && argumentParametricTopologyReuseResult.proof
        ?.provisionMutationRequestsPerValue === 1
      && argumentParametricTopologyReuseResult.proof
        ?.cleanupMutationRequestsPerValue === 1
      && argumentParametricTopologyReuseResult.proof
        ?.terminalAbsenceRestoredPerValue === true
      && argumentParametricTopologyReuseResult.proof
        ?.rawArgumentValuesIncludedInPublicArtifacts === false
      && argumentParametricTopologyReuseResult.falsification
        ?.missingArgumentNameRefused === true
      && argumentParametricTopologyReuseResult.falsification
        ?.extraArgumentNameRefused === true
      && argumentParametricTopologyReuseResult.falsification
        ?.nonStringArgumentRefused === true
      && argumentParametricTopologyReuseResult.falsification
        ?.overBoundArgumentRefused === true
      && argumentParametricTopologyReuseResult.falsification
        ?.crossValuePlanReuseRefused === true
      && argumentParametricTopologyReuseResult.falsification
        ?.automaticMutationRedispatches === 0
      && argumentParametricTopologyReuseResult.boundary?.positiveResourceFamilies === 1
      && argumentParametricTopologyReuseResult.boundary?.realTrialsCompleted === 0
      && argumentParametricTopologyReuseResult.boundary?.realOriginQualified === false
      && argumentParametricTopologyReuseResult.boundary
        ?.crossFamilyGeneralizationProved === false
      && argumentParametricTopologyReuseResult.boundary
        ?.generic404SemanticAbsenceProved === false
      && argumentParametricTopologyReuseResult.boundary?.newDispatchAuthority === false
      && argumentParametricTopologyReuseResult.boundary?.productionAuthority === false
      && argumentParametricTopologyReuseResult.measurements?.targetedTestsPassed === 3
      && argumentParametricTopologyReuseResult.measurements?.targetedTestsFailed === 0
      && argumentParametricTopologyReuseResult.measurements
        ?.combinedLifecycleTestsPassed === 19
      && argumentParametricTopologyReuseResult.measurements
        ?.combinedLifecycleTestsFailed === 0
      && argumentParametricTopologyReuseResult.measurements?.repositoryTestsPassed > 0
      && argumentParametricTopologyReuseResult.measurements?.repositoryTestsFailed === 0,
    r43_cold_provider_compiler_passed:
      coldProviderInventoryResult.schema === 'apc-api-description-inspection-result.v1'
      && coldProviderInventoryResult.status === 'compiled_nonauthoritative'
      && coldProviderInventoryResult.dispatchAuthority === false
      && coldProviderInventoryResult.dispatched === false
      && coldProviderInventoryResult.source?.validationMode === 'schema-valid-pinned-bundle'
      && coldProviderInventoryResult.source?.externalReferencesResolved === true
      && coldProviderInventoryResult.source?.referenceSet?.externalDocumentCount === 18
      && coldProviderInventoryResult.protocolClaims?.length === 3
      && coldProviderInventoryResult.protocolClaims.every(claim => (
        claim.projectionComplete === true && claim.dispatchAuthority === false
        && claim.security?.mode === 'bearer'
      ))
      && coldLifecyclePlanResult.schema === 'apc-cold-lifecycle-plan.v1'
      && coldLifecyclePlanResult.status === 'compiled_nonauthoritative'
      && coldLifecyclePlanResult.dispatchAuthority === false
      && coldLifecyclePlanResult.graph?.nodes?.length === 6
      && coldLifecyclePlanResult.graph?.effectCount === 2
      && coldLifecyclePlanResult.settlements?.length === 2
      && coldLifecyclePlanResult.lifecycle?.schema
        === 'apc-operation-graph-declared-lifecycle.v1'
      && coldLifecyclePlanResult.lifecycle?.riskTier === 'D3'
      && canonicalJson(coldLifecyclePlanResult.lifecycle?.phases?.map(phase => phase.role))
        === canonicalJson(['provision', 'cleanup'])
      && coldLifecyclePlanResult.lifecycle?.recoveryPolicy?.automaticAdvance === false
      && coldLifecyclePlanResult.lifecycle?.recoveryPolicy?.automaticMutationRedispatch === false
      && coldLifecyclePlanResult.invocationContract?.schema
        === 'apc-declared-invocation-contract.v1'
      && coldLifecyclePlanResult.lifecycle?.invocationContract?.contractDigest
        === coldLifecyclePlanResult.invocationContract?.contractDigest
      && coldLifecyclePlanResult.argumentConstraints?.length === 2
      && declaredLifecycleRuntimeResult.schema
        === 'apc-exp67-declared-lifecycle-runtime-result.v1'
      && declaredLifecycleRuntimeResult.status === 'passed_numeric_loopback_conformance'
      && declaredLifecycleRuntimeResult.coverage?.postIntentRedispatches === 0
      && declaredLifecycleRuntimeResult.coverage?.preIntentCrashPoints === 2
      && declaredLifecycleRuntimeResult.coverage?.postIntentCrashPointsPerEffect === 4
      && declaredLifecycleRuntimeResult.coverage?.postIntentEffectsTested === 2
      && declaredLifecycleRuntimeResult.boundaries?.existingDispatcherReused === true
      && declaredLifecycleRuntimeResult.boundaries?.independentProviderAuthority === false
      && coldLifecyclePlanResult.remainingObligations?.length === 3,
    r43_provider_preflight_passed:
      providerPreflightResult.schema === 'apc-exp68-provider-preflight-result.v1'
      && providerPreflightResult.revision === 'R43D-0'
      && providerPreflightResult.status === 'pass_with_live_scope_block'
      && providerPreflightResult.conformance?.status === 'pass'
      && providerPreflightResult.conformance?.successfulPathReadRequests === 2
      && providerPreflightResult.conformance?.successfulPathMutationRequests === 0
      && providerPreflightResult.conformance?.approvalPrepared === true
      && providerPreflightResult.conformance?.approvalConsumed === false
      && providerPreflightResult.broker?.packetScheme === 1
      && providerPreflightResult.broker?.usernameBytes === 0
      && providerPreflightResult.broker?.fullSuitePassed === 10
      && providerPreflightResult.liveTrial?.status === 'blocked_insufficient_scope'
      && providerPreflightResult.liveTrial?.resourcePrecondition?.status === 403
      && providerPreflightResult.liveTrial?.readRequests === 2
      && providerPreflightResult.liveTrial?.mutationRequests === 0
      && providerPreflightResult.liveTrial?.approvalEmitted === false,
    r43_provider_first_effect_passed:
      providerFirstEffectResult.schema === 'apc-exp69-provider-first-effect-result.v1'
      && providerFirstEffectResult.revision === 'R43D-1'
      && providerFirstEffectResult.status === 'pass_conformance_live_scope_block'
      && providerFirstEffectResult.conformance?.status === 'pass'
      && providerFirstEffectResult.conformance?.providerTests === 8
      && providerFirstEffectResult.conformance?.successfulPath?.mutationRequests === 1
      && providerFirstEffectResult.conformance?.successfulPath?.mutationEffects === 1
      && providerFirstEffectResult.conformance?.successfulPath?.cleanupRequests === 0
      && providerFirstEffectResult.conformance?.successfulPath?.settlement === 'verified'
      && providerFirstEffectResult.conformance?.recovery?.every(item => item.redispatches === 0)
      && providerFirstEffectResult.broker?.fullSuitePassed === 10
      && providerFirstEffectResult.broker?.explicitApprovalRequired === true
      && providerFirstEffectResult.liveTrial?.status
        === 'blocked_insufficient_scope_before_approval'
      && providerFirstEffectResult.liveTrial?.mutationRequests === 0,
    r43_provider_cleanup_passed:
      providerCleanupResult.schema === 'apc-exp70-provider-cleanup-result.v1'
      && providerCleanupResult.revision === 'R43D-2'
      && providerCleanupResult.status === 'pass_conformance_live_scope_block'
      && providerCleanupResult.conformance?.status === 'pass'
      && providerCleanupResult.conformance?.providerTests === 13
      && providerCleanupResult.conformance?.cleanupTests === 5
      && providerCleanupResult.conformance?.successfulPath?.cleanupRequests === 1
      && providerCleanupResult.conformance?.successfulPath?.cleanupEffects === 1
      && providerCleanupResult.conformance?.successfulPath?.independentAbsenceReadbacks === 1
      && providerCleanupResult.conformance?.successfulPath?.settlement === 'verified'
      && providerCleanupResult.conformance?.successfulPath?.lifecycleComplete === true
      && providerCleanupResult.conformance?.recovery?.every(item => item.redispatches === 0)
      && providerCleanupResult.broker?.fullSuitePassed === 10
      && providerCleanupResult.broker?.explicitApprovalRequired === true
      && providerCleanupResult.boundaries?.automaticAdvance === false
      && providerCleanupResult.boundaries?.automaticCleanupRedispatch === false
      && providerCleanupResult.liveTrial?.mutationRequests === 0,
    r43_real_provider_requalification_recorded:
      realProviderRequalificationResult.schema
        === 'apc-exp84-real-provider-requalification-result.v1'
      && realProviderRequalificationResult.revision === 'R43F-10'
      && realProviderRequalificationResult.status === 'blocked_insufficient_tag_read_scope'
      && realProviderRequalificationResult.brokerRepair
        ?.preflightCandidateOutputRemoved === true
      && realProviderRequalificationResult.brokerRepair
        ?.cleanupCandidateOutputRestored === true
      && realProviderRequalificationResult.brokerRepair
        ?.argumentLevelRegressionAdded === true
      && realProviderRequalificationResult.brokerRepair?.fullTestsPassed === 10
      && realProviderRequalificationResult.brokerRepair?.fullTestsFailed === 0
      && realProviderRequalificationResult.brokerRepair?.signedAppVerified === true
      && realProviderRequalificationResult.realQualification
        ?.privateDescriptorUsed === true
      && realProviderRequalificationResult.realQualification
        ?.accountQualification === 'passed'
      && realProviderRequalificationResult.realQualification?.declaredGuardStatus === 403
      && realProviderRequalificationResult.realQualification
        ?.reasonCode === 'graph_action_precondition_scope_missing'
      && realProviderRequalificationResult.realQualification?.approvalEmitted === false
      && realProviderRequalificationResult.realQualification?.mutationRequests === 0
      && realProviderRequalificationResult.realQualification?.settledEdges === 0
      && realProviderRequalificationResult.boundary
        ?.independentProviderWriteAuthority === false
      && realProviderRequalificationResult.fable?.creditsSpent === 0
      && realProviderRequalificationResult.fable?.creditsRemaining === 20,
    r43_application_action_live_shadow_passed:
      applicationActionLiveShadowResult.schema === 'apc-exp101-result.v1'
      && applicationActionLiveShadowResult.revision === 'R43F-29'
      && applicationActionLiveShadowResult.status === 'passed'
      && applicationActionLiveShadowResult.focusedTests === 1
      && applicationActionLiveShadowResult.focusedPassed === 1
      && canonicalJson(applicationActionLiveShadowResult.primaryRequestSequence)
        === canonicalJson(['GET', 'POST', 'GET', 'GET'])
      && applicationActionLiveShadowResult.primaryMutationRequests === 1
      && applicationActionLiveShadowResult.shadowTargetRequests === 1
      && applicationActionLiveShadowResult.shadowMutationRequests === 0
      && applicationActionLiveShadowResult.shadowVerifierVersion
        === 'r43f29-action-live-shadow-v1'
      && applicationActionLiveShadowResult.currentEvidenceVerifierVersion
        === 'r43f29-action-current-evidence-v2'
      && applicationActionLiveShadowResult.currentEvidenceConcreteAccountCompatible === true
      && applicationActionLiveShadowResult.shadowMatched === true
      && applicationActionLiveShadowResult.primaryResultAuthority === true
      && applicationActionLiveShadowResult.candidateCapabilityIssued === false
      && applicationActionLiveShadowResult.candidateWarmReuseAuthority === false
      && applicationActionLiveShadowResult.privateValuesSerialized === false
      && applicationActionLiveShadowResult.fableCreditsSpentUsd === 0,
    r43_application_action_independent_trial_passed:
      applicationActionIndependentTrialResult.schema === 'apc-exp102-result.v1'
      && applicationActionIndependentTrialResult.revision === 'R43F-30'
      && applicationActionIndependentTrialResult.status === 'passed'
      && applicationActionIndependentTrialResult.focusedTests === 1
      && applicationActionIndependentTrialResult.focusedPassed === 1
      && applicationActionIndependentTrialResult.fullTests === 356
      && applicationActionIndependentTrialResult.fullPassed === 356
      && applicationActionIndependentTrialResult.actionShadowVerifierVersion
        === 'r43f30-action-shadow-trial-v1'
      && applicationActionIndependentTrialResult.independentTrialVerifierVersion
        === 'r43f30-action-independent-trial-v1'
      && applicationActionIndependentTrialResult.trialCount === 2
      && applicationActionIndependentTrialResult.matchedActionPhasesPerTrial === 1
      && applicationActionIndependentTrialResult.observedShadowTargetRequests === 2
      && applicationActionIndependentTrialResult.shadowMutationRequests === 0
      && applicationActionIndependentTrialResult.accumulationTargetRequests === 0
      && applicationActionIndependentTrialResult.accumulationMutationRequests === 0
      && applicationActionIndependentTrialResult.proposalTargetRequests === 0
      && applicationActionIndependentTrialResult.proposalMutationRequests === 0
      && applicationActionIndependentTrialResult.distinctInputPartitions === 2
      && applicationActionIndependentTrialResult.distinctSessions === 2
      && applicationActionIndependentTrialResult.distinctDeployments === 2
      && applicationActionIndependentTrialResult.distinctWitnesses === 2
      && applicationActionIndependentTrialResult.distinctActionJobs === 2
      && applicationActionIndependentTrialResult.distinctActionShadows === 2
      && applicationActionIndependentTrialResult.currentEvidenceRecheckedEveryTrial === true
      && applicationActionIndependentTrialResult.completeActionShadowRecheckedEveryTrial === true
      && applicationActionIndependentTrialResult.trustedDeploymentWitnessesVerified === true
      && applicationActionIndependentTrialResult.orderInvariantDirectCli === true
      && applicationActionIndependentTrialResult.repeatedTrialRefused === true
      && applicationActionIndependentTrialResult.actionCartesianPromotionGateClosed === true
      && applicationActionIndependentTrialResult.rawValuesIncluded === false
      && applicationActionIndependentTrialResult.materializedRequestsIncluded === false
      && applicationActionIndependentTrialResult.sessionReferencesIncluded === false
      && applicationActionIndependentTrialResult.deploymentIdentitiesIncluded === false
      && applicationActionIndependentTrialResult.mayProposePromotion === true
      && applicationActionIndependentTrialResult.mayPromoteAdapter === false
      && applicationActionIndependentTrialResult.maySignPromotedAdapter === false
      && applicationActionIndependentTrialResult.mayIssueCapability === false
      && applicationActionIndependentTrialResult.warmReuseAuthority === false
      && applicationActionIndependentTrialResult.effectDispatchAuthority === false
      && applicationActionIndependentTrialResult.fableCreditsSpentUsd === 0
      && applicationActionIndependentTrialResult.fableCreditsRemainingUsd === 20,
    r43_application_action_cartesian_promotion_passed:
      applicationActionCartesianPromotionResult.schema === 'apc-exp103-result.v1'
      && applicationActionCartesianPromotionResult.revision === 'R43F-31'
      && applicationActionCartesianPromotionResult.status === 'passed'
      && applicationActionCartesianPromotionResult.focusedTests === 1
      && applicationActionCartesianPromotionResult.focusedPassed === 1
      && applicationActionCartesianPromotionResult.fullTests === 356
      && applicationActionCartesianPromotionResult.fullPassed === 356
      && applicationActionCartesianPromotionResult.promotionVerifierVersion
        === 'r43f31-action-cartesian-promotion-v1'
      && applicationActionCartesianPromotionResult.actionShadowVerifierVersion
        === 'r43f30-action-shadow-trial-v1'
      && applicationActionCartesianPromotionResult.inputPartitions === 3
      && applicationActionCartesianPromotionResult.deploymentSnapshots === 3
      && applicationActionCartesianPromotionResult.sessions === 9
      && applicationActionCartesianPromotionResult.cells === 9
      && applicationActionCartesianPromotionResult.exactCartesianPairs === 9
      && applicationActionCartesianPromotionResult.latinBatchProposals === 3
      && applicationActionCartesianPromotionResult.verifiedShadowTargetRequests === 9
      && applicationActionCartesianPromotionResult.promotionTargetRequests === 0
      && applicationActionCartesianPromotionResult.promotionMutationRequests === 0
      && applicationActionCartesianPromotionResult.actionTopologyBound === true
      && applicationActionCartesianPromotionResult.nativeActionCellFields === true
      && applicationActionCartesianPromotionResult.artifactDriftNegativeControlPassed === true
      && applicationActionCartesianPromotionResult.freshnessPolicyPassed === true
      && applicationActionCartesianPromotionResult.promotionKeyRoleSeparated === true
      && applicationActionCartesianPromotionResult.atomicPromotionAndWatermarks === true
      && applicationActionCartesianPromotionResult.orderInvariantDurableReplay === true
      && applicationActionCartesianPromotionResult.directCliPromotionIdentical === true
      && applicationActionCartesianPromotionResult.duplicateCartesianCellRefused === true
      && applicationActionCartesianPromotionResult.actionTopologySubstitutionRefused === true
      && applicationActionCartesianPromotionResult.rawValuesIncluded === false
      && applicationActionCartesianPromotionResult.materializedRequestsIncluded === false
      && applicationActionCartesianPromotionResult.sessionReferencesIncluded === false
      && applicationActionCartesianPromotionResult.deploymentIdentitiesIncluded === false
      && applicationActionCartesianPromotionResult.trialDescriptorPathsIncluded === false
      && applicationActionCartesianPromotionResult.mayEnterWarmValidation === true
      && applicationActionCartesianPromotionResult.mayIssueCapability === false
      && applicationActionCartesianPromotionResult.warmReuseAuthority === false
      && applicationActionCartesianPromotionResult.effectDispatchAuthority === false
      && applicationActionCartesianPromotionResult.fableCreditsSpentUsd === 0
      && applicationActionCartesianPromotionResult.fableCreditsRemainingUsd === 20,
    r43_application_action_authenticated_continuation_passed:
      applicationActionAuthenticatedContinuationResult.schema === 'apc-exp104-result.v1'
      && applicationActionAuthenticatedContinuationResult.revision === 'R43F-32'
      && applicationActionAuthenticatedContinuationResult.status === 'passed'
      && applicationActionAuthenticatedContinuationResult.focusedTests === 1
      && applicationActionAuthenticatedContinuationResult.focusedPassed === 1
      && applicationActionAuthenticatedContinuationResult.fullTests === 356
      && applicationActionAuthenticatedContinuationResult.fullPassed === 356
      && applicationActionAuthenticatedContinuationResult.validationVerifierVersion
        === 'r43f32-action-authenticated-adapter-continuation-v1'
      && applicationActionAuthenticatedContinuationResult.validationSchema
        === 'apc-authenticated-action-adapter-validation.v1'
      && applicationActionAuthenticatedContinuationResult.promotionVerifierVersion
        === 'r43f31-action-cartesian-promotion-v1'
      && applicationActionAuthenticatedContinuationResult.actionShadowVerifierVersion
        === 'r43f30-action-shadow-trial-v1'
      && applicationActionAuthenticatedContinuationResult.actionTopologyBound === true
      && applicationActionAuthenticatedContinuationResult.currentGraphRecompiledForBrokerAccount
        === true
      && applicationActionAuthenticatedContinuationResult.typedArgumentsBound === true
      && applicationActionAuthenticatedContinuationResult.freshAbsenceGuardBound === true
      && applicationActionAuthenticatedContinuationResult.baseEffectRequestBound === true
      && applicationActionAuthenticatedContinuationResult.baseEffectRequestComplete === false
      && applicationActionAuthenticatedContinuationResult.providerIdempotencyRequalificationRequired
        === true
      && applicationActionAuthenticatedContinuationResult.providerProofIncluded === false
      && applicationActionAuthenticatedContinuationResult.idempotencyIdentityIncluded === false
      && applicationActionAuthenticatedContinuationResult.materializedEffectRequestIncluded === false
      && applicationActionAuthenticatedContinuationResult.binderTargetRequests === 0
      && applicationActionAuthenticatedContinuationResult.binderMutationRequests === 0
      && applicationActionAuthenticatedContinuationResult.durableReplayIdentical === true
      && applicationActionAuthenticatedContinuationResult.accountSubstitutionRefused === true
      && applicationActionAuthenticatedContinuationResult.currentActionTopologySubstitutionRefused
        === true
      && applicationActionAuthenticatedContinuationResult
        .idempotencyAuthorityInjectionRefusedByVerifierAndJournal === true
      && applicationActionAuthenticatedContinuationResult.missingDurablePromotionRefused === true
      && applicationActionAuthenticatedContinuationResult.directCapabilityAdmissionRefused === true
      && applicationActionAuthenticatedContinuationResult
        .legacyAuthenticatedValidationRegressionPassed === true
      && applicationActionAuthenticatedContinuationResult
        .declaredAuthenticatedValidationRegressionPassed === true
      && applicationActionAuthenticatedContinuationResult.mayProceedToCapabilityGate === true
      && applicationActionAuthenticatedContinuationResult.mayIssueCapability === false
      && applicationActionAuthenticatedContinuationResult.mayStartLifecycle === false
      && applicationActionAuthenticatedContinuationResult.warmReuseAuthority === false
      && applicationActionAuthenticatedContinuationResult.effectDispatchAuthority === false
      && Array.isArray(applicationActionAuthenticatedContinuationResult.externalRuntimeComponentsImported)
      && applicationActionAuthenticatedContinuationResult.externalRuntimeComponentsImported.length === 0
      && applicationActionAuthenticatedContinuationResult.fableCreditsSpentUsd === 6.65143225
      && applicationActionAuthenticatedContinuationResult.fableCliOutcome
        === 'http_400_credit_balance_too_low'
      && applicationActionAuthenticatedContinuationResult.fableUsableResultReturned === false
      && applicationActionAuthenticatedContinuationResult.fableChangedImplementationOrNextGate
        === false,
    r43_application_action_provider_requalification_passed:
      applicationActionProviderRequalificationResult.schema === 'apc-exp105-result.v1'
      && applicationActionProviderRequalificationResult.revision === 'R43F-33'
      && applicationActionProviderRequalificationResult.status === 'passed'
      && applicationActionProviderRequalificationResult.focusedTests === 1
      && applicationActionProviderRequalificationResult.focusedPassed === 1
      && applicationActionProviderRequalificationResult.fullTests === 356
      && applicationActionProviderRequalificationResult.fullPassed === 356
      && applicationActionProviderRequalificationResult.verifierVersion
        === 'r43f33-action-provider-requalification-capability-admission-v1'
      && applicationActionProviderRequalificationResult.claimSchema
        === 'apc-authenticated-action-adapter-admission-claim.v1'
      && applicationActionProviderRequalificationResult.bindingSchema
        === 'apc-authenticated-action-adapter-capability-binding.v1'
      && applicationActionProviderRequalificationResult.receiptSchema
        === 'apc-authenticated-action-adapter-capability-admission.v1'
      && applicationActionProviderRequalificationResult.providerProofRequalified === true
      && applicationActionProviderRequalificationResult
        .providerProofAndCapabilitySignerSeparated === true
      && applicationActionProviderRequalificationResult.capabilityAccountPrivacyScoped === true
      && applicationActionProviderRequalificationResult.capabilitySessionPrivacyScoped === true
      && applicationActionProviderRequalificationResult
        .manifestSynthesizedWithoutHistoricalPackage === true
      && applicationActionProviderRequalificationResult.identityDerivedAfterCapability === true
      && applicationActionProviderRequalificationResult.completeEffectRequestBound === true
      && applicationActionProviderRequalificationResult.providerProofIncludedInReceipt === false
      && applicationActionProviderRequalificationResult.idempotencyKeyIncludedInReceipt === false
      && applicationActionProviderRequalificationResult.rawTypedValuesIncluded === false
      && applicationActionProviderRequalificationResult.sessionReferencesIncluded === false
      && applicationActionProviderRequalificationResult.preconditionTargetRequests === 1
      && applicationActionProviderRequalificationResult.mutationRequests === 0
      && applicationActionProviderRequalificationResult.capabilitiesIssued === 1
      && applicationActionProviderRequalificationResult.approvalsHeld === 1
      && applicationActionProviderRequalificationResult.effectDispatches === 0
      && applicationActionProviderRequalificationResult.durableReplayIdentical === true
      && applicationActionProviderRequalificationResult
        .wrongAccountOriginPathMethodResourceProofsRefused === true
      && applicationActionProviderRequalificationResult.expiredProofRefused === true
      && applicationActionProviderRequalificationResult.untrustedProofRefused === true
      && applicationActionProviderRequalificationResult
        .presentCredentialScopeAndRedirectGuardsRefused === true
      && applicationActionProviderRequalificationResult.capabilitySubstitutionRefused === true
      && applicationActionProviderRequalificationResult.identityAuthorityInjectionRefused === true
      && applicationActionProviderRequalificationResult.detachedDurableRecoveryRefused === true
      && applicationActionProviderRequalificationResult.directApprovalDispatchRefused === true
      && applicationActionProviderRequalificationResult
        .journalExecutionAuthorizationRefused === true
      && applicationActionProviderRequalificationResult.mayIssueCapability === true
      && applicationActionProviderRequalificationResult.mayRequestApproval === true
      && applicationActionProviderRequalificationResult.mayStartLifecycle === false
      && applicationActionProviderRequalificationResult.mayDispatchEffect === false
      && applicationActionProviderRequalificationResult.automaticRedispatch === false
      && applicationActionProviderRequalificationResult.parallelExecutorAdded === false
      && Array.isArray(applicationActionProviderRequalificationResult
        .externalRuntimeComponentsImported)
      && applicationActionProviderRequalificationResult.externalRuntimeComponentsImported
        .length === 0
      && applicationActionProviderRequalificationResult.fableCreditsSpentUsd === 0
      && applicationActionProviderRequalificationResult.fableAttempted === false,
    r43_application_action_one_shot_execution_passed:
      applicationActionOneShotExecutionResult.schema === 'apc-exp106-result.v1'
      && applicationActionOneShotExecutionResult.revision === 'R43F-34'
      && applicationActionOneShotExecutionResult.status === 'passed'
      && applicationActionOneShotExecutionResult.focusedTests === 1
      && applicationActionOneShotExecutionResult.focusedPassed === 1
      && applicationActionOneShotExecutionResult.fullTests === 356
      && applicationActionOneShotExecutionResult.fullPassed === 356
      && applicationActionOneShotExecutionResult.verifierVersion
        === 'r43f34-action-one-shot-execution-settlement-v1'
      && applicationActionOneShotExecutionResult.receiptSchema
        === 'apc-authenticated-action-adapter-execution.v1'
      && applicationActionOneShotExecutionResult.admissionReceiptSchema
        === 'apc-authenticated-action-adapter-capability-admission.v1'
      && applicationActionOneShotExecutionResult.candidateSchema === 'apc-adapter-candidate.v1'
      && applicationActionOneShotExecutionResult.executionAuthorizations === 1
      && applicationActionOneShotExecutionResult.preconditionTargetRequests === 1
      && applicationActionOneShotExecutionResult.mutationRequests === 1
      && applicationActionOneShotExecutionResult.postMutationReadbacks === 1
      && applicationActionOneShotExecutionResult.mutationRequestsAfterRestart === 0
      && applicationActionOneShotExecutionResult.automaticRedispatch === false
      && applicationActionOneShotExecutionResult.independentReadbackSettled === true
      && applicationActionOneShotExecutionResult.lostMutationResponseRecovered === true
      && applicationActionOneShotExecutionResult.durableReplayIdentical === true
      && applicationActionOneShotExecutionResult.candidateEmittedAsByproduct === true
      && applicationActionOneShotExecutionResult.candidateTargetRequests === 0
      && applicationActionOneShotExecutionResult.candidateDispatchAuthority === false
      && applicationActionOneShotExecutionResult.candidatePromotionAuthority === false
      && applicationActionOneShotExecutionResult.secondExecutionAuthorizationRefused === true
      && applicationActionOneShotExecutionResult
        .approvalWithoutExactAuthorizationRefused === true
      && applicationActionOneShotExecutionResult.executionIdentitySubstitutionRefused === true
      && applicationActionOneShotExecutionResult.privateArgumentSubstitutionRefused === true
      && applicationActionOneShotExecutionResult.privateProjectionSubstitutionRefused === true
      && applicationActionOneShotExecutionResult.candidateSubstitutionRefused === true
      && applicationActionOneShotExecutionResult.mutationResponseAcceptedAsSettlement === false
      && applicationActionOneShotExecutionResult.rawTypedValuesIncluded === false
      && applicationActionOneShotExecutionResult.rawResponseBodiesIncluded === false
      && applicationActionOneShotExecutionResult.sessionReferencesIncluded === false
      && applicationActionOneShotExecutionResult.providerProofIncluded === false
      && applicationActionOneShotExecutionResult.idempotencyKeyIncluded === false
      && applicationActionOneShotExecutionResult.mayReuseCapability === false
      && applicationActionOneShotExecutionResult.mayDispatchThroughSourceApi === true
      && applicationActionOneShotExecutionResult.publicCliRouteIntegrated === false
      && applicationActionOneShotExecutionResult.installedBrokerRouteIntegrated === false
      && applicationActionOneShotExecutionResult.realOriginDispatchProven === false
      && applicationActionOneShotExecutionResult.parallelExecutorAdded === false
      && Array.isArray(applicationActionOneShotExecutionResult.externalRuntimeComponentsImported)
      && applicationActionOneShotExecutionResult.externalRuntimeComponentsImported.length === 0
      && applicationActionOneShotExecutionResult.fableCreditsSpentUsd === 0
      && applicationActionOneShotExecutionResult.fableRetried === false
      && applicationActionOneShotExecutionResult.fablePriorAttemptSpentUsd === 6.65143225
      && applicationActionOneShotExecutionResult.fablePriorAttemptOutcome
        === 'http_400_credit_balance_too_low'
      && applicationActionOneShotExecutionResult.fableUsableResultReturned === false
      && applicationActionOneShotExecutionResult.fableChangedImplementationOrNextGate === false,
    r43_installed_application_action_broker_cli_passed:
      applicationActionInstalledBrokerCliResult.schema === 'apc-exp107-result.v1'
      && applicationActionInstalledBrokerCliResult.revision === 'R43F-35'
      && applicationActionInstalledBrokerCliResult.status === 'passed'
      && applicationActionInstalledBrokerCliResult.focusedTests === 1
      && applicationActionInstalledBrokerCliResult.focusedPassed === 1
      && applicationActionInstalledBrokerCliResult.fullTests === 357
      && applicationActionInstalledBrokerCliResult.fullPassed === 357
      && applicationActionInstalledBrokerCliResult.publicCliRouteIntegrated === true
      && applicationActionInstalledBrokerCliResult.installedBrokerRouteIntegrated === true
      && applicationActionInstalledBrokerCliResult.numericLoopbackOnly === true
      && applicationActionInstalledBrokerCliResult.realOriginDispatchProven === false
      && applicationActionInstalledBrokerCliResult.mfaChallenges === 1
      && applicationActionInstalledBrokerCliResult.preconditionTargetRequests === 1
      && applicationActionInstalledBrokerCliResult.mutationRequests === 1
      && applicationActionInstalledBrokerCliResult.postMutationReadbacks === 1
      && applicationActionInstalledBrokerCliResult.mutationResponseAmbiguous === true
      && applicationActionInstalledBrokerCliResult.independentReadbackSettled === true
      && applicationActionInstalledBrokerCliResult.duplicateMutationRequests === 0
      && applicationActionInstalledBrokerCliResult.candidateEmittedAsByproduct === true
      && applicationActionInstalledBrokerCliResult.candidateTargetRequests === 0
      && applicationActionInstalledBrokerCliResult.providerProofKeyRoleSeparated === true
      && applicationActionInstalledBrokerCliResult.publicSecretsIncluded === false
      && applicationActionInstalledBrokerCliResult.durableSecretsIncluded === false
      && applicationActionInstalledBrokerCliResult.parallelExecutorAdded === false
      && applicationActionInstalledBrokerCliResult.fableAttempted === true
      && applicationActionInstalledBrokerCliResult.fablePriorAttemptSpentUsd === 6.65143225
      && applicationActionInstalledBrokerCliResult.fableRemainingBudgetCapUsd === 13.34856775
      && applicationActionInstalledBrokerCliResult.fableInitialCheckpointAttemptCostUsd === 0
      && applicationActionInstalledBrokerCliResult.fableSuccessfulReviewCostUsd === 2.85598675
      && applicationActionInstalledBrokerCliResult.fableCumulativeApprovedSpendUsd === 9.507419
      && applicationActionInstalledBrokerCliResult.fableRemainingApprovedBudgetUsd === 10.492581
      && applicationActionInstalledBrokerCliResult.fableOutcome === 'completed'
      && applicationActionInstalledBrokerCliResult.fableUsableResultReturned === true
      && applicationActionInstalledBrokerCliResult.fableReviewCompleted === true
      && applicationActionInstalledBrokerCliResult.fableChangedImplementationOrNextGate === true,
    r43_action_reconciliation_family_gate_passed:
      applicationActionReconciliationFamilyGateResult.schema === 'apc-exp108-result.v1'
      && applicationActionReconciliationFamilyGateResult.revision === 'R43F-36A-B'
      && applicationActionReconciliationFamilyGateResult.status
        === 'passed_conformance_real_scope_block'
      && applicationActionReconciliationFamilyGateResult.fullTests === 357
      && applicationActionReconciliationFamilyGateResult.fullPassed === 357
      && applicationActionReconciliationFamilyGateResult.reconciliationPhaseDurable === true
      && applicationActionReconciliationFamilyGateResult.reconciliationPhaseTerminal === false
      && applicationActionReconciliationFamilyGateResult.totalMutationRequests === 1
      && applicationActionReconciliationFamilyGateResult.duplicateMutationRequests === 0
      && applicationActionReconciliationFamilyGateResult.resumeMutationRequests === 0
      && applicationActionReconciliationFamilyGateResult.resumeReadbackRequests === 1
      && applicationActionReconciliationFamilyGateResult.automaticRedispatch === false
      && applicationActionReconciliationFamilyGateResult.candidateEmittedAfterResume === true
      && applicationActionReconciliationFamilyGateResult.providerProofTrustUnified === true
      && applicationActionReconciliationFamilyGateResult.realOriginGuardStatus === 403
      && applicationActionReconciliationFamilyGateResult.realOriginApprovalEmitted === false
      && applicationActionReconciliationFamilyGateResult.realOriginMutationRequests === 0
      && applicationActionReconciliationFamilyGateResult.realOriginWriteProven === false
      && applicationActionReconciliationFamilyGateResult.newApplicationFamilyProven === false,
    r43_real_origin_f1_passed:
      applicationActionRealOriginF1Result.schema === 'apc-exp109-result.v1'
      && applicationActionRealOriginF1Result.revision === 'R43F-36F1'
      && applicationActionRealOriginF1Result.status === 'passed_real_origin_lifecycle'
      && applicationActionRealOriginF1Result.credentialReplacementStored === true
      && canonicalJson(applicationActionRealOriginF1Result.credentialScopes)
        === canonicalJson(['account:read', 'tag:read', 'tag:create', 'tag:delete'])
      && applicationActionRealOriginF1Result.preflightReadRequests === 2
      && applicationActionRealOriginF1Result.preflightMutationRequests === 0
      && applicationActionRealOriginF1Result.provisionMutationRequests === 1
      && applicationActionRealOriginF1Result.provisionIndependentReadback === true
      && applicationActionRealOriginF1Result.cleanupMutationRequests === 1
      && applicationActionRealOriginF1Result.cleanupIndependentAbsenceStatus === 404
      && applicationActionRealOriginF1Result.duplicateMutationRequests === 0
      && applicationActionRealOriginF1Result.durableEvidenceLoops === 2
      && applicationActionRealOriginF1Result.lifecycleComplete === true
      && applicationActionRealOriginF1Result.candidateDispatchAuthority === false
      && applicationActionRealOriginF1Result.candidateTargetRequests === 0
      && applicationActionRealOriginF1Result.realOriginWriteProven === true
      && applicationActionRealOriginF1Result.newApplicationFamilyProven === true
      && applicationActionRealOriginF1Result.productionEffectAuthorityClaimed === false,
    r43_installed_server_identity_correlation_passed:
      applicationActionServerIdentityInstalledResult.schema === 'apc-exp110-result.v1'
      && applicationActionServerIdentityInstalledResult.revision === 'R43F-36F2'
      && applicationActionServerIdentityInstalledResult.status
        === 'passed_installed_server_identity_correlation'
      && applicationActionServerIdentityInstalledResult.fullTests === 359
      && applicationActionServerIdentityInstalledResult.fullPassed === 359
      && applicationActionServerIdentityInstalledResult.installedBrokerRouteIntegrated === true
      && applicationActionServerIdentityInstalledResult.graphNodes === 3
      && applicationActionServerIdentityInstalledResult.guardAndReadbackDistinct === true
      && applicationActionServerIdentityInstalledResult.mutationResponseOutputs === 0
      && applicationActionServerIdentityInstalledResult.correlationCardinality === 'exactly_one'
      && applicationActionServerIdentityInstalledResult.completeCollectionRequired === true
      && applicationActionServerIdentityInstalledResult.preconditionTargetRequests === 1
      && applicationActionServerIdentityInstalledResult.mutationRequests === 1
      && applicationActionServerIdentityInstalledResult.mutationEffects === 1
      && applicationActionServerIdentityInstalledResult.mutationTransport === 'ambiguous_error'
      && applicationActionServerIdentityInstalledResult.postMutationReadbacks === 1
      && applicationActionServerIdentityInstalledResult.independentReadbackSettled === true
      && applicationActionServerIdentityInstalledResult
        .serverIdentityRecoveredFromMutationResponse === false
      && applicationActionServerIdentityInstalledResult.duplicateMutationRequests === 0
      && applicationActionServerIdentityInstalledResult.terminalReplayTargetRequests === 0
      && applicationActionServerIdentityInstalledResult.candidateEmittedAsByproduct === true
      && applicationActionServerIdentityInstalledResult.candidateTargetRequests === 0
      && applicationActionServerIdentityInstalledResult.candidateDispatchAuthority === false
      && applicationActionServerIdentityInstalledResult.zeroMatchRefused === true
      && applicationActionServerIdentityInstalledResult.duplicateMatchRefused === true
      && applicationActionServerIdentityInstalledResult.incompletePageRefused === true
      && applicationActionServerIdentityInstalledResult.oversizedPageRefused === true
      && applicationActionServerIdentityInstalledResult.unsupportedJsonPathRefused === true
      && applicationActionServerIdentityInstalledResult.publicSecretsIncluded === false
      && applicationActionServerIdentityInstalledResult.durableSecretsIncluded === false
      && applicationActionServerIdentityInstalledResult.parallelExecutorAdded === false
      && applicationActionServerIdentityInstalledResult.runtimeDependencyAdded === false
      && applicationActionServerIdentityInstalledResult.realOriginWriteProven === false
      && applicationActionServerIdentityInstalledResult
        .newIndependentApplicationFamilyProven === false,
    r43_broker_session_material_epoch_passed:
      applicationActionSecurityMaterialEpochResult.schema === 'apc-exp111-result.v1'
      && applicationActionSecurityMaterialEpochResult.revision === 'R43F-36F3'
      && applicationActionSecurityMaterialEpochResult.status
        === 'passed_broker_session_material_epoch'
      && applicationActionSecurityMaterialEpochResult.fullTests === 364
      && applicationActionSecurityMaterialEpochResult.fullPassed === 364
      && applicationActionSecurityMaterialEpochResult.valueFreeRecipe === true
      && applicationActionSecurityMaterialEpochResult.recipeKind
        === 'session_document_token_echo'
      && applicationActionSecurityMaterialEpochResult
        .materialSourceRequestsPerFullBinding === 1
      && applicationActionSecurityMaterialEpochResult.mutationRequests === 1
      && applicationActionSecurityMaterialEpochResult.mutationEffects === 1
      && applicationActionSecurityMaterialEpochResult.postMutationReadbacks === 1
      && applicationActionSecurityMaterialEpochResult.independentReadbackSettled === true
      && applicationActionSecurityMaterialEpochResult
        .detachedPreflightExecutionBoundaryProven === true
      && applicationActionSecurityMaterialEpochResult
        .tokenRotationBeforeExecutionRefused === true
      && applicationActionSecurityMaterialEpochResult
        .tokenRotationAfterIntentRecoveryVerified === true
      && applicationActionSecurityMaterialEpochResult.recoveryMaterialSourceRequests === 0
      && applicationActionSecurityMaterialEpochResult.recoveryMutationRequests === 0
      && applicationActionSecurityMaterialEpochResult.automaticRedispatch === false
      && applicationActionSecurityMaterialEpochResult.keyedMaterialEpoch === true
      && applicationActionSecurityMaterialEpochResult.bareTokenSha256Persisted === false
      && applicationActionSecurityMaterialEpochResult.publicSecretsIncluded === false
      && applicationActionSecurityMaterialEpochResult.durableSecretsIncluded === false
      && applicationActionSecurityMaterialEpochResult.candidateEmittedAsByproduct === true
      && applicationActionSecurityMaterialEpochResult.candidateTargetRequests === 0
      && applicationActionSecurityMaterialEpochResult.candidateDispatchAuthority === false
      && applicationActionSecurityMaterialEpochResult.baseGraphRequestDigestChanged === false
      && applicationActionSecurityMaterialEpochResult
        .applicationActionCliKeyCustodyIntegrated === true
      && applicationActionSecurityMaterialEpochResult
        .directBrokerApplicationRouteIntegrated === true
      && applicationActionSecurityMaterialEpochResult.coldMfaRouteIntegrated === false
      && applicationActionSecurityMaterialEpochResult.runtimeDependencyAdded === false
      && applicationActionSecurityMaterialEpochResult.realOriginWriteProven === false
      && applicationActionSecurityMaterialEpochResult
        .newIndependentApplicationFamilyProven === false,
    r43_cold_mfa_application_security_passed:
      applicationActionColdMfaSecurityResult.schema === 'apc-exp112-result.v1'
      && applicationActionColdMfaSecurityResult.revision === 'R43F-36F4'
      && applicationActionColdMfaSecurityResult.status
        === 'passed_installed_cold_mfa_application_security'
      && applicationActionColdMfaSecurityResult.fullTests === 367
      && applicationActionColdMfaSecurityResult.fullPassed === 367
      && applicationActionColdMfaSecurityResult.installedColdJobApplicationPackage === true
      && applicationActionColdMfaSecurityResult.rendererlessFormLogin === true
      && applicationActionColdMfaSecurityResult.rendererlessSsoContinuation === true
      && applicationActionColdMfaSecurityResult.typedOtpPause === true
      && applicationActionColdMfaSecurityResult.sameAuthenticatedSessionOwnsAction === true
      && applicationActionColdMfaSecurityResult.toughCookieOwnsCookieApplicability === true
      && applicationActionColdMfaSecurityResult.httpOnlyApplicationCookie === true
      && applicationActionColdMfaSecurityResult.valueFreeRecipe === true
      && applicationActionColdMfaSecurityResult.recipeKind
        === 'session_document_token_echo'
      && applicationActionColdMfaSecurityResult.approvalMaterialSourceRequests === 1
      && applicationActionColdMfaSecurityResult.preDispatchFreshnessRequests === 1
      && applicationActionColdMfaSecurityResult.postIntentMaterialSourceRequests === 0
      && applicationActionColdMfaSecurityResult.mutationRequests === 1
      && applicationActionColdMfaSecurityResult.mutationEffects === 1
      && applicationActionColdMfaSecurityResult.mutationTransport === 'ambiguous_error'
      && applicationActionColdMfaSecurityResult.postMutationReadbacks === 1
      && applicationActionColdMfaSecurityResult.independentReadbackSettled === true
      && applicationActionColdMfaSecurityResult.automaticRedispatch === false
      && applicationActionColdMfaSecurityResult.terminalReplayTargetRequests === 0
      && applicationActionColdMfaSecurityResult.tokenRotationBeforeIntentRefused === true
      && applicationActionColdMfaSecurityResult
        .tokenRotationBeforeIntentMutationRequests === 0
      && applicationActionColdMfaSecurityResult
        .tokenRotationBeforeIntentSettlementBindingCreated === false
      && applicationActionColdMfaSecurityResult
        .tokenRotationAfterCommitRecoveryVerified === true
      && applicationActionColdMfaSecurityResult.callerSuppliedCookie === false
      && applicationActionColdMfaSecurityResult.callerSuppliedSessionToken === false
      && applicationActionColdMfaSecurityResult.keyedMaterialEpoch === true
      && applicationActionColdMfaSecurityResult.bareSecretSha256Persisted === false
      && applicationActionColdMfaSecurityResult.publicSecretsIncluded === false
      && applicationActionColdMfaSecurityResult.durableSecretsIncluded === false
      && applicationActionColdMfaSecurityResult.candidateEmittedAsByproduct === true
      && applicationActionColdMfaSecurityResult.candidateTargetRequests === 0
      && applicationActionColdMfaSecurityResult.candidateDispatchAuthority === false
      && applicationActionColdMfaSecurityResult.parallelExecutorAdded === false
      && applicationActionColdMfaSecurityResult.runtimeDependencyAdded === false
      && applicationActionColdMfaSecurityResult.coldMfaRouteIntegrated === true
      && applicationActionColdMfaSecurityResult.realOriginWriteProven === false
      && applicationActionColdMfaSecurityResult
        .newIndependentApplicationFamilyProven === false,
    r43_response_driven_auth_continuation_passed:
      responseDerivedAuthContinuationResult.schema === 'apc-exp113-result.v1'
      && responseDerivedAuthContinuationResult.revision === 'R43F-36F5'
      && responseDerivedAuthContinuationResult.status
        === 'passed_response_derived_auth_continuation'
      && responseDerivedAuthContinuationResult.directJsonNavigation === true
      && responseDerivedAuthContinuationResult.responseDerivedBase64Form === true
      && responseDerivedAuthContinuationResult.uniqueProducerConsumerSinkRequired === true
      && responseDerivedAuthContinuationResult.realOriginReachedMetadataFactor === true
      && metadataFactorContinuationResult.schema === 'apc-exp114-result.v1'
      && metadataFactorContinuationResult.revision === 'R43F-36F5B'
      && metadataFactorContinuationResult.status === 'passed_metadata_factor_continuation'
      && metadataFactorContinuationResult.queryBoundMetadataGet === true
      && metadataFactorContinuationResult.responseMetadataForm === true
      && metadataFactorContinuationResult.exactlyOneRequiredField === true
      && metadataFactorContinuationResult.shippedViewTypeReconciled === true
      && metadataFactorContinuationResult.factorPostBeforeTerminalInput === false
      && metadataFactorContinuationResult.factorPostsPerSuccessfulRun === 1
      && metadataFactorContinuationResult.realOriginPromptReached === true
      && metadataFactorContinuationResult.realOriginFactorAccepted === true
      && responseDescribedReturnFormResult.schema === 'apc-exp115-result.v1'
      && responseDescribedReturnFormResult.revision === 'R43F-36F5C'
      && responseDescribedReturnFormResult.status
        === 'passed_response_described_return_form_conformance'
      && responseDescribedReturnFormResult.queryBoundReturnGet === true
      && responseDescribedReturnFormResult.responseDataActionMethodReconciled === true
      && responseDescribedReturnFormResult.objectKeyValueCorrelationProved === true
      && responseDescribedReturnFormResult.sameFormReceiverProved === true
      && responseDescribedReturnFormResult.returnGetsPerSuccessfulRun === 1
      && responseDescribedReturnFormResult.returnPostsPerSuccessfulRun === 1
      && responseDescribedReturnFormResult.nonPostMethodRefused === true
      && responseDescribedReturnFormResult.realOriginReturnModuleObserved === true
      && responseDescribedReturnFormResult.realOriginTargetTransitionProven === false
      && helperReturnedFormContinuationResult.schema === 'apc-exp116-result.v1'
      && helperReturnedFormContinuationResult.revision === 'R43F-36F5D'
      && helperReturnedFormContinuationResult.status
        === 'passed_helper_returned_form_and_installed_read_bridge'
      && helperReturnedFormContinuationResult.zeroArgumentHelperRequired === true
      && helperReturnedFormContinuationResult.hiddenInputContractProved === true
      && helperReturnedFormContinuationResult.uniqueHelperBindingRequired === true
      && helperReturnedFormContinuationResult.duplicateHelperRefused === true
      && helperReturnedFormContinuationResult.liveSelectRecipes === 1
      && helperReturnedFormContinuationResult.brokerTests === 10
      && helperReturnedFormContinuationResult.brokerPassed === 10
      && helperReturnedFormContinuationResult.brokerAssertions === 169
      && helperReturnedFormContinuationResult.installedBrokerExecuteReadAccepted === true
      && helperReturnedFormContinuationResult.realOriginNoEchoMfaReached === true
      && helperReturnedFormContinuationResult.realOriginTargetTransitionProven === false
      && sameOriginReturnReconciliationResult.schema
        === 'apc-exp116b-same-origin-return-reconciliation-result.v1'
      && sameOriginReturnReconciliationResult.revision === 'R43F-36F5E'
      && sameOriginReturnReconciliationResult.status
        === 'pass_with_fresh_factor_rerun_pending'
      && sameOriginReturnReconciliationResult.conformance?.passed === 9
      && sameOriginReturnReconciliationResult.conformance?.failed === 0
      && sameOriginReturnReconciliationResult.conformance?.unprovedOriginRefused === true
      && sameOriginReturnReconciliationResult.conformance?.reassignedOriginRefused === true
      && sameOriginReturnReconciliationResult.conformance?.usedIndexParameterRefused === true
      && sameOriginReturnReconciliationResult.currentArtifacts?.mainBundle
        ?.returnProducerCount === 1
      && sameOriginReturnReconciliationResult.currentArtifacts?.returnModule
        ?.returnConsumerCount === 1
      && sameOriginReturnReconciliationResult.operatedReadOnlyRun?.factorSubmitted === true
      && sameOriginReturnReconciliationResult.operatedReadOnlyRun
        ?.postFactorReturnReached === true
      && sameOriginReturnReconciliationResult.operatedReadOnlyRun
        ?.authenticatedApplicationReached === false
      && sameOriginReturnReconciliationResult.operatedReadOnlyRun
        ?.applicationReadExecuted === false
      && sameOriginReturnReconciliationResult.operatedReadOnlyRun
        ?.applicationMutationExecuted === false
      && sameOriginReturnReconciliationResult.promotion
        ?.exactArtifactReconciliationPassed === true
      && sameOriginReturnReconciliationResult.promotion?.freshOwnerFactorRerunRequired === true
      && sameOriginReturnReconciliationResult.promotion?.realOriginAuthenticatedReadProven === false
      && [responseDerivedAuthContinuationResult, metadataFactorContinuationResult,
        responseDescribedReturnFormResult, helperReturnedFormContinuationResult]
        .every(result => result.focusedTests === 9
        && result.focusedPassed === 9 && result.fullTests === 371
        && result.fullPassed === 371 && result.targetCodeExecuted === false
        && result.oneShotCommitment === true && result.publicSecretsIncluded === false
        && result.durableSecretsIncluded === false && result.applicationReadExecuted === false
        && result.applicationMutationAuthority === false && result.runtimeDependencyAdded === false),
    r43_declared_adapter_byproduct_passed:
      declaredAdapterByproductResult.schema
        === 'apc-exp71-declared-lifecycle-adapter-byproduct-result.v1'
      && declaredAdapterByproductResult.revision === 'R43E'
      && declaredAdapterByproductResult.status === 'pass_conformance_live_scope_block'
      && declaredAdapterByproductResult.conformance?.status === 'pass'
      && canonicalJson(declaredAdapterByproductResult.conformance?.declaredPhases)
        === canonicalJson(['provision', 'cleanup'])
      && declaredAdapterByproductResult.conformance?.cleanupExpectedStatus === 404
      && declaredAdapterByproductResult.conformance?.candidateDigestsEqual === true
      && declaredAdapterByproductResult.conformance?.targetRequestsDuringForge === 0
      && declaredAdapterByproductResult.conformance?.privateValuesIncluded === false
      && declaredAdapterByproductResult.conformance?.dummyRolesAdded === false
      && declaredAdapterByproductResult.broker?.candidateOutputRequired === true
      && declaredAdapterByproductResult.broker?.candidateOutputAbsoluteAndDistinct === true
      && declaredAdapterByproductResult.candidate?.dispatchAuthority === false
      && declaredAdapterByproductResult.candidate?.mayIssueCapability === false,
    r43_declared_adapter_replay_passed:
      declaredAdapterReplayResult.schema === 'apc-exp72-declared-projection-replay-result.v1'
      && declaredAdapterReplayResult.revision === 'R43E-1'
      && declaredAdapterReplayResult.status === 'pass_conformance_live_scope_block'
      && declaredAdapterReplayResult.conformance?.status === 'pass'
      && declaredAdapterReplayResult.conformance?.completedDeclaredRuns === 2
      && declaredAdapterReplayResult.conformance?.distinctPrivateInputBindings === 2
      && declaredAdapterReplayResult.conformance?.structuralAdapterIdentities === 1
      && canonicalJson(declaredAdapterReplayResult.conformance?.declaredRoles)
        === canonicalJson(['provision', 'cleanup'])
      && declaredAdapterReplayResult.conformance?.guardRequestsRecomputedPerRun === 2
      && declaredAdapterReplayResult.conformance?.ownedGuardProjectionsReplayedPerRun === 1
      && declaredAdapterReplayResult.conformance?.cleanupExpectedStatus === 404
      && declaredAdapterReplayResult.conformance?.cleanupObservedStatus === 404
      && declaredAdapterReplayResult.conformance?.runOrderInvariant === true
      && declaredAdapterReplayResult.conformance?.targetRequestsDuringReplay === 0
      && declaredAdapterReplayResult.conformance?.privateValuesIncluded === false
      && declaredAdapterReplayResult.falsification?.missingGuardProjectionRefused === true
      && declaredAdapterReplayResult.falsification?.detachedGuardProjectionRefused === true
      && declaredAdapterReplayResult.falsification?.statusTamperRefused === true
      && declaredAdapterReplayResult.artifact?.dispatchAuthority === false
      && declaredAdapterReplayResult.artifact?.mayIssueCapability === false,
    r43_server_identity_correlation_passed:
      serverIdentityCorrelationResult.schema
        === 'apc-exp73-server-identity-correlation-result.v1'
      && serverIdentityCorrelationResult.revision === 'R43F-0'
      && serverIdentityCorrelationResult.status === 'conformance_pass'
      && serverIdentityCorrelationResult.dispatchAuthority === false
      && serverIdentityCorrelationResult.liveProviderEffects === 0
      && serverIdentityCorrelationResult.protocol?.provider === 'digitalocean'
      && serverIdentityCorrelationResult.protocol?.family === 'ssh_keys'
      && serverIdentityCorrelationResult.protocol?.selectedOperations === 4
      && serverIdentityCorrelationResult.protocol?.projectionGaps === 0
      && serverIdentityCorrelationResult.compiler?.nodes === 6
      && serverIdentityCorrelationResult.compiler?.effects === 2
      && serverIdentityCorrelationResult.compiler?.mutationResponseOutputs === 0
      && serverIdentityCorrelationResult.compiler?.identitySource
        === 'independent_exact_one_correlation'
      && serverIdentityCorrelationResult.runtime?.completedRuns === 2
      && new Set(serverIdentityCorrelationResult.runtime?.serverGeneratedIds ?? []).size === 2
      && serverIdentityCorrelationResult.runtime?.provisionResponsesDroppedAfterCommit === 2
      && serverIdentityCorrelationResult.runtime?.provisionRequests === 2
      && serverIdentityCorrelationResult.runtime?.provisionEffects === 2
      && serverIdentityCorrelationResult.runtime?.cleanupRequests === 2
      && serverIdentityCorrelationResult.runtime?.cleanupEffects === 2
      && serverIdentityCorrelationResult.runtime?.duplicateMutationDispatches === 0
      && serverIdentityCorrelationResult.runtime?.terminalAbsenceSettlements === 2
      && serverIdentityCorrelationResult.adapter?.candidateForged === true
      && serverIdentityCorrelationResult.adapter?.multiRunReconciled === true
      && serverIdentityCorrelationResult.adapter?.targetRequestsDuringForgeAndReplay === 0
      && serverIdentityCorrelationResult.adapter?.privateValuesSerialized === false
      && serverIdentityCorrelationResult.adapter?.mayIssueCapability === false
      && serverIdentityCorrelationResult.refusals?.includes('zero_matches')
      && serverIdentityCorrelationResult.refusals?.includes('duplicate_matches')
      && serverIdentityCorrelationResult.refusals?.includes('incomplete_page')
      && serverIdentityCorrelationResult.refusals?.includes('collection_budget_exceeded')
      && serverIdentityCorrelationResult.refusals?.includes('unsupported_jsonpath')
      && serverIdentityCorrelationResult.refusals?.includes('correlation_as_state')
      && serverIdentityCorrelationResult.refusals?.includes('identity_detached_from_resource')
      && serverIdentityCorrelationResult.componentDecision?.package === '@swaggerexpert/jsonpath'
      && serverIdentityCorrelationResult.componentDecision?.version === '4.0.4'
      && serverIdentityCorrelationResult.fable?.creditsSpent === 0,
    r43_correlation_adapter_falsification_passed:
      correlationAdapterFalsificationResult.schema
        === 'apc-exp74-correlation-aware-adapter-falsification-result.v1'
      && correlationAdapterFalsificationResult.revision === 'R43F-1'
      && correlationAdapterFalsificationResult.status === 'conformance_pass'
      && correlationAdapterFalsificationResult.dispatchAuthority === false
      && correlationAdapterFalsificationResult.liveProviderEffects === 0
      && correlationAdapterFalsificationResult.testGate?.fullTests === 285
      && correlationAdapterFalsificationResult.testGate?.fullPassed === 285
      && correlationAdapterFalsificationResult.testGate?.fullFailed === 0
      && correlationAdapterFalsificationResult.reduction?.evidenceRuns === 2
      && correlationAdapterFalsificationResult.reduction?.acceptedDeletions === 0
      && correlationAdapterFalsificationResult.reduction?.zeroDeletionFixedPoint === true
      && correlationAdapterFalsificationResult.reduction?.completeRefusedPass === true
      && correlationAdapterFalsificationResult.reduction?.targetRequests === 0
      && correlationAdapterFalsificationResult.falsification?.correlationMutantsKilled === 14
      && correlationAdapterFalsificationResult.falsification?.requestDependencyMutantsKilled === 4
      && correlationAdapterFalsificationResult.falsification?.strictAssertionMutantsKilled === 6
      && correlationAdapterFalsificationResult.falsification?.correlationUniqueScalarMutants === 0
      && correlationAdapterFalsificationResult.falsification?.allCorrelationObligationsKilled === true
      && correlationAdapterFalsificationResult.falsification?.allRequestDependenciesSensitive === true
      && correlationAdapterFalsificationResult.falsification?.targetRequests === 0
      && correlationAdapterFalsificationResult.provenance?.freshGuardCovered === true
      && correlationAdapterFalsificationResult.provenance?.cleanupEffectCovered === true
      && correlationAdapterFalsificationResult.artifacts?.directAndCliEqual === true
      && correlationAdapterFalsificationResult.artifacts?.rawObservedValuesIncluded === false
      && correlationAdapterFalsificationResult.artifacts?.serverGeneratedIdsIncluded === false
      && correlationAdapterFalsificationResult.artifacts?.mayIssueCapability === false
      && correlationAdapterFalsificationResult.componentDecision?.runtimeDependencyAdded === false
      && correlationAdapterFalsificationResult.fable?.creditsSpent === 0,
    r43_declared_correlation_current_evidence_passed:
      declaredCorrelationCurrentEvidenceResult.schema
        === 'apc-exp75-declared-correlation-current-evidence-result.v1'
      && declaredCorrelationCurrentEvidenceResult.revision === 'R43F-2'
      && declaredCorrelationCurrentEvidenceResult.status === 'conformance_pass'
      && declaredCorrelationCurrentEvidenceResult.dispatchAuthority === false
      && declaredCorrelationCurrentEvidenceResult.liveProviderEffects === 0
      && declaredCorrelationCurrentEvidenceResult.testGate?.fullTests === 285
      && declaredCorrelationCurrentEvidenceResult.testGate?.fullPassed
        === declaredCorrelationCurrentEvidenceResult.testGate?.fullTests
      && declaredCorrelationCurrentEvidenceResult.testGate?.fullFailed === 0
      && declaredCorrelationCurrentEvidenceResult.compatibility?.evidenceRuns === 2
      && declaredCorrelationCurrentEvidenceResult.compatibility?.retainedCorrelationContracts === 1
      && declaredCorrelationCurrentEvidenceResult.compatibility?.retainedDeclaredPhases === 2
      && declaredCorrelationCurrentEvidenceResult.compatibility?.semanticFamilies === 6
      && declaredCorrelationCurrentEvidenceResult.compatibility?.derivedDigestNormalization === true
      && declaredCorrelationCurrentEvidenceResult.compatibility?.exactPortableProgramReprojection === true
      && declaredCorrelationCurrentEvidenceResult.compatibility?.directAndCliEqual === true
      && declaredCorrelationCurrentEvidenceResult.compatibility?.targetRequests === 0
      && declaredCorrelationCurrentEvidenceResult.falsification?.invalidated === true
      && canonicalJson(declaredCorrelationCurrentEvidenceResult.falsification?.reasonCodes)
        === canonicalJson(['response_contract', 'verification_policy'])
      && declaredCorrelationCurrentEvidenceResult.falsification?.mayProceedToLiveShadow === false
      && declaredCorrelationCurrentEvidenceResult.falsification?.targetRequests === 0
      && declaredCorrelationCurrentEvidenceResult.legacy?.r35VersionPreserved
        === 'r35-current-evidence-v1'
      && declaredCorrelationCurrentEvidenceResult.artifacts?.rawObservedValuesIncluded === false
      && declaredCorrelationCurrentEvidenceResult.artifacts?.serverGeneratedIdsIncluded === false
      && declaredCorrelationCurrentEvidenceResult.artifacts?.mayIssueCapability === false
      && declaredCorrelationCurrentEvidenceResult.componentDecision?.runtimeDependencyAdded === false
      && declaredCorrelationCurrentEvidenceResult.fable?.creditsSpent === 0,
    r43_declared_correlation_live_shadow_passed:
      declaredCorrelationLiveShadowResult.schema
        === 'apc-exp76-declared-correlation-live-shadow-result.v1'
      && declaredCorrelationLiveShadowResult.revision === 'R43F-3'
      && declaredCorrelationLiveShadowResult.status === 'conformance_pass'
      && declaredCorrelationLiveShadowResult.dispatchAuthority === false
      && declaredCorrelationLiveShadowResult.testGate?.fullTests === 285
      && declaredCorrelationLiveShadowResult.testGate?.fullPassed
        === declaredCorrelationLiveShadowResult.testGate?.fullTests
      && declaredCorrelationLiveShadowResult.testGate?.fullFailed === 0
      && declaredCorrelationLiveShadowResult.matched?.version
        === 'r43f3-declared-correlation-live-shadow-v1'
      && declaredCorrelationLiveShadowResult.matched?.readbackMethod === 'GET'
      && declaredCorrelationLiveShadowResult.matched?.targetRequests === 1
      && declaredCorrelationLiveShadowResult.matched?.mutationRequests === 0
      && declaredCorrelationLiveShadowResult.matched?.retainedOutputsCompared === 4
      && declaredCorrelationLiveShadowResult.matched?.correlationStructurallyVerified === true
      && declaredCorrelationLiveShadowResult.matched?.settlementMatched === true
      && declaredCorrelationLiveShadowResult.matched?.primaryResultAuthority === true
      && declaredCorrelationLiveShadowResult.matched?.directPassed === true
      && declaredCorrelationLiveShadowResult.matched?.separateProcessCliPassed === true
      && declaredCorrelationLiveShadowResult.matched?.durablePhaseReceiptRecorded === true
      && declaredCorrelationLiveShadowResult.falsification?.invalidated === true
      && declaredCorrelationLiveShadowResult.falsification?.reasonCode
        === 'response_correlation_cardinality_unproved'
      && declaredCorrelationLiveShadowResult.falsification?.targetRequests === 1
      && declaredCorrelationLiveShadowResult.falsification?.mutationRequests === 0
      && declaredCorrelationLiveShadowResult.falsification?.resealedCorrelationDigestRefused === true
      && declaredCorrelationLiveShadowResult.falsification?.automaticRedispatch === false
      && declaredCorrelationLiveShadowResult.legacy?.r36VersionPreserved
        === 'r36-live-shadow-v1'
      && declaredCorrelationLiveShadowResult.artifacts?.rawObservedValuesIncluded === false
      && declaredCorrelationLiveShadowResult.artifacts?.serverGeneratedIdsIncluded === false
      && declaredCorrelationLiveShadowResult.artifacts?.mayIssueCapability === false
      && declaredCorrelationLiveShadowResult.artifacts?.effectDispatchAuthority === false
      && declaredCorrelationLiveShadowResult.componentDecision?.runtimeDependencyAdded === false
      && declaredCorrelationLiveShadowResult.fable?.creditsSpent === 0,
    r43_mixed_settlement_lifecycle_shadow_passed:
      mixedSettlementLifecycleShadowResult.schema
        === 'apc-exp77-mixed-settlement-lifecycle-shadow-result.v1'
      && mixedSettlementLifecycleShadowResult.revision === 'R43F-4'
      && mixedSettlementLifecycleShadowResult.status === 'conformance_pass'
      && mixedSettlementLifecycleShadowResult.dispatchAuthority === false
      && mixedSettlementLifecycleShadowResult.testGate?.fullTests === 285
      && mixedSettlementLifecycleShadowResult.testGate?.fullPassed
        === mixedSettlementLifecycleShadowResult.testGate?.fullTests
      && mixedSettlementLifecycleShadowResult.testGate?.fullFailed === 0
      && mixedSettlementLifecycleShadowResult.durableEvidence?.settledEdgeDigestBound === true
      && mixedSettlementLifecycleShadowResult.durableEvidence?.rawObservedValuesIncluded === false
      && mixedSettlementLifecycleShadowResult.lifecycle?.version
        === 'r43f4-declared-mixed-settlement-lifecycle-shadow-v1'
      && canonicalJson(mixedSettlementLifecycleShadowResult.lifecycle?.roles)
        === canonicalJson(['provision', 'cleanup'])
      && mixedSettlementLifecycleShadowResult.lifecycle?.shadowTargetRequests === 2
      && mixedSettlementLifecycleShadowResult.lifecycle?.shadowMutationRequests === 0
      && mixedSettlementLifecycleShadowResult.lifecycle?.accumulationTargetRequests === 0
      && mixedSettlementLifecycleShadowResult.lifecycle?.directPassed === true
      && mixedSettlementLifecycleShadowResult.lifecycle?.separateProcessCliPassed === true
      && mixedSettlementLifecycleShadowResult.statusShadow?.version
        === 'r43f4-declared-status-live-shadow-v1'
      && mixedSettlementLifecycleShadowResult.statusShadow?.expectedStatus === 404
      && mixedSettlementLifecycleShadowResult.statusShadow?.candidateStatus === 404
      && mixedSettlementLifecycleShadowResult.statusShadow?.invalidJsonBodyMatched === true
      && mixedSettlementLifecycleShadowResult.statusShadow?.bodyEqualityRequired === false
      && mixedSettlementLifecycleShadowResult.falsification?.candidateStatus === 410
      && mixedSettlementLifecycleShadowResult.falsification?.targetRequests === 1
      && mixedSettlementLifecycleShadowResult.falsification?.invalidated === true
      && mixedSettlementLifecycleShadowResult.falsification?.reasonCode
        === 'exact_read_response_invalid'
      && mixedSettlementLifecycleShadowResult.falsification
        ?.durableControlEnvelopeTamperRefused === true
      && mixedSettlementLifecycleShadowResult.legacy?.r36VersionPreserved
        === 'r36-live-shadow-v1'
      && mixedSettlementLifecycleShadowResult.legacy?.r37VersionPreserved
        === 'r37-lifecycle-shadow-v1'
      && mixedSettlementLifecycleShadowResult.artifacts?.privateInputsIncluded === false
      && mixedSettlementLifecycleShadowResult.artifacts?.serverGeneratedIdsIncluded === false
      && mixedSettlementLifecycleShadowResult.artifacts?.mayIssueCapability === false
      && mixedSettlementLifecycleShadowResult.artifacts?.effectDispatchAuthority === false
      && mixedSettlementLifecycleShadowResult.componentDecision?.runtimeDependencyAdded === false
      && mixedSettlementLifecycleShadowResult.fable?.creditsSpent === 0,
    r43_declared_independent_trial_passed:
      declaredIndependentTrialResult.schema
        === 'apc-exp78-declared-independent-trial-result.v1'
      && declaredIndependentTrialResult.revision === 'R43F-5'
      && declaredIndependentTrialResult.status === 'conformance_pass'
      && declaredIndependentTrialResult.dispatchAuthority === false
      && declaredIndependentTrialResult.testGate?.fullTests === 285
      && declaredIndependentTrialResult.testGate?.fullPassed
        === declaredIndependentTrialResult.testGate?.fullTests
      && declaredIndependentTrialResult.testGate?.fullFailed === 0
      && declaredIndependentTrialResult.proofModel?.version
        === 'r43f5-declared-independent-trial-v1'
      && declaredIndependentTrialResult.proofModel?.lifecycleShadowVersion
        === 'r43f4-declared-mixed-settlement-lifecycle-shadow-v1'
      && declaredIndependentTrialResult.proofModel?.legacyVersionPreserved
        === 'r38-independent-trial-v1'
      && declaredIndependentTrialResult.proofModel?.proofModelsMayMix === false
      && declaredIndependentTrialResult.proofModel?.topologyDigestBound === true
      && declaredIndependentTrialResult.proofModel?.responseEnvelopeEvidenceRootBound === true
      && declaredIndependentTrialResult.trials?.count === 2
      && declaredIndependentTrialResult.trials?.matchedLifecyclePhasesPerTrial === 2
      && declaredIndependentTrialResult.trials?.observedShadowTargetRequestsPerTrial === 2
      && declaredIndependentTrialResult.trials?.distinctInputPartitions === 2
      && declaredIndependentTrialResult.trials?.distinctSessionPartitions === 2
      && declaredIndependentTrialResult.trials?.trustedDeploymentWitnesses === 2
      && declaredIndependentTrialResult.trials?.distinctDeployments === 2
      && declaredIndependentTrialResult.proposal?.observedShadowTargetRequests === 4
      && declaredIndependentTrialResult.proposal?.targetRequests === 0
      && declaredIndependentTrialResult.proposal?.mutationRequests === 0
      && declaredIndependentTrialResult.proposal?.directAndCliEqual === true
      && declaredIndependentTrialResult.proposal?.mayPromoteAdapter === false
      && declaredIndependentTrialResult.proposal?.maySignPromotedAdapter === false
      && declaredIndependentTrialResult.proposal?.effectDispatchAuthority === false
      && declaredIndependentTrialResult.falsification?.repeatedDeploymentRefused === true
      && declaredIndependentTrialResult.falsification?.resealedTopologyMismatchRefused === true
      && declaredIndependentTrialResult.falsification?.mixedProofModelsRefused === true
      && declaredIndependentTrialResult.falsification?.wrongArtifactWitnessRefused === true
      && declaredIndependentTrialResult.artifacts?.privateInputsIncluded === false
      && declaredIndependentTrialResult.artifacts?.serverGeneratedIdsIncluded === false
      && declaredIndependentTrialResult.componentDecision?.runtimeDependencyAdded === false
      && declaredIndependentTrialResult.fable?.creditsSpent === 0,
    r43_declared_cartesian_promotion_passed:
      declaredCartesianPromotionResult.schema
        === 'apc-exp79-declared-cartesian-promotion-result.v1'
      && declaredCartesianPromotionResult.revision === 'R43F-6'
      && declaredCartesianPromotionResult.status === 'conformance_pass'
      && declaredCartesianPromotionResult.dispatchAuthority === false
      && declaredCartesianPromotionResult.testGate?.fullTests === 285
      && declaredCartesianPromotionResult.testGate?.fullPassed
        === declaredCartesianPromotionResult.testGate?.fullTests
      && declaredCartesianPromotionResult.testGate?.fullFailed === 0
      && declaredCartesianPromotionResult.proofModel?.version
        === 'r43f6-declared-cartesian-promotion-v1'
      && declaredCartesianPromotionResult.proofModel?.independentTrialVersion
        === 'r43f5-declared-independent-trial-v1'
      && declaredCartesianPromotionResult.proofModel?.lifecycleShadowVersion
        === 'r43f4-declared-mixed-settlement-lifecycle-shadow-v1'
      && declaredCartesianPromotionResult.proofModel?.legacyVersionPreserved
        === 'r39-cartesian-promotion-v1'
      && declaredCartesianPromotionResult.proofModel?.portableTopologyReproduced === true
      && declaredCartesianPromotionResult.proofModel?.responseEnvelopeEvidenceRootsSigned === 9
      && declaredCartesianPromotionResult.grid?.inputPartitions === 3
      && declaredCartesianPromotionResult.grid?.deploymentSnapshots === 3
      && declaredCartesianPromotionResult.grid?.sessions === 9
      && declaredCartesianPromotionResult.grid?.cells === 9
      && declaredCartesianPromotionResult.grid?.latinBatches === 3
      && declaredCartesianPromotionResult.grid?.completeCartesianProduct === true
      && declaredCartesianPromotionResult.grid?.observedShadowTargetRequests === 18
      && declaredCartesianPromotionResult.grid?.promotionTargetRequests === 0
      && declaredCartesianPromotionResult.grid?.promotionMutationRequests === 0
      && declaredCartesianPromotionResult.promotion?.activeArtifactDriftInvalidated === true
      && declaredCartesianPromotionResult.promotion?.durableReplayEqual === true
      && declaredCartesianPromotionResult.promotion?.directAndCliEqual === true
      && declaredCartesianPromotionResult.promotion?.cliVerificationPassed === true
      && declaredCartesianPromotionResult.promotion?.durableWatermarks === 3
      && declaredCartesianPromotionResult.promotion?.mayEnterWarmValidation === true
      && declaredCartesianPromotionResult.promotion?.mayIssueCapability === false
      && declaredCartesianPromotionResult.promotion?.effectDispatchAuthority === false
      && declaredCartesianPromotionResult.falsification?.incompleteGridRefused === true
      && declaredCartesianPromotionResult.falsification?.responseEnvelopeTamperRefused === true
      && declaredCartesianPromotionResult.falsification?.topologyMismatchRefused === true
      && declaredCartesianPromotionResult.falsification?.proofModelConfusionRefused === true
      && declaredCartesianPromotionResult.falsification?.deploymentRollbackRefused === true
      && declaredCartesianPromotionResult.falsification?.deploymentEquivocationRefused === true
      && declaredCartesianPromotionResult.artifacts?.privateInputsIncluded === false
      && declaredCartesianPromotionResult.artifacts?.serverGeneratedIdsIncluded === false
      && declaredCartesianPromotionResult.componentDecision?.runtimeDependencyAdded === false
      && declaredCartesianPromotionResult.fable?.creditsSpent === 0,
    r43_declared_authenticated_continuation_passed:
      declaredAuthenticatedContinuationResult.schema
        === 'apc-exp80-declared-authenticated-continuation-result.v1'
      && declaredAuthenticatedContinuationResult.revision === 'R43F-7'
      && declaredAuthenticatedContinuationResult.status === 'conformance_pass'
      && declaredAuthenticatedContinuationResult.dispatchAuthority === false
      && declaredAuthenticatedContinuationResult.testGate?.fullTests === 285
      && declaredAuthenticatedContinuationResult.testGate?.fullPassed
        === declaredAuthenticatedContinuationResult.testGate?.fullTests
      && declaredAuthenticatedContinuationResult.testGate?.fullFailed === 0
      && declaredAuthenticatedContinuationResult.proofModel?.version
        === 'r43f7-declared-authenticated-adapter-continuation-v1'
      && declaredAuthenticatedContinuationResult.proofModel?.schema
        === 'apc-authenticated-declared-adapter-validation.v1'
      && declaredAuthenticatedContinuationResult.proofModel?.legacyVersionPreserved
        === 'r40-authenticated-adapter-continuation-v1'
      && declaredAuthenticatedContinuationResult.proofModel?.promotionVersionBound
        === 'r43f6-declared-cartesian-promotion-v1'
      && declaredAuthenticatedContinuationResult.proofModel?.lifecycleShadowVersionBound
        === 'r43f4-declared-mixed-settlement-lifecycle-shadow-v1'
      && declaredAuthenticatedContinuationResult.proofModel?.lifecycleTopologyBound === true
      && declaredAuthenticatedContinuationResult.proofModel?.invocationContractBound === true
      && declaredAuthenticatedContinuationResult.proofModel?.durablePromotionProofModelChecked
        === true
      && declaredAuthenticatedContinuationResult.frontier?.naturalPhases === 2
      && declaredAuthenticatedContinuationResult.frontier?.firstGuardMethod === 'GET'
      && declaredAuthenticatedContinuationResult.frontier?.firstEffectMethod === 'POST'
      && declaredAuthenticatedContinuationResult.frontier?.binderTargetRequests === 0
      && declaredAuthenticatedContinuationResult.frontier?.binderMutationRequests === 0
      && declaredAuthenticatedContinuationResult.frontier?.durableReplayEqual === true
      && declaredAuthenticatedContinuationResult.falsification?.invalidInvocationRefused === true
      && declaredAuthenticatedContinuationResult.falsification?.guardDriftRefused === true
      && declaredAuthenticatedContinuationResult.falsification?.accountSubstitutionRefused === true
      && declaredAuthenticatedContinuationResult.falsification?.journalProofModelRelabelRefused
        === true
      && declaredAuthenticatedContinuationResult.falsification?.legacyR41ConsumptionRefused === true
      && declaredAuthenticatedContinuationResult.artifacts?.rawTypedValuesIncluded === false
      && declaredAuthenticatedContinuationResult.artifacts?.sessionReferencesIncluded === false
      && declaredAuthenticatedContinuationResult.componentDecision?.sharedLifecycleRecompilerExtracted
        === true
      && declaredAuthenticatedContinuationResult.componentDecision?.runtimeDependencyAdded === false
      && declaredAuthenticatedContinuationResult.fable?.creditsSpent === 0,
    r43_declared_capability_admission_passed:
      declaredCapabilityAdmissionResult.schema
        === 'apc-exp81-declared-capability-admission-result.v1'
      && declaredCapabilityAdmissionResult.revision === 'R43F-8'
      && declaredCapabilityAdmissionResult.status === 'conformance_pass'
      && declaredCapabilityAdmissionResult.dispatchAuthority === false
      && declaredCapabilityAdmissionResult.testGate?.fullTests === 285
      && declaredCapabilityAdmissionResult.testGate?.fullPassed
        === declaredCapabilityAdmissionResult.testGate?.fullTests
      && declaredCapabilityAdmissionResult.testGate?.fullFailed === 0
      && declaredCapabilityAdmissionResult.proofModel?.version
        === 'r43f8-declared-first-guard-capability-admission-v1'
      && declaredCapabilityAdmissionResult.proofModel?.claimSchema
        === 'apc-authenticated-declared-adapter-admission-claim.v1'
      && declaredCapabilityAdmissionResult.proofModel?.capabilityBindingSchema
        === 'apc-authenticated-declared-adapter-capability-binding.v1'
      && declaredCapabilityAdmissionResult.proofModel?.receiptSchema
        === 'apc-authenticated-declared-adapter-capability-admission.v1'
      && declaredCapabilityAdmissionResult.proofModel?.capabilityPolicy
        === 'verified-action-declared-lifecycle-authenticated-adapter-v1'
      && declaredCapabilityAdmissionResult.proofModel?.legacyVersionPreserved
        === 'r41-authenticated-first-edge-capability-admission-v1'
      && declaredCapabilityAdmissionResult.proofModel?.lifecycleTopologyBound === true
      && declaredCapabilityAdmissionResult.proofModel?.invocationContractBound === true
      && declaredCapabilityAdmissionResult.proofModel?.guardRequestResponseBound === true
      && declaredCapabilityAdmissionResult.proofModel?.effectRequestBodyBound === true
      && declaredCapabilityAdmissionResult.admission?.validationConsumptions === 1
      && declaredCapabilityAdmissionResult.admission?.guardTargetRequests === 1
      && declaredCapabilityAdmissionResult.admission?.mutationRequests === 0
      && declaredCapabilityAdmissionResult.admission?.capabilitiesIssued === 1
      && declaredCapabilityAdmissionResult.admission?.approvalsHeld === 1
      && declaredCapabilityAdmissionResult.admission?.effectDispatches === 0
      && declaredCapabilityAdmissionResult.admission?.durableReplayEqual === true
      && declaredCapabilityAdmissionResult.falsification?.manifestArgumentSubstitutionRefused
        === true
      && declaredCapabilityAdmissionResult.falsification?.topologySubstitutionRefused === true
      && declaredCapabilityAdmissionResult.falsification?.directChildDispatchRefused === true
      && declaredCapabilityAdmissionResult.falsification?.declaredR42ExecutionClaimRefused
        === true
      && declaredCapabilityAdmissionResult.falsification?.executionRowsAfterRefusal === 0
      && declaredCapabilityAdmissionResult.falsification?.authFlowUnchangedAfterR42Refusal
        === true
      && declaredCapabilityAdmissionResult.artifacts?.rawTypedValuesIncluded === false
      && declaredCapabilityAdmissionResult.artifacts?.sessionReferencesIncluded === false
      && declaredCapabilityAdmissionResult.componentDecision?.parallelExecutorAdded === false
      && declaredCapabilityAdmissionResult.componentDecision?.runtimeDependencyAdded === false
      && declaredCapabilityAdmissionResult.fable?.creditsSpent === 0,
    r43_declared_first_effect_execution_passed:
      declaredFirstEffectExecutionResult.schema
        === 'apc-exp82-declared-first-effect-execution-result.v1'
      && declaredFirstEffectExecutionResult.revision === 'R43F-9'
      && declaredFirstEffectExecutionResult.status === 'conformance_pass'
      && declaredFirstEffectExecutionResult.dispatchAuthority
        === 'single_declared_first_effect_only'
      && declaredFirstEffectExecutionResult.testGate?.fullTests === 285
      && declaredFirstEffectExecutionResult.testGate?.fullPassed
        === declaredFirstEffectExecutionResult.testGate?.fullTests
      && declaredFirstEffectExecutionResult.testGate?.fullFailed === 0
      && declaredFirstEffectExecutionResult.proofModel?.version
        === 'r43f9-declared-first-effect-execution-v1'
      && declaredFirstEffectExecutionResult.proofModel?.receiptSchema
        === 'apc-authenticated-declared-adapter-first-edge-execution.v1'
      && declaredFirstEffectExecutionResult.proofModel?.admissionVersionBound
        === 'r43f8-declared-first-guard-capability-admission-v1'
      && declaredFirstEffectExecutionResult.proofModel?.validationVersionBound
        === 'r43f7-declared-authenticated-adapter-continuation-v1'
      && declaredFirstEffectExecutionResult.proofModel?.promotionVersionBound
        === 'r43f6-declared-cartesian-promotion-v1'
      && declaredFirstEffectExecutionResult.proofModel?.lifecycleShadowVersionBound
        === 'r43f4-declared-mixed-settlement-lifecycle-shadow-v1'
      && declaredFirstEffectExecutionResult.proofModel?.legacyReceiptSchemaPreserved
        === 'apc-authenticated-adapter-first-edge-execution.v1'
      && declaredFirstEffectExecutionResult.proofModel?.lifecycleTopologyBound === true
      && declaredFirstEffectExecutionResult.proofModel?.invocationContractBound === true
      && declaredFirstEffectExecutionResult.proofModel?.fullEffectRequestBound === true
      && declaredFirstEffectExecutionResult.execution?.admissionConsumptions === 1
      && declaredFirstEffectExecutionResult.execution?.executionClaims === 1
      && declaredFirstEffectExecutionResult.execution?.guardTargetRequests === 1
      && declaredFirstEffectExecutionResult.execution?.mutationRequests === 1
      && declaredFirstEffectExecutionResult.execution?.mutationEffects === 1
      && declaredFirstEffectExecutionResult.execution?.postMutationReadbacks === 1
      && declaredFirstEffectExecutionResult.execution?.postIntentMutationRedispatches === 0
      && declaredFirstEffectExecutionResult.execution?.settledEdges === 1
      && declaredFirstEffectExecutionResult.execution?.durableReplayEqual === true
      && declaredFirstEffectExecutionResult.recovery?.faultPhase === 'after_effect_dispatch'
      && declaredFirstEffectExecutionResult.recovery?.replacementOwner === true
      && declaredFirstEffectExecutionResult.recovery?.wrongPrivateArgumentsRefused === true
      && declaredFirstEffectExecutionResult.recovery?.exactPrivateArgumentsReattached === true
      && declaredFirstEffectExecutionResult.recovery?.readbackOnlyAfterDurableIntent === true
      && declaredFirstEffectExecutionResult.recovery?.serverIdentityRecoveredPrivately === true
      && declaredFirstEffectExecutionResult.continuation?.nextPhaseIndex === 1
      && declaredFirstEffectExecutionResult.continuation?.nextEffectRole === 'cleanup'
      && declaredFirstEffectExecutionResult.continuation?.nextGuardKind
        === 'owned_fresh_state_assertion'
      && declaredFirstEffectExecutionResult.continuation?.phaseTwoPrepared === false
      && declaredFirstEffectExecutionResult.continuation?.cleanupRequests === 0
      && declaredFirstEffectExecutionResult.continuation?.cleanupEffects === 0
      && declaredFirstEffectExecutionResult.falsification?.directParentDispatchRefused === true
      && declaredFirstEffectExecutionResult.falsification?.directChildDispatchRefused === true
      && declaredFirstEffectExecutionResult.falsification?.detachedEffectRequestRefused === true
      && declaredFirstEffectExecutionResult.falsification?.secondExecutionClaimRefused === true
      && declaredFirstEffectExecutionResult.falsification?.duplicateMutationRefusedByRecovery
        === true
      && declaredFirstEffectExecutionResult.artifacts?.rawTypedValuesIncluded === false
      && declaredFirstEffectExecutionResult.artifacts?.sessionReferencesIncluded === false
      && declaredFirstEffectExecutionResult.artifacts?.serverGeneratedIdentityIncluded === false
      && declaredFirstEffectExecutionResult.componentDecision?.parallelExecutorAdded === false
      && declaredFirstEffectExecutionResult.componentDecision?.runtimeDependencyAdded === false
      && declaredFirstEffectExecutionResult.fable?.creditsSpent === 0,
    r43_declared_lifecycle_continuation_passed:
      declaredLifecycleContinuationResult.schema
        === 'apc-exp83-declared-lifecycle-continuation-result.v1'
      && declaredLifecycleContinuationResult.revision === 'R43F-10'
      && declaredLifecycleContinuationResult.status === 'conformance_pass'
      && declaredLifecycleContinuationResult.dispatchAuthority
        === 'single_separately_admitted_declared_cleanup_only'
      && declaredLifecycleContinuationResult.testGate?.fullTests === 288
      && declaredLifecycleContinuationResult.testGate?.fullPassed
        === declaredLifecycleContinuationResult.testGate?.fullTests
      && declaredLifecycleContinuationResult.testGate?.fullFailed === 0
      && declaredLifecycleContinuationResult.proofModel?.admissionVersion
        === 'r43f10-declared-lifecycle-continuation-admission-v1'
      && declaredLifecycleContinuationResult.proofModel?.executionVersion
        === 'r43f10-declared-lifecycle-continuation-execution-v1'
      && declaredLifecycleContinuationResult.proofModel?.claimSchema
        === 'apc-authenticated-declared-adapter-continuation-claim.v1'
      && declaredLifecycleContinuationResult.proofModel?.capabilityBindingSchema
        === 'apc-authenticated-declared-adapter-continuation-binding.v1'
      && declaredLifecycleContinuationResult.proofModel?.privateCapsuleSchema
        === 'apc-private-continuation-capsule.v1'
      && declaredLifecycleContinuationResult.proofModel?.firstExecutionReceiptBound === true
      && declaredLifecycleContinuationResult.proofModel?.priorEvidenceLoopBound === true
      && declaredLifecycleContinuationResult.proofModel?.projectionReferenceBound === true
      && declaredLifecycleContinuationResult.proofModel?.freshOwnedStateGuardBound === true
      && declaredLifecycleContinuationResult.proofModel?.fullCleanupRequestBound === true
      && declaredLifecycleContinuationResult.execution?.continuationClaims === 1
      && declaredLifecycleContinuationResult.execution?.cleanupGuardRequests === 1
      && declaredLifecycleContinuationResult.execution?.cleanupMutationRequests === 1
      && declaredLifecycleContinuationResult.execution?.cleanupMutationEffects === 1
      && declaredLifecycleContinuationResult.execution?.cleanupReadbacks === 1
      && declaredLifecycleContinuationResult.execution?.cleanupReadbackStatus === 404
      && declaredLifecycleContinuationResult.execution?.postIntentMutationRedispatches === 0
      && declaredLifecycleContinuationResult.execution?.settledEdges === 2
      && declaredLifecycleContinuationResult.execution?.parentComplete === true
      && declaredLifecycleContinuationResult.execution?.authFlowSettled === true
      && declaredLifecycleContinuationResult.execution?.coldFlowAdmissionPathExercised === true
      && declaredLifecycleContinuationResult.execution?.coldFlowDispatchPathExercised === true
      && declaredLifecycleContinuationResult.recovery?.faultPhase === 'after_effect_dispatch'
      && declaredLifecycleContinuationResult.recovery?.replacementOwner === true
      && declaredLifecycleContinuationResult.recovery?.sealedParentProjectionRestored === true
      && declaredLifecycleContinuationResult.recovery?.sealedChildProjectionRestored === true
      && declaredLifecycleContinuationResult.recovery?.readbackOnlyAfterDurableIntent === true
      && declaredLifecycleContinuationResult.recovery?.duplicateDeleteCount === 0
      && declaredLifecycleContinuationResult.falsification
        ?.missingContinuationPermitRefused === true
      && declaredLifecycleContinuationResult.falsification
        ?.firstExecutionPermitSubstitutionRefused === true
      && declaredLifecycleContinuationResult.falsification?.wrongCapsuleKeyRefused === true
      && declaredLifecycleContinuationResult.falsification?.capsuleContextSubstitutionRefused
        === true
      && declaredLifecycleContinuationResult.falsification?.capsuleCiphertextTamperRefused
        === true
      && declaredLifecycleContinuationResult.artifacts?.rawTypedValuesIncluded === false
      && declaredLifecycleContinuationResult.artifacts?.sessionReferencesIncluded === false
      && declaredLifecycleContinuationResult.artifacts?.serverGeneratedIdentityIncluded === false
      && declaredLifecycleContinuationResult.artifacts?.decodedProjectionIncluded === false
      && declaredLifecycleContinuationResult.componentDecision?.parallelExecutorAdded === false
      && declaredLifecycleContinuationResult.componentDecision?.runtimeDependencyAdded === false
      && declaredLifecycleContinuationResult.fable?.creditsSpent === 0
      && declaredLifecycleContinuationResult.fable?.creditsRemaining === 20,
    r21_closed_client_flow_passed: closedClientFlowResult.status === 'promoted_destination_authority'
      && closedClientFlowResult.testGate?.tests === 35
      && closedClientFlowResult.testGate?.passed === 35
      && closedClientFlowResult.testGate?.failed === 0
      && closedClientFlowResult.realSites?.length === 2
      && closedClientFlowResult.realSites?.every(site => site.responseStatus === 200
        && site.dispatchCount === 1 && site.replayCount === 0)
      && closedClientFlowResult.boundaries?.browserUsed === false
      && closedClientFlowResult.boundaries?.domUsed === false
      && closedClientFlowResult.boundaries?.targetCodeExecuted === false
      && closedClientFlowResult.boundaries?.mutationAuthority === false
      && closedClientFlowResult.boundaries?.maximumVerifiedReadResponseBytes === 2 * 1024 * 1024,
    r22_independent_evidence_reconciliation_passed:
      independentEvidenceResult.status === 'promoted_independent_operation_evidence'
      && independentEvidenceResult.testGate?.tests === 42
      && independentEvidenceResult.testGate?.passed === 42
      && independentEvidenceResult.testGate?.failed === 0
      && independentEvidenceResult.authorityFields?.length === 6
      && independentEvidenceResult.adversarialRefusals?.length === 6
      && independentEvidenceResult.realSites?.length === 2
      && independentEvidenceResult.realSites?.every(site => site.responseStatus === 200
        && site.dispatchCount === 1 && site.replayCount === 0)
      && independentEvidenceResult.boundaries?.browserUsed === false
      && independentEvidenceResult.boundaries?.domUsed === false
      && independentEvidenceResult.boundaries?.targetCodeExecuted === false
      && independentEvidenceResult.boundaries?.mutationAuthority === false
      && independentEvidenceResult.boundaries?.conflictsCanDispatch === false,
    r23_dev_execution_lane_passed:
      devExecutionResult.status === 'promoted_gate3a_d0_d1_contract'
      && devExecutionResult.testGate?.focusedTests === 28
      && devExecutionResult.testGate?.focusedPassed === 28
      && devExecutionResult.testGate?.repositoryTests === 130
      && devExecutionResult.testGate?.repositoryPassed === 130
      && devExecutionResult.testGate?.failed === 0
      && devExecutionResult.contracts?.length === 3
      && devExecutionResult.causalEvents?.length === 7
      && devExecutionResult.liveD0?.responseStatus === 200
      && devExecutionResult.liveD0?.dispatchCount === 1
      && devExecutionResult.liveD0?.mutationDispatchCount === 0
      && devExecutionResult.liveD0?.durableKind === 'dev_read'
      && devExecutionResult.boundaries?.productionOriginMutation === false
      && devExecutionResult.boundaries?.d2Authority === false
      && devExecutionResult.boundaries?.newExecutor === false
      && devExecutionResult.boundaries?.browserUsed === false
      && devExecutionResult.boundaries?.targetCodeExecuted === false,
    r24_proof_gated_idempotency_passed:
      idempotencyResult.status === 'installed_d2_proof_kernel_real_provider_pending'
      && idempotencyResult.testGate?.focusedTests === 17
      && idempotencyResult.testGate?.focusedPassed === 17
      && idempotencyResult.testGate?.repositoryTests === 137
      && idempotencyResult.testGate?.repositoryPassed === 137
      && idempotencyResult.testGate?.failed === 0
      && idempotencyResult.contracts?.length === 5
      && idempotencyResult.installedBehavior?.publisherSourcesReacquiredAtIssuance === true
      && idempotencyResult.installedBehavior?.publisherSourceMaximumBytes === 2 * 1024 * 1024
      && idempotencyResult.installedBehavior?.publisherRedirectsAccepted === false
      && idempotencyResult.installedBehavior?.requestIdentityBoundBeforePolicy === true
      && idempotencyResult.installedBehavior?.rawProviderKeyInPublicEvidence === false
      && idempotencyResult.installedBehavior?.ambiguousTransportAutomaticRedispatch === false
      && idempotencyResult.boundaries?.numericLoopbackConformanceAuthority === true
      && idempotencyResult.boundaries?.rawObservationDerivedByRunner === false
      && idempotencyResult.boundaries?.independentlyOperatedRealProviderAuthority === false
      && idempotencyResult.boundaries?.productionOriginMutation === false
      && idempotencyResult.boundaries?.automaticRedispatch === false
      && idempotencyResult.boundaries?.newExecutor === false,
    r25_raw_idempotency_certifier_passed:
      idempotencyCertifierResult.status === 'installed_raw_witness_certifier_real_provider_pending'
      && idempotencyCertifierResult.testGate?.focusedTests === 22
      && idempotencyCertifierResult.testGate?.focusedPassed === 22
      && idempotencyCertifierResult.testGate?.repositoryTests === 141
      && idempotencyCertifierResult.testGate?.repositoryPassed === 141
      && idempotencyCertifierResult.testGate?.failed === 0
      && idempotencyCertifierResult.contracts?.length === 3
      && idempotencyCertifierResult.rawTrial?.disposableResources === 3
      && idempotencyCertifierResult.rawTrial?.mutationDispatches === 6
      && idempotencyCertifierResult.rawTrial?.maximumObservedEffects === 3
      && idempotencyCertifierResult.rawTrial?.concurrentPhysicalConnections === 2
      && idempotencyCertifierResult.rawTrial?.observationBooleansAcceptedFromManifest === false
      && idempotencyCertifierResult.rawTrial?.independentReadbackAfterEveryMutationFamily === true
      && idempotencyCertifierResult.rawTrial?.automaticRedispatch === false
      && idempotencyCertifierResult.rawTrial?.rawProviderKeyInPublicEvidence === false
      && idempotencyCertifierResult.durability?.fullSyncJournal === true
      && idempotencyCertifierResult.durability?.intentBeforeEveryDispatch === true
      && idempotencyCertifierResult.durability?.exactManifestRerunRefusedBeforeMutation === true
      && idempotencyCertifierResult.boundaries?.numericLoopbackConformanceAuthority === true
      && idempotencyCertifierResult.boundaries?.brokerOwnedAuthenticatedSession === false
      && idempotencyCertifierResult.boundaries?.destinationPinnedExternalFaultAdapter === false
      && idempotencyCertifierResult.boundaries?.independentlyOperatedRealProviderAuthority === false
      && idempotencyCertifierResult.boundaries?.productionOriginMutation === false
      && idempotencyCertifierResult.boundaries?.newProductionExecutor === false,
    r26_authenticated_destination_fault_seam_passed:
      authenticatedFaultResult.status === 'installed_broker_authenticated_fault_seam_real_provider_pending'
      && authenticatedFaultResult.testGate?.focusedTests === 8
      && authenticatedFaultResult.testGate?.focusedPassed === 8
      && authenticatedFaultResult.testGate?.repositoryTests === 145
      && authenticatedFaultResult.testGate?.repositoryPassed === 145
      && authenticatedFaultResult.testGate?.selfTests === 122
      && authenticatedFaultResult.testGate?.selfTestsPassed === 122
      && authenticatedFaultResult.testGate?.brokerContractTests === 9
      && authenticatedFaultResult.testGate?.brokerContractTestsPassed === 9
      && authenticatedFaultResult.authenticatedTrial?.brokerStyleInheritedDescriptor === true
      && authenticatedFaultResult.authenticatedTrial?.mutationDispatches === 6
      && authenticatedFaultResult.authenticatedTrial?.maximumObservedEffects === 3
      && authenticatedFaultResult.authenticatedTrial?.automaticRedispatch === false
      && authenticatedFaultResult.transport?.directDnsPinned === true
      && authenticatedFaultResult.transport?.publisherEvidenceDnsPinned === true
      && authenticatedFaultResult.transport?.faultControlApi === false
      && authenticatedFaultResult.installedBroker?.fixedGrammarInstalled === true
      && authenticatedFaultResult.installedBroker?.codeSignatureVerified === true
      && authenticatedFaultResult.boundaries?.brokerLaunchedAuthenticatedSession === true
      && authenticatedFaultResult.boundaries?.destinationPinnedFaultAdapter === true
      && authenticatedFaultResult.boundaries?.independentlyOperatedRealProviderAuthority === false
      && authenticatedFaultResult.boundaries?.productionOriginMutation === false,
    r27_operation_graph_read_execution_passed:
      operationGraphResult.status === 'promoted_operation_graph_compiler_and_verified_read_execution_effect_graph_pending'
      && operationGraphResult.testGate?.focusedTests === 10
      && operationGraphResult.testGate?.focusedPassed === 10
      && operationGraphResult.testGate?.repositoryTests === 155
      && operationGraphResult.testGate?.repositoryPassed === 155
      && operationGraphResult.testGate?.selfTests === 132
      && operationGraphResult.testGate?.selfTestsPassed === 132
      && operationGraphResult.testGate?.failed === 0
      && operationGraphResult.compiler?.maximumNodes === 12
      && operationGraphResult.compiler?.typedResponseBindings === true
      && operationGraphResult.compiler?.resourceLifecycleOwnershipChecked === true
      && operationGraphResult.compiler?.dispatchAuthority === false
      && operationGraphResult.realSite?.graphDigest === '883006d3baadfc186ccac0a159ac0fafc039fc1efa7f1f50e7b573512175bc27'
      && operationGraphResult.realSite?.live?.dispatchCount === 2
      && operationGraphResult.realSite?.live?.replayCount === 0
      && operationGraphResult.realSite?.freshProcessReplay?.dispatchCount === 0
      && operationGraphResult.realSite?.freshProcessReplay?.replayCount === 2
      && operationGraphResult.realSite?.freshProcessReplay?.duplicateDispatches === 0
      && operationGraphResult.boundaries?.independentlyOperatedPublicReadGraph === true
      && operationGraphResult.boundaries?.currentExternalApiDescription === true
      && operationGraphResult.boundaries?.processRestartReadReplay === true
      && operationGraphResult.boundaries?.mutationAuthority === false
      && operationGraphResult.boundaries?.createReadExecuted === false
      && operationGraphResult.boundaries?.reversibleGraphExecuted === false,
    r28_graph_settlement_action_passed:
      graphActionResult.status === 'promoted_graph_settlement_and_conformance_provision_readback'
      && graphActionResult.testGate?.focusedTests === 19
      && graphActionResult.testGate?.focusedPassed === 19
      && graphActionResult.testGate?.repositoryTests === 144
      && graphActionResult.testGate?.repositoryPassed === 144
      && graphActionResult.testGate?.selfTests === 151
      && graphActionResult.testGate?.selfTestsPassed === 151
      && graphActionResult.testGate?.failed === 0
      && graphActionResult.execution?.effectClass === 'idempotent_write'
      && graphActionResult.execution?.effectRole === 'provision'
      && graphActionResult.execution?.mutationDispatches === 1
      && graphActionResult.execution?.maximumObservedEffects === 1
      && graphActionResult.execution?.independentIdentityAssertion === true
      && graphActionResult.execution?.independentStateAssertion === true
      && graphActionResult.execution?.mutationResponseUsedForSettlement === false
      && graphActionResult.execution?.automaticRedispatch === false
      && graphActionResult.execution?.durableRecoveryPayloadContainsMutationBody === false
      && graphActionResult.execution?.durableRecoveryPayloadContainsRawIdempotencyKey === false
      && graphActionResult.restartMatrix?.length === 5
      && graphActionResult.restartMatrix?.every(item => item.duplicateMutationRequests === 0)
      && graphActionResult.falsifiers?.preOwnedIdentityRefusedBeforeMutation === true
      && graphActionResult.falsifiers?.wrongIdentityIsUnknown === true
      && graphActionResult.falsifiers?.failedAssertionsCanClaimNoEffect === false
      && graphActionResult.boundaries?.numericLoopbackConformanceAuthority === true
      && graphActionResult.boundaries?.independentlyOperatedRealProviderAuthority === false
      && graphActionResult.boundaries?.authenticatedGraphEffect === false
      && graphActionResult.boundaries?.generalMutationGraph === false
      && graphActionResult.boundaries?.newExecutor === false,
    r29_generation_guarded_lifecycle_compiler_passed:
      lifecycleResult.status === 'promoted_generation_guarded_lifecycle_compiler_execution_pending'
      && lifecycleResult.testGate?.focusedTests === 10
      && lifecycleResult.testGate?.focusedPassed === 10
      && lifecycleResult.testGate?.repositoryTests === 184
      && lifecycleResult.testGate?.repositoryPassed === 184
      && lifecycleResult.testGate?.selfTests === 161
      && lifecycleResult.testGate?.selfTestsPassed === 161
      && lifecycleResult.testGate?.failed === 0
      && lifecycleResult.contracts?.length === 3
      && lifecycleResult.compiler?.nodes === 8
      && lifecycleResult.compiler?.effects === 4
      && lifecycleResult.compiler?.settlements === 4
      && lifecycleResult.compiler?.generationGuards === 3
      && lifecycleResult.compiler?.compensationArmedOnlyAfterMutationProof === true
      && lifecycleResult.compiler?.cleanupTerminalRequiresAbsence === true
      && lifecycleResult.compiler?.dispatchAuthority === false
      && lifecycleResult.recovery?.postIntentDecisionsChecked === 12
      && lifecycleResult.recovery?.postIntentAction === 'readback_only'
      && lifecycleResult.recovery?.automaticAdvance === false
      && lifecycleResult.recovery?.automaticRedispatch === false
      && lifecycleResult.recovery?.mayDispatchEffect === false
      && lifecycleResult.falsifiers?.staleGenerationGuardRefused === true
      && lifecycleResult.falsifiers?.incompleteCompensationRefused === true
      && lifecycleResult.falsifiers?.cleanupWithoutAbsenceProofRefused === true
      && lifecycleResult.boundaries?.lifecycleExecution === false
      && lifecycleResult.boundaries?.d3Authority === false
      && lifecycleResult.boundaries?.newExecutor === false,
    r29b_generation_guarded_mutation_passed:
      lifecycleActionResult.status === 'promoted_conformance_generation_guarded_mutation_full_lifecycle_pending'
      && lifecycleActionResult.testGate?.focusedTests === 19
      && lifecycleActionResult.testGate?.focusedPassed === 19
      && lifecycleActionResult.testGate?.executionTests === 9
      && lifecycleActionResult.testGate?.executionPassed === 9
      && lifecycleActionResult.testGate?.repositoryTests === 193
      && lifecycleActionResult.testGate?.repositoryPassed === 193
      && lifecycleActionResult.testGate?.selfTests === 170
      && lifecycleActionResult.testGate?.selfTestsPassed === 170
      && lifecycleActionResult.testGate?.failed === 0
      && lifecycleActionResult.contracts?.length === 5
      && lifecycleActionResult.execution?.riskTier === 'D3'
      && lifecycleActionResult.execution?.effectRole === 'mutate'
      && lifecycleActionResult.execution?.generationGuard === 'If-Match'
      && lifecycleActionResult.execution?.predecessorSettledIndependently === true
      && lifecycleActionResult.execution?.mutationDispatches === 1
      && lifecycleActionResult.execution?.mutationResponseUsedForSettlement === false
      && lifecycleActionResult.execution?.automaticAdvance === false
      && lifecycleActionResult.execution?.automaticRedispatch === false
      && lifecycleActionResult.restartMatrix?.length === 4
      && lifecycleActionResult.restartMatrix?.every(item => item.duplicateMutationRequests === 0)
      && lifecycleActionResult.falsifiers?.staleGenerationReturned412 === true
      && lifecycleActionResult.falsifiers?.staleGenerationMutationEffects === 0
      && lifecycleActionResult.falsifiers?.externalStatePreserved === true
      && lifecycleActionResult.falsifiers?.responseExpectedValueEvaluatorDefectFixed === true
      && lifecycleActionResult.boundaries?.numericLoopbackD3MutationAuthority === true
      && lifecycleActionResult.boundaries?.fullLifecycleExecution === false
      && lifecycleActionResult.boundaries?.compensationExecuted === false
      && lifecycleActionResult.boundaries?.cleanupExecuted === false
      && lifecycleActionResult.boundaries?.newExecutor === false,
    r30_durable_lifecycle_parent_passed:
      lifecycleParentResult.status === 'promoted_conformance_durable_four_edge_lifecycle_parent'
      && lifecycleParentResult.testGate?.focusedTests === 44
      && lifecycleParentResult.testGate?.focusedPassed === 44
      && lifecycleParentResult.testGate?.r30ExecutionTests === 25
      && lifecycleParentResult.testGate?.r30ExecutionPassed === 25
      && lifecycleParentResult.testGate?.repositoryTests === 218
      && lifecycleParentResult.testGate?.repositoryPassed === 218
      && lifecycleParentResult.testGate?.selfTests === 195
      && lifecycleParentResult.testGate?.selfTestsPassed === 195
      && lifecycleParentResult.testGate?.failed === 0
      && lifecycleParentResult.contracts?.length === 5
      && canonicalJson(lifecycleParentResult.parent?.roles)
        === canonicalJson(['provision', 'mutate', 'compensate', 'cleanup'])
      && lifecycleParentResult.parent?.stableRunIdentity === true
      && lifecycleParentResult.parent?.separateExactApprovalPerEdge === true
      && lifecycleParentResult.parent?.maximumEffectDispatchesPerStep === 1
      && lifecycleParentResult.parent?.automaticAdvance === false
      && lifecycleParentResult.parent?.automaticRedispatch === false
      && lifecycleParentResult.parent?.postIntentContinuation === 'readback_or_import_only'
      && lifecycleParentResult.parent?.preIntentApprovalReused === false
      && lifecycleParentResult.parent?.completionRequiresIndependentCleanupAbsence === true
      && lifecycleParentResult.restartMatrix?.length === 4
      && lifecycleParentResult.restartMatrix?.every(item => item.phases?.length === 4
        && item.duplicateEffectRequests === 0)
      && lifecycleParentResult.falsifiers?.preIntentPreparationLossRequiresNewApproval === true
      && lifecycleParentResult.falsifiers?.preIntentApprovedOwnerLossRequiresNewApproval === true
      && lifecycleParentResult.falsifiers?.settledChildImportedWithoutRedispatch === true
      && lifecycleParentResult.falsifiers?.staleCompensationInverseEffects === 0
      && lifecycleParentResult.falsifiers?.staleCompensationAdvancedToCleanup === false
      && lifecycleParentResult.falsifiers?.substitutedIdentityCleanupRequests === 0
      && lifecycleParentResult.falsifiers?.deceptiveCleanupCanComplete === false
      && lifecycleParentResult.falsifiers?.wrongEdgeManifestDispatched === false
      && lifecycleParentResult.falsifiers?.resealedProjectionTamperAccepted === false
      && lifecycleParentResult.boundaries?.numericLoopbackD3LifecycleAuthority === true
      && lifecycleParentResult.boundaries?.fullCanonicalLifecycleExecution === true
      && lifecycleParentResult.boundaries?.authenticatedGraphEffect === false
      && lifecycleParentResult.boundaries?.independentlyOperatedRealProviderAuthority === false
      && lifecycleParentResult.boundaries?.generalD3Authority === false
      && lifecycleParentResult.boundaries?.productionOriginMutation === false
      && lifecycleParentResult.boundaries?.candidateAdapterForge === false
      && lifecycleParentResult.boundaries?.newExecutor === false,
    r31_adapter_candidate_forge_passed:
      adapterCandidateResult.status === 'promoted_offline_nonauthoritative_adapter_candidate_forge'
      && adapterCandidateResult.testGate?.focusedTests === 2
      && adapterCandidateResult.testGate?.focusedPassed === 2
      && adapterCandidateResult.testGate?.lifecycleTests === 46
      && adapterCandidateResult.testGate?.lifecyclePassed === 46
      && adapterCandidateResult.testGate?.repositoryTests === 220
      && adapterCandidateResult.testGate?.repositoryPassed === 220
      && adapterCandidateResult.testGate?.selfTests === 197
      && adapterCandidateResult.testGate?.selfTestsPassed === 197
      && adapterCandidateResult.testGate?.failed === 0
      && adapterCandidateResult.contracts?.length === 6
      && adapterCandidateResult.forge?.accountRebinding === 'apc:adapter-account-slot'
      && adapterCandidateResult.forge?.canonicalGraphRecompile === true
      && adapterCandidateResult.forge?.canonicalSettlementRecompile === 4
      && adapterCandidateResult.forge?.canonicalLifecycleRecompile === true
      && adapterCandidateResult.forge?.targetRequests === 0
      && adapterCandidateResult.forge?.sessionRequired === false
      && adapterCandidateResult.forge?.signingKeyRequired === false
      && adapterCandidateResult.forge?.dispatchAuthority === false
      && adapterCandidateResult.forge?.observedValuesIncluded === false
      && adapterCandidateResult.stability?.independentConcreteRuns === 2
      && adapterCandidateResult.stability?.sameAdapterDigest === true
      && adapterCandidateResult.stability?.differentCandidateDigest === true
      && adapterCandidateResult.stability?.differentEvidenceRoots === true
      && adapterCandidateResult.stability?.artifactDriftChangesAdapterDigest === true
      && adapterCandidateResult.falsifiers?.providerSnapshotChangedDuringForge === false
      && adapterCandidateResult.falsifiers?.uniqueArgumentLeak === false
      && adapterCandidateResult.falsifiers?.projectionValueLeak === false
      && adapterCandidateResult.falsifiers?.sessionReferenceLeak === false
      && adapterCandidateResult.falsifiers?.concreteAccountOpaqueIdLeak === false
      && adapterCandidateResult.falsifiers?.approvalChallengeLeak === false
      && adapterCandidateResult.falsifiers?.permitDigestLeak === false
      && adapterCandidateResult.falsifiers?.materializedMutationUrlLeak === false
      && adapterCandidateResult.falsifiers?.missingChildAccepted === false
      && adapterCandidateResult.falsifiers?.tamperedEvidenceChainAccepted === false
      && adapterCandidateResult.falsifiers?.candidateAuthorityTamperAccepted === false
      && adapterCandidateResult.falsifiers?.separateCliProcessForge === true
      && adapterCandidateResult.boundaries?.candidateForgeCallable === true
      && adapterCandidateResult.boundaries?.candidateReplayExecutable === false
      && adapterCandidateResult.boundaries?.behavioralMinimalityProved === false
      && adapterCandidateResult.boundaries?.candidatePromoted === false
      && adapterCandidateResult.boundaries?.warmAdapterReuse === false
      && adapterCandidateResult.boundaries?.capabilityIssued === false
      && adapterCandidateResult.boundaries?.newExecutor === false,
    r32_adapter_projection_replay_passed:
      adapterReplayResult.status === 'promoted_offline_nonauthoritative_projection_replay'
      && adapterReplayResult.testGate?.focusedTests === 2
      && adapterReplayResult.testGate?.focusedPassed === 2
      && adapterReplayResult.testGate?.lifecycleTests === 48
      && adapterReplayResult.testGate?.lifecyclePassed === 48
      && adapterReplayResult.testGate?.repositoryTests === 222
      && adapterReplayResult.testGate?.repositoryPassed === 222
      && adapterReplayResult.testGate?.selfTests === 199
      && adapterReplayResult.testGate?.selfTestsPassed === 199
      && adapterReplayResult.testGate?.failed === 0
      && adapterReplayResult.contracts?.length === 6
      && adapterReplayResult.replay?.minimumEvidenceRuns === 2
      && adapterReplayResult.replay?.maximumEvidenceRuns === 16
      && adapterReplayResult.replay?.independentConcreteRuns === 2
      && adapterReplayResult.replay?.distinctInputBindings === 2
      && adapterReplayResult.replay?.phasesPerRun === 4
      && adapterReplayResult.replay?.requestDigestsRecomputedPerRun === 8
      && adapterReplayResult.replay?.settlementsRecomputedPerRun === 4
      && adapterReplayResult.replay?.allOutcomes === 'effect'
      && adapterReplayResult.replay?.reversedRunOrderByteIdentical === true
      && adapterReplayResult.replay?.targetRequests === 0
      && adapterReplayResult.replay?.sessionRequired === false
      && adapterReplayResult.replay?.signingKeyRequired === false
      && adapterReplayResult.replay?.dispatchAuthority === false
      && adapterReplayResult.replay?.rawObservedValuesIncluded === false
      && adapterReplayResult.replay?.inputCommitmentsIncluded === false
      && adapterReplayResult.hardenedComponentDecision?.rawTrafficCassetteImported === false
      && adapterReplayResult.hardenedComponentDecision?.parallelExecutorAdded === false
      && adapterReplayResult.falsifiers?.providerSnapshotChangedDuringReplay === false
      && adapterReplayResult.falsifiers?.uniqueArgumentLeak === false
      && adapterReplayResult.falsifiers?.projectionValueLeak === false
      && adapterReplayResult.falsifiers?.sessionReferenceLeak === false
      && adapterReplayResult.falsifiers?.concreteAccountOpaqueIdLeak === false
      && adapterReplayResult.falsifiers?.materializedMutationUrlLeak === false
      && adapterReplayResult.falsifiers?.duplicateRunAccepted === false
      && adapterReplayResult.falsifiers?.repeatedInputBindingAccepted === false
      && adapterReplayResult.falsifiers?.structuralDriftAccepted === false
      && adapterReplayResult.falsifiers?.unverifiedProjectionAccepted === false
      && adapterReplayResult.falsifiers?.authorityTamperAccepted === false
      && adapterReplayResult.falsifiers?.replayTamperAccepted === false
      && adapterReplayResult.falsifiers?.separateCliProcessReconciliation === true
      && adapterReplayResult.boundaries?.historicalProjectionReplayCallable === true
      && adapterReplayResult.boundaries?.behavioralMinimalityProved === false
      && adapterReplayResult.boundaries?.currentArtifactDriftVerified === false
      && adapterReplayResult.boundaries?.liveShadowVerified === false
      && adapterReplayResult.boundaries?.candidatePromoted === false
      && adapterReplayResult.boundaries?.warmAdapterReuse === false
      && adapterReplayResult.boundaries?.capabilityIssued === false
      && adapterReplayResult.boundaries?.newExecutor === false,
    r33_adapter_replay_minimization_passed:
      adapterMinimizationResult.status === 'promoted_offline_nonauthoritative_replay_minimization'
      && adapterMinimizationResult.testGate?.focusedTests === 1
      && adapterMinimizationResult.testGate?.focusedPassed === 1
      && adapterMinimizationResult.testGate?.lifecycleTests === 49
      && adapterMinimizationResult.testGate?.lifecyclePassed === 49
      && adapterMinimizationResult.testGate?.repositoryTests === 223
      && adapterMinimizationResult.testGate?.repositoryPassed === 223
      && adapterMinimizationResult.testGate?.selfTests === 200
      && adapterMinimizationResult.testGate?.selfTestsPassed === 200
      && adapterMinimizationResult.testGate?.failed === 0
      && adapterMinimizationResult.contracts?.length === 6
      && adapterMinimizationResult.reduction?.transformKinds === 5
      && adapterMinimizationResult.reduction?.accepted === 2
      && adapterMinimizationResult.reduction?.initialResponseOutputs === 15
      && adapterMinimizationResult.reduction?.finalResponseOutputs === 13
      && adapterMinimizationResult.reduction?.preservedAssertions === 8
      && adapterMinimizationResult.reduction?.requestDigestsPreservedAcrossRuns === 16
      && adapterMinimizationResult.reduction?.settlementsPreservedAcrossRuns === 8
      && adapterMinimizationResult.reduction?.evidenceRuns === 2
      && adapterMinimizationResult.reduction?.fixpoint === true
      && adapterMinimizationResult.reduction?.oneMinimalWithinTransformSet === true
      && adapterMinimizationResult.reduction?.globalBehavioralOneMinimalClaimed === false
      && adapterMinimizationResult.reduction?.reversedRunOrderByteIdentical === true
      && adapterMinimizationResult.reduction?.targetRequests === 0
      && adapterMinimizationResult.reduction?.sessionRequired === false
      && adapterMinimizationResult.reduction?.signingKeyRequired === false
      && adapterMinimizationResult.reduction?.dispatchAuthority === false
      && adapterMinimizationResult.reduction?.rawObservedValuesIncluded === false
      && adapterMinimizationResult.protectedFamilies?.length === 8
      && adapterMinimizationResult.hardenedComponentDecision?.sourceLanguageReducerImported === false
      && adapterMinimizationResult.hardenedComponentDecision?.externalInterestingnessScript === false
      && adapterMinimizationResult.hardenedComponentDecision?.parallelNondeterministicSelection === false
      && adapterMinimizationResult.falsifiers?.providerSnapshotChangedDuringMinimization === false
      && adapterMinimizationResult.falsifiers?.uniqueArgumentLeak === false
      && adapterMinimizationResult.falsifiers?.projectionValueLeak === false
      && adapterMinimizationResult.falsifiers?.sessionReferenceLeak === false
      && adapterMinimizationResult.falsifiers?.concreteAccountOpaqueIdLeak === false
      && adapterMinimizationResult.falsifiers?.materializedMutationUrlLeak === false
      && adapterMinimizationResult.falsifiers?.semanticAssertionRemoved === false
      && adapterMinimizationResult.falsifiers?.destinationEvidenceReduced === false
      && adapterMinimizationResult.falsifiers?.wireDivergentVariantAccepted === false
      && adapterMinimizationResult.falsifiers?.nonShrinkingVariantAccepted === false
      && adapterMinimizationResult.falsifiers?.incompleteFixpointClaimed === false
      && adapterMinimizationResult.falsifiers?.globalMinimalityOverclaimed === false
      && adapterMinimizationResult.falsifiers?.authorityTamperAccepted === false
      && adapterMinimizationResult.falsifiers?.separateCliProcessMinimization === true
      && adapterMinimizationResult.boundaries?.guardedReplayMinimizationCallable === true
      && adapterMinimizationResult.boundaries?.globalBehavioralMinimalityProved === false
      && adapterMinimizationResult.boundaries?.adversarialGenerationInstalled === false
      && adapterMinimizationResult.boundaries?.currentArtifactDriftVerified === false
      && adapterMinimizationResult.boundaries?.liveShadowVerified === false
      && adapterMinimizationResult.boundaries?.candidatePromoted === false
      && adapterMinimizationResult.boundaries?.warmAdapterReuse === false
      && adapterMinimizationResult.boundaries?.capabilityIssued === false
      && adapterMinimizationResult.boundaries?.newExecutor === false,
    r34_adapter_targeted_falsification_passed:
      adapterFalsificationResult.status === 'promoted_offline_nonauthoritative_targeted_falsification'
      && adapterFalsificationResult.testGate?.focusedTests === 1
      && adapterFalsificationResult.testGate?.focusedPassed === 1
      && adapterFalsificationResult.testGate?.lifecycleTests === 50
      && adapterFalsificationResult.testGate?.lifecyclePassed === 50
      && adapterFalsificationResult.testGate?.repositoryTests === 224
      && adapterFalsificationResult.testGate?.repositoryPassed === 224
      && adapterFalsificationResult.testGate?.selfTests === 201
      && adapterFalsificationResult.testGate?.selfTestsPassed === 201
      && adapterFalsificationResult.testGate?.failed === 0
      && adapterFalsificationResult.contracts?.length === 5
      && adapterFalsificationResult.coverage?.evidenceRuns === 2
      && adapterFalsificationResult.coverage?.settlementsPerRun === 4
      && adapterFalsificationResult.coverage?.identityAssertionsPerRun === 4
      && adapterFalsificationResult.coverage?.stateAssertionsPerRun === 4
      && adapterFalsificationResult.coverage?.protectedAssertionsPerRun === 8
      && adapterFalsificationResult.coverage?.assertionMutants === 16
      && adapterFalsificationResult.coverage?.assertionMutantsKilled === 16
      && adapterFalsificationResult.coverage?.requestDependenciesPerRun === 7
      && adapterFalsificationResult.coverage?.requestDependencyMutants === 14
      && adapterFalsificationResult.coverage?.requestDependencyMutantsKilled === 14
      && adapterFalsificationResult.coverage?.allProtectedAssertionsKilled === true
      && adapterFalsificationResult.coverage?.allRequestDependenciesSensitive === true
      && adapterFalsificationResult.coverage?.targetedMutationOnly === true
      && adapterFalsificationResult.coverage?.valuesSerialized === false
      && adapterFalsificationResult.coverage?.reversedRunOrderByteIdentical === true
      && adapterFalsificationResult.coverage?.targetRequests === 0
      && adapterFalsificationResult.coverage?.sessionRequired === false
      && adapterFalsificationResult.coverage?.signingKeyRequired === false
      && adapterFalsificationResult.coverage?.dispatchAuthority === false
      && adapterFalsificationResult.hardenedComponentDecision?.sourceLanguageMutatorImported === false
      && adapterFalsificationResult.hardenedComponentDecision?.secondRuntimeImported === false
      && adapterFalsificationResult.hardenedComponentDecision?.openApiOnlyRunnerImported === false
      && adapterFalsificationResult.falsifiers?.providerSnapshotChangedDuringFalsification === false
      && adapterFalsificationResult.falsifiers?.uniqueArgumentLeak === false
      && adapterFalsificationResult.falsifiers?.projectionValueLeak === false
      && adapterFalsificationResult.falsifiers?.mutationValueLeak === false
      && adapterFalsificationResult.falsifiers?.sessionReferenceLeak === false
      && adapterFalsificationResult.falsifiers?.concreteAccountOpaqueIdLeak === false
      && adapterFalsificationResult.falsifiers?.materializedMutationUrlLeak === false
      && adapterFalsificationResult.falsifiers?.assertionMutantSurvived === false
      && adapterFalsificationResult.falsifiers?.requestDependencyMutantSurvived === false
      && adapterFalsificationResult.falsifiers?.untargetedAssertionChanged === false
      && adapterFalsificationResult.falsifiers?.assertionTamperAccepted === false
      && adapterFalsificationResult.falsifiers?.dependencyTamperAccepted === false
      && adapterFalsificationResult.falsifiers?.authorityTamperAccepted === false
      && adapterFalsificationResult.falsifiers?.separateCliProcessFalsification === true
      && adapterFalsificationResult.boundaries?.targetedHistoricalFalsificationCallable === true
      && adapterFalsificationResult.boundaries?.generalPropertyGenerationInstalled === false
      && adapterFalsificationResult.boundaries?.currentArtifactDriftVerified === false
      && adapterFalsificationResult.boundaries?.liveShadowVerified === false
      && adapterFalsificationResult.boundaries?.candidatePromoted === false
      && adapterFalsificationResult.boundaries?.warmAdapterReuse === false
      && adapterFalsificationResult.boundaries?.capabilityIssued === false
      && adapterFalsificationResult.boundaries?.newExecutor === false,
    r35_adapter_current_evidence_passed:
      adapterCurrentEvidenceResult.status === 'promoted_offline_nonauthoritative_current_evidence_check'
      && adapterCurrentEvidenceResult.testGate?.focusedTests === 1
      && adapterCurrentEvidenceResult.testGate?.focusedPassed === 1
      && adapterCurrentEvidenceResult.testGate?.lifecycleTests === 51
      && adapterCurrentEvidenceResult.testGate?.lifecyclePassed === 51
      && adapterCurrentEvidenceResult.testGate?.repositoryTests === 225
      && adapterCurrentEvidenceResult.testGate?.repositoryPassed === 225
      && adapterCurrentEvidenceResult.testGate?.selfTests === 202
      && adapterCurrentEvidenceResult.testGate?.selfTestsPassed === 202
      && adapterCurrentEvidenceResult.testGate?.failed === 0
      && adapterCurrentEvidenceResult.contracts?.length === 7
      && adapterCurrentEvidenceResult.coverage?.semanticFactFamilies === 6
      && adapterCurrentEvidenceResult.coverage?.retainedNodes === 8
      && adapterCurrentEvidenceResult.coverage?.retainedResponseOutputs === 13
      && adapterCurrentEvidenceResult.coverage?.additiveCurrentResponseOutputsIgnored === 2
      && adapterCurrentEvidenceResult.coverage?.exactCurrentProgramsMatched === 1
      && adapterCurrentEvidenceResult.coverage?.driftClassesInvalidated === 5
      && adapterCurrentEvidenceResult.coverage?.currentProjectedProgramByteIdentical === true
      && adapterCurrentEvidenceResult.coverage?.targetRequests === 0
      && adapterCurrentEvidenceResult.coverage?.sessionRequired === false
      && adapterCurrentEvidenceResult.coverage?.signingKeyRequired === false
      && adapterCurrentEvidenceResult.coverage?.rawObservedValuesIncluded === false
      && adapterCurrentEvidenceResult.coverage?.currentGraphBodiesIncluded === false
      && adapterCurrentEvidenceResult.coverage?.dispatchAuthority === false
      && adapterCurrentEvidenceResult.hardenedComponentDecision?.updateFrameworkImported === false
      && adapterCurrentEvidenceResult.hardenedComponentDecision?.attestationServiceImported === false
      && adapterCurrentEvidenceResult.hardenedComponentDecision?.registryImported === false
      && adapterCurrentEvidenceResult.falsifiers?.providerSnapshotChangedDuringCheck === false
      && adapterCurrentEvidenceResult.falsifiers?.artifactDriftAccepted === false
      && adapterCurrentEvidenceResult.falsifiers?.destinationDriftAccepted === false
      && adapterCurrentEvidenceResult.falsifiers?.requestContractDriftAccepted === false
      && adapterCurrentEvidenceResult.falsifiers?.responseContractDriftAccepted === false
      && adapterCurrentEvidenceResult.falsifiers?.verificationPolicyDriftAccepted === false
      && adapterCurrentEvidenceResult.falsifiers?.uniqueArgumentLeak === false
      && adapterCurrentEvidenceResult.falsifiers?.projectionValueLeak === false
      && adapterCurrentEvidenceResult.falsifiers?.sessionReferenceLeak === false
      && adapterCurrentEvidenceResult.falsifiers?.concreteAccountOpaqueIdLeak === false
      && adapterCurrentEvidenceResult.falsifiers?.currentGraphBodyLeak === false
      && adapterCurrentEvidenceResult.falsifiers?.malformedCurrentGraphAccepted === false
      && adapterCurrentEvidenceResult.falsifiers?.authorityTamperAccepted === false
      && adapterCurrentEvidenceResult.falsifiers?.separateCliProcessCheck === true
      && adapterCurrentEvidenceResult.boundaries?.currentEvidenceCompatibilityCallable === true
      && adapterCurrentEvidenceResult.boundaries?.currentArtifactDriftVerified === true
      && adapterCurrentEvidenceResult.boundaries?.liveShadowVerified === false
      && adapterCurrentEvidenceResult.boundaries?.candidatePromoted === false
      && adapterCurrentEvidenceResult.boundaries?.crossDeploymentStabilityVerified === false
      && adapterCurrentEvidenceResult.boundaries?.warmAdapterReuse === false
      && adapterCurrentEvidenceResult.boundaries?.capabilityIssued === false
      && adapterCurrentEvidenceResult.boundaries?.newExecutor === false,
    r36_adapter_live_shadow_passed:
      adapterLiveShadowResult.status === 'promoted_signed_read_only_live_shadow_edge'
      && adapterLiveShadowResult.testGate?.focusedTests === 1
      && adapterLiveShadowResult.testGate?.focusedPassed === 1
      && adapterLiveShadowResult.testGate?.lifecycleTests === 52
      && adapterLiveShadowResult.testGate?.lifecyclePassed === 52
      && adapterLiveShadowResult.testGate?.repositoryTests === 226
      && adapterLiveShadowResult.testGate?.repositoryPassed === 226
      && adapterLiveShadowResult.testGate?.selfTests === 203
      && adapterLiveShadowResult.testGate?.selfTestsPassed === 203
      && adapterLiveShadowResult.testGate?.failed === 0
      && adapterLiveShadowResult.contracts?.length === 4
      && adapterLiveShadowResult.coverage?.lifecyclePhasesIndividuallyMatched === 4
      && adapterLiveShadowResult.coverage?.matchingReceipts === 7
      && adapterLiveShadowResult.coverage?.invalidatingReceipts === 3
      && adapterLiveShadowResult.coverage?.maximumTargetRequestsPerReceipt === 1
      && adapterLiveShadowResult.coverage?.shadowMutationRequests === 0
      && adapterLiveShadowResult.coverage?.automaticRedispatch === false
      && adapterLiveShadowResult.coverage?.additiveDeadOutputPhaseMatched === true
      && adapterLiveShadowResult.coverage?.primaryRowsChangedByShadow === 0
      && adapterLiveShadowResult.coverage?.oneShotAuthorizationReuseRefused === true
      && adapterLiveShadowResult.coverage?.rawObservedValuesIncluded === false
      && adapterLiveShadowResult.coverage?.materializedRequestsIncluded === false
      && adapterLiveShadowResult.coverage?.sessionReferencesIncluded === false
      && adapterLiveShadowResult.hardenedComponentDecision?.serviceMeshImported === false
      && adapterLiveShadowResult.hardenedComponentDecision?.experimentRuntimeImported === false
      && adapterLiveShadowResult.hardenedComponentDecision?.pactBrokerImported === false
      && adapterLiveShadowResult.hardenedComponentDecision?.telemetryStackImported === false
      && Object.entries(adapterLiveShadowResult.falsifiers ?? {})
        .filter(([name]) => name !== 'separateCliProcessShadow')
        .every(([, accepted]) => accepted === false)
      && adapterLiveShadowResult.falsifiers?.separateCliProcessShadow === true
      && adapterLiveShadowResult.boundaries?.signedLiveShadowEdgeCallable === true
      && adapterLiveShadowResult.boundaries?.numericLoopbackOnly === true
      && adapterLiveShadowResult.boundaries?.primaryResultAuthorityPreserved === true
      && adapterLiveShadowResult.boundaries?.allLifecyclePhasesIndividuallyShadowed === true
      && adapterLiveShadowResult.boundaries?.completeLifecycleAccumulatorInstalled === false
      && adapterLiveShadowResult.boundaries?.independentDeploymentVerified === false
      && adapterLiveShadowResult.boundaries?.candidatePromoted === false
      && adapterLiveShadowResult.boundaries?.warmAdapterReuse === false
      && adapterLiveShadowResult.boundaries?.effectDispatchAuthority === false
      && adapterLiveShadowResult.boundaries?.newExecutor === false,
    r37_adapter_lifecycle_shadow_passed:
      adapterLifecycleShadowResult.status
        === 'promoted_durable_complete_lifecycle_shadow_accumulator'
      && adapterLifecycleShadowResult.testGate?.focusedTests === 1
      && adapterLifecycleShadowResult.testGate?.focusedPassed === 1
      && adapterLifecycleShadowResult.testGate?.lifecycleTests === 52
      && adapterLifecycleShadowResult.testGate?.lifecyclePassed === 52
      && adapterLifecycleShadowResult.testGate?.repositoryTests === 226
      && adapterLifecycleShadowResult.testGate?.repositoryPassed === 226
      && adapterLifecycleShadowResult.testGate?.selfTests === 203
      && adapterLifecycleShadowResult.testGate?.selfTestsPassed === 203
      && adapterLifecycleShadowResult.testGate?.failed === 0
      && adapterLifecycleShadowResult.contracts?.length === 5
      && adapterLifecycleShadowResult.coverage?.durableReceipts === 4
      && adapterLifecycleShadowResult.coverage?.matchedLifecyclePhases === 4
      && adapterLifecycleShadowResult.coverage?.observedShadowTargetRequests === 4
      && adapterLifecycleShadowResult.coverage?.accumulationTargetRequests === 0
      && adapterLifecycleShadowResult.coverage?.accumulationMutationRequests === 0
      && adapterLifecycleShadowResult.coverage?.duplicateAppendRefused === true
      && adapterLifecycleShadowResult.coverage?.copiedReceiptRefused === true
      && adapterLifecycleShadowResult.coverage?.incompleteParentRefused === true
      && adapterLifecycleShadowResult.coverage?.missingPhaseRefused === true
      && adapterLifecycleShadowResult.coverage?.invalidatedEdgeRefused === true
      && adapterLifecycleShadowResult.coverage?.verifiedReadAttemptTamperRefused === true
      && adapterLifecycleShadowResult.coverage?.durableReceiptTamperRefused === true
      && adapterLifecycleShadowResult.coverage?.authorityTamperRefused === true
      && adapterLifecycleShadowResult.coverage?.deterministicJournalReplay === true
      && adapterLifecycleShadowResult.coverage?.separateCliProcessAccumulation === true
      && adapterLifecycleShadowResult.coverage?.rawObservedValuesIncluded === false
      && adapterLifecycleShadowResult.coverage?.materializedRequestsIncluded === false
      && adapterLifecycleShadowResult.coverage?.sessionReferencesIncluded === false
      && adapterLifecycleShadowResult.hardenedComponentDecision?.inTotoLibraryImported === false
      && adapterLifecycleShadowResult.hardenedComponentDecision?.rekorServiceImported === false
      && adapterLifecycleShadowResult.hardenedComponentDecision?.temporalOrRestateImported === false
      && adapterLifecycleShadowResult.hardenedComponentDecision?.pactBrokerImported === false
      && adapterLifecycleShadowResult.hardenedComponentDecision?.sqliteAppendOnlyConstraintsAdapted === true
      && adapterLifecycleShadowResult.hardenedComponentDecision?.contentAddressedSubjectBindingAdapted === true
      && adapterLifecycleShadowResult.hardenedComponentDecision?.durableReplayWithoutSideEffectAdapted === true
      && adapterLifecycleShadowResult.hardenedComponentDecision?.providerDeploymentSeparationAdapted === true
      && adapterLifecycleShadowResult.boundaries?.completeLifecycleAccumulatorInstalled === true
      && adapterLifecycleShadowResult.boundaries?.durablePerPhaseReceiptLedgerInstalled === true
      && adapterLifecycleShadowResult.boundaries?.verifiedReadAttemptBindingInstalled === true
      && adapterLifecycleShadowResult.boundaries?.numericLoopbackOnly === true
      && adapterLifecycleShadowResult.boundaries?.independentSessionVerified === false
      && adapterLifecycleShadowResult.boundaries?.independentDeploymentVerified === false
      && adapterLifecycleShadowResult.boundaries?.independentlyOperatedProviderVerified === false
      && adapterLifecycleShadowResult.boundaries?.candidatePromoted === false
      && adapterLifecycleShadowResult.boundaries?.capabilityIssued === false
      && adapterLifecycleShadowResult.boundaries?.warmAdapterReuse === false
      && adapterLifecycleShadowResult.boundaries?.effectDispatchAuthority === false
      && adapterLifecycleShadowResult.boundaries?.newExecutor === false,
    r38_adapter_independent_trial_passed:
      adapterIndependentTrialResult.status
        === 'promoted_independent_trial_promotion_proposal'
      && adapterIndependentTrialResult.testGate?.focusedTests === 2
      && adapterIndependentTrialResult.testGate?.focusedPassed === 2
      && adapterIndependentTrialResult.testGate?.lifecycleTests === 53
      && adapterIndependentTrialResult.testGate?.lifecyclePassed === 53
      && adapterIndependentTrialResult.testGate?.repositoryTests === 227
      && adapterIndependentTrialResult.testGate?.repositoryPassed === 227
      && adapterIndependentTrialResult.testGate?.selfTests === 204
      && adapterIndependentTrialResult.testGate?.selfTestsPassed === 204
      && adapterIndependentTrialResult.testGate?.failed === 0
      && adapterIndependentTrialResult.contracts?.length === 8
      && adapterIndependentTrialResult.coverage?.positiveTrials === 2
      && adapterIndependentTrialResult.coverage?.distinctInputPartitions === 2
      && adapterIndependentTrialResult.coverage?.distinctSessions === 2
      && adapterIndependentTrialResult.coverage?.distinctTrustedDeploymentWitnesses === 2
      && adapterIndependentTrialResult.coverage?.matchedLifecyclePhases === 8
      && adapterIndependentTrialResult.coverage?.observedShadowTargetRequests === 8
      && adapterIndependentTrialResult.coverage?.proposalTargetRequests === 0
      && adapterIndependentTrialResult.coverage?.proposalMutationRequests === 0
      && adapterIndependentTrialResult.coverage?.trialOrderDeterministic === true
      && adapterIndependentTrialResult.coverage?.duplicatePartitionRefused === true
      && adapterIndependentTrialResult.coverage?.duplicateDeploymentRefused === true
      && adapterIndependentTrialResult.coverage?.untrustedIssuerRefused === true
      && adapterIndependentTrialResult.coverage?.signatureTamperRefused === true
      && adapterIndependentTrialResult.coverage?.artifactWitnessMismatchRefused === true
      && adapterIndependentTrialResult.coverage?.originWitnessMismatchRefused === true
      && adapterIndependentTrialResult.coverage?.missingDurablePhaseRefused === true
      && adapterIndependentTrialResult.coverage?.authorityTamperRefused === true
      && adapterIndependentTrialResult.coverage?.separateCliProcessProposal === true
      && adapterIndependentTrialResult.coverage?.rawObservedValuesIncluded === false
      && adapterIndependentTrialResult.coverage?.materializedRequestsIncluded === false
      && adapterIndependentTrialResult.coverage?.sessionReferencesIncluded === false
      && adapterIndependentTrialResult.coverage?.deploymentIdentitiesIncluded === false
      && adapterIndependentTrialResult.coverage?.trialDescriptorPathsIncluded === false
      && adapterIndependentTrialResult.hardenedComponentDecision?.pactBrokerImported === false
      && adapterIndependentTrialResult.hardenedComponentDecision?.inTotoLibraryImported === false
      && adapterIndependentTrialResult.hardenedComponentDecision?.slsaPredicateImported === false
      && adapterIndependentTrialResult.hardenedComponentDecision?.spiffeControlPlaneImported === false
      && adapterIndependentTrialResult.hardenedComponentDecision?.pactVersionDeploymentMatrixAdapted === true
      && adapterIndependentTrialResult.hardenedComponentDecision?.inTotoDigestSubjectBindingAdapted === true
      && adapterIndependentTrialResult.hardenedComponentDecision?.slsaSubjectInvocationSeparationAdapted === true
      && adapterIndependentTrialResult.hardenedComponentDecision?.spiffeExplicitTrustSemanticsAdapted === true
      && adapterIndependentTrialResult.hardenedComponentDecision?.nodeEd25519Reused === true
      && adapterIndependentTrialResult.boundaries?.promotionProposalInstalled === true
      && adapterIndependentTrialResult.boundaries?.externalTrustedDeploymentWitnessAbiInstalled === true
      && adapterIndependentTrialResult.boundaries?.independentSessionVerified === true
      && adapterIndependentTrialResult.boundaries?.distinctDeploymentWitnessesVerified === true
      && adapterIndependentTrialResult.boundaries?.numericLoopbackOnly === true
      && adapterIndependentTrialResult.boundaries?.independentlyOperatedProviderVerified === false
      && adapterIndependentTrialResult.boundaries?.genericDeploymentIdentityDiscovery === false
      && adapterIndependentTrialResult.boundaries?.candidatePromoted === false
      && adapterIndependentTrialResult.boundaries?.promotedAdapterSigned === false
      && adapterIndependentTrialResult.boundaries?.capabilityIssued === false
      && adapterIndependentTrialResult.boundaries?.warmAdapterReuse === false
      && adapterIndependentTrialResult.boundaries?.effectDispatchAuthority === false
      && adapterIndependentTrialResult.boundaries?.newExecutor === false,
    r39_adapter_promotion_passed:
      adapterPromotionResult.status === 'promoted_signed_cartesian_adapter'
      && adapterPromotionResult.testGate?.focusedTests === 1
      && adapterPromotionResult.testGate?.focusedPassed === 1
      && adapterPromotionResult.testGate?.lifecycleTests === 54
      && adapterPromotionResult.testGate?.lifecyclePassed === 54
      && adapterPromotionResult.testGate?.repositoryTests === 228
      && adapterPromotionResult.testGate?.repositoryPassed === 228
      && adapterPromotionResult.testGate?.selfTests === 205
      && adapterPromotionResult.testGate?.selfTestsPassed === 205
      && adapterPromotionResult.testGate?.failed === 0
      && adapterPromotionResult.contracts?.length === 8
      && adapterPromotionResult.coverage?.positiveTrials === 9
      && adapterPromotionResult.coverage?.distinctInputPartitions === 3
      && adapterPromotionResult.coverage?.distinctSessions === 9
      && adapterPromotionResult.coverage?.distinctDeploymentSnapshots === 3
      && adapterPromotionResult.coverage?.cartesianCells === 9
      && adapterPromotionResult.coverage?.matchedLifecyclePhases === 36
      && adapterPromotionResult.coverage?.verifiedShadowTargetRequests === 36
      && adapterPromotionResult.coverage?.promotionTargetRequests === 0
      && adapterPromotionResult.coverage?.promotionMutationRequests === 0
      && adapterPromotionResult.coverage?.latinBatchProposals === 3
      && adapterPromotionResult.coverage?.trialOrderDeterministic === true
      && adapterPromotionResult.coverage?.negativeArtifactMismatchCount === 1
      && adapterPromotionResult.coverage?.negativeArtifactMismatchCategory
        === 'artifact_identity'
      && adapterPromotionResult.coverage?.explicitApprovalRequired === true
      && adapterPromotionResult.coverage?.separateCliProcessPromotion === true
      && adapterPromotionResult.coverage?.separateCliProcessVerification === true
      && adapterPromotionResult.coverage?.exactDurableReplay === true
      && adapterPromotionResult.coverage?.promotionAndWatermarksAtomic === true
      && adapterPromotionResult.coverage?.deploymentWatermarks === 3
      && adapterPromotionResult.coverage?.rollbackRefused === true
      && adapterPromotionResult.coverage?.equivocationRefused === true
      && adapterPromotionResult.coverage?.wrongPriorLinkRefused === true
      && adapterPromotionResult.coverage?.keyRoleCollisionRefused === true
      && adapterPromotionResult.coverage?.untrustedPromotionKeyRefused === true
      && adapterPromotionResult.coverage?.signatureTamperRefused === true
      && adapterPromotionResult.coverage?.authorityTamperRefused === true
      && adapterPromotionResult.coverage?.rawObservedValuesIncluded === false
      && adapterPromotionResult.coverage?.materializedRequestsIncluded === false
      && adapterPromotionResult.coverage?.sessionReferencesIncluded === false
      && adapterPromotionResult.coverage?.deploymentIdentitiesIncluded === false
      && adapterPromotionResult.coverage?.trialDescriptorPathsIncluded === false
      && adapterPromotionResult.hardenedComponentDecision?.tufRuntimeImported === false
      && adapterPromotionResult.hardenedComponentDecision?.dsseRuntimeImported === false
      && adapterPromotionResult.hardenedComponentDecision?.sigstoreRuntimeImported === false
      && adapterPromotionResult.hardenedComponentDecision?.opaRuntimeImported === false
      && adapterPromotionResult.hardenedComponentDecision?.nistCoveringArrayReductionUsed === false
      && adapterPromotionResult.hardenedComponentDecision?.fullCartesianCoverageUsed === true
      && adapterPromotionResult.hardenedComponentDecision?.tufDurableRollbackPatternAdapted === true
      && adapterPromotionResult.hardenedComponentDecision?.dsseDomainBindingPatternAdapted === true
      && adapterPromotionResult.hardenedComponentDecision?.sigstoreOutOfBandTrustPatternAdapted === true
      && adapterPromotionResult.hardenedComponentDecision?.opaExplicitDecisionPatternAdapted === true
      && adapterPromotionResult.hardenedComponentDecision?.nodeEd25519Reused === true
      && adapterPromotionResult.hardenedComponentDecision?.sqliteImmediateTransactionReused === true
      && adapterPromotionResult.boundaries?.candidatePromoted === true
      && adapterPromotionResult.boundaries?.promotedAdapterSigned === true
      && adapterPromotionResult.boundaries?.mayEnterWarmValidation === true
      && adapterPromotionResult.boundaries?.dedicatedPromotionKey === true
      && adapterPromotionResult.boundaries?.durableRollbackProtection === true
      && adapterPromotionResult.boundaries?.numericLoopbackOnly === true
      && adapterPromotionResult.boundaries?.independentlyOperatedProviderVerified === false
      && adapterPromotionResult.boundaries?.capabilityIssued === false
      && adapterPromotionResult.boundaries?.warmAdapterReuse === false
      && adapterPromotionResult.boundaries?.effectDispatchAuthority === false
      && adapterPromotionResult.boundaries?.newExecutor === false,
    r40_authenticated_adapter_validation_passed:
      authenticatedAdapterValidationResult.status === 'authenticated_adapter_validation_ready'
      && authenticatedAdapterValidationResult.testGate?.focusedTests === 2
      && authenticatedAdapterValidationResult.testGate?.focusedPassed === 2
      && authenticatedAdapterValidationResult.testGate?.failed === 0
      && authenticatedAdapterValidationResult.contracts?.length === 3
      && authenticatedAdapterValidationResult.coverage?.brokerStyleInheritedDescriptor === true
      && authenticatedAdapterValidationResult.coverage?.classicOtpPausedAndResumed === true
      && authenticatedAdapterValidationResult.coverage?.separateCliProcessContinuation === true
      && authenticatedAdapterValidationResult.coverage?.promotionSignatureVerified === true
      && authenticatedAdapterValidationResult.coverage?.currentSemanticProjectionMatched === true
      && authenticatedAdapterValidationResult.coverage?.stableBrokerAccountBound === true
      && authenticatedAdapterValidationResult.coverage?.freshSessionScopeBound === true
      && authenticatedAdapterValidationResult.coverage?.firstFrontierMaterialized === true
      && authenticatedAdapterValidationResult.coverage?.exactDurableReplay === true
      && authenticatedAdapterValidationResult.coverage?.binderTargetRequests === 0
      && authenticatedAdapterValidationResult.coverage?.binderMutationRequests === 0
      && authenticatedAdapterValidationResult.coverage?.targetMutationCount === 0
      && authenticatedAdapterValidationResult.coverage?.rawTypedValuesIncluded === false
      && authenticatedAdapterValidationResult.coverage?.sessionReferencesIncluded === false
      && authenticatedAdapterValidationResult.coverage?.authenticationMaterialIncluded === false
      && authenticatedAdapterValidationResult.coverage?.wrongTrustRefused === true
      && authenticatedAdapterValidationResult.coverage?.currentDriftRefused === true
      && authenticatedAdapterValidationResult.coverage?.wrongSessionClassRefused === true
      && authenticatedAdapterValidationResult.coverage?.missingArgumentRefused === true
      && authenticatedAdapterValidationResult.coverage?.journalAuthorityTamperRefused === true
      && authenticatedAdapterValidationResult.hardenedComponentDecision?.oauthBffOwnershipAdapted === true
      && authenticatedAdapterValidationResult.hardenedComponentDecision?.durableExternalSignalSemanticsAdapted === true
      && authenticatedAdapterValidationResult.hardenedComponentDecision?.leaseOwnerGenerationAdapted === true
      && authenticatedAdapterValidationResult.hardenedComponentDecision?.restateRuntimeImported === false
      && authenticatedAdapterValidationResult.hardenedComponentDecision?.temporalRuntimeImported === false
      && authenticatedAdapterValidationResult.hardenedComponentDecision?.xstateRuntimeImported === false
      && authenticatedAdapterValidationResult.boundaries?.numericLoopbackOnly === true
      && authenticatedAdapterValidationResult.boundaries?.independentlyOperatedProviderVerified === false
      && authenticatedAdapterValidationResult.boundaries?.capabilityIssued === false
      && authenticatedAdapterValidationResult.boundaries?.lifecycleStarted === false
      && authenticatedAdapterValidationResult.boundaries?.warmAdapterReuse === false
      && authenticatedAdapterValidationResult.boundaries?.effectDispatchAuthority === false
      && authenticatedAdapterValidationResult.boundaries?.newExecutor === false,
    r41_authenticated_adapter_admission_passed:
      authenticatedAdapterAdmissionResult.status
        === 'authenticated_first_edge_capability_ready'
      && authenticatedAdapterAdmissionResult.testGate?.focusedTests === 3
      && authenticatedAdapterAdmissionResult.testGate?.focusedPassed === 3
      && authenticatedAdapterAdmissionResult.testGate?.failed === 0
      && authenticatedAdapterAdmissionResult.contracts?.length === 6
      && authenticatedAdapterAdmissionResult.coverage?.separateCliProcessAdmission === true
      && authenticatedAdapterAdmissionResult.coverage?.validationConsumedExactlyOnce === true
      && authenticatedAdapterAdmissionResult.coverage?.symbolicManifestPrivatelyBound === true
      && authenticatedAdapterAdmissionResult.coverage?.oneWayAccountBindingPersisted === true
      && authenticatedAdapterAdmissionResult.coverage?.currentAndBoundProgramRootsSeparated === true
      && authenticatedAdapterAdmissionResult.coverage?.freshAbsencePreconditionRequests === 1
      && authenticatedAdapterAdmissionResult.coverage?.signedCapabilitiesIssued === 1
      && authenticatedAdapterAdmissionResult.coverage?.lifecycleParentsStarted === 1
      && authenticatedAdapterAdmissionResult.coverage?.preparedChildren === 1
      && authenticatedAdapterAdmissionResult.coverage?.targetMutationCount === 0
      && authenticatedAdapterAdmissionResult.coverage?.durableEffectIntentCount === 0
      && authenticatedAdapterAdmissionResult.coverage?.rawTypedValuesIncluded === false
      && authenticatedAdapterAdmissionResult.coverage?.sourceAccountIdentifiersIncluded === false
      && authenticatedAdapterAdmissionResult.coverage?.sessionReferencesIncluded === false
      && authenticatedAdapterAdmissionResult.coverage?.wrongEdgeRefused === true
      && authenticatedAdapterAdmissionResult.coverage?.staleOwnerRefused === true
      && authenticatedAdapterAdmissionResult.coverage?.validationReplayRefused === true
      && authenticatedAdapterAdmissionResult.coverage?.presentResourceRefusedBeforeCapability === true
      && authenticatedAdapterAdmissionResult.coverage?.authorityTamperRefused === true
      && authenticatedAdapterAdmissionResult.coverage?.dispatchGateRefused === true
      && authenticatedAdapterAdmissionResult.hardenedComponentDecision
        ?.vaultInspectThenConsumePatternAdapted === true
      && authenticatedAdapterAdmissionResult.hardenedComponentDecision
        ?.gnapContinuationResourceAuthoritySeparationAdapted === true
      && authenticatedAdapterAdmissionResult.hardenedComponentDecision
        ?.oauthRichAuthorizationDetailPatternAdapted === true
      && authenticatedAdapterAdmissionResult.hardenedComponentDecision
        ?.sqliteImmediateTransactionReused === true
      && authenticatedAdapterAdmissionResult.hardenedComponentDecision?.biscuitRuntimeImported === false
      && authenticatedAdapterAdmissionResult.boundaries
        ?.authenticatedFirstEdgeCapabilityAdmissionInstalled === true
      && authenticatedAdapterAdmissionResult.boundaries?.numericLoopbackOnly === true
      && authenticatedAdapterAdmissionResult.boundaries?.capabilityIssued === true
      && authenticatedAdapterAdmissionResult.boundaries?.lifecycleStarted === true
      && authenticatedAdapterAdmissionResult.boundaries?.approvalHeld === true
      && authenticatedAdapterAdmissionResult.boundaries?.effectIntentDurable === false
      && authenticatedAdapterAdmissionResult.boundaries?.effectDispatchAuthority === false
      && authenticatedAdapterAdmissionResult.boundaries?.lifecycleAdvanced === false
      && authenticatedAdapterAdmissionResult.boundaries?.warmAdapterReuse === false
      && authenticatedAdapterAdmissionResult.boundaries?.productionAuthority === false
      && authenticatedAdapterAdmissionResult.boundaries?.newExecutor === false,
    r42_authenticated_adapter_execution_passed:
      authenticatedAdapterExecutionResult.status === 'authenticated_first_edge_settled'
      && authenticatedAdapterExecutionResult.testGate?.focusedTests === 10
      && authenticatedAdapterExecutionResult.testGate?.focusedPassed === 10
      && authenticatedAdapterExecutionResult.testGate?.failed === 0
      && authenticatedAdapterExecutionResult.contracts?.length === 6
      && authenticatedAdapterExecutionResult.coverage?.separateCliProcessExecution === true
      && authenticatedAdapterExecutionResult.coverage?.r41AdmissionConsumedExactlyOnce === true
      && authenticatedAdapterExecutionResult.coverage?.preconditionTargetRequests === 1
      && authenticatedAdapterExecutionResult.coverage?.signedCapabilitiesIssued === 1
      && authenticatedAdapterExecutionResult.coverage?.policyDecisionsIssued === 1
      && authenticatedAdapterExecutionResult.coverage?.preparedChildren === 1
      && authenticatedAdapterExecutionResult.coverage?.durableEffectIntents === 1
      && authenticatedAdapterExecutionResult.coverage?.mutationRequests === 1
      && authenticatedAdapterExecutionResult.coverage?.mutationEffects === 1
      && authenticatedAdapterExecutionResult.coverage?.postMutationReadbacks === 1
      && authenticatedAdapterExecutionResult.coverage?.settlementAttempts === 1
      && authenticatedAdapterExecutionResult.coverage?.evidenceLoops === 1
      && authenticatedAdapterExecutionResult.coverage?.parentCursorAdvances === 1
      && authenticatedAdapterExecutionResult.coverage?.phaseTwoPrepared === false
      && authenticatedAdapterExecutionResult.coverage?.dispatchReplayInert === true
      && authenticatedAdapterExecutionResult.coverage?.preIntentOwnerLossRequiresReauth === true
      && authenticatedAdapterExecutionResult.coverage?.postIntentFaultCheckpoints === 5
      && authenticatedAdapterExecutionResult.coverage?.postIntentRedispatches === 0
      && authenticatedAdapterExecutionResult.coverage?.freshEngineReadbackOnlyRecovery === true
      && authenticatedAdapterExecutionResult.coverage?.deceptiveMutationResponseRefused === true
      && authenticatedAdapterExecutionResult.coverage?.privateResponseProjectionReferences === true
      && authenticatedAdapterExecutionResult.coverage?.rawTypedValuesIncluded === false
      && authenticatedAdapterExecutionResult.coverage?.sessionReferencesIncluded === false
      && authenticatedAdapterExecutionResult.hardenedComponentDecision
        ?.temporalDeterministicCoordinatorPatternAdapted === true
      && authenticatedAdapterExecutionResult.hardenedComponentDecision
        ?.restateStableInvocationStoreBeforeAckPatternAdapted === true
      && authenticatedAdapterExecutionResult.hardenedComponentDecision
        ?.dbosCheckBeforeRunUniqueResultPatternAdapted === true
      && authenticatedAdapterExecutionResult.hardenedComponentDecision
        ?.sqliteImmediateTransactionReused === true
      && authenticatedAdapterExecutionResult.hardenedComponentDecision?.newExecutor === false
      && authenticatedAdapterExecutionResult.boundaries
        ?.authenticatedFirstEdgeExecutionInstalled === true
      && authenticatedAdapterExecutionResult.boundaries?.numericLoopbackOnly === true
      && authenticatedAdapterExecutionResult.boundaries?.effectIntentDurable === true
      && authenticatedAdapterExecutionResult.boundaries?.effectDispatchAuthority === true
      && authenticatedAdapterExecutionResult.boundaries?.independentReadback === true
      && authenticatedAdapterExecutionResult.boundaries?.settlementVerified === true
      && authenticatedAdapterExecutionResult.boundaries?.lifecycleAdvancedExactlyOnce === true
      && authenticatedAdapterExecutionResult.boundaries?.laterLifecycleAuthority === false
      && authenticatedAdapterExecutionResult.boundaries?.warmAdapterReuse === false
      && authenticatedAdapterExecutionResult.boundaries?.productionAuthority === false
      && authenticatedAdapterExecutionResult.boundaries?.newExecutor === false,
  };
  return {
    schema: 'uwc-doctor.v1',
    product: 'Application Protocol Compiler',
    cli: 'apc',
    version,
    maturity: 'research-preview',
    status: Object.values(checks).every(Boolean) ? 'passed' : 'failed',
    checks,
    freezes: {
      ablation: ablationFreeze,
      implementation: implementationFreeze,
      semanticDelta: semanticFreeze,
      byteProvenance: provenanceFreeze,
      effectVerifier: effectFreeze,
      uwcOwnedAuthenticationR10Historical: ownedAuthFreeze,
      runtimeDemandR11Historical: runtimeDemandFreeze,
      verifiedActionR14Historical: verifiedActionFreeze,
      coldActionR15Historical: coldActionFreeze,
      realPublicInteractionR16Historical: publicInteractionFreeze,
      shippedJavascriptProtocolR17Historical: publicProtocolFreeze,
      publicAppCompilerR18Historical: appCompilerFreeze,
      currentImplementation: currentImplementationFreeze,
      graphSettlementActionR28Historical: graphActionFreeze,
      generationGuardedLifecycleR29Historical: lifecycleFreeze,
      generationGuardedMutationR29BHistorical: lifecycleActionFreeze,
      durableLifecycleParentR30Historical: lifecycleParentFreeze,
      adapterCandidateForgeR31Historical: adapterCandidateFreeze,
      adapterProjectionReplayR32Historical: adapterReplayFreeze,
      adapterReplayMinimizationR33Historical: adapterMinimizationFreeze,
      adapterTargetedFalsificationR34Historical: adapterFalsificationFreeze,
      adapterCurrentEvidenceR35Historical: adapterCurrentEvidenceFreeze,
      adapterLiveShadowR36Historical: adapterLiveShadowFreeze,
      adapterLifecycleShadowR37Historical: adapterLifecycleShadowFreeze,
      adapterIndependentTrialR38Historical: adapterIndependentTrialFreeze,
      adapterPromotionR39: adapterPromotionFreeze,
      authenticatedAdapterValidationR40Historical: authenticatedAdapterValidationFreeze,
      authenticatedAdapterAdmissionR41: authenticatedAdapterAdmissionFreeze,
      authenticatedAdapterExecutionR42Historical: authenticatedAdapterExecutionFreeze,
      coldProviderCompilerR43: coldProviderCompilerFreeze,
      signedWarmPlanningR44: warmPlanningFreeze,
      angularQueryOptionalAuthR44D: angularQueryClientFreeze,
    },
    evidence: {
      score: architecture?.totalScore ?? null,
      exactPositiveFamilies: architecture?.exactPositiveFamilies?.length ?? null,
      independentAuditChecks: audit.checks?.length ?? null,
      counterfactualGatePass: architecture?.counterfactualGatePass ?? null,
      selectable: architecture?.selectable ?? null,
      confirmatory: audit.confirmatory ?? null,
      semanticDeltaCases: semanticResult.cases?.length ?? null,
      exactPrimitiveAnchors: provenanceResult.exactAnchors ?? null,
      disposableEffectVerified: effectResult.target?.verifierResult ?? null,
      deceptiveGetMutated: effectResult.deceptiveGetControl?.stateChanged ?? null,
      urlCompileDeterministic: urlCompileResult.runs?.[0]?.compilationSha256 === urlCompileResult.runs?.[1]?.compilationSha256,
      urlCompileCredentialHeaders: urlCompileResult.serverObservations?.credentialHeaders ?? null,
      urlCompileColdMs: urlCompileResult.runs?.map(run => run.durationMs) ?? [],
      ownedAuthConformanceMs: ownedAuthResult.durationMs ?? null,
      ownedAuthSecretIsolation: ownedAuthResult.secretIsolation ?? null,
      runtimeDemandMs: runtimeDemandResult.runs?.map(run => run.durationMs) ?? [],
      runtimeDemandWebrefVersion: runtimeDemandResult.runtimeDemand?.source?.webref?.version ?? null,
      runtimeDemandSummary: runtimeDemandResult.runtimeDemand?.summary ?? null,
      verifiedActionCases: verifiedActionResult.summary?.total ?? null,
      verifiedActionPassed: verifiedActionResult.summary?.passed ?? null,
      coldActionCases: coldActionResult.summary?.total ?? null,
      coldActionPassed: coldActionResult.summary?.passed ?? null,
      realPublicInteractionCases: publicInteractionResult.summary?.total ?? null,
      realPublicVerifiedResponses: publicInteractionResult.summary?.verifiedResponses ?? null,
      realPublicHonestUnsupported: publicInteractionResult.summary?.honestUnsupported ?? null,
      shippedJavascriptProtocolChecks: publicProtocolResult.summary?.checks ?? null,
      shippedJavascriptEquivalentArtifacts: publicProtocolResult.report?.derivation?.equivalentArtifactDerivations?.length ?? null,
      shippedJavascriptEvidenceAnchors: publicProtocolResult.report?.derivation?.evidence?.length ?? null,
      publicAppSites: appCompilerResult.summary?.sites ?? null,
      publicAppExecutedGetSteps: appCompilerResult.summary?.executedGetSteps ?? null,
      publicAppHonestUnsupported: appCompilerResult.summary?.honestUnsupportedSites ?? null,
      publicAppMappedOperations: appCompilerResult.summary?.mappedOperationsAccepted ?? null,
      publicAppFalseCapabilityProposals: appCompilerResult.summary?.falseCapabilityProposals ?? null,
      currentRevision: currentImplementationFreeze.revision,
      sourceDerivedLifecycleMotif: {
        status: sourceDerivedLifecycleMotifResult.status,
        selectedCandidates: sourceDerivedLifecycleMotifResult.proof?.selectedCandidates ?? null,
        targetRequests: sourceDerivedLifecycleMotifResult.proof?.targetRequests ?? null,
        topologyEmitted: sourceDerivedLifecycleMotifResult.proof?.topologyEmitted ?? null,
      },
      metamorphicBaselineObservation: {
        status: metamorphicBaselineObservationResult.status,
        exactAuthenticatedReads:
          metamorphicBaselineObservationResult.proof?.exactAuthenticatedReads ?? null,
        mutationRequests: metamorphicBaselineObservationResult.proof?.mutationRequests ?? null,
        structuralFingerprint:
          metamorphicBaselineObservationResult.proof
            ?.statusMediaRepresentationShapeFingerprint ?? null,
      },
      sourceDerivedLifecycleLowering: {
        status: sourceDerivedLifecycleLoweringResult.status,
        topologyNodes: sourceDerivedLifecycleLoweringResult.proof?.topologyNodes ?? null,
        lifecyclePhases:
          sourceDerivedLifecycleLoweringResult.proof?.declaredLifecyclePhases ?? null,
        terminalBaselineRestored:
          sourceDerivedLifecycleLoweringResult.proof?.terminalBaselineRestored ?? null,
        realOriginQualified:
          sourceDerivedLifecycleLoweringResult.boundary?.realOriginQualified ?? null,
      },
      installedBrokerLifecycleGrammar: {
        status: installedBrokerLifecycleGrammarResult.status,
        baselineCallable:
          installedBrokerLifecycleGrammarResult.proof?.baselineGrammarCallable ?? null,
        lifecycleCallable:
          installedBrokerLifecycleGrammarResult.proof?.lifecycleGrammarCallable ?? null,
        keevaultTestsPassed:
          installedBrokerLifecycleGrammarResult.measurements?.keevaultTestsPassed ?? null,
        realOriginQualified:
          installedBrokerLifecycleGrammarResult.boundary?.realOriginQualified ?? null,
      },
      metamorphicReadbackContractRecovery: {
        status: metamorphicReadbackContractRecoveryResult.status,
        witnessCardinality:
          metamorphicReadbackContractRecoveryResult.proof
            ?.objectWitnessCardinality ?? null,
        readbackStatus:
          metamorphicReadbackContractRecoveryResult.proof?.readbackStatus ?? null,
        opaqueMutationResponses:
          metamorphicReadbackContractRecoveryResult.proof
            ?.opaqueMutationResponses ?? null,
        mutationRedispatches:
          metamorphicReadbackContractRecoveryResult.falsification
            ?.automaticMutationRedispatches ?? null,
        realOriginQualified:
          metamorphicReadbackContractRecoveryResult.boundary
            ?.realOriginQualified ?? null,
      },
      argumentParametricTopologyReuse: {
        status: argumentParametricTopologyReuseResult.status,
        concreteValues:
          argumentParametricTopologyReuseResult.proof?.concreteValuesTested ?? null,
        freshAdmissionPlanPerValue:
          argumentParametricTopologyReuseResult.proof
            ?.freshAdmissionPlanPerValue ?? null,
        equalGraphDigest:
          argumentParametricTopologyReuseResult.proof?.equalGraphDigest ?? null,
        equalLifecycleDigest:
          argumentParametricTopologyReuseResult.proof?.equalLifecycleDigest ?? null,
        equalValueFlowSemantics:
          argumentParametricTopologyReuseResult.proof
            ?.equalValueFlowSemanticsSha256 ?? null,
        mutationRedispatches:
          argumentParametricTopologyReuseResult.falsification
            ?.automaticMutationRedispatches ?? null,
        realOriginQualified:
          argumentParametricTopologyReuseResult.boundary
            ?.realOriginQualified ?? null,
      },
      warmPlanning: {
        status: warmPlanningResult.status,
        publicRealSite: warmPlanningResult.target?.publicRealSite ?? null,
        authenticatedRealOriginProven:
          warmPlanningResult.boundaries?.authenticatedRealOriginWarmSettlementProven ?? null,
        coldWallMs: warmPlanningResult.cold?.wallMs ?? null,
        warmWallMs: warmPlanningResult.warm?.wallMs ?? null,
        wallImprovementPercent: warmPlanningResult.improvement?.wallPercent ?? null,
        networkCompressedBytesImprovementPercent:
          warmPlanningResult.improvement?.networkCompressedBytesPercent ?? null,
        verifiedCasHits: warmPlanningResult.warm?.verifiedCasHits ?? null,
        distinctAttemptIds: warmPlanningResult.settlement?.distinctAttemptIds ?? null,
        distinctPermitDigests: warmPlanningResult.settlement?.distinctPermitDigests ?? null,
        independentChecks: warmPlanningVerification.checks ?? null,
      },
      angularDiRealSite: {
        status: angularDiRealSiteResult.status,
        family: angularDiRealSiteResult.family,
        artifacts: angularDiRealSiteResult.acquisition?.artifacts ?? null,
        destinationProved: angularDiRealSiteResult.compilation?.destinationProved ?? null,
        upgradedOperations: angularDiRealSiteResult.compilation?.upgradedOperations ?? null,
        selectedUrlTemplate: angularDiRealSiteResult.compilation?.selectedUrlTemplate ?? null,
        dispatchCount: angularDiRealSiteResult.execution?.dispatchCount ?? null,
        independentChecks: angularDiRealSiteResult.verification?.passed ?? null,
      },
      angularQueryRealSite: {
        status: angularQueryRealSiteResult.status,
        family: angularQueryRealSiteResult.family,
        artifacts: angularQueryRealSiteResult.acquisition?.artifacts ?? null,
        destinationProved: angularQueryRealSiteResult.compilation?.destinationProved ?? null,
        selectedUrlTemplate: angularQueryRealSiteResult.compilation?.selectedUrlTemplate ?? null,
        optionalAnonymousAuthorization:
          angularQueryRealSiteResult.compilation?.optionalAnonymousAuthorization ?? null,
        dispatchCount: angularQueryRealSiteResult.execution?.dispatchCount ?? null,
        independentChecks: angularQueryRealSiteResult.verification?.passed ?? null,
      },
      transitiveWarmEquivalence: {
        status: transitiveWarmEquivalenceResult.status,
        publicWarmStatus: transitiveWarmEquivalenceResult.publicWarm?.warmStatus ?? null,
        publicCasHits: transitiveWarmEquivalenceResult.publicWarm?.casHits ?? null,
        publicDistinctAttempts:
          transitiveWarmEquivalenceResult.publicWarm?.distinctAttempts ?? null,
        publisherStorageReason:
          transitiveWarmEquivalenceResult.angularColdOnly?.storageReasonCode ?? null,
        publisherPlanningRecords:
          transitiveWarmEquivalenceResult.angularColdOnly?.planningRecords ?? null,
        secondaryCasHits:
          transitiveWarmEquivalenceResult.angularColdOnly?.secondaryCasHits ?? null,
        compilerLeafDriftRefusal:
          transitiveWarmEquivalenceResult.drift?.refusalCode ?? null,
        independentChecks: transitiveWarmEquivalenceResult.verification?.passed ?? null,
      },
      singleSnapshotReconciliation: {
        status: singleSnapshotReconciliationResult.status,
        currentStatus: singleSnapshotReconciliationResult.realSite?.currentStatus ?? null,
        semanticStatus: singleSnapshotReconciliationResult.realSite?.semanticStatus ?? null,
        changedCompilerInputs:
          singleSnapshotReconciliationResult.realSite?.changedCompilerInputUrls?.length ?? null,
        logicalCurrentAcquisitions:
          singleSnapshotReconciliationResult.realSite?.logicalCurrentAcquisitions ?? null,
        snapshotRequests: singleSnapshotReconciliationResult.realSite?.snapshotRequests ?? null,
        snapshotReplayHits:
          singleSnapshotReconciliationResult.realSite?.snapshotReplayHits ?? null,
        expansionRequests:
          singleSnapshotReconciliationResult.realSite?.expansionRequests ?? null,
        requestUrl: singleSnapshotReconciliationResult.realSite?.requestUrl ?? null,
        planRecordReplaced: singleSnapshotReconciliationResult.realSite?.priorRecordId
          !== singleSnapshotReconciliationResult.realSite?.currentRecordId,
        unchangedControlStatus:
          singleSnapshotReconciliationResult.unchangedControl?.warmStatus ?? null,
        unchangedControlCasHits:
          singleSnapshotReconciliationResult.unchangedControl?.casHits ?? null,
        independentChecks:
          singleSnapshotReconciliationResult.verification?.passed ?? null,
      },
      proofCausalArtifactFacts: {
        status: proofCausalArtifactFactsResult.status,
        currentStatus: proofCausalArtifactFactsResult.realSite?.currentStatus ?? null,
        semanticStatus: proofCausalArtifactFactsResult.realSite?.semanticStatus ?? null,
        changedCompilerInputs:
          proofCausalArtifactFactsResult.realSite?.changedCompilerInputUrls?.length ?? null,
        factRequests: proofCausalArtifactFactsResult.realSite?.factRequests ?? null,
        factHits: proofCausalArtifactFactsResult.realSite?.factHits ?? null,
        factRecomputed: proofCausalArtifactFactsResult.realSite?.factRecomputed ?? null,
        capsuleCount: proofCausalArtifactFactsResult.realSite?.capsuleCount ?? null,
        requestUrl: proofCausalArtifactFactsResult.realSite?.requestUrl ?? null,
        focusedTests: proofCausalArtifactFactsResult.focusedTests?.passed ?? null,
        independentChecks: proofCausalArtifactFactsResult.verification?.passed ?? null,
      },
      proofCausalClientFlow: {
        status: proofCausalClientFlowResult.status,
        decision: proofCausalClientFlowResult.decision,
        targetFamilies: proofCausalClientFlowResult.targets?.length ?? null,
        provenFamilies:
          proofCausalClientFlowResult.decisionContext?.provenClientFlowFamilies ?? null,
        storageRefusalFamilies:
          proofCausalClientFlowResult.decisionContext?.storageRefusalFamilies ?? null,
        driftMissFamilies:
          proofCausalClientFlowResult.decisionContext?.driftMissFamilies ?? null,
        owaspColdClientFlowMs: proofCausalClientFlowResult.targets
          ?.find(target => target.id === 'owasp-juice-shop-preview')
          ?.medians?.cold?.stages?.client_flow_reconciliation ?? null,
        owaspReusedClientFlowMs: proofCausalClientFlowResult.targets
          ?.find(target => target.id === 'owasp-juice-shop-preview')
          ?.medians?.factReuse?.stages?.client_flow_reconciliation ?? null,
        owaspColdWallMs: proofCausalClientFlowResult.targets
          ?.find(target => target.id === 'owasp-juice-shop-preview')
          ?.medians?.cold?.wallMs ?? null,
        owaspReusedWallMs: proofCausalClientFlowResult.targets
          ?.find(target => target.id === 'owasp-juice-shop-preview')
          ?.medians?.factReuse?.wallMs ?? null,
        independentChecks: proofCausalClientFlowResult.verification?.passed ?? null,
      },
      deterministicAcquisitionSession: {
        status: deterministicAcquisitionResult.status,
        decision: deterministicAcquisitionResult.decision,
        targetFamilies: deterministicAcquisitionResult.targets?.length ?? null,
        comparablePairs:
          deterministicAcquisitionResult.decisionContext?.comparablePairs ?? null,
        aggregateAcquisitionReductionPercent:
          deterministicAcquisitionResult.decisionContext
            ?.aggregateAcquisitionReductionPercent ?? null,
        owaspAcquisitionReductionPercent: deterministicAcquisitionResult.targets
          ?.find(target => target.id === 'owasp-juice-shop-preview')
          ?.medians?.acquisitionReductionPercent ?? null,
        realworldAcquisitionReductionPercent: deterministicAcquisitionResult.targets
          ?.find(target => target.id === 'realworld-angular')
          ?.medians?.acquisitionReductionPercent ?? null,
        dispatcherHits: deterministicAcquisitionResult.targets
          ?.reduce((sum, target) => sum + target.totalDispatcherHits, 0) ?? null,
        installedCliStatus: deterministicAcquisitionResult.installedCli?.status ?? null,
        installedCliWallMs: deterministicAcquisitionResult.installedCli?.wallMs ?? null,
        installedCliArtifacts:
          deterministicAcquisitionResult.installedCli?.artifactCount ?? null,
        installedCliOperations:
          deterministicAcquisitionResult.installedCli?.operationCount ?? null,
        independentChecks: deterministicAcquisitionResult.verification?.passed ?? null,
      },
      selectiveClientFlowModules: {
        status: selectiveClientFlowResult.status,
        decision: selectiveClientFlowResult.decision,
        targetFamilies: selectiveClientFlowResult.targets?.length ?? null,
        retainedPairs: selectiveClientFlowResult.pairFiles?.length ?? null,
        jsonplaceholderDriftPairs: selectiveClientFlowResult.targets
          ?.find(target => target.id === 'jsonplaceholder')?.driftPairs ?? null,
        jsonplaceholderSelectiveHits: selectiveClientFlowResult.targets
          ?.find(target => target.id === 'jsonplaceholder')?.selectiveHits ?? null,
        moduleSummariesRecomputed: selectiveClientFlowResult.targets
          ?.reduce((sum, target) => sum + target.moduleSummariesRecomputed, 0) ?? null,
        owaspExactHits: selectiveClientFlowResult.targets
          ?.find(target => target.id === 'owasp-juice-shop-preview')?.exactHits ?? null,
        realworldStorageRefusals: selectiveClientFlowResult.targets
          ?.find(target => target.id === 'realworld-angular')?.storageRefusals ?? null,
        independentChecks: selectiveClientFlowResult.verification?.passed ?? null,
      },
      dependencySensitivePositiveQueries: {
        status: positiveClientFlowResult.status,
        decision: positiveClientFlowResult.decision,
        targetFamilies: positiveClientFlowResult.topologies?.length ?? null,
        positiveEligibleModules: positiveClientFlowResult.topologies
          ?.reduce((sum, target) => sum + target.positiveEligibleCount, 0) ?? null,
        positiveQueryHits: positiveClientFlowResult.positive?.audit?.positiveQueryHits ?? null,
        anchorsRematerialized:
          positiveClientFlowResult.positive?.audit?.anchorsRematerialized ?? null,
        positiveReductionPercent: positiveClientFlowResult.positiveReductionPercent ?? null,
        redFalsifiers: positiveClientFlowResult.red?.length ?? null,
        cycleAffectedModules: positiveClientFlowResult.cycle?.affectedModuleCount ?? null,
        tamperQuarantines: positiveClientFlowResult.tamper?.quarantined ?? null,
        realworldStorageRefusals: positiveClientFlowResult.noStore?.storageRefusals ?? null,
        independentChecks: positiveClientFlowResult.verification?.passed ?? null,
      },
      tacticQueryProducts: {
        status: tacticQueryProductsResult.status,
        decision: tacticQueryProductsResult.decision,
        targetFamilies: tacticQueryProductsResult.topologies?.length ?? null,
        closedProducts: tacticQueryProductsResult.topologies
          ?.reduce((sum, target) => sum + target.closedProductCount, 0) ?? null,
        witnessEntries: tacticQueryProductsResult.topologies
          ?.reduce((sum, target) => sum + target.witnessEntryCount, 0) ?? null,
        greenCleanEqual:
          tacticQueryProductsResult.realArtifactMetamorphic?.cleanResultEqual ?? null,
        redFalsifiers: Object.values(tacticQueryProductsResult.red ?? {})
          .filter(value => value === 'red').length,
        tamperRefusals: Object.values(tacticQueryProductsResult.red ?? {})
          .filter(value => value === 'refused').length,
        independentChecks: tacticQueryProductsResult.verification?.passed ?? null,
      },
      angularTacticQueryProducts: {
        status: angularTacticQueryProductsResult.status,
        decision: angularTacticQueryProductsResult.decision,
        targetFamilies: angularTacticQueryProductsResult.targets?.length ?? null,
        selectedRegistrationFamilies: angularTacticQueryProductsResult.targets
          ?.filter(target => target.registrationStatus === 'selected').length ?? null,
        sinkCandidates: angularTacticQueryProductsResult.targets
          ?.reduce((sum, target) => sum + target.sinkCandidateCount, 0) ?? null,
        sinkMatches: angularTacticQueryProductsResult.targets
          ?.reduce((sum, target) => sum + target.sinkMatchCount, 0) ?? null,
        registrationWitnessEntries: angularTacticQueryProductsResult.targets
          ?.reduce((sum, target) => sum + target.registrationWitnessEntries, 0) ?? null,
        sinkWitnessEntries: angularTacticQueryProductsResult.targets
          ?.reduce((sum, target) => sum + target.sinkWitnessEntries, 0) ?? null,
        cleanOracleFamilies: angularTacticQueryProductsResult.targets
          ?.filter(target => target.oracleEqual === true).length ?? null,
        independentChecks: angularTacticQueryProductsResult.verification?.passed ?? null,
      },
      angularCandidateFrontier: {
        status: angularCandidateFrontierResult.status,
        decision: angularCandidateFrontierResult.decision,
        targetFamilies: angularCandidateFrontierResult.targets?.length ?? null,
        coldRegistrations: angularCandidateFrontierResult.targets
          ?.reduce((sum, target) => sum + target.coldRegistrationCount, 0) ?? null,
        coldSinks: angularCandidateFrontierResult.targets
          ?.reduce((sum, target) => sum + target.coldSinkCount, 0) ?? null,
        frontierSinkCalls: angularCandidateFrontierResult.targets
          ?.reduce((sum, target) => sum + target.frontierSinkCallCount, 0) ?? null,
        minimumExactReplaySpeedup: Math.min(...(angularCandidateFrontierResult.targets
          ?.map(target => target.exactReplaySpeedup) ?? [0])),
        changedModuleEarlyCutoffFamilies: angularCandidateFrontierResult.targets
          ?.filter(target => target.commentDrift?.comparison?.status === 'green').length ?? null,
        fableCostUsd: angularCandidateFrontierResult.fable?.costUsd ?? null,
        independentChecks: angularCandidateFrontierResult.verification?.passed ?? null,
      },
      angularCandidateResolution: {
        status: angularCandidateResolutionResult.status,
        decision: angularCandidateResolutionResult.decision,
        targetFamilies: angularCandidateResolutionResult.targets?.length ?? null,
        bindingPaths: angularCandidateResolutionResult.targets
          ?.reduce((sum, target) => sum + target.bindingPathCount, 0) ?? null,
        exactReplayFamilies: angularCandidateResolutionResult.targets
          ?.filter(target => target.exactReplayStatus === 'green').length ?? null,
        compilerReuseFamilies: angularCandidateResolutionResult.targets
          ?.filter(target => target.compilerReuseStatus === 'reused').length ?? null,
        coldOracleFamilies: angularCandidateResolutionResult.targets
          ?.filter(target => target.coldOracleEqual === true).length ?? null,
        minimumAngularReconciliationSpeedup: Math.min(...(angularCandidateResolutionResult.targets
          ?.filter(target => target.bindingPathCount > 0)
          .map(target => target.reconciliationSpeedup) ?? [0])),
        commentChangedArtifacts: angularCandidateResolutionResult.targets
          ?.reduce((sum, target) => sum + target.commentRecomputedArtifactCount, 0) ?? null,
        independentChecks: angularCandidateResolutionResult.verification?.passed ?? null,
      },
      angularDownstreamComposition: {
        status: angularDownstreamCompositionResult.status,
        decision: angularDownstreamCompositionResult.decision,
        targetFamilies: angularDownstreamCompositionResult.targets?.length ?? null,
        closedFamilies: angularDownstreamCompositionResult.targets
          ?.filter(target => target.chainStatus === 'closed').length ?? null,
        interceptorFacts: angularDownstreamCompositionResult.targets
          ?.reduce((sum, target) => sum + target.interceptorFactCount, 0) ?? null,
        flowFacts: angularDownstreamCompositionResult.targets
          ?.reduce((sum, target) => sum + target.flowFactCount, 0) ?? null,
        closedFlowFacts: angularDownstreamCompositionResult.targets
          ?.reduce((sum, target) => sum + target.closedFlowFactCount, 0) ?? null,
        coldOracleFamilies: angularDownstreamCompositionResult.targets
          ?.filter(target => target.coldOracleEqual === true).length ?? null,
        minimumCausalSpeedup: Math.min(...(angularDownstreamCompositionResult.targets
          ?.map(target => target.b3CausalSpeedup) ?? [0])),
        performanceConclusion: angularDownstreamCompositionResult.performanceConclusion ?? null,
        independentChecks: angularDownstreamCompositionResult.verification?.passed ?? null,
      },
      snapshotAnalysisArena: {
        status: snapshotAnalysisArenaResult.status,
        targetFamilies: snapshotAnalysisArenaResult.targets?.length ?? null,
        mechanismPass: snapshotAnalysisArenaResult.gates?.mechanismPass ?? null,
        localPerformancePass: snapshotAnalysisArenaResult.gates?.localPerformancePass ?? null,
        installedColdPass: snapshotAnalysisArenaResult.gates?.installedColdPass ?? null,
        retainedMemoryPass: snapshotAnalysisArenaResult.gates?.retainedMemoryPass ?? null,
        defaultProductInstallationEligible:
          snapshotAnalysisArenaResult.gates?.defaultProductInstallationEligible ?? null,
        minimumAngularRepeatedSpeedup: Math.min(...(snapshotAnalysisArenaResult.targets
          ?.filter(target => target.family !== 'non-angular-native-fetch-control')
          .map(target => target.timing.repeatedSpeedup) ?? [0])),
        maximumAngularCombinedFirstUseRatio: Math.max(...(snapshotAnalysisArenaResult.targets
          ?.filter(target => target.family !== 'non-angular-native-fetch-control')
          .map(target => target.timing.combinedFirstUseRatio) ?? [0])),
        maximumRetainedRssRatio: Math.max(...(snapshotAnalysisArenaResult.targets
          ?.map(target => target.retainedMemory.rssRatio) ?? [0])),
        independentChecks: snapshotAnalysisArenaResult.verification?.passed ?? null,
      },
      clientFlowProducerProfile: {
        status: clientFlowProducerProfileResult.status,
        targetFamilies: clientFlowProducerProfileResult.targets?.length ?? null,
        independentParseFamilies: Math.max(...(clientFlowProducerProfileResult.targets
          ?.map(target => target.parseTopology.currentIndependentParseFamilies) ?? [0])),
        minimumProducerToColdRatio: Math.min(...(clientFlowProducerProfileResult.targets
          ?.map(target => target.timing.producerToColdRatio) ?? [0])),
        maximumBundleBytes: Math.max(...(clientFlowProducerProfileResult.targets
          ?.map(target => target.products.bundleBytes) ?? [0])),
        independentChecks: clientFlowProducerProfileResult.verification?.passed ?? null,
      },
      semanticMerkleClassification: {
        status: semanticMerkleClassificationResult.status,
        correctnessPass: semanticMerkleClassificationResult.gates?.correctnessPass ?? null,
        performancePass: semanticMerkleClassificationResult.gates?.performancePass ?? null,
        memoryPass: semanticMerkleClassificationResult.gates?.memoryPass ?? null,
        minimumSlowdown: Math.min(...(semanticMerkleClassificationResult.targets
          ?.map(target => target.timing.v2ToV1Ratio) ?? [0])),
        maximumSlowdown: Math.max(...(semanticMerkleClassificationResult.targets
          ?.map(target => target.timing.v2ToV1Ratio) ?? [0])),
        productionSourceInstalled: false,
        independentChecks: semanticMerkleClassificationResult.verification?.passed ?? null,
      },
      proofReachedCandidateSeed: {
        status: proofReachedCandidateSeedResult.status,
        targetFamilies: proofReachedCandidateSeedResult.targets?.length ?? null,
        operationCount: proofReachedCandidateSeedResult.targets
          ?.reduce((sum, target) => sum + target.seedOperationCount, 0) ?? null,
        maximumColdPlusSeedRatio: Math.max(...(proofReachedCandidateSeedResult.targets
          ?.map(target => target.timing.coldPlusSeedRatio) ?? [0])),
        maximumAngularSeedToBundleRatio: Math.max(...(proofReachedCandidateSeedResult.targets
          ?.filter(target => target.family !== 'non-angular-native-fetch-control')
          .map(target => target.size.seedToBundleRatio) ?? [0])),
        strictSourceVerificationRequired: true,
        candidateSelfPromotion: false,
        independentChecks: proofReachedCandidateSeedResult.verification?.passed ?? null,
      },
      clientFlowAdapterForge: {
        status: clientFlowAdapterForgeResult.status,
        targetFamilies: clientFlowAdapterForgeResult.targets?.length ?? null,
        provedOperationCount: clientFlowAdapterForgeResult.targets
          ?.reduce((sum, target) => sum + target.provedOperationCount, 0) ?? null,
        maximumForgeToColdRatio: Math.max(...(clientFlowAdapterForgeResult.targets
          ?.map(target => target.timing.forgeToColdRatio) ?? [0])),
        maximumForgeAndReplayToColdRatio: Math.max(...(clientFlowAdapterForgeResult.targets
          ?.map(target => target.timing.forgeAndReplayToColdRatio) ?? [0])),
        maximumCandidateToBundleRatio: Math.max(...(clientFlowAdapterForgeResult.targets
          ?.map(target => target.size.candidateToBundleRatio) ?? [0])),
        forgeTargetRequests: clientFlowAdapterForgeResult.authority?.forgeTargetRequests ?? null,
        sourceMapEvidenceClosureTested: true,
        mayEnterR31Forge: false,
        independentChecks: clientFlowAdapterForgeResult.verification?.passed ?? null,
      },
      clientFlowEvidenceBridge: {
        status: clientFlowEvidenceBridgeResult.status,
        retainedRun: clientFlowEvidenceBridgeResult.retainedRun,
        publicProducerStatus: clientFlowEvidenceBridgeResult.publicProducer?.applicationStatus
          ?? null,
        publicSemanticTaskSucceeded:
          clientFlowEvidenceBridgeResult.publicProducer?.semanticTaskSucceeded ?? null,
        privateRecordBytes: clientFlowEvidenceBridgeResult.publicProducer?.recordBytes ?? null,
        restartLoadMedianMs:
          clientFlowEvidenceBridgeResult.publicProducer?.restartLoadMedianMs ?? null,
        publisherRefusal: clientFlowEvidenceBridgeResult.negativeControl?.reasonCode ?? null,
        conformanceEffectDispatches:
          clientFlowEvidenceBridgeResult.settledActionBridge?.effectDispatches ?? null,
        independentReadbacks:
          clientFlowEvidenceBridgeResult.settledActionBridge?.independentReadbacks ?? null,
        bridgeTargetRequests:
          clientFlowEvidenceBridgeResult.settledActionBridge?.bridgeTargetRequests ?? null,
        realOriginMutationExecuted:
          clientFlowEvidenceBridgeResult.authority?.realOriginMutationExecuted ?? null,
        warmInstallationAuthority:
          clientFlowEvidenceBridgeResult.authority?.warmInstallationAuthority ?? null,
        independentChecks: clientFlowEvidenceBridgeResult.verification?.passed ?? null,
      },
      clientFlowSpineEntry: {
        status: clientFlowSpineEntryResult.status,
        retainedRun: clientFlowSpineEntryResult.retainedRun,
        bridgeCount: clientFlowSpineEntryResult.metrics?.bridgeCount ?? null,
        distinctSessionBindings:
          clientFlowSpineEntryResult.metrics?.distinctSessionBindings ?? null,
        distinctPrivateInputBindings:
          clientFlowSpineEntryResult.metrics?.distinctPrivateInputBindings ?? null,
        directNativeProductsEqual:
          clientFlowSpineEntryResult.metrics?.directNativeProductsEqual ?? null,
        nativeModulesUnchanged:
          clientFlowSpineEntryResult.nativeModules?.every(item =>
            item.byteIdenticalToB5GBaseline === true) ?? null,
        currentDriftStatus:
          clientFlowSpineEntryResult.metrics?.currentDriftStatus ?? null,
        bridgeAndSpineTargetRequests:
          clientFlowSpineEntryResult.metrics?.bridgeAndSpineTargetRequests ?? null,
        realOriginMutationExecuted:
          clientFlowSpineEntryResult.authority?.independentlyOperatedRealOriginMutation ?? null,
        warmInstallationAuthority:
          clientFlowSpineEntryResult.authority?.warmInstallationAuthority ?? null,
        independentChecks: clientFlowSpineEntryResult.verification?.passed ?? null,
      },
      clientFlowLifecycleSpineCompatibility: {
        status: clientFlowLifecycleSpineCompatibilityResult.status,
        retainedRun: clientFlowLifecycleSpineCompatibilityResult.retainedRun,
        bridgeCount:
          clientFlowLifecycleSpineCompatibilityResult.metrics?.bridgeCount ?? null,
        coldOperations:
          clientFlowLifecycleSpineCompatibilityResult.metrics?.coldOperations ?? null,
        lifecyclePhases:
          clientFlowLifecycleSpineCompatibilityResult.metrics?.lifecyclePhases ?? null,
        mappedTopologyNodes:
          clientFlowLifecycleSpineCompatibilityResult.metrics?.mappedTopologyNodes ?? null,
        directNativeProductsEqual:
          clientFlowLifecycleSpineCompatibilityResult.metrics?.directNativeProductsEqual ?? null,
        nativeModulesUnchanged:
          clientFlowLifecycleSpineCompatibilityResult.nativeModules?.every(item =>
            item.byteIdenticalToB5HBaseline === true) ?? null,
        currentDriftStatus:
          clientFlowLifecycleSpineCompatibilityResult.metrics?.currentDriftStatus ?? null,
        bridgeAndSpineTargetRequests:
          clientFlowLifecycleSpineCompatibilityResult.metrics?.bridgeAndSpineTargetRequests ?? null,
        realOriginMutationExecuted:
          clientFlowLifecycleSpineCompatibilityResult.authority
            ?.independentlyOperatedRealOriginMutation ?? null,
        warmInstallationAuthority:
          clientFlowLifecycleSpineCompatibilityResult.authority?.warmInstallationAuthority ?? null,
        independentChecks:
          clientFlowLifecycleSpineCompatibilityResult.verification?.passed ?? null,
      },
      federatedArtifactClosure: {
        status: federatedArtifactClosureResult.status,
        registrations: federatedArtifactClosureResult.first?.registrationCount ?? null,
        activeRegistrations:
          federatedArtifactClosureResult.first?.activeRegistrationCount ?? null,
        activeRemoteIndex: federatedArtifactClosureResult.first?.activeRemote?.index ?? null,
        exposedChunkIndex:
          federatedArtifactClosureResult.first?.exposedChunks?.[0]?.index ?? null,
        operations: federatedArtifactClosureResult.first?.operationCount ?? null,
        repeatedArtifactFrontierStable:
          federatedArtifactClosureResult.checks?.repeatedArtifactFrontierStable ?? null,
        entryByteDriftObserved:
          federatedArtifactClosureResult.observations?.entryByteDriftObserved ?? null,
        targetCodeExecuted:
          federatedArtifactClosureResult.first?.targetCodeExecuted ?? null,
        mutationAuthority:
          federatedArtifactClosureResult.first?.mutationAuthority ?? null,
      },
      publisherSdkLifecycle: {
        status: publisherSdkLifecycleResult.status,
        motif: publisherSdkLifecycleResult.compiler?.motif ?? null,
        graphNodes: publisherSdkLifecycleResult.compiler?.graphNodes ?? null,
        completedRealOriginRuns:
          publisherSdkLifecycleResult.realOrigin?.completedRuns ?? null,
        distinctInputBindings:
          publisherSdkLifecycleResult.realOrigin?.distinctInputBindings ?? null,
        distinctSessionBindings:
          publisherSdkLifecycleResult.realOrigin?.distinctSessionBindings ?? null,
        terminalResourcesAbsent:
          publisherSdkLifecycleResult.realOrigin?.terminalResourcesAbsent ?? null,
        portableAdapterDigest:
          publisherSdkLifecycleResult.adapter?.portableAdapterDigest ?? null,
        targetRequestsAfterSettlement:
          publisherSdkLifecycleResult.adapter?.targetRequestsAfterSettlement ?? null,
        dispatchAuthority:
          publisherSdkLifecycleResult.adapter?.dispatchAuthority ?? null,
      },
      protocolLifecycleSourceBridge: {
        status: protocolLifecycleSourceBridgeResult.status,
        sourceClass: protocolLifecycleSourceBridgeResult.sourceClass,
        sourceProtocolSha256:
          protocolLifecycleSourceBridgeResult.sourceProtocolSha256,
        independentLifecycleRuns:
          protocolLifecycleSourceBridgeResult.independentLifecycleRuns,
        sourceOperations: protocolLifecycleSourceBridgeResult.sourceOperations,
        mappedLifecycleNodes:
          protocolLifecycleSourceBridgeResult.mappedLifecycleNodes,
        installedCliCommandsExercised:
          protocolLifecycleSourceBridgeResult.installedCliCommandsExercised,
        targetRequestsDuringBridgeAndAdmission:
          protocolLifecycleSourceBridgeResult.targetRequestsDuringBridgeAndAdmission,
        currentEvidenceMatched:
          protocolLifecycleSourceBridgeResult.currentEvidenceMatched,
        mayProceedToLiveShadow:
          protocolLifecycleSourceBridgeResult.mayProceedToLiveShadow,
        mayIssueCapability: protocolLifecycleSourceBridgeResult.mayIssueCapability,
        mayInstallWarmAdapter:
          protocolLifecycleSourceBridgeResult.mayInstallWarmAdapter,
        mayDispatch: protocolLifecycleSourceBridgeResult.mayDispatch,
      },
      publisherProtocolDialect: {
        status: publisherProtocolDialectResult.dialect?.status ?? null,
        publisherPackage: publisherProtocolDialectResult.publisherPackage?.name ?? null,
        publisherVersion: publisherProtocolDialectResult.publisherPackage?.version ?? null,
        targetOrigin: publisherProtocolDialectResult.dialect?.targetOrigin ?? null,
        operationCount: publisherProtocolDialectResult.dialect?.operationCount ?? null,
        requestBodyEncoding:
          publisherProtocolDialectResult.dialect?.requestBodyEncoding ?? null,
        responseRepresentation:
          publisherProtocolDialectResult.dialect?.responseRepresentation ?? null,
        remainingObligations:
          publisherProtocolDialectResult.dialect?.remainingObligations ?? [],
        targetRequestsDuringCompilation:
          publisherProtocolDialectResult.targetRequestsDuringCompilation ?? null,
        targetCodeExecuted:
          publisherProtocolDialectResult.dialect?.targetCodeExecuted ?? null,
        dispatchAuthority:
          publisherProtocolDialectResult.dialect?.dispatchAuthority ?? null,
      },
      publisherSemanticAbsenceLifecycle: {
        status: publisherSemanticAbsenceLifecycleResult.status,
        lifecycleStatus:
          publisherSemanticAbsenceLifecycleResult.synthesis?.lifecycleStatus ?? null,
        selectedOperations:
          publisherSemanticAbsenceLifecycleResult.synthesis?.selectedOperations ?? null,
        graphNodes:
          publisherSemanticAbsenceLifecycleResult.synthesis?.graphNodes ?? null,
        lifecyclePhases:
          publisherSemanticAbsenceLifecycleResult.synthesis?.lifecyclePhases ?? null,
        motif:
          publisherSemanticAbsenceLifecycleResult.synthesis?.motif?.class ?? null,
        absenceMode:
          publisherSemanticAbsenceLifecycleResult.synthesis?.motif?.absence?.mode ?? null,
        requestBodyEncoding:
          publisherSemanticAbsenceLifecycleResult.materialization?.provision?.contentType
            ?? null,
        targetRequests:
          publisherSemanticAbsenceLifecycleResult.authority?.targetRequests ?? null,
        providerMutations:
          publisherSemanticAbsenceLifecycleResult.authority?.providerMutations ?? null,
        dispatchAuthority:
          publisherSemanticAbsenceLifecycleResult.authority?.dispatchAuthority ?? null,
      },
      contractEvidencePrecedence: {
        status: contractEvidencePrecedenceResult.status,
        precedence: contractEvidencePrecedenceResult.policy?.precedence ?? [],
        descriptionOnlyDisposition:
          contractEvidencePrecedenceResult.policy?.descriptionOnlyDisposition ?? null,
        mixedEvidenceStrongestClass:
          contractEvidencePrecedenceResult.policy?.mixedEvidenceStrongestClass ?? null,
        focusedTestsPassed:
          contractEvidencePrecedenceResult.focusedTests?.passed ?? null,
        swagger2TypedUnsupported:
          contractEvidencePrecedenceResult.coverage?.swagger2TypedUnsupported ?? null,
        swagger2NormalizerImported:
          contractEvidencePrecedenceResult.coverage?.swagger2NormalizerImported ?? null,
        targetRequests:
          contractEvidencePrecedenceResult.authority?.targetRequests ?? null,
        dispatchAuthority:
          contractEvidencePrecedenceResult.authority?.dispatchAuthority ?? null,
      },
      authenticatedDeploymentWitness: {
        status: authenticatedDeploymentWitnessResult.status,
        envelope: authenticatedDeploymentWitnessResult.capture?.envelope ?? null,
        statementType:
          authenticatedDeploymentWitnessResult.capture?.statementType ?? null,
        brokerColdCliExercised:
          authenticatedDeploymentWitnessResult.capture?.brokerColdCliExercised ?? null,
        rawAuthenticatedTranscriptIncluded:
          authenticatedDeploymentWitnessResult.capture?.rawAuthenticatedTranscriptIncluded
            ?? null,
        revalidationCliExercised:
          authenticatedDeploymentWitnessResult.revalidation?.installedCliExercised ?? null,
        exactByteMatchRequired:
          authenticatedDeploymentWitnessResult.revalidation?.exactByteMatchRequired ?? null,
        reuseEligibility:
          authenticatedDeploymentWitnessResult.revalidation?.reuseEligibility ?? null,
        realOriginQualified:
          authenticatedDeploymentWitnessResult.boundary?.realOriginQualified ?? null,
        reversibleLifecycleQualified:
          authenticatedDeploymentWitnessResult.boundary?.reversibleLifecycleQualified ?? null,
        dispatchAuthority:
          authenticatedDeploymentWitnessResult.boundary?.dispatchAuthority ?? null,
      },
      authenticatedDeploymentLifecycleBridge: {
        status: authenticatedDeploymentLifecycleBridgeResult.status,
        sourceClass:
          authenticatedDeploymentLifecycleBridgeResult.consumer?.sourceClass ?? null,
        brokeredColdCliExercised:
          authenticatedDeploymentLifecycleBridgeResult.producer?.brokeredColdCliExercised
            ?? null,
        anonymousExactByteRefetch:
          authenticatedDeploymentLifecycleBridgeResult.producer?.anonymousExactByteRefetch
            ?? null,
        contentAddressedPrivateStore:
          authenticatedDeploymentLifecycleBridgeResult.producer?.contentAddressedPrivateStore
            ?? null,
        publisherStoragePolicyEnforced:
          authenticatedDeploymentLifecycleBridgeResult.producer?.publisherStoragePolicyEnforced
            ?? null,
        freshProcessCliExercised:
          authenticatedDeploymentLifecycleBridgeResult.consumer?.freshProcessCliExercised
            ?? null,
        legacyAndAdaptedBridgeProductsEqual:
          authenticatedDeploymentLifecycleBridgeResult.consumer
            ?.legacyAndAdaptedBridgeProductsEqual ?? null,
        bridgeTargetRequests:
          authenticatedDeploymentLifecycleBridgeResult.consumer?.bridgeTargetRequests ?? null,
        realOriginQualified:
          authenticatedDeploymentLifecycleBridgeResult.boundary?.realOriginQualified ?? null,
        independentlyOperatedRealTasks:
          authenticatedDeploymentLifecycleBridgeResult.boundary?.independentlyOperatedRealTasks
            ?? null,
        dispatchAuthority:
          authenticatedDeploymentLifecycleBridgeResult.boundary?.dispatchAuthority ?? null,
      },
      authenticatedLifecycleSpineAdmission: {
        status: authenticatedLifecycleSpineAdmissionResult.status,
        sourceClass:
          authenticatedLifecycleSpineAdmissionResult.admission?.sourceClass ?? null,
        authenticatedSourceCaptures:
          authenticatedLifecycleSpineAdmissionResult.admission
            ?.authenticatedSourceCaptures ?? null,
        distinctAuthenticatedSessions:
          authenticatedLifecycleSpineAdmissionResult.admission
            ?.distinctAuthenticatedSessions ?? null,
        distinctPublicRevalidations:
          authenticatedLifecycleSpineAdmissionResult.admission
            ?.distinctPublicRevalidations ?? null,
        distinctLifecycleRuns:
          authenticatedLifecycleSpineAdmissionResult.admission?.distinctLifecycleRuns ?? null,
        distinctPrivateInputBindings:
          authenticatedLifecycleSpineAdmissionResult.admission
            ?.distinctPrivateInputBindings ?? null,
        accountCommitmentJoinedToLifecycleGraph:
          authenticatedLifecycleSpineAdmissionResult.admission
            ?.accountCommitmentJoinedToLifecycleGraph ?? null,
        accountCommitmentJoinedToHistoricalRuns:
          authenticatedLifecycleSpineAdmissionResult.admission
            ?.accountCommitmentJoinedToHistoricalRuns ?? null,
        historicalAccountJoinVerification:
          authenticatedLifecycleSpineAdmissionResult.admission
            ?.historicalAccountJoinVerification ?? null,
        pairingKind:
          authenticatedLifecycleSpineAdmissionResult.admission?.pairingKind ?? null,
        sourceRunSessionCausalityClaimed:
          authenticatedLifecycleSpineAdmissionResult.admission
            ?.sourceRunSessionCausalityClaimed ?? null,
        topologyBindingsDerivedByExactOneProtocolShapeCompatibility:
          authenticatedLifecycleSpineAdmissionResult.admission
            ?.topologyBindingsDerivedByExactOneProtocolShapeCompatibility ?? null,
        topologyBindingScope:
          authenticatedLifecycleSpineAdmissionResult.admission?.topologyBindingScope ?? null,
        urlBindingValueFlowCompared:
          authenticatedLifecycleSpineAdmissionResult.admission
            ?.urlBindingValueFlowCompared ?? null,
        mappingAuthority:
          authenticatedLifecycleSpineAdmissionResult.admission?.mappingAuthority ?? null,
        singleSignerLineageVerified:
          authenticatedLifecycleSpineAdmissionResult.admission
            ?.singleSignerLineageVerified ?? null,
        duplicateForgeInputRefused:
          authenticatedLifecycleSpineAdmissionResult.adversarial
            ?.duplicateForgeInputRefused ?? null,
        crossAccountSourceRefused:
          authenticatedLifecycleSpineAdmissionResult.adversarial
            ?.crossAccountSourceRefused ?? null,
        unrepresentableUrlBindingSemanticsRefused:
          authenticatedLifecycleSpineAdmissionResult.adversarial
            ?.unrepresentableUrlBindingSemanticsRefused ?? null,
        mappedUrlValueFlowNotClaimed:
          authenticatedLifecycleSpineAdmissionResult.adversarial
            ?.mappedUrlValueFlowNotClaimed ?? null,
        crossTrustedKeySignerLineageRefused:
          authenticatedLifecycleSpineAdmissionResult.adversarial
            ?.crossTrustedKeySignerLineageRefused ?? null,
        targetRequests:
          authenticatedLifecycleSpineAdmissionResult.admission?.targetRequests ?? null,
        realOriginQualified:
          authenticatedLifecycleSpineAdmissionResult.boundary?.realOriginQualified ?? null,
        dispatchAuthority:
          authenticatedLifecycleSpineAdmissionResult.boundary?.dispatchAuthority ?? null,
      },
      authenticatedRequestValueFlow: {
        status: authenticatedRequestValueFlowResult.status,
        independentAuthenticatedSources:
          authenticatedRequestValueFlowResult.admission
            ?.independentAuthenticatedSources ?? null,
        mappedLifecycleRequestsPerSource:
          authenticatedRequestValueFlowResult.admission
            ?.mappedLifecycleRequestsPerSource ?? null,
        responseToArgumentAdaptationsPerSource:
          authenticatedRequestValueFlowResult.admission
            ?.responseToArgumentAdaptationsPerSource ?? null,
        valueFlowSemanticsExactAcrossSources:
          authenticatedRequestValueFlowResult.admission
            ?.valueFlowSemanticsExactAcrossSources ?? null,
        mappingAuthority:
          authenticatedRequestValueFlowResult.admission?.mappingAuthority ?? null,
        mappingAuthorityScope:
          authenticatedRequestValueFlowResult.admission?.mappingAuthorityScope ?? null,
        uriComponentCodecSemantics:
          authenticatedRequestValueFlowResult.admission
            ?.uriComponentCodecSemantics ?? null,
        requestBodyBytesCompared:
          authenticatedRequestValueFlowResult.admission?.requestBodyBytesCompared ?? null,
        implicitTransportHeadersCompared:
          authenticatedRequestValueFlowResult.admission
            ?.implicitTransportHeadersCompared ?? null,
        responseSourceCausalityCompared:
          authenticatedRequestValueFlowResult.admission
            ?.responseSourceCausalityCompared ?? null,
        securityMaterializationCompared:
          authenticatedRequestValueFlowResult.admission
            ?.securityMaterializationCompared ?? null,
        liveShadowPreconditionsSatisfiedAtCompilation:
          authenticatedRequestValueFlowResult.admission
            ?.liveShadowPreconditionsSatisfiedAtCompilation ?? null,
        requiresFreshLiveShadowAdmission:
          authenticatedRequestValueFlowResult.admission
            ?.requiresFreshLiveShadowAdmission ?? null,
        targetRequests:
          authenticatedRequestValueFlowResult.admission?.targetRequests ?? null,
        realOriginQualified:
          authenticatedRequestValueFlowResult.boundary?.realOriginQualified ?? null,
        liveShadowAuthority:
          authenticatedRequestValueFlowResult.boundary?.liveShadowAuthority ?? null,
        dispatchAuthority:
          authenticatedRequestValueFlowResult.boundary?.dispatchAuthority ?? null,
      },
      brokerAccountEquivalence: {
        status: brokerAccountEquivalenceResult.status,
        installedCliExercised:
          brokerAccountEquivalenceResult.admission?.installedCliExercised ?? null,
        directPairAttestations:
          brokerAccountEquivalenceResult.admission?.directPairAttestations ?? null,
        authenticatedSources:
          brokerAccountEquivalenceResult.admission?.authenticatedSources ?? null,
        lifecycleRuns:
          brokerAccountEquivalenceResult.admission?.lifecycleRuns ?? null,
        brokerPrivateExactPrincipalBytesMatch:
          brokerAccountEquivalenceResult.admission
            ?.brokerPrivateExactPrincipalBytesMatch ?? null,
        principalAcquisitionReceiptsVerified:
          brokerAccountEquivalenceResult.admission
            ?.principalAcquisitionReceiptsVerified ?? null,
        accountCommitmentsRewritten:
          brokerAccountEquivalenceResult.admission?.accountCommitmentsRewritten ?? null,
        transitiveClosureAccepted:
          brokerAccountEquivalenceResult.admission?.transitiveClosureAccepted ?? null,
        fixedPasswdHomeOwnerModeCheckedTrustRoot:
          brokerAccountEquivalenceResult.trust
            ?.fixedPasswdHomeOwnerModeCheckedTrustRoot ?? null,
        sameUidHostileFilesystemBoundary:
          brokerAccountEquivalenceResult.trust
            ?.sameUidHostileFilesystemBoundary ?? null,
        operationalBrokerTrustChannelIntegrated:
          brokerAccountEquivalenceResult.boundary
            ?.operationalBrokerTrustChannelIntegrated ?? null,
        homeEnvironmentTrustSubstitutionRefused:
          brokerAccountEquivalenceResult.trust
            ?.homeEnvironmentTrustSubstitutionRefused ?? null,
        securityMaterializationCompared:
          brokerAccountEquivalenceResult.admission?.securityMaterializationCompared ?? null,
        targetRequests:
          brokerAccountEquivalenceResult.admission?.targetRequests ?? null,
        realOriginQualified:
          brokerAccountEquivalenceResult.boundary?.realOriginQualified ?? null,
        dispatchAuthority:
          brokerAccountEquivalenceResult.boundary?.dispatchAuthority ?? null,
      },
      applicationSecuritySplitMaterialization: {
        status: applicationSecuritySplitMaterializationResult.status,
        syntheticConformanceOrigin:
          applicationSecuritySplitMaterializationResult.boundary
            ?.syntheticConformanceOrigin ?? null,
        coldSourceExtractionReexecuted:
          applicationSecuritySplitMaterializationResult.boundary
            ?.coldSourceExtractionReexecuted ?? null,
        directBearerCandidateShapeJoined:
          applicationSecuritySplitMaterializationResult.proof
            ?.directBearerCandidateShapeJoined ?? null,
        distinctSignerRolesJoined:
          applicationSecuritySplitMaterializationResult.proof
            ?.distinctSignerRolesJoined ?? null,
        exactExecutionRequestBound:
          applicationSecuritySplitMaterializationResult.proof
            ?.exactExecutionRequestBound ?? null,
        sameLiveSession:
          applicationSecuritySplitMaterializationResult.proof?.sameLiveSession ?? null,
        targetRequests:
          applicationSecuritySplitMaterializationResult.proof?.d1TargetRequests ?? null,
        mutationDispatches:
          applicationSecuritySplitMaterializationResult.proof?.d1MutationDispatches ?? null,
        cookieTransportModeled:
          applicationSecuritySplitMaterializationResult.boundary
            ?.cookieTransportModeled ?? null,
        freshProcessCompilerLineageIntegrated:
          applicationSecuritySplitMaterializationResult.boundary
            ?.freshProcessCompilerLineageIntegrated ?? null,
        installedCliIntegrated:
          applicationSecuritySplitMaterializationResult.boundary
            ?.installedCliIntegrated ?? null,
        dispatchRequiresJoin:
          applicationSecuritySplitMaterializationResult.boundary
            ?.dispatchRequiresJoin ?? null,
        realOriginQualified:
          applicationSecuritySplitMaterializationResult.boundary
            ?.realOriginQualified ?? null,
        dispatchAuthority:
          applicationSecuritySplitMaterializationResult.boundary
            ?.dispatchAuthority ?? null,
      },
      applicationAmbientCookieLineage: {
        status: applicationAmbientCookieLineageResult.status,
        syntheticConformanceOrigin:
          applicationAmbientCookieLineageResult.boundary
            ?.syntheticConformanceOrigin ?? null,
        shippedAmbientFetchSourceReplayed:
          applicationAmbientCookieLineageResult.proof
            ?.shippedAmbientFetchSourceReplayed ?? null,
        postSecurityColdSeedAndForgeJoined:
          applicationAmbientCookieLineageResult.proof
            ?.postSecurityColdSeedAndForgeJoined ?? null,
        exactCookieSnapshots:
          applicationAmbientCookieLineageResult.proof?.exactCookieSnapshots ?? null,
        compilerLineageV2Signed:
          applicationAmbientCookieLineageResult.proof?.compilerLineageV2Signed ?? null,
        jobAttestationV2Signed:
          applicationAmbientCookieLineageResult.proof?.jobAttestationV2Signed ?? null,
        splitJoinV2Signed:
          applicationAmbientCookieLineageResult.proof?.splitJoinV2Signed ?? null,
        crossVersionSubstitutionRefused:
          applicationAmbientCookieLineageResult.proof
            ?.crossVersionSubstitutionRefused ?? null,
        attestationJoinTargetRequests:
          applicationAmbientCookieLineageResult.proof
            ?.attestationJoinTargetRequests ?? null,
        mutationDispatches:
          applicationAmbientCookieLineageResult.proof?.mutationDispatches ?? null,
        exactDispatchSnapshotLeaseImplemented:
          applicationAmbientCookieLineageResult.boundary
            ?.exactDispatchSnapshotLeaseImplemented ?? null,
        ambientDispatchImplemented:
          applicationAmbientCookieLineageResult.boundary
            ?.ambientDispatchImplemented ?? null,
        realOriginQualified:
          applicationAmbientCookieLineageResult.boundary?.realOriginQualified ?? null,
        dispatchAuthority:
          applicationAmbientCookieLineageResult.boundary?.dispatchAuthority ?? null,
      },
      applicationAmbientCookieDispatch: {
        status: applicationInstalledAmbientCookieDispatchResult.status,
        coreStatus: applicationAmbientCookieDispatchResult.status,
        numericLoopbackConformanceOrigin:
          applicationInstalledAmbientCookieDispatchResult.boundary
            ?.numericLoopbackConformanceOrigin ?? null,
        realCompilerPipelineReexecuted:
          applicationAmbientCookieDispatchResult.proof
            ?.realCompilerPipelineReexecuted ?? null,
        exactDispatchSnapshotLeaseImplemented:
          applicationAmbientCookieDispatchResult.boundary
            ?.exactDispatchSnapshotLeaseImplemented ?? null,
        dispatchRequiresD1bEngineAttestation:
          applicationAmbientCookieDispatchResult.boundary
            ?.dispatchRequiresD1bEngineAttestation ?? null,
        signedAggregateJoinConsumedByDispatch:
          applicationInstalledAmbientCookieDispatchResult.boundary
            ?.signedAggregateJoinConsumedByDispatch ?? null,
        mutationDispatches:
          applicationInstalledAmbientCookieDispatchResult.proof?.mutationDispatches ?? null,
        independentReadback:
          applicationInstalledAmbientCookieDispatchResult.proof?.independentReadback ?? null,
        verifiedSettlement:
          applicationInstalledAmbientCookieDispatchResult.proof?.verifiedSettlement ?? null,
        installedCliIntegrated:
          applicationInstalledAmbientCookieDispatchResult.boundary?.installedCliIntegrated ?? null,
        detachedCoordinatorIntegrated:
          applicationInstalledAmbientCookieDispatchResult.boundary
            ?.detachedCoordinatorIntegrated ?? null,
        compilerEvidenceValidatedBeforeCredentialConsumption:
          applicationInstalledAmbientCookieDispatchResult.boundary
            ?.compilerEvidenceValidatedBeforeCredentialConsumption ?? null,
        fetchCredentialModesBoundEndToEnd:
          applicationInstalledAmbientCookieDispatchResult.boundary
            ?.fetchCredentialModesBoundEndToEnd ?? null,
        atomicSettlementCommitAndReplay:
          applicationInstalledAmbientCookieDispatchResult.proof
            ?.atomicSettlementCommitAndReplay ?? null,
        durableOutcomeImportWithoutTargetIo:
          applicationInstalledAmbientCookieDispatchResult.proof
            ?.durableOutcomeImportWithoutTargetIo ?? null,
        settlementFinalizationSecurityPreflights:
          applicationInstalledAmbientCookieDispatchResult.proof
            ?.settlementFinalizationSecurityPreflights ?? null,
        lifecycleProjectionRecoveryCasesPassed:
          applicationInstalledAmbientCookieDispatchResult.proof
            ?.lifecycleProjectionRecoveryCasesPassed ?? null,
        fixedKeeVaultColdJobGrammarIntegrated:
          applicationInstalledAmbientCookieDispatchResult.boundary
            ?.fixedKeeVaultColdJobGrammarSourceAndSignedInstallIntegrated ?? null,
        brokerToApcColdJobExecuted:
          applicationInstalledAmbientCookieDispatchResult.boundary
            ?.brokerToApcColdJobExecuted ?? null,
        authenticatedPrivateProjectionRestartSeamless:
          applicationInstalledAmbientCookieDispatchResult.boundary
            ?.authenticatedPrivateProjectionRestartSeamless ?? null,
        realOriginQualified:
          applicationInstalledAmbientCookieDispatchResult.boundary?.realOriginQualified ?? null,
        productionAuthority:
          applicationInstalledAmbientCookieDispatchResult.boundary?.productionAuthority ?? null,
      },
      applicationDurablePhaseSecurity: {
        status: applicationDurablePhaseSecurityResult.status,
        signedPhaseIntentPersistedBeforeDispatch:
          applicationDurablePhaseSecurityResult.proof
            ?.signedPhaseIntentPersistedBeforeDispatch ?? null,
        phaseIntentAtomicWithAttemptIntent:
          applicationDurablePhaseSecurityResult.proof
            ?.phaseIntentAtomicWithAttemptIntent ?? null,
        signedSettlementClosesEvidenceLoopRoot:
          applicationDurablePhaseSecurityResult.proof
            ?.signedSettlementClosesEvidenceLoopRoot ?? null,
        missingOrSubstitutedEvidenceRefusedBeforeReadback:
          applicationDurablePhaseSecurityResult.proof
            ?.missingOrSubstitutedEvidenceRefusedBeforeReadback ?? null,
        installedCliIntegrated:
          applicationDurablePhaseSecurityResult.boundary?.installedCliIntegrated ?? null,
        recipesExercisedEndToEnd: {
          bearer: applicationDurablePhaseSecurityResult.boundary
            ?.bearerRecipeExercisedEndToEnd ?? null,
          ambientCookie: applicationDurablePhaseSecurityResult.boundary
            ?.ambientCookieRecipeExercisedEndToEnd ?? null,
          cookieEcho: applicationDurablePhaseSecurityResult.boundary
            ?.cookieEchoRecipeExercisedEndToEnd ?? null,
          documentToken: applicationDurablePhaseSecurityResult.boundary
            ?.documentTokenRecipeExercisedEndToEnd ?? null,
        },
        authenticatedSourceSandwichIntegrated:
          applicationDurablePhaseSecurityResult.boundary
            ?.authenticatedSourceSandwichIntegrated ?? null,
        realOriginQualified:
          applicationDurablePhaseSecurityResult.boundary?.realOriginQualified ?? null,
        productionAuthority:
          applicationDurablePhaseSecurityResult.boundary?.productionAuthority ?? null,
      },
      authenticatedSourceSandwich: {
        status: authenticatedSourceSandwichResult.status,
        realLifecycleExecuted:
          authenticatedSourceSandwichResult.proof?.realLifecycleExecuted ?? null,
        mutationIntentsAtomicallyChronologized:
          authenticatedSourceSandwichResult.proof
            ?.mutationIntentsAtomicallyChronologized ?? null,
        cleanupAbsenceAtomicallyChronologized:
          authenticatedSourceSandwichResult.proof
            ?.cleanupAbsenceAtomicallyChronologized ?? null,
        exactCompilerProtocolToLifecycleMappingMatched:
          authenticatedSourceSandwichResult.proof
            ?.exactCompilerProtocolToLifecycleMappingMatched ?? null,
        sourceProtocolSandwichComplete:
          authenticatedSourceSandwichResult.boundary
            ?.sourceProtocolSandwichComplete ?? null,
        securityProjectionSandwichComplete:
          authenticatedSourceSandwichResult.boundary
            ?.securityProjectionSandwichComplete ?? null,
        valueFlowProjectionSandwichComplete:
          authenticatedSourceSandwichResult.boundary
            ?.valueFlowProjectionSandwichComplete ?? null,
        installedFreshCaptureComplete:
          authenticatedSourceSandwichResult.boundary
            ?.installedFreshCaptureComplete ?? null,
        completeD3: authenticatedSourceSandwichResult.boundary?.completeD3 ?? null,
        realOriginQualified:
          authenticatedSourceSandwichResult.boundary?.realOriginQualified ?? null,
        splitViewCryptographicallyEliminated:
          authenticatedSourceSandwichResult.boundary
            ?.splitViewCryptographicallyEliminated ?? null,
        dispatchAuthority:
          authenticatedSourceSandwichResult.boundary?.dispatchAuthority ?? null,
      },
      authenticatedSourceSecurityClosure: {
        status: authenticatedSourceSecurityClosureResult.status,
        phaseFamily:
          authenticatedSourceSecurityClosureResult.proof?.phaseFamily ?? null,
        lifecycleChildrenClosed:
          authenticatedSourceSecurityClosureResult.proof
            ?.lifecycleChildrenClosed ?? null,
        transportFreshnessTargetRequests:
          authenticatedSourceSecurityClosureResult.proof
            ?.transportFreshnessTargetRequests ?? null,
        wrongPhaseRefusedBeforeGuardRequest:
          authenticatedSourceSecurityClosureResult.proof
            ?.wrongPhaseRefusedBeforeGuardRequest ?? null,
        postIntentRecoveryMutationDispatches:
          authenticatedSourceSecurityClosureResult.proof
            ?.postIntentRecoveryMutationDispatches ?? null,
        postIntentRecoveryReadbacks:
          authenticatedSourceSecurityClosureResult.proof
            ?.postIntentRecoveryReadbacks ?? null,
        publicAuthorityAbsentFamilyComplete:
          authenticatedSourceSecurityClosureResult.boundary
            ?.publicAuthorityAbsentFamilyComplete ?? null,
        brokerMaterializedFamilyComplete:
          authenticatedSourceSecurityClosureResult.boundary
            ?.brokerMaterializedFamilyComplete ?? null,
        sourceProtocolSandwichComplete:
          authenticatedSourceSecurityClosureResult.boundary
            ?.sourceProtocolSandwichComplete ?? null,
        securityProjectionSandwichComplete:
          authenticatedSourceSecurityClosureResult.boundary
            ?.securityProjectionSandwichComplete ?? null,
        valueFlowProjectionSandwichComplete:
          authenticatedSourceSecurityClosureResult.boundary
            ?.valueFlowProjectionSandwichComplete ?? null,
        installedFreshCaptureComplete:
          authenticatedSourceSecurityClosureResult.boundary
            ?.installedFreshCaptureComplete ?? null,
        completeD3:
          authenticatedSourceSecurityClosureResult.boundary?.completeD3 ?? null,
        realOriginQualified:
          authenticatedSourceSecurityClosureResult.boundary
            ?.realOriginQualified ?? null,
        dispatchAuthority:
          authenticatedSourceSecurityClosureResult.boundary?.dispatchAuthority ?? null,
      },
      authenticatedFreshCapture: {
        status: authenticatedFreshCaptureResult.status,
        installedCliExercised:
          authenticatedFreshCaptureResult.proof?.installedCliExercised ?? null,
        oneLiveAuthenticatedOwner:
          authenticatedFreshCaptureResult.proof?.oneLiveAuthenticatedOwner ?? null,
        freshPreAndPostCapture:
          authenticatedFreshCaptureResult.proof?.freshPreAndPostCapture ?? null,
        publicOmitFetchContractReconciled:
          authenticatedFreshCaptureResult.proof
            ?.publicOmitFetchContractReconciled ?? null,
        cookieFreeLifecycleChild:
          authenticatedFreshCaptureResult.proof?.cookieFreeLifecycleChild ?? null,
        d3aD3bD3cDurablyOrdered:
          authenticatedFreshCaptureResult.proof?.d3aD3bD3cDurablyOrdered ?? null,
        credentialCookieAndSessionValuesAbsentFromOutput:
          authenticatedFreshCaptureResult.proof
            ?.credentialCookieAndSessionValuesAbsentFromOutput ?? null,
        publicAuthorityAbsentFamilyComplete:
          authenticatedFreshCaptureResult.boundary
            ?.publicAuthorityAbsentFamilyComplete ?? null,
        brokerMaterializedFamilyComplete:
          authenticatedFreshCaptureResult.boundary
            ?.brokerMaterializedFamilyComplete ?? null,
        installedFreshCaptureComplete:
          authenticatedFreshCaptureResult.boundary
            ?.installedFreshCaptureComplete ?? null,
        completeD3: authenticatedFreshCaptureResult.boundary?.completeD3 ?? null,
        realOriginQualified:
          authenticatedFreshCaptureResult.boundary?.realOriginQualified ?? null,
        dispatchAuthority:
          authenticatedFreshCaptureResult.boundary?.dispatchAuthority ?? null,
      },
      brokerMaterializedD3: {
        status: brokerLifecycleValueFlowResult.status,
        freshSourceAdmissions:
          brokerLifecycleValueFlowResult.proof
            ?.authenticatedPrePostSourceAdmissions ?? null,
        runtimeBrokerMaterializedEffects:
          brokerLifecycleValueFlowResult.proof
            ?.runtimeBrokerMaterializedEffects ?? null,
        everyChildSettledD2v1:
          brokerLifecycleValueFlowResult.proof
            ?.everyChildHasSettledD2v1 ?? null,
        brokerD3ClosureDurable:
          brokerLifecycleValueFlowResult.proof?.brokerD3ClosureDurable ?? null,
        installedFreshCaptureCoordinator:
          brokerLifecycleValueFlowResult.proof
            ?.installedFreshCaptureCoordinator ?? null,
        installedColdLifecycleCli:
          brokerLifecycleValueFlowResult.proof?.installedColdLifecycleCli ?? null,
        completeD3B2:
          brokerLifecycleValueFlowResult.boundary?.completeD3B2 ?? null,
        completeD3:
          brokerLifecycleValueFlowResult.boundary?.completeD3 ?? null,
        realOriginQualified:
          brokerLifecycleValueFlowResult.boundary?.realOriginQualified ?? null,
        productionAuthority:
          brokerLifecycleValueFlowResult.boundary?.productionAuthority ?? null,
      },
      authenticatedApplicationFamilyQualification: {
        status: authenticatedApplicationFamilyQualificationResult.status,
        publicHttpsD3EntryCallable:
          authenticatedApplicationFamilyQualificationResult.boundary
            ?.publicHttpsD3EntryCallable ?? null,
        d4VerifierCallable:
          authenticatedApplicationFamilyQualificationResult.boundary
            ?.d4VerifierCallable ?? null,
        d4CliCallable:
          authenticatedApplicationFamilyQualificationResult.boundary
            ?.d4CliCallable ?? null,
        realTrialsCompleted:
          authenticatedApplicationFamilyQualificationResult.boundary
            ?.realTrialsCompleted ?? null,
        qualificationArtifactEmitted:
          authenticatedApplicationFamilyQualificationResult.boundary
            ?.qualificationArtifactEmitted ?? null,
        realOriginQualified:
          authenticatedApplicationFamilyQualificationResult.boundary
            ?.realOriginQualified ?? null,
        productionAuthority:
          authenticatedApplicationFamilyQualificationResult.boundary
            ?.productionAuthority ?? null,
      },
      firstFamilyLifecycleAdmission: {
        status: firstFamilyLifecycleAdmissionResult.status,
        planCompilerCallable:
          firstFamilyLifecycleAdmissionResult.boundary
            ?.firstFamilyPlanCompilerCallable ?? null,
        coldLifecycleConsumerCallable:
          firstFamilyLifecycleAdmissionResult.boundary
            ?.coldLifecyclePlanConsumerCallable ?? null,
        historicalBootstrapCircularityRemoved:
          firstFamilyLifecycleAdmissionResult.proof
            ?.historicalSettlementBootstrapCircularityRemoved ?? null,
        targetRequestsDuringPlan:
          firstFamilyLifecycleAdmissionResult.proof
            ?.targetRequestsDuringPlan ?? null,
        authenticatedGuardReadbackSecurityPlane:
          firstFamilyLifecycleAdmissionResult.boundary
            ?.authenticatedGuardReadbackSecurityPlane ?? null,
        realTrialsCompleted:
          firstFamilyLifecycleAdmissionResult.boundary
            ?.realTrialsCompleted ?? null,
        realOriginQualified:
          firstFamilyLifecycleAdmissionResult.boundary
            ?.realOriginQualified ?? null,
        productionAuthority:
          firstFamilyLifecycleAdmissionResult.boundary
            ?.productionAuthority ?? null,
      },
      responseDrivenAuthMotifs: [
        responseDerivedAuthContinuationResult.status,
        metadataFactorContinuationResult.status,
        responseDescribedReturnFormResult.status,
        helperReturnedFormContinuationResult.status,
        sameOriginReturnReconciliationResult.status,
      ],
      responseDrivenAuthRealState: {
        metadataFactorReached: responseDerivedAuthContinuationResult.realOriginReachedMetadataFactor,
        factorAccepted: metadataFactorContinuationResult.realOriginFactorAccepted,
        returnModuleObserved: responseDescribedReturnFormResult.realOriginReturnModuleObserved,
        helperReturnedFormProven: helperReturnedFormContinuationResult.liveSelectRecipes === 1,
        installedReadMfaReached: helperReturnedFormContinuationResult.realOriginNoEchoMfaReached,
        postFactorReturnReached: sameOriginReturnReconciliationResult.operatedReadOnlyRun
          ?.postFactorReturnReached,
        exactReturnArtifactsReconciled: sameOriginReturnReconciliationResult.promotion
          ?.exactArtifactReconciliationPassed,
        targetTransitionProven: sameOriginReturnReconciliationResult.promotion
          ?.realOriginAuthenticatedReadProven,
      },
      historicalFreezeDrift: [
        ['R10', ownedAuthFreeze],
        ['R11', runtimeDemandFreeze],
        ['R14', verifiedActionFreeze],
        ['R15', coldActionFreeze],
        ['R16', publicInteractionFreeze],
        ['R17', publicProtocolFreeze],
        ['R18', appCompilerFreeze],
      ].filter(([, freeze]) => !freeze.pass).map(([revision, freeze]) => ({
        revision,
        failures: freeze.failures,
      })),
      closedClientFlowFamilies: closedClientFlowResult.realSites?.map(site => site.family) ?? [],
      closedClientFlowVerifiedReads: closedClientFlowResult.realSites?.filter(site => site.responseStatus === 200).length ?? null,
      reconciledAuthorityFields: independentEvidenceResult.authorityFields ?? [],
      reconciledConflictClasses: independentEvidenceResult.adversarialRefusals ?? [],
      r22VerifiedReads: independentEvidenceResult.realSites?.filter(site => site.responseStatus === 200).length ?? null,
      devExecutionContracts: devExecutionResult.contracts ?? [],
      devExecutionCausalEvents: devExecutionResult.causalEvents ?? [],
      devExecutionLiveD0: devExecutionResult.liveD0 ?? null,
      idempotencyContracts: idempotencyResult.contracts ?? [],
      idempotencyObservationFalsifiers: idempotencyResult.requiredObservationFalsifiers ?? [],
      idempotencyFocusedTests: idempotencyResult.testGate?.focusedPassed ?? null,
      idempotencyBindingMicroseconds: idempotencyResult.bindingBenchmark?.microsecondsPerOperation ?? null,
      idempotencyRealProviderAuthority: idempotencyResult.boundaries?.independentlyOperatedRealProviderAuthority ?? null,
      idempotencyCertificationContracts: idempotencyCertifierResult.contracts ?? [],
      idempotencyCertificationDispatches: idempotencyCertifierResult.rawTrial?.mutationDispatches ?? null,
      idempotencyCertificationMaximumEffects: idempotencyCertifierResult.rawTrial?.maximumObservedEffects ?? null,
      idempotencyCertificationAdversarialCases: idempotencyCertifierResult.adversarialCases ?? [],
      idempotencyCertificationAuthenticated: authenticatedFaultResult.boundaries?.brokerLaunchedAuthenticatedSession ?? null,
      idempotencyCertificationDestinationPinned: authenticatedFaultResult.transport?.directDnsPinned ?? null,
      idempotencyCertificationDownstreamFault: authenticatedFaultResult.transport?.faultMechanism ?? null,
      idempotencyCertificationRealProviderAuthority:
        authenticatedFaultResult.boundaries?.independentlyOperatedRealProviderAuthority ?? null,
      operationGraphContracts: operationGraphResult.contracts ?? [],
      operationGraphDigest: operationGraphResult.realSite?.graphDigest ?? null,
      operationGraphLiveDispatches: operationGraphResult.realSite?.live?.dispatchCount ?? null,
      operationGraphRestartDispatches: operationGraphResult.realSite?.freshProcessReplay?.dispatchCount ?? null,
      operationGraphRestartReplays: operationGraphResult.realSite?.freshProcessReplay?.replayCount ?? null,
      operationGraphResponseHistoryDigest: operationGraphResult.realSite?.live?.responseHistoryDigest ?? null,
      operationGraphEffectExecution: operationGraphResult.boundaries?.reversibleGraphExecuted ?? null,
      graphSettlementContracts: graphActionResult.contracts ?? [],
      graphEffectMutationDispatches: graphActionResult.execution?.mutationDispatches ?? null,
      graphEffectRestartMatrix: graphActionResult.restartMatrix ?? [],
      graphEffectDuplicateMutationRequests:
        graphActionResult.restartMatrix?.reduce((sum, item) => sum + item.duplicateMutationRequests, 0) ?? null,
      graphEffectRealProviderAuthority:
        graphActionResult.boundaries?.independentlyOperatedRealProviderAuthority ?? null,
      operationGraphLifecycleContracts: lifecycleResult.contracts ?? [],
      operationGraphLifecycleEffects: lifecycleResult.compiler?.effects ?? null,
      operationGraphLifecycleGenerationGuards: lifecycleResult.compiler?.generationGuards ?? null,
      operationGraphLifecyclePostIntentDecisions: lifecycleResult.recovery?.postIntentDecisionsChecked ?? null,
      operationGraphLifecycleDispatchAuthority: lifecycleResult.compiler?.dispatchAuthority ?? null,
      operationGraphLifecycleMutationContracts: lifecycleActionResult.contracts ?? [],
      operationGraphLifecycleMutationRestartMatrix: lifecycleActionResult.restartMatrix ?? [],
      operationGraphLifecycleMutationDuplicateRequests:
        lifecycleActionResult.restartMatrix?.reduce((sum, item) => sum + item.duplicateMutationRequests, 0) ?? null,
      operationGraphLifecycleStaleGenerationEffects:
        lifecycleActionResult.falsifiers?.staleGenerationMutationEffects ?? null,
      operationGraphLifecycleParentContracts: lifecycleParentResult.contracts ?? [],
      operationGraphLifecycleParentRoles: lifecycleParentResult.parent?.roles ?? [],
      operationGraphLifecycleParentRestartMatrix: lifecycleParentResult.restartMatrix ?? [],
      operationGraphLifecycleParentDuplicateEffectRequests:
        lifecycleParentResult.restartMatrix?.reduce((sum, item) => sum + item.duplicateEffectRequests, 0) ?? null,
      operationGraphLifecycleParentCompletionRequiresAbsence:
        lifecycleParentResult.parent?.completionRequiresIndependentCleanupAbsence ?? null,
      operationGraphLifecycleParentRealProviderAuthority:
        lifecycleParentResult.boundaries?.independentlyOperatedRealProviderAuthority ?? null,
      adapterCandidateContracts: adapterCandidateResult.contracts ?? [],
      adapterCandidateStableAcrossConcreteRuns: adapterCandidateResult.stability?.sameAdapterDigest ?? null,
      adapterCandidateTargetRequests: adapterCandidateResult.forge?.targetRequests ?? null,
      adapterCandidatePromoted: adapterCandidateResult.boundaries?.candidatePromoted ?? null,
      adapterProjectionReplayContracts: adapterReplayResult.contracts ?? [],
      adapterProjectionReplayEvidenceRuns: adapterReplayResult.replay?.independentConcreteRuns ?? null,
      adapterProjectionReplayDistinctInputs: adapterReplayResult.replay?.distinctInputBindings ?? null,
      adapterProjectionReplayTargetRequests: adapterReplayResult.replay?.targetRequests ?? null,
      adapterProjectionReplayPromoted: adapterReplayResult.boundaries?.candidatePromoted ?? null,
      adapterMinimizationContracts: adapterMinimizationResult.contracts ?? [],
      adapterMinimizationAcceptedReductions: adapterMinimizationResult.reduction?.accepted ?? null,
      adapterMinimizationInitialOutputs: adapterMinimizationResult.reduction?.initialResponseOutputs ?? null,
      adapterMinimizationFinalOutputs: adapterMinimizationResult.reduction?.finalResponseOutputs ?? null,
      adapterMinimizationTargetRequests: adapterMinimizationResult.reduction?.targetRequests ?? null,
      adapterMinimizationPromoted: adapterMinimizationResult.boundaries?.candidatePromoted ?? null,
      adapterFalsificationContracts: adapterFalsificationResult.contracts ?? [],
      adapterFalsificationAssertionMutantsKilled:
        adapterFalsificationResult.coverage?.assertionMutantsKilled ?? null,
      adapterFalsificationRequestDependencyMutantsKilled:
        adapterFalsificationResult.coverage?.requestDependencyMutantsKilled ?? null,
      adapterFalsificationTargetRequests: adapterFalsificationResult.coverage?.targetRequests ?? null,
      adapterFalsificationPromoted: adapterFalsificationResult.boundaries?.candidatePromoted ?? null,
      adapterCurrentEvidenceContracts: adapterCurrentEvidenceResult.contracts ?? [],
      adapterCurrentEvidenceFactFamilies: adapterCurrentEvidenceResult.coverage?.semanticFactFamilies ?? null,
      adapterCurrentEvidenceDriftClassesInvalidated:
        adapterCurrentEvidenceResult.coverage?.driftClassesInvalidated ?? null,
      adapterCurrentEvidenceAdditiveOutputsIgnored:
        adapterCurrentEvidenceResult.coverage?.additiveCurrentResponseOutputsIgnored ?? null,
      adapterCurrentEvidenceTargetRequests: adapterCurrentEvidenceResult.coverage?.targetRequests ?? null,
      adapterCurrentEvidenceLiveShadowVerified:
        adapterCurrentEvidenceResult.boundaries?.liveShadowVerified ?? null,
      adapterLiveShadowContracts: adapterLiveShadowResult.contracts ?? [],
      adapterLiveShadowLifecyclePhases:
        adapterLiveShadowResult.coverage?.lifecyclePhasesIndividuallyMatched ?? null,
      adapterLiveShadowMatchingReceipts:
        adapterLiveShadowResult.coverage?.matchingReceipts ?? null,
      adapterLiveShadowInvalidatingReceipts:
        adapterLiveShadowResult.coverage?.invalidatingReceipts ?? null,
      adapterLiveShadowMaximumTargetRequests:
        adapterLiveShadowResult.coverage?.maximumTargetRequestsPerReceipt ?? null,
      adapterLiveShadowMutationRequests:
        adapterLiveShadowResult.coverage?.shadowMutationRequests ?? null,
      adapterLiveShadowPrimaryRowsChanged:
        adapterLiveShadowResult.coverage?.primaryRowsChangedByShadow ?? null,
      adapterLiveShadowCompleteLifecycleAccumulator:
        adapterLifecycleShadowResult.boundaries?.completeLifecycleAccumulatorInstalled ?? null,
      adapterLiveShadowIndependentDeployment:
        adapterLifecycleShadowResult.boundaries?.independentDeploymentVerified ?? null,
      adapterLifecycleShadowContracts: adapterLifecycleShadowResult.contracts ?? [],
      adapterLifecycleShadowDurableReceipts:
        adapterLifecycleShadowResult.coverage?.durableReceipts ?? null,
      adapterLifecycleShadowMatchedPhases:
        adapterLifecycleShadowResult.coverage?.matchedLifecyclePhases ?? null,
      adapterLifecycleShadowAccumulationTargetRequests:
        adapterLifecycleShadowResult.coverage?.accumulationTargetRequests ?? null,
      adapterLifecycleShadowAccumulationMutationRequests:
        adapterLifecycleShadowResult.coverage?.accumulationMutationRequests ?? null,
      adapterLifecycleShadowIndependentSession:
        adapterLifecycleShadowResult.boundaries?.independentSessionVerified ?? null,
      adapterIndependentTrialContracts: adapterIndependentTrialResult.contracts ?? [],
      adapterIndependentTrialCount:
        adapterIndependentTrialResult.coverage?.positiveTrials ?? null,
      adapterIndependentTrialDistinctSessions:
        adapterIndependentTrialResult.coverage?.distinctSessions ?? null,
      adapterIndependentTrialDistinctDeployments:
        adapterIndependentTrialResult.coverage?.distinctTrustedDeploymentWitnesses ?? null,
      adapterIndependentTrialProposalTargetRequests:
        adapterIndependentTrialResult.coverage?.proposalTargetRequests ?? null,
      adapterIndependentTrialCandidatePromoted:
        adapterIndependentTrialResult.boundaries?.candidatePromoted ?? null,
      adapterPromotionContracts: adapterPromotionResult.contracts ?? [],
      adapterPromotionCartesianCells:
        adapterPromotionResult.coverage?.cartesianCells ?? null,
      adapterPromotionDistinctSessions:
        adapterPromotionResult.coverage?.distinctSessions ?? null,
      adapterPromotionDeploymentSnapshots:
        adapterPromotionResult.coverage?.distinctDeploymentSnapshots ?? null,
      adapterPromotionNegativeMismatch:
        adapterPromotionResult.coverage?.negativeArtifactMismatchCategory ?? null,
      adapterPromotionTargetRequests:
        adapterPromotionResult.coverage?.promotionTargetRequests ?? null,
      adapterPromotionSigned:
        adapterPromotionResult.boundaries?.promotedAdapterSigned ?? null,
      adapterPromotionMayEnterWarmValidation:
        adapterPromotionResult.boundaries?.mayEnterWarmValidation ?? null,
      authenticatedAdapterValidationContracts:
        authenticatedAdapterValidationResult.contracts ?? [],
      authenticatedAdapterValidationBinderTargetRequests:
        authenticatedAdapterValidationResult.coverage?.binderTargetRequests ?? null,
      authenticatedAdapterValidationTargetMutations:
        authenticatedAdapterValidationResult.coverage?.targetMutationCount ?? null,
      authenticatedAdapterValidationCapabilityIssued:
        authenticatedAdapterValidationResult.boundaries?.capabilityIssued ?? null,
      authenticatedAdapterAdmissionContracts:
        authenticatedAdapterAdmissionResult.contracts ?? [],
      authenticatedAdapterAdmissionPreconditionRequests:
        authenticatedAdapterAdmissionResult.coverage?.freshAbsencePreconditionRequests ?? null,
      authenticatedAdapterAdmissionCapabilities:
        authenticatedAdapterAdmissionResult.coverage?.signedCapabilitiesIssued ?? null,
      authenticatedAdapterAdmissionTargetMutations:
        authenticatedAdapterAdmissionResult.coverage?.targetMutationCount ?? null,
      authenticatedAdapterAdmissionDispatchAuthority:
        authenticatedAdapterAdmissionResult.boundaries?.effectDispatchAuthority ?? null,
      authenticatedAdapterExecutionContracts:
        authenticatedAdapterExecutionResult.contracts ?? [],
      authenticatedAdapterExecutionMutations:
        authenticatedAdapterExecutionResult.coverage?.mutationRequests ?? null,
      authenticatedAdapterExecutionReadbacks:
        authenticatedAdapterExecutionResult.coverage?.postMutationReadbacks ?? null,
      authenticatedAdapterExecutionRedispatches:
        authenticatedAdapterExecutionResult.coverage?.postIntentRedispatches ?? null,
      authenticatedAdapterExecutionProductionAuthority:
        authenticatedAdapterExecutionResult.boundaries?.productionAuthority ?? null,
      coldProviderDescriptionDocuments:
        coldProviderInventoryResult.source?.referenceSet?.externalDocumentCount ?? null,
      coldProviderProtocolClaims: coldProviderInventoryResult.protocolClaims?.length ?? null,
      coldProviderGraphNodes: coldLifecyclePlanResult.graph?.nodes?.length ?? null,
      coldProviderGraphEffects: coldLifecyclePlanResult.graph?.effectCount ?? null,
      coldProviderLifecycleRoles:
        coldLifecyclePlanResult.lifecycle?.phases?.map(phase => phase.role) ?? [],
      coldProviderInvocationConstraints:
        coldLifecyclePlanResult.argumentConstraints?.length ?? null,
      declaredLifecyclePostIntentRedispatches:
        declaredLifecycleRuntimeResult.coverage?.postIntentRedispatches ?? null,
      providerPreflightConformanceReads:
        providerPreflightResult.conformance?.successfulPathReadRequests ?? null,
      providerPreflightConformanceMutations:
        providerPreflightResult.conformance?.successfulPathMutationRequests ?? null,
      providerPreflightBrokerTests: providerPreflightResult.broker?.fullSuitePassed ?? null,
      providerPreflightLiveStatus: providerPreflightResult.liveTrial?.status ?? null,
      providerPreflightLiveReadStatus:
        providerPreflightResult.liveTrial?.resourcePrecondition?.status ?? null,
      providerPreflightLiveMutations: providerPreflightResult.liveTrial?.mutationRequests ?? null,
      providerFirstEffectTests: providerFirstEffectResult.conformance?.firstEffectTests ?? null,
      providerFirstEffectMutationRequests:
        providerFirstEffectResult.conformance?.successfulPath?.mutationRequests ?? null,
      providerFirstEffectRecoveryRedispatches:
        providerFirstEffectResult.conformance?.recovery
          ?.reduce((total, item) => total + item.redispatches, 0) ?? null,
      providerCleanupTests: providerCleanupResult.conformance?.cleanupTests ?? null,
      providerCleanupMutationRequests:
        providerCleanupResult.conformance?.successfulPath?.cleanupRequests ?? null,
      providerCleanupIndependentAbsenceReadbacks:
        providerCleanupResult.conformance?.successfulPath?.independentAbsenceReadbacks ?? null,
      providerCleanupRecoveryRedispatches:
        providerCleanupResult.conformance?.recovery
          ?.reduce((total, item) => total + item.redispatches, 0) ?? null,
      declaredAdapterForgeVersion:
        declaredAdapterByproductResult.candidate?.forgeVersion ?? null,
      declaredAdapterPhases:
        declaredAdapterByproductResult.conformance?.declaredPhases ?? [],
      declaredAdapterForgeTargetRequests:
        declaredAdapterByproductResult.conformance?.targetRequestsDuringForge ?? null,
      declaredAdapterCandidateAuthority:
        declaredAdapterByproductResult.candidate?.dispatchAuthority ?? null,
      declaredAdapterReplayVersion:
        declaredAdapterReplayResult.artifact?.reconciliationVersion ?? null,
      declaredAdapterReplayRuns:
        declaredAdapterReplayResult.conformance?.completedDeclaredRuns ?? null,
      declaredAdapterReplayGuardRequests:
        declaredAdapterReplayResult.conformance?.guardRequestsRecomputedPerRun ?? null,
      declaredAdapterReplayTargetRequests:
        declaredAdapterReplayResult.conformance?.targetRequestsDuringReplay ?? null,
      serverIdentityCorrelationSource:
        serverIdentityCorrelationResult.compiler?.identitySource ?? null,
      serverIdentityCorrelationRuns:
        serverIdentityCorrelationResult.runtime?.completedRuns ?? null,
      serverIdentityCorrelationMutationResponseOutputs:
        serverIdentityCorrelationResult.compiler?.mutationResponseOutputs ?? null,
      serverIdentityCorrelationDroppedResponses:
        serverIdentityCorrelationResult.runtime?.provisionResponsesDroppedAfterCommit ?? null,
      serverIdentityCorrelationDuplicateMutations:
        serverIdentityCorrelationResult.runtime?.duplicateMutationDispatches ?? null,
      serverIdentityCorrelationAdapterRequests:
        serverIdentityCorrelationResult.adapter?.targetRequestsDuringForgeAndReplay ?? null,
      serverIdentityCorrelationFableCredits:
        serverIdentityCorrelationResult.fable?.creditsSpent ?? null,
      correlationAdapterReducerVersion:
        correlationAdapterFalsificationResult.reduction?.version ?? null,
      correlationAdapterZeroDeletionFixedPoint:
        correlationAdapterFalsificationResult.reduction?.zeroDeletionFixedPoint ?? null,
      correlationAdapterMutantsKilled:
        correlationAdapterFalsificationResult.falsification?.correlationMutantsKilled ?? null,
      correlationAdapterProvenanceMutantsKilled:
        correlationAdapterFalsificationResult.falsification?.requestDependencyMutantsKilled ?? null,
      correlationAdapterTargetRequests:
        correlationAdapterFalsificationResult.falsification?.targetRequests ?? null,
      correlationAdapterFableCredits:
        correlationAdapterFalsificationResult.fable?.creditsSpent ?? null,
      declaredCorrelationCurrentEvidenceVersion:
        declaredCorrelationCurrentEvidenceResult.compatibility?.version ?? null,
      declaredCorrelationCurrentEvidenceContracts:
        declaredCorrelationCurrentEvidenceResult.compatibility?.retainedCorrelationContracts ?? null,
      declaredCorrelationCurrentEvidencePhases:
        declaredCorrelationCurrentEvidenceResult.compatibility?.retainedDeclaredPhases ?? null,
      declaredCorrelationCurrentEvidenceTargetRequests:
        declaredCorrelationCurrentEvidenceResult.compatibility?.targetRequests ?? null,
      declaredCorrelationCurrentEvidenceFableCredits:
        declaredCorrelationCurrentEvidenceResult.fable?.creditsSpent ?? null,
      declaredCorrelationLiveShadowVersion:
        declaredCorrelationLiveShadowResult.matched?.version ?? null,
      declaredCorrelationLiveShadowRequests:
        declaredCorrelationLiveShadowResult.matched?.targetRequests ?? null,
      declaredCorrelationLiveShadowDuplicateRefusal:
        declaredCorrelationLiveShadowResult.falsification?.reasonCode ?? null,
      declaredCorrelationLiveShadowFableCredits:
        declaredCorrelationLiveShadowResult.fable?.creditsSpent ?? null,
      mixedSettlementLifecycleShadowVersion:
        mixedSettlementLifecycleShadowResult.lifecycle?.version ?? null,
      mixedSettlementLifecycleShadowRequests:
        mixedSettlementLifecycleShadowResult.lifecycle?.shadowTargetRequests ?? null,
      mixedSettlementStatusShadowVersion:
        mixedSettlementLifecycleShadowResult.statusShadow?.version ?? null,
      mixedSettlementStatusShadowRefusal:
        mixedSettlementLifecycleShadowResult.falsification?.reasonCode ?? null,
      mixedSettlementLifecycleShadowFableCredits:
        mixedSettlementLifecycleShadowResult.fable?.creditsSpent ?? null,
      declaredIndependentTrialVersion:
        declaredIndependentTrialResult.proofModel?.version ?? null,
      declaredIndependentTrialCount:
        declaredIndependentTrialResult.trials?.count ?? null,
      declaredIndependentTrialObservedRequests:
        declaredIndependentTrialResult.proposal?.observedShadowTargetRequests ?? null,
      declaredIndependentTrialProposalRequests:
        declaredIndependentTrialResult.proposal?.targetRequests ?? null,
      declaredIndependentTrialFableCredits:
        declaredIndependentTrialResult.fable?.creditsSpent ?? null,
      declaredCartesianPromotionVersion:
        declaredCartesianPromotionResult.proofModel?.version ?? null,
      declaredCartesianPromotionCells:
        declaredCartesianPromotionResult.grid?.cells ?? null,
      declaredCartesianPromotionObservedRequests:
        declaredCartesianPromotionResult.grid?.observedShadowTargetRequests ?? null,
      declaredCartesianPromotionRequests:
        declaredCartesianPromotionResult.grid?.promotionTargetRequests ?? null,
      declaredCartesianPromotionFableCredits:
        declaredCartesianPromotionResult.fable?.creditsSpent ?? null,
      declaredAuthenticatedContinuationVersion:
        declaredAuthenticatedContinuationResult.proofModel?.version ?? null,
      declaredAuthenticatedContinuationNaturalPhases:
        declaredAuthenticatedContinuationResult.frontier?.naturalPhases ?? null,
      declaredAuthenticatedContinuationBinderRequests:
        declaredAuthenticatedContinuationResult.frontier?.binderTargetRequests ?? null,
      declaredAuthenticatedContinuationFableCredits:
        declaredAuthenticatedContinuationResult.fable?.creditsSpent ?? null,
      declaredCapabilityAdmissionVersion:
        declaredCapabilityAdmissionResult.proofModel?.version ?? null,
      declaredCapabilityAdmissionGuardRequests:
        declaredCapabilityAdmissionResult.admission?.guardTargetRequests ?? null,
      declaredCapabilityAdmissionMutationRequests:
        declaredCapabilityAdmissionResult.admission?.mutationRequests ?? null,
      declaredCapabilityAdmissionExecutionRows:
        declaredCapabilityAdmissionResult.falsification?.executionRowsAfterRefusal ?? null,
      declaredCapabilityAdmissionFableCredits:
        declaredCapabilityAdmissionResult.fable?.creditsSpent ?? null,
      declaredFirstEffectExecutionVersion:
        declaredFirstEffectExecutionResult.proofModel?.version ?? null,
      declaredFirstEffectExecutionMutationRequests:
        declaredFirstEffectExecutionResult.execution?.mutationRequests ?? null,
      declaredFirstEffectExecutionMutationRedispatches:
        declaredFirstEffectExecutionResult.execution?.postIntentMutationRedispatches ?? null,
      declaredFirstEffectExecutionReadbacks:
        declaredFirstEffectExecutionResult.execution?.postMutationReadbacks ?? null,
      declaredFirstEffectExecutionNextRole:
        declaredFirstEffectExecutionResult.continuation?.nextEffectRole ?? null,
      declaredFirstEffectExecutionCleanupRequests:
        declaredFirstEffectExecutionResult.continuation?.cleanupRequests ?? null,
      declaredFirstEffectExecutionFableCredits:
        declaredFirstEffectExecutionResult.fable?.creditsSpent ?? null,
      declaredLifecycleContinuationAdmissionVersion:
        declaredLifecycleContinuationResult.proofModel?.admissionVersion ?? null,
      declaredLifecycleContinuationExecutionVersion:
        declaredLifecycleContinuationResult.proofModel?.executionVersion ?? null,
      declaredLifecycleContinuationCleanupRequests:
        declaredLifecycleContinuationResult.execution?.cleanupMutationRequests ?? null,
      declaredLifecycleContinuationCleanupRedispatches:
        declaredLifecycleContinuationResult.execution?.postIntentMutationRedispatches ?? null,
      declaredLifecycleContinuationReadbackStatus:
        declaredLifecycleContinuationResult.execution?.cleanupReadbackStatus ?? null,
      declaredLifecycleContinuationParentComplete:
        declaredLifecycleContinuationResult.execution?.parentComplete ?? null,
      declaredLifecycleContinuationFableCredits:
        declaredLifecycleContinuationResult.fable?.creditsSpent ?? null,
      realProviderBrokerTests:
        realProviderRequalificationResult.brokerRepair?.fullTestsPassed ?? null,
      realProviderQualificationStatus: realProviderRequalificationResult.status ?? null,
      realProviderQualificationReason:
        realProviderRequalificationResult.realQualification?.reasonCode ?? null,
      realProviderQualificationMutations:
        realProviderRequalificationResult.realQualification?.mutationRequests ?? null,
      applicationActionCurrentEvidenceVersion:
        applicationActionLiveShadowResult.currentEvidenceVerifierVersion ?? null,
      applicationActionLiveShadowVersion:
        applicationActionLiveShadowResult.shadowVerifierVersion ?? null,
      applicationActionLiveShadowRequestSequence:
        applicationActionLiveShadowResult.primaryRequestSequence ?? [],
      applicationActionLiveShadowTargetRequests:
        applicationActionLiveShadowResult.shadowTargetRequests ?? null,
      applicationActionLiveShadowMutationRequests:
        applicationActionLiveShadowResult.shadowMutationRequests ?? null,
      applicationActionLiveShadowFableCredits:
        applicationActionLiveShadowResult.fableCreditsSpentUsd ?? null,
      applicationActionShadowTrialVersion:
        applicationActionIndependentTrialResult.actionShadowVerifierVersion ?? null,
      applicationActionIndependentTrialVersion:
        applicationActionIndependentTrialResult.independentTrialVerifierVersion ?? null,
      applicationActionIndependentTrialCount:
        applicationActionIndependentTrialResult.trialCount ?? null,
      applicationActionIndependentTrialObservedRequests:
        applicationActionIndependentTrialResult.observedShadowTargetRequests ?? null,
      applicationActionIndependentTrialProposalRequests:
        applicationActionIndependentTrialResult.proposalTargetRequests ?? null,
      applicationActionIndependentTrialFableCredits:
        applicationActionIndependentTrialResult.fableCreditsSpentUsd ?? null,
      applicationActionCartesianPromotionVersion:
        applicationActionCartesianPromotionResult.promotionVerifierVersion ?? null,
      applicationActionCartesianPromotionCells:
        applicationActionCartesianPromotionResult.cells ?? null,
      applicationActionCartesianPromotionObservedRequests:
        applicationActionCartesianPromotionResult.verifiedShadowTargetRequests ?? null,
      applicationActionCartesianPromotionRequests:
        applicationActionCartesianPromotionResult.promotionTargetRequests ?? null,
      applicationActionCartesianPromotionFableCredits:
        applicationActionCartesianPromotionResult.fableCreditsSpentUsd ?? null,
      applicationActionAuthenticatedContinuationVersion:
        applicationActionAuthenticatedContinuationResult.validationVerifierVersion ?? null,
      applicationActionAuthenticatedContinuationBinderRequests:
        applicationActionAuthenticatedContinuationResult.binderTargetRequests ?? null,
      applicationActionAuthenticatedContinuationProviderProofIncluded:
        applicationActionAuthenticatedContinuationResult.providerProofIncluded ?? null,
      applicationActionAuthenticatedContinuationMayIssueCapability:
        applicationActionAuthenticatedContinuationResult.mayIssueCapability ?? null,
      applicationActionAuthenticatedContinuationFableCredits:
        applicationActionAuthenticatedContinuationResult.fableCreditsSpentUsd ?? null,
      applicationActionAuthenticatedContinuationFableOutcome:
        applicationActionAuthenticatedContinuationResult.fableCliOutcome ?? null,
      applicationActionProviderRequalificationVersion:
        applicationActionProviderRequalificationResult.verifierVersion ?? null,
      applicationActionProviderRequalificationGuardRequests:
        applicationActionProviderRequalificationResult.preconditionTargetRequests ?? null,
      applicationActionProviderRequalificationMutationRequests:
        applicationActionProviderRequalificationResult.mutationRequests ?? null,
      applicationActionProviderRequalificationCapabilities:
        applicationActionProviderRequalificationResult.capabilitiesIssued ?? null,
      applicationActionProviderRequalificationEffectDispatches:
        applicationActionProviderRequalificationResult.effectDispatches ?? null,
      applicationActionProviderRequalificationFableCredits:
        applicationActionProviderRequalificationResult.fableCreditsSpentUsd ?? null,
      applicationActionOneShotExecutionVersion:
        applicationActionOneShotExecutionResult.verifierVersion ?? null,
      applicationActionOneShotExecutionMutationRequests:
        applicationActionOneShotExecutionResult.mutationRequests ?? null,
      applicationActionOneShotExecutionPostMutationReadbacks:
        applicationActionOneShotExecutionResult.postMutationReadbacks ?? null,
      applicationActionOneShotExecutionMutationRequestsAfterRestart:
        applicationActionOneShotExecutionResult.mutationRequestsAfterRestart ?? null,
      applicationActionOneShotExecutionCandidateRequests:
        applicationActionOneShotExecutionResult.candidateTargetRequests ?? null,
      applicationActionOneShotExecutionPublicCliRoute:
        applicationActionOneShotExecutionResult.publicCliRouteIntegrated ?? null,
      applicationActionOneShotExecutionInstalledBrokerRoute:
        applicationActionOneShotExecutionResult.installedBrokerRouteIntegrated ?? null,
      applicationActionOneShotExecutionFableCredits:
        applicationActionOneShotExecutionResult.fableCreditsSpentUsd ?? null,
      applicationActionInstalledBrokerCliMutationRequests:
        applicationActionInstalledBrokerCliResult.mutationRequests ?? null,
      applicationActionInstalledBrokerCliPostMutationReadbacks:
        applicationActionInstalledBrokerCliResult.postMutationReadbacks ?? null,
      applicationActionInstalledBrokerCliCandidateRequests:
        applicationActionInstalledBrokerCliResult.candidateTargetRequests ?? null,
      applicationActionInstalledBrokerCliRealOrigin:
        applicationActionInstalledBrokerCliResult.realOriginDispatchProven ?? null,
      applicationActionInstalledBrokerCliFableOutcome:
        applicationActionInstalledBrokerCliResult.fableOutcome ?? null,
      applicationActionReconciliationPhaseDurable:
        applicationActionReconciliationFamilyGateResult.reconciliationPhaseDurable ?? null,
      applicationActionReconciliationResumeWrites:
        applicationActionReconciliationFamilyGateResult.resumeMutationRequests ?? null,
      applicationActionReconciliationResumeReads:
        applicationActionReconciliationFamilyGateResult.resumeReadbackRequests ?? null,
      applicationActionLifecycleProviderTrustUnified:
        applicationActionReconciliationFamilyGateResult.providerProofTrustUnified ?? null,
      applicationActionRealFamilyGateReason:
        applicationActionReconciliationFamilyGateResult.realOriginReasonCode ?? null,
      realProviderF1Status: applicationActionRealOriginF1Result.status ?? null,
      realProviderF1PreflightReads:
        applicationActionRealOriginF1Result.preflightReadRequests ?? null,
      realProviderF1MutationRequests:
        applicationActionRealOriginF1Result.totalMutationRequests ?? null,
      realProviderF1DuplicateMutationRequests:
        applicationActionRealOriginF1Result.duplicateMutationRequests ?? null,
      realProviderF1EvidenceLoops:
        applicationActionRealOriginF1Result.durableEvidenceLoops ?? null,
      realProviderF1CandidateRequests:
        applicationActionRealOriginF1Result.candidateTargetRequests ?? null,
      installedServerIdentityStatus:
        applicationActionServerIdentityInstalledResult.status ?? null,
      installedServerIdentityMutationRequests:
        applicationActionServerIdentityInstalledResult.mutationRequests ?? null,
      installedServerIdentityReadbacks:
        applicationActionServerIdentityInstalledResult.postMutationReadbacks ?? null,
      installedServerIdentityReplayRequests:
        applicationActionServerIdentityInstalledResult.terminalReplayTargetRequests ?? null,
      installedServerIdentityMutationResponseTrusted:
        applicationActionServerIdentityInstalledResult
          .serverIdentityRecoveredFromMutationResponse ?? null,
      brokerSessionMaterialEpochStatus:
        applicationActionSecurityMaterialEpochResult.status ?? null,
      brokerSessionMaterialEpochSourceReads:
        applicationActionSecurityMaterialEpochResult
          .materialSourceRequestsPerFullBinding ?? null,
      brokerSessionMaterialEpochRecoverySourceReads:
        applicationActionSecurityMaterialEpochResult.recoveryMaterialSourceRequests ?? null,
      brokerSessionMaterialEpochRecoveryWrites:
        applicationActionSecurityMaterialEpochResult.recoveryMutationRequests ?? null,
      brokerSessionMaterialEpochFableCredits:
        applicationActionSecurityMaterialEpochResult.fableCreditsSpentUsd ?? null,
      coldProviderRemainingObligations: coldLifecyclePlanResult.remainingObligations ?? [],
    },
    agentSurface: {
      controllerDecisionFromSavedState: true,
      syntheticSelfTest: true,
      urlSessionIntentCompilation: true,
      credentialFreeLoopbackCompilation: true,
      pfcSessionProviderInstalled: false,
      uwcOwnedRendererlessAuthConformance: true,
      keevaultUwcProtocolClientInstalled: true,
      remoteAuthenticatedCompileInstalled: true,
      liveHoldoutReadProven: false,
      realNetworkDispatch: true,
      realPublicNativeGetInteraction: true,
      realPublicJavascriptProtocolDerivation: true,
      publicAppArtifactCompilerInstalled: true,
      sourceMapLiftingInstalled: true,
      publicCompiledGetExecution: true,
      closedFrameworkClientDestinationProof: true,
      applicationValueFreeRequestTemplates: true,
      applicationFiniteProtocolHypothesisLedger: true,
      applicationProtocolHypothesisDispatchAuthority: false,
      applicationAngularPayloadFlowProof: true,
      applicationPublisherRequestContractReconciliation: true,
      applicationPublisherResponseContractReconciliation: true,
      applicationFrameworkHeaderFlowProof: true,
      applicationHeaderSecurityIntentCompilation: true,
      applicationHeaderSecurityBrokerBinding: true,
      applicationHeaderSecurityPrivateMaterialization: true,
      applicationSecurityValueFreePreflight: true,
      applicationHypothesisCanonicalGraphLowering: true,
      applicationEffectPolicyIndependentSettlement: true,
      applicationPutReadbackLowering: true,
      applicationRecoverablePublisherRelationships: true,
      applicationProviderPostPackageCompilation: true,
      applicationActionPackageExistingKernelCompatible: true,
      applicationActionPackageBrokerPacketCommand: true,
      applicationActionPackageReadbackRecoveryCommand: true,
      applicationActionPackageInstalledBrokerRoute: false,
      applicationActionPackageRealBrokerDispatch: false,
      applicationFrameworkHeaderFlowClosed: false,
      independentOperationEvidenceReconciliation: true,
      devManifestReadExecution: true,
      devManifestNoEffectExecution: true,
      durableActionEvidenceLoops: true,
      devD2IdempotentWrite: false,
      devD2ProofGatedConformance: true,
      idempotencyProofCli: true,
      idempotencySourceReacquisition: true,
      idempotencyRawEvidenceCertifier: true,
      idempotencyCertificationAuthenticated: true,
      idempotencyDestinationPinnedTransport: true,
      idempotencyDownstreamFaultInjection: true,
      operationGraphCompiler: true,
      operationGraphApiDescriptionIngest: true,
      pinnedSparseApiDescriptionClosure: true,
      apiDescriptionProtocolClaimProjection: true,
      brokerOwnedBearerSessionComponent: true,
      coldProviderPlanCompiler: true,
      coldProviderDeclaredLifecycleCompiler: true,
      coldProviderDeclaredLifecycleRuntime: true,
      coldProviderBrokerPreflight: true,
      coldProviderBrokerPreflightEnvelope: 'two_exact_reads_then_unconsumed_first_effect_approval',
      coldProviderBrokerRouteQualified: true,
      coldProviderFirstEffectExecution: true,
      coldProviderFirstEffectExecutionEnvelope:
        'explicit_preflight_approval_fresh_permit_one_effect_readback_then_cleanup_stop',
      coldProviderCleanupExecution: true,
      coldProviderCleanupExecutionEnvelope:
        'separate_explicit_call_fresh_owned_guard_one_delete_404_readback_complete',
      coldProviderCandidateByproduct: true,
      coldProviderCandidateByproductEnvelope:
        'post_settlement_declared_lifecycle_forge_zero_target_requests_no_dispatch_authority',
      coldProviderDeclaredReplay: true,
      coldProviderDeclaredReplayEnvelope:
        'distinct_inputs_fresh_guard_replay_mixed_settlements_zero_target_requests_no_authority',
      coldProviderServerIdentityCorrelation: true,
      coldProviderServerIdentityCorrelationEnvelope:
        'bounded_exact_one_complete_page_readback_lost_response_cleanup_addressing',
      coldProviderMutationResponseIdentityDependency: false,
      coldProviderCorrelationScope:
        'rfc9535_member_path_final_wildcard_typed_equality_exact_one',
      coldProviderCorrelationAwareMinimization: true,
      coldProviderCorrelationAwareMinimizationEnvelope:
        'declared_guard_settlement_recompile_and_complete_zero_deletion_fixpoint',
      coldProviderCorrelationAwareFalsification: true,
      coldProviderCorrelationAwareFalsificationEnvelope:
        'seven_named_correlation_classes_and_response_to_cleanup_provenance_zero_requests',
      coldProviderCorrelationAwareCurrentEvidence: true,
      coldProviderCorrelationAwareCurrentEvidenceEnvelope:
        'complete_declared_correlation_roots_exact_reprojection_zero_requests',
      coldProviderCorrelationAwareLiveShadow: true,
      coldProviderCorrelationAwareLiveShadowEnvelope:
        'signed_one_shot_correlated_body_readback_duplicate_match_invalidation',
      coldProviderCorrelationAwareCompleteLifecycleShadow: true,
      coldProviderCorrelationAwareCompleteLifecycleShadowEnvelope:
        'declared_projection_and_status_evidence_two_phase_signed_shadow_zero_accumulation_traffic',
      coldProviderCorrelationAwareIndependentTrial: true,
      coldProviderCorrelationAwareIndependentTrialEnvelope:
        'two_declared_trials_distinct_inputs_sessions_signed_deployments_typed_topology_zero_proposal_traffic',
      coldProviderCorrelationAwareSignedPromotion: true,
      coldProviderCorrelationAwareSignedPromotionEnvelope:
        'three_by_three_declared_grid_typed_topology_active_drift_ed25519_watermarks_no_dispatch',
      coldProviderDeclaredAuthenticatedContinuation: true,
      coldProviderDeclaredAuthenticatedContinuationEnvelope:
        'signed_declared_topology_invocation_guard_effect_live_session_zero_binder_traffic',
      coldProviderDeclaredCapabilityAdmission: true,
      coldProviderDeclaredCapabilityAdmissionEnvelope:
        'one_exact_guard_get_signed_full_effect_request_exact_approval_zero_mutations',
      coldProviderDeclaredFirstEffectExecution: true,
      coldProviderDeclaredFirstEffectExecutionEnvelope:
        'one_durable_post_lost_response_private_identity_readback_settlement_cleanup_unprepared',
      coldProviderLiveQualification: 'passed_client_identified_real_lifecycle',
      coldProviderRealOriginLifecycle: true,
      coldProviderRealOriginLifecycleEnvelope:
        'two_preflight_gets_one_post_independent_readback_one_delete_independent_404_zero_redispatch',
      coldProviderDispatchAuthority: false,
      operationGraphVerifiedReadExecution: true,
      operationGraphRestartReplay: true,
      operationGraphEffectExecution: true,
      operationGraphEffectExecutionEnvelope: 'numeric_loopback_d2_provision_readback',
      operationGraphPostIntentReadbackOnlyRecovery: true,
      operationGraphLifecycleCompiler: true,
      operationGraphLifecycleExecution: true,
      operationGraphLifecycleMutationExecution: true,
      operationGraphLifecycleCompensationExecution: true,
      operationGraphLifecycleCleanupExecution: true,
      operationGraphLifecycleAutomaticAdvance: false,
      operationGraphLifecycleAutomaticRedispatch: false,
      operationGraphD3Authority: true,
      operationGraphD3AuthorityEnvelope: 'numeric_loopback_generation_guarded_four_edge_lifecycle',
      operationGraphGenerationGuards: 3,
      adapterCandidateForge: true,
      adapterCandidateReplay: true,
      adapterCandidateReplayMode: 'verified_projection_only',
      applicationActionAdapterCandidateForge: true,
      applicationActionAdapterCandidateForgeScope:
        'verified_d2_single_action_symbolic_account_journal_only_zero_target_requests',
      applicationActionAdapterReplay: true,
      applicationActionAdapterReplayScope:
        'distinct_private_inputs_effect_idempotency_precondition_projection_settlement_zero_requests',
      applicationActionAdapterMinimization: true,
      applicationActionAdapterMinimizationScope:
        'deterministic_transform_fixpoint_exact_request_and_settlement_replay_zero_requests',
      applicationActionAdapterTargetedFalsification: true,
      applicationActionAdapterFalsificationScope:
        'identity_state_retained_argument_and_absence_precondition_mutants_zero_requests',
      applicationActionAdapterCurrentEvidenceCompatibility: true,
      applicationActionAdapterCurrentEvidenceScope:
        'concrete_account_action_program_roots_reprojection_and_drift_invalidation_zero_requests',
      applicationActionAdapterLiveShadow: true,
      applicationActionAdapterLiveShadowScope:
        'post_primary_signed_one_shot_bodyless_get_same_broker_session_zero_mutation_authority',
      applicationActionAdapterDurableShadowTrial: true,
      applicationActionAdapterDurableShadowTrialScope:
        'job_bound_one_phase_current_recheck_consumed_read_permit_zero_accumulation_traffic',
      applicationActionAdapterIndependentTrialProposal: true,
      applicationActionAdapterIndependentTrialProposalScope:
        'distinct_private_inputs_sessions_signed_deployments_native_action_proof_zero_proposal_traffic',
      applicationActionAdapterPromotion: true,
      applicationActionAdapterPromotionScope:
        'signed_exact_three_by_three_action_grid_typed_topology_drift_checked_watermarked_no_dispatch',
      applicationActionAdapterMayEnterWarmValidation: true,
      applicationActionAdapterMayIssueCapability: false,
      applicationActionAuthenticatedValidation: true,
      applicationActionAuthenticatedValidationScope:
        'broker_account_current_action_topology_typed_inputs_base_request_provider_proof_obligation_zero_traffic',
      applicationActionAuthenticatedValidationProviderProofIncluded: false,
      applicationActionAuthenticatedValidationMayIssueCapability: false,
      applicationActionProviderIdempotencyRequalification: true,
      applicationActionProviderIdempotencyRequalificationScope:
        'current_signed_proof_capability_then_identity_one_absence_get_durable_exact_approval_zero_mutations',
      applicationActionCapabilityAdmission: true,
      applicationActionCapabilityAdmissionMayDispatch: false,
      applicationActionOneShotExecution: true,
      applicationActionOneShotExecutionScope:
        'one_authorization_one_mutation_restart_readback_settlement_value_free_candidate_no_redispatch',
      applicationActionOneShotExecutionPublicCliRoute: true,
      applicationActionOneShotExecutionInstalledBrokerRoute: true,
      applicationActionOneShotExecutionRealOriginProven: false,
      applicationActionInstalledServerIdentityCorrelation: true,
      applicationActionInstalledServerIdentityCorrelationScope:
        'distinct_absence_guard_zero_output_create_complete_exact_one_collection_readback',
      applicationActionInstalledServerIdentityCorrelationRealOriginProven: false,
      applicationActionMutationResponseIdentityDependency: false,
      applicationActionBrokerSessionMaterialEpoch: true,
      applicationActionBrokerSessionMaterialEpochScope:
        'exact_html_meta_recipe_private_keyed_epoch_detached_binding_readback_only_recovery',
      applicationActionBrokerSessionMaterialEpochColdMfaIntegrated: false,
      applicationActionBrokerSessionMaterialEpochRealOriginProven: false,
      adapterCandidateBehavioralMinimization: true,
      adapterCandidateMinimizationScope: 'guarded_transform_set_fixpoint',
      adapterCandidateGlobalBehavioralMinimality: false,
      adapterCandidateTargetedFalsification: true,
      adapterCandidateFalsificationScope:
        'historical_assertion_request_dependency_and_correlation_proof_mutants',
      adapterCandidateCurrentArtifactDriftCheck: true,
      adapterCandidateCurrentEvidenceCompatibility: true,
      adapterCandidateCurrentEvidenceScope: 'six_exact_semantic_fact_families',
      adapterCandidateLiveShadow: true,
      adapterCandidateLiveShadowScope:
        'signed_one_shot_read_only_edge_legacy_and_declared_correlated_body_readback',
      adapterCandidateCompleteLifecycleShadow: true,
      adapterCandidateCompleteLifecycleShadowScope:
        'durable_four_phase_verified_attempt_accumulator_numeric_loopback',
      adapterCandidatePromotionProposal: true,
      adapterCandidatePromotionProposalScope:
        'trusted_distinct_session_input_deployment_witness_matrix_numeric_loopback',
      adapterCandidateCartesianPromotion: true,
      adapterCandidatePromotionScope:
        'signed_full_cartesian_drift_checked_generation_rollback_protected_numeric_loopback',
      adapterCandidatePromoted: true,
      adapterCandidatePromotionSigned: true,
      adapterCandidateMayEnterWarmValidation: true,
      authenticatedAdapterValidation: true,
      authenticatedAdapterValidationScope:
        'broker_owned_live_session_non_authoritative_numeric_loopback',
      authenticatedAdapterValidationCanStartLifecycle: false,
      authenticatedAdapterFirstEdgeAdmission: true,
      authenticatedAdapterFirstEdgeAdmissionScope:
        'single_use_fresh_absence_proved_capability_numeric_loopback',
      authenticatedAdapterAdmissionCanIssueCapability: true,
      authenticatedAdapterAdmissionCanStartLifecycle: true,
      authenticatedAdapterAdmissionCanDispatch: false,
      declaredAuthenticatedAdapterAdmission: true,
      declaredAuthenticatedAdapterAdmissionCanDispatch: false,
      declaredAuthenticatedAdapterExecutionClaim: false,
      authenticatedAdapterFirstEdgeExecution: true,
      authenticatedAdapterFirstEdgeExecutionScope:
        'single_approved_effect_readback_settlement_numeric_loopback',
      authenticatedAdapterExecutionCanAdvanceLaterPhases: false,
      authenticatedAdapterExecutionCanRedispatchAfterIntent: false,
      declaredAuthenticatedAdapterLifecycleContinuation: true,
      declaredAuthenticatedAdapterLifecycleContinuationScope:
        'separately_admitted_cleanup_terminal_absence_numeric_loopback',
      declaredAuthenticatedAdapterLifecycleComplete: true,
      declaredAuthenticatedAdapterContinuationSealed: true,
      declaredAuthenticatedAdapterContinuationCanRedispatchAfterIntent: false,
      adapterCandidateCanIssueCapability: false,
      warmEvidenceCas: true,
      warmSignedPlanningReuse: true,
      warmPlanningPublicCli: true,
      warmPlanningAuthenticatedCli: true,
      warmPlanningRealSettledRead: true,
      warmPlanningAuthenticatedRealOriginSettledRead: false,
      warmBrokerSessionVariantBinding: true,
      warmTransitiveCompilerIdentity: true,
      warmPublisherStorageRefusalTyped: true,
      warmPublisherStorageRefusalPreservesColdTask: true,
      warmSingleSnapshotSemanticReconciliation: true,
      warmSingleSnapshotRealSettledRead: true,
      warmProofCausalArtifactSlicing: true,
      warmProofCausalArtifactSlicingScope: 'signed_exact_byte_direct_artifact_facts',
      warmProofCausalSourceMapSlicing: false,
      warmProofCausalClientFlowSlicing: true,
      warmProofCausalClientFlowLink: true,
      warmProofCausalClientFlowLinkScope:
        'signed_exact_full_artifact_root_and_static_operation_set',
      warmProofCausalClientFlowSelectiveSlicing: true,
      warmProofCausalClientFlowSelectiveSlicingScope:
        'current_byte_recomputed_isolated_negatives_and_lossless_positive_query_leaves',
      warmProofCausalPositiveQueryRebind: true,
      warmProofCausalPositiveQueryRebindScope:
        'acyclic_position_stable_source_closed_leaves_with_current_evidence_rematerialization',
      warmProofCausalPositiveQueryCyclesAccepted: false,
      warmProofCausalTacticQueryKernel: true,
      warmProofCausalModuleInterfaceProduct: true,
      warmProofCausalAngularRegistrationQueryProduct: true,
      warmProofCausalAngularInjectedSinkQueryProduct: true,
      warmProofCausalAngularCandidateFrontierProduct: true,
      warmProofCausalAngularSparseModuleInterfaceProduct: true,
      warmProofCausalAngularCandidateResolutionProduct: true,
      compilerTacticQueryTracingDefault: false,
      warmProofCausalAngularCandidateDiscoveryReuse: true,
      warmProofCausalAngularCandidateDiscoveryGlobalCache: false,
      warmProofCausalAngularDownstreamComposition: true,
      warmProofCausalAngularDownstreamCompositionScope:
        'explicit_local_non_authoritative_interceptor_destination_and_request_option_facts',
      warmProofCausalAngularDownstreamCompositionAutomaticReuse: false,
      warmProofCausalSnapshotAnalysisArena: true,
      warmProofCausalSnapshotAnalysisArenaScope:
        'explicit_process_local_exact_byte_max_24_parsed_record_and_detached_query_leaf_reuse',
      warmProofCausalSnapshotAnalysisArenaInstalledCapture: false,
      warmProofCausalSnapshotAnalysisArenaDefaultProductConstruction: false,
      applicationCompilerProofReachedCandidateSeed: true,
      applicationCompilerProofReachedCandidateSeedScope:
        'detached_exact_artifact_proved_operation_and_positive_query_projection',
      applicationCompilerProofReachedCandidateSeedAuthority: false,
      applicationCompilerProofReachedCandidateSeedSelfPromotion: false,
      applicationCompilerProofReachedCandidateSeedSourceMapEvidenceClosure: false,
      applicationCompilerProofReachedCandidateSeedOffPathVerificationRequired: true,
      applicationCompilerFederatedArtifactClosure: true,
      applicationCompilerFederatedArtifactClosureScope:
        'finite_active_registration_webpack_public_path_chunk_map_and_exposed_chunk_under_existing_budgets',
      applicationCompilerFederatedArtifactClosureMaxArtifacts: 24,
      applicationCompilerFederatedArtifactClosureMaxFrontier: 72,
      applicationCompilerFederatedArtifactClosureTargetExecution: false,
      applicationCompilerFederatedArtifactClosureAuthenticatedLifecycleProven: false,
      publisherSdkLifecycleCompiler: true,
      publisherSdkLifecycleCli: true,
      publisherSdkLifecycleBrokerBackend: 'github_cli_login_keyring',
      publisherSdkLifecycleScope:
        'publisher_route_transport_plus_pinned_description_generic_six_node_reversible_lifecycle',
      publisherSdkLifecycleCompletedRealOriginRuns: 2,
      publisherSdkLifecycleCandidateByproduct: true,
      publisherSdkLifecycleNativeR32R35: true,
      publisherSdkLifecycleAuthenticatedApplicationChunkProven: false,
      publisherSdkLifecycleWarmInstallationAuthority: false,
      publisherSdkLifecycleDispatchAuthority: false,
      protocolLifecycleSourceBridge: true,
      protocolLifecycleSourceBridgeCli: true,
      protocolLifecycleSourceBridgeScope:
        'signed_publisher_source_operation_to_settled_declared_lifecycle_mapping_and_independent_native_spine_admission',
      protocolLifecycleSourceBridgeTargetRequests: 0,
      protocolLifecycleSourceBridgeMayProceedToLiveShadow: true,
      protocolLifecycleSourceBridgeMayIssueCapability: false,
      protocolLifecycleSourceBridgeWarmInstallationAuthority: false,
      protocolLifecycleSourceBridgeDispatchAuthority: false,
      publisherProtocolDialectCompiler: true,
      publisherProtocolDialectAutomaticByproduct: true,
      publisherProtocolDialectScope:
        'current_resource_calls_shared_transport_and_pinned_protocol_claims',
      publisherProtocolDialectFamilies: 2,
      publisherProtocolDialectTargetRequests: 0,
      publisherProtocolDialectTargetExecution: false,
      publisherProtocolDialectDispatchAuthority: false,
      publisherProtocolDialectSemanticAbsenceSettlement: true,
      publisherSemanticAbsenceLifecycleCompiler: true,
      publisherSemanticAbsenceLifecycleScope:
        'real_publisher_source_to_exact_zero_filtered_complete_collection_d3_candidate_and_durable_conformance_settlement',
      publisherSemanticAbsenceLifecycleIndependentConformanceRuns: 2,
      publisherSemanticAbsenceLifecycleNativeR32R35: true,
      publisherSemanticAbsenceLifecycleTargetRequests: 0,
      publisherSemanticAbsenceLifecycleProviderMutations: 0,
      publisherSemanticAbsenceLifecycleDispatchAuthority: false,
      contractEvidencePrecedenceCompiler: true,
      contractEvidencePrecedence:
        'verified_live_behavior_gt_shipped_artifact_gt_api_description_gt_heuristic_inference',
      contractEvidenceDescriptionConflictsQuarantined: true,
      contractEvidenceStrongerOperationsPreserved: true,
      contractEvidenceSpecOnlyReadProvisional: true,
      contractEvidenceSpecOnlyLiveValidation:
        'status_media_required_fields_and_types',
      contractEvidenceSwagger2TypedUnsupported: true,
      contractEvidenceSwagger2NormalizerImported: false,
      contractEvidenceMutationAuthority: false,
      contractEvidenceAuthenticationAuthority: false,
      contractEvidenceLifecycleAuthority: false,
      authenticatedDeploymentWitnessCapture: true,
      authenticatedDeploymentWitnessBrokerCli: true,
      authenticatedDeploymentWitnessEnvelope: 'dsse_in_toto_statement_v1',
      authenticatedDeploymentWitnessRawTranscriptIncluded: false,
      authenticatedDeploymentWitnessCredentialValuesIncluded: false,
      authenticatedDeploymentWitnessSessionValuesIncluded: false,
      authenticatedDeploymentPublicExactByteRevalidation: true,
      authenticatedDeploymentPublicRevalidationCli: true,
      authenticatedDeploymentPublicRevalidationReuseScope: 'candidate_input_only',
      authenticatedDeploymentRealOriginQualified: false,
      authenticatedDeploymentLifecycleQualified: false,
      authenticatedDeploymentWarmInstallationAuthority: false,
      authenticatedDeploymentCapabilityAuthority: false,
      authenticatedDeploymentDispatchAuthority: false,
      authenticatedDeploymentPublicForgeCapsule: true,
      authenticatedDeploymentPublicForgeCapsuleStore: true,
      authenticatedDeploymentLifecycleBridgeCli: true,
      authenticatedDeploymentLifecycleBridgeImplementationUnchanged: true,
      authenticatedDeploymentLifecycleBridgeSourceClass:
        'authenticated_deployment_public_refetch',
      authenticatedDeploymentLifecycleBridgeTargetRequests: 0,
      authenticatedDeploymentLifecycleBridgeRealOriginQualified: false,
      authenticatedDeploymentLifecycleBridgeCapabilityAuthority: false,
      authenticatedDeploymentLifecycleBridgeDispatchAuthority: false,
      authenticatedLifecycleSpineAdmissionCli: true,
      authenticatedLifecycleSpineAdmissionSourceCount: 2,
      authenticatedLifecycleSpineAdmissionTopologyBindings:
        'derived_exact_one_http_protocol_shape_graph_owned_value_flow',
      authenticatedLifecycleSpineAdmissionAccountJoin: true,
      authenticatedLifecycleSpineAdmissionHistoricalAccountJoin: true,
      authenticatedLifecycleSpineAdmissionSourceRunSessionCausality: false,
      authenticatedLifecycleSpineAdmissionSingleSignerLineage: true,
      authenticatedLifecycleSpineAdmissionMatureBridgeImplementationUnchanged: true,
      authenticatedLifecycleSpineAdmissionMatureSpineImplementationUnchanged: true,
      authenticatedLifecycleSpineAdmissionRealOriginQualified: false,
      authenticatedLifecycleSpineAdmissionCapabilityAuthority: false,
      authenticatedLifecycleSpineAdmissionDispatchAuthority: false,
      authenticatedLifecycleSpineAdmissionMappingAuthority: false,
      authenticatedLifecycleSpineAdmissionMayProceedToLiveShadow: false,
      authenticatedRequestValueFlowCli: true,
      authenticatedRequestValueFlowMappingAuthority: true,
      authenticatedRequestValueFlowMappingAuthorityScope:
        'typed_request_value_flow_only',
      authenticatedRequestValueFlowRequiresFreshLiveShadowAdmission: true,
      authenticatedRequestValueFlowLiveShadowAuthority: false,
      authenticatedRequestValueFlowRealOriginQualified: false,
      authenticatedRequestValueFlowCapabilityAuthority: false,
      authenticatedRequestValueFlowDispatchAuthority: false,
      brokerAccountEquivalenceCli: true,
      brokerAccountEquivalenceDirectPairOnly: true,
      brokerAccountEquivalencePasswdHomeTrustPath: true,
      brokerAccountEquivalenceSameUidHostileFilesystemBoundary: false,
      brokerAccountEquivalenceOperationalBrokerTrustChannelIntegrated: false,
      brokerAccountEquivalenceTransitiveClosure: false,
      brokerAccountEquivalenceSecurityMaterializationCompared: false,
      brokerAccountEquivalenceRealOriginQualified: false,
      brokerAccountEquivalenceCapabilityAuthority: false,
      brokerAccountEquivalenceDispatchAuthority: false,
      applicationSecuritySplitMaterializationSidecar: true,
      applicationSecuritySplitMaterializationScope:
        'installed_numeric_loopback_bearer_plus_shipped_source_ambient_cookie_verified_action_runtime',
      applicationSecuritySplitMaterializationColdSourceExtractionReexecuted: true,
      applicationSecuritySplitMaterializationAmbientCookieTransport: true,
      applicationSecuritySplitMaterializationAmbientCookieDispatch: true,
      applicationSecuritySplitMaterializationExactDispatchSnapshotLease: true,
      applicationSecuritySplitMaterializationFreshProcessConsumption: true,
      applicationSecuritySplitMaterializationInstalledCliConsumption: true,
      applicationSecuritySplitMaterializationDispatchRequiresEngineAttestation: true,
      applicationSecuritySplitMaterializationDispatchRequiresJoin: true,
      applicationSecuritySplitMaterializationVerifiedActionRuntimeDispatchAuthority: true,
      applicationSecuritySplitMaterializationAtomicSettlement: true,
      applicationSecuritySplitMaterializationDurableVerdictTargetRequests: 0,
      applicationSecuritySplitMaterializationLifecycleProjectionFailClosed: true,
      applicationSecuritySplitMaterializationPrivateProjectionRestartSeamless: false,
      applicationSecuritySplitMaterializationFixedKeeVaultColdJobGrammar: true,
      applicationSecuritySplitMaterializationBrokerToApcPublicHttpsQualified: false,
      applicationSecuritySplitMaterializationRealOriginQualified: false,
      applicationSecuritySplitMaterializationCapabilityAuthority: false,
      applicationSecuritySplitMaterializationDispatchAuthority: false,
      applicationDurablePhaseSecurityEvidence: true,
      applicationDurablePhaseSecurityInstalledCli: true,
      applicationDurablePhaseSecurityAtomicIntent: true,
      applicationDurablePhaseSecurityAtomicSettlement: true,
      applicationDurablePhaseSecurityBearerRecipeExercised: true,
      applicationDurablePhaseSecurityAmbientCookieRecipeExercised: true,
      applicationDurablePhaseSecurityCookieEchoRecipeExercised: false,
      applicationDurablePhaseSecurityDocumentTokenRecipeExercised: false,
      applicationDurablePhaseSecurityAuthenticatedSourceSandwich: false,
      applicationDurablePhaseSecurityRealOriginQualified: false,
      applicationDurablePhaseSecurityCapabilityAuthority: false,
      applicationDurablePhaseSecurityDispatchAuthority: false,
      authenticatedSourceSandwichCoordinator: true,
      authenticatedSourceSandwichChronology:
        'sqlite_atomic_digest_chained_pre_mutations_cleanup_post',
      authenticatedSourceSandwichProtocolMapping:
        'exact_b5i0_http_shape_projection',
      authenticatedSourceSandwichSourceProtocolComplete: true,
      authenticatedSourceSandwichSecurityProjectionComplete: false,
      authenticatedSourceSandwichValueFlowProjectionComplete: false,
      authenticatedSourceSandwichInstalledFreshCapture: false,
      authenticatedSourceSandwichCompleteD3: false,
      authenticatedSourceSandwichRealOriginQualified: false,
      authenticatedSourceSandwichCapabilityAuthority: false,
      authenticatedSourceSandwichDispatchAuthority: false,
      authenticatedSourceSecurityClosureCoordinator: true,
      authenticatedSourceSecurityClosureScope:
        'numeric_loopback_public_authority_absent_c3_d2v2_d3a_outer_join',
      authenticatedSourceSecurityClosurePublicFamilyComplete: true,
      authenticatedSourceSecurityClosureBrokerFamilyComplete: false,
      authenticatedSourceSecurityClosureInstalledFreshCapture: false,
      authenticatedSourceSecurityClosureCompleteD3: false,
      authenticatedSourceSecurityClosureRealOriginQualified: false,
      authenticatedSourceSecurityClosureCapabilityAuthority: false,
      authenticatedSourceSecurityClosureDispatchAuthority: false,
      authenticatedFreshCaptureCoordinator: true,
      authenticatedFreshCaptureInstalledCli: true,
      authenticatedFreshCaptureScope:
        'numeric_loopback_public_authority_absent_one_live_owner_pre_lifecycle_post',
      authenticatedFreshCapturePublicOmitFetchReconciliation: true,
      authenticatedFreshCapturePublicFamilyComplete: true,
      authenticatedFreshCaptureBrokerFamilyComplete: false,
      authenticatedFreshCaptureCompleteD3: true,
      authenticatedFreshCaptureRealOriginQualified: false,
      authenticatedFreshCaptureCapabilityAuthority: false,
      authenticatedFreshCaptureDispatchAuthority: false,
      authenticatedBrokerLifecycleD3Coordinator: true,
      authenticatedBrokerLifecycleD3InstalledCli: true,
      authenticatedBrokerLifecycleD3Scope:
        'numeric_loopback_native_fresh_candidate_d1_erasure_typed_lifecycle_d2v1_d3abc_v2',
      authenticatedBrokerLifecycleD3SignedOperationAttestations: 2,
      authenticatedBrokerLifecycleD3PerChildD2v1: true,
      authenticatedBrokerLifecycleD3DurableAggregate: true,
      authenticatedBrokerLifecycleD3CompleteD3B2: true,
      authenticatedBrokerLifecycleD3CompleteD3: true,
      authenticatedBrokerLifecycleD3AutomaticRedispatch: false,
      authenticatedBrokerLifecycleD3RealOriginQualified: false,
      authenticatedBrokerLifecycleD3CapabilityAuthority: false,
      authenticatedBrokerLifecycleD3ProductionAuthority: false,
      authenticatedBrokerLifecycleFirstFamilyPlanCompiler: true,
      authenticatedBrokerLifecycleFirstFamilyPlanCli: true,
      authenticatedBrokerLifecycleFirstFamilyPlanConsumer: true,
      authenticatedBrokerLifecycleFirstFamilyPlanScope:
        'current_source_exact_topology_typed_arguments_signed_d1b_effects_and_d1r_reads_zero_target_requests',
      authenticatedBrokerLifecycleHistoricalBootstrapRequired: false,
      authenticatedBrokerLifecyclePlanTargetRequests: 0,
      authenticatedBrokerLifecyclePlanAuthenticatedReads: true,
      authenticatedBrokerLifecyclePlanReadSecurityAttestations: 4,
      authenticatedBrokerLifecyclePlanAnonymousReadsInExp165: 0,
      authenticatedBrokerLifecyclePlanDispatchAuthority: false,
      authenticatedBrokerLifecyclePlanRealOriginQualified: false,
      authenticatedClientFlowLifecycleMotifCompiler: true,
      authenticatedClientFlowLifecycleMotifCompilerScope:
        'current_candidate_result_bounded_reversible_triplet_value_free_ranking',
      authenticatedClientFlowLifecycleBaselineObservation: true,
      authenticatedClientFlowLifecycleBaselineObservationScope:
        'one_broker_bound_get_status_media_representation_structural_shape_receipt',
      authenticatedClientFlowLifecycleLowering: true,
      authenticatedClientFlowLifecycleLoweringScope:
        'exact_six_node_graph_two_synthesized_d3_manifests_existing_broker_engine',
      authenticatedClientFlowLifecycleInstalledEndToEnd: true,
      authenticatedClientFlowLifecycleBrokerGrammar: true,
      authenticatedClientFlowLifecycleBrokerGrammarScope:
        'fixed_form_baseline_and_source_derived_lifecycle_absolute_paths_broker_derived_origins',
      authenticatedClientFlowLifecycleBrokerDescriptor: 3,
      authenticatedClientFlowLifecycleBrokerGenericFlags: false,
      authenticatedClientFlowLifecycleMetamorphicResponseRecovery: true,
      authenticatedClientFlowLifecycleMetamorphicResponseRecoveryScope:
        'no_description_exact_get_200_unique_typed_object_and_opaque_effect_observations',
      authenticatedClientFlowLifecycleArgumentParametricTopologyReuse: true,
      authenticatedClientFlowLifecycleArgumentParametricTopologyReuseScope:
        'one_symbolic_topology_fresh_concrete_value_admission_per_installed_run',
      authenticatedClientFlowLifecycleArgumentParametricTopologyReuseValues: 2,
      authenticatedClientFlowLifecycleArgumentParametricTopologyReuseRawValuesPublic: false,
      authenticatedClientFlowLifecycleMutationResponseStatusesTrusted: false,
      authenticatedClientFlowLifecyclePositiveFamilies: 1,
      authenticatedClientFlowLifecycleMutationResponseSettlement: false,
      authenticatedClientFlowLifecycleAutomaticEffectRetry: false,
      authenticatedClientFlowLifecycleRealOriginQualified: false,
      authenticatedClientFlowLifecycleProductionAuthority: false,
      authenticatedApplicationFamilyQualificationVerifier: true,
      authenticatedApplicationFamilyQualificationCli: true,
      authenticatedApplicationFamilyQualificationScope:
        'two_fresh_public_https_d3_journals_signed_evidence_only_independence_join',
      authenticatedApplicationFamilyQualificationRealTrialsCompleted: 0,
      authenticatedApplicationFamilyQualificationArtifactEmitted: false,
      authenticatedApplicationFamilyQualificationRealOriginQualified: false,
      authenticatedApplicationFamilyQualificationCapabilityAuthority: false,
      authenticatedApplicationFamilyQualificationDispatchAuthority: false,
      authenticatedApplicationFamilyQualificationProductionAuthority: false,
      clientFlowAdapterForge: true,
      clientFlowAdapterForgeCli: true,
      clientFlowAdapterForgeScope:
        'strict_source_closed_protocol_program_candidate_exact_dedup_and_full_cold_replay',
      clientFlowAdapterForgeSourceMapEvidenceClosure: true,
      clientFlowAdapterForgeTargetRequests: 0,
      clientFlowAdapterForgeMayEnterR31: false,
      clientFlowAdapterForgeWarmReuseAuthority: false,
      clientFlowAdapterForgeCapabilityAuthority: false,
      clientFlowForgeInputPrivateStore: true,
      clientFlowForgeInputPrivateStoreScope:
        'signed_content_addressed_public_credential_free_publisher_storable_cold_input',
      clientFlowSettledEvidenceBridge: true,
      clientFlowSettledEvidenceBridgeCli: true,
      clientFlowSettledEvidenceBridgeScope:
        'restart_revalidated_exact_alias_to_settled_action_journal_zero_request_correlation',
      clientFlowSettledEvidenceBridgeTargetRequests: 0,
      clientFlowSettledEvidenceBridgeRealOriginMutationProven: false,
      clientFlowSettledEvidenceBridgeWarmInstallationAuthority: false,
      clientFlowSettledEvidenceBridgeCapabilityAuthority: false,
      clientFlowSettledEvidenceBridgeDispatchAuthority: false,
      clientFlowSettledEvidenceMultiRunSpineAdmission: true,
      clientFlowSettledEvidenceMultiRunSpineAdmissionCli: true,
      clientFlowSettledEvidenceMultiRunSpineAdmissionScope:
        'independent_private_inputs_sessions_journal_reforge_unchanged_r32_r35_zero_requests',
      clientFlowSettledEvidenceMultiRunSpineAdmissionTargetRequests: 0,
      clientFlowSettledEvidenceMultiRunSpineAdmissionRealOriginProven: false,
      clientFlowSettledEvidenceMultiRunSpineAdmissionWarmInstallationAuthority: false,
      clientFlowSettledEvidenceMultiRunSpineAdmissionCapabilityAuthority: false,
      clientFlowSettledEvidenceMultiRunSpineAdmissionDispatchAuthority: false,
      clientFlowDeclaredLifecycleEvidenceBridge: true,
      clientFlowDeclaredLifecycleEvidenceBridgeCli: true,
      clientFlowDeclaredLifecycleSpineAdmission: true,
      clientFlowDeclaredLifecycleSpineAdmissionCli: true,
      clientFlowDeclaredLifecycleSpineAdmissionScope:
        'mapped_d3_guard_effect_readback_aliases_independent_bindings_unchanged_r32_r35_zero_requests',
      clientFlowDeclaredLifecycleSpineAdmissionTargetRequests: 0,
      clientFlowDeclaredLifecycleSpineAdmissionRealOriginProven: false,
      clientFlowDeclaredLifecycleSpineAdmissionWarmInstallationAuthority: false,
      clientFlowDeclaredLifecycleSpineAdmissionCapabilityAuthority: false,
      clientFlowDeclaredLifecycleSpineAdmissionDispatchAuthority: false,
      warmProofCausalTacticLocalPositiveMinimization: false,
      warmProofCausalComposedPositiveQueryReuse: false,
      warmProofCausalGlobalReconciliationSlicing: false,
      compilerScopedPinnedConnectionReuse: true,
      compilerScopedPinnedConnectionReuseScope:
        'sequential_per_origin_dns_pinned_max_32_no_pipelining',
      compilerParallelArtifactAcquisition: false,
      warmExecutionCapabilityReuse: false,
      warmExecutionPermitReuse: false,
      warmAdapterReuse: false,
      derivedPostDispatch: false,
      publicJavascriptQueryPostDispatch: true,
      publicJavascriptQueryFetchEnvelope: true,
      publicHtmlValidationContract: true,
      publicResponseCounterexampleCompiler: true,
      publicCounterexampleRetryAuthority: false,
      publicFiniteHypothesisLedger: true,
      publicCounterexampleRefinementCompiler: true,
      publicRefinementDispatchAuthority: false,
      publicJavascriptQueryMutationAuthority: false,
      loopbackVerifiedActionDispatch: true,
      localCoordinatorContinuation: true,
      coordinatorOwnedColdContinuation: true,
      classicOtpReconnect: true,
      factorSelectionSubmission: false,
      signedCapabilityArtifacts: true,
      brokeredCredentialAccess: true,
      credentialsReturned: false,
      localBundleGraphAnalysis: true,
      localBundleSemanticDelta: true,
      staticRuntimeDemandAnalysis: true,
      demandedWebApiRuntimeInstalled: false,
      disposableEffectVerifierExperiment: true,
      productionEffectAuthority: false,
      analysisFactsOnly: false,
    },
    components: {
      wakaru: { available: components.wakaru.available, version: components.wakaru.version, license: components.wakaru.license },
      jelly: { available: components.jelly.available, version: components.jelly.version, license: components.jelly.license },
    },
  };
}

function decisionStatus(decision) {
  if (decision?.kind === 'ProbeProposal') return 'probe_proposed';
  if (decision?.kind === 'CapabilityArtifact') return 'capability_compiled';
  if (decision?.kind === 'ExecutionPlan') return 'execution_plan';
  if (decision?.kind === 'UnsupportedEvidenceReport') return 'unsupported';
  return 'invalid_decision';
}

export async function decideFromState(stateFile, output = null) {
  let metadata;
  try {
    metadata = await stat(stateFile);
  } catch {
    throw new UwcCliError('state_unreadable', `state file is not readable: ${stateFile}`, 3);
  }
  if (!metadata.isFile() || metadata.size <= 0 || metadata.size > MAX_STATE_BYTES) {
    throw new UwcCliError('state_size_invalid', `state file must be 1-${MAX_STATE_BYTES} bytes`, 3);
  }
  let state;
  try {
    state = JSON.parse(await readFile(stateFile, 'utf8'));
  } catch {
    throw new UwcCliError('state_json_invalid', 'state file is not valid JSON', 3);
  }
  if (!state || typeof state !== 'object' || Array.isArray(state)) {
    throw new UwcCliError('state_shape_invalid', 'state must be a JSON object', 3);
  }
  const decision = runProofVoiEquivalence(state);
  const status = decisionStatus(decision);
  if (status === 'invalid_decision') throw new UwcCliError('controller_output_invalid', 'controller emitted an unknown decision kind', 5);
  if (output) {
    try {
      await writeFile(output, `${JSON.stringify(decision, null, 2)}\n`, { encoding: 'utf8', flag: 'wx', mode: 0o600 });
    } catch (error) {
      const code = error?.code === 'EEXIST' ? 'output_exists' : 'output_write_failed';
      throw new UwcCliError(code, `could not create output file: ${output}`, 4);
    }
  }
  return {
    schema: 'uwc-decision.v1',
    product: 'Application Protocol Compiler',
    cli: 'apc',
    version,
    maturity: 'research-preview',
    status,
    stateFile: path.resolve(stateFile),
    output: output ? path.resolve(output) : null,
    dispatched: false,
    result: decision,
  };
}

async function testFiles() {
  const posthocTestRoot = path.join(experimentRoot, 'posthoc', 'test');
  const posthoc = (await readdir(posthocTestRoot))
    .filter(file => file.endsWith('.test.mjs'))
    .sort()
    .map(file => path.join(posthocTestRoot, file));
  return [
    path.join(projectRoot, 'tests', 'uwc-cli.test.mjs'),
    path.join(projectRoot, 'tests', 'web-auth.test.mjs'),
    path.join(projectRoot, 'tests', 'runtime-demand.test.mjs'),
    path.join(projectRoot, 'tests', 'public-interaction.test.mjs'),
    path.join(projectRoot, 'tests', 'public-protocol.test.mjs'),
    path.join(projectRoot, 'tests', 'application-compiler.test.mjs'),
    path.join(projectRoot, 'tests', 'application-security-split-join.test.mjs'),
    path.join(projectRoot, 'tests', 'application-url-bindings.test.mjs'),
    path.join(projectRoot, 'tests', 'client-flow-lifecycle-value-flow.test.mjs'),
    path.join(projectRoot, 'tests', 'dsse-ed25519.test.mjs'),
    path.join(projectRoot, 'tests', 'capability-artifact.test.mjs'),
    path.join(projectRoot, 'tests', 'verified-capability.test.mjs'),
    path.join(projectRoot, 'tests', 'verified-action-journal.test.mjs'),
    path.join(projectRoot, 'tests', 'idempotency-contract.test.mjs'),
    path.join(projectRoot, 'tests', 'idempotency-certifier.test.mjs'),
    path.join(projectRoot, 'tests', 'destination-fault-adapter.test.mjs'),
    path.join(projectRoot, 'tests', 'authenticated-idempotency-cli.test.mjs'),
    path.join(projectRoot, 'tests', 'operation-graph.test.mjs'),
    path.join(projectRoot, 'tests', 'operation-graph-settlement.test.mjs'),
    path.join(projectRoot, 'tests', 'operation-graph-action.test.mjs'),
    path.join(projectRoot, 'tests', 'operation-graph-lifecycle.test.mjs'),
    path.join(projectRoot, 'tests', 'declared-phase-lifecycle-run.test.mjs'),
    path.join(projectRoot, 'tests', 'verified-action-engine.test.mjs'),
    path.join(projectRoot, 'tests', 'dev-execution-lane.test.mjs'),
    path.join(projectRoot, 'tests', 'job-coordinator.test.mjs'),
    path.join(projectRoot, 'tests', 'verified-action-cli.test.mjs'),
    path.join(projectRoot, 'tests', 'cold-flow.test.mjs'),
    path.join(projectRoot, 'tests', 'cold-action-cli.test.mjs'),
    path.join(experimentRoot, 'controllers', 'test', 'controller.test.mjs'),
    ...posthoc,
  ];
}

export async function selfTestReport() {
  const started = performance.now();
  const run = spawnSync(process.execPath, ['--disable-warning=ExperimentalWarning', '--test', ...(await testFiles())], {
    cwd: projectRoot,
    encoding: 'utf8',
    timeout: 900_000,
    maxBuffer: 4 * 1024 * 1024,
    env: {
      PATH: process.env.PATH ?? '/usr/bin:/bin',
      LANG: 'C.UTF-8',
      TMPDIR: process.env.TMPDIR ?? '/tmp',
    },
  });
  const stdout = run.stdout ?? '';
  const stderr = run.stderr ?? '';
  const tests = Number(stdout.match(/^# tests (\d+)$/mu)?.[1] ?? 0);
  const failed = Number(stdout.match(/^# fail (\d+)$/mu)?.[1] ?? 0);
  const passed = run.status === 0 && !run.error && tests > 0 && failed === 0;
  return {
    schema: 'uwc-self-test.v1',
    product: 'Application Protocol Compiler',
    cli: 'apc',
    version,
    maturity: 'research-preview',
    status: passed ? 'passed' : 'failed',
    tests,
    failed,
    exitCode: run.status,
    durationMs: Number((performance.now() - started).toFixed(3)),
    ...(passed ? {} : {
      error: run.error?.message ?? null,
      stdoutTail: stdout.slice(-8000),
      stderrTail: stderr.slice(-8000),
    }),
  };
}


function helpText() {
  return `APC CLI — Application Protocol Compiler (research preview)

Usage:
  apc doctor [--json]
  apc analyze --bundle FILE [--intent TEXT | --entry MODULE] [--output FILE] [--json]
  apc demand --bundle FILE [--output FILE] [--json]
  apc compile [FROZEN] --experimental-task-planning --url URL --session HANDLE --intent TEXT
  apc app (--url HTTPS_URL [--operation ID] [--set name=value] [--api-description HTTPS_URL --api-selection FILE] [--lifecycle-output FILE] [--execute-read] | --dev-execute MANIFEST)
  apc app --committed-request PATH --socket PATH [--operation ID --execute-read [--set name=value]] [--json]
    [--experimental-task-planning --intent TEXT]
    [--warm-store DIR] [--journal FILE] [--key FILE]
    [--reliability-mode pure-cold|assisted-evidence|fast-warm|max-reliability]
    [--reliability-evidence FILE]
    [--reliability-trace FILE]
    [--graph-output FILE] [--candidate-output FILE] [--forge-store DIR]
    [--output FILE] [--json]
  apc cold [FROZEN] --experimental-task-planning --url URL --credential REF --credential-origin ORIGIN [--auth-origin ORIGIN]
    --intent TEXT [--set name=value] [--execute-read] [--deployment-witness-output FILE]
    [--deployment-revalidation-output FILE] [--deployment-forge-store DIR]
    [--warm-store DIR]
    [--reliability-mode pure-cold|assisted-evidence]
    [--reliability-evidence FILE] [--reliability-trace FILE]
    [--journal FILE] [--key FILE]
    [--output FILE] [--json]
  apc cold-lifecycle-baseline --url URL --credential REF --credential-origin ORIGIN
    [--auth-origin ORIGIN] --forge-store DIR --forge-input SHA256 --motif FILE
    --intent TEXT --set name=value --journal FILE --key FILE --output FILE
    [--topology-output FILE] [--json]
  apc cold-lifecycle --url URL --credential REF --credential-origin ORIGIN
    [--auth-origin ORIGIN] --intent TEXT --set name=value
    (--topology FILE | --graph FILE --lifecycle FILE) --value-flow FILE
    [--manifest FILE --manifest FILE]
    --journal FILE --key FILE --output FILE --yes [--json]
  apc qualify-family --journal FILE --run ID --journal FILE --run ID
    --key FILE --output FILE [--json]
  apc deployment revalidate --witness FILE --output FILE [--key FILE] [--json]
  apc cold-job [FROZEN] --experimental-task-planning --url URL --credential REF --credential-origin ORIGIN [--auth-origin ORIGIN]
    --intent TEXT [--set name=value] [--execute-read] [--socket PATH]
    [--application-package FILE]
    [--application-security-forge-store DIR --application-security-forge-input SHA256]
    [--adapter-promotion FILE --promotion-trust FILE --current-graph FILE --current-lifecycle FILE]
    [--idempotency-trust FILE]
    [--journal FILE] [--key FILE] [--json]
  apc public [EXPERIMENTAL] --experimental-task-planning --url HTTPS_URL --intent TEXT --set arg0=value
  apc derive [EXPERIMENTAL] --experimental-task-planning --url HTTPS_URL --intent TEXT --set arg0=value
    [--execute --yes] [--journal FILE] [--key FILE] [--output FILE] [--json]
  apc refine --receipt FAILURE.json --key CAPABILITY_KEY.json [--output FILE] [--json]
  apc application preflight-action --package FILE --origin HTTPS_ORIGIN --credential REF
    --journal FILE --key FILE --output FILE [--json]
  apc application execute-action --package FILE --origin HTTPS_ORIGIN --credential REF
    --preflight FILE --challenge SHA256 --journal FILE --key FILE --output FILE
    --candidate-output FILE --yes
    [--adapter-current-check FILE --shadow-output FILE] [--json]
  apc application recover-action --package FILE --origin HTTPS_ORIGIN --credential REF
    --preflight FILE --journal FILE --key FILE --output FILE --candidate-output FILE [--json]
  apc provider preflight --origin HTTPS_ORIGIN --profile FILE --profile-sha256 SHA256
    --inventory FILE --plan FILE --credential REF --intent TEXT --set name=value
    --journal FILE --key FILE --output FILE [--json]
  apc provider execute-first --origin HTTPS_ORIGIN --profile FILE --profile-sha256 SHA256
    --inventory FILE --plan FILE --credential REF --preflight FILE --challenge SHA256
    --journal FILE --key FILE --output FILE --yes [--json]
  apc provider cleanup --origin HTTPS_ORIGIN --profile FILE --profile-sha256 SHA256
    --inventory FILE --plan FILE --credential REF --preflight FILE --first-effect FILE
    --journal FILE --key FILE --output FILE --candidate-output FILE --yes [--json]
  apc publisher-lifecycle preflight --candidate FILE --intent TEXT --set name=value
    --journal FILE --key FILE --output FILE [--json]
  apc publisher-lifecycle provision --candidate FILE --preflight FILE --challenge SHA256
    --journal FILE --key FILE --output FILE --yes [--json]
  apc publisher-lifecycle cleanup --candidate FILE --preflight FILE --first-effect FILE
    --journal FILE --key FILE --output FILE --candidate-output FILE --yes [--json]
  apc adapter forge --run ID --journal FILE --output FILE [--json]
  apc adapter forge-action --job ID --journal FILE --output FILE [--json]
  apc adapter discover-authenticated-client-flow-lifecycle --forge-store DIR
    --forge-input SHA256 --intent TEXT --set name=value [--set name=value]
    --key FILE --output FILE [--json]
  apc adapter plan-authenticated-client-flow-lifecycle --forge-store DIR
    --forge-input SHA256 --topology FILE --set name=value [--set name=value]
    --key FILE --output FILE [--json]
  apc adapter bridge-client-flow --forge-store DIR --forge-input SHA256 --package FILE
    --job ID --journal FILE --key FILE --output FILE [--json]
  apc adapter admit-client-flow-spine --bridge FILE --bridge FILE [--bridge FILE]
    --journal FILE --key FILE --graph FILE --lifecycle FILE --output FILE [--json]
  apc adapter bridge-client-flow-lifecycle --forge-store DIR --forge-input SHA256
    --topology FILE --run ID --journal FILE --key FILE --output FILE [--json]
  apc adapter bridge-authenticated-client-flow-lifecycle --forge-store DIR
    --forge-input SHA256 --topology FILE --run ID --journal FILE --key FILE
    --output FILE [--json]
  apc adapter admit-client-flow-lifecycle-spine --bridge FILE --bridge FILE [--bridge FILE]
    --journal FILE --key FILE --graph FILE --lifecycle FILE --output FILE [--json]
  apc adapter admit-authenticated-client-flow-lifecycle-spine --forge-store DIR
    --forge-input SHA256 --forge-input SHA256 --run ID --run ID --topology FILE
    [--account-equivalence FILE --account-equivalence FILE]
    --journal FILE --key FILE --graph FILE --lifecycle FILE --output FILE [--json]
  apc adapter admit-authenticated-client-flow-lifecycle-value-flow --forge-store DIR
    --forge-input SHA256 --forge-input SHA256 --run ID --run ID --topology FILE
    [--account-equivalence FILE --account-equivalence FILE]
    --journal FILE --key FILE --graph FILE --lifecycle FILE --output FILE [--json]
  apc adapter bridge-protocol-lifecycle --candidate FILE --run ID --journal FILE --key FILE
    --output FILE [--json]
  apc adapter admit-protocol-lifecycle-spine --candidate FILE --bridge FILE --bridge FILE
    [--bridge FILE] --journal FILE --key FILE --graph FILE --lifecycle FILE --output FILE [--json]
  apc adapter reconcile --run ID --run ID [--run ID] --journal FILE --output FILE [--json]
  apc adapter reconcile-action --job ID --job ID [--job ID] --journal FILE --output FILE [--json]
  apc adapter minimize --run ID --run ID [--run ID] --journal FILE --output FILE [--json]
  apc adapter minimize-action --job ID --job ID [--job ID] --journal FILE --output FILE [--json]
  apc adapter falsify --run ID --run ID [--run ID] --journal FILE --output FILE [--json]
  apc adapter falsify-action --job ID --job ID [--job ID] --journal FILE --output FILE [--json]
  apc adapter check-current --falsification FILE --graph FILE --lifecycle FILE --output FILE [--json]
  apc adapter shadow-lifecycle --run ID --current-check FILE --journal FILE --output FILE [--json]
  apc adapter shadow-action --job ID --current-check FILE --journal FILE --output FILE [--json]
  apc adapter propose-promotion --trial FILE --trial FILE --trust FILE --output FILE [--json]
  apc adapter init-promotion-key --promotion-key FILE --trust-output FILE [--json]
  apc adapter promote --trial FILE (nine total) --trust FILE --negative FILE --policy FILE
    --promotion-key FILE --capability-key FILE --promotion-journal FILE --output FILE --yes [--json]
  apc adapter verify-promotion --promotion FILE --promotion-key FILE [--json]
  apc graph compile --candidate FILE [--output FILE] [--json]
  apc graph lower-application --spec FILE --output FILE [--json]
  apc graph compile-relationships --spec FILE --output FILE [--json]
  apc graph package-application-action --spec FILE --key FILE --output FILE [--json]
  apc graph compile-settlement --graph FILE --candidate FILE [--output FILE] [--json]
  apc graph compile-lifecycle --graph FILE --candidate FILE [--output FILE] [--json]
  apc graph compile-api --description HTTPS_URL --workflow FILE --output FILE [--json]
  apc graph inspect-api --description HTTPS_URL --selection FILE --output FILE [--json]
  apc graph compile-cold-plan --inventory FILE --plan FILE --output FILE [--json]
  apc graph execute-lifecycle-edge --graph FILE --lifecycle FILE --effect-node mutate
    --manifest FILE --yes [--journal FILE] [--key FILE] [--output FILE] [--json]
  apc graph lifecycle-start --graph FILE --lifecycle FILE --intent TEXT --set name=value
    --journal FILE --key FILE [--output FILE] [--json]
  apc graph lifecycle-step --run ID --manifest FILE --journal FILE --key FILE --yes
    [--adapter-current-check FILE --shadow-output FILE] [--output FILE] [--json]
  apc graph lifecycle-resume|lifecycle-status --run ID --journal FILE --key FILE
    [--output FILE] [--json]
  apc graph execute-effect (--package FILE | --graph FILE --settlement FILE --manifest FILE) --yes
    [--journal FILE] [--key FILE] [--output FILE] [--json]
  apc graph execute-read --graph FILE --intent TEXT [--set name=value]
    [--history FILE] [--history-output FILE] [--journal FILE] [--key FILE]
    [--output FILE] [--json]
  apc idempotency issue --spec FILE --output FILE [--key FILE] [--json]
  apc idempotency verify --proof FILE [--key FILE] [--json]
  apc idempotency certify --manifest FILE --output PROOF --evidence-output EVIDENCE
    --journal FILE --yes [--key FILE] [--json]
  apc idempotency certify-authenticated --login-url URL --credential REF
    --credential-origin ORIGIN [--auth-origin ORIGIN] --manifest FILE
    --output PROOF --evidence-output EVIDENCE --journal FILE --yes [--key FILE] [--json]
  apc service start|status|stop [--socket PATH] [--json]
  apc login start --committed-request PATH --socket PATH [--json]
    Canonical ProductStart v1/v2; submits only to an already broker-prepared coordinator.
  apc login status|close --committed-request PATH --socket PATH [--json]
  apc login continue --committed-request PATH --socket PATH --challenge SHA256 --factor REF [--json]
  apc login select --committed-request PATH --socket PATH --challenge SHA256 --method push|webauthn [--json]
  apc login read --committed-request PATH --socket PATH --url URL [--json]
  apc login discover --committed-request PATH --socket PATH [--json]
  apc login execute-read --committed-request PATH --socket PATH --operation ID --arguments-json JSON [--json]
  apc login start --url URL --credential REF --credential-origin ORIGIN --intent TEXT
    [--auth-origin ORIGIN] [--flow ID] [--socket PATH] [--json]
  apc login status|close --flow ID [--socket PATH] [--json]
  apc login continue --flow ID --challenge SHA256 --factor REF [--socket PATH] [--json]
  apc login continue-direct --flow ID --challenge SHA256 [--socket PATH] [--json]
  apc login select --flow ID --challenge SHA256 --method push|webauthn [--socket PATH] [--json]
  apc login read --flow ID --url URL --intent TEXT [--socket PATH] [--json]
  apc login follow --flow ID --intent TEXT [--socket PATH] [--json]
  apc job start (--url URL --intent TEXT --set arg0=value [--set argN=value] | --dev-execute MANIFEST) [--socket PATH] [--json]
  apc job approve --job ID --challenge SHA256 --yes [--socket PATH] [--json]
  apc job resume|status --job ID [--socket PATH] [--json]
  apc auth status --flow ID [--socket PATH] [--json]
  apc auth continue --flow ID --challenge SHA256 [--socket PATH] [--json]
  apc auth admit --flow ID (--manifest FILE | --idempotency-proof FILE) [--socket PATH] [--json]
  apc auth dispatch --flow ID --challenge SHA256 --yes [--candidate-output FILE]
    [--socket PATH] [--json]
  apc session open --url URL --credential REF --credential-origin ORIGIN
    [--auth-origin ORIGIN] [--intent TEXT]
    [--socket PATH] [--journal FILE] [--key FILE] [--json]
  apc session reauth --session HANDLE --url URL --credential REF
    --credential-origin ORIGIN [--auth-origin ORIGIN] [--intent TEXT]
    [--socket PATH] [--journal FILE] [--key FILE] [--json]
  apc session status|close --session HANDLE [--socket PATH] [--json]
  apc session compile|compile-start --session HANDLE [--url URL] [--operation TOKEN]
    [--set name=value] [--execute-read] [--attempt UUID] [--socket PATH] [--json]
  apc session invoke --session HANDLE --operation TOKEN --attempt UUID
    --accept-status N [--accept-status N] [--set name=value] [--socket PATH] [--json]
  apc session action-start --session HANDLE --attempt UUID --write-operation TOKEN
    [--write-set NAME=STRING] --read-operation TOKEN
    [--read-set NAME=STRING] --accept-status N
    [--accept-status N] [--socket PATH] [--json]
  apc session action-status --session HANDLE --attempt UUID [--socket PATH] [--json]
  apc session action-approve --session HANDLE --attempt UUID --challenge SHA256 --yes
    [--socket PATH] [--json]
  apc session action-resume --session HANDLE --attempt UUID [--socket PATH] [--json]
  apc session operation-status --session HANDLE --attempt UUID [--socket PATH] [--json]
    Legacy read-only status alias: --operation UUID (never a selected capability).
  apc session acknowledge --session HANDLE --attempt UUID --state-sha256 SHA256
    --result-sha256 SHA256|none [--socket PATH] [--json]
    Acknowledge only after durably saving the result and its consumption receipt.
  apc decide --state FILE [--output FILE] [--json]
  apc self-test [--json]
  apc --version

Commands:
  doctor     Verify frozen evidence, implementation hashes, and maturity boundary.
  analyze    Recover a local bundle graph and rank a bounded semantic slice.
  demand     Classify unresolved Web, ECMAScript, and host capabilities.
  compile    Acquire an operator-selected credential-free public HTTPS app, or an explicit numeric-loopback conformance target, and compile static facts.
  app        Compile a public app; optionally execute a proved GET/D0 manifest or explicitly
             forge an authority-free cold-oracle-verified protocol candidate. Explicit
             reliability modes add only a value-free causal trace; no provider is required.
  cold       Authenticate, pause/resume terminal MFA, then compile or execute a proved GET read.
             Pure/assisted modes add only a value-free trace; authenticated warm modes remain gated.
  cold-lifecycle-baseline Authenticate once and record one exact broker-bound pre-effect
             outcome for a selected source-derived lifecycle motif. The command performs one
             GET and zero mutations; --topology-output also compiles the six-node reversible
             lifecycle without granting lifecycle or dispatch authority.
  cold-lifecycle Authenticate once, capture the current shipped application before and after one
             exact reversible lifecycle, and close bounded D3. A source-derived topology
             synthesizes its two exact phase manifests in memory. Public HTTPS runs remain
             qualification-only until two independent journals pass the separate D4 join.
  qualify-family Fresh-read two complete public-HTTPS D3 journals and sign the non-authoritative
             D4 application-family qualification after proving cross-run independence.
  cold-job   Run the cold flow through the coordinator; bind either a promoted adapter or a
             signed application package to the live broker-owned session. Application packages
             can cross rendererless MFA into exact approval, one dispatch, readback, and candidate;
             ambient-cookie packages require a signed forge input and automatic D1b aggregate join.
  public     Discover and execute one credential-free native HTTPS GET-form interaction.
  derive     Derive a JavaScript-built protocol; independently evidenced public queries may
             execute once with explicit approval and durable no-retry intent.
  refine     Compile one signed public failure into an exact-scope hypothesis refinement and
             adapter-test candidate without acquisition, dispatch, or automatic promotion.
  application Rebind a compiled application action to a broker-owned session, stop at an exact
              approval, then revalidate and execute it once through the shared action engine.
  provider   Recompile one broker-pinned bearer lifecycle, qualify exact reads, and require
             separate explicit calls for the provision and cleanup effects with readback.
  publisher-lifecycle Bind a cold publisher-SDK lifecycle to the active GitHub keyring broker,
             then run separately approved provision and cleanup edges with independent readback.
  adapter    Forge, plan, replay, challenge, shadow, independently adjudicate, and sign an adapter.
  graph      Compile or run a bounded response-dependent operation DAG, independent settlement,
             or generation-guarded lifecycle through an origin-derived credential-free session.
  idempotency Derive a D2 witness from loopback or broker-authenticated pinned probes,
              seal entered evidence, or verify a proof.
  service    Own private sessions and durable verified-action jobs behind local IPC.
  login      Start, inspect, continue, or close one APC-owned invisible Browser Kernel login.
             Credentials and factors remain opaque broker references; no browser API is exposed.
  job        Start, approve, resume, or inspect a compiler-derived verified action;
             --dev-execute MANIFEST admits D1 and signed proof-gated D2 development actions.
  auth       Inspect or continue an MFA pause, consume a live R40 validation into one
             phase capability, or execute each exact approval once through settlement;
             native actions accept a provider proof and can emit their candidate as a byproduct;
             declared provision and cleanup repeat the same admit/dispatch pair;
             MFA evidence is never accepted in argv.
  session    Open or reauthenticate one broker-authenticated rendererless application session,
             retain its authority inside an owner-only process, reuse the stable opaque handle
             across agent CLI calls and replacement generations, and close it explicitly.
             Opening and reauthentication require KeeVault's inherited credential descriptor.
  decide     Run the proof-VOI equivalence controller on a saved public state.
  self-test  Run the black-box CLI and controller regression suites.

Current boundary:
  R37 can seal four run-bound R36 read-only matches into a value-free complete-lifecycle verdict.
  R30 executes one durable provision/mutate/compensate/cleanup parent through an exact-origin
  credential-free session. Numeric-loopback runs remain conformance evidence. Every edge needs a
  separate exact manifest, approval, one-shot dispatch, readback, and settlement; recovery never
  redispatches or auto-advances. Independent session/deployment
  R39 can promote and sign a nine-cell Cartesian-trial adapter for later warm validation.
  R40 can bind that promotion to current evidence, typed inputs, and one broker/MFA-owned live
  session. R41 consumes that validation once and issues one exact first-edge capability/approval.
  R42 consumes that approval through one durable authenticated effect, independent readback,
  settlement, and evidence loop, then stops before phase two. R43F-10 separately admits the
  declared cleanup, restores response-derived identity only from sealed continuation state,
  dispatches one DELETE, and completes after independent 404/410 settlement with no redispatch.
  R43F-35 connects the R43F-32/33/34 native-action chain to this installed broker/MFA CLI in
  numeric-loopback conformance: one provider-proof admission, one POST, independent readback,
  durable replay, and one value-free candidate output. Real-origin authority remains gated.
  R43F-36F4 adds the mutually exclusive --application-package cold-job route: one private
  cookie/meta-token session lease, pre-intent freshness check, one ambiguous POST, independent
  settlement, terminal replay, and zero-request candidate all pass rendererless MFA conformance.
  R43F-36F5/F5B/F5C add bounded response-driven authentication compilation: shipped
  producer/consumer code proves a derived hidden form, metadata-defined one-field MFA submit,
  and response-described return form. Conformance passes; the operated factor was accepted,
  while the final target transition remains pending a fresh rotating MFA value.
  R43D-0 pins one bearer-provider
  profile, recompiles under its broker account, performs two exact qualification GETs, and stops
  at an unconsumed first-effect challenge. R43D-1 can explicitly revalidate and settle that one
  effect in a fresh broker call, then stops before cleanup. R43D-2 separately approves cleanup,
  dispatches it once, and proves absence by independent readback; the first live token lacked
  tag:read, so the complete lifecycle remains conformance-only. Independently operated sites,
  general D3, D4, warm adapter installation, and production authority remain gated;
  rendererless authenticated-session reuse is callable through the session command.
  R44G-E-B5G is explicit and non-authoritative: app --forge-store persists only an eligible
  public cold forge input in a signed private content-addressed record, and adapter
  bridge-client-flow revalidates it after restart before joining exact effect/readback aliases to
  an independently settled journal with zero bridge traffic. The mature R31 constructor remains
  the sole adapter forge. R44G-E-B5H adds adapter admit-client-flow-spine: two or more matching
  signed bridges are re-forged from distinct private job/session bindings and enter the unchanged
  native R32-R35 action spine using only job IDs. EXP140 is conformance-only;
  publisher-shipped-JavaScript real-origin B5I1, warm installation, capabilities, and dispatch
  authority remain gated.
  R44G-E-B5I-0 extends only that compatibility seam to declared D3 lifecycles: a signed topology
  bridge binds cold operation aliases to every guard/effect/readback, then two independent completed
  lifecycle runs enter the unchanged generic R32-R35 spine by run ID. This adds no dispatch,
  capability, warm-installation, or real-origin authority. R44G-E-B5I1A adds bounded static
  Webpack/Module Federation closure: executable hosts, one publisher-declared active remote, and
  exposed chunks outrank advisory preload noise under the unchanged cap. EXP142 reached the current
  public DigitalOcean registration application and seven operations without target execution;
  authenticated lifecycle qualification remains. EXP143 separately compiles current publisher-SDK
  route/transport/OpenAPI evidence into the existing lifecycle and completed two real brokered
  reversible tasks. EXP144 adds adapter bridge-protocol-lifecycle and
  admit-protocol-lifecycle-spine: signed source-to-settlement joins from two independent runs enter
  the unchanged R32-R35 spine with zero bridge traffic and no capability, warm, or dispatch authority.
  SDK provenance remains distinct from the next deployed-application-artifact gate.
  EXP145/146 extend the publisher-source path across current Stripe SDK/OpenAPI evidence: APC
  compiles form/query/JSON/Bearer/idempotency semantics, proves exact absence only from a complete
  ID-filtered collection, and lowers the four-operation relationship into the same six-node D3
  lifecycle. Two independent deterministic conformance sessions traverse the durable engine and
  unchanged R32-R35 adapter spine. No Stripe credential, provider request, mutation, or dispatch
  authority is claimed; deployed-application source remains a separate evidence class.
  R44G-E-B5I1P3 establishes the generic contract-evidence order before that deployed-source gate:
  verified live behavior outranks shipped artifacts, which outrank current API descriptions and
  heuristic inference. Weaker description conflicts are quarantined while complete shipped
  operations survive. Description-only GETs remain provisional until their one-shot live response
  matches declared status, media, required fields, and types; writes, auth, and lifecycle authority
  remain false. Swagger 2.0 is explicitly typed unsupported pending a differential normalizer gate.
  R44G-E-B5I1B1-A/B/C adds a brokered fresh-cold deployment witness, anonymous exact-byte artifact
  revalidation, and a signed content-addressed public-source capsule. A fresh CLI process can feed that
  capsule into the unchanged B5I0 lifecycle bridge; EXP149 proves exact equality with the legacy bridge
  product. This is numeric-loopback conformance: real-origin family qualification, warm installation,
  capabilities, and dispatch remain gated.
  R44G-E-B5I1B1-C2 adds adapter admit-authenticated-client-flow-lifecycle-spine. It reloads 2–16
  authenticated source capsules, derives exact-one HTTP protocol-shape mappings, joins the source
  account commitment to historical and current lifecycle graphs, and invokes the unchanged B5I0
  R32-R35 spine. The graph owns argument/response value flow; the signed outer artifact reports a
  distinct non-authoritative status and grants no mapping, live-shadow, capability, warm, promotion,
  real-origin, or dispatch authority. Historical account equality is journal-replayed at compilation
  and portable validation checks the resulting outer-signer attestation.
  R44G-E-B5I1B1-C3 adds adapter admit-authenticated-client-flow-lifecycle-value-flow. Around the
  unchanged C2 and R32-R35 products, it proves the cold typed request value tree matches all six
  guard/effect/readback graph requests for each authenticated source under only prior strict
  settlements and the current fresh-owned guard. Its DSSE v1 / Ed25519 in-toto artifact grants
  mapping authority only for typed_request_value_flow. It records historical shadow preconditions
  but always requires a separate fresh live-shadow admission; request bytes, implicit headers,
  security materialization, response causality, real-origin execution, capabilities, warm install,
  promotion, live shadow, and dispatch authority remain unclaimed.
  R44G-E-B5I1B1-D0 adds an explicit broker-private account-equivalence route to those two commands.
  Each authenticated source/run pair requires one short-lived direct DSSE attestation issued by a
  separate broker signer pinned in a passwd-home, owner/mode-checked prototype trust file. The
  loader rejects ordinary symlink/hard-link/path replacement and unstable-read cases, but is not
  a security boundary against a hostile same-UID process; D4 must replace it with an inherited
  broker FD/IPC identity channel. The v2 C2/C3
  products preserve both account commitments, refuse pair swapping and transitive equivalence,
  and still grant no live-shadow, real-origin, capability, warm, promotion, or dispatch authority.
  D1 proves value-free broker security erasure and one-use live materialization. D2 then persists
  each exact phase intent and settlement with the mutation journal. EXP158-160 close D3a/D3b/D3c
  for the numeric-loopback public-authority-absent family. D3B2 extends the same installed
  cold-lifecycle command to the broker-materialized family: one authenticated owner, fresh pre/post
  source, separately approved provision and cleanup, one-use authority per effect, independent
  readbacks, terminal absence, per-child D2 evidence, and the signed lifecycle aggregate are joined
  and restart-validated. D3B3 removes the first-family bootstrap cycle: the installed adapter plan
  command signs a value-free, zero-request source/topology/D1b admission plan before any lifecycle,
  and cold-lifecycle revalidates it against a fresh authenticated capture before using the unchanged
  executor. D3B4 adds signed D1r evidence for every current-source authenticated guard/readback,
  then reuses the existing mediated session and private cookie jar; public-omit reads retain the
  prior route. Missing or tampered D1r evidence refuses before lifecycle execution. D3B5A-D derive
  one reversible motif, bind a live structural baseline, lower the exact six-node lifecycle, and
  expose it through the fixed broker grammar. D3B6 recovers only the missing response contract by
  requiring an exact GET/200 JSON response with one bounded request-derived typed object witness;
  mutation responses are opaque observations and never settlement evidence. EXP170 remains one
  numeric-loopback family and proves no generic 404 semantics or real-origin authority. The installed
  command now accepts exact public HTTPS origins under the
  same destination-pinned one-shot engine, but one such D3 run grants no real-origin authority.
  D4 requires two independently operated public-HTTPS journals and a signed qualification-only
  join; capability, warm installation, promotion, and production authority remain gated.
`;
}

function requireExperimentalTaskPlanning(parsed, command) {
  if (!parsed.switches.has('--experimental-task-planning')) {
    throw new UwcCliError(
      'app_task_planning_opt_in_required',
      `${command} accepts task language only with --experimental-task-planning; use app discovery and --operation for the core engine`,
      2,
    );
  }
}

function rejectFrozenLegacyTaskPath(command) {
  throw new UwcCliError(
    'frozen_legacy_task_path_unavailable',
    `${command} is quarantined: its task-language runtime path is unavailable; use app discovery and --operation`,
    2,
  );
}

const delay = milliseconds => new Promise(resolve => setTimeout(resolve, milliseconds));

const COLD_BOOTSTRAP_DIAGNOSTIC_MAX_BYTES = 64 * 1024;

function readColdBootstrapDiagnosticTail(filePath) {
  const descriptor = openSync(filePath, 'r');
  try {
    const size = fstatSync(descriptor).size;
    const length = Math.min(size, COLD_BOOTSTRAP_DIAGNOSTIC_MAX_BYTES);
    const bytes = Buffer.alloc(length);
    const start = Math.max(0, size - length);
    let offset = 0;
    while (offset < length) {
      const count = readSync(
        descriptor,
        bytes,
        offset,
        length - offset,
        start + offset,
      );
      if (count === 0) break;
      offset += count;
    }
    return bytes.subarray(0, offset);
  } finally {
    closeSync(descriptor);
  }
}

function servicePaths(parsed) {
  const socketPath = path.resolve(parsed.values['--socket'] ?? defaultCoordinatorSocketPath());
  const stateDirectory = path.dirname(socketPath);
  return {
    socketPath,
    journalPath: path.resolve(parsed.values['--journal'] ?? path.join(stateDirectory, 'attempts.sqlite')),
    keyPath: path.resolve(parsed.values['--key'] ?? path.join(stateDirectory, 'capability-ed25519.json')),
  };
}

function defaultSessionSocketPath(flowId) {
  if (typeof flowId !== 'string' || !/^[0-9a-f-]{36}$/iu.test(flowId)) {
    throw new UwcCliError('authenticated_session_handle_invalid', 'session handle is invalid', 2);
  }
  return path.join(defaultCoordinatorDirectory(), `session-${flowId}.sock`);
}

function sessionSocketPath(parsed, flowId) {
  if (parsed.values['--socket']) return path.resolve(parsed.values['--socket']);
  const dedicated = defaultSessionSocketPath(flowId);
  const durableSessionJournal = path.join(
    defaultCoordinatorDirectory(),
    `session-${flowId}.sqlite`,
  );
  return existsSync(dedicated) || existsSync(durableSessionJournal)
    ? dedicated : defaultCoordinatorSocketPath();
}

function dedicatedSessionSocketPath(parsed, flowId) {
  return parsed.values['--socket']
    ? path.resolve(parsed.values['--socket']) : defaultSessionSocketPath(flowId);
}

const AMBIGUOUS_COORDINATOR_ERROR_CODES = new Set([
  'coordinator_timeout',
  'coordinator_connection_failed',
  'coordinator_response_invalid',
  'ECONNABORTED',
  'ECONNREFUSED',
  'ECONNRESET',
  'ENOENT',
  'EPIPE',
  'ETIMEDOUT',
]);

function isAmbiguousCoordinatorOutcome(error) {
  return AMBIGUOUS_COORDINATOR_ERROR_CODES.has(error?.code);
}

function translateCoordinatorCliError(error) {
  if (error instanceof UwcCliError) return error;
  if (error instanceof JobCoordinatorError || isAmbiguousCoordinatorOutcome(error)) {
    return new UwcCliError(
      error?.code ?? 'coordinator_connection_failed',
      error?.message ?? 'coordinator request failed',
      9,
    );
  }
  return null;
}

async function requestBoundSessionOperation(options) {
  const { flowId, operationId } = options.payload;
  const report = await requestCoordinator(options);
  const operationReport = report?.schema === 'apc-authenticated-session-operation.v1'
    && report.sessionHandle === flowId && report.operationId === operationId;
  const authOwnerReport = report?.schema === 'uwc-auth-flow-status.v1'
    && report.flowId === flowId
    && typeof report.status === 'string'
    && !new Set(['complete', 'in_progress']).has(report.status)
    && !Object.hasOwn(report, 'resultReceipt');
  if (!operationReport && !authOwnerReport) {
    throw new UwcCliError('authenticated_session_operation_response_mismatch',
      'coordinator response does not identify the requested session attempt', 9, {
        sessionHandle: flowId, operationId, dispatched: null,
        automaticReplay: false, statusReconciliationRequired: true,
      });
  }
  return report;
}

async function materializeSessionOperationResult(report, socketPath) {
  const receipt = report?.resultReceipt;
  if (!receipt) return { report, resultSha256: null };
  const expectedDirectory = sessionResultSpoolDirectory(socketPath);
  const resultPath = path.resolve(receipt.path ?? '');
  if (report.status !== 'complete'
    || !/^[a-f0-9]{64}$/u.test(report.operationStateSha256 ?? '')
    || receipt.schema !== 'apc-private-session-result-receipt.v1'
    || !path.isAbsolute(receipt.path ?? '')
    || path.dirname(resultPath) !== expectedDirectory
    || path.basename(resultPath) !== `${report.sessionHandle}-${report.operationId}.json`
    || !Number.isSafeInteger(receipt.resultBytes)
    || receipt.resultBytes <= 0
    || receipt.resultBytes > 32 * 1024 * 1024
    || !/^[a-f0-9]{64}$/u.test(receipt.resultSha256 ?? '')
    || !Number.isSafeInteger(receipt.expiresAtMs)
    || receipt.expiresAtMs <= Date.now()
    || receipt.mode !== '0600') {
    throw new UwcCliError(
      'authenticated_session_result_receipt_invalid',
      'authenticated session result receipt is invalid',
      9,
    );
  }
  let bytes;
  try {
    const directoryMetadata = await lstat(expectedDirectory);
    const before = await lstat(resultPath);
    if (!directoryMetadata.isDirectory() || directoryMetadata.isSymbolicLink()
      || (directoryMetadata.mode & 0o777) !== 0o700
      || (typeof process.getuid === 'function' && directoryMetadata.uid !== process.getuid())
      || !before.isFile() || before.isSymbolicLink() || before.nlink !== 1
      || (before.mode & 0o777) !== 0o600
      || (typeof process.getuid === 'function' && before.uid !== process.getuid())
      || before.size !== receipt.resultBytes) throw new Error('unsafe');
    bytes = await readFile(resultPath);
    const after = await lstat(resultPath);
    if (!after.isFile() || after.isSymbolicLink() || after.nlink !== 1
      || after.dev !== before.dev || after.ino !== before.ino
      || after.size !== before.size || (after.mode & 0o777) !== 0o600
      || (typeof process.getuid === 'function' && after.uid !== process.getuid())) {
      bytes.fill(0);
      throw new Error('changed');
    }
  } catch {
    bytes?.fill(0);
    throw new UwcCliError(
      'authenticated_session_result_unavailable',
      'authenticated session result spool is unavailable',
      9,
    );
  }
  if (bytes.length !== receipt.resultBytes || sha256(bytes) !== receipt.resultSha256) {
    bytes.fill(0);
    throw new UwcCliError(
      'authenticated_session_result_digest_mismatch',
      'authenticated session result spool failed digest verification',
      9,
    );
  }
  let result;
  try {
    result = JSON.parse(bytes.toString('utf8'));
  } catch {
    throw new UwcCliError(
      'authenticated_session_result_invalid',
      'authenticated session result spool is not valid JSON',
      9,
    );
  } finally {
    bytes.fill(0);
  }
  const { resultReceipt: _receipt, ...summary } = report;
  return {
    report: {
      ...summary,
      result,
      resultMaterialization: {
        schema: receipt.schema,
        resultSha256: receipt.resultSha256,
        resultBytes: receipt.resultBytes,
        verified: true,
        privateSpoolPathExposed: false,
      },
      resultConsumption: {
        status: 'awaiting_acknowledgement',
        acknowledged: false,
        receipt: {
          schema: 'apc-session-result-consumption-receipt.v1',
          sessionHandle: report.sessionHandle,
          attemptId: report.operationId,
          operationStateSha256: report.operationStateSha256,
          resultSha256: receipt.resultSha256,
          resultBytes: receipt.resultBytes,
          expiresAtMs: receipt.expiresAtMs,
        },
      },
    },
    resultSha256: receipt.resultSha256,
  };
}

async function startBackgroundCoordinator(paths) {
  try {
    const ping = await requestCoordinator({ socketPath: paths.socketPath, command: 'ping', timeoutMs: 300 });
    return { schema: 'uwc-service-status.v1', status: 'ready', socketPath: paths.socketPath, ownerGeneration: ping.ownerGeneration };
  } catch {}
  const child = spawn(process.execPath, [
    '--disable-warning=ExperimentalWarning',
    fileURLToPath(import.meta.url),
    'service', 'run',
    '--socket', paths.socketPath,
    '--journal', paths.journalPath,
    '--key', paths.keyPath,
  ], {
    cwd: projectRoot,
    detached: true,
    stdio: 'ignore',
    env: {
      PATH: process.env.PATH ?? '/usr/bin:/bin',
      LANG: process.env.LANG ?? 'C.UTF-8',
      TMPDIR: process.env.TMPDIR ?? '/tmp',
      ...(conformanceLoopbackEnabled() ? { APC_CONFORMANCE_LOOPBACK: '1' } : {}),
      ...(process.env.APC_IDENTITY_SLOT_PROBE === 'off' ? { APC_IDENTITY_SLOT_PROBE: 'off' } : {}),
      ...(process.env.APC_REQUEST_OPEN_ARTIFACTS === 'off' ? { APC_REQUEST_OPEN_ARTIFACTS: 'off' } : {}),
    },
  });
  child.unref();
  let lastError = null;
  for (let attempt = 0; attempt < 60; attempt += 1) {
    await delay(50);
    try {
      const ping = await requestCoordinator({ socketPath: paths.socketPath, command: 'ping', timeoutMs: 300 });
      return {
        schema: 'uwc-service-status.v1',
        status: 'ready',
        socketPath: paths.socketPath,
        ownerGeneration: ping.ownerGeneration,
        pid: child.pid,
      };
    } catch (error) {
      lastError = error;
    }
  }
  throw new UwcCliError('coordinator_start_failed', `APC coordinator did not become ready: ${lastError?.message ?? 'unknown error'}`, 9);
}

async function startDetachedColdFlow(paths, {
  flowId = randomUUID(),
  url,
  credentialRef,
  credentialOrigin,
  allowedOrigins,
  intent,
  typedArguments,
  executeRead = false,
  adapterFiles = null,
  applicationPackageFile = null,
  applicationSecurityForgeStoreRoot = null,
  applicationSecurityForgeInputId = null,
  warmSession = false,
  reauthentication = false,
} = {}) {
  try {
    const policy = warmSession ? assertColdSessionPolicy : assertColdActionConformance;
    policy({
      targetUrl: url,
      credentialOrigin,
      allowedOrigins,
      allowLoopbackHttp: conformanceLoopbackEnabled(),
    });
  } catch (error) {
    if (error instanceof ColdFlowError) throw new UwcCliError(error.code, error.message, 9);
    throw error;
  }
  if (applicationPackageFile && (executeRead === true || adapterFiles !== null)) {
    throw new UwcCliError(
      'usage_error',
      'cold-job application package cannot combine with execute-read or adapter validation',
      2,
    );
  }
  if (reauthentication && !warmSession) {
    throw new UwcCliError(
      'authenticated_session_reauthentication_invalid',
      'replacement authentication requires warm-session mode',
      2,
    );
  }
  if (warmSession && (executeRead === true || adapterFiles !== null
    || applicationPackageFile !== null || applicationSecurityForgeStoreRoot !== null
    || applicationSecurityForgeInputId !== null)) {
    throw new UwcCliError(
      'authenticated_session_mode_invalid',
      'warm session bootstrap cannot carry an action, adapter, read execution, or forge input',
      2,
    );
  }
  const forgeReferenceRequested = applicationSecurityForgeStoreRoot !== null
    || applicationSecurityForgeInputId !== null;
  if (forgeReferenceRequested && !applicationPackageFile) {
    throw new UwcCliError(
      'application_security_forge_input_unused',
      'cold-job compiler evidence requires an application package',
      2,
    );
  }
  if (forgeReferenceRequested && (typeof applicationSecurityForgeStoreRoot !== 'string'
    || !path.isAbsolute(applicationSecurityForgeStoreRoot)
    || !/^[a-f0-9]{64}$/u.test(applicationSecurityForgeInputId ?? ''))) {
    throw new UwcCliError(
      'application_security_forge_input_incomplete',
      'cold-job compiler evidence requires one application package, absolute forge store, and SHA-256 input ID',
      2,
    );
  }
  if (applicationPackageFile) {
    try {
      const packaged = await readJson(applicationPackageFile);
      if (packaged?.schema !== 'apc-application-dev-action-package.v1') {
        throw new Error('unexpected package schema');
      }
    } catch (error) {
      throw new UwcCliError(
        'application_action_package_unreadable',
        `cold-job application package could not be read: ${error.message}`,
        8,
      );
    }
  }
  if (adapterFiles) {
    if (executeRead === true
      || !adapterFiles.promotion || !adapterFiles.promotionTrust
      || !adapterFiles.currentGraph || !adapterFiles.currentLifecycle) {
      throw new UwcCliError(
        'usage_error',
        'cold-job adapter validation requires all four adapter files and cannot combine with --execute-read',
        2,
      );
    }
    try {
      const [promotion] = await Promise.all([
        readJson(adapterFiles.promotion),
        readJson(adapterFiles.promotionTrust),
        readJson(adapterFiles.currentGraph),
        readJson(adapterFiles.currentLifecycle),
      ]);
      const action = promotion?.body?.verifierVersion
        === applicationActionAdapterPromotionVerifierVersion();
      if (action && !adapterFiles.idempotencyTrust) {
        throw new UwcCliError(
          'idempotency_proof_trust_required',
          'action adapter cold-job requires --idempotency-trust FILE',
          2,
        );
      }
      if (!action && adapterFiles.idempotencyTrust) {
        throw new UwcCliError(
          'idempotency_proof_trust_unused',
          'idempotency proof trust is accepted only for an action adapter promotion',
          2,
        );
      }
      if (adapterFiles.idempotencyTrust) {
        validateIdempotencyProofTrust(await readJson(adapterFiles.idempotencyTrust));
      }
    } catch (error) {
      if (error instanceof UwcCliError) throw error;
      if (error instanceof IdempotencyProofTrustError) {
        throw new UwcCliError(error.code, error.message, 8);
      }
      throw new UwcCliError(
        'adapter_session_artifact_unreadable',
        `cold-job adapter input could not be read: ${error.message}`,
        8,
      );
    }
  }
  try {
    await requestCoordinator({ socketPath: paths.socketPath, command: 'ping', timeoutMs: 300 });
    throw new UwcCliError(
      'authenticated_coordinator_conflict',
      'an existing coordinator cannot receive a credential descriptor; stop it before starting a cold job',
      9,
    );
  } catch (error) {
    if (error instanceof UwcCliError) throw error;
  }
  if (process.env.UWC_CREDENTIAL_REF !== credentialRef || !/^[3-9][0-9]*$/u.test(process.env.UWC_CREDENTIAL_FD ?? '')) {
    throw new UwcCliError('credential_descriptor_unavailable', 'cold-job requires the fixed broker credential descriptor', 8);
  }
  const sourceCredentialFd = Number(process.env.UWC_CREDENTIAL_FD);
  const diagnosticDirectory = path.dirname(paths.socketPath);
  const diagnosticPath = path.join(
    diagnosticDirectory,
    `.apc-auth-bootstrap-${flowId}.stderr`,
  );
  let diagnosticDescriptor;
  try {
    mkdirSync(diagnosticDirectory, { recursive: true, mode: 0o700 });
    diagnosticDescriptor = openSync(diagnosticPath, 'wx', 0o600);
    fchmodSync(diagnosticDescriptor, 0o600);
  } catch (error) {
    if (typeof diagnosticDescriptor === 'number') closeSync(diagnosticDescriptor);
    try {
      unlinkSync(diagnosticPath);
    } catch (cleanupError) {
      if (cleanupError?.code !== 'ENOENT') throw cleanupError;
    }
    throw new UwcCliError(
      'cold_flow_start_failed',
      `cold coordinator bootstrap diagnostics could not be prepared: ${error.message}`,
      9,
    );
  }
  let child;
  try {
    child = spawn(process.execPath, [
      '--disable-warning=ExperimentalWarning',
      fileURLToPath(import.meta.url),
      'service', 'auth-run',
      '--socket', paths.socketPath,
      '--journal', paths.journalPath,
      '--key', paths.keyPath,
      '--flow', flowId,
      '--url', url,
      '--credential', credentialRef,
      '--credential-origin', credentialOrigin,
      ...allowedOrigins.flatMap(origin => ['--auth-origin', origin]),
      '--intent', intent,
      ...(warmSession ? ['--warm-session'] : []),
      ...(reauthentication ? ['--reauthentication'] : []),
      ...Object.entries(typedArguments).flatMap(([name, value]) => ['--set', `${name}=${value}`]),
      ...(executeRead ? ['--execute-read'] : []),
      ...(applicationPackageFile
        ? ['--application-package', applicationPackageFile] : []),
      ...(forgeReferenceRequested ? [
        '--application-security-forge-store', applicationSecurityForgeStoreRoot,
        '--application-security-forge-input', applicationSecurityForgeInputId,
      ] : []),
      ...(adapterFiles ? [
        '--adapter-promotion', adapterFiles.promotion,
        '--promotion-trust', adapterFiles.promotionTrust,
        '--current-graph', adapterFiles.currentGraph,
        '--current-lifecycle', adapterFiles.currentLifecycle,
        ...(adapterFiles.idempotencyTrust
          ? ['--idempotency-trust', adapterFiles.idempotencyTrust] : []),
      ] : []),
    ], {
      cwd: projectRoot,
      detached: true,
      stdio: ['ignore', 'ignore', diagnosticDescriptor, sourceCredentialFd],
      env: {
        PATH: process.env.PATH ?? '/usr/bin:/bin',
        LANG: process.env.LANG ?? 'C.UTF-8',
        TMPDIR: process.env.TMPDIR ?? '/tmp',
        UWC_CREDENTIAL_FD: '3',
        UWC_CREDENTIAL_REF: credentialRef,
        ...(conformanceLoopbackEnabled() ? { APC_CONFORMANCE_LOOPBACK: '1' } : {}),
        ...(process.env.APC_IDENTITY_SLOT_PROBE === 'off' ? { APC_IDENTITY_SLOT_PROBE: 'off' } : {}),
        ...(process.env.APC_REQUEST_OPEN_ARTIFACTS === 'off' ? { APC_REQUEST_OPEN_ARTIFACTS: 'off' } : {}),
      },
    });
  } catch (error) {
    closeSync(diagnosticDescriptor);
    unlinkSync(diagnosticPath);
    throw new UwcCliError(
      'cold_flow_start_failed',
      `cold coordinator process could not be spawned: ${error.message}`,
      9,
    );
  }
  closeSync(diagnosticDescriptor);
  let childClosed = false;
  let childSpawnError = null;
  child.once('error', error => {
    childSpawnError = error;
  });
  child.once('close', () => {
    childClosed = true;
  });
  child.unref();
  let lastError = null;
  try {
    for (let attempt = 0; attempt < 1_200; attempt += 1) {
      await delay(50);
      try {
        const report = await requestCoordinator({
          socketPath: paths.socketPath,
          command: 'auth.status',
          payload: { flowId },
          timeoutMs: 1_000,
        });
        if (report.status !== 'authenticating') {
          return warmSession ? {
            ...report,
            sessionHandle: flowId,
            coordinatorSocket: paths.socketPath,
          } : report;
        }
      } catch (error) {
        lastError = error;
      }
      if (childSpawnError || childClosed) {
        let childErrorBytes = Buffer.alloc(0);
        try {
          childErrorBytes = readColdBootstrapDiagnosticTail(diagnosticPath);
        } catch (error) {
          if (error?.code !== 'ENOENT') childSpawnError ??= error;
        }
        const lines = childErrorBytes.toString('utf8').trim().split('\n').reverse();
        const structured = lines.map((line) => {
          try {
            return JSON.parse(line);
          } catch {
            return null;
          }
        }).find(value => value?.schema === 'uwc-error.v1');
        if (structured) {
          throw new UwcCliError(
            structured.reasonCode ?? 'cold_flow_start_failed',
            structured.message ?? 'cold coordinator bootstrap failed safely',
            structured.reasonCode === 'usage_error' ? 2 : 8,
          );
        }
        throw new UwcCliError(
          'cold_flow_start_failed',
          `cold coordinator bootstrap failed: ${childSpawnError?.message ?? 'child exited'}`,
          9,
        );
      }
    }
    if (warmSession) {
      return {
        schema: 'uwc-auth-flow-status.v1',
        flowId,
        sessionHandle: flowId,
        status: 'bootstrap_pending',
        coordinatorSocket: paths.socketPath,
        reasonCode: 'authenticated_session_bootstrap_pending',
        statusReconciliationRequired: true,
        dispatched: false,
      };
    }
    throw new UwcCliError('cold_flow_start_failed', `cold coordinator did not reach a visible state: ${lastError?.message ?? 'timeout'}`, 9);
  } finally {
    try {
      unlinkSync(diagnosticPath);
    } catch (error) {
      if (error?.code !== 'ENOENT') throw error;
    }
  }
}

async function readMfaFromTerminal() {
  const conformancePipe = conformanceLoopbackEnabled();
  if (!process.stdin.isTTY && !conformancePipe) {
    throw new WebAuthError('mfa_terminal_unavailable', 'MFA requires an attached local terminal');
  }
  if (process.stdin.isTTY) {
    const input = process.stdin;
    const wasRaw = Boolean(input.isRaw);
    const wasPaused = input.isPaused();
    process.stderr.write('APC MFA code: ');
    try {
      input.setRawMode(true);
      input.resume();
      return await new Promise((resolve, reject) => {
        const characters = [];
        const finish = (error, value = '') => {
          input.off('data', onData);
          input.off('end', onEnd);
          input.off('error', onError);
          if (error) reject(error);
          else resolve(value);
        };
        const onEnd = () => finish(new WebAuthError('mfa_terminal_closed', 'MFA terminal closed before input'));
        const onError = () => finish(new WebAuthError('mfa_terminal_failed', 'MFA terminal input failed'));
        const onData = data => {
          const bytes = Buffer.isBuffer(data) ? data : Buffer.from(data);
          for (const byte of bytes) {
            if (byte === 3 || byte === 4) {
              finish(new WebAuthError('mfa_cancelled', 'MFA input was cancelled'));
              return;
            }
            if (byte === 10 || byte === 13) {
              finish(null, characters.join(''));
              return;
            }
            if (byte === 8 || byte === 127) {
              characters.pop();
              continue;
            }
            if (byte >= 32 && byte <= 126 && characters.length < 64) characters.push(String.fromCharCode(byte));
          }
        };
        input.on('data', onData);
        input.once('end', onEnd);
        input.once('error', onError);
      });
    } finally {
      input.setRawMode(wasRaw);
      if (wasPaused) input.pause();
      process.stderr.write('\n');
    }
  }
  const terminal = createInterface({ input: process.stdin, output: process.stderr, terminal: process.stdin.isTTY });
  try {
    return await terminal.question('');
  } finally {
    terminal.close();
  }
}

async function writeExclusiveJson(output, report) {
  if (!output) return;
  try {
    await writeFile(output, `${JSON.stringify(report, null, 2)}\n`, { encoding: 'utf8', flag: 'wx', mode: 0o600 });
  } catch (error) {
    const code = error?.code === 'EEXIST' ? 'output_exists' : 'output_write_failed';
    throw new UwcCliError(code, `could not create output file: ${output}`, 4);
  }
}

async function assertOutputPathAvailable(output) {
  try {
    await stat(output);
  } catch (error) {
    if (error?.code === 'ENOENT') return;
    throw new UwcCliError('output_write_failed', `could not inspect output path: ${output}`, 4);
  }
  throw new UwcCliError('output_exists', `output file already exists: ${output}`, 4);
}

// Stealth challenge-recovery lane (2026-09-20). Builds the isolated Browser
// Kernel public client for the app command's anonymous challenge recovery.
// Returns { stealthClient } or {} — never throws when the lane is simply
// unavailable locally (missing browser binary or playwright-core), so the
// compiler's default behavior is unchanged. The client itself stays
// credential-free and site-neutral.
async function createStealthRecoveryClientOrNull() {
  try {
    // The pinned Chrome for Testing build for this host platform, not only
    // the macOS app bundle; an unpublished platform keeps the lane off.
    const { resolvePinnedChromeExecutable } = await import('./browser-kernel-pinned-browser.mjs');
    const browserExecutablePath = resolvePinnedChromeExecutable({
      root: path.join(process.cwd(), 'work', 'browser-kernel-b0'),
    });
    if (!browserExecutablePath) return {};
    await access(browserExecutablePath);
    const { chromium } = await import('playwright-core');
    const { createStealthPublicClient } = await import('./public-stealth-interaction.mjs');
    const stealthClient = await createStealthPublicClient({
      playwright: { chromium },
      executablePath: browserExecutablePath,
      browserChannel: 'chrome',
    });
    return { stealthClient };
  } catch {
    return {};
  }
}

async function forgeApplicationActionCandidateByproduct({ journal, jobId, output }) {
  try {
    const candidate = compileEvidenceBackedApplicationActionAdapterCandidate({ journal, jobId });
    await writeExclusiveJson(output, candidate);
    return {
      status: 'candidate_forged',
      forgeVersion: candidate.forgeVersion,
      adapterDigest: candidate.adapterDigest,
      candidateDigest: candidate.candidateDigest,
      evidenceRuns: candidate.promotion.completedEvidenceRuns,
      dispatchAuthority: false,
      targetRequests: 0,
      output,
    };
  } catch (error) {
    if (!(error instanceof AdapterCandidateError) && !(error instanceof UwcCliError)) throw error;
    return {
      status: 'typed_gap',
      reasonCode: error.code,
      dispatchAuthority: false,
      targetRequests: 0,
      output: null,
    };
  }
}

async function forgeLifecycleCandidateByproduct({ journal, runId, output }) {
  try {
    const candidate = compileEvidenceBackedAdapterCandidate({ journal, runId });
    await writeExclusiveJson(output, candidate);
    return {
      status: 'candidate_forged',
      forgeVersion: candidate.forgeVersion,
      adapterDigest: candidate.adapterDigest,
      candidateDigest: candidate.candidateDigest,
      evidenceRuns: candidate.promotion.completedEvidenceRuns,
      dispatchAuthority: false,
      targetRequests: 0,
      output,
    };
  } catch (error) {
    if (!(error instanceof AdapterCandidateError) && !(error instanceof UwcCliError)) throw error;
    return {
      status: 'typed_gap',
      reasonCode: error.code,
      dispatchAuthority: false,
      targetRequests: 0,
      output: null,
    };
  }
}

export async function coldCompile({
  url,
  credentialRef,
  credentialOrigin,
  allowedOrigins = [],
  intent,
  arguments: typedArguments = {},
  readMfa = readMfaFromTerminal,
  allowLoopbackHttp = false,
  executeRead = false,
  signer = null,
  journalPath = null,
  warmStoreRoot = null,
  captureDeploymentWitness = false,
  captureDeploymentForgeInput = false,
  stageObserver = null,
  experimentalTaskPlanning = false,
} = {}) {
  if (experimentalTaskPlanning !== false && experimentalTaskPlanning !== true) {
    throw new UwcCliError('app_task_planning_opt_in_required', 'coldCompile requires an explicit boolean task-planning opt-in', 2);
  }
  if (!experimentalTaskPlanning) {
    throw new UwcCliError('app_task_planning_opt_in_required', 'coldCompile task language is quarantined by default', 2);
  }
  rejectFrozenLegacyTaskPath('coldCompile');
  const credential = readBrokerFormCredential(credentialRef);
  let provider;
  let readEngine;
  try {
    let auth;
    try {
      auth = await authenticateRendererless({
        targetUrl: url,
        credentialOrigin,
        allowedOrigins,
        credential,
        readMfa,
        allowLoopbackHttp,
      });
    } catch (error) {
      if (!(error instanceof WebAuthError) || error.code !== 'mfa_factor_selection_required') throw error;
      return {
        schema: 'uwc-mfa-pause.v1',
        product: 'Application Protocol Compiler',
        cli: 'apc',
        version,
        maturity: 'research-preview',
        status: 'mfa_required',
        authentication: error.diagnostic,
        credentialAccess: true,
        credentialReturned: false,
        sessionExported: false,
        dispatched: false,
        targetCodeExecuted: false,
        executableCapability: false,
        claimBoundary: 'MFA factor screen reached by statically compiling a same-origin authentication bundle. No factor selected, target code executed, application operation dispatched, or session exported.',
      };
    }
    const captureDeployment = captureDeploymentWitness || captureDeploymentForgeInput;
    const activeSigner = executeRead || warmStoreRoot || captureDeployment
      ? signer ?? loadOrCreateCapabilitySigner()
      : null;
    provider = new AuthenticatedMediatedSession(auth, {
      accountBinding: brokerAccountBinding(credentialRef, auth.targetOrigin),
      applicationSecurityKeySource: activeSigner,
    });
    const client = new AuthenticatedApplicationClient({
      provider,
      sessionRef: provider.sessionRef,
      targetOrigin: auth.targetOrigin,
    });
    if (executeRead) {
      readEngine = new VerifiedReadEngine({
        signer: activeSigner,
        journalPath,
      });
    }
    let compilation;
    let deploymentForgeInput = null;
    try {
      compilation = warmStoreRoot
        ? await compileWarmApplication({
            url: auth.finalUrl,
            entryLocatorExposure: 'session_private',
            intent,
            arguments: typedArguments,
            storeRoot: warmStoreRoot,
            signer: activeSigner,
            client,
            executeRead,
            readEngine,
            sessionScopeId: provider.sessionScopeId,
            accountBinding: provider.accountBinding,
          })
        : await compileApplication({
            url: auth.finalUrl,
            entryLocatorExposure: 'session_private',
            intent,
            arguments: typedArguments,
            client,
            executeRead,
            readEngine,
            sessionScopeId: provider.sessionScopeId,
            stageObserver,
            ...(captureDeployment ? {
              clientFlowResolver: current => {
                const result = current.compile();
                deploymentForgeInput = {
                  artifacts: current.artifacts,
                  result,
                };
                return result;
              },
            } : {}),
          });
    } catch (error) {
      if (
        !(error instanceof ApplicationCompilerError)
        && !(error instanceof ApplicationSessionClientError)
        && !(error instanceof WebAuthError)
        && !(error instanceof SessionProviderError)
        && !(error instanceof AttemptJournalError)
        && !(error instanceof ReadProofStateError)
        && !(error instanceof ReadCapabilityError)
        && !(error instanceof VerifiedReadEngineError)
        && !(error instanceof CapabilityArtifactError)
        && !(error instanceof WarmApplicationCompilerError)
        && !(error instanceof WarmEvidenceStoreError)
        && !(error instanceof WarmPlanningRecordError)
      ) throw error;
      compilation = {
        schema: 'uwc-authenticated-compilation-refusal.v1',
        status: 'unsupported',
        reasonCode: error.code,
        message: error.message,
        dispatched: false,
        targetCodeExecuted: false,
        executableCapability: false,
      };
    }
    let deploymentWitness = null;
    let deploymentRevalidation = null;
    let authenticatedDeploymentForgeInput = null;
    if (captureDeployment) {
      try {
        if (!deploymentForgeInput || compilation?.schema !== 'uwc-app-compilation.v1') {
          throw new AuthenticatedDeploymentWitnessError(
            'authenticated_deployment_witness_compiler_input_unavailable',
            'authenticated compiler did not expose one bounded client-flow source',
          );
        }
        const seed = captureDeploymentForgeInput
          ? compilation.compilerByproducts?.clientFlowProofReachedSeed?.candidate ?? null
          : null;
        const candidate = compileClientFlowAdapterCandidate({
          artifacts: deploymentForgeInput.artifacts,
          result: deploymentForgeInput.result,
          seed,
        });
        deploymentWitness = compileAuthenticatedDeploymentWitness({
          candidate,
          artifactAcquisitionProvenance: deploymentForgeInput.artifacts.map(artifact => ({
            url: artifact.url,
            locatorExposure: artifact.edgeKind === 'entry-script'
              ? 'session_private'
              : artifact.locatorExposure,
            bodyExposure: artifact.bodyExposure,
            credentialAccess: artifact.publisherStorage?.credentialAccess,
          })),
          applicationOrigin: auth.targetOrigin,
          entryUrl: compilation.acquisition.entry.url,
          entryBodySha256: compilation.acquisition.entry.bodySha256,
          artifactSetSha256: compilation.acquisition.artifactSetSha256,
          causalClosureSha256: sha256(canonicalJson(
            compilation.acquisition.staticArtifactClosure,
          )),
          sessionScopeId: provider.sessionScopeId,
          accountBinding: provider.accountBinding,
          signer: activeSigner,
        });
        if (captureDeploymentForgeInput) {
          const publicAcquisition = await acquireAuthenticatedDeploymentPublicArtifacts({
            witness: deploymentWitness,
            trustedKeyIds: [activeSigner.keyId],
            signer: activeSigner,
          });
          deploymentRevalidation = publicAcquisition.receipt;
          const replay = replayClientFlowAdapterCandidate({
            candidate,
            artifacts: publicAcquisition.artifacts,
            result: deploymentForgeInput.result,
            seed,
          });
          const proposal = compileClientFlowAdapterPromotionProposal({ candidate, replay });
          authenticatedDeploymentForgeInput = compileAuthenticatedDeploymentForgeInput({
            witness: deploymentWitness,
            revalidationReceipt: deploymentRevalidation,
            artifacts: publicAcquisition.artifacts,
            result: deploymentForgeInput.result,
            seed,
            candidate,
            proposal,
            signer: activeSigner,
          });
        }
      } catch (error) {
        if (!(error instanceof AuthenticatedDeploymentWitnessError)
          && !(error instanceof AuthenticatedDeploymentRefetchError)
          && !(error instanceof AuthenticatedDeploymentForgeInputError)
          && !(error instanceof TypeError)) throw error;
        const unavailable = {
          status: 'unavailable',
          reasonCode: error.code ?? 'authenticated_deployment_witness_candidate_unavailable',
          message: error.message,
          targetRequests: 0,
          authority: {
            dispatchAuthority: false,
            capabilityAuthority: false,
            promotionAuthority: false,
            warmInstallationAuthority: false,
            lifecycleAuthority: false,
          },
        };
        if (!deploymentWitness) {
          deploymentWitness = {
            schema: 'apc-authenticated-deployment-witness.v1',
            ...unavailable,
          };
        } else {
          deploymentRevalidation ??= {
            schema: 'apc-authenticated-deployment-revalidation.v1',
            ...unavailable,
          };
          authenticatedDeploymentForgeInput = {
            schema: 'apc-authenticated-deployment-forge-input-envelope.v1',
            ...unavailable,
          };
        }
      }
    }
    return {
      schema: 'uwc-cold-compilation.v1',
      product: 'Application Protocol Compiler',
      cli: 'apc',
      version,
      maturity: 'research-preview',
      status: compilation.status,
      authentication: {
        status: auth.status,
        targetOrigin: auth.targetOrigin,
        credentialOrigin: auth.credentialOrigin,
        requestCount: auth.requestCount,
        cookieCount: auth.cookieNames.length,
        trace: auth.trace,
        targetCodeExecuted: false,
      },
      compilation,
      ...(captureDeployment ? { deploymentWitness } : {}),
      ...(captureDeploymentForgeInput ? {
        deploymentRevalidation,
        authenticatedDeploymentForgeInput,
      } : {}),
      credentialAccess: true,
      credentialReturned: false,
      sessionExported: false,
      dispatched: (compilation.execution?.dispatchCount ?? 0) > 0,
      targetCodeExecuted: false,
      executableCapability: compilation.status === 'verified_read',
      claimBoundary: compilation.status === 'verified_read'
        ? 'APC-owned rendererless authentication, authenticated R18 compilation, signed read capability, one-use durable permit, and verified GET response. No page code, browser, session export, POST, or mutation authority.'
        : 'APC-owned rendererless authentication and authenticated R18 application compilation. No principal proof, application-operation dispatch, or production mutation authority.',
    };
  } finally {
    credential.destroy();
    readEngine?.close();
    await provider?.close();
  }
}

function printResult(result, json) {
  if (json) {
    process.stdout.write(`${JSON.stringify(result)}\n`);
    return;
  }
  if (result.schema === 'uwc-doctor.v1') {
    process.stdout.write(`APC doctor: ${result.status} (${result.evidence.independentAuditChecks} audited checks, score ${result.evidence.score})\n`);
  } else if (result.schema === 'uwc-self-test.v1') {
    process.stdout.write(`APC self-test: ${result.status} (${result.tests} tests, ${result.durationMs} ms)\n`);
  } else if (result.schema === 'uwc-analysis-facts.v1' || result.schema === 'uwc-analysis-facts.v2') {
    const selection = result.semanticDelta ? `; selection=${result.semanticDelta.selection.status}` : '';
    const demand = result.runtimeDemand ? `; web=${result.runtimeDemand.summary.web}; unresolved=${result.runtimeDemand.summary.unresolved}` : '';
    process.stdout.write(`APC analysis: ${result.status}; modules=${result.facts.normalization.modules.length}; graphFiles=${result.facts.callGraph.files.length}${selection}${demand}; dispatched=false\n`);
  } else if (result.schema === 'uwc-url-compilation.v1') {
    process.stdout.write(`APC compile: ${result.status}; artifacts=${result.acquisition.artifacts.length}; selection=${result.selection.status}; dispatched=false\n`);
  } else if (result.schema === 'uwc-cold-compilation.v1') {
    const artifacts = result.compilation.acquisition?.artifacts.length ?? 0;
    process.stdout.write(`APC cold compile: ${result.status}; auth=${result.authentication.status}; artifacts=${artifacts}; dispatched=false\n`);
  } else if (result.schema === 'uwc-mfa-pause.v1') {
    process.stdout.write(`APC MFA pause: factor screen reached; factors=${result.authentication.factorCount}; dispatched=false\n`);
  } else if (result.schema === 'apc-authenticated-deployment-revalidation-result.v1') {
    process.stdout.write(`APC deployment revalidation: ${result.status}; artifacts=${result.artifactCount}; requests=${result.targetRequests}; credentials=false; dispatched=false; output=${result.output}\n`);
  } else if (result.schema === 'apc-authenticated-client-flow-lifecycle-motif-cli-result.v1') {
    process.stdout.write(`APC lifecycle discovery: ${result.status}; candidates=${result.candidateCount}; obligations=${result.proofObligationCount}; requests=0; dispatched=false; output=${result.output}\n`);
  } else if (result.schema === 'apc-authenticated-client-flow-lifecycle-baseline-cli-result.v1') {
    process.stdout.write(`APC lifecycle baseline: ${result.status}; reads=${result.targetRequests}; mutations=0; topology=${result.topologyCompiled}; authority=false; output=${result.output}\n`);
  } else if (result.schema === 'uwc-public-interaction.v1') {
    process.stdout.write(`APC public: ${result.status}; method=${result.dispatch.method}; response=${result.response.status}; dispatched=true; credentials=false\n`);
  } else if (result.schema === 'uwc-public-protocol-derivation.v1') {
    process.stdout.write(`APC derive: ${result.status}; method=${result.capability.operation.method}; artifacts=${result.acquisition.selectedArtifacts.length}; dispatched=false\n`);
  } else if (result.schema === 'apc-public-protocol-refinement.v1') {
    process.stdout.write(`APC refine: ${result.status}; exact-eliminations=${result.exactInstanceEliminations}; template-eliminations=${result.operationTemplateEliminations}; dispatched=false${result.output ? `; output=${result.output}` : ''}\n`);
  } else if (result.schema === 'uwc-app-compilation.v1') {
    const operations = result.proposal?.operations.length ?? 0;
    const executed = result.execution?.steps.length ?? 0;
    process.stdout.write(`APC app: ${result.status}; artifacts=${result.acquisition.artifacts.length}; indexed=${result.index.operationCount}; selected=${operations}; executed=${executed}; credentials=false\n`);
  } else if (result.schema === 'apc-dev-execution.v1') {
    process.stdout.write(`APC dev: ${result.status}; tier=${result.dev.tier}; dispatched=${result.dispatched}; mutations=${result.mutationDispatchCount}\n`);
  } else if (result.schema === 'apc-operation-graph-compile-result.v1') {
    process.stdout.write(`APC graph: ${result.status}; nodes=${result.nodeCount}; effects=${result.effectCount}; resources=${result.resourceCount}; dispatched=false${result.output ? `; output=${result.output}` : ''}\n`);
  } else if (result.schema === 'apc-api-description-graph-result.v1') {
    process.stdout.write(`APC API graph: ${result.status}; operations=${result.selectedOperations.length}; dispatched=false; output=${result.output}\n`);
  } else if (result.schema === 'apc-api-description-inspection-result.v1') {
    process.stdout.write(`APC API inspection: ${result.status}; executable=${result.operationCount}; claims=${result.claimCount}; references=${result.externalDocumentCount}; dispatched=false; output=${result.output}\n`);
  } else if (result.schema === 'apc-operation-graph-read-result.v1') {
    process.stdout.write(`APC graph read: ${result.status}; steps=${result.execution.steps.length}; dispatches=${result.execution.dispatchCount}; replays=${result.execution.replayCount}${result.output ? `; output=${result.output}` : ''}\n`);
  } else if (result.schema === 'apc-idempotency-certification-result.v1') {
    process.stdout.write(`APC idempotency certification: ${result.status}; proof=${result.proofId}; dispatches=${result.dispatchCount}; effects<=${result.maximumObservedEffects}; automaticRedispatch=false\n`);
  } else if (result.schema === 'apc-idempotency-proof-result.v1') {
    process.stdout.write(`APC idempotency: ${result.status}; proof=${result.proofId}; dispatched=false${result.output ? `; output=${result.output}` : ''}\n`);
  } else if (result.schema === 'uwc-service-status.v1' || result.schema === 'uwc-coordinator-shutdown.v1') {
    process.stdout.write(`APC service: ${result.status}${result.socketPath ? `; socket=${result.socketPath}` : ''}\n`);
  } else if (result.schema === 'apc-browser-kernel-product-flow.v1'
    || result.schema === 'apc-browser-kernel-product-flow-status.v1') {
    process.stdout.write(
      `APC login ${result.flowId}: ${result.status ?? result.state}`
      + `${Array.isArray(result.factors) ? `; factors=${result.factors.join(',')}` : ''}`
      + `; credential-dispatches=${result.credentialDispatches ?? (result.dispatched === true ? 1 : 0)}`
      + `; factor-dispatches=${result.factorDispatches ?? 0}`
      + `; browser-authority=false\n`,
    );
  } else if (result.status === 'closed' && typeof result.flowId === 'string') {
    process.stdout.write(`APC login ${result.flowId}: closed; browser-authority=false\n`);
  } else if (result.schema === 'uwc-job-status.v1') {
    process.stdout.write(`APC job ${result.jobId}: ${result.status}; dispatched=${result.dispatched === true}\n`);
  } else if (result.schema === 'apc-authenticated-session-operation.v1') {
    const nestedStatus = result.result?.compilation?.status ?? result.result?.status ?? null;
    const dispatchKnown = typeof result.dispatched === 'boolean'
      || typeof result.result?.dispatched === 'boolean'
      || Number.isSafeInteger(result.result?.compilation?.execution?.dispatchCount);
    const dispatched = result.dispatched === true
      || result.result?.dispatched === true
      || (result.result?.compilation?.execution?.dispatchCount ?? 0) > 0;
    process.stdout.write(
      `APC session ${result.sessionHandle}; operation=${result.operationId}; status=${result.status}`
      + `${nestedStatus ? `; result=${nestedStatus}` : ''}; dispatched=${dispatchKnown ? dispatched : 'unknown'}`
      + `${result.resultConsumption ? `; consumed=${result.resultConsumption.acknowledged === true}` : ''}\n`,
    );
    if (result.resultConsumption?.receipt) {
      process.stdout.write(`Result consumption receipt: ${JSON.stringify(result.resultConsumption.receipt)}\n`);
    }
  } else if (result.schema === 'apc-authenticated-session-operation-ack.v1') {
    process.stdout.write(
      `APC session ${result.sessionHandle}; operation=${result.operationId}; acknowledgement=${result.status}\n`,
    );
  } else if (result.schema === 'uwc-auth-flow-status.v1') {
    process.stdout.write(`APC auth ${result.flowId}: ${result.status}; dispatched=${result.dispatched === true}\n`);
  } else {
    process.stdout.write(`APC decision: ${result.status}; dispatched=false${result.output ? `; output=${result.output}` : ''}\n`);
  }
}

export async function runCli(argv = process.argv.slice(2)) {
  if (argv.length === 0 || argv[0] === '--help' || argv[0] === '-h') {
    process.stdout.write(helpText());
    return 0;
  }
  if (argv[0] === '--version') {
    const { version: packageVersion } = JSON.parse(
      readFileSync(new URL('../package.json', import.meta.url), 'utf8'),
    );
    process.stdout.write(`apc ${packageVersion}\n`);
    return 0;
  }
  const command = argv[0];
  if (command === 'doctor') {
    const parsed = parseFlags(argv.slice(1), new Set(['--json']));
    const report = await doctorReport();
    printResult(report, parsed.switches.has('--json'));
    return report.status === 'passed' ? 0 : 5;
  }
  if (command === 'decide') {
    const parsed = parseFlags(argv.slice(1), new Set(['--state', '--output', '--json']));
    const stateFile = parsed.values['--state'];
    if (!stateFile) throw new UwcCliError('usage_error', 'decide requires --state FILE', 2);
    const report = await decideFromState(stateFile, parsed.values['--output'] ?? null);
    printResult(report, parsed.switches.has('--json'));
    return 0;
  }
  if (command === 'deployment') {
    if (argv[1] !== 'revalidate') {
      throw new UwcCliError('usage_error', 'deployment requires revalidate', 2);
    }
    const parsed = parseFlags(
      argv.slice(2),
      new Set(['--witness', '--output', '--key', '--json']),
    );
    const witnessFile = parsed.values['--witness'];
    const output = parsed.values['--output'] ? path.resolve(parsed.values['--output']) : null;
    if (!witnessFile || !output) {
      throw new UwcCliError(
        'usage_error',
        'deployment revalidate requires --witness FILE --output FILE',
        2,
      );
    }
    await assertOutputPathAvailable(output);
    const signer = loadOrCreateCapabilitySigner(parsed.values['--key']
      ? path.resolve(parsed.values['--key'])
      : defaultCapabilityKeyPath());
    let witness;
    try {
      witness = await readJson(path.resolve(witnessFile));
    } catch (error) {
      throw new UwcCliError(
        'authenticated_deployment_witness_unreadable',
        `could not read authenticated deployment witness: ${error.message}`,
        4,
      );
    }
    let receipt;
    try {
      receipt = await revalidateAuthenticatedDeploymentArtifacts({
        witness,
        trustedKeyIds: [signer.keyId],
        signer,
      });
    } catch (error) {
      if (error instanceof AuthenticatedDeploymentRefetchError
        || error instanceof AuthenticatedDeploymentWitnessError) {
        throw new UwcCliError(error.code, error.message, 12);
      }
      throw error;
    }
    await writeExclusiveJson(output, receipt);
    const report = {
      schema: 'apc-authenticated-deployment-revalidation-result.v1',
      product: 'Application Protocol Compiler',
      cli: 'apc',
      version,
      maturity: 'research-preview',
      status: receipt.status,
      sourceWitnessSha256: receipt.sourceWitnessSha256,
      receiptSha256: receipt.receiptSha256,
      artifactCount: receipt.targetRequests,
      targetRequests: receipt.targetRequests,
      credentialAccess: false,
      targetCodeExecuted: false,
      dispatched: false,
      authority: receipt.authority,
      output,
    };
    printResult(report, parsed.switches.has('--json'));
    return 0;
  }
  if (command === 'analyze') {
    const parsed = parseFlags(argv.slice(1), new Set(['--bundle', '--entry', '--intent', '--output', '--json']));
    const bundle = parsed.values['--bundle'];
    if (!bundle) throw new UwcCliError('usage_error', 'analyze requires --bundle FILE', 2);
    if (parsed.values['--entry'] && parsed.values['--intent']) {
      throw new UwcCliError('usage_error', 'analyze accepts --intent or --entry, not both', 2);
    }
    let report;
    try {
      report = await analyzeBundle(bundle, {
        entry: parsed.values['--entry'] ?? null,
        intent: parsed.values['--intent'] ?? null,
      });
    } catch (error) {
      if (error instanceof ComponentAnalysisError) throw new UwcCliError(error.code, error.message, 6);
      throw error;
    }
    const output = parsed.values['--output'] ?? null;
    if (output) {
      try {
        await writeFile(output, `${JSON.stringify(report, null, 2)}\n`, { encoding: 'utf8', flag: 'wx', mode: 0o600 });
      } catch (error) {
        const code = error?.code === 'EEXIST' ? 'output_exists' : 'output_write_failed';
        throw new UwcCliError(code, `could not create output file: ${output}`, 4);
      }
    }
    printResult({ ...report, output: output ? path.resolve(output) : null }, parsed.switches.has('--json'));
    return 0;
  }
  if (command === 'demand') {
    const parsed = parseFlags(argv.slice(1), new Set(['--bundle', '--output', '--json']));
    const bundle = parsed.values['--bundle'];
    if (!bundle) throw new UwcCliError('usage_error', 'demand requires --bundle FILE', 2);
    let report;
    try {
      report = await analyzeBundle(bundle, { includeRuntimeDemand: true });
    } catch (error) {
      if (error instanceof ComponentAnalysisError) throw new UwcCliError(error.code, error.message, 6);
      throw error;
    }
    const output = parsed.values['--output'] ?? null;
    await writeExclusiveJson(output, report);
    printResult({ ...report, output: output ? path.resolve(output) : null }, parsed.switches.has('--json'));
    return 0;
  }
  if (command === 'compile') {
    const parsed = parseFlags(
      argv.slice(1),
      new Set(['--url', '--session', '--intent', '--set', '--output', '--json', '--experimental-task-planning']),
      new Set(['--set']),
      new Set(['--json', '--experimental-task-planning']),
    );
    const url = parsed.values['--url'];
    const sessionRef = parsed.values['--session'];
    const intent = parsed.values['--intent'];
    if (!url || !sessionRef || !intent) {
      throw new UwcCliError('usage_error', 'compile requires --url URL --session HANDLE --intent TEXT', 2);
    }
    requireExperimentalTaskPlanning(parsed, 'compile');
    let report;
    try {
      report = await compileUrl(url, {
        sessionRef,
        intent,
        arguments: parseTypedArguments(parsed.values['--set']),
      });
    } catch (error) {
      if (error instanceof UrlCompilationError || error instanceof SessionProviderError || error instanceof AttemptJournalError) {
        throw new UwcCliError(error.code, error.message, 7);
      }
      throw error;
    }
    const output = parsed.values['--output'] ?? null;
    if (output) {
      try {
        await writeFile(output, `${JSON.stringify(report, null, 2)}\n`, { encoding: 'utf8', flag: 'wx', mode: 0o600 });
      } catch (error) {
        const code = error?.code === 'EEXIST' ? 'output_exists' : 'output_write_failed';
        throw new UwcCliError(code, `could not create output file: ${output}`, 4);
      }
    }
    printResult({ ...report, output: output ? path.resolve(output) : null }, parsed.switches.has('--json'));
    return 0;
  }
  if (command === 'app') {
    const parsed = parseFlags(
      argv.slice(1),
      new Set([
        '--url', '--operation', '--intent', '--set', '--execute-read', '--dev-execute', '--graph-output',
        '--api-description', '--api-selection',
        '--candidate-output', '--lifecycle-output', '--forge-store', '--warm-store',
        '--reliability-mode', '--reliability-evidence', '--reliability-trace',
        '--journal', '--key', '--output', '--json', '--experimental-task-planning',
        '--committed-request', '--socket',
      ]),
      new Set(['--set']),
      new Set(['--json', '--execute-read', '--experimental-task-planning']),
    );
    if (Object.hasOwn(parsed.values, '--committed-request')) {
      const allowed = ['--committed-request', '--socket', '--operation', '--set'];
      const executeRead = parsed.switches.has('--execute-read');
      const operationId = parsed.values['--operation'] ?? null;
      if (!parsed.values['--socket'] || Object.keys(parsed.values).some(key => !allowed.includes(key))
        || [...parsed.switches].some(key => !['--json', '--execute-read'].includes(key))
        || executeRead !== (operationId !== null) || !executeRead && parsed.values['--set']) {
        throw new UwcCliError('usage_error', 'committed app requires the original request and explicit socket; choose discovery or --operation with --execute-read and named string arguments', 2);
      }
      let report;
      try {
        report = await runBrowserKernelCommittedApplicationCommand({
          requestPath: path.resolve(parsed.values['--committed-request']),
          socketPath: path.resolve(parsed.values['--socket']), operationId,
          arguments: parseCommittedApplicationArguments(parsed.values['--set']), executeRead,
        });
      } catch (error) {
        if (error instanceof BrowserKernelCommittedLoginClientError) {
          throw new UwcCliError(error.code, error.message,
            error.code === 'browser_kernel_committed_login_request_invalid' ? 2 : 9);
        }
        throw error;
      }
      printResult(report, parsed.switches.has('--json'));
      return ['verified_read', 'catalog_discovered'].includes(report.status) ? 0 : 9;
    }
    if (Object.hasOwn(parsed.values, '--socket')) throw new UwcCliError('usage_error', 'app --socket requires --committed-request', 2);
    let reliabilityMode = null;
    if ((parsed.values['--reliability-trace'] || parsed.values['--reliability-evidence'])
      && !parsed.values['--reliability-mode']) {
      throw new UwcCliError(
        'usage_error',
        '--reliability-evidence and --reliability-trace require an explicit --reliability-mode',
        2,
      );
    }
    if (parsed.values['--reliability-mode']) {
      try {
        reliabilityMode = normalizeReliabilityMode(parsed.values['--reliability-mode']);
      } catch (error) {
        if (error instanceof ReliabilityRuntimeError) {
          throw new UwcCliError(error.code, error.message, 2);
        }
        throw error;
      }
    }
    let devManifest = null;
    if (parsed.values['--dev-execute']) {
      rejectFrozenLegacyTaskPath('app --dev-execute');
      if (parsed.values['--url'] || parsed.values['--operation'] || parsed.values['--intent'] || parsed.values['--set']
        || parsed.values['--api-description'] || parsed.values['--api-selection']
        || parsed.values['--graph-output'] || parsed.values['--lifecycle-output']
        || parsed.values['--warm-store']
        || parsed.values['--reliability-mode'] || parsed.values['--reliability-evidence']
        || parsed.values['--reliability-trace']
        || parsed.values['--journal'] || parsed.values['--key']
        || parsed.switches.has('--execute-read') || parsed.switches.has('--experimental-task-planning')) {
        throw new UwcCliError('usage_error', 'app --dev-execute takes URL, intent, arguments, and read authority only from the manifest', 2);
      }
      try {
        devManifest = await readJson(path.resolve(parsed.values['--dev-execute']));
      } catch (error) {
        throw new UwcCliError('dev_manifest_read_failed', `could not read dev action manifest: ${error.message}`, 4);
      }
    }
    const url = devManifest?.target?.entryUrl ?? parsed.values['--url'];
    const operationId = parsed.values['--operation'] ?? null;
    const experimentalTaskPlanning = parsed.switches.has('--experimental-task-planning');
    const intent = devManifest?.action?.intent ?? parsed.values['--intent'];
    if (!url) throw new UwcCliError('usage_error', 'app requires --url HTTPS_URL, or --dev-execute MANIFEST', 2);
    if (!devManifest && operationId !== null && !/^apc-operation:[a-f0-9]{64}$/u.test(operationId)) {
      throw new UwcCliError('app_operation_id_invalid', 'app --operation must be a current discovered operation identifier', 2);
    }
    if (!devManifest && experimentalTaskPlanning && (!intent || operationId)) {
      throw new UwcCliError('usage_error', 'app --experimental-task-planning requires --intent TEXT and cannot combine --operation', 2);
    }
    if (!devManifest && !experimentalTaskPlanning && intent) {
      throw new UwcCliError('app_task_planning_opt_in_required', 'app --intent requires --experimental-task-planning', 2);
    }
    if ((parsed.values['--candidate-output'] || parsed.values['--forge-store'])
      && (parsed.values['--dev-execute'] || parsed.values['--warm-store'])) {
      throw new UwcCliError(
        'usage_error',
        'app --candidate-output and --forge-store are available only on the explicit cold application compiler path',
        2,
      );
    }
    if (parsed.values['--lifecycle-output']
      && (parsed.values['--dev-execute'] || parsed.values['--warm-store'])) {
      throw new UwcCliError(
        'usage_error',
        'app --lifecycle-output is available only on the explicit cold application compiler path',
        2,
      );
    }
    const apiDescriptionUrl = parsed.values['--api-description'] ?? null;
    const apiSelectionFile = parsed.values['--api-selection'] ?? null;
    if ((apiDescriptionUrl === null) !== (apiSelectionFile === null)
      || apiDescriptionUrl && parsed.values['--warm-store']) {
      throw new UwcCliError(
        'usage_error',
        '--api-description and --api-selection must be provided together on the explicit cold application compiler path',
        2,
      );
    }
    if (reliabilityMode && apiDescriptionUrl) {
      throw new UwcCliError(
        'reliability_mode_conflict',
        'reliability-mode v1 does not admit semantic API-description input; run the existing description path without a mode label',
        2,
      );
    }
    if (reliabilityMode === RELIABILITY_MODES.PURE_COLD
      && parsed.values['--warm-store']) {
      throw new UwcCliError(
        'reliability_mode_conflict',
        'pure-cold forbids warm planning',
        2,
      );
    }
    if (reliabilityMode === RELIABILITY_MODES.ASSISTED_EVIDENCE
      && parsed.values['--warm-store']) {
      throw new UwcCliError(
        'reliability_mode_conflict',
        'assisted-evidence measures cold compilation plus optional evidence and forbids warm planning',
        2,
      );
    }
    if (reliabilityMode === RELIABILITY_MODES.FAST_WARM
      && !parsed.values['--warm-store']) {
      throw new UwcCliError(
        'reliability_mode_conflict',
        'fast-warm requires --warm-store',
        2,
      );
    }
    if (reliabilityMode === RELIABILITY_MODES.MAX_RELIABILITY
      && (!parsed.values['--warm-store'] || !parsed.switches.has('--execute-read'))) {
      throw new UwcCliError(
        'reliability_mode_conflict',
        'max-reliability requires --warm-store and --execute-read',
        2,
      );
    }
    let reliabilityEvidence = [];
    if (parsed.values['--reliability-evidence']) {
      if (![RELIABILITY_MODES.ASSISTED_EVIDENCE, RELIABILITY_MODES.MAX_RELIABILITY]
        .includes(reliabilityMode)) {
        throw new UwcCliError(
          'reliability_mode_conflict',
          '--reliability-evidence is permitted only in assisted-evidence or max-reliability mode',
          2,
        );
      }
      let evidenceFile;
      try {
        evidenceFile = await readJson(path.resolve(parsed.values['--reliability-evidence']));
      } catch (error) {
        throw new UwcCliError(
          'reliability_evidence_read_failed',
          `could not read reliability evidence: ${error.message}`,
          4,
        );
      }
      if (!evidenceFile || typeof evidenceFile !== 'object' || Array.isArray(evidenceFile)
        || canonicalJson(Object.keys(evidenceFile).sort())
          !== canonicalJson(['records', 'schema'].sort())
        || evidenceFile.schema !== 'apc-optional-evidence-audits.v1') {
        throw new UwcCliError(
          'reliability_evidence_invalid',
          'reliability evidence must use the fixed apc-optional-evidence-audits.v1 audit-only envelope',
          2,
        );
      }
      try {
        reliabilityEvidence = normalizeOptionalEvidenceAudits(evidenceFile.records);
      } catch (error) {
        if (error instanceof ReliabilityRuntimeError) {
          throw new UwcCliError(error.code, error.message, 2);
        }
        throw error;
      }
    }
    let apiDescriptionResolution = null;
    if (apiSelectionFile) {
      let selection;
      try {
        selection = await readJson(path.resolve(apiSelectionFile));
      } catch (error) {
        throw new UwcCliError('api_selection_read_failed', `could not read API selection: ${error.message}`, 4);
      }
      if (!selection || typeof selection !== 'object' || Array.isArray(selection)
        || canonicalJson(Object.keys(selection).sort())
          !== canonicalJson(['rootSha256', 'schema', 'selectors'].sort())
        || selection.schema !== 'apc-app-api-description-selection.v1'
        || !/^[a-f0-9]{64}$/u.test(selection.rootSha256 ?? '')
        || !Array.isArray(selection.selectors) || selection.selectors.length < 1
        || selection.selectors.length > 16) {
        throw new UwcCliError('api_selection_invalid', 'app API selection has an invalid fixed shape', 2);
      }
      apiDescriptionResolution = {
        url: apiDescriptionUrl,
        rootSha256: selection.rootSha256,
        selectors: selection.selectors,
      };
    }
    const output = parsed.values['--output'] ? path.resolve(parsed.values['--output']) : null;
    const graphOutput = parsed.values['--graph-output'] ? path.resolve(parsed.values['--graph-output']) : null;
    const candidateOutput = parsed.values['--candidate-output']
      ? path.resolve(parsed.values['--candidate-output']) : null;
    const lifecycleOutput = parsed.values['--lifecycle-output']
      ? path.resolve(parsed.values['--lifecycle-output']) : null;
    const reliabilityTraceOutput = parsed.values['--reliability-trace']
      ? path.resolve(parsed.values['--reliability-trace']) : null;
    const forgeStoreRoot = parsed.values['--forge-store']
      ? path.resolve(parsed.values['--forge-store']) : null;
    if (new Set([
      output, graphOutput, candidateOutput, lifecycleOutput, reliabilityTraceOutput,
    ].filter(Boolean)).size
      !== [
        output, graphOutput, candidateOutput, lifecycleOutput, reliabilityTraceOutput,
      ].filter(Boolean).length) {
      throw new UwcCliError(
        'usage_error',
        'all output and reliability-trace files must be different',
        2,
      );
    }
    if (output) await assertOutputPathAvailable(output);
    if (graphOutput) await assertOutputPathAvailable(graphOutput);
    if (candidateOutput) await assertOutputPathAvailable(candidateOutput);
    if (lifecycleOutput) await assertOutputPathAvailable(lifecycleOutput);
    if (reliabilityTraceOutput) await assertOutputPathAvailable(reliabilityTraceOutput);
    const typedArguments = devManifest?.action?.arguments ?? parseTypedArguments(parsed.values['--set']);
    let report;
    let compiledGraph = null;
    let candidateReport = null;
    let forgeInput = null;
    let forgeInputStoreReceipt = null;
    let readEngine = null;
    const reliabilityCompilerStages = [];
    const warmStore = parsed.values['--warm-store']
      ? path.resolve(parsed.values['--warm-store'])
      : null;
    try {
      const capabilitySigner = parsed.switches.has('--execute-read') || devManifest || warmStore
        || forgeStoreRoot
        ? loadOrCreateCapabilitySigner(parsed.values['--key']
          ? path.resolve(parsed.values['--key'])
          : defaultCapabilityKeyPath())
        : null;
      if (parsed.switches.has('--execute-read') || devManifest) {
        readEngine = new VerifiedReadEngine({
          signer: capabilitySigner,
          journalPath: parsed.values['--journal']
            ? path.resolve(parsed.values['--journal'])
            : null,
        });
      }
      report = devManifest
        ? await executeDevReadManifest({ manifest: devManifest, readEngine })
        : warmStore
          ? await compileWarmApplication({
              url,
              operationId,
              experimentalTaskPlanning,
              ...(experimentalTaskPlanning ? { intent } : {}),
              arguments: typedArguments,
              storeRoot: warmStore,
              signer: capabilitySigner,
              executeRead: parsed.switches.has('--execute-read'),
              readEngine,
            })
          : await compileApplication({
              url,
              operationId,
              experimentalTaskPlanning,
              ...(experimentalTaskPlanning ? { intent } : {}),
              arguments: typedArguments,
              apiDescriptionResolution,
              executeRead: parsed.switches.has('--execute-read'),
              readEngine,
              // Anonymous challenge recovery (2026-09-20): the app command
              // supplies the isolated Browser Kernel public lane for exactly
              // one bounded entry retry when the default transport measures a
              // cf-mitigated challenge. The lane stays opt-in per call and is
              // built only when the pinned stealth runtime is available.
              ...(await createStealthRecoveryClientOrNull()),
              ...(reliabilityMode ? {
                stageObserver: event => reliabilityCompilerStages.push({
                  compilerPass: 'cold_compile',
                  ...event,
                }),
              } : {}),
              ...(candidateOutput || forgeStoreRoot ? {
                clientFlowResolver: current => {
                  const result = current.compile();
                  forgeInput = {
                    artifacts: current.artifacts,
                    result,
                    compile: current.compile,
                    storageDisposition: current.storageDisposition,
                  };
                  return result;
                },
              } : {}),
            });
      if (graphOutput) {
        if (!report.proposal) {
          throw new ApplicationGraphBridgeError(
            'application_graph_proposal_unavailable',
            'application compilation did not produce a graph-ready proposal',
          );
        }
        compiledGraph = compileApplicationProposalGraph({
          proposal: report.proposal,
          accountBinding: {
            kind: 'public_credential_free',
            opaqueId: `public:${report.proposal.destinationOrigin}`,
          },
          arguments: typedArguments,
        });
      }
      if (candidateOutput || forgeStoreRoot) {
        try {
          if (!forgeInput) throw new TypeError('application compiler did not expose a forge input');
          const seed = report.compilerByproducts?.clientFlowProofReachedSeed?.candidate ?? null;
          const candidate = compileClientFlowAdapterCandidate({
            artifacts: forgeInput.artifacts,
            result: forgeInput.result,
            seed,
          });
          const replay = replayClientFlowAdapterCandidate({
            candidate,
            artifacts: forgeInput.artifacts,
            result: forgeInput.compile(),
            seed,
          });
          const proposal = compileClientFlowAdapterPromotionProposal({ candidate, replay });
          candidateReport = {
            schema: 'apc-client-flow-adapter-forge-result.v1',
            status: 'cold_oracle_verified_candidate',
            candidate,
            replay,
            proposal,
            targetRequests: 0,
            dispatchAuthority: false,
          };
          if (forgeStoreRoot) {
            const envelope = compileClientFlowForgeInput({
              applicationOrigin: new URL(report.acquisition.entry.url).origin,
              artifacts: forgeInput.artifacts,
              result: forgeInput.result,
              seed,
              candidate,
              proposal,
              storageDisposition: forgeInput.storageDisposition,
              signer: capabilitySigner,
            });
            const forgeStore = new ClientFlowForgeInputStore(forgeStoreRoot);
            forgeInputStoreReceipt = await forgeStore.put(envelope, {
              trustedKeyIds: [capabilitySigner.keyId],
            });
          }
        } catch (error) {
          if (error instanceof TypeError || error instanceof ClientFlowForgeInputStoreError) {
            throw new UwcCliError(
              error.code ?? 'client_flow_adapter_forge_failed',
              error.message,
              12,
            );
          }
          throw error;
        }
      }
    } catch (error) {
      if (error instanceof ApplicationCompilerError
        || error instanceof ApplicationGraphBridgeError
        || error instanceof OperationGraphError
        || error instanceof PublicInteractionError
        || error instanceof ReadProofStateError
        || error instanceof ReadCapabilityError
        || error instanceof VerifiedReadEngineError
        || error instanceof CapabilityArtifactError
        || error instanceof AttemptJournalError
        || error instanceof DevActionManifestError
        || error instanceof WarmApplicationCompilerError
        || error instanceof WarmEvidenceStoreError
        || error instanceof WarmPlanningRecordError
        || error instanceof ClientFlowForgeInputStoreError) {
        let reliabilityFailureTrace = null;
        let reliabilityTraceEmissionFailure = null;
        if (reliabilityMode) {
          try {
            reliabilityFailureTrace = buildReliabilityTrace({
              mode: reliabilityMode,
              report: {
                status: 'failed',
                reasonCode: error.code,
                ...(warmStore ? {
                  warmReuse: {
                    status: 'warm_planning_unavailable',
                    reasonCode: error.code,
                    metrics: { casHits: 0, coldFallbacks: 0, changedBodies: 0 },
                    planningAuthorityReused: false,
                    executionCapabilityReused: false,
                    executionPermitReused: false,
                    compilerStageAttribution: {
                      semanticAuthority: false,
                      events: [],
                    },
                  },
                } : {}),
              },
              optionalEvidence: reliabilityEvidence,
              compilerStageEvents: warmStore ? null : reliabilityCompilerStages,
            });
            await writeExclusiveJson(reliabilityTraceOutput, reliabilityFailureTrace);
          } catch (traceError) {
            reliabilityTraceEmissionFailure = traceError instanceof ReliabilityRuntimeError
              ? traceError.code
              : traceError instanceof UwcCliError
                ? traceError.code
                : 'reliability_trace_emission_failed';
          }
        }
        const diagnostic = error.diagnostic || reliabilityFailureTrace
          || reliabilityTraceEmissionFailure ? {
          ...(error.diagnostic ? { cause: error.diagnostic } : {}),
          ...(reliabilityFailureTrace ? { reliability: reliabilityFailureTrace } : {}),
          ...(reliabilityTraceEmissionFailure ? {
            reliabilityTraceEmissionFailure,
          } : {}),
        } : null;
        throw new UwcCliError(error.code, error.message, 12, diagnostic);
      }
      throw error;
    } finally {
      readEngine?.close();
    }
    if (reliabilityMode) {
      try {
        report = {
          ...report,
          reliability: buildReliabilityTrace({
            mode: reliabilityMode,
            report,
            optionalEvidence: reliabilityEvidence,
            compilerStageEvents: report.warmReuse
              ? null : reliabilityCompilerStages,
          }),
        };
      } catch (error) {
        if (error instanceof ReliabilityRuntimeError) {
          throw new UwcCliError(error.code, error.message, 12);
        }
        throw error;
      }
    }
    let lifecycleCandidate = null;
    if (lifecycleOutput) {
      lifecycleCandidate = report.compilerByproducts?.publisherSdkLifecycle?.candidate ?? null;
      if (!lifecycleCandidate) {
        throw new UwcCliError(
          report.compilerByproducts?.publisherSdkLifecycle?.reasonCodes?.[0]
            ?? 'publisher_sdk_lifecycle_unavailable',
          'application compilation did not prove one reversible publisher SDK lifecycle',
          12,
        );
      }
    }
    await writeExclusiveJson(output, report);
    await writeExclusiveJson(graphOutput, compiledGraph);
    await writeExclusiveJson(candidateOutput, candidateReport);
    await writeExclusiveJson(lifecycleOutput, lifecycleCandidate);
    await writeExclusiveJson(reliabilityTraceOutput, report.reliability ?? null);
    printResult({
      ...report,
      output: output ? path.resolve(output) : null,
      candidateOutput: candidateOutput ? path.resolve(candidateOutput) : null,
      lifecycleOutput: lifecycleOutput ? path.resolve(lifecycleOutput) : null,
      reliabilityTraceOutput: reliabilityTraceOutput
        ? path.resolve(reliabilityTraceOutput) : null,
      forgeInputStore: forgeStoreRoot,
      forgeInput: forgeInputStoreReceipt,
    }, parsed.switches.has('--json'));
    return report.status === 'unsupported' ? 12 : 0;
  }
  if (command === 'public') {
    const parsed = parseFlags(
      argv.slice(1),
      new Set(['--url', '--intent', '--set', '--output', '--json', '--experimental-task-planning']),
      new Set(['--set']),
      new Set(['--json', '--experimental-task-planning']),
    );
    const url = parsed.values['--url'];
    const intent = parsed.values['--intent'];
    if (!url || !intent || !parsed.values['--set']?.length) {
      throw new UwcCliError('usage_error', 'public requires --url HTTPS_URL --intent TEXT --set name=value', 2);
    }
    requireExperimentalTaskPlanning(parsed, 'public');
    let report;
    try {
      report = await runPublicInteraction({
        url,
        intent,
        arguments: parseTypedArguments(parsed.values['--set']),
      });
    } catch (error) {
      if (error instanceof PublicInteractionError) throw new UwcCliError(error.code, error.message, 10);
      throw error;
    }
    const output = parsed.values['--output'] ?? null;
    await writeExclusiveJson(output, report);
    printResult({ ...report, output: output ? path.resolve(output) : null }, parsed.switches.has('--json'));
    return report.status === 'verified_response' ? 0 : 10;
  }
  if (command === 'derive') {
    const parsed = parseFlags(
      argv.slice(1),
      new Set(['--url', '--intent', '--set', '--execute', '--yes', '--journal', '--key', '--output', '--json', '--experimental-task-planning']),
      new Set(['--set']),
      new Set(['--execute', '--yes', '--json', '--experimental-task-planning']),
    );
    const url = parsed.values['--url'];
    const intent = parsed.values['--intent'];
    if (!url || !intent || !parsed.values['--set']?.length) {
      throw new UwcCliError('usage_error', 'derive requires --url HTTPS_URL --intent TEXT --set name=value', 2);
    }
    requireExperimentalTaskPlanning(parsed, 'derive');
    let report;
    try {
      if (parsed.switches.has('--yes') && !parsed.switches.has('--execute')) {
        throw new UwcCliError('usage_error', 'derive --yes requires --execute', 2);
      }
      report = parsed.switches.has('--execute')
        ? await runPublicProtocolQueryExecution({
            url,
            intent,
            arguments: parseTypedArguments(parsed.values['--set']),
            approved: parsed.switches.has('--yes'),
            journalPath: parsed.values['--journal'] ?? null,
            keyPath: parsed.values['--key'] ?? null,
          })
        : await runPublicProtocolDerivation({
            url,
            intent,
            arguments: parseTypedArguments(parsed.values['--set']),
          });
    } catch (error) {
      if (error instanceof PublicProtocolError || error instanceof PublicInteractionError
        || error instanceof PublicProtocolExecutionError || error instanceof AttemptJournalError
        || error instanceof CapabilityArtifactError) {
        throw new UwcCliError(error.code, error.message, 11);
      }
      throw error;
    }
    const output = parsed.values['--output'] ?? null;
    await writeExclusiveJson(output, report);
    printResult({ ...report, output: output ? path.resolve(output) : null }, parsed.switches.has('--json'));
    return !parsed.switches.has('--execute') || report.status === 'verified_public_query' ? 0 : 11;
  }
  if (command === 'refine') {
    const parsed = parseFlags(
      argv.slice(1),
      new Set(['--receipt', '--key', '--output', '--json']),
      new Set(),
      new Set(['--json']),
    );
    const receiptPath = parsed.values['--receipt'];
    const keyPath = parsed.values['--key'];
    if (!receiptPath || !keyPath) {
      throw new UwcCliError('usage_error', 'refine requires --receipt FAILURE.json --key CAPABILITY_KEY.json', 2);
    }
    let report;
    try {
      const [receipt, signer] = await Promise.all([
        readJson(path.resolve(receiptPath)),
        Promise.resolve(loadCapabilitySigner(path.resolve(keyPath))),
      ]);
      report = compilePublicCounterexampleRefinement({
        receipt,
        trustedKeyIds: [signer.keyId],
      });
    } catch (error) {
      if (error instanceof PublicProtocolRefinementError
        || error instanceof CapabilityArtifactError) {
        throw new UwcCliError(error.code, error.message, 11);
      }
      if (error?.code === 'ENOENT') {
        throw new UwcCliError('refinement_input_unreadable', 'refinement receipt or capability key does not exist', 4);
      }
      throw error;
    }
    const output = parsed.values['--output'] ?? null;
    await writeExclusiveJson(output, report);
    printResult({ ...report, output: output ? path.resolve(output) : null }, parsed.switches.has('--json'));
    return 0;
  }
  if (command === 'application') {
    const action = argv[1];
    if (!['preflight-action', 'execute-action', 'recover-action'].includes(action)) {
      throw new UwcCliError(
        'usage_error',
        'application requires preflight-action, execute-action, or recover-action',
        2,
      );
    }
    const execute = action === 'execute-action';
    const recover = action === 'recover-action';
    const parsed = parseFlags(
      argv.slice(2),
      new Set([
        '--package', '--origin', '--credential', '--preflight', '--challenge',
        '--journal', '--key', '--output', '--candidate-output', '--adapter-current-check',
        '--shadow-output', '--yes', '--json',
      ]),
      new Set(),
      new Set(['--yes', '--json']),
    );
    const required = [
      '--package', '--origin', '--credential', '--journal', '--key', '--output',
      ...(execute || recover ? ['--preflight'] : []),
      ...(execute || recover ? ['--candidate-output'] : []),
      ...(execute ? ['--challenge'] : []),
    ];
    const shadowRequested = Boolean(
      parsed.values['--adapter-current-check'] || parsed.values['--shadow-output'],
    );
    if (required.some(flag => !parsed.values[flag])
      || execute && (!parsed.switches.has('--yes')
        || !/^[a-f0-9]{64}$/u.test(parsed.values['--challenge'] ?? ''))
      || shadowRequested && (!execute || !parsed.values['--adapter-current-check']
        || !parsed.values['--shadow-output'])
      || !execute && parsed.switches.has('--yes')) {
      throw new UwcCliError(
        'usage_error',
        execute
          ? 'application execute-action requires --package FILE --origin HTTPS_ORIGIN --credential REF --preflight FILE --challenge SHA256 --journal FILE --key FILE --output FILE --candidate-output FILE --yes; live shadow additionally requires --adapter-current-check FILE --shadow-output FILE'
          : recover
            ? 'application recover-action requires --package FILE --origin HTTPS_ORIGIN --credential REF --preflight FILE --journal FILE --key FILE --output FILE --candidate-output FILE'
            : 'application preflight-action requires --package FILE --origin HTTPS_ORIGIN --credential REF --journal FILE --key FILE --output FILE',
        2,
      );
    }
    const packageFile = path.resolve(parsed.values['--package']);
    const preflightFile = execute || recover ? path.resolve(parsed.values['--preflight']) : null;
    const journalFile = path.resolve(parsed.values['--journal']);
    const keyFile = path.resolve(parsed.values['--key']);
    const output = path.resolve(parsed.values['--output']);
    const candidateOutput = execute || recover
      ? path.resolve(parsed.values['--candidate-output']) : null;
    const currentCheckFile = shadowRequested
      ? path.resolve(parsed.values['--adapter-current-check']) : null;
    const shadowOutput = shadowRequested
      ? path.resolve(parsed.values['--shadow-output']) : null;
    const paths = [
      packageFile, journalFile, keyFile, output,
      ...(preflightFile ? [preflightFile] : []),
      ...(candidateOutput ? [candidateOutput] : []),
      ...(currentCheckFile ? [currentCheckFile] : []),
      ...(shadowOutput ? [shadowOutput] : []),
    ];
    if (new Set(paths).size !== paths.length) {
      throw new UwcCliError(
        'usage_error',
        'application action package, preflight, journal, key, result, and candidate files must be distinct',
        2,
      );
    }
    await assertOutputPathAvailable(output);
    if (candidateOutput) await assertOutputPathAvailable(candidateOutput);
    if (shadowOutput) await assertOutputPathAvailable(shadowOutput);
    let credential = null;
    let session = null;
    let journal = null;
    let engine = null;
    let shadowReadEngine = null;
    try {
      const signer = loadCapabilitySigner(keyFile);
      const packageInput = await readJson(packageFile);
      const packaged = recover
        ? validateApplicationDevActionPackageForRecovery(packageInput, {
            trustedIdempotencyKeyIds: [signer.keyId],
          })
        : validateApplicationDevActionPackage(packageInput, {
            trustedIdempotencyKeyIds: [signer.keyId],
          });
      const targetOrigin = parsed.values['--origin'];
      const credentialRef = parsed.values['--credential'];
      const accountBinding = brokerAccountBinding(credentialRef, targetOrigin);
      if (packaged.application.lowering.graph.origin !== targetOrigin
        || canonicalJson(packaged.application.lowering.graph.accountBinding)
          !== canonicalJson(accountBinding)) {
        throw new ApplicationActionLaunchError(
          'application_action_broker_scope_mismatch',
          'application action package differs from the broker-pinned origin or opaque account',
        );
      }
      const preflight = execute || recover
        ? validateApplicationActionPreflight(await readJson(preflightFile), {
            trustedKeyIds: [signer.keyId],
            allowExpiredForRecovery: recover,
          }) : null;
      const preflightId = preflight?.preflightId ?? randomUUID();
      journal = new AttemptJournal(journalFile);
      const recoveryLocation = recover ? locateApplicationActionRecovery({
        applicationPackage: packaged,
        preflight,
        signer,
        journal,
      }) : null;
      if (recover && recoveryLocation.status === 'terminal') {
        const recovered = await resumeApplicationActionRecovery({
          applicationPackage: packaged,
          preflight,
          location: recoveryLocation,
          session: null,
          signer,
          journal,
        });
        await writeExclusiveJson(output, recovered.result);
        const candidateByproduct = recovered.result.status === 'verified'
          ? await forgeApplicationActionCandidateByproduct({
              journal,
              jobId: recovered.result.recoveredJobId,
              output: candidateOutput,
            })
          : {
              status: 'action_not_verified',
              dispatchAuthority: false,
              targetRequests: 0,
              output: null,
            };
        printResult({
          ...recovered.result, candidateByproduct, output,
        }, parsed.switches.has('--json'));
        return ['verified', 'verified_no_effect'].includes(recovered.result.status) ? 0 : 12;
      }
      credential = readBrokerBearerCredential(credentialRef);
      session = await BrokerBearerMediatedSession.create({
        targetOrigin,
        credential,
        accountBinding,
        sessionRef: `apc-application-action-session://${preflightId}`,
        applicationSecurityKeySource: signer,
      });
      if (!execute) {
        if (recover) {
          const recovered = await resumeApplicationActionRecovery({
            applicationPackage: packaged,
            preflight,
            location: recoveryLocation,
            session,
            signer,
            journal,
          });
          engine = recovered.engine;
          await writeExclusiveJson(output, recovered.result);
          const candidateByproduct = recovered.result.status === 'verified'
            ? await forgeApplicationActionCandidateByproduct({
                journal,
                jobId: recovered.result.recoveredJobId,
                output: candidateOutput,
              })
            : {
                status: 'action_not_verified',
                dispatchAuthority: false,
                targetRequests: 0,
                output: null,
              };
          printResult({
            ...recovered.result, candidateByproduct, output,
          }, parsed.switches.has('--json'));
          return ['verified', 'verified_no_effect'].includes(recovered.result.status) ? 0 : 12;
        }
        const prepared = await prepareApplicationActionPreflight({
          applicationPackage: packaged,
          session,
          signer,
          journal,
          preflightId,
        });
        engine = prepared.engine;
        await writeExclusiveJson(output, prepared.artifact);
        printResult({ ...prepared.artifact, output }, parsed.switches.has('--json'));
        return 0;
      }
      const executed = await executeApplicationActionPreflight({
        applicationPackage: packaged,
        preflight,
        challenge: parsed.values['--challenge'],
        yes: true,
        session,
        signer,
        journal,
        adapterCurrentEvidenceCheck: currentCheckFile
          ? await readJson(currentCheckFile) : null,
        shadowReadEngine: currentCheckFile
          ? (shadowReadEngine = new VerifiedReadEngine({ signer, journal })) : null,
      });
      engine = executed.engine;
      await writeExclusiveJson(output, executed.result);
      if (shadowOutput && executed.result.liveShadow) {
        await writeExclusiveJson(shadowOutput, executed.result.liveShadow);
      }
      const candidateByproduct = executed.result.status === 'verified'
        ? await forgeApplicationActionCandidateByproduct({
            journal,
            jobId: executed.result.jobId,
            output: candidateOutput,
          })
        : {
            status: 'action_not_verified',
            dispatchAuthority: false,
            targetRequests: 0,
            output: null,
          };
      printResult({
        ...executed.result,
        candidateByproduct,
        output,
        ...(shadowOutput ? { shadowOutput } : {}),
      }, parsed.switches.has('--json'));
      return executed.result.status === 'verified' ? 0 : 12;
    } catch (error) {
      if (error instanceof UwcCliError) throw error;
      if (error instanceof ApplicationActionLaunchError
        || error instanceof ApplicationActionBrokerSessionError
        || error instanceof ApplicationDevActionPackageError
        || error instanceof ApplicationHypothesisLoweringError
        || error instanceof ApplicationProviderEffectPolicyError
        || error instanceof ApplicationOperationRelationshipError
        || error instanceof BearerMediatedSessionError
        || error instanceof CredentialPacketError
        || error instanceof VerifiedActionEngineError
        || error instanceof DevActionManifestError
        || error instanceof IdempotencyContractError
        || error instanceof CapabilityArtifactError
        || error instanceof AttemptJournalError) {
        throw new UwcCliError(error.code, error.message, 12);
      }
      if (error?.code === 'ENOENT') {
        throw new UwcCliError('application_action_input_unreadable', 'application action input does not exist', 4);
      }
      throw error;
    } finally {
      await engine?.close().catch(() => undefined);
      shadowReadEngine?.close();
      await session?.close().catch(() => undefined);
      credential?.destroy?.();
      journal?.close();
    }
  }
  if (command === 'publisher-lifecycle') {
    const action = argv[1];
    if (!['preflight', 'provision', 'cleanup'].includes(action)) {
      throw new UwcCliError(
        'usage_error',
        'publisher-lifecycle requires preflight, provision, or cleanup',
        2,
      );
    }
    const parsed = parseFlags(
      argv.slice(2),
      new Set([
        '--candidate', '--intent', '--set', '--preflight', '--first-effect', '--challenge',
        '--journal', '--key', '--output', '--candidate-output', '--yes', '--json',
      ]),
      new Set(['--set']),
      new Set(['--yes', '--json']),
    );
    const candidateFile = parsed.values['--candidate']
      ? path.resolve(parsed.values['--candidate']) : null;
    const preflightFile = parsed.values['--preflight']
      ? path.resolve(parsed.values['--preflight']) : null;
    const firstEffectFile = parsed.values['--first-effect']
      ? path.resolve(parsed.values['--first-effect']) : null;
    const journalFile = parsed.values['--journal']
      ? path.resolve(parsed.values['--journal']) : null;
    const keyFile = parsed.values['--key'] ? path.resolve(parsed.values['--key']) : null;
    const output = parsed.values['--output'] ? path.resolve(parsed.values['--output']) : null;
    const candidateOutput = parsed.values['--candidate-output']
      ? path.resolve(parsed.values['--candidate-output']) : null;
    const preflightMode = action === 'preflight';
    const provisionMode = action === 'provision';
    const required = [candidateFile, journalFile, keyFile, output];
    if (required.some(value => !value)
      || (preflightMode && (!parsed.values['--intent'] || !parsed.values['--set']?.length))
      || (!preflightMode && !preflightFile)
      || (provisionMode && (!parsed.values['--challenge']
        || !/^[a-f0-9]{64}$/u.test(parsed.values['--challenge'])))
      || (!preflightMode && !parsed.switches.has('--yes'))
      || (action === 'cleanup' && (!firstEffectFile || !candidateOutput))) {
      throw new UwcCliError(
        'usage_error',
        preflightMode
          ? 'publisher-lifecycle preflight requires --candidate FILE --intent TEXT --set name=value --journal FILE --key FILE --output FILE'
          : provisionMode
            ? 'publisher-lifecycle provision requires --candidate FILE --preflight FILE --challenge SHA256 --journal FILE --key FILE --output FILE --yes'
            : 'publisher-lifecycle cleanup requires --candidate FILE --preflight FILE --first-effect FILE --journal FILE --key FILE --output FILE --candidate-output FILE --yes',
        2,
      );
    }
    const distinctFiles = [
      candidateFile, preflightFile, firstEffectFile, journalFile, keyFile, output, candidateOutput,
    ]
      .filter(Boolean);
    if (new Set(distinctFiles).size !== distinctFiles.length) {
      throw new UwcCliError(
        'usage_error',
        'publisher-lifecycle input, journal, key, and output files must be distinct',
        2,
      );
    }
    await assertOutputPathAvailable(output);
    if (candidateOutput) await assertOutputPathAvailable(candidateOutput);
    let journal = null;
    let broker = null;
    try {
      const candidate = await readJson(candidateFile);
      const signer = loadOrCreateCapabilitySigner(keyFile);
      journal = new AttemptJournal(journalFile);
      const preflight = preflightMode ? null : await readJson(preflightFile);
      const preflightId = preflightMode ? randomUUID() : preflight.preflightId;
      broker = await openGitHubKeyringBrokerSession({
        sessionRef: `apc-publisher-session://${preflightId}`,
      });
      let result;
      if (preflightMode) {
        result = await preparePublisherLifecyclePreflight({
          candidate,
          accountBinding: broker.accountBinding,
          session: broker.session,
          brokerWitness: broker.witness,
          signer,
          journal,
          arguments: parseTypedArguments(parsed.values['--set']),
          intent: parsed.values['--intent'],
          preflightId,
        });
      } else if (provisionMode) {
        result = await executePublisherLifecycleProvision({
          preflight,
          candidate,
          accountBinding: broker.accountBinding,
          session: broker.session,
          signer,
          journal,
          challenge: parsed.values['--challenge'],
          yes: true,
        });
      } else {
        result = await executePublisherLifecycleCleanup({
          preflight,
          firstEffect: await readJson(firstEffectFile),
          candidate,
          accountBinding: broker.accountBinding,
          session: broker.session,
          signer,
          journal,
          yes: true,
        });
      }
      await writeExclusiveJson(output, result);
      const candidateByproduct = action === 'cleanup' && result.status === 'lifecycle_verified'
        ? await forgeLifecycleCandidateByproduct({
            journal,
            runId: result.runId,
            output: candidateOutput,
          })
        : null;
      printResult({
        ...result,
        ...(candidateByproduct ? { candidateByproduct } : {}),
        credentialBroker: broker.witness,
        output,
      }, parsed.switches.has('--json'));
      return result.status.endsWith('unknown') ? 12 : 0;
    } catch (error) {
      if (error instanceof UwcCliError) throw error;
      if (error instanceof GitHubKeyringBrokerError
        || error instanceof PublisherLifecycleRunError
        || error instanceof BearerMediatedSessionError
        || error instanceof DeclaredInvocationContractError
        || error instanceof OperationGraphLifecycleRunError
        || error instanceof VerifiedActionEngineError
        || error instanceof DevActionManifestError
        || error instanceof CapabilityArtifactError
        || error instanceof AttemptJournalError
        || error instanceof TypeError) {
        throw new UwcCliError(
          error.code ?? 'publisher_lifecycle_failed',
          error.message,
          12,
        );
      }
      throw error;
    } finally {
      await broker?.session?.close().catch(() => undefined);
      journal?.close();
    }
  }
  if (command === 'provider') {
    const action = argv[1];
    if (action === 'cleanup') {
      const parsed = parseFlags(
        argv.slice(2),
        new Set([
          '--origin', '--profile', '--profile-sha256', '--inventory', '--plan', '--credential',
          '--preflight', '--first-effect', '--journal', '--key', '--output', '--candidate-output',
          '--yes', '--json',
        ]),
        new Set(),
        new Set(['--yes', '--json']),
      );
      const required = [
        '--origin', '--profile', '--profile-sha256', '--inventory', '--plan', '--credential',
        '--preflight', '--first-effect', '--journal', '--key', '--output', '--candidate-output',
      ];
      if (required.some(flag => !parsed.values[flag]) || !parsed.switches.has('--yes')) {
        throw new UwcCliError(
          'usage_error',
          'provider cleanup requires --origin HTTPS_ORIGIN --profile FILE --profile-sha256 SHA256 --inventory FILE --plan FILE --credential REF --preflight FILE --first-effect FILE --journal FILE --key FILE --output FILE --candidate-output FILE --yes',
          2,
        );
      }
      const output = path.resolve(parsed.values['--output']);
      const candidateOutput = path.resolve(parsed.values['--candidate-output']);
      const profileFile = path.resolve(parsed.values['--profile']);
      const inventoryFile = path.resolve(parsed.values['--inventory']);
      const planFile = path.resolve(parsed.values['--plan']);
      const preflightFile = path.resolve(parsed.values['--preflight']);
      const firstEffectFile = path.resolve(parsed.values['--first-effect']);
      const journalFile = path.resolve(parsed.values['--journal']);
      const keyFile = path.resolve(parsed.values['--key']);
      if (new Set([
        output, candidateOutput, profileFile, inventoryFile, planFile, preflightFile, firstEffectFile,
        journalFile, keyFile,
      ]).size !== 9) {
        throw new UwcCliError('usage_error', 'provider cleanup files must be nine distinct paths', 2);
      }
      await assertOutputPathAvailable(output);
      await assertOutputPathAvailable(candidateOutput);
      let credential = null;
      let session = null;
      let journal = null;
      try {
        const [
          profileBytes,
          inventoryBytes,
          planBytes,
          preflightBytes,
          firstEffectBytes,
        ] = await Promise.all([
          readFile(profileFile),
          readFile(inventoryFile),
          readFile(planFile),
          readFile(preflightFile),
          readFile(firstEffectFile),
        ]);
        let profile;
        let inventory;
        let plan;
        let preflight;
        let firstEffect;
        try {
          profile = JSON.parse(profileBytes.toString('utf8'));
          inventory = JSON.parse(inventoryBytes.toString('utf8'));
          plan = JSON.parse(planBytes.toString('utf8'));
          preflight = JSON.parse(preflightBytes.toString('utf8'));
          firstEffect = JSON.parse(firstEffectBytes.toString('utf8'));
        } catch {
          throw new UwcCliError(
            'provider_cleanup_input_invalid',
            'provider profile, inventory, plan, preflight, and first-effect artifact must be valid JSON',
            12,
          );
        }
        if (!/^[a-f0-9]{8}-[a-f0-9]{4}-[1-8][a-f0-9]{3}-[89ab][a-f0-9]{3}-[a-f0-9]{12}$/iu
          .test(preflight?.preflightId ?? '')) {
          throw new UwcCliError(
            'provider_preflight_artifact_invalid',
            'provider preflight identifier is invalid',
            12,
          );
        }
        const targetOrigin = parsed.values['--origin'];
        const credentialRef = parsed.values['--credential'];
        const accountBinding = brokerAccountBinding(credentialRef, targetOrigin);
        credential = readBrokerBearerCredential(credentialRef);
        session = await BrokerBearerMediatedSession.create({
          targetOrigin,
          credential,
          accountBinding,
          sessionRef: `apc-bearer-session://${preflight.preflightId}`,
        });
        journal = new AttemptJournal(journalFile);
        const result = await executeProviderCleanup({
          preflight,
          firstEffect,
          profile,
          inventory,
          plan,
          accountBinding,
          session,
          signer: loadOrCreateCapabilitySigner(keyFile),
          journal,
          yes: true,
          fileEvidence: {
            expectedProfileFileSha256: parsed.values['--profile-sha256'],
            profileFileSha256: sha256(profileBytes),
            inventoryFileSha256: sha256(inventoryBytes),
            planFileSha256: sha256(planBytes),
          },
        });
        await writeExclusiveJson(output, result);
        let candidateByproduct = {
          status: 'lifecycle_incomplete',
          dispatchAuthority: false,
          targetRequests: 0,
          output: null,
        };
        if (result.status === 'lifecycle_verified') {
          try {
            const candidate = compileEvidenceBackedAdapterCandidate({
              journal,
              runId: result.runId,
            });
            await writeExclusiveJson(candidateOutput, candidate);
            candidateByproduct = {
              status: 'candidate_forged',
              forgeVersion: candidate.forgeVersion,
              adapterDigest: candidate.adapterDigest,
              candidateDigest: candidate.candidateDigest,
              evidenceRuns: candidate.promotion.completedEvidenceRuns,
              dispatchAuthority: false,
              targetRequests: 0,
              output: candidateOutput,
            };
          } catch (error) {
            if (!(error instanceof AdapterCandidateError) && !(error instanceof UwcCliError)) throw error;
            candidateByproduct = {
              status: 'typed_gap',
              reasonCode: error.code,
              dispatchAuthority: false,
              targetRequests: 0,
              output: null,
            };
          }
        }
        printResult({ ...result, candidateByproduct, output }, parsed.switches.has('--json'));
        return result.status === 'lifecycle_verified' ? 0 : 12;
      } catch (error) {
        if (error instanceof UwcCliError) throw error;
        if (error instanceof ProviderFirstEffectError
          || error instanceof ProviderPreflightError
          || error instanceof BearerMediatedSessionError
          || error instanceof CredentialPacketError
          || error instanceof ColdLifecyclePlanError
          || error instanceof DeclaredInvocationContractError
          || error instanceof DeclaredPhaseLifecycleError
          || error instanceof OperationGraphLifecycleRunError
          || error instanceof VerifiedActionEngineError
          || error instanceof DevActionManifestError
          || error instanceof CapabilityArtifactError
          || error instanceof AttemptJournalError) {
          throw new UwcCliError(error.code, error.message, 12);
        }
        throw error;
      } finally {
        await session?.close().catch(() => undefined);
        credential?.destroy?.();
        journal?.close();
      }
    }
    if (action === 'execute-first') {
      const parsed = parseFlags(
        argv.slice(2),
        new Set([
          '--origin', '--profile', '--profile-sha256', '--inventory', '--plan', '--credential',
          '--preflight', '--challenge', '--journal', '--key', '--output', '--yes', '--json',
        ]),
        new Set(),
        new Set(['--yes', '--json']),
      );
      const required = [
        '--origin', '--profile', '--profile-sha256', '--inventory', '--plan', '--credential',
        '--preflight', '--challenge', '--journal', '--key', '--output',
      ];
      if (required.some(flag => !parsed.values[flag]) || !parsed.switches.has('--yes')
        || !/^[a-f0-9]{64}$/u.test(parsed.values['--challenge'])) {
        throw new UwcCliError(
          'usage_error',
          'provider execute-first requires --origin HTTPS_ORIGIN --profile FILE --profile-sha256 SHA256 --inventory FILE --plan FILE --credential REF --preflight FILE --challenge SHA256 --journal FILE --key FILE --output FILE --yes',
          2,
        );
      }
      const output = path.resolve(parsed.values['--output']);
      const profileFile = path.resolve(parsed.values['--profile']);
      const inventoryFile = path.resolve(parsed.values['--inventory']);
      const planFile = path.resolve(parsed.values['--plan']);
      const preflightFile = path.resolve(parsed.values['--preflight']);
      const journalFile = path.resolve(parsed.values['--journal']);
      const keyFile = path.resolve(parsed.values['--key']);
      if (new Set([
        output, profileFile, inventoryFile, planFile, preflightFile, journalFile, keyFile,
      ]).size !== 7) {
        throw new UwcCliError('usage_error', 'provider execute-first files must be seven distinct paths', 2);
      }
      await assertOutputPathAvailable(output);
      let credential = null;
      let session = null;
      let journal = null;
      try {
        const [profileBytes, inventoryBytes, planBytes, preflightBytes] = await Promise.all([
          readFile(profileFile),
          readFile(inventoryFile),
          readFile(planFile),
          readFile(preflightFile),
        ]);
        let profile;
        let inventory;
        let plan;
        let preflight;
        try {
          profile = JSON.parse(profileBytes.toString('utf8'));
          inventory = JSON.parse(inventoryBytes.toString('utf8'));
          plan = JSON.parse(planBytes.toString('utf8'));
          preflight = JSON.parse(preflightBytes.toString('utf8'));
        } catch {
          throw new UwcCliError(
            'provider_first_effect_input_invalid',
            'provider profile, inventory, plan, and preflight must be valid JSON',
            12,
          );
        }
        if (!/^[a-f0-9]{8}-[a-f0-9]{4}-[1-8][a-f0-9]{3}-[89ab][a-f0-9]{3}-[a-f0-9]{12}$/iu
          .test(preflight?.preflightId ?? '')) {
          throw new UwcCliError(
            'provider_preflight_artifact_invalid',
            'provider preflight identifier is invalid',
            12,
          );
        }
        const targetOrigin = parsed.values['--origin'];
        const credentialRef = parsed.values['--credential'];
        const accountBinding = brokerAccountBinding(credentialRef, targetOrigin);
        credential = readBrokerBearerCredential(credentialRef);
        session = await BrokerBearerMediatedSession.create({
          targetOrigin,
          credential,
          accountBinding,
          sessionRef: `apc-bearer-session://${preflight.preflightId}`,
        });
        journal = new AttemptJournal(journalFile);
        const result = await executeProviderFirstEffect({
          preflight,
          profile,
          inventory,
          plan,
          accountBinding,
          session,
          signer: loadOrCreateCapabilitySigner(keyFile),
          journal,
          challenge: parsed.values['--challenge'],
          yes: true,
          fileEvidence: {
            expectedProfileFileSha256: parsed.values['--profile-sha256'],
            profileFileSha256: sha256(profileBytes),
            inventoryFileSha256: sha256(inventoryBytes),
            planFileSha256: sha256(planBytes),
          },
        });
        await writeExclusiveJson(output, result);
        printResult({ ...result, output }, parsed.switches.has('--json'));
        return 0;
      } catch (error) {
        if (error instanceof UwcCliError) throw error;
        if (error instanceof ProviderFirstEffectError
          || error instanceof ProviderPreflightError
          || error instanceof BearerMediatedSessionError
          || error instanceof CredentialPacketError
          || error instanceof ColdLifecyclePlanError
          || error instanceof DeclaredInvocationContractError
          || error instanceof DeclaredPhaseLifecycleError
          || error instanceof OperationGraphLifecycleRunError
          || error instanceof VerifiedActionEngineError
          || error instanceof DevActionManifestError
          || error instanceof CapabilityArtifactError
          || error instanceof AttemptJournalError) {
          throw new UwcCliError(error.code, error.message, 12);
        }
        throw error;
      } finally {
        await session?.close().catch(() => undefined);
        credential?.destroy?.();
        journal?.close();
      }
    }
    if (action !== 'preflight') {
      throw new UwcCliError('usage_error', 'provider requires preflight, execute-first, or cleanup', 2);
    }
    const parsed = parseFlags(
      argv.slice(2),
      new Set([
        '--origin', '--profile', '--profile-sha256', '--inventory', '--plan', '--credential',
        '--intent', '--set', '--journal', '--key', '--output', '--json',
      ]),
      new Set(['--set']),
      new Set(['--json']),
    );
    const required = [
      '--origin', '--profile', '--profile-sha256', '--inventory', '--plan', '--credential',
      '--intent', '--journal', '--key', '--output',
    ];
    if (required.some(flag => !parsed.values[flag]) || !parsed.values['--set']?.length) {
      throw new UwcCliError(
        'usage_error',
        'provider preflight requires --origin HTTPS_ORIGIN --profile FILE --profile-sha256 SHA256 --inventory FILE --plan FILE --credential REF --intent TEXT --set name=value --journal FILE --key FILE --output FILE',
        2,
      );
    }
    const output = path.resolve(parsed.values['--output']);
    const profileFile = path.resolve(parsed.values['--profile']);
    const inventoryFile = path.resolve(parsed.values['--inventory']);
    const planFile = path.resolve(parsed.values['--plan']);
    const journalFile = path.resolve(parsed.values['--journal']);
    const keyFile = path.resolve(parsed.values['--key']);
    if (new Set([output, profileFile, inventoryFile, planFile, journalFile, keyFile]).size !== 6) {
      throw new UwcCliError('usage_error', 'provider preflight files must be six distinct paths', 2);
    }
    await assertOutputPathAvailable(output);
    let credential = null;
    let session = null;
    let journal = null;
    try {
      const [profileBytes, inventoryBytes, planBytes] = await Promise.all([
        readFile(profileFile),
        readFile(inventoryFile),
        readFile(planFile),
      ]);
      let profile;
      let inventory;
      let plan;
      try {
        profile = JSON.parse(profileBytes.toString('utf8'));
        inventory = JSON.parse(inventoryBytes.toString('utf8'));
        plan = JSON.parse(planBytes.toString('utf8'));
      } catch {
        throw new UwcCliError(
          'provider_preflight_input_invalid',
          'provider profile, inventory, and plan must be valid JSON',
          12,
        );
      }
      const targetOrigin = parsed.values['--origin'];
      const credentialRef = parsed.values['--credential'];
      const accountBinding = brokerAccountBinding(credentialRef, targetOrigin);
      credential = readBrokerBearerCredential(credentialRef);
      const preflightId = randomUUID();
      session = await BrokerBearerMediatedSession.create({
        targetOrigin,
        credential,
        accountBinding,
        sessionRef: `apc-bearer-session://${preflightId}`,
      });
      journal = new AttemptJournal(journalFile);
      const result = await prepareProviderPreflight({
        profile,
        inventory,
        plan,
        accountBinding,
        session,
        signer: loadOrCreateCapabilitySigner(keyFile),
        journal,
        arguments: parseTypedArguments(parsed.values['--set']),
        intent: parsed.values['--intent'],
        preflightId,
        fileEvidence: {
          expectedProfileFileSha256: parsed.values['--profile-sha256'],
          profileFileSha256: sha256(profileBytes),
          inventoryFileSha256: sha256(inventoryBytes),
          planFileSha256: sha256(planBytes),
        },
      });
      await writeExclusiveJson(output, result);
      printResult({ ...result, output }, parsed.switches.has('--json'));
      return 0;
    } catch (error) {
      if (error instanceof UwcCliError) throw error;
      if (error instanceof ProviderPreflightError
        || error instanceof BearerMediatedSessionError
        || error instanceof CredentialPacketError
        || error instanceof ColdLifecyclePlanError
        || error instanceof DeclaredInvocationContractError
        || error instanceof DeclaredPhaseLifecycleError
        || error instanceof OperationGraphLifecycleRunError
        || error instanceof VerifiedActionEngineError
        || error instanceof DevActionManifestError
        || error instanceof CapabilityArtifactError
        || error instanceof AttemptJournalError) {
        throw new UwcCliError(error.code, error.message, 12);
      }
      throw error;
    } finally {
      await session?.close().catch(() => undefined);
      credential?.destroy?.();
      journal?.close();
    }
  }
  if (command === 'adapter') {
    const action = argv[1];
    if (action === 'discover-authenticated-client-flow-lifecycle') {
      const parsed = parseFlags(
        argv.slice(2),
        new Set([
          '--forge-store', '--forge-input', '--intent', '--set', '--key',
          '--output', '--json',
        ]),
        new Set(['--set']),
        new Set(['--json']),
      );
      const forgeStoreRoot = parsed.values['--forge-store']
        ? path.resolve(parsed.values['--forge-store']) : null;
      const forgeInputId = parsed.values['--forge-input'];
      const intent = parsed.values['--intent'];
      const keyFile = parsed.values['--key']
        ? path.resolve(parsed.values['--key']) : null;
      const output = parsed.values['--output']
        ? path.resolve(parsed.values['--output']) : null;
      if (!forgeStoreRoot || !forgeInputId || !intent
        || !parsed.values['--set']?.length || !keyFile || !output) {
        throw new UwcCliError(
          'usage_error',
          'adapter discover-authenticated-client-flow-lifecycle requires --forge-store DIR --forge-input SHA256 --intent TEXT --set name=value --key FILE --output FILE',
          2,
        );
      }
      if (output === keyFile) {
        throw new UwcCliError(
          'usage_error',
          'lifecycle motif output and capability key must be different files',
          2,
        );
      }
      await assertOutputPathAvailable(output);
      try {
        const signer = loadCapabilitySigner(keyFile);
        const forgeInput = await new AuthenticatedDeploymentForgeInputStore(
          forgeStoreRoot,
        ).get(forgeInputId, { trustedKeyIds: [signer.keyId] });
        const motifSet = compileAuthenticatedClientFlowLifecycleMotifSet({
          forgeInput,
          intent,
          arguments: parseTypedArguments(parsed.values['--set']),
          trustedKeyIds: [signer.keyId],
        });
        await writeExclusiveJson(output, motifSet);
        const leadingCandidate = motifSet.candidates[0] ?? null;
        printResult({
          schema:
            'apc-authenticated-client-flow-lifecycle-motif-cli-result.v1',
          product: 'Application Protocol Compiler',
          cli: 'apc',
          version,
          maturity: 'research-preview',
          status: motifSet.status,
          sourceClass: motifSet.source.sourceClass,
          forgeInputId,
          candidateSha256: motifSet.source.candidateSha256,
          motifSetSha256: motifSet.motifSetSha256,
          candidateCount: motifSet.candidateCount,
          selectedCandidateId: motifSet.selection.candidateId,
          proofObligationCount:
            leadingCandidate?.proofObligations.length ?? 0,
          proofObligations: leadingCandidate?.proofObligations ?? [],
          topologyReady: leadingCandidate?.topologyReady ?? false,
          targetRequests: 0,
          dispatched: false,
          dispatchAuthority: false,
          applyAuthority: false,
          realOriginQualified: false,
          output,
        }, parsed.switches.has('--json'));
        return 0;
      } catch (error) {
        if (error instanceof UwcCliError) throw error;
        if (error instanceof AuthenticatedDeploymentForgeInputError
          || error instanceof ClientFlowLifecycleMotifError
          || error instanceof CapabilityArtifactError
          || error instanceof TypeError) {
          throw new UwcCliError(
            error.code ?? 'authenticated_client_flow_lifecycle_discovery_failed',
            error.message,
            12,
          );
        }
        throw error;
      }
    }
    if (action === 'plan-authenticated-client-flow-lifecycle') {
      const parsed = parseFlags(
        argv.slice(2),
        new Set([
          '--forge-store', '--forge-input', '--topology', '--set', '--key',
          '--output', '--json',
        ]),
        new Set(['--set']),
        new Set(['--json']),
      );
      const forgeStoreRoot = parsed.values['--forge-store']
        ? path.resolve(parsed.values['--forge-store']) : null;
      const forgeInputId = parsed.values['--forge-input'];
      const topologyFile = parsed.values['--topology']
        ? path.resolve(parsed.values['--topology']) : null;
      const keyFile = parsed.values['--key']
        ? path.resolve(parsed.values['--key']) : null;
      const output = parsed.values['--output']
        ? path.resolve(parsed.values['--output']) : null;
      if (!forgeStoreRoot || !forgeInputId || !topologyFile || !keyFile
        || !output) {
        throw new UwcCliError(
          'usage_error',
          'adapter plan-authenticated-client-flow-lifecycle requires --forge-store DIR --forge-input SHA256 --topology FILE --set name=value --key FILE --output FILE',
          2,
        );
      }
      await assertOutputPathAvailable(output);
      const signer = loadCapabilitySigner(keyFile);
      try {
        const [forgeInput, topology] = await Promise.all([
          new AuthenticatedDeploymentForgeInputStore(forgeStoreRoot).get(
            forgeInputId,
            { trustedKeyIds: [signer.keyId] },
          ),
          readJson(topologyFile),
        ]);
        const derivedTopology = topology?.schema
          === 'apc-authenticated-client-flow-lifecycle-topology.v1';
        if (derivedTopology) {
          validateAuthenticatedClientFlowLifecycleTopology(topology);
          if (topology.source.forgeInputId !== forgeInput.body.inputId
            || topology.source.candidateSha256 !== forgeInput.body.candidateSha256
            || topology.source.artifactSetSha256
              !== forgeInput.body.artifactSetSha256) {
            throw new UwcCliError(
              'client_flow_lifecycle_topology_source_detached',
              'source-derived topology differs from the current forge input',
              12,
            );
          }
        } else if (topology?.schema
            !== 'apc-client-flow-declared-lifecycle-binding.v1'
          || canonicalJson(Object.keys(topology ?? {}).sort())
            !== canonicalJson([
              'graph', 'lifecycle', 'operationBindings', 'schema',
            ].sort())
          || !Array.isArray(topology.operationBindings)) {
          throw new UwcCliError(
            'client_flow_lifecycle_topology_invalid',
            'declared-lifecycle topology file has an invalid fixed shape',
            12,
          );
        }
        const plan = compileApplicationBrokerLifecycleAdmissionPlan({
          coldCandidate: forgeInput.body.payload.candidate,
          graph: topology.graph,
          lifecycle: topology.lifecycle,
          operationBindings: topology.operationBindings,
          arguments: parseTypedArguments(parsed.values['--set']),
          signer,
        });
        await writeExclusiveJson(output, plan);
        printResult({
          schema:
            'apc-authenticated-client-flow-lifecycle-admission-plan-cli-result.v1',
          product: 'Application Protocol Compiler',
          cli: 'apc',
          version,
          maturity: 'research-preview',
          status: plan.status,
          sourceClass: forgeInput.body.provenance.sourceClass,
          topologySource: derivedTopology ? 'source_derived_live_baseline' : 'caller_declared',
          forgeInputId,
          candidateSha256: plan.candidateSha256,
          graphDigest: plan.graphDigest,
          lifecycleDigest: plan.lifecycleDigest,
          lifecyclePhases: topology.lifecycle.phases.length,
          planSha256: plan.planSha256,
          lifecycleValueFlowAttestationSha256:
            plan.lifecycleValueFlowAttestationSha256,
          targetRequests: 0,
          dispatchAuthority: false,
          applyAuthority: false,
          realOriginQualified: false,
          output,
        }, parsed.switches.has('--json'));
        return 0;
      } catch (error) {
        if (error instanceof UwcCliError) throw error;
        if (error instanceof AuthenticatedDeploymentForgeInputError
          || error instanceof ClientFlowLifecycleLoweringError
          || error instanceof ApplicationBrokerLifecycleAdmissionPlanError
          || error instanceof ClientFlowLifecycleEvidenceBridgeError
          || error instanceof ClientFlowLifecycleValueFlowError
          || error instanceof TypeError) {
          throw new UwcCliError(
            error.code
              ?? 'authenticated_client_flow_lifecycle_admission_plan_failed',
            error.message,
            12,
          );
        }
        throw error;
      }
    }
    if (action === 'forge') {
      const parsed = parseFlags(argv.slice(2), new Set(['--run', '--journal', '--output', '--json']));
      const runId = parsed.values['--run'];
      const journalFile = parsed.values['--journal'];
      const output = parsed.values['--output'] ? path.resolve(parsed.values['--output']) : null;
      if (!runId || !journalFile || !output) {
        throw new UwcCliError(
          'usage_error',
          'adapter forge requires --run ID --journal FILE --output FILE',
          2,
        );
      }
      await assertOutputPathAvailable(output);
      const journal = new AttemptJournal(path.resolve(journalFile));
      try {
        const candidate = compileEvidenceBackedAdapterCandidate({ journal, runId });
        await writeExclusiveJson(output, candidate);
        const report = {
          schema: 'apc-adapter-forge-result.v1',
          product: 'Application Protocol Compiler',
          cli: 'apc',
          version,
          maturity: 'research-preview',
          status: 'candidate_forged',
          runId,
          adapterDigest: candidate.adapterDigest,
          candidateDigest: candidate.candidateDigest,
          evidenceRuns: candidate.promotion.completedEvidenceRuns,
          dispatchAuthority: false,
          dispatched: false,
          targetRequests: 0,
          output,
        };
        printResult(report, parsed.switches.has('--json'));
        return 0;
      } catch (error) {
        if (error instanceof AdapterCandidateError || error instanceof AttemptJournalError) {
          throw new UwcCliError(error.code, error.message, 12);
        }
        throw error;
      } finally {
        journal.close();
      }
    }
    if (action === 'forge-action') {
      const parsed = parseFlags(argv.slice(2), new Set(['--job', '--journal', '--output', '--json']));
      const jobId = parsed.values['--job'];
      const journalFile = parsed.values['--journal'];
      const output = parsed.values['--output'] ? path.resolve(parsed.values['--output']) : null;
      if (!jobId || !journalFile || !output) {
        throw new UwcCliError(
          'usage_error',
          'adapter forge-action requires --job ID --journal FILE --output FILE',
          2,
        );
      }
      await assertOutputPathAvailable(output);
      const journal = new AttemptJournal(path.resolve(journalFile));
      try {
        const candidate = compileEvidenceBackedApplicationActionAdapterCandidate({ journal, jobId });
        await writeExclusiveJson(output, candidate);
        printResult({
          schema: 'apc-adapter-forge-result.v1',
          product: 'Application Protocol Compiler',
          cli: 'apc',
          version,
          maturity: 'research-preview',
          status: 'candidate_forged',
          runKind: 'action_job',
          runId: jobId,
          adapterDigest: candidate.adapterDigest,
          candidateDigest: candidate.candidateDigest,
          evidenceRuns: candidate.promotion.completedEvidenceRuns,
          dispatchAuthority: false,
          dispatched: false,
          targetRequests: 0,
          output,
        }, parsed.switches.has('--json'));
        return 0;
      } catch (error) {
        if (error instanceof AdapterCandidateError || error instanceof AttemptJournalError) {
          throw new UwcCliError(error.code, error.message, 12);
        }
        throw error;
      } finally {
        journal.close();
      }
    }
    if (action === 'bridge-client-flow') {
      const parsed = parseFlags(argv.slice(2), new Set([
        '--forge-store', '--forge-input', '--package', '--job', '--journal', '--key',
        '--output', '--json',
      ]));
      const forgeStoreRoot = parsed.values['--forge-store']
        ? path.resolve(parsed.values['--forge-store']) : null;
      const forgeInputId = parsed.values['--forge-input'];
      const packageFile = parsed.values['--package']
        ? path.resolve(parsed.values['--package']) : null;
      const jobId = parsed.values['--job'];
      const journalFile = parsed.values['--journal']
        ? path.resolve(parsed.values['--journal']) : null;
      const keyFile = parsed.values['--key'] ? path.resolve(parsed.values['--key']) : null;
      const output = parsed.values['--output'] ? path.resolve(parsed.values['--output']) : null;
      if (!forgeStoreRoot || !forgeInputId || !packageFile || !jobId
        || !journalFile || !keyFile || !output) {
        throw new UwcCliError(
          'usage_error',
          'adapter bridge-client-flow requires --forge-store DIR --forge-input SHA256 --package FILE --job ID --journal FILE --key FILE --output FILE',
          2,
        );
      }
      await assertOutputPathAvailable(output);
      let applicationPackage;
      try {
        applicationPackage = await readJson(packageFile);
      } catch (error) {
        throw new UwcCliError(
          'application_action_package_read_failed',
          `could not read application action package: ${error.message}`,
          4,
        );
      }
      const signer = loadCapabilitySigner(keyFile);
      const journal = new AttemptJournal(journalFile);
      try {
        const forgeStore = new ClientFlowForgeInputStore(forgeStoreRoot);
        const forgeInput = await forgeStore.get(forgeInputId, {
          trustedKeyIds: [signer.keyId],
        });
        const payload = forgeInput.body.payload;
        const result = compileClientFlowEvidenceBridge({
          coldCandidate: payload.candidate,
          artifacts: payload.artifacts,
          result: payload.result,
          seed: payload.seed,
          applicationPackage,
          journal,
          jobId,
          signer,
        });
        await writeExclusiveJson(output, result);
        printResult({
          schema: 'apc-client-flow-evidence-bridge-cli-result.v1',
          product: 'Application Protocol Compiler',
          cli: 'apc',
          version,
          maturity: 'research-preview',
          status: 'settled_evidence_correlated',
          forgeInputId,
          jobId,
          bridgeStatementSha256: result.bridge.body.bridgeStatementSha256,
          coldCandidateSha256: result.bridge.body.subject.cold.candidateSha256,
          matureCandidateDigest: result.bridge.body.subject.mature.candidateDigest,
          targetRequests: 0,
          authority: result.authority,
          output,
        }, parsed.switches.has('--json'));
        return 0;
      } catch (error) {
        if (error instanceof ClientFlowForgeInputStoreError
          || error instanceof AdapterCandidateError
          || error instanceof ApplicationDevActionPackageError
          || error instanceof AttemptJournalError
          || error instanceof TypeError) {
          throw new UwcCliError(error.code ?? 'client_flow_evidence_bridge_failed', error.message, 12);
        }
        throw error;
      } finally {
        journal.close();
      }
    }
    if (action === 'bridge-client-flow-lifecycle') {
      const parsed = parseFlags(argv.slice(2), new Set([
        '--forge-store', '--forge-input', '--topology', '--run', '--journal', '--key',
        '--output', '--json',
      ]));
      const forgeStoreRoot = parsed.values['--forge-store']
        ? path.resolve(parsed.values['--forge-store']) : null;
      const forgeInputId = parsed.values['--forge-input'];
      const topologyFile = parsed.values['--topology']
        ? path.resolve(parsed.values['--topology']) : null;
      const runId = parsed.values['--run'];
      const journalFile = parsed.values['--journal']
        ? path.resolve(parsed.values['--journal']) : null;
      const keyFile = parsed.values['--key'] ? path.resolve(parsed.values['--key']) : null;
      const output = parsed.values['--output'] ? path.resolve(parsed.values['--output']) : null;
      if (!forgeStoreRoot || !forgeInputId || !topologyFile || !runId
        || !journalFile || !keyFile || !output) {
        throw new UwcCliError(
          'usage_error',
          'adapter bridge-client-flow-lifecycle requires --forge-store DIR --forge-input SHA256 --topology FILE --run ID --journal FILE --key FILE --output FILE',
          2,
        );
      }
      await assertOutputPathAvailable(output);
      const signer = loadCapabilitySigner(keyFile);
      const journal = new AttemptJournal(journalFile);
      try {
        const [forgeInput, topology] = await Promise.all([
          new ClientFlowForgeInputStore(forgeStoreRoot).get(forgeInputId, {
            trustedKeyIds: [signer.keyId],
          }),
          readJson(topologyFile),
        ]);
        const topologyKeys = Object.keys(topology ?? {}).sort();
        if (topology?.schema !== 'apc-client-flow-declared-lifecycle-binding.v1'
          || canonicalJson(topologyKeys)
            !== canonicalJson(['graph', 'lifecycle', 'operationBindings', 'schema'].sort())
          || !Array.isArray(topology.operationBindings)) {
          throw new UwcCliError(
            'client_flow_lifecycle_topology_invalid',
            'declared-lifecycle topology file has an invalid fixed shape',
            12,
          );
        }
        const payload = forgeInput.body.payload;
        const result = compileClientFlowLifecycleEvidenceBridge({
          coldCandidate: payload.candidate,
          artifacts: payload.artifacts,
          result: payload.result,
          seed: payload.seed,
          graph: topology.graph,
          lifecycle: topology.lifecycle,
          operationBindings: topology.operationBindings,
          journal,
          runId,
          signer,
        });
        await writeExclusiveJson(output, result);
        printResult({
          schema: 'apc-client-flow-lifecycle-evidence-bridge-cli-result.v1',
          product: 'Application Protocol Compiler',
          cli: 'apc',
          version,
          maturity: 'research-preview',
          status: result.status,
          forgeInputId,
          runId,
          lifecyclePhases: result.bridge.body.subject.mature.phaseCount,
          mappedTopologyNodes: result.bridge.body.predicate.mappings.length,
          witnessedColdOperations:
            result.bridge.body.predicate.witnessClassification.witnessedOperationCount,
          bridgeStatementSha256: result.bridge.body.bridgeStatementSha256,
          coldCandidateSha256: result.bridge.body.subject.cold.candidateSha256,
          matureCandidateDigest: result.bridge.body.subject.mature.candidateDigest,
          targetRequests: 0,
          authority: result.authority,
          output,
        }, parsed.switches.has('--json'));
        return 0;
      } catch (error) {
        if (error instanceof UwcCliError) throw error;
        if (error instanceof ClientFlowForgeInputStoreError
          || error instanceof ClientFlowLifecycleEvidenceBridgeError
          || error instanceof AdapterCandidateError
          || error instanceof AttemptJournalError
          || error instanceof TypeError) {
          throw new UwcCliError(
            error.code ?? 'client_flow_lifecycle_evidence_bridge_failed',
            error.message,
            12,
          );
        }
        throw error;
      } finally {
        journal.close();
      }
    }
    if (action === 'bridge-authenticated-client-flow-lifecycle') {
      const parsed = parseFlags(argv.slice(2), new Set([
        '--forge-store', '--forge-input', '--topology', '--run', '--journal', '--key',
        '--output', '--json',
      ]));
      const forgeStoreRoot = parsed.values['--forge-store']
        ? path.resolve(parsed.values['--forge-store']) : null;
      const forgeInputId = parsed.values['--forge-input'];
      const topologyFile = parsed.values['--topology']
        ? path.resolve(parsed.values['--topology']) : null;
      const runId = parsed.values['--run'];
      const journalFile = parsed.values['--journal']
        ? path.resolve(parsed.values['--journal']) : null;
      const keyFile = parsed.values['--key'] ? path.resolve(parsed.values['--key']) : null;
      const output = parsed.values['--output'] ? path.resolve(parsed.values['--output']) : null;
      if (!forgeStoreRoot || !forgeInputId || !topologyFile || !runId
        || !journalFile || !keyFile || !output) {
        throw new UwcCliError(
          'usage_error',
          'adapter bridge-authenticated-client-flow-lifecycle requires --forge-store DIR --forge-input SHA256 --topology FILE --run ID --journal FILE --key FILE --output FILE',
          2,
        );
      }
      await assertOutputPathAvailable(output);
      const signer = loadCapabilitySigner(keyFile);
      const journal = new AttemptJournal(journalFile);
      try {
        const [forgeInput, topology] = await Promise.all([
          new AuthenticatedDeploymentForgeInputStore(forgeStoreRoot).get(forgeInputId, {
            trustedKeyIds: [signer.keyId],
          }),
          readJson(topologyFile),
        ]);
        const topologyKeys = Object.keys(topology ?? {}).sort();
        if (topology?.schema !== 'apc-client-flow-declared-lifecycle-binding.v1'
          || canonicalJson(topologyKeys)
            !== canonicalJson(['graph', 'lifecycle', 'operationBindings', 'schema'].sort())
          || !Array.isArray(topology.operationBindings)) {
          throw new UwcCliError(
            'client_flow_lifecycle_topology_invalid',
            'declared-lifecycle topology file has an invalid fixed shape',
            12,
          );
        }
        const payload = forgeInput.body.payload;
        const result = compileClientFlowLifecycleEvidenceBridge({
          coldCandidate: payload.candidate,
          artifacts: payload.artifacts,
          result: payload.result,
          seed: payload.seed,
          graph: topology.graph,
          lifecycle: topology.lifecycle,
          operationBindings: topology.operationBindings,
          journal,
          runId,
          signer,
        });
        await writeExclusiveJson(output, result);
        printResult({
          schema: 'apc-authenticated-client-flow-lifecycle-bridge-cli-result.v1',
          product: 'Application Protocol Compiler',
          cli: 'apc',
          version,
          maturity: 'research-preview',
          status: result.status,
          sourceClass: forgeInput.body.provenance.sourceClass,
          forgeInputId,
          witnessSha256: forgeInput.body.provenance.witnessSha256,
          revalidationReceiptSha256:
            forgeInput.body.provenance.revalidationReceiptSha256,
          runId,
          lifecyclePhases: result.bridge.body.subject.mature.phaseCount,
          mappedTopologyNodes: result.bridge.body.predicate.mappings.length,
          witnessedColdOperations:
            result.bridge.body.predicate.witnessClassification.witnessedOperationCount,
          bridgeStatementSha256: result.bridge.body.bridgeStatementSha256,
          coldCandidateSha256: result.bridge.body.subject.cold.candidateSha256,
          matureCandidateDigest: result.bridge.body.subject.mature.candidateDigest,
          sourceRevalidationRequests: forgeInput.body.sourceRevalidationRequests,
          targetRequests: 0,
          authority: result.authority,
          output,
        }, parsed.switches.has('--json'));
        return 0;
      } catch (error) {
        if (error instanceof UwcCliError) throw error;
        if (error instanceof AuthenticatedDeploymentForgeInputError
          || error instanceof ClientFlowLifecycleEvidenceBridgeError
          || error instanceof AdapterCandidateError
          || error instanceof AttemptJournalError
          || error instanceof TypeError) {
          throw new UwcCliError(
            error.code ?? 'authenticated_client_flow_lifecycle_bridge_failed',
            error.message,
            12,
          );
        }
        throw error;
      } finally {
        journal.close();
      }
    }
    if (action === 'bridge-protocol-lifecycle') {
      const parsed = parseFlags(argv.slice(2), new Set([
        '--candidate', '--run', '--journal', '--key', '--output', '--json',
      ]));
      const candidateFile = parsed.values['--candidate']
        ? path.resolve(parsed.values['--candidate']) : null;
      const runId = parsed.values['--run'];
      const journalFile = parsed.values['--journal']
        ? path.resolve(parsed.values['--journal']) : null;
      const keyFile = parsed.values['--key'] ? path.resolve(parsed.values['--key']) : null;
      const output = parsed.values['--output'] ? path.resolve(parsed.values['--output']) : null;
      if (!candidateFile || !runId || !journalFile || !keyFile || !output) {
        throw new UwcCliError(
          'usage_error',
          'adapter bridge-protocol-lifecycle requires --candidate FILE --run ID --journal FILE --key FILE --output FILE',
          2,
        );
      }
      await assertOutputPathAvailable(output);
      const signer = loadCapabilitySigner(keyFile);
      const journal = new AttemptJournal(journalFile);
      try {
        const row = journal.readLifecycleRun(runId);
        if (!row) {
          throw new ProtocolLifecycleEvidenceBridgeError(
            'protocol_lifecycle_bridge_run_missing',
            `publisher lifecycle run ${runId} is missing`,
          );
        }
        const payload = validateOperationGraphLifecycleRunRecord(row);
        const result = compilePublisherProtocolLifecycleEvidenceBridge({
          candidate: await readJson(candidateFile),
          accountBinding: payload.graph.accountBinding,
          journal,
          runId,
          signer,
        });
        await writeExclusiveJson(output, result);
        printResult({
          schema: 'apc-protocol-lifecycle-evidence-bridge-cli-result.v1',
          product: 'Application Protocol Compiler',
          cli: 'apc',
          version,
          maturity: 'research-preview',
          status: result.status,
          runId,
          lifecyclePhases: result.bridge.body.subject.mature.phaseCount,
          mappedTopologyNodes: result.bridge.body.predicate.mappings.length,
          sourceProtocolSha256:
            result.bridge.body.subject.source.sourceProtocolSha256,
          bridgeStatementSha256: result.bridge.body.bridgeStatementSha256,
          matureCandidateDigest: result.bridge.body.subject.mature.candidateDigest,
          targetRequests: 0,
          authority: result.authority,
          output,
        }, parsed.switches.has('--json'));
        return 0;
      } catch (error) {
        if (error instanceof ProtocolLifecycleEvidenceBridgeError
          || error instanceof OperationGraphLifecycleRunError
          || error instanceof AdapterCandidateError
          || error instanceof AttemptJournalError
          || error instanceof TypeError) {
          throw new UwcCliError(
            error.code ?? 'protocol_lifecycle_evidence_bridge_failed',
            error.message,
            12,
          );
        }
        throw error;
      } finally {
        journal.close();
      }
    }
    if (action === 'admit-client-flow-spine') {
      const parsed = parseFlags(
        argv.slice(2),
        new Set([
          '--bridge', '--journal', '--key', '--graph', '--lifecycle', '--output', '--json',
        ]),
        new Set(['--bridge']),
      );
      const bridgeFiles = parsed.values['--bridge'];
      const journalFile = parsed.values['--journal']
        ? path.resolve(parsed.values['--journal']) : null;
      const keyFile = parsed.values['--key'] ? path.resolve(parsed.values['--key']) : null;
      const graphFile = parsed.values['--graph']
        ? path.resolve(parsed.values['--graph']) : null;
      const lifecycleFile = parsed.values['--lifecycle']
        ? path.resolve(parsed.values['--lifecycle']) : null;
      const output = parsed.values['--output'] ? path.resolve(parsed.values['--output']) : null;
      if (!Array.isArray(bridgeFiles) || bridgeFiles.length < 2 || !journalFile || !keyFile
        || !graphFile || !lifecycleFile || !output) {
        throw new UwcCliError(
          'usage_error',
          'adapter admit-client-flow-spine requires at least two --bridge FILE values, --journal FILE, --key FILE, --graph FILE, --lifecycle FILE, and --output FILE',
          2,
        );
      }
      await assertOutputPathAvailable(output);
      const signer = loadCapabilitySigner(keyFile);
      const journal = new AttemptJournal(journalFile);
      try {
        const [bridgeResults, currentGraph, currentLifecycle] = await Promise.all([
          Promise.all(bridgeFiles.map(file => readJson(path.resolve(file)))),
          readJson(graphFile),
          readJson(lifecycleFile),
        ]);
        const result = compileClientFlowSpineEntry({
          bridgeResults,
          journal,
          currentGraph,
          currentLifecycle,
          trustedKeyIds: [signer.keyId],
        });
        await writeExclusiveJson(output, result);
        printResult({
          schema: 'apc-client-flow-spine-entry-cli-result.v1',
          product: 'Application Protocol Compiler',
          cli: 'apc',
          version,
          maturity: 'research-preview',
          status: result.status,
          spineEntrySha256: result.spineEntrySha256,
          bridgeCount: result.admission.bridgeCount,
          actionJobs: result.admission.jobIds.length,
          distinctSessionBindings:
            result.admission.independence.distinctSessionBindings,
          distinctPrivateInputBindings:
            result.admission.independence.distinctPrivateInputBindings,
          r32ReconciliationDigest: result.nativeSpine.r32ReconciliationDigest,
          r33MinimizationDigest: result.nativeSpine.r33MinimizationDigest,
          r34FalsificationDigest: result.nativeSpine.r34FalsificationDigest,
          r35CurrentEvidenceCheckDigest:
            result.nativeSpine.r35CurrentEvidenceCheckDigest,
          mayProceedToLiveShadow: result.decision.mayProceedToLiveShadow,
          targetRequests: 0,
          authority: result.authority,
          output,
        }, parsed.switches.has('--json'));
        return 0;
      } catch (error) {
        if (error instanceof ClientFlowSpineEntryError
          || error instanceof AdapterCandidateError
          || error instanceof AdapterReconciliationError
          || error instanceof AdapterMinimizationError
          || error instanceof AdapterFalsificationError
          || error instanceof AdapterCurrentEvidenceError
          || error instanceof AttemptJournalError
          || error instanceof TypeError) {
          throw new UwcCliError(error.code ?? 'client_flow_spine_entry_failed', error.message, 12);
        }
        throw error;
      } finally {
        journal.close();
      }
    }
    if (action === 'admit-client-flow-lifecycle-spine') {
      const parsed = parseFlags(
        argv.slice(2),
        new Set([
          '--bridge', '--journal', '--key', '--graph', '--lifecycle', '--output', '--json',
        ]),
        new Set(['--bridge']),
      );
      const bridgeFiles = parsed.values['--bridge'];
      const journalFile = parsed.values['--journal']
        ? path.resolve(parsed.values['--journal']) : null;
      const keyFile = parsed.values['--key'] ? path.resolve(parsed.values['--key']) : null;
      const graphFile = parsed.values['--graph']
        ? path.resolve(parsed.values['--graph']) : null;
      const lifecycleFile = parsed.values['--lifecycle']
        ? path.resolve(parsed.values['--lifecycle']) : null;
      const output = parsed.values['--output'] ? path.resolve(parsed.values['--output']) : null;
      if (!Array.isArray(bridgeFiles) || bridgeFiles.length < 2 || !journalFile || !keyFile
        || !graphFile || !lifecycleFile || !output) {
        throw new UwcCliError(
          'usage_error',
          'adapter admit-client-flow-lifecycle-spine requires at least two --bridge FILE values, --journal FILE, --key FILE, --graph FILE, --lifecycle FILE, and --output FILE',
          2,
        );
      }
      await assertOutputPathAvailable(output);
      const signer = loadCapabilitySigner(keyFile);
      const journal = new AttemptJournal(journalFile);
      try {
        const [bridgeResults, currentGraph, currentLifecycle] = await Promise.all([
          Promise.all(bridgeFiles.map(file => readJson(path.resolve(file)))),
          readJson(graphFile),
          readJson(lifecycleFile),
        ]);
        const result = compileClientFlowLifecycleSpineEntry({
          bridgeResults,
          journal,
          currentGraph,
          currentLifecycle,
          trustedKeyIds: [signer.keyId],
        });
        await writeExclusiveJson(output, result);
        printResult({
          schema: 'apc-client-flow-lifecycle-spine-entry-cli-result.v1',
          product: 'Application Protocol Compiler',
          cli: 'apc',
          version,
          maturity: 'research-preview',
          status: result.status,
          spineEntrySha256: result.spineEntrySha256,
          bridgeCount: result.admission.bridgeCount,
          lifecycleRuns: result.admission.runIds.length,
          lifecyclePhases: result.admission.matureSemantics.phaseCount,
          distinctSessionBindings:
            result.admission.independence.distinctSessionBindings,
          distinctPrivateInputBindings:
            result.admission.independence.distinctPrivateInputBindings,
          r32ReconciliationDigest: result.nativeSpine.r32ReconciliationDigest,
          r33MinimizationDigest: result.nativeSpine.r33MinimizationDigest,
          r34FalsificationDigest: result.nativeSpine.r34FalsificationDigest,
          r35CurrentEvidenceCheckDigest:
            result.nativeSpine.r35CurrentEvidenceCheckDigest,
          mayProceedToLiveShadow: result.decision.mayProceedToLiveShadow,
          targetRequests: 0,
          authority: result.authority,
          output,
        }, parsed.switches.has('--json'));
        return 0;
      } catch (error) {
        if (error instanceof ClientFlowLifecycleSpineEntryError
          || error instanceof ClientFlowLifecycleEvidenceBridgeError
          || error instanceof AdapterCandidateError
          || error instanceof AdapterReconciliationError
          || error instanceof AdapterMinimizationError
          || error instanceof AdapterFalsificationError
          || error instanceof AdapterCurrentEvidenceError
          || error instanceof AttemptJournalError
          || error instanceof TypeError) {
          throw new UwcCliError(
            error.code ?? 'client_flow_lifecycle_spine_entry_failed',
            error.message,
            12,
          );
        }
        throw error;
      } finally {
        journal.close();
      }
    }
    if (action === 'admit-authenticated-client-flow-lifecycle-spine') {
      const parsed = parseFlags(
        argv.slice(2),
        new Set([
          '--forge-store', '--forge-input', '--run', '--topology', '--journal', '--key',
          '--graph', '--lifecycle', '--account-equivalence', '--output', '--json',
        ]),
        new Set(['--forge-input', '--run', '--account-equivalence']),
      );
      const forgeStoreRoot = parsed.values['--forge-store']
        ? path.resolve(parsed.values['--forge-store']) : null;
      const forgeInputIds = parsed.values['--forge-input'];
      const runIds = parsed.values['--run'];
      const accountEquivalenceFiles = parsed.values['--account-equivalence'];
      const topologyFile = parsed.values['--topology']
        ? path.resolve(parsed.values['--topology']) : null;
      const journalFile = parsed.values['--journal']
        ? path.resolve(parsed.values['--journal']) : null;
      const keyFile = parsed.values['--key'] ? path.resolve(parsed.values['--key']) : null;
      const graphFile = parsed.values['--graph']
        ? path.resolve(parsed.values['--graph']) : null;
      const lifecycleFile = parsed.values['--lifecycle']
        ? path.resolve(parsed.values['--lifecycle']) : null;
      const output = parsed.values['--output'] ? path.resolve(parsed.values['--output']) : null;
      if (!forgeStoreRoot || !Array.isArray(forgeInputIds) || forgeInputIds.length < 2
        || forgeInputIds.length > 16
        || !Array.isArray(runIds) || runIds.length !== forgeInputIds.length
        || (accountEquivalenceFiles !== undefined
          && (!Array.isArray(accountEquivalenceFiles)
            || accountEquivalenceFiles.length !== forgeInputIds.length))
        || !topologyFile || !journalFile || !keyFile || !graphFile || !lifecycleFile
        || !output) {
        throw new UwcCliError(
          'usage_error',
          'adapter admit-authenticated-client-flow-lifecycle-spine requires --forge-store DIR, matching pairs of 2-16 --forge-input SHA256 and --run ID values, optional matching --account-equivalence FILE values, --topology FILE, --journal FILE, --key FILE, --graph FILE, --lifecycle FILE, and --output FILE',
          2,
        );
      }
      await assertOutputPathAvailable(output);
      const signer = loadCapabilitySigner(keyFile);
      const journal = new AttemptJournal(journalFile);
      try {
        const store = new AuthenticatedDeploymentForgeInputStore(forgeStoreRoot);
        const [forgeInputs, topology, currentGraph, currentLifecycle,
          accountEquivalenceAttestations] = await Promise.all([
          Promise.all(forgeInputIds.map(inputId => store.get(inputId, {
            trustedKeyIds: [signer.keyId],
          }))),
          readJson(topologyFile),
          readJson(graphFile),
          readJson(lifecycleFile),
          accountEquivalenceFiles === undefined ? Promise.resolve(null)
            : Promise.all(accountEquivalenceFiles.map(file => readJson(path.resolve(file)))),
        ]);
        const brokerTrust = accountEquivalenceAttestations === null ? null
          : loadBrokerAccountEquivalenceTrust(brokerAccountEquivalenceTrustPath({
            forgeInputs,
            topology,
            currentGraph,
          }));
        if (brokerTrust) {
          for (const attestation of accountEquivalenceAttestations) {
            assertBrokerAccountEquivalenceIssuer(attestation, brokerTrust);
          }
        }
        const topologyKeys = Object.keys(topology ?? {}).sort();
        if (topology?.schema !== 'apc-client-flow-declared-lifecycle-topology.v1'
          || canonicalJson(topologyKeys)
            !== canonicalJson(['graph', 'lifecycle', 'schema'].sort())) {
          throw new UwcCliError(
            'client_flow_lifecycle_topology_invalid',
            'declared-lifecycle topology file has an invalid fixed shape',
            12,
          );
        }
        const result = compileAuthenticatedDeploymentLifecycleSpineEntry({
          forgeInputs,
          runIds,
          graph: topology.graph,
          lifecycle: topology.lifecycle,
          journal,
          currentGraph,
          currentLifecycle,
          signer,
          ...(accountEquivalenceAttestations === null ? {} : {
            accountEquivalenceAttestations,
            trustedBrokerKeyIds: brokerTrust.trustedBrokerKeyIds,
          }),
        });
        await writeExclusiveJson(output, result);
        const body = result.body;
        if (result.schema
          === 'apc-authenticated-deployment-lifecycle-spine-entry-envelope.v2') {
          printResult({
            schema: 'apc-authenticated-client-flow-lifecycle-spine-entry-cli-result.v2',
            product: 'Application Protocol Compiler',
            cli: 'apc',
            version,
            maturity: 'research-preview',
            status: body.status,
            entrySha256: body.entrySha256,
            spineEntrySha256: body.spineEntry.spineEntrySha256,
            sourceClass: body.admission.sourceClass,
            applicationOrigin: body.admission.applicationOrigin,
            lifecycleOrigin: body.admission.lifecycleOrigin,
            accountJoinKind: body.admission.accountJoinKind,
            authenticatedSourceCaptures: body.admission.sourceCount,
            distinctAuthenticatedSessions:
              body.admission.independence.distinctAuthenticatedSessions,
            distinctLifecycleSessions:
              body.admission.independence.distinctLifecycleSessions,
            distinctAccountEquivalenceAttestations:
              body.admission.independence.distinctAccountEquivalenceAttestations,
            lifecycleRuns: body.admission.independence.distinctLifecycleRuns,
            accountJoinVerification: body.admission.accountJoinVerification,
            brokerAccountEquivalenceVerified:
              body.decision.brokerAccountEquivalenceVerified,
            innerSpineStatus: body.decision.innerSpineStatus,
            innerSpineMayProceedToLiveShadow:
              body.decision.innerSpineMayProceedToLiveShadow,
            mayProceedToLiveShadow: false,
            realOriginQualified: false,
            targetRequests: 0,
            authority: body.authority,
            output,
          }, parsed.switches.has('--json'));
          return 0;
        }
        printResult({
          schema: 'apc-authenticated-client-flow-lifecycle-spine-entry-cli-result.v1',
          product: 'Application Protocol Compiler',
          cli: 'apc',
          version,
          maturity: 'research-preview',
          status: body.status,
          entrySha256: body.entrySha256,
          spineEntrySha256: body.spineEntry.spineEntrySha256,
          sourceClass: body.admission.sourceClass,
          applicationOrigin: body.admission.applicationOrigin,
          authenticatedSourceCaptures: body.admission.sourceCount,
          distinctAuthenticatedSessions:
            body.admission.independence.distinctAuthenticatedSessions,
          distinctPublicRevalidations:
            body.admission.independence.distinctPublicRevalidations,
          lifecycleRuns: body.admission.independence.distinctLifecycleRuns,
          distinctPrivateInputBindings:
            body.admission.independence.distinctPrivateInputBindings,
          historicalAccountJoinVerification:
            body.admission.historicalAccountJoinVerification,
          matureBridgeImplementationUnchanged:
            body.admission.matureBridgeImplementationUnchanged,
          matureSpineImplementationUnchanged:
            body.admission.matureSpineImplementationUnchanged,
          singleSignerLineageVerified: body.admission.singleSignerLineageVerified,
          topologyBindingsDerived: body.admission.topologyBindingsDerived,
          topologyBindingScope: body.admission.topologyBindingScope,
          urlSlotCodecCompared: body.admission.urlSlotCodecCompared,
          urlBindingValueFlowCompared: body.admission.urlBindingValueFlowCompared,
          mappingAuthority: body.admission.mappingAuthority,
          innerSpineStatus: body.decision.innerSpineStatus,
          innerSpineMayProceedToLiveShadow:
            body.decision.innerSpineMayProceedToLiveShadow,
          mayProceedToLiveShadow: body.decision.mayProceedToLiveShadow,
          realOriginQualified: false,
          targetRequests: 0,
          authority: body.authority,
          output,
        }, parsed.switches.has('--json'));
        return 0;
      } catch (error) {
        if (error instanceof UwcCliError) throw error;
        if (error instanceof AuthenticatedDeploymentLifecycleSpineEntryError
          || error instanceof BrokerAccountEquivalenceTrustError
          || error instanceof AuthenticatedDeploymentForgeInputError
          || error instanceof ClientFlowLifecycleSpineEntryError
          || error instanceof ClientFlowLifecycleEvidenceBridgeError
          || error instanceof AdapterCandidateError
          || error instanceof AdapterReconciliationError
          || error instanceof AdapterMinimizationError
          || error instanceof AdapterFalsificationError
          || error instanceof AdapterCurrentEvidenceError
          || error instanceof AttemptJournalError
          || error instanceof TypeError) {
          throw new UwcCliError(
            error.code ?? 'authenticated_client_flow_lifecycle_spine_entry_failed',
            error.message,
            12,
          );
        }
        throw error;
      } finally {
        journal.close();
      }
    }
    if (action === 'admit-authenticated-client-flow-lifecycle-value-flow') {
      const parsed = parseFlags(
        argv.slice(2),
        new Set([
          '--forge-store', '--forge-input', '--run', '--topology', '--journal', '--key',
          '--graph', '--lifecycle', '--account-equivalence', '--output', '--json',
        ]),
        new Set(['--forge-input', '--run', '--account-equivalence']),
      );
      const forgeStoreRoot = parsed.values['--forge-store']
        ? path.resolve(parsed.values['--forge-store']) : null;
      const forgeInputIds = parsed.values['--forge-input'];
      const runIds = parsed.values['--run'];
      const accountEquivalenceFiles = parsed.values['--account-equivalence'];
      const topologyFile = parsed.values['--topology']
        ? path.resolve(parsed.values['--topology']) : null;
      const journalFile = parsed.values['--journal']
        ? path.resolve(parsed.values['--journal']) : null;
      const keyFile = parsed.values['--key'] ? path.resolve(parsed.values['--key']) : null;
      const graphFile = parsed.values['--graph']
        ? path.resolve(parsed.values['--graph']) : null;
      const lifecycleFile = parsed.values['--lifecycle']
        ? path.resolve(parsed.values['--lifecycle']) : null;
      const output = parsed.values['--output'] ? path.resolve(parsed.values['--output']) : null;
      if (!forgeStoreRoot || !Array.isArray(forgeInputIds) || forgeInputIds.length < 2
        || forgeInputIds.length > 16
        || !Array.isArray(runIds) || runIds.length !== forgeInputIds.length
        || (accountEquivalenceFiles !== undefined
          && (!Array.isArray(accountEquivalenceFiles)
            || accountEquivalenceFiles.length !== forgeInputIds.length))
        || !topologyFile || !journalFile || !keyFile || !graphFile || !lifecycleFile
        || !output) {
        throw new UwcCliError(
          'usage_error',
          'adapter admit-authenticated-client-flow-lifecycle-value-flow requires --forge-store DIR, matching pairs of 2-16 --forge-input SHA256 and --run ID values, optional matching --account-equivalence FILE values, --topology FILE, --journal FILE, --key FILE, --graph FILE, --lifecycle FILE, and --output FILE',
          2,
        );
      }
      await assertOutputPathAvailable(output);
      const signer = loadCapabilitySigner(keyFile);
      const journal = new AttemptJournal(journalFile);
      try {
        const store = new AuthenticatedDeploymentForgeInputStore(forgeStoreRoot);
        const [forgeInputs, topology, currentGraph, currentLifecycle,
          accountEquivalenceAttestations] = await Promise.all([
          Promise.all(forgeInputIds.map(inputId => store.get(inputId, {
            trustedKeyIds: [signer.keyId],
          }))),
          readJson(topologyFile),
          readJson(graphFile),
          readJson(lifecycleFile),
          accountEquivalenceFiles === undefined ? Promise.resolve(null)
            : Promise.all(accountEquivalenceFiles.map(file => readJson(path.resolve(file)))),
        ]);
        const brokerTrust = accountEquivalenceAttestations === null ? null
          : loadBrokerAccountEquivalenceTrust(brokerAccountEquivalenceTrustPath({
            forgeInputs,
            topology,
            currentGraph,
          }));
        if (brokerTrust) {
          for (const attestation of accountEquivalenceAttestations) {
            assertBrokerAccountEquivalenceIssuer(attestation, brokerTrust);
          }
        }
        const topologyKeys = Object.keys(topology ?? {}).sort();
        if (topology?.schema !== 'apc-client-flow-declared-lifecycle-topology.v1'
          || canonicalJson(topologyKeys)
            !== canonicalJson(['graph', 'lifecycle', 'schema'].sort())) {
          throw new UwcCliError(
            'client_flow_lifecycle_topology_invalid',
            'declared-lifecycle topology file has an invalid fixed shape',
            12,
          );
        }
        const result = compileAuthenticatedDeploymentLifecycleValueFlowEntry({
          forgeInputs,
          runIds,
          graph: topology.graph,
          lifecycle: topology.lifecycle,
          journal,
          currentGraph,
          currentLifecycle,
          signer,
          ...(accountEquivalenceAttestations === null ? {} : {
            accountEquivalenceAttestations,
            trustedBrokerKeyIds: brokerTrust.trustedBrokerKeyIds,
          }),
        });
        await writeExclusiveJson(output, result);
        const entry = result.entry;
        if (result.schema
          === 'apc-authenticated-deployment-lifecycle-value-flow-attestation.v2') {
          printResult({
            schema:
              'apc-authenticated-client-flow-lifecycle-value-flow-cli-result.v2',
            product: 'Application Protocol Compiler',
            cli: 'apc',
            version,
            maturity: 'research-preview',
            status: entry.status,
            entrySha256: entry.entrySha256,
            attestationSha256: result.attestationSha256,
            authenticatedSpineEntrySha256:
              entry.admission.authenticatedSpineEntrySha256,
            sourceClass: entry.authenticatedSpineEntry.body.admission.sourceClass,
            applicationOrigin: entry.admission.applicationOrigin,
            lifecycleOrigin: entry.admission.lifecycleOrigin,
            accountJoinKind: entry.admission.accountJoinKind,
            brokerAccountEquivalenceVerified:
              entry.admission.brokerAccountEquivalenceVerified,
            authenticatedSourceCaptures: entry.admission.sourceCount,
            lifecycleRuns: entry.admission.runIds.length,
            mappedTopologyNodes: entry.admission.comparisonCount,
            responseAdaptations: entry.admission.responseAdaptationCount,
            valueFlowSemanticsSha256: entry.admission.valueFlowSemanticsSha256,
            mappingAuthority: entry.admission.mappingAuthority,
            mappingAuthorityScope: entry.admission.mappingAuthorityScope,
            securityMaterializationCompared:
              entry.admission.securityMaterializationCompared,
            liveShadowPreconditionsSatisfiedAtCompilation:
              entry.decision.liveShadowPreconditionsSatisfiedAtCompilation,
            requiresFreshLiveShadowAdmission:
              entry.decision.requiresFreshLiveShadowAdmission,
            liveShadowAuthorityGranted: false,
            realOriginQualified: false,
            targetRequests: 0,
            authority: entry.authority,
            output,
          }, parsed.switches.has('--json'));
          return 0;
        }
        printResult({
          schema: 'apc-authenticated-client-flow-lifecycle-value-flow-cli-result.v1',
          product: 'Application Protocol Compiler',
          cli: 'apc',
          version,
          maturity: 'research-preview',
          status: entry.status,
          entrySha256: entry.entrySha256,
          attestationSha256: result.attestationSha256,
          authenticatedSpineEntrySha256:
            entry.admission.authenticatedSpineEntrySha256,
          sourceClass: entry.authenticatedSpineEntry.body.admission.sourceClass,
          applicationOrigin: entry.admission.applicationOrigin,
          authenticatedSourceCaptures: entry.admission.sourceCount,
          lifecycleRuns: entry.admission.runIds.length,
          mappedTopologyNodes: entry.admission.comparisonCount,
          responseAdaptations: entry.admission.responseAdaptationCount,
          valueFlowSemanticsSha256: entry.admission.valueFlowSemanticsSha256,
          topologyBindingScope: entry.admission.topologyBindingScope,
          mappingAuthority: entry.admission.mappingAuthority,
          mappingAuthorityScope: entry.admission.mappingAuthorityScope,
          uriComponentCodecSemantics:
            entry.admission.uriComponentCodecSemantics,
          requestBodyBytesCompared: entry.admission.requestBodyBytesCompared,
          responseSourceCausalityCompared:
            entry.admission.responseSourceCausalityCompared,
          innerSpineStatus: entry.decision.innerSpineStatus,
          liveShadowPreconditionsSatisfiedAtCompilation:
            entry.decision.liveShadowPreconditionsSatisfiedAtCompilation,
          requiresFreshLiveShadowAdmission:
            entry.decision.requiresFreshLiveShadowAdmission,
          liveShadowAuthorityGranted: entry.decision.liveShadowAuthorityGranted,
          realOriginQualified: false,
          targetRequests: 0,
          authority: entry.authority,
          output,
        }, parsed.switches.has('--json'));
        return 0;
      } catch (error) {
        if (error instanceof UwcCliError) throw error;
        if (error instanceof AuthenticatedDeploymentLifecycleValueFlowEntryError
          || error instanceof BrokerAccountEquivalenceTrustError
          || error instanceof ClientFlowLifecycleValueFlowError
          || error instanceof DsseEd25519Error
          || error instanceof AuthenticatedDeploymentLifecycleSpineEntryError
          || error instanceof AuthenticatedDeploymentForgeInputError
          || error instanceof ClientFlowLifecycleSpineEntryError
          || error instanceof ClientFlowLifecycleEvidenceBridgeError
          || error instanceof AdapterCandidateError
          || error instanceof AdapterReconciliationError
          || error instanceof AdapterMinimizationError
          || error instanceof AdapterFalsificationError
          || error instanceof AdapterCurrentEvidenceError
          || error instanceof AttemptJournalError
          || error instanceof TypeError) {
          throw new UwcCliError(
            error.code ?? 'authenticated_client_flow_lifecycle_value_flow_entry_failed',
            error.message,
            12,
          );
        }
        throw error;
      } finally {
        journal.close();
      }
    }
    if (action === 'admit-protocol-lifecycle-spine') {
      const parsed = parseFlags(
        argv.slice(2),
        new Set([
          '--candidate', '--bridge', '--journal', '--key', '--graph', '--lifecycle',
          '--output', '--json',
        ]),
        new Set(['--bridge']),
      );
      const candidateFile = parsed.values['--candidate']
        ? path.resolve(parsed.values['--candidate']) : null;
      const bridgeFiles = parsed.values['--bridge'];
      const journalFile = parsed.values['--journal']
        ? path.resolve(parsed.values['--journal']) : null;
      const keyFile = parsed.values['--key'] ? path.resolve(parsed.values['--key']) : null;
      const graphFile = parsed.values['--graph']
        ? path.resolve(parsed.values['--graph']) : null;
      const lifecycleFile = parsed.values['--lifecycle']
        ? path.resolve(parsed.values['--lifecycle']) : null;
      const output = parsed.values['--output'] ? path.resolve(parsed.values['--output']) : null;
      if (!candidateFile || !Array.isArray(bridgeFiles) || bridgeFiles.length < 2
        || !journalFile || !keyFile || !graphFile || !lifecycleFile || !output) {
        throw new UwcCliError(
          'usage_error',
          'adapter admit-protocol-lifecycle-spine requires --candidate FILE, at least two --bridge FILE values, --journal FILE, --key FILE, --graph FILE, --lifecycle FILE, and --output FILE',
          2,
        );
      }
      await assertOutputPathAvailable(output);
      const signer = loadCapabilitySigner(keyFile);
      const journal = new AttemptJournal(journalFile);
      try {
        const [sourceCandidate, bridgeResults, currentGraph, currentLifecycle] = await Promise.all([
          readJson(candidateFile),
          Promise.all(bridgeFiles.map(file => readJson(path.resolve(file)))),
          readJson(graphFile),
          readJson(lifecycleFile),
        ]);
        const result = compileProtocolLifecycleSpineEntry({
          sourceCandidate,
          bridgeResults,
          journal,
          currentGraph,
          currentLifecycle,
          trustedKeyIds: [signer.keyId],
        });
        await writeExclusiveJson(output, result);
        printResult({
          schema: 'apc-protocol-lifecycle-spine-entry-cli-result.v1',
          product: 'Application Protocol Compiler',
          cli: 'apc',
          version,
          maturity: 'research-preview',
          status: result.status,
          spineEntrySha256: result.spineEntrySha256,
          sourceProtocolSha256:
            result.admission.sourceSemantics.sourceProtocolSha256,
          bridgeCount: result.admission.bridgeCount,
          lifecycleRuns: result.admission.runIds.length,
          lifecyclePhases: result.admission.matureSemantics.phaseCount,
          distinctSessionBindings:
            result.admission.independence.distinctSessionBindings,
          distinctPrivateInputBindings:
            result.admission.independence.distinctPrivateInputBindings,
          r32ReconciliationDigest: result.nativeSpine.r32ReconciliationDigest,
          r33MinimizationDigest: result.nativeSpine.r33MinimizationDigest,
          r34FalsificationDigest: result.nativeSpine.r34FalsificationDigest,
          r35CurrentEvidenceCheckDigest:
            result.nativeSpine.r35CurrentEvidenceCheckDigest,
          mayProceedToLiveShadow: result.decision.mayProceedToLiveShadow,
          targetRequests: 0,
          authority: result.authority,
          output,
        }, parsed.switches.has('--json'));
        return 0;
      } catch (error) {
        if (error instanceof ProtocolLifecycleSpineEntryError
          || error instanceof ProtocolLifecycleEvidenceBridgeError
          || error instanceof AdapterCandidateError
          || error instanceof AdapterReconciliationError
          || error instanceof AdapterMinimizationError
          || error instanceof AdapterFalsificationError
          || error instanceof AdapterCurrentEvidenceError
          || error instanceof AttemptJournalError
          || error instanceof TypeError) {
          throw new UwcCliError(
            error.code ?? 'protocol_lifecycle_spine_entry_failed',
            error.message,
            12,
          );
        }
        throw error;
      } finally {
        journal.close();
      }
    }
    if (action === 'reconcile') {
      const parsed = parseFlags(
        argv.slice(2),
        new Set(['--run', '--journal', '--output', '--json']),
        new Set(['--run']),
      );
      const runIds = parsed.values['--run'];
      const journalFile = parsed.values['--journal'];
      const output = parsed.values['--output'] ? path.resolve(parsed.values['--output']) : null;
      if (!Array.isArray(runIds) || runIds.length < 2 || !journalFile || !output) {
        throw new UwcCliError(
          'usage_error',
          'adapter reconcile requires at least two --run ID values, --journal FILE, and --output FILE',
          2,
        );
      }
      await assertOutputPathAvailable(output);
      const journal = new AttemptJournal(path.resolve(journalFile));
      try {
        const reconciled = reconcileEvidenceBackedAdapterCandidates({ journal, runIds });
        await writeExclusiveJson(output, reconciled);
        const report = {
          schema: 'apc-adapter-reconcile-result.v1',
          product: 'Application Protocol Compiler',
          cli: 'apc',
          version,
          maturity: 'research-preview',
          status: 'replay_verified_candidate',
          adapterDigest: reconciled.adapter.adapterDigest,
          reconciliationDigest: reconciled.reconciliationDigest,
          evidenceRuns: reconciled.independence.completedEvidenceRuns,
          distinctInputBindings: reconciled.independence.distinctInputBindings,
          dispatchAuthority: false,
          dispatched: false,
          targetRequests: 0,
          output,
        };
        printResult(report, parsed.switches.has('--json'));
        return 0;
      } catch (error) {
        if (error instanceof AdapterCandidateError || error instanceof AdapterReconciliationError
          || error instanceof AttemptJournalError) {
          throw new UwcCliError(error.code, error.message, 12);
        }
        throw error;
      } finally {
        journal.close();
      }
    }
    if (action === 'reconcile-action') {
      const parsed = parseFlags(
        argv.slice(2),
        new Set(['--job', '--journal', '--output', '--json']),
        new Set(['--job']),
      );
      const jobIds = parsed.values['--job'];
      const journalFile = parsed.values['--journal'];
      const output = parsed.values['--output'] ? path.resolve(parsed.values['--output']) : null;
      if (!Array.isArray(jobIds) || jobIds.length < 2 || !journalFile || !output) {
        throw new UwcCliError(
          'usage_error',
          'adapter reconcile-action requires at least two --job ID values, --journal FILE, and --output FILE',
          2,
        );
      }
      await assertOutputPathAvailable(output);
      const journal = new AttemptJournal(path.resolve(journalFile));
      try {
        const reconciled = reconcileEvidenceBackedApplicationActionAdapterCandidates({
          journal,
          jobIds,
        });
        await writeExclusiveJson(output, reconciled);
        printResult({
          schema: 'apc-adapter-reconcile-result.v1',
          product: 'Application Protocol Compiler',
          cli: 'apc',
          version,
          maturity: 'research-preview',
          status: 'replay_verified_candidate',
          runKind: 'action_job',
          adapterDigest: reconciled.adapter.adapterDigest,
          reconciliationDigest: reconciled.reconciliationDigest,
          evidenceRuns: reconciled.independence.completedEvidenceRuns,
          distinctInputBindings: reconciled.independence.distinctInputBindings,
          dispatchAuthority: false,
          dispatched: false,
          targetRequests: 0,
          output,
        }, parsed.switches.has('--json'));
        return 0;
      } catch (error) {
        if (error instanceof AdapterCandidateError || error instanceof AdapterReconciliationError
          || error instanceof AttemptJournalError) {
          throw new UwcCliError(error.code, error.message, 12);
        }
        throw error;
      } finally {
        journal.close();
      }
    }
    if (action === 'minimize') {
      const parsed = parseFlags(
        argv.slice(2),
        new Set(['--run', '--journal', '--output', '--json']),
        new Set(['--run']),
      );
      const runIds = parsed.values['--run'];
      const journalFile = parsed.values['--journal'];
      const output = parsed.values['--output'] ? path.resolve(parsed.values['--output']) : null;
      if (!Array.isArray(runIds) || runIds.length < 2 || !journalFile || !output) {
        throw new UwcCliError(
          'usage_error',
          'adapter minimize requires at least two --run ID values, --journal FILE, and --output FILE',
          2,
        );
      }
      await assertOutputPathAvailable(output);
      const journal = new AttemptJournal(path.resolve(journalFile));
      try {
        const minimized = minimizeEvidenceBackedAdapter({ journal, runIds });
        await writeExclusiveJson(output, minimized);
        const report = {
          schema: 'apc-adapter-minimize-result.v1',
          product: 'Application Protocol Compiler',
          cli: 'apc',
          version,
          maturity: 'research-preview',
          status: 'replay_minimized_candidate',
          minimizationDigest: minimized.minimizationDigest,
          reconciliationDigest: minimized.sourceReconciliation.reconciliationDigest,
          evidenceRuns: minimized.replays.length,
          acceptedReductions: minimized.reduction.accepted,
          refusedReductions: minimized.reduction.refused,
          initialReducibleUnits: minimized.reduction.initialMeasure.reducibleUnits,
          finalReducibleUnits: minimized.reduction.finalMeasure.reducibleUnits,
          oneMinimalWithinTransformSet: minimized.reduction.oneMinimalWithinTransformSet,
          globalBehavioralOneMinimalClaimed: minimized.reduction.globalBehavioralOneMinimalClaimed,
          ...(Object.hasOwn(minimized.reduction, 'zeroDeletionFixedPoint') ? {
            reducerVersion: minimized.reducerVersion,
            zeroDeletionFixedPoint: minimized.reduction.zeroDeletionFixedPoint,
          } : {}),
          dispatchAuthority: false,
          dispatched: false,
          targetRequests: 0,
          output,
        };
        printResult(report, parsed.switches.has('--json'));
        return 0;
      } catch (error) {
        if (error instanceof AdapterCandidateError || error instanceof AdapterReconciliationError
          || error instanceof AdapterMinimizationError || error instanceof AttemptJournalError) {
          throw new UwcCliError(error.code, error.message, 12);
        }
        throw error;
      } finally {
        journal.close();
      }
    }
    if (action === 'minimize-action') {
      const parsed = parseFlags(
        argv.slice(2),
        new Set(['--job', '--journal', '--output', '--json']),
        new Set(['--job']),
      );
      const jobIds = parsed.values['--job'];
      const journalFile = parsed.values['--journal'];
      const output = parsed.values['--output'] ? path.resolve(parsed.values['--output']) : null;
      if (!Array.isArray(jobIds) || jobIds.length < 2 || !journalFile || !output) {
        throw new UwcCliError(
          'usage_error',
          'adapter minimize-action requires at least two --job ID values, --journal FILE, and --output FILE',
          2,
        );
      }
      await assertOutputPathAvailable(output);
      const journal = new AttemptJournal(path.resolve(journalFile));
      try {
        const minimized = minimizeEvidenceBackedApplicationActionAdapter({ journal, jobIds });
        await writeExclusiveJson(output, minimized);
        printResult({
          schema: 'apc-adapter-minimize-result.v1',
          product: 'Application Protocol Compiler',
          cli: 'apc',
          version,
          maturity: 'research-preview',
          status: 'replay_minimized_candidate',
          runKind: 'action_job',
          minimizationDigest: minimized.minimizationDigest,
          reconciliationDigest: minimized.sourceReconciliation.reconciliationDigest,
          evidenceRuns: minimized.replays.length,
          acceptedReductions: minimized.reduction.accepted,
          refusedReductions: minimized.reduction.refused,
          initialReducibleUnits: minimized.reduction.initialMeasure.reducibleUnits,
          finalReducibleUnits: minimized.reduction.finalMeasure.reducibleUnits,
          oneMinimalWithinTransformSet: minimized.reduction.oneMinimalWithinTransformSet,
          globalBehavioralOneMinimalClaimed: minimized.reduction.globalBehavioralOneMinimalClaimed,
          reducerVersion: minimized.reducerVersion,
          zeroDeletionFixedPoint: minimized.reduction.zeroDeletionFixedPoint,
          dispatchAuthority: false,
          dispatched: false,
          targetRequests: 0,
          output,
        }, parsed.switches.has('--json'));
        return 0;
      } catch (error) {
        if (error instanceof AdapterCandidateError || error instanceof AdapterReconciliationError
          || error instanceof AdapterMinimizationError || error instanceof AttemptJournalError) {
          throw new UwcCliError(error.code, error.message, 12);
        }
        throw error;
      } finally {
        journal.close();
      }
    }
    if (action === 'falsify') {
      const parsed = parseFlags(
        argv.slice(2),
        new Set(['--run', '--journal', '--output', '--json']),
        new Set(['--run']),
      );
      const runIds = parsed.values['--run'];
      const journalFile = parsed.values['--journal'];
      const output = parsed.values['--output'] ? path.resolve(parsed.values['--output']) : null;
      if (!Array.isArray(runIds) || runIds.length < 2 || !journalFile || !output) {
        throw new UwcCliError(
          'usage_error',
          'adapter falsify requires at least two --run ID values, --journal FILE, and --output FILE',
          2,
        );
      }
      await assertOutputPathAvailable(output);
      const journal = new AttemptJournal(path.resolve(journalFile));
      try {
        const falsified = falsifyEvidenceBackedAdapter({ journal, runIds });
        await writeExclusiveJson(output, falsified);
        const report = {
          schema: 'apc-adapter-falsify-result.v1',
          product: 'Application Protocol Compiler',
          cli: 'apc',
          version,
          maturity: 'research-preview',
          status: 'adversarially_falsified_candidate',
          falsificationDigest: falsified.falsificationDigest,
          minimizationDigest: falsified.sourceMinimization.minimizationDigest,
          evidenceRuns: falsified.coverage.evidenceRuns,
          assertionMutantsKilled: falsified.coverage.assertionMutantsKilled,
          requestDependencyMutantsKilled: falsified.coverage.requestDependencyMutantsKilled,
          allProtectedAssertionsKilled: falsified.coverage.allProtectedAssertionsKilled,
          allRequestDependenciesSensitive: falsified.coverage.allRequestDependenciesSensitive,
          ...(Object.hasOwn(falsified.coverage, 'correlationMutantsKilled') ? {
            falsifierVersion: falsified.falsifierVersion,
            correlationMutantsKilled: falsified.coverage.correlationMutantsKilled,
            allCorrelationObligationsKilled: falsified.coverage.allCorrelationObligationsKilled,
          } : {}),
          dispatchAuthority: false,
          dispatched: false,
          targetRequests: 0,
          output,
        };
        printResult(report, parsed.switches.has('--json'));
        return 0;
      } catch (error) {
        if (error instanceof AdapterCandidateError || error instanceof AdapterReconciliationError
          || error instanceof AdapterMinimizationError || error instanceof AdapterFalsificationError
          || error instanceof AttemptJournalError) {
          throw new UwcCliError(error.code, error.message, 12);
        }
        throw error;
      } finally {
        journal.close();
      }
    }
    if (action === 'falsify-action') {
      const parsed = parseFlags(
        argv.slice(2),
        new Set(['--job', '--journal', '--output', '--json']),
        new Set(['--job']),
      );
      const jobIds = parsed.values['--job'];
      const journalFile = parsed.values['--journal'];
      const output = parsed.values['--output'] ? path.resolve(parsed.values['--output']) : null;
      if (!Array.isArray(jobIds) || jobIds.length < 2 || !journalFile || !output) {
        throw new UwcCliError(
          'usage_error',
          'adapter falsify-action requires at least two --job ID values, --journal FILE, and --output FILE',
          2,
        );
      }
      await assertOutputPathAvailable(output);
      const journal = new AttemptJournal(path.resolve(journalFile));
      try {
        const falsified = falsifyEvidenceBackedApplicationActionAdapter({ journal, jobIds });
        await writeExclusiveJson(output, falsified);
        printResult({
          schema: 'apc-adapter-falsify-result.v1',
          product: 'Application Protocol Compiler',
          cli: 'apc',
          version,
          maturity: 'research-preview',
          status: 'adversarially_falsified_candidate',
          runKind: 'action_job',
          falsificationDigest: falsified.falsificationDigest,
          minimizationDigest: falsified.sourceMinimization.minimizationDigest,
          evidenceRuns: falsified.coverage.evidenceRuns,
          assertionMutantsKilled: falsified.coverage.assertionMutantsKilled,
          actionArgumentMutantsKilled: falsified.coverage.actionArgumentMutantsKilled,
          actionPreconditionMutantsKilled: falsified.coverage.actionPreconditionMutantsKilled,
          allProtectedAssertionsKilled: falsified.coverage.allProtectedAssertionsKilled,
          allRetainedArgumentsSensitive: falsified.coverage.allRetainedArgumentsSensitive,
          allActionPreconditionsKilled: falsified.coverage.allActionPreconditionsKilled,
          dispatchAuthority: false,
          dispatched: false,
          targetRequests: 0,
          output,
        }, parsed.switches.has('--json'));
        return 0;
      } catch (error) {
        if (error instanceof AdapterCandidateError || error instanceof AdapterReconciliationError
          || error instanceof AdapterMinimizationError || error instanceof AdapterFalsificationError
          || error instanceof AttemptJournalError) {
          throw new UwcCliError(error.code, error.message, 12);
        }
        throw error;
      } finally {
        journal.close();
      }
    }
    if (action === 'check-current') {
      const parsed = parseFlags(
        argv.slice(2),
        new Set(['--falsification', '--graph', '--lifecycle', '--output', '--json']),
      );
      const falsificationFile = parsed.values['--falsification'];
      const graphFile = parsed.values['--graph'];
      const lifecycleFile = parsed.values['--lifecycle'];
      const output = parsed.values['--output'] ? path.resolve(parsed.values['--output']) : null;
      if (!falsificationFile || !graphFile || !lifecycleFile || !output) {
        throw new UwcCliError(
          'usage_error',
          'adapter check-current requires --falsification FILE --graph FILE --lifecycle FILE --output FILE',
          2,
        );
      }
      await assertOutputPathAvailable(output);
      try {
        const [falsified, currentGraph, currentLifecycle] = await Promise.all([
          readJson(path.resolve(falsificationFile)),
          readJson(path.resolve(graphFile)),
          readJson(path.resolve(lifecycleFile)),
        ]);
        const checked = checkAdapterCurrentEvidence({ falsified, currentGraph, currentLifecycle });
        await writeExclusiveJson(output, checked);
        const report = {
          schema: 'apc-adapter-check-current-result.v1',
          product: 'Application Protocol Compiler',
          cli: 'apc',
          version,
          maturity: 'research-preview',
          status: checked.status,
          currentEvidenceCheckDigest: checked.currentEvidenceCheckDigest,
          falsificationDigest: checked.sourceFalsification.falsificationDigest,
          currentGraphDigest: checked.currentSnapshot.currentGraphDigest,
          currentLifecycleDigest: checked.currentSnapshot.currentLifecycleDigest,
          matched: checked.comparison.matched,
          mismatchCount: checked.comparison.mismatches.length,
          mismatchCategories: checked.decision.reasonCodes,
          additiveCurrentResponseOutputsIgnored:
            checked.comparison.additiveCurrentResponseOutputsIgnored,
          ...(Object.hasOwn(checked.comparison, 'retainedResponseCorrelations') ? {
            retainedResponseCorrelations: checked.comparison.retainedResponseCorrelations,
            retainedLifecyclePhases: checked.comparison.retainedLifecyclePhases,
            completeCorrelationContractsCompared:
              checked.comparison.completeCorrelationContractsCompared,
            completeDeclaredLifecycleCompared:
              checked.comparison.completeDeclaredLifecycleCompared,
          } : {}),
          mayProceedToLiveShadow: checked.decision.mayProceedToLiveShadow,
          dispatchAuthority: false,
          dispatched: false,
          targetRequests: 0,
          output,
        };
        printResult(report, parsed.switches.has('--json'));
        return 0;
      } catch (error) {
        if (error instanceof AdapterCurrentEvidenceError || error instanceof AdapterFalsificationError) {
          throw new UwcCliError(error.code, error.message, 12);
        }
        throw error;
      }
    }
    if (action === 'shadow-lifecycle') {
      const parsed = parseFlags(
        argv.slice(2),
        new Set(['--run', '--current-check', '--journal', '--output', '--json']),
      );
      const runId = parsed.values['--run'];
      const currentCheckFile = parsed.values['--current-check'];
      const journalFile = parsed.values['--journal'];
      const output = parsed.values['--output'] ? path.resolve(parsed.values['--output']) : null;
      if (!runId || !currentCheckFile || !journalFile || !output) {
        throw new UwcCliError(
          'usage_error',
          'adapter shadow-lifecycle requires --run ID --current-check FILE --journal FILE --output FILE',
          2,
        );
      }
      await assertOutputPathAvailable(output);
      const journal = new AttemptJournal(path.resolve(journalFile));
      try {
        const accumulated = accumulateAdapterLiveShadowLifecycle({
          journal,
          runId,
          currentEvidenceCheck: await readJson(path.resolve(currentCheckFile)),
        });
        await writeExclusiveJson(output, accumulated);
        const report = {
          schema: 'apc-adapter-shadow-lifecycle-result.v1',
          product: 'Application Protocol Compiler',
          cli: 'apc',
          version,
          maturity: 'research-preview',
          status: accumulated.status,
          runId,
          lifecycleShadowDigest: accumulated.lifecycleShadowDigest,
          currentEvidenceCheckDigest: accumulated.currentEvidenceCheckDigest,
          portableProgramDigest: accumulated.portableProgramDigest,
          matchedPhases: accumulated.phases.length,
          observedShadowTargetRequests: accumulated.observedShadowTargetRequests,
          accumulationTargetRequests: accumulated.accumulationTargetRequests,
          accumulationMutationRequests: accumulated.accumulationMutationRequests,
          mayProceedToIndependentTrial:
            accumulated.decision.mayProceedToIndependentTrial,
          mayIssueCapability: accumulated.decision.mayIssueCapability,
          warmReuseAuthority: accumulated.decision.warmReuseAuthority,
          effectDispatchAuthority: accumulated.decision.effectDispatchAuthority,
          output,
        };
        printResult(report, parsed.switches.has('--json'));
        return 0;
      } catch (error) {
        if (error instanceof AdapterLiveShadowLifecycleError
          || error instanceof AdapterLiveShadowError
          || error instanceof AdapterCurrentEvidenceError
          || error instanceof AttemptJournalError) {
          throw new UwcCliError(error.code, error.message, 12);
        }
        throw error;
      } finally {
        journal.close();
      }
    }
    if (action === 'shadow-action') {
      const parsed = parseFlags(
        argv.slice(2),
        new Set(['--job', '--current-check', '--journal', '--output', '--json']),
      );
      const jobId = parsed.values['--job'];
      const currentCheckFile = parsed.values['--current-check'];
      const journalFile = parsed.values['--journal'];
      const output = parsed.values['--output'] ? path.resolve(parsed.values['--output']) : null;
      if (!jobId || !currentCheckFile || !journalFile || !output) {
        throw new UwcCliError(
          'usage_error',
          'adapter shadow-action requires --job ID --current-check FILE --journal FILE --output FILE',
          2,
        );
      }
      await assertOutputPathAvailable(output);
      const journal = new AttemptJournal(path.resolve(journalFile));
      try {
        const accumulated = accumulateApplicationActionLiveShadowTrial({
          journal,
          jobId,
          currentEvidenceCheck: await readJson(path.resolve(currentCheckFile)),
        });
        await writeExclusiveJson(output, accumulated);
        const report = {
          schema: 'apc-application-action-shadow-trial-result.v1',
          product: 'Application Protocol Compiler',
          cli: 'apc',
          version,
          maturity: 'research-preview',
          status: accumulated.status,
          jobId,
          actionShadowDigest: accumulated.actionShadowDigest,
          currentEvidenceCheckDigest: accumulated.currentEvidenceCheckDigest,
          portableProgramDigest: accumulated.portableProgramDigest,
          matchedPhases: 1,
          observedShadowTargetRequests: accumulated.observedShadowTargetRequests,
          accumulationTargetRequests: accumulated.accumulationTargetRequests,
          accumulationMutationRequests: accumulated.accumulationMutationRequests,
          mayProceedToIndependentTrial:
            accumulated.decision.mayProceedToIndependentTrial,
          mayIssueCapability: accumulated.decision.mayIssueCapability,
          warmReuseAuthority: accumulated.decision.warmReuseAuthority,
          effectDispatchAuthority: accumulated.decision.effectDispatchAuthority,
          output,
        };
        printResult(report, parsed.switches.has('--json'));
        return 0;
      } catch (error) {
        if (error instanceof ApplicationActionLiveShadowEvidenceError
          || error instanceof AdapterLiveShadowError
          || error instanceof AdapterCurrentEvidenceError
          || error instanceof AttemptJournalError) {
          throw new UwcCliError(error.code, error.message, 12);
        }
        throw error;
      } finally {
        journal.close();
      }
    }
    if (action === 'propose-promotion') {
      const parsed = parseFlags(
        argv.slice(2),
        new Set(['--trial', '--trust', '--output', '--json']),
        new Set(['--trial']),
      );
      const trialFiles = parsed.values['--trial'];
      const trustFile = parsed.values['--trust'];
      const output = parsed.values['--output'] ? path.resolve(parsed.values['--output']) : null;
      if (!Array.isArray(trialFiles) || trialFiles.length < 2 || !trustFile || !output) {
        throw new UwcCliError(
          'usage_error',
          'adapter propose-promotion requires two to eight --trial FILE values, --trust FILE, and --output FILE',
          2,
        );
      }
      await assertOutputPathAvailable(output);
      const journals = [];
      try {
        const deploymentTrust = await readJson(path.resolve(trustFile));
        const trials = [];
        for (const trialFile of trialFiles) {
          const absoluteTrialFile = path.resolve(trialFile);
          const descriptor = validateIndependentTrialDescriptor(await readJson(absoluteTrialFile));
          const base = path.dirname(absoluteTrialFile);
          const resolveInput = value => path.isAbsolute(value) ? path.resolve(value) : path.resolve(base, value);
          const journal = new AttemptJournal(resolveInput(descriptor.journal));
          journals.push(journal);
          trials.push({
            journal,
            runId: descriptor.runId ?? descriptor.jobId,
            currentEvidenceCheck: await readJson(resolveInput(descriptor.currentCheck)),
            deploymentWitness: await readJson(resolveInput(descriptor.deploymentWitness)),
          });
        }
        const proposal = proposeAdapterPromotion({ trials, deploymentTrust });
        await writeExclusiveJson(output, proposal);
        const report = {
          schema: 'apc-adapter-propose-promotion-result.v1',
          product: 'Application Protocol Compiler',
          cli: 'apc',
          version,
          maturity: 'research-preview',
          status: proposal.status,
          promotionProposalDigest: proposal.promotionProposalDigest,
          adapterDigest: proposal.subject.adapterDigest,
          portableProgramDigest: proposal.subject.portableProgramDigest,
          trialCount: proposal.trialCount,
          independentInputPartitionsVerified:
            proposal.decision.independentInputPartitionsVerified,
          independentSessionsVerified: proposal.decision.independentSessionsVerified,
          trustedDeploymentWitnessesVerified:
            proposal.decision.trustedDeploymentWitnessesVerified,
          distinctDeploymentsVerified: proposal.decision.distinctDeploymentsVerified,
          mayProposePromotion: proposal.decision.mayProposePromotion,
          mayPromoteAdapter: proposal.decision.mayPromoteAdapter,
          maySignPromotedAdapter: proposal.decision.maySignPromotedAdapter,
          mayIssueCapability: proposal.decision.mayIssueCapability,
          warmReuseAuthority: proposal.decision.warmReuseAuthority,
          effectDispatchAuthority: proposal.decision.effectDispatchAuthority,
          dispatched: false,
          targetRequests: 0,
          mutationRequests: 0,
          output,
        };
        printResult(report, parsed.switches.has('--json'));
        return 0;
      } catch (error) {
        if (error instanceof AdapterIndependentTrialError
          || error instanceof ApplicationActionLiveShadowEvidenceError
          || error instanceof DeploymentWitnessError
          || error instanceof AdapterLiveShadowLifecycleError
          || error instanceof AdapterLiveShadowError
          || error instanceof AdapterCurrentEvidenceError
          || error instanceof AdapterFalsificationError
          || error instanceof AttemptJournalError) {
          throw new UwcCliError(error.code, error.message, 12);
        }
        throw error;
      } finally {
        for (const journal of journals) journal.close();
      }
    }
    if (action === 'init-promotion-key') {
      const parsed = parseFlags(
        argv.slice(2),
        new Set(['--promotion-key', '--trust-output', '--json']),
      );
      const keyFile = parsed.values['--promotion-key'];
      const trustOutput = parsed.values['--trust-output']
        ? path.resolve(parsed.values['--trust-output']) : null;
      if (!keyFile || !trustOutput) {
        throw new UwcCliError(
          'usage_error',
          'adapter init-promotion-key requires --promotion-key FILE --trust-output FILE',
          2,
        );
      }
      await assertOutputPathAvailable(trustOutput);
      try {
        const signer = loadOrCreateAdapterPromotionSigner(path.resolve(keyFile));
        const trust = createAdapterPromotionTrust([signer]);
        await writeExclusiveJson(trustOutput, trust);
        printResult({
          schema: 'apc-adapter-init-promotion-key-result.v1',
          product: 'Application Protocol Compiler',
          cli: 'apc',
          version,
          maturity: 'research-preview',
          status: 'promotion_key_ready',
          promotionSignerKeyId: signer.keyId,
          algorithm: 'Ed25519',
          trustOutput,
        }, parsed.switches.has('--json'));
        return 0;
      } catch (error) {
        if (error instanceof AdapterPromotionError) {
          throw new UwcCliError(error.code, error.message, 12);
        }
        throw error;
      }
    }
    if (action === 'promote') {
      const parsed = parseFlags(
        argv.slice(2),
        new Set([
          '--trial', '--trust', '--negative', '--policy', '--promotion-key',
          '--capability-key', '--promotion-journal', '--output', '--yes', '--json',
        ]),
        new Set(['--trial']),
        new Set(['--yes', '--json']),
      );
      const trialFiles = parsed.values['--trial'];
      const deploymentTrustFile = parsed.values['--trust'];
      const negativeFile = parsed.values['--negative'];
      const policyFile = parsed.values['--policy'];
      const promotionKeyFile = parsed.values['--promotion-key'];
      const capabilityKeyFile = parsed.values['--capability-key'];
      const promotionJournalFile = parsed.values['--promotion-journal'];
      const output = parsed.values['--output'] ? path.resolve(parsed.values['--output']) : null;
      if (!Array.isArray(trialFiles) || trialFiles.length !== 9 || !deploymentTrustFile
        || !negativeFile || !policyFile || !promotionKeyFile || !capabilityKeyFile
        || !promotionJournalFile
        || !output || !parsed.switches.has('--yes')) {
        throw new UwcCliError(
          'usage_error',
          'adapter promote requires exactly nine --trial FILE values, --trust FILE, --negative FILE, --policy FILE, --promotion-key FILE, --capability-key FILE, --promotion-journal FILE, --output FILE, and --yes',
          2,
        );
      }
      await assertOutputPathAvailable(output);
      const journals = [];
      let promotionJournal = null;
      try {
        const deploymentTrust = await readJson(path.resolve(deploymentTrustFile));
        const trials = [];
        for (const trialFile of trialFiles) {
          const absoluteTrialFile = path.resolve(trialFile);
          const descriptor = validateIndependentTrialDescriptor(await readJson(absoluteTrialFile));
          const base = path.dirname(absoluteTrialFile);
          const resolveInput = value => path.isAbsolute(value) ? path.resolve(value) : path.resolve(base, value);
          const journal = new AttemptJournal(resolveInput(descriptor.journal));
          journals.push(journal);
          trials.push({
            journal,
            runId: descriptor.runId ?? descriptor.jobId,
            currentEvidenceCheck: await readJson(resolveInput(descriptor.currentCheck)),
            deploymentWitness: await readJson(resolveInput(descriptor.deploymentWitness)),
          });
        }
        const absoluteNegativeFile = path.resolve(negativeFile);
        const negativeDescriptor = validateAdapterPromotionDriftDescriptor(
          await readJson(absoluteNegativeFile),
        );
        const negativeBase = path.dirname(absoluteNegativeFile);
        const resolveNegative = value => path.isAbsolute(value)
          ? path.resolve(value) : path.resolve(negativeBase, value);
        const negativeControl = {
          falsified: await readJson(resolveNegative(negativeDescriptor.falsification)),
          currentGraph: await readJson(resolveNegative(negativeDescriptor.currentGraph)),
          currentLifecycle: await readJson(resolveNegative(negativeDescriptor.currentLifecycle)),
        };
        const signer = loadAdapterPromotionSigner(path.resolve(promotionKeyFile));
        const capabilitySigner = loadOrCreateCapabilitySigner(path.resolve(capabilityKeyFile));
        const promotionTrust = createAdapterPromotionTrust([signer]);
        promotionJournal = new AttemptJournal(path.resolve(promotionJournalFile));
        const result = promoteAdapter({
          trials,
          deploymentTrust,
          negativeControl,
          policy: await readJson(path.resolve(policyFile)),
          signer,
          promotionTrust,
          capabilityPublicKeySpki: capabilitySigner.publicKeySpki,
          journal: promotionJournal,
          explicitApproval: true,
        });
        await writeExclusiveJson(output, result.promotion);
        const body = result.promotion.body;
        printResult({
          schema: 'apc-adapter-promote-result.v1',
          product: 'Application Protocol Compiler',
          cli: 'apc',
          version,
          maturity: 'research-preview',
          status: body.status,
          promotionId: result.promotion.promotionId,
          promotionGeneration: body.promotionGeneration,
          adapterDigest: body.subject.adapterDigest,
          portableProgramDigest: body.subject.portableProgramDigest,
          inputPartitions: body.grid.inputPartitions,
          deploymentSnapshots: body.grid.deploymentSnapshots,
          sessions: body.grid.sessions,
          cells: body.grid.cells.length,
          negativeControlInvalidated: body.decision.negativeControlInvalidated,
          durableReplay: result.replayed,
          mayEnterWarmValidation: body.decision.mayEnterWarmValidation,
          mayIssueCapability: body.decision.mayIssueCapability,
          warmReuseAuthority: body.decision.warmReuseAuthority,
          effectDispatchAuthority: body.decision.effectDispatchAuthority,
          dispatched: false,
          targetRequests: 0,
          mutationRequests: 0,
          output,
        }, parsed.switches.has('--json'));
        return 0;
      } catch (error) {
        if (error instanceof AdapterPromotionError
          || error instanceof AdapterIndependentTrialError
          || error instanceof ApplicationActionLiveShadowEvidenceError
          || error instanceof DeploymentWitnessError
          || error instanceof AdapterLiveShadowLifecycleError
          || error instanceof AdapterLiveShadowError
          || error instanceof AdapterCurrentEvidenceError
          || error instanceof AdapterFalsificationError
          || error instanceof AttemptJournalError) {
          throw new UwcCliError(error.code, error.message, 12);
        }
        throw error;
      } finally {
        for (const journal of journals) journal.close();
        promotionJournal?.close();
      }
    }
    if (action === 'verify-promotion') {
      const parsed = parseFlags(
        argv.slice(2),
        new Set(['--promotion', '--promotion-key', '--json']),
      );
      const promotionFile = parsed.values['--promotion'];
      const promotionKeyFile = parsed.values['--promotion-key'];
      if (!promotionFile || !promotionKeyFile) {
        throw new UwcCliError(
          'usage_error',
          'adapter verify-promotion requires --promotion FILE --promotion-key FILE',
          2,
        );
      }
      try {
        const signer = loadAdapterPromotionSigner(path.resolve(promotionKeyFile));
        const promotion = await readJson(path.resolve(promotionFile));
        const body = verifyPromotedAdapter(
          promotion,
          createAdapterPromotionTrust([signer]),
        );
        printResult({
          schema: 'apc-adapter-verify-promotion-result.v1',
          product: 'Application Protocol Compiler',
          cli: 'apc',
          version,
          maturity: 'research-preview',
          status: 'promoted_adapter_verified',
          promotionId: promotion.promotionId,
          promotionGeneration: body.promotionGeneration,
          adapterDigest: body.subject.adapterDigest,
          portableProgramDigest: body.subject.portableProgramDigest,
          cartesianGridVerified: body.decision.cartesianGridVerified,
          negativeControlInvalidated: body.decision.negativeControlInvalidated,
          mayEnterWarmValidation: body.decision.mayEnterWarmValidation,
          mayIssueCapability: body.decision.mayIssueCapability,
          warmReuseAuthority: body.decision.warmReuseAuthority,
          effectDispatchAuthority: body.decision.effectDispatchAuthority,
          dispatched: false,
          targetRequests: 0,
        }, parsed.switches.has('--json'));
        return 0;
      } catch (error) {
        if (error instanceof AdapterPromotionError) {
          throw new UwcCliError(error.code, error.message, 12);
        }
        throw error;
      }
    }
    throw new UwcCliError(
      'usage_error',
      'adapter requires forge, forge-action, bridge-client-flow, bridge-client-flow-lifecycle, bridge-authenticated-client-flow-lifecycle, bridge-protocol-lifecycle, admit-client-flow-spine, admit-client-flow-lifecycle-spine, admit-authenticated-client-flow-lifecycle-spine, admit-authenticated-client-flow-lifecycle-value-flow, admit-protocol-lifecycle-spine, reconcile, reconcile-action, minimize, minimize-action, falsify, falsify-action, check-current, shadow-lifecycle, shadow-action, propose-promotion, init-promotion-key, promote, or verify-promotion',
      2,
    );
  }
  if (command === 'graph') {
    const action = argv[1];
    if (!new Set([
      'compile',
      'compile-relationships',
      'package-application-action',
      'lower-application',
      'compile-settlement',
      'compile-lifecycle',
      'compile-api',
      'compile-cold-plan',
      'inspect-api',
      'execute-effect',
      'execute-lifecycle-edge',
      'execute-read',
      'lifecycle-resume',
      'lifecycle-start',
      'lifecycle-status',
      'lifecycle-step',
    ]).has(action)) {
      throw new UwcCliError(
        'usage_error',
        'graph requires a compile/execute action or lifecycle-start, lifecycle-step, lifecycle-resume, lifecycle-status',
        2,
      );
    }
    if (action === 'compile-relationships') {
      const parsed = parseFlags(argv.slice(2), new Set(['--spec', '--output', '--json']));
      const specFile = parsed.values['--spec'];
      const output = parsed.values['--output'] ? path.resolve(parsed.values['--output']) : null;
      if (!specFile || !output) {
        throw new UwcCliError('usage_error', 'graph compile-relationships requires --spec FILE --output FILE', 2);
      }
      await assertOutputPathAvailable(output);
      try {
        const spec = await readJson(path.resolve(specFile));
        if (spec?.schema !== 'apc-application-relationship-compilation-request.v1'
          || canonicalJson(Object.keys(spec).sort()) !== canonicalJson([
            'arazzoDocuments', 'hypothesisSet', 'openApiDocument', 'openApiSource', 'schema',
          ].sort())
          || !Array.isArray(spec.arazzoDocuments)) {
          throw new ApplicationOperationRelationshipError(
            'application_relationship_request_invalid',
            'application relationship compilation request is invalid',
          );
        }
        const protocolClaims = projectApiDescriptionProtocolClaims({
          document: spec.openApiDocument,
          source: spec.openApiSource,
        });
        const relationships = [
          ...projectOpenApiOperationRelationships({
            document: spec.openApiDocument,
            source: spec.openApiSource,
            protocolClaims,
          }),
          ...spec.arazzoDocuments.flatMap(item => projectArazzoOperationRelationships({
            document: item.document,
            source: item.source,
            protocolClaims,
          })),
        ];
        const result = compileApplicationOperationRelationshipSet({
          hypothesisSet: spec.hypothesisSet,
          relationships,
        });
        await writeExclusiveJson(output, result);
        printResult({
          schema: 'apc-application-relationship-compilation-cli-result.v1',
          status: 'compiled',
          projectedRelationships: relationships.length,
          hypothesisBoundRelationships: result.candidates.length,
          requestDerivedRelationships: result.candidates.filter(candidate => candidate.relationship
            .recoveryIndependentOfMutationResponse === true).length,
          relationshipSetSha256: result.relationshipSetSha256,
          dispatchAuthority: false,
          dispatched: false,
          output,
        }, parsed.switches.has('--json'));
        return 0;
      } catch (error) {
        if (error instanceof ApplicationOperationRelationshipError) {
          throw new UwcCliError(error.code, error.message, 12);
        }
        throw new UwcCliError(
          'application_relationship_request_unreadable',
          `could not compile application relationships: ${error.message}`,
          12,
        );
      }
    }
    if (action === 'package-application-action') {
      const parsed = parseFlags(argv.slice(2), new Set(['--spec', '--key', '--output', '--json']));
      const specFile = parsed.values['--spec'];
      const keyFile = parsed.values['--key'];
      const output = parsed.values['--output'] ? path.resolve(parsed.values['--output']) : null;
      if (!specFile || !keyFile || !output) {
        throw new UwcCliError(
          'usage_error',
          'graph package-application-action requires --spec FILE --key FILE --output FILE',
          2,
        );
      }
      await assertOutputPathAvailable(output);
      try {
        const spec = await readJson(path.resolve(specFile));
        if (spec?.schema !== 'apc-application-dev-action-packaging-request.v1'
          || canonicalJson(Object.keys(spec).sort()) !== canonicalJson([
            'arguments', 'entryUrl', 'expiresMs', 'hypothesisSet', 'intent', 'lowering',
            'operationRelationshipSet', 'schema', 'securityPreflights',
          ].sort())) {
          throw new ApplicationDevActionPackageError(
            'application_action_package_request_invalid',
            'application action packaging request is invalid',
          );
        }
        const signer = loadCapabilitySigner(path.resolve(keyFile));
        const result = compileApplicationDevActionPackage({
          hypothesisSet: spec.hypothesisSet,
          operationRelationshipSet: spec.operationRelationshipSet,
          lowering: spec.lowering,
          securityPreflights: spec.securityPreflights,
          entryUrl: spec.entryUrl,
          intent: spec.intent,
          arguments: spec.arguments,
          expiresMs: spec.expiresMs,
          trustedIdempotencyKeyIds: [signer.keyId],
        });
        validateApplicationDevActionPackage(result, {
          trustedIdempotencyKeyIds: [signer.keyId],
        });
        await writeExclusiveJson(output, result);
        printResult({
          schema: 'apc-application-dev-action-packaging-cli-result.v1',
          status: 'ready_for_session_preflight',
          packageDigest: result.packageDigest,
          manifestDigest: result.manifestDigest,
          graphDigest: result.application.lowering.graph.graphDigest,
          settlementDigest: result.application.lowering.settlement.settlementDigest,
          preconditionDigest: result.precondition.preconditionDigest,
          tier: result.execution.tier,
          approval: result.execution.approval,
          automaticRedispatch: false,
          dispatchAuthority: false,
          dispatched: false,
          output,
        }, parsed.switches.has('--json'));
        return 0;
      } catch (error) {
        if (error instanceof ApplicationDevActionPackageError
          || error instanceof ApplicationHypothesisLoweringError
          || error instanceof ApplicationProviderEffectPolicyError
          || error instanceof ApplicationOperationRelationshipError
          || error instanceof DevActionManifestError
          || error instanceof IdempotencyContractError
          || error instanceof CapabilityArtifactError) {
          throw new UwcCliError(error.code, error.message, 12);
        }
        throw new UwcCliError(
          'application_action_package_request_unreadable',
          `could not package application action: ${error.message}`,
          12,
        );
      }
    }
    if (action === 'lower-application') {
      const parsed = parseFlags(argv.slice(2), new Set(['--spec', '--output', '--json']));
      const specFile = parsed.values['--spec'];
      const output = parsed.values['--output'] ? path.resolve(parsed.values['--output']) : null;
      if (!specFile || !output) {
        throw new UwcCliError('usage_error', 'graph lower-application requires --spec FILE --output FILE', 2);
      }
      await assertOutputPathAvailable(output);
      try {
        const spec = await readJson(path.resolve(specFile));
        const providerRequest = spec?.schema === 'apc-application-hypothesis-lowering-request.v2';
        const legacyRequest = spec?.schema === 'apc-application-hypothesis-lowering-request.v1';
        const expectedFields = providerRequest ? [
          'accountBinding', 'argumentNames', 'candidateId', 'effectPolicy', 'hypothesisSet',
          'idempotencyProof', 'nowMs', 'operationRelationshipSet', 'relationshipId', 'schema',
          'securityPreflights', 'trustedIdempotencyKeyIds',
        ] : [
            'accountBinding', 'argumentNames', 'candidateId', 'effectPolicy', 'hypothesisSet',
            'readbackCandidateId', 'schema', 'securityPreflights',
          ];
        if ((!providerRequest && !legacyRequest)
          || canonicalJson(Object.keys(spec).sort()) !== canonicalJson(expectedFields.sort())) {
          throw new ApplicationHypothesisLoweringError(
            'application_lowering_request_invalid',
            'application lowering request schema is invalid',
          );
        }
        const effectPolicy = spec.effectPolicy ?? (providerRequest
          ? compileApplicationProviderEffectPolicy({
              hypothesisSet: spec.hypothesisSet,
              relationshipSet: spec.operationRelationshipSet,
              relationshipId: spec.relationshipId,
              accountBinding: spec.accountBinding,
              idempotencyProof: spec.idempotencyProof,
              trustedKeyIds: spec.trustedIdempotencyKeyIds,
              nowMs: spec.nowMs,
            })
          : spec.readbackCandidateId ? compileApplicationEffectPolicy({
              hypothesisSet: spec.hypothesisSet,
              effectCandidateId: spec.candidateId,
              readbackCandidateId: spec.readbackCandidateId,
            })
          : null);
        const result = lowerApplicationProtocolHypothesis({
          hypothesisSet: spec.hypothesisSet,
          candidateId: spec.candidateId,
          accountBinding: spec.accountBinding,
          argumentNames: spec.argumentNames,
          securityPreflights: spec.securityPreflights,
          effectPolicy,
          operationRelationshipSet: providerRequest ? spec.operationRelationshipSet : null,
          trustedIdempotencyKeyIds: providerRequest ? spec.trustedIdempotencyKeyIds : null,
          nowMs: providerRequest ? spec.nowMs : Date.now(),
        });
        await writeExclusiveJson(output, result);
        printResult({
          schema: 'apc-application-hypothesis-lowering-cli-result.v1',
          status: result.status,
          candidateId: result.candidateId,
          graphDigest: result.graph?.graphDigest ?? null,
          effectPolicySha256: result.effectPolicy?.policySha256 ?? null,
          settlementDigest: result.settlement?.settlementDigest ?? null,
          remainingProofObligations: result.remainingProofObligations,
          dispatchAuthority: false,
          dispatched: false,
          output,
        }, parsed.switches.has('--json'));
        return 0;
      } catch (error) {
        if (error instanceof ApplicationHypothesisLoweringError
          || error instanceof ApplicationProviderEffectPolicyError
          || error instanceof ApplicationOperationRelationshipError
          || error instanceof IdempotencyContractError
          || error instanceof OperationGraphSettlementError || error instanceof OperationGraphError) {
          throw new UwcCliError(error.code, error.message, 12, error.diagnostic ?? null);
        }
        throw new UwcCliError('application_lowering_request_unreadable', `could not lower application hypothesis: ${error.message}`, 12);
      }
    }
    if (action === 'compile-cold-plan') {
      const parsed = parseFlags(argv.slice(2), new Set(['--inventory', '--plan', '--output', '--json']));
      const inventoryFile = parsed.values['--inventory'];
      const planFile = parsed.values['--plan'];
      const output = parsed.values['--output'] ? path.resolve(parsed.values['--output']) : null;
      if (!inventoryFile || !planFile || !output) {
        throw new UwcCliError(
          'usage_error',
          'graph compile-cold-plan requires --inventory FILE --plan FILE --output FILE',
          2,
        );
      }
      await assertOutputPathAvailable(output);
      try {
        const result = compileColdLifecyclePlan({
          inventory: await readJson(path.resolve(inventoryFile)),
          plan: await readJson(path.resolve(planFile)),
        });
        await writeExclusiveJson(output, result);
        printResult({ ...result, output }, parsed.switches.has('--json'));
        return 0;
      } catch (error) {
        if (error instanceof ColdLifecyclePlanError || error instanceof DeclaredInvocationContractError
          || error instanceof DeclaredPhaseLifecycleError
          || error instanceof OperationGraphStatusSettlementError
          || error instanceof OperationGraphError
          || error instanceof DestinationProofError) {
          throw new UwcCliError(error.code, error.message, 12);
        }
        throw error;
      }
    }
    if (action === 'inspect-api') {
      const parsed = parseFlags(argv.slice(2), new Set(['--description', '--selection', '--output', '--json']));
      const descriptionUrl = parsed.values['--description'];
      const selectionFile = parsed.values['--selection'];
      const output = parsed.values['--output'] ? path.resolve(parsed.values['--output']) : null;
      if (!descriptionUrl || !selectionFile || !output) {
        throw new UwcCliError(
          'usage_error',
          'graph inspect-api requires --description HTTPS_URL --selection FILE --output FILE',
          2,
        );
      }
      await assertOutputPathAvailable(output);
      try {
        const selection = await readJson(path.resolve(selectionFile));
        if (!selection || typeof selection !== 'object' || Array.isArray(selection)
          || canonicalJson(Object.keys(selection).sort())
            !== canonicalJson(['arguments', 'rootSha256', 'schema', 'selectors'].sort())
          || selection.schema !== 'apc-pinned-api-description-inspection.v1'
          || !selection.arguments || typeof selection.arguments !== 'object'
          || Array.isArray(selection.arguments)
          || Object.entries(selection.arguments).some(([name, value]) => (
            !/^[A-Za-z_][A-Za-z0-9_.-]{0,127}$/u.test(name)
            || typeof value !== 'string' || Buffer.byteLength(value, 'utf8') > 4_096
          ))) {
          throw new DestinationProofError(
            'api_description_inspection_invalid',
            'pinned API-description inspection has an invalid fixed shape or typed arguments',
          );
        }
        const inventory = await acquireApiDescriptionOperations({
          url: descriptionUrl,
          client: new PublicHttpsClient({
            connectTimeoutMs: 10_000,
            headerTimeoutMs: 15_000,
            bodyTimeoutMs: 20_000,
          }),
          arguments: selection.arguments,
          referenceResolution: {
            schema: 'apc-pinned-api-description-resolution.v1',
            rootSha256: selection.rootSha256,
            selectors: selection.selectors,
          },
        });
        const result = {
          schema: 'apc-api-description-inspection-result.v1',
          status: 'compiled_nonauthoritative',
          source: inventory.source,
          operations: inventory.operations,
          claims: inventory.claims,
          protocolClaims: inventory.protocolClaims,
          operationCount: inventory.operations.length,
          claimCount: inventory.claims.length,
          protocolClaimCount: inventory.protocolClaims.length,
          externalDocumentCount: inventory.source.referenceSet?.externalDocumentCount ?? 0,
          dispatchAuthority: false,
          dispatched: false,
        };
        await writeExclusiveJson(output, result);
        printResult({ ...result, output }, parsed.switches.has('--json'));
        return 0;
      } catch (error) {
        if (error instanceof DestinationProofError || error instanceof PublicInteractionError) {
          throw new UwcCliError(error.code, error.message, 12, error.diagnostic ?? null);
        }
        throw new UwcCliError('api_description_inspection_failed', `could not inspect API description: ${error.message}`, 12);
      }
    }
    if (action === 'compile-api') {
      const parsed = parseFlags(argv.slice(2), new Set(['--description', '--workflow', '--output', '--json']));
      const descriptionUrl = parsed.values['--description'];
      const workflowFile = parsed.values['--workflow'];
      const output = parsed.values['--output'] ? path.resolve(parsed.values['--output']) : null;
      if (!descriptionUrl || !workflowFile || !output) {
        throw new UwcCliError('usage_error', 'graph compile-api requires --description HTTPS_URL --workflow FILE --output FILE', 2);
      }
      await assertOutputPathAvailable(output);
      try {
        const result = await compileApiDescriptionReadGraph({
          descriptionUrl,
          workflow: await readJson(path.resolve(workflowFile)),
          client: new PublicHttpsClient(),
        });
        await writeExclusiveJson(output, result.graph);
        const { graph, ...metadata } = result;
        const report = {
          ...metadata,
          graphDigest: graph.graphDigest,
          nodeCount: graph.nodes.length,
          output,
        };
        printResult(report, parsed.switches.has('--json'));
        return 0;
      } catch (error) {
        if (error instanceof ApiDescriptionGraphError || error instanceof PublicInteractionError) {
          throw new UwcCliError(error.code, error.message, 12, error.diagnostic ?? null);
        }
        throw new UwcCliError('api_graph_compile_failed', `could not compile API description graph: ${error.message}`, 12);
      }
    }
    if (action === 'compile') {
      const parsed = parseFlags(argv.slice(2), new Set(['--candidate', '--output', '--json']));
      const candidateFile = parsed.values['--candidate'];
      if (!candidateFile) throw new UwcCliError('usage_error', 'graph compile requires --candidate FILE', 2);
      let graph;
      try {
        graph = compileOperationGraphCandidate(await readJson(path.resolve(candidateFile)));
      } catch (error) {
        if (error instanceof OperationGraphError) {
          throw new UwcCliError(error.code, error.message, 3, error.diagnostic ?? null);
        }
        throw new UwcCliError('operation_graph_candidate_unreadable', `could not read operation graph candidate: ${error.message}`, 3);
      }
      const output = parsed.values['--output'] ? path.resolve(parsed.values['--output']) : null;
      await writeExclusiveJson(output, graph);
      const report = {
        schema: 'apc-operation-graph-compile-result.v1',
        product: 'Application Protocol Compiler',
        cli: 'apc',
        version,
        maturity: 'research-preview',
        status: 'compiled_nonauthoritative',
        candidate: path.resolve(candidateFile),
        graphDigest: graph.graphDigest,
        candidateDigest: graph.candidateDigest,
        nodeCount: graph.nodes.length,
        effectCount: graph.effectCount,
        maximumEffects: graph.maximumEffects,
        resourceCount: graph.resources.length,
        dispatchAuthority: false,
        dispatched: false,
        output,
        ...(output ? {} : { graph }),
      };
      printResult(report, parsed.switches.has('--json'));
      return 0;
    }

    if (action === 'compile-settlement') {
      const parsed = parseFlags(argv.slice(2), new Set(['--graph', '--candidate', '--output', '--json']));
      const graphFile = parsed.values['--graph'];
      const candidateFile = parsed.values['--candidate'];
      if (!graphFile || !candidateFile) {
        throw new UwcCliError('usage_error', 'graph compile-settlement requires --graph FILE --candidate FILE', 2);
      }
      let settlement;
      try {
        settlement = compileOperationGraphSettlementCandidate({
          graph: await readJson(path.resolve(graphFile)),
          candidate: await readJson(path.resolve(candidateFile)),
        });
      } catch (error) {
        if (error instanceof OperationGraphSettlementError || error instanceof OperationGraphError) {
          throw new UwcCliError(error.code, error.message, 3, error.diagnostic ?? null);
        }
        throw new UwcCliError(
          'operation_graph_settlement_candidate_unreadable',
          `could not compile operation graph settlement: ${error.message}`,
          3,
        );
      }
      const output = parsed.values['--output'] ? path.resolve(parsed.values['--output']) : null;
      await writeExclusiveJson(output, settlement);
      const report = {
        schema: 'apc-operation-graph-settlement-compile-result.v1',
        product: 'Application Protocol Compiler',
        cli: 'apc',
        version,
        maturity: 'research-preview',
        status: 'compiled_nonauthoritative',
        graph: path.resolve(graphFile),
        candidate: path.resolve(candidateFile),
        graphDigest: settlement.graphDigest,
        settlementDigest: settlement.settlementDigest,
        effectNodeId: settlement.effectNodeId,
        readbackNodeId: settlement.readbackNodeId,
        identityAssertionCount: settlement.identityAssertions.length,
        stateAssertionCount: settlement.stateAssertions.length,
        dispatchAuthority: false,
        dispatched: false,
        output,
        ...(output ? {} : { settlement }),
      };
      printResult(report, parsed.switches.has('--json'));
      return 0;
    }

    if (action === 'compile-lifecycle') {
      const parsed = parseFlags(argv.slice(2), new Set(['--graph', '--candidate', '--output', '--json']));
      const graphFile = parsed.values['--graph'];
      const candidateFile = parsed.values['--candidate'];
      if (!graphFile || !candidateFile) {
        throw new UwcCliError('usage_error', 'graph compile-lifecycle requires --graph FILE --candidate FILE', 2);
      }
      let lifecycle;
      try {
        lifecycle = compileOperationGraphLifecycleCandidate({
          graph: await readJson(path.resolve(graphFile)),
          candidate: await readJson(path.resolve(candidateFile)),
        });
      } catch (error) {
        if (error instanceof OperationGraphLifecycleError
          || error instanceof OperationGraphSettlementError
          || error instanceof OperationGraphError) {
          throw new UwcCliError(error.code, error.message, 3, error.diagnostic ?? null);
        }
        throw new UwcCliError(
          'operation_graph_lifecycle_candidate_unreadable',
          `could not compile operation graph lifecycle: ${error.message}`,
          3,
        );
      }
      const output = parsed.values['--output'] ? path.resolve(parsed.values['--output']) : null;
      await writeExclusiveJson(output, lifecycle);
      const report = {
        schema: 'apc-operation-graph-lifecycle-compile-result.v1',
        product: 'Application Protocol Compiler',
        cli: 'apc',
        version,
        maturity: 'research-preview',
        status: 'compiled_nonauthoritative',
        graph: path.resolve(graphFile),
        candidate: path.resolve(candidateFile),
        graphDigest: lifecycle.graphDigest,
        lifecycleDigest: lifecycle.lifecycleDigest,
        riskTier: lifecycle.riskTier,
        phaseCount: lifecycle.phaseContracts.length,
        generationGuardCount: lifecycle.generationGuards.length,
        cleanupFinalizer: true,
        automaticAdvance: lifecycle.recoveryPolicy.automaticAdvance,
        automaticRedispatch: lifecycle.recoveryPolicy.automaticRedispatch,
        dispatchAuthority: false,
        dispatched: false,
        output,
        ...(output ? {} : { lifecycle }),
      };
      printResult(report, parsed.switches.has('--json'));
      return 0;
    }

    if (action === 'execute-effect') {
      const parsed = parseFlags(
        argv.slice(2),
        new Set(['--package', '--graph', '--settlement', '--manifest', '--journal', '--key', '--output', '--yes', '--json']),
        new Set(),
        new Set(['--yes', '--json']),
      );
      const packageFile = parsed.values['--package'];
      const graphFile = parsed.values['--graph'];
      const settlementFile = parsed.values['--settlement'];
      const manifestFile = parsed.values['--manifest'];
      const splitFiles = graphFile && settlementFile && manifestFile;
      if (!parsed.switches.has('--yes') || (!packageFile && !splitFiles)
        || (packageFile && (graphFile || settlementFile || manifestFile))) {
        throw new UwcCliError(
          'usage_error',
          'graph execute-effect requires either --package FILE --yes or --graph FILE --settlement FILE --manifest FILE --yes',
          2,
        );
      }
      const output = parsed.values['--output'] ? path.resolve(parsed.values['--output']) : null;
      if (output) await assertOutputPathAvailable(output);
      let engine = null;
      let session = null;
      let primaryError = null;
      try {
        const signer = loadOrCreateCapabilitySigner(
          path.resolve(parsed.values['--key'] ?? defaultCapabilityKeyPath()),
        );
        let graph;
        let settlement;
        let manifest;
        let applicationPackage = null;
        if (packageFile) {
          applicationPackage = validateApplicationDevActionPackage(
            await readJson(path.resolve(packageFile)),
            { trustedIdempotencyKeyIds: [signer.keyId] },
          );
          graph = applicationPackage.application.lowering.graph;
          settlement = applicationPackage.application.lowering.settlement;
          manifest = applicationPackage.manifest;
        } else {
          graph = await readJson(path.resolve(graphFile));
          settlement = await readJson(path.resolve(settlementFile));
          manifest = await readJson(path.resolve(manifestFile));
        }
        session = await createGraphCredentialFreeMediatedSession(graph.origin);
        engine = new VerifiedActionEngine({
          signer,
          journalPath: parsed.values['--journal'] ? path.resolve(parsed.values['--journal']) : null,
        });
        engine.registerSession(session);
        const started = await engine.startGraphJob({
          graph,
          settlement,
          url: manifest.target?.entryUrl,
          sessionScopeId: session.sessionScopeId,
          intent: manifest.action?.intent,
          arguments: manifest.action?.arguments,
          devManifest: manifest,
        });
        if (engine.pendingRequestApprovals().some(row => row.jobId === started.jobId)) {
          process.stderr.write('Waiting for approval in Relay.\n');
          await waitForStandaloneRelay({ engine, jobId: started.jobId, continueWithGrant: grant =>
            approveStandaloneJobWithGrant({ engine, jobId: started.jobId, challenge: started.approval.challenge, ...grant }) });
        } else {
          engine.approveJob({ jobId: started.jobId, challenge: started.approval.challenge, yes: true });
        }
        const receipt = await engine.resumeJob(started.jobId);
        const report = {
          schema: 'apc-operation-graph-action-result.v1',
          product: 'Application Protocol Compiler',
          cli: 'apc',
          version,
          maturity: 'research-preview',
          package: packageFile ? path.resolve(packageFile) : null,
          graph: graphFile ? path.resolve(graphFile) : null,
          settlement: settlementFile ? path.resolve(settlementFile) : null,
          manifest: manifestFile ? path.resolve(manifestFile) : null,
          packageDigest: applicationPackage?.packageDigest ?? null,
          receipt,
          status: receipt.status,
          dispatched: receipt.dispatched,
          mutationDispatchCount: receipt.mutationDispatchCount,
          output,
        };
        await writeExclusiveJson(output, report);
        printResult(report, parsed.switches.has('--json'));
        return receipt.status === 'verified' ? 0 : 12;
      } catch (error) {
        primaryError = error;
        if (error instanceof OperationGraphError || error instanceof OperationGraphSettlementError
          || error instanceof DeclaredInvocationContractError
          || error instanceof DeclaredPhaseLifecycleError
          || error instanceof OperationGraphStatusSettlementError
          || error instanceof OperationGraphActionLoweringError || error instanceof VerifiedActionEngineError
          || error instanceof ApplicationDevActionPackageError
          || error instanceof DevActionManifestError || error instanceof IdempotencyContractError
          || error instanceof CapabilityArtifactError || error instanceof AttemptJournalError
          || error instanceof MediatedSessionError) {
          throw new UwcCliError(error.code, error.message, 12, error.diagnostic ?? null);
        }
        throw new UwcCliError('operation_graph_action_failed', `effect graph execution failed: ${error.message}`, 12);
      } finally {
        await closeGraphActionResources({ engine, session, primaryError });
      }
    }

    if (action === 'execute-lifecycle-edge') {
      const parsed = parseFlags(
        argv.slice(2),
        new Set([
          '--graph', '--lifecycle', '--effect-node', '--manifest', '--journal', '--key', '--output', '--yes', '--json',
        ]),
        new Set(),
        new Set(['--yes', '--json']),
      );
      const graphFile = parsed.values['--graph'];
      const lifecycleFile = parsed.values['--lifecycle'];
      const effectNodeId = parsed.values['--effect-node'];
      const manifestFile = parsed.values['--manifest'];
      if (!graphFile || !lifecycleFile || !effectNodeId || !manifestFile || !parsed.switches.has('--yes')) {
        throw new UwcCliError(
          'usage_error',
          'graph execute-lifecycle-edge requires --graph FILE --lifecycle FILE --effect-node mutate --manifest FILE --yes',
          2,
        );
      }
      if (effectNodeId !== 'mutate') {
        throw new UwcCliError(
          'operation_graph_lifecycle_action_role_refused',
          'the standalone R29B1 command admits only mutate; remaining roles require the durable parent',
          12,
        );
      }
      const output = parsed.values['--output'] ? path.resolve(parsed.values['--output']) : null;
      if (output) await assertOutputPathAvailable(output);
      let engine = null;
      let session = null;
      let primaryError = null;
      try {
        const graph = await readJson(path.resolve(graphFile));
        const lifecycle = await readJson(path.resolve(lifecycleFile));
        const manifest = await readJson(path.resolve(manifestFile));
        session = await createGraphCredentialFreeMediatedSession(graph.origin);
        engine = new VerifiedActionEngine({
          signer: loadOrCreateCapabilitySigner(path.resolve(parsed.values['--key'] ?? defaultCapabilityKeyPath())),
          journalPath: parsed.values['--journal'] ? path.resolve(parsed.values['--journal']) : null,
        });
        engine.registerSession(session);
        const started = await engine.startGraphJob({
          graph,
          lifecycle,
          effectNodeId,
          url: manifest.target?.entryUrl,
          sessionScopeId: session.sessionScopeId,
          intent: manifest.action?.intent,
          arguments: manifest.action?.arguments,
          devManifest: manifest,
        });
        if (engine.pendingRequestApprovals().some(row => row.jobId === started.jobId)) {
          process.stderr.write('Waiting for approval in Relay.\n');
          await waitForStandaloneRelay({ engine, jobId: started.jobId, continueWithGrant: grant =>
            approveStandaloneJobWithGrant({ engine, jobId: started.jobId, challenge: started.approval.challenge, ...grant }) });
        } else {
          engine.approveJob({ jobId: started.jobId, challenge: started.approval.challenge, yes: true });
        }
        const receipt = await engine.resumeJob(started.jobId);
        const report = {
          schema: 'apc-operation-graph-lifecycle-action-result.v1',
          product: 'Application Protocol Compiler',
          cli: 'apc',
          version,
          maturity: 'research-preview',
          graph: path.resolve(graphFile),
          lifecycle: path.resolve(lifecycleFile),
          effectNodeId,
          manifest: path.resolve(manifestFile),
          receipt,
          status: receipt.status,
          dispatched: receipt.dispatched,
          mutationDispatchCount: receipt.mutationDispatchCount,
          automaticAdvance: false,
          automaticRedispatch: false,
          output,
        };
        await writeExclusiveJson(output, report);
        printResult(report, parsed.switches.has('--json'));
        return receipt.status === 'verified' ? 0 : 12;
      } catch (error) {
        primaryError = error;
        if (error instanceof OperationGraphError || error instanceof OperationGraphSettlementError
          || error instanceof DeclaredInvocationContractError
          || error instanceof DeclaredPhaseLifecycleError
          || error instanceof OperationGraphStatusSettlementError
          || error instanceof OperationGraphLifecycleError || error instanceof OperationGraphActionLoweringError
          || error instanceof VerifiedActionEngineError || error instanceof DevActionManifestError
          || error instanceof CapabilityArtifactError || error instanceof AttemptJournalError
          || error instanceof MediatedSessionError) {
          throw new UwcCliError(error.code, error.message, 12, error.diagnostic ?? null);
        }
        throw new UwcCliError(
          'operation_graph_lifecycle_action_failed',
          `lifecycle graph edge execution failed: ${error.message}`,
          12,
        );
      } finally {
        await closeGraphActionResources({ engine, session, primaryError });
      }
    }

    if (new Set(['lifecycle-start', 'lifecycle-step', 'lifecycle-resume', 'lifecycle-status']).has(action)) {
      const isStart = action === 'lifecycle-start';
      const isStep = action === 'lifecycle-step';
      const parsed = parseFlags(
        argv.slice(2),
        new Set([
          '--graph', '--lifecycle', '--intent', '--set', '--run', '--manifest',
          '--journal', '--key', '--output', '--adapter-current-check', '--shadow-output',
          '--yes', '--json',
        ]),
        new Set(['--set']),
        new Set(['--yes', '--json']),
      );
      const journalFile = parsed.values['--journal'];
      const keyFile = parsed.values['--key'];
      const currentCheckFile = parsed.values['--adapter-current-check'];
      const shadowOutput = parsed.values['--shadow-output']
        ? path.resolve(parsed.values['--shadow-output']) : null;
      const shadowRequested = Boolean(currentCheckFile || shadowOutput);
      if (!journalFile || !keyFile
        || (isStart && (!parsed.values['--graph'] || !parsed.values['--lifecycle'] || !parsed.values['--intent']))
        || (!isStart && !parsed.values['--run'])
        || (isStep && (!parsed.values['--manifest'] || !parsed.switches.has('--yes')))
        || (shadowRequested && (!isStep || !currentCheckFile || !shadowOutput))) {
        throw new UwcCliError(
          'usage_error',
          isStart
            ? 'graph lifecycle-start requires --graph FILE --lifecycle FILE --intent TEXT --set name=value --journal FILE --key FILE'
            : isStep
              ? 'graph lifecycle-step requires --run ID --manifest FILE --journal FILE --key FILE --yes; live shadow additionally requires --adapter-current-check FILE --shadow-output FILE'
              : `graph ${action} requires --run ID --journal FILE --key FILE`,
          2,
        );
      }
      const output = parsed.values['--output'] ? path.resolve(parsed.values['--output']) : null;
      if (output && shadowOutput && output === shadowOutput) {
        throw new UwcCliError('usage_error', '--output and --shadow-output must be different files', 2);
      }
      if (output) await assertOutputPathAvailable(output);
      if (shadowOutput) await assertOutputPathAvailable(shadowOutput);
      const journal = new AttemptJournal(path.resolve(journalFile));
      let parent = null;
      let shadowReadEngine = null;
      let session = null;
      let primaryError = null;
      try {
        const signer = loadOrCreateCapabilitySigner(path.resolve(keyFile));
        parent = new OperationGraphLifecycleRunEngine({
          journal,
          signer,
        });
        let status;
        if (isStart) {
          const graph = await readJson(path.resolve(parsed.values['--graph']));
          const lifecycle = await readJson(path.resolve(parsed.values['--lifecycle']));
          session = await createGraphCredentialFreeMediatedSession(graph.origin);
          parent.registerSession(session);
          status = parent.startRun({
            graph,
            lifecycle,
            url: `${graph.origin}/`,
            sessionScopeId: session.sessionScopeId,
            intent: parsed.values['--intent'],
            arguments: parseTypedArguments(parsed.values['--set']),
          });
        } else {
          const runId = parsed.values['--run'];
          let row = null;
          if (action !== 'lifecycle-status') {
            row = journal.readLifecycleRun(runId);
            if (!row) throw new OperationGraphLifecycleRunError('lifecycle_run_not_found', 'lifecycle run does not exist');
            const payload = validateOperationGraphLifecycleRunRecord(row);
            session = await createGraphCredentialFreeMediatedSession(payload.graph.origin, {
              sessionScopeId: payload.sessionScopeId,
            });
            parent.registerSession(session);
          }
          if (isStep) {
            let shadowContext = null;
            let preparedEdge = null;
            const manifest = await readJson(path.resolve(parsed.values['--manifest']));
            if (shadowRequested) {
              const payload = validateOperationGraphLifecycleRunRecord(row);
              const phaseContract = (
                payload.lifecycle.schema === 'apc-operation-graph-declared-lifecycle.v1'
                  ? payload.lifecycle.phases
                  : payload.lifecycle.phaseContracts
              )[payload.nextPhaseIndex];
              if (!phaseContract) {
                throw new OperationGraphLifecycleRunError(
                  'lifecycle_run_complete',
                  'lifecycle has no remaining edge to shadow',
                );
              }
              const currentEvidenceCheck = await readJson(path.resolve(currentCheckFile));
              preparedEdge = await parent.prepareNextEdge({ runId, manifest });
              const preparedRow = journal.readLifecycleRun(runId);
              const preparedPayload = validateOperationGraphLifecycleRunRecord(preparedRow);
              const sourceRecovery = journal.readGraphJobRecovery(
                preparedPayload.activeChild.jobId,
              );
              if (!sourceRecovery?.payload?.capability) {
                throw new AdapterLiveShadowError(
                  'adapter_live_shadow_source_capability_missing',
                  'prepared lifecycle edge lacks its durable signed source capability',
                );
              }
              let shadowInputProjections = payload.verifiedResponseProjections;
              let plan;
              try {
                plan = prepareAdapterLiveShadowEdge({
                  currentEvidenceCheck,
                  currentGraph: payload.graph,
                  currentLifecycle: payload.lifecycle,
                  effectNodeId: phaseContract.effectNodeId,
                  arguments: payload.typedArguments,
                  verifiedResponseProjections: shadowInputProjections,
                  verifiedResponseEnvelopes: payload.verifiedResponseEnvelopes ?? [],
                });
              } catch (error) {
                if (error?.code !== 'operation_graph_response_missing') throw error;
                shadowInputProjections = sourceRecovery.payload.verifiedResponseProjections;
                plan = prepareAdapterLiveShadowEdge({
                  currentEvidenceCheck,
                  currentGraph: payload.graph,
                  currentLifecycle: payload.lifecycle,
                  effectNodeId: phaseContract.effectNodeId,
                  arguments: payload.typedArguments,
                  verifiedResponseProjections: shadowInputProjections,
                  verifiedResponseEnvelopes: payload.verifiedResponseEnvelopes ?? [],
                });
              }
              shadowContext = {
                currentEvidenceCheck,
                graph: payload.graph,
                lifecycle: payload.lifecycle,
                phaseContract,
                phaseIndex: payload.nextPhaseIndex,
                plan,
                sourceCapability: sourceRecovery.payload.capability,
                shadowInputProjections,
              };
            }
            if (preparedEdge && parent.child.pendingRequestApprovals().some(row => row.jobId === preparedEdge.childJobId)) {
              process.stderr.write('Waiting for approval in Relay.\n');
              status = await waitForStandaloneRelay({ engine: parent.child, jobId: preparedEdge.childJobId,
                continueWithGrant: grant => parent.executePreparedEdge({
                  runId, challenge: preparedEdge.approval.challenge, yes: true, ...grant,
                }) });
            } else {
              status = preparedEdge
                ? await parent.executePreparedEdge({ runId, challenge: preparedEdge.approval.challenge, yes: true })
                : await parent.executeNextEdge({ runId, manifest, yes: true });
            }
            if (shadowContext && status.status !== 'halted_unknown') {
              const settledRow = journal.readLifecycleRun(runId);
              const settledPayload = validateOperationGraphLifecycleRunRecord(settledRow);
              const settledEdge = settledPayload.settledEdges.at(-1);
              if (settledEdge?.effectNodeId !== shadowContext.phaseContract.effectNodeId) {
                throw new AdapterLiveShadowError(
                  'adapter_live_shadow_control_missing',
                  'primary lifecycle edge did not settle the prepared shadow phase',
                );
              }
              const projectionInputs = new Map(shadowContext.shadowInputProjections
                .map(item => [item.projection.nodeId, item]));
              for (const item of settledPayload.verifiedResponseProjections) {
                projectionInputs.set(item.projection.nodeId, item);
              }
              shadowReadEngine = new VerifiedReadEngine({ signer, journal });
              const liveShadow = await executePreparedAdapterLiveShadowEdge({
                plan: shadowContext.plan,
                currentEvidenceCheck: shadowContext.currentEvidenceCheck,
                currentGraph: shadowContext.graph,
                currentLifecycle: shadowContext.lifecycle,
                sourceCapability: shadowContext.sourceCapability,
                verifiedResponseProjections: [...projectionInputs.values()],
                verifiedResponseEnvelopes: settledPayload.verifiedResponseEnvelopes ?? [],
                session,
                signer,
                readEngine: shadowReadEngine,
              });
              const durableShadow = recordAdapterLiveShadowReceipt({
                journal,
                runId,
                phaseIndex: shadowContext.phaseIndex,
                currentEvidenceCheck: shadowContext.currentEvidenceCheck,
                receipt: liveShadow,
              });
              await writeExclusiveJson(shadowOutput, liveShadow);
              status = {
                ...status,
                liveShadow: {
                  schema: liveShadow.schema,
                  status: liveShadow.status,
                  liveShadowReceiptDigest: liveShadow.liveShadowReceiptDigest,
                  effectNodeId: liveShadow.effectNodeId,
                  readbackNodeId: liveShadow.readbackNodeId,
                  targetRequests: liveShadow.targetRequests,
                  mutationRequests: liveShadow.mutationRequests,
                  primaryResultAuthority: liveShadow.decision.primaryResultAuthority,
                  mayAccumulatePromotionEvidence:
                    liveShadow.decision.mayAccumulatePromotionEvidence,
                  durableLedgerPhaseIndex: durableShadow.phaseIndex,
                  durableLedgerReceiptDigest: durableShadow.receiptDigest,
                  output: shadowOutput,
                },
              };
            }
          } else if (action === 'lifecycle-resume') {
            status = await parent.resumeRun({ runId });
          } else {
            status = parent.status(runId);
          }
        }
        const report = {
          ...status,
          product: 'Application Protocol Compiler',
          cli: 'apc',
          version,
          maturity: 'research-preview',
          output,
        };
        await writeExclusiveJson(output, report);
        printResult(report, parsed.switches.has('--json'));
        return status.status === 'halted_unknown' ? 12 : 0;
      } catch (error) {
        primaryError = error;
        if (error instanceof OperationGraphError || error instanceof OperationGraphSettlementError
          || error instanceof DeclaredInvocationContractError
          || error instanceof DeclaredPhaseLifecycleError
          || error instanceof OperationGraphStatusSettlementError
          || error instanceof OperationGraphLifecycleError || error instanceof OperationGraphLifecycleRunError
          || error instanceof OperationGraphActionLoweringError || error instanceof VerifiedActionEngineError
          || error instanceof DevActionManifestError || error instanceof CapabilityArtifactError
          || error instanceof AttemptJournalError || error instanceof MediatedSessionError
          || error instanceof AdapterLiveShadowError || error instanceof AdapterCurrentEvidenceError
          || error instanceof AdapterLiveShadowLifecycleError
          || error instanceof ReadCapabilityError || error instanceof VerifiedReadEngineError) {
          throw new UwcCliError(error.code, error.message, 12, error.diagnostic ?? null);
        }
        throw new UwcCliError('operation_graph_lifecycle_run_failed', `lifecycle run failed: ${error.message}`, 12);
      } finally {
        await closeGraphLifecycleResources({
          parent,
          shadowReadEngine,
          session,
          journal,
          primaryError,
        });
      }
    }

    const parsed = parseFlags(
      argv.slice(2),
      new Set(['--graph', '--history', '--history-output', '--intent', '--journal', '--key', '--output', '--set', '--json']),
      new Set(['--set']),
    );
    const graphFile = parsed.values['--graph'];
    const intent = parsed.values['--intent'];
    if (!graphFile || !intent) throw new UwcCliError('usage_error', 'graph execute-read requires --graph FILE --intent TEXT', 2);
    const output = parsed.values['--output'] ? path.resolve(parsed.values['--output']) : null;
    const historyOutput = parsed.values['--history-output'] ? path.resolve(parsed.values['--history-output']) : null;
    if (output && historyOutput && output === historyOutput) {
      throw new UwcCliError('usage_error', '--output and --history-output must be different files', 2);
    }
    if (output) await assertOutputPathAvailable(output);
    if (historyOutput) await assertOutputPathAvailable(historyOutput);
    try {
      const graph = await readJson(path.resolve(graphFile));
      const history = parsed.values['--history'] ? await readJson(path.resolve(parsed.values['--history'])) : null;
      if (graph.accountBinding?.kind !== 'public_credential_free'
        || graph.accountBinding?.opaqueId !== `public:${graph.origin}`) {
        throw new OperationGraphReadLoweringError(
          'operation_graph_public_account_required',
          'CLI read execution accepts only the exact public credential-free account binding',
        );
      }
      const readEngine = new VerifiedReadEngine({
        signer: loadOrCreateCapabilitySigner(path.resolve(parsed.values['--key'] ?? defaultCapabilityKeyPath())),
        journalPath: parsed.values['--journal'] ? path.resolve(parsed.values['--journal']) : null,
      });
      try {
        const execution = await executeReadOperationGraph({
          graph,
          intent,
          arguments: parseTypedArguments(parsed.values['--set']),
          client: new PublicHttpsClient(),
          readEngine,
          history,
        });
        const report = {
          schema: 'apc-operation-graph-read-result.v1',
          product: 'Application Protocol Compiler',
          cli: 'apc',
          version,
          maturity: 'research-preview',
          status: execution.status,
          graph: path.resolve(graphFile),
          graphDigest: execution.graphDigest,
          output,
          historyOutput,
          execution,
        };
        await writeExclusiveJson(output, report);
        await writeExclusiveJson(historyOutput, execution.responseHistory);
        printResult(report, parsed.switches.has('--json'));
        return 0;
      } finally {
        readEngine.close();
      }
    } catch (error) {
      if (error instanceof OperationGraphError || error instanceof OperationGraphReadLoweringError
        || error instanceof ReadProofStateError || error instanceof ReadCapabilityError
        || error instanceof VerifiedReadEngineError || error instanceof CapabilityArtifactError
        || error instanceof AttemptJournalError || error instanceof PublicInteractionError) {
        throw new UwcCliError(error.code, error.message, 12, error.diagnostic ?? null);
      }
      throw new UwcCliError('operation_graph_read_failed', `could not execute operation graph read: ${error.message}`, 12);
    }
  }
  if (command === 'idempotency') {
    const action = argv[1];
    if (!new Set(['certify', 'certify-authenticated', 'issue', 'verify']).has(action)) {
      throw new UwcCliError('usage_error', 'idempotency requires certify, certify-authenticated, issue, or verify', 2);
    }
    const parsed = parseFlags(
      argv.slice(2),
      new Set([
        '--auth-origin', '--credential', '--credential-origin', '--evidence-output', '--journal', '--key',
        '--login-url', '--manifest', '--output', '--proof', '--spec', '--yes', '--json',
      ]),
      new Set(['--auth-origin']),
      new Set(['--yes', '--json']),
    );
    const keyPath = path.resolve(parsed.values['--key'] ?? defaultCapabilityKeyPath());
    const signer = loadOrCreateCapabilitySigner(keyPath);
    let report;
    try {
      if (action === 'certify' || action === 'certify-authenticated') {
        const authenticated = action === 'certify-authenticated';
        if (!parsed.values['--manifest'] || !parsed.values['--output']
          || !parsed.values['--evidence-output'] || !parsed.values['--journal']
          || !parsed.switches.has('--yes')
          || parsed.values['--spec'] || parsed.values['--proof']
          || (authenticated && (!parsed.values['--login-url'] || !parsed.values['--credential']
            || !parsed.values['--credential-origin']))
          || (!authenticated && (parsed.values['--login-url'] || parsed.values['--credential']
            || parsed.values['--credential-origin'] || parsed.values['--auth-origin']))) {
          throw new UwcCliError(
            'usage_error',
            authenticated
              ? 'idempotency certify-authenticated requires --login-url URL --credential REF --credential-origin ORIGIN --manifest FILE --output PROOF --evidence-output EVIDENCE --journal FILE --yes'
              : 'idempotency certify requires --manifest FILE --output PROOF --evidence-output EVIDENCE --journal FILE --yes',
            2,
          );
        }
        const proofOutput = path.resolve(parsed.values['--output']);
        const evidenceOutput = path.resolve(parsed.values['--evidence-output']);
        if (proofOutput === evidenceOutput) {
          throw new UwcCliError('usage_error', 'proof and evidence outputs must be different files', 2);
        }
        await assertOutputPathAvailable(proofOutput);
        await assertOutputPathAvailable(evidenceOutput);
        const manifest = await readJson(path.resolve(parsed.values['--manifest']));
        let session;
        let journal;
        let faultAdapter;
        let certified;
        let certificationError = null;
        try {
          const retrievedAtMs = Date.now();
          const sourceArtifacts = await verifyCurrentIdempotencySources(manifest?.sourceArtifacts, { retrievedAtMs });
          if (authenticated) {
            let loginUrl;
            try {
              loginUrl = new URL(parsed.values['--login-url']);
            } catch {
              throw new UwcCliError('certification_login_url_invalid', 'authenticated certification login URL is invalid', 9);
            }
            if (loginUrl.origin !== manifest?.target?.origin) {
              throw new UwcCliError(
                'certification_login_origin_mismatch',
                'authenticated certification login and mutation manifest must share one target origin',
                9,
              );
            }
            const credentialRef = parsed.values['--credential'];
            const accountBinding = brokerAccountBinding(credentialRef, loginUrl.origin);
            if (canonicalJson(manifest?.scope?.accountBinding) !== canonicalJson(accountBinding)) {
              throw new UwcCliError(
                'certification_account_mismatch',
                'manifest account binding does not match the broker credential and target origin',
                9,
              );
            }
            const numericLoopback = loginUrl.protocol === 'http:'
              && ['127.0.0.1', '[::1]'].includes(loginUrl.hostname);
            if (numericLoopback && !conformanceLoopbackEnabled()) {
              throw new UwcCliError(
                'certification_conformance_required',
                'numeric-loopback authentication requires APC_CONFORMANCE_LOOPBACK=1',
                9,
              );
            }
            faultAdapter = await DestinationPinnedFaultAdapter.create({
              targetOrigin: loginUrl.origin,
              targetClass: numericLoopback ? 'numeric_loopback_conformance' : 'public_https',
            });
            const credential = readBrokerFormCredential(credentialRef);
            const auth = await authenticateRendererless({
              targetUrl: loginUrl.href,
              credentialOrigin: parsed.values['--credential-origin'],
              allowedOrigins: parsed.values['--auth-origin'] ?? [],
              credential,
              readMfa: readMfaFromTerminal,
              allowLoopbackHttp: numericLoopback,
            });
            session = new AuthenticatedMediatedSession(auth, { accountBinding, faultAdapter });
            faultAdapter = null;
          } else {
            session = await createGraphCredentialFreeMediatedSession(
              manifest?.target?.origin, { connections: 2 },
            );
          }
          journal = new AttemptJournal(path.resolve(parsed.values['--journal']));
          certified = await certifyIdempotency({
            manifest,
            session,
            journal,
            signer,
            sourceArtifacts,
            approved: true,
          });
        } catch (error) {
          certificationError = error;
          throw error;
        } finally {
          let closeError = null;
          for (const close of [
            () => journal?.close(),
            () => session?.close(),
            () => faultAdapter?.close(),
          ]) {
            try { await close(); } catch (error) { closeError ??= error; }
          }
          if (certificationError === null && closeError !== null) throw closeError;
        }
        await writeExclusiveJson(evidenceOutput, certified.evidence);
        await writeExclusiveJson(proofOutput, certified.proof);
        report = {
          schema: 'apc-idempotency-certification-result.v1',
          status: authenticated ? 'certified_authenticated' : 'certified',
          certificationId: certified.evidence.certificationId,
          manifestDigest: certified.validated.manifestDigest,
          evidenceRootDigest: certified.evidence.evidenceRootDigest,
          proofId: certified.proof.proofId,
          dispatchCount: certified.evidence.dispatchCount,
          maximumObservedEffects: certified.evidence.maximumObservedEffects,
          automaticRedispatch: false,
          authenticated,
          destinationPinned: certified.evidence.destinationTransportWitness?.allResolvedAddressesAllowed === true,
          credentialAccess: authenticated,
          sessionExported: false,
          proofOutput,
          evidenceOutput,
        };
      } else if (action === 'issue') {
        if (!parsed.values['--spec'] || !parsed.values['--output'] || parsed.values['--proof']
          || parsed.values['--manifest'] || parsed.values['--evidence-output'] || parsed.values['--journal']
          || parsed.values['--login-url'] || parsed.values['--credential'] || parsed.values['--credential-origin']
          || parsed.values['--auth-origin'] || parsed.switches.has('--yes')) {
          throw new UwcCliError('usage_error', 'idempotency issue requires --spec FILE --output FILE', 2);
        }
        const spec = await readJson(path.resolve(parsed.values['--spec']));
        if (spec?.schema !== 'apc-idempotency-proof-issuance.v1') {
          throw new UwcCliError('idempotency_spec_invalid', 'issuance spec schema is invalid', 4);
        }
        const requestedLifetimeMs = spec.expiresMs - spec.issuedAtMs;
        if (!Number.isSafeInteger(requestedLifetimeMs)
          || requestedLifetimeMs <= 0
          || requestedLifetimeMs > 24 * 60 * 60 * 1000) {
          throw new UwcCliError('idempotency_spec_invalid', 'issuance lifetime must be 1 ms to 24 hours', 4);
        }
        const issuedAtMs = Date.now();
        const sourceArtifacts = await verifyCurrentIdempotencySources(spec.evidence?.sourceArtifacts, {
          retrievedAtMs: issuedAtMs,
        });
        const proof = issueIdempotencyContractProof({
          contract: spec.contract,
          scope: spec.scope,
          evidence: { ...spec.evidence, sourceArtifacts },
          issuedAtMs,
          expiresMs: issuedAtMs + requestedLifetimeMs,
        }, signer);
        const output = path.resolve(parsed.values['--output']);
        await writeExclusiveJson(output, proof);
        const verified = verifyIdempotencyContractProof(proof, {
          trustedKeyIds: [signer.keyId],
          nowMs: issuedAtMs,
        });
        report = {
          schema: 'apc-idempotency-proof-result.v1',
          status: 'issued',
          proofId: verified.proofId,
          contractDigest: verified.contractDigest,
          expiresMs: verified.body.expiresMs,
          keyId: signer.keyId,
          output,
          dispatched: false,
        };
      } else {
        if (!parsed.values['--proof'] || parsed.values['--spec'] || parsed.values['--output']
          || parsed.values['--manifest'] || parsed.values['--evidence-output'] || parsed.values['--journal']
          || parsed.values['--login-url'] || parsed.values['--credential'] || parsed.values['--credential-origin']
          || parsed.values['--auth-origin'] || parsed.switches.has('--yes')) {
          throw new UwcCliError('usage_error', 'idempotency verify requires --proof FILE', 2);
        }
        const proof = await readJson(path.resolve(parsed.values['--proof']));
        const verified = verifyIdempotencyContractProof(proof, { trustedKeyIds: [signer.keyId] });
        report = {
          schema: 'apc-idempotency-proof-result.v1',
          status: 'verified',
          proofId: verified.proofId,
          contractDigest: verified.contractDigest,
          expiresMs: verified.body.expiresMs,
          keyId: signer.keyId,
          output: null,
          dispatched: false,
        };
      }
    } catch (error) {
      if (error instanceof UwcCliError) throw error;
      if (error instanceof IdempotencyContractError) throw new UwcCliError(error.code, error.message, 4);
      if (error instanceof IdempotencyCertificationError
        || error instanceof AttemptJournalError
        || error instanceof MediatedSessionError || error instanceof DestinationFaultError
        || error instanceof CredentialPacketError || error instanceof WebAuthError) {
        throw new UwcCliError(error.code, error.message, 9);
      }
      throw new UwcCliError('idempotency_input_unreadable', `could not process idempotency evidence: ${error.message}`, 4);
    }
    printResult(report, parsed.switches.has('--json'));
    return 0;
  }
  if (command === 'qualify-family') {
    const parsed = parseFlags(
      argv.slice(1),
      new Set(['--journal', '--run', '--key', '--output', '--json']),
      new Set(['--journal', '--run']),
    );
    const journalFiles = parsed.values['--journal'];
    const runIds = parsed.values['--run'];
    const keyFile = parsed.values['--key'];
    const outputValue = parsed.values['--output'];
    if (!Array.isArray(journalFiles) || journalFiles.length !== 2
      || !Array.isArray(runIds) || runIds.length !== 2
      || !keyFile || !outputValue) {
      throw new UwcCliError(
        'usage_error',
        'qualify-family requires exactly two ordered --journal FILE and --run ID pairs, --key FILE, and --output FILE',
        2,
      );
    }
    const output = path.resolve(outputValue);
    await assertOutputPathAvailable(output);
    const journals = [];
    try {
      const signer = loadCapabilitySigner(path.resolve(keyFile));
      for (const file of journalFiles) {
        journals.push(new AttemptJournal(path.resolve(file)));
      }
      const qualification = compileAuthenticatedApplicationFamilyQualification({
        trialInputs: runIds.map((runId, index) => ({
          journal: journals[index],
          runId,
        })),
        trustedKeyIds: [signer.keyId],
        signer,
      });
      await writeExclusiveJson(output, qualification);
      printResult({
        schema: 'apc-authenticated-application-family-qualification-cli-result.v1',
        product: 'Application Protocol Compiler',
        cli: 'apc',
        version,
        maturity: 'research-preview',
        status: qualification.status,
        qualificationSha256: qualification.qualificationSha256,
        qualificationOnly: true,
        trialCount: 2,
        realOriginQualified: true,
        productionAuthority: false,
        dispatchAuthority: false,
        promotionAuthority: false,
        warmInstallationAuthority: false,
        output,
      }, parsed.switches.has('--json'));
      return 0;
    } catch (error) {
      if (error instanceof AuthenticatedApplicationFamilyQualificationError
        || error instanceof AttemptJournalError
        || error instanceof CapabilityArtifactError) {
        throw new UwcCliError(
          error.code ?? 'authenticated_application_family_qualification_failed',
          error.message,
          12,
        );
      }
      throw error;
    } finally {
      for (const journal of journals) journal.close();
    }
  }
  if (command === 'cold-lifecycle-baseline') {
    const parsed = parseFlags(
      argv.slice(1),
      new Set([
        '--url', '--credential', '--credential-origin', '--auth-origin',
        '--forge-store', '--forge-input', '--motif', '--intent', '--set',
        '--journal', '--key', '--output', '--topology-output', '--json',
      ]),
      new Set(['--auth-origin', '--set']),
      new Set(['--json']),
    );
    const required = [
      '--url', '--credential', '--credential-origin', '--forge-store',
      '--forge-input', '--motif', '--intent', '--journal', '--key', '--output',
    ];
    if (required.some(flag => !parsed.values[flag])
      || !Array.isArray(parsed.values['--set'])
      || parsed.values['--set'].length < 1) {
      throw new UwcCliError(
        'usage_error',
        'cold-lifecycle-baseline requires broker login, forge store/input, motif, intent, typed arguments, journal, key, and output',
        2,
      );
    }
    let target;
    try {
      target = new URL(parsed.values['--url']);
    } catch {
      throw new UwcCliError(
        'client_flow_lifecycle_baseline_url_invalid',
        'cold-lifecycle-baseline URL is invalid',
        2,
      );
    }
    const numericLoopback = target.protocol === 'http:'
      && ['127.0.0.1', '[::1]'].includes(target.hostname);
    if (target.protocol !== 'https:' && !numericLoopback) {
      throw new UwcCliError(
        'client_flow_lifecycle_baseline_origin_invalid',
        'cold-lifecycle-baseline requires one public HTTPS or explicit numeric-loopback conformance origin',
        12,
      );
    }
    if (numericLoopback && !conformanceLoopbackEnabled()) {
      throw new UwcCliError(
        'client_flow_lifecycle_baseline_conformance_required',
        'numeric-loopback cold-lifecycle-baseline requires APC_CONFORMANCE_LOOPBACK=1',
        12,
      );
    }
    const output = path.resolve(parsed.values['--output']);
    const journalPath = path.resolve(parsed.values['--journal']);
    const keyPath = path.resolve(parsed.values['--key']);
    const motifPath = path.resolve(parsed.values['--motif']);
    const topologyOutput = parsed.values['--topology-output']
      ? path.resolve(parsed.values['--topology-output']) : null;
    const distinctPaths = [output, journalPath, keyPath, motifPath,
      ...(topologyOutput ? [topologyOutput] : [])];
    if (new Set(distinctPaths).size !== distinctPaths.length) {
      throw new UwcCliError(
        'usage_error',
        'cold-lifecycle-baseline output, topology, journal, key, and motif paths must differ',
        2,
      );
    }
    await assertOutputPathAvailable(output);
    if (topologyOutput) await assertOutputPathAvailable(topologyOutput);
    const signer = loadCapabilitySigner(keyPath);
    const forgeInput = await new AuthenticatedDeploymentForgeInputStore(
      path.resolve(parsed.values['--forge-store']),
    ).get(parsed.values['--forge-input'], { trustedKeyIds: [signer.keyId] });
    const motifSet = await readJson(motifPath);
    const suppliedArguments = parseTypedArguments(parsed.values['--set']);
    validateAuthenticatedClientFlowLifecycleMotifSet(motifSet, {
      forgeInput,
      intent: parsed.values['--intent'],
      arguments: suppliedArguments,
      trustedKeyIds: [signer.keyId],
    });
    const credentialRef = parsed.values['--credential'];
    const accountBinding = brokerAccountBinding(credentialRef, target.origin);
    const credential = readBrokerFormCredential(credentialRef);
    let owner;
    let journal;
    try {
      const auth = await authenticateRendererless({
        targetUrl: target.href,
        credentialOrigin: parsed.values['--credential-origin'],
        allowedOrigins: parsed.values['--auth-origin'] ?? [],
        credential,
        readMfa: readMfaFromTerminal,
        allowLoopbackHttp: numericLoopback,
      });
      owner = new AuthenticatedMediatedSession(auth, { accountBinding });
      journal = new AttemptJournal(journalPath);
      const receipt = await observeAuthenticatedClientFlowLifecycleBaseline({
        forgeInput,
        motifSet,
        intent: parsed.values['--intent'],
        arguments: suppliedArguments,
        trustedKeyIds: [signer.keyId],
        session: owner,
        signer,
        readEngine: new VerifiedReadEngine({ signer, journal }),
      });
      const topology = topologyOutput
        ? compileAuthenticatedClientFlowLifecycleTopology({
          forgeInput,
          motifSet,
          baselineReceipt: receipt,
          intent: parsed.values['--intent'],
          arguments: suppliedArguments,
          accountBinding,
          trustedKeyIds: [signer.keyId],
        }) : null;
      await writeExclusiveJson(output, receipt);
      if (topologyOutput) await writeExclusiveJson(topologyOutput, topology);
      printResult({
        schema: 'apc-authenticated-client-flow-lifecycle-baseline-cli-result.v1',
        product: 'Application Protocol Compiler',
        cli: 'apc',
        version,
        maturity: 'research-preview',
        status: receipt.status,
        receiptSha256: receipt.receiptSha256,
        forgeInputId: forgeInput.body.inputId,
        motifSetSha256: motifSet.motifSetSha256,
        authentication: {
          status: auth.status,
          targetOrigin: auth.targetOrigin,
          credentialAccess: true,
          credentialReturned: false,
          sessionExported: false,
          targetCodeExecuted: false,
        },
        targetRequests: 1,
        mutationRequests: 0,
        automaticRedispatch: false,
        topologyCompiled: topology !== null,
        topologySha256: topology?.topologySha256 ?? null,
        topologyOutput,
        lifecycleAuthority: false,
        dispatchAuthority: false,
        realOriginQualified: false,
        output,
      }, parsed.switches.has('--json'));
      return 0;
    } catch (error) {
      if (error instanceof UwcCliError) throw error;
      if (error instanceof ClientFlowLifecycleBaselineError
        || error instanceof ClientFlowLifecycleLoweringError
        || error instanceof ClientFlowLifecycleMotifError
        || error instanceof AuthenticatedDeploymentForgeInputError
        || error instanceof CredentialPacketError || error instanceof WebAuthError
        || error instanceof AttemptJournalError
        || error instanceof VerifiedReadEngineError
        || error instanceof CapabilityArtifactError || error?.code) {
        throw new UwcCliError(
          error.code ?? 'client_flow_lifecycle_baseline_failed',
          error.message,
          12,
          error.diagnostic ?? null,
        );
      }
      throw new UwcCliError(
        'client_flow_lifecycle_baseline_failed',
        `cold-lifecycle-baseline failed: ${error.message}`,
        12,
      );
    } finally {
      credential.destroy();
      await owner?.close();
      journal?.close();
    }
  }
  if (command === 'cold-lifecycle') {
    const parsed = parseFlags(
      argv.slice(1),
      new Set([
        '--url', '--credential', '--credential-origin', '--auth-origin', '--intent',
        '--set', '--topology', '--graph', '--lifecycle', '--value-flow', '--manifest',
        '--journal', '--key', '--output', '--yes', '--json',
      ]),
      new Set(['--auth-origin', '--set', '--manifest']),
      new Set(['--yes', '--json']),
    );
    const required = [
      '--url', '--credential', '--credential-origin', '--intent',
      '--value-flow', '--journal', '--key', '--output',
    ];
    const topologyFile = parsed.values['--topology'];
    const explicitGraph = parsed.values['--graph'];
    const explicitLifecycle = parsed.values['--lifecycle'];
    const sourceDerived = Boolean(topologyFile);
    const explicitTopology = Boolean(explicitGraph || explicitLifecycle);
    if (required.some(flag => !parsed.values[flag])
      || !parsed.switches.has('--yes')
      || sourceDerived === explicitTopology
      || explicitTopology && (!explicitGraph || !explicitLifecycle)
      || !sourceDerived && (!Array.isArray(parsed.values['--manifest'])
        || parsed.values['--manifest'].length < 1)) {
      throw new UwcCliError(
        'usage_error',
        'cold-lifecycle requires broker login, exactly one topology source, value-flow, journal, key, output, and --yes; source-derived topology synthesizes its exact phase manifests',
        2,
      );
    }
    let target;
    try {
      target = new URL(parsed.values['--url']);
    } catch {
      throw new UwcCliError(
        'authenticated_fresh_capture_url_invalid',
        'cold-lifecycle URL is invalid',
        2,
      );
    }
    const numericLoopback = target.protocol === 'http:'
      && ['127.0.0.1', '[::1]'].includes(target.hostname);
    if (target.protocol !== 'https:' && !numericLoopback) {
      throw new UwcCliError(
        'authenticated_fresh_capture_origin_invalid',
        'cold-lifecycle requires one public HTTPS or explicit numeric-loopback conformance origin',
        12,
      );
    }
    if (numericLoopback && !conformanceLoopbackEnabled()) {
      throw new UwcCliError(
        'authenticated_fresh_capture_conformance_required',
        'numeric-loopback cold-lifecycle requires APC_CONFORMANCE_LOOPBACK=1',
        12,
      );
    }
    const targetClass = numericLoopback
      ? 'numeric_loopback_conformance' : 'public_https';
    const output = path.resolve(parsed.values['--output']);
    await assertOutputPathAvailable(output);
    const topology = sourceDerived
      ? validateAuthenticatedClientFlowLifecycleTopology(
        await readJson(path.resolve(topologyFile)),
      ) : null;
    const [graph, lifecycle, valueFlowEntry, ...explicitManifests] = sourceDerived
      ? [topology.graph, topology.lifecycle,
          await readJson(path.resolve(parsed.values['--value-flow']))]
      : await Promise.all([
          readJson(path.resolve(explicitGraph)),
          readJson(path.resolve(explicitLifecycle)),
          readJson(path.resolve(parsed.values['--value-flow'])),
          ...parsed.values['--manifest'].map(file => readJson(path.resolve(file))),
        ]);
    const suppliedArguments = parseTypedArguments(parsed.values['--set']);
    let manifests = sourceDerived ? null : explicitManifests;
    if (manifests !== null && manifests.length !== lifecycle?.phases?.length) {
      throw new UwcCliError(
        'authenticated_fresh_capture_manifest_count_invalid',
        'cold-lifecycle requires exactly one ordered manifest for every lifecycle phase',
        2,
      );
    }
    const credentialRef = parsed.values['--credential'];
    const accountBinding = brokerAccountBinding(credentialRef, target.origin);
    if (graph?.origin !== target.origin
      || canonicalJson(graph?.accountBinding) !== canonicalJson(accountBinding)) {
      throw new UwcCliError(
        'authenticated_fresh_capture_account_mismatch',
        'graph origin/account does not match the exact broker credential and target origin',
        12,
      );
    }
    const signer = loadOrCreateCapabilitySigner(path.resolve(parsed.values['--key']));
    const credential = readBrokerFormCredential(credentialRef);
    const lifecycleAdmissionPlan = valueFlowEntry?.schema
        === 'apc-application-broker-lifecycle-admission-plan.v1'
      ? valueFlowEntry : null;
    const lifecycleValueFlowAttestation = lifecycleAdmissionPlan
      ? lifecycleAdmissionPlan.lifecycleValueFlowAttestation
      : valueFlowEntry;
    const brokerMaterialized = lifecycleValueFlowAttestation?.schema
      === 'apc-application-broker-lifecycle-value-flow-attestation.v1';
    let owner;
    let journal;
    let faultAdapter;
    try {
      const auth = await authenticateRendererless({
        targetUrl: target.href,
        credentialOrigin: parsed.values['--credential-origin'],
        allowedOrigins: parsed.values['--auth-origin'] ?? [],
        credential,
        readMfa: readMfaFromTerminal,
        allowLoopbackHttp: numericLoopback,
      });
      if (sourceDerived) {
        manifests = compileClientFlowLifecycleDevManifests({
          topology,
          entryUrl: `${topology.graph.origin}/`,
          intent: parsed.values['--intent'],
          arguments: suppliedArguments,
        });
      }
      if (manifests.length !== lifecycle?.phases?.length) {
        throw new UwcCliError(
          'authenticated_fresh_capture_manifest_count_invalid',
          'cold-lifecycle requires exactly one ordered manifest for every lifecycle phase',
          2,
        );
      }
      if (brokerMaterialized) {
        faultAdapter = await DestinationPinnedFaultAdapter.create({
          targetOrigin: target.origin,
          targetClass,
        });
      }
      owner = new AuthenticatedMediatedSession(auth, {
        accountBinding,
        ...(faultAdapter ? { faultAdapter } : {}),
        applicationSecurityKeySource: signer,
      });
      faultAdapter = null;
      journal = new AttemptJournal(path.resolve(parsed.values['--journal']));
      const execution = brokerMaterialized
        ? await executeAuthenticatedBrokerFreshCaptureLifecycle({
            session: owner,
            graph,
            lifecycle,
            lifecycleValueFlowAttestation,
            lifecycleAdmissionPlan,
            manifests,
            intent: parsed.values['--intent'],
            arguments: suppliedArguments,
            entryUrl: auth.finalUrl,
            signer,
            journal,
            yes: true,
          })
        : await executeAuthenticatedFreshCaptureLifecycle({
            session: owner,
            graph,
            lifecycle,
            valueFlowEntry,
            manifests,
            intent: parsed.values['--intent'],
            arguments: suppliedArguments,
            entryUrl: auth.finalUrl,
            signer,
            journal,
            yes: true,
          });
      const report = {
        schema: 'apc-cold-lifecycle-result.v1',
        product: 'Application Protocol Compiler',
        cli: 'apc',
        version,
        maturity: 'research-preview',
        status: execution.status,
        authentication: {
          status: auth.status,
          targetOrigin: auth.targetOrigin,
          credentialAccess: true,
          credentialReturned: false,
          sessionExported: false,
          targetCodeExecuted: false,
        },
        execution,
        topologySource: sourceDerived
          ? 'source_derived_live_baseline' : 'caller_declared',
        qualification: {
          targetClass,
          d3Complete: execution.boundary?.completeD3 === true,
          realOriginQualified: false,
          d4Required: targetClass === 'public_https',
        },
        output,
      };
      await writeExclusiveJson(output, report);
      printResult(report, parsed.switches.has('--json'));
      return 0;
    } catch (error) {
      if (error instanceof UwcCliError) throw error;
      if (error instanceof AuthenticatedFreshCaptureCoordinatorError
        || error instanceof AuthenticatedBrokerFreshCaptureCoordinatorError
        || error instanceof CredentialPacketError || error instanceof WebAuthError
        || error instanceof AttemptJournalError || error?.code) {
        throw new UwcCliError(
          error.code ?? 'authenticated_fresh_capture_failed',
          error.message,
          12,
          error.diagnostic ?? null,
        );
      }
      throw new UwcCliError(
        'authenticated_fresh_capture_failed',
        `cold-lifecycle failed: ${error.message}`,
        12,
      );
    } finally {
      credential.destroy();
      await owner?.close();
      await faultAdapter?.close?.().catch(() => undefined);
      journal?.close();
    }
  }
  if (command === 'cold') {
    const parsed = parseFlags(
      argv.slice(1),
      new Set([
        '--url', '--credential', '--credential-origin', '--auth-origin', '--intent', '--set',
        '--execute-read', '--deployment-witness-output', '--deployment-revalidation-output',
        '--deployment-forge-store', '--warm-store',
        '--reliability-mode', '--reliability-evidence', '--reliability-trace',
        '--journal', '--key', '--output', '--json', '--experimental-task-planning',
      ]),
      new Set(['--auth-origin', '--set']),
      new Set(['--json', '--execute-read', '--experimental-task-planning']),
    );
    const url = parsed.values['--url'];
    const credentialRef = parsed.values['--credential'];
    const credentialOrigin = parsed.values['--credential-origin'];
    const intent = parsed.values['--intent'];
    if (!url || !credentialRef || !credentialOrigin || !intent) {
      throw new UwcCliError('usage_error', 'cold requires --url URL --credential REF --credential-origin ORIGIN --intent TEXT', 2);
    }
    requireExperimentalTaskPlanning(parsed, 'cold');
    rejectFrozenLegacyTaskPath('cold');
    let reliabilityMode = null;
    if ((parsed.values['--reliability-trace'] || parsed.values['--reliability-evidence'])
      && !parsed.values['--reliability-mode']) {
      throw new UwcCliError(
        'usage_error',
        '--reliability-evidence and --reliability-trace require an explicit --reliability-mode',
        2,
      );
    }
    if (parsed.values['--reliability-mode']) {
      try {
        reliabilityMode = normalizeReliabilityMode(parsed.values['--reliability-mode']);
      } catch (error) {
        if (error instanceof ReliabilityRuntimeError) {
          throw new UwcCliError(error.code, error.message, 2);
        }
        throw error;
      }
    }
    if (reliabilityMode && ![
      RELIABILITY_MODES.PURE_COLD,
      RELIABILITY_MODES.ASSISTED_EVIDENCE,
    ].includes(reliabilityMode)) {
      throw new UwcCliError(
        'reliability_mode_conflict',
        'authenticated cold reliability v1 admits only pure-cold or assisted-evidence; session-private warm planning remains unqualified',
        2,
      );
    }
    if (reliabilityMode && parsed.values['--warm-store']) {
      throw new UwcCliError(
        'reliability_mode_conflict',
        'authenticated cold pure/assisted reliability modes require a fresh cold compile and forbid --warm-store',
        2,
      );
    }
    let reliabilityEvidence = [];
    if (parsed.values['--reliability-evidence']) {
      if (reliabilityMode !== RELIABILITY_MODES.ASSISTED_EVIDENCE) {
        throw new UwcCliError(
          'reliability_mode_conflict',
          '--reliability-evidence is permitted only in assisted-evidence mode for authenticated cold compilation',
          2,
        );
      }
      let evidenceFile;
      try {
        evidenceFile = await readJson(path.resolve(parsed.values['--reliability-evidence']));
      } catch (error) {
        throw new UwcCliError(
          'reliability_evidence_read_failed',
          `could not read reliability evidence: ${error.message}`,
          4,
        );
      }
      if (!evidenceFile || typeof evidenceFile !== 'object' || Array.isArray(evidenceFile)
        || canonicalJson(Object.keys(evidenceFile).sort())
          !== canonicalJson(['records', 'schema'].sort())
        || evidenceFile.schema !== 'apc-optional-evidence-audits.v1') {
        throw new UwcCliError(
          'reliability_evidence_invalid',
          'reliability evidence must use the fixed apc-optional-evidence-audits.v1 audit-only envelope',
          2,
        );
      }
      try {
        reliabilityEvidence = normalizeOptionalEvidenceAudits(evidenceFile.records);
      } catch (error) {
        if (error instanceof ReliabilityRuntimeError) {
          throw new UwcCliError(error.code, error.message, 2);
        }
        throw error;
      }
    }
    const deploymentWitnessOutput = parsed.values['--deployment-witness-output']
      ? path.resolve(parsed.values['--deployment-witness-output']) : null;
    const deploymentRevalidationOutput = parsed.values['--deployment-revalidation-output']
      ? path.resolve(parsed.values['--deployment-revalidation-output']) : null;
    const deploymentForgeStoreRoot = parsed.values['--deployment-forge-store']
      ? path.resolve(parsed.values['--deployment-forge-store']) : null;
    const output = parsed.values['--output'] ? path.resolve(parsed.values['--output']) : null;
    const reliabilityTraceOutput = parsed.values['--reliability-trace']
      ? path.resolve(parsed.values['--reliability-trace']) : null;
    const deploymentForgeCapture = deploymentRevalidationOutput !== null
      || deploymentForgeStoreRoot !== null;
    if (deploymentForgeCapture
      && (!deploymentWitnessOutput || !deploymentRevalidationOutput
        || !deploymentForgeStoreRoot)) {
      throw new UwcCliError(
        'usage_error',
        'cold authenticated deployment forge capture requires --deployment-witness-output FILE --deployment-revalidation-output FILE --deployment-forge-store DIR',
        2,
      );
    }
    if ((deploymentWitnessOutput || deploymentForgeCapture) && parsed.values['--warm-store']) {
      throw new UwcCliError(
        'usage_error',
        'cold deployment-witness capture requires a fresh authenticated cold compile',
        2,
      );
    }
    if (reliabilityMode && (deploymentWitnessOutput || deploymentForgeCapture)) {
      throw new UwcCliError(
        'reliability_mode_conflict',
        'authenticated cold reliability v1 does not combine trace accounting with deployment-witness capture',
        2,
      );
    }
    if (new Set([
      deploymentWitnessOutput,
      deploymentRevalidationOutput,
      output,
      reliabilityTraceOutput,
    ].filter(Boolean)).size !== [
      deploymentWitnessOutput,
      deploymentRevalidationOutput,
      output,
      reliabilityTraceOutput,
    ].filter(Boolean).length) {
      throw new UwcCliError(
        'usage_error',
        'cold report, reliability trace, deployment witness, and deployment revalidation require distinct output files',
        2,
      );
    }
    if (deploymentWitnessOutput) await assertOutputPathAvailable(deploymentWitnessOutput);
    if (deploymentRevalidationOutput) {
      await assertOutputPathAvailable(deploymentRevalidationOutput);
    }
    if (output) await assertOutputPathAvailable(output);
    if (reliabilityTraceOutput) await assertOutputPathAvailable(reliabilityTraceOutput);
    const coldSigner = parsed.switches.has('--execute-read') || parsed.values['--warm-store']
      || deploymentWitnessOutput || deploymentForgeCapture
      ? loadOrCreateCapabilitySigner(parsed.values['--key']
        ? path.resolve(parsed.values['--key'])
        : defaultCapabilityKeyPath())
      : null;
    let report;
    const reliabilityCompilerStages = [];
    try {
      report = await coldCompile({
        url,
        credentialRef,
        credentialOrigin,
        allowedOrigins: parsed.values['--auth-origin'] ?? [],
        intent,
        arguments: parseTypedArguments(parsed.values['--set']),
        allowLoopbackHttp: conformanceLoopbackEnabled(),
        executeRead: parsed.switches.has('--execute-read'),
        captureDeploymentWitness: deploymentWitnessOutput !== null,
        captureDeploymentForgeInput: deploymentForgeCapture,
        signer: coldSigner,
        journalPath: parsed.values['--journal'] ? path.resolve(parsed.values['--journal']) : null,
        warmStoreRoot: parsed.values['--warm-store']
          ? path.resolve(parsed.values['--warm-store'])
          : null,
        ...(reliabilityMode ? {
          stageObserver: event => reliabilityCompilerStages.push({
            compilerPass: 'authenticated_cold_compile',
            ...event,
          }),
        } : {}),
      });
    } catch (error) {
      if (
        error instanceof CredentialPacketError || error instanceof WebAuthError
        || error instanceof UrlCompilationError || error instanceof ApplicationCompilerError
        || error instanceof ApplicationSessionClientError || error instanceof PublicInteractionError
        || error instanceof SessionProviderError
        || error instanceof AttemptJournalError
        || error instanceof ReadProofStateError || error instanceof ReadCapabilityError
        || error instanceof VerifiedReadEngineError || error instanceof CapabilityArtifactError
        || error instanceof WarmApplicationCompilerError
        || error instanceof WarmEvidenceStoreError
        || error instanceof WarmPlanningRecordError
      ) {
        let reliabilityFailureTrace = null;
        let reliabilityTraceEmissionFailure = null;
        if (reliabilityMode) {
          try {
            reliabilityFailureTrace = buildReliabilityTrace({
              mode: reliabilityMode,
              report: { status: 'failed', reasonCode: error.code },
              optionalEvidence: reliabilityEvidence,
              compilerStageEvents: reliabilityCompilerStages,
            });
            await writeExclusiveJson(reliabilityTraceOutput, reliabilityFailureTrace);
          } catch (traceError) {
            reliabilityTraceEmissionFailure = traceError instanceof ReliabilityRuntimeError
              ? traceError.code
              : traceError instanceof UwcCliError
                ? traceError.code
                : 'reliability_trace_emission_failed';
          }
        }
        const diagnostic = error.diagnostic || reliabilityFailureTrace
          || reliabilityTraceEmissionFailure ? {
          ...(error.diagnostic ? { cause: error.diagnostic } : {}),
          ...(reliabilityFailureTrace ? { reliability: reliabilityFailureTrace } : {}),
          ...(reliabilityTraceEmissionFailure ? {
            reliabilityTraceEmissionFailure,
          } : {}),
        } : null;
        throw new UwcCliError(error.code, error.message, 8, diagnostic);
      }
      throw error;
    }
    if (reliabilityMode) {
      try {
        const traceInput = report.compilation ?? {
          status: 'failed',
          reasonCode: report.status === 'mfa_required'
            ? 'mfa_factor_selection_required'
            : 'authenticated_cold_compilation_unavailable',
        };
        report = {
          ...report,
          reliability: buildReliabilityTrace({
            mode: reliabilityMode,
            report: traceInput,
            optionalEvidence: reliabilityEvidence,
            compilerStageEvents: reliabilityCompilerStages,
          }),
        };
        await writeExclusiveJson(reliabilityTraceOutput, report.reliability);
      } catch (error) {
        if (error instanceof ReliabilityRuntimeError) {
          throw new UwcCliError(error.code, error.message, 12);
        }
        throw error;
      }
    }
    if (deploymentWitnessOutput) {
      if (report.deploymentWitness?.status !== 'attested') {
        throw new UwcCliError(
          report.deploymentWitness?.reasonCode
            ?? 'authenticated_deployment_witness_unavailable',
          report.deploymentWitness?.message
            ?? 'authenticated compile did not produce a deployment witness',
          12,
        );
      }
      await writeExclusiveJson(deploymentWitnessOutput, report.deploymentWitness);
      report = { ...report, deploymentWitnessOutput };
    }
    if (deploymentForgeCapture) {
      if (report.deploymentRevalidation?.status !== 'revalidated') {
        throw new UwcCliError(
          report.deploymentRevalidation?.reasonCode
            ?? 'authenticated_deployment_revalidation_unavailable',
          report.deploymentRevalidation?.message
            ?? 'authenticated compile did not produce public exact-byte revalidation',
          12,
        );
      }
      if (report.authenticatedDeploymentForgeInput?.body?.status
        !== 'public_refetch_cold_oracle_sealed') {
        throw new UwcCliError(
          report.authenticatedDeploymentForgeInput?.reasonCode
            ?? 'authenticated_deployment_forge_input_unavailable',
          report.authenticatedDeploymentForgeInput?.message
            ?? 'authenticated compile did not produce a public-refetch forge input',
          12,
        );
      }
      let forgeStoreReceipt;
      try {
        forgeStoreReceipt = await new AuthenticatedDeploymentForgeInputStore(
          deploymentForgeStoreRoot,
        ).put(report.authenticatedDeploymentForgeInput, {
          trustedKeyIds: [coldSigner.keyId],
        });
      } catch (error) {
        if (error instanceof AuthenticatedDeploymentForgeInputError) {
          throw new UwcCliError(error.code, error.message, 12);
        }
        throw new UwcCliError(
          'authenticated_deployment_forge_store_write_failed',
          'could not persist the authenticated deployment forge input',
          4,
        );
      }
      await writeExclusiveJson(deploymentRevalidationOutput, report.deploymentRevalidation);
      const { authenticatedDeploymentForgeInput: _forgeInput, ...safeReport } = report;
      report = {
        ...safeReport,
        deploymentRevalidationOutput,
        deploymentForgeStoreRoot,
        deploymentForgeStoreReceipt: forgeStoreReceipt,
      };
    }
    await writeExclusiveJson(output, report);
    printResult({
      ...report,
      output,
      reliabilityTraceOutput,
    }, parsed.switches.has('--json'));
    return 0;
  }
  if (command === 'session') {
    try {
    const action = argv[1];
    // Warm-session owner routing: journal and artifacts read a live
    // warm-session owner socket directly; status with --socket and no
    // --session reports the warm owner instead of a durable rendererless
    // session handle.
    if (['journal', 'artifacts'].includes(action)
      || (action === 'status' && argv.includes('--socket') && !argv.includes('--session'))) {
      const parsedWarm = parseFlags(
        argv.slice(2),
        new Set(['--socket', '--limit', '--json']),
        new Set(),
        new Set(['--json']),
      );
      if (!parsedWarm.values['--socket']) {
        throw new UwcCliError('usage_error',
          `session ${action} requires --socket PATH (the warm-session owner socket)`, 2);
      }
      const warmSocket = path.resolve(parsedWarm.values['--socket']);
      const warmOp = action === 'journal' ? 'journal' : action === 'artifacts' ? 'artifacts' : 'status';
      const warmPayload = action === 'journal' && parsedWarm.values['--limit']
        ? { limit: Number(parsedWarm.values['--limit']) } : {};
      let warmReport;
      try {
        // The warm owner speaks newline-delimited JSON, not the framed
        // coordinator protocol; one bounded JSONL request over its socket.
        warmReport = await new Promise((resolve, reject) => {
          const warmConnection = netCreateConnection(warmSocket);
          warmConnection.setEncoding('utf8');
          let warmBuffer = '';
          const warmTimer = setTimeout(() => {
            warmConnection.destroy();
            reject(new Error('timed out'));
          }, 15_000);
          warmConnection.on('error', warmError => {
            clearTimeout(warmTimer);
            reject(warmError);
          });
          warmConnection.on('connect', () => warmConnection.write(`${JSON.stringify({
            op: warmOp, ...warmPayload,
          })}\n`));
          warmConnection.on('data', warmChunk => {
            warmBuffer += warmChunk;
            const warmIndex = warmBuffer.indexOf('\n');
            if (warmIndex >= 0) {
              clearTimeout(warmTimer);
              try { resolve(JSON.parse(warmBuffer.slice(0, warmIndex))); }
              catch (parseError) { reject(parseError); }
              warmConnection.end();
            }
          });
        });
      } catch (warmError) {
        throw new UwcCliError('session_socket_unreachable',
          `the warm-session owner at ${warmSocket} could not be reached: ${warmError?.message ?? 'unreachable'}`, 9);
      }
      if (warmReport?.ok !== true) {
        throw new UwcCliError('session_command_failed',
          `session ${action} failed: ${warmReport?.error ?? 'unknown'}`, 9);
      }
      printResult(warmReport, parsedWarm.switches.has('--json'));
      return 0;
    }
    if (!new Set([
      'open', 'reauth', 'status', 'compile', 'compile-start', 'invoke',
      'action-start', 'action-status', 'action-approve', 'action-resume',
      'operation-status', 'acknowledge', 'close',
    ]).has(action)) {
      throw new UwcCliError(
        'usage_error',
        'session requires open, reauth, status, compile, compile-start, invoke, action-start, action-status, action-approve, action-resume, operation-status, acknowledge, or close',
        2,
      );
    }
    const parsed = parseFlags(
      argv.slice(2),
      new Set([
        '--url', '--credential', '--credential-origin', '--auth-origin', '--intent',
        '--set', '--session', '--operation', '--attempt', '--socket', '--journal', '--key',
        '--state-sha256', '--result-sha256', '--accept-status', '--challenge',
        '--write-operation', '--write-set', '--read-operation', '--read-set',
        '--execute-read', '--yes', '--json',
      ]),
      new Set(['--auth-origin', '--set', '--accept-status', '--write-set', '--read-set']),
      new Set(['--execute-read', '--yes', '--json']),
    );
    let report;
    let activeSessionSocket = null;
    const actionCommands = new Set(['action-start', 'action-status', 'action-approve', 'action-resume']);
    const sourceActionInputFlags = [
      '--write-operation', '--write-set', '--read-operation', '--read-set',
    ];
    if (action !== 'acknowledge'
      && (parsed.values['--state-sha256'] !== undefined
        || parsed.values['--result-sha256'] !== undefined)) {
      throw new UwcCliError('usage_error', 'result digests are accepted only by session acknowledge', 2);
    }
    if (!new Set(['invoke', 'action-start']).has(action)
      && parsed.values['--accept-status'] !== undefined) {
      throw new UwcCliError('usage_error', '--accept-status is accepted only by session invoke or action-start', 2);
    }
    if (!actionCommands.has(action)
      && sourceActionInputFlags.some(flag => parsed.values[flag] !== undefined)) {
      throw new UwcCliError('usage_error', 'source-action flags are accepted only by session action-start', 2);
    }
    if (action !== 'action-approve'
      && (parsed.values['--challenge'] !== undefined || parsed.switches.has('--yes'))) {
      throw new UwcCliError('usage_error', '--challenge and --yes are accepted only by session action-approve', 2);
    }
    if (action === 'open' || action === 'reauth') {
      const url = parsed.values['--url'];
      const credentialRef = parsed.values['--credential'];
      const credentialOrigin = parsed.values['--credential-origin'];
      if (!url || !credentialRef || !credentialOrigin) {
        throw new UwcCliError(
          'usage_error',
          `session ${action} requires --url URL --credential REF --credential-origin ORIGIN`,
          2,
        );
      }
      const reauthentication = action === 'reauth';
      const requestedHandle = parsed.values['--session'];
      if ((!reauthentication && requestedHandle) || (reauthentication && !requestedHandle)
        || parsed.values['--operation']
        || parsed.values['--attempt']
        || parsed.values['--set']
        || parsed.values['--accept-status']
        || parsed.switches.has('--execute-read')) {
        throw new UwcCliError(
          'usage_error',
          reauthentication
            ? 'session reauth requires one existing session and accepts no operation, typed arguments, or read execution'
            : 'session open does not accept an existing session, operation, typed arguments, or read execution',
          2,
        );
      }
      const flowId = reauthentication ? requestedHandle : randomUUID();
      if (reauthentication && !/^[0-9a-f-]{36}$/iu.test(flowId)) {
        throw new UwcCliError(
          'authenticated_session_handle_invalid',
          'session handle is invalid',
          2,
        );
      }
      const socketPath = path.resolve(
        parsed.values['--socket'] ?? defaultSessionSocketPath(flowId),
      );
      const stateDirectory = path.dirname(socketPath);
      const paths = {
        socketPath,
        journalPath: path.resolve(
          parsed.values['--journal']
            ?? path.join(stateDirectory, `session-${flowId}.sqlite`),
        ),
        keyPath: path.resolve(
          parsed.values['--key']
            ?? path.join(stateDirectory, `session-${flowId}.ed25519.json`),
        ),
      };
      if (reauthentication) {
        if (!existsSync(paths.journalPath)) {
          throw new UwcCliError(
            'authenticated_session_history_unavailable',
            'replacement authentication requires the original private session journal',
            9,
          );
        }
        try {
          const current = await requestCoordinator({
            socketPath,
            command: 'auth.status',
            payload: { flowId },
            timeoutMs: 10_000,
          });
          if (!new Set([
            'expired', 'failed', 'mfa_factor_selection_required', 'reauth_required',
          ]).has(current.status)) {
            throw new UwcCliError(
              current.status === 'session_closed'
                ? 'authenticated_session_closed' : 'authenticated_session_reauth_not_required',
              current.status === 'session_closed'
                ? 'an explicitly closed session cannot be reopened'
                : 'the active session owner does not require replacement authentication',
              9,
            );
          }
          await requestCoordinator({
            socketPath,
            command: 'shutdown',
            payload: { confirm: 'uwc-local-coordinator' },
            timeoutMs: 10_000,
          });
          for (let attempt = 0; existsSync(socketPath) && attempt < 100; attempt += 1) {
            await delay(20);
          }
        } catch (error) {
          if (error instanceof UwcCliError || !isAmbiguousCoordinatorOutcome(error)) throw error;
        }
      }
      report = await startDetachedColdFlow(paths, {
        flowId,
        url,
        credentialRef,
        credentialOrigin,
        allowedOrigins: parsed.values['--auth-origin'] ?? [],
        intent: parsed.values['--intent'] ?? 'maintain authenticated application session',
        typedArguments: {},
        warmSession: true,
        reauthentication,
      });
    } else {
      const flowId = parsed.values['--session'];
      if (!flowId) {
        throw new UwcCliError('usage_error', `session ${action} requires --session HANDLE`, 2);
      }
      const socketPath = dedicatedSessionSocketPath(parsed, flowId);
      activeSessionSocket = socketPath;
      if (action === 'acknowledge') {
        const operationId = parsed.values['--attempt'];
        const operationStateSha256 = parsed.values['--state-sha256'];
        const resultDigest = parsed.values['--result-sha256'];
        if (!operationId || !operationStateSha256 || !resultDigest
          || Object.keys(parsed.values).some(flag => !new Set([
            '--session', '--attempt', '--state-sha256', '--result-sha256', '--socket',
          ]).has(flag))
          || parsed.switches.has('--execute-read')) {
          throw new UwcCliError('usage_error',
            'session acknowledge requires --session HANDLE --attempt UUID --state-sha256 SHA256 --result-sha256 SHA256|none', 2);
        }
        const uuid = /^[a-f0-9]{8}-[a-f0-9]{4}-[1-8][a-f0-9]{3}-[89ab][a-f0-9]{3}-[a-f0-9]{12}$/iu;
        if (!uuid.test(flowId) || !uuid.test(operationId)
          || !/^[a-f0-9]{64}$/u.test(operationStateSha256)
          || (resultDigest !== 'none' && !/^[a-f0-9]{64}$/u.test(resultDigest))) {
          throw new UwcCliError('authenticated_session_operation_ack_invalid',
            'acknowledgement requires exact session, attempt, state and result commitments', 2);
        }
        const payload = {
          flowId, operationId, operationStateSha256,
          resultSha256: resultDigest === 'none' ? null : resultDigest,
        };
        const uncertainConsumption = {
          status: 'unconfirmed', acknowledged: null,
          retrySameAcknowledgement: true,
        };
        try {
          const acknowledgement = await requestCoordinator({
            socketPath, command: 'session.compile.ack', payload, timeoutMs: 10_000,
          });
          if (acknowledgement?.schema !== 'apc-authenticated-session-operation-ack.v1'
            || acknowledgement.sessionHandle !== flowId
            || acknowledgement.operationId !== operationId
            || acknowledgement.operationStateSha256 !== operationStateSha256
            || acknowledgement.resultSha256 !== payload.resultSha256
            || !new Set(['acknowledged', 'already_acknowledged']).has(acknowledgement.status)) {
            throw new UwcCliError('authenticated_session_acknowledgement_response_mismatch',
              'coordinator acknowledgement does not identify the requested session attempt', 9, {
                sessionHandle: flowId, operationId, automaticReplay: false,
                resultConsumption: uncertainConsumption,
              });
          }
          report = {
            schema: 'apc-authenticated-session-operation-ack.v1',
            sessionHandle: flowId, operationId,
            status: acknowledgement.status,
            operationStateSha256, resultSha256: payload.resultSha256,
            automaticReplay: false,
            resultConsumption: { status: acknowledgement.status, acknowledged: true },
          };
        } catch (error) {
          const replyMismatch = error?.code === 'authenticated_session_acknowledgement_response_mismatch';
          if (!replyMismatch && !isAmbiguousCoordinatorOutcome(error)) throw error;
          report = {
            schema: 'apc-authenticated-session-operation-ack.v1',
            sessionHandle: flowId, operationId,
            status: 'acknowledgement_unconfirmed',
            reasonCode: replyMismatch ? error.code
              : 'authenticated_session_result_acknowledgement_unconfirmed',
            automaticReplay: false,
            resultConsumption: uncertainConsumption,
          };
        }
      } else if (actionCommands.has(action)) {
        const actionValueFlags = new Set(action === 'action-start'
          ? [
            '--session', '--attempt', '--write-operation', '--write-set',
            '--read-operation', '--read-set', '--accept-status', '--socket',
          ]
          : action === 'action-approve'
          ? ['--session', '--attempt', '--challenge', '--socket']
          : ['--session', '--attempt', '--socket']);
        const allowedSwitches = new Set(action === 'action-approve'
          ? ['--yes', '--json'] : ['--json']);
        if (Object.keys(parsed.values).some(flag => !actionValueFlags.has(flag))
          || [...parsed.switches].some(flag => !allowedSwitches.has(flag))) {
          throw new UwcCliError('usage_error',
            `session ${action} accepts only its explicit source-action selection and custody flags`, 2);
        }
        const operationId = parsed.values['--attempt'];
        const uuid = /^[a-f0-9]{8}-[a-f0-9]{4}-[1-8][a-f0-9]{3}-[89ab][a-f0-9]{3}-[a-f0-9]{12}$/iu;
        if (!operationId || !uuid.test(operationId)) {
          throw new UwcCliError('authenticated_session_operation_id_invalid',
            'source-action attempt ID must be a UUID', 2);
        }
        const reconcile = async reasonCode => {
          try {
            return await requestBoundSessionOperation({
              socketPath,
              command: 'session.source-action.status',
              payload: { flowId, operationId },
              timeoutMs: sourceActionIpcTimeoutMs(),
            });
          } catch (error) {
            if (!isAmbiguousCoordinatorOutcome(error)) throw error;
            return {
              schema: 'apc-authenticated-session-operation.v1',
              operationId, sessionHandle: flowId, status: 'operation_pending',
              reasonCode, statusReconciliationRequired: true,
              coordinatorSocket: socketPath, dispatched: null, automaticReplay: false,
            };
          }
        };
        if (action === 'action-status') {
          try {
            report = await requestBoundSessionOperation({
              socketPath,
              command: 'session.source-action.status',
              payload: { flowId, operationId },
              timeoutMs: sourceActionIpcTimeoutMs(),
            });
          } catch (error) {
            if (!isAmbiguousCoordinatorOutcome(error)) throw error;
            report = await reconcile('authenticated_session_source_action_status_unconfirmed');
          }
        } else if (action === 'action-start') {
          const writeOperationId = parsed.values['--write-operation'];
          const readOperationId = parsed.values['--read-operation'];
          if (!writeOperationId || !readOperationId
            || !Array.isArray(parsed.values['--accept-status'])
            || parsed.values['--accept-status'].length < 1) {
            throw new UwcCliError('usage_error',
              'session action-start requires --session HANDLE --attempt UUID --write-operation TOKEN --read-operation TOKEN --accept-status N', 2);
          }
          let selection;
          try {
            const acceptedReadStatuses = parsed.values['--accept-status'].map(value => {
              if (!/^(?:[1-5][0-9]{2})$/u.test(value)) {
                throw new UwcCliError('usage_error',
                  '--accept-status requires an integer HTTP status from 100 through 599', 2);
              }
              return Number(value);
            });
            selection = captureStructuredSourceActionOperation({
              writeOperationId,
              writeArguments: parseTypedArguments(parsed.values['--write-set'], '--write-set'),
              readOperationId,
              readArguments: parseTypedArguments(parsed.values['--read-set'], '--read-set'),
              acceptedReadStatuses,
            });
          } catch (error) {
            if (error instanceof UwcCliError) throw error;
            throw new UwcCliError(error.code ?? 'structured_source_action_selection_invalid',
              error.message, 2);
          }
          const payload = {
            flowId, operationId,
            writeOperationId: selection.writeOperationId,
            writeArguments: selection.writeArguments,
            readOperationId: selection.readOperationId,
            readArguments: selection.readArguments,
            acceptedReadStatuses: selection.acceptedReadStatuses,
          };
          try {
            report = await requestBoundSessionOperation({
              socketPath,
              command: 'session.source-action.start',
              payload,
              timeoutMs: sourceActionIpcTimeoutMs(),
              sensitive: true,
            });
          } catch (error) {
            if (!isAmbiguousCoordinatorOutcome(error)) throw error;
            report = await reconcile('authenticated_session_source_action_start_unconfirmed');
          }
        } else if (action === 'action-approve') {
          const challenge = parsed.values['--challenge'];
          if (!challenge || parsed.switches.has('--yes') !== true
            || !/^[a-f0-9]{64}$/u.test(challenge)) {
            throw new UwcCliError('usage_error',
              'session action-approve requires --session HANDLE --attempt UUID --challenge SHA256 --yes', 2);
          }
          try {
            report = await requestBoundSessionOperation({
              socketPath,
              command: 'session.source-action.approve',
              payload: { flowId, operationId, challenge, yes: true },
              timeoutMs: sourceActionIpcTimeoutMs(),
            });
          } catch (error) {
            if (!isAmbiguousCoordinatorOutcome(error)) throw error;
            report = await reconcile('authenticated_session_source_action_approve_unconfirmed');
          }
        } else {
          try {
            report = await requestBoundSessionOperation({
              socketPath,
              command: 'session.source-action.resume',
              payload: { flowId, operationId },
              timeoutMs: sourceActionIpcTimeoutMs(),
            });
          } catch (error) {
            if (!isAmbiguousCoordinatorOutcome(error)) throw error;
            report = await reconcile('authenticated_session_source_action_resume_unconfirmed');
          }
        }
      } else if (action === 'operation-status') {
        const operationId = parsed.values['--attempt'] ?? parsed.values['--operation'];
        if (!operationId || parsed.values['--url'] || parsed.values['--credential']
          || (parsed.values['--attempt'] && parsed.values['--operation'])
          || parsed.values['--credential-origin'] || parsed.values['--auth-origin']
          || parsed.values['--intent'] || parsed.values['--set']
          || parsed.values['--accept-status']
          || parsed.values['--journal'] || parsed.values['--key']
          || parsed.switches.has('--execute-read')) {
          throw new UwcCliError(
            'usage_error',
            'session operation-status requires --session HANDLE --attempt UUID (legacy --operation UUID is a read-only alias)',
            2,
          );
        }
        if (!/^[a-f0-9]{8}-[a-f0-9]{4}-[1-8][a-f0-9]{3}-[89ab][a-f0-9]{3}-[a-f0-9]{12}$/iu.test(operationId)) {
          throw new UwcCliError('authenticated_session_operation_id_invalid', 'attempt ID must be a UUID', 2);
        }
        try {
          report = await requestBoundSessionOperation({
            socketPath,
            command: 'session.compile.status',
            payload: { flowId, operationId },
            timeoutMs: 10_000,
          });
        } catch (error) {
          if (!isAmbiguousCoordinatorOutcome(error)) throw error;
          report = {
            schema: 'apc-authenticated-session-operation.v1',
            operationId,
            sessionHandle: flowId,
            status: 'operation_pending',
            reasonCode: 'authenticated_session_operation_status_unconfirmed',
            statusReconciliationRequired: true,
            coordinatorSocket: socketPath,
            dispatched: null,
            automaticReplay: false,
          };
        }
      } else if (action === 'status') {
        if (parsed.values['--url'] || parsed.values['--credential']
          || parsed.values['--credential-origin'] || parsed.values['--auth-origin']
          || parsed.values['--intent'] || parsed.values['--set']
          || parsed.values['--accept-status']
          || parsed.values['--operation']
          || parsed.values['--attempt']
          || parsed.values['--journal'] || parsed.values['--key']
          || parsed.switches.has('--execute-read')) {
          throw new UwcCliError(
            'usage_error',
            'session status accepts only --session, --socket, and --json',
            2,
          );
        }
        report = await requestCoordinator({
          socketPath,
          command: 'auth.status',
          payload: { flowId },
          timeoutMs: 10_000,
        });
      } else if (action === 'close') {
        if (parsed.values['--url'] || parsed.values['--credential']
          || parsed.values['--credential-origin'] || parsed.values['--auth-origin']
          || parsed.values['--intent'] || parsed.values['--set']
          || parsed.values['--accept-status']
          || parsed.values['--operation']
          || parsed.values['--attempt']
          || parsed.values['--journal'] || parsed.values['--key']
          || parsed.switches.has('--execute-read')) {
          throw new UwcCliError(
            'usage_error',
            'session close accepts only --session, --socket, and --json',
            2,
          );
        }
        report = await requestCoordinator({
          socketPath,
          command: 'session.close',
          payload: { flowId },
          timeoutMs: 10_000,
        });
      } else if (action === 'invoke') {
        const allowedValueFlags = new Set([
          '--session', '--operation', '--attempt', '--set', '--accept-status', '--socket',
        ]);
        const allowedSwitches = new Set(['--json']);
        if (Object.keys(parsed.values).some(flag => !allowedValueFlags.has(flag))
          || [...parsed.switches].some(flag => !allowedSwitches.has(flag))) {
          throw new UwcCliError('usage_error',
            'session invoke accepts only --session --operation --attempt --set --accept-status --socket and --json', 2);
        }
        const operationId = parsed.values['--attempt'];
        const selectedOperationId = parsed.values['--operation'];
        const uuid = /^[a-f0-9]{8}-[a-f0-9]{4}-[1-8][a-f0-9]{3}-[89ab][a-f0-9]{3}-[a-f0-9]{12}$/iu;
        if (!operationId || !selectedOperationId || !uuid.test(operationId)
          || !Array.isArray(parsed.values['--accept-status']) || parsed.values['--accept-status'].length < 1) {
          throw new UwcCliError('usage_error',
            'session invoke requires --session HANDLE --operation TOKEN --attempt UUID --accept-status N', 2);
        }
        let selection;
        try {
          const acceptedStatuses = parsed.values['--accept-status'].map(value => {
            if (!/^(?:[1-5][0-9]{2})$/u.test(value)) {
              throw new UwcCliError('usage_error', '--accept-status requires an integer HTTP status from 100 through 599', 2);
            }
            return Number(value);
          });
          selection = captureStructuredSourceReadOperation({
            selectedOperationId,
            arguments: parseTypedArguments(parsed.values['--set']),
            acceptedStatuses,
          });
        } catch (error) {
          if (error instanceof UwcCliError) throw error;
          throw new UwcCliError(error.code ?? 'structured_operation_selection_invalid', error.message, 2);
        }
        const payload = {
          flowId,
          operationId,
          selectedOperationId: selection.selectedOperationId,
          arguments: selection.arguments,
          acceptedStatuses: selection.acceptedStatuses,
        };
        try {
          report = await requestBoundSessionOperation({
            socketPath,
            command: 'session.source-read.start',
            payload,
            timeoutMs: 10_000,
            sensitive: true,
          });
        } catch (error) {
          if (!isAmbiguousCoordinatorOutcome(error)) throw error;
          try {
            report = await requestBoundSessionOperation({
              socketPath,
              command: 'session.compile.status',
              payload: { flowId, operationId },
              timeoutMs: 10_000,
            });
          } catch (reconciliationError) {
            if (!isAmbiguousCoordinatorOutcome(reconciliationError)) throw reconciliationError;
            report = {
              schema: 'apc-authenticated-session-operation.v1',
              operationId, sessionHandle: flowId, status: 'operation_pending',
              reasonCode: 'authenticated_session_source_read_start_unconfirmed',
              statusReconciliationRequired: true, coordinatorSocket: socketPath,
              dispatched: null, automaticReplay: false,
            };
          }
        }
      } else {
        if (parsed.values['--intent'] !== undefined) {
          throw new UwcCliError('app_task_planning_opt_in_required',
            'structured session compilation does not accept task intent; discover first and select --operation TOKEN', 2);
        }
        if (parsed.values['--credential'] || parsed.values['--credential-origin']
          || parsed.values['--auth-origin'] || parsed.values['--journal']
          || parsed.values['--key']) {
          throw new UwcCliError(
            'usage_error',
            `session ${action} requires --session HANDLE and accepts no credential or custody input`,
            2,
          );
        }
        const operationId = parsed.values['--attempt'] ?? randomUUID();
        if (!/^[a-f0-9]{8}-[a-f0-9]{4}-[1-8][a-f0-9]{3}-[89ab][a-f0-9]{3}-[a-f0-9]{12}$/iu.test(operationId)) {
          throw new UwcCliError('authenticated_session_operation_id_invalid', 'attempt ID must be a UUID', 2);
        }
        let selection;
        try {
          selection = captureStructuredOperationSelection({
            selectedOperationId: parsed.values['--operation'] ?? null,
            arguments: parseTypedArguments(parsed.values['--set']),
            executeRead: parsed.switches.has('--execute-read'),
          });
        } catch (error) {
          if (error instanceof UwcCliError) throw error;
          throw new UwcCliError(error.code ?? 'structured_operation_selection_invalid', error.message, 2);
        }
        const payload = {
          operationId,
          flowId,
          url: parsed.values['--url'] ?? null,
          selectedOperationId: selection.selectedOperationId,
          arguments: selection.arguments,
          executeRead: selection.executeRead,
        };
        try {
          report = await requestBoundSessionOperation({
            socketPath,
            command: 'session.compile.start',
            payload,
            timeoutMs: 10_000,
            sensitive: true,
          });
        } catch (error) {
          if (!isAmbiguousCoordinatorOutcome(error)) throw error;
          try {
            report = await requestBoundSessionOperation({
              socketPath,
              command: 'session.compile.status',
              payload: { flowId, operationId },
              timeoutMs: 10_000,
            });
          } catch (reconciliationError) {
            if (!isAmbiguousCoordinatorOutcome(reconciliationError)) {
              throw reconciliationError;
            }
            report = {
              schema: 'apc-authenticated-session-operation.v1',
              operationId,
              sessionHandle: flowId,
              status: 'operation_pending',
              reasonCode: 'authenticated_session_operation_start_unconfirmed',
              statusReconciliationRequired: true,
              coordinatorSocket: socketPath,
              dispatched: null,
              automaticReplay: false,
            };
          }
        }
        if (action === 'compile') {
          const deadlineMs = Date.now() + 5 * 60_000;
          while (report.status === 'in_progress' && Date.now() < deadlineMs) {
            await delay(100);
            try {
              report = await requestBoundSessionOperation({
                socketPath,
                command: 'session.compile.status',
                payload: { flowId, operationId },
                timeoutMs: 10_000,
              });
            } catch (error) {
              if (!isAmbiguousCoordinatorOutcome(error)) throw error;
              report = {
                schema: 'apc-authenticated-session-operation.v1',
                operationId,
                sessionHandle: flowId,
                status: 'operation_pending',
                reasonCode: 'authenticated_session_operation_status_unconfirmed',
                statusReconciliationRequired: true,
                coordinatorSocket: socketPath,
                dispatched: null,
                automaticReplay: false,
              };
            }
          }
          if (report.status === 'in_progress') {
            report = {
              ...report,
              status: 'operation_pending',
              statusReconciliationRequired: true,
              coordinatorSocket: socketPath,
              dispatched: null,
              automaticReplay: false,
            };
          }
        }
      }
    }
    if (activeSessionSocket && report?.resultReceipt) {
      const materialized = await materializeSessionOperationResult(
        report,
        activeSessionSocket,
      );
      report = materialized.report;
    }
    printResult(report, parsed.switches.has('--json'));
    if (report.status === 'acknowledgement_unconfirmed') return 9;
    if (new Set([
      'failed', 'expired', 'reauth_required', 'session_closed',
      'operation_pending', 'continuation_pending', 'factor_selection',
      'factor_selection_required', 'mfa_factor_selection_required',
      'bootstrap_pending', 'unsupported',
    ]).has(report.status)) {
      if (action === 'close' && report.status === 'session_closed') return 0;
      return report.status === 'failed' ? 8 : 9;
    }
    const compilationStatus = report?.result?.compilation?.status
      ?? report?.result?.status;
    if (report.status === 'complete'
      && new Set(['unsupported', 'contract_validation_failed']).has(compilationStatus)) {
      return 12;
    }
    return 0;
    } catch (error) {
      const translated = translateCoordinatorCliError(error);
      if (translated) throw translated;
      throw error;
    }
  }
  if (command === 'cold-job') {
    const parsed = parseFlags(
      argv.slice(1),
      new Set([
        '--url', '--credential', '--credential-origin', '--auth-origin', '--intent', '--set',
        '--execute-read', '--socket', '--journal', '--key', '--adapter-promotion',
        '--promotion-trust', '--current-graph', '--current-lifecycle',
        '--idempotency-trust', '--application-package',
        '--application-security-forge-store', '--application-security-forge-input', '--json', '--experimental-task-planning',
      ]),
      new Set(['--auth-origin', '--set']),
      new Set(['--json', '--execute-read', '--experimental-task-planning']),
    );
    const url = parsed.values['--url'];
    const credentialRef = parsed.values['--credential'];
    const credentialOrigin = parsed.values['--credential-origin'];
    const intent = parsed.values['--intent'];
    if (!url || !credentialRef || !credentialOrigin || !intent) {
      throw new UwcCliError('usage_error', 'cold-job requires --url URL --credential REF --credential-origin ORIGIN --intent TEXT', 2);
    }
    requireExperimentalTaskPlanning(parsed, 'cold-job');
    rejectFrozenLegacyTaskPath('cold-job');
    const adapterValues = [
      parsed.values['--adapter-promotion'],
      parsed.values['--promotion-trust'],
      parsed.values['--current-graph'],
      parsed.values['--current-lifecycle'],
    ];
    const adapterRequested = adapterValues.some(Boolean);
    const applicationPackageRequested = Boolean(parsed.values['--application-package']);
    const applicationSecurityForgeStore =
      parsed.values['--application-security-forge-store'];
    const applicationSecurityForgeInput =
      parsed.values['--application-security-forge-input'];
    const applicationSecurityForgeRequested = Boolean(applicationSecurityForgeStore)
      || Boolean(applicationSecurityForgeInput);
    if (parsed.values['--idempotency-trust'] && !adapterRequested) {
      throw new UwcCliError(
        'usage_error',
        'cold-job --idempotency-trust requires a complete adapter validation input',
        2,
      );
    }
    if (applicationSecurityForgeRequested && !applicationPackageRequested) {
      throw new UwcCliError(
        'application_security_forge_input_unused',
        'cold-job compiler evidence requires an application package',
        2,
      );
    }
    if (applicationSecurityForgeRequested && (!applicationSecurityForgeStore
      || !/^[a-f0-9]{64}$/u.test(applicationSecurityForgeInput ?? ''))) {
      throw new UwcCliError(
        'application_security_forge_input_incomplete',
        'cold-job compiler evidence requires a forge store and SHA-256 input ID',
        2,
      );
    }
    if ((adapterRequested && adapterValues.some(value => !value))
      || (adapterRequested && parsed.switches.has('--execute-read'))
      || (applicationPackageRequested && (adapterRequested
        || parsed.switches.has('--execute-read')))) {
      throw new UwcCliError(
        'usage_error',
        'cold-job action modes are mutually exclusive and adapter validation requires all four files',
        2,
      );
    }
    const report = await startDetachedColdFlow(servicePaths(parsed), {
      url,
      credentialRef,
      credentialOrigin,
      allowedOrigins: parsed.values['--auth-origin'] ?? [],
      intent,
      typedArguments: parseTypedArguments(parsed.values['--set']),
      executeRead: parsed.switches.has('--execute-read'),
      applicationPackageFile: applicationPackageRequested
        ? path.resolve(parsed.values['--application-package']) : null,
      applicationSecurityForgeStoreRoot: applicationSecurityForgeRequested
        ? path.resolve(applicationSecurityForgeStore) : null,
      applicationSecurityForgeInputId: applicationSecurityForgeRequested
        ? applicationSecurityForgeInput : null,
      adapterFiles: adapterRequested ? {
        promotion: path.resolve(parsed.values['--adapter-promotion']),
        promotionTrust: path.resolve(parsed.values['--promotion-trust']),
        currentGraph: path.resolve(parsed.values['--current-graph']),
        currentLifecycle: path.resolve(parsed.values['--current-lifecycle']),
        idempotencyTrust: parsed.values['--idempotency-trust']
          ? path.resolve(parsed.values['--idempotency-trust']) : null,
      } : null,
    });
    printResult(report, parsed.switches.has('--json'));
    if (report.status === 'failed') return 8;
    if (new Set([
      'expired', 'reauth_required', 'session_closed', 'operation_pending',
      'continuation_pending', 'factor_selection', 'unsupported',
    ]).has(report.status)) return 9;
    return 0;
  }
  if (command === 'self-test') {
    const parsed = parseFlags(argv.slice(1), new Set(['--json']));
    const report = await selfTestReport();
    printResult(report, parsed.switches.has('--json'));
    return report.status === 'passed' ? 0 : 5;
  }
  if (command === 'service') {
    const action = argv[1];
    if (!new Set(['start', 'run', 'auth-run', 'status', 'stop']).has(action)) {
      throw new UwcCliError('usage_error', 'service requires start, run, status, or stop', 2);
    }
    const parsed = action === 'auth-run'
      ? parseFlags(
        argv.slice(2),
        new Set([
          '--socket', '--journal', '--key', '--flow', '--url', '--credential',
          '--credential-origin', '--auth-origin', '--intent', '--set', '--execute-read',
          '--warm-session', '--reauthentication',
          '--adapter-promotion', '--promotion-trust', '--current-graph', '--current-lifecycle',
          '--idempotency-trust', '--application-package',
          '--application-security-forge-store', '--application-security-forge-input',
          '--experimental-task-planning',
        ]),
        new Set(['--auth-origin', '--set']),
        new Set(['--execute-read', '--warm-session', '--reauthentication', '--experimental-task-planning']),
      )
      : parseFlags(argv.slice(2), new Set(['--socket', '--journal', '--key', '--json']));
    const paths = servicePaths(parsed);
    let report;
    if (action === 'auth-run' && !parsed.switches.has('--warm-session')) {
      requireExperimentalTaskPlanning(parsed, 'internal auth-run');
      rejectFrozenLegacyTaskPath('internal auth-run');
    }
    if (action === 'auth-run' && parsed.switches.has('--warm-session')
      && (parsed.switches.has('--experimental-task-planning') || parsed.values['--set'])) {
      throw new UwcCliError('authenticated_session_mode_invalid',
        'session bootstrap accepts no task-planning opt-in or operation arguments', 2);
    }
    if (action === 'start') {
      report = await startBackgroundCoordinator(paths);
    } else if (action === 'run' || action === 'auth-run') {
      let authBootstrap = null;
      if (action === 'auth-run') {
        const flowId = parsed.values['--flow'];
        const url = parsed.values['--url'];
        const credentialRef = parsed.values['--credential'];
        const credentialOrigin = parsed.values['--credential-origin'];
        const intent = parsed.values['--intent'];
        if (!flowId || !url || !credentialRef || !credentialOrigin || !intent) {
          throw new UwcCliError('usage_error', 'internal auth-run bootstrap is incomplete', 2);
        }
        const adapterValues = [
          parsed.values['--adapter-promotion'],
          parsed.values['--promotion-trust'],
          parsed.values['--current-graph'],
          parsed.values['--current-lifecycle'],
        ];
        const adapterRequested = adapterValues.some(Boolean);
        const applicationPackageRequested = Boolean(parsed.values['--application-package']);
        const applicationSecurityForgeStore =
          parsed.values['--application-security-forge-store'];
        const applicationSecurityForgeInput =
          parsed.values['--application-security-forge-input'];
        const applicationSecurityForgeRequested = Boolean(applicationSecurityForgeStore)
          || Boolean(applicationSecurityForgeInput);
        const warmSession = parsed.switches.has('--warm-session');
        const reauthentication = parsed.switches.has('--reauthentication');
        if (reauthentication && !warmSession) {
          throw new UwcCliError(
            'authenticated_session_reauthentication_invalid',
            'internal replacement authentication requires warm-session mode',
            2,
          );
        }
        if (parsed.values['--idempotency-trust'] && !adapterRequested) {
          throw new UwcCliError(
            'usage_error',
            'internal auth-run idempotency trust requires a complete adapter validation input',
            2,
          );
        }
        if (applicationSecurityForgeRequested && !applicationPackageRequested) {
          throw new UwcCliError(
            'application_security_forge_input_unused',
            'internal auth-run compiler evidence requires an application package',
            2,
          );
        }
        if (applicationSecurityForgeRequested && (!applicationSecurityForgeStore
          || !path.isAbsolute(applicationSecurityForgeStore)
          || !/^[a-f0-9]{64}$/u.test(applicationSecurityForgeInput ?? ''))) {
          throw new UwcCliError(
            'application_security_forge_input_incomplete',
            'internal auth-run compiler evidence reference is incomplete',
            2,
          );
        }
        if ((adapterRequested && adapterValues.some(value => !value))
          || (adapterRequested && parsed.switches.has('--execute-read'))
          || (applicationPackageRequested && (adapterRequested
            || parsed.switches.has('--execute-read')))
          || (warmSession && (adapterRequested || applicationPackageRequested
            || applicationSecurityForgeRequested || parsed.switches.has('--execute-read')))) {
          throw new UwcCliError(
            'usage_error',
            'internal auth-run action modes are mutually exclusive',
            2,
          );
        }
        const allowedOrigins = parsed.values['--auth-origin'] ?? [];
        try {
          const policy = warmSession ? assertColdSessionPolicy : assertColdActionConformance;
          policy({
            targetUrl: url,
            credentialOrigin,
            allowedOrigins,
            allowLoopbackHttp: conformanceLoopbackEnabled(),
          });
        } catch (error) {
          if (error instanceof ColdFlowError) throw new UwcCliError(error.code, error.message, 9);
          throw error;
        }
        authBootstrap = {
          flowId,
          url,
          credentialRef,
          credentialOrigin,
          intent,
          allowedOrigins,
          executeRead: parsed.switches.has('--execute-read'),
          warmSession,
          reauthentication,
          applicationPackageFile: applicationPackageRequested
            ? path.resolve(parsed.values['--application-package']) : null,
          applicationSecurityForgeStoreRoot: applicationSecurityForgeRequested
            ? applicationSecurityForgeStore : null,
          applicationSecurityForgeInputId: applicationSecurityForgeRequested
            ? applicationSecurityForgeInput : null,
          adapterFiles: adapterRequested ? {
            promotion: path.resolve(parsed.values['--adapter-promotion']),
            promotionTrust: path.resolve(parsed.values['--promotion-trust']),
            currentGraph: path.resolve(parsed.values['--current-graph']),
            currentLifecycle: path.resolve(parsed.values['--current-lifecycle']),
            idempotencyTrust: parsed.values['--idempotency-trust']
              ? path.resolve(parsed.values['--idempotency-trust']) : null,
          } : null,
        };
      }
      let idempotencyTrust = null;
      if (authBootstrap?.adapterFiles) {
        const promotion = await readJson(authBootstrap.adapterFiles.promotion);
        const action = promotion?.body?.verifierVersion
          === applicationActionAdapterPromotionVerifierVersion();
        if (action && !authBootstrap.adapterFiles.idempotencyTrust) {
          throw new UwcCliError(
            'idempotency_proof_trust_required',
            'internal action adapter bootstrap requires idempotency proof trust',
            2,
          );
        }
        if (!action && authBootstrap.adapterFiles.idempotencyTrust) {
          throw new UwcCliError(
            'idempotency_proof_trust_unused',
            'idempotency proof trust is accepted only for an action adapter promotion',
            2,
          );
        }
        if (authBootstrap.adapterFiles.idempotencyTrust) {
          idempotencyTrust = validateIdempotencyProofTrust(
            await readJson(authBootstrap.adapterFiles.idempotencyTrust),
          );
        }
      }
      const coordinator = await startJobCoordinator({
        ...paths,
        trustedIdempotencyKeyIds: idempotencyTrust?.trustedKeyIds ?? null,
      });
      if (authBootstrap) {
        let credential;
        let faultAdapter;
        try {
          const nowMs = Date.now();
          const typedArguments = parseTypedArguments(parsed.values['--set']);
          const accountBinding = brokerAccountBinding(
            authBootstrap.credentialRef,
            new URL(authBootstrap.url).origin,
          );
          const adapterValidation = authBootstrap.adapterFiles ? {
            promotion: await readJson(authBootstrap.adapterFiles.promotion),
            promotionTrust: await readJson(authBootstrap.adapterFiles.promotionTrust),
            currentGraph: await readJson(authBootstrap.adapterFiles.currentGraph),
            currentLifecycle: await readJson(authBootstrap.adapterFiles.currentLifecycle),
          } : null;
          let applicationActionPackage = authBootstrap.applicationPackageFile
            ? await readJson(authBootstrap.applicationPackageFile) : null;
          if (adapterValidation) {
            verifyPromotedAdapter(
              adapterValidation.promotion,
              adapterValidation.promotionTrust,
            );
            if (new Set([
              applicationActionAdapterPromotionVerifierVersion(),
              declaredAdapterPromotionVerifierVersion(),
            ]).has(adapterValidation.promotion.body.verifierVersion)) {
              coordinator.journal.recordAdapterPromotion(adapterValidation.promotion);
            }
          }
          if (applicationActionPackage) {
            applicationActionPackage = validateColdApplicationActionPackage({
              applicationActionPackage,
              trustedIdempotencyKeyIds: coordinator.engine.trustedIdempotencyKeyIds,
              nowMs,
              targetUrl: authBootstrap.url,
              intent: authBootstrap.intent,
              arguments: typedArguments,
              accountBinding,
            });
          }
          let applicationSecurityCompilerLineage = null;
          let applicationBrokerOperationValueFlowAttestation = null;
          let applicationSecurityForgeInputId = null;
          let applicationSecurityForgeExpiresAtMs = null;
          if (authBootstrap.applicationSecurityForgeStoreRoot) {
            const consumed = await consumeApplicationSecurityForgeInput({
              storeRoot: authBootstrap.applicationSecurityForgeStoreRoot,
              inputId: authBootstrap.applicationSecurityForgeInputId,
              applicationPackage: applicationActionPackage,
              targetUrl: authBootstrap.url,
              accountBinding,
              signer: coordinator.signer,
              trustedIdempotencyKeyIds: coordinator.engine.trustedIdempotencyKeyIds,
              nowMs,
            });
            applicationSecurityCompilerLineage = consumed.compilerLineage;
            applicationBrokerOperationValueFlowAttestation =
              consumed.brokerOperationValueFlowAttestation;
            applicationSecurityForgeInputId = consumed.forgeInputId;
            applicationSecurityForgeExpiresAtMs = consumed.expiresAtMs;
          } else if (applicationActionPackage
            && coldApplicationActionRequiresAmbientCompilerLineage(applicationActionPackage)) {
            throw new ColdFlowError(
              'application_security_forge_input_required',
              'ambient-cookie cold action requires one exact replayed forge input',
            );
          }
          if (applicationSecurityCompilerLineage) {
            const target = new URL(authBootstrap.url);
            const numericLoopback = target.protocol === 'http:'
              && ['127.0.0.1', '[::1]'].includes(target.hostname);
            faultAdapter = await DestinationPinnedFaultAdapter.create({
              targetOrigin: target.origin,
              targetClass: numericLoopback
                ? 'numeric_loopback_conformance'
                : 'public_https',
            });
          }
          credential = authBootstrap.warmSession
            ? readBrokerCredential(authBootstrap.credentialRef)
            : readBrokerFormCredential(authBootstrap.credentialRef);
          await coordinator.startColdFlow({
            flowId: authBootstrap.flowId,
            targetUrl: authBootstrap.url,
            credentialOrigin: authBootstrap.credentialOrigin,
            allowedOrigins: authBootstrap.allowedOrigins,
            credential,
            intent: authBootstrap.intent,
            arguments: typedArguments,
            allowLoopbackHttp: conformanceLoopbackEnabled(),
            executeRead: authBootstrap.executeRead,
            accountBinding,
            adapterValidation,
            applicationActionPackage,
            applicationSecurityCompilerLineage,
            applicationBrokerOperationValueFlowAttestation,
            applicationSecurityForgeInputId,
            applicationSecurityForgeExpiresAtMs,
            faultAdapter,
            warmSession: authBootstrap.warmSession,
            reauthentication: authBootstrap.reauthentication,
          });
          faultAdapter = null;
        } catch (error) {
          credential?.destroy();
          await faultAdapter?.close?.().catch(() => undefined);
          await coordinator.close();
          if (error instanceof UwcCliError) throw error;
          if (error instanceof ColdFlowError
            || error instanceof AuthenticatedDeploymentForgeInputError
            || error instanceof ApplicationSecurityForgeConsumerError
            || error instanceof DestinationFaultError
            || error instanceof CredentialPacketError
            || typeof error?.code === 'string') {
            throw new UwcCliError(
              error.code ?? 'cold_flow_bootstrap_refused',
              error.message,
              8,
            );
          }
          throw error;
        }
      }
      report = {
        schema: 'uwc-service-status.v1',
        status: 'ready',
        socketPath: coordinator.socketPath,
        ownerGeneration: coordinator.ownerGeneration,
      };
      if (action === 'run') printResult(report, parsed.switches.has('--json'));
      const close = () => coordinator.close().catch(() => {});
      process.once('SIGINT', close);
      process.once('SIGTERM', close);
      await coordinator.closed;
      return 0;
    } else if (action === 'status') {
      try {
        const ping = await requestCoordinator({ socketPath: paths.socketPath, command: 'ping' });
        report = { schema: 'uwc-service-status.v1', status: 'ready', socketPath: paths.socketPath, ownerGeneration: ping.ownerGeneration };
      } catch {
        report = { schema: 'uwc-service-status.v1', status: 'stopped', socketPath: paths.socketPath };
      }
    } else {
      try {
        report = await requestCoordinator({
          socketPath: paths.socketPath,
          command: 'shutdown',
          payload: { confirm: 'uwc-local-coordinator' },
        });
      } catch (error) {
        throw new UwcCliError(error.code ?? 'coordinator_stop_failed', error.message, 9);
      }
    }
    printResult(report, parsed.switches.has('--json'));
    return 0;
  }
  if (command === 'auth') {
    const action = argv[1];
    if (!new Set(['status', 'continue', 'admit', 'dispatch']).has(action)) {
      throw new UwcCliError('usage_error', 'auth requires status, continue, admit, or dispatch', 2);
    }
    const parsed = parseFlags(argv.slice(2), new Set([
      '--socket', '--flow', '--challenge', '--manifest', '--idempotency-proof',
      '--candidate-output', '--yes', '--json',
    ]), new Set(), new Set(['--yes', '--json']));
    const flowId = parsed.values['--flow'];
    if (!flowId) throw new UwcCliError('usage_error', `auth ${action} requires --flow ID`, 2);
    const socketPath = sessionSocketPath(parsed, flowId);
    let report;
    try {
      if (action === 'status') {
        if (parsed.values['--challenge'] || parsed.values['--manifest']
          || parsed.values['--idempotency-proof'] || parsed.values['--candidate-output']
          || parsed.switches.has('--yes')) {
          throw new UwcCliError('usage_error', 'auth status does not accept admission, dispatch, or output arguments', 2);
        }
        report = await requestCoordinator({
          socketPath,
          command: 'auth.status',
          payload: { flowId },
          timeoutMs: 10_000,
        });
      } else if (action === 'continue') {
        if (parsed.values['--manifest'] || parsed.values['--idempotency-proof']
          || parsed.values['--candidate-output'] || parsed.switches.has('--yes')) {
          throw new UwcCliError('usage_error', 'auth continue does not accept admission, dispatch, or output arguments', 2);
        }
        const challenge = parsed.values['--challenge'];
        if (!challenge) throw new UwcCliError('usage_error', 'auth continue requires --challenge SHA256', 2);
        let evidence = await readMfaFromTerminal();
        try {
          try {
            report = await requestCoordinator({
              socketPath,
              command: 'auth.continue',
              payload: { flowId, challenge, value: evidence },
              timeoutMs: 180_000,
              sensitive: true,
            });
          } catch (error) {
            if (!isAmbiguousCoordinatorOutcome(error)) throw error;
            try {
              const reconciled = await requestCoordinator({
                socketPath,
                command: 'auth.status',
                payload: { flowId },
                timeoutMs: 10_000,
              });
              report = reconciled.status === 'authenticating'
                ? {
                  schema: 'uwc-auth-flow-status.v1',
                  flowId,
                  status: 'continuation_pending',
                  reasonCode: 'mfa_continuation_response_unconfirmed',
                  statusReconciliationRequired: true,
                  coordinatorSocket: socketPath,
                  dispatched: false,
                }
                : reconciled;
            } catch (reconciliationError) {
              if (!isAmbiguousCoordinatorOutcome(reconciliationError)) {
                throw reconciliationError;
              }
              report = {
                schema: 'uwc-auth-flow-status.v1',
                flowId,
                status: 'continuation_pending',
                reasonCode: 'mfa_continuation_response_unconfirmed',
                statusReconciliationRequired: true,
                coordinatorSocket: socketPath,
                dispatched: false,
              };
            }
          }
        } finally {
          evidence = '';
        }
      } else if (action === 'admit') {
        if (parsed.values['--challenge'] || parsed.values['--candidate-output']
          || parsed.switches.has('--yes')) {
          throw new UwcCliError('usage_error', 'auth admit does not accept an MFA challenge', 2);
        }
        const manifestFile = parsed.values['--manifest'];
        const proofFile = parsed.values['--idempotency-proof'];
        if (Boolean(manifestFile) === Boolean(proofFile)) {
          throw new UwcCliError(
            'usage_error',
            'auth admit requires exactly one of --manifest FILE or --idempotency-proof FILE',
            2,
          );
        }
        let manifest;
        let idempotencyProof;
        try {
          if (manifestFile) manifest = await readJson(path.resolve(manifestFile));
          else idempotencyProof = await readJson(path.resolve(proofFile));
        } catch (error) {
          throw new UwcCliError(
            manifestFile ? 'dev_manifest_read_failed' : 'idempotency_proof_read_failed',
            `could not read authenticated adapter admission artifact: ${error.message}`,
            4,
          );
        }
        try {
          report = await requestCoordinator({
            socketPath,
            command: 'auth.admit',
            payload: { flowId, manifest: manifest ?? null, idempotencyProof: idempotencyProof ?? null },
            timeoutMs: 30_000,
            sensitive: true,
          });
        } finally {
          manifest = null;
          idempotencyProof = null;
        }
      } else {
        if (parsed.values['--manifest'] || parsed.values['--idempotency-proof']) {
          throw new UwcCliError('usage_error', 'auth dispatch does not accept admission artifacts', 2);
        }
        const challenge = parsed.values['--challenge'];
        if (!challenge || !parsed.switches.has('--yes')) {
          throw new UwcCliError(
            'usage_error',
            'auth dispatch requires --challenge SHA256 --yes',
            2,
          );
        }
        report = await requestCoordinator({
          socketPath,
          command: 'auth.dispatch',
          payload: { flowId, challenge, yes: true },
          timeoutMs: 30_000,
        });
        const candidateOutput = parsed.values['--candidate-output'];
        if (candidateOutput) {
          if (report.status !== 'adapter_action_settled' || !report.candidate) {
            throw new UwcCliError(
              'adapter_action_candidate_unavailable',
              'candidate output requires one settled authenticated action',
              8,
            );
          }
          const output = path.resolve(candidateOutput);
          await writeExclusiveJson(output, report.candidate);
          report = { ...report, candidateOutput: output };
        }
      }
    } catch (error) {
      const translated = translateCoordinatorCliError(error);
      if (translated) throw translated;
      if (error instanceof IdempotencyProofTrustError) {
        throw new UwcCliError(error.code, error.message, 9);
      }
      throw error;
    }
    printResult(report, parsed.switches.has('--json'));
    if (report.status === 'failed') return 8;
    if (new Set([
      'expired', 'reauth_required', 'session_closed', 'operation_pending',
      'continuation_pending', 'factor_selection', 'factor_selection_required',
      'mfa_factor_selection_required', 'bootstrap_pending', 'unsupported',
    ]).has(report.status)) return 9;
    return 0;
  }
  if (command === 'login') {
    const action = argv[1];
    if (!new Set(['start', 'status', 'continue', 'continue-direct', 'select', 'read', 'discover', 'execute-read', 'follow', 'close']).has(action)) {
      throw new UwcCliError('usage_error', 'login requires start, status, continue, continue-direct, select, read, discover, execute-read, follow, or close', 2);
    }
    const parsed = parseFlags(
      argv.slice(2),
      new Set([
        '--socket', '--flow', '--url', '--credential', '--credential-origin',
        '--auth-origin', '--intent', '--challenge', '--factor', '--method', '--json', '--experimental-task-planning', '--committed-request', '--operation', '--arguments-json',
      ]),
      new Set(['--auth-origin']),
      new Set(['--json', '--experimental-task-planning']),
    );
    if (Object.hasOwn(parsed.values, '--committed-request')) {
      const fields = { start: [], status: [], close: [], discover: [], continue: ['--challenge', '--factor'],
        select: ['--challenge', '--method'], read: ['--url'], 'execute-read': ['--operation', '--arguments-json'] };
      const allowed = Object.hasOwn(fields, action) ? ['--socket', '--committed-request', ...fields[action]] : [];
      if (!Object.hasOwn(fields, action) || allowed.some(key => !parsed.values[key])
        || Object.keys(parsed.values).some(key => !allowed.includes(key))
        || [...parsed.switches].some(key => key !== '--json')) {
        throw new UwcCliError('usage_error', 'committed login requires the original --committed-request, explicit --socket, and only the selected action fields', 2);
      }
      let report;
      try {
        let selectedArguments;
        if (action === 'execute-read') {
          const value = parsed.values['--arguments-json'];
          if (Buffer.byteLength(value) > 32 * 1024) throw new UwcCliError('usage_error', 'selected arguments exceed their byte bound', 2);
          try { selectedArguments = JSON.parse(value); }
          catch { throw new UwcCliError('usage_error', 'selected arguments must be a JSON object of named strings', 2); }
        }
        report = await runBrowserKernelCommittedLoginCommand({ action,
          requestPath: path.resolve(parsed.values['--committed-request']),
          socketPath: path.resolve(parsed.values['--socket']),
          ...(action === 'continue' || action === 'select' ? { challengeSha256: parsed.values['--challenge'] } : {}),
          ...(action === 'continue' ? { factorRef: parsed.values['--factor'] } : {}),
          ...(action === 'select' ? { method: parsed.values['--method'] } : {}),
          ...(action === 'read' ? { targetUrl: parsed.values['--url'] } : {}),
          ...(action === 'execute-read' ? { operationId: parsed.values['--operation'], arguments: selectedArguments } : {}),
        });
      } catch (error) {
        if (error instanceof BrowserKernelCommittedLoginClientError) {
          throw new UwcCliError(error.code, error.message,
            error.code === 'browser_kernel_committed_login_request_invalid' ? 2 : 9);
        }
        throw error;
      }
      printResult(report, parsed.switches.has('--json'));
      return ['authenticated_verified', 'verified_read', 'catalog_discovered', 'closed'].includes(report.status ?? report.state) ? 0 : 9;
    }
    if (action === 'discover' || action === 'execute-read') throw new UwcCliError('usage_error', `login ${action} requires --committed-request and --socket`, 2);
    if (parsed.values['--operation'] || parsed.values['--arguments-json']) throw new UwcCliError('usage_error', 'structured read selection requires committed execute-read', 2);
    const socketPath = path.resolve(parsed.values['--socket'] ?? defaultCoordinatorSocketPath());
    let input;
    if (action === 'start') {
      if (!parsed.values['--url'] || !parsed.values['--credential']
        || !parsed.values['--credential-origin'] || !parsed.values['--intent']
        || parsed.values['--challenge'] || parsed.values['--factor'] || parsed.values['--method']) {
        throw new UwcCliError(
          'usage_error',
          'login start requires --url URL --credential REF --credential-origin ORIGIN --intent TEXT',
          2,
        );
      }
      input = {
        action,
        flowId: parsed.values['--flow'] ?? null,
        targetUrl: parsed.values['--url'],
        credentialOrigin: parsed.values['--credential-origin'],
        allowedOrigins: parsed.values['--auth-origin'] ?? [],
        credentialRef: parsed.values['--credential'],
        intent: parsed.values['--intent'],
      };
    } else if (action === 'continue') {
      if (!parsed.values['--flow'] || !parsed.values['--challenge'] || !parsed.values['--factor']
        || parsed.values['--url'] || parsed.values['--credential']
        || parsed.values['--credential-origin'] || parsed.values['--auth-origin']
        || parsed.values['--intent'] || parsed.values['--method']) {
        throw new UwcCliError(
          'usage_error',
          'login continue requires --flow ID --challenge SHA256 --factor REF',
          2,
        );
      }
      input = {
        action,
        flowId: parsed.values['--flow'],
        challengeSha256: parsed.values['--challenge'],
        factorRef: parsed.values['--factor'],
      };
    } else if (action === 'continue-direct') {
      if (!parsed.values['--flow'] || !parsed.values['--challenge']
        || parsed.values['--factor'] || parsed.values['--url']
        || parsed.values['--credential'] || parsed.values['--credential-origin']
        || parsed.values['--auth-origin'] || parsed.values['--intent']
        || parsed.values['--method']) {
        throw new UwcCliError(
          'usage_error',
          'login continue-direct requires --flow ID --challenge SHA256',
          2,
        );
      }
      let factorValue = await readMfaFromTerminal();
      input = {
        action,
        flowId: parsed.values['--flow'],
        challengeSha256: parsed.values['--challenge'],
        factorValue,
      };
      factorValue = '';
    } else if (action === 'select') {
      if (!parsed.values['--flow'] || !parsed.values['--challenge'] || !parsed.values['--method']
        || parsed.values['--url'] || parsed.values['--credential']
        || parsed.values['--credential-origin'] || parsed.values['--auth-origin']
        || parsed.values['--intent'] || parsed.values['--factor']) {
        throw new UwcCliError(
          'usage_error',
          'login select requires --flow ID --challenge SHA256 --method push|webauthn',
          2,
        );
      }
      input = {
        action,
        flowId: parsed.values['--flow'],
        challengeSha256: parsed.values['--challenge'],
        method: parsed.values['--method'],
      };
    } else if (action === 'read') {
      if (!parsed.values['--flow'] || !parsed.values['--url'] || !parsed.values['--intent']
        || parsed.values['--credential'] || parsed.values['--credential-origin']
        || parsed.values['--auth-origin'] || parsed.values['--challenge']
        || parsed.values['--factor'] || parsed.values['--method']) {
        throw new UwcCliError(
          'usage_error',
          'login read requires --flow ID --url URL --intent TEXT',
          2,
        );
      }
      input = {
        action,
        flowId: parsed.values['--flow'],
        targetUrl: parsed.values['--url'],
        intent: parsed.values['--intent'],
      };
      requireExperimentalTaskPlanning(parsed, 'login read');
    } else if (action === 'follow') {
      if (!parsed.values['--flow'] || !parsed.values['--intent']
        || parsed.values['--url'] || parsed.values['--credential']
        || parsed.values['--credential-origin'] || parsed.values['--auth-origin']
        || parsed.values['--challenge'] || parsed.values['--factor'] || parsed.values['--method']) {
        throw new UwcCliError(
          'usage_error',
          'login follow requires --flow ID --intent TEXT',
          2,
        );
      }
      input = {
        action,
        flowId: parsed.values['--flow'],
        intent: parsed.values['--intent'],
      };
      requireExperimentalTaskPlanning(parsed, 'login follow');
    } else {
      if (!parsed.values['--flow'] || parsed.values['--url'] || parsed.values['--credential']
        || parsed.values['--credential-origin'] || parsed.values['--auth-origin']
        || parsed.values['--intent'] || parsed.values['--challenge'] || parsed.values['--factor']
        || parsed.values['--method']) {
        throw new UwcCliError('usage_error', `login ${action} requires only --flow ID`, 2);
      }
      input = { action, flowId: parsed.values['--flow'] };
    }
    let report;
    try {
      report = await runBrowserKernelLoginCommand(input, {
        request: call => requestCoordinator({ socketPath, ...call }),
        allowLoopbackHttp: conformanceLoopbackEnabled(),
      });
    } catch (error) {
      if (error instanceof BrowserKernelLoginCommandError) {
        throw new UwcCliError(error.code, error.message, 2);
      }
      if (error instanceof JobCoordinatorError) {
        throw new UwcCliError(error.code, error.message, 9);
      }
      throw error;
    }
    printResult(report, parsed.switches.has('--json'));
    return new Set(['mfa_required', 'waiting_factor']).has(report.status ?? report.state) ? 9 : 0;
  }
  if (command === 'job') {
    const action = argv[1];
    if (!new Set(['start', 'approve', 'resume', 'status']).has(action)) {
      throw new UwcCliError('usage_error', 'job requires start, approve, resume, or status', 2);
    }
    const allowed = new Set(['--socket', '--url', '--intent', '--set', '--job', '--challenge', '--yes', '--dev-execute', '--json', '--experimental-task-planning']);
    const parsed = parseFlags(argv.slice(2), allowed, new Set(['--set']), new Set(['--json', '--yes', '--experimental-task-planning']));
    const socketPath = path.resolve(parsed.values['--socket'] ?? defaultCoordinatorSocketPath());
    let coordinatorCommand;
    let payload;
    if (action === 'start') {
      if (parsed.values['--job'] || parsed.values['--challenge'] || parsed.switches.has('--yes')) {
        throw new UwcCliError('usage_error', 'job start does not accept approval or existing-job arguments', 2);
      }
      let devManifest = null;
      if (parsed.values['--dev-execute']) {
        if (parsed.values['--url'] || parsed.values['--intent'] || parsed.values['--set']) {
          throw new UwcCliError('usage_error', 'job start --dev-execute takes URL, intent, and typed values only from the manifest', 2);
        }
        try {
          devManifest = await readJson(path.resolve(parsed.values['--dev-execute']));
        } catch (error) {
          throw new UwcCliError('dev_manifest_read_failed', `could not read dev action manifest: ${error.message}`, 4);
        }
      }
      const url = devManifest?.target?.entryUrl ?? parsed.values['--url'];
      const intent = devManifest?.action?.intent ?? parsed.values['--intent'];
      const typedArguments = devManifest?.action?.arguments ?? parseTypedArguments(parsed.values['--set']);
      if (!url || !intent) {
        throw new UwcCliError('usage_error', 'job start requires --url URL --intent TEXT, or --dev-execute MANIFEST', 2);
      }
      if (!devManifest) requireExperimentalTaskPlanning(parsed, 'job start');
      coordinatorCommand = 'job.start';
      payload = {
        url,
        intent,
        arguments: typedArguments,
        devManifest,
        conformanceLoopback: conformanceLoopbackEnabled(),
      };
    } else if (action === 'approve') {
      if (parsed.values['--url'] || parsed.values['--intent'] || parsed.values['--set'] || parsed.values['--dev-execute']) {
        throw new UwcCliError('usage_error', 'job approve does not accept URL, intent, or typed arguments', 2);
      }
      if (!parsed.values['--job'] || !parsed.values['--challenge'] || !parsed.switches.has('--yes')) {
        throw new UwcCliError('usage_error', 'job approve requires --job ID --challenge SHA256 --yes', 2);
      }
      coordinatorCommand = 'job.approve';
      payload = { jobId: parsed.values['--job'], challenge: parsed.values['--challenge'], yes: true };
    } else {
      if (parsed.values['--url'] || parsed.values['--intent'] || parsed.values['--set'] || parsed.values['--dev-execute']
        || parsed.values['--challenge'] || parsed.switches.has('--yes')) {
        throw new UwcCliError('usage_error', `job ${action} accepts only --job, --socket, and --json`, 2);
      }
      if (!parsed.values['--job']) throw new UwcCliError('usage_error', `job ${action} requires --job ID`, 2);
      coordinatorCommand = `job.${action}`;
      payload = { jobId: parsed.values['--job'] };
    }
    let report;
    try {
      report = await requestCoordinator({ socketPath, command: coordinatorCommand, payload, timeoutMs: action === 'start' ? 30_000 : 10_000 });
    } catch (error) {
      if (error instanceof JobCoordinatorError) throw new UwcCliError(error.code, error.message, 9);
      throw error;
    }
    printResult(report, parsed.switches.has('--json'));
    return 0;
  }
  throw new UwcCliError('usage_error', `unknown command: ${command}`, 2);
}

const invokedDirectly = process.argv[1] && path.resolve(process.argv[1]) === fileURLToPath(import.meta.url);
if (invokedDirectly) {
  try {
    process.exitCode = await runCli();
  } catch (error) {
    const known = error instanceof UwcCliError;
    const result = {
      schema: 'uwc-error.v1',
      product: 'Application Protocol Compiler',
      cli: 'apc',
      version,
      status: 'error',
      reasonCode: known ? error.code : 'internal_error',
      message: error.message,
      ...(known && error.diagnostic ? { diagnostic: error.diagnostic } : {}),
    };
    process.stderr.write(`${JSON.stringify(result)}\n`);
    process.exitCode = known ? error.exitCode : 5;
  }
}

export { UwcCliError, helpText };
