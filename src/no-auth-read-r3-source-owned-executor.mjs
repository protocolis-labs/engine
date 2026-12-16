import { createHash, createHmac, generateKeyPairSync, randomBytes } from 'node:crypto';
import {
  chmodSync,
  closeSync,
  existsSync,
  fsyncSync,
  linkSync,
  lstatSync,
  mkdirSync,
  openSync,
  readFileSync,
  readdirSync,
  realpathSync,
  statSync,
  unlinkSync,
  writeFileSync,
} from 'node:fs';
import { userInfo } from 'node:os';
import { isHosted, hostedStateRoot } from './apc-hosted.mjs';
import path from 'node:path';
import { createRequire } from 'node:module';
import { execFileSync, fork } from 'node:child_process';
import { fileURLToPath } from 'node:url';
import { types as utilTypes } from 'node:util';

import {
  AttemptJournal,
  bindR3SourceOwnedJournalApi,
} from './attempt-journal.mjs';
import { canonicalJson } from './canonical-json.mjs';
import {
  R3_CAPTURE_ATTESTATION_SCHEMA,
  R3_RUNTIME_BINDING_SCHEMA,
  R3_TEARDOWN_ATTESTATION_SCHEMA,
  admitR3Capture,
  admitR3RuntimeBinding,
  admitR3Teardown,
  r3CaptureAdmissionDigest,
  r3CaptureEventEvidenceDigest,
  r3ObservationSourceDigest,
  r3RuntimeBindingDigest,
} from './no-auth-read-r3-capture-admission.mjs';
import {
  admitR3ReadDispatchPrecondition,
  deriveR3ReadDispatchPrecondition,
} from './no-auth-read-r3-read-dispatch-precondition.mjs';
import { verifyNoAuthReadR3Independently } from './no-auth-read-r3-independent-verifier.mjs';
import {
  noAuthReadR3LocalTargetAssetManifest,
  startNoAuthReadR3LocalTarget,
} from './no-auth-read-r3-local-target.mjs';
import {
  ACTION_PROPOSAL_SCHEMA,
  CANDIDATE_RESOLUTION_ADMISSION_SCHEMA,
  CONTROLLER_RUN_ADMISSION_SCHEMA,
  EFFECT_CLASSIFICATION_ADMISSION_SCHEMA,
  actionProposalDigest,
  admitCandidateResolution,
  admitControllerRun,
  admitControllerVerifierPlan,
  admitIndependentEffectClassification,
  candidateResolutionAdmissionDigest,
  candidateTargetDigest,
  contextObservationClassDigest,
  contextGraphDigest,
  controllerActionIntentDigest,
  controllerContextScopeDigest,
  controllerProgramBindingDigest,
  controllerProgramDigest,
  controllerRunAdmissionDigest,
  createLocalEvidenceIssuer,
  deterministicCandidateRanking,
  effectClassificationAdmissionDigest,
  semanticScoreSpecDigest,
  validateActionProposal,
  validateControllerProgram,
  validateSemanticScoreSpec,
} from './semantic-controller-contracts.mjs';
import {
  GOAL_CONTRACT_REQUIRED_FEATURES,
  goalContractDigest,
  validateGoalContract,
} from './goal-contract.mjs';
import {
  verifierPlanAcquisitionProfileDigest,
  verifierPlanDigest,
  verifierPlanWitnessProfileDigest,
} from './verifier-plan.mjs';
import {
  RENDERED_STATE_OBSERVATION_SCHEMA,
  buildNoAuthReadContextGraph,
  renderedOriginSha256,
  renderedStateObservationDigest,
} from './rendered-state-context-graph.mjs';

export const R3_SOURCE_RUNTIME_CONFIGURATION_SCHEMA =
  'apc-no-auth-read-r3-fixed-source-runtime.v1';
export const R3_SOURCE_OWNED_RESULT_SCHEMA =
  'apc-no-auth-read-r3-source-owned-result.v1';
export const R3_ACTION_RESPONSE_SCHEMA =
  'apc-no-auth-read-r3-action-response.v1';

const SHA256 = /^[a-f0-9]{64}$/u;
const SAFE_CODE = /^[a-z][a-z0-9_]{0,63}$/u;
const SOURCE_OWNER_CAPABILITIES = new WeakSet();
// A generic source-owner capability is not a fixed R3 task admission. Only the
// zero-argument pinned executor below populates this private sub-brand, before
// any capture or journal claim. No public goal-binding or mint API exists.
const PINNED_SOURCE_OWNER_GOALS = new WeakMap();
const SOURCE_NOW = Date.now.bind(Date);
const SOURCE_SET_TIMEOUT = globalThis.setTimeout.bind(globalThis);
const SOURCE_CLEAR_TIMEOUT = globalThis.clearTimeout.bind(globalThis);
// HOSTEDSWITCH (a reviewer 1 Dec, ruling 3): reachable from the hosted entries (through attempt-journal.mjs), so GOVERNED:
// hosted, both state folders live in the session's own state folder and the account's home is never asked for.
const SOURCE_OWNED_STATE_ROOT = isHosted() ? path.join(hostedStateRoot(), 'uwc', 'r3-source-owned') : process.env.NODE_TEST_CONTEXT
  ? path.resolve('work', 'r3-source-owned-tests', String(process.pid))
  : path.join(userInfo().homedir, '.local', 'state', 'uwc', 'r3-source-owned');
const SOURCE_OWNED_JOURNAL_KEY_PATH = path.join(
  SOURCE_OWNED_STATE_ROOT, '.journal-name-key',
);
const PINNED_LOOPBACK_STATE_ROOT = path.join(
  isHosted() ? path.join(hostedStateRoot(), 'uwc') : path.join(userInfo().homedir, '.local', 'state', 'uwc'), 'r3-source-owned',
  'exp207-browser-kernel',
);
const PINNED_LOOPBACK_JOURNAL_KEY_PATH = path.join(
  PINNED_LOOPBACK_STATE_ROOT, '.journal-name-key',
);
const SOURCE_PROCESS_CWD = realpathSync(process.cwd());
const CANONICAL_SOURCE_PATH = realpathSync(fileURLToPath(import.meta.url));
const CANONICAL_VERIFIER_PATH = realpathSync(fileURLToPath(
  new URL('./no-auth-read-r3-independent-verifier.mjs', import.meta.url),
));
const CANONICAL_TARGET_PATH = realpathSync(fileURLToPath(
  new URL('./no-auth-read-r3-local-target.mjs', import.meta.url),
));
// Fixed local import closure of the target, not a caller-provided source list.
const CANONICAL_TARGET_SOURCE_NAMES = Object.freeze([
  'browser-kernel-plain-snapshot.mjs',
  'canonical-json.mjs',
  'immutable-read-asset-responder.mjs',
  'no-auth-read-r3-local-target.mjs',
]);
const CANONICAL_BROWSER_SUPERVISOR_PATH = realpathSync(fileURLToPath(
  new URL('./no-auth-read-r3-browser-supervisor.mjs', import.meta.url),
));
const REQUIRE = createRequire(import.meta.url);
const PLAYWRIGHT_PACKAGE_PATH = REQUIRE.resolve('playwright-core/package.json');
const PLAYWRIGHT_PACKAGE_ROOT = realpathSync(path.dirname(PLAYWRIGHT_PACKAGE_PATH));
const INTERACTIVE_SELECTOR = 'a[href],button,[role="link"],[role="button"]';
const PINNED_LOOPBACK_TARGET_PORT = 43_127;
const PINNED_LOOPBACK_TARGET_ORIGIN = `http://127.0.0.1:${PINNED_LOOPBACK_TARGET_PORT}`;
const PINNED_PLAYWRIGHT_CORE_VERSION = '1.60.0';
const PINNED_PLAYWRIGHT_CORE_TREE_SHA256 =
  '15611af2020bbc1e102e66700bfda22cfc72da1af938fea4c9c8d933be9cfa10';
const PINNED_BROWSER_VERSION = '148.0.7778.96';
const PINNED_BROWSER_EXECUTABLE_SHA256 =
  '2447c7bdea8e8ad38b52594f1ba53e18821c05445e8a07ad1cf3b0f23931d89d';
const PINNED_BROWSER_SUPERVISOR_SOURCE_SHA256 =
  'b737c09d10139116b391bad855908d0ac5f6fc4c271496b31594dc17d67dc9a9';
const PINNED_BROWSER_EXECUTABLE_PATH = path.join(
  SOURCE_PROCESS_CWD,
  'work/browser-kernel-b0/chrome-mac-arm64/chrome-mac-arm64',
  'Google Chrome for Testing.app/Contents/MacOS/Google Chrome for Testing',
);

export class NoAuthReadR3SourceOwnedExecutorError extends Error {
  constructor(code, message) {
    super(message);
    this.name = 'NoAuthReadR3SourceOwnedExecutorError';
    this.code = code;
  }
}

function fail(code, message) {
  throw new NoAuthReadR3SourceOwnedExecutorError(code, message);
}

function requirePinnedLoopbackNativeContainmentJoin() {
  // The current macOS BrowserServer supervisor cannot prove complete cleanup
  // of a reparented descendant that escapes its process group and scrubs the
  // profile token. This deliberately has no caller-settable readiness switch:
  // the real implementation must replace this gate with a source-owned native
  // adapter whose branded, one-use receipt is joined into durable settlement.
  fail('r3_source_owned_native_containment_required',
    'canonical R3 requires the source-owned Firecracker/cgroup containment join');
}

function sha256(value) {
  return createHash('sha256').update(value).digest('hex');
}

function domainDigest(domain, value) {
  return sha256(`${domain}\0${canonicalJson(value)}`);
}

function targetServerSourceSha256() {
  return domainDigest('APC-NO-AUTH-READ-R3-TARGET-SOURCE-CLOSURE-V1',
    CANONICAL_TARGET_SOURCE_NAMES.map(relativePath => ({
      path: relativePath,
      sha256: sha256(readFileSync(path.join(path.dirname(CANONICAL_TARGET_PATH), relativePath))),
    })));
}

function directoryTreeSha256(rootPath) {
  const entries = [];
  const visit = (directory, relativeDirectory = '') => {
    const names = readdirSync(directory).sort();
    for (const name of names) {
      const absolute = path.join(directory, name);
      const relative = path.posix.join(relativeDirectory, name);
      const metadata = lstatSync(absolute);
      if (metadata.isSymbolicLink()) {
        fail('r3_source_owned_playwright_invalid',
          'the pinned Playwright package tree may not contain symbolic links');
      }
      if (metadata.isDirectory()) visit(absolute, relative);
      else if (metadata.isFile()) {
        entries.push({ path: relative, bytes: metadata.size, sha256: sha256(readFileSync(absolute)) });
      } else {
        fail('r3_source_owned_playwright_invalid',
          'the pinned Playwright package tree contains an unsupported entry');
      }
    }
  };
  visit(rootPath);
  return domainDigest('APC-PLAYWRIGHT-CORE-INSTALLED-TREE-V1', entries);
}

function processTable() {
  const output = execFileSync(
    '/bin/ps', ['-ww', '-axo', 'pid=,ppid=,lstart=,command='], { encoding: 'utf8' },
  );
  const rows = [];
  for (const line of output.split('\n')) {
    if (line.trim() === '') continue;
    const match = line.match(
      /^\s*(\d+)\s+(\d+)\s+(\S+)\s+(\S+)\s+(\d+)\s+(\d{2}:\d{2}:\d{2})\s+(\d{4})\s+(.*)$/u,
    );
    if (!match) {
      fail('r3_source_owned_process_observation_invalid',
        'the outer process table contained an unparseable row');
    }
    rows.push({
      pid: Number.parseInt(match[1], 10),
      ppid: Number.parseInt(match[2], 10),
      startedAt: `${match[3]} ${match[4]} ${match[5]} ${match[6]} ${match[7]}`,
      command: match[8],
    });
  }
  return rows;
}

function rawPredicateSubject(predicate) {
  const candidates = [
    predicate.predicateId.replaceAll('-', ' '),
    predicate.subjectRef.replaceAll('-', ' '),
  ];
  const subject = candidates.find(candidate => sha256(candidate) === predicate.subjectSha256);
  if (!subject) {
    fail('r3_source_owned_goal_subject_invalid',
      'a Browser Kernel predicate must expose a public canonical subject preimage');
  }
  return subject;
}

function goalEvidenceDescriptors(goal) {
  return [...goal.processPredicates, ...goal.outcomePredicates].map(predicate => ({
    subject: rawPredicateSubject(predicate),
    terms: predicate.subjectRef.toLocaleLowerCase('en-US').split(/[-_\s]+/u).filter(Boolean),
  }));
}

function pinnedLoopbackGoalContract() {
  const originSha256 = renderedOriginSha256(PINNED_LOOPBACK_TARGET_ORIGIN);
  return validateGoalContract({
    schema: 'apc-goal-contract.v1',
    goalId: '20720720-7207-4207-8207-207207207207',
    instructionSha256: sha256('open the quarterly report'),
    exactStartApplication: {
      applicationSha256: sha256('owned R3 real-engine target'),
      startUrlSha256: sha256(`${PINNED_LOOPBACK_TARGET_ORIGIN}/`),
      originSha256,
    },
    typedPublicArguments: [], privateArgumentSlots: [],
    subgoals: [{
      subgoalId: 'read-quarterly-report', order: 0, kind: 'read',
      publicArgumentRefs: [], privateArgumentRefs: [],
      processPredicateRefs: ['quarterly-report-opened'],
      outcomePredicateRefs: ['quarterly-report-visible'],
      allowedEffectClasses: ['read'],
    }],
    processPredicates: [{
      predicateId: 'quarterly-report-opened', subjectKind: 'resource',
      subjectRef: 'quarterly-report', subjectSha256: sha256('quarterly report opened'),
      operator: 'exists', expectedType: 'none', expectedSha256: null,
      evidenceRequirement: 'browser_semantic_progress',
    }],
    outcomePredicates: [{
      predicateId: 'quarterly-report-visible', subjectKind: 'resource',
      subjectRef: 'quarterly-report', subjectSha256: sha256('quarterly report visible'),
      operator: 'exists', expectedType: 'none', expectedSha256: null,
      evidenceRequirement: 'application_readback',
    }],
    allowedEffectClasses: ['read'],
    allowedVerifierFeatures: ['application_readback', 'browser_semantic_progress'],
    originTransitionPolicy: {
      mode: 'same_origin_only', startOriginSha256: originSha256,
      allowedOriginSha256: [originSha256],
    },
    maximumTurns: 1, deadline: { wallTimeMs: 30_000 },
    modelTokenBudget: { calls: 0, inputTokens: 0, outputTokens: 0 },
    visualBudget: { captures: 0, totalPixels: 0 }, ambiguityPolicy: 'refuse',
    requiredFeatures: GOAL_CONTRACT_REQUIRED_FEATURES,
    grantsAuthority: false, browserAuthority: false,
  });
}

function pinnedLoopbackSemanticScoreSpec(goal) {
  const weightedTerms = terms => terms.map(term => ({
    termSha256: sha256(term), weight: 40,
  })).sort((left, right) => left.termSha256.localeCompare(right.termSha256));
  return validateSemanticScoreSpec({
    schema: 'apc-semantic-score-spec.v1',
    specId: '20720720-7207-4207-8207-207207207208',
    goalContractDigest: goalContractDigest(goal),
    subgoalId: 'read-quarterly-report',
    positiveTerms: weightedTerms(['open', 'quarterly', 'report']),
    negativeTerms: [{ termSha256: sha256('delete'), weight: -100 }],
    roleWeights: [{ role: 'link', weight: 50 }],
    stateRequirements: ['actionable', 'visible'], neighborhoodTerms: [],
    requiredRelations: [],
    forbiddenEffectClasses: ['authentication', 'reversible', 'consequential'],
    maximumCandidates: 8, ambiguityMargin: 10, unknownEffectsRefuse: true,
    executable: false, grantsAuthority: false, browserAuthority: false,
  }, { goalContract: goal });
}

function sourceOwnedJournalKey(
  stateRoot = SOURCE_OWNED_STATE_ROOT,
  keyPath = SOURCE_OWNED_JOURNAL_KEY_PATH,
) {
  mkdirSync(stateRoot, { recursive: true, mode: 0o700 });
  chmodSync(stateRoot, 0o700);
  try {
    const metadata = lstatSync(keyPath);
    const key = readFileSync(keyPath);
    if (!metadata.isFile() || metadata.isSymbolicLink() || (metadata.mode & 0o077) !== 0
      || key.length !== 32) {
      fail('r3_source_owned_state_key_invalid',
        'source-owned journal naming key is not one private regular file');
    }
    return key;
  } catch (error) {
    if (error?.code !== 'ENOENT') throw error;
  }
  const key = randomBytes(32);
  const candidatePath = path.join(
    stateRoot,
    `.journal-name-key.${process.pid}.${randomBytes(8).toString('hex')}.tmp`,
  );
  let descriptor;
  try {
    descriptor = openSync(candidatePath, 'wx', 0o600);
    writeFileSync(descriptor, key);
    fsyncSync(descriptor);
    closeSync(descriptor);
    descriptor = undefined;
    try {
      linkSync(candidatePath, keyPath);
      const rootDescriptor = openSync(stateRoot, 'r');
      try {
        fsyncSync(rootDescriptor);
      } finally {
        closeSync(rootDescriptor);
      }
      return key;
    } catch (error) {
      if (error?.code === 'EEXIST') return sourceOwnedJournalKey(stateRoot, keyPath);
      throw error;
    }
  } catch (error) {
    throw error;
  } finally {
    if (descriptor !== undefined) closeSync(descriptor);
    try {
      unlinkSync(candidatePath);
    } catch (error) {
      if (error?.code !== 'ENOENT') throw error;
    }
  }
}

function sourceOwnedJournalPath(runtimeBinding) {
  const opaqueName = createHmac('sha256', sourceOwnedJournalKey())
    .update('APC-NO-AUTH-READ-R3-JOURNAL-NAME-V1\0')
    .update(r3RuntimeBindingDigest(runtimeBinding))
    .digest('hex');
  return path.join(SOURCE_OWNED_STATE_ROOT, `${opaqueName}.sqlite`);
}

function pinnedLoopbackJournalPath(runtimeIdentitySha256) {
  const opaqueName = createHmac('sha256', sourceOwnedJournalKey(
    PINNED_LOOPBACK_STATE_ROOT, PINNED_LOOPBACK_JOURNAL_KEY_PATH,
  )).update('APC-NO-AUTH-READ-R3-PINNED-JOURNAL-NAME-V1\0')
    .update(runtimeIdentitySha256)
    .digest('hex');
  return path.join(PINNED_LOOPBACK_STATE_ROOT, `${opaqueName}.sqlite`);
}

function pinnedLoopbackRunFencePath(runtimeIdentitySha256) {
  return path.join(PINNED_LOOPBACK_STATE_ROOT, `${runtimeIdentitySha256}.run-once`);
}

function processIdentity(pid = process.pid) {
  const row = processTable().find(candidate => candidate.pid === pid);
  return row ? domainDigest('APC-R3-SOURCE-OWNER-PROCESS-IDENTITY-V1', row) : null;
}

function acquirePinnedLoopbackRunFence(runtimeIdentitySha256, cleanupNonceSha256) {
  mkdirSync(PINNED_LOOPBACK_STATE_ROOT, { recursive: true, mode: 0o700 });
  chmodSync(PINNED_LOOPBACK_STATE_ROOT, 0o700);
  digest(cleanupNonceSha256, 'cleanupNonceSha256');
  const fencePath = pinnedLoopbackRunFencePath(runtimeIdentitySha256);
  const ownerProcessSha256 = processIdentity();
  if (ownerProcessSha256 === null) {
    fail('r3_source_owned_process_unobserved',
      'the source owner process was not visible before durable fencing');
  }
  const fence = {
    schema: 'apc-no-auth-read-r3-browser-run-fence.v2',
    runtimeIdentitySha256,
    cleanupNonceSha256,
    ownerPid: process.pid,
    ownerProcessSha256,
  };
  let descriptor;
  try {
    descriptor = openSync(fencePath, 'wx', 0o600);
    writeFileSync(descriptor, `${canonicalJson(fence)}\n`);
    fsyncSync(descriptor);
    closeSync(descriptor);
    descriptor = undefined;
    const rootDescriptor = openSync(PINNED_LOOPBACK_STATE_ROOT, 'r');
    try {
      fsyncSync(rootDescriptor);
    } finally {
      closeSync(rootDescriptor);
    }
    return fencePath;
  } catch (error) {
    if (descriptor !== undefined) closeSync(descriptor);
    if (error?.code === 'EEXIST') {
      fail('r3_source_owned_browser_run_consumed',
        'the exact pinned Browser Kernel run identity was already consumed');
    }
    throw error;
  }
}

function readPinnedLoopbackRunFence(runtimeIdentitySha256) {
  const fencePath = pinnedLoopbackRunFencePath(runtimeIdentitySha256);
  let metadata;
  let fence;
  try {
    metadata = lstatSync(fencePath);
    fence = JSON.parse(readFileSync(fencePath, 'utf8'));
  } catch (error) {
    if (error?.code === 'ENOENT') return null;
    throw error;
  }
  exact(fence, [
    'cleanupNonceSha256', 'ownerPid', 'ownerProcessSha256',
    'runtimeIdentitySha256', 'schema',
  ], 'pinned loopback run fence');
  if (!metadata.isFile() || metadata.isSymbolicLink() || (metadata.mode & 0o077) !== 0
    || fence.schema !== 'apc-no-auth-read-r3-browser-run-fence.v2'
    || fence.runtimeIdentitySha256 !== runtimeIdentitySha256
    || !Number.isSafeInteger(fence.ownerPid) || fence.ownerPid <= 0
    || !SHA256.test(fence.ownerProcessSha256)
    || !SHA256.test(fence.cleanupNonceSha256)) {
    fail('r3_source_owned_browser_run_fence_invalid',
      'the pinned Browser Kernel run fence is malformed or widened');
  }
  return frozen(fence);
}

function exact(value, keys, field) {
  if (!value || typeof value !== 'object' || Array.isArray(value)
    || canonicalJson(Object.keys(value).sort()) !== canonicalJson([...keys].sort())) {
    fail('r3_source_owned_shape_invalid', `${field} has an invalid fixed shape`);
  }
  return value;
}

function digest(value, field) {
  if (typeof value !== 'string' || !SHA256.test(value)) {
    fail('r3_source_owned_digest_invalid', `${field} must be a lowercase SHA-256 digest`);
  }
  return value;
}

function frozen(value) {
  if (Array.isArray(value)) return Object.freeze(value.map(frozen));
  if (!value || typeof value !== 'object') return value;
  return Object.freeze(Object.fromEntries(
    Object.entries(value).map(([key, child]) => [key, frozen(child)]),
  ));
}

function pinnedLoopbackSupervisorPaths(runtimeIdentitySha256) {
  const root = path.join(PINNED_LOOPBACK_STATE_ROOT, 'browser-supervisor');
  return frozen({
    root,
    launchMarkerPath: path.join(root, `${runtimeIdentitySha256}.launch.json`),
    processMarkerPath: path.join(root, `${runtimeIdentitySha256}.process.json`),
    cleanupReceiptPath: path.join(root, `${runtimeIdentitySha256}.cleanup.json`),
    temporaryRoot: path.join(root, `${runtimeIdentitySha256}.tmp`),
  });
}

function readPrivateJsonArtifact(filePath, label) {
  let metadata;
  let value;
  try {
    metadata = lstatSync(filePath);
    value = JSON.parse(readFileSync(filePath, 'utf8'));
  } catch (error) {
    if (error?.code === 'ENOENT') return null;
    throw error;
  }
  if (!metadata.isFile() || metadata.isSymbolicLink() || (metadata.mode & 0o077) !== 0) {
    fail('r3_source_owned_supervisor_state_invalid', `${label} is not a private regular file`);
  }
  return value;
}

function checkedSupervisorLaunchMarker(runtimeIdentitySha256, cleanupNonceSha256) {
  const marker = readPrivateJsonArtifact(
    pinnedLoopbackSupervisorPaths(runtimeIdentitySha256).launchMarkerPath,
    'browser supervisor launch marker',
  );
  if (marker === null) return null;
  exact(marker, [
    'browserAuthority', 'candidateOnly', 'cleanupNonceSha256', 'grantsAuthority',
    'runtimeIdentitySha256', 'schema', 'startedAtMs', 'supervisorPid',
    'supervisorSourceSha256',
  ], 'browser supervisor launch marker');
  if (marker.schema !== 'apc-no-auth-read-r3-browser-supervisor-launch.v1'
    || marker.runtimeIdentitySha256 !== runtimeIdentitySha256
    || marker.cleanupNonceSha256 !== cleanupNonceSha256
    || marker.supervisorSourceSha256 !== PINNED_BROWSER_SUPERVISOR_SOURCE_SHA256
    || !Number.isSafeInteger(marker.supervisorPid) || marker.supervisorPid < 1
    || !Number.isSafeInteger(marker.startedAtMs) || marker.startedAtMs < 1
    || marker.candidateOnly !== true || marker.grantsAuthority !== false
    || marker.browserAuthority !== false) {
    fail('r3_source_owned_supervisor_state_invalid',
      'browser supervisor launch marker is malformed or detached');
  }
  return frozen(marker);
}

function checkedSupervisorProcessMarker(runtimeIdentitySha256, cleanupNonceSha256) {
  const marker = readPrivateJsonArtifact(
    pinnedLoopbackSupervisorPaths(runtimeIdentitySha256).processMarkerPath,
    'browser supervisor process marker',
  );
  if (marker === null) return null;
  exact(marker, [
    'browserAuthority', 'browserContainmentTokenSha256',
    'browserProcessGroupId', 'browserRootIdentitySha256',
    'browserRootParentPid', 'browserRootPid', 'candidateOnly',
    'cleanupNonceSha256', 'grantsAuthority', 'observedAtMs',
    'runtimeIdentitySha256', 'schema', 'supervisorSourceSha256',
  ], 'browser supervisor process marker');
  if (marker.schema !== 'apc-no-auth-read-r3-browser-supervisor-process.v1'
    || marker.runtimeIdentitySha256 !== runtimeIdentitySha256
    || marker.cleanupNonceSha256 !== cleanupNonceSha256
    || marker.supervisorSourceSha256 !== PINNED_BROWSER_SUPERVISOR_SOURCE_SHA256
    || !Number.isSafeInteger(marker.browserRootPid) || marker.browserRootPid < 1
    || !Number.isSafeInteger(marker.browserRootParentPid)
    || marker.browserRootParentPid < 1
    || marker.browserProcessGroupId !== marker.browserRootPid
    || marker.browserContainmentTokenSha256 !== domainDigest(
      'APC-R3-BROWSER-SUPERVISOR-CONTAINMENT-TOKEN-V1', {
        runtimeIdentitySha256,
        temporaryRoot: pinnedLoopbackSupervisorPaths(runtimeIdentitySha256).temporaryRoot,
      },
    )
    || !SHA256.test(marker.browserRootIdentitySha256)
    || !Number.isSafeInteger(marker.observedAtMs) || marker.observedAtMs < 1
    || marker.candidateOnly !== true || marker.grantsAuthority !== false
    || marker.browserAuthority !== false) {
    fail('r3_source_owned_supervisor_state_invalid',
      'browser supervisor process marker is malformed or detached');
  }
  const launchMarker = checkedSupervisorLaunchMarker(
    runtimeIdentitySha256, cleanupNonceSha256,
  );
  if (launchMarker === null
    || marker.browserRootParentPid !== launchMarker.supervisorPid) {
    fail('r3_source_owned_supervisor_state_invalid',
      'browser supervisor process parent is detached from its launch owner');
  }
  return frozen(marker);
}

function checkedSupervisorCleanupReceipt(runtimeIdentitySha256, cleanupNonceSha256) {
  const paths = pinnedLoopbackSupervisorPaths(runtimeIdentitySha256);
  const receipt = readPrivateJsonArtifact(
    paths.cleanupReceiptPath, 'browser supervisor cleanup receipt',
  );
  if (receipt === null) return null;
  exact(receipt, [
    'browserAuthority', 'browserDescendantProcessesGone',
    'browserLaunchAttempted', 'browserProcessExited', 'browserProcessGroupGone',
    'browserProcessIdentityMismatch',
    'browserProcessMarkerSha256', 'browserProcessObservationResolved',
    'browserProcessStarted',
    'browserServerCloseResolved', 'browserServerKillInvoked',
    'browserServerKillResolved', 'candidateOnly', 'cleanupNonceSha256',
    'cleanupStatus', 'completedAtMs', 'grantsAuthority', 'profileArtifactCount',
    'reason', 'runtimeIdentitySha256', 'schema', 'supervisorSourceSha256',
    'temporaryRootRemoved', 'browserTrackedDescendantCount',
    'browserTrackedDescendantSetSha256',
  ], 'browser supervisor cleanup receipt');
  const booleanFields = [
    'browserDescendantProcessesGone', 'browserLaunchAttempted',
    'browserProcessExited', 'browserProcessGroupGone',
    'browserProcessIdentityMismatch', 'browserProcessObservationResolved',
    'browserProcessStarted', 'browserServerCloseResolved',
    'browserServerKillInvoked', 'browserServerKillResolved',
    'temporaryRootRemoved',
  ];
  if (receipt.schema !== 'apc-no-auth-read-r3-browser-supervisor-cleanup.v1'
    || receipt.runtimeIdentitySha256 !== runtimeIdentitySha256
    || receipt.cleanupNonceSha256 !== cleanupNonceSha256
    || receipt.supervisorSourceSha256 !== PINNED_BROWSER_SUPERVISOR_SOURCE_SHA256
    || !booleanFields.every(field => typeof receipt[field] === 'boolean')
    || !new Set([
      'init_deadline', 'launch_failure', 'lifetime_deadline',
      'owner_disconnect', 'source_owner_request', 'uncaught_exception',
      'unhandled_rejection',
    ]).has(receipt.reason)
    || !new Set(['clean', 'failed']).has(receipt.cleanupStatus)
    || !Number.isSafeInteger(receipt.profileArtifactCount)
    || receipt.profileArtifactCount < 0
    || !Number.isSafeInteger(receipt.browserTrackedDescendantCount)
    || receipt.browserTrackedDescendantCount < 0
    || !SHA256.test(receipt.browserTrackedDescendantSetSha256)
    || !Number.isSafeInteger(receipt.completedAtMs) || receipt.completedAtMs < 1
    || !(receipt.browserProcessMarkerSha256 === null
      || SHA256.test(receipt.browserProcessMarkerSha256))
    || receipt.candidateOnly !== true || receipt.grantsAuthority !== false
    || receipt.browserAuthority !== false) {
    fail('r3_source_owned_supervisor_state_invalid',
      'browser supervisor cleanup receipt is malformed or detached');
  }
  const processMarker = checkedSupervisorProcessMarker(
    runtimeIdentitySha256, cleanupNonceSha256,
  );
  if (receipt.browserProcessStarted
    ? (!receipt.browserLaunchAttempted || processMarker === null
      || receipt.browserProcessMarkerSha256 !== domainDigest(
        'APC-R3-BROWSER-SUPERVISOR-PROCESS-MARKER-V1', processMarker,
      ))
    : (processMarker !== null || receipt.browserProcessMarkerSha256 !== null)) {
    fail('r3_source_owned_supervisor_state_invalid',
      'browser supervisor cleanup is detached from its launch process');
  }
  const emptyDescendantSetSha256 = domainDigest(
    'APC-R3-BROWSER-SUPERVISOR-TRACKED-DESCENDANTS-V1', [],
  );
  if (!receipt.browserProcessStarted
    && (receipt.browserTrackedDescendantCount !== 0
      || receipt.browserTrackedDescendantSetSha256 !== emptyDescendantSetSha256)) {
    fail('r3_source_owned_supervisor_state_invalid',
      'browser supervisor cleanup invents descendants without a root process');
  }
  if (receipt.cleanupStatus === 'clean'
    && (!receipt.browserProcessExited || !receipt.browserProcessGroupGone
      || !receipt.browserDescendantProcessesGone
      || !receipt.browserProcessObservationResolved
      || receipt.browserProcessIdentityMismatch
      || !receipt.temporaryRootRemoved
      || (receipt.browserLaunchAttempted && !receipt.browserProcessStarted)
      || existsSync(paths.temporaryRoot))) {
    fail('r3_source_owned_supervisor_state_invalid',
      'browser supervisor cleanup receipt contradicts live artifacts');
  }
  return frozen(receipt);
}

function settleWithin(promise, timeoutMs, code, message) {
  let timeout;
  return Promise.race([
    Promise.resolve(promise),
    new Promise((resolve, reject) => {
      timeout = SOURCE_SET_TIMEOUT(() => reject(
        new NoAuthReadR3SourceOwnedExecutorError(code, message),
      ), timeoutMs);
    }),
  ]).finally(() => SOURCE_CLEAR_TIMEOUT(timeout));
}

function freezeInPlace(value) {
  if (value && typeof value === 'object' && !Object.isFrozen(value)) {
    for (const child of Object.values(value)) freezeInPlace(child);
    Object.freeze(value);
  }
  return value;
}

function assertInertDataGraph(value, seen = new WeakSet()) {
  if (!value || typeof value !== 'object') return;
  if (utilTypes.isProxy(value)) {
    fail('r3_source_owned_execution_input_invalid',
      'execution input may not contain proxies');
  }
  if (seen.has(value)) {
    fail('r3_source_owned_execution_input_invalid',
      'execution input must be an acyclic inert data graph');
  }
  seen.add(value);
  const prototype = Object.getPrototypeOf(value);
  if (prototype !== Object.prototype && prototype !== Array.prototype
    && prototype !== null) {
    fail('r3_source_owned_execution_input_invalid',
      'execution input may contain only arrays and plain data objects');
  }
  for (const descriptor of Object.values(Object.getOwnPropertyDescriptors(value))) {
    if (!Object.hasOwn(descriptor, 'value')) {
      fail('r3_source_owned_execution_input_invalid',
        'execution input may not contain accessors');
    }
    assertInertDataGraph(descriptor.value, seen);
  }
  seen.delete(value);
}

function snapshotExecutionInput(value) {
  assertInertDataGraph(value);
  try {
    structuredClone(value);
  } catch {
    fail('r3_source_owned_execution_input_invalid',
      'execution input must be structured-cloneable inert data');
  }
  const checked = checkedExecutionInput(value);
  const snapshot = Object.fromEntries(Object.keys(checked).map(key => (
    [key, Object.getOwnPropertyDescriptor(checked, key).value]
  )));
  return freezeInPlace(snapshot);
}

function snapshotInertData(value, field) {
  assertInertDataGraph(value);
  let snapshot;
  try {
    snapshot = structuredClone(value);
  } catch {
    fail('r3_source_owned_configuration_invalid', `${field} must be inert structured data`);
  }
  return freezeInPlace(snapshot);
}

function snapshotConfiguration(value) {
  if (!value || typeof value !== 'object' || Array.isArray(value)
    || utilTypes.isProxy(value)
    || (Object.getPrototypeOf(value) !== Object.prototype
      && Object.getPrototypeOf(value) !== null)) {
    fail('r3_source_owned_configuration_invalid',
      'executor configuration must be one inert plain-data envelope');
  }
  const descriptors = Object.getOwnPropertyDescriptors(value);
  const keys = ['executionInput', 'sourceRuntime'];
  if (canonicalJson(Object.keys(descriptors).sort()) !== canonicalJson(keys.sort())
    || Object.values(descriptors).some(descriptor => !Object.hasOwn(descriptor, 'value'))) {
    fail('r3_source_owned_configuration_invalid',
      'executor configuration must contain exact data properties');
  }
  return Object.freeze(Object.fromEntries(
    keys.map(key => [key, descriptors[key].value]),
  ));
}

export function isNoAuthReadR3SourceOwnerCapability(value) {
  return Boolean(value && typeof value === 'object'
    && SOURCE_OWNER_CAPABILITIES.has(value));
}

/** Private journal projection, not a caller-goal validator or execution permit. */
export function readNoAuthReadR3PinnedSourceGoal(capability) {
  if (arguments.length !== 1 || !isNoAuthReadR3SourceOwnerCapability(capability)) {
    fail('r3_source_owned_pinned_goal_capability_invalid',
      'pinned goal projection requires the exact source-owned capability');
  }
  const state = PINNED_SOURCE_OWNER_GOALS.get(capability);
  if (!state) return null; // Generic candidate executors never qualify.
  const nowMs = checkedNow(SOURCE_NOW);
  if (state.revoked || nowMs < state.lastObservedAtMs || nowMs >= state.binding.expiresAtMs) {
    // Observed expiry/rollback is irreversible. A later wall-clock correction
    // must not revive a retained source capability or its journal projection.
    state.revoked = true;
    fail('r3_source_owned_pinned_goal_expired',
      'fixed source goal is not current');
  }
  state.lastObservedAtMs = nowMs;
  return state.binding;
}

function issueSourceOwnerCapability() {
  const capability = Object.freeze(Object.create(null));
  SOURCE_OWNER_CAPABILITIES.add(capability);
  return capability;
}

function checkedNow(clock) {
  const nowMs = clock();
  if (!Number.isSafeInteger(nowMs) || nowMs < 0) {
    fail('r3_source_owned_time_invalid', 'source-owned executor clock is invalid');
  }
  return nowMs;
}

function checkedRuntimeSource(sourcePath, expectedSha256) {
  if (typeof sourcePath !== 'string' || !path.isAbsolute(sourcePath)) {
    fail('r3_source_owned_runtime_source_invalid',
      'runtimeSourcePath must name one absolute source file');
  }
  let resolved;
  let metadata;
  try {
    if (lstatSync(sourcePath).isSymbolicLink()) {
      fail('r3_source_owned_runtime_source_invalid',
        'runtime source must not be selected through a symbolic link');
    }
    resolved = realpathSync(sourcePath);
    metadata = statSync(resolved);
  } catch (error) {
    if (error instanceof NoAuthReadR3SourceOwnedExecutorError) throw error;
    fail('r3_source_owned_runtime_source_invalid', 'runtime source file is unreadable');
  }
  if (!metadata.isFile() || metadata.size < 1 || metadata.size > 1024 * 1024
    || sha256(readFileSync(resolved)) !== expectedSha256) {
    fail('r3_source_owned_runtime_source_mismatch',
      'runtime source is missing, oversized, or differs from its exact pin');
  }
  return resolved;
}

function failureWitness(error, phase) {
  const code = SAFE_CODE.test(error?.code ?? '') ? error.code : 'untyped_failure';
  return domainDigest('APC-NO-AUTH-READ-R3-FAILURE-WITNESS-V1', { phase, code });
}

function checkedExecutionInput(value) {
  return exact(value, [
    'actionProposal', 'candidateResolutionAdmission', 'captureChain',
    'controllerProgram', 'effectClassificationAdmission', 'expectedPins',
    'goalContract', 'runtimeBinding', 'semanticScoreSpec', 'verifierPlanAdmission',
  ], 'source-owned execution input');
}

function checkedSourceRuntime(value, executionInput) {
  const source = exact(value, [
    'runtimeSourcePath', 'runtimeSourceSha256', 'schema', 'verifierSourcePath',
    'verifierSourceSha256',
  ], 'fixed source runtime');
  const runtimeSourceSha256 = digest(source.runtimeSourceSha256, 'runtimeSourceSha256');
  const runtimeSourcePath = checkedRuntimeSource(
    source.runtimeSourcePath, runtimeSourceSha256,
  );
  const verifierSourceSha256 = digest(
    source.verifierSourceSha256, 'verifierSourceSha256',
  );
  const verifierSourcePath = checkedRuntimeSource(
    source.verifierSourcePath, verifierSourceSha256,
  );
  const binding = executionInput.runtimeBinding;
  if (source.schema !== R3_SOURCE_RUNTIME_CONFIGURATION_SCHEMA
    || runtimeSourcePath !== CANONICAL_SOURCE_PATH
    || verifierSourcePath !== CANONICAL_VERIFIER_PATH
    || runtimeSourceSha256 !== binding.browserKernelRuntimeSha256
    || runtimeSourceSha256 !== binding.captureAdapterSha256
    || runtimeSourceSha256 !== binding.actionAdapterSha256
    || runtimeSourceSha256 !== binding.teardownAdapterSha256
    || verifierSourceSha256 !== executionInput.verifierPlanAdmission.sourceBinarySha256) {
    fail('r3_source_owned_runtime_pin_mismatch',
      'fixed source runtime differs from the exact admitted runtime and adapter pins');
  }
  return frozen({
    schema: source.schema,
    runtimeSourcePath,
    runtimeSourceSha256,
    verifierSourcePath,
    verifierSourceSha256,
  });
}

function publicResult(journalApi, attemptId) {
  const run = journalApi.read(attemptId);
  if (!run) fail('r3_source_owned_state_corrupt', 'source-owned result lacks its durable run');
  return frozen({
    schema: R3_SOURCE_OWNED_RESULT_SCHEMA,
    attemptId,
    claimRootSha256: run.claimRootSha256,
    phase: run.phase,
    dispatchCount: run.dispatchCount,
    closureStatus: run.closureStatus,
    teardownSha256: run.teardownSha256,
    verificationReceiptSha256: run.phase === 'verified'
      ? run.verificationReceiptSha256 : null,
    automaticRedispatch: false,
    publicSyntheticOnly: true,
    nativeContainmentProven: false,
    canonicalR3Evidence: false,
    candidateOnly: true,
    grantsAuthority: false,
    browserAuthority: false,
  });
}

function fixedSyntheticPostActionObservation(executionInput, beforeCapture) {
  const observation = JSON.parse(canonicalJson(beforeCapture.observation));
  const processPredicates = executionInput.goalContract.processPredicates;
  const outcomePredicates = executionInput.goalContract.outcomePredicates;
  if (processPredicates.length !== 1 || outcomePredicates.length !== 1
    || processPredicates[0].subjectSha256 !== sha256('report opened')
    || outcomePredicates[0].subjectSha256 !== sha256('report visible')
    || observation.contexts.length !== 1 || observation.targets.length !== 1
    || observation.targets[0].sourceNodeId !== 'report-link') {
    fail('r3_source_owned_synthetic_contract_invalid',
      'fixed synthetic source owner only implements its exact public report contract');
  }
  observation.observationEpoch += 1;
  observation.viewGeneration += 1;
  observation.contexts[0].documentGeneration += 1;
  observation.contexts[0].url = new URL('/report', executionInput.runtimeBinding.targetOrigin).href;
  observation.targets[0].goalSubjects = ['report opened', 'report visible'];
  observation.deltas = [{
    deltaId: `delta-${observation.observationEpoch}`,
    kind: 'document_changed',
    contextId: observation.contexts[0].contextId,
    beforeViewGeneration: beforeCapture.viewGeneration,
    afterViewGeneration: observation.viewGeneration,
  }];
  return observation;
}

function captureAttestation({ executionInput, beforeCapture, capturedAtMs }) {
  const runtime = executionInput.runtimeBinding;
  const observation = fixedSyntheticPostActionObservation(executionInput, beforeCapture);
  const runtimeBindingSha256 = r3RuntimeBindingDigest(runtime);
  const sourceEvidenceSha256 = r3ObservationSourceDigest({
    observation, runtimeBindingSha256,
    sessionNonceSha256: runtime.sessionNonceSha256,
  });
  observation.sourceProvenanceSha256 = sourceEvidenceSha256;
  const expiresAtMs = Math.min(runtime.expiresAtMs, capturedAtMs + 8_000);
  const previousCaptureSha256 = r3CaptureAdmissionDigest(beforeCapture);
  const captureEvidenceSha256 = r3CaptureEventEvidenceDigest({
    runtimeBindingSha256,
    sessionNonceSha256: runtime.sessionNonceSha256,
    captureClass: 'state_observation',
    captureSequence: beforeCapture.captureSequence + 1,
    previousCaptureSha256,
    capturedAtMs,
    expiresAtMs,
    sourceEvidenceSha256,
    renderedObservationSha256: renderedStateObservationDigest(observation),
  });
  return {
    schema: R3_CAPTURE_ATTESTATION_SCHEMA,
    runtimeBindingSha256,
    sessionNonceSha256: runtime.sessionNonceSha256,
    captureClass: 'state_observation',
    captureEvidenceSha256,
    captureSequence: beforeCapture.captureSequence + 1,
    previousCaptureSha256,
    capturedAtMs,
    expiresAtMs,
    sourceEvidenceSha256,
    observation,
    credentialValueExposed: false,
    privateValueExposed: false,
    sessionStateImported: false,
    storageStateRead: false,
    rawDomPersisted: false,
    rawAccessibilityTreePersisted: false,
    screenshotPersisted: false,
    tracePersisted: false,
    harPersisted: false,
    candidateOnly: true,
    grantsAuthority: false,
    browserAuthority: false,
  };
}

function teardownAdmission({ executionInput, lastCapture, closedAtMs }) {
  const runtime = executionInput.runtimeBinding;
  return admitR3Teardown({
    schema: R3_TEARDOWN_ATTESTATION_SCHEMA,
    runtimeBindingSha256: r3RuntimeBindingDigest(runtime),
    sessionNonceSha256: runtime.sessionNonceSha256,
    lastCaptureSha256: r3CaptureAdmissionDigest(lastCapture),
    closedAtMs,
    browserProcessTerminated: true,
    contextTerminated: true,
    networkConnectionsClosed: true,
    profileArtifactsRemoved: true,
    temporaryArtifactsRemoved: true,
    outstandingOperationCount: 0,
    rawArtifactsPersisted: false,
    candidateOnly: true,
    grantsAuthority: false,
    browserAuthority: false,
  }, {
    expectedPins: executionInput.expectedPins,
    goalContract: executionInput.goalContract,
    runtimeBinding: runtime,
    lastCaptureAdmission: lastCapture,
    nowMs: closedAtMs,
  });
}

function terminalFailureClass(durablePhase, failurePhase) {
  if (failurePhase === 'owner_loss') {
    return durablePhase === 'dispatching'
      ? { nextPhase: 'unknown_outcome', failureClass: 'lost_ipc' }
      : { nextPhase: 'failed', failureClass: 'owner_lost' };
  }
  if (durablePhase === 'dispatching') {
    return { nextPhase: 'unknown_outcome', failureClass: 'lost_ipc' };
  }
  if (durablePhase === 'response_recorded') {
    return { nextPhase: 'failed', failureClass: failurePhase === 'independent_verification'
      ? 'verification_failure' : 'publication_failure' };
  }
  return { nextPhase: 'failed', failureClass: 'owner_lost' };
}

class SourceOwnedBrowserSupervisorClient {
  #child = null;
  #cleanupNonceSha256;
  #exitPromise = null;
  #messages = [];
  #runtimeIdentitySha256;
  #waiters = [];

  constructor({ cleanupNonceSha256, runtimeIdentitySha256 }) {
    this.#cleanupNonceSha256 = digest(cleanupNonceSha256, 'cleanupNonceSha256');
    this.#runtimeIdentitySha256 = digest(runtimeIdentitySha256, 'runtimeIdentitySha256');
  }

  #accept(message) {
    const index = this.#waiters.findIndex(waiter => waiter.predicate(message));
    if (index < 0) {
      this.#messages.push(message);
      return;
    }
    const [waiter] = this.#waiters.splice(index, 1);
    SOURCE_CLEAR_TIMEOUT(waiter.timeout);
    waiter.resolve(message);
  }

  #waitFor(predicate, timeoutMs) {
    const queuedIndex = this.#messages.findIndex(predicate);
    if (queuedIndex >= 0) return Promise.resolve(this.#messages.splice(queuedIndex, 1)[0]);
    return new Promise((resolve, reject) => {
      const waiter = { predicate, resolve, reject, timeout: null };
      waiter.timeout = SOURCE_SET_TIMEOUT(() => {
        const index = this.#waiters.indexOf(waiter);
        if (index >= 0) this.#waiters.splice(index, 1);
        reject(new NoAuthReadR3SourceOwnedExecutorError(
          'r3_source_owned_supervisor_timeout',
          'the Browser Kernel supervisor did not answer before its deadline',
        ));
      }, timeoutMs);
      this.#waiters.push(waiter);
    });
  }

  #send(message) {
    if (!this.#child?.connected) {
      return Promise.reject(new NoAuthReadR3SourceOwnedExecutorError(
        'r3_source_owned_supervisor_disconnected',
        'the Browser Kernel supervisor IPC channel is closed',
      ));
    }
    return new Promise((resolve, reject) => {
      this.#child.send(message, error => {
        if (error) reject(error);
        else resolve();
      });
    });
  }

  async start() {
    if (sha256(readFileSync(CANONICAL_BROWSER_SUPERVISOR_PATH))
      !== PINNED_BROWSER_SUPERVISOR_SOURCE_SHA256) {
      fail('r3_source_owned_supervisor_source_invalid',
        'the Browser Kernel supervisor differs from its source-owner pin');
    }
    const paths = pinnedLoopbackSupervisorPaths(this.#runtimeIdentitySha256);
    if (existsSync(paths.launchMarkerPath) || existsSync(paths.processMarkerPath)
      || existsSync(paths.cleanupReceiptPath) || existsSync(paths.temporaryRoot)) {
      fail('r3_source_owned_supervisor_state_consumed',
        'the Browser Kernel supervisor identity already has durable state');
    }
    const account = userInfo();
    this.#child = fork(CANONICAL_BROWSER_SUPERVISOR_PATH, [], {
      cwd: SOURCE_PROCESS_CWD,
      execPath: process.execPath,
      env: {
        HOME: account.homedir,
        USER: account.username,
        LOGNAME: account.username,
        PATH: '/usr/bin:/bin:/usr/sbin:/sbin',
        LANG: 'C',
        LC_ALL: 'C',
        TMPDIR: '/tmp',
      },
      stdio: ['ignore', 'ignore', 'ignore', 'ipc'],
      serialization: 'json',
    });
    this.#child.on('message', message => this.#accept(message));
    this.#exitPromise = new Promise(resolve => {
      this.#child.once('exit', (code, signal) => resolve({ code, signal }));
    });
    const responsePromise = this.#waitFor(message => new Set([
      'apc-no-auth-read-r3-browser-supervisor-ready.v1',
      'apc-no-auth-read-r3-browser-supervisor-failure.v1',
    ]).has(message?.schema), 20_000);
    try {
      await settleWithin(this.#send({
        schema: 'apc-no-auth-read-r3-browser-supervisor-init.v1',
        runtimeIdentitySha256: this.#runtimeIdentitySha256,
        cleanupNonceSha256: this.#cleanupNonceSha256,
        supervisorSourceSha256: PINNED_BROWSER_SUPERVISOR_SOURCE_SHA256,
      }), 1_000, 'r3_source_owned_supervisor_timeout',
      'the Browser Kernel supervisor init send timed out');
    } catch (error) {
      responsePromise.catch(() => {});
      throw error;
    }
    const response = await responsePromise;
    if (response.schema === 'apc-no-auth-read-r3-browser-supervisor-failure.v1') {
      fail('r3_source_owned_supervisor_launch_failed',
        'the Browser Kernel supervisor failed before readiness');
    }
    exact(response, [
      'browserAuthority', 'candidateOnly', 'cleanupNonceSha256', 'endpoint',
      'grantsAuthority', 'profileArtifactCount', 'runtimeIdentitySha256',
      'schema', 'supervisorSourceSha256',
    ], 'browser supervisor ready message');
    let endpoint;
    try { endpoint = new URL(response.endpoint); } catch {}
    if (response.runtimeIdentitySha256 !== this.#runtimeIdentitySha256
      || response.cleanupNonceSha256 !== this.#cleanupNonceSha256
      || response.supervisorSourceSha256 !== PINNED_BROWSER_SUPERVISOR_SOURCE_SHA256
      || !Number.isSafeInteger(response.profileArtifactCount)
      || response.profileArtifactCount < 1
      || endpoint?.protocol !== 'ws:' || endpoint.hostname !== '127.0.0.1'
      || endpoint.username !== '' || endpoint.password !== ''
      || response.candidateOnly !== true || response.grantsAuthority !== false
      || response.browserAuthority !== false) {
      fail('r3_source_owned_supervisor_ready_invalid',
        'the Browser Kernel supervisor readiness proof is malformed or widened');
    }
    return frozen({ endpoint: endpoint.href, profileArtifactCount: response.profileArtifactCount });
  }

  async #waitForDurableCleanup(timeoutMs) {
    const attempts = Math.ceil(timeoutMs / 50) + 1;
    for (let index = 0; index < attempts; index += 1) {
      const receipt = checkedSupervisorCleanupReceipt(
        this.#runtimeIdentitySha256, this.#cleanupNonceSha256,
      );
      if (receipt !== null) return receipt;
      await new Promise(resolve => SOURCE_SET_TIMEOUT(resolve, 50));
    }
    fail('r3_source_owned_supervisor_cleanup_timeout',
      'the Browser Kernel supervisor did not publish durable cleanup');
  }

  async shutdown() {
    if (this.#child === null) {
      return frozen({ receipt: null, supervisorProcessExited: false });
    }
    if (this.#child.connected) {
      try {
        await settleWithin(this.#send({
          schema: 'apc-no-auth-read-r3-browser-supervisor-shutdown.v1',
        }), 1_000, 'r3_source_owned_supervisor_timeout',
        'the Browser Kernel supervisor shutdown send timed out');
      } catch {}
    }
    try {
      await this.#waitFor(message =>
        message?.schema === 'apc-no-auth-read-r3-browser-supervisor-cleanup-message.v1',
      12_000);
    } catch {
      if (this.#child.connected) {
        try { this.#child.disconnect(); } catch {}
      }
    }
    const receipt = await this.#waitForDurableCleanup(12_000);
    if (this.#child.connected) {
      try { this.#child.disconnect(); } catch {}
    }
    let supervisorProcessExited = false;
    try {
      await settleWithin(this.#exitPromise, 3_000,
        'r3_source_owned_supervisor_exit_timeout',
        'the Browser Kernel supervisor process did not exit after cleanup');
      supervisorProcessExited = true;
    } catch {}
    this.#child = null;
    return frozen({ receipt, supervisorProcessExited });
  }
}

class SourceOwnedPinnedLoopbackBrowserKernel {
  #browser = null;
  #context = null;
  #controls = new Map();
  #documentGeneration = 0;
  #evidenceDescriptors;
  #executablePath;
  #lastFingerprint = null;
  #origin;
  #page = null;
  #runtimeBinding;
  #supervisor;
  #viewGeneration = 0;
  actionCount = 0;
  blockedRequestCount = 0;
  observedRequestCount = 0;

  constructor({ cleanupNonceSha256, executablePath, goalContract, origin,
    runtimeBinding, runtimeIdentitySha256 }) {
    this.#evidenceDescriptors = goalEvidenceDescriptors(goalContract);
    this.#executablePath = executablePath;
    this.#origin = origin;
    this.#runtimeBinding = runtimeBinding;
    this.#supervisor = new SourceOwnedBrowserSupervisorClient({
      cleanupNonceSha256, runtimeIdentitySha256,
    });
  }

  async start({ expectedBrowserSha256, expectedBrowserVersion,
    expectedPlaywrightTreeSha256, expectedPlaywrightVersion }) {
    if (!path.isAbsolute(this.#executablePath)
      || lstatSync(this.#executablePath).isSymbolicLink()
      || !statSync(this.#executablePath).isFile()
      || sha256(readFileSync(this.#executablePath)) !== expectedBrowserSha256) {
      fail('r3_source_owned_browser_invalid', 'the browser executable differs from its exact pin');
    }
    const packageJson = JSON.parse(readFileSync(PLAYWRIGHT_PACKAGE_PATH, 'utf8'));
    if (packageJson.version !== expectedPlaywrightVersion
      || directoryTreeSha256(PLAYWRIGHT_PACKAGE_ROOT) !== expectedPlaywrightTreeSha256) {
      fail('r3_source_owned_playwright_invalid',
        'the installed Playwright source tree differs from its exact pin');
    }
    const { chromium } = await import('playwright-core');
    const supervisorReady = await this.#supervisor.start();
    this.#browser = await settleWithin(
      chromium.connect(supervisorReady.endpoint, { timeout: 5_000 }),
      6_000, 'r3_source_owned_supervisor_connect_timeout',
      'the Browser Kernel did not connect to its source-owned supervisor',
    );
    if (this.#browser.version() !== expectedBrowserVersion) {
      fail('r3_source_owned_browser_invalid', 'the running browser version differs from its pin');
    }
    this.#context = await this.#browser.newContext({
      acceptDownloads: false,
      serviceWorkers: 'block',
      locale: 'en-US',
      timezoneId: 'UTC',
      colorScheme: 'no-preference',
      reducedMotion: 'reduce',
    });
    await this.#context.route('**/*', async route => {
      const request = route.request();
      let parsed;
      try { parsed = new URL(request.url()); } catch {}
      const allowed = parsed?.origin === this.#origin
        && parsed.username === '' && parsed.password === '' && parsed.search === ''
        && ['GET', 'HEAD'].includes(request.method());
      if (!allowed) {
        this.blockedRequestCount += 1;
        await route.abort('blockedbyclient');
        return;
      }
      this.observedRequestCount += 1;
      await route.continue();
    });
    if (typeof this.#context.routeWebSocket === 'function') {
      await this.#context.routeWebSocket('**/*', socket => {
        this.blockedRequestCount += 1;
        socket.close();
      });
    }
    this.#page = await this.#context.newPage();
    this.#page.on('framenavigated', frame => {
      if (frame === this.#page.mainFrame()) this.#documentGeneration += 1;
    });
    await this.#page.goto(`${this.#origin}/`, { waitUntil: 'domcontentloaded' });
  }

  async #disposeControls() {
    const handles = [...this.#controls.values()].map(binding => binding.handle);
    this.#controls.clear();
    await Promise.all(handles.map(async handle => {
      try {
        await settleWithin(handle.dispose(), 1_000,
          'r3_source_owned_browser_handle_close_timeout',
          'a Browser Kernel element handle did not close before its deadline');
      } catch {}
    }));
  }

  async capture() {
    await this.#disposeControls();
    const handles = await this.#page.locator(INTERACTIVE_SELECTOR).elementHandles();
    const semanticState = await this.#page.evaluate(descriptors => {
      const normalize = value => `${value ?? ''}`.replace(/\s+/gu, ' ').trim();
      const visible = element => {
        const style = getComputedStyle(element);
        const rect = element.getBoundingClientRect();
        return style.display !== 'none' && style.visibility !== 'hidden'
          && rect.width > 0 && rect.height > 0;
      };
      const tokens = value => new Set(normalize(value).toLocaleLowerCase('en-US')
        .match(/[\p{L}\p{N}]+/gu) ?? []);
      const evidenceElements = [...document.querySelectorAll(
        'h1,h2,h3,h4,h5,h6,[role="heading"],dt,dd,p,li,article,section',
      )].filter(element => visible(element)
        && !element.matches('a,button,[role="link"],[role="button"]')
        && !element.closest('a,button,[role="link"],[role="button"]'));
      const evidenceTokenSets = evidenceElements.map(element => tokens(element.textContent));
      const subjects = descriptors.filter(descriptor => descriptor.terms.length > 0
        && evidenceTokenSets.some(set => descriptor.terms.every(term => set.has(term))))
        .map(descriptor => descriptor.subject).sort();
      return { url: location.href, subjects };
    }, this.#evidenceDescriptors);
    const nodes = [];
    for (const [index, handle] of handles.entries()) {
      const node = await handle.evaluate((element, input) => {
        const normalize = value => `${value ?? ''}`.replace(/\s+/gu, ' ').trim();
        const style = getComputedStyle(element);
        const rect = element.getBoundingClientRect();
        const isVisible = style.display !== 'none' && style.visibility !== 'hidden'
          && rect.width > 0 && rect.height > 0;
        const disabled = Boolean(element.disabled
          || element.getAttribute('aria-disabled') === 'true');
        const role = element.getAttribute('role')
          || (element.tagName === 'A' ? 'link' : 'button');
        const accessibleName = normalize(element.getAttribute('aria-label')
          || element.getAttribute('title') || element.textContent);
        const href = element instanceof HTMLAnchorElement ? element.href : null;
        return {
          sourceNodeId: `node-${input.index + 1}`,
          role,
          accessibleName,
          localText: normalize(element.textContent),
          href,
          isVisible,
          disabled,
        };
      }, { index });
      nodes.push({ ...node, handle });
    }
    const fingerprintCore = {
      url: semanticState.url,
      documentGeneration: this.#documentGeneration,
      subjects: semanticState.subjects,
      nodes: nodes.map(({ handle: _handle, ...node }) => node),
    };
    const fingerprint = domainDigest('APC-R3-BROWSER-SEMANTIC-SNAPSHOT-V2', fingerprintCore);
    if (fingerprint !== this.#lastFingerprint) {
      this.#viewGeneration += 1;
      this.#lastFingerprint = fingerprint;
    }
    const targets = nodes.map(({ handle: _handle, href: _href, ...node }) => ({
        sourceNodeId: node.sourceNodeId,
        contextId: 'ctx-main',
        role: node.role,
        accessibleName: node.accessibleName || null,
        localText: node.localText || null,
        formRelation: null,
        state: [
          ...(node.isVisible ? ['visible'] : []),
          ...(node.disabled ? ['disabled'] : ['enabled']),
        ],
        relationClasses: [], geometryClass: 'inline',
        visibility: node.isVisible ? 'visible' : 'hidden',
        occlusion: node.isVisible ? 'clear' : 'unknown',
        // Role, href, and visibility do not establish listener/form behavior
        // or application effects. This legacy capture has no independent
        // effect producer; its candidates must remain ineligible for a read.
        effectHints: ['unknown'],
        formBehaviorClass: 'unknown',
        networkEffectClass: 'unknown',
        semanticControlClass: node.role === 'link' ? 'navigation_control' : 'generic',
        goalSubjects: node.isVisible ? semanticState.subjects : [],
        observedValues: [],
      }));
    const observation = {
      schema: RENDERED_STATE_OBSERVATION_SCHEMA,
      sourceProvenanceSha256: null,
      observationEpoch: this.#viewGeneration,
      viewGeneration: this.#viewGeneration,
      topLevelContextId: 'ctx-main',
      contexts: [{
        contextId: 'ctx-main', tabId: 'tab-main', parentContextId: null,
        openerContextId: null, openerLineage: [], frameLineage: ['ctx-main'],
        origin: this.#origin, url: semanticState.url,
        documentGeneration: this.#documentGeneration,
      }],
      targets,
      deltas: [{
        deltaId: `delta-${this.#viewGeneration}`,
        kind: this.#documentGeneration > 1 ? 'document_changed' : 'runtime_state_changed',
        contextId: 'ctx-main', beforeViewGeneration: Math.max(0, this.#viewGeneration - 1),
        afterViewGeneration: this.#viewGeneration,
      }],
      pendingNavigationClass: 'none', grantsAuthority: false, browserAuthority: false,
    };
    observation.sourceProvenanceSha256 = r3ObservationSourceDigest({
      observation,
      runtimeBindingSha256: r3RuntimeBindingDigest(this.#runtimeBinding),
      sessionNonceSha256: this.#runtimeBinding.sessionNonceSha256,
    });
    for (const [index, { handle, href, ...node }] of nodes.entries()) {
      const target = targets[index];
      const resolverRecipeSha256 = domainDigest(
        'APC-RENDERED-TARGET-RESOLVER-RECIPE-V1', {
          observationSourceSha256: observation.sourceProvenanceSha256,
          contextId: 'ctx-main', sourceNodeId: target.sourceNodeId, role: target.role,
        },
      );
      this.#controls.set(resolverRecipeSha256, {
        handle, fingerprint,
        elementCommitmentSha256: domainDigest('APC-R3-BROWSER-ELEMENT-V1', {
          sourceNodeId: target.sourceNodeId,
          role: node.role, accessibleName: node.accessibleName,
          localText: node.localText, href,
        }),
        expectedElement: {
          role: node.role, accessibleName: node.accessibleName,
          localText: node.localText, href,
        },
      });
    }
    return frozen({ observation, fingerprint });
  }

  async dispatch(resolverRecipeSha256, expectedFingerprint) {
    const binding = this.#controls.get(resolverRecipeSha256);
    if (!binding || binding.fingerprint !== expectedFingerprint) {
      fail('r3_source_owned_browser_target_stale',
        'the source-owned browser target binding is stale or absent');
    }
    const priorUrl = this.#page.url();
    const navigation = this.#page.waitForURL(url => url.href !== priorUrl, {
      waitUntil: 'domcontentloaded', timeout: 5_000,
    });
    const activate = binding.handle.evaluate((element, expected) => {
      const normalize = value => `${value ?? ''}`.replace(/\s+/gu, ' ').trim();
      const role = element.getAttribute('role')
        || (element.tagName === 'A' ? 'link' : 'button');
      const current = {
        role,
        accessibleName: normalize(element.getAttribute('aria-label')
          || element.getAttribute('title') || element.textContent),
        localText: normalize(element.textContent),
        href: element instanceof HTMLAnchorElement ? element.href : null,
      };
      if (JSON.stringify(current) !== JSON.stringify(expected)) {
        throw new Error('bound browser element changed before dispatch');
      }
      element.click();
    }, binding.expectedElement);
    await Promise.all([navigation, activate]);
    if (this.#page.url() === priorUrl) {
      fail('r3_source_owned_browser_no_progress', 'the read action did not advance document state');
    }
    this.actionCount += 1;
  }

  async close() {
    await this.#disposeControls();
    let contextCloseResolved = this.#context === null;
    let browserCloseResolved = this.#browser === null;
    if (this.#context) {
      try {
        await settleWithin(this.#context.close(), 3_000,
          'r3_source_owned_browser_context_close_timeout',
          'the Browser Kernel context did not close before its deadline');
        contextCloseResolved = true;
      } catch {}
    }
    if (this.#browser) {
      try {
        await settleWithin(this.#browser.close(), 3_000,
          'r3_source_owned_browser_close_timeout',
          'the Browser Kernel connection did not close before its deadline');
        browserCloseResolved = true;
      } catch {}
    }
    this.#context = null;
    this.#browser = null;
    let supervisorShutdown = null;
    try { supervisorShutdown = await this.#supervisor.shutdown(); } catch {}
    const cleanup = supervisorShutdown?.receipt ?? null;
    const processObservationResolved = cleanup?.cleanupStatus === 'clean'
      && cleanup.browserProcessExited && cleanup.browserProcessGroupGone
      && cleanup.browserDescendantProcessesGone
      && cleanup.browserProcessObservationResolved
      && !cleanup.browserProcessIdentityMismatch
      && cleanup.temporaryRootRemoved
      && supervisorShutdown.supervisorProcessExited;
    return frozen({
      browserCloseResolved,
      contextCloseResolved,
      browserProcessTreeGone: processObservationResolved,
      processObservationResolved,
      forcedTerminationCount: cleanup?.browserServerKillInvoked ? 1 : 0,
      processIdentityMismatchCount: cleanup?.browserProcessIdentityMismatch ? 1 : 0,
      profileArtifactCount: cleanup?.profileArtifactCount ?? 0,
      profileArtifactsRemoved: cleanup?.temporaryRootRemoved === true,
      supervisorProcessExited: supervisorShutdown?.supervisorProcessExited === true,
      trackedProcessCount: cleanup?.browserProcessStarted
        ? 1 + cleanup.browserTrackedDescendantCount : 0,
    });
  }
}

function browserCaptureAttestation({ captureClass: captureKind, capturedAtMs,
  observation, previousCapture, runtimeBinding }) {
  const runtimeBindingSha256 = r3RuntimeBindingDigest(runtimeBinding);
  const sourceEvidenceSha256 = r3ObservationSourceDigest({
    observation,
    runtimeBindingSha256,
    sessionNonceSha256: runtimeBinding.sessionNonceSha256,
  });
  observation.sourceProvenanceSha256 = sourceEvidenceSha256;
  const captureSequence = previousCapture === null
    ? 0 : previousCapture.captureSequence + 1;
  const previousCaptureSha256 = previousCapture === null
    ? null : r3CaptureAdmissionDigest(previousCapture);
  const expiresAtMs = Math.min(runtimeBinding.expiresAtMs, capturedAtMs + 8_000);
  return {
    schema: R3_CAPTURE_ATTESTATION_SCHEMA,
    runtimeBindingSha256,
    sessionNonceSha256: runtimeBinding.sessionNonceSha256,
    captureClass: captureKind,
    captureEvidenceSha256: r3CaptureEventEvidenceDigest({
      runtimeBindingSha256,
      sessionNonceSha256: runtimeBinding.sessionNonceSha256,
      captureClass: captureKind,
      captureSequence,
      previousCaptureSha256,
      capturedAtMs,
      expiresAtMs,
      sourceEvidenceSha256,
      renderedObservationSha256: renderedStateObservationDigest(observation),
    }),
    captureSequence,
    previousCaptureSha256,
    capturedAtMs,
    expiresAtMs,
    sourceEvidenceSha256,
    observation,
    credentialValueExposed: false,
    privateValueExposed: false,
    sessionStateImported: false,
    storageStateRead: false,
    rawDomPersisted: false,
    rawAccessibilityTreePersisted: false,
    screenshotPersisted: false,
    tracePersisted: false,
    harPersisted: false,
    candidateOnly: true,
    grantsAuthority: false,
    browserAuthority: false,
  };
}

function localVerifierAcquisitions(plan) {
  return [...plan.processChecks, ...plan.outcomeChecks].flatMap(check => (
    check.clauses.map(clause => ({
      acquisitionSha256: clause.acquisitionSha256,
      verifierFeature: clause.verifierFeature,
      freshnessClass: clause.freshnessClass,
    }))
  )).sort((left, right) => left.acquisitionSha256.localeCompare(right.acquisitionSha256));
}

function buildBrowserSemanticExecution({ goal, captureChain, issuer, runtimeBinding,
  score, expectedPins, nowMs }) {
  const initialCapture = captureChain.at(-1);
  const graph = buildNoAuthReadContextGraph({
    goalContract: goal, observation: initialCapture.observation,
  });
  const ranking = deterministicCandidateRanking({
    goalContract: goal, contextGraph: graph, semanticScoreSpec: score,
  });
  if (ranking.resolutionClass !== 'unique' || ranking.orderedCandidateIds.length !== 1) {
    fail('r3_source_owned_browser_candidate_ambiguous',
      'the Browser Kernel fixture did not produce one unique read candidate');
  }
  const candidate = graph.targets.find(item => item.candidateId === ranking.orderedCandidateIds[0]);
  const subgoal = goal.subgoals[0];
  const processPredicateId = subgoal.processPredicateRefs[0];
  const outcomePredicateId = subgoal.outcomePredicateRefs[0];
  const scoreSha256 = semanticScoreSpecDigest(score, { goalContract: goal });
  const programDraft = {
    schema: 'apc-controller-program.v1',
    programId: '20720720-7207-4207-8207-207207207209',
    goalContractDigest: goalContractDigest(goal),
    subgoalId: subgoal.subgoalId,
    contextScopeSha256: controllerContextScopeDigest({
      goalContract: goal, semanticScoreSpec: score,
    }),
    semanticScoreSpecSha256: scoreSha256,
    verifierPlanSha256: sha256('R3 Browser Kernel verifier plan pending admission'),
    allowedOriginSha256: [renderedOriginSha256(runtimeBinding.targetOrigin)],
    requiredFeatures: GOAL_CONTRACT_REQUIRED_FEATURES,
    entryBlockId: 'block-read', maximumTurns: 1,
    maximumTransitions: 1, staticTransitionBound: 1,
    blocks: [{
      blockId: 'block-read',
      guard: {
        observationClassSha256: contextObservationClassDigest(graph, { goalContract: goal }),
        expectedOriginSha256: renderedOriginSha256(runtimeBinding.targetOrigin),
        expectedFrameLineageSha256: domainDigest('APC-FRAME-LINEAGE-V1', ['ctx-main']),
        expectedFrameDepth: 1,
        minimumObservationEpoch: graph.observationEpoch,
        minimumViewGeneration: graph.viewGeneration,
        freshObservationRequired: true,
        invalidateTargetRegisters: true,
      },
      operations: [{
        operationId: 'query-read', op: 'query_unique',
        scoreSpecSha256: scoreSha256, outputRegister: 'r1',
      }, {
        operationId: 'navigate-read', op: 'navigate', candidateRegister: 'r1',
        expectedProgressPredicateId: processPredicateId, effectClass: 'read',
      }],
      terminal: { kind: 'yield_action', nextBlockIds: [] },
    }],
    grantsAuthority: false, mayDispatch: false, browserAuthority: false,
  };
  const predicateDigest = (kind, predicate) => sha256(
    `APC-GOAL-PREDICATE-V1\0${kind}\0${canonicalJson(predicate)}`,
  );
  const plan = {
    schema: 'apc-verifier-plan.v1',
    planId: '20720720-7207-4207-8207-207207207210', revision: 0,
    parentPlanSha256: null,
    goalContractDigest: goalContractDigest(goal),
    contextBindingSha256: programDraft.contextScopeSha256,
    controllerProgramSha256: controllerProgramBindingDigest(programDraft, {
      goalContract: goal, semanticScoreSpec: score,
    }),
    allowedOriginSha256: [renderedOriginSha256(runtimeBinding.targetOrigin)],
    witnessProfileSha256: sha256('R3 Browser Kernel witness profile pending'),
    processChecks: [{
      predicateId: processPredicateId,
      predicateSha256: predicateDigest('process', goal.processPredicates[0]),
      clauses: [{
        clauseId: 'process-clause', verifierFeature: 'browser_semantic_progress',
        acquisitionSha256: sha256('R3 Browser Kernel fresh semantic progress'),
        freshnessClass: 'fresh_document', minimumEvidenceCount: 1,
      }],
    }],
    outcomeChecks: [{
      predicateId: outcomePredicateId,
      predicateSha256: predicateDigest('outcome', goal.outcomePredicates[0]),
      clauses: [{
        clauseId: 'outcome-clause', verifierFeature: 'application_readback',
        acquisitionSha256: sha256('R3 Browser Kernel post-action application readback'),
        freshnessClass: 'post_action_readback', minimumEvidenceCount: 1,
      }],
    }],
    failureConditions: [{
      conditionId: 'failure-read-refused', verifierFeature: 'browser_semantic_progress',
      conditionSha256: sha256('R3 Browser Kernel read refusal'),
    }],
    unknownConditions: [{
      conditionId: 'unknown-read-outcome', verifierFeature: 'application_readback',
      conditionSha256: sha256('R3 Browser Kernel read outcome unknown'),
    }],
    issuedAtMs: nowMs,
    expiresAtMs: Math.min(runtimeBinding.expiresAtMs, nowMs + 20_000),
    grantsAuthority: false, browserAuthority: false,
  };
  plan.witnessProfileSha256 = verifierPlanWitnessProfileDigest(plan, { goalContract: goal });
  const acquisitions = localVerifierAcquisitions(plan);
  const verifierPlanAdmission = admitControllerVerifierPlan(plan, {
    issuer, goalContract: goal, nowMs,
    supportedVerifierFeatures: ['application_readback', 'browser_semantic_progress'],
    localAcquisitions: acquisitions,
    admittedWitnessProfileSha256: plan.witnessProfileSha256,
    admittedAcquisitionProfileSha256: verifierPlanAcquisitionProfileDigest(acquisitions),
    contextBindingSha256: programDraft.contextScopeSha256,
    controllerProgramSha256: controllerProgramBindingDigest(programDraft, {
      goalContract: goal, semanticScoreSpec: score,
    }),
    accountScopeSha256: null,
    trustedIssuerPublicKeySpkiSha256: issuer.publicKeySpkiSha256,
  });
  const controllerProgram = validateControllerProgram({
    ...programDraft,
    verifierPlanSha256: verifierPlanDigest(plan, { goalContract: goal }),
  }, { goalContract: goal, verifierPlanAdmission, semanticScoreSpec: score });
  const programOptions = { goalContract: goal, verifierPlanAdmission, semanticScoreSpec: score };
  const runIntentSha256 = domainDigest('APC-CONTROLLER-RUN-INTENT-V1', {
    goalContractDigest: goalContractDigest(goal), accountScopeSha256: null,
    contextScopeSha256: controllerProgram.contextScopeSha256,
    subgoalId: controllerProgram.subgoalId,
  });
  const controllerRunAdmission = admitControllerRun({
    schema: CONTROLLER_RUN_ADMISSION_SCHEMA,
    issuerId: issuer.issuerId, sourceBinarySha256: issuer.sourceBinarySha256,
    runId: '20720720-7207-4207-8207-207207207211', runIntentSha256,
    goalContractDigest: goalContractDigest(goal),
    verifierPlanSha256: verifierPlanAdmission.verifierPlanSha256,
    controllerProgramSha256: controllerProgramDigest(controllerProgram, programOptions),
    contextScopeSha256: controllerProgram.contextScopeSha256,
    semanticScoreSpecSha256: scoreSha256,
    initialContextGraphSha256: contextGraphDigest(graph, { goalContract: goal }),
    initialObservationEpoch: graph.observationEpoch,
    initialObservationDigest: graph.observationDigest,
    initialViewGeneration: graph.viewGeneration,
    entryBlockId: controllerProgram.entryBlockId,
    maximumYields: 1, candidateOnly: true,
    grantsAuthority: false, browserAuthority: false,
  }, {
    issuer, goalContract: goal, verifierPlanAdmission,
    initialContextGraph: graph, semanticScoreSpec: score, controllerProgram,
  });
  const candidateDigest = candidateTargetDigest(candidate, {
    contextGraph: graph, goalContract: goal,
  });
  const candidateResolutionAdmission = admitCandidateResolution({
    schema: CANDIDATE_RESOLUTION_ADMISSION_SCHEMA,
    issuerId: issuer.issuerId, sourceBinarySha256: issuer.sourceBinarySha256,
    goalContractDigest: goalContractDigest(goal),
    controllerProgramSha256: controllerProgramDigest(controllerProgram, programOptions),
    controllerRunSha256: controllerRunAdmissionDigest(controllerRunAdmission),
    basicBlockId: 'block-read', queryOperationId: 'query-read', outputRegister: 'r1',
    contextGraphSha256: contextGraphDigest(graph, { goalContract: goal }),
    observationEpoch: graph.observationEpoch, observationDigest: graph.observationDigest,
    viewGeneration: graph.viewGeneration, scoreSpecSha256: scoreSha256,
    scoreEvidenceSha256: ranking.scoreEvidenceSha256,
    orderedCandidateDigests: ranking.orderedCandidateDigests,
    candidateId: candidate.candidateId, candidateDigest,
    uniqueMargin: ranking.uniqueMargin, resolutionClass: 'unique', yieldSequence: 0,
    parentYieldSha256: null, transitionReceiptSha256: null,
    candidateOnly: true, grantsAuthority: false, browserAuthority: false,
  }, {
    issuer, goalContract: goal, verifierPlanAdmission, contextGraph: graph,
    semanticScoreSpec: score, controllerProgram, controllerRunAdmission,
  });
  const classificationEvidenceSha256 = domainDigest(
    'APC-OBSERVED-EFFECT-CLASSIFICATION-V1', {
      contextGraphSha256: contextGraphDigest(graph, { goalContract: goal }),
      candidateDigest,
      candidateSourceProvenanceSha256: candidate.sourceProvenanceSha256,
      formBehaviorClass: candidate.formBehaviorClass,
      networkEffectClass: candidate.networkEffectClass,
      effectHints: candidate.effectHints,
      semanticControlClass: candidate.semanticControlClass,
    },
  );
  const effectClassificationAdmission = admitIndependentEffectClassification({
    schema: EFFECT_CLASSIFICATION_ADMISSION_SCHEMA,
    issuerId: issuer.issuerId, sourceBinarySha256: issuer.sourceBinarySha256,
    controllerProgramSha256: controllerProgramDigest(controllerProgram, programOptions),
    basicBlockId: 'block-read', operationId: 'navigate-read', actionClass: 'navigate',
    contextGraphSha256: contextGraphDigest(graph, { goalContract: goal }),
    candidateId: candidate.candidateId, candidateDigest,
    declaredEffectClass: 'read', formBehaviorClass: candidate.formBehaviorClass,
    networkEffectClass: candidate.networkEffectClass, effectiveEffectClass: 'read',
    classificationEvidenceSha256, grantsAuthority: false, browserAuthority: false,
  }, {
    issuer, goalContract: goal, verifierPlanAdmission, contextGraph: graph,
    semanticScoreSpec: score, controllerProgram, candidateResolutionAdmission,
  });
  const proposalOptions = {
    goalContract: goal, verifierPlanAdmission, contextGraph: graph,
    semanticScoreSpec: score, controllerProgram, candidateResolutionAdmission,
    effectClassificationAdmission,
  };
  const actionProposal = validateActionProposal({
    schema: ACTION_PROPOSAL_SCHEMA,
    proposalId: '20720720-7207-4207-8207-207207207212',
    goalContractDigest: goalContractDigest(goal), subgoalId: subgoal.subgoalId,
    controllerProgramSha256: controllerProgramDigest(controllerProgram, programOptions),
    basicBlockId: 'block-read', operationId: 'navigate-read',
    observationEpoch: graph.observationEpoch, observationDigest: graph.observationDigest,
    viewGeneration: graph.viewGeneration, candidateId: candidate.candidateId,
    candidateDigest,
    candidateResolutionSha256: candidateResolutionAdmissionDigest(
      candidateResolutionAdmission,
    ),
    contextId: candidate.contextId, frameLineage: candidate.frameLineage,
    exactOriginSha256: candidate.exactOriginSha256,
    documentGeneration: candidate.documentGeneration,
    actionClass: 'navigate', publicArgumentRef: null, privateSlotRef: null,
    expectedProgressPredicateId: processPredicateId, effectClass: 'read',
    effectClassificationSha256: effectClassificationAdmissionDigest(
      effectClassificationAdmission,
    ),
    confidenceBand: 'high', reasonCodeSha256: [sha256('unique')],
    candidateOnly: true, grantsAuthority: false, mayDispatch: false, browserAuthority: false,
  }, proposalOptions);
  return {
    executionInput: {
      expectedPins, goalContract: goal, runtimeBinding,
      captureChain, actionProposal, verifierPlanAdmission,
      semanticScoreSpec: score, controllerProgram, candidateResolutionAdmission,
      effectClassificationAdmission,
    },
    graph,
    candidate,
    ranking,
  };
}

export function createNoAuthReadR3PinnedLoopbackBrowserExecutor(...configuration) {
  if (configuration.length !== 0) {
    fail('r3_source_owned_input_forbidden',
      'the pinned loopback Browser Kernel factory accepts no caller configuration');
  }
  const goal = pinnedLoopbackGoalContract();
  const score = pinnedLoopbackSemanticScoreSpec(goal);
  const runtimeSourceSha256 = sha256(readFileSync(CANONICAL_SOURCE_PATH));
  const verifierSourceSha256 = sha256(readFileSync(CANONICAL_VERIFIER_PATH));
  const supervisorSourceSha256 = sha256(readFileSync(CANONICAL_BROWSER_SUPERVISOR_PATH));
  if (supervisorSourceSha256 !== PINNED_BROWSER_SUPERVISOR_SOURCE_SHA256) {
    fail('r3_source_owned_supervisor_source_invalid',
      'the Browser Kernel supervisor differs from its source-owner pin');
  }
  const targetServerSha256 = targetServerSourceSha256();
  const targetManifestSha256 = domainDigest(
    'APC-EXP207-TARGET-ASSET-MANIFEST-V1', noAuthReadR3LocalTargetAssetManifest(),
  );
  const expectedPins = frozen({
    playwrightCoreVersion: PINNED_PLAYWRIGHT_CORE_VERSION,
    playwrightCorePackageSha256: PINNED_PLAYWRIGHT_CORE_TREE_SHA256,
    browserVersion: PINNED_BROWSER_VERSION,
    browserExecutableSha256: PINNED_BROWSER_EXECUTABLE_SHA256,
    browserKernelRuntimeSha256: runtimeSourceSha256,
    captureAdapterSha256: runtimeSourceSha256,
    actionAdapterSha256: runtimeSourceSha256,
    teardownAdapterSha256: runtimeSourceSha256,
    targetServerSha256,
    targetManifestSha256,
  });
  const sourceRuntime = frozen({
    schema: R3_SOURCE_RUNTIME_CONFIGURATION_SCHEMA,
    runtimeSourcePath: CANONICAL_SOURCE_PATH,
    runtimeSourceSha256,
    verifierSourcePath: CANONICAL_VERIFIER_PATH,
    verifierSourceSha256,
  });
  const startedAtMs = checkedNow(SOURCE_NOW);
  const runtimeIdentitySha256 = domainDigest(
    'APC-NO-AUTH-READ-R3-PINNED-LOOPBACK-RUNTIME-IDENTITY-V1', {
      targetOrigin: PINNED_LOOPBACK_TARGET_ORIGIN,
      goalContractDigest: goalContractDigest(goal),
      expectedPins,
    },
  );
  const sessionNonceSha256 = runtimeIdentitySha256;
  const expiresAtMs = startedAtMs + 60_000;
  const runtimeBinding = admitR3RuntimeBinding({
    schema: R3_RUNTIME_BINDING_SCHEMA,
    ...expectedPins,
    targetOrigin: PINNED_LOOPBACK_TARGET_ORIGIN,
    goalContractDigest: goalContractDigest(goal),
    sessionNonceSha256,
    expiresAtMs,
    networkScope: 'numeric_loopback_only', persistentProfile: false,
    importedSessionState: false, credentialCapability: false,
    candidateOnly: true, grantsAuthority: false, browserAuthority: false,
  }, { expectedPins, goalContract: goal, nowMs: startedAtMs });
  let journal = null;
  let journalApi = null;
  const sourceOwnerCapability = issueSourceOwnerCapability();
  const pinnedGoalCore = frozen({
    schema: 'apc-no-auth-read-r3-pinned-source-goal.v1',
    goalContract: goal,
    createdAtMs: startedAtMs,
    expiresAtMs,
  });
  PINNED_SOURCE_OWNER_GOALS.set(sourceOwnerCapability, {
    binding: frozen({
      ...pinnedGoalCore,
      goalBindingSha256: domainDigest(
        'APC-NO-AUTH-READ-R3-PINNED-SOURCE-GOAL-V1', pinnedGoalCore,
      ),
    }),
    lastObservedAtMs: startedAtMs,
    revoked: false,
  });
  const ensureJournal = () => {
    if (journal === null) {
      journal = new AttemptJournal(pinnedLoopbackJournalPath(runtimeIdentitySha256));
      journalApi = bindR3SourceOwnedJournalApi(journal, sourceOwnerCapability);
    }
    return journalApi;
  };
  const ownerNonceSha256 = sha256(randomBytes(32));
  const supervisorCleanupNonceSha256 = sha256(randomBytes(32));
  const keys = generateKeyPairSync('ed25519');
  const issuer = createLocalEvidenceIssuer({
    issuerId: '20720720-7207-4207-8207-207207207213',
    sourceBinarySha256: verifierSourceSha256,
    ...keys,
  });
  let consumed = false;
  let kernel = null;
  let target = null;
  let activeTargetBeforeClose = null;
  let activeTargetCloseReceipt = null;
  let activeClaim = null;
  let activeLastCapture = null;

  async function executeOneBody(...args) {
    if (args.length !== 0) {
      fail('r3_source_owned_input_forbidden',
        'Browser Kernel executeOne accepts no caller-supplied action or runtime operation');
    }
    requirePinnedLoopbackNativeContainmentJoin();
    if (consumed) {
      fail('r3_source_owned_executor_consumed',
        'one source-owned Browser Kernel executor cannot issue another action');
    }
    consumed = true;
    checkedRuntimeSource(sourceRuntime.runtimeSourcePath, sourceRuntime.runtimeSourceSha256);
    checkedRuntimeSource(sourceRuntime.verifierSourcePath, sourceRuntime.verifierSourceSha256);
    acquirePinnedLoopbackRunFence(runtimeIdentitySha256, supervisorCleanupNonceSha256);
    ensureJournal();
    target = await startNoAuthReadR3LocalTarget({ port: PINNED_LOOPBACK_TARGET_PORT });
    if (target.origin !== runtimeBinding.targetOrigin) {
      fail('r3_source_owned_target_origin_mismatch',
        'the source-owned target did not bind its exact pinned loopback authority');
    }
    kernel = new SourceOwnedPinnedLoopbackBrowserKernel({
      cleanupNonceSha256: supervisorCleanupNonceSha256,
      executablePath: PINNED_BROWSER_EXECUTABLE_PATH,
      goalContract: goal,
      origin: runtimeBinding.targetOrigin,
      runtimeBinding,
      runtimeIdentitySha256,
    });
    await kernel.start({
      expectedBrowserSha256: expectedPins.browserExecutableSha256,
      expectedBrowserVersion: expectedPins.browserVersion,
      expectedPlaywrightTreeSha256: expectedPins.playwrightCorePackageSha256,
      expectedPlaywrightVersion: expectedPins.playwrightCoreVersion,
    });
    const rootState = await kernel.capture();
    const rootNow = checkedNow(SOURCE_NOW);
    const rootCapture = admitR3Capture(browserCaptureAttestation({
      captureClass: 'state_observation', capturedAtMs: rootNow,
      observation: structuredClone(rootState.observation), previousCapture: null,
      runtimeBinding,
    }), {
      expectedPins, goalContract: goal, runtimeBinding, nowMs: rootNow,
    });
    activeLastCapture = rootCapture;
    const revalidationState = await kernel.capture();
    const revalidationNow = Math.max(rootNow + 1, checkedNow(SOURCE_NOW));
    const revalidationCapture = admitR3Capture(browserCaptureAttestation({
      captureClass: 'pre_dispatch_revalidation', capturedAtMs: revalidationNow,
      observation: structuredClone(revalidationState.observation),
      previousCapture: rootCapture, runtimeBinding,
    }), {
      expectedPins, goalContract: goal, runtimeBinding,
      previousCaptureAdmission: rootCapture, nowMs: revalidationNow,
    });
    activeLastCapture = revalidationCapture;
    const semantic = buildBrowserSemanticExecution({
      goal, captureChain: [rootCapture, revalidationCapture], issuer,
      runtimeBinding, score, expectedPins, nowMs: revalidationNow,
    });
    const executionInput = semantic.executionInput;
    const derived = deriveR3ReadDispatchPrecondition({
      ...executionInput, nowMs: revalidationNow,
    });
    const { preconditionSha256: _derivedSha256, ...derivedCore } = derived;
    const precondition = admitR3ReadDispatchPrecondition(derivedCore, {
      ...executionInput, nowMs: revalidationNow,
    });
    const runtimeBindingSha256 = r3RuntimeBindingDigest(runtimeBinding);
    const runtimeSourceWitnessSha256 = domainDigest(
      'APC-NO-AUTH-READ-R3-RUNTIME-SOURCE-WITNESS-V1', {
        runtimeSourceSha256,
        runtimeBindingSha256,
        actionAdapterSha256: runtimeBinding.actionAdapterSha256,
        captureAdapterSha256: runtimeBinding.captureAdapterSha256,
        teardownAdapterSha256: runtimeBinding.teardownAdapterSha256,
        verifierSourceSha256,
        sessionNonceSha256: runtimeBinding.sessionNonceSha256,
        preconditionSha256: precondition.preconditionSha256,
        ownerNonceSha256, ownerGeneration: 1,
        expiresAtMs: precondition.expiresAtMs,
      },
    );
    const claim = journalApi.claim({
      actionAdapterSha256: runtimeBinding.actionAdapterSha256,
      precondition, runtimeSourceWitnessSha256,
      sourceOwnership: {
        runtimeBindingSha256, runtimeSourceSha256, ownerNonceSha256,
        ownerGeneration: 1, expiresAtMs: precondition.expiresAtMs,
        lastCaptureSha256: r3CaptureAdmissionDigest(revalidationCapture),
      },
      nowMs: revalidationNow,
    });
    activeClaim = claim;
    const dispatchNow = Math.max(revalidationNow, checkedNow(SOURCE_NOW));
    const dispatchWitnessSha256 = domainDigest(
      'APC-NO-AUTH-READ-R3-DISPATCH-WITNESS-V1', {
        claimRootSha256: claim.claimRootSha256,
        runtimeSourceWitnessSha256,
        actionAdapterSha256: runtimeBinding.actionAdapterSha256,
        actionProposalSha256: precondition.actionProposalSha256,
      },
    );
    journalApi.phase(claim.attemptId, 'dispatching', {
      dispatchWitnessSha256,
    }, dispatchNow);
    await kernel.dispatch(
      semantic.candidate.resolverRecipeSha256, revalidationState.fingerprint,
    );
    const responseNow = Math.max(dispatchNow, checkedNow(SOURCE_NOW));
    const responseWitnessSha256 = domainDigest(
      'APC-NO-AUTH-READ-R3-RESPONSE-WITNESS-V1', {
        claimRootSha256: claim.claimRootSha256,
        dispatchWitnessSha256, respondedAtMs: responseNow,
        schema: R3_ACTION_RESPONSE_SCHEMA,
        actionEvidenceSha256: domainDigest('APC-NO-AUTH-READ-R3-BROWSER-ACTION-V1', {
          claimRootSha256: claim.claimRootSha256,
          candidateDigest: precondition.candidateDigest,
          sourceSequence: 1,
        }),
        responseClass: 'browser_read_transition_observed', sourceSequence: 1,
        exactOriginSha256: renderedOriginSha256(runtimeBinding.targetOrigin),
        candidateDigest: precondition.candidateDigest,
        actionProposalSha256: precondition.actionProposalSha256,
        targetServerSha256: runtimeBinding.targetServerSha256,
        targetManifestSha256: runtimeBinding.targetManifestSha256,
        dispatchCount: 1, privateValueExposed: false,
        rawResponsePersisted: false, candidateOnly: true,
        grantsAuthority: false, browserAuthority: false,
      },
    );
    journalApi.phase(claim.attemptId, 'response_recorded', {
      responseWitnessSha256,
    }, responseNow);
    const afterState = await kernel.capture();
    const captureNow = Math.max(responseNow + 1, checkedNow(SOURCE_NOW));
    const afterCapture = admitR3Capture(browserCaptureAttestation({
      captureClass: 'state_observation', capturedAtMs: captureNow,
      observation: structuredClone(afterState.observation),
      previousCapture: revalidationCapture, runtimeBinding,
    }), {
      expectedPins, goalContract: goal, runtimeBinding,
      previousCaptureAdmission: revalidationCapture, nowMs: captureNow,
    });
    activeLastCapture = afterCapture;
    journalApi.capture(claim.attemptId, {
      lastCaptureSha256: r3CaptureAdmissionDigest(afterCapture),
      nowMs: captureNow,
    });
    const verification = verifyNoAuthReadR3Independently({
      goalContract: goal,
      verifierPlanAdmission: executionInput.verifierPlanAdmission,
      beforeCapture: revalidationCapture, afterCapture,
      actionProposal: executionInput.actionProposal,
      actionProposalSha256: precondition.actionProposalSha256,
      claimRootSha256: claim.claimRootSha256,
      responseWitnessSha256, nowMs: captureNow,
    });
    const teardown = await kernel.close();
    if (!teardown.contextCloseResolved || !teardown.browserCloseResolved
      || !teardown.browserProcessTreeGone || !teardown.processObservationResolved
      || !teardown.supervisorProcessExited
      || teardown.processIdentityMismatchCount !== 0
      || teardown.forcedTerminationCount !== 0
      || teardown.profileArtifactCount < 1 || !teardown.profileArtifactsRemoved) {
      fail('r3_source_owned_browser_teardown_failed',
        'the Browser Kernel did not prove full source-owned teardown');
    }
    activeTargetBeforeClose = target.snapshot();
    if (activeTargetBeforeClose.openConnectionCount !== 0
      || activeTargetBeforeClose.mutationAttemptCount !== 0
      || activeTargetBeforeClose.credentialHeaderAttemptCount !== 0
      || activeTargetBeforeClose.requestBodyAttemptCount !== 0
      || activeTargetBeforeClose.externalTargetCount !== 0
      || activeTargetBeforeClose.routeCounts['/report'] !== 1
      || activeTargetBeforeClose.routeCounts['/wrong-hidden'] !== 0) {
      fail('r3_source_owned_target_receipt_invalid',
        'the source-owned target did not prove the exact bounded read transition');
    }
    activeTargetCloseReceipt = await target.close();
    target = null;
    if (activeTargetCloseReceipt.lifecycle !== 'closed'
      || activeTargetCloseReceipt.openConnectionCount !== 0) {
      fail('r3_source_owned_target_teardown_failed',
        'the source-owned target did not prove full teardown');
    }
    const terminalNow = Math.max(captureNow, checkedNow(SOURCE_NOW));
    const teardownAdmissionValue = admitR3Teardown({
      schema: R3_TEARDOWN_ATTESTATION_SCHEMA,
      runtimeBindingSha256, sessionNonceSha256: runtimeBinding.sessionNonceSha256,
      lastCaptureSha256: r3CaptureAdmissionDigest(afterCapture),
      closedAtMs: terminalNow, browserProcessTerminated: true,
      contextTerminated: true, networkConnectionsClosed: true,
      profileArtifactsRemoved: true, temporaryArtifactsRemoved: true,
      outstandingOperationCount: 0, rawArtifactsPersisted: false,
      candidateOnly: true, grantsAuthority: false, browserAuthority: false,
    }, {
      expectedPins, goalContract: goal, runtimeBinding,
      lastCaptureAdmission: afterCapture, nowMs: terminalNow,
    });
    const outcomeReceiptSha256 = domainDigest(
      'APC-NO-AUTH-READ-R3-SOURCE-OWNED-OUTCOME-V1', {
        claimRootSha256: claim.claimRootSha256,
        responseWitnessSha256,
        postActionCaptureSha256: r3CaptureAdmissionDigest(afterCapture),
        verificationReceiptSha256: verification.verificationReceiptSha256,
        teardownSha256: teardownAdmissionValue.teardownSha256,
      },
    );
    journalApi.terminal(claim.attemptId, {
      nextPhase: 'verified',
      evidence: { outcomeReceiptSha256, verificationReceipt: verification },
      teardownAdmission: teardownAdmissionValue,
      nowMs: terminalNow,
    });
    const durable = journalApi.read(claim.attemptId);
    const attempt = journal.read(claim.attemptId);
    return frozen({
      schema: 'apc-no-auth-read-r3-source-owned-browser-result.v1',
      attemptId: claim.attemptId, phase: durable.phase,
      closureStatus: durable.closureStatus,
      dispatchCount: durable.dispatchCount,
      claimRootSha256: durable.claimRootSha256,
      teardownSha256: durable.teardownSha256,
      verificationReceiptSha256: durable.verificationReceiptSha256,
      beforeContextGraphSha256: verification.beforeContextGraphSha256,
      afterContextGraphSha256: verification.afterContextGraphSha256,
      attemptPhases: attempt.events.map(event => event.phase),
      actionCount: kernel.actionCount,
      blockedRequestCount: kernel.blockedRequestCount,
      observedRequestCount: kernel.observedRequestCount,
      teardown,
      candidateCount: semantic.graph.targets.length,
      uniqueMargin: semantic.ranking.uniqueMargin,
      goalContractSha256: goalContractDigest(goal),
      semanticScoreSpecSha256: semanticScoreSpecDigest(score, { goalContract: goal }),
      runtimeIdentitySha256,
      targetAfterBrowserClose: activeTargetBeforeClose,
      targetAfterClose: activeTargetCloseReceipt,
      playwrightTreeSha256: expectedPins.playwrightCorePackageSha256,
      browserExecutableSha256: expectedPins.browserExecutableSha256,
      runtimeSourceSha256, supervisorSourceSha256, verifierSourceSha256,
      rawPageMaterialPersisted: false,
      credentialValueExposed: false,
      candidateOnly: true, grantsAuthority: false, browserAuthority: false,
    });
  }

  async function executeOne(...args) {
    try {
      return await executeOneBody(...args);
    } catch (error) {
      let closeReceipt = null;
      try { closeReceipt = await kernel?.close(); } catch {}
      try {
        activeTargetBeforeClose ??= target?.snapshot() ?? null;
      } catch {}
      try {
        activeTargetCloseReceipt ??= await target?.close() ?? null;
      } catch {}
      target = null;
      if (activeClaim) {
        try {
          const current = journalApi.read(activeClaim.attemptId);
          if (current && !new Set(['verified', 'failed', 'unknown_outcome']).has(current.phase)) {
            const terminal = terminalFailureClass(current.phase, 'owner_loss');
            const nowMs = checkedNow(SOURCE_NOW);
            let teardownAdmissionValue = null;
            if (activeLastCapture && closeReceipt?.contextCloseResolved
              && closeReceipt.browserCloseResolved
              && closeReceipt.browserProcessTreeGone
              && closeReceipt.processObservationResolved
              && closeReceipt.supervisorProcessExited
              && closeReceipt.processIdentityMismatchCount === 0
              && closeReceipt.profileArtifactCount >= 1
              && closeReceipt.profileArtifactsRemoved
              && activeTargetBeforeClose?.openConnectionCount === 0
              && activeTargetCloseReceipt?.lifecycle === 'closed'
              && activeTargetCloseReceipt.openConnectionCount === 0) {
              teardownAdmissionValue = admitR3Teardown({
                schema: R3_TEARDOWN_ATTESTATION_SCHEMA,
                runtimeBindingSha256: r3RuntimeBindingDigest(runtimeBinding),
                sessionNonceSha256: runtimeBinding.sessionNonceSha256,
                lastCaptureSha256: r3CaptureAdmissionDigest(activeLastCapture),
                closedAtMs: nowMs, browserProcessTerminated: true,
                contextTerminated: true, networkConnectionsClosed: true,
                profileArtifactsRemoved: true, temporaryArtifactsRemoved: true,
                outstandingOperationCount: 0, rawArtifactsPersisted: false,
                candidateOnly: true, grantsAuthority: false, browserAuthority: false,
              }, {
                expectedPins, goalContract: goal, runtimeBinding,
                lastCaptureAdmission: activeLastCapture, nowMs,
              });
            }
            journalApi.terminal(activeClaim.attemptId, {
              nextPhase: terminal.nextPhase,
              evidence: {
                failureClass: terminal.failureClass,
                failureWitnessSha256: failureWitness(error, 'owner_loss'),
              },
              teardownAdmission: teardownAdmissionValue,
              nowMs,
            });
          }
        } catch {}
      }
      throw error;
    }
  }

  function close() {
    if (journalApi !== null) journalApi.close();
  }

  function reconcileOwnerLoss(...args) {
    if (args.length !== 0) {
      fail('r3_source_owned_input_forbidden',
        'pinned Browser Kernel recovery accepts no caller-supplied evidence');
    }
    const fence = readPinnedLoopbackRunFence(runtimeIdentitySha256);
    if (fence === null) {
      return frozen({
        schema: 'apc-no-auth-read-r3-browser-recovery.v1',
        status: 'no_run', recoveredAttemptCount: 0,
        candidateOnly: true, grantsAuthority: false, browserAuthority: false,
      });
    }
    if (processIdentity(fence.ownerPid) === fence.ownerProcessSha256) {
      fail('r3_source_owned_browser_owner_active',
        'the fenced Browser Kernel source owner is still active');
    }
    const supervisorLaunch = checkedSupervisorLaunchMarker(
      runtimeIdentitySha256, fence.cleanupNonceSha256,
    );
    if (supervisorLaunch !== null) {
      const cleanupReceipt = checkedSupervisorCleanupReceipt(
        runtimeIdentitySha256, fence.cleanupNonceSha256,
      );
      if (cleanupReceipt === null) {
        return frozen({
          schema: 'apc-no-auth-read-r3-browser-recovery.v1',
          status: 'cleanup_pending', recoveredAttemptCount: 0,
          candidateOnly: true, grantsAuthority: false, browserAuthority: false,
        });
      }
      if (cleanupReceipt.cleanupStatus !== 'clean') {
        return frozen({
          schema: 'apc-no-auth-read-r3-browser-recovery.v1',
          status: 'cleanup_failed', recoveredAttemptCount: 0,
          candidateOnly: true, grantsAuthority: false, browserAuthority: false,
        });
      }
    }
    ensureJournal();
    const rows = journal.database.prepare(`
      SELECT attempt_id FROM r3_source_owned_read_runs ORDER BY created_ms, attempt_id
    `).all();
    let recoveredAttemptCount = 0;
    const terminalPhases = [];
    for (const row of rows) {
      const current = journalApi.read(row.attempt_id);
      if (!current) {
        fail('r3_source_owned_state_corrupt', 'a fenced Browser Kernel run is missing');
      }
      if (!new Set(['verified', 'failed', 'unknown_outcome']).has(current.phase)) {
        const terminal = terminalFailureClass(current.phase, 'owner_loss');
        journalApi.recover(row.attempt_id, {
          nextPhase: terminal.nextPhase,
          evidence: {
            failureClass: terminal.failureClass,
            failureWitnessSha256: domainDigest(
              'APC-NO-AUTH-READ-R3-PINNED-OWNER-LOSS-V1', {
                runtimeIdentitySha256,
                attemptId: row.attempt_id,
                ownerProcessSha256: fence.ownerProcessSha256,
              },
            ),
          },
          nowMs: Math.max(checkedNow(SOURCE_NOW), current.updatedMs),
        });
        recoveredAttemptCount += 1;
      }
      terminalPhases.push(journalApi.read(row.attempt_id).phase);
    }
    return frozen({
      schema: 'apc-no-auth-read-r3-browser-recovery.v1',
      status: rows.length === 0 ? 'consumed_without_claim' : 'terminal',
      recoveredAttemptCount,
      terminalPhases,
      candidateOnly: true, grantsAuthority: false, browserAuthority: false,
    });
  }

  return frozen({
    schema: 'apc-no-auth-read-r3-pinned-loopback-browser-executor.v1',
    executeOne,
    reconcileOwnerLoss,
    close,
    runtimeIdentitySha256,
    nativeContainmentRequired: true,
    canonicalR3Evidence: false,
    candidateOnly: true,
    grantsAuthority: false,
    browserAuthority: false,
  });
}

export function createNoAuthReadR3SourceOwnedExecutor(configurationValue) {
  const configuration = snapshotConfiguration(configurationValue);
  const executionInput = snapshotExecutionInput(configuration.executionInput);
  const sourceRuntime = checkedSourceRuntime(
    snapshotInertData(configuration.sourceRuntime, 'sourceRuntime'), executionInput,
  );
  const journalPath = sourceOwnedJournalPath(executionInput.runtimeBinding);
  const sourceOwnerCapability = issueSourceOwnerCapability();
  const journal = new AttemptJournal(journalPath);
  const journalApi = bindR3SourceOwnedJournalApi(journal, sourceOwnerCapability);
  const ownerNonceSha256 = sha256(randomBytes(32));
  let consumed = false;
  let actionCalls = 0;
  let captureCalls = 0;
  let teardownCalls = 0;

  function terminalizeFailure(claim, error, phase, lastCapture, fixedNowMs = null) {
    const nowMs = fixedNowMs ?? checkedNow(SOURCE_NOW);
    teardownCalls += 1;
    let teardown = null;
    try {
      teardown = teardownAdmission({
        executionInput, lastCapture, closedAtMs: nowMs,
      });
    } catch {}
    const current = journalApi.read(claim.attemptId);
    const terminal = terminalFailureClass(current.phase, phase);
    journalApi.terminal(claim.attemptId, {
      nextPhase: terminal.nextPhase,
      evidence: {
        failureClass: terminal.failureClass,
        failureWitnessSha256: failureWitness(error, phase),
      },
      teardownAdmission: teardown,
      nowMs,
    });
    return publicResult(journalApi, claim.attemptId);
  }

  async function executeOne(...args) {
    if (args.length !== 0) {
      fail('r3_source_owned_input_forbidden',
        'executeOne accepts no caller-supplied runtime, pins, witnesses, or callbacks');
    }
    if (consumed) {
      fail('r3_source_owned_executor_consumed',
        'one source-owned executor cannot issue another read action');
    }
    consumed = true;
    const claimNow = checkedNow(SOURCE_NOW);
    checkedRuntimeSource(sourceRuntime.runtimeSourcePath, sourceRuntime.runtimeSourceSha256);
    checkedRuntimeSource(sourceRuntime.verifierSourcePath, sourceRuntime.verifierSourceSha256);
    const derived = deriveR3ReadDispatchPrecondition({ ...executionInput, nowMs: claimNow });
    const { preconditionSha256: _derivedSha256, ...derivedCore } = derived;
    const precondition = admitR3ReadDispatchPrecondition(derivedCore, {
      ...executionInput, nowMs: claimNow,
    });
    const runtimeBindingSha256 = r3RuntimeBindingDigest(executionInput.runtimeBinding);
    const runtimeSourceWitnessSha256 = domainDigest(
      'APC-NO-AUTH-READ-R3-RUNTIME-SOURCE-WITNESS-V1', {
        runtimeSourceSha256: sourceRuntime.runtimeSourceSha256,
        runtimeBindingSha256,
        actionAdapterSha256: executionInput.runtimeBinding.actionAdapterSha256,
        captureAdapterSha256: executionInput.runtimeBinding.captureAdapterSha256,
        teardownAdapterSha256: executionInput.runtimeBinding.teardownAdapterSha256,
        verifierSourceSha256: sourceRuntime.verifierSourceSha256,
        sessionNonceSha256: executionInput.runtimeBinding.sessionNonceSha256,
        preconditionSha256: precondition.preconditionSha256,
        ownerNonceSha256,
        ownerGeneration: 1,
        expiresAtMs: precondition.expiresAtMs,
      },
    );
    const beforeCapture = executionInput.captureChain.at(-1);
    const claim = journalApi.claim({
      actionAdapterSha256: executionInput.runtimeBinding.actionAdapterSha256,
      precondition,
      runtimeSourceWitnessSha256,
      sourceOwnership: {
        runtimeBindingSha256,
        runtimeSourceSha256: sourceRuntime.runtimeSourceSha256,
        ownerNonceSha256,
        ownerGeneration: 1,
        expiresAtMs: precondition.expiresAtMs,
        lastCaptureSha256: r3CaptureAdmissionDigest(beforeCapture),
      },
      nowMs: claimNow,
    });
    const dispatchWitnessSha256 = domainDigest(
      'APC-NO-AUTH-READ-R3-DISPATCH-WITNESS-V1', {
        claimRootSha256: claim.claimRootSha256,
        runtimeSourceWitnessSha256,
        actionAdapterSha256: executionInput.runtimeBinding.actionAdapterSha256,
        actionProposalSha256: precondition.actionProposalSha256,
      },
    );
    const dispatchNow = checkedNow(SOURCE_NOW);
    try {
      if (dispatchNow >= precondition.expiresAtMs) {
        fail('r3_source_owned_timeout', 'R3 dispatch began after its admitted expiry');
      }
      journalApi.phase(
        claim.attemptId, 'dispatching', { dispatchWitnessSha256 }, dispatchNow,
      );
    } catch (error) {
      return terminalizeFailure(claim, error, 'before_dispatch', beforeCapture);
    }
    let response;
    try {
      actionCalls += 1;
      response = frozen({
        schema: R3_ACTION_RESPONSE_SCHEMA,
        actionEvidenceSha256: domainDigest(
          'APC-NO-AUTH-READ-R3-FIXED-SYNTHETIC-ACTION-V1', {
            claimRootSha256: claim.claimRootSha256,
            dispatchWitnessSha256,
            sourceSequence: 1,
          },
        ),
        responseClass: 'synthetic_read_transition_observed',
        sourceSequence: 1,
        exactOriginSha256: renderedOriginSha256(executionInput.runtimeBinding.targetOrigin),
        candidateDigest: precondition.candidateDigest,
        actionProposalSha256: precondition.actionProposalSha256,
        targetServerSha256: executionInput.runtimeBinding.targetServerSha256,
        targetManifestSha256: executionInput.runtimeBinding.targetManifestSha256,
        dispatchCount: 1,
        privateValueExposed: false,
        rawResponsePersisted: false,
        candidateOnly: true,
        grantsAuthority: false,
        browserAuthority: false,
      });
    } catch (error) {
      return terminalizeFailure(claim, error, 'action', beforeCapture);
    }
    const responseNow = checkedNow(SOURCE_NOW);
    if (responseNow >= precondition.expiresAtMs) {
      return terminalizeFailure(claim, null, 'response_timeout', beforeCapture);
    }
    const responseWitnessSha256 = domainDigest(
      'APC-NO-AUTH-READ-R3-RESPONSE-WITNESS-V1', {
        claimRootSha256: claim.claimRootSha256,
        dispatchWitnessSha256,
        respondedAtMs: responseNow,
        ...response,
      },
    );
    try {
      journalApi.phase(
        claim.attemptId, 'response_recorded', { responseWitnessSha256 }, responseNow,
      );
    } catch (error) {
      return terminalizeFailure(claim, error, 'response_publication', beforeCapture);
    }
    let afterCapture;
    let verification;
    try {
      const captureNow = checkedNow(SOURCE_NOW);
      if (captureNow >= precondition.expiresAtMs) {
        fail('r3_source_owned_timeout', 'post-action capture began after admitted expiry');
      }
      captureCalls += 1;
      afterCapture = admitR3Capture(captureAttestation({
        executionInput, beforeCapture, capturedAtMs: captureNow,
      }), {
        expectedPins: executionInput.expectedPins,
        goalContract: executionInput.goalContract,
        runtimeBinding: executionInput.runtimeBinding,
        previousCaptureAdmission: beforeCapture,
        nowMs: captureNow,
      });
      journalApi.capture(claim.attemptId, {
        lastCaptureSha256: r3CaptureAdmissionDigest(afterCapture), nowMs: captureNow,
      });
      verification = verifyNoAuthReadR3Independently({
        goalContract: executionInput.goalContract,
        verifierPlanAdmission: executionInput.verifierPlanAdmission,
        beforeCapture,
        afterCapture,
        actionProposal: executionInput.actionProposal,
        actionProposalSha256: precondition.actionProposalSha256,
        claimRootSha256: claim.claimRootSha256,
        responseWitnessSha256,
        nowMs: captureNow,
      });
    } catch (error) {
      return terminalizeFailure(
        claim, error, 'independent_verification', afterCapture ?? beforeCapture,
      );
    }
    const terminalNow = checkedNow(SOURCE_NOW);
    if (terminalNow >= precondition.expiresAtMs) {
      return terminalizeFailure(
        claim, null, 'independent_verification', afterCapture, terminalNow,
      );
    }
    teardownCalls += 1;
    let teardown;
    try {
      teardown = teardownAdmission({
        executionInput, lastCapture: afterCapture, closedAtMs: terminalNow,
      });
    } catch {
      teardown = null;
    }
    if (!teardown) {
      journalApi.terminal(claim.attemptId, {
        nextPhase: 'failed',
        evidence: {
          failureClass: 'teardown_failure',
          failureWitnessSha256: failureWitness(null, 'teardown'),
        },
        teardownAdmission: null,
        nowMs: terminalNow,
      });
      return publicResult(journalApi, claim.attemptId);
    }
    const outcomeReceiptSha256 = domainDigest(
      'APC-NO-AUTH-READ-R3-SOURCE-OWNED-OUTCOME-V1', {
        claimRootSha256: claim.claimRootSha256,
        responseWitnessSha256,
        postActionCaptureSha256: r3CaptureAdmissionDigest(afterCapture),
        verificationReceiptSha256: verification.verificationReceiptSha256,
        teardownSha256: teardown.teardownSha256,
      },
    );
    try {
      journalApi.terminal(claim.attemptId, {
        nextPhase: 'verified',
        evidence: { outcomeReceiptSha256, verificationReceipt: verification },
        teardownAdmission: teardown,
        nowMs: terminalNow,
      });
    } catch (error) {
      const current = journalApi.read(claim.attemptId);
      if (current?.phase !== 'verified') {
        journalApi.terminal(claim.attemptId, {
          nextPhase: 'failed',
          evidence: {
            failureClass: 'publication_failure',
            failureWitnessSha256: failureWitness(error, 'verified_publication'),
          },
          teardownAdmission: teardown,
          nowMs: Math.max(terminalNow, checkedNow(SOURCE_NOW)),
        });
        return publicResult(journalApi, claim.attemptId);
      }
    }
    return publicResult(journalApi, claim.attemptId);
  }

  function reconcileOwnerLoss({ attemptId, failureWitnessSha256, nowMs } = {}) {
    digest(failureWitnessSha256, 'failureWitnessSha256');
    if (!Number.isSafeInteger(nowMs) || nowMs < 0) {
      fail('r3_source_owned_time_invalid', 'owner-loss reconciliation time is invalid');
    }
    const run = journalApi.read(attemptId);
    if (!run) fail('r3_source_owned_state_corrupt', 'owner-loss run is missing');
    if (new Set(['verified', 'failed', 'unknown_outcome']).has(run.phase)) {
      return publicResult(journalApi, attemptId);
    }
    const terminal = terminalFailureClass(run.phase, 'owner_loss');
    journalApi.recover(attemptId, {
      nextPhase: terminal.nextPhase,
      evidence: { failureClass: terminal.failureClass, failureWitnessSha256 },
      nowMs,
    });
    return publicResult(journalApi, attemptId);
  }

  return frozen({
    schema: 'apc-no-auth-read-r3-source-owned-executor.v2',
    executeOne,
    reconcileOwnerLoss,
    close: journalApi.close,
    diagnostics: () => frozen({ actionCalls, captureCalls, teardownCalls }),
    publicSyntheticOnly: true,
    nativeContainmentProven: false,
    canonicalR3Evidence: false,
    candidateOnly: true,
    grantsAuthority: false,
    browserAuthority: false,
  });
}

export function noAuthReadR3SourceOwnedExecutorVersion() {
  return 'r3-source-owned-read-executor-v2';
}
