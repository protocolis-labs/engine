import { commandAnswered, commandOpened } from './after-delivery-slices.mjs';
import { requestPairingsDelivered } from './request-pairing-delivery.mjs';
import { createHash, randomBytes, randomUUID, timingSafeEqual } from 'node:crypto';
import {
  chmodSync,
  closeSync,
  existsSync,
  fchmodSync,
  fsyncSync,
  lstatSync,
  mkdirSync,
  openSync,
  readFileSync,
  readdirSync,
  renameSync,
  rmdirSync,
  unlinkSync,
  writeFileSync,
} from 'node:fs';
import net from 'node:net';
import { homedir } from 'node:os';
import { dirname, join, resolve } from 'node:path';
import { performance } from 'node:perf_hooks';

import {
  AttemptJournal,
  capturedAttemptJournalSourceActionMethods,
  takeAttemptJournalCoordinatorProcessLease,
} from './attempt-journal.mjs';
import {
  AuthenticatedSessionAuthorityExternalizationDriver,
} from './authenticated-session-authority-externalization-driver.mjs';
import {
  AsyncAuthenticatedSessionAuthorityExternalizationDriver,
} from './authenticated-session-authority-async-driver.mjs';
import { validateCheckpointAuthorityKeyring } from './authenticated-session-checkpoint-keyring.mjs';
import { loadOrCreateCapabilitySigner } from './capability-artifact.mjs';
import { createCoordinatorColdFlowManager } from './cold-flow.mjs';
import { createCredentialFreeMediatedSession } from './mediated-session.mjs';
import { OperationGraphLifecycleRunEngine } from './operation-graph-lifecycle-run.mjs';
import { approveRelayRequest, pendingRelayRequests } from './relay-request-approval.mjs';
import { VerifiedActionEngine } from './verified-action-engine.mjs';
import { VerifiedReadEngine } from './verified-read-engine.mjs';
import { ownerRequestPolicyForm } from './request-approval-gate.mjs';
import { checkedRequestContract } from './pure/request-contract.mjs';
import {
  captureStructuredOperationSelection,
  captureStructuredSourceActionOperation,
  captureStructuredSourceReadOperation,
  snapshotStructuredOperationOptions,
} from './structured-operation-selection.mjs';

export const MAX_COORDINATOR_FRAME_BYTES = 1024 * 1024;
const SOCKET_TIMEOUT_MS = 30_000;
const LONG_OPERATION_SOCKET_TIMEOUT_MS = 180_000;
const SESSION_RESULT_MAX_BYTES = 32 * 1024 * 1024;
const SESSION_RESULT_LIFETIME_MS = 5 * 60_000;
const TERMINAL_OWNER_GRACE_MS = 60_000;
const CLOSED_OWNER_GRACE_MS = 250;
const SESSION_RESULT_ROOT_NAME = 'session-results';
const SESSION_RESULT_ID = /^[a-f0-9]{8}-[a-f0-9]{4}-[1-8][a-f0-9]{3}-[89ab][a-f0-9]{3}-[a-f0-9]{12}$/iu;
const SESSION_RESULT_DIRECTORY_NAME = /^[a-f0-9]{64}$/u;
const SESSION_RESULT_FILE_NAME = /^[0-9a-f-]{36}-[0-9a-f-]{36}\.json$/iu;
const SESSION_RESULT_TEMP_FILE_NAME = /^[0-9a-f-]{36}-[0-9a-f-]{36}\.json\.[0-9a-f-]{36}\.tmp$/iu;
const SHA256_HEX = /^[a-f0-9]{64}$/u;
const sha256 = value => createHash('sha256').update(value).digest('hex');

export class JobCoordinatorError extends Error {
  constructor(code, message) {
    super(message);
    this.name = 'JobCoordinatorError';
    this.code = code;
  }
}

export function defaultCoordinatorDirectory() {
  return join(homedir(), '.local', 'state', 'uwc');
}

export function defaultCoordinatorSocketPath() {
  return join(defaultCoordinatorDirectory(), 'coordinator.sock');
}

function errorResponse(error) {
  return {
    schema: 'uwc-coordinator-response.v1',
    ok: false,
    error: {
      reasonCode: typeof error?.code === 'string' ? error.code : 'coordinator_internal_error',
      message: typeof error?.message === 'string' ? error.message : 'coordinator request failed',
    },
  };
}

function successResponse(result) {
  return { schema: 'uwc-coordinator-response.v1', ok: true, result };
}

function writeFrame(socket, value) {
  const bytes = Buffer.from(`${JSON.stringify(value)}\n`, 'utf8');
  if (bytes.length > MAX_COORDINATOR_FRAME_BYTES) {
    socket.end(`${JSON.stringify(errorResponse(new JobCoordinatorError('coordinator_response_too_large', 'coordinator response exceeded its frame budget')))}\n`);
    return;
  }
  socket.end(bytes, error => { commandAnswered(socket); if (!error && value.ok && value.result) requestPairingsDelivered(value.result); });
}

async function probeSocket(socketPath, timeoutMs = 500) {
  try {
    const response = await requestCoordinator({ socketPath, command: 'ping', timeoutMs });
    if (response?.schema === 'uwc-coordinator-ping.v1') return true;
  } catch (error) {
    if (error.code === 'ECONNREFUSED') return false;
  }
  throw new JobCoordinatorError('coordinator_socket_owner_unverified',
    'coordinator socket owner could not be verified; its endpoint was preserved');
}

function prepareSocketParent(socketPath) {
  const parent = dirname(socketPath);
  mkdirSync(parent, { recursive: true, mode: 0o700 });
  const parentStat = lstatSync(parent);
  if (!parentStat.isDirectory() || parentStat.isSymbolicLink()
    || (parentStat.mode & 0o777) !== 0o700
    || (typeof process.getuid === 'function' && parentStat.uid !== process.getuid())) {
    throw new JobCoordinatorError(
      'coordinator_parent_unsafe',
      'coordinator parent must be a private owner-only directory',
    );
  }
}

async function prepareSocket(socketPath) {
  prepareSocketParent(socketPath);
  if (!existsSync(socketPath)) return false;
  const before = lstatSync(socketPath);
  if (!before.isSocket()) throw new JobCoordinatorError('coordinator_path_unsafe', 'coordinator path exists and is not a Unix socket');
  if (typeof process.getuid === 'function' && before.uid !== process.getuid()) {
    throw new JobCoordinatorError('coordinator_path_unsafe', 'coordinator socket is owned by another user');
  }
  if (await probeSocket(socketPath)) throw new JobCoordinatorError('coordinator_already_running', 'an APC coordinator is already running');
  const after = lstatSync(socketPath);
  if (!after.isSocket() || after.dev !== before.dev || after.ino !== before.ino) {
    throw new JobCoordinatorError('coordinator_path_changed', 'coordinator socket changed during stale-path validation');
  }
  unlinkSync(socketPath);
  return true;
}

function assertPrivateResultDirectory(directory) {
  const directoryStat = lstatSync(directory);
  if (!directoryStat.isDirectory() || directoryStat.isSymbolicLink()
    || (directoryStat.mode & 0o777) !== 0o700
    || (typeof process.getuid === 'function' && directoryStat.uid !== process.getuid())) {
    throw new JobCoordinatorError(
      'authenticated_session_result_spool_unsafe',
      'authenticated session result spool directory is unsafe',
    );
  }
  return directoryStat;
}

function isPrivateResultFile(stat) {
  return stat.isFile() && !stat.isSymbolicLink() && stat.nlink === 1
    && (stat.mode & 0o777) === 0o600
    && (typeof process.getuid !== 'function' || stat.uid === process.getuid());
}

function removeStablePrivateResultFile(filePath, before) {
  const after = lstatSync(filePath);
  if (!isPrivateResultFile(after) || after.dev !== before.dev || after.ino !== before.ino) {
    throw new JobCoordinatorError(
      'authenticated_session_result_spool_changed',
      'authenticated session result spool changed during cleanup',
    );
  }
  unlinkSync(filePath);
}

function removeEmptyPrivateResultDirectory(directory) {
  if (!existsSync(directory)) return;
  assertPrivateResultDirectory(directory);
  if (readdirSync(directory).length !== 0) return;
  try {
    rmdirSync(directory);
  } catch (error) {
    if (!['ENOENT', 'ENOTEMPTY'].includes(error?.code)) throw error;
  }
}

function syncPrivateResultDirectory(directory) {
  assertPrivateResultDirectory(directory);
  let descriptor = null;
  try {
    if (process.platform === 'win32') return;
    descriptor = openSync(directory, 'r');
    fsyncSync(descriptor);
  } finally {
    if (descriptor !== null) closeSync(descriptor);
  }
}

function verifyPublishedPrivateResult(resultPath, expectedSha256, expectedBytes) {
  const before = lstatSync(resultPath);
  if (!isPrivateResultFile(before) || before.size !== expectedBytes) {
    throw new JobCoordinatorError(
      'authenticated_session_result_spool_conflict',
      'authenticated session result path is not the same private publication',
    );
  }
  const published = readFileSync(resultPath);
  try {
    const after = lstatSync(resultPath);
    if (!isPrivateResultFile(after) || after.dev !== before.dev || after.ino !== before.ino
      || published.length !== expectedBytes || sha256(published) !== expectedSha256) {
      throw new JobCoordinatorError(
        'authenticated_session_result_spool_conflict',
        'authenticated session result path is not the same private publication',
      );
    }
  } finally {
    published.fill(0);
  }
  return before;
}

function inspectPublishedPrivateResult(resultPath) {
  const before = lstatSync(resultPath);
  if (!isPrivateResultFile(before) || before.size <= 0
    || before.size > SESSION_RESULT_MAX_BYTES) {
    throw new JobCoordinatorError(
      'authenticated_session_result_spool_unsafe',
      'authenticated session result publication is unsafe',
    );
  }
  const published = readFileSync(resultPath);
  try {
    const after = lstatSync(resultPath);
    if (!isPrivateResultFile(after) || after.dev !== before.dev || after.ino !== before.ino
      || after.size !== before.size || published.length !== before.size) {
      throw new JobCoordinatorError(
        'authenticated_session_result_spool_changed',
        'authenticated session result publication changed during inspection',
      );
    }
    try {
      JSON.parse(published.toString('utf8'));
    } catch {
      throw new JobCoordinatorError(
        'authenticated_session_result_invalid',
        'authenticated session result publication is not valid JSON',
      );
    }
    return {
      stat: before,
      resultSha256: sha256(published),
      resultBytes: published.length,
    };
  } finally {
    published.fill(0);
  }
}

function publishPrivateResult({ directory, resultPath, bytes, resultSha256 }) {
  mkdirSync(directory, { recursive: true, mode: 0o700 });
  assertPrivateResultDirectory(directory);
  if (existsSync(resultPath)) {
    verifyPublishedPrivateResult(resultPath, resultSha256, bytes.length);
    syncPrivateResultDirectory(directory);
    return { reused: true };
  }

  const temporaryPath = `${resultPath}.${randomUUID()}.tmp`;
  let descriptor = null;
  let claimDescriptor = null;
  let claimStat = null;
  let renamed = false;
  let temporaryStat = null;
  try {
    descriptor = openSync(temporaryPath, 'wx', 0o600);
    fchmodSync(descriptor, 0o600);
    writeFileSync(descriptor, bytes);
    fsyncSync(descriptor);
    closeSync(descriptor);
    descriptor = null;
    temporaryStat = lstatSync(temporaryPath);
    if (!isPrivateResultFile(temporaryStat) || temporaryStat.size !== bytes.length) {
      throw new JobCoordinatorError(
        'authenticated_session_result_spool_unsafe',
        'authenticated session result temporary publication is unsafe',
      );
    }

    // Atomically claim the absent final name. The following rename replaces only this process's
    // empty claim, never an earlier publication. A durable retry adopts an identical result.
    try {
      claimDescriptor = openSync(resultPath, 'wx', 0o600);
    } catch (error) {
      if (error?.code !== 'EEXIST') throw error;
      verifyPublishedPrivateResult(resultPath, resultSha256, bytes.length);
      removeStablePrivateResultFile(temporaryPath, temporaryStat);
      syncPrivateResultDirectory(directory);
      return { reused: true };
    }
    claimStat = lstatSync(resultPath);
    fchmodSync(claimDescriptor, 0o600);
    closeSync(claimDescriptor);
    claimDescriptor = null;
    claimStat = lstatSync(resultPath);
    if (!isPrivateResultFile(claimStat) || claimStat.size !== 0) {
      throw new JobCoordinatorError(
        'authenticated_session_result_spool_unsafe',
        'authenticated session result publication claim is unsafe',
      );
    }
    renameSync(temporaryPath, resultPath);
    renamed = true;
    const publishedStat = lstatSync(resultPath);
    if (!isPrivateResultFile(publishedStat)
      || publishedStat.dev !== temporaryStat.dev || publishedStat.ino !== temporaryStat.ino) {
      throw new JobCoordinatorError(
        'authenticated_session_result_spool_changed',
        'authenticated session result publication changed during atomic rename',
      );
    }
    syncPrivateResultDirectory(directory);
    return { reused: false };
  } catch (error) {
    if (descriptor !== null) {
      try {
        closeSync(descriptor);
      } catch {}
    }
    if (claimDescriptor !== null) {
      try {
        closeSync(claimDescriptor);
      } catch {}
    }
    if (existsSync(temporaryPath)) {
      try {
        const current = lstatSync(temporaryPath);
        if (isPrivateResultFile(current)) removeStablePrivateResultFile(temporaryPath, current);
      } catch {}
    }
    if (!renamed && claimStat && existsSync(resultPath)) {
      try {
        removeStablePrivateResultFile(resultPath, claimStat);
      } catch {}
    }
    if (error instanceof JobCoordinatorError) throw error;
    throw new JobCoordinatorError(
      'authenticated_session_result_spool_failed',
      'authenticated session result could not be published durably',
    );
  }
}

export function sessionResultSpoolRoot(socketPath = defaultCoordinatorSocketPath()) {
  return join(dirname(resolve(socketPath)), SESSION_RESULT_ROOT_NAME);
}

export function sessionResultSpoolDirectory(socketPath = defaultCoordinatorSocketPath()) {
  return join(sessionResultSpoolRoot(socketPath), sha256(resolve(socketPath)));
}

function prepareResultSpoolDirectory(socketPath, {
  discardCurrent = false,
  resultLifetimeMs = SESSION_RESULT_LIFETIME_MS,
} = {}) {
  const root = sessionResultSpoolRoot(socketPath);
  mkdirSync(root, { recursive: true, mode: 0o700 });
  assertPrivateResultDirectory(root);
  const currentDirectory = sessionResultSpoolDirectory(socketPath);
  const rootEntries = readdirSync(root, { withFileTypes: true });
  if (rootEntries.length > 4_096) {
    throw new JobCoordinatorError(
      'authenticated_session_result_spool_scan_limit',
      'authenticated session result spool exceeded its bounded cleanup budget',
    );
  }
  const nowMs = Date.now();
  for (const directoryEntry of rootEntries) {
    if (!SESSION_RESULT_DIRECTORY_NAME.test(directoryEntry.name)
      || !directoryEntry.isDirectory() || directoryEntry.isSymbolicLink()) continue;
    const directory = join(root, directoryEntry.name);
    try {
      assertPrivateResultDirectory(directory);
    } catch {
      continue;
    }
    const entries = readdirSync(directory, { withFileTypes: true });
    if (entries.length > 1_024) {
      throw new JobCoordinatorError(
        'authenticated_session_result_spool_scan_limit',
        'authenticated session result directory exceeded its bounded cleanup budget',
      );
    }
    for (const entry of entries) {
      if ((!SESSION_RESULT_FILE_NAME.test(entry.name)
        && !SESSION_RESULT_TEMP_FILE_NAME.test(entry.name))
        || !entry.isFile() || entry.isSymbolicLink()) continue;
      const filePath = join(directory, entry.name);
      const fileStat = lstatSync(filePath);
      if (!isPrivateResultFile(fileStat)) continue;
      const expired = nowMs >= fileStat.mtimeMs + resultLifetimeMs;
      const interruptedTemporary = discardCurrent && directory === currentDirectory
        && SESSION_RESULT_TEMP_FILE_NAME.test(entry.name);
      const interruptedClaim = SESSION_RESULT_FILE_NAME.test(entry.name)
        && fileStat.size === 0;
      if (interruptedTemporary || interruptedClaim || expired) {
        removeStablePrivateResultFile(filePath, fileStat);
      }
    }
    removeEmptyPrivateResultDirectory(directory);
  }
  if (existsSync(currentDirectory)) assertPrivateResultDirectory(currentDirectory);
  return currentDirectory;
}

function validateCommandFrame(frame) {
  let captured;
  try {
    captured = snapshotStructuredOperationOptions(frame, ['schema', 'command', 'payload']);
  } catch {
    throw new JobCoordinatorError('coordinator_command_invalid', 'coordinator command frame is invalid');
  }
  if (captured.schema !== 'uwc-coordinator-command.v1' || typeof captured.command !== 'string'
    || !captured.payload || typeof captured.payload !== 'object' || Array.isArray(captured.payload)) {
    throw new JobCoordinatorError('coordinator_command_invalid', 'coordinator command frame is invalid');
  }
  return captured;
}

/**
 * This deliberately admits only the outer configuration record.  `store` is
 * an opaque private authority capability, not serializable coordinator state;
 * the async driver validates and captures its native methods only after the
 * coordinator owns its journal.  Keeping the checkpoint keyring out of this
 * record prevents the broker from being mistaken for capsule custody.
 */
function captureAsyncAuthenticatedSessionAuthorityReconciliation(value) {
  let captured;
  try {
    captured = snapshotStructuredOperationOptions(value, [
      'store', 'expectedActorContextSha256',
    ]);
  } catch {
    throw new JobCoordinatorError(
      'authenticated_session_async_authority_configuration_invalid',
      'async authenticated-session authority reconciliation configuration is invalid',
    );
  }
  if (!Object.hasOwn(captured, 'store')
    || !Object.hasOwn(captured, 'expectedActorContextSha256')
    || captured.store === null
    || (typeof captured.store !== 'object' && typeof captured.store !== 'function')
    || !SHA256_HEX.test(captured.expectedActorContextSha256 ?? '')) {
    throw new JobCoordinatorError(
      'authenticated_session_async_authority_configuration_invalid',
      'async authenticated-session authority reconciliation configuration is invalid',
    );
  }
  return Object.freeze({
    store: captured.store,
    expectedActorContextSha256: captured.expectedActorContextSha256,
  });
}

function captureSessionCompilationPayload(value) {
  const payload = snapshotStructuredOperationOptions(value, [
    'operationId', 'flowId', 'url', 'selectedOperationId', 'arguments', 'executeRead',
  ]);
  if (typeof payload.flowId !== 'string' || payload.flowId.length < 1 || payload.flowId.length > 256
    || payload.operationId !== undefined && (typeof payload.operationId !== 'string' || !SESSION_RESULT_ID.test(payload.operationId))
    || payload.url !== undefined && payload.url !== null && typeof payload.url !== 'string') {
    throw new JobCoordinatorError('coordinator_command_invalid', 'structured session compilation identity is invalid');
  }
  const selection = captureStructuredOperationSelection({
    selectedOperationId: payload.selectedOperationId,
    arguments: payload.arguments,
    executeRead: payload.executeRead,
  });
  return Object.freeze({
    operationId: payload.operationId,
    flowId: payload.flowId,
    url: payload.url ?? null,
    selectedOperationId: selection.selectedOperationId,
    arguments: selection.arguments,
    executeRead: selection.executeRead,
  });
}

function captureSessionSourceReadPayload(value) {
  const payload = snapshotStructuredOperationOptions(value, [
    'operationId', 'flowId', 'selectedOperationId', 'arguments', 'acceptedStatuses',
  ]);
  if (typeof payload.flowId !== 'string' || payload.flowId.length < 1 || payload.flowId.length > 256
    || typeof payload.operationId !== 'string' || !SESSION_RESULT_ID.test(payload.operationId)) {
    throw new JobCoordinatorError('coordinator_command_invalid',
      'source read requires one exact session handle and attempt UUID');
  }
  const selection = captureStructuredSourceReadOperation({
    selectedOperationId: payload.selectedOperationId,
    arguments: payload.arguments,
    acceptedStatuses: payload.acceptedStatuses,
  });
  return Object.freeze({
    operationId: payload.operationId,
    flowId: payload.flowId,
    selectedOperationId: selection.selectedOperationId,
    arguments: selection.arguments,
    acceptedStatuses: selection.acceptedStatuses,
  });
}

// Whatever reached the socket: the contract is rebuilt by the one validator, so a form cannot be claimed undeclared.
function checkedContract(value) {
  if (!checkedRequestContract(value) || value.formDeclaredBy === 'policy') throw new JobCoordinatorError('coordinator_command_invalid','request contract is invalid');
  return value;
}

function captureSessionSourceActionPayload(value, action = 'start') {
  const keys=action==='start'
    ? ['flowId','operationId','writeOperationId','writeArguments','readOperationId','readArguments','acceptedReadStatuses','requestContract','entryUrl','policyEligible']
    : ['flowId','operationId',...(action==='approve'?['challenge','yes']:[])];
  const payload=snapshotStructuredOperationOptions(value,keys);
  if (typeof payload.flowId!=='string' || !SESSION_RESULT_ID.test(payload.flowId)
    || typeof payload.operationId!=='string' || !SESSION_RESULT_ID.test(payload.operationId)) {
    throw new JobCoordinatorError('coordinator_command_invalid','source action requires exact session and attempt UUIDs');
  }
  if (action==='approve' && (payload.yes!==true || !/^[a-f0-9]{64}$/u.test(payload.challenge??''))) {
    throw new JobCoordinatorError('coordinator_command_invalid','source action approval requires an exact challenge and explicit yes');
  }
  if (action!=='start') return Object.freeze(payload);
  if (payload.policyEligible !== undefined && typeof payload.policyEligible !== 'boolean') throw new JobCoordinatorError('coordinator_command_invalid', 'invalid policy eligibility');
  const selection=captureStructuredSourceActionOperation(Object.fromEntries(['writeOperationId','writeArguments','readOperationId','readArguments','acceptedReadStatuses'].map(key=>[key,payload[key]])));
  return Object.freeze({flowId:payload.flowId,operationId:payload.operationId,
    writeOperationId:selection.writeOperationId,writeArguments:selection.writeArguments,
    readOperationId:selection.readOperationId,readArguments:selection.readArguments,
    acceptedReadStatuses:selection.acceptedReadStatuses,
    ...(payload.requestContract?{requestContract:checkedContract(payload.requestContract),policyEligible:payload.policyEligible === true,...(payload.entryUrl?{entryUrl:payload.entryUrl}:{})}:{})});
}

export async function startJobCoordinator({
  socketPath = defaultCoordinatorSocketPath(),
  journalPath = join(dirname(socketPath), 'attempts.sqlite'),
  keyPath = join(dirname(socketPath), 'capability-ed25519.json'),
  ownerGeneration = randomUUID(),
  trustedIdempotencyKeyIds = null,
  sessionResultLifetimeMs = SESSION_RESULT_LIFETIME_MS,
  terminalOwnerGraceMs = TERMINAL_OWNER_GRACE_MS,
  checkpointKeyring = null,
  checkpointRestoreLeaseDurationMs = undefined,
  authenticatedSessionAuthorityExternalizationRequired = false,
  asyncAuthenticatedSessionAuthorityReconciliation = null,
  browserKernelProductManager = null,
  browserKernelProductManagerOwned = true,
  createCredentialFreeSession = createCredentialFreeMediatedSession,
} = {}) {
  const absoluteSocket = resolve(socketPath);
  if (Buffer.byteLength(absoluteSocket, 'utf8') > 96) {
    throw new JobCoordinatorError('coordinator_socket_path_long', 'coordinator socket path is too long for portable Unix IPC');
  }
  if (!Number.isSafeInteger(sessionResultLifetimeMs) || sessionResultLifetimeMs <= 0
    || !Number.isSafeInteger(terminalOwnerGraceMs) || terminalOwnerGraceMs <= 0) {
    throw new JobCoordinatorError(
      'authenticated_session_result_lifetime_invalid',
      'authenticated session result and terminal owner lifetimes must be positive integers',
    );
  }
  if (typeof authenticatedSessionAuthorityExternalizationRequired !== 'boolean') {
    throw new JobCoordinatorError(
      'authenticated_session_authority_externalization_option_invalid',
      'authenticated-session authority externalization requirement must be boolean',
    );
  }
  let asyncAuthorityReconciliation = null;
  if (asyncAuthenticatedSessionAuthorityReconciliation !== null) {
    if (authenticatedSessionAuthorityExternalizationRequired !== true) {
      throw new JobCoordinatorError(
        'authenticated_session_async_authority_externalization_required',
        'async authenticated-session authority reconciliation requires externalized authority',
      );
    }
    asyncAuthorityReconciliation = captureAsyncAuthenticatedSessionAuthorityReconciliation(
      asyncAuthenticatedSessionAuthorityReconciliation,
    );
  }
  if (typeof createCredentialFreeSession !== 'function') {
    throw new JobCoordinatorError(
      'credential_free_session_factory_invalid',
      'credential-free session factory must be a function',
    );
  }
  if (authenticatedSessionAuthorityExternalizationRequired) {
    validateCheckpointAuthorityKeyring(checkpointKeyring);
  }
  if (browserKernelProductManager !== null
    && (!browserKernelProductManager || typeof browserKernelProductManager !== 'object'
      || ['start', 'status', 'continueOtp', 'read', 'closeFlow', 'close']
        .some(method => typeof browserKernelProductManager[method] !== 'function'))) {
    throw new JobCoordinatorError(
      'browser_kernel_product_manager_invalid',
      'browser kernel product manager does not implement the private APC owner contract',
    );
  }
  if (typeof browserKernelProductManagerOwned !== 'boolean'
    || browserKernelProductManager === null && browserKernelProductManagerOwned !== true) {
    throw new JobCoordinatorError(
      'browser_kernel_product_manager_ownership_invalid',
      'browser kernel product-manager ownership is invalid',
    );
  }
  // Validate the existing parent before AttemptJournal can create/chmod its
  // own directory. Readiness admission must not repair an unsafe IPC parent.
  prepareSocketParent(absoluteSocket);
  const journal = new AttemptJournal(journalPath, {
    authenticatedSessionAuthorityExternalizationRequired,
    coordinatorProcessOwner: { socketPath: absoluteSocket, ownerGeneration },
  });
  let processLease;
  let resultSpoolDirectory;
  try {
    // The constructor acquires journal-wide ownership before schema migration;
    // hand it directly to this owner before socket, spool, restore, or listen.
    processLease = takeAttemptJournalCoordinatorProcessLease(journal);
    const discardedStaleSocket = await prepareSocket(absoluteSocket);
    resultSpoolDirectory = prepareResultSpoolDirectory(absoluteSocket, {
      discardCurrent: discardedStaleSocket,
      resultLifetimeMs: sessionResultLifetimeMs,
    });
  } catch (error) {
    try { processLease?.release(); } catch {}
    journal.close();
    throw error;
  }
  let authenticatedSessionAuthorityDriver = null;
  let signer;
  try {
    authenticatedSessionAuthorityDriver = asyncAuthorityReconciliation !== null
      ? new AsyncAuthenticatedSessionAuthorityExternalizationDriver({
        journal,
        store: asyncAuthorityReconciliation.store,
        expectedActorContextSha256: asyncAuthorityReconciliation.expectedActorContextSha256,
      })
      : authenticatedSessionAuthorityExternalizationRequired
        ? new AuthenticatedSessionAuthorityExternalizationDriver({
          journal,
          keyring: checkpointKeyring,
        }) : null;
    signer = loadOrCreateCapabilitySigner(keyPath);
  } catch (error) {
    try { processLease.release(); } catch {}
    try {
      journal.close();
    } catch {}
    throw error;
  }
  if (Array.isArray(trustedIdempotencyKeyIds)
    && trustedIdempotencyKeyIds.includes(signer.keyId)) {
    processLease.release();
    journal.close();
    throw new JobCoordinatorError(
      'idempotency_proof_key_role_collision',
      'provider idempotency proof trust must be distinct from APC capability signing',
    );
  }
  let engine;
  try {
    engine = new VerifiedActionEngine({
      journal,
      signer,
      ownerGeneration,
      trustedIdempotencyKeyIds,
    });
  } catch (error) {
    try { processLease.release(); } catch {}
    journal.close();
    throw error;
  }
  let readEngine;
  let lifecycleEngine;
  try {
    readEngine = new VerifiedReadEngine({ journal, signer });
    lifecycleEngine = new OperationGraphLifecycleRunEngine({
      journal,
      signer,
      ownerGeneration,
      allowAuthenticatedAdapterDispatch: false,
      trustedIdempotencyKeyIds,
    });
  } catch (error) {
    try {
      await engine.close();
    } catch {}
    try {
      processLease.release();
    } catch {}
    try {
      journal.close();
    } catch {}
    throw error;
  }
  let warmTerminalHandler = null;
  const resultSpools = new Map();
  let terminalCloseAtMs = null;
  const resultPathFor = (flowId, operationId) => {
    if (!SESSION_RESULT_ID.test(flowId ?? '') || !SESSION_RESULT_ID.test(operationId ?? '')) {
      throw new JobCoordinatorError(
        'authenticated_session_result_identity_invalid',
        'authenticated session result identity is invalid',
      );
    }
    return join(resultSpoolDirectory, `${flowId}-${operationId}.json`);
  };
  const resultReceipt = spool => ({
    schema: 'apc-private-session-result-receipt.v1',
    path: spool.path,
    resultSha256: spool.resultSha256,
    resultBytes: spool.resultBytes,
    expiresAtMs: spool.expiresAtMs,
    mode: '0600',
  });
  const snapshotResultSpool = spool => spool === undefined ? null : Object.freeze({
    path: spool.path,
    resultSha256: spool.resultSha256,
    resultBytes: spool.resultBytes,
    expiresAtMs: spool.expiresAtMs,
  });
  const sameResultSpool = (left, right) => left !== null && right !== null
    && left.path === right.path
    && left.resultSha256 === right.resultSha256
    && left.resultBytes === right.resultBytes
    && left.expiresAtMs === right.expiresAtMs;
  const discardResultSpool = (key) => {
    const record = resultSpools.get(key);
    if (!record) return;
    clearTimeout(record.timer);
    if (existsSync(record.path)) {
      const before = verifyPublishedPrivateResult(
        record.path,
        record.resultSha256,
        record.resultBytes,
      );
      removeStablePrivateResultFile(record.path, before);
      syncPrivateResultDirectory(resultSpoolDirectory);
    }
    resultSpools.delete(key);
    removeEmptyPrivateResultDirectory(resultSpoolDirectory);
  };
  const trackResultSpool = (key, spool) => {
    clearTimeout(resultSpools.get(key)?.timer);
    const timer = setTimeout(() => {
      try {
        discardResultSpool(key);
      } catch {}
    }, Math.max(1, spool.expiresAtMs - Date.now()));
    timer.unref?.();
    const tracked = { ...spool, timer };
    resultSpools.set(key, tracked);
    return tracked;
  };
  const publishSessionResult = ({
    flowId,
    operationId,
    bytes,
    resultSha256,
    resultBytes,
  } = {}) => {
    if (!SESSION_RESULT_ID.test(flowId ?? '') || !SESSION_RESULT_ID.test(operationId ?? '')
      || !Buffer.isBuffer(bytes) || bytes.length === 0
      || bytes.length !== resultBytes || resultBytes > SESSION_RESULT_MAX_BYTES
      || !/^[a-f0-9]{64}$/u.test(resultSha256 ?? '')
      || sha256(bytes) !== resultSha256) {
      throw new JobCoordinatorError(
        'authenticated_session_result_invalid',
        'authenticated session result publication input is invalid',
      );
    }
    const key = `${flowId}:${operationId}`;
    let spool = resultSpools.get(key);
    if (spool && (spool.resultSha256 !== resultSha256
      || spool.resultBytes !== resultBytes)) {
      throw new JobCoordinatorError(
        'authenticated_session_result_spool_conflict',
        'authenticated session operation is already bound to a different result',
      );
    }
    if (spool && (!existsSync(spool.path) || Date.now() >= spool.expiresAtMs)) {
      clearTimeout(spool.timer);
      resultSpools.delete(key);
      spool = null;
    }
    if (spool) {
      verifyPublishedPrivateResult(spool.path, resultSha256, resultBytes);
      return resultReceipt(spool);
    }
    if (terminalCloseAtMs !== null && terminalCloseAtMs <= Date.now()) {
      throw new JobCoordinatorError(
        'authenticated_session_result_owner_closing',
        'authenticated session result owner is already closing',
      );
    }
    const resultPath = resultPathFor(flowId, operationId);
    publishPrivateResult({
      directory: resultSpoolDirectory,
      resultPath,
      bytes,
      resultSha256,
    });
    const nowMs = Date.now();
    if (terminalCloseAtMs !== null && terminalCloseAtMs <= nowMs) {
      throw new JobCoordinatorError(
        'authenticated_session_result_owner_closing',
        'authenticated session result owner closed during publication',
      );
    }
    spool = trackResultSpool(key, {
      path: resultPath,
      resultSha256,
      resultBytes,
      expiresAtMs: Math.min(
        nowMs + sessionResultLifetimeMs,
        terminalCloseAtMs ?? Number.MAX_SAFE_INTEGER,
      ),
    });
    return resultReceipt(spool);
  };
  const adoptSessionResultReceipt = (operation) => {
    const receipt = operation?.resultReceipt;
    if (!receipt) return operation;
    const expectedPath = resultPathFor(operation.sessionHandle, operation.operationId);
    if (receipt.schema !== 'apc-private-session-result-receipt.v1'
      || receipt.path !== expectedPath || receipt.mode !== '0600'
      || !Number.isSafeInteger(receipt.expiresAtMs)
      || receipt.expiresAtMs <= Date.now()
      || !Number.isSafeInteger(receipt.resultBytes) || receipt.resultBytes <= 0
      || receipt.resultBytes > SESSION_RESULT_MAX_BYTES
      || !/^[a-f0-9]{64}$/u.test(receipt.resultSha256 ?? '')) {
      throw new JobCoordinatorError(
        'authenticated_session_result_receipt_invalid',
        'authenticated session result receipt is invalid',
      );
    }
    verifyPublishedPrivateResult(
      receipt.path,
      receipt.resultSha256,
      receipt.resultBytes,
    );
    const key = `${operation.sessionHandle}:${operation.operationId}`;
    const tracked = resultSpools.get(key);
    if (!tracked || tracked.expiresAtMs !== receipt.expiresAtMs
      || tracked.resultSha256 !== receipt.resultSha256) {
      trackResultSpool(key, {
        path: receipt.path,
        resultSha256: receipt.resultSha256,
        resultBytes: receipt.resultBytes,
        expiresAtMs: receipt.expiresAtMs,
      });
    }
    return operation;
  };
  const discardPublishedSessionResult = ({
    flowId,
    operationId,
    resultSha256,
  } = {}) => {
    const key = `${flowId}:${operationId}`;
    const tracked = resultSpools.get(key);
    if (tracked) {
      if (resultSha256 && tracked.resultSha256 !== resultSha256) {
        throw new JobCoordinatorError(
          'authenticated_session_result_ack_mismatch',
          'authenticated session result acknowledgement digest does not match',
        );
      }
      discardResultSpool(key);
      return { status: 'discarded' };
    }
    const resultPath = resultPathFor(flowId, operationId);
    if (!existsSync(resultPath)) return { status: 'already_absent' };
    const inspected = inspectPublishedPrivateResult(resultPath);
    if (resultSha256 && inspected.resultSha256 !== resultSha256) {
      throw new JobCoordinatorError(
        'authenticated_session_result_ack_mismatch',
        'authenticated session result acknowledgement digest does not match',
      );
    }
    removeStablePrivateResultFile(resultPath, inspected.stat);
    syncPrivateResultDirectory(resultSpoolDirectory);
    removeEmptyPrivateResultDirectory(resultSpoolDirectory);
    return { status: 'discarded' };
  };
  const warmResultStore = {
    publish: publishSessionResult,
    discard: discardPublishedSessionResult,
  };
  let coldFlows;
  let closeColdFlowsAfterFailedStartup;
  let drainTerminalSourceActions;
  try {
    const created = createCoordinatorColdFlowManager({
      engine,
      lifecycleEngine,
      readEngine,
      journal,
      ownerGeneration,
      onWarmTerminal: event => warmTerminalHandler?.(event),
      warmResultStore,
      checkpointKeyring,
      ...(authenticatedSessionAuthorityDriver === null
        ? {} : { authenticatedSessionAuthorityDriver }),
      ...(asyncAuthorityReconciliation === null
        ? {} : {
          asyncAuthenticatedSessionAuthorityReconciliation: asyncAuthorityReconciliation,
        }),
      ...(checkpointRestoreLeaseDurationMs === undefined
        ? {} : { checkpointRestoreLeaseDurationMs }),
    });
    coldFlows = created.manager;
    closeColdFlowsAfterFailedStartup = created.closeAfterFailedStartup;
    drainTerminalSourceActions = created.drainTerminalSourceActions;
  } catch (error) {
    for (const cleanup of [
      () => lifecycleEngine.close(),
      () => engine.close(),
    ]) {
      try {
        await cleanup();
      } catch {}
    }
    try { processLease.release(); } catch {}
    try {
      journal.close();
    } catch {}
    throw error;
  }
  const presentSessionOperation = (operation) => {
    if (operation?.schema !== 'apc-authenticated-session-operation.v1'
      || operation.status !== 'complete') return operation;
    if (operation.resultReceipt) return adoptSessionResultReceipt(operation);
    if (operation.result === undefined) return operation;
    let bytes;
    try {
      bytes = Buffer.from(JSON.stringify(operation.result), 'utf8');
    } catch {
      throw new JobCoordinatorError(
        'authenticated_session_result_invalid',
        'authenticated session result is not serializable',
      );
    }
    try {
      if (bytes.length > SESSION_RESULT_MAX_BYTES) {
        return {
          schema: operation.schema,
          operationId: operation.operationId,
          sessionHandle: operation.sessionHandle,
          operationStateSha256: operation.operationStateSha256,
          status: 'failed',
          reasonCode: 'authenticated_session_result_too_large',
          resultBytes: bytes.length,
          dispatched: false,
        };
      }
      const resultSha256 = sha256(bytes);
      const receipt = publishSessionResult({
        flowId: operation.sessionHandle,
        operationId: operation.operationId,
        bytes,
        resultSha256,
        resultBytes: bytes.length,
      });
      const { result: _result, ...summary } = operation;
      return {
        ...summary,
        resultReceipt: receipt,
      };
    } finally {
      bytes.fill(0);
    }
  };
  const discardFlowResultSpools = (flowId) => {
    for (const key of [...resultSpools.keys()]) {
      if (key.startsWith(`${flowId}:`)) discardResultSpool(key);
    }
    if (!existsSync(resultSpoolDirectory)) return;
    for (const entry of readdirSync(resultSpoolDirectory, { withFileTypes: true })) {
      if (!entry.isFile() || entry.isSymbolicLink()
        || !SESSION_RESULT_FILE_NAME.test(entry.name)
        || !entry.name.startsWith(`${flowId}-`)) continue;
      const operationId = entry.name.slice(flowId.length + 1, -'.json'.length);
      discardPublishedSessionResult({ flowId, operationId });
    }
  };
  const relayCapability = randomBytes(32).toString('hex');
  const capabilityPath = `${absoluteSocket}.relay-capability`;
  const relayAuthorized = value => typeof value === 'string' && /^[a-f0-9]{64}$/u.test(value)
    && timingSafeEqual(Buffer.from(value, 'hex'), Buffer.from(relayCapability, 'hex'));
  let closing = false;
  let closeOutcome = null;
  let responseDrainOutcome = null, finishResponseDrain = null;
  let boundSocketIdentity = null;
  let boundCapabilityIdentity = null;
  const cleanupRelayCapability = () => {
    if (!boundCapabilityIdentity) return;
    const current = lstatSync(capabilityPath, { throwIfNoEntry: false });
    if (current?.isFile() && !current.isSymbolicLink() && current.dev === boundCapabilityIdentity.dev
      && current.ino === boundCapabilityIdentity.ino) unlinkSync(capabilityPath);
  };
  const activeSockets = new Set();
  let resolveClosed;
  const closed = new Promise(resolve => { resolveClosed = resolve; });

  const coordinator = {
    socketPath: absoluteSocket,
    ownerGeneration,
    journal,
    signer,
    engine,
    lifecycleEngine,
    readEngine,
    coldFlows,
    browserKernelProductManager,
    terminalTimers: new Set(),
    server: null,
    closed,
    startColdFlow(options) {
      return coldFlows.start(options);
    },
    waitForColdFlow(flowId, timeoutMs) {
      return coldFlows.waitForVisible(flowId, timeoutMs);
    },
    async dispatch(frame) {
      if (closing) {
        throw new JobCoordinatorError(
          'coordinator_closing',
          'coordinator is no longer accepting work',
        );
      }
      frame = validateCommandFrame(frame);
      const payload = frame.payload;
      switch (frame.command) {
        case 'ping':
          return { schema: 'uwc-coordinator-ping.v1', status: 'ready', ownerGeneration };
        case 'job.start': {
          let origin;
          try {
            origin = new URL(payload.url).origin;
          } catch {
            throw new JobCoordinatorError('job_url_invalid', 'job URL is invalid');
          }
          const session = await createCredentialFreeSession(origin, {
            allowLoopbackHttp: payload.conformanceLoopback === true,
          });
          if (closing) {
            try {
              await session.close?.();
            } catch {}
            throw new JobCoordinatorError(
              'coordinator_closing',
              'coordinator is no longer accepting work',
            );
          }
          try {
            engine.registerSession(session);
            return await engine.startJob({
              url: payload.url,
              sessionScopeId: session.sessionScopeId,
              intent: payload.intent,
              arguments: payload.arguments ?? {},
              devManifest: payload.devManifest ?? null,
            });
          } catch (error) {
            try {
              await session.close?.();
            } catch {}
            throw error;
          }
        }
        case 'job.approve':
          if (journal.readSourceSessionActionLinkForJob(payload.jobId)) {
            throw new JobCoordinatorError('source_session_action_owner_required','use the owning session action entrypoint');
          }
          return engine.approveJob({ jobId: payload.jobId, challenge: payload.challenge, yes: payload.yes });
        case 'job.resume':
          if (journal.readSourceSessionActionLinkForJob(payload.jobId)) {
            throw new JobCoordinatorError('source_session_action_owner_required','use the owning session action entrypoint');
          }
          return engine.resumeJob(payload.jobId);
        case 'job.status':
          if (journal.readSourceSessionActionLinkForJob(payload.jobId)) {
            throw new JobCoordinatorError('source_session_action_owner_required','use the owning session action entrypoint');
          }
          return engine.status(payload.jobId);
        case 'auth.status':
          return await coldFlows.status(payload.flowId);
        case 'browser.app.compile': {
          if (browserKernelProductManager === null || typeof browserKernelProductManager.compileApplication !== 'function') {
            throw new JobCoordinatorError('browser_kernel_product_unavailable', 'committed application owner is not installed');
          }
          return browserKernelProductManager.compileApplication(payload);
        }
        case 'browser.auth.start': {
          if (browserKernelProductManager === null) {
            throw new JobCoordinatorError(
              'browser_kernel_product_unavailable',
              'browser kernel product owner is not installed',
            );
          }
          return browserKernelProductManager.start(payload);
        }
        case 'browser.auth.status': {
          if (browserKernelProductManager === null) {
            throw new JobCoordinatorError(
              'browser_kernel_product_unavailable',
              'browser kernel product owner is not installed',
            );
          }
          return browserKernelProductManager.status(payload);
        }
        case 'browser.auth.continue': {
          if (browserKernelProductManager === null) {
            throw new JobCoordinatorError(
              'browser_kernel_product_unavailable',
              'browser kernel product owner is not installed',
            );
          }
          return browserKernelProductManager.continueOtp(payload);
        }
        case 'browser.auth.continue-direct': {
          if (browserKernelProductManager === null
            || typeof browserKernelProductManager.continueOtpDirect !== 'function') {
            throw new JobCoordinatorError(
              'browser_kernel_product_unavailable',
              'browser kernel direct factor input is not installed',
            );
          }
          return browserKernelProductManager.continueOtpDirect(payload);
        }
        case 'browser.auth.select': {
          if (browserKernelProductManager === null) {
            throw new JobCoordinatorError(
              'browser_kernel_product_unavailable',
              'browser kernel product owner is not installed',
            );
          }
          return browserKernelProductManager.selectFactor(payload);
        }
        case 'browser.auth.read': {
          if (browserKernelProductManager === null) {
            throw new JobCoordinatorError(
              'browser_kernel_product_unavailable',
              'browser kernel product owner is not installed',
            );
          }
          return browserKernelProductManager.read(payload);
        }
        case 'browser.auth.discover': {
          if (browserKernelProductManager === null || typeof browserKernelProductManager.discover !== 'function') {
            throw new JobCoordinatorError('browser_kernel_product_unavailable', 'browser kernel discovery is not installed');
          }
          return browserKernelProductManager.discover(payload);
        }
        case 'browser.auth.execute-read': {
          if (browserKernelProductManager === null || typeof browserKernelProductManager.executeApplicationRead !== 'function') {
            throw new JobCoordinatorError('browser_kernel_product_unavailable', 'selected browser kernel reads are not installed');
          }
          return browserKernelProductManager.executeApplicationRead(payload);
        }
        case 'browser.auth.follow': {
          if (browserKernelProductManager === null) {
            throw new JobCoordinatorError(
              'browser_kernel_product_unavailable',
              'browser kernel product owner is not installed',
            );
          }
          return browserKernelProductManager.follow(payload);
        }
        case 'browser.auth.close': {
          if (browserKernelProductManager === null) {
            throw new JobCoordinatorError(
              'browser_kernel_product_unavailable',
              'browser kernel product owner is not installed',
            );
          }
          return browserKernelProductManager.closeFlow(payload);
        }
        case 'session.compile.start': {
          const admitted = captureSessionCompilationPayload(payload);
          // Network JSON is owned and writable. A direct caller may supply a
          // frozen inert payload; never invoke a setter or mutate its handles.
          for (const key of ['selectedOperationId', 'arguments']) {
            const descriptor = Object.getOwnPropertyDescriptor(payload, key);
            if (descriptor?.writable === true) payload[key] = null;
          }
          return presentSessionOperation(await coldFlows.startWarmCompilation(admitted));
        }
        case 'session.source-read.start': {
          const admitted = captureSessionSourceReadPayload(payload);
          // Keep caller-owned argument identities from surviving the async
          // boundary. Statuses are public policy scalars; only the token and
          // typed strings could carry caller-private selection material.
          for (const key of ['selectedOperationId', 'arguments']) {
            const descriptor = Object.getOwnPropertyDescriptor(payload, key);
            if (descriptor?.writable === true) payload[key] = null;
          }
          return presentSessionOperation(await coldFlows.startWarmSourceRead(admitted));
        }
        case 'session.source-action.start': {
          let admitted=captureSessionSourceActionPayload(payload);
          if (admitted.requestContract && admitted.policyEligible && admitted.requestContract.formDeclaredBy === 'selector'
            && ownerRequestPolicyForm(coldFlows.flowOrigin(admitted.flowId))) {
            admitted = Object.freeze({...admitted, requestContract: {...admitted.requestContract, form: 'read_write_read', formDeclaredBy: 'policy'}});
          }
          for (const key of ['writeOperationId','writeArguments','readOperationId','readArguments']) {
            const descriptor=Object.getOwnPropertyDescriptor(payload,key);
            if (descriptor?.writable===true) payload[key]=null;
          }
          const { policyEligible: _policyEligible, ...actionInput } = admitted;
          return presentSessionOperation(await coldFlows.startWarmSourceAction(actionInput));
        }
        case 'session.source-action.approve':
          return presentSessionOperation(await coldFlows.approveWarmSourceAction(captureSessionSourceActionPayload(payload,'approve')));
        case 'session.source-action.resume':
          return presentSessionOperation(await coldFlows.resumeWarmSourceAction(captureSessionSourceActionPayload(payload,'resume')));
        case 'session.source-action.status':
          return presentSessionOperation(await coldFlows.warmSourceActionStatus(captureSessionSourceActionPayload(payload,'status')));
        // REQUEST33. `pending` and `catalog` show; only `approve` releases, and only for the relay PIN.
        case 'session.request.catalog':
          return await coldFlows.warmRequestCatalog(snapshotStructuredOperationOptions(payload,['flowId','url']));
        case 'session.request.pending':
          if (!relayAuthorized(payload.relayCapability)) throw new JobCoordinatorError('relay_capability_required','Relay capability required');
          return { schema:'apc-request-pending.v1', requests: pendingRelayRequests({engine,coldFlows}) };
        case 'session.request.approve': {
          const input=snapshotStructuredOperationOptions(payload,['flowId','operationId','jobId','pin','displaySha256','relayCapability']);
          if (!relayAuthorized(input.relayCapability)) throw new JobCoordinatorError('relay_capability_required','Relay capability required');
          return await approveRelayRequest({engine,coldFlows,input});
        }
        case 'session.compile.status':
          return presentSessionOperation(await coldFlows.warmCompilationStatus({
            flowId: payload.flowId,
            operationId: payload.operationId,
          }));
        case 'session.compile.ack': {
          const key = `${payload.flowId}:${payload.operationId}`;
          const operation = await coldFlows.validateWarmCompilationAcknowledgement({
            flowId: payload.flowId,
            operationId: payload.operationId,
            operationStateSha256: payload.operationStateSha256,
          });
          // Validation can cross an asynchronous authority fence. Retain an
          // exact post-validation spool identity so a later same-key receipt
          // is never discarded by this acknowledgement.
          const spool = snapshotResultSpool(resultSpools.get(key));
          const expectedResultSha256 = operation?.resultSha256
            ?? spool?.resultSha256 ?? null;
          if (spool !== null && spool.resultSha256 !== expectedResultSha256) {
            throw new JobCoordinatorError(
              'authenticated_session_result_spool_conflict',
              'authenticated session result spool differs from the validated acknowledgement',
            );
          }
          if (payload.resultSha256 !== expectedResultSha256) {
            throw new JobCoordinatorError(
              'authenticated_session_result_ack_mismatch',
              'authenticated session result acknowledgement digest does not match',
            );
          }
          const acknowledgement = await coldFlows.acknowledgeWarmCompilation({
            flowId: payload.flowId,
            operationId: payload.operationId,
            operationStateSha256: payload.operationStateSha256,
          });
          // Monkeypatched coordinator tests may bypass the manager's result-store discard.
          const currentSpool = snapshotResultSpool(resultSpools.get(key));
          if (currentSpool !== null && !sameResultSpool(spool, currentSpool)) {
            throw new JobCoordinatorError(
              'authenticated_session_result_spool_conflict',
              'authenticated session result spool changed during acknowledgement',
            );
          }
          if (currentSpool !== null) discardResultSpool(key);
          return {
            ...acknowledgement,
            operationStateSha256: payload.operationStateSha256,
            resultSha256: expectedResultSha256,
          };
        }
        case 'session.close':
          return await coldFlows.closeWarmSession(payload.flowId);
        case 'auth.continue': {
          const value = payload.value;
          payload.value = null;
          return coldFlows.continueMfa({
            flowId: payload.flowId,
            challenge: payload.challenge,
            value,
          });
        }
        case 'auth.admit': {
          const manifest = payload.manifest;
          const idempotencyProof = payload.idempotencyProof;
          payload.manifest = null;
          payload.idempotencyProof = null;
          return coldFlows.admitAdapterFirstEdge({
            flowId: payload.flowId,
            manifest,
            idempotencyProof,
          });
        }
        case 'auth.dispatch':
          return coldFlows.dispatchAdapterFirstEdge({
            flowId: payload.flowId,
            challenge: payload.challenge,
            yes: payload.yes,
          });
        case 'shutdown':
          if (payload.confirm !== 'uwc-local-coordinator') {
            throw new JobCoordinatorError('coordinator_shutdown_refused', 'coordinator shutdown confirmation is invalid');
          }
          setImmediate(() => coordinator.close());
          return { schema: 'uwc-coordinator-shutdown.v1', status: 'stopping' };
        default:
          throw new JobCoordinatorError('coordinator_command_unknown', `unknown coordinator command: ${frame.command}`);
      }
    },
    // Private in-process lifecycle join, never an IPC command or callback seam.
    // Stop admission now, but let an already-dispatched response finish before
    // close() destroys its socket. Activity cannot renew this absolute budget.
    closeAfterResponses() {
      if (arguments.length !== 0) return Promise.reject(new JobCoordinatorError(
        'coordinator_response_drain_invalid', 'response drain accepts no arguments',
      ));
      if (responseDrainOutcome !== null) return responseDrainOutcome;
      if (closeOutcome !== null) return closeOutcome;
      closing = true;
      const deadline = performance.now() + 5_000;
      const drained = new Promise(resolveDrain => {
        let timer = null, settled = false;
        const finish = () => {
          if (settled) return;
          settled = true; clearTimeout(timer); finishResponseDrain = null; resolveDrain();
        };
        finishResponseDrain = finish;
        if (activeSockets.size === 0) finish();
        else timer = setTimeout(finish, Math.max(0, deadline - performance.now()));
      });
      responseDrainOutcome = drained.then(() => coordinator.close());
      return responseDrainOutcome;
    },
    close() {
      if (closeOutcome !== null) return closeOutcome;
      closing = true;
      closeOutcome = (async () => {
        let cleanupError = null;
        const serverClosed = coordinator.server
          ? new Promise(resolveClose => {
            coordinator.server.close(error => {
              cleanupError ??= error ?? null;
              resolveClose();
            });
          }) : Promise.resolve();
        for (const socket of activeSockets) socket.destroy();
        activeSockets.clear();
        finishResponseDrain?.();
        for (const timer of coordinator.terminalTimers) clearTimeout(timer);
        coordinator.terminalTimers.clear();
        for (const [key, spool] of [...resultSpools.entries()]) {
          clearTimeout(spool.timer);
          if (Date.now() >= spool.expiresAtMs) {
            try {
              discardResultSpool(key);
            } catch {}
          } else {
            // Owner loss must not invalidate an issued durable receipt. The next owner adopts the
            // final file; acknowledgement, explicit session close, or expiry removes it.
            resultSpools.delete(key);
          }
        }
        try {
          removeEmptyPrivateResultDirectory(resultSpoolDirectory);
        } catch (error) {
          cleanupError ??= error;
        }
        for (const cleanup of [
          () => browserKernelProductManagerOwned
            ? browserKernelProductManager?.close()
            : undefined,
          () => coldFlows.close({
            preserveCheckpointedSessions: checkpointKeyring !== null,
          }),
          () => lifecycleEngine.close(),
          () => engine.close(),
        ]) {
          try {
            await cleanup();
          } catch (error) {
            cleanupError ??= error;
          }
        }
        await serverClosed;
        if (authenticatedSessionAuthorityDriver !== null
          && (asyncAuthorityReconciliation === null || cleanupError === null)) {
          try {
            await authenticatedSessionAuthorityDriver.reconcileAll();
          } catch (error) {
            cleanupError ??= error;
          }
        }
        try {
          // Retain the active lease on an incomplete teardown. A successor
          // then needs actual process absence, never a partially drained owner.
          if (!cleanupError) processLease.release();
        } catch (error) {
          cleanupError ??= error;
        }
        try {
          journal.close();
        } catch (error) {
          cleanupError ??= error;
        }
        try { cleanupRelayCapability(); } catch (error) { cleanupError ??= error; }
        try {
          if (boundSocketIdentity && existsSync(absoluteSocket)) {
            const socketStat = lstatSync(absoluteSocket);
            if (socketStat.isSocket()
              && socketStat.dev === boundSocketIdentity.dev
              && socketStat.ino === boundSocketIdentity.ino
              && (typeof process.getuid !== 'function'
                || socketStat.uid === process.getuid())) unlinkSync(absoluteSocket);
          }
        } catch (error) {
          cleanupError ??= error;
        }
        resolveClosed();
        if (cleanupError) throw cleanupError;
        return closed;
      })();
      return closeOutcome;
    },
  };

  let terminalDrainGeneration = 0;
  let terminalSourceDrainTail = Promise.resolve();
  warmTerminalHandler = async ({ flowId, phase }) => {
    if (closing) return;
    const nowMs = Date.now();
    const generation = ++terminalDrainGeneration;
    for (const timer of coordinator.terminalTimers) clearTimeout(timer);
    coordinator.terminalTimers.clear();
    terminalCloseAtMs = null;
    if (phase === 'session_closed') {
      // An explicit close invalidates outstanding receipts and removes their private files.
      discardFlowResultSpools(flowId);
    }
    // A terminal flow may still own a source child's durable approval/intent.
    // Settle that control before arming process teardown. On failure this
    // continuation retains the owner/lease and never retries ambiguous RPC.
    const drain = terminalSourceDrainTail.then(() => drainTerminalSourceActions(flowId));
    // A later terminal flow cannot arm teardown while an earlier flow still
    // owns a control drain. A rejected tail stays rejected: automatic cleanup
    // is not authority to retry an ambiguous predecessor operation.
    terminalSourceDrainTail = drain;
    const drained = await drain;
    if (closing || generation !== terminalDrainGeneration) return;
    let closeAtMs = (drained > 0 ? Date.now() : nowMs) + (phase === 'session_closed'
      ? CLOSED_OWNER_GRACE_MS : terminalOwnerGraceMs);
    // Existing receipts survived non-explicit terminalization; newly issued
    // control-recovery receipts survived the explicit-close invalidation.
    // Neither may promise a lifetime longer than this owner will retain it.
    for (const spool of resultSpools.values()) {
      closeAtMs = Math.max(closeAtMs, spool.expiresAtMs);
    }
    terminalCloseAtMs = closeAtMs;
    const timer = setTimeout(() => {
      coordinator.terminalTimers.delete(timer);
      coordinator.close().catch(() => undefined);
    }, Math.max(1, closeAtMs - Date.now()));
    timer.unref?.();
    coordinator.terminalTimers.add(timer);
  };

  const cleanupFailedStartup = async (startupServer = null) => {
    closing = true;
    let startupCleanupFailed = false;
    if (startupServer) {
      await new Promise(resolveClose => {
        try {
          startupServer.close(() => resolveClose());
        } catch {
          resolveClose();
        }
      });
    }
    for (const cleanup of [
      () => closeColdFlowsAfterFailedStartup(),
      () => lifecycleEngine.close(),
      () => engine.close(),
    ]) {
      try {
        await cleanup();
      } catch { startupCleanupFailed = true; }
    }
    // A failed async startup has already reached a definitive reconciliation
    // failure; issuing another broker exchange during cleanup could turn an
    // ambiguous startup boundary into an unrecorded retry.  Keep legacy sync
    // cleanup behavior intact until that path is separately converted.
    if (authenticatedSessionAuthorityDriver !== null && asyncAuthorityReconciliation === null) {
      try {
        authenticatedSessionAuthorityDriver.reconcileAll();
      } catch { startupCleanupFailed = true; }
    }
    if (!startupCleanupFailed) {
      try { processLease.release(); } catch {}
    }
    try {
      journal.close();
    } catch {}
    try { cleanupRelayCapability(); } catch {}
    try {
      if (boundSocketIdentity && existsSync(absoluteSocket)) {
        const socketStat = lstatSync(absoluteSocket);
        if (socketStat.isSocket()
          && socketStat.dev === boundSocketIdentity.dev
          && socketStat.ino === boundSocketIdentity.ino
          && (typeof process.getuid !== 'function'
            || socketStat.uid === process.getuid())) unlinkSync(absoluteSocket);
      }
    } catch {}
    resolveClosed();
  };

  try {
    await authenticatedSessionAuthorityDriver?.reconcileAll();
    // Recovery enrolls only source-action control whose registered process
    // predecessor ended. It restores no session or private approval. Capsule
    // histories remain exclusively on the checkpoint/custody protocol below.
    Reflect.apply(capturedAttemptJournalSourceActionMethods().recoverSourceSessionActionControl,
      journal, [processLease]);
    await coldFlows.restoreAuthenticatedSessions();
  } catch (error) {
    await cleanupFailedStartup();
    throw error;
  }

  let server;
  try {
    server = net.createServer(socket => {
    if (closing) {
      socket.destroy();
      return;
    }
    activeSockets.add(socket);
    // PROBE33: slices of after-delivery work wait while a command is in flight.
    commandOpened(socket);
    socket.once('close', () => {
      activeSockets.delete(socket);
      commandAnswered(socket);
      if (activeSockets.size === 0) finishResponseDrain?.();
    });
    socket.setTimeout(SOCKET_TIMEOUT_MS, () => socket.destroy(new JobCoordinatorError('coordinator_timeout', 'coordinator socket timed out')));
    const chunks = [];
    let bytes = 0;
    let handled = false;
    socket.on('data', chunk => {
      if (handled) return;
      bytes += chunk.length;
      if (bytes > MAX_COORDINATOR_FRAME_BYTES) {
        handled = true;
        writeFrame(socket, errorResponse(new JobCoordinatorError('coordinator_frame_too_large', 'coordinator command exceeded its frame budget')));
        return;
      }
      chunks.push(chunk);
      const buffer = Buffer.concat(chunks, bytes);
      const newline = buffer.indexOf(0x0a);
      if (newline < 0) return;
      handled = true;
      if (buffer.subarray(newline + 1).some(byte => ![0x0a, 0x0d, 0x20, 0x09].includes(byte))) {
        writeFrame(socket, errorResponse(new JobCoordinatorError('coordinator_trailing_data', 'coordinator accepts one command per connection')));
        return;
      }
      let frame;
      try {
        frame = JSON.parse(buffer.subarray(0, newline).toString('utf8'));
      } catch {
        writeFrame(socket, errorResponse(new JobCoordinatorError('coordinator_json_invalid', 'coordinator command is not valid JSON')));
        return;
      }
      if (new Set([
        'auth.continue',
        'browser.app.compile',
        'browser.auth.start',
        'browser.auth.continue',
        'browser.auth.continue-direct',
        'browser.auth.select',
        'browser.auth.read',
        'browser.auth.discover',
        'browser.auth.execute-read',
        'browser.auth.follow',
        'session.request.catalog',
        'session.request.approve',
      ]).has(frame.command)) {
        socket.setTimeout(
          LONG_OPERATION_SOCKET_TIMEOUT_MS,
          () => socket.destroy(new JobCoordinatorError(
            'coordinator_timeout',
            'coordinator operation timed out',
          )),
        );
      }
      if (frame.command === 'auth.continue' || frame.command === 'auth.admit'
        || frame.command === 'browser.auth.continue-direct'
        || frame.command === 'session.compile.start' || frame.command === 'session.source-read.start'
        || frame.command === 'session.source-action.start' || frame.command === 'session.request.approve') {
        buffer.fill(0);
        for (const chunk of chunks) chunk.fill(0);
      }
      Promise.resolve(coordinator.dispatch(frame)).then(
        result => writeFrame(socket, successResponse(result)),
        error => writeFrame(socket, errorResponse(error)),
      );
    });
    socket.on('error', () => {});
    });
  } catch (error) {
    await cleanupFailedStartup();
    throw error;
  }
  coordinator.server = server;
  try {
    await authenticatedSessionAuthorityDriver?.reconcileAll();
    await new Promise((resolveListen, rejectListen) => {
      server.once('error', rejectListen);
      server.listen(absoluteSocket, resolveListen);
    });
    const boundSocketStat = lstatSync(absoluteSocket);
    if (!boundSocketStat.isSocket()
      || (typeof process.getuid === 'function'
        && boundSocketStat.uid !== process.getuid())) {
      throw new JobCoordinatorError(
        'coordinator_path_unsafe',
        'coordinator socket changed before private-mode settlement',
      );
    }
    boundSocketIdentity = {
      dev: boundSocketStat.dev,
      ino: boundSocketStat.ino,
    };
    chmodSync(absoluteSocket, 0o600);
    const temporaryCapabilityPath = `${capabilityPath}.${randomUUID()}.tmp`;
    try {
      writeFileSync(temporaryCapabilityPath, relayCapability, { mode: 0o600, flag: 'wx' });
      renameSync(temporaryCapabilityPath, capabilityPath);
      const stat = lstatSync(capabilityPath);
      boundCapabilityIdentity = { dev: stat.dev, ino: stat.ino };
    } finally { try { unlinkSync(temporaryCapabilityPath); } catch {} }
  } catch (error) {
    await cleanupFailedStartup(server);
    throw error;
  }
  return coordinator;
}

export function requestCoordinator(optionsValue = {}) {
  let options;
  try {
    options = snapshotStructuredOperationOptions(optionsValue, ['socketPath', 'command', 'payload', 'timeoutMs', 'sensitive']);
  } catch (error) { return Promise.reject(error); }
  let {
    socketPath = defaultCoordinatorSocketPath(), command, payload = {},
    timeoutMs = 5_000, sensitive = false,
  } = options;
  if (command === 'session.compile.start' || command === 'session.source-read.start'
    || command === 'session.source-action.start') {
    try {
      payload = command === 'session.compile.start'
        ? captureSessionCompilationPayload(payload) : command==='session.source-read.start'
          ? captureSessionSourceReadPayload(payload) : captureSessionSourceActionPayload(payload);
    } catch (error) { return Promise.reject(error); }
    sensitive = true;
  } else if (['session.source-action.status','session.source-action.approve','session.source-action.resume'].includes(command)) {
    try { payload=captureSessionSourceActionPayload(payload,command.split('.').at(-1)); }
    catch (error) { return Promise.reject(error); }
  }
  if (!Number.isInteger(timeoutMs) || timeoutMs <= 0) return Promise.reject(new JobCoordinatorError('coordinator_timeout_invalid', 'coordinator timeout is invalid'));
  const frame = Buffer.from(`${JSON.stringify({ schema: 'uwc-coordinator-command.v1', command, payload })}\n`, 'utf8');
  if (frame.length > MAX_COORDINATOR_FRAME_BYTES) return Promise.reject(new JobCoordinatorError('coordinator_frame_too_large', 'coordinator command exceeded its frame budget'));
  return new Promise((resolveRequest, rejectRequest) => {
    const deadline = performance.now() + timeoutMs;
    const socket = net.createConnection({ path: resolve(socketPath) });
    const chunks = [];
    let bytes = 0;
    let settled = false;
    let deadlineTimer;
    const finishError = error => {
      if (settled) return;
      settled = true;
      clearTimeout(deadlineTimer);
      if (sensitive) frame.fill(0);
      socket.destroy();
      rejectRequest(error);
    };
    const expired = () => {
      if (settled) return true;
      if (performance.now() < deadline) return false;
      finishError(new JobCoordinatorError('coordinator_timeout', 'coordinator request timed out'));
      return true;
    };
    // An absolute request budget: incoming progress cannot renew authority to
    // wait. Recheck the monotonic clock on I/O as timers can be delayed.
    const armDeadline = () => {
      if (expired()) return;
      deadlineTimer = setTimeout(armDeadline, Math.min(2_147_483_647, Math.max(1, Math.ceil(deadline - performance.now()))));
    };
    armDeadline();
    socket.once('connect', () => {
      if (expired()) return;
      socket.write(frame, () => {
        if (sensitive) frame.fill(0);
      });
    });
    socket.on('data', chunk => {
      if (expired()) return;
      bytes += chunk.length;
      if (bytes > MAX_COORDINATOR_FRAME_BYTES) {
        finishError(new JobCoordinatorError('coordinator_response_too_large', 'coordinator response exceeded its frame budget'));
        return;
      }
      chunks.push(chunk);
    });
    socket.once('error', error => {
      error.code ??= 'coordinator_connection_failed';
      finishError(error);
    });
    socket.once('end', () => {
      if (expired()) return;
      let response;
      try {
        response = JSON.parse(Buffer.concat(chunks, bytes).toString('utf8'));
      } catch {
        finishError(new JobCoordinatorError('coordinator_response_invalid', 'coordinator response is not valid JSON'));
        return;
      }
      if (response?.schema !== 'uwc-coordinator-response.v1' || typeof response.ok !== 'boolean') {
        finishError(new JobCoordinatorError('coordinator_response_invalid', 'coordinator response shape is invalid'));
        return;
      }
      if (expired()) return;
      settled = true;
      clearTimeout(deadlineTimer);
      if (sensitive) frame.fill(0);
      socket.destroy();
      if (!response.ok) {
        rejectRequest(new JobCoordinatorError(response.error?.reasonCode ?? 'coordinator_request_failed', response.error?.message ?? 'coordinator request failed'));
      } else resolveRequest(response.result);
    });
    socket.once('close', () => {
      if (expired()) return;
      finishError(new JobCoordinatorError('coordinator_connection_closed', 'coordinator connection closed before a complete response'));
    });
  });
}
