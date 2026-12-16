// Trusted in-process operator/broker adapter only. This is not public IPC,
// upstream user authentication, loaded-code attestation or native readiness.
import { spawn } from 'node:child_process';
import { createHash } from 'node:crypto';
import { performance } from 'node:perf_hooks';
import { types } from 'node:util';
import { canonicalJson } from './canonical-json.mjs';
import { snapshotBrowserKernelShallowRecord, snapshotBrowserKernelExactRecord } from './browser-kernel-plain-snapshot.mjs';
import { readBrowserKernelPrivateInstalledDeploymentRecord } from './browser-kernel-private-installed-deployment-record.mjs';
import { readBrowserKernelPrivateInstalledNativeRelease } from './browser-kernel-private-installed-native-release.mjs';
import { createBrowserKernelPrivateParentDispatchLedger } from './browser-kernel-private-parent-dispatch-ledger.mjs';
import { consumeBrowserKernelPrivateOwnerFormTransfer, snapshotBrowserKernelPrivateOwnerRequest,
  browserKernelPrivateOwnerRequestDigest, BROWSER_KERNEL_PRIVATE_PARENT_INTENT_MAX_BYTES } from './browser-kernel-private-owner-form-transfer.mjs';
import { BrowserKernelPrivateOwnerProcessChannel } from './browser-kernel-private-owner-process-channel.mjs';
import { consumeBrowserKernelPrivateOwnerFactorTransfer } from './browser-kernel-private-owner-factor-transfer.mjs';
import { retainBrowserKernelProductRuntimeBundleSourceRecoveryOwner } from './browser-kernel-private-runtime-bundle-source.mjs';
import { snapshotBrowserKernelPrivateOwnerCloseObservation } from './browser-kernel-private-owner-close-observation.mjs';
import { snapshotBrowserKernelApplicationReadSelection } from './browser-kernel-application-read-result.mjs';
const ENTRY = '/opt/apc/runtime/src/browser-kernel-private-installed-owner-process.mjs';
const PREFIX = 'browser_kernel_private_owner_launch_';
const PROCESS_LIFETIME_MS = 300000;
const RESPONSE_RESERVE_MS = 5000;
function failure(suffix, unknown = false) {
  return Object.assign(new Error('private owner process request failed'), { code: PREFIX + suffix,
    ...(unknown ? { state: 'unknown', automaticRedispatch: false } : {}) });
}
const options = { fail: () => { throw failure('invalid'); }, code: PREFIX + 'invalid', field: 'private owner launch' };
const exact = (value, keys) => snapshotBrowserKernelExactRecord(value, keys, options);
// Capture the native intrinsics before accepting a caller-owned signal.  The
// launcher never accepts caller callbacks or an owner object through this seam.
const abortSignalAborted = Object.getOwnPropertyDescriptor(AbortSignal.prototype, 'aborted')?.get;
const eventTargetAddEventListener = EventTarget.prototype.addEventListener;
const eventTargetRemoveEventListener = EventTarget.prototype.removeEventListener;

function nativeAbortSignal(value) {
  if (types.isProxy(value) || typeof abortSignalAborted !== 'function'
    || typeof eventTargetAddEventListener !== 'function' || typeof eventTargetRemoveEventListener !== 'function') throw failure('invalid');
  let aborted;
  try { aborted = Reflect.apply(abortSignalAborted, value, []); }
  catch { throw failure('invalid'); }
  if (typeof aborted !== 'boolean') throw failure('invalid');
  return Object.freeze({ signal: value, aborted });
}

function installedOwnerRelease() {
  if (process.platform !== 'linux' || !['x64', 'arm64'].includes(process.arch)
    || process.getuid() !== 0 || process.getgid() !== 0 || process.execPath !== '/usr/local/bin/node') throw failure('platform');
  // Both fixed readers verify the complete source flavor and actual host ABI.
  // Join them before durable dispatch; file checks are not preload attestation.
  const deployment = readBrowserKernelPrivateInstalledDeploymentRecord();
  const native = readBrowserKernelPrivateInstalledNativeRelease();
  if (native.sourceReleaseSha256 !== deployment.deployment.apcSourceReleaseSha256) throw failure('detached');
  return Object.freeze({ deploymentRecordSha256: deployment.deploymentRecordSha256,
    nativeReleaseSha256: createHash('sha256').update(canonicalJson(native)).digest('hex') });
}

function sameInstalledOwnerRelease(expected) {
  const current = installedOwnerRelease();
  return current.deploymentRecordSha256 === expected.deploymentRecordSha256
    && current.nativeReleaseSha256 === expected.nativeReleaseSha256;
}

export async function prepareBrowserKernelPrivateInstalledOwner(value) {
  if (arguments.length !== 1) throw failure('invalid');
  const input = snapshotBrowserKernelShallowRecord(value, options);
  if (!['request', 'request,signal'].includes(Reflect.ownKeys(input).sort().join(','))) throw failure('invalid');
  const request = snapshotBrowserKernelPrivateOwnerRequest(input.request);
  const suppliedSignal = Object.hasOwn(input, 'signal') ? nativeAbortSignal(input.signal) : null;
  // Refuse before the durable reservation or spawn.  A pre-aborted call has no
  // owner lifetime whose outcome could be unknown.
  if (suppliedSignal?.aborted) throw failure('aborted');
  const deployment = installedOwnerRelease();
  let frame = null;
  let ledger = null, child = null, channel = null, closed = false, exited = false, unknown = false, busy = false;
  let sequence = 0, closePending = null, exitResolve, exitResult = null, lifetime = null, reapPending = null, closingRequested = false;
  let recordedPid = null, recordedSequence = 0, requestSha256 = null, closeResult;
  let controlSha256 = null, handoffStarted = false, handedOff = false, startDispatched = false;
  let processDeadline = null;
  const remainingLifetime = () => Math.max(0, Math.floor(processDeadline - performance.now()));
  const responseBudget = () => remainingLifetime() - RESPONSE_RESERVE_MS;
  const handoffWrites = new Set();
  const writeHandoff = (stream, bytes) => {
    // end() may retain the caller Buffer. Its callback (or terminal close)
    // releases that ownership; destroy() alone is not a synchronous release.
    const pending = new Promise((resolve, reject) => {
      let settled = false, writeError = null;
      const complete = error => {
        if (settled) return;
        settled = true; stream.off('close', onClose); bytes.fill(0);
        if (error) reject(error); else resolve();
      };
      const onClose = () => complete(writeError ?? failure('handoff_write_closed', true));
      stream.once('close', onClose);
      try { stream.end(bytes, complete); }
      catch (error) { writeError = error; stream.destroy(); }
    });
    handoffWrites.add(pending);
    // Attach both branches immediately, even if the other descriptor fails.
    void pending.then(() => handoffWrites.delete(pending), () => handoffWrites.delete(pending));
    return pending;
  };
  const exit = new Promise(resolve => { exitResolve = resolve; });
  const markUnknown = () => {
    if (unknown) return;
    unknown = true;
    try { ledger?.record({ phase: 'unknown', sequence: recordedSequence, childPid: recordedPid }); } catch { /* Tombstone remains; never refund. */ }
  };
  let preparationAborted = false, abortListener = null;
  const detachAbortListener = () => {
    if (!abortListener) return;
    try { Reflect.apply(eventTargetRemoveEventListener, suppliedSignal.signal, ['abort', abortListener]); } catch { /* Native brand was already checked. */ }
    abortListener = null;
  };
  const abortPreparation = () => {
    if (preparationAborted) return;
    preparationAborted = true;
    markUnknown();
    try { channel?.close(); } catch { markUnknown(); }
    for (const fd of [3, 4]) {
      try { child?.stdio?.[fd]?.destroy(); } catch { markUnknown(); }
    }
  };
  if (suppliedSignal) {
    abortListener = abortPreparation;
    try { Reflect.apply(eventTargetAddEventListener, suppliedSignal.signal, ['abort', abortListener, { once: true }]); }
    catch { throw failure('invalid'); }
    // Abort dispatch is synchronous, but recheck the native accessor after
    // subscribing so an already-set signal cannot enter the ledger window.
    let aborted;
    try { aborted = Reflect.apply(abortSignalAborted, suppliedSignal.signal, []); }
    catch { detachAbortListener(); throw failure('invalid'); }
    if (aborted) abortPreparation();
  }
  const reap = () => {
    if (closed) return Promise.resolve();
    if (reapPending) return reapPending;
    reapPending = (async () => {
    channel?.close();
    for (const fd of [3, 4]) child?.stdio?.[fd]?.destroy();
    if (child && !exited) {
      // Closing the lifetime socket requests source-owned cleanup. Give the
      // child a bounded chance to finish before interrupting its exit path.
      let timer;
      await Promise.race([exit, new Promise(resolve => { timer = setTimeout(resolve, 5000); })]); clearTimeout(timer);
      if (!exited) {
        child.kill('SIGTERM');
        await Promise.race([exit, new Promise(resolve => { timer = setTimeout(resolve, 5000); })]); clearTimeout(timer);
      }
      if (!exited) {
        child.kill('SIGKILL');
        await Promise.race([exit, new Promise(resolve => { timer = setTimeout(resolve, 2000); })]); clearTimeout(timer);
      }
      if (!exited) throw failure('cleanup_pending', true);
    }
    if (handoffWrites.size) {
      let timer;
      await Promise.race([Promise.allSettled([...handoffWrites]),
        new Promise(resolve => { timer = setTimeout(resolve, 5000); })]);
      clearTimeout(timer);
      // Retain recovery if a descriptor has not released its Buffer. Do not
      // erase storage still owned by an unfinished write or invent closure.
      if (handoffWrites.size) throw failure('cleanup_pending', true);
    }
    clearTimeout(lifetime); ledger?.destroy(); closed = true;
    })().finally(() => { reapPending = null; });
    return reapPending;
  };
  const cleanupFailure = async () => {
    markUnknown();
    try { await reap(); } catch {
      throw retainBrowserKernelProductRuntimeBundleSourceRecoveryOwner(failure('cleanup_pending', true), Object.freeze({ destroy: reap }));
    }
    throw failure('outcome_unknown', true);
  };
  let dispatched = false;
  try {
    if (preparationAborted) throw failure('aborted');
    requestSha256 = browserKernelPrivateOwnerRequestDigest(request);
    ledger = createBrowserKernelPrivateParentDispatchLedger({ requestId: request.requestId, requestSha256 });
    dispatched = true; // Durable record precedes the spawn attempt.
    // A prior request tombstone refuses before spawn. This phase accepts no
    // transfer, so cold startup cannot consume its five-second lifetime.
    // Anchor before spawn: initialization and custody do not renew the child's
    // five-minute envelope. Monotonic elapsed time is independent of wall time.
    processDeadline = performance.now() + PROCESS_LIFETIME_MS;
    child = spawn('/usr/local/bin/node', ['--no-warnings', ENTRY], {
      cwd: '/', shell: false, detached: false, windowsHide: true,
      env: { PATH: '/usr/local/bin:/usr/bin:/bin', LANG: 'C.UTF-8' },
      stdio: ['ignore', 'ignore', 'ignore', 'pipe', 'pipe', 'pipe'],
    });
    child.once('error', () => { markUnknown(); channel?.close(); });
    child.once('close', (code, signal) => {
      exited = true; exitResult = { code, signal }; exitResolve(exitResult);
      if (!closingRequested && !closed) markUnknown();
    });
    for (const fd of [3, 4]) child.stdio[fd].on('error', () => { markUnknown(); channel?.close(); });
    if (!Number.isSafeInteger(child.pid) || child.pid < 1) throw failure('spawn_failed', true);
    ledger.record({ phase: 'spawned', sequence, childPid: child.pid });
    recordedPid = child.pid;
    channel = new BrowserKernelPrivateOwnerProcessChannel(child.stdio[5]);
    const initialized = exact(await channel.receive(60000), ['schema', 'childPid', 'deploymentRecordSha256']);
    if (preparationAborted) throw failure('aborted', true);
    if (initialized.schema !== 'apc-private-owner-initialized.v1'
      || initialized.childPid !== child.pid
      || initialized.deploymentRecordSha256 !== deployment.deploymentRecordSha256 || exited || channel.closed
      || !sameInstalledOwnerRelease(deployment) || responseBudget() <= 0) throw failure('detached', true);
    // Only process preparation, not intent or credential authority, is ready.
    // A trusted caller has a bounded credential-free window to obtain custody.
    lifetime = setTimeout(() => { markUnknown(); void reap().catch(() => {}); }, Math.min(60000, remainingLifetime()));
    lifetime.unref();
  } catch (error) {
    detachAbortListener();
    if (dispatched) return cleanupFailure();
    ledger?.destroy();
    // A constructor may have created the permanent tombstone before its
    // durability failed. Preserve uncertainty and forbid automatic redispatch.
    if (error?.state === 'unknown') throw Object.assign(failure('outcome_unknown', true), { cause: error });
    throw error;
  }
  // An abort must never race the return of a custody-ready handle.  It is not
  // retained beyond preparation; later cancellation belongs to the caller's
  // coordinator lifecycle, not the private owner command protocol.
  if (preparationAborted) { detachAbortListener(); return cleanupFailure(); }
  detachAbortListener();
  if (preparationAborted) return cleanupFailure();

  const command = async (method, args, factorTransfer = null) => {
    if (closed && !unknown) throw failure('closed');
    if (closed || unknown || channel.closed || exited) return cleanupFailure();
    if (busy) throw failure('busy');
    const budget = responseBudget();
    // No new command, durable command record, or factor consumption at the
    // envelope's edge. Leave a bounded reserve before process cleanup begins.
    if (budget <= 0) return cleanupFailure();
    // Product flow status exists only after start dispatch. Reject this known
    // local precondition without sending a command that would unnecessarily
    // turn an otherwise usable, custody-ready owner into an unknown outcome.
    if (method === 'status' && !startDispatched) throw failure('not_started');
    busy = true;
    let factorFrame = null;
    try {
      sequence += 1;
      ledger.record({ phase: 'command_dispatching', sequence, childPid: child.pid });
      recordedSequence = sequence;
      if (method === 'start') startDispatched = true;
      const response = channel.receive(budget);
      // Attach a guard immediately: send may fail before awaiting receive.
      void response.catch(() => {});
      if (method === 'continueOtp') {
        factorFrame = consumeBrowserKernelPrivateOwnerFactorTransfer(factorTransfer, request, { controlSha256, sequence });
        await channel.sendBinary(factorFrame);
        factorFrame.fill(0);
      } else await channel.send({ schema: 'apc-private-owner-command.v1', controlSha256, sequence, method, args });
      const result = exact(await response, ['schema', 'controlSha256', 'sequence', 'state', 'result']);
      if (result.schema !== 'apc-private-owner-response.v1' || result.controlSha256 !== controlSha256
        || result.sequence !== sequence || result.state !== (method === 'close' ? 'closed' : 'ok')) throw failure('detached', true);
      let outcome = result.result;
      if (method === 'close') {
        // A shape-valid DTO is only a statement from this exact child's FD5.
        // Bad optional diagnostics do not invalidate physical shutdown.
        try { outcome = snapshotBrowserKernelPrivateOwnerCloseObservation(outcome); }
        catch { outcome = null; }
      }
      ledger.record({ phase: 'command_acknowledged', sequence, childPid: child.pid });
      return outcome;
    } catch { factorFrame?.fill(0); return cleanupFailure(); }
    finally { factorFrame?.fill(0); busy = false; }
  };
  const close = (...args) => {
    if (args.length) return Promise.reject(failure('invalid'));
    if (closePending) return closePending;
    if (closed) return Promise.resolve(closeResult);
    closePending = (async () => {
      if (busy || unknown || exited || channel.closed) return cleanupFailure();
      closingRequested = true;
      const sourceObservation = await command('close', null);
      // An acknowledgement alone is not process exit or resource teardown.
      let timer;
      await Promise.race([exit, new Promise(resolve => { timer = setTimeout(resolve, 5000); })]); clearTimeout(timer);
      if (unknown || !exited || exitResult.code !== 0 || exitResult.signal !== null) return cleanupFailure();
      ledger.record({ phase: 'closed', sequence, childPid: child.pid });
      await reap();
      closeResult = Object.freeze({ schema: 'apc-private-owner-close-result.v1',
        requestId: request.requestId, requestSha256, childPid: recordedPid, controlSha256, sequence,
        sourceObservation, childExitObserved: true, descriptorReapCompleted: true,
        observationOnly: true, browserAuthority: false });
      return closeResult;
    })().finally(() => { closePending = null; });
    return closePending;
  };
  const active = Object.freeze({
    // Observation of this exact ChildProcess's close event, not an operation
    // result or proof of source/Guardian cleanup. It carries no private data.
    whenExited: exit.then(() => undefined),
    start(...args) { if (args.length) return Promise.reject(failure('invalid')); return command('start', null); },
    status(...args) { if (args.length) return Promise.reject(failure('invalid')); return command('status', null); },
    read(value) { return command('read', exact(value, ['targetUrl'])); },
    discover(...args) { if (args.length) return Promise.reject(failure('invalid')); return command('discover', null); },
    executeApplicationRead(value) { return command('executeApplicationRead', snapshotBrowserKernelApplicationReadSelection(value)); },
    follow(value) { return command('follow', exact(value, ['intentTerms'])); },
    selectFactor(value) { return command('selectFactor', exact(value, ['challengeSha256', 'method'])); },
    continueOtp(transfer) {
      if (arguments.length !== 1) return Promise.reject(failure('invalid'));
      return command('continueOtp', null, transfer);
    },
    close,
  });
  return Object.freeze({
    async accept(transfer) {
      if (arguments.length !== 1) throw failure('invalid');
      if (handoffStarted) throw failure('handoff_replayed');
      handoffStarted = true;
      let controlBytes = null;
      try {
        if (closed || unknown || exited || channel.closed
          || !sameInstalledOwnerRelease(deployment) || responseBudget() <= 0) throw failure('detached', true);
        const schema = request.schema === 'apc-private-owner-committed-start.v1' ? 'apc-private-parent-intent.v3'
          : Object.hasOwn(request, 'upstreamTlsTrust') ? 'apc-private-parent-intent.v2' : 'apc-private-parent-intent.v1';
        const control = { schema, handoffExpiresAtMs: Date.now() + 4500,
          deploymentRecordSha256: deployment.deploymentRecordSha256, request };
        controlBytes = Buffer.from(canonicalJson(control));
        if (controlBytes.length > BROWSER_KERNEL_PRIVATE_PARENT_INTENT_MAX_BYTES) throw failure('invalid');
        // Validate the actual envelope before consuming the fresh handle. Its
        // existing five-second expiry and one-use binding are not renewed.
        frame = consumeBrowserKernelPrivateOwnerFormTransfer(transfer, request);
        controlSha256 = createHash('sha256').update(controlBytes).digest('hex');
        const readyPromise = channel.receive(5000).then(value => {
          const ready = exact(value, ['schema', 'controlSha256', 'childPid']);
          if (ready.schema !== 'apc-private-owner-ready.v1' || ready.controlSha256 !== controlSha256
            || ready.childPid !== child.pid) throw failure('detached', true);
          return ready;
        });
        void readyPromise.catch(() => {});
        await channel.send({ schema: 'apc-private-owner-handoff.v1', controlSha256 });
        const credentialWrite = writeHandoff(child.stdio[3], frame); frame = null;
        const controlWrite = writeHandoff(child.stdio[4], controlBytes); controlBytes = null;
        await Promise.all([readyPromise, credentialWrite, controlWrite]);
        if (exited || channel.closed
          || !sameInstalledOwnerRelease(deployment) || responseBudget() <= 0) throw failure('detached', true);
        ledger.record({ phase: 'ready', sequence, childPid: child.pid });
        handedOff = true; clearTimeout(lifetime);
        lifetime = setTimeout(() => { markUnknown(); void reap().catch(() => {}); }, remainingLifetime()); lifetime.unref();
        return active;
      } catch { return cleanupFailure(); }
      // Only unsubmitted buffers remain local. Submitted buffers are erased
      // by writeHandoff after the stream relinquishes them, also on failure.
      finally { frame?.fill(0); frame = null; controlBytes?.fill(0); }
    },
    close(...args) {
      if (args.length) return Promise.reject(failure('invalid'));
      if (handedOff) return close();
      // Cancellation before handoff still burns the dispatch reservation.
      // No ready/closed intent acknowledgement is invented for this phase.
      markUnknown(); closingRequested = true; return reap();
    },
  });
}
