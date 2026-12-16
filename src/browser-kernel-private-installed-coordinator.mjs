// Private installed composition, not an IPC authority grant or broker verifier.
// Only the installed launcher creates the owner; neither callbacks nor browser
// objects are accepted through this factory or exposed by its return value.
import { createHash } from 'node:crypto';
import { isAbsolute, resolve } from 'node:path';
import { types } from 'node:util';
import { canonicalJson } from './canonical-json.mjs';
import { startJobCoordinator } from './job-coordinator.mjs';
import { prepareBrowserKernelPrivateInstalledOwner } from './browser-kernel-private-installed-owner-launcher.mjs';
import { snapshotBrowserKernelPrivateOwnerRequest, browserKernelPrivateOwnerRequestDigest } from './browser-kernel-private-owner-form-transfer.mjs';
import { createBrowserKernelPrivateOwnerFactorTransfer } from './browser-kernel-private-owner-factor-transfer.mjs';
import { snapshotBrowserKernelPrivateOwnerResult } from './browser-kernel-private-owner-result.mjs';
import { snapshotBrowserKernelPrivateOwnerCloseObservation } from './browser-kernel-private-owner-close-observation.mjs';
import { snapshotBrowserKernelExactRecord, snapshotBrowserKernelExactShallowRecord,
  snapshotBrowserKernelShallowRecord } from './browser-kernel-plain-snapshot.mjs';
import { validateBrowserKernelProductRead, validateBrowserKernelProductStart, validateBrowserKernelProductApplicationRead } from './browser-kernel-product-manager.mjs';
import { snapshotBrowserKernelApplicationRequest, snapshotBrowserKernelApplicationResponse } from './browser-kernel-application-request.mjs';
import { BrowserKernelOneTimeFactorCustody, readBrowserKernelPrivateOneTimeFactorMetadata } from './browser-kernel-custody.mjs';
import { retainBrowserKernelProductRuntimeBundleSourceRecoveryOwner,
  browserKernelProductRuntimeBundleSourceRecoveryOwner } from './browser-kernel-private-runtime-bundle-source.mjs';

const PREFIX = 'browser_kernel_private_coordinator_';
const SHA = /^[a-f0-9]{64}$/u;
const REF = /^keevault:\/\/[A-Za-z0-9_-]{8,128}$/u;
const FACTOR_PROTOTYPE = BrowserKernelOneTimeFactorCustody.prototype;
const FACTOR_SLOT = FACTOR_PROTOTYPE.slotId, FACTOR_ZEROED = FACTOR_PROTOTYPE.isZeroed, FACTOR_DESTROY = FACTOR_PROTOTYPE.destroy;
const CLAIMED_FACTORS = new WeakSet();
const PRIVATE_COORDINATORS = new WeakMap();
const LOCAL_FAILURES = new WeakSet();
function failure(suffix, unknown = false) {
  const error = Object.assign(new Error('private installed coordinator request failed'), {
    code: PREFIX + suffix, ...(unknown ? { state: 'unknown', automaticRedispatch: false } : {}),
  });
  LOCAL_FAILURES.add(error);
  return error;
}
const invalid = () => { throw failure('invalid'); };
const options = { fail: invalid, code: PREFIX + 'invalid', field: 'private coordinator' };
const exact = (value, keys) => snapshotBrowserKernelExactRecord(value, keys, options);
const shallow = (value, keys) => snapshotBrowserKernelExactShallowRecord(value, keys, options);
const sha = value => createHash('sha256').update(value).digest('hex');
function retainNestedCleanup(error, nested) {
  if (!nested) return error;
  return retainBrowserKernelProductRuntimeBundleSourceRecoveryOwner(error,
    Object.freeze({ destroy: nested.destroy.bind(nested) }));
}
function retainCleanup(error, code, destroy) {
  const safe = failure(code, true);
  const nested = browserKernelProductRuntimeBundleSourceRecoveryOwner(error);
  retainNestedCleanup(safe, nested);
  return retainBrowserKernelProductRuntimeBundleSourceRecoveryOwner(safe, Object.freeze({ destroy }));
}
function factorMetadata(custody) {
  try { return readBrowserKernelPrivateOneTimeFactorMetadata(custody); }
  catch { throw failure('factor_expired'); }
}

function coordinatorConfiguration(value) {
  const config = exact(value, ['socketPath', 'journalPath', 'keyPath', 'ownerGeneration']);
  for (const key of ['socketPath', 'journalPath', 'keyPath']) {
    if (typeof config[key] !== 'string' || !isAbsolute(config[key]) || resolve(config[key]) !== config[key]
      || config[key].includes('\0') || Buffer.byteLength(config[key]) > (key === 'socketPath' ? 96 : 4096)) invalid();
  }
  if (new Set([config.socketPath, config.journalPath, config.keyPath]).size !== 3
    || typeof config.ownerGeneration !== 'string' || !/^[a-z0-9][a-z0-9._-]{0,127}$/u.test(config.ownerGeneration)) invalid();
  return config;
}

function ownerManager(owner, request) {
  const start = request.expectedStart;
  const requestSha256 = browserKernelPrivateOwnerRequestDigest(request);
  let started = false, terminal = false, closing = false, closed = false;
  let resolveStop;
  const stopping = new Promise(resolve => { resolveStop = resolve; });
  let operation = null, closePending = null, staged = null;
  const projection = method => ({ method, flowId: start.flowId,
    intentSha256: start.intentSha256, accountBindingSha256: start.accountBindingSha256 });
  const eraseStaged = () => {
    if (staged === null) return;
    clearTimeout(staged.timer);
    Reflect.apply(FACTOR_DESTROY, staged.custody, []);
    staged = null;
  };
  const assertLive = () => {
    if (terminal) throw failure('outcome_unknown', true);
    if (closing || closed) throw failure('closed');
  };
  const stopAdmission = () => { closing = true; eraseStaged(); resolveStop(); };
  const flow = value => { if (value !== start.flowId) throw failure('flow_mismatch'); };
  const close = () => {
    if (closed) return Promise.resolve();
    if (closePending) return closePending;
    stopAdmission();
    closePending = (async () => {
      // Keep the exact pending operation reachable. Do not race child.close
      // against a dispatched command or invent a cancellation acknowledgement.
      if (operation) await operation.catch(() => {});
      const value = exact(await owner.close(), ['schema', 'requestId', 'requestSha256', 'childPid',
        'controlSha256', 'sequence', 'sourceObservation', 'childExitObserved', 'descriptorReapCompleted',
        'observationOnly', 'browserAuthority']);
      if (value.schema !== 'apc-private-owner-close-result.v1' || value.requestId !== request.requestId
        || value.requestSha256 !== requestSha256 || !Number.isSafeInteger(value.childPid) || value.childPid < 1
        || typeof value.controlSha256 !== 'string' || !SHA.test(value.controlSha256)
        || !Number.isSafeInteger(value.sequence) || value.sequence < 1
        || value.childExitObserved !== true || value.descriptorReapCompleted !== true
        || value.observationOnly !== true || value.browserAuthority !== false) invalid();
      snapshotBrowserKernelPrivateOwnerCloseObservation(value.sourceObservation);
      closed = true;
    })().catch(error => {
      terminal = true;
      throw retainCleanup(error, 'cleanup_pending', close);
    }).finally(() => { closePending = null; });
    return closePending;
  };
  const run = (task, workInvoked = null) => {
    assertLive();
    if (operation) throw failure('busy');
    const pending = Promise.resolve().then(() => { assertLive(); return task(); })
      .then(result => { assertLive(); return result; }).catch(error => {
      // A locally settled precondition (for example a changed MFA challenge)
      // is not an uncertain provider submission. No actuation followed it.
      if (LOCAL_FAILURES.has(error) && error.state !== 'unknown' && !workInvoked?.()) throw error;
      terminal = true;
      eraseStaged();
      // No raw child error crosses the coordinator. Keep this exact owner for
      // explicit teardown; neither a result-validation failure nor an unknown
      // command permits redispatch or a fresh credential/factor attempt.
      throw retainCleanup(error, 'outcome_unknown', close);
    });
    operation = pending;
    return pending.finally(() => {
      if (operation === pending) operation = null;
      if (terminal) void close().catch(() => {});
    });
  };
  const observe = async () => snapshotBrowserKernelPrivateOwnerResult(await owner.status(), projection('status'));
  const currentChallenge = async (challengeSha256, method) => {
    const status = await observe();
    if (status.state !== 'waiting_factor' || status.challengeSha256 !== challengeSha256
      || !status.factors.includes(method)) throw failure('challenge_not_current');
    return status;
  };
  const requireStarted = () => { assertLive(); if (!started) throw failure('not_started'); };
  const manager = Object.freeze({
    compileApplication(value) {
      let selected;
      try { selected = snapshotBrowserKernelApplicationRequest(value); } catch { invalid(); }
      if (canonicalJson(selected.start) !== canonicalJson(start)) throw failure('start_mismatch');
      assertLive();
      if (operation) throw failure('busy');
      if (selected.executeRead && typeof owner.executeApplicationRead !== 'function') {
        throw failure('application_read_unavailable');
      }
      if (!selected.executeRead && typeof owner.discover !== 'function') throw failure('discovery_unavailable');
      const firstStart = !started;
      let workInvoked = false;
      // Reserve before any await. A pause, lost response, or failed start never
      // permits another credential dispatch through this application facade.
      started = true;
      return run(async () => {
        if (firstStart) {
          workInvoked = true;
          const authentication = snapshotBrowserKernelPrivateOwnerResult(await owner.start(), projection('start'));
          assertLive();
          if (authentication.status !== 'authenticated_verified') {
            return snapshotBrowserKernelApplicationResponse(authentication, selected);
          }
        }
        const status = await observe();
        assertLive();
        if (status.state !== 'authenticated_verified') {
          return snapshotBrowserKernelApplicationResponse(status, selected);
        }
        if (status.outcome !== 'open' || status.challengeSha256 !== null || status.factors.length !== 0) {
          throw failure('authentication_state_detached', true);
        }
        // Do not nest manager.run/start/discover: the same operation slot owns
        // the whole chain. No cookie export or second authentication flow.
        workInvoked = true;
        const result = snapshotBrowserKernelPrivateOwnerResult(selected.executeRead
          ? await owner.executeApplicationRead({ operationId: selected.operationId, arguments: selected.arguments })
          : await owner.discover(), projection(selected.executeRead ? 'executeApplicationRead' : 'discover'));
        assertLive();
        return snapshotBrowserKernelApplicationResponse(result, selected);
      }, () => workInvoked);
    },
    start(value) {
      const selected = validateBrowserKernelProductStart(value);
      if (canonicalJson(selected) !== canonicalJson(start) || canonicalJson(value) !== canonicalJson(start)) {
        throw failure('start_mismatch');
      }
      assertLive();
      if (started) throw failure('start_replayed');
      if (operation) throw failure('busy');
      started = true; // Reserve synchronously before awaiting the one-use start.
      return run(async () => snapshotBrowserKernelPrivateOwnerResult(await owner.start(), projection('start')));
    },
    status(value) {
      const selected = exact(value, ['flowId']); flow(selected.flowId); requireStarted();
      return run(observe); // Always query the owner; a cached state is not liveness.
    },
    read(value) {
      const selected = validateBrowserKernelProductRead(exact(value, ['schema', 'flowId', 'targetUrl', 'intentSha256']));
      flow(selected.flowId); requireStarted();
      if (selected.intentSha256 !== start.intentSha256) throw failure('intent_mismatch');
      return run(async () => {
        const result = snapshotBrowserKernelPrivateOwnerResult(
          await owner.read({ targetUrl: selected.targetUrl }), projection('read'));
        if (result.targetUrlSha256 !== sha(selected.targetUrl)
          || result.originSha256 !== sha(new URL(selected.targetUrl).origin)) {
          // The child acknowledged a different resource: this is an invalid
          // response after dispatch, not a retryable local input rejection.
          throw failure('read_result_detached', true);
        }
        return result;
      });
    },
    discover(value) {
      const selected = exact(value, ['flowId', 'intentSha256']);
      flow(selected.flowId); requireStarted();
      if (selected.intentSha256 !== start.intentSha256) throw failure('intent_mismatch');
      return run(async () => {
        const status = await observe();
        if (status.state !== 'authenticated_verified') throw failure('authentication_required');
        const result = snapshotBrowserKernelPrivateOwnerResult(await owner.discover(), projection('discover'));
        if (result.targetUrlSha256 !== sha(start.targetUrl)) throw failure('discovery_result_detached', true);
        return result;
      });
    },
    executeApplicationRead(value) {
      const selected = validateBrowserKernelProductApplicationRead(value);
      flow(selected.flowId); requireStarted();
      if (selected.intentSha256 !== start.intentSha256) throw failure('intent_mismatch');
      if (selected.targetUrl !== start.targetUrl) throw failure('target_mismatch');
      if (typeof owner.executeApplicationRead !== 'function') throw failure('application_read_unavailable');
      return run(async () => {
        if ((await observe()).state !== 'authenticated_verified') throw failure('authentication_required');
        const result = snapshotBrowserKernelPrivateOwnerResult(await owner.executeApplicationRead({
          operationId: selected.operationId, arguments: selected.arguments,
        }), projection('executeApplicationRead'));
        if (result.targetUrlSha256 !== sha(start.targetUrl) || result.selectedOperationId !== selected.operationId
          || result.argumentsSha256 !== sha(canonicalJson(selected.arguments))) throw failure('application_read_result_detached', true);
        return result;
      });
    },
    selectFactor(value) {
      const selected = exact(value, ['schema', 'flowId', 'challengeSha256', 'method']);
      flow(selected.flowId); requireStarted();
      if (selected.schema !== 'apc-browser-kernel-product-factor-selection.v1'
        || !['push', 'webauthn'].includes(selected.method)
        || typeof selected.challengeSha256 !== 'string' || !SHA.test(selected.challengeSha256)) invalid();
      if (staged !== null) throw failure('factor_already_staged');
      return run(async () => {
        await currentChallenge(selected.challengeSha256, selected.method);
        return snapshotBrowserKernelPrivateOwnerResult(await owner.selectFactor({
          challengeSha256: selected.challengeSha256, method: selected.method,
        }), projection('selectFactor'));
      });
    },
    continueOtp(value) {
      const selected = exact(value, ['schema', 'flowId', 'challengeSha256', 'factorRef']);
      flow(selected.flowId); requireStarted();
      if (selected.schema !== 'apc-browser-kernel-product-factor.v1'
        || typeof selected.challengeSha256 !== 'string' || !SHA.test(selected.challengeSha256)
        || typeof selected.factorRef !== 'string' || !REF.test(selected.factorRef)) invalid();
      if (staged === null || staged.challengeSha256 !== selected.challengeSha256 || staged.factorRef !== selected.factorRef) {
        throw failure('private_factor_required');
      }
      const factor = staged;
      return run(async () => {
        try {
          await currentChallenge(selected.challengeSha256, 'otp');
          if (staged !== factor || Date.now() >= factor.expiresAtMs) throw failure('factor_expired');
          factorMetadata(factor.custody);
          clearTimeout(factor.timer); staged = null;
          const transfer = createBrowserKernelPrivateOwnerFactorTransfer({ request,
            challengeSha256: selected.challengeSha256, factorRef: selected.factorRef, factorCustody: factor.custody });
          return snapshotBrowserKernelPrivateOwnerResult(await owner.continueOtp(transfer), projection('continueOtp'));
        } finally {
          if (staged === factor) { clearTimeout(factor.timer); staged = null; }
          Reflect.apply(FACTOR_DESTROY, factor.custody, []);
        }
      });
    },
    follow() { throw failure('structured_selection_required'); },
    async closeFlow(value) {
      const selected = exact(value, ['flowId']); flow(selected.flowId);
      await close();
      return Object.freeze({ status: 'closed', flowId: start.flowId });
    },
    close,
  });
  const stageFactor = async value => {
    const selected = shallow(value, ['flowId', 'challengeSha256', 'factorRef', 'factorCustody', 'expiresAtMs']);
    const custody = selected.factorCustody;
    if (!custody || types.isProxy(custody) || Object.getPrototypeOf(custody) !== FACTOR_PROTOTYPE
      || Reflect.ownKeys(custody).length !== 0) invalid();
    // Brand-check without invoking an arbitrary method or damaging a repeated
    // handle whose original operation still owns the factor.
    try { Reflect.apply(FACTOR_SLOT, custody, []); } catch { invalid(); }
    if (CLAIMED_FACTORS.has(custody)) throw failure('factor_replayed');
    CLAIMED_FACTORS.add(custody);
    let admitted = false;
    try {
      flow(selected.flowId); requireStarted();
      if (operation || staged !== null) throw failure('busy');
      if (typeof selected.challengeSha256 !== 'string' || !SHA.test(selected.challengeSha256)
        || typeof selected.factorRef !== 'string' || !REF.test(selected.factorRef)
        || !Number.isSafeInteger(selected.expiresAtMs) || selected.expiresAtMs <= Date.now()
        || selected.expiresAtMs > Date.now() + 300000 || Reflect.apply(FACTOR_ZEROED, custody, [])) invalid();
      const expiresAtMs = Math.min(selected.expiresAtMs, factorMetadata(custody).expiresAtMs);
      await run(async () => {
        await currentChallenge(selected.challengeSha256, 'otp');
        assertLive();
        factorMetadata(custody);
        if (Date.now() >= expiresAtMs) throw failure('factor_expired');
        const item = { custody, challengeSha256: selected.challengeSha256, factorRef: selected.factorRef,
          expiresAtMs, timer: null };
        item.timer = setTimeout(() => { if (staged === item) eraseStaged(); }, expiresAtMs - Date.now());
        item.timer.unref(); staged = item; admitted = true;
      });
      return Object.freeze({ schema: 'apc-private-owner-factor-staged.v1', flowId: start.flowId,
        challengeSha256: selected.challengeSha256, privateValuesIncluded: false, browserAuthority: false });
    } finally { if (!admitted) Reflect.apply(FACTOR_DESTROY, custody, []); }
  };
  if (!types.isPromise(owner.whenExited)) invalid();
  // The fixed launcher supplies this exact child's exit observation. Do not
  // confuse an unexpected exit with a successful close receipt or retry work.
  void Reflect.apply(Promise.prototype.then, owner.whenExited, [() => {
    if (closing || closed) return;
    terminal = true; stopAdmission(); void close().catch(() => {});
  }]);
  return Object.freeze({ manager, stageFactor, stopAdmission, stopping });
}

export async function prepareBrowserKernelPrivateInstalledCoordinator(value) {
  if (arguments.length !== 1) invalid();
  const shape = snapshotBrowserKernelShallowRecord(value, options);
  const hasSignal = Object.hasOwn(shape, 'signal');
  const input = shallow(shape, ['request', 'coordinatorOptions', ...(hasSignal ? ['signal'] : [])]);
  const request = snapshotBrowserKernelPrivateOwnerRequest(input.request);
  if (request.schema !== 'apc-private-owner-committed-start.v1') invalid();
  const config = coordinatorConfiguration(input.coordinatorOptions);
  // Prepare the actual fixed installed child before a short-lived form
  // transfer is even accepted. No injectable launcher/factory is a product API.
  const prepared = await prepareBrowserKernelPrivateInstalledOwner({ request, ...(hasSignal ? { signal: input.signal } : {}) });
  let claimed = false, stopping = false, accepting = null, privateSession = null, coordinator = null, closing = null;
  const cleanup = async () => {
    const failures = [];
    if (coordinator) { try { await coordinator.close(); } catch (error) { failures.push(error); } }
    try { if (privateSession) await privateSession.manager.close(); else await prepared.close(); }
    catch (error) { failures.push(error); }
    if (failures.length) {
      const error = retainCleanup(failures[0], 'cleanup_pending', cleanup);
      for (const nested of failures.slice(1).map(browserKernelProductRuntimeBundleSourceRecoveryOwner)) retainNestedCleanup(error, nested);
      throw error;
    }
  };
  const close = () => {
    stopping = true;
    privateSession?.stopAdmission();
    if (closing) return closing;
    closing = (async () => { if (accepting) await accepting.catch(() => {}); await cleanup(); })()
      .finally(() => { closing = null; });
    return closing;
  };
  return Object.freeze({
    accept(transfer) {
      if (arguments.length !== 1 || stopping) return Promise.reject(failure('closed'));
      if (claimed) return Promise.reject(failure('handoff_replayed'));
      claimed = true;
      accepting = (async () => {
        const owner = await prepared.accept(transfer);
        privateSession = ownerManager(owner, request);
        if (stopping) throw failure('closed');
        coordinator = await startJobCoordinator({ ...config, browserKernelProductManager: privateSession.manager,
          browserKernelProductManagerOwned: true });
        if (stopping) throw failure('closed');
        const handle = Object.freeze({
          socketPath: config.socketPath, flowId: request.expectedStart.flowId,
          ownerGenerationSha256: sha(config.ownerGeneration),
          stageFactor: privateSession.stageFactor, close,
        });
        PRIVATE_COORDINATORS.set(handle, Object.freeze({
          binding: Object.freeze({ flowId: request.expectedStart.flowId, ownerGenerationSha256: sha(config.ownerGeneration) }),
          stageFactor: privateSession.stageFactor,
          stopping: privateSession.stopping,
          async closeAfterResponses() {
            // The closeFlow reply may still be queued on an accepted socket.
            // Drain that reply before generic teardown destroys connections.
            try { await coordinator.closeAfterResponses(); await close(); }
            catch (error) { throw retainCleanup(error, 'cleanup_pending', close); }
          },
        }));
        return handle;
      })().catch(async error => {
        stopping = true;
        try { await cleanup(); }
        catch (cleanupError) {
          const nested = browserKernelProductRuntimeBundleSourceRecoveryOwner(error);
          retainNestedCleanup(cleanupError, nested);
          throw cleanupError;
        }
        throw retainCleanup(error, 'startup_failed', cleanup);
      });
      return accepting;
    },
    close,
  });
}

// Private composition points accept only a handle produced above, never a
// lookalike with caller-supplied factor/browser callbacks. This local brand is
// not upstream broker authentication or installed-code attestation.
export function readBrowserKernelPrivateInstalledCoordinatorBinding(handle) {
  if (arguments.length !== 1 || types.isProxy(handle)) invalid();
  const record = PRIVATE_COORDINATORS.get(handle);
  if (!record) invalid();
  return record.binding;
}

export function stageBrowserKernelPrivateInstalledCoordinatorFactor(handle, value) {
  if (arguments.length !== 2 || types.isProxy(handle)) invalid();
  const record = PRIVATE_COORDINATORS.get(handle);
  if (!record) invalid();
  return record.stageFactor(value);
}

export function waitBrowserKernelPrivateInstalledCoordinatorStop(handle) {
  if (arguments.length !== 1 || types.isProxy(handle)) invalid();
  const record = PRIVATE_COORDINATORS.get(handle);
  if (!record) invalid();
  // Resolves when admission has stopped, not when teardown is proven.
  return record.stopping;
}

export function closeBrowserKernelPrivateInstalledCoordinatorAfterResponses(handle) {
  if (arguments.length !== 1 || types.isProxy(handle)) invalid();
  const record = PRIVATE_COORDINATORS.get(handle);
  if (!record) invalid();
  return record.closeAfterResponses();
}
