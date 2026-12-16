import { createHash, randomBytes } from 'node:crypto';

import {
  BrowserKernelFlowCustodyRouter,
  BrowserKernelOneTimeFactorCustody,
} from './browser-kernel-custody.mjs';
import { BROWSER_KERNEL_MAX_FACTOR_DISPATCHES } from './browser-kernel-contract.mjs';
import { canonicalJson } from './canonical-json.mjs';
import { snapshotBrowserKernelApplicationReadSelection, snapshotBrowserKernelApplicationReadResult } from './browser-kernel-application-read-result.mjs';
import { snapshotBrowserKernelExactRecord } from './browser-kernel-plain-snapshot.mjs';

const SHA256 = /^[a-f0-9]{64}$/u;
const UUID = /^[a-f0-9]{8}-[a-f0-9]{4}-[1-8][a-f0-9]{3}-[89ab][a-f0-9]{3}-[a-f0-9]{12}$/u;
const FACTOR_ORDER = Object.freeze(['otp', 'push', 'webauthn']);

export class BrowserKernelProductFlowError extends Error {
  constructor(code, message) {
    super(message);
    this.name = 'BrowserKernelProductFlowError';
    this.code = code;
  }
}

function fail(code, message) {
  throw new BrowserKernelProductFlowError(code, message);
}

function callable(value, field) {
  if (typeof value !== 'function') {
    fail('browser_kernel_product_flow_configuration_invalid', `${field} must be a function`);
  }
  return value;
}

function digest(value) {
  return createHash('sha256').update(value).digest('hex');
}

function sha(value, field) {
  if (typeof value !== 'string' || !SHA256.test(value)) {
    fail('browser_kernel_product_flow_input_invalid', `${field} must be SHA-256`);
  }
  return value;
}

function slot(value, field) {
  if (typeof value !== 'string' || !UUID.test(value)) {
    fail('browser_kernel_product_flow_input_invalid', `${field} must be an opaque slot UUID`);
  }
  return value;
}

/**
 * One cohesive APC product-flow owner above the private Browser Kernel.
 * It preserves the same browser context across an MFA pause, accepts only an
 * opaque later factor custody capability, and owns terminal teardown. It does
 * not expose its coordinator, runtime, browser, page, or custody values.
 */
export class BrowserKernelProductFlow {
  #authenticated = false;
  #authenticatedRead;
  #authenticatedFollow;
  #challenge = null;
  #challengeExpiresAtMs = null;
  #factorDeadlineAtMs = null;
  #factorRejectionSettlement = null;
  #factorSlotId = null;
  #clock;
  #closed = false;
  #closeComplete = false;
  #closePending = null;
  #coordinator;
  #credential;
  #custody;
  #custodyDestroyed = false;
  #factors = Object.freeze([]);
  #readActive = null;
  #started = false;
  #supervisor;
  #sessionCheckpoint;
  #discoverApplication;
  #executeApplicationRead;
  #teardown;
  #teardownComplete = false;
  #verification;

  constructor({
    coordinator,
    privateFlow,
    supervisor,
    custodyRouter,
    credentialSlots,
    credentialCustodyBindingSha256,
    verification,
    teardown,
    authenticatedRead,
    authenticatedFollow,
    sessionCheckpoint = null,
    discoverApplication = null,
    executeApplicationRead = null,
    clock = Date.now,
  } = {}) {
    callable(coordinator?.run, 'coordinator.run');
    callable(privateFlow?.destroy, 'privateFlow.destroy');
    callable(supervisor?.snapshot, 'supervisor.snapshot');
    if (!(custodyRouter instanceof BrowserKernelFlowCustodyRouter)
      || !Array.isArray(credentialSlots)
      || credentialSlots.length !== 2) {
      fail('browser_kernel_product_flow_configuration_invalid', 'custody and credential slots are invalid');
    }
    const byClass = new Map(credentialSlots.map(item => [item?.grantClass, item?.grantSlotId]));
    if (byClass.size !== 2 || !byClass.has('username') || !byClass.has('password')) {
      fail('browser_kernel_product_flow_configuration_invalid', 'username and password slots are required');
    }
    slot(byClass.get('username'), 'username slot');
    slot(byClass.get('password'), 'password slot');
    if (!verification || typeof verification !== 'object' || Array.isArray(verification)
      || Object.keys(verification).sort().join(',') !== [
        'expectedAccountBindingSha256', 'expectedApplicationOriginSha256',
        'freshnessNonceSha256', 'verificationPermitSha256',
      ].sort().join(',')) {
      fail('browser_kernel_product_flow_configuration_invalid', 'verification binding is invalid');
    }
    this.#coordinator = coordinator;
    this.#supervisor = supervisor;
    this.#custody = custodyRouter;
    this.#credential = Object.freeze({
      usernameSlotId: byClass.get('username'),
      passwordSlotId: byClass.get('password'),
      credentialCustodyBindingSha256: sha(
        credentialCustodyBindingSha256, 'credential custody binding',
      ),
    });
    this.#verification = Object.freeze({
      verificationPermitSha256: sha(
        verification.verificationPermitSha256, 'verification permit',
      ),
      freshnessNonceSha256: sha(verification.freshnessNonceSha256, 'freshness nonce'),
      expectedAccountBindingSha256: sha(
        verification.expectedAccountBindingSha256, 'account binding',
      ),
      expectedApplicationOriginSha256: sha(
        verification.expectedApplicationOriginSha256, 'application origin',
      ),
    });
    this.#teardown = callable(teardown, 'teardown');
    this.#authenticatedRead = callable(authenticatedRead, 'authenticatedRead');
    this.#authenticatedFollow = callable(authenticatedFollow, 'authenticatedFollow');
    this.#sessionCheckpoint = sessionCheckpoint === null
      ? null : callable(sessionCheckpoint, 'sessionCheckpoint');
    this.#discoverApplication = discoverApplication === null
      ? null : callable(discoverApplication, 'discoverApplication');
    this.#executeApplicationRead = executeApplicationRead === null
      ? null : callable(executeApplicationRead, 'executeApplicationRead');
    this.#clock = callable(clock, 'clock');
  }

  #assertLive() {
    if (this.#closed) fail('browser_kernel_product_flow_closed', 'product flow is closed');
  }

  #issueFactorChallenge() {
    const now = this.#clock();
    this.#factorDeadlineAtMs ??= now + 4 * 60 * 1_000;
    if (now >= this.#factorDeadlineAtMs) {
      fail(
        'browser_kernel_product_flow_challenge_invalid',
        'bounded MFA retry deadline is exhausted',
      );
    }
    const snapshot = this.#supervisor.snapshot();
    this.#challenge = digest(Buffer.concat([
      Buffer.from('APC-BROWSER-KERNEL-MFA-CHALLENGE-V1\0', 'utf8'),
      Buffer.from(snapshot.flowId, 'utf8'),
      randomBytes(32),
    ]));
    this.#challengeExpiresAtMs = this.#factorDeadlineAtMs;
    return snapshot;
  }

  async #project(result) {
    this.#assertLive();
    if (result?.status === 'authenticated_verified') {
      const checkpoint = this.#sessionCheckpoint === null
        ? null : await this.#sessionCheckpoint();
      this.#assertLive();
      if (checkpoint !== null && (!checkpoint || typeof checkpoint !== 'object'
        || Object.keys(checkpoint).sort().join(',')
          !== ['candidateOnly', 'capsuleRefSha256', 'lifecycle'].sort().join(',')
        || checkpoint.lifecycle !== 'context_active' || checkpoint.candidateOnly !== true
        || !SHA256.test(checkpoint.capsuleRefSha256 ?? ''))) {
        fail('browser_kernel_product_flow_result_invalid', 'session checkpoint result is invalid');
      }
      this.#authenticated = true;
      this.#factors = Object.freeze([]);
      this.#challenge = null;
      this.#challengeExpiresAtMs = null;
      this.#factorDeadlineAtMs = null;
      this.#factorRejectionSettlement = null;
      this.#factorSlotId = null;
      return Object.freeze({
        schema: 'apc-browser-kernel-product-flow.v1',
        flowId: result.flowId,
        status: 'authenticated_verified',
        accountBindingSha256: result.accountBindingSha256,
        observationSha256: result.observationSha256,
        sameContext: true,
        freshRead: true,
        challengeSha256: null,
        dispatched: true,
        browserAuthority: false,
        ...(checkpoint ? { sessionCapsuleRefSha256: checkpoint.capsuleRefSha256 } : {}),
      });
    }
    if (result?.status === 'factor_rejected') {
      const settlement = result.factorRejectionSettlement;
      if (result.factor !== 'otp'
        || !Array.isArray(result.availableFactors)
        || result.availableFactors.length !== 1
        || result.availableFactors[0] !== 'otp'
        || !UUID.test(result.factorAttemptId ?? '')
        || !Number.isSafeInteger(result.factorDispatches)
        || result.factorDispatches < 1
        || result.factorDispatches >= BROWSER_KERNEL_MAX_FACTOR_DISPATCHES
        || result.automaticRedispatch !== false
        || result.browserAuthority !== false
        || !settlement || typeof settlement !== 'object' || Array.isArray(settlement)
        || Object.keys(settlement).sort().join(',') !== [
          'schema', 'attemptId', 'factorSlotId', 'observationSha256',
          'verificationSha256', 'outcome', 'durableSettlement',
          'automaticRedispatch', 'browserAuthority',
        ].sort().join(',')
        || settlement.schema !== 'apc-browser-kernel-factor-rejection-settlement.v1'
        || settlement.attemptId !== result.factorAttemptId
        || settlement.factorSlotId !== this.#factorSlotId
        || !UUID.test(settlement.attemptId ?? '')
        || !UUID.test(settlement.factorSlotId ?? '')
        || !SHA256.test(settlement.observationSha256 ?? '')
        || !SHA256.test(settlement.verificationSha256 ?? '')
        || settlement.outcome !== 'provider_rejected'
        || settlement.durableSettlement !== true
        || settlement.automaticRedispatch !== false
        || settlement.browserAuthority !== false) {
        fail('browser_kernel_product_flow_result_invalid', 'factor rejection is not durably settled');
      }
      const snapshot = this.#supervisor.snapshot();
      if (snapshot.usage?.factorDispatches !== result.factorDispatches) {
        fail('browser_kernel_product_flow_result_invalid', 'factor rejection count is detached');
      }
      this.#factorRejectionSettlement = Object.freeze({ ...settlement });
      this.#factors = Object.freeze(['otp']);
      this.#issueFactorChallenge();
      return Object.freeze({
        schema: 'apc-browser-kernel-product-flow.v1',
        flowId: snapshot.flowId,
        status: 'factor_rejected',
        factor: 'otp',
        factors: Object.freeze(['otp']),
        challengeSha256: this.#challenge,
        factorAttemptId: settlement.attemptId,
        factorAttemptsRemaining:
          BROWSER_KERNEL_MAX_FACTOR_DISPATCHES - result.factorDispatches,
        credentialDispatches: snapshot.usage?.credentialDispatches ?? 0,
        factorDispatches: snapshot.usage?.factorDispatches ?? 0,
        applicationMutations: snapshot.usage?.applicationMutations ?? 0,
        automaticRedispatch: false,
        dispatched: true,
        browserAuthority: false,
      });
    }
    if (result?.status !== 'factor_required') {
      fail('browser_kernel_product_flow_result_invalid', 'authentication result is not a closed product state');
    }
    const availableFactors = result.availableFactors === undefined
      && result.factor === 'otp' ? ['otp'] : result.availableFactors;
    if (!Array.isArray(availableFactors) || availableFactors.length < 1
      || availableFactors.length > FACTOR_ORDER.length
      || new Set(availableFactors).size !== availableFactors.length
      || availableFactors.some(method => !FACTOR_ORDER.includes(method))
      || [...availableFactors].sort(
        (left, right) => FACTOR_ORDER.indexOf(left) - FACTOR_ORDER.indexOf(right),
      ).join(',') !== availableFactors.join(',')
      || result.factor !== (availableFactors.includes('otp') ? 'otp' : null)
      || result.browserAuthority !== false) {
      fail('browser_kernel_product_flow_result_invalid', 'factor inventory is invalid');
    }
    this.#factors = Object.freeze([...availableFactors]);
    const snapshot = this.#issueFactorChallenge();
    return Object.freeze({
      schema: 'apc-browser-kernel-product-flow.v1',
      flowId: snapshot.flowId,
      status: 'mfa_required',
      factor: availableFactors.includes('otp') ? 'otp' : null,
      factors: Object.freeze([...availableFactors]),
      challengeSha256: this.#challenge,
      credentialDispatches: snapshot.usage?.credentialDispatches ?? 0,
      factorDispatches: snapshot.usage?.factorDispatches ?? 0,
      applicationMutations: snapshot.usage?.applicationMutations ?? 0,
      dispatched: true,
      browserAuthority: false,
    });
  }

  async start() {
    this.#assertLive();
    if (this.#started) fail('browser_kernel_product_flow_replay', 'product flow start is one-use');
    this.#started = true;
    try {
      const result = await this.#coordinator.run({
        ...this.#credential,
        ...this.#verification,
      });
      this.#assertLive();
      return await this.#project(result);
    } catch (error) {
      const closedBeforeFailure = this.#closed;
      await this.close('authentication_start_failed').catch(() => undefined);
      if (closedBeforeFailure) this.#assertLive();
      throw error;
    }
  }

  async continueOtp({
    challengeSha256,
    factorCustody,
    factorSlotId,
    factorCustodyBindingSha256,
  } = {}) {
    let transferred = false;
    try {
      this.#assertLive();
      slot(factorSlotId, 'factorSlotId');
      sha(factorCustodyBindingSha256, 'factor custody binding');
      if (!(factorCustody instanceof BrowserKernelOneTimeFactorCustody)
        || factorCustody.slotId() !== factorSlotId) {
        fail('browser_kernel_product_flow_input_invalid', 'one OTP custody capability is required');
      }
      if (!this.#started || this.#challenge === null
        || !this.#factors.includes('otp')
        || challengeSha256 !== this.#challenge
        || this.#clock() >= this.#challengeExpiresAtMs) {
        fail('browser_kernel_product_flow_challenge_invalid', 'MFA challenge is absent, stale, or replayed');
      }
      if (this.#factorRejectionSettlement === null) {
        this.#custody.installFactor(factorCustody);
      } else {
        this.#custody.replaceFactor(factorCustody, this.#factorRejectionSettlement);
        this.#factorRejectionSettlement = null;
      }
      transferred = true;
      this.#factorSlotId = factorSlotId;
      this.#challenge = null;
      this.#challengeExpiresAtMs = null;
      this.#factors = Object.freeze([]);
      const result = await this.#coordinator.run({
        otpSlotId: factorSlotId,
        factorCustodyBindingSha256,
        ...this.#verification,
      });
      this.#assertLive();
      return await this.#project(result);
    } catch (error) {
      const closedBeforeFailure = this.#closed;
      if (transferred) {
        await this.close('factor_continuation_failed').catch(() => undefined);
      } else if (factorCustody instanceof BrowserKernelOneTimeFactorCustody
        && !factorCustody.isZeroed()) {
        factorCustody.destroy();
      }
      if (closedBeforeFailure) this.#assertLive();
      throw error;
    }
  }

  async selectFactor({ challengeSha256, method } = {}) {
    this.#assertLive();
    if (!['push', 'webauthn'].includes(method)) {
      fail('browser_kernel_product_flow_input_invalid', 'factor method is unsupported');
    }
    if (!this.#started || this.#challenge === null
      || challengeSha256 !== this.#challenge
      || !this.#factors.includes(method)
      || this.#clock() >= this.#challengeExpiresAtMs) {
      fail('browser_kernel_product_flow_challenge_invalid', 'MFA challenge is absent, stale, or replayed');
    }
    if (method === 'webauthn') {
      fail(
        'browser_kernel_product_webauthn_authenticator_unavailable',
        'WebAuthn requires an APC-authorized authenticator capability',
      );
    }
    this.#challenge = null;
    this.#challengeExpiresAtMs = null;
    this.#factors = Object.freeze([]);
    try {
      const result = await this.#coordinator.run({
        factorMethod: method,
        ...this.#verification,
      });
      this.#assertLive();
      return await this.#project(result);
    } catch (error) {
      const closedBeforeFailure = this.#closed;
      await this.close('factor_selection_failed').catch(() => undefined);
      if (closedBeforeFailure) this.#assertLive();
      throw error;
    }
  }

  status() {
    this.#assertLive();
    const snapshot = this.#supervisor.snapshot();
    return Object.freeze({
      schema: 'apc-browser-kernel-product-flow-status.v1',
      flowId: snapshot.flowId,
      state: snapshot.state,
      outcome: snapshot.outcome,
      challengeSha256: this.#challenge,
      factors: this.#factors,
      credentialDispatches: snapshot.usage?.credentialDispatches ?? 0,
      factorDispatches: snapshot.usage?.factorDispatches ?? 0,
      applicationMutations: snapshot.usage?.applicationMutations ?? 0,
      automaticRedispatch: false,
      browserAuthority: false,
    });
  }

  async discover(request) {
    this.#assertLive();
    if (!this.#started || !this.#authenticated) {
      fail('browser_kernel_product_flow_not_authenticated',
        'private discovery requires a verified live product session');
    }
    if (this.#discoverApplication === null) {
      fail('browser_kernel_product_flow_discovery_unavailable', 'private compiler acquisition is unavailable');
    }
    if (this.#readActive !== null) {
      fail('browser_kernel_product_flow_read_active', 'one authenticated read is already active');
    }
    const operation = Promise.resolve().then(() => {
      this.#assertLive();
      return this.#discoverApplication(request);
    });
    this.#readActive = operation;
    try {
      const result = await operation;
      this.#assertLive();
      if (result?.schema !== 'apc-browser-kernel-private-discovery-result.v1'
        || result.flowId !== request.flowId || result.intentSha256 !== request.intentSha256
        || result.operationExecuted !== false || result.taskPlanningUsed !== false
        || result.browserAuthority !== false) {
        fail('browser_kernel_product_flow_discovery_unproved', 'private discovery returned a detached catalog');
      }
      return result;
    } finally {
      if (this.#readActive === operation) this.#readActive = null;
    }
  }

  async executeApplicationRead(request) {
    this.#assertLive();
    if (!this.#started || !this.#authenticated) {
      fail('browser_kernel_product_flow_not_authenticated', 'selected reads require a verified live product session');
    }
    if (this.#executeApplicationRead === null) {
      fail('browser_kernel_product_flow_application_read_unavailable', 'selected application read transport is unavailable');
    }
    if (this.#readActive !== null) fail('browser_kernel_product_flow_read_active', 'one authenticated read is already active');
    request = snapshotBrowserKernelExactRecord(request,
      ['schema', 'flowId', 'targetUrl', 'intentSha256', 'operationId', 'arguments'], {
        fail, code: 'browser_kernel_product_flow_input_invalid', field: 'selected application read',
      });
    if (request.schema !== 'apc-browser-kernel-product-read.v1' || request.flowId !== this.#supervisor.snapshot().flowId
      || typeof request.targetUrl !== 'string' || request.targetUrl.length > 4096
      || typeof request.intentSha256 !== 'string' || !SHA256.test(request.intentSha256)) {
      fail('browser_kernel_product_flow_input_invalid', 'selected read does not match the active product flow');
    }
    const selection = snapshotBrowserKernelApplicationReadSelection({ operationId: request.operationId, arguments: request.arguments });
    const operation = Promise.resolve().then(() => { this.#assertLive(); return this.#executeApplicationRead(request); });
    this.#readActive = operation;
    try {
      const result = snapshotBrowserKernelApplicationReadResult(await operation);
      this.#assertLive();
      if (result.flowId !== request.flowId || result.flowId !== this.#supervisor.snapshot().flowId
        || result.intentSha256 !== request.intentSha256 || result.targetUrlSha256 !== digest(request.targetUrl)
        || result.selectedOperationId !== selection.operationId
        || result.argumentsSha256 !== digest(canonicalJson(selection.arguments))) {
        fail('browser_kernel_product_flow_application_read_unproved', 'selected read returned a detached result');
      }
      return result;
    } finally { if (this.#readActive === operation) this.#readActive = null; }
  }

  async read(request) {
    this.#assertLive();
    if (!this.#started || !this.#authenticated) {
      fail(
        'browser_kernel_product_flow_not_authenticated',
        'authenticated reads require a verified live product session',
      );
    }
    if (this.#readActive !== null) {
      fail('browser_kernel_product_flow_read_active', 'one authenticated read is already active');
    }
    const operation = Promise.resolve().then(() => {
      this.#assertLive();
      return this.#authenticatedRead(request);
    });
    this.#readActive = operation;
    let result;
    try {
      result = await operation;
    } catch (error) {
      if (this.#closed) this.#assertLive();
      throw error;
    } finally {
      if (this.#readActive === operation) this.#readActive = null;
    }
    this.#assertLive();
    if (!result || typeof result !== 'object' || Array.isArray(result)
      || Object.keys(result).sort().join(',') !== [
        'accountBindingSha256', 'applicationMutations', 'browserAuthority',
        'effectivenessEvidenceSha256', 'flowId', 'freshRead',
        'observationSha256', 'originSha256', 'sameContext', 'schema', 'status',
        'targetUrlSha256',
      ].sort().join(',')
      || result.schema !== 'apc-browser-kernel-product-read-result.v1'
      || result.status !== 'verified_read'
      || result.flowId !== this.#supervisor.snapshot().flowId
      || ![result.accountBindingSha256, result.observationSha256,
        result.originSha256, result.targetUrlSha256,
        result.effectivenessEvidenceSha256].every(value => SHA256.test(value ?? ''))
      || result.sameContext !== true || result.freshRead !== true
      || result.applicationMutations !== 0 || result.browserAuthority !== false) {
      fail('browser_kernel_product_flow_result_invalid', 'authenticated read result is invalid');
    }
    return Object.freeze({ ...result });
  }

  async follow(request) {
    this.#assertLive();
    if (!this.#started || !this.#authenticated) {
      fail(
        'browser_kernel_product_flow_not_authenticated',
        'authenticated navigation requires a verified live product session',
      );
    }
    if (this.#readActive !== null) {
      fail('browser_kernel_product_flow_read_active', 'one authenticated read is already active');
    }
    const operation = Promise.resolve().then(() => {
      this.#assertLive();
      return this.#authenticatedFollow(request);
    });
    this.#readActive = operation;
    let result;
    try {
      result = await operation;
    } catch (error) {
      if (this.#closed) this.#assertLive();
      throw error;
    } finally {
      if (this.#readActive === operation) this.#readActive = null;
    }
    this.#assertLive();
    if (!result || typeof result !== 'object' || Array.isArray(result)
      || Object.keys(result).sort().join(',') !== [
        'accountBindingSha256', 'applicationMutations', 'browserAuthority',
        'effectivenessEvidenceSha256', 'flowId', 'freshRead', 'intentSha256',
        'observationSha256', 'originSha256', 'sameContext', 'schema', 'status',
        'targetUrlSha256',
      ].sort().join(',')
      || result.schema !== 'apc-browser-kernel-product-follow-result.v1'
      || result.status !== 'verified_navigation'
      || result.flowId !== this.#supervisor.snapshot().flowId
      || ![result.accountBindingSha256, result.observationSha256,
        result.originSha256, result.targetUrlSha256, result.intentSha256,
        result.effectivenessEvidenceSha256]
        .every(value => SHA256.test(value ?? ''))
      || result.sameContext !== true || result.freshRead !== true
      || result.applicationMutations !== 0 || result.browserAuthority !== false) {
      fail('browser_kernel_product_flow_result_invalid', 'authenticated navigation result is invalid');
    }
    return Object.freeze({ ...result });
  }

  async close(reasonCode = 'product_flow_closed') {
    if (this.#closeComplete) return;
    if (this.#closePending !== null) return this.#closePending;
    this.#closed = true;
    this.#challenge = null;
    this.#challengeExpiresAtMs = null;
    this.#factorDeadlineAtMs = null;
    this.#factorRejectionSettlement = null;
    this.#factorSlotId = null;
    this.#factors = Object.freeze([]);
    this.#closePending = (async () => {
      let firstError = null;
      // Teardown is the cancellation/containment boundary.  A read may be
      // waiting on a worker that only settles once that boundary runs, so do
      // not make teardown depend on the read completing first.  The read
      // method owns its rejection path and rechecks #closed before projection.
      if (this.#readActive !== null) {
        void this.#readActive.catch(() => undefined);
      }
      if (!this.#custodyDestroyed) {
        try {
          this.#custody.destroy();
          this.#custodyDestroyed = true;
        } catch (error) {
          firstError ??= error;
        }
      }
      // Zero credential/factor custody before awaiting private teardown.  A
      // hung worker cleanup must not prolong custody lifetime; both cleanup
      // steps retain independent completion state for a later retry.
      if (!this.#teardownComplete) {
        try {
          await this.#teardown({ reasonCode });
          this.#teardownComplete = true;
        } catch (error) {
          firstError ??= error;
        }
      }
      if (firstError) throw firstError;
      this.#closeComplete = true;
    })().finally(() => { this.#closePending = null; });
    return this.#closePending;
  }
}

export function browserKernelProductFlowVersion() {
  return 'b3-browser-kernel-product-flow-v3';
}
