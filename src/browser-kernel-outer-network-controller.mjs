import { randomUUID } from 'node:crypto';

import { BrowserKernelOuterNetworkBoundary } from './browser-kernel-outer-network-boundary.mjs';

const UUID = /^[a-f0-9]{8}-[a-f0-9]{4}-[1-8][a-f0-9]{3}-[89ab][a-f0-9]{3}-[a-f0-9]{12}$/u;
const SHA256 = /^[a-f0-9]{64}$/u;

export class BrowserKernelOuterNetworkControllerError extends Error {
  constructor(code, message) {
    super(message);
    this.name = 'BrowserKernelOuterNetworkControllerError';
    this.code = code;
  }
}

function fail(code, message) {
  throw new BrowserKernelOuterNetworkControllerError(code, message);
}

function exact(value, keys, field) {
  if (!value || typeof value !== 'object' || Array.isArray(value)
    || Object.keys(value).sort().join(',') !== [...keys].sort().join(',')) {
    fail('browser_kernel_outer_network_controller_shape_invalid', `${field} has an invalid shape`);
  }
  return value;
}

function identity(value, field) {
  if (typeof value !== 'string' || !UUID.test(value)) {
    fail('browser_kernel_outer_network_controller_shape_invalid', `${field} must be a UUID`);
  }
  return value;
}

function digest(value, field) {
  if (typeof value !== 'string' || !SHA256.test(value)) {
    fail('browser_kernel_outer_network_controller_shape_invalid', `${field} must be SHA-256`);
  }
  return value;
}

function integer(value, field) {
  if (!Number.isSafeInteger(value) || value < 0) {
    fail('browser_kernel_outer_network_controller_shape_invalid', `${field} is invalid`);
  }
  return value;
}

function callable(value, field) {
  if (typeof value !== 'function') {
    fail('browser_kernel_outer_network_controller_configuration_invalid', `${field} is required`);
  }
  return value;
}

function boundedCall(operation, timeoutMs, code) {
  return new Promise((resolve, reject) => {
    const timer = setTimeout(() => {
      reject(new BrowserKernelOuterNetworkControllerError(code, 'outer-host operation timed out'));
    }, timeoutMs);
    Promise.resolve().then(operation).then(
      value => { clearTimeout(timer); resolve(value); },
      error => { clearTimeout(timer); reject(error); },
    );
  });
}

function trackedCall(operation) {
  const tracked = {
    settled: false,
    outcome: null,
    promise: null,
  };
  tracked.promise = Promise.resolve().then(operation).then(
    value => {
      tracked.settled = true;
      tracked.outcome = Object.freeze({ fulfilled: true, value });
      return tracked.outcome;
    },
    error => {
      tracked.settled = true;
      tracked.outcome = Object.freeze({ fulfilled: false, error });
      return tracked.outcome;
    },
  );
  return tracked;
}

async function boundedTracked(tracked, timeoutMs, code) {
  const outcome = await boundedCall(() => tracked.promise, timeoutMs, code);
  if (!outcome.fulfilled) throw outcome.error;
  return outcome.value;
}

function checkedAttachResult(value, expected) {
  exact(value, [
    'schema', 'attachmentId', 'targetId', 'leaseId', 'boundaryId',
    'outerAttestationSha256', 'hostProcessSha256', 'profileSha256',
    'networkNamespaceSha256', 'attachedAtMs', 'browserAuthority',
  ], 'outer-host attachment');
  if (value.schema !== 'apc-browser-kernel-outer-host-attachment.v1'
    || value.attachmentId !== expected.attachmentId
    || value.targetId !== expected.targetId || value.leaseId !== expected.leaseId
    || value.boundaryId !== expected.boundaryId
    || value.outerAttestationSha256 !== expected.outerAttestationSha256
    || value.browserAuthority !== false) {
    fail('browser_kernel_outer_network_controller_attestation_invalid', 'outer-host attachment is detached');
  }
  identity(value.attachmentId, 'attachmentId');
  for (const field of [
    'hostProcessSha256', 'profileSha256', 'networkNamespaceSha256',
  ]) digest(value[field], field);
  integer(value.attachedAtMs, 'attachedAtMs');
  return Object.freeze({ ...value });
}

function checkedDetachResult(value, attachment) {
  exact(value, [
    'schema', 'attachmentId', 'targetId', 'leaseId', 'boundaryId',
    'outerAttestationSha256', 'hostProcessSha256', 'profileSha256',
    'networkNamespaceSha256', 'openSocketCount', 'postCloseActivityCount',
    'processTreeGone', 'profileDestroyed', 'networkNamespaceDestroyed',
    'observedAtMs', 'browserAuthority',
  ], 'outer-host teardown');
  if (value.schema !== 'apc-browser-kernel-outer-host-teardown.v1'
    || value.attachmentId !== attachment.attachmentId
    || value.targetId !== attachment.targetId || value.leaseId !== attachment.leaseId
    || value.boundaryId !== attachment.boundaryId
    || value.outerAttestationSha256 !== attachment.outerAttestationSha256
    || value.hostProcessSha256 !== attachment.hostProcessSha256
    || value.profileSha256 !== attachment.profileSha256
    || value.networkNamespaceSha256 !== attachment.networkNamespaceSha256
    || value.browserAuthority !== false) {
    fail('browser_kernel_outer_network_controller_attestation_invalid', 'outer-host teardown is detached');
  }
  integer(value.openSocketCount, 'openSocketCount');
  integer(value.postCloseActivityCount, 'postCloseActivityCount');
  integer(value.observedAtMs, 'observedAtMs');
  if (value.openSocketCount !== 0 || value.postCloseActivityCount !== 0
    || value.processTreeGone !== true || value.profileDestroyed !== true
    || value.networkNamespaceDestroyed !== true) {
    fail('browser_kernel_outer_network_controller_teardown_unproved', 'outer-host teardown is incomplete');
  }
  return Object.freeze({ ...value });
}

/**
 * APC-side lifecycle adapter for BrowserKernelProductRuntimeAllocator's
 * observerController seam. The target-host port is privileged outer-boundary
 * code; neither the browser worker nor Playwright receives this controller,
 * its authority port, or its receipt verifier.
 */
export class BrowserKernelOuterNetworkController {
  #attachment = null;
  #attachmentRequest = null;
  #boundary;
  #host;
  #attachTimeoutMs;
  #detachResult = null;
  #operationTail = Promise.resolve();
  #pendingHostAbort = null;
  #pendingHostAttach = null;
  #pendingHostDetach = null;
  #pendingAttachIdentity = null;
  #pendingDetachIdentity = null;
  #phase = 'fresh';
  #revokeJoinedAuthority;
  #revocationSignalled = false;
  #terminalError = null;
  #teardownTimeoutMs;
  #verifyAttachment;
  #verifyTeardown;

  constructor({
    boundary,
    targetHostPort,
    verifyAttachment,
    verifyTeardown,
    revokeJoinedAuthority = () => true,
    attachTimeoutMs = 5_000,
    teardownTimeoutMs = 5_000,
  } = {}) {
    if (!(boundary instanceof BrowserKernelOuterNetworkBoundary)) {
      fail('browser_kernel_outer_network_controller_configuration_invalid', 'outer boundary is required');
    }
    exact(targetHostPort, ['attach', 'detach'], 'targetHostPort');
    if (!Number.isSafeInteger(attachTimeoutMs) || attachTimeoutMs < 1 || attachTimeoutMs > 30_000
      || !Number.isSafeInteger(teardownTimeoutMs) || teardownTimeoutMs < 1
      || teardownTimeoutMs > 30_000) {
      fail('browser_kernel_outer_network_controller_configuration_invalid', 'outer-host timeout is invalid');
    }
    this.#host = Object.freeze({
      attach: callable(targetHostPort.attach, 'targetHostPort.attach').bind(targetHostPort),
      detach: callable(targetHostPort.detach, 'targetHostPort.detach').bind(targetHostPort),
    });
    this.#verifyAttachment = callable(verifyAttachment, 'verifyAttachment');
    this.#verifyTeardown = callable(verifyTeardown, 'verifyTeardown');
    this.#revokeJoinedAuthority = callable(
      revokeJoinedAuthority,
      'revokeJoinedAuthority',
    );
    this.#boundary = boundary;
    this.#attachTimeoutMs = attachTimeoutMs;
    this.#teardownTimeoutMs = teardownTimeoutMs;
  }

  allocatorPort() {
    return Object.freeze({
      attach: input => this.attach(input),
      detach: input => this.detach(input),
    });
  }

  #serialize(operation) {
    const current = this.#operationTail.then(operation);
    this.#operationTail = current.then(() => undefined, () => undefined);
    return current;
  }

  #revokeAuthority() {
    this.#boundary.close();
    if (this.#revocationSignalled) return;
    this.#revocationSignalled = true;
    const result = this.#revokeJoinedAuthority();
    if (result && typeof result.then === 'function') {
      fail(
        'browser_kernel_outer_network_controller_configuration_invalid',
        'joined authority revocation must be synchronous',
      );
    }
  }

  #detachRequest(reasonCode) {
    const request = this.#attachmentRequest;
    if (request === null) {
      fail(
        'browser_kernel_outer_network_controller_not_current',
        'outer teardown has no retained host ownership',
      );
    }
    return Object.freeze({
      schema: 'apc-browser-kernel-outer-host-detach-request.v1',
      attachmentId: request.attachmentId,
      targetId: request.targetId,
      leaseId: request.leaseId,
      boundaryId: request.boundaryId,
      reasonCode,
      browserAuthority: false,
    });
  }

  #matchesAttachment(input) {
    const request = this.#attachmentRequest;
    return request !== null && input.targetId === request.targetId
      && input.leaseId === request.leaseId;
  }

  #beginHostDetach(reasonCode, retryRejected = false) {
    if (this.#pendingHostDetach === null
      || retryRejected && this.#pendingHostDetach.settled
        && !this.#pendingHostDetach.outcome.fulfilled) {
      const request = this.#detachRequest(reasonCode);
      this.#pendingHostDetach = trackedCall(() => this.#host.detach(request));
    }
    return this.#pendingHostDetach;
  }

  async #rollbackFailedAttachment() {
    // An attach timeout leaves the host call in flight. Starting detach or
    // abort concurrently would make host ownership unknowable, so retain the
    // exact call and let abortUnattached reconcile it later.
    if (this.#pendingHostAttach !== null && !this.#pendingHostAttach.settled) {
      return false;
    }
    try {
      await boundedTracked(
        this.#beginHostDetach('attachment_refused'),
        this.#teardownTimeoutMs,
        'browser_kernel_outer_network_controller_teardown_timeout',
      );
      return true;
    } catch {
      return false;
    }
  }

  terminalDisposition() {
    const authorityClosed = [
      'detach_requested', 'detaching', 'cleanup_required',
      'closed_attested', 'closed_quarantined', 'closed_unattached',
    ].includes(this.#phase);
    return Object.freeze({
      schema: 'apc-browser-kernel-outer-network-terminal-disposition.v1',
      phase: this.#phase,
      authorityClosed,
      hostOwnershipPossible: this.#phase === 'attaching'
        || this.#phase === 'attached' || this.#phase === 'detach_requested'
        || this.#phase === 'detaching' || this.#phase === 'cleanup_required'
        || this.#phase === 'abort_cleanup_required',
      teardownAttested: this.#phase === 'closed_attested',
      browserAuthority: false,
    });
  }

  async attach(input) {
    exact(input, ['targetId', 'leaseId', 'observerPort'], 'observer attachment request');
    identity(input.targetId, 'targetId');
    identity(input.leaseId, 'leaseId');
    exact(input.observerPort, ['recordEgress', 'recordDocument'], 'observerPort');
    callable(input.observerPort.recordEgress, 'observerPort.recordEgress');
    callable(input.observerPort.recordDocument, 'observerPort.recordDocument');
    if (this.#pendingAttachIdentity !== null || this.#phase !== 'fresh'
      || input.leaseId !== this.#boundary.leaseId) {
      fail('browser_kernel_outer_network_controller_not_current', 'outer attachment is stale');
    }
    this.#pendingAttachIdentity = Object.freeze({
      targetId: input.targetId,
      leaseId: input.leaseId,
    });
    return this.#serialize(async () => {
      if (this.#pendingDetachIdentity?.targetId === input.targetId
        && this.#pendingDetachIdentity?.leaseId === input.leaseId) {
        this.#pendingAttachIdentity = null;
        this.#terminalError = new BrowserKernelOuterNetworkControllerError(
          'browser_kernel_outer_network_controller_not_current',
          'outer attachment was cancelled before host ownership began',
        );
        this.#phase = 'closed_unattached';
        throw this.#terminalError;
      }
      if (this.#phase !== 'fresh' || input.leaseId !== this.#boundary.leaseId
        || this.#pendingAttachIdentity?.targetId !== input.targetId
        || this.#pendingAttachIdentity?.leaseId !== input.leaseId) {
        fail('browser_kernel_outer_network_controller_not_current', 'outer attachment is stale');
      }
      this.#phase = 'attaching';
      this.#boundary.attachObserver(input.observerPort);
      const request = Object.freeze({
        schema: 'apc-browser-kernel-outer-host-attach-request.v1',
        attachmentId: randomUUID(),
        targetId: input.targetId,
        leaseId: input.leaseId,
        boundaryId: this.#boundary.boundaryId,
        outerAttestationSha256: this.#boundary.outerAttestationSha256,
        authorityPort: Object.freeze({
          authorizeTransition: candidate => this.#boundary.authorize(candidate),
          recordReceipt: receipt => this.#boundary.recordReceipt(receipt),
          reserveAtomicSettlement: requestValue => (
            this.#boundary.reserveAtomicSettlement(requestValue)
          ),
        }),
        browserAuthority: false,
      });
      this.#attachmentRequest = request;
      this.#pendingHostAttach = trackedCall(() => this.#host.attach(request));
      try {
        const attachment = checkedAttachResult(await boundedTracked(
          this.#pendingHostAttach,
          this.#attachTimeoutMs,
          'browser_kernel_outer_network_controller_attach_timeout',
        ), request);
        this.#attachment = attachment;
        if (await boundedCall(
          () => this.#verifyAttachment(attachment),
          this.#attachTimeoutMs,
          'browser_kernel_outer_network_controller_attach_timeout',
        ) !== true) {
          fail(
            'browser_kernel_outer_network_controller_attestation_invalid',
            'outer-host attachment was not independently verified',
          );
        }
        if (this.#phase === 'attaching') this.#phase = 'attached';
        else if (this.#phase !== 'detach_requested') {
          fail(
            'browser_kernel_outer_network_controller_not_current',
            'outer attachment lost its serialized lifecycle owner',
          );
        }
        return true;
      } catch (error) {
        // Authority must die before host rollback begins. Rollback may block,
        // time out, or require later reconciliation, but it cannot extend the
        // lifetime of a retained boundary or joined witness capability.
        this.#revokeAuthority();
        const released = await this.#rollbackFailedAttachment();
        this.#attachment = null;
        this.#terminalError = error;
        this.#phase = released ? 'closed_quarantined' : 'cleanup_required';
        throw error;
      } finally {
        this.#pendingAttachIdentity = null;
      }
    });
  }

  detach(input) {
    exact(input, ['targetId', 'leaseId'], 'observer detach request');
    identity(input.targetId, 'targetId');
    identity(input.leaseId, 'leaseId');
    const queuedAttachMatches = this.#phase === 'fresh'
      && this.#pendingAttachIdentity !== null
      && input.targetId === this.#pendingAttachIdentity.targetId
      && input.leaseId === this.#pendingAttachIdentity.leaseId;
    if (queuedAttachMatches) {
      this.#pendingDetachIdentity = Object.freeze({
        targetId: input.targetId,
        leaseId: input.leaseId,
      });
      this.#phase = 'detach_requested';
      this.#revokeAuthority();
    }
    // A queued matching attachment is cancelled above before host ownership can
    // begin. A stable or already-running attachment revokes synchronously here;
    // its queued teardown then reconciles the exact retained host owner.
    if (['attaching', 'attached'].includes(this.#phase)
      && this.#matchesAttachment(input)) {
      this.#phase = 'detach_requested';
      this.#revokeAuthority();
    }
    return this.#serialize(async () => {
      if (this.#phase === 'closed_unattached'
        && this.#pendingDetachIdentity?.targetId === input.targetId
        && this.#pendingDetachIdentity?.leaseId === input.leaseId) {
        this.#pendingDetachIdentity = null;
        throw this.#terminalError;
      }
      if (this.#phase === 'closed_attested' && this.#matchesAttachment(input)) {
        return this.#detachResult;
      }
      if (this.#phase === 'closed_quarantined' && this.#matchesAttachment(input)) {
        throw this.#terminalError;
      }
      if (!['attached', 'detach_requested', 'cleanup_required'].includes(this.#phase)
        || !this.#matchesAttachment(input) || this.#attachment === null) {
        fail('browser_kernel_outer_network_controller_not_current', 'outer teardown is stale');
      }
      this.#pendingDetachIdentity = null;
      const retryRejectedDetach = this.#phase === 'cleanup_required';
      this.#revokeAuthority();
      this.#phase = 'detaching';
      let rawResult;
      try {
        rawResult = await boundedTracked(
          this.#beginHostDetach('product_flow_closed', retryRejectedDetach),
          this.#teardownTimeoutMs,
          'browser_kernel_outer_network_controller_teardown_timeout',
        );
      } catch (error) {
        this.#terminalError = error;
        this.#phase = 'cleanup_required';
        throw error;
      }
      // Fulfilment of the source-owned host detach operation releases physical
      // ownership. Its returned value still earns no attestation until both
      // strict validation and the independent verifier succeed.
      const attachment = this.#attachment;
      this.#attachment = null;
      let result;
      try {
        result = checkedDetachResult(rawResult, attachment);
        if (await boundedCall(
          () => this.#verifyTeardown(result),
          this.#teardownTimeoutMs,
          'browser_kernel_outer_network_controller_teardown_timeout',
        ) !== true) {
          fail(
            'browser_kernel_outer_network_controller_attestation_invalid',
            'outer-host teardown was not independently verified',
          );
        }
      } catch (error) {
        this.#terminalError = error;
        this.#phase = 'closed_quarantined';
        throw error;
      }
      this.#detachResult = Object.freeze({
        postCloseActivityCount: result.postCloseActivityCount,
      });
      this.#phase = 'closed_attested';
      return this.#detachResult;
    });
  }

  async #reconcilePossibleHostOwnership(hostAbort) {
    if (this.#pendingHostAttach !== null && !this.#pendingHostAttach.settled) {
      await boundedTracked(
        this.#pendingHostAttach,
        this.#teardownTimeoutMs,
        'browser_kernel_outer_network_controller_attach_timeout',
      ).catch(error => {
        if (!this.#pendingHostAttach.settled) throw error;
      });
      if (!this.#pendingHostAttach.settled) {
        fail(
          'browser_kernel_outer_network_controller_attach_timeout',
          'outer-host attachment ownership remains unresolved',
        );
      }
    }
    if (this.#attachmentRequest !== null) {
      try {
        await boundedTracked(
          this.#beginHostDetach('attachment_reconciliation', true),
          this.#teardownTimeoutMs,
          'browser_kernel_outer_network_controller_teardown_timeout',
        );
        return true;
      } catch (error) {
        if (this.#pendingHostDetach !== null && !this.#pendingHostDetach.settled) throw error;
      }
    }
    if (this.#pendingHostAbort === null
      || this.#pendingHostAbort.settled
        && !this.#pendingHostAbort.outcome.fulfilled) {
      this.#pendingHostAbort = trackedCall(hostAbort);
    }
    await boundedTracked(
      this.#pendingHostAbort,
      this.#teardownTimeoutMs,
      'browser_kernel_outer_network_controller_teardown_timeout',
    );
    return true;
  }

  abortUnattached(hostAbort) {
    callable(hostAbort, 'hostAbort');
    return this.#serialize(async () => {
      if (['attached', 'detach_requested', 'detaching'].includes(this.#phase)) {
        fail(
          'browser_kernel_outer_network_controller_not_current',
          'attached outer host requires observer detachment',
        );
      }
      if (['closed_attested', 'closed_quarantined', 'closed_unattached'].includes(this.#phase)) {
        return true;
      }
      if (this.#phase === 'fresh') {
        if (this.#pendingHostAbort === null
          || this.#pendingHostAbort.settled
            && !this.#pendingHostAbort.outcome.fulfilled) {
          this.#pendingHostAbort = trackedCall(hostAbort);
        }
        try {
          await boundedTracked(
            this.#pendingHostAbort,
            this.#teardownTimeoutMs,
            'browser_kernel_outer_network_controller_teardown_timeout',
          );
        } catch (error) {
          this.#terminalError = error;
          this.#phase = 'abort_cleanup_required';
          throw error;
        }
        this.#boundary.close();
        this.#phase = 'closed_unattached';
        return true;
      }
      if (!['cleanup_required', 'abort_cleanup_required'].includes(this.#phase)) {
        fail(
          'browser_kernel_outer_network_controller_not_current',
          'outer host cannot be aborted from its current lifecycle',
        );
      }
      try {
        if (this.#phase === 'abort_cleanup_required') {
          if (this.#pendingHostAbort.settled
            && !this.#pendingHostAbort.outcome.fulfilled) {
            this.#pendingHostAbort = trackedCall(hostAbort);
          }
          await boundedTracked(
            this.#pendingHostAbort,
            this.#teardownTimeoutMs,
            'browser_kernel_outer_network_controller_teardown_timeout',
          );
        } else {
          await this.#reconcilePossibleHostOwnership(hostAbort);
        }
      } catch (error) {
        this.#terminalError = error;
        this.#phase = this.#attachmentRequest === null
          ? 'abort_cleanup_required' : 'cleanup_required';
        throw error;
      }
      this.#boundary.close();
      this.#attachment = null;
      this.#phase = 'closed_quarantined';
      return true;
    });
  }
}

export function browserKernelOuterNetworkControllerVersion() {
  return 'p1-browser-kernel-outer-network-controller-v1';
}
