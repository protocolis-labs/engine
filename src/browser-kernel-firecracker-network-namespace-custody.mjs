import { types } from 'node:util';

import {
  settleBrowserKernelPortValue,
  snapshotBrowserKernelExactRecord,
  snapshotBrowserKernelExactShallowRecord,
  snapshotBrowserKernelResourceRecord,
} from './browser-kernel-plain-snapshot.mjs';

const UUID = /^[a-f0-9]{8}-[a-f0-9]{4}-[1-8][a-f0-9]{3}-[89ab][a-f0-9]{3}-[a-f0-9]{12}$/u;
const SHA256 = /^[a-f0-9]{64}$/u;
const NETNS_IDENTITY = /^net:\[(?:0|[1-9][0-9]*)\]$/u;
const MAX_OPERATION_TIMEOUT_MS = 60_000;
const ABORTED_GETTER = Object.getOwnPropertyDescriptor(
  AbortSignal.prototype,
  'aborted',
).get;
const EVENT_TARGET_ADD_EVENT_LISTENER = EventTarget.prototype.addEventListener;
const EVENT_TARGET_REMOVE_EVENT_LISTENER = EventTarget.prototype.removeEventListener;
const CUSTODIES = new WeakSet();
const HANDLES = new WeakMap();
const INTERNAL_ERRORS = new WeakSet();
const TARGETS = new Map();
const TRANSFERRED_RESOURCES = new WeakSet();

const RESERVATION_KEYS = Object.freeze([
  'schema', 'instanceId', 'planSha256', 'canonicalPath',
  'candidateOnly', 'browserAuthority',
]);
const BINDING_KEYS = Object.freeze([
  'schema', 'custodyId', 'instanceId', 'planSha256', 'canonicalPath',
  'candidateOnly', 'browserAuthority',
]);
const RECEIPT_KEYS = Object.freeze([
  'schema', 'custodyId', 'instanceId', 'planSha256', 'canonicalPath',
  'kernelIdentity', 'sequence', 'operation', 'descriptorState',
  'ownedIdentityRemoved', 'emptyStateProved', 'removalEmptyRechecked',
  'loopbackInterfaceCount', 'nonLoopbackInterfaceCount', 'routeCount',
  'canonicalPathState', 'canonicalPathIdentity',
  'candidateOnly', 'browserAuthority',
]);
const OPERATIONS = new Set(['open', 'status', 'inspect_empty', 'remove_exact', 'close']);
const DESCRIPTOR_RANK = Object.freeze({ unopened: 0, open: 1, closed: 2 });

export class BrowserKernelFirecrackerNetworkNamespaceCustodyError extends Error {
  constructor(code, message) {
    super(message);
    this.name = 'BrowserKernelFirecrackerNetworkNamespaceCustodyError';
    this.code = code;
  }
}

function makeError(code, message) {
  const value = new BrowserKernelFirecrackerNetworkNamespaceCustodyError(code, message);
  INTERNAL_ERRORS.add(value);
  return value;
}

function fail(code, message) {
  throw makeError(code, message);
}

function exact(value, keys, field, code = 'browser_kernel_firecracker_netns_custody_shape_invalid') {
  return snapshotBrowserKernelExactRecord(value, keys, { fail, code, field });
}

function exactShallow(
  value,
  keys,
  field,
  code = 'browser_kernel_firecracker_netns_custody_configuration_invalid',
) {
  return snapshotBrowserKernelExactShallowRecord(value, keys, { fail, code, field });
}

function rethrowInternalOrFail(value, code, message) {
  if (value && typeof value === 'object' && INTERNAL_ERRORS.has(value)) throw value;
  fail(code, message);
}

function checkedReservation(value) {
  const reservation = exact(
    value,
    RESERVATION_KEYS,
    'network namespace custody reservation',
    'browser_kernel_firecracker_netns_custody_request_invalid',
  );
  if (reservation.schema !== 'apc-browser-kernel-firecracker-netns-custody-reservation.v1'
    || !UUID.test(reservation.instanceId ?? '')
    || !SHA256.test(reservation.planSha256 ?? '')
    || reservation.canonicalPath !== `/run/netns/${reservation.instanceId}`
    || reservation.candidateOnly !== true
    || reservation.browserAuthority !== false) {
    fail(
      'browser_kernel_firecracker_netns_custody_request_invalid',
      'network namespace custody reservation is invalid',
    );
  }
  return reservation;
}

function checkedBinding(value, expected) {
  const binding = exact(
    value,
    BINDING_KEYS,
    'registered network namespace binding',
    'browser_kernel_firecracker_netns_custody_resource_invalid',
  );
  if (binding.schema !== 'apc-browser-kernel-firecracker-netns-custody-binding.v1'
    || !UUID.test(binding.custodyId ?? '')
    || binding.instanceId !== expected.instanceId
    || binding.planSha256 !== expected.planSha256
    || binding.canonicalPath !== expected.canonicalPath
    || binding.candidateOnly !== true
    || binding.browserAuthority !== false) {
    fail(
      'browser_kernel_firecracker_netns_custody_resource_invalid',
      'registered network namespace binding is detached',
    );
  }
  return binding;
}

function rejectThenableResource(value) {
  if (!value || typeof value !== 'object' || Array.isArray(value)
    || types.isProxy(value) || types.isPromise(value)) {
    fail(
      'browser_kernel_firecracker_netns_custody_resource_invalid',
      'retained network namespace resource capability is invalid',
    );
  }
  let current = value;
  let depth = 0;
  while (current !== null) {
    if (depth > 64 || types.isProxy(current)) {
      fail(
        'browser_kernel_firecracker_netns_custody_resource_invalid',
        'retained resource prototype chain is invalid',
      );
    }
    if (Object.getOwnPropertyDescriptor(current, 'then') !== undefined) {
      fail(
        'browser_kernel_firecracker_netns_custody_resource_invalid',
        'thenable resource capabilities cannot transfer into custody',
      );
    }
    current = Object.getPrototypeOf(current);
    depth += 1;
  }
}

function captureTransferredResource(value, expected) {
  rejectThenableResource(value);
  const resource = snapshotBrowserKernelResourceRecord(value, {
    data: ['binding'],
    methods: ['open', 'status', 'inspectEmpty', 'removeExact', 'close'],
  }, {
    fail,
    code: 'browser_kernel_firecracker_netns_custody_resource_invalid',
    field: 'transferred network namespace helper resource',
  });
  return Object.freeze({
    binding: checkedBinding(resource.binding, expected),
    open: resource.open,
    status: resource.status,
    inspectEmpty: resource.inspectEmpty,
    removeExact: resource.removeExact,
    close: resource.close,
  });
}

function checkedAbortSignal(value) {
  if (value === null) return null;
  if (!value || typeof value !== 'object' || types.isProxy(value)) {
    fail(
      'browser_kernel_firecracker_netns_custody_configuration_invalid',
      'operation cancellation signal is invalid',
    );
  }
  try {
    if (typeof Reflect.apply(ABORTED_GETTER, value, []) !== 'boolean') throw new Error();
  } catch {
    fail(
      'browser_kernel_firecracker_netns_custody_configuration_invalid',
      'operation cancellation signal is invalid',
    );
  }
  return Object.freeze({
    aborted: () => Reflect.apply(ABORTED_GETTER, value, []),
    add: listener => Reflect.apply(
      EVENT_TARGET_ADD_EVENT_LISTENER,
      value,
      ['abort', listener, { once: true }],
    ),
    remove: listener => Reflect.apply(
      EVENT_TARGET_REMOVE_EVENT_LISTENER,
      value,
      ['abort', listener],
    ),
  });
}

function checkedOperationOptions(value) {
  const options = exactShallow(
    value,
    ['signal', 'timeoutMs'],
    'network namespace custody operation options',
  );
  if (!Number.isSafeInteger(options.timeoutMs)
    || options.timeoutMs < 1
    || options.timeoutMs > MAX_OPERATION_TIMEOUT_MS) {
    fail(
      'browser_kernel_firecracker_netns_custody_configuration_invalid',
      'operation timeout is invalid',
    );
  }
  return Object.freeze({
    signal: checkedAbortSignal(options.signal),
    timeoutMs: options.timeoutMs,
  });
}

function checkedReceiptShape(value, record) {
  const receipt = exact(
    value,
    RECEIPT_KEYS,
    'network namespace custody receipt',
    'browser_kernel_firecracker_netns_custody_receipt_invalid',
  );
  const identityValid = receipt.kernelIdentity === null
    || typeof receipt.kernelIdentity === 'string' && NETNS_IDENTITY.test(receipt.kernelIdentity);
  const pathIdentityValid = receipt.canonicalPathIdentity === null
    || typeof receipt.canonicalPathIdentity === 'string'
      && NETNS_IDENTITY.test(receipt.canonicalPathIdentity);
  if (receipt.schema !== 'apc-browser-kernel-firecracker-netns-custody-status.v2'
    || receipt.custodyId !== record.custodyId
    || receipt.instanceId !== record.instanceId
    || receipt.planSha256 !== record.planSha256
    || receipt.canonicalPath !== record.canonicalPath
    || !identityValid
    || !Number.isSafeInteger(receipt.sequence)
    || receipt.sequence < 1
    || !OPERATIONS.has(receipt.operation)
    || !Object.hasOwn(DESCRIPTOR_RANK, receipt.descriptorState)
    || typeof receipt.ownedIdentityRemoved !== 'boolean'
    || typeof receipt.emptyStateProved !== 'boolean'
    || typeof receipt.removalEmptyRechecked !== 'boolean'
    || !pathIdentityValid
    || !['owned', 'absent', 'replacement'].includes(receipt.canonicalPathState)
    || receipt.candidateOnly !== true
    || receipt.browserAuthority !== false) {
    fail(
      'browser_kernel_firecracker_netns_custody_receipt_invalid',
      'network namespace custody receipt is invalid',
    );
  }
  if (receipt.emptyStateProved) {
    if (receipt.loopbackInterfaceCount !== 1
      || receipt.nonLoopbackInterfaceCount !== 0
      || receipt.routeCount !== 0) {
      fail(
        'browser_kernel_firecracker_netns_custody_receipt_invalid',
        'empty-state receipt is inconsistent',
      );
    }
  } else if (receipt.loopbackInterfaceCount !== null
    || receipt.nonLoopbackInterfaceCount !== null
    || receipt.routeCount !== null) {
    fail(
      'browser_kernel_firecracker_netns_custody_receipt_invalid',
      'unproved empty-state receipt carries counts',
    );
  }
  if (receipt.canonicalPathState === 'owned'
    && (receipt.kernelIdentity === null
      || receipt.canonicalPathIdentity !== receipt.kernelIdentity
      || receipt.ownedIdentityRemoved)) {
    fail(
      'browser_kernel_firecracker_netns_custody_receipt_invalid',
      'owned pathname receipt is inconsistent',
    );
  }
  if (receipt.canonicalPathState === 'absent'
    && receipt.canonicalPathIdentity !== null) {
    fail(
      'browser_kernel_firecracker_netns_custody_receipt_invalid',
      'absent pathname receipt is inconsistent',
    );
  }
  if (receipt.canonicalPathState === 'replacement'
    && (receipt.canonicalPathIdentity === null
      || receipt.canonicalPathIdentity === receipt.kernelIdentity)) {
    fail(
      'browser_kernel_firecracker_netns_custody_receipt_invalid',
      'replacement pathname receipt is inconsistent',
    );
  }
  return receipt;
}

function validateReceipt(record, receipt, expectedOperation) {
  if (receipt.operation !== expectedOperation
    || receipt.sequence !== record.lastSequence + 1) {
    fail(
      'browser_kernel_firecracker_netns_custody_receipt_invalid',
      'network namespace custody receipt is out of order',
    );
  }
  if (record.kernelIdentity !== null && receipt.kernelIdentity !== record.kernelIdentity
    || DESCRIPTOR_RANK[receipt.descriptorState] < DESCRIPTOR_RANK[record.descriptorState]
    || record.ownedIdentityRemoved && !receipt.ownedIdentityRemoved
    || record.emptyStateProved && !receipt.emptyStateProved) {
    fail(
      'browser_kernel_firecracker_netns_custody_receipt_invalid',
      'network namespace custody receipt regresses retained facts',
    );
  }
  if (receipt.descriptorState === 'unopened'
    && (receipt.kernelIdentity !== null
      || receipt.ownedIdentityRemoved
      || receipt.emptyStateProved)
    || receipt.descriptorState === 'open' && receipt.kernelIdentity === null
    || receipt.descriptorState === 'closed' && !receipt.ownedIdentityRemoved) {
    fail(
      'browser_kernel_firecracker_netns_custody_receipt_invalid',
      'descriptor state is inconsistent',
    );
  }
  if (expectedOperation === 'open'
    && (receipt.descriptorState !== 'open'
      || receipt.ownedIdentityRemoved
      || receipt.emptyStateProved
      || receipt.removalEmptyRechecked)
    || expectedOperation === 'inspect_empty'
      && (receipt.descriptorState !== 'open'
        || receipt.ownedIdentityRemoved
        || !receipt.emptyStateProved
        || receipt.removalEmptyRechecked)
    || expectedOperation === 'remove_exact'
      && (receipt.descriptorState !== 'open'
        || !receipt.ownedIdentityRemoved
        || !receipt.emptyStateProved
        || !receipt.removalEmptyRechecked)
    || expectedOperation === 'close'
      && (receipt.descriptorState !== 'closed'
        || !receipt.ownedIdentityRemoved
        || receipt.removalEmptyRechecked)
    || expectedOperation === 'status' && receipt.removalEmptyRechecked) {
    fail(
      'browser_kernel_firecracker_netns_custody_receipt_invalid',
      'receipt facts do not match its operation',
    );
  }
  if (receipt.ownedIdentityRemoved
    && !record.removeAttempted
    && !record.closeAttempted) {
    fail(
      'browser_kernel_firecracker_netns_custody_receipt_invalid',
      'removal fact precedes a retained removal or close attempt',
    );
  }
  if (receipt.descriptorState === 'closed'
    && expectedOperation === 'status'
    && !record.closeAttempted) {
    fail(
      'browser_kernel_firecracker_netns_custody_receipt_invalid',
      'status cannot establish closure before a retained close attempt',
    );
  }
  if (receipt.canonicalPathState === 'owned' && receipt.ownedIdentityRemoved) {
    fail(
      'browser_kernel_firecracker_netns_custody_receipt_invalid',
      'removed identity remains reported as the canonical pathname',
    );
  }
  const terminal = receipt.descriptorState === 'closed'
    && receipt.ownedIdentityRemoved
    && receipt.canonicalPathState === 'absent';
  if (terminal && !record.closeAttempted) {
    fail(
      'browser_kernel_firecracker_netns_custody_receipt_invalid',
      'terminal removal precedes a retained close attempt',
    );
  }
  return Object.freeze({ terminal });
}

function applyReceipt(record, receipt) {
  record.lastSequence = receipt.sequence;
  record.lastOperation = receipt.operation;
  if (record.kernelIdentity === null && receipt.kernelIdentity !== null) {
    record.kernelIdentity = receipt.kernelIdentity;
  }
  record.descriptorState = receipt.descriptorState;
  record.ownedIdentityRemoved = receipt.ownedIdentityRemoved;
  record.emptyStateProved = receipt.emptyStateProved;
  record.canonicalPathState = receipt.canonicalPathState;
  record.canonicalPathIdentity = receipt.canonicalPathIdentity;
}

function acceptReceipt(record, value, expectedOperation) {
  const receipt = checkedReceiptShape(value, record);
  const validation = validateReceipt(record, receipt, expectedOperation);
  applyReceipt(record, receipt);
  return Object.freeze({ receipt, terminal: validation.terminal });
}

function publicSnapshot(record) {
  return Object.freeze({
    schema: 'apc-browser-kernel-firecracker-netns-custody-snapshot.v2',
    custodyId: record.custodyId,
    instanceId: record.instanceId,
    planSha256: record.planSha256,
    canonicalPath: record.canonicalPath,
    kernelIdentity: record.kernelIdentity,
    phase: record.phase,
    lastSequence: record.lastSequence,
    lastOperation: record.lastOperation,
    descriptorState: record.descriptorState,
    ownedIdentityRemoved: record.ownedIdentityRemoved,
    emptyStateProved: record.emptyStateProved,
    canonicalPathState: record.canonicalPathState,
    canonicalPathIdentity: record.canonicalPathIdentity,
    openAttempted: record.openAttempted,
    removeAttempted: record.removeAttempted,
    closeAttempted: record.closeAttempted,
    lateResultState: record.lateResultState,
    cleanupState: record.cleanupState,
    candidateOnly: true,
    browserAuthority: false,
  });
}

function terminalize(record) {
  record.phase = 'removed';
  record.cleanupState = 'closed_exact';
  record.late = null;
  record.lateResultState = 'none';
  record.retireTarget();
  return publicSnapshot(record);
}

function throwIfAborted(signal, kind) {
  if (signal?.aborted()) {
    throw makeError(
      `browser_kernel_firecracker_netns_custody_${kind}_cancelled`,
      'network namespace custody operation was cancelled',
    );
  }
}

function retainLateValue(record, token, value) {
  try {
    record.late = Object.freeze({
      type: 'receipt',
      operation: token.operation,
      receipt: checkedReceiptShape(value, record),
    });
    record.lateResultState = 'received';
  } catch {
    record.late = Object.freeze({ type: 'invalid', operation: token.operation });
    record.lateResultState = 'invalid';
  }
}

async function invokeBounded(record, operation, invoke, options) {
  if (record.inflight !== null) {
    fail(
      'browser_kernel_firecracker_netns_custody_quarantined',
      'a prior helper operation is still live',
    );
  }
  throwIfAborted(options.signal, operation);
  let raw;
  try {
    raw = invoke();
  } catch (cause) {
    rethrowInternalOrFail(
      cause,
      `browser_kernel_firecracker_netns_custody_${operation}_unproved`,
      'network namespace helper operation failed',
    );
  }

  const pending = settleBrowserKernelPortValue(raw);
  const token = { operation, abandoned: false, completion: null };
  record.inflight = token;
  token.completion = pending.then(
    envelope => {
      if (record.inflight === token) record.inflight = null;
      if (token.abandoned) retainLateValue(record, token, envelope.value);
    },
    () => {
      if (record.inflight === token) record.inflight = null;
      if (token.abandoned) {
        record.late = Object.freeze({ type: 'rejected', operation: token.operation });
        record.lateResultState = 'rejected';
      }
    },
  );

  let timer;
  let onAbort;
  const timeout = new Promise((_, reject) => {
    timer = setTimeout(() => reject(makeError(
      `browser_kernel_firecracker_netns_custody_${operation}_timeout`,
      'network namespace custody operation exceeded its timeout',
    )), options.timeoutMs);
  });
  const cancellation = options.signal === null ? null : new Promise((_, reject) => {
    onAbort = () => reject(makeError(
      `browser_kernel_firecracker_netns_custody_${operation}_cancelled`,
      'network namespace custody operation was cancelled',
    ));
    options.signal.add(onAbort);
    if (options.signal.aborted()) onAbort();
  });
  try {
    const envelope = await Promise.race(cancellation === null
      ? [pending, timeout]
      : [pending, timeout, cancellation]);
    // Returning the source-owned envelope avoids Promise assimilation of a
    // synchronous hostile thenable result.
    return envelope;
  } catch (cause) {
    if (cause && typeof cause === 'object' && INTERNAL_ERRORS.has(cause)
      && (cause.code.endsWith('_timeout') || cause.code.endsWith('_cancelled'))) {
      token.abandoned = true;
      record.late = Object.freeze({ type: 'pending', operation });
      record.lateResultState = 'pending';
    }
    throw cause;
  } finally {
    clearTimeout(timer);
    if (onAbort) options.signal.remove(onAbort);
  }
}

async function waitForInflight(record, options) {
  const token = record.inflight;
  if (token === null) return;
  throwIfAborted(options.signal, 'reconcile');
  let timer;
  let onAbort;
  const timeout = new Promise((_, reject) => {
    timer = setTimeout(() => reject(makeError(
      'browser_kernel_firecracker_netns_custody_reconcile_timeout',
      'prior helper operation remains live',
    )), options.timeoutMs);
  });
  const cancellation = options.signal === null ? null : new Promise((_, reject) => {
    onAbort = () => reject(makeError(
      'browser_kernel_firecracker_netns_custody_reconcile_cancelled',
      'network namespace reconciliation was cancelled',
    ));
    options.signal.add(onAbort);
    if (options.signal.aborted()) onAbort();
  });
  try {
    await Promise.race(cancellation === null
      ? [token.completion, timeout]
      : [token.completion, timeout, cancellation]);
  } finally {
    clearTimeout(timer);
    if (onAbort) options.signal.remove(onAbort);
  }
}

function consumeLate(record) {
  const late = record.late;
  if (late === null || late.type === 'pending') return Object.freeze({ terminal: false });
  record.late = null;
  if (late.type !== 'receipt') {
    record.lateResultState = 'consumed_unproved';
    record.needsStatus = true;
    return Object.freeze({ terminal: false });
  }
  try {
    const accepted = acceptReceipt(record, late.receipt, late.operation);
    record.lateResultState = 'reconciled';
    record.needsStatus = false;
    if (accepted.terminal) return Object.freeze({ terminal: true });
    if (late.operation === 'close') record.needsStatus = true;
    if (late.operation === 'close') record.cleanupState = 'cleanup_unproved';
    return Object.freeze({ terminal: false });
  } catch {
    record.lateResultState = 'consumed_unproved';
    record.needsStatus = true;
    return Object.freeze({ terminal: false });
  }
}

function serialized(record, operation) {
  const current = record.transition.catch(() => undefined).then(operation);
  record.transition = current;
  return current;
}

/**
 * Candidate-only JS contract for a retained descriptor-owning helper.
 * An already-retained resource transfers synchronously into one opaque handle.
 * Transfer invokes no resource method; only the subsequently captured open()
 * may begin descriptor creation. This public candidate boundary cannot prove
 * that the caller surrendered every alias or that the resource began unopened;
 * an installed composition must instead supply a private allocator's branded,
 * one-shot transfer token. No installed brand or native-runtime claim is issued.
 */
export function createBrowserKernelFirecrackerNetworkNamespaceCustody() {
  if (arguments.length !== 0) {
    fail(
      'browser_kernel_firecracker_netns_custody_configuration_invalid',
      'candidate namespace custody does not accept an allocator callback',
    );
  }
  let custody;

  const requireHandle = value_ => {
    if (!value_ || typeof value_ !== 'object' || types.isProxy(value_)) {
      fail(
        'browser_kernel_firecracker_netns_custody_handle_invalid',
        'network namespace custody handle is invalid',
      );
    }
    const record = HANDLES.get(value_);
    if (!record || record.owner !== custody) {
      fail(
        'browser_kernel_firecracker_netns_custody_handle_invalid',
        'network namespace custody handle is detached',
      );
    }
    return record;
  };

  const acceptCall = async (record, operation, method, options) => {
    const envelope = await invokeBounded(record, operation, () => method(), options);
    return acceptReceipt(record, envelope.value, operation);
  };

  const statusRecord = async (record, options) => {
    try {
      const accepted = await acceptCall(record, 'status', record.resource.status, options);
      record.needsStatus = false;
      if (accepted.terminal) return terminalize(record);
      record.phase = 'quarantined';
      return publicSnapshot(record);
    } catch (cause) {
      record.phase = 'quarantined';
      record.needsStatus = true;
      rethrowInternalOrFail(
        cause,
        'browser_kernel_firecracker_netns_custody_status_unproved',
        'network namespace helper status is unproved',
      );
    }
  };

  const prepare = async (record, options, { readStatus = true } = {}) => {
    await waitForInflight(record, options);
    const late = consumeLate(record);
    if (late.terminal) return terminalize(record);
    if (readStatus && record.needsStatus) return statusRecord(record, options);
    return null;
  };

  const closeRecord = async (record, options) => {
    if (record.descriptorState === 'open' && !record.ownedIdentityRemoved) {
      fail(
        'browser_kernel_firecracker_netns_custody_transition_invalid',
        'descriptor cannot close before exact owned-identity removal',
      );
    }
    if (record.descriptorState === 'closed') {
      fail(
        'browser_kernel_firecracker_netns_custody_close_unproved',
        'closed descriptor still lacks canonical absence',
      );
    }
    record.closeAttempted = true;
    record.cleanupState = 'cleanup_pending';
    record.phase = 'closing';
    try {
      const accepted = await acceptCall(record, 'close', record.resource.close, options);
      record.needsStatus = false;
      if (accepted.terminal) return terminalize(record);
      record.phase = 'quarantined';
      record.needsStatus = true;
      record.cleanupState = 'cleanup_unproved';
      fail(
        'browser_kernel_firecracker_netns_custody_close_unproved',
        'close receipt does not prove exact terminal removal',
      );
    } catch (cause) {
      record.phase = 'quarantined';
      record.needsStatus = true;
      record.cleanupState = 'cleanup_unproved';
      rethrowInternalOrFail(
        cause,
        'browser_kernel_firecracker_netns_custody_close_unproved',
        'network namespace helper close is unproved',
      );
    }
  };

  custody = Object.freeze({
    reserve(value_, resourceValue) {
      if (arguments.length !== 2) {
        fail(
          'browser_kernel_firecracker_netns_custody_resource_invalid',
          'reservation requires one exact retained resource capability',
        );
      }
      const reservation = checkedReservation(value_);
      const targetKey = reservation.canonicalPath;
      if (TARGETS.has(targetKey)) {
        fail(
          'browser_kernel_firecracker_netns_custody_target_reserved',
          'network namespace target already has retained custody',
        );
      }
      if (!resourceValue || typeof resourceValue !== 'object'
        || types.isProxy(resourceValue) || TRANSFERRED_RESOURCES.has(resourceValue)) {
        fail(
          'browser_kernel_firecracker_netns_custody_resource_invalid',
          'retained resource capability is invalid or already transferred',
        );
      }
      let resource;
      try {
        resource = captureTransferredResource(resourceValue, reservation);
      } catch (cause) {
        rethrowInternalOrFail(
          cause,
          'browser_kernel_firecracker_netns_custody_resource_invalid',
          'network namespace resource transfer failed',
        );
      }
      const custodyId = resource.binding.custodyId;
      const handle = Object.freeze({});
      const record = {
        owner: custody,
        custodyId,
        instanceId: reservation.instanceId,
        planSha256: reservation.planSha256,
        canonicalPath: reservation.canonicalPath,
        resource,
        phase: 'retained',
        transition: Promise.resolve(),
        inflight: null,
        late: null,
        lateResultState: 'none',
        needsStatus: false,
        lastSequence: 0,
        lastOperation: null,
        kernelIdentity: null,
        descriptorState: 'unopened',
        ownedIdentityRemoved: false,
        emptyStateProved: false,
        canonicalPathState: 'unknown',
        canonicalPathIdentity: null,
        openAttempted: false,
        removeAttempted: false,
        closeAttempted: false,
        cleanupState: 'retained',
        retireTarget() {
          if (TARGETS.get(targetKey) === handle) TARGETS.delete(targetKey);
        },
      };
      HANDLES.set(handle, record);
      TRANSFERRED_RESOURCES.add(resourceValue);
      TARGETS.set(targetKey, handle);
      return handle;
    },

    open(handle, optionsValue) {
      const record = requireHandle(handle);
      const options = checkedOperationOptions(optionsValue);
      return serialized(record, async () => {
        if (record.phase !== 'retained' || record.openAttempted) {
          fail(
            'browser_kernel_firecracker_netns_custody_transition_invalid',
            'network namespace custody open is one-shot',
          );
        }
        record.openAttempted = true;
        record.phase = 'opening';
        try {
          const accepted = await acceptCall(record, 'open', record.resource.open, options);
          if (accepted.terminal) {
            fail(
              'browser_kernel_firecracker_netns_custody_receipt_invalid',
              'open cannot terminalize namespace custody',
            );
          }
          record.phase = 'active';
          return publicSnapshot(record);
        } catch (cause) {
          record.phase = 'quarantined';
          record.needsStatus = true;
          rethrowInternalOrFail(
            cause,
            'browser_kernel_firecracker_netns_custody_open_unproved',
            'network namespace descriptor open is unproved',
          );
        }
      });
    },

    status(handle, optionsValue) {
      const record = requireHandle(handle);
      const options = checkedOperationOptions(optionsValue);
      return serialized(record, async () => {
        if (record.phase === 'removed') {
          fail(
            'browser_kernel_firecracker_netns_custody_transition_invalid',
            'network namespace custody is already terminal',
          );
        }
        const prepared = await prepare(record, options, { readStatus: false });
        if (prepared !== null) return prepared;
        return statusRecord(record, options);
      });
    },

    inspect(handle, optionsValue) {
      const record = requireHandle(handle);
      const options = checkedOperationOptions(optionsValue);
      return serialized(record, async () => {
        if (!record.openAttempted || record.phase === 'removed') {
          fail(
            'browser_kernel_firecracker_netns_custody_transition_invalid',
            'network namespace custody cannot be inspected',
          );
        }
        const prepared = await prepare(record, options);
        if (prepared?.phase === 'removed') return prepared;
        if (record.descriptorState !== 'open' || record.ownedIdentityRemoved) {
          fail(
            'browser_kernel_firecracker_netns_custody_transition_invalid',
            'owned open descriptor is unavailable for empty-state inspection',
          );
        }
        try {
          const accepted = await acceptCall(
            record,
            'inspect_empty',
            record.resource.inspectEmpty,
            options,
          );
          if (accepted.terminal) {
            fail(
              'browser_kernel_firecracker_netns_custody_receipt_invalid',
              'empty-state inspection cannot terminalize custody',
            );
          }
          record.phase = record.phase === 'active' ? 'active' : 'quarantined';
          return publicSnapshot(record);
        } catch (cause) {
          record.phase = 'quarantined';
          rethrowInternalOrFail(
            cause,
            'browser_kernel_firecracker_netns_custody_inspection_unproved',
            'owned namespace empty-state inspection is unproved',
          );
        }
      });
    },

    remove(handle, optionsValue) {
      const record = requireHandle(handle);
      const options = checkedOperationOptions(optionsValue);
      return serialized(record, async () => {
        if (!record.openAttempted || record.phase === 'removed') {
          fail(
            'browser_kernel_firecracker_netns_custody_transition_invalid',
            'network namespace custody cannot remove again',
          );
        }
        const prepared = await prepare(record, options);
        if (prepared?.phase === 'removed') return prepared;
        if (record.descriptorState === 'closed') {
          fail(
            'browser_kernel_firecracker_netns_custody_removal_unproved',
            'closed descriptor still lacks exact terminal absence',
          );
        }
        if (record.descriptorState === 'unopened') return closeRecord(record, options);
        if (record.ownedIdentityRemoved) return closeRecord(record, options);
        try {
          const inspection = await acceptCall(
            record,
            'inspect_empty',
            record.resource.inspectEmpty,
            options,
          );
          if (inspection.terminal) {
            fail(
              'browser_kernel_firecracker_netns_custody_receipt_invalid',
              'empty-state inspection cannot terminalize custody',
            );
          }
          record.removeAttempted = true;
          record.phase = 'removing';
          // removeExact receives no pathname or caller proof. Its receipt must
          // attest its own atomic recheck of the retained descriptor identity
          // and empty state (`removalEmptyRechecked: true`).
          const removal = await acceptCall(
            record,
            'remove_exact',
            record.resource.removeExact,
            options,
          );
          if (removal.terminal) {
            fail(
              'browser_kernel_firecracker_netns_custody_receipt_invalid',
              'removeExact cannot establish descriptor closure',
            );
          }
          return closeRecord(record, options);
        } catch (cause) {
          record.phase = 'quarantined';
          record.needsStatus = true;
          rethrowInternalOrFail(
            cause,
            'browser_kernel_firecracker_netns_custody_removal_unproved',
            'exact owned namespace removal is unproved',
          );
        }
      });
    },

    close(handle, optionsValue) {
      const record = requireHandle(handle);
      const options = checkedOperationOptions(optionsValue);
      return serialized(record, async () => {
        if (!record.openAttempted || record.phase === 'removed') {
          fail(
            'browser_kernel_firecracker_netns_custody_transition_invalid',
            'network namespace custody cannot close',
          );
        }
        const prepared = await prepare(record, options);
        if (prepared?.phase === 'removed') return prepared;
        return closeRecord(record, options);
      });
    },

    snapshot(handle) {
      return publicSnapshot(requireHandle(handle));
    },
  });
  CUSTODIES.add(custody);
  return custody;
}

export function isBrowserKernelFirecrackerNetworkNamespaceCustody(value) {
  return Boolean(value && typeof value === 'object'
    && !types.isProxy(value) && CUSTODIES.has(value));
}

export function isBrowserKernelFirecrackerNetworkNamespaceCustodyHandle(value) {
  return Boolean(value && typeof value === 'object'
    && !types.isProxy(value) && HANDLES.has(value));
}

export function browserKernelFirecrackerNetworkNamespaceCustodyVersion() {
  return 'candidate-browser-kernel-firecracker-network-namespace-custody-v3';
}
