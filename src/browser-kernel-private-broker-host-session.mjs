// Mac-side composition over an ALREADY OWNED private VM carrier. This does not
// select a VM, authenticate a peer, look up credentials, create host sockets, or
// admit an application operation. The fixed host launcher must own those joins.
// In particular a preparation ACK is correspondence, not browser authority.
import { createHash } from 'node:crypto';
import { isUtf8 } from 'node:buffer';
import { canonicalJson } from './canonical-json.mjs';
import { prepareBrowserKernelPrivateBrokerClient } from './browser-kernel-private-broker-preparation.mjs';
import { browserKernelPrivateBrokerBridgeBindingDigest } from './browser-kernel-private-broker-bridge-binding.mjs';
import { encodeBrowserKernelPrivateBrokerActivation } from './browser-kernel-private-broker-activation.mjs';
import { BROWSER_KERNEL_PRIVATE_BROKER_FACTOR_WIRE_CONTRACT_SHA256 } from './browser-kernel-private-broker-factor-wire.mjs';
import { snapshotBrowserKernelExactRecord, snapshotBrowserKernelExactShallowRecord } from './browser-kernel-plain-snapshot.mjs';
import { retainBrowserKernelProductRuntimeBundleSourceRecoveryOwner } from './browser-kernel-private-runtime-bundle-source.mjs';

const sha = value => createHash('sha256').update(value).digest('hex');
const SHA = /^[a-f0-9]{64}$/u;
const fail = suffix => Object.assign(new Error('private broker host session failed'), {
  code: `browser_kernel_private_broker_host_session_${suffix}`, state: 'unknown', automaticRedispatch: false,
});
const options = field => ({ fail: () => { throw fail('invalid'); },
  code: 'browser_kernel_private_broker_host_session_invalid', field });
const exact = (value, keys) => snapshotBrowserKernelExactRecord(value, keys, options('private broker host record'));
const shallow = (value, keys) => snapshotBrowserKernelExactShallowRecord(value, keys, options('private broker host input'));

function readyValue(bytes, binding, bindingSha256) {
  const bootstrap = binding.guestBootstrap;
  const guestReady = Object.freeze({ schema: 'apc-browser-kernel-product-owner-ready.v1', status: 'listening',
    readyNonceSha256: bootstrap.readyNonceSha256,
    ownerGenerationSha256: sha(bootstrap.coordinatorOptions.ownerGeneration),
    coordinatorSocketSha256: sha(bootstrap.coordinatorOptions.socketPath),
    factorSocketSha256: sha(bootstrap.factorSocketPath),
    factorChannelContractSha256: BROWSER_KERNEL_PRIVATE_BROKER_FACTOR_WIRE_CONTRACT_SHA256,
    privateValuesIncluded: false, browserAuthority: false });
  const expected = Object.freeze({ schema: 'apc-private-broker-bridge-ready.v1', bindingSha256, guestReady });
  if (!bytes.equals(Buffer.from(canonicalJson(expected)))) throw fail('readiness');
  // Do not substitute host-local path hashes: no Mac listener was created here.
  return expected;
}

function childClosedValue(bytes, bindingSha256) {
  if (!isUtf8(bytes)) throw fail('settlement');
  let record;
  try { record = exact(JSON.parse(bytes.toString('utf8')),
    ['schema', 'bindingSha256', 'brokerChild', 'serviceParentSettled']); } catch { throw fail('settlement'); }
  if (!bytes.equals(Buffer.from(canonicalJson(record)))
    || record.schema !== 'apc-private-broker-bridge-child-closed.v1'
    || record.bindingSha256 !== bindingSha256 || record.serviceParentSettled !== false) throw fail('settlement');
  const child = exact(record.brokerChild, ['schema', 'childPid', 'nonceSha256', 'exitCode',
    'ownerSettled', 'childReaped', 'supervisionClosed', 'automaticRedispatch']);
  if (child.schema !== 'apc-private-supervised-broker-child-settlement.v1'
    || !Number.isSafeInteger(child.childPid) || child.childPid < 1 || child.childPid > 2147483647
    || typeof child.nonceSha256 !== 'string' || !SHA.test(child.nonceSha256)
    || ![0, 70].includes(child.exitCode) || child.ownerSettled !== true || child.childReaped !== true
    || child.supervisionClosed !== true || child.automaticRedispatch !== false) throw fail('settlement');
  // The guest's original supervisor observed this child. The Mac did not reap
  // it, and this receipt proves neither service-parent nor VM settlement.
  return record;
}

/** Credential-free prepare first, then one binary activation. Inputs to
 * activate/request remain borrowed and unchanged. Request responses are owned
 * by the caller, which must wipe them after its original-wire consumer finishes.
 * destroy releases only this transport; it never asserts semantic settlement. */
export async function prepareBrowserKernelPrivateBrokerHostSession(value) {
  if (arguments.length !== 1) throw fail('invalid');
  const input = shallow(value, ['stream', 'binding']);
  // No credential supplier/callback is accepted or invoked before this ACK.
  // Preparation errors already retain their actual native Socket cleanup owner.
  const { carrier, binding } = await prepareBrowserKernelPrivateBrokerClient(input);
  const bindingSha256 = browserKernelPrivateBrokerBridgeBindingDigest(binding);
  let state = 'prepared', destroyFlight = null, closeFlight = null, childReceipt = null;
  const retained = suffix => {
    const error = retainBrowserKernelProductRuntimeBundleSourceRecoveryOwner(fail(suffix), Object.freeze({ destroy }));
    state = 'failed'; carrier.stop();
    return error;
  };

  async function destroy() {
    if (arguments.length !== 0) throw fail('invalid');
    if (destroyFlight) return destroyFlight;
    state = 'destroying'; carrier.stop();
    destroyFlight = (async () => {
      await carrier.drain(); state = 'destroyed';
      return Object.freeze({ schema: 'apc-private-broker-host-transport-closed.v1', bindingSha256,
        transportClosed: true, brokerChild: childReceipt?.brokerChild ?? null,
        serviceParentSettled: false, ownerSettled: false, automaticRedispatch: false });
    })();
    return destroyFlight;
  }

  function activate(value) {
    let capsule = null, pending;
    try {
      if (arguments.length !== 1 || state !== 'prepared' || carrier.stopped) throw fail('admission');
      state = 'activating';
      const activation = shallow(value, ['key', 'formBytes']);
      capsule = encodeBrowserKernelPrivateBrokerActivation({ bindingSha256: Buffer.from(bindingSha256, 'hex'),
        key: activation.key, formBytes: activation.formBytes });
      // The carrier synchronously copies into its own frame, whose actual
      // native write callback owns erasure. Our capsule can now be cleared.
      pending = carrier.request({ kind: 'activate', bytes: capsule, timeoutMs: 8000 });
    } catch { return Promise.reject(retained('activation')); }
    finally { capsule?.fill(0); }
    return (async () => {
      let response;
      try {
        response = await pending;
        const ready = readyValue(response, binding, bindingSha256);
        if (state !== 'activating' || carrier.stopped) throw fail('closed');
        state = 'ready'; return ready;
      } catch { throw retained('activation'); }
      finally { response?.fill(0); }
    })();
  }

  async function request(value) {
    let response;
    try {
      if (arguments.length !== 1 || state !== 'ready' || carrier.stopped) throw fail('admission');
      const input = shallow(value, ['kind', 'bytes', 'timeoutMs']);
      if (!['control', 'factor'].includes(input.kind)) throw fail('admission');
      state = 'requesting';
      response = await carrier.request(input);
      if (state !== 'requesting' || carrier.stopped) throw fail('closed');
      const owned = Buffer.from(response);
      state = 'ready'; return owned;
    } catch { throw retained('operation'); }
    finally { response?.fill(0); }
  }

  function close() {
    if (arguments.length !== 0) return Promise.reject(retained('invalid'));
    if (closeFlight) return closeFlight;
    if (state !== 'ready' || carrier.stopped) return Promise.reject(retained('admission'));
    state = 'closing';
    closeFlight = (async () => {
      let response;
      const bytes = Buffer.from(canonicalJson({ schema: 'apc-private-broker-bridge-close.v1', bindingSha256 }));
      try {
        const pending = carrier.request({ kind: 'close', bytes, timeoutMs: 5000 });
        bytes.fill(0);
        response = await pending;
        childReceipt = childClosedValue(response, bindingSha256);
        await carrier.drain();
        state = 'closed'; return childReceipt;
      } catch { throw retained('settlement'); }
      finally { bytes.fill(0); response?.fill(0); }
    })();
    return closeFlight;
  }

  return Object.freeze({ bindingSha256, activate, request, close, destroy });
}
