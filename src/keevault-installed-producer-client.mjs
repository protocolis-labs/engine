// KeeVault's retained parent for the fixed installed producer. No credentials
// are looked up here, and no process, operation, or failed activation is retried.
import { createHash } from 'node:crypto';
import { canonicalJson } from './canonical-json.mjs';
import { brokerAccountBinding } from './credential-packet.mjs';
import { prepareBrowserKernelPrivateBrokerClient } from './browser-kernel-private-broker-preparation.mjs';
import { snapshotBrowserKernelPrivateBrokerBridgeBinding, browserKernelPrivateBrokerBridgeBindingDigest } from './browser-kernel-private-broker-bridge-binding.mjs';
import { encodeBrowserKernelPrivateBrokerActivation } from './browser-kernel-private-broker-activation.mjs';
import { BROWSER_KERNEL_PRIVATE_BROKER_FACTOR_WIRE_CONTRACT_SHA256 as CONTRACT } from './browser-kernel-private-broker-factor-wire.mjs';

const sha = value => createHash('sha256').update(value).digest('hex');
const equal = (a, b) => canonicalJson(a) === canonicalJson(b);
const failure = () => Object.assign(new Error('KeeVault installed producer session is unknown'), {
  code: 'keevault_installed_producer_unknown', state: 'unknown', automaticRedispatch: false,
});
const within = async (promise, ms) => {
  let timer;
  try { return await Promise.race([promise, new Promise((_, reject) => { timer = setTimeout(() => reject(failure()), ms); })]); }
  finally { clearTimeout(timer); }
};

// Pure construction: the installed client checks this against that exact
// child's observations. The caller supplies fresh request scope, never routes.
export function keeVaultInstalledBinding({ listening, start, hostRoot, readyNonceSha256 }) {
  const expectedStart = { ...start, accountBindingSha256: sha(canonicalJson(
    brokerAccountBinding(start.credentialRef, new URL(start.targetUrl).origin))) };
  const bootstrap = (socketPath, journalPath, keyPath, factorSocketPath) => ({
    schema: 'apc-browser-kernel-product-owner-bootstrap.v1', credentialRef: start.credentialRef, expectedStart,
    coordinatorOptions: { socketPath, journalPath, keyPath, ownerGeneration: listening.serviceGeneration },
    factorSocketPath, allowLoopbackHttp: false, readyNonceSha256,
  });
  return snapshotBrowserKernelPrivateBrokerBridgeBinding({ schema: 'apc-private-broker-bridge-binding.v1',
    vmGeneration: listening.vmGeneration, serviceGeneration: listening.serviceGeneration, deploymentSha256: listening.deploymentSha256,
    hostBootstrap: bootstrap(`${hostRoot}/c.sock`, `${hostRoot}/journal.sqlite`, `${hostRoot}/key.json`, `${hostRoot}/f.sock`),
    guestBootstrap: bootstrap(listening.coordinatorSocketPath, listening.journalPath, listening.keyPath, listening.factorSocketPath),
  });
}

export async function prepareKeeVaultInstalledProducer({ child, makeBinding }) {
  // A referenced ChildProcess plus its inherited socket remain owned until
  // close. Never unref, detach, dial a supplied endpoint, or infer reap from EOF.
  const stream = child.stdio[3];
  // Bun starts extra-stdio Socket objects flowing even without a consumer.
  // No child bytes are valid before our preparation, so pause immediately;
  // preserve the carrier's strict no-existing-reader handoff checks.
  stream?.pause();
  let carrier, state = 'preparing', observedFailure = false, closed = false, cancelled = false;
  let binding, bindingSha256, closeFlight;
  let pending = Buffer.alloc(0), total = 0, recordCount = 0, waiter;
  const records = [];
  const childClosed = new Promise(resolve => child.once('close', (code, signal) => {
    closed = true;
    if (state !== 'closing' && state !== 'closed') stop();
    resolve(Object.freeze({ code, signal }));
  }));
  const recoveryOwner = Object.freeze({ cancel, childClosed });
  const unknown = () => Object.assign(failure(), { recoveryOwner });
  function stop() {
    observedFailure = true;
    if (state !== 'closed') state = 'failed';
    waiter?.reject(unknown()); waiter = null;
    if (carrier) carrier.stop(); else stream?.destroy();
  }
  async function cancel() {
    cancelled = true; stop();
    // EOF starts cleanup. A later explicit signal may retry ONLY the same
    // child's quarantined cleanup; this routine never sends a retry signal.
    const producerChild = await within(childClosed, 20_000).catch(() => { throw unknown(); });
    if (carrier) await within(carrier.drain(), 5_000).catch(() => { throw unknown(); });
    return Object.freeze({ state: 'unknown', automaticRedispatch: false, producerChild });
  }
  child.on('error', stop);
  stream?.on('error', stop);
  child.stdout.on('error', stop);
  child.stdout.on('data', chunk => {
    try {
      total += chunk.length;
      if (!Buffer.isBuffer(chunk) || total > 8192 || (recordCount === 2 && chunk.length)) throw unknown();
      const joined = Buffer.concat([pending, chunk]); pending.fill(0); pending = joined;
      while (pending.includes(10)) {
        const at = pending.indexOf(10);
        if (at < 1 || at >= 4096 || ++recordCount > 2) throw unknown();
        const text = new TextDecoder('utf-8', { fatal: true, ignoreBOM: true }).decode(pending.subarray(0, at));
        const record = JSON.parse(text);
        if (canonicalJson(record) !== text) throw unknown();
        const tail = Buffer.from(pending.subarray(at + 1)); pending.fill(0); pending = tail;
        if (waiter) { const current = waiter; waiter = null; current.resolve(record); }
        else records.push(record);
      }
      if (pending.length >= 4096 || (recordCount === 2 && pending.length)) throw unknown();
    } catch { stop(); }
    finally { if (Buffer.isBuffer(chunk)) chunk.fill(0); }
  });
  child.stdout.once('end', () => {
    if (pending.length || recordCount !== 2 || !['closing', 'closed'].includes(state)) stop();
    pending.fill(0);
  });
  const next = async ms => {
    if (observedFailure || closed) throw unknown();
    if (records.length) return records.shift();
    return within(new Promise((resolve, reject) => { waiter = { resolve, reject }; }), ms);
  };
  const assertOpen = expected => {
    if (observedFailure || cancelled || closed || carrier?.stopped || state !== expected) throw unknown();
  };
  try {
    const first = await next(180_000);
    if (!equal(Object.keys(first).sort(), ['browserAuthority', 'listening', 'schema'])
      || first.schema !== 'apc-private-installed-host-producer-listening.v1' || first.browserAuthority !== false) throw unknown();
    const listening = first.listening;
    binding = snapshotBrowserKernelPrivateBrokerBridgeBinding(makeBinding(listening));
    const guest = binding.guestBootstrap, coordinator = guest.coordinatorOptions;
    if (!equal(listening, { vmGeneration: binding.vmGeneration, serviceGeneration: binding.serviceGeneration,
      deploymentSha256: binding.deploymentSha256, coordinatorSocketPath: coordinator.socketPath,
      journalPath: coordinator.journalPath, keyPath: coordinator.keyPath, factorSocketPath: guest.factorSocketPath })
      || coordinator.ownerGeneration !== binding.serviceGeneration
      || binding.hostBootstrap.coordinatorOptions.ownerGeneration !== binding.serviceGeneration) throw unknown();
    bindingSha256 = browserKernelPrivateBrokerBridgeBindingDigest(binding);
    // Bun may resume the extra pipe while connecting after spawn. Quiesce it
    // again at the actual ownership handoff, before any preparation write.
    stream.pause();
    ({ carrier } = await prepareBrowserKernelPrivateBrokerClient({ stream, binding }));
    void carrier.closed.then(() => { if (!['closing', 'closed'].includes(state)) stop(); });
    // The binary ACK is NOT the owner-prepared gate.
    const publication = await next(30_000);
    const prepared = { schema: 'apc-private-installed-host-owner-prepared.v1', bindingSha256,
      vmGeneration: binding.vmGeneration, serviceGeneration: binding.serviceGeneration, deploymentSha256: binding.deploymentSha256,
      ownerGenerationSha256: sha(binding.serviceGeneration), factorChannelContractSha256: CONTRACT,
      credentialAccepted: false, browserAuthority: false };
    if (!equal(publication, { schema: 'apc-private-installed-host-producer-prepared.v1', prepared,
      activationWithinMs: 30_000, browserAuthority: false })) throw unknown();
    assertOpen('preparing'); state = 'prepared';

    async function activate({ factorKey, credentialPacket }) {
      let capsule;
      try {
        assertOpen('prepared'); state = 'activating';
        capsule = encodeBrowserKernelPrivateBrokerActivation({ bindingSha256: Buffer.from(bindingSha256, 'hex'),
          key: factorKey, formBytes: credentialPacket });
        const bytes = await carrier.request({ kind: 'activate', bytes: capsule, timeoutMs: 8000 });
        let ready;
        try { ready = JSON.parse(new TextDecoder('utf-8', { fatal: true }).decode(bytes)); }
        finally { bytes.fill(0); }
        const readiness = (bootstrap, host) => ({
          schema: host ? 'apc-private-installed-host-endpoints-ready.v1' : 'apc-browser-kernel-product-owner-ready.v1',
          ...(!host ? { status: 'listening' } : {}), readyNonceSha256: bootstrap.readyNonceSha256,
          ownerGenerationSha256: sha(binding.serviceGeneration), coordinatorSocketSha256: sha(bootstrap.coordinatorOptions.socketPath),
          factorSocketSha256: sha(bootstrap.factorSocketPath), factorChannelContractSha256: CONTRACT,
          privateValuesIncluded: false, browserAuthority: false,
        });
        if (!equal(ready, { schema: 'apc-private-installed-host-owner-ready.v1', bindingSha256,
          hostReady: readiness(binding.hostBootstrap, true), guestBridgeReady: {
            schema: 'apc-private-broker-bridge-ready.v1', bindingSha256, guestReady: readiness(binding.guestBootstrap, false),
          }, browserAuthority: false })) throw unknown();
        assertOpen('activating'); state = 'ready'; return Object.freeze(ready);
      } catch { stop(); throw unknown(); }
      finally { capsule?.fill(0); }
    }
    function close() {
      if (closeFlight) return closeFlight;
      try { assertOpen('ready'); } catch { return Promise.reject(unknown()); }
      state = 'closing';
      closeFlight = (async () => {
        const request = Buffer.from(canonicalJson({ schema: 'apc-private-installed-host-producer-close.v1', bindingSha256 }));
        try {
          const bytes = await carrier.request({ kind: 'close', bytes: request, timeoutMs: 5000 });
          let receipt;
          try { receipt = JSON.parse(new TextDecoder('utf-8', { fatal: true }).decode(bytes)); }
          finally { bytes.fill(0); }
          const childReceipt = receipt.guestChild, transport = receipt.hostTransport;
          if (!equal(Object.keys(receipt).sort(), ['automaticRedispatch', 'bindingSha256', 'endpointsClosed',
            'guestChild', 'hostTransport', 'ownerSettled', 'schema', 'serviceParentSettled'])
            || receipt.schema !== 'apc-private-installed-host-owner-closed.v1' || receipt.bindingSha256 !== bindingSha256
            || receipt.endpointsClosed !== true || receipt.guestChild?.childReaped !== true
            || receipt.hostTransport?.nativeHostChildReaped !== true || receipt.ownerSettled !== false
            || receipt.serviceParentSettled !== false || receipt.automaticRedispatch !== false) throw unknown();
          if (!equal(Object.keys(childReceipt).sort(), ['automaticRedispatch', 'childPid', 'childReaped', 'exitCode',
            'nonceSha256', 'ownerSettled', 'schema', 'supervisionClosed'])
            || childReceipt.schema !== 'apc-private-supervised-broker-child-settlement.v1'
            || !Number.isSafeInteger(childReceipt.childPid) || childReceipt.childPid < 1 || childReceipt.childPid > 2147483647
            || !/^[a-f0-9]{64}$/u.test(childReceipt.nonceSha256) || ![0, 70].includes(childReceipt.exitCode)
            || childReceipt.ownerSettled !== true || childReceipt.supervisionClosed !== true
            || childReceipt.automaticRedispatch !== false) throw unknown();
          if (!equal(Object.keys(transport).sort(), ['automaticRedispatch', 'launcherExitCode', 'launcherExited',
            'nativeHostChildReaped', 'nativeHostWaitStatus', 'ownerSettled', 'schema', 'serviceParentSettled'])
            || transport.schema !== 'apc-private-installed-vz-host-transport-closed.v1' || transport.launcherExited !== true
            || !Number.isSafeInteger(transport.launcherExitCode) || !Number.isSafeInteger(transport.nativeHostWaitStatus)
            || transport.ownerSettled !== false || transport.serviceParentSettled !== false
            || transport.automaticRedispatch !== false) throw unknown();
          const producerChild = await within(childClosed, 20_000);
          await within(carrier.drain(), 5000);
          if (observedFailure || !equal(producerChild, { code: 0, signal: null })) throw unknown();
          state = 'closed';
          return Object.freeze({ ...receipt, producerChild, producerChildReaped: true });
        } catch { stop(); throw unknown(); }
        finally { request.fill(0); }
      })();
      return closeFlight;
    }
    return Object.freeze({ binding, prepared: Object.freeze(prepared), activate, close, cancel, childClosed });
  } catch {
    stop(); throw unknown();
  }
}
