// Fixed fresh child process. No public listener, environment routing, user
// browser adoption, or caller-selected factory. Parent owns lifetime FD5.
import { Socket } from 'node:net';
import { fileURLToPath } from 'node:url';
import { snapshotBrowserKernelExactRecord } from './browser-kernel-plain-snapshot.mjs';
import { readBrowserKernelPrivateInstalledLifetimeDescriptor } from './browser-kernel-private-installed-lifetime-descriptor.mjs';
import { prepareBrowserKernelPrivateInstalledParentIntentOwner } from './browser-kernel-private-installed-parent-intent-owner.mjs';
import { browserKernelProductRuntimeBundleSourceRecoveryOwner } from './browser-kernel-private-runtime-bundle-source.mjs';
import { BrowserKernelPrivateOwnerProcessChannel } from './browser-kernel-private-owner-process-channel.mjs';
import { readBrowserKernelPrivateOwnerFactorEnvelope } from './browser-kernel-private-owner-factor-transfer.mjs';
import { BrowserKernelOneTimeFactorCustody } from './browser-kernel-custody.mjs';
import { snapshotBrowserKernelPrivateOwnerCloseObservation } from './browser-kernel-private-owner-close-observation.mjs';
import { beginBrowserKernelPrivateOwnerDiagnostics, finishBrowserKernelPrivateOwnerDiagnostics,
  recordBrowserKernelPrivateOwnerDiagnostic as diagnostic, PRIVATE_OWNER_DIAGNOSTIC_EVENT as event,
} from './browser-kernel-private-owner-diagnostics.mjs';
const options = { fail: () => { throw new Error('private owner command invalid'); }, code: 'private_owner_command_invalid', field: 'private owner command' };
const METHODS = new Set(['start', 'status', 'read', 'discover', 'executeApplicationRead', 'follow', 'selectFactor', 'close']);

export async function runBrowserKernelPrivateInstalledOwnerProcess() {
  if (arguments.length !== 0 || process.argv.length !== 2) throw new Error('private owner invocation invalid');
  const { parentPid } = readBrowserKernelPrivateInstalledLifetimeDescriptor();
  const socket = new Socket({ fd: 5, readable: true, writable: true });
  const channel = new BrowserKernelPrivateOwnerProcessChannel(socket);
  beginBrowserKernelPrivateOwnerDiagnostics();
  let owner = null, recovery = null, prepared = null, stopping = false, closing = null, construction = null, parentLost = false;
  const stop = () => {
    stopping = true;
    if (closing === null) closing = (async () => {
      try { if (construction) await construction; } catch { /* Recovery retained below. */ }
      const observation = owner ? await owner.close() : (await recovery?.destroy(), undefined);
      await prepared?.close();
      return observation;
    })().catch(error => { closing = null; throw error; });
    return closing;
  };
  // EPIPE/EOF signals stop new work immediately, including while custody is
  // being constructed. A constructor that finishes late must still be closed.
  const disconnected = () => { parentLost = true; void stop().catch(() => {}); };
  for (const event of ['error', 'end', 'close']) socket.on(event, disconnected);
  const signal = () => { channel.close(); disconnected(); };
  process.on('SIGTERM', signal); process.on('SIGINT', signal);
  const deadline = setTimeout(signal, 300000);
  let resultCode = 0;
  try {
    // Cold imports and native/deployment/descriptor checks finish before the
    // parent asks its trusted broker for a short-lived credential transfer.
    diagnostic(event.ownerInitializing);
    prepared = prepareBrowserKernelPrivateInstalledParentIntentOwner();
    if (stopping || channel.closed || process.ppid !== parentPid) throw new Error('private parent ended during initialization');
    await channel.send({ schema: 'apc-private-owner-initialized.v1', childPid: process.pid,
      deploymentRecordSha256: prepared.deploymentRecordSha256 });
    const handoff = snapshotBrowserKernelExactRecord(await channel.receive(60000), ['schema', 'controlSha256'], options);
    if (stopping || channel.closed || process.ppid !== parentPid
      || handoff.schema !== 'apc-private-owner-handoff.v1'
      || typeof handoff.controlSha256 !== 'string' || !/^[a-f0-9]{64}$/u.test(handoff.controlSha256)) throw new Error('private handoff is detached');
    construction = prepared.accept().then(value => { owner = value; }, error => {
      recovery = browserKernelProductRuntimeBundleSourceRecoveryOwner(error); throw error;
    });
    await construction;
    if (stopping || channel.closed || process.ppid !== parentPid
      || owner.parentControlSha256 !== handoff.controlSha256) throw new Error('private parent ended before readiness');
    await channel.send({ schema: 'apc-private-owner-ready.v1', controlSha256: owner.parentControlSha256, childPid: process.pid });
    diagnostic(event.ownerReady);
    let sequence = 0;
    while (!stopping) {
      const input = await channel.receive(300000);
      let factorCustody = null;
      try {
      // One bounded binary envelope is the entire OTP command. No split
      // JSON/value pair, secret digest in the journal, or value-bearing DTO.
      const binary = Buffer.isBuffer(input);
      let factor = null;
      if (binary) factor = readBrowserKernelPrivateOwnerFactorEnvelope(input, {
        controlSha256: owner.parentControlSha256, sequence: sequence + 1,
      });
      const command = binary ? { schema: 'apc-private-owner-command.v1', controlSha256: owner.parentControlSha256,
        sequence: sequence + 1, method: 'continueOtp', args: null }
        : snapshotBrowserKernelExactRecord(input, ['schema', 'controlSha256', 'sequence', 'method', 'args'], options);
      if (stopping || process.ppid !== parentPid || command.schema !== 'apc-private-owner-command.v1'
        || command.controlSha256 !== owner.parentControlSha256 || command.sequence !== sequence + 1
        || !(binary || METHODS.has(command.method))) throw new Error('private owner command detached');
      sequence = command.sequence;
      let outcome;
      try {
        if (binary) {
          const status = await owner.status();
          if (stopping || channel.closed || process.ppid !== parentPid || Date.now() >= factor.expiresAtMs
            || status.challengeSha256 !== factor.challengeSha256 || !status.factors?.includes('otp')) throw new Error('private factor challenge detached');
          factorCustody = new BrowserKernelOneTimeFactorCustody({ factorBytes: input.subarray(factor.factorOffset),
            slot: { grantSlotId: factor.slotId, grantClass: 'otp' }, expiresAtMs: factor.expiresAtMs });
          input.fill(0);
          outcome = await owner.continueOtp({ challengeSha256: factor.challengeSha256, factorRef: factor.factorRef, factorCustody });
        } else if (['start', 'status', 'discover', 'close'].includes(command.method)) {
          if (command.args !== null) throw new Error('private no-argument command invalid');
          if (command.method === 'close') {
            const observation = await stop();
            // Optional diagnostics never turn successful physical cleanup into
            // a retry, and arbitrary owner data never crosses the close ABI.
            try { outcome = snapshotBrowserKernelPrivateOwnerCloseObservation(observation); }
            catch { outcome = null; }
          }
          else outcome = await owner[command.method]();
        } else outcome = await owner[command.method](command.args);
        if ((stopping && command.method !== 'close') || parentLost || channel.closed || process.ppid !== parentPid) throw new Error('private command lost parent');
        await channel.send({ schema: 'apc-private-owner-response.v1', controlSha256: owner.parentControlSha256,
          sequence, state: command.method === 'close' ? 'closed' : 'ok', result: outcome });
      } catch (error) {
        // No source error text, paths, credentials or provider diagnostic body
        // crosses the control boundary. Effect outcomes remain unknown.
        if (!parentLost && !channel.closed && process.ppid === parentPid) {
          await channel.send({ schema: 'apc-private-owner-response.v1', controlSha256: owner.parentControlSha256,
            sequence, state: 'unknown', result: null }).catch(() => {});
        }
        diagnostic(event.commandFailed, error);
        throw new Error('private owner operation uncertain');
      }
      } finally { factorCustody?.destroy(); if (Buffer.isBuffer(input)) input.fill(0); }
    }
  } catch (error) { resultCode = 70; diagnostic(event.ownerFailed, error); }
  finally {
    try { await stop(); } catch (error) { resultCode = 71; diagnostic(event.cleanupFailed, error); }
    clearTimeout(deadline); process.off('SIGTERM', signal); process.off('SIGINT', signal);
    for (const event of ['error', 'end', 'close']) socket.off(event, disconnected);
    channel.close();
    finishBrowserKernelPrivateOwnerDiagnostics();
  }
  return resultCode;
}

if (process.argv[1] === fileURLToPath(import.meta.url)) {
  runBrowserKernelPrivateInstalledOwnerProcess().then(code => { process.exitCode = code; }, () => { process.exitCode = 72; });
}
