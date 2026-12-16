// Temporary Relay owner for one standalone CLI approval. Grants never cross IPC.
import net from 'node:net';
import path from 'node:path';
import { randomBytes, randomUUID, timingSafeEqual } from 'node:crypto';
import { chmodSync, lstatSync, mkdirSync, readdirSync, readFileSync, unlinkSync, writeFileSync, rmdirSync } from 'node:fs';
import { chooseBrokerRelayEndpoint, isBrokerRelaySocketPath } from './apc-broker-relay.mjs';
import { defaultCoordinatorDirectory } from './job-coordinator.mjs';
import { mintRequestApprovalGrant } from './request-approval-gate.mjs';

const registry = root => path.join(root, 'standalone-relay');
const privateStat = (file, kind, mode) => {
  const s = lstatSync(file);
  return (kind === 'directory' ? s.isDirectory() : s.isFile()) && !s.isSymbolicLink()
    && (kind === 'directory' || s.nlink === 1) && (s.mode & 0o777) === mode
    && (typeof process.getuid !== 'function' || s.uid === process.getuid());
};
const same = (a, b) => typeof a === 'string' && /^[a-f0-9]{64}$/u.test(a)
  && timingSafeEqual(Buffer.from(a), Buffer.from(b));

export function discoverStandaloneRelayOwners({ root = defaultCoordinatorDirectory() } = {}) {
  try {
    const dir = registry(root);
    if (!privateStat(dir, 'directory', 0o700)) return [];
    return readdirSync(dir).filter(name => /^[a-f0-9-]+\.json$/u.test(name)).flatMap(name => {
      try {
        const file = path.join(dir, name);
        if (!privateStat(file, 'file', 0o600)) return [];
        const d = JSON.parse(readFileSync(file, 'utf8'));
        if (!isBrokerRelaySocketPath(d.socketPath) || !/^[a-f0-9]{64}$/u.test(d.capability)) return [];
        if (process.platform !== 'win32') {
          const s = lstatSync(d.socketPath);
          if (!s.isSocket() || (s.mode & 0o777) !== 0o600 || (typeof process.getuid === 'function' && s.uid !== process.getuid())) return [];
        }
        return [{ socketPath: d.socketPath, capability: d.capability }];
      } catch { return []; }
    });
  } catch { return []; }
}

export function approveStandaloneJobWithGrant({ engine, jobId, challenge, humanGrant, displaySha256 }) {
  const result = engine.approveJob({ jobId, challenge, yes: true, humanGrant, displaySha256 });
  if (result?.status !== 'approved') throw new Error('standalone Relay approval did not complete');
  return result;
}

// Standalone engine owners use the same Relay grant as the coordinator. The
// waiting function is injectable only in-process for focused tests.
export async function approveStandaloneJob({ engine, jobId, challenge, yes = false, wait = waitForStandaloneRelay }) {
  if (yes !== true || !engine.pendingRequestApprovals().some(row => row.jobId === jobId))
    return engine.approveJob({ jobId, challenge, yes });
  process.stderr.write('Waiting for approval in Relay.\n');
  return wait({ engine, jobId, continueWithGrant: grant =>
    approveStandaloneJobWithGrant({ engine, jobId, challenge, ...grant }) });
}

export async function executeStandalonePreparedEdge({ parent, runId, challenge, yes = false, wait = waitForStandaloneRelay }) {
  const jobId = parent.journal.readLifecycleRun(runId)?.payload?.activeChild?.jobId;
  if (yes !== true || !jobId || !parent.child.pendingRequestApprovals().some(row => row.jobId === jobId))
    return parent.executePreparedEdge({ runId, challenge, yes });
  process.stderr.write('Waiting for approval in Relay.\n');
  return wait({ engine: parent.child, jobId, continueWithGrant: grant =>
    parent.executePreparedEdge({ runId, challenge, yes, ...grant }) });
}

export async function executeStandaloneNextEdge({ parent, runId, manifest, applicationPublicSecurityLineage = null,
  applicationBrokerOperationValueFlowAttestation = null, yes = false, wait = waitForStandaloneRelay }) {
  if (yes !== true) return parent.executeNextEdge({ runId, manifest, applicationPublicSecurityLineage,
    applicationBrokerOperationValueFlowAttestation, yes });
  const prepared = await parent.prepareNextEdge({ runId, manifest, applicationPublicSecurityLineage,
    applicationBrokerOperationValueFlowAttestation });
  return executeStandalonePreparedEdge({ parent, runId, challenge: prepared.approval.challenge, yes, wait });
}

let ownerActive = false;
export async function waitForStandaloneRelay(options) {
  if (ownerActive) throw new Error('a standalone Relay owner is already active in this process');
  ownerActive = true;
  try { return await serveStandaloneRelay(options); } finally { ownerActive = false; }
}

async function serveStandaloneRelay({ engine, jobId, continueWithGrant, root = defaultCoordinatorDirectory(), mint = mintRequestApprovalGrant }) {
  const pending = () => engine.pendingRequestApprovals().find(row => row.jobId === jobId && row.flowId === null && row.operationId === null);
  const initial = pending();
  if (!initial || !Number.isFinite(initial.display.expiresMs) || initial.display.expiresMs <= Date.now()) throw new Error('standalone Relay approval unavailable or expired');
  mkdirSync(root, { recursive: true, mode: 0o700 });
  const dir = registry(root);
  mkdirSync(dir, { recursive: true, mode: 0o700 });
  if (!privateStat(dir, 'directory', 0o700)) throw new Error('standalone Relay registry is not private');
  const endpoint = chooseBrokerRelayEndpoint();
  if (!endpoint) throw new Error('standalone Relay endpoint unavailable');
  const capability = randomBytes(32).toString('hex');
  const descriptor = path.join(dir, `${randomUUID()}.json`);
  let timer, completed = false, active = false;
  let resolveWait, rejectWait;
  const result = new Promise((resolve, reject) => { resolveWait = resolve; rejectWait = reject; });
  // Attach immediately so expiry cannot produce an unhandled rejection during setup.
  result.catch(() => {});
  const sockets = new Set();
  let responseSocket = null;
  const server = net.createServer(socket => {
    sockets.add(socket);
    socket.on('error', () => {});
    socket.once('close', () => sockets.delete(socket));
    socket.setTimeout(5000, () => socket.destroy());
    let buffer = Buffer.alloc(0), handled = false;
    socket.on('data', async chunk => {
      if (handled) return;
      buffer = Buffer.concat([buffer, chunk]);
      if (buffer.length > 1024 * 1024) { handled = true; socket.destroy(); return; }
      const end = buffer.indexOf(10);
      if (end < 0) return;
      handled = true;
      socket.setTimeout(0);
      let answer = { ok: false, code: 'broker_transfer_invalid' };
      let successValue, successful = false, startedContinuation = false;
      try {
        const frame = JSON.parse(buffer.subarray(0, end).toString('utf8'));
        buffer.fill(0);
        const p = frame.payload;
        if (frame.schema !== 'uwc-coordinator-command.v1' || !p || !same(p.relayCapability, capability)) throw new Error('invalid frame');
        if (frame.command === 'session.request.pending') answer = { requests: completed ? [] : [pending()].filter(Boolean) };
        else if (frame.command === 'session.request.approve') {
          const row = pending();
          if (active) answer = { ok: false, code: 'broker_relay_busy' };
          else if (!completed && row && p.jobId === jobId && p.displaySha256 === row.display.displaySha256) {
            active = true;
            startedContinuation = true;
            const grant = mint({ pin: p.pin, displaySha256: p.displaySha256 });
            if (!grant.ok) { answer = { ok: false, code: grant.code }; active = false; }
            else {
              clearTimeout(timer);
              successValue = await continueWithGrant({ humanGrant: grant.grant, displaySha256: p.displaySha256 });
              completed = true; successful = true;
              answer = { ok: true, approved: true, jobId };
            }
          }
        }
      } catch (error) {
        if (startedContinuation) { completed = true; rejectWait(error); }
      }
      if (successful) responseSocket = socket;
      socket.end(`${JSON.stringify({ schema: 'uwc-coordinator-response.v1', ok: true, result: answer })}\n`);
      if (successful) resolveWait(successValue);
    });
  });
  try {
    await new Promise((resolve, reject) => { server.once('error', reject); server.listen(endpoint.socketPath, resolve); });
    if (process.platform !== 'win32') chmodSync(endpoint.socketPath, 0o600);
    writeFileSync(descriptor, JSON.stringify({ socketPath: endpoint.socketPath, capability }), { mode: 0o600, flag: 'wx' });
    timer = setTimeout(() => rejectWait(new Error('standalone Relay approval expired')), Math.max(1, initial.display.expiresMs - Date.now()));
    return await result;
  } finally {
    clearTimeout(timer);
    try { unlinkSync(descriptor); } catch {}
    for (const socket of sockets) if (socket !== responseSocket) socket.destroy();
    await new Promise(resolve => server.listening ? server.close(resolve) : resolve());
    if (process.platform !== 'win32') { try { unlinkSync(endpoint.socketPath); } catch {} }
    if (endpoint.directory) { try { rmdirSync(endpoint.directory); } catch {} }
  }
}
