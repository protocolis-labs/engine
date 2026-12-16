// LIVEVIEW1112 (Advisor ruling 191; row 11): the session owner's door for its live view. Start, stop and state are
// the operator channel's and the person's own `apc view`: they are NOT agent operations. They therefore never enter
// the owner's command parser, its queue, its journal of operations or its reply path: they have this endpoint of
// their own, beside the session's socket and 0600 like it, which speaks three words and nothing else. An agent's
// `{"op":"view"}` on the session's socket stays what it is today: an unknown operation.
// (As everywhere on this computer, a program of the same user can reach a 0600 socket; ruling 195.)
import net from 'node:net';
import { chmodSync, rmSync } from 'node:fs';

export const VIEW_WORDS = Object.freeze(['start', 'stop', 'state']);
const LINE_MAX = 4096;

// The view door of a session, from the session's own socket path.
export const viewSocketPathOf = socketPath => (typeof socketPath !== 'string' || socketPath === '' ? null
  : socketPath.startsWith('\\\\.\\pipe\\') ? `${socketPath}-view` : socketPath.replace(/\.sock$/u, '') + '.view');

// What may be asked: { view: 'start', personSaidYes?: true, embedOrigin?: string } | { view: 'stop', viewId?: string }
// | { view: 'state' }. Anything else, any other key, is refused whole.
// (Fix 4: the identity kernel's door takes the same three words for one of its accounts: `identityId`, required there.)
export function viewRequestOf(value, { accounts = false } = {}) {
  if (value === null || typeof value !== 'object' || Array.isArray(value) || !VIEW_WORDS.includes(value.view)) return null;
  const allowed = [...(value.view === 'start' ? ['view', 'personSaidYes', 'embedOrigin'] : value.view === 'stop' ? ['view', 'viewId'] : ['view']), ...(accounts ? ['identityId', 'kernelPid'] : [])];
  if (accounts && (typeof value.identityId !== 'string' || value.identityId === '' || value.identityId.length > 200)) return null;
  // `kernelPid`: the kernel the caller's row was read from; another kernel answers session_changed (A13).
  if (value.kernelPid !== undefined && !(accounts && Number.isSafeInteger(value.kernelPid) && value.kernelPid > 0)) return null;
  if (Object.keys(value).some(key => !allowed.includes(key))) return null;
  if (value.personSaidYes !== undefined && typeof value.personSaidYes !== 'boolean') return null;
  if (value.embedOrigin !== undefined && (typeof value.embedOrigin !== 'string' || value.embedOrigin.length > 200)) return null;
  if (value.viewId !== undefined && (typeof value.viewId !== 'string' || !/^view-[a-z0-9]{1,64}$/u.test(value.viewId))) return null;
  return { ...value };
}

export async function startViewEndpoint({ socketPath, handle, platform = process.platform, accounts = false } = {}) {
  if (typeof socketPath !== 'string' || socketPath === '' || typeof handle !== 'function') throw new Error('view endpoint: a path and a handler');
  const server = net.createServer({ allowHalfOpen: true }, socket => {
    let text = '', done = false;
    const answer = reply => { if (done) return; done = true; socket.end(`${JSON.stringify(reply)}\n`); };
    socket.setEncoding('utf8');
    socket.setTimeout(10_000, () => socket.destroy());
    socket.on('error', () => {});
    socket.on('data', async chunk => {
      if (done) return;
      text += chunk;
      if (text.length > LINE_MAX) { answer({ ok: false, code: 'view_request_invalid' }); return; }
      const end = text.indexOf('\n');
      if (end < 0) return;
      let request = null;
      try { request = viewRequestOf(JSON.parse(text.slice(0, end)), { accounts }); } catch { /* refused below */ }
      if (request === null) { answer({ ok: false, code: 'view_request_invalid', error: 'A view request is { view: "start" | "stop" | "state" }.' }); return; }
      socket.setTimeout(0);
      try { answer(await handle(request)); } catch { answer({ ok: false, code: 'view_unavailable' }); }
    });
  });
  if (platform !== 'win32') rmSync(socketPath, { force: true });
  await new Promise((resolve, reject) => { server.once('error', reject); server.listen(socketPath, () => { server.off('error', reject); resolve(); }); });
  if (platform !== 'win32') chmodSync(socketPath, 0o600);
  return { socketPath, close: () => new Promise(resolve => { server.close(() => { if (platform !== 'win32') rmSync(socketPath, { force: true }); resolve(); }); }) };
}

// The client: one request, one reply. { ok: false, code: 'view_unreachable' } when the session has no such door (an
// older owner, a session that has ended).
export function viewRequest(socketPath, request, { timeoutMs = 30_000, accounts = false } = {}) {
  return new Promise(resolve => {
    if (viewRequestOf(request, { accounts }) === null) { resolve({ ok: false, code: 'view_request_invalid' }); return; }
    let text = '', settled = false;
    const finish = reply => { if (settled) return; settled = true; clearTimeout(timer); socket.destroy(); resolve(reply); };
    const socket = net.createConnection(socketPath);
    const timer = setTimeout(() => finish({ ok: false, code: 'view_unreachable', error: 'The session did not answer.' }), timeoutMs);
    socket.setEncoding('utf8');
    socket.on('connect', () => socket.write(`${JSON.stringify(request)}\n`));
    socket.on('data', chunk => { text += chunk; if (text.length > 64 * 1024) finish({ ok: false, code: 'view_unreachable' }); });
    socket.on('end', () => { try { finish(JSON.parse(text)); } catch { finish({ ok: false, code: 'view_unreachable' }); } });
    socket.on('error', () => finish({ ok: false, code: 'view_unreachable', error: 'This session has no live view door (it has ended, or its engine is older).' }));
  });
}
