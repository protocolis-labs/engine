// Mapped sites: `apc site serve` — the mapped-site runtime behind a local socket, for an application on the same
// machine. One JSON request per line, one JSON reply per line. The socket is a unix
// socket created 0600 (or the mode given); nothing listens on a network port. A request names a site, a login, an
// operation and its inputs; the reply is the same value-free result `apc site run` prints, a document as base64.
import net from 'node:net';
import { chmodSync, existsSync, lstatSync, unlinkSync } from 'node:fs';

import { SiteRuntimeError } from './apc-mapped-site-runtime.mjs';
import { SiteMapError } from './pure/mapped-site.mjs';

const MAX_REQUEST_BYTES = 1024 * 1024;
const ACTIONS = new Set(['run', 'signin', 'status', 'list', 'show', 'signout']);

/** One request object to one reply object. `runtime` is opened per request and closed after it. */
export async function serveRequest(request, { runtimeFactory }) {
  if (request === null || typeof request !== 'object' || Array.isArray(request)) return { ok: false, error: 'usage', message: 'a request is a JSON object' };
  const { id = null, action } = request;
  const reply = value => ({ ...(id !== null ? { id } : {}), ...value });
  if (!ACTIONS.has(action)) return reply({ ok: false, error: 'usage', message: `action is one of ${[...ACTIONS].join(', ')}` });
  let runtime = null;
  try {
    runtime = await runtimeFactory();
    const login = typeof request.login === 'string' ? request.login : null;
    if (action === 'list') return reply(runtime.list());
    if (typeof request.site !== 'string') return reply({ ok: false, error: 'usage', message: 'name the site' });
    if (action === 'show') return reply(runtime.show(request.site));
    if (action === 'status') return reply(runtime.status(request.site, { login }));
    if (action === 'signout') return reply(await runtime.signOut(request.site, { login }));
    if (action === 'signin') return reply(await runtime.signIn(request.site, { login }));
    const result = await runtime.run(request.site, request.operation, request.input ?? {}, { login, autoSignIn: request.autoSignIn !== false,
      continueRun: request.continueRun === true, downloadPath: request.downloadPath ?? request.out });
    if (result.document) {
      const { bytes, ...document } = result.document;
      return reply({ ...result, document: { ...document, base64: bytes.toString('base64') } });
    }
    return reply(result);
  } catch (error) {
    if (error instanceof SiteRuntimeError || error instanceof SiteMapError) return reply({ ok: false, error: error.code, message: error.message });
    return reply({ ok: false, error: 'internal_error', message: 'the request failed safely' });
  } finally {
    try { runtime?.close?.(); } catch { /* closed */ }
  }
}

export async function startSiteServer({ socketPath, mode = 0o600, runtimeFactory, log = () => {} }) {
  if (existsSync(socketPath)) {
    if (!lstatSync(socketPath).isSocket()) throw Object.assign(new Error('the socket path holds something else'), { code: 'socket_path_taken' });
    unlinkSync(socketPath);
  }
  const server = net.createServer(socket => {
    let buffer = '';
    let busy = Promise.resolve();
    socket.setEncoding('utf8');
    socket.on('data', chunk => {
      buffer += chunk;
      if (buffer.length > MAX_REQUEST_BYTES) { socket.end(`${JSON.stringify({ ok: false, error: 'request_too_large' })}\n`); return; }
      let newline;
      while ((newline = buffer.indexOf('\n')) !== -1) {
        const line = buffer.slice(0, newline);
        buffer = buffer.slice(newline + 1);
        if (!line.trim()) continue;
        busy = busy.then(async () => {
          let request;
          try { request = JSON.parse(line); } catch { request = undefined; }
          const result = request === undefined ? { ok: false, error: 'usage', message: 'one JSON object per line' } : await serveRequest(request, { runtimeFactory });
          log({ action: request?.action ?? null, site: request?.site ?? null, operation: request?.operation ?? null, outcome: result.outcome ?? result.error ?? null });
          if (!socket.destroyed) socket.write(`${JSON.stringify(result)}\n`);
        });
      }
    });
    socket.on('error', () => {});
  });
  await new Promise((resolve, reject) => { server.once('error', reject); server.listen(socketPath, resolve); });
  chmodSync(socketPath, mode);
  return { server, close: () => new Promise(resolve => { server.close(() => { try { unlinkSync(socketPath); } catch { /* gone */ } resolve(); }); }) };
}

/** A small client for applications in Node: one request, one reply. */
export function siteClient(socketPath) {
  return {
    request(body, { timeoutMs = 300_000 } = {}) {
      return new Promise((resolve, reject) => {
        const socket = net.connect(socketPath);
        let text = '';
        const timer = setTimeout(() => { socket.destroy(); reject(Object.assign(new Error('no reply in time'), { code: 'timeout' })); }, timeoutMs);
        socket.setEncoding('utf8');
        socket.on('connect', () => socket.write(`${JSON.stringify(body)}\n`));
        socket.on('data', chunk => {
          text += chunk;
          const newline = text.indexOf('\n');
          if (newline !== -1) { clearTimeout(timer); socket.end(); try { resolve(JSON.parse(text.slice(0, newline))); } catch (error) { reject(error); } }
        });
        socket.on('error', error => { clearTimeout(timer); reject(error); });
      });
    },
    run(site, operation, { login = null, input = {}, autoSignIn = true, continueRun = false } = {}) { return this.request({ action: 'run', site, operation, login, input, autoSignIn, continueRun }); },
  };
}
