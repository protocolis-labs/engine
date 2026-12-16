import { checkFirefoxReleaseWrite } from './apc-passkey-firefox-context.mjs';
// A minimal Marionette client (Firefox's remote protocol 3): what APC needs to
// drive the W3C WebAuthn virtual-authenticator commands of the Firefox lane's
// own browser (D-526). Loopback TCP only. Messages are `length:JSON`; the
// server speaks first (its hello); a command is [0, id, name, params] and its
// answer [1, id, error, result]. Every command is bounded (20 s by default);
// a closed or broken connection fails what is pending. No value a command
// carries is logged or kept here.
import { createConnection } from 'node:net';

export const MARIONETTE_COMMAND_MS = 20_000;
const MAX_FRAME_BYTES = 8 * 1024 * 1024;

export class MarionetteError extends Error {
  constructor(code, message, detail = null) {
    super(message);
    this.name = 'MarionetteError';
    this.code = code;
    if (detail) this.marionette = detail;
  }
}

// One connection. Resolves once the server's hello arrived.
export function openMarionetteConnection({ port, host = '127.0.0.1', connect = createConnection,
  commandMs = MARIONETTE_COMMAND_MS, helloMs = 5_000 } = {}) {
  if (!Number.isSafeInteger(port) || port < 1 || port > 65_535) {
    return Promise.reject(new MarionetteError('marionette_port_invalid', 'a Marionette port is a TCP port number'));
  }
  if (host !== '127.0.0.1' && host !== '::1' && host !== 'localhost') {
    return Promise.reject(new MarionetteError('marionette_host_invalid', 'Marionette is reached on loopback only'));
  }
  return new Promise((resolve, reject) => {
    const socket = connect({ host, port });
    let buffer = Buffer.alloc(0);
    let hello = null;
    let nextId = 0;
    let closed = false;
    const pending = new Map();
    const helloTimer = setTimeout(() => fault(new MarionetteError('marionette_hello_timeout', 'Marionette sent no hello')), helloMs);
    function fault(error) {
      if (closed) return;
      closed = true;
      clearTimeout(helloTimer);
      for (const { reject: fail, timer } of pending.values()) { clearTimeout(timer); fail(error); }
      pending.clear();
      try { socket.destroy(); } catch { /* already gone */ }
      if (hello === null) reject(error);
    }
    const client = {
      get hello() { return hello; },
      get closed() { return closed; },
      send(name, params = {}, { timeoutMs = commandMs } = {}) {
        if (closed) return Promise.reject(new MarionetteError('marionette_closed', 'the Marionette connection is closed'));
        return new Promise((done, fail) => {
          const id = ++nextId;
          const timer = setTimeout(() => {
            if (pending.delete(id)) fail(new MarionetteError('marionette_timeout', `${name} did not answer in time`));
          }, timeoutMs);
          pending.set(id, { resolve: done, reject: fail, timer, name });
          const text = JSON.stringify([0, id, name, params]);
          try {
            checkFirefoxReleaseWrite(name, params);
            socket.write(`${Buffer.byteLength(text)}:${text}`);
          } catch (error) {
            pending.delete(id);
            clearTimeout(timer);
            fail(error);
          }
        });
      },
      close() {
        fault(new MarionetteError('marionette_closed', 'the Marionette connection was closed'));
      },
    };
    socket.on('error', error => fault(new MarionetteError('marionette_unreachable', `Marionette is unreachable (${error?.code ?? 'error'})`)));
    socket.on('close', () => fault(new MarionetteError('marionette_closed', 'the Marionette connection closed')));
    socket.on('data', chunk => {
      buffer = Buffer.concat([buffer, chunk]);
      for (;;) {
        const colon = buffer.indexOf(0x3a);
        if (colon < 0) break;
        const length = Number(buffer.subarray(0, colon).toString('ascii'));
        if (!Number.isSafeInteger(length) || length < 0 || length > MAX_FRAME_BYTES) {
          fault(new MarionetteError('marionette_protocol', 'Marionette sent a malformed frame'));
          return;
        }
        if (buffer.length < colon + 1 + length) break;
        let message;
        try { message = JSON.parse(buffer.subarray(colon + 1, colon + 1 + length).toString('utf8')); }
        catch { fault(new MarionetteError('marionette_protocol', 'Marionette sent malformed JSON')); return; }
        buffer = buffer.subarray(colon + 1 + length);
        if (hello === null) {
          hello = message;
          clearTimeout(helloTimer);
          resolve(client);
          continue;
        }
        if (!Array.isArray(message) || message[0] !== 1) continue;
        const [, id, error, result] = message;
        const waiting = pending.get(id);
        if (!waiting) continue;
        pending.delete(id);
        clearTimeout(waiting.timer);
        if (error) {
          waiting.reject(new MarionetteError('marionette_command_failed',
            `${waiting.name}: ${`${error.error ?? 'error'}`.slice(0, 60)}`, { error: `${error.error ?? ''}`.slice(0, 60) }));
        } else waiting.resolve(result);
      }
    });
  });
}

// Connect once the port listens (Firefox opens it shortly after launch), then
// open the one WebDriver session every other command asserts. Bounded; a
// `signal` stops the attempts (the browser went first). Marionette holds one
// session at a time and closes every other connection before its hello
// (measured): a port that keeps doing that has its session held by another
// client, and connecting gives up (`marionette_denied`) rather than spin.
export const MARIONETTE_DENIALS = 3;
// `onRequested`: called once the session request reached Marionette — from
// then on Marionette refuses every other connection, even while the session
// itself waits for the browser's first window (measured: a plain launch with no
// page holds NewSession until a page exists).
export async function connectMarionette({ port, deadlineAtMs = Date.now() + 15_000, retryMs = 250,
  open = openMarionetteConnection, sleep = ms => new Promise(resolve => setTimeout(resolve, ms)), clock = Date.now,
  signal = null, onRequested = () => {} } = {}) {
  let last = null;
  let denials = 0;
  while (clock() < deadlineAtMs) {
    if (signal?.aborted) throw new MarionetteError('marionette_aborted', 'connecting to Marionette was stopped');
    let client = null;
    try {
      client = await open({ port });
      const answered = client.send('WebDriver:NewSession', { capabilities: { alwaysMatch: {}, firstMatch: [{}] } },
        { timeoutMs: Math.max(1_000, deadlineAtMs - clock()) });
      try { onRequested(); } catch { /* a listener never breaks the claim */ }
      await answered;
      return client;
    } catch (error) {
      client?.close();
      last = error;
      if (error?.code === 'marionette_port_invalid' || error?.code === 'marionette_host_invalid') throw error;
      // Closed before its hello: listening, and refusing this client.
      denials = client === null && error?.code === 'marionette_closed' ? denials + 1 : 0;
      if (denials >= MARIONETTE_DENIALS) {
        throw new MarionetteError('marionette_denied', 'Marionette refused the connection: another client holds its session');
      }
      await sleep(retryMs);
    }
  }
  throw new MarionetteError('marionette_unreachable', `Marionette did not answer on its port${last?.code ? ` (${last.code})` : ''}`);
}
