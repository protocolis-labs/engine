// Mapped sites: the wire client for mapped sites. It sends exactly the headers it is given, in the order given,
// with host and connection last, and nothing else: no sec-fetch-*, no default accept or accept-language, no reordering
// (Fetch's Headers sorts names). One fresh connection per request (no pooling), certificate verification always on,
// an optional HTTP CONNECT egress proxy (the proxy sees only the host it is asked for). It uses one request transport
// per exchange and does not depend on browser fetch behavior.
import http from 'node:http';
import https from 'node:https';
import net from 'node:net';
import tls from 'node:tls';
import { Readable } from 'node:stream';
import { createBrotliDecompress, createGunzip, createInflate } from 'node:zlib';

const MAX_PROXY_HEAD = 8192;

function tunnel(proxy, host, port, signal) {
  return new Promise((resolve, reject) => {
    const socket = net.connect({ host: proxy.hostname, port: Number(proxy.port || 80) });
    let head = Buffer.alloc(0);
    const fail = error => { socket.destroy(); reject(error ?? new Error('proxy refused')); };
    const onAbort = () => fail(Object.assign(new Error('aborted'), { name: 'AbortError' }));
    signal?.addEventListener('abort', onAbort, { once: true });
    socket.once('error', error => fail(error));
    socket.once('connect', () => socket.write(`CONNECT ${host}:${port} HTTP/1.1\r\nHost: ${host}:${port}\r\n\r\n`));
    socket.on('data', function onData(chunk) {
      head = Buffer.concat([head, chunk]);
      const end = head.indexOf('\r\n\r\n');
      if (end < 0) { if (head.length > MAX_PROXY_HEAD) fail(); return; }
      socket.off('data', onData);
      signal?.removeEventListener('abort', onAbort);
      const status = head.subarray(0, end).toString('latin1').split('\r\n', 1)[0];
      if (end + 4 !== head.length || !/^HTTP\/1\.[01] 200(?: |$)/u.test(status)) return fail(Object.assign(new Error('proxy refused'), { code: 'ECONNREFUSED' }));
      resolve(socket);
    });
  });
}

/**
 * A fetch-shaped function over node:http(s). `init.headers` is an ordered list of [name, value]. Options: `proxy`
 * (http://host:port CONNECT proxy), and test seams `connect` ({host, port}: reach a local server for any host name) and
 * `ca` (trust a test authority).
 */
export function wireFetch({ proxy = null, connect = null, ca = null } = {}) {
  const proxyUrl = proxy ? new URL(proxy) : null;
  return async (target, init = {}) => {
    const url = new URL(target);
    const secure = url.protocol === 'https:';
    const port = Number(url.port || (secure ? 443 : 80));
    const ordered = Array.isArray(init.headers) ? init.headers : Object.entries(init.headers ?? {});
    const headers = {};
    for (const [name, value] of ordered) {
      const key = String(name).toLowerCase();
      if (['host', 'connection', 'content-length'].includes(key)) continue;
      headers[key] = String(value);
    }
    const body = init.body === undefined || init.body === null ? null : Buffer.from(init.body);
    if (body) headers['content-length'] = String(body.length);
    headers.host = url.host;
    headers.connection = 'keep-alive';
    const signal = init.signal ?? null;
    let socket = null;
    // No byte of a request leaves before its connection stands (with https: before the handshake is done).
    const never = error => (error !== null && typeof error === 'object' ? Object.assign(error, { neverConnected: true }) : error);
    if (proxyUrl) { try { socket = await tunnel(proxyUrl, url.hostname, port, signal); } catch (error) { throw never(error); } }
    return await new Promise((resolve, reject) => {
      const options = {
        method: init.method ?? 'GET', path: url.pathname + url.search, headers, maxHeaderSize: 65_536,
        // https: our own verified socket and no agent (with agent: false Node would ignore createConnection);
        // http (loopback only): a fresh agent, so nothing is pooled either way.
        ...(secure ? {
          servername: url.hostname, rejectUnauthorized: true, ...(ca ? { ca } : {}),
          createConnection: () => (socket
            ? tls.connect({ socket, servername: url.hostname, rejectUnauthorized: true, ...(ca ? { ca } : {}) })
            : tls.connect({ host: connect?.host ?? url.hostname, port: connect?.port ?? port, servername: url.hostname, rejectUnauthorized: true, ...(ca ? { ca } : {}) })),
        } : socket ? { createConnection: () => socket } : { agent: false, host: connect?.host ?? url.hostname, port: connect?.port ?? port }),
      };
      const request = (secure ? https : http).request(options, response => {
        signal?.removeEventListener('abort', onAbort);
        const get = name => { const value = response.headers[String(name).toLowerCase()]; return value === undefined ? null : Array.isArray(value) ? value.join(', ') : String(value); };
        const setCookies = response.headers['set-cookie'] ?? [];
        const encoding = (get('content-encoding') ?? '').toLowerCase().trim();
        let stream = response;
        const decoder = encoding === 'gzip' || encoding === 'x-gzip' ? createGunzip() : encoding === 'deflate' ? createInflate() : encoding === 'br' ? createBrotliDecompress() : null;
        if (decoder) { response.on('error', error => decoder.destroy(error)); stream = response.pipe(decoder); }
        // An abort after the headers ends the body too.
        signal?.addEventListener('abort', () => { response.destroy(); request.destroy(); }, { once: true });
        resolve({ status: response.statusCode, headers: { get, getSetCookie: () => [...setCookies] }, body: Readable.toWeb(stream) });
      });
      let connected = false;
      request.once('socket', wire => { if (!secure && !wire.connecting) connected = true; else wire.once(secure ? 'secureConnect' : 'connect', () => { connected = true; }); });
      const onAbort = () => { request.destroy(Object.assign(new Error('aborted'), { name: 'AbortError' })); };
      signal?.addEventListener('abort', onAbort, { once: true });
      request.once('error', error => { signal?.removeEventListener('abort', onAbort); socket?.destroy(); reject(connected ? error : never(error)); });
      request.end(body ?? undefined);
    });
  };
}
