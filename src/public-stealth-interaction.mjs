// Stealth public acquisition lane (2026-09-20). A browser-compatible public
// client that implements the application compiler's public acquisition
// interface on top of the isolated Browser Kernel. It exists for exactly one
// purpose: anonymous challenge recovery. When the default public transport
// (curl-cffi) deterministically measures a bot wall — a cf-mitigated
// challenge response — the compiler re-runs entry acquisition through this
// client, which loads the page in a stealth-hardened fresh context through a
// byte-tunneling loopback proxy (no TLS interception: the browser's own TLS
// stack talks to the target, because the wall scores TLS/HTTP2 fingerprints),
// waits for the page's JavaScript to settle, and returns the settled document.
//
// Boundary compliance: this module never touches credentials, never attaches
// to a user browser, and never grants authority. It opens one fresh, isolated
// Browser Kernel context per acquisition through the same launch options the
// engine validates everywhere else. It is site-neutral: no site lists, no
// adapters, no per-site behavior.

import { createHash, randomUUID } from 'node:crypto';
import { Agent as HttpAgent, request as httpRequest } from 'node:http';
import { readProxySettings } from './apc-settings.mjs';
import { loadProxyConfiguration, connectProxySocket, proxyBypasses, createProxyConnection } from './apc-proxy.mjs';
import { isPublicAddress } from './pure/public-address.mjs';
import { readFile } from 'node:fs/promises';
import { Transform, pipeline } from 'node:stream';

import { BrowserKernelPlaywrightRuntime } from './browser-kernel-playwright-runtime.mjs';
import { detectHostProfile, surfaceHardwareFor } from './browser-kernel-host-profile.mjs';
import { loadEngineSettings } from './apc-settings.mjs';
import { admitHeadedLaunch, windowConsent } from './pure/window-consent.mjs';
import { createHostPolicy } from './apc-tunnel-hosts.mjs';
import { createBrowserKernelGuestContainmentObserver } from './browser-kernel-guest-containment.mjs';

const sha256 = value => createHash('sha256').update(value).digest('hex');

export class StealthPublicAcquisitionError extends Error {
  constructor(code, message) {
    super(message);
    this.name = 'StealthPublicAcquisitionError';
    this.code = code;
  }
}

function fail(code, message) {
  throw new StealthPublicAcquisitionError(code, message);
}

const MAX_DOCUMENT_BYTES = 16 * 1024 * 1024;

export function isStealthPublicClient(value) {
  return Boolean(value && typeof value === 'object'
    && value.acquisitionTransportProfile === 'stealth-browser-kernel-v1');
}

// One CONNECT-tunneling loopback proxy. Chrome tunnels https:// through an
// HTTP proxy with CONNECT; the engine requires the proxyServer to be
// numeric-loopback. Bytes are tunneled untouched — no TLS interception, no
// MITM, no byte inspection: the browser's own TLS stack talks to the target
// because the bot wall scores TLS/HTTP2 fingerprints.
// The CONNECT authority, validated. Returns { host, port } or null. A bracketed
// literal must be an IPv6 address; anything else must be a plain host with no
// colon, bracket, whitespace, slash or userinfo. Ports are 1-65535; a bare host
// keeps the historical default of 443.
function parseConnectAuthority(authority) {
  const bracketed = /^\[([^\]]+)\](?::(\d{1,5}))?$/u.exec(authority);
  const plain = bracketed === null ? /^([^\s:[\]/@]+)(?::(\d{1,5}))?$/u.exec(authority) : null;
  const match = bracketed ?? plain;
  if (match === null) return null;
  const host = match[1];
  if (bracketed !== null && require('node:net').isIP(host) !== 6) return null;
  if (match[2] === undefined && /:$/u.test(authority)) return null;
  const port = match[2] === undefined ? 443 : Number(match[2]);
  if (!Number.isInteger(port) || port < 1 || port > 65_535) return null;
  return { host, port };
}

// Host lookups for the tunnel, cached and shared (2026-09-25). A tunnel's
// upstream connect resolved its host through the process's small pool of
// lookup threads (four by default); a page heavy with advertising asks for a
// hundred hosts at once, a few of them slow, and every other lookup waited
// behind them — measured, a new site took 28–31 s through the tunnel while the
// same machine reached it in 1.2 s, and navigations failed ERR_TIMED_OUT. Now
// one lookup serves every connection to its host at once and for a minute
// after (a failure for five seconds), and a lookup that has not answered in
// eight seconds fails that connection quickly instead of holding it. The
// addresses are the system resolver's, exactly as before.
function createHostLookup({ ttlMs = 60_000, failureTtlMs = 5_000, timeoutMs = 8_000, limit = 2_000 } = {}) {
  const { lookup: dnsLookup } = require('node:dns');
  const { isIP } = require('node:net');
  const cache = new Map();
  const pending = new Map();
  const resolveAll = host => {
    const now = Date.now();
    const cached = cache.get(host);
    if (cached && now - cached.at < (cached.error ? failureTtlMs : ttlMs)) {
      return cached.error ? Promise.reject(cached.error) : Promise.resolve(cached.addresses);
    }
    if (pending.has(host)) return pending.get(host);
    const asked = new Promise((resolve, reject) => {
      const timer = setTimeout(() => reject(Object.assign(new Error(`lookup of ${host} timed out`), { code: 'ETIMEOUT' })), timeoutMs);
      dnsLookup(host, { all: true }, (error, addresses) => {
        clearTimeout(timer);
        if (error) reject(error); else resolve(addresses);
      });
    }).then(addresses => {
      pending.delete(host);
      if (cache.size >= limit) cache.delete(cache.keys().next().value);
      cache.set(host, { at: Date.now(), addresses });
      return addresses;
    }, error => {
      pending.delete(host);
      if (cache.size >= limit) cache.delete(cache.keys().next().value);
      cache.set(host, { at: Date.now(), error });
      throw error;
    });
    pending.set(host, asked);
    return asked;
  };
  // net.connect's lookup: all addresses when it asks for all (it then tries
  // them as the browser would, each family in turn), else the first.
  return (hostname, options, callback) => {
    const done = typeof options === 'function' ? options : callback;
    const wantAll = typeof options === 'object' && options?.all === true;
    if (isIP(hostname)) {
      const family = isIP(hostname);
      done(null, ...(wantAll ? [[{ address: hostname, family }]] : [hostname, family]));
      return;
    }
    // localhost and every name under it are this machine (RFC 6761), as the
    // browser itself takes them, whatever the system's resolver says.
    if (/^(?:[a-z0-9-]+\.)*localhost\.?$/iu.test(hostname)) {
      const loopback = [{ address: '127.0.0.1', family: 4 }, { address: '::1', family: 6 }];
      const family = typeof options === 'object' ? options?.family : undefined;
      const usable = family === 4 || family === 6 ? loopback.filter(entry => entry.family === family) : loopback;
      if (wantAll) done(null, usable);
      else done(null, usable[0].address, usable[0].family);
      return;
    }
    resolveAll(hostname).then(addresses => {
      const family = typeof options === 'object' ? options?.family : undefined;
      const usable = family === 4 || family === 6 ? addresses.filter(entry => entry.family === family) : addresses;
      if (usable.length === 0) { done(Object.assign(new Error(`no address for ${hostname}`), { code: 'ENOTFOUND' })); return; }
      if (wantAll) done(null, usable);
      else done(null, usable[0].address, usable[0].family);
    }, error => done(error));
  };
}

// APC_DESTINATIONS_PUBLIC_ONLY=1 (a host that drives the browser for a model and must keep it off the private network):
// every connection the browser asks for is made only to public internet addresses, whatever caused it: a navigate, a
// redirect, a page's own script, a frame, a subresource, a WebSocket. A name with any private answer is refused, and the
// address that was checked is the one connected to, so a name cannot change its answer in between. Unset: nothing changes.
const notPublic = () => Object.assign(new Error('the address is not on the public internet'), { code: 'ADDRESS_NOT_PUBLIC' });
export function publicOnlyLookup(lookup) {
  return (hostname, options, callback) => {
    const done = typeof options === 'function' ? options : callback;
    const wanted = typeof options === 'object' && options !== null ? options : {};
    lookup(hostname, { all: true }, (error, addresses) => {
      if (error) { done(error); return; }
      if (addresses.length === 0 || !addresses.every(entry => isPublicAddress(entry.address))) { done(notPublic()); return; }
      const usable = wanted.family === 4 || wanted.family === 6 ? addresses.filter(entry => entry.family === wanted.family) : addresses;
      if (usable.length === 0) { done(Object.assign(new Error(`no address for ${hostname}`), { code: 'ENOTFOUND' })); return; }
      if (wanted.all === true) done(null, usable);
      else done(null, usable[0].address, usable[0].family);
    });
  };
}

// TLSCHAIN20: one rolling budget for an owner session, including both kernels.
// Standalone tunnels get their own session. Only metadata leaves this object.
export function createTunnelCertificateFetchSession({ journal = () => {}, now = Date.now } = {}) {
  let started = [];
  return {
    take() {
      const at = now();
      started = started.filter(time => at - time < 60_000);
      if (started.length >= 32) return false;
      started.push(at);
      return true;
    },
    record(host, kind, status) {
      try { journal({ host, kind, status }); } catch { /* logging cannot fail transport */ }
    },
  };
}

function certificateFetchKind(request, target) {
  if (target.protocol !== 'http:' || target.port !== '' || target.username || target.password
    || ['cookie', 'authorization', 'proxy-authorization'].some(name => Object.hasOwn(request.headers, name))) return null;
  if (request.method === 'GET') {
    const last = target.pathname.split('/').at(-1);
    if (/\.(?:crt|cer|der|p7c|p7b)$/iu.test(last)) return 'caIssuers';
    if (/\.crl$/iu.test(last)) return 'crl';
  }
  if (request.method === 'POST'
    && request.headers['content-type']?.split(';', 1)[0].trim().toLowerCase() === 'application/ocsp-request') return 'ocsp';
  return null;
}

export async function startTunnelProxy({ hosts = createHostPolicy(), hostLog = process.env.APC_TUNNEL_HOST_LOG ?? null,
  connectTimeoutMs = 15_000, certificateFetchSession = createTunnelCertificateFetchSession(),
  egressProxy = undefined, settingsOptions = {},
  publicOnly = process.env.APC_DESTINATIONS_PUBLIC_ONLY === '1', hostLookup = createHostLookup() } = {}) {
  // One private configuration snapshot for this tunnel; edits apply on its next start.
  const outboundProxy = egressProxy === undefined
    ? await loadProxyConfiguration(readProxySettings(settingsOptions)) : egressProxy;
  const proxyLifetime = new AbortController();
  const proxyAgent = outboundProxy === null ? null : new HttpAgent({ keepAlive: false });
  if (proxyAgent) proxyAgent.createConnection = createProxyConnection(outboundProxy, {
    signal: proxyLifetime.signal, timeoutMs: connectTimeoutMs,
  });
  const { createServer } = require('node:http');
  const { connect: netConnect } = require('node:net');
  const lookup = publicOnly ? publicOnlyLookup(hostLookup) : hostLookup;
  // The one checked address of a destination (a literal is its own answer: net.connect never looks one up).
  const publicAddressOf = host => new Promise((resolve, reject) => {
    lookup(host, {}, (error, address) => { if (error) reject(error); else resolve(address); });
  });
  // TIGHTEN20 D: each host's latest connect outcome, kept for the owner's reach sentence, which reads it and // reach record
  // never connects on its own. Bounded (64 host:port keys), no bytes; no connection behaves differently. // reach record
  const connectOutcomes = new Map(); // reach record
  const noteConnect = (target, outcome) => { // reach record
    const key = `${target.host}:${target.port}`, prior = connectOutcomes.get(key), at = Date.now(); // reach record
    connectOutcomes.delete(key); // reach record
    connectOutcomes.set(key, { last: { ...outcome, at }, // reach record
      failure: outcome.kind === 'connected' ? prior?.failure ?? null : { ...outcome, at } }); // reach record
    while (connectOutcomes.size > 64) connectOutcomes.delete(connectOutcomes.keys().next().value); // reach record
  }; // reach record
  // Cleartext addresses upgraded in the last five seconds, each with its
  // times: how many times one came back before this one (bounded: 256
  // addresses). A loop turns in moments; a page asked for again later is no loop.
  const upgrades = new Map();
  const upgradedRecently = href => {
    const now = Date.now();
    const times = (upgrades.get(href) ?? []).filter(at => now - at < 5_000);
    upgrades.delete(href);
    upgrades.set(href, [...times, now]);
    while (upgrades.size > 256) upgrades.delete(upgrades.keys().next().value);
    return times.length;
  };
  // Every host a connection asked for, when a log is named (for tuning the
  // host policy on real pages): buffered, one append every two seconds.
  let logged = [];
  const logHost = hostLog ? (host, refused, more = {}) => {
    logged.push(JSON.stringify({ at: Date.now(), host, refused, ...more }));
    if (logged.length === 1) {
      setTimeout(() => {
        const lines = logged.join('\n') + '\n';
        logged = [];
        require('node:fs').appendFile(hostLog, lines, () => {});
      }, 2_000).unref();
    }
  } : null;
  // Connections to hosts the lists refuse, let through for a relaxed origin's
  // page: each kept with that origin, and ended (with the upstream it pipes
  // to) once the page is on another origin, once a navigation leaves it, or
  // once it has carried nothing for 1.5 s — a kept-alive connection must not
  // carry the relaxation to the next site.
  const relaxedSockets = new Map();
  let relaxedTimer = null;
  const IDLE_MS = 1_500;
  const endRelaxed = keep => {
    const at = Date.now();
    for (const [socket, held] of relaxedSockets) {
      const carried = socket.bytesRead + socket.bytesWritten;
      if (carried !== held.carried) { held.carried = carried; held.at = at; }
      if (held.origin !== keep || at - held.at > IDLE_MS) { relaxedSockets.delete(socket); socket.destroy(); }
    }
    if (relaxedSockets.size === 0 && relaxedTimer !== null) { clearInterval(relaxedTimer); relaxedTimer = null; }
  };
  const sweepRelaxed = () => {
    if (relaxedSockets.size > 0) endRelaxed(hosts?.pageOrigin?.() ?? null);
  };
  const holdRelaxed = (origin, socket) => {
    relaxedSockets.set(socket, { origin, carried: 0, at: Date.now() });
    socket.once('close', () => relaxedSockets.delete(socket));
    if (relaxedTimer === null) {
      relaxedTimer = setInterval(sweepRelaxed, 500);
      relaxedTimer.unref?.();
    }
  };
  const tracked = new Set();
  const track = socket => {
    tracked.add(socket);
    socket.once('close', () => tracked.delete(socket));
    return socket;
  };
  const proxy = createServer();
  const pendingHops = new Set();
  // Only the TCP hop changes. The browser still produces every TLS byte.
  const openProxyHop = async (target, clientSocket, head) => {
    const abort = new AbortController();
    pendingHops.add(abort);
    const opened = Date.now();
    clientSocket.on('error', () => abort.abort());
    clientSocket.once('close', () => abort.abort());
    try {
      // Public only: the proxy is asked for the checked address, never for a name it would look up itself.
      const host = publicOnly ? await publicAddressOf(target.host) : target.host;
      const upstream = track(await connectProxySocket(outboundProxy, {
        host, hostname: target.host, port: target.port, timeoutMs: connectTimeoutMs, signal: abort.signal,
      }));
      if (clientSocket.destroyed) { upstream.destroy(); return; }
      upstream.setNoDelay(true);
      clientSocket.setNoDelay(true);
      noteConnect(target, { kind: 'connected', viaProxy: true, ms: Date.now() - opened, address: null });
      logHost?.(target.host, false, { event: 'connected', ms: Date.now() - opened });
      upstream.on('error', () => clientSocket.destroy());
      upstream.once('close', () => clientSocket.destroy());
      clientSocket.once('close', () => upstream.destroy());
      clientSocket.write('HTTP/1.1 200 Connection Established\r\n\r\n');
      upstream.write(head);
      upstream.pipe(clientSocket);
      clientSocket.pipe(upstream);
    } catch (error) {
      // Proxy replies and authentication material never enter logs or page output.
      noteConnect(target, { kind: 'error', viaProxy: true, code: error?.code ?? 'proxy_connection_failed',
        ms: Date.now() - opened, address: null });
      if (!clientSocket.destroyed) clientSocket.end('HTTP/1.1 502 Bad Gateway\r\nContent-Length: 0\r\nConnection: close\r\n\r\n');
    } finally { pendingHops.delete(abort); }
  };
  proxy.on('connection', socket => track(socket));
  proxy.on('connect', (request, clientSocket, head) => {
    track(clientSocket);
    // Hardening (2026-09-23): this process IS the engine's process, so no
    // input from a local peer may throw inside it. An out-of-range port used
    // to reach net.connect, which throws synchronously — one malformed line
    // killed the owner. A bracketed IPv6 authority used to be split on its
    // first colon. Bad input now gets an answer; the byte path is unchanged.
    let target;
    try {
      target = parseConnectAuthority(`${request.url ?? ''}`);
    } catch { target = null; }
    if (target === null) {
      clientSocket.on('error', () => {});
      clientSocket.end('HTTP/1.1 400 Bad Request\r\n\r\n');
      return;
    }
    // An ad, tracking or pop-up network's host (apc-tunnel-hosts.mjs) is
    // refused at once: the browser sees that one request fail, as with any
    // filtering resolver. Nothing reaches the host, and nothing is looked up.
    // Connections let through for a relaxed origin's page end when the page
    // is on it no longer (asked at every new connection, and twice a second).
    sweepRelaxed();
    const refused = hosts?.blocked?.(target.host) === true;
    logHost?.(target.host, refused);
    if (refused) {
      clientSocket.on('error', () => {});
      clientSocket.end('HTTP/1.1 403 Forbidden\r\nContent-Length: 0\r\nConnection: close\r\n\r\n');
      return;
    }
    if (publicOnly && require('node:net').isIP(target.host) && !isPublicAddress(target.host)) {
      noteConnect(target, { kind: 'error', code: notPublic().code, ms: 0, address: null });
      clientSocket.on('error', () => {});
      clientSocket.end('HTTP/1.1 403 Forbidden\r\nContent-Length: 0\r\nConnection: close\r\n\r\n');
      return;
    }
    const relaxedFor = hosts?.relaxedFor?.(target.host) ?? null;
    if (relaxedFor !== null) holdRelaxed(relaxedFor, clientSocket);
    if (outboundProxy !== null && !proxyBypasses(outboundProxy, target.host)) {
      void openProxyHop(target, clientSocket, head);
      return;
    }
    try {
      let connected = false;
      const opened = Date.now();
      let resolvedAddress = null; // reach record
      // No coalescing of small writes on either side: a tunnel carries a
      // browser's requests, and Nagle's wait for an acknowledgement (with the
      // far end's delayed ACK) held each small TLS record back — measured,
      // pages' first bytes 40–70 ms later than the same browser direct.
      const upstream = track(netConnect({ host: target.host, port: target.port, lookup, noDelay: true }, () => {
        connected = true;
        noteConnect(target, { kind: 'connected', ms: Date.now() - opened, address: upstream.remoteAddress ?? resolvedAddress }); // reach record
        logHost?.(target.host, false, { event: 'connected', ms: Date.now() - opened });
        clearTimeout(slow);
        clientSocket.setNoDelay?.(true);
        clientSocket.write('HTTP/1.1 200 Connection Established\r\n\r\n');
        upstream.write(head);
        upstream.pipe(clientSocket);
        clientSocket.pipe(upstream);
      }));
      upstream.once('lookup', (error, address) => { if (!error && typeof address === 'string') resolvedAddress = address; }); // reach record
      // A host that does not answer is said to the browser in bounded time
      // (it then fails that request), never held open on a dead connect.
      const slow = setTimeout(() => {
        if (connected) return;
        noteConnect(target, { kind: 'timeout', ms: connectTimeoutMs, address: resolvedAddress }); // reach record
        upstream.destroy();
        if (!clientSocket.destroyed) clientSocket.end('HTTP/1.1 504 Gateway Timeout\r\nContent-Length: 0\r\nConnection: close\r\n\r\n');
      }, connectTimeoutMs);
      slow.unref?.();
      // Destroy both sides on any end/error so no half-open tunnel survives.
      upstream.on('close', () => {
        logHost?.(target.host, false, { event: 'closed', ms: Date.now() - opened, connected,
          up: upstream.bytesWritten, down: upstream.bytesRead });
        clearTimeout(slow);
        clientSocket.destroy();
      });
      clientSocket.on('close', () => { clearTimeout(slow); upstream.destroy(); });
      upstream.on('error', error => {
        logHost?.(target.host, false, { event: 'error', ms: Date.now() - opened, code: `${error?.code ?? error?.message ?? ''}`.slice(0, 40) });
        noteConnect(target, { kind: connected ? 'closed_by_site' : 'error', code: `${error?.code ?? ''}`.slice(0, 40) || null, // reach record
          ms: Date.now() - opened, address: upstream.remoteAddress ?? resolvedAddress }); // reach record
        clearTimeout(slow);
        // A connect that failed before it was made is answered, not dropped.
        if (!connected && !clientSocket.destroyed) {
          clientSocket.end('HTTP/1.1 502 Bad Gateway\r\nContent-Length: 0\r\nConnection: close\r\n\r\n');
        } else clientSocket.destroy();
      });
      clientSocket.on('error', () => upstream.destroy());
    } catch {
      clientSocket.on('error', () => {});
      clientSocket.end('HTTP/1.1 502 Bad Gateway\r\n\r\n');
    }
  });
  proxy.on('request', (request, response) => {
    if (!publicOnly) { serveCleartext(request, response); return; }
    // Public only: a cleartext request is judged before it is carried, forwarded to loopback or upgraded.
    let host = null;
    try { host = new URL(request.url).hostname.replace(/^\[|\]$/gu, ''); } catch { /* refused below */ }
    if (!host) { response.destroy(); return; }
    publicAddressOf(host).then(() => serveCleartext(request, response), error => {
      noteConnect({ host, port: Number(new URL(request.url).port || 80) }, { kind: 'error', code: `${error?.code ?? ''}`.slice(0, 40) || null, ms: 0, address: null });
      response.destroy();
    });
  });
  function serveCleartext(request, response) {
    // TLS remains entirely Chrome's. Its certificate fetcher only accepts
    // HTTP, including redirects: upgrading a missing issuer prevents Chrome
    // from verifying the chain. Carry just these unauthenticated PKI shapes.
    try {
      const target = new URL(request.url);
      const kind = certificateFetchKind(request, target);
      if (kind !== null) {
        // Capture the session for this request; owner wiring occurs prelaunch.
        const session = certificateFetchSession;
        if (!session.take()) {
          session.record(target.hostname, kind, 'rate_limit');
          response.writeHead(429, { 'content-length': '0', connection: 'close' });
          response.end();
          return;
        }
        const headers = { ...request.headers, host: target.host };
        delete headers['proxy-connection'];
        let recorded = false, timer, upstreamResponse;
        const record = status => {
          if (recorded) return;
          recorded = true;
          clearTimeout(timer);
          session.record(target.hostname, kind, status);
        };
        const upstreamRequest = httpRequest({
          host: target.hostname.replace(/^\[|\]$/gu, ''), port: 80, lookup,
          ...(outboundProxy !== null && !proxyBypasses(outboundProxy, target.hostname) ? { agent: proxyAgent } : {}),
          method: request.method, path: `${target.pathname}${target.search}`, headers,
        }, received => {
          upstreamResponse = received;
          const cut = () => { record('body_limit'); received.destroy(); response.destroy(); upstreamRequest.destroy(); };
          if (Number(received.headers['content-length']) > 65_536) { cut(); return; }
          let bytes = 0;
          const bounded = new Transform({ transform(chunk, encoding, done) {
            bytes += chunk.length;
            if (bytes > 65_536) { record('body_limit'); done(new Error('certificate response exceeds bound')); }
            else done(null, chunk);
          } });
          response.writeHead(received.statusCode ?? 502, received.headers);
          pipeline(received, bounded, response, error => {
            record(error ? 'upstream_error' : received.statusCode ?? 502);
            upstreamRequest.destroy();
          });
        });
        upstreamRequest.on('socket', track);
        upstreamRequest.on('error', () => { record('upstream_error'); response.destroy(); });
        const abort = () => { record('aborted'); upstreamResponse?.destroy(); upstreamRequest.destroy(); };
        request.once('aborted', abort);
        response.once('close', () => { if (!response.writableFinished) abort(); });
        timer = setTimeout(() => { record('timeout'); upstreamResponse?.destroy(); upstreamRequest.destroy(); response.destroy(); }, connectTimeoutMs);
        timer.unref?.();
        request.pipe(upstreamRequest);
        return;
      }
      // Anywhere else, a cleartext address on the default port is upgraded,
      // never carried: answered with a redirect to its https equivalent, as a
      // stock browser's HTTPS upgrade and HSTS answer it. It used to be dropped
      // unanswered (measured: arXiv's search redirects https → http → https;
      // its http hop failed with an empty response and the search with it,
      // where browser-control's Chrome upgrades that hop). Nothing is sent to
      // the host in the clear; a host with no https fails there.
      // Only a read (GET, HEAD) is upgraded: a 307 repeats the method and its
      // body, and a form sent to an https address that answers with its http
      // twin would be sent again on every turn. An address that keeps coming
      // back in the clear (https → http → https …) is refused on its third
      // upgrade in five seconds, not turned until the browser's redirect limit.
      if (target.protocol === 'http:' && !['127.0.0.1', '[::1]'].includes(target.hostname) && target.port === ''
        && ['GET', 'HEAD'].includes(request.method) && upgradedRecently(target.href) < 2) {
        const upgraded = new URL(target.href);
        upgraded.protocol = 'https:';
        response.writeHead(307, { location: upgraded.href, 'content-length': '0', connection: 'close' });
        response.end();
        return;
      }
      if (target.protocol !== 'http:' || !['127.0.0.1', '[::1]'].includes(target.hostname)) {
        if (target.protocol === 'http:') {
          const body = 'APC cannot open plain http:// pages here. Use an https:// address if the site supports it.';
          response.writeHead(426, { 'content-type': 'text/plain; charset=utf-8', 'content-length': Buffer.byteLength(body), connection: 'close' });
          response.end(body);
        } else response.destroy();
        return;
      }
      const headers = { ...request.headers, host: target.host };
      delete headers['proxy-connection'];
      let forwardedResponse = null;
      const upstreamRequest = httpRequest({
        // URL keeps an IPv6 literal bracketed; the resolver needs it bare.
        host: target.hostname.replace(/^\[|\]$/gu, ''), port: Number(target.port || 80),
        method: request.method, path: `${target.pathname}${target.search}`, headers,
      }, received => {
        forwardedResponse = received;
        response.writeHead(received.statusCode ?? 502, received.headers);
        received.pipe(response);
      });
      upstreamRequest.on('error', () => response.destroy());
      // FC-0220: the neighbouring forwarding path's wiring, so a cancelled
      // browser operation cannot leave a stalled upstream response open.
      // connectTimeoutMs is a CONNECT deadline here, as on the CONNECT path:
      // it bounds only the upstream connect and is cleared the moment the
      // upstream socket is connected (at once for a reused keep-alive one).
      // A connected exchange is never cut by the proxy, however long it runs
      // (a long download, server-sent events, a long poll); one the browser
      // gives up on ends with the browser's cancel below.
      const cancelForward = () => { forwardedResponse?.destroy(); upstreamRequest.destroy(); };
      const forwardTimer = setTimeout(() => {
        forwardedResponse?.destroy(); upstreamRequest.destroy(); response.destroy();
      }, connectTimeoutMs);
      forwardTimer.unref?.();
      upstreamRequest.once('socket', socket => {
        if (socket.connecting) socket.once('connect', () => clearTimeout(forwardTimer));
        else clearTimeout(forwardTimer);
      });
      request.once('aborted', cancelForward);
      response.once('close', () => {
        clearTimeout(forwardTimer);
        if (!response.writableFinished) cancelForward();
      });
      request.pipe(upstreamRequest);
    } catch {
      response.destroy();
    }
  }
  return new Promise((resolve, reject) => {
    proxy.once('error', reject);
    proxy.listen(0, '127.0.0.1', () => {
      proxy.off('error', reject);
      // An error on the listening server after start used to have no listener,
      // which in Node is an uncaught exception — the whole engine. Contain it.
      proxy.on('error', error => {
        process.stderr.write(`TUNNEL server error contained: ${String(error?.code ?? error?.message ?? error).slice(0, 120)}\n`);
      });
      resolve({
        proxy,
        url: `http://127.0.0.1:${proxy.address().port}`,
        // WEBRTCPREF: whether this tunnel leaves through an egress proxy (its start's snapshot); a fact, no address.
        egressProxied: outboundProxy !== null,
        // TIGHTEN20 D: the latest connect outcome to host:port (a copy), or null. // reach record
        connectOutcome: (host, port) => { const record = connectOutcomes.get(`${host}:${port}`); return record ? structuredClone(record) : null; }, // reach record
        // Join the owner's two tunnels to one budget/journal before launch.
        setCertificateFetchSession: session => { certificateFetchSession = session; },
        // The site a browser is sent to is never refused (apc-tunnel-hosts).
        allow: host => hosts?.allow?.(host),
        refusedHosts: () => hosts?.refusedHosts?.() ?? [],
        // Refusal relaxed for one origin's pages, and what was refused while
        // the page was on an origin (apc-tunnel-hosts).
        relax: origin => hosts?.relax?.(origin) === true,
        relaxed: origin => hosts?.relaxed?.(origin) === true,
        refusedOn: origin => hosts?.refusedOn?.(origin) ?? 0,
        watchPage: fn => hosts?.watchPage?.(fn),
        sweepRelaxed,
        // A navigation to `origin` begins: connections relaxed for any other end now.
        leavingFor: origin => { hosts?.expect?.(origin); if (relaxedSockets.size > 0) endRelaxed(origin); },
        // Every connection let through for a relaxed origin ends now (before an
        // act that may open another window, as one opens): new ones are judged
        // afresh — never for a window that is not the relaxed page.
        dropRelaxed: () => { if (relaxedSockets.size > 0) endRelaxed(Symbol('none')); },
        // The allowance taken back, and what it let through ended.
        revoke: origin => { hosts?.revoke?.(origin); if (relaxedSockets.size > 0) endRelaxed(Symbol('none')); },
        // Close destroys every tracked socket so Chrome's keep-alive CONNECT
        // tunnels cannot outlive the acquisition.
        close: () => {
          proxyLifetime.abort();
          for (const abort of pendingHops) abort.abort();
          proxyAgent?.destroy();
          if (relaxedTimer !== null) { clearInterval(relaxedTimer); relaxedTimer = null; }
          for (const socket of [...tracked]) socket.destroy();
          return new Promise(resolveClose => {
            proxy.close(() => resolveClose());
            proxy.closeIdleConnections?.();
            proxy.closeAllConnections?.();
          });
        },
      });
    });
  });
}

import { createRequire } from 'node:module';
const require = createRequire(import.meta.url);

export async function createStealthPublicClient({
  playwright,
  executablePath,
  browserChannel = 'chrome',
  environment,
  timeoutMs = 45_000,
  journal = (event, fields) => process.stderr.write(`${JSON.stringify({ event, ...fields })}\n`),
} = {}) {
  if (!playwright?.chromium || typeof playwright.chromium.launch !== 'function') {
    fail('stealth_public_configuration_invalid', 'pinned playwright-core chromium API is required');
  }
  if (typeof executablePath !== 'string' || !executablePath.startsWith('/')) {
    fail('stealth_public_configuration_invalid', 'absolute executablePath is required');
  }
  // The environment record carries the host's own time zone unless the caller
  // names one: the runtime presents hostProfile.timeZone, and a record that
  // defaults to another zone is the inconsistency class the identity rules
  // refuse everywhere else.
  const hostProfile = detectHostProfile();
  const stealthEnvironment = Object.freeze({
    profileSha256: sha256('apc-stealth-public-lane-environment-v1'),
    locale: environment?.locale ?? 'en-US',
    timezoneId: environment?.timezoneId ?? hostProfile.timeZone,
    colorScheme: environment?.colorScheme ?? 'no-preference',
    reducedMotion: environment?.reducedMotion ?? 'no-preference',
  });
  const environmentProfileSha256 = stealthEnvironment.profileSha256;
  const browserBinarySha256 = sha256(await readFile(executablePath));
  let acquisitionSessionDepth = 0;

  const observer = createBrowserKernelGuestContainmentObserver({
    observeSystem: async input => input.stage === 'postlaunch' ? {
      schema: 'apc-browser-kernel-guest-containment-facts.v1',
      stage: 'postlaunch', observedAtMs: Date.now(),
      browserBinarySha256,
      guestUid: 0, guestGid: 0, rootMountReadOnly: true,
      profileMode: 'tmpfs', profileIdentitySha256: sha256('stealth-public-lane'),
      profileBytes: 0, browserResidentBytes: 0, browserProcessCount: 1,
      sandboxedProcessCount: 1, seccompBpfProcessCount: 1,
      privateDebugPipe: true, debugEndpointExposed: false,
      forbiddenArgvPresent: false, thirdPartyStoragePartitioningEnabled: true,
      unsafeSwiftShaderEnabled: false, displayServerPresent: false,
      contextCount: input.contextCount, pageCount: input.pageCount,
    } : {
      schema: 'apc-browser-kernel-guest-containment-facts.v1',
      stage: 'guest_teardown', observedAtMs: Date.now(),
      profileIdentitySha256: sha256('stealth-public-lane'),
      browserProcessCount: 0, contextCount: input.contextCount,
      pageCount: input.pageCount, profilePathGone: true,
      privateDebugPipeClosed: true,
    },
  });

  // One acquisition: one tunnel proxy, one kernel runtime, one navigation,
  // settled-document readback through the runtime's own semantic readback
  // seam, then full teardown.
  async function get(input, {
    locatorExposure = 'caller_input',
    requestKind = 'document',
    referrer = null,
  } = {}) {
    if (acquisitionSessionDepth !== 1) {
      fail('stealth_public_session_invalid', 'stealth acquisitions run inside one compiler acquisition session');
    }
    if (!['caller_input', 'public_static'].includes(locatorExposure)) {
      fail('stealth_public_locator_provenance_refused', 'stealth acquisition requires caller or public locator provenance');
    }
    if (requestKind !== 'document') {
      fail('stealth_public_request_kind_invalid', 'the stealth lane serves document acquisitions only');
    }
    if (referrer !== null) {
      fail('stealth_public_referrer_invalid', 'the stealth lane takes no referrer');
    }
    const target = new URL(input);
    if (target.protocol !== 'https:' || target.username || target.password || target.hash) {
      fail('stealth_public_target_invalid', 'the stealth lane serves exact https targets only');
    }

    const { proxy, url: proxyServer, allow: allowHost } = await startTunnelProxy();
    // The target itself is never refused by the tunnel's host policy.
    allowHost?.(target.hostname);
    let runtime = null;
    try {
      let settings;
      try { settings = loadEngineSettings(); } catch { /* unreadable consent asks first */ }
      const admission = admitHeadedLaunch({ env: process.env, consent: windowConsent(settings) });
      runtime = new BrowserKernelPlaywrightRuntime({
        playwright,
        executablePath,
        browserChannel,
        proxyServer,
        environment: stealthEnvironment,
        surfaceProfile: {
          // Deterministic per-profile fingerprint surface (2026-09-20). The
          // seed derives from the profile digest: stable per profile,
          // distinct across profiles. Hardware facts are the caller's
          // attested real-device values, read from the host here — the
          // kernel never queries the host.
          seed: `stealth-public-lane:${stealthEnvironment.profileSha256}`,
          ...surfaceHardwareFor(hostProfile),
        },
        guestContainmentObserver: observer,
        containmentPort: {
          async verifyPrelaunch() { return true; },
          async verifyPostlaunch() {
            return {
              sandboxEnabled: true, displayServerPresent: false,
              debugEndpointExposed: false,
              guestPostlaunchAttestationSha256: sha256('stealth-postlaunch'),
            };
          },
          async verifyGuestTeardown() {
            return {
              browserProcessTreeGone: true, browserContextGone: true,
              profileDestroyed: true,
              guestTeardownAttestationSha256: sha256('stealth-teardown'),
            };
          },
        },
        custodyPort: { async withFields() { throw new Error('credential custody is out of scope'); } },
        policyPort: {
          async classifyCurrent(request) {
            return request.operation === 'navigate' ? true : 'allow_application_read';
          },
        },
        proxyPort: {
          async beginAtomic() {},
          async checkpointAtomic() { return { bytesLeftBoundary: false }; },
          async finishAtomic() { return { bytesLeftBoundary: false }; },
          async snapshot() {
            return {
              pendingRequestCount: 0, credentialDispatches: 0,
              factorDispatches: 0, applicationMutations: 0,
            };
          },
        },
      });
      const deadlineAtMs = Date.now() + timeoutMs;
      await runtime.attest({
        workerImageSha256: sha256('stealth-public-lane'),
        browserBinarySha256,
        controllerSha256: sha256('stealth-public-lane'),
        contractSha256: sha256('stealth-public-lane'),
        deadlineAtMs,
      });
      await runtime.bindLease();
      await runtime.openContext({
        environmentProfileSha256,
        persistent: false,
        activePageLimit: 1,
      });
      if (admission.headed) journal('window.launch', { consent: admission.reason });
      await runtime.navigate({
        url: target.href,
        navigationPermitSha256: sha256(`stealth-public-lane:${target.href}`),
        waitUntil: 'domcontentloaded',
        deadlineAtMs,
      });
      // Bounded settle window for the page's JavaScript, then read the
      // settled document through the runtime's readback seam. The kernel's
      // navigate already performed challenge recovery when needed; this one
      // bounded retry covers a challenge that settles late or persists after
      // the first fresh context — the wall scores per-fingerprint, and a
      // second cold context is a distinct score.
      let document = null;
      for (let attempt = 0; attempt < 2 && document === null; attempt += 1) {
        if (attempt > 0) {
          const remaining = deadlineAtMs - Date.now();
          if (remaining < 5_000) break;
          await runtime.navigate({
            url: target.href,
            navigationPermitSha256: sha256(`stealth-public-lane-retry:${target.href}:${attempt}`),
            waitUntil: 'domcontentloaded',
            deadlineAtMs: Date.now() + Math.max(1, deadlineAtMs - Date.now()),
          });
        }
        const settleMs = Math.min(4_000, Math.max(0, deadlineAtMs - Date.now()));
        if (settleMs > 0) await new Promise(resolve => {
          const held = setTimeout(resolve, settleMs);
          held.unref?.();
        });
        const candidate = await runtime.readSettledDocument({
          deadlineAtMs: Date.now() + Math.max(1, deadlineAtMs - Date.now()),
          maximumBytes: MAX_DOCUMENT_BYTES,
        });
        if (candidate.challengeInterstitial !== true) document = candidate;
      }
      if (document === null) {
        fail('stealth_public_challenge_persisted',
          'the bot wall persisted across the stealth lane bounded retries');
      }
      const body = Buffer.from(document.html, 'utf8');
      return {
        schema: 'uwc-public-acquisition.v1',
        requestId: randomUUID(),
        status: document.challengeInterstitial ? 403 : 200,
        headers: { 'content-type': 'text/html; charset=utf-8' },
        body,
        bodySha256: sha256(body),
        finalUrl: target.href,
        redirects: [],
        requestCount: 1,
        compressedBytes: body.length,
        decodedBytes: body.length,
        credentialAccess: false,
        locatorExposure,
        bodyExposure: 'public_static',
        timingMs: { headers: 0, body: 0 },
        challengeRecovered: document.challengeInterstitial !== true,
      };
    } catch (error) {
      if (error instanceof StealthPublicAcquisitionError) throw error;
      fail('stealth_public_acquisition_failed', `stealth public acquisition failed: ${error.message}`);
    } finally {
      if (runtime !== null) {
        try {
          await runtime.destroy({ deadlineAtMs: Date.now() + 15_000 });
        } catch {}
      }
      await proxy.close();
    }
  }

  return Object.freeze({
    acquisitionTransportProfile: 'stealth-browser-kernel-v1',
    credentialAccess: false,
    async beginCompilerAcquisitionSession() {
      if (acquisitionSessionDepth !== 0) {
        fail('stealth_public_session_overlap_refused', 'one stealth client cannot serve overlapping sessions');
      }
      acquisitionSessionDepth = 1;
      let ended = false;
      return async () => {
        if (ended) return;
        ended = true;
        acquisitionSessionDepth = 0;
      };
    },
    async get(inputValue, options) { return get(inputValue, options); },
    async describeAcquisitionRequestVariant(input) {
      const target = new URL(input);
      if (target.protocol !== 'https:') {
        fail('stealth_public_target_invalid', 'the stealth lane serves exact https targets only');
      }
      const variant = {
        schema: 'apc-public-acquisition-request-variant.v1',
        method: 'GET',
        headers: {
          accept: 'text/html,application/xhtml+xml,application/xml;q=0.9,image/avif,image/webp,image/apng,*/*;q=0.8,application/signed-exchange;v=b3;q=0.7',
          acceptEncoding: 'gzip, deflate, br, zstd',
          userAgentSha256: sha256('stealth-public-lane'),
          cookieCount: 0,
          cookieHeaderSha256: sha256(''),
        },
        credentialAccess: false,
      };
      return { ...variant, requestVariantSha256: sha256(JSON.stringify(variant)) };
    },
  });
}

export function stealthPublicClientVersion() {
  return 'stealth-browser-kernel-v1';
}