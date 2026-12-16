// A proxy is a transport hop below the site's TLS stream. Authentication is
// retained privately and is never part of a settings or diagnostic projection.
import { lookup as dnsLookup } from 'node:dns/promises';
import { readFileSync } from 'node:fs';
import { createConnection, isIP } from 'node:net';
import { connect as tlsConnect } from 'node:tls';
import { isPublicAddress } from './pure/public-address.mjs';

const PRIVATE = new WeakMap();
const stripBrackets = value => String(value).replace(/^\[|\]$/gu, '').toLowerCase().replace(/\.$/u, '');
const normalizedHost = value => {
  const host = stripBrackets(value);
  return isIP(host) === 6 ? stripBrackets(new URL(`http://[${host}]/`).hostname) : host;
};
const proxyError = (code, message) => Object.assign(new Error(message), { code });
const invalid = () => proxyError('proxy_configuration_invalid', 'proxy configuration is invalid');

// publicOnly (APC_PROXY_PUBLIC_ONLY=1, for a hosted engine whose proxy server a remote person chooses): the
// proxy's own address must resolve, at every dial, only to public internet addresses; the checked address is
// the one dialled. Destinations and bypass routes are unchanged.
export function normalizeProxyConfiguration(input, auth = null, { publicOnly = false } = {}) {
  if (!input?.server || input.enabled === false || input.enabled === 'off') return null;
  if (typeof input.server !== 'string') throw invalid();
  let parsed;
  try { parsed = new URL(input.server.includes('://') ? input.server : `http://${input.server}`); }
  catch { throw invalid(); }
  if (!['http:', 'https:', 'socks5:'].includes(parsed.protocol) || !parsed.hostname
    || parsed.username || parsed.password || parsed.pathname && parsed.pathname !== '/'
    || parsed.search || parsed.hash || /[\s\u0000-\u001f\u007f]/u.test(input.server)) throw invalid();
  const port = Number(parsed.port || (parsed.protocol === 'https:' ? 443 : parsed.protocol === 'http:' ? 80 : 1080));
  if (!Number.isInteger(port) || port < 1 || port > 65535) throw invalid();
  if (auth !== null && (typeof auth !== 'string' || auth.indexOf(':') < 1 || auth.indexOf(':') === auth.length - 1 || auth.length > 4096 || /[\r\n\u0000]/u.test(auth))) throw invalid();
  const hostname = stripBrackets(parsed.hostname);
  const authority = `${isIP(hostname) === 6 ? `[${hostname}]` : hostname}:${port}`;
  const bypass = typeof input.bypass === 'string' ? input.bypass.split(',').map(value => normalizedHost(value.trim())).filter(Boolean) : [];
  const config = Object.freeze({ server: `${parsed.protocol}//${authority}`, bypass: Object.freeze(bypass) });
  PRIVATE.set(config, { protocol: parsed.protocol, hostname, port, auth, authority, publicOnly: publicOnly === true });
  return config;
}

export function loadProxyConfiguration(settings, { env = process.env } = {}) {
  if (!settings?.server || settings.enabled === false || settings.enabled === 'off') return null;
  let auth = null;
  if (settings.authFile) {
    try { auth = readFileSync(settings.authFile, 'utf8').replace(/\r?\n$/u, ''); }
    catch (error) { if (error.code !== 'ENOENT') throw proxyError('proxy_auth_unavailable', 'proxy credentials could not be read'); }
  }
  return normalizeProxyConfiguration(settings, auth, { publicOnly: env.APC_PROXY_PUBLIC_ONLY === '1' });
}

export function proxySummary(config) {
  if (config === null || config === undefined) return 'none';
  const privateConfig = PRIVATE.get(config);
  if (!privateConfig) throw invalid();
  return `set (${privateConfig.authority})`;
}

function loopback(hostname) {
  const host = normalizedHost(hostname);
  return host === 'localhost' || host.endsWith('.localhost') || host === '::1'
    || /^127(?:\.[0-9]{1,3}){3}$/u.test(host)
    || /^::ffff:127(?:\.[0-9]{1,3}){3}$/u.test(host)
    || /^::ffff:7f[0-9a-f]{2}:[0-9a-f]{1,4}$/u.test(host);
}

export function proxyBypasses(config, hostname, resolvedAddress = '') {
  if (!config) return true;
  if (!PRIVATE.has(config)) throw invalid();
  const host = normalizedHost(hostname);
  if (loopback(host) || resolvedAddress && loopback(resolvedAddress)) return true;
  return config.bypass.some(pattern => {
    if (pattern.startsWith('.')) return host === pattern.slice(1) || host.endsWith(pattern);
    const expression = pattern.split('*').map(part => part.replace(/[.*+?^${}()|[\]\\]/gu, '\\$&')).join('.*');
    return new RegExp(`^${expression}$`, 'u').test(host);
  });
}

function waitConnected(socket, event) {
  return new Promise((resolve, reject) => {
    const cleanup = () => { socket.off(event, connected); socket.off('error', failed); socket.off('close', closed); };
    const connected = () => { cleanup(); resolve(); };
    const failed = () => { cleanup(); reject(proxyError('proxy_connection_failed', 'proxy connection failed')); };
    const closed = () => { cleanup(); reject(proxyError('proxy_connection_failed', 'proxy connection closed')); };
    socket.once(event, connected); socket.once('error', failed); socket.once('close', closed);
  });
}

// A bounded handshake reader: bytes following the reply belong to the site and
// are put back unchanged before returning the socket to its existing TLS owner.
class HandshakeReader {
  constructor(socket) {
    this.socket = socket; this.bytes = Buffer.alloc(0); this.pending = null; this.failure = null;
    this.onData = chunk => {
      this.bytes = Buffer.concat([this.bytes, chunk]);
      if (this.bytes.length > 65536) this.failure = proxyError('proxy_handshake_invalid', 'proxy handshake exceeded its limit');
      this.pending?.();
    };
    this.onError = () => { this.failure = proxyError('proxy_connection_failed', 'proxy connection failed'); this.pending?.(); };
    this.onEnd = () => { this.failure = proxyError('proxy_connection_failed', 'proxy connection closed'); this.pending?.(); };
    socket.on('data', this.onData); socket.on('error', this.onError); socket.on('end', this.onEnd); socket.on('close', this.onEnd);
  }
  async read(size) {
    while (this.bytes.length < size && !this.failure) await new Promise(resolve => { this.pending = resolve; });
    this.pending = null;
    if (this.failure) throw this.failure;
    const result = this.bytes.subarray(0, size); this.bytes = this.bytes.subarray(size); return result;
  }
  finish() {
    this.socket.pause(); this.socket.off('data', this.onData); this.socket.off('error', this.onError);
    this.socket.off('end', this.onEnd); this.socket.off('close', this.onEnd);
    if (this.bytes.length) this.socket.unshift(this.bytes);
  }
}

function socksAddress(host) {
  const type = isIP(host);
  if (type === 4) return Buffer.from([1, ...host.split('.').map(Number)]);
  if (type === 6) {
    let normalized = host;
    if (host.includes('.')) {
      const colon = host.lastIndexOf(':'); const octets = host.slice(colon + 1).split('.').map(Number);
      normalized = host.slice(0, colon + 1) + ((octets[0] << 8) | octets[1]).toString(16) + ':' + ((octets[2] << 8) | octets[3]).toString(16);
    }
    const halves = normalized.split('::');
    const left = halves[0] ? halves[0].split(':') : []; const right = halves[1] ? halves[1].split(':') : [];
    const words = halves.length === 2 ? [...left, ...Array(8 - left.length - right.length).fill('0'), ...right] : left;
    const bytes = Buffer.alloc(17); bytes[0] = 4;
    words.forEach((word, index) => bytes.writeUInt16BE(parseInt(word, 16), index * 2 + 1)); return bytes;
  }
  const encoded = Buffer.from(host, 'utf8');
  if (encoded.length < 1 || encoded.length > 255) throw invalid();
  return Buffer.concat([Buffer.from([3, encoded.length]), encoded]);
}

async function socksHandshake(socket, reader, config, host, port) {
  socket.write(Buffer.from(config.auth === null ? [5, 1, 0] : [5, 1, 2]));
  const method = await reader.read(2);
  if (method[0] !== 5) throw proxyError('proxy_handshake_invalid', 'proxy handshake is invalid');
  if (method[1] !== (config.auth === null ? 0 : 2)) throw proxyError('proxy_auth_refused', 'proxy refused the credentials');
  if (config.auth !== null) {
    const split = config.auth.indexOf(':');
    const user = Buffer.from(config.auth.slice(0, split)); const password = Buffer.from(config.auth.slice(split + 1));
    if (!user.length || user.length > 255 || !password.length || password.length > 255) throw invalid();
    const message = Buffer.concat([Buffer.from([1, user.length]), user, Buffer.from([password.length]), password]);
    socket.write(message, () => message.fill(0)); user.fill(0); password.fill(0);
    const accepted = await reader.read(2);
    if (accepted[0] !== 1 || accepted[1] !== 0) throw proxyError('proxy_auth_refused', 'proxy refused the credentials');
  }
  const destinationPort = Buffer.alloc(2); destinationPort.writeUInt16BE(port);
  socket.write(Buffer.concat([Buffer.from([5, 1, 0]), socksAddress(host), destinationPort]));
  const reply = await reader.read(4);
  if (reply[0] !== 5 || reply[2] !== 0) throw proxyError('proxy_handshake_invalid', 'proxy handshake is invalid');
  if (reply[1] !== 0) throw proxyError('proxy_connection_refused', 'proxy refused the connection');
  const length = reply[3] === 1 ? 4 : reply[3] === 4 ? 16 : reply[3] === 3 ? (await reader.read(1))[0] : -1;
  if (length < 0) throw proxyError('proxy_handshake_invalid', 'proxy handshake is invalid');
  await reader.read(length + 2);
}

async function connectHandshake(socket, reader, config, host, port) {
  const authority = `${isIP(host) === 6 ? `[${host}]` : host}:${port}`;
  socket.write(`CONNECT ${authority} HTTP/1.1\r\nHost: ${authority}\r\n`
    + (config.auth === null ? '' : `Proxy-Authorization: Basic ${Buffer.from(config.auth).toString('base64')}\r\n`) + '\r\n');
  let header = '';
  while (!header.endsWith('\r\n\r\n')) {
    if (header.length >= 16384) throw proxyError('proxy_handshake_invalid', 'proxy handshake exceeded its limit');
    header += (await reader.read(1)).toString('latin1');
  }
  const match = /^HTTP\/1\.[01] ([0-9]{3})(?: [^\r\n]*)?\r\n/u.exec(header);
  if (!match) throw proxyError('proxy_handshake_invalid', 'proxy handshake is invalid');
  if (match[1] === '407') throw proxyError('proxy_auth_refused', 'proxy refused the credentials');
  if (Number(match[1]) < 200 || Number(match[1]) >= 300) throw proxyError('proxy_connection_refused', 'proxy refused the connection');
}

async function publicProxyAddress(hostname, lookup) {
  const notPublic = () => proxyError('proxy_address_not_public', 'the proxy address is not a public internet address');
  if (isIP(hostname)) { if (!isPublicAddress(hostname)) throw notPublic(); return hostname; }
  let records;
  try { records = await lookup(hostname, { all: true, verbatim: true }); }
  catch { throw proxyError('proxy_dns_failed', 'the proxy address could not be resolved'); }
  if (!Array.isArray(records) || !records.length || records.some(record => !isPublicAddress(record?.address))) throw notPublic();
  return records[0].address;
}

export async function connectProxySocket(config, { host, port, hostname = host, family, timeoutMs = 10000, signal, forceProxy = false, lookup = dnsLookup }) {
  if (typeof host !== 'string' || /[\s\u0000-\u001f\u007f/@?#]/u.test(host)
    || !Number.isInteger(Number(port)) || Number(port) < 1 || Number(port) > 65535) throw invalid();
  host = stripBrackets(host); port = Number(port);
  const useProxy = !!config && (forceProxy || !proxyBypasses(config, hostname, host));
  const privateConfig = useProxy ? PRIVATE.get(config) : null;
  if (useProxy && !privateConfig) throw invalid();
  if (signal?.aborted) throw proxyError('proxy_connection_aborted', 'proxy connection was cancelled');
  const proxyHost = useProxy && privateConfig.publicOnly ? await publicProxyAddress(privateConfig.hostname, lookup) : privateConfig?.hostname;
  if (signal?.aborted) throw proxyError('proxy_connection_aborted', 'proxy connection was cancelled');
  const socket = !useProxy ? createConnection({ host, port, ...(family ? { family } : {}) })
    : privateConfig.protocol === 'https:' ? tlsConnect({ host: proxyHost, port: privateConfig.port,
      ...(isIP(privateConfig.hostname) ? {} : { servername: privateConfig.hostname }), rejectUnauthorized: true })
      : createConnection({ host: proxyHost, port: privateConfig.port });
  // Never forward transport error text: proxy authentication and addresses are private.
  socket.on('error', () => {});
  const aborted = () => socket.destroy();
  signal?.addEventListener('abort', aborted, { once: true });
  const timer = setTimeout(() => socket.destroy(), Math.max(1, timeoutMs)); timer.unref?.();
  let reader;
  try {
    await waitConnected(socket, useProxy && privateConfig.protocol === 'https:' ? 'secureConnect' : 'connect');
    if (useProxy) {
      reader = new HandshakeReader(socket);
      if (privateConfig.protocol === 'socks5:') await socksHandshake(socket, reader, privateConfig, host, port);
      else await connectHandshake(socket, reader, privateConfig, host, port);
      reader.finish(); reader = null;
    }
    return socket;
  } catch (error) {
    reader?.finish(); socket.destroy();
    if (signal?.aborted) throw proxyError('proxy_connection_aborted', 'proxy connection was cancelled');
    throw error;
  } finally { clearTimeout(timer); signal?.removeEventListener('abort', aborted); }
}

export function createProxyConnection(config, fixed = {}) {
  return (options, callback) => {
    connectProxySocket(config, { host: options.hostname ?? options.host, port: options.port, ...fixed })
      .then(socket => { callback(null, socket); socket.resume(); }, callback);
  };
}
