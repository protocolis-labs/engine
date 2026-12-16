// Private one-shot process/IPC ownership only. This does not authorize a
// request, select an executable, or establish installed/OS confinement proof.
import { spawn } from 'node:child_process';
import { createHash } from 'node:crypto';
import { types } from 'node:util';

import { canonicalJson } from './canonical-json.mjs';
import { snapshotBrowserKernelExactShallowRecord, snapshotBrowserKernelPlainData }
  from './browser-kernel-plain-snapshot.mjs';
import { isBrowserKernelPrivateMeteredDuplex } from './browser-kernel-private-metered-duplex.mjs';
import { readBrowserKernelPrivateNativeUpstreamExecutable }
  from './browser-kernel-private-native-upstream-executable.mjs';
import { BROWSER_KERNEL_NATIVE_TRANSPORT_PROFILE, projectBrowserKernelNativeRequestProfile }
  from './browser-kernel-native-request-profile.mjs';

const CONFIG_KEYS = ['schema', 'hostname', 'authority', 'path', 'method', 'headers',
  'bodyBase64', 'caPem', 'expiresAtMs', 'maxResponseBytes', 'transportProfile', 'allowedAlpn'];
// Go's result struct field order is part of this exact private IPC framing.
const RESULT_KEYS = ['schema', 'ok', 'code', 'alpn', 'tlsVersion', 'profile', 'transportProfile',
  'invocationSha256', 'httpStatus', 'headers', 'trailers', 'bodyBase64', 'applicationStarted'];
const MAX_BODY = 16 * 1024 * 1024;
const MAX_CONFIG = 24 * 1024 * 1024;
const MAX_STDOUT = 32 * 1024 * 1024;
const MAX_STDERR = 64 * 1024;
const MAX_HEADERS = 64 * 1024;
const CLEANUP_WAIT_MS = 2000;
const CONFIG_CODE = 'browser_kernel_native_upstream_config_invalid';
const RESULT_CODE = 'browser_kernel_native_upstream_result_invalid';
const PROCESS_CODE = 'browser_kernel_native_upstream_process_failed';
const USED_CHANNELS = new WeakSet();
const TOKEN = /^[!#$%&'*+.^_`|~0-9a-z-]+$/u;
const SHA = /^[a-f0-9]{64}$/u;
const FAILURE_CODES = new Set(['expired', 'deadline_setup', 'invalid_ca', 'tls_failed',
  'transport_profile_mismatch', 'alpn_not_supported', 'request_invalid', 'h2_connection',
  'h2_exchange', 'h1_exchange', 'response_invalid', 'response_body', 'response_headers', 'result_encoding']);
const FORBIDDEN_TRAILER = new Set(['content-length', 'transfer-encoding', 'trailer', 'connection',
  'keep-alive', 'proxy-connection', 'upgrade', 'te', 'host']);
const ABORTED = Object.getOwnPropertyDescriptor(AbortSignal.prototype, 'aborted').get;
const ADD_EVENT = EventTarget.prototype.addEventListener;
const REMOVE_EVENT = EventTarget.prototype.removeEventListener;
const TYPED_ARRAY = Object.getPrototypeOf(Uint8Array.prototype);
const BYTE_LENGTH = Object.getOwnPropertyDescriptor(TYPED_ARRAY, 'byteLength').get;
const BYTE_OFFSET = Object.getOwnPropertyDescriptor(TYPED_ARRAY, 'byteOffset').get;
const ARRAY_BUFFER = Object.getOwnPropertyDescriptor(TYPED_ARRAY, 'buffer').get;
const SET = Uint8Array.prototype.set;
const hash = bytes => createHash('sha256').update(bytes).digest('hex');
const ignoreTerminalError = () => {};

function failure(code, applicationStarted = false) {
  return Object.assign(new Error('private native upstream operation failed'), {
    name: 'BrowserKernelPrivateNativeUpstreamProcessError', code, applicationStarted, cleanupPending: false,
  });
}
const invalid = code => { throw failure(code); };
const options = code => ({ fail: () => invalid(code), code, field: 'private native upstream data' });
const exact = (value, keys, code) => snapshotBrowserKernelExactShallowRecord(value, keys, options(code));

function bufferCopy(value, limit, code) {
  if (types.isProxy(value) || !Buffer.isBuffer(value) || Object.getPrototypeOf(value) !== Buffer.prototype) invalid(code);
  const length = Reflect.apply(BYTE_LENGTH, value, []);
  const backing = Reflect.apply(ARRAY_BUFFER, value, []);
  if (types.isSharedArrayBuffer(backing) || length > limit) invalid(code);
  const bytes = Buffer.alloc(length);
  try {
    Reflect.apply(SET, bytes, [new Uint8Array(backing, Reflect.apply(BYTE_OFFSET, value, []), length)]);
  } catch { bytes.fill(0); invalid(code); }
  return bytes;
}

function base64Bytes(value, limit, code) {
  if (typeof value !== 'string' || value.length > Math.ceil(limit / 3) * 4
    || value.length % 4 !== 0 || /[^A-Za-z0-9+/=]/u.test(value)) invalid(code);
  const bytes = Buffer.from(value, 'base64');
  if (bytes.length > limit || bytes.toString('base64') !== value) { bytes.fill(0); invalid(code); }
  return bytes;
}

function checkedConfig(input, fresh) {
  try {
    const config = exact(input, CONFIG_KEYS, CONFIG_CODE);
    if (config.schema !== 'apc-browser-kernel-upstream-request.v2'
      || config.transportProfile !== BROWSER_KERNEL_NATIVE_TRANSPORT_PROFILE
      || !['hostname', 'authority', 'path', 'method'].every(key => typeof config[key] === 'string' && config[key].length <= 4096)
      || typeof config.caPem !== 'string' || Buffer.byteLength(config.caPem) > MAX_HEADERS
      || !Number.isSafeInteger(config.expiresAtMs) || config.expiresAtMs <= 0
      || !Number.isSafeInteger(config.maxResponseBytes) || config.maxResponseBytes < 0
      || Object.is(config.maxResponseBytes, -0) || config.maxResponseBytes > MAX_BODY) invalid(CONFIG_CODE);
    const now = Date.now();
    if (fresh && (config.expiresAtMs <= now || config.expiresAtMs - now > 30_000)) invalid(CONFIG_CODE);
    const allowedAlpn = snapshotBrowserKernelPlainData(config.allowedAlpn, options(CONFIG_CODE));
    if (!Array.isArray(allowedAlpn) || !(allowedAlpn.length === 1 && ['h2', 'http/1.1'].includes(allowedAlpn[0])
      || allowedAlpn.length === 2 && allowedAlpn[0] === 'h2' && allowedAlpn[1] === 'http/1.1')) invalid(CONFIG_CODE);
    const headers = snapshotBrowserKernelPlainData(config.headers, options(CONFIG_CODE));
    if (!headers || Array.isArray(headers) || typeof headers !== 'object') invalid(CONFIG_CODE);
    const body = base64Bytes(config.bodyBase64, MAX_BODY, CONFIG_CODE);
    try {
      for (const protocol of allowedAlpn) {
        const projected = projectBrowserKernelNativeRequestProfile({ protocol, request: {
          url: `https://${config.authority}${config.path}`, method: config.method, headers, body,
        } }).helperRequest;
        for (const key of ['hostname', 'authority', 'path', 'method']) {
          if (projected[key] !== config[key]) invalid(CONFIG_CODE);
        }
        if (canonicalJson(projected.headers) !== canonicalJson(headers)) invalid(CONFIG_CODE);
      }
    } finally { body.fill(0); }
    const result = Object.freeze({ ...config, headers, allowedAlpn });
    canonicalJson(result, { maxBytes: MAX_CONFIG });
    return result;
  } catch { invalid(CONFIG_CODE); }
}

/** Private inert snapshot; prequalifies EVERY offered protocol before launch.
 * It is neither an authorization brand nor executable qualification. */
export function snapshotBrowserKernelPrivateNativeUpstreamConfig(config) {
  if (arguments.length !== 1) invalid(CONFIG_CODE);
  return checkedConfig(config, true);
}

function responseHeaders(value, trailer, budget) {
  const headers = snapshotBrowserKernelPlainData(value, options(RESULT_CODE));
  if (!headers || typeof headers !== 'object' || Array.isArray(headers)) invalid(RESULT_CODE);
  for (const [name, values] of Object.entries(headers)) {
    if (name.length > 128 || !TOKEN.test(name) || (trailer && FORBIDDEN_TRAILER.has(name))
      || !Array.isArray(values) || values.length === 0) invalid(RESULT_CODE);
    for (const value of values) {
      if (typeof value !== 'string' || /[^\t\x20-\x7e\x80-\xff]/u.test(value)) invalid(RESULT_CODE);
      budget.bytes += name.length + value.length + 4;
      budget.values += 1;
      if (budget.bytes > MAX_HEADERS || budget.values > 128) invalid(RESULT_CODE);
    }
  }
  return headers;
}

function goResultEncoding(result) {
  // Header maps are already name-sorted inert snapshots. Go encoding/json
  // emits these HTML escapes and fixed struct order; matching the full frame
  // also rejects duplicate JSON keys, extra lines, BOMs and trailing bytes.
  const encoded = '{' + RESULT_KEYS.map(key => JSON.stringify(key) + ':' +
    (key === 'headers' || key === 'trailers' ? canonicalJson(result[key]) : JSON.stringify(result[key]))).join(',') + '}';
  return encoded.replace(/[<>&\u2028\u2029]/gu, character =>
    `\\u${character.charCodeAt(0).toString(16).padStart(4, '0')}`) + '\n';
}

function decodeResult(config, configSha256, input) {
  const bytes = bufferCopy(input, MAX_STDOUT, RESULT_CODE);
  let body;
  try {
    const encoded = new TextDecoder('utf-8', { fatal: true, ignoreBOM: true }).decode(bytes);
    const item = exact(JSON.parse(encoded), RESULT_KEYS, RESULT_CODE);
    if (item.schema !== 'apc-browser-kernel-upstream-result.v2' || typeof item.ok !== 'boolean'
      || typeof item.applicationStarted !== 'boolean' || item.profile !== 'HelloChrome_133'
      || item.transportProfile !== BROWSER_KERNEL_NATIVE_TRANSPORT_PROFILE
      || item.invocationSha256 !== configSha256 || !SHA.test(item.invocationSha256)
      || !['', 'h2', 'http/1.1'].includes(item.alpn)
      || !['', 'TLS1.2', 'TLS1.3'].includes(item.tlsVersion)
      || !Number.isSafeInteger(item.httpStatus)) invalid(RESULT_CODE);
    const budget = { bytes: 0, values: 0 };
    const headers = responseHeaders(item.headers, false, budget);
    const trailers = responseHeaders(item.trailers, true, budget);
    body = base64Bytes(item.bodyBase64, config.maxResponseBytes, RESULT_CODE);
    if (item.ok) {
      if (item.code !== 'ok' || !item.applicationStarted || item.httpStatus < 200 || item.httpStatus > 599
        || !config.allowedAlpn.includes(item.alpn) || item.tlsVersion === '') invalid(RESULT_CODE);
      const noBody = config.method === 'HEAD' || item.httpStatus === 204 || item.httpStatus === 304;
      if (noBody && body.length !== 0) invalid(RESULT_CODE);
      if (Object.hasOwn(headers, 'content-length')) {
        const lengths = headers['content-length'];
        if (lengths.length !== 1 || !/^[0-9]+$/u.test(lengths[0])
          || !Number.isSafeInteger(Number(lengths[0]))
          || (!noBody && Number(lengths[0]) !== body.length)
          || Object.hasOwn(headers, 'transfer-encoding')) invalid(RESULT_CODE);
      }
      if (item.alpn === 'h2' && Object.hasOwn(headers, 'transfer-encoding')) invalid(RESULT_CODE);
    } else {
      if (!FAILURE_CODES.has(item.code) || item.httpStatus !== 0 || body.length !== 0
        || Object.keys(headers).length !== 0 || Object.keys(trailers).length !== 0) invalid(RESULT_CODE);
      if (['deadline_setup', 'invalid_ca', 'tls_failed', 'transport_profile_mismatch',
        'alpn_not_supported', 'request_invalid', 'h2_connection'].includes(item.code) && item.applicationStarted) invalid(RESULT_CODE);
      if (['h2_exchange', 'h1_exchange', 'response_invalid', 'response_body', 'response_headers'].includes(item.code)
        && !item.applicationStarted) invalid(RESULT_CODE);
      if (['deadline_setup', 'invalid_ca', 'tls_failed'].includes(item.code)
        && (item.alpn !== '' || item.tlsVersion !== '')) invalid(RESULT_CODE);
      if (item.applicationStarted && (!config.allowedAlpn.includes(item.alpn) || item.tlsVersion === '')) invalid(RESULT_CODE);
      if ((item.code === 'h1_exchange' && item.alpn !== 'http/1.1')
        || (['h2_connection', 'h2_exchange'].includes(item.code) && item.alpn !== 'h2')) invalid(RESULT_CODE);
    }
    const result = Object.freeze({ ...item, headers, trailers });
    if (goResultEncoding(result) !== encoded) invalid(RESULT_CODE);
    return result;
  } catch { invalid(RESULT_CODE); }
  finally { bytes.fill(0); body?.fill(0); }
}

/** Pure private IPC validation. It binds exact canonical config bytes but does
 * not assert freshness, execution, authority, or child/transport termination. */
export function decodeBrowserKernelPrivateNativeUpstreamResult(input) {
  if (arguments.length !== 1) invalid(RESULT_CODE);
  const { config, bytes } = exact(input, ['config', 'bytes'], RESULT_CODE);
  const snapshot = checkedConfig(config, false);
  return decodeResult(snapshot, hash(canonicalJson(snapshot, { maxBytes: MAX_CONFIG })), bytes);
}

async function closeUnstarted(channel, code) {
  // This runner has consumed the channel, but no child/application was started.
  // Destruction is a request, not terminal proof; retain a cleanup handle if
  // even the wrapper fails to produce its actual close observation.
  channel.on('error', ignoreTerminalError);
  let resolveTerminal;
  const terminalPromise = new Promise(resolve => { resolveTerminal = resolve; });
  const terminal = () => Object.freeze({
    schema: 'apc-browser-kernel-private-native-upstream-terminal.v1',
    childSpawned: false, childClosed: true, stdioClosed: Object.freeze([]), channelClosed: true,
  });
  if (channel.closed) resolveTerminal(terminal());
  else channel.once('close', () => resolveTerminal(terminal()));
  channel.destroy();
  let timer;
  const observed = await Promise.race([terminalPromise,
    new Promise(resolve => { timer = setTimeout(() => resolve(null), CLEANUP_WAIT_MS); })]);
  clearTimeout(timer);
  const error = failure(code, false);
  error.cleanupPending = observed === null;
  if (observed) Object.defineProperty(error, 'terminal', { value: observed });
  else Object.defineProperty(error, 'waitForTerminal', { value: () => terminalPromise });
  throw error;
}

async function qualifyBeforeSpawn(executable, channel, signal, expiresAtMs) {
  let timer;
  let onAbort;
  let onError;
  const interrupted = new Promise((_, reject) => {
    onAbort = () => reject(failure('browser_kernel_native_upstream_aborted'));
    onError = () => reject(failure('browser_kernel_native_upstream_relay_failed'));
    channel.on('error', onError);
    Reflect.apply(ADD_EVENT, signal, ['abort', onAbort, { once: true }]);
    timer = setTimeout(() => reject(failure('browser_kernel_native_upstream_expired')),
      Math.max(1, expiresAtMs - Date.now()));
    if (Reflect.apply(ABORTED, signal, [])) onAbort();
  });
  try {
    const artifact = await Promise.race([
      readBrowserKernelPrivateNativeUpstreamExecutable(executable)
        .catch(() => { throw failure('browser_kernel_native_upstream_executable_invalid'); }), interrupted,
    ]);
    if (Reflect.apply(ABORTED, signal, [])) throw failure('browser_kernel_native_upstream_aborted');
    if (Date.now() >= expiresAtMs) throw failure('browser_kernel_native_upstream_expired');
    if (channel.destroyed || channel.closed) throw failure('browser_kernel_native_upstream_relay_failed');
    return artifact;
  } catch (error) { await closeUnstarted(channel, error.code || PROCESS_CODE); }
  finally {
    clearTimeout(timer);
    Reflect.apply(REMOVE_EVENT, signal, ['abort', onAbort]);
    channel.off('error', onError);
  }
}

/** The caller supplies a source-qualified private executable and an already
 * metered Duplex. FD 3 is a new IPC endpoint, NEVER the raw provider socket.
 * The raw socket's terminal observation remains the dialer owner's duty. */
export async function runBrowserKernelPrivateNativeUpstream(input) {
  if (arguments.length !== 1) invalid(PROCESS_CODE);
  const { executable, channel, config, signal } = exact(input, ['executable', 'channel', 'config', 'signal'], PROCESS_CODE);
  if (!isBrowserKernelPrivateMeteredDuplex(channel) || USED_CHANNELS.has(channel)
    || channel.destroyed || channel.closed || types.isProxy(signal)) invalid(PROCESS_CODE);
  let aborted;
  try { aborted = Reflect.apply(ABORTED, signal, []); } catch { invalid(PROCESS_CODE); }
  if (aborted) invalid('browser_kernel_native_upstream_aborted');
  const snapshot = checkedConfig(config, true);
  USED_CHANNELS.add(channel);
  const artifact = await qualifyBeforeSpawn(executable, channel, signal, snapshot.expiresAtMs);
  const configBytes = Buffer.from(canonicalJson(snapshot, { maxBytes: MAX_CONFIG }));
  const configSha256 = hash(configBytes);
  if (Reflect.apply(ABORTED, signal, []) || Date.now() >= snapshot.expiresAtMs || channel.destroyed || channel.closed) {
    configBytes.fill(0);
    await closeUnstarted(channel, Reflect.apply(ABORTED, signal, [])
      ? 'browser_kernel_native_upstream_aborted' : Date.now() >= snapshot.expiresAtMs
        ? 'browser_kernel_native_upstream_expired' : 'browser_kernel_native_upstream_relay_failed');
  }
  let child;
  try {
    child = spawn(artifact.path, [], { cwd: '/', shell: false, detached: false, windowsHide: true,
      env: { LANG: 'C', LC_ALL: 'C', PATH: '/usr/bin:/bin' }, stdio: ['pipe', 'pipe', 'pipe', 'pipe'] });
  } catch { configBytes.fill(0); await closeUnstarted(channel, PROCESS_CODE); }
  const streams = [child.stdin, child.stdout, child.stderr, child.stdio[3]];
  let childClosed = false;
  const stdioClosed = streams.map(stream => stream?.closed === true);
  let channelClosed = channel.closed === true;
  let ipcPeerClosed = false;
  let stdoutEnded = false;
  let stdoutBytes = 0;
  let stderrBytes = 0;
  let exitCode = null;
  let exitSignal = null;
  let problem = null;
  let cleanupTimer;
  let deadlineTimer;
  let finished = false;
  let resolveTerminal;
  let resolveOutcome;
  const chunks = [];
  const terminalPromise = new Promise(resolve => { resolveTerminal = resolve; });
  const outcomePromise = new Promise(resolve => { resolveOutcome = resolve; });
  const observation = () => Object.freeze({
    schema: 'apc-browser-kernel-private-native-upstream-terminal.v1',
    executableSha256: artifact.sha256, profileSha256: artifact.profileSha256,
    configSha256, qualificationScope: artifact.qualificationScope,
    childSpawned: true, childClosed, stdioClosed: Object.freeze([...stdioClosed]), channelClosed,
    exitCode, signal: exitSignal, stdoutBytes, stderrBytes, ipcPeerClosed,
  });
  const checkTerminal = () => {
    if (!childClosed || !channelClosed || stdioClosed.some(value => !value)) return;
    clearTimeout(cleanupTimer);
    clearTimeout(deadlineTimer);
    Reflect.apply(REMOVE_EVENT, signal, ['abort', onAbort]);
    configBytes.fill(0);
    const terminal = observation();
    resolveTerminal(terminal);
    if (!finished) { finished = true; resolveOutcome({ terminal }); }
  };
  const stop = code => {
    if (!problem) problem = code;
    if (!cleanupTimer && !finished) cleanupTimer = setTimeout(() => {
      finished = true;
      resolveOutcome({ terminal: null });
    }, CLEANUP_WAIT_MS);
    try { child.kill('SIGKILL'); } catch { /* terminal observation remains required */ }
    for (const stream of streams) stream?.destroy();
    channel.destroy();
    checkTerminal();
  };
  const onAbort = () => stop('browser_kernel_native_upstream_aborted');
  for (const [index, stream] of streams.entries()) {
    if (!stream) { stop(PROCESS_CODE); continue; }
    stream.on('error', error => {
      if (index === 3 && error?.code === 'EPIPE') {
        // The one-shot helper closes FD3 after capturing a complete response.
        // Buffered inbound H2/TLS control records can then make this IPC write
        // fail before the child's clean exit is observed. Stop this relay but
        // DO NOT destroy stdout or treat EPIPE itself as proof of completion.
        // Only a complete, invocation-bound successful result plus exit 0,
        // all actual close observations and a fresh lease can qualify below.
        ipcPeerClosed = true;
        channel.unpipe(stream); stream.unpipe(channel);
        stream.destroy(); channel.destroy();
        return;
      }
      stop(PROCESS_CODE);
    });
    stream.on('close', () => { stdioClosed[index] = true; checkTerminal(); });
  }
  child.on('error', () => stop(PROCESS_CODE));
  child.on('exit', () => {
    // No more child writes can occur, but stdout/stderr must still drain.
    streams[3]?.destroy(); channel.destroy();
  });
  child.on('close', (code, reason) => {
    childClosed = true; exitCode = code; exitSignal = reason;
    channel.destroy(); checkTerminal();
  });
  channel.on('error', () => stop('browser_kernel_native_upstream_relay_failed'));
  channel.on('close', () => { channelClosed = true; checkTerminal(); });
  child.stdout.on('end', () => { stdoutEnded = true; });
  child.stdout.on('data', chunk => {
    stdoutBytes += chunk.length;
    if (stdoutBytes > MAX_STDOUT) { stop('browser_kernel_native_upstream_output_limit'); return; }
    chunks.push(Buffer.from(chunk));
  });
  child.stderr.on('data', chunk => {
    stderrBytes += chunk.length;
    if (stderrBytes > MAX_STDERR) stop('browser_kernel_native_upstream_output_limit');
    // Deliberately retain no stderr contents: a helper panic may include data.
  });
  Reflect.apply(ADD_EVENT, signal, ['abort', onAbort, { once: true }]);
  deadlineTimer = setTimeout(() => stop('browser_kernel_native_upstream_expired'),
    Math.max(1, snapshot.expiresAtMs - Date.now()));
  if (Reflect.apply(ABORTED, signal, [])) onAbort();
  if (!problem) {
    channel.pipe(streams[3]); streams[3].pipe(channel);
    child.stdin.end(configBytes, () => configBytes.fill(0));
  }
  const { terminal } = await outcomePromise;
  let result;
  const joined = Buffer.concat(chunks);
  for (const chunk of chunks) chunk.fill(0);
  chunks.length = 0;
  try { if (stdoutEnded) result = decodeResult(snapshot, configSha256, joined); }
  catch { if (!problem) problem = RESULT_CODE; }
  finally { joined.fill(0); }
  // Parsing/encoding is synchronous and can outlast an event-loop timer. Never
  // treat an earlier close observation as extending the absolute request lease.
  if (Reflect.apply(ABORTED, signal, [])) problem ||= 'browser_kernel_native_upstream_aborted';
  if (Date.now() >= snapshot.expiresAtMs) problem ||= 'browser_kernel_native_upstream_expired';
  if (!terminal || problem || !stdoutEnded || exitCode !== 0 || exitSignal !== null || !result
    || ipcPeerClosed && result.ok !== true) {
    const error = failure(problem || PROCESS_CODE, result?.applicationStarted ?? null);
    error.cleanupPending = terminal === null;
    if (terminal) Object.defineProperty(error, 'terminal', { value: terminal });
    else Object.defineProperty(error, 'waitForTerminal', { value: () => terminalPromise });
    throw error;
  }
  return Object.freeze({ result, terminal });
}
