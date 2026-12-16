import { createHash } from 'node:crypto';

import { canonicalJson } from './canonical-json.mjs';
import {
  BROWSER_KERNEL_ARM_RELEASE,
  BROWSER_KERNEL_ARM_RELEASE_SHA256,
} from './browser-kernel-arm-release.mjs';

const UUID = /^[a-f0-9]{8}-[a-f0-9]{4}-[1-8][a-f0-9]{3}-[89ab][a-f0-9]{3}-[a-f0-9]{12}$/u;
const SHA256 = /^[a-f0-9]{64}$/u;
const SPKI = /^[A-Za-z0-9+/]{43}=$/u;
const MAX_BOOTSTRAP_BYTES = 8_192;

export const BROWSER_KERNEL_NO_AUTH_READ_R3_TARGET_ORIGIN =
  'http://127.0.0.1:43127';
export const BROWSER_KERNEL_NO_AUTH_READ_R3_CONTRACT_SHA256 =
  '0cefe5d49641f69eddd1823a209151c5ba8c25b77a641bf63be99a416aa4279c';
export const BROWSER_KERNEL_NO_AUTH_READ_R3_BROWSER_BINARY_SHA256 =
  'adc1c21ceed5c2a67184766376fe816ac03e556cc0ca3f782e8212235fe05c6f';
export const BROWSER_KERNEL_NO_AUTH_READ_R3_CONTROLLER_SHA256 =
  'b30ab90795f097d553e6cb8d4297055b1cdc1d0b8121ae474e0be89b1b526a66';
export const BROWSER_KERNEL_NO_AUTH_READ_R3_POLICY_SOURCE_SHA256 =
  'da3c509c45d45afc8696ec64c7d56dbfb4f7f480a356ba9c686e6cca5a0810a3';
export const BROWSER_KERNEL_NO_AUTH_READ_R3_ENTRYPOINT_SOURCE_SHA256 =
  'd6a76c22ba2bde91d95e08e2ada3800f4afaff813da7474715b8f77677db3dc2';
export const BROWSER_KERNEL_NO_AUTH_READ_R3_ENVIRONMENT_PROFILE_SHA256 =
  '44abf943721e5294ef1672a79c44308ddc02cdbac14f05f053c26217aa66777e';
export const BROWSER_KERNEL_NO_AUTH_READ_R3_PROFILE_SHA256 = createHash('sha256')
  .update('APC-NO-AUTH-READ-R3-WORKER-CONTRACT-V1\0numeric-loopback:43127\0no-credentials\0no-session\0one-read-action')
  .digest('hex');

export class BrowserKernelWorkerProcessError extends Error {
  constructor(code, message) {
    super(message);
    this.name = 'BrowserKernelWorkerProcessError';
    this.code = code;
  }
}

function fail(code, message) {
  throw new BrowserKernelWorkerProcessError(code, message);
}

function exact(value, keys, field) {
  if (!value || typeof value !== 'object' || Array.isArray(value)
    || Object.keys(value).sort().join(',') !== [...keys].sort().join(',')) {
    fail('browser_kernel_worker_bootstrap_shape_invalid', `${field} has an invalid fixed shape`);
  }
  return value;
}

function digest(value, field) {
  if (typeof value !== 'string' || !SHA256.test(value)) {
    fail('browser_kernel_worker_bootstrap_shape_invalid', `${field} must be SHA-256`);
  }
  return value;
}

function canonicalPath(value, field) {
  if (typeof value !== 'string' || value.length < 2 || value.length > 256
    || !value.startsWith('/') || value.includes('/../') || value.includes('/./')
    || value.endsWith('/') || value.includes('\0')) {
    fail('browser_kernel_worker_bootstrap_shape_invalid', `${field} is invalid`);
  }
  return value;
}

function checkedComponents(value) {
  exact(value, [
    'workerImageSha256', 'browserBinarySha256', 'controllerSha256', 'contractSha256',
  ], 'components');
  return Object.freeze(Object.fromEntries(Object.entries(value).map(([key, item]) => [
    key, digest(item, `components.${key}`),
  ])));
}

function checkedEnvironment(value) {
  exact(value, ['profileSha256', 'locale', 'timezoneId', 'colorScheme', 'reducedMotion'], 'environment');
  if (typeof value.locale !== 'string' || value.locale.length < 1 || value.locale.length > 32
    || typeof value.timezoneId !== 'string' || value.timezoneId.length < 1
    || value.timezoneId.length > 128
    || !['light', 'dark', 'no-preference'].includes(value.colorScheme)
    || !['reduce', 'no-preference'].includes(value.reducedMotion)) {
    fail('browser_kernel_worker_bootstrap_shape_invalid', 'environment is invalid');
  }
  return Object.freeze({ ...value, profileSha256: digest(value.profileSha256, 'profileSha256') });
}

function sha256(value) {
  return createHash('sha256').update(value).digest('hex');
}

function checkedCommon(value, nowMs) {
  let proxy;
  try { proxy = new URL(value.proxyServer); } catch {
    fail('browser_kernel_worker_bootstrap_shape_invalid', 'proxy server is invalid');
  }
  if (!UUID.test(value.leaseId ?? '')
    || value.playwrightVersion !== '1.60.0'
    || value.chromeVersion !== '148.0.7778.96'
    || !/^http:\/\/127\.0\.0\.1:\d{1,5}$/u.test(value.proxyServer)
    || proxy.protocol !== 'http:' || proxy.hostname !== '127.0.0.1'
    || !proxy.port || proxy.pathname !== '/' || proxy.search || proxy.hash
    || value.proxyTrustSpkiSha256Base64 !== null
      && !SPKI.test(value.proxyTrustSpkiSha256Base64 ?? '')
    || value.browserAuthority !== false
    || !Number.isSafeInteger(value.transportTimeoutMs)
    || value.transportTimeoutMs < 1_000 || value.transportTimeoutMs > 90_000
    || !Number.isSafeInteger(value.issuedAtMs) || !Number.isSafeInteger(value.expiresAtMs)
    || value.issuedAtMs > nowMs || value.expiresAtMs <= nowMs
    || value.expiresAtMs - value.issuedAtMs > 5 * 60_000) {
    fail('browser_kernel_worker_bootstrap_invalid', 'worker bootstrap is detached, expired, or malformed');
  }
  return Object.freeze({
    ...value,
    targetBindingSha256: digest(value.targetBindingSha256, 'targetBindingSha256'),
    planSha256: digest(value.planSha256, 'planSha256'),
    components: checkedComponents(value.components),
    executablePath: canonicalPath(value.executablePath, 'executablePath'),
    environment: checkedEnvironment(value.environment),
  });
}

function checkedStandardPayload(value, { nowMs }) {
  exact(value, [
    'schema', 'leaseId', 'targetBindingSha256', 'planSha256', 'components',
    'playwrightVersion', 'chromeVersion', 'executablePath', 'proxyServer',
    'proxyTrustSpkiSha256Base64', 'environment', 'allowLoopbackHttp',
    'transportTimeoutMs', 'issuedAtMs', 'expiresAtMs', 'browserAuthority',
  ], 'worker bootstrap payload');
  if (value.schema !== 'apc-browser-kernel-worker-bootstrap-payload.v1'
    || value.allowLoopbackHttp !== false) {
    fail('browser_kernel_worker_bootstrap_invalid', 'standard worker bootstrap cannot admit loopback HTTP');
  }
  return checkedCommon(value, nowMs);
}

function checkedArmPayload(value, { nowMs }) {
  exact(value, [
    'schema', 'leaseId', 'targetBindingSha256', 'planSha256', 'components',
    'armReleaseSha256', 'proxyServer', 'proxyTrustSpkiSha256Base64', 'environment',
    'allowLoopbackHttp', 'transportTimeoutMs', 'issuedAtMs', 'expiresAtMs',
    'candidateOnly', 'grantsAuthority', 'browserAuthority',
  ], 'ARM worker bootstrap payload');
  if (value.schema !== 'apc-browser-kernel-arm-worker-bootstrap-payload.v2'
    || value.armReleaseSha256 !== BROWSER_KERNEL_ARM_RELEASE_SHA256
    || value.components?.browserBinarySha256 !== BROWSER_KERNEL_ARM_RELEASE.executable.sha256
    || value.allowLoopbackHttp !== false || value.candidateOnly !== true
    || value.grantsAuthority !== false || value.browserAuthority !== false) {
    fail('browser_kernel_worker_bootstrap_invalid', 'ARM worker bootstrap is widened or detached');
  }
  return checkedManifestPayload(value, nowMs);
}

function checkedGuardianPayload(value, { nowMs }) {
  exact(value, [
    'schema', 'leaseId', 'targetBindingSha256', 'planSha256', 'components',
    'guardianReleaseSha256', 'proxyServer', 'proxyTrustSpkiSha256Base64', 'environment',
    'allowLoopbackHttp', 'transportTimeoutMs', 'issuedAtMs', 'expiresAtMs',
    'candidateOnly', 'grantsAuthority', 'browserAuthority',
  ], 'guardian worker bootstrap payload');
  if (value.schema !== 'apc-browser-kernel-guardian-worker-bootstrap-payload.v3'
    || typeof value.allowLoopbackHttp !== 'boolean' || value.candidateOnly !== true
    || value.grantsAuthority !== false || value.browserAuthority !== false) {
    fail('browser_kernel_worker_bootstrap_invalid', 'guardian worker bootstrap is detached');
  }
  digest(value.guardianReleaseSha256, 'guardianReleaseSha256');
  return checkedManifestPayload(value, nowMs);
}

function checkedManifestPayload(value, nowMs) {
  let proxy;
  try { proxy = new URL(value.proxyServer); } catch {
    fail('browser_kernel_worker_bootstrap_shape_invalid', 'proxy server is invalid');
  }
  if (!UUID.test(value.leaseId ?? '')
    || !/^http:\/\/127\.0\.0\.1:\d{1,5}$/u.test(value.proxyServer)
    || proxy.protocol !== 'http:' || proxy.hostname !== '127.0.0.1'
    || !proxy.port || proxy.pathname !== '/' || proxy.search || proxy.hash
    || value.proxyTrustSpkiSha256Base64 !== null
      && !SPKI.test(value.proxyTrustSpkiSha256Base64 ?? '')
    || !Number.isSafeInteger(value.transportTimeoutMs)
    || value.transportTimeoutMs < 1_000 || value.transportTimeoutMs > 90_000
    || !Number.isSafeInteger(value.issuedAtMs) || !Number.isSafeInteger(value.expiresAtMs)
    || value.issuedAtMs > nowMs || value.expiresAtMs <= nowMs
    || value.expiresAtMs - value.issuedAtMs > 5 * 60_000) {
    fail('browser_kernel_worker_bootstrap_invalid', 'release worker bootstrap is detached, expired, or malformed');
  }
  return Object.freeze({
    ...value,
    targetBindingSha256: digest(value.targetBindingSha256, 'targetBindingSha256'),
    planSha256: digest(value.planSha256, 'planSha256'),
    components: checkedComponents(value.components),
    environment: checkedEnvironment(value.environment),
  });
}

function checkedR3Payload(value, { nowMs }) {
  exact(value, [
    'schema', 'leaseId', 'targetBindingSha256', 'planSha256',
    'nativeReservationSha256', 'components', 'playwrightVersion', 'chromeVersion',
    'executablePath', 'proxyServer', 'proxyTrustSpkiSha256Base64', 'environment',
    'targetOrigin', 'r3ProfileSha256', 'policySourceSha256',
    'workerEntrypointSourceSha256', 'allowLoopbackHttp',
    'credentialCapability', 'sessionCapability',
    'transportTimeoutMs', 'issuedAtMs', 'expiresAtMs', 'candidateOnly',
    'grantsAuthority', 'browserAuthority',
  ], 'R3 worker bootstrap payload');
  if (value.schema !== 'apc-browser-kernel-no-auth-read-r3-worker-bootstrap-payload.v1'
    || value.targetOrigin !== BROWSER_KERNEL_NO_AUTH_READ_R3_TARGET_ORIGIN
    || value.components?.contractSha256 !== BROWSER_KERNEL_NO_AUTH_READ_R3_CONTRACT_SHA256
    || value.components?.browserBinarySha256
      !== BROWSER_KERNEL_NO_AUTH_READ_R3_BROWSER_BINARY_SHA256
    || value.components?.controllerSha256 !== BROWSER_KERNEL_NO_AUTH_READ_R3_CONTROLLER_SHA256
    || value.environment?.profileSha256
      !== BROWSER_KERNEL_NO_AUTH_READ_R3_ENVIRONMENT_PROFILE_SHA256
    || value.environment?.locale !== 'en-US' || value.environment?.timezoneId !== 'UTC'
    || value.environment?.colorScheme !== 'no-preference'
    || value.environment?.reducedMotion !== 'no-preference'
    || value.executablePath !== '/opt/apc/browser-kernel/chrome-linux64/chrome'
    || value.proxyServer !== 'http://127.0.0.1:3128'
    || value.proxyTrustSpkiSha256Base64 !== null
    || value.r3ProfileSha256 !== BROWSER_KERNEL_NO_AUTH_READ_R3_PROFILE_SHA256
    || value.policySourceSha256 !== BROWSER_KERNEL_NO_AUTH_READ_R3_POLICY_SOURCE_SHA256
    || value.workerEntrypointSourceSha256
      !== BROWSER_KERNEL_NO_AUTH_READ_R3_ENTRYPOINT_SOURCE_SHA256
    || value.allowLoopbackHttp !== true || value.credentialCapability !== false
    || value.sessionCapability !== false || value.candidateOnly !== true
    || value.grantsAuthority !== false) {
    fail('browser_kernel_worker_bootstrap_invalid', 'R3 worker bootstrap is widened or detached');
  }
  return Object.freeze({
    ...checkedCommon(value, nowMs),
    nativeReservationSha256: digest(
      value.nativeReservationSha256, 'nativeReservationSha256',
    ),
  });
}

function envelope(payload, schema, domain) {
  const bootstrapSha256 = sha256(`${domain}\0${canonicalJson(payload)}`);
  const value = Object.freeze({ schema, payload, bootstrapSha256 });
  const bytes = Buffer.from(`${canonicalJson(value)}\n`, 'utf8');
  if (bytes.length > MAX_BOOTSTRAP_BYTES) {
    bytes.fill(0);
    fail('browser_kernel_worker_bootstrap_oversized', 'worker bootstrap exceeds its fixed bound');
  }
  return bytes;
}

export function createBrowserKernelWorkerBootstrap(payload, { nowMs = Date.now() } = {}) {
  return envelope(
    checkedStandardPayload(payload, { nowMs }),
    'apc-browser-kernel-worker-bootstrap.v1',
    'APC-BROWSER-KERNEL-WORKER-BOOTSTRAP-V1',
  );
}

export function createBrowserKernelNoAuthReadR3WorkerBootstrap(
  payload, { nowMs = Date.now() } = {},
) {
  return envelope(
    checkedR3Payload(payload, { nowMs }),
    'apc-browser-kernel-no-auth-read-r3-worker-bootstrap.v1',
    'APC-BROWSER-KERNEL-NO-AUTH-READ-R3-WORKER-BOOTSTRAP-V1',
  );
}

export function createBrowserKernelArmWorkerBootstrap(payload, { nowMs = Date.now() } = {}) {
  return envelope(
    checkedArmPayload(payload, { nowMs }),
    'apc-browser-kernel-arm-worker-bootstrap.v2',
    'APC-BROWSER-KERNEL-ARM-WORKER-BOOTSTRAP-V2',
  );
}

export function createBrowserKernelGuardianWorkerBootstrap(payload, { nowMs = Date.now() } = {}) {
  return envelope(checkedGuardianPayload(payload, { nowMs }),
    'apc-browser-kernel-guardian-worker-bootstrap.v3', 'APC-BROWSER-KERNEL-GUARDIAN-WORKER-BOOTSTRAP-V3');
}

function parseBootstrap(bytes, { nowMs }) {
  let value;
  try { value = JSON.parse(bytes.toString('utf8')); } catch {
    fail('browser_kernel_worker_bootstrap_invalid', 'worker bootstrap is not canonical JSON');
  }
  exact(value, ['schema', 'payload', 'bootstrapSha256'], 'worker bootstrap');
  const r3 = value.schema === 'apc-browser-kernel-no-auth-read-r3-worker-bootstrap.v1';
  const arm = value.schema === 'apc-browser-kernel-arm-worker-bootstrap.v2';
  const guardian = value.schema === 'apc-browser-kernel-guardian-worker-bootstrap.v3';
  if (!r3 && !arm && !guardian && value.schema !== 'apc-browser-kernel-worker-bootstrap.v1') {
    fail('browser_kernel_worker_bootstrap_invalid', 'worker bootstrap schema is invalid');
  }
  const payload = r3
    ? checkedR3Payload(value.payload, { nowMs })
    : arm ? checkedArmPayload(value.payload, { nowMs })
      : guardian ? checkedGuardianPayload(value.payload, { nowMs })
      : checkedStandardPayload(value.payload, { nowMs });
  const domain = r3
    ? 'APC-BROWSER-KERNEL-NO-AUTH-READ-R3-WORKER-BOOTSTRAP-V1'
    : arm ? 'APC-BROWSER-KERNEL-ARM-WORKER-BOOTSTRAP-V2'
      : guardian ? 'APC-BROWSER-KERNEL-GUARDIAN-WORKER-BOOTSTRAP-V3'
      : 'APC-BROWSER-KERNEL-WORKER-BOOTSTRAP-V1';
  const expected = sha256(`${domain}\0${canonicalJson(payload)}`);
  if (value.bootstrapSha256 !== expected || canonicalJson(value) !== bytes.toString('utf8')) {
    fail('browser_kernel_worker_bootstrap_invalid', 'worker bootstrap is noncanonical or detached');
  }
  return payload;
}

export async function readBrowserKernelWorkerBootstrap(stream, {
  clock = Date.now,
  resumeAfterRead = true,
} = {}) {
  if (!stream || typeof stream.on !== 'function' || typeof stream.pause !== 'function'
    || typeof stream.resume !== 'function' || typeof stream.unshift !== 'function'
    || typeof clock !== 'function' || typeof resumeAfterRead !== 'boolean') {
    fail('browser_kernel_worker_bootstrap_configuration_invalid', 'worker stream is invalid');
  }
  const chunks = [];
  let total = 0;
  const line = await new Promise((resolve, reject) => {
    const cleanup = () => {
      stream.off('data', onData);
      stream.off('end', onEnd);
      stream.off('error', onError);
    };
    const onError = () => { cleanup(); reject(new BrowserKernelWorkerProcessError(
      'browser_kernel_worker_bootstrap_unavailable', 'worker bootstrap stream failed',
    )); };
    const onEnd = () => { cleanup(); reject(new BrowserKernelWorkerProcessError(
      'browser_kernel_worker_bootstrap_unavailable', 'worker bootstrap stream ended',
    )); };
    const onData = chunk => {
      if (!Buffer.isBuffer(chunk)) chunk = Buffer.from(chunk);
      const newline = chunk.indexOf(0x0a);
      const consumed = newline === -1 ? chunk : chunk.subarray(0, newline);
      chunks.push(Buffer.from(consumed));
      total += consumed.length;
      if (total > MAX_BOOTSTRAP_BYTES) {
        cleanup(); stream.pause(); reject(new BrowserKernelWorkerProcessError(
          'browser_kernel_worker_bootstrap_oversized', 'worker bootstrap exceeds its fixed bound',
        ));
        return;
      }
      if (newline !== -1) {
        cleanup();
        stream.pause();
        const remainder = chunk.subarray(newline + 1);
        if (remainder.length > 0) stream.unshift(remainder);
        resolve(Buffer.concat(chunks, total));
      }
    };
    stream.pause();
    stream.on('data', onData);
    stream.once('end', onEnd);
    stream.once('error', onError);
    stream.resume();
  });
  try {
    return parseBootstrap(line, { nowMs: clock() });
  } finally {
    line.fill(0);
    chunks.forEach(chunk => chunk.fill(0));
    if (resumeAfterRead) stream.resume();
  }
}

export function browserKernelWorkerBootstrapEnvelopeVersion() {
  return 'r3-browser-kernel-worker-bootstrap-envelope-v1';
}
