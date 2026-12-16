import { createHash } from 'node:crypto';
import { lookup as dnsLookup } from 'node:dns/promises';
import { constants as fsConstants } from 'node:fs';
import {
  lstat,
  open,
  realpath,
} from 'node:fs/promises';
import https from 'node:https';
import { isIP } from 'node:net';
import path from 'node:path';
import { performance } from 'node:perf_hooks';
import { fileURLToPath } from 'node:url';

import { readProxySettings } from './apc-settings.mjs';
import { loadProxyConfiguration, connectProxySocket, proxyBypasses } from './apc-proxy.mjs';
import { canonicalJson } from './canonical-json.mjs';
import {
  PORTABLE_PROTOCOL_PACKAGE_ID_PREFIX,
  PORTABLE_PROTOCOL_PACKAGE_MEDIA_TYPE,
  parseCanonicalPortableProtocolPackageEnvelope,
  portableProtocolPackageLimits,
  verifyPortableProtocolPackage,
} from './portable-protocol-package.mjs';

export const PORTABLE_PROTOCOL_REFERENCE_SCHEMA = 'apc-portable-protocol-reference.v1';
export const PORTABLE_PROTOCOL_RESOLUTION_SCHEMA = 'apc-portable-protocol-resolution.v0.2';

const PACKAGE_ID = /^apc_ppp_sha256:[a-f0-9]{64}$/u;
const KEY_ID = /^uwc-ed25519:[a-f0-9]{32}$/u;
const NAMESPACE = /^dns:[a-z0-9](?:[a-z0-9.-]{0,251}[a-z0-9])?$/u;
const SPECIAL_HOST_SUFFIXES = Object.freeze([
  '.home',
  '.internal',
  '.invalid',
  '.lan',
  '.local',
  '.localhost',
  '.test',
]);
const FIXED_USER_AGENT = 'APC-Portable-Protocol-Resolver/0.2';
const DEFAULT_MAX_HEADER_BYTES = 32 * 1024;
const DEFAULT_DEADLINE_MS = 15_000;
const DEFAULT_CONNECT_TIMEOUT_MS = 3_000;
const DEFAULT_HEADER_TIMEOUT_MS = 5_000;
const READ_CHUNK_BYTES = 64 * 1024;

const sha256 = value => createHash('sha256').update(value).digest('hex');

export class PortableProtocolResolverError extends Error {
  constructor(code, message, diagnostic = null) {
    super(message);
    this.name = 'PortableProtocolResolverError';
    this.code = code;
    if (diagnostic !== null) this.diagnostic = diagnostic;
  }
}

function fail(code, message, diagnostic = null) {
  throw new PortableProtocolResolverError(code, message, diagnostic);
}

function exactKeys(value, expected, field, code = 'ppp_reference_invalid') {
  let keys;
  try {
    keys = Object.keys(value ?? {}).sort();
  } catch {
    fail(code, `${field} has an invalid fixed shape`);
  }
  if (!value || typeof value !== 'object' || Array.isArray(value)
    || canonicalJson(keys) !== canonicalJson([...expected].sort())) {
    fail(code, `${field} has an invalid fixed shape`);
  }
}

function publicDnsHostname(hostname) {
  const labels = hostname.split('.');
  return hostname.length <= 253 && labels.length >= 2
    && labels.every(label => label.length >= 1 && label.length <= 63
      && /^[a-z0-9](?:[a-z0-9-]*[a-z0-9])?$/u.test(label))
    && !SPECIAL_HOST_SUFFIXES.some(suffix => hostname === suffix.slice(1)
      || hostname.endsWith(suffix));
}

function checkedHttpsUrl(value) {
  let target;
  try {
    target = new URL(value);
  } catch {
    fail('ppp_locator_invalid', 'HTTPS package locator is not a URL');
  }
  const hostname = target.hostname.toLowerCase().replace(/^\[|\]$/gu, '');
  if (target.protocol !== 'https:' || target.href !== value || target.username
    || target.password || target.search || target.hash || isIP(hostname) !== 0
    || !publicDnsHostname(hostname)) {
    fail(
      'ppp_locator_invalid',
      'HTTPS package locator must be one canonical public URL without userinfo, query, or fragment',
    );
  }
  return target;
}

function checkedFileUrl(value) {
  let target;
  try {
    target = new URL(value);
  } catch {
    fail('ppp_locator_invalid', 'file package locator is not a URL');
  }
  if (target.protocol !== 'file:' || target.href !== value || target.hostname !== ''
    || target.username || target.password || target.search || target.hash) {
    fail(
      'ppp_locator_invalid',
      'file package locator must be one canonical absolute local file URL',
    );
  }
  let filePath;
  try {
    filePath = fileURLToPath(target);
  } catch {
    fail('ppp_locator_invalid', 'file package locator cannot be converted to a path');
  }
  if (!path.isAbsolute(filePath)) {
    fail('ppp_locator_invalid', 'file package locator path must be absolute');
  }
  return { target, filePath };
}

export function validatePortableProtocolReference(reference) {
  exactKeys(reference, ['locator', 'mediaType', 'packageId', 'schema'], 'reference');
  exactKeys(reference.locator, ['kind', 'url'], 'reference.locator');
  if (reference.schema !== PORTABLE_PROTOCOL_REFERENCE_SCHEMA) {
    fail('ppp_reference_invalid', 'portable protocol reference schema is unsupported');
  }
  if (!PACKAGE_ID.test(reference.packageId ?? '')) {
    fail('ppp_id_invalid', 'portable protocol package ID must be one exact lowercase SHA-256 ID');
  }
  if (reference.mediaType !== PORTABLE_PROTOCOL_PACKAGE_MEDIA_TYPE) {
    fail('ppp_reference_invalid', 'portable protocol reference media type is unsupported');
  }
  if (reference.locator.kind === 'file') checkedFileUrl(reference.locator.url);
  else if (reference.locator.kind === 'https') checkedHttpsUrl(reference.locator.url);
  else fail('ppp_scheme_unsupported', 'portable protocol resolver supports file and HTTPS only');
  return JSON.parse(canonicalJson(reference));
}

function checkedPolicy(policy, locatorKind) {
  const value = policy ?? {};
  if (!value || typeof value !== 'object' || Array.isArray(value)) {
    fail('ppp_policy_invalid', 'portable protocol resolver policy is invalid');
  }
  let policyPrototype;
  try {
    policyPrototype = Object.getPrototypeOf(value);
  } catch {
    fail('ppp_policy_invalid', 'portable protocol resolver policy is unreadable');
  }
  if (policyPrototype !== Object.prototype && policyPrototype !== null) {
    fail('ppp_policy_invalid', 'portable protocol resolver policy must use own properties');
  }
  exactKeys(value, [
    'allowedFileRoots',
    'connectTimeoutMs',
    'deadlineMs',
    'forbiddenAuthorityKeyIds',
    'headerTimeoutMs',
    'maximumBytes',
    'maximumHeaderBytes',
    'namespaceTrust',
  ].filter(key => Object.hasOwn(value, key)), 'resolver policy', 'ppp_policy_invalid');
  const maximumBytes = value.maximumBytes ?? portableProtocolPackageLimits.maximumEnvelopeBytes;
  const maximumHeaderBytes = value.maximumHeaderBytes ?? DEFAULT_MAX_HEADER_BYTES;
  const deadlineMs = value.deadlineMs ?? DEFAULT_DEADLINE_MS;
  const connectTimeoutMs = value.connectTimeoutMs ?? DEFAULT_CONNECT_TIMEOUT_MS;
  const headerTimeoutMs = value.headerTimeoutMs ?? DEFAULT_HEADER_TIMEOUT_MS;
  if (!Number.isSafeInteger(maximumBytes) || maximumBytes < 1
    || maximumBytes > portableProtocolPackageLimits.maximumEnvelopeBytes
    || !Number.isSafeInteger(maximumHeaderBytes) || maximumHeaderBytes < 1
    || maximumHeaderBytes > DEFAULT_MAX_HEADER_BYTES
    || !Number.isSafeInteger(deadlineMs) || deadlineMs < 1 || deadlineMs > DEFAULT_DEADLINE_MS
    || !Number.isSafeInteger(connectTimeoutMs) || connectTimeoutMs < 1
    || connectTimeoutMs > DEFAULT_CONNECT_TIMEOUT_MS
    || !Number.isSafeInteger(headerTimeoutMs) || headerTimeoutMs < 1
    || headerTimeoutMs > DEFAULT_HEADER_TIMEOUT_MS) {
    fail('ppp_policy_invalid', 'portable protocol resolver resource policy exceeds the v0.2 bounds');
  }
  const rawNamespaceTrust = Object.hasOwn(value, 'namespaceTrust')
    ? value.namespaceTrust
    : undefined;
  let trustPrototype;
  try {
    trustPrototype = rawNamespaceTrust && typeof rawNamespaceTrust === 'object'
      ? Object.getPrototypeOf(rawNamespaceTrust)
      : undefined;
  } catch {
    fail('ppp_policy_invalid', 'resolver namespace trust mapping is unreadable');
  }
  if (!rawNamespaceTrust || typeof rawNamespaceTrust !== 'object'
    || Array.isArray(rawNamespaceTrust)
    || ![Object.prototype, null].includes(trustPrototype)) {
    fail('ppp_policy_invalid', 'resolver requires an explicit local namespace trust mapping');
  }
  const namespaceTrust = Object.create(null);
  let trustEntries;
  try {
    trustEntries = Object.entries(rawNamespaceTrust);
  } catch {
    fail('ppp_policy_invalid', 'resolver namespace trust mapping is unreadable');
  }
  if (trustEntries.length < 1) {
    fail('ppp_policy_invalid', 'resolver namespace trust mapping is empty');
  }
  for (const [namespace, rawKeys] of trustEntries) {
    if (!NAMESPACE.test(namespace) || !Array.isArray(rawKeys) || rawKeys.length < 1
      || rawKeys.some(key => !KEY_ID.test(key ?? ''))
      || new Set(rawKeys).size !== rawKeys.length) {
      fail('ppp_policy_invalid', 'resolver namespace trust contains an invalid binding');
    }
    namespaceTrust[namespace] = Object.freeze([...rawKeys]);
  }
  Object.freeze(namespaceTrust);
  const forbiddenAuthorityKeyIds = value.forbiddenAuthorityKeyIds ?? [];
  if (!Array.isArray(forbiddenAuthorityKeyIds)
    || forbiddenAuthorityKeyIds.some(key => !KEY_ID.test(key ?? ''))
    || new Set(forbiddenAuthorityKeyIds).size !== forbiddenAuthorityKeyIds.length) {
    fail('ppp_policy_invalid', 'forbidden authority key IDs must be an array');
  }
  const allowedFileRoots = value.allowedFileRoots ?? [];
  if (!Array.isArray(allowedFileRoots)
    || allowedFileRoots.some(root => typeof root !== 'string' || !path.isAbsolute(root))) {
    fail('ppp_policy_invalid', 'allowed file roots must be absolute paths');
  }
  if (locatorKind === 'file' && allowedFileRoots.length === 0) {
    fail('ppp_policy_invalid', 'file package resolution requires an explicit allowed root');
  }
  return Object.freeze({
    maximumBytes,
    maximumHeaderBytes,
    deadlineMs,
    connectTimeoutMs,
    headerTimeoutMs,
    namespaceTrust,
    forbiddenAuthorityKeyIds: Object.freeze([...forbiddenAuthorityKeyIds]),
    allowedFileRoots: Object.freeze([...allowedFileRoots]),
  });
}

function pathContained(root, target) {
  const relative = path.relative(root, target);
  return relative === '' || (!relative.startsWith(`..${path.sep}`) && relative !== '..'
    && !path.isAbsolute(relative));
}

function sameFileState(before, after) {
  return before.dev === after.dev && before.ino === after.ino && before.size === after.size
    && before.mtimeMs === after.mtimeMs && before.ctimeMs === after.ctimeMs;
}

function trustedDirectory(statValue) {
  const currentUid = typeof process.getuid === 'function' ? process.getuid() : null;
  return statValue.isDirectory() && (statValue.mode & 0o022) === 0
    && (currentUid === null || statValue.uid === currentUid);
}

function directoryState(statValue, directory) {
  return {
    directory,
    dev: statValue.dev,
    ino: statValue.ino,
    mode: statValue.mode,
    uid: statValue.uid,
    mtimeMs: statValue.mtimeMs,
    ctimeMs: statValue.ctimeMs,
  };
}

async function trustedDirectoryChain(root, targetFile) {
  const parent = path.dirname(targetFile);
  if (!pathContained(root, parent)) {
    fail('ppp_file_outside_root', 'package file parent is outside its allowed root', {
      phase: 'file-open', requestIssued: false, observedBytes: 0,
    });
  }
  const relative = path.relative(root, parent);
  const directories = [root];
  let cursor = root;
  for (const component of relative === '' ? [] : relative.split(path.sep)) {
    cursor = path.join(cursor, component);
    directories.push(cursor);
  }
  const states = [];
  for (const directory of directories) {
    let metadata;
    try {
      metadata = await lstat(directory);
    } catch {
      fail('ppp_file_changed', 'package parent directory became unavailable', {
        phase: 'file-open', requestIssued: false, observedBytes: 0,
      });
    }
    if (metadata.isSymbolicLink() || !trustedDirectory(metadata)) {
      fail(
        'ppp_file_parent_refused',
        'package parent directories must be same-user, non-shared, and symlink-free',
        { phase: 'file-open', requestIssued: false, observedBytes: 0 },
      );
    }
    states.push(directoryState(metadata, directory));
  }
  return states;
}

async function resolvedAllowedRoots(roots) {
  const resolved = [];
  for (const root of roots) {
    let rootPath;
    let rootStat;
    try {
      rootPath = await realpath(root);
      rootStat = await lstat(rootPath);
    } catch {
      fail('ppp_policy_invalid', 'an allowed file root is unavailable');
    }
    if (!trustedDirectory(rootStat)) {
      fail(
        'ppp_policy_invalid',
        'an allowed file root must be a same-user directory without group/other write access',
      );
    }
    resolved.push(rootPath);
  }
  return [...new Set(resolved)].sort();
}

async function readBoundedHandle(handle, maximumBytes) {
  const chunks = [];
  let total = 0;
  let position = 0;
  while (true) {
    const remainingProbe = maximumBytes - total + 1;
    const buffer = Buffer.allocUnsafe(Math.min(READ_CHUNK_BYTES, remainingProbe));
    const { bytesRead } = await handle.read(buffer, 0, buffer.length, position);
    if (bytesRead === 0) break;
    total += bytesRead;
    if (total > maximumBytes) {
      fail('ppp_byte_limit', 'file package exceeds the resolver byte bound', {
        phase: 'file-read', requestIssued: false, observedBytes: total,
      });
    }
    chunks.push(buffer.subarray(0, bytesRead));
    position += bytesRead;
  }
  return Buffer.concat(chunks, total);
}

async function readExactFile(locatorUrl, policy) {
  const { filePath } = checkedFileUrl(locatorUrl);
  const lexicalTarget = path.resolve(filePath);
  const lexicalRoots = policy.allowedFileRoots.map(root => path.resolve(root));
  if (!lexicalRoots.some(root => pathContained(root, lexicalTarget))) {
    fail('ppp_file_outside_root', 'package file is lexically outside every allowed root', {
      phase: 'file-open', requestIssued: false, observedBytes: 0,
    });
  }
  const roots = await resolvedAllowedRoots(policy.allowedFileRoots);
  let beforeLink;
  try {
    beforeLink = await lstat(filePath);
  } catch (error) {
    if (error?.code === 'ENOENT') {
      fail('ppp_file_not_found', 'exact package file is absent', {
        phase: 'file-open', requestIssued: false, observedBytes: 0,
      });
    }
    fail('ppp_file_read_failed', 'exact package file could not be inspected', {
      phase: 'file-open', requestIssued: false, observedBytes: 0,
    });
  }
  if (beforeLink.isSymbolicLink()) {
    fail('ppp_file_symlink_refused', 'final package file symlinks are refused', {
      phase: 'file-open', requestIssued: false, observedBytes: 0,
    });
  }
  let resolvedPath;
  try {
    resolvedPath = await realpath(filePath);
  } catch {
    fail('ppp_file_changed', 'package file changed during acquisition setup', {
      phase: 'file-open', requestIssued: false, observedBytes: 0,
    });
  }
  const selectedRoot = roots.find(root => pathContained(root, resolvedPath));
  if (!selectedRoot) {
    fail('ppp_file_outside_root', 'package file resolves outside every allowed root', {
      phase: 'file-open', requestIssued: false, observedBytes: 0,
    });
  }
  const beforeDirectories = await trustedDirectoryChain(selectedRoot, resolvedPath);

  let handle;
  try {
    handle = await open(
      resolvedPath,
      fsConstants.O_RDONLY | (fsConstants.O_NOFOLLOW ?? 0) | (fsConstants.O_CLOEXEC ?? 0),
    );
  } catch (error) {
    if (error?.code === 'ELOOP') {
      fail('ppp_file_symlink_refused', 'final package file symlinks are refused', {
        phase: 'file-open', requestIssued: false, observedBytes: 0,
      });
    }
    if (error?.code === 'ENOENT') {
      fail('ppp_file_not_found', 'exact package file is absent', {
        phase: 'file-open', requestIssued: false, observedBytes: 0,
      });
    }
    fail('ppp_file_read_failed', 'exact package file could not be opened', {
      phase: 'file-open', requestIssued: false, observedBytes: 0,
    });
  }

  try {
    const before = await handle.stat();
    if (!before.isFile()) {
      fail('ppp_file_not_regular', 'package locator must name a regular file', {
        phase: 'file-read', requestIssued: false, observedBytes: 0,
      });
    }
    if (before.dev !== beforeLink.dev || before.ino !== beforeLink.ino) {
      fail('ppp_file_changed', 'package file identity changed before acquisition', {
        phase: 'file-read', requestIssued: false, observedBytes: 0,
      });
    }
    if (before.size > policy.maximumBytes) {
      fail('ppp_byte_limit', 'file package exceeds the resolver byte bound', {
        phase: 'file-read', requestIssued: false, observedBytes: before.size,
      });
    }
    const bytes = await readBoundedHandle(handle, policy.maximumBytes);
    const after = await handle.stat();
    let resolvedAfter;
    try {
      resolvedAfter = await realpath(filePath);
    } catch {
      fail('ppp_file_changed', 'package file changed during acquisition', {
        phase: 'file-read', requestIssued: false, observedBytes: bytes.length,
      });
    }
    const afterDirectories = await trustedDirectoryChain(selectedRoot, resolvedPath);
    if (!sameFileState(before, after) || before.size !== bytes.length
      || resolvedAfter !== resolvedPath
      || canonicalJson(beforeDirectories) !== canonicalJson(afterDirectories)) {
      fail('ppp_file_changed', 'package file changed during acquisition', {
        phase: 'file-read', requestIssued: false, observedBytes: bytes.length,
      });
    }
    return {
      bytes,
      transport: {
        kind: 'file',
        requestCount: 0,
        redirectCount: 0,
        credentialMode: 'none',
        locatorDigest: `sha256:${sha256(locatorUrl)}`,
        resolvedPathDigest: `sha256:${sha256(resolvedPath)}`,
      },
    };
  } catch (error) {
    if (error instanceof PortableProtocolResolverError) throw error;
    fail('ppp_file_read_failed', 'exact package file could not be read', {
      phase: 'file-read', requestIssued: false, observedBytes: 0,
    });
  } finally {
    await handle.close().catch(() => {});
  }
}

function isPublicIpv4(address) {
  const octets = address.split('.').map(Number);
  if (octets.length !== 4
    || octets.some(value => !Number.isInteger(value) || value < 0 || value > 255)) return false;
  const [a, b, c] = octets;
  if (a === 0 || a === 10 || a === 127 || a >= 224) return false;
  if (a === 100 && b >= 64 && b <= 127) return false;
  if (a === 169 && b === 254) return false;
  if (a === 172 && b >= 16 && b <= 31) return false;
  if (a === 192 && b === 168) return false;
  if (a === 192 && b === 0 && (c === 0 || c === 2)) return false;
  if (a === 192 && b === 88 && c === 99) return false;
  if (a === 192 && b === 175 && c === 48) return false;
  if (a === 198 && (b === 18 || b === 19 || (b === 51 && c === 100))) return false;
  if (a === 203 && b === 0 && c === 113) return false;
  return true;
}

function ipv6Hextets(address) {
  if (typeof address !== 'string' || address.includes('%') || address.includes('.')) return null;
  const normalized = address.toLowerCase();
  if (!/^[a-f0-9:]+$/u.test(normalized) || normalized.split('::').length > 2) return null;
  const [leftText, rightText = null] = normalized.split('::');
  const left = leftText === '' ? [] : leftText.split(':');
  const right = rightText === null || rightText === '' ? [] : rightText.split(':');
  if ([...left, ...right].some(part => !/^[a-f0-9]{1,4}$/u.test(part))) return null;
  const missing = 8 - left.length - right.length;
  if ((rightText === null && missing !== 0) || (rightText !== null && missing < 1)) return null;
  const parts = [
    ...left,
    ...Array.from({ length: Math.max(0, missing) }, () => '0'),
    ...right,
  ];
  if (parts.length !== 8) return null;
  return parts.map(part => Number.parseInt(part, 16));
}

function isPublicIpv6(address) {
  const parts = ipv6Hextets(address);
  if (!parts) return false;
  const [first, second] = parts;
  if (first < 0x2000 || first > 0x3fff) return false;
  // Reject IANA special-purpose blocks inside the broad global-unicast range.
  if (first === 0x2001 && (second <= 0x01ff || second === 0x0db8)) return false;
  if (first === 0x2002) return false;
  if (first === 0x3fff && second < 0x1000) return false;
  return true;
}

function normalizedAddress(address) {
  const value = address.toLowerCase().split('%')[0];
  if (value.startsWith('::ffff:') && isIP(value.slice('::ffff:'.length)) === 4) {
    return value.slice('::ffff:'.length);
  }
  const parts = ipv6Hextets(value);
  return parts
    ? parts.map(part => part.toString(16).padStart(4, '0')).join(':')
    : value;
}

function checkedDnsRecords(records) {
  if (!Array.isArray(records) || records.length === 0) {
    fail('ppp_dns_answer_invalid', 'package locator DNS answer is empty or invalid', {
      phase: 'dns', requestIssued: false, observedBytes: 0,
    });
  }
  const normalized = [];
  for (const record of records) {
    const family = Number(record?.family);
    const address = typeof record?.address === 'string' ? record.address : '';
    if ((family !== 4 && family !== 6) || isIP(address) !== family
      || (family === 4 ? !isPublicIpv4(address) : !isPublicIpv6(address))) {
      fail('ppp_dns_address_refused', 'package locator DNS answer contains a non-public address', {
        phase: 'dns', requestIssued: false, observedBytes: 0,
      });
    }
    normalized.push({ address: normalizedAddress(address), family });
  }
  const deduplicated = [...new Map(normalized.map(record => [
    `${record.family}:${record.address}`, record,
  ])).values()];
  return deduplicated.sort((left, right) => left.family - right.family
    || left.address.localeCompare(right.address));
}

function remainingMs(startedAtMs, deadlineMs, now) {
  return Math.min(deadlineMs, Math.max(0, deadlineMs - (now() - startedAtMs)));
}

async function awaitWithinDeadline(promise, { startedAtMs, deadlineMs, now, phase }) {
  const remaining = remainingMs(startedAtMs, deadlineMs, now);
  if (remaining < 1) {
    fail('ppp_deadline_exceeded', 'portable protocol resolution deadline expired', {
      phase, requestIssued: false, observedBytes: 0,
    });
  }
  let timer;
  try {
    return await Promise.race([
      promise,
      new Promise((resolve, reject) => {
        timer = setTimeout(() => reject(new PortableProtocolResolverError(
          'ppp_deadline_exceeded',
          'portable protocol resolution deadline expired',
          { phase, requestIssued: false, observedBytes: 0 },
        )), remaining);
      }),
    ]);
  } finally {
    clearTimeout(timer);
  }
}

function responseHeaderBytes(response) {
  if (Array.isArray(response.rawHeaders)) {
    return response.rawHeaders.reduce(
      (sum, value) => sum + Buffer.byteLength(String(value), 'latin1') + 2,
      2,
    );
  }
  return Object.entries(response.headers ?? {}).reduce((sum, [name, raw]) => {
    const values = Array.isArray(raw) ? raw : [raw];
    return sum + values.reduce(
      (inner, value) => inner + Buffer.byteLength(name, 'latin1')
        + Buffer.byteLength(String(value), 'latin1') + 4,
      0,
    );
  }, 2);
}

function headerValue(headers, name) {
  const value = headers?.[name];
  if (Array.isArray(value)) return value.join(',');
  return value === undefined ? null : String(value);
}

function networkFailure(error, phase, observedBytes, requestIssued = true) {
  if (error instanceof PortableProtocolResolverError) return error;
  const code = ['HPE_HEADER_OVERFLOW', 'UND_ERR_HEADERS_OVERFLOW'].includes(error?.code)
    ? 'ppp_header_limit'
    : error?.code === 'ABORT_ERR' || error?.code === 'PPP_DEADLINE'
    ? 'ppp_deadline_exceeded'
    : String(error?.code ?? '').startsWith('ERR_TLS')
      || ['CERT_HAS_EXPIRED', 'DEPTH_ZERO_SELF_SIGNED_CERT', 'UNABLE_TO_VERIFY_LEAF_SIGNATURE']
        .includes(error?.code)
      ? 'ppp_tls_failed'
      : 'ppp_transport_unavailable';
  return new PortableProtocolResolverError(code, 'portable protocol HTTPS acquisition failed', {
    phase,
    requestIssued,
    observedBytes,
    transportCode: typeof error?.code === 'string' ? error.code : null,
  });
}

async function readExactHttps(locatorUrl, policy, dependencies) {
  const target = checkedHttpsUrl(locatorUrl);
  const egressProxy = Object.hasOwn(dependencies, 'egressProxy') ? dependencies.egressProxy : loadProxyConfiguration(readProxySettings());
  const lookupAll = dependencies.lookupAll ?? dnsLookup;
  const requestHttps = dependencies.requestHttps ?? https.request;
  const now = dependencies.now ?? (() => performance.now());
  if (typeof lookupAll !== 'function' || typeof requestHttps !== 'function'
    || typeof now !== 'function') {
    fail('ppp_policy_invalid', 'portable protocol resolver dependencies are invalid');
  }
  const startedAtMs = now();
  let rawRecords;
  try {
    rawRecords = await awaitWithinDeadline(
      Promise.resolve(lookupAll(target.hostname, { all: true, verbatim: true })),
      { startedAtMs, deadlineMs: policy.deadlineMs, now, phase: 'dns' },
    );
  } catch (error) {
    if (error instanceof PortableProtocolResolverError) throw error;
    fail('ppp_dns_failed', 'package locator DNS resolution failed', {
      phase: 'dns', requestIssued: false, observedBytes: 0,
      transportCode: typeof error?.code === 'string' ? error.code : null,
    });
  }
  const records = checkedDnsRecords(rawRecords);
  const admitted = new Set(records.map(record => normalizedAddress(record.address)));
  const expectedHostname = target.hostname.toLowerCase();
  const pinnedLookup = (hostname, options, callback) => {
    if (hostname.toLowerCase() !== expectedHostname) {
      callback(Object.assign(new Error('pinned hostname mismatch'), { code: 'PPP_PIN_MISMATCH' }));
      return;
    }
    const family = typeof options === 'number' ? options : Number(options?.family ?? 0);
    const candidates = family === 4 || family === 6
      ? records.filter(record => record.family === family)
      : records;
    if (candidates.length === 0) {
      callback(Object.assign(new Error('pinned address family unavailable'), {
        code: 'PPP_PIN_FAMILY_MISMATCH',
      }));
      return;
    }
    if (typeof options === 'object' && options?.all) callback(null, candidates);
    else callback(null, candidates[0].address, candidates[0].family);
  };

  const remaining = remainingMs(startedAtMs, policy.deadlineMs, now);
  if (remaining < 1) {
    fail('ppp_deadline_exceeded', 'portable protocol resolution deadline expired', {
      phase: 'https-request', requestIssued: false, observedBytes: 0,
    });
  }
  const controller = new AbortController();
  // Bind only sockets this connector established to an admitted numeric target.
  // A proxy socket's TCP peer is the proxy, never evidence of the site's address.
  const tunneledSockets = new WeakMap();
  const proxyAgent = egressProxy && !proxyBypasses(egressProxy, expectedHostname) ? new https.Agent() : null;
  if (proxyAgent) proxyAgent.createConnection = (options, callback) => {
    if (options.servername !== expectedHostname || options.host !== expectedHostname) {
      callback(Object.assign(new Error('pinned hostname mismatch'), { code: 'PPP_PIN_MISMATCH' })); return;
    }
    const record = records[0];
    connectProxySocket(egressProxy, { host: record.address, hostname: expectedHostname, family: record.family,
      port: Number(target.port || 443), timeoutMs: Math.min(policy.connectTimeoutMs, remaining), signal: controller.signal })
      .then(socket => {
        if (controller.signal.aborted) { socket.destroy(); return; }
        try {
          const secureSocket = https.Agent.prototype.createConnection.call(proxyAgent, { ...options, socket });
          tunneledSockets.set(secureSocket, record.address);
          callback(null, secureSocket);
        } catch (error) { socket.destroy(); callback(error); }
      }, callback);
  };
  let absoluteTimer;
  let observedBytes = 0;
  let request;
  let activePhase = 'https-connect';
  try {
    const acquisition = await new Promise((resolve, reject) => {
      let settled = false;
      const finish = (error, result = null) => {
        if (settled) return;
        settled = true;
        if (error) reject(error);
        else resolve(result);
      };
      absoluteTimer = setTimeout(() => {
        const error = Object.assign(new Error('absolute deadline exceeded'), {
          code: 'PPP_DEADLINE',
        });
        controller.abort(error);
        request?.destroy?.(error);
        finish(networkFailure(error, activePhase, observedBytes));
      }, remaining);

      const options = {
        method: 'GET',
        agent: proxyAgent ?? false,
        lookup: pinnedLookup,
        servername: target.hostname,
        minVersion: 'TLSv1.2',
        maxHeaderSize: policy.maximumHeaderBytes,
        signal: controller.signal,
        headers: {
          Accept: PORTABLE_PROTOCOL_PACKAGE_MEDIA_TYPE,
          'Accept-Encoding': 'identity',
          'User-Agent': FIXED_USER_AGENT,
        },
      };
      try {
        request = requestHttps(target, options, response => {
          activePhase = 'https-headers';
          const remoteAddress = normalizedAddress(response.socket?.remoteAddress ?? '');
          const tunnelAddress = proxyAgent ? tunneledSockets.get(response.socket) : null;
          if (proxyAgent ? !admitted.has(tunnelAddress) : !admitted.has(remoteAddress)) {
            response.destroy?.();
            finish(new PortableProtocolResolverError(
              'ppp_connected_address_mismatch',
              'connected package address is outside the pinned DNS answer set',
              { phase: 'https-headers', requestIssued: true, observedBytes: 0 },
            ));
            return;
          }
          const headerBytes = responseHeaderBytes(response);
          if (headerBytes > policy.maximumHeaderBytes) {
            response.destroy?.();
            finish(new PortableProtocolResolverError(
              'ppp_header_limit',
              'package response headers exceed the resolver bound',
              { phase: 'https-headers', requestIssued: true, observedBytes: 0, headerBytes },
            ));
            return;
          }
          const statusCode = Number(response.statusCode);
          if (statusCode >= 300 && statusCode <= 399) {
            response.destroy?.();
            request?.destroy?.();
            finish(new PortableProtocolResolverError(
              'ppp_redirect_refused',
              'package resolver refuses every redirect without a second request',
              { phase: 'https-headers', requestIssued: true, observedBytes: 0, statusCode },
            ));
            return;
          }
          if (statusCode === 404 || statusCode === 410) {
            response.destroy?.();
            request?.destroy?.();
            finish(new PortableProtocolResolverError(
              'ppp_http_not_found',
              'exact package is absent at the explicit HTTPS locator',
              { phase: 'https-headers', requestIssued: true, observedBytes: 0, statusCode },
            ));
            return;
          }
          if (statusCode !== 200) {
            response.destroy?.();
            request?.destroy?.();
            finish(new PortableProtocolResolverError(
              'ppp_http_status_refused',
              'package response status is not exactly 200',
              { phase: 'https-headers', requestIssued: true, observedBytes: 0, statusCode },
            ));
            return;
          }
          const mediaType = headerValue(response.headers, 'content-type');
          if (mediaType !== PORTABLE_PROTOCOL_PACKAGE_MEDIA_TYPE) {
            response.destroy?.();
            finish(new PortableProtocolResolverError(
              'ppp_media_type_mismatch',
              'package response media type does not match the exact reference',
              { phase: 'https-headers', requestIssued: true, observedBytes: 0 },
            ));
            return;
          }
          const encoding = headerValue(response.headers, 'content-encoding');
          if (encoding !== null && encoding.toLowerCase() !== 'identity') {
            response.destroy?.();
            finish(new PortableProtocolResolverError(
              'ppp_content_encoding_refused',
              'package response must use identity content encoding',
              { phase: 'https-headers', requestIssued: true, observedBytes: 0 },
            ));
            return;
          }
          const lengthValue = headerValue(response.headers, 'content-length');
          let declaredLength = null;
          if (lengthValue !== null) {
            if (!/^(?:0|[1-9][0-9]*)$/u.test(lengthValue)) {
              response.destroy?.();
              finish(new PortableProtocolResolverError(
                'ppp_header_invalid',
                'package response content length is invalid',
                { phase: 'https-headers', requestIssued: true, observedBytes: 0 },
              ));
              return;
            }
            declaredLength = Number(lengthValue);
            if (!Number.isSafeInteger(declaredLength) || declaredLength > policy.maximumBytes) {
              response.destroy?.();
              finish(new PortableProtocolResolverError(
                'ppp_byte_limit',
                'declared package length exceeds the resolver byte bound',
                { phase: 'https-headers', requestIssued: true, observedBytes: 0 },
              ));
              return;
            }
          }
          const chunks = [];
          activePhase = 'https-body';
          response.on('data', chunk => {
            if (settled) return;
            const bytes = Buffer.isBuffer(chunk) ? chunk : Buffer.from(chunk);
            observedBytes += bytes.length;
            if (observedBytes > policy.maximumBytes) {
              response.destroy?.();
              finish(new PortableProtocolResolverError(
                'ppp_byte_limit',
                'observed package bytes exceed the resolver bound',
                { phase: 'https-body', requestIssued: true, observedBytes },
              ));
              return;
            }
            chunks.push(bytes);
          });
          response.once('aborted', () => finish(new PortableProtocolResolverError(
            'ppp_transport_unavailable',
            'package response ended before completion',
            { phase: 'https-body', requestIssued: true, observedBytes },
          )));
          response.once('error', error => finish(networkFailure(
            error, 'https-body', observedBytes,
          )));
          response.once('end', () => {
            if (declaredLength !== null && declaredLength !== observedBytes) {
              finish(new PortableProtocolResolverError(
                'ppp_transport_unavailable',
                'package response length differs from its declaration',
                { phase: 'https-body', requestIssued: true, observedBytes },
              ));
              return;
            }
            finish(null, {
              bytes: Buffer.concat(chunks, observedBytes),
              transport: {
                kind: 'https',
                requestCount: 1,
                redirectCount: 0,
                credentialMode: 'none',
                locatorDigest: `sha256:${sha256(locatorUrl)}`,
                origin: target.origin,
                dnsAnswerCount: records.length,
                connectedAddressDigest: `sha256:${sha256(remoteAddress)}`,
                ...(proxyAgent ? { tunneledAddressDigest: `sha256:${sha256(tunnelAddress)}` } : {}),
                responseHeaderBytes: headerBytes,
              },
            });
          });
        });
      } catch (error) {
        finish(networkFailure(error, 'https-request', observedBytes));
        return;
      }
      request.once?.('error', error => finish(networkFailure(error, activePhase, observedBytes)));
      request.setTimeout?.(policy.headerTimeoutMs, () => {
        const error = Object.assign(new Error('header deadline exceeded'), {
          code: 'PPP_DEADLINE',
        });
        request.destroy?.(error);
        finish(networkFailure(error, activePhase, observedBytes));
      });
      request.on?.('socket', socket => {
        activePhase = 'https-connect';
        socket.setTimeout?.(policy.connectTimeoutMs);
        socket.once?.('secureConnect', () => {
          activePhase = 'https-headers';
          socket.setTimeout?.(policy.headerTimeoutMs);
        });
      });
      try {
        request.end();
      } catch (error) {
        finish(networkFailure(error, 'https-request', observedBytes));
      }
    });
    return acquisition;
  } finally {
    clearTimeout(absoluteTimer);
    if (proxyAgent) { controller.abort(); proxyAgent.destroy(); }
  }
}

function exactObservedId(bytes) {
  return `${PORTABLE_PROTOCOL_PACKAGE_ID_PREFIX}${sha256(bytes)}`;
}

function normalizedContentErrorCode(code) {
  if (typeof code !== 'string') return 'ppp_semantics_invalid';
  if (code.startsWith('portable_protocol_')) {
    return `ppp_${code.slice('portable_protocol_'.length)}`;
  }
  if (code === 'dsse_signature_untrusted') return 'ppp_signature_untrusted';
  if (code === 'dsse_signature_invalid' || code === 'dsse_encoding_invalid'
    || code === 'dsse_envelope_invalid') return 'ppp_signature_invalid';
  if (code === 'dsse_payload_noncanonical') return 'ppp_json_noncanonical';
  if (code === 'dsse_payload_invalid') return 'ppp_json_invalid';
  return 'ppp_semantics_invalid';
}

function verifiedResolution({ reference, acquisition, verifiedPackage }) {
  return {
    schema: PORTABLE_PROTOCOL_RESOLUTION_SCHEMA,
    status: 'resolved_unqualified',
    packageId: reference.packageId,
    observedEnvelopeSha256: `sha256:${sha256(acquisition.bytes)}`,
    observedBytes: acquisition.bytes.length,
    transport: acquisition.transport,
    verifiedPackage,
    publisherAuthority: false,
    artifactAuthority: false,
    currentnessQualified: false,
    localAuthorizationIssued: false,
    dispatchAuthority: false,
  };
}

export async function resolveExactPortableProtocolPackage(
  inputReference,
  inputPolicy = {},
  dependencies = {},
) {
  const reference = validatePortableProtocolReference(inputReference);
  const policy = checkedPolicy(inputPolicy, reference.locator.kind);
  let acquisition;
  if (reference.locator.kind === 'file') {
    const startedAtMs = performance.now();
    acquisition = await awaitWithinDeadline(
      readExactFile(reference.locator.url, policy),
      {
        startedAtMs,
        deadlineMs: policy.deadlineMs,
        now: () => performance.now(),
        phase: 'file-read',
      },
    );
  } else {
    acquisition = await readExactHttps(reference.locator.url, policy, dependencies);
  }
  const observedId = exactObservedId(acquisition.bytes);
  if (observedId !== reference.packageId) {
    fail('ppp_digest_mismatch', 'transport bytes do not match the exact requested package ID', {
      phase: 'content-address',
      requestIssued: acquisition.transport.requestCount === 1,
      observedBytes: acquisition.bytes.length,
      expectedPackageId: reference.packageId,
      observedPackageId: observedId,
    });
  }
  let envelope;
  try {
    envelope = parseCanonicalPortableProtocolPackageEnvelope(acquisition.bytes);
  } catch (error) {
    fail(normalizedContentErrorCode(error.code), error.message, {
      phase: 'canonical-envelope',
      requestIssued: acquisition.transport.requestCount === 1,
      observedBytes: acquisition.bytes.length,
      causeCode: error.code ?? null,
    });
  }
  let verifiedPackage;
  try {
    verifiedPackage = verifyPortableProtocolPackage({
      envelope,
      expectedPackageId: reference.packageId,
      namespaceTrust: policy.namespaceTrust,
      forbiddenAuthorityKeyIds: policy.forbiddenAuthorityKeyIds,
    });
  } catch (error) {
    fail(normalizedContentErrorCode(error.code), error.message, {
      phase: 'publisher-verification',
      requestIssued: acquisition.transport.requestCount === 1,
      observedBytes: acquisition.bytes.length,
      causeCode: error.code ?? null,
    });
  }
  return verifiedResolution({ reference, acquisition, verifiedPackage });
}

export const portableProtocolResolverLimits = Object.freeze({
  maximumEnvelopeBytes: portableProtocolPackageLimits.maximumEnvelopeBytes,
  maximumHeaderBytes: DEFAULT_MAX_HEADER_BYTES,
  maximumDeadlineMs: DEFAULT_DEADLINE_MS,
  maximumConnectTimeoutMs: DEFAULT_CONNECT_TIMEOUT_MS,
  maximumHeaderTimeoutMs: DEFAULT_HEADER_TIMEOUT_MS,
  maximumRequests: 1,
  maximumRedirects: 0,
});
