import { createHash } from 'node:crypto';
import { types } from 'node:util';

const SHA256 = /^[a-f0-9]{64}$/u;
const BASE64 = /^(?:[A-Za-z0-9+/]{4})*(?:[A-Za-z0-9+/]{2}==|[A-Za-z0-9+/]{3}=)?$/u;
const UINT = /^(?:0|[1-9][0-9]*)$/u;
const CAPABILITY = /^[0-9a-f]{16}$/u;
const MAX_SNAPSHOT_BYTES = 65_536;
const MAX_BASE64_CHARS = 4 * Math.ceil(MAX_SNAPSHOT_BYTES / 3);
const MAX_MEMBERS = 256;
const MAX_THREADS = 256;
const MAX_NAMESPACE_DEPTH = 32;
const MAX_STATUS_FIELDS = 14;
const UINT32_MAX = 4_294_967_295n;
const UINT64_MAX = 18_446_744_073_709_551_615n;
const PID_MAX = 2_147_483_647;
const ZERO_CAPABILITIES = '0000000000000000';
const SYS_ADMIN_CAPABILITIES = '0000000000200000';
const NUMERIC_TOKEN = Symbol('guardian-root-census-numeric-token');

const CENSUS_KEYS = Object.freeze([
  'schema', 'snapshotSha256', 'snapshotBase64', 'browserProcessCount',
  'threadCount', 'scopedThreadCount', 'pointInTime',
]);
const STATUS_KEYS = Object.freeze([
  'CapAmb', 'CapBnd', 'CapEff', 'CapInh', 'CapPrm', 'Gid', 'Groups',
  'NSpid', 'NoNewPrivs', 'Pid', 'PPid', 'Seccomp', 'Tgid', 'Uid',
].sort());

export class BrowserKernelGuardianRootCensusError extends Error {
  constructor(message = 'guardian root census is invalid') {
    super(message);
    this.name = 'BrowserKernelGuardianRootCensusError';
    this.code = 'browser_kernel_guardian_root_census_invalid';
  }
}

function fail() {
  throw new BrowserKernelGuardianRootCensusError();
}

function sameKeys(value, keys) {
  const actual = Object.keys(value).sort();
  return actual.length === keys.length && actual.every((key, index) => key === keys[index]);
}

function plainDataRecord(value, keys) {
  if (value === null || typeof value !== 'object' || types.isProxy(value)) fail();
  const prototype = Object.getPrototypeOf(value);
  const ownKeys = Reflect.ownKeys(value);
  if (prototype !== Object.prototype && prototype !== null || ownKeys.length !== keys.length
    || ownKeys.some(key => typeof key !== 'string') || !sameKeys(value, [...keys].sort())) fail();
  const descriptors = Object.getOwnPropertyDescriptors(value);
  const copy = Object.create(null);
  for (const key of keys) {
    const descriptor = descriptors[key];
    if (!descriptor || descriptor.enumerable !== true || !Object.hasOwn(descriptor, 'value')
      || descriptor.get || descriptor.set) fail();
    copy[key] = descriptor.value;
  }
  return copy;
}

function integer(value, minimum, maximum) {
  if (!Number.isSafeInteger(value) || Object.is(value, -0) || value < minimum || value > maximum) fail();
  return value;
}

function digest(value) {
  if (typeof value !== 'string' || !SHA256.test(value)) fail();
  return value;
}

function decimal(value, { nonzero = false, maximum = UINT64_MAX } = {}) {
  if (typeof value !== 'string' || value.length > 20 || !UINT.test(value)) fail();
  let parsed;
  try { parsed = BigInt(value); } catch { fail(); }
  if (parsed > maximum || nonzero && parsed === 0n) fail();
  return value;
}

function frozen(value) {
  if (Array.isArray(value)) {
    for (const child of value) frozen(child);
  } else if (value !== null && typeof value === 'object') {
    for (const child of Object.values(value)) frozen(child);
  }
  return Object.freeze(value);
}

/*
 * The Go side serializes the member snapshot with encoding/json.  Parsing it
 * ourselves prevents JSON.parse's duplicate-key acceptance and preserves
 * number spellings until the final byte-for-byte canonical comparison.
 */
function parseSnapshot(text) {
  let offset = 0;
  let nodes = 0;
  const maxNodes = 50_000;
  const whitespace = /[\u0009\u000a\u000d\u0020]/u;
  const skip = () => { while (offset < text.length && whitespace.test(text[offset])) offset += 1; };
  const syntax = () => fail();
  const string = () => {
    if (text[offset] !== '"') syntax();
    offset += 1;
    let output = '';
    while (offset < text.length) {
      const char = text[offset++];
      if (char === '"') return output;
      if (char === '\\') {
        const escape = text[offset++];
        if (escape === '"' || escape === '\\' || escape === '/') output += escape;
        else if (escape === 'b') output += '\b';
        else if (escape === 'f') output += '\f';
        else if (escape === 'n') output += '\n';
        else if (escape === 'r') output += '\r';
        else if (escape === 't') output += '\t';
        else if (escape === 'u') {
          const first = text.slice(offset, offset + 4);
          if (!/^[0-9a-fA-F]{4}$/u.test(first)) syntax();
          offset += 4;
          const firstCode = Number.parseInt(first, 16);
          if (firstCode >= 0xd800 && firstCode <= 0xdbff) {
            if (text.slice(offset, offset + 2) !== '\\u') syntax();
            const second = text.slice(offset + 2, offset + 6);
            if (!/^[0-9a-fA-F]{4}$/u.test(second)) syntax();
            const secondCode = Number.parseInt(second, 16);
            if (secondCode < 0xdc00 || secondCode > 0xdfff) syntax();
            output += String.fromCodePoint(0x10000 + ((firstCode - 0xd800) * 0x400) + secondCode - 0xdc00);
            offset += 6;
          } else if (firstCode >= 0xdc00 && firstCode <= 0xdfff) syntax();
          else output += String.fromCharCode(firstCode);
        } else syntax();
      } else {
        if (char < ' ' || char >= '\ud800' && char <= '\udfff') syntax();
        output += char;
      }
    }
    syntax();
  };
  const value = depth => {
    if (++nodes > maxNodes || depth > 128) fail();
    skip();
    const char = text[offset];
    if (char === '"') return string();
    if (char === '[') {
      offset += 1; skip();
      const out = [];
      if (text[offset] === ']') { offset += 1; return out; }
      for (;;) {
        out.push(value(depth + 1)); skip();
        if (text[offset] === ']') { offset += 1; return out; }
        if (text[offset++] !== ',') syntax();
      }
    }
    if (char === '{') {
      offset += 1; skip();
      const out = Object.create(null);
      const seen = new Set();
      if (text[offset] === '}') { offset += 1; return out; }
      for (;;) {
        skip();
        const key = string();
        if (seen.has(key)) syntax();
        seen.add(key); skip();
        if (text[offset++] !== ':') syntax();
        out[key] = value(depth + 1); skip();
        if (text[offset] === '}') { offset += 1; return out; }
        if (text[offset++] !== ',') syntax();
      }
    }
    if (text.startsWith('true', offset)) { offset += 4; return true; }
    if (text.startsWith('false', offset)) { offset += 5; return false; }
    if (text.startsWith('null', offset)) { offset += 4; return null; }
    const start = offset;
    while (offset < text.length && /[0-9eE+\-.]/u.test(text[offset])) offset += 1;
    const raw = text.slice(start, offset);
    if (!/^(?:0|[1-9][0-9]*)$/u.test(raw)) syntax();
    return Object.freeze({ [NUMERIC_TOKEN]: raw });
  };
  const result = value(0);
  skip();
  if (offset !== text.length) syntax();
  return result;
}

function numberValue(value, minimum, maximum) {
  if (value === null || typeof value !== 'object' || Object.keys(value).length !== 0
    || Object.getOwnPropertySymbols(value).length !== 1 || typeof value[NUMERIC_TOKEN] !== 'string'
    || !/^(?:0|[1-9][0-9]*)$/u.test(value[NUMERIC_TOKEN])) fail();
  const parsed = BigInt(value[NUMERIC_TOKEN]);
  if (parsed < BigInt(minimum) || parsed > BigInt(maximum)) fail();
  return Number(parsed);
}

function parsedObject(value, keys) {
  if (value === null || typeof value !== 'object' || Array.isArray(value) || !sameKeys(value, [...keys].sort())) fail();
  return value;
}

function parsedString(value) {
  if (typeof value !== 'string') fail();
  return value;
}

function identity(value, { process = false } = {}) {
  const keys = process ? ['pid', 'startTicks', 'parent'] : ['device', 'inode'];
  const input = parsedObject(value, keys);
  if (process) return Object.freeze({
    pid: numberValue(input.pid, 2, PID_MAX),
    startTicks: decimal(parsedString(input.startTicks), { nonzero: true }),
    parent: numberValue(input.parent, 1, PID_MAX),
  });
  return Object.freeze({
    device: decimal(parsedString(input.device), { nonzero: true }),
    inode: decimal(parsedString(input.inode), { nonzero: true }),
  });
}

function status(value, task, process) {
  const input = parsedObject(value, STATUS_KEYS);
  const out = Object.create(null);
  for (const key of STATUS_KEYS) out[key] = parsedString(input[key]);
  for (const key of ['CapInh', 'CapPrm', 'CapEff', 'CapBnd', 'CapAmb']) {
    if (!CAPABILITY.test(out[key])) fail();
  }
  const fields = (key, minimum, maximum) => {
    const values = out[key] === '' ? [] : out[key].split(' ');
    if (values.length < minimum || values.length > maximum || values.some(item => decimal(item, { maximum: UINT32_MAX }) !== item)) fail();
    return values;
  };
  for (const key of ['Uid', 'Gid']) {
    const values = fields(key, 4, 4);
    if (values.some(item => item !== '65532')) fail();
  }
  if (out.Groups !== '') fail();
  fields('NSpid', 1, 8);
  for (const key of ['NoNewPrivs', 'Seccomp']) fields(key, 1, 1);
  if (out.Pid !== String(task.pid) || out.PPid !== String(task.parent) || out.Tgid !== String(process.pid)) fail();
  return Object.freeze(out);
}

function sameIdentity(left, right) {
  return left.device === right.device && left.inode === right.inode;
}

function namespace(value) {
  const input = parsedObject(value, ['user', 'chain', 'uidMap', 'gidMap', 'setgroups', 'nonUserOwners']);
  const user = identity(input.user);
  const chainInput = parsedObject(input.chain, ['anchor', 'children']);
  const anchor = identity(chainInput.anchor);
  if (!Array.isArray(chainInput.children) || chainInput.children.length < 1
    || chainInput.children.length > MAX_NAMESPACE_DEPTH) fail();
  const seen = new Set([`${anchor.device}:${anchor.inode}`]);
  const children = chainInput.children.map(entry => {
    const child = parsedObject(entry, ['identity', 'ownerUID']);
    const childIdentity = identity(child.identity);
    if (numberValue(child.ownerUID, 0, UINT32_MAX) !== 65532) fail();
    const id = `${childIdentity.device}:${childIdentity.inode}`;
    if (seen.has(id)) fail();
    seen.add(id);
    return Object.freeze({ identity: childIdentity, ownerUID: 65532 });
  });
  if (!sameIdentity(user, children[0].identity)) fail();
  const map = value => {
    if (!Array.isArray(value) || value.length !== 1 || !Array.isArray(value[0]) || value[0].length !== 3) fail();
    const row = value[0].map(item => numberValue(item, 0, UINT32_MAX));
    if (row[0] !== 65532 || row[1] !== 65532 || row[2] !== 1) fail();
    return Object.freeze([Object.freeze(row)]);
  };
  const ownersInput = parsedObject(input.nonUserOwners, ['pid', 'mnt', 'net']);
  const owners = Object.freeze({ pid: identity(ownersInput.pid), mnt: identity(ownersInput.mnt), net: identity(ownersInput.net) });
  if (input.setgroups !== 'deny') fail();
  return Object.freeze({
    user, chain: Object.freeze({ anchor, children: Object.freeze(children) }),
    uidMap: map(input.uidMap), gidMap: map(input.gidMap), setgroups: 'deny', nonUserOwners: owners,
  });
}

function classFor(statusValue, namespaceValue, chromium) {
  if (statusValue.CapInh !== ZERO_CAPABILITIES || statusValue.CapAmb !== ZERO_CAPABILITIES) fail();
  if (statusValue.CapPrm === ZERO_CAPABILITIES && statusValue.CapEff === ZERO_CAPABILITIES) {
    if (namespaceValue !== undefined) fail();
    return 'zero-current-capabilities';
  }
  if (statusValue.CapPrm !== SYS_ADMIN_CAPABILITIES || statusValue.CapEff !== SYS_ADMIN_CAPABILITIES
    || statusValue.NoNewPrivs !== '1' || !['0', '1', '2'].includes(statusValue.Seccomp)
    || !chromium || namespaceValue === undefined) fail();
  return 'descendant-userns-sys-admin';
}

function member(value, priorPID, seenThreads, chromiumObject) {
  const input = parsedObject(value, ['identity', 'executable', 'threads']);
  const process = identity(input.identity, { process: true });
  if (process.pid <= priorPID || !Array.isArray(input.threads) || input.threads.length < 1
    || input.threads.length > MAX_THREADS) fail();
  const executableInput = parsedObject(input.executable, ['object', 'chromium']);
  if (typeof executableInput.chromium !== 'boolean') fail();
  const executable = Object.freeze({ object: identity(executableInput.object), chromium: executableInput.chromium });
  let expectedChromiumObject = chromiumObject;
  if (executable.chromium) {
    if (expectedChromiumObject !== null && !sameIdentity(expectedChromiumObject, executable.object)) fail();
    expectedChromiumObject ??= executable.object;
  }
  let priorTID = 0;
  let leader = false;
  const threads = input.threads.map(value => {
    const allowed = value !== null && typeof value === 'object' && !Array.isArray(value)
      && Object.hasOwn(value, 'namespace') ? ['identity', 'status', 'namespace', 'class'] : ['identity', 'status', 'class'];
    const thread = parsedObject(value, allowed);
    const task = identity(thread.identity, { process: true });
    if (task.pid <= priorTID || task.pid <= 1 || task.parent !== process.parent || seenThreads.has(task.pid)) fail();
    seenThreads.add(task.pid); priorTID = task.pid;
    const taskStatus = status(thread.status, task, process);
    const taskNamespace = Object.hasOwn(thread, 'namespace') ? namespace(thread.namespace) : undefined;
    const computed = classFor(taskStatus, taskNamespace, executable.chromium);
    if (thread.class !== computed) fail();
    if (task.pid === process.pid) {
      if (task.pid !== process.pid || task.parent !== process.parent || task.startTicks !== process.startTicks) fail();
      leader = true;
    }
    const result = { identity: task, status: taskStatus, class: computed };
    if (taskNamespace !== undefined) result.namespace = taskNamespace;
    return Object.freeze(result);
  });
  if (!leader) fail();
  return Object.freeze({ member: Object.freeze({ identity: process, executable, threads: Object.freeze(threads) }), chromiumObject: expectedChromiumObject });
}

function goString(value) {
  let output = '"';
  for (const char of value) {
    const code = char.codePointAt(0);
    if (char === '"') output += '\\"';
    else if (char === '\\') output += '\\\\';
    else if (char === '\b') output += '\\b';
    else if (char === '\f') output += '\\f';
    else if (char === '\n') output += '\\n';
    else if (char === '\r') output += '\\r';
    else if (char === '\t') output += '\\t';
    else if (code < 0x20) output += `\\u${code.toString(16).padStart(4, '0')}`;
    else if (char === '<') output += '\\u003c';
    else if (char === '>') output += '\\u003e';
    else if (char === '&') output += '\\u0026';
    else if (code === 0x2028) output += '\\u2028';
    else if (code === 0x2029) output += '\\u2029';
    else output += char;
  }
  return `${output}"`;
}

function goObject(entries) {
  return `{${entries.map(([key, value]) => `${goString(key)}:${value}`).join(',')}}`;
}

function goIdentity(value, process = false) {
  return process
    ? goObject([['pid', String(value.pid)], ['startTicks', goString(value.startTicks)], ['parent', String(value.parent)]])
    : goObject([['device', goString(value.device)], ['inode', goString(value.inode)]]);
}

function goNamespace(value) {
  const map = rows => `[${rows.map(row => `[${row.join(',')}]`).join(',')}]`;
  return goObject([
    ['user', goIdentity(value.user)],
    ['chain', goObject([['anchor', goIdentity(value.chain.anchor)], ['children', `[${value.chain.children.map(child => goObject([['identity', goIdentity(child.identity)], ['ownerUID', String(child.ownerUID)]])).join(',')}]`]])],
    ['uidMap', map(value.uidMap)], ['gidMap', map(value.gidMap)], ['setgroups', goString(value.setgroups)],
    ['nonUserOwners', goObject([['mnt', goIdentity(value.nonUserOwners.mnt)], ['net', goIdentity(value.nonUserOwners.net)], ['pid', goIdentity(value.nonUserOwners.pid)]])],
  ]);
}

function goStatus(value) {
  return goObject(STATUS_KEYS.map(key => [key, goString(value[key])]));
}

function goMember(value) {
  return goObject([
    ['identity', goIdentity(value.identity, true)],
    ['executable', goObject([['object', goIdentity(value.executable.object)], ['chromium', String(value.executable.chromium)]])],
    ['threads', `[${value.threads.map(thread => goObject([
      ['identity', goIdentity(thread.identity, true)], ['status', goStatus(thread.status)],
      ...(thread.namespace === undefined ? [] : [['namespace', goNamespace(thread.namespace)]]),
      ['class', goString(thread.class)],
    ])).join(',')}]`],
  ]);
}

/**
 * Parses a root-owned Go GuardianCensus result. This is a syntax-and-shape
 * validator only: it establishes no native producer, browser-parent binding,
 * containment, launch, or authority claim.
 */
export function validateBrowserKernelGuardianRootCensus(value) {
  if (arguments.length !== 1) fail();
  const root = plainDataRecord(value, CENSUS_KEYS);
  if (root.schema !== 'apc-browser-kernel-root-census.v1' || root.pointInTime !== true) fail();
  const snapshotSha256 = digest(root.snapshotSha256);
  if (typeof root.snapshotBase64 !== 'string' || root.snapshotBase64.length > MAX_BASE64_CHARS
    || !BASE64.test(root.snapshotBase64)) fail();
  const bytes = Buffer.from(root.snapshotBase64, 'base64');
  if (bytes.length < 2 || bytes.length > MAX_SNAPSHOT_BYTES || bytes.toString('base64') !== root.snapshotBase64
    || (bytes[0] === 0xef && bytes[1] === 0xbb && bytes[2] === 0xbf)) fail();
  const actualDigest = createHash('sha256').update('APC-BROWSER-KERNEL-ROOT-CENSUS-V1\0', 'utf8').update(bytes).digest('hex');
  if (actualDigest !== snapshotSha256) fail();
  let parsed;
  try { parsed = parseSnapshot(new TextDecoder('utf-8', { fatal: true }).decode(bytes)); } catch { fail(); }
  if (!Array.isArray(parsed) || parsed.length < 1 || parsed.length > MAX_MEMBERS) fail();
  const seenThreads = new Set();
  let priorPID = 0;
  let chromiumObject = null;
  const members = parsed.map(entry => {
    const result = member(entry, priorPID, seenThreads, chromiumObject);
    priorPID = result.member.identity.pid;
    chromiumObject = result.chromiumObject;
    return result.member;
  });
  if (chromiumObject === null || seenThreads.size > MAX_THREADS
    || members.some(entry => !entry.executable.chromium
      && sameIdentity(entry.executable.object, chromiumObject))) fail();
  const canonical = `[${members.map(goMember).join(',')}]`;
  if (!Buffer.from(canonical, 'utf8').equals(bytes)) fail();
  const browserProcessCount = integer(root.browserProcessCount, 1, MAX_MEMBERS);
  const threadCount = integer(root.threadCount, 1, MAX_THREADS);
  const scopedThreadCount = integer(root.scopedThreadCount, 0, MAX_THREADS);
  const calculatedScoped = members.flatMap(member => member.threads)
    .filter(thread => thread.class === 'descendant-userns-sys-admin').length;
  if (browserProcessCount !== members.length || threadCount !== seenThreads.size || scopedThreadCount !== calculatedScoped) fail();
  return frozen({
    snapshotSha256,
    browserProcessCount,
    threadCount,
    scopedThreadCount,
    members,
    pointInTime: true,
    candidateOnly: true,
    grantsAuthority: false,
  });
}

export function browserKernelGuardianRootCensusVersion() {
  return 'b1-browser-kernel-guardian-root-census-v1';
}
