import { createHash } from 'node:crypto';
import { isIP } from 'node:net';

import { canonicalJson } from './canonical-json.mjs';

const SHA256 = /^[a-f0-9]{64}$/u;
const EVIDENCE_RANK = new Map([
  ['observed', 0],
  ['derived', 1],
  ['guessed', 2],
  ['historical', 3],
]);
const HTTP_METHOD = /^[A-Z][A-Z0-9!#$%&'*+.^_`|~-]{0,31}$/u;
const LABEL = /^[a-zA-Z0-9][a-zA-Z0-9._:-]{0,127}$/u;
const MAX_INPUT_BYTES = 1_048_576;
const MAX_EVENTS = 10_000;
const MAX_CANDIDATES = 10_000;
const ADDRESS_CLASSES = new Set([
  'loopback', 'private', 'link_local', 'unspecified', 'multicast', 'reserved', 'documentation', 'ipv4_mapped_private',
]);

const candidateFlags = Object.freeze({
  candidateOnly: true,
  grantsAuthority: false,
  actionability: false,
  promotable: false,
  browserAuthority: false,
});

function digest(domain, value) {
  return createHash('sha256').update(domain).update(canonicalJson(value)).digest('hex');
}

function freeze(value) {
  if (value && typeof value === 'object' && !Object.isFrozen(value)) {
    for (const item of Object.values(value)) freeze(item);
    Object.freeze(value);
  }
  return value;
}

function fail(message) {
  throw new TypeError(`discovery candidate closure: ${message}`);
}

function hostileSafe(value, field) {
  try {
    canonicalJson(value, { maxDepth: 32, maxNodes: 100_000, maxBytes: MAX_INPUT_BYTES });
  } catch (error) {
    fail(`${field} is not hostile-safe (${error.code ?? 'invalid'})`);
  }
}

function exactRecord(value, keys, field) {
  hostileSafe(value, field);
  if (!value || typeof value !== 'object' || Array.isArray(value)
    || Object.getPrototypeOf(value) !== Object.prototype) fail(`${field} must be an exact plain record`);
  const actual = Object.keys(value).sort();
  const expected = [...keys].sort();
  if (actual.length !== expected.length || actual.some((key, index) => key !== expected[index])) {
    fail(`${field} has forbidden or missing fields`);
  }
  return value;
}

function denseArray(value, field, maximum = MAX_EVENTS) {
  hostileSafe(value, field);
  if (!Array.isArray(value) || Object.getPrototypeOf(value) !== Array.prototype
    || value.length > maximum || Object.keys(value).length !== value.length) fail(`${field} must be a bounded dense array`);
  return value;
}

function text(value, field, maximum = 512) {
  if (typeof value !== 'string' || value.length === 0 || Buffer.byteLength(value, 'utf8') > maximum) fail(`${field} is invalid`);
  return value;
}

function positive(value, field, maximum) {
  if (!Number.isSafeInteger(value) || value < 1 || value > maximum) fail(`${field} is invalid`);
  return value;
}

function normalizedOrigin(value, field) {
  const source = text(value, field, 512);
  let url;
  try {
    url = new URL(source);
  } catch {
    fail(`${field} is malformed`);
  }
  if (!['http:', 'https:'].includes(url.protocol) || url.username || url.password || url.pathname !== '/'
    || url.search || url.hash || url.href !== `${url.origin}/`) fail(`${field} is not one exact HTTP origin`);
  return url.origin;
}

function ipv4Classes(value) {
  if (isIP(value) !== 4) return null;
  const fields = value.split('.');
  if (fields.length !== 4 || fields.some(field => !/^(?:0|[1-9][0-9]{0,2})$/u.test(field))) return null;
  const octets = fields.map(Number);
  if (octets.some(octet => octet > 255)) return null;
  const [a, b, c] = octets;
  const classes = new Set();
  if (a === 0) classes.add('unspecified');
  if (a === 10 || (a === 172 && b >= 16 && b <= 31) || (a === 192 && b === 168)) classes.add('private');
  if (a === 127) classes.add('loopback');
  if (a === 169 && b === 254) classes.add('link_local');
  if (a >= 224 && a <= 239) classes.add('multicast');
  if (a >= 240 || (a === 100 && b >= 64 && b <= 127)
    || (a === 192 && b === 0 && c === 0) || (a === 192 && b === 88 && c === 99)
    || (a === 198 && (b === 18 || b === 19))) classes.add('reserved');
  if ((a === 192 && b === 0 && c === 2) || (a === 198 && b === 51 && c === 100)
    || (a === 203 && b === 0 && c === 113)) classes.add('documentation');
  return [...classes].sort();
}

function ipv6Classes(value) {
  const raw = value.toLowerCase();
  if (isIP(raw) !== 6 || raw.includes('%')) return null;
  const splitAt = raw.indexOf('::');
  const parseSide = side => {
    if (side === '') return [];
    const parts = side.split(':');
    const words = [];
    for (let index = 0; index < parts.length; index += 1) {
      const part = parts[index];
      if (part.includes('.')) {
        if (index !== parts.length - 1) return null;
        const octets = ipv4Classes(part);
        const fields = part.split('.').map(Number);
        if (octets === null || fields.length !== 4) return null;
        words.push((fields[0] * 256) + fields[1], (fields[2] * 256) + fields[3]);
      } else if (/^[0-9a-f]{1,4}$/u.test(part)) words.push(Number.parseInt(part, 16));
      else return null;
    }
    return words;
  };
  const left = parseSide(splitAt < 0 ? raw : raw.slice(0, splitAt));
  const right = parseSide(splitAt < 0 ? '' : raw.slice(splitAt + 2));
  if (left === null || right === null || left.length + right.length > 8 || (splitAt < 0 && left.length !== 8)) return null;
  const words = splitAt < 0 ? left : [...left, ...Array(8 - left.length - right.length).fill(0), ...right];
  const classes = new Set();
  if (words.every(word => word === 0)) classes.add('unspecified');
  if (words.slice(0, 7).every(word => word === 0) && words[7] === 1) classes.add('loopback');
  if ((words[0] & 0xfe00) === 0xfc00) classes.add('private');
  if ((words[0] & 0xffc0) === 0xfe80) classes.add('link_local');
  if ((words[0] & 0xff00) === 0xff00) classes.add('multicast');
  if (words[0] === 0x2001 && words[1] === 0x0db8) classes.add('documentation');
  if (words.slice(0, 5).every(word => word === 0) && words[5] === 0xffff) {
    const dotted = `${words[6] >> 8}.${words[6] & 255}.${words[7] >> 8}.${words[7] & 255}`;
    const mappedClasses = ipv4Classes(dotted);
    for (const item of mappedClasses) classes.add(item);
    if (mappedClasses.includes('private') || mappedClasses.includes('loopback') || mappedClasses.includes('link_local')
      || mappedClasses.includes('unspecified') || mappedClasses.includes('reserved') || mappedClasses.includes('documentation')) {
      classes.add('ipv4_mapped_private');
    }
  }
  return [...classes].sort();
}

function addressClasses(value, field) {
  const address = text(value, field, 128);
  const v4 = ipv4Classes(address);
  if (v4 !== null) return v4;
  const v6 = ipv6Classes(address);
  if (v6 === null) fail(`${field} is not an IP address`);
  return v6;
}

function locator(value, context, field) {
  const { allowedOrigins, witnesses } = context;
  const source = text(value, field, 4096);
  let url;
  try {
    url = new URL(source);
  } catch {
    return { ok: false, reason: 'malformed_locator' };
  }
  if (!['http:', 'https:'].includes(url.protocol) || url.username || url.password || url.hash) {
    return { ok: false, reason: 'malformed_locator' };
  }
  if (!allowedOrigins.has(url.origin)) return { ok: false, reason: 'out_of_scope_origin' };
  const hostname = url.hostname.replace(/^\[|\]$/gu, '');
  const v4 = ipv4Classes(hostname);
  const v6 = v4 === null ? ipv6Classes(hostname) : null;
  const classes = v4 ?? v6;
  if (classes !== null && classes.some(item => context.forbiddenAddressClasses.has(item))) return { ok: false, reason: 'forbidden_address' };
  if (classes === null) {
    const witness = witnesses.get(url.origin);
    if (!witness) return { ok: false, reason: 'resolution_witness_missing' };
    if (!witness.allowed) return { ok: false, reason: 'resolution_witness_forbidden_address' };
  }
  const queryKeys = [...new Set([...url.searchParams.keys()])].sort();
  return { ok: true, value: { origin: url.origin, path: url.pathname, queryKeys } };
}

function candidateId(scopeSha256, method, publicLocator) {
  return digest('APC-DISCOVERY-CANDIDATE-V1\0', { locator: publicLocator, method, scopeSha256 });
}

function compareCandidate(left, right) {
  return EVIDENCE_RANK.get(left.evidenceClass) - EVIDENCE_RANK.get(right.evidenceClass)
    || left.scopeDistance - right.scopeDistance || left.candidateId.localeCompare(right.candidateId);
}

function eventId(event) {
  return digest('APC-DISCOVERY-EVENT-V1\0', event);
}

function dropId(event) {
  return digest('APC-DISCOVERY-DROPPED-EVENT-V1\0', event);
}

function accumulator() {
  const values = new Map();
  return {
    add(reasonCode, id) {
      if (!values.has(reasonCode)) values.set(reasonCode, []);
      values.get(reasonCode).push(id);
    },
    output() {
      return [...values.entries()].sort(([left], [right]) => left.localeCompare(right)).map(([reasonCode, ids]) => ({
        reasonCode,
        count: ids.length,
        eventIdMultisetSha256: digest('APC-DISCOVERY-DROP-MULTISET-V1\0', [...ids].sort()),
      }));
    },
    count() { return [...values.values()].reduce((total, ids) => total + ids.length, 0); },
  };
}

function drop(item, dropped, reasonCode) {
  if (!item.dropped) {
    item.dropped = true;
    dropped.add(reasonCode, item.eventId);
  }
}

function parseRun(value) {
  exactRecord(value, ['schema', 'runId'], 'run');
  if (value.schema !== 'apc-discovery-run.v1' || typeof value.runId !== 'string' || !LABEL.test(value.runId)) fail('run schema is invalid');
  return { schema: value.schema, runId: value.runId };
}

function parseBudget(value) {
  exactRecord(value, ['schema', 'allowedOrigins', 'allowedMethods', 'forbiddenAddressClasses', 'maxCandidates', 'maxEvents', 'maxFrontier', 'maxParentsPerCandidate'], 'budget');
  if (value.schema !== 'apc-discovery-budget.v1') fail('budget schema is invalid');
  const origins = denseArray(value.allowedOrigins, 'budget.allowedOrigins', 256).map((item, index) => normalizedOrigin(item, `budget.allowedOrigins[${index}]`));
  const methods = denseArray(value.allowedMethods, 'budget.allowedMethods', 512).map((item, index) => text(item, `budget.allowedMethods[${index}]`, 32));
  const forbiddenAddressClasses = denseArray(value.forbiddenAddressClasses, 'budget.forbiddenAddressClasses', ADDRESS_CLASSES.size)
    .map((item, index) => text(item, `budget.forbiddenAddressClasses[${index}]`, 32));
  if (origins.length === 0 || methods.length === 0 || new Set(origins).size !== origins.length || origins.some((origin, index) => index > 0 && origins[index - 1] >= origin) || new Set(methods).size !== methods.length
    || !methods.every(method => HTTP_METHOD.test(method)) || methods.some((method, index) => index > 0 && methods[index - 1] >= method)
    || new Set(forbiddenAddressClasses).size !== forbiddenAddressClasses.length || !forbiddenAddressClasses.every(item => ADDRESS_CLASSES.has(item))
    || forbiddenAddressClasses.some((item, index) => index > 0 && forbiddenAddressClasses[index - 1] >= item)) fail('budget scope is invalid');
  return {
    schema: value.schema,
    allowedOrigins: origins,
    allowedMethods: methods,
    forbiddenAddressClasses,
    maxCandidates: positive(value.maxCandidates, 'budget.maxCandidates', MAX_CANDIDATES),
    maxEvents: positive(value.maxEvents, 'budget.maxEvents', MAX_EVENTS),
    maxFrontier: positive(value.maxFrontier, 'budget.maxFrontier', MAX_CANDIDATES),
    maxParentsPerCandidate: positive(value.maxParentsPerCandidate, 'budget.maxParentsPerCandidate', 128),
  };
}

function parseWitnesses(value, context) {
  const witnesses = new Map();
  for (const [index, witness] of denseArray(value, 'resolutionWitnesses', 256).entries()) {
    exactRecord(witness, ['schema', 'origin', 'addresses'], `resolutionWitnesses[${index}]`);
    if (witness.schema !== 'apc-discovery-resolution-witness.v1') fail(`resolutionWitnesses[${index}] schema is invalid`);
    const origin = normalizedOrigin(witness.origin, `resolutionWitnesses[${index}].origin`);
    if (!context.allowedOrigins.has(origin) || witnesses.has(origin)) fail(`resolutionWitnesses[${index}] origin is invalid`);
    const addresses = denseArray(witness.addresses, `resolutionWitnesses[${index}].addresses`, 32)
      .map((address, addressIndex) => ({ address, classes: addressClasses(address, `resolutionWitnesses[${index}].addresses[${addressIndex}]`) }));
    if (addresses.length === 0 || new Set(addresses.map(item => item.address)).size !== addresses.length) fail(`resolutionWitnesses[${index}] addresses are invalid`);
    witnesses.set(origin, { allowed: addresses.every(item => !item.classes.some(item => context.forbiddenAddressClasses.has(item))) });
  }
  return witnesses;
}

function parseCancellation(value) {
  exactRecord(value, ['cancelAfterEventId', 'schema'], 'cancellation');
  if (value.schema !== 'apc-discovery-cancellation.v1'
    || (value.cancelAfterEventId !== null && (typeof value.cancelAfterEventId !== 'string' || !SHA256.test(value.cancelAfterEventId)))) fail('cancellation schema is invalid');
  return value.cancelAfterEventId;
}

function parseEvent(value, context) {
  exactRecord(value, ['evidenceClass', 'locator', 'method', 'parent', 'producer', 'schema', 'scopeDistance'], 'event');
  if (value.schema !== 'apc-discovery-candidate-event.v1' || typeof value.producer !== 'string' || !LABEL.test(value.producer)
    || !EVIDENCE_RANK.has(value.evidenceClass) || !Number.isSafeInteger(value.scopeDistance) || value.scopeDistance < 0 || value.scopeDistance > 1024) {
    fail('event schema is invalid');
  }
  const method = text(value.method, 'event.method', 32);
  if (!HTTP_METHOD.test(method) || !context.allowedMethods.has(method)) return { ok: false, reason: 'forbidden_method' };
  const current = locator(value.locator, context, 'event.locator');
  if (!current.ok) return current;
  let parent = null;
  if (value.parent !== null) {
    exactRecord(value.parent, ['locator', 'method', 'schema'], 'event.parent');
    if (value.parent.schema !== 'apc-discovery-parent.v1') fail('event.parent schema is invalid');
    const parentMethod = text(value.parent.method, 'event.parent.method', 32);
    if (!HTTP_METHOD.test(parentMethod) || !context.allowedMethods.has(parentMethod)) return { ok: false, reason: 'invalid_parent' };
    const parentLocator = locator(value.parent.locator, context, 'event.parent.locator');
    if (!parentLocator.ok) return { ok: false, reason: 'invalid_parent' };
    parent = candidateId(context.scopeSha256, parentMethod, parentLocator.value);
  }
  const publicEvent = {
    evidenceClass: value.evidenceClass,
    locator: current.value,
    method,
    parent,
    producer: value.producer,
    scopeDistance: value.scopeDistance,
  };
  return { ok: true, eventId: eventId(publicEvent), publicEvent, candidateId: candidateId(context.scopeSha256, method, current.value) };
}

function edgeId(parentCandidateId, childCandidateId, supportEventId) {
  return digest('APC-DISCOVERY-EDGE-V1\0', { childCandidateId, parentCandidateId, supportEventId });
}

export function buildDiscoveryClosure(input = {}) {
  exactRecord(input, ['budget', 'cancellation', 'events', 'resolutionWitnesses', 'run'], 'input');
  const { run, budget, events, cancellation, resolutionWitnesses } = input;
  const checkedRun = parseRun(run);
  const checkedBudget = parseBudget(budget);
  const scopeSha256 = digest('APC-DISCOVERY-SCOPE-V1\0', {
    allowedOrigins: checkedBudget.allowedOrigins,
    allowedMethods: checkedBudget.allowedMethods,
    forbiddenAddressClasses: checkedBudget.forbiddenAddressClasses,
  });
  const budgetSha256 = digest('APC-DISCOVERY-BUDGET-V1\0', checkedBudget);
  const resolutionWitnessesSha256 = digest('APC-DISCOVERY-RESOLUTION-WITNESSES-V1\0', resolutionWitnesses);
  const context = {
    allowedOrigins: new Set(checkedBudget.allowedOrigins),
    allowedMethods: new Set(checkedBudget.allowedMethods),
    forbiddenAddressClasses: new Set(checkedBudget.forbiddenAddressClasses),
    scopeSha256,
    witnesses: null,
  };
  context.witnesses = parseWitnesses(resolutionWitnesses, context);
  const cancelAfterEventId = parseCancellation(cancellation);
  const dropped = accumulator();
  const parsed = [];
  const inputEventIds = [];
  for (const rawEvent of denseArray(events, 'events', MAX_EVENTS).slice()) {
    const fallbackId = dropId(rawEvent);
    try {
      const item = parseEvent(rawEvent, context);
      if (!item.ok) {
        inputEventIds.push(fallbackId);
        dropped.add(item.reason, fallbackId);
      } else {
        item.dropped = false;
        inputEventIds.push(item.eventId);
        parsed.push(item);
      }
    } catch {
      inputEventIds.push(fallbackId);
      dropped.add('invalid_event_schema', fallbackId);
    }
  }
  const inputEventMultisetSha256 = digest('APC-DISCOVERY-INPUT-EVENT-MULTISET-V1\0', inputEventIds.sort());
  const byEventId = new Map();
  for (const item of parsed) {
    if (!byEventId.has(item.eventId)) byEventId.set(item.eventId, []);
    byEventId.get(item.eventId).push(item);
  }
  const unique = [];
  for (const [id, occurrences] of [...byEventId.entries()].sort(([left], [right]) => left.localeCompare(right))) {
    unique.push(occurrences[0]);
    for (const duplicate of occurrences.slice(1)) drop(duplicate, dropped, 'duplicate_event');
  }
  for (const item of unique.slice(checkedBudget.maxEvents)) drop(item, dropped, 'event_limit');
  const budgeted = unique.slice(0, checkedBudget.maxEvents);
  const cancellationIndex = cancelAfterEventId === null ? -1 : budgeted.findIndex(item => item.eventId === cancelAfterEventId);
  if (cancelAfterEventId !== null && cancellationIndex < 0) fail('cancellation target is absent');
  const admitted = cancellationIndex < 0 ? budgeted : budgeted.slice(0, cancellationIndex + 1);
  if (cancellationIndex >= 0) {
    for (const item of budgeted.slice(cancellationIndex + 1)) drop(item, dropped, 'post_cancel');
  }
  const admittedCandidateIds = new Set(admitted.map(item => item.candidateId));
  for (const item of admitted) {
    if (item.publicEvent.parent !== null && !admittedCandidateIds.has(item.publicEvent.parent)) drop(item, dropped, 'invalid_parent');
  }
  const records = new Map();
  function recordFor(item) {
    if (!records.has(item.candidateId)) records.set(item.candidateId, {
      candidateId: item.candidateId,
      locator: item.publicEvent.locator,
      method: item.publicEvent.method,
      allSupport: [],
      edges: [],
      active: true,
    });
    return records.get(item.candidateId);
  }
  for (const item of admitted.filter(item => !item.dropped)) recordFor(item).allSupport.push(item);
  function summary(record) {
    const support = record.allSupport.filter(item => !item.dropped);
    if (support.length === 0) return null;
    return {
      ...record,
      support,
      evidenceClass: support.map(item => item.publicEvent.evidenceClass).sort((left, right) => EVIDENCE_RANK.get(left) - EVIDENCE_RANK.get(right))[0],
      scopeDistance: Math.min(...support.map(item => item.publicEvent.scopeDistance)),
    };
  }
  function dropRecord(record, reasonCode) {
    if (!record || !record.active) return;
    record.active = false;
    for (const support of record.allSupport) drop(support, dropped, reasonCode);
    for (const edge of record.edges) drop(edge.source, dropped, reasonCode);
  }
  const childEvents = new Map();
  const roots = new Set();
  for (const item of admitted.filter(item => !item.dropped)) {
    if (item.publicEvent.parent === null) roots.add(item.candidateId);
    else {
      if (!childEvents.has(item.publicEvent.parent)) childEvents.set(item.publicEvent.parent, []);
      childEvents.get(item.publicEvent.parent).push(item);
    }
  }
  for (const values of childEvents.values()) values.sort((left, right) => compareCandidate(summary(records.get(left.candidateId)), summary(records.get(right.candidateId))) || left.eventId.localeCompare(right.eventId));

  const selected = new Set();
  const queued = new Set();
  function enqueue(candidateId) {
    const record = records.get(candidateId);
    if (!record?.active || selected.has(candidateId) || queued.has(candidateId)) return;
    queued.add(candidateId);
    const ranked = [...queued].map(id => summary(records.get(id))).filter(Boolean).sort(compareCandidate);
    while (ranked.length > checkedBudget.maxFrontier) {
      const loser = ranked.pop();
      queued.delete(loser.candidateId);
      dropRecord(records.get(loser.candidateId), 'frontier_limit');
    }
  }
  for (const rootId of [...roots].map(id => summary(records.get(id))).filter(Boolean).sort(compareCandidate).map(record => record.candidateId)) enqueue(rootId);
  const directAncestors = new Map();
  const isAncestor = (ancestor, node) => {
    const pending = [...(directAncestors.get(node) ?? [])];
    const seen = new Set();
    while (pending.length > 0) {
      const current = pending.pop();
      if (current === ancestor) return true;
      if (seen.has(current)) continue;
      seen.add(current);
      pending.push(...(directAncestors.get(current) ?? []));
    }
    return false;
  };
  while (queued.size > 0) {
    const next = [...queued].map(id => summary(records.get(id))).filter(Boolean).sort(compareCandidate)[0];
    queued.delete(next.candidateId);
    if (!records.get(next.candidateId).active) continue;
    if (selected.size >= checkedBudget.maxCandidates) {
      dropRecord(records.get(next.candidateId), 'candidate_limit');
      continue;
    }
    selected.add(next.candidateId);
    for (const item of childEvents.get(next.candidateId) ?? []) {
      if (item.dropped) continue;
      const child = records.get(item.candidateId);
      if (!child?.active) continue;
      const cycle = isAncestor(item.candidateId, next.candidateId);
      const edge = { edgeId: edgeId(next.candidateId, item.candidateId, item.eventId), parentCandidateId: next.candidateId, supportEventId: item.eventId, cycle };
      if (child.edges.length < checkedBudget.maxParentsPerCandidate) child.edges.push({ ...edge, source: item });
      else {
        drop(item, dropped, 'parent_limit');
        continue;
      }
      if (cycle || selected.has(item.candidateId)) continue;
      if (!directAncestors.has(item.candidateId)) directAncestors.set(item.candidateId, new Set());
      directAncestors.get(item.candidateId).add(next.candidateId);
      enqueue(item.candidateId);
    }
  }
  for (const item of admitted) {
    if (!selected.has(item.candidateId) && !item.dropped) drop(item, dropped, 'unreachable');
  }
  for (const item of admitted) {
    if (!item.dropped && item.publicEvent.parent !== null && !selected.has(item.publicEvent.parent)) {
      drop(item, dropped, 'unreachable_parent');
    }
  }
  const candidates = [...selected].map(id => summary(records.get(id))).filter(Boolean).sort(compareCandidate).map(record => ({
    schema: 'apc-discovery-candidate.v1',
    candidateId: record.candidateId,
    locator: record.locator,
    method: record.method,
    evidenceClass: record.evidenceClass,
    scopeDistance: record.scopeDistance,
    supportEventIds: record.support.map(item => item.eventId).sort(),
    parentEdges: record.edges.filter(edge => !edge.source.dropped && selected.has(edge.parentCandidateId)).map(({ source, ...edge }) => edge).sort((left, right) => left.edgeId.localeCompare(right.edgeId)),
    ...candidateFlags,
  }));
  const outputDropped = dropped.output();
  const runReceiptCore = {
    schema: 'apc-discovery-run-receipt.v1',
    runId: checkedRun.runId,
    budgetSha256,
    scopeSha256,
    resolutionWitnessesSha256,
    inputEventMultisetSha256,
    runSha256: digest('APC-DISCOVERY-RUN-V1\0', { budgetSha256, inputEventMultisetSha256, resolutionWitnessesSha256, run: checkedRun, scopeSha256 }),
    ...candidateFlags,
  };
  const closureReceiptCore = {
    schema: 'apc-discovery-closure-receipt.v1',
    stopReason: cancellationIndex >= 0 ? 'cancelled' : 'exhausted',
    acceptedEventCount: candidates.reduce((total, candidate) => total + candidate.supportEventIds.length, 0),
    rejectedEventCount: dropped.count(),
    candidateCount: candidates.length,
    edgeCount: candidates.reduce((total, candidate) => total + candidate.parentEdges.length, 0),
    dropped: outputDropped,
    budgetSha256,
    scopeSha256,
    resolutionWitnessesSha256,
    inputEventMultisetSha256,
    ...candidateFlags,
  };
  const closureReceipt = { ...closureReceiptCore, closureSha256: digest('APC-DISCOVERY-CLOSURE-V1\0', { candidates, closureReceiptCore, runReceiptCore }) };
  return freeze({
    runReceipt: freeze(runReceiptCore),
    closureReceipt: freeze(closureReceipt),
    candidates: freeze(candidates),
    dropped: freeze(outputDropped),
  });
}
