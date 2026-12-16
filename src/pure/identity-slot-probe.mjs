// PROBE33 ([0094], [C021]): where an operation's identity sits, told by re-materializing its request program, never by
// sending anything. An argument is an identity slot when replacing it with a marker changes exactly one decoded path
// segment or query value, from the identity to the marker, and nothing about the authority. A pair is established when
// its slots bind each other at one address. This proves where the identity sits. It proves nothing about the write, so
// the outcome is a candidate, never confirmed. Pure: plain JSON in and out, no I/O, no clock.
export const IDENTITY_SLOT_RELATIONS = Object.freeze(['same', 'ancestor', 'descendant']);
export const IDENTITY_SLOT_BASES = Object.freeze(['application_predicate', 'identity_slot', 'fixed_address']);
export const IDENTITY_SLOT_REFUSALS = Object.freeze(['address_unrelated', 'address_sibling', 'write_no_slot', 'read_slot_unbound',
  'write_slot_unbound', 'no_slot', 'not_a_slot', 'pair_disagrees', 'program_unavailable']);
const FIXED_ADDRESS_METHODS = Object.freeze(['PUT', 'PATCH']);

const parsed = value => { try { return new URL(value); } catch { return null; } };
function decodedSegments(url) {
  try { return url.pathname.split('/').map(segment => decodeURIComponent(segment)); } catch { return null; }
}
const sameAuthority = (left, right) => left.protocol === right.protocol && left.username === right.username
  && left.password === right.password && left.hostname === right.hostname && left.port === right.port;

/** One program, two materializations: the slot the marker moved, or null when it moved anything else. */
export function identitySlotChange(original, changed, identity, marker) {
  if (original.fragmentStripped || changed.fragmentStripped) return null;
  const actual = parsed(original.url), moved = parsed(changed.url);
  if (!actual || !moved || !sameAuthority(actual, moved)) return null;
  const left = decodedSegments(actual), right = decodedSegments(moved);
  if (left && right && left.length === right.length && actual.search === moved.search) {
    const different = left.flatMap((segment, index) => (segment !== right[index] ? [index] : []));
    if (different.length === 1 && left[different[0]] === identity && right[different[0]] === marker) return { kind: 'path', index: different[0] };
  }
  if (actual.pathname !== moved.pathname) return null;
  const leftPairs = [...actual.searchParams.entries()], rightPairs = [...moved.searchParams.entries()];
  if (leftPairs.length !== rightPairs.length) return null;
  const changedAt = leftPairs.flatMap(([name, value], index) => (name !== rightPairs[index][0] || value !== rightPairs[index][1] ? [index] : []));
  if (changedAt.length !== 1) return null;
  const [name, value] = leftPairs[changedAt[0]];
  return rightPairs[changedAt[0]][0] === name && value === identity && rightPairs[changedAt[0]][1] === marker ? { kind: 'query', name } : null;
}

/** A marker no supplied value contains. It is compared locally and never leaves in a request. */
export function identitySlotMarker(values) {
  for (let index = 0; index <= 64; index += 1) {
    const marker = `apcslotmarker${index}x`;
    if (!values.some(value => value.includes(marker))) return marker;
  }
  return null;
}

function trimmedSegments(url) {
  const segments = decodedSegments(url);
  if (!segments) return null;
  const list = segments.slice(1);
  while (list.at(-1) === '') list.pop();
  return list;
}

/**
 * One operation's slot map from its base materialization and one per argument. `base` is {url, fragmentStripped};
 * `probes` is [{argument, identity, marker, request}]. An argument that moves nothing is not in the address; one that
 * moves more than one value, or moves a value it does not fill alone, is `moved` and the operation has no slot map.
 */
export function operationSlotMap({ base, probes }) {
  const address = parsed(base?.url);
  const segments = address ? trimmedSegments(address) : null;
  if (!segments || base.fragmentStripped) return null;
  const slots = [];
  const moved = [];
  for (const { argument, identity, marker, request } of probes) {
    if (request.url === base.url && request.fragmentStripped === base.fragmentStripped) continue;
    const slot = identitySlotChange(base, request, identity, marker);
    if (slot) slots.push({ argument, ...slot, ...(slot.kind === 'path' ? { index: slot.index - 1 } : {}) });
    else moved.push(argument);
  }
  const query = [...address.searchParams.entries()];
  return { segments, slots, moved, ...(query.length ? { query } : {}) };
}

function walk(write, read) {
  const writeAt = new Map(write.slots.filter(slot => slot.kind === 'path').map(slot => [slot.index, slot]));
  const readAt = new Map(read.slots.filter(slot => slot.kind === 'path').map(slot => [slot.index, slot]));
  const bindings = [];
  const shared = Math.min(write.segments.length, read.segments.length);
  for (let index = 0; index < shared; index += 1) {
    const left = writeAt.get(index), right = readAt.get(index);
    if (left && right) {
      if (left.argument !== right.argument) return { stop: 'pair_disagrees' };
      bindings.push({ kind: 'path', index, write: left.argument, read: right.argument });
    }
    else if (left || right || write.segments[index] !== read.segments[index]) {
      return { stop: bindings.length > 0 ? 'address_sibling' : 'address_unrelated' };
    }
  }
  return { bindings, shared, writeAt, readAt };
}

/**
 * Two slot maps at one address. `same`: the addresses agree. `descendant`: the write's address is a prefix of the read's,
 * the read's remainder literal. `ancestor`: the read's address is a prefix of the write's, the write's remainder literal
 * (an action on the resource the read names). Every write slot must bind a read slot and every read slot a write slot.
 * Answers {relation, bindings, basis} or {refused}.
 */
export function pairIdentitySlots({ write, read, method, predicate = false }) {
  if (!write || !read) return { refused: 'program_unavailable' };
  if (write.moved.length > 0 || read.moved.length > 0) return { refused: 'not_a_slot' };
  const walked = walk(write, read);
  if (walked.stop) return { refused: walked.stop };
  const { shared, writeAt, readAt } = walked;
  const bindings = [...walked.bindings];
  const relation = write.segments.length === read.segments.length ? 'same' : write.segments.length < read.segments.length ? 'descendant' : 'ancestor';
  for (let index = shared; index < read.segments.length; index += 1) if (readAt.has(index)) return { refused: write.slots.length === 0 ? 'write_no_slot' : 'read_slot_unbound' };
  for (let index = shared; index < write.segments.length; index += 1) if (writeAt.has(index)) return { refused: 'write_slot_unbound' };
  const writeQuery = new Map(write.slots.filter(slot => slot.kind === 'query').map(slot => [slot.name, slot]));
  const readQuery = new Map(read.slots.filter(slot => slot.kind === 'query').map(slot => [slot.name, slot]));
  const writeValues = new Map(write.query ?? []), readValues = new Map(read.query ?? []);
  // Repeated query names are ambiguous to servers; never collapse them into one identity.
  if (writeValues.size !== (write.query ?? []).length || readValues.size !== (read.query ?? []).length) return { refused: 'pair_disagrees' };
  for (const [name, slot] of writeQuery) {
    if (!readQuery.has(name)) return { refused: 'write_slot_unbound' };
    if (slot.argument !== readQuery.get(name).argument) return { refused: 'pair_disagrees' };
    bindings.push({ kind: 'query', name, write: slot.argument, read: readQuery.get(name).argument });
  }
  for (const name of readQuery.keys()) if (!writeQuery.has(name)) return { refused: write.slots.length === 0 ? 'write_no_slot' : 'read_slot_unbound' };
  if (writeValues.size !== readValues.size || [...writeValues].some(([name, value]) => !readValues.has(name)
    || (!writeQuery.has(name) && value !== readValues.get(name)))) return { refused: 'pair_disagrees' };
  if (bindings.length === 0) {
    if (relation === 'same' && FIXED_ADDRESS_METHODS.includes(method)) return { relation, bindings, basis: predicate ? 'application_predicate' : 'fixed_address' };
    return { refused: 'no_slot' };
  }
  return { relation, bindings, basis: predicate ? 'application_predicate' : 'identity_slot' };
}

/**
 * The pair re-materialized with one identity and one marker through its bindings ([0094]). `samples` holds, per binding in
 * order, the four requests {write, read, writeMarked, readMarked}. Established only when each program moved its own slot alone
 * and the two addresses still agree under the marker as they did under the identity.
 */
export function pairAddressesAgree({ relation, bindings, samples, identity, marker }) {
  if (bindings.length !== samples.length) return false;
  for (const [position, binding] of bindings.entries()) {
    const sample = samples[position];
    const left = identitySlotChange(sample.write, sample.writeMarked, identity, marker);
    const right = identitySlotChange(sample.read, sample.readMarked, identity, marker);
    if (!left || !right || left.kind !== binding.kind || right.kind !== binding.kind) return false;
    if (binding.kind === 'path' ? left.index !== binding.index + 1 || right.index !== binding.index + 1
      : left.name !== binding.name || right.name !== binding.name) return false;
    for (const [one, two] of [[sample.write, sample.read], [sample.writeMarked, sample.readMarked]]) {
      if (materializedRelation(one.url, two.url) !== relation || !materializedIdentitiesAgree(one.url, two.url, bindings)) return false;
    }
  }
  return true;
}

/** Compare actual bound identities and every query value, including literals, after requests have been built. */
export function materializedIdentitiesAgree(writeUrl, readUrl, bindings = []) {
  const write = parsed(writeUrl), read = parsed(readUrl);
  if (!write || !read || !sameAuthority(write, read)) return false;
  const leftQuery = [...write.searchParams], rightQuery = [...read.searchParams];
  const left = new Map(leftQuery), right = new Map(rightQuery);
  if (left.size !== leftQuery.length || right.size !== rightQuery.length || left.size !== right.size
    || [...left].some(([name, value]) => !right.has(name) || right.get(name) !== value)) return false;
  const writePath = trimmedSegments(write), readPath = trimmedSegments(read);
  if (!writePath || !readPath) return false;
  return bindings.every(binding => binding.write === binding.read && (binding.kind === 'path'
    ? Number.isInteger(binding.index) && binding.index >= 0 && binding.index < writePath.length && binding.index < readPath.length
      && writePath[binding.index] === readPath[binding.index]
    : binding.kind === 'query' && left.has(binding.name) && right.has(binding.name)));
}

/** The relation of two materialized addresses, or of two templates: origin and decoded path segments. */
export function materializedRelation(writeUrl, readUrl) {
  const write = parsed(writeUrl), read = parsed(readUrl);
  if (!write || !read || write.origin !== read.origin) return 'unrelated';
  const left = trimmedSegments(write), right = trimmedSegments(read);
  if (!left || !right) return 'unrelated';
  const shared = Math.min(left.length, right.length);
  for (let index = 0; index < shared; index += 1) if (left[index] !== right[index]) return 'unrelated';
  return left.length === right.length ? 'same' : left.length < right.length ? 'descendant' : 'ancestor';
}

function templatePath(template) {
  const list = template.replace(/^[A-Za-z][A-Za-z0-9+.-]*:\/\/[^/?#]*/u, '').split(/[?#]/u)[0].split('/').slice(1);
  while (list.at(-1) === '') list.pop();
  return list;
}
const placeholder = segment => segment.includes('{');
/**
 * Whether two address templates can pair at all, before any program is built: a placeholder matches anything, a literal only
 * itself. Answers null, or the refusal. A program costs a parse; this costs a string compare, and most pairs end here.
 */
export function templatesRefused(writeTemplate, readTemplate) {
  const write = templatePath(writeTemplate), read = templatePath(readTemplate);
  const shared = Math.min(write.length, read.length);
  let bound = false;
  for (let index = 0; index < shared; index += 1) {
    if (placeholder(write[index]) && placeholder(read[index])) { bound = true; continue; }
    if (placeholder(write[index]) || placeholder(read[index]) || write[index] !== read[index]) return bound ? 'address_sibling' : 'address_unrelated';
  }
  return null;
}

/** A materialized address is as deep as its template: an argument that climbs (`..`) makes it shallower, whatever else still agrees. */
export function addressKeepsDepth(url, template) {
  const address = parsed(url);
  const segments = address ? trimmedSegments(address) : null;
  return segments !== null && segments.length === templatePath(template).length;
}

const rank = candidate => [IDENTITY_SLOT_BASES.indexOf(candidate.basis) === 0 ? 0 : 1, IDENTITY_SLOT_RELATIONS.indexOf(candidate.relation), candidate.distance];
const compare = (left, right) => {
  for (const [index, value] of left.entries()) if (value !== right[index]) return value - right[index];
  return 0;
};
/** A chosen read must stop at the resource identity; fixed suffixes can be GET actions. */
export function candidateCanLead(candidate) {
  if (candidate.writeMethod === 'DELETE' || candidate.writeEffectClass === 'removal' || candidate.relation === 'descendant') return false;
  const write = parsed(candidate.writeTemplate), read = parsed(candidate.readTemplate);
  const writePath = write && trimmedSegments(write), readPath = read && trimmedSegments(read);
  if (!writePath || !readPath) return false;
  const word = (writePath.at(-1) ?? '').replace(/([a-z])([A-Z])/gu, '$1-$2');
  if (/(?:^|[^a-z])(?:delete|remove|destroy)$/iu.test(word)) return false;
  const bindings = candidate.bindings ?? [];
  const paths = bindings.filter(binding => binding.kind === 'path');
  if (paths.length) return paths.some(binding => binding.index === readPath.length - 1);
  return false;
}

/** One eligible leader per write, best first; a tie offers neither. Every candidate remains available to name explicitly. */
export function rankedCandidates(candidates) {
  const list = [...candidates].sort((left, right) => compare(rank(left), rank(right)));
  const eligible = list.filter(candidateCanLead);
  const tied = eligible.length > 1 && compare(rank(eligible[0]), rank(eligible[1])) === 0;
  return list.map(candidate => ({ ...candidate, leader: !tied && candidate === eligible[0] }));
}
