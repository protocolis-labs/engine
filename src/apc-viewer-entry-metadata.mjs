// Owner-only metadata compare-and-set. The LOCAL viewer supplies this writer to the
// authenticated vault route. Each planned write is applied only after every comparison passes.
import { applyEntryExpiry, entryExpiry, sameExpiry, validExpiryChange } from './pure/entry-expiry.mjs';
import { CARD_EXPIRY, cardExpiryPart, cardExpiryWrites, parseCardExpiry, personalFieldChoices } from './apc-broker-personal.mjs';

export const ENTRY_METADATA_KINDS = Object.freeze(['tags', 'expiry', 'icon', 'colour', 'card-expiry']);

function invalid() {
  throw Object.assign(new Error('Invalid entry metadata.'), { status: 400, code: 'invalid_request' });
}
function conflict() {
  throw Object.assign(new Error('The entry metadata changed.'), { status: 409, code: 'metadata_conflict' });
}
function keys(value, names) {
  return value && typeof value === 'object' && !Array.isArray(value)
    && Object.keys(value).length === names.length && names.every(name => Object.hasOwn(value, name));
}
const same = (a, b) => JSON.stringify(a) === JSON.stringify(b);
const specifiedTags = tags => [...new Set(tags)].sort();
const reserved = tag => ['agent-managed', 'agent-generated'].includes(tag.toLowerCase());
const byName = (a, b) => a.name < b.name ? -1 : a.name > b.name ? 1 : 0;

function tags(value) {
  if (!Array.isArray(value) || value.length > 64 || value.some(t => typeof t !== 'string'
      || !t.length || t.length > 64 || t.trim() !== t || /[;,:\x00-\x1f]/u.test(t))) invalid();
  return specifiedTags(value);
}
function icon(value) {
  if (!Number.isInteger(value) || value < 0 || value > 68) invalid();
  return value;
}
function colour(value) {
  if (value === null) return null;
  if (typeof value !== 'string' || !/^#[a-f0-9]{6}$/iu.test(value)) invalid();
  return value.toUpperCase();
}
function parts(value) {
  if (!Array.isArray(value) || value.length > 3) invalid();
  const seen = new Set();
  return value.map(part => {
    if (!keys(part, ['name','value','protected']) || typeof part.name !== 'string' || !cardExpiryPart(part.name)
        || typeof part.value !== 'string' || typeof part.protected !== 'boolean' || seen.has(part.name)) invalid();
    seen.add(part.name);
    return { name: part.name, value: part.value, protected: part.protected };
  }).sort(byName);
}
function cardPlan(entry, change, hooks) {
  const type = (hooks.entryType() ?? '').trim().toLowerCase();
  // Match the editor's isPaymentCard / entryKind, including older untyped card entries.
  const labels = [...entry.fields.keys()];
  if (!(type === 'card' || (!type && labels.some(label =>
    /^(?:cc[- ]?(?:number|num)|card ?(?:number|no\.?|#)|credit ?card)$/iu.test(label.trim()))))) invalid();
  const before = parts(change.before), after = parts(change.after);
  const choices = personalFieldChoices('card', labels.map(label => ({ label })));
  const current = ['expiry month', 'expiry year', CARD_EXPIRY].flatMap(meaning => {
    const name = choices.get(meaning);
    if (name === undefined) return [];
    const cell = entry.fields.get(name);
    return [{ name, value: hooks.text(cell), protected: typeof cell !== 'string' }];
  }).sort(byName);
  // Reconstruct the editor's proposed month/year, then ask the shipping field
  // projection for the only permitted output labels, formats and clear semantics.
  const prior = new Map(before.map(part => [part.name, part]));
  const siblingProtected = before.some(part => part.protected);
  let writes;
  if (after.every(part => part.value === '')) {
    writes = new Map(before.map(part => [part.name,'']));
  } else {
    let month, year;
    for (const part of after) {
      const kind = cardExpiryPart(part.name);
      if (kind === 'month') month = part.value;
      else if (kind === 'year') year = part.value;
      else {
        const parsed = parseCardExpiry(part.value);
        if (!parsed) invalid();
        month ??= parsed[0];
        if (!year || year.length < parsed[1].length) year = parsed[1];
      }
    }
    if (!month || !year) invalid();
    // A two-digit split alongside a four-digit combined field can represent
    // another century. Prefer any explicit full year while verifying all parts.
    for (const part of after) {
      const kind = cardExpiryPart(part.name);
      const y = kind === 'year' ? part.value : kind === 'combined' ? parseCardExpiry(part.value)?.[1] : null;
      if (y?.length === 4) year = y;
    }
    writes = cardExpiryWrites(before.map(part => [part.name,part.value]), month + '/' + year);
    if (!writes) invalid();
  }
  const expected = [...writes].map(([name, value]) => ({
    name, value, protected: prior.get(name)?.protected ?? siblingProtected
  })).sort(byName);
  if (!same(after, expected)) invalid();
  if (same(current, after)) return null;
  if (!same(current, before)) conflict();
  if (after.some(part => !prior.has(part.name) && entry.fields.has(part.name))) invalid();
  return () => {
    for (const part of after) {
      if (!same(prior.get(part.name), part)) {
        entry.fields.set(part.name, part.protected ? hooks.protect(part.value) : part.value);
      }
    }
  };
}

function planChange(entry, change, hooks) {
  let current, before, after, write;
  switch (change.kind) {
    case 'tags': {
      before = tags(change.before); after = tags(change.after); current = specifiedTags(entry.tags);
      if (!same(before.filter(reserved), after.filter(reserved))) invalid();
      write = () => { entry.tags = [...entry.tags.filter(reserved), ...after.filter(t => !reserved(t))]; };
      break;
    }
    case 'expiry': {
      const { before, after } = change;
      if (!validExpiryChange(before, after)) invalid();
      const current = entryExpiry(entry);
      if (sameExpiry(current, after)) return null;
      if (!sameExpiry(current, before)) conflict();
      return () => applyEntryExpiry(entry, after);
    }
    case 'icon':
      before = icon(change.before); after = icon(change.after); current = entry.icon ?? 0;
      write = () => { entry.icon = after; };
      break;
    case 'colour': {
      if (!['background','foreground'].includes(change.component)) invalid();
      const key = change.component === 'background' ? 'bgColor' : 'fgColor';
      before = colour(change.before); after = colour(change.after); current = entry[key]?.toUpperCase() || null;
      write = () => { entry[key] = after ?? undefined; };
      break;
    }
    case 'card-expiry': return cardPlan(entry, change, hooks);
    default: invalid();
  }
  if (same(current, after)) return null;
  if (!same(current, before)) conflict();
  return write;
}

export function planEntryMetadata(metadata, entry, enabledKinds, hooks) {
  if (!keys(metadata, ['entry','changes']) || !Array.isArray(metadata.changes)
      || !metadata.changes.length || metadata.changes.length > ENTRY_METADATA_KINDS.length + 1) invalid();
  const seen = new Set(), writes = [];
  for (const [index, change] of metadata.changes.entries()) {
    try {
      if (!enabledKinds.includes(change?.kind) || !keys(change, change.kind === 'colour'
        ? ['kind','component','before','after'] : ['kind','before','after'])) invalid();
      const key = change.kind === 'colour' ? 'colour:' + change.component : change.kind;
      if (seen.has(key)) invalid();
      seen.add(key);
      const write = planChange(entry, change, hooks);
      if (write) writes.push(write);
    } catch (error) {
      if (error.status) error.metadataIndex = index;
      throw error;
    }
  }
  return writes;
}
