// ADDRSUGGEST01431 (the owner, 5 Dec 2026: "if there's already an address in the broker, suggest the freaking address ...
// Before I start typing, like put a drop down with suggested addresses ... anywhere that there's an address field").
// The saved addresses the person's own screens offer in an address field as soon as it is focused: the Protocolis app
// (apps/protocolis-ui .../util/address-suggestions.ts mirrors this file line for line; its parity test runs both on the
// rows' fixtures) and the terminal broker (src/apc-broker-tui.mjs). One function makes the list, one rule says which
// field is an address field and how a choice fills it. Pure: no vault, no I/O, nothing an agent reads; display only.
//
// The base sources are address items and the home and work address of every profile. The open vault UI also adds
// saved billing lines. These screens can include items hidden from the agent or locked to a site, when readable.
// A field is read by what it MEANS (personalFieldMeaning,
// so another tool's 'Address Line 1' or a browser autofill name counts), and only an address's PLACE is offered: line 1,
// line 2, city, state, postal code and country. A name, a company, a phone or an email is never part of a row.
import { personalEntryType, personalFieldChoices, personalFieldMeaning } from '../apc-broker-personal.mjs';
import { PROFILE_TYPE, profileDisplayName } from './profile-schema.mjs';
import { billingCountryOfSplit, splitBillingAddress } from './billing-address-split.mjs';

// The parts of a place, in the order one line reads them.
export const ADDRESS_PLACE_PARTS = Object.freeze(['address line 1', 'address line 2', 'city', 'state', 'postal code', 'country']);
// A profile holds two places, each as `<which> <part>` ('home city', 'work postal code').
export const PROFILE_ADDRESS_KINDS = Object.freeze(['home', 'work']);
// The list's last row, always, whatever is typed: it makes an address item from what the person typed.
export const NEW_ADDRESS_KEY = 'new';
export const NEW_ADDRESS_TITLE = 'New address…';
export const UNTITLED_ADDRESS = 'Untitled address';
// A source whose values the screen's own read refused (the terminal broker's read of a site-locked item): it is listed
// by its title alone, says so, and fills nothing. No value of it is read any other way.
export const SITE_LOCKED_SUMMARY = 'site-locked';
// An address an agent saved from a form that the person has not kept yet (broker.addressSave "ask": the vault's
// `pending` mark, its 'APC Pending' field): offered, and marked so (routing seat, round 2, F8).
export const AGENT_PENDING_NOTE = 'saved by agent, not kept yet';
// What typing is matched by (round 2, F4): the text trimmed, in Unicode's compatibility form (NFKC), in any case.
const fold = text => String(text).normalize('NFKC').toLowerCase();

const isObject = value => value !== null && typeof value === 'object';
// A field map as both screens hand it: label -> text, or a list of { label, value }.
function fieldPairs(fields) {
  if (Array.isArray(fields)) return fields.filter(row => isObject(row) && typeof row.label === 'string').map(row => [row.label, row.value]);
  return isObject(fields) ? Object.entries(fields) : [];
}
const savedText = value => (typeof value === 'string' ? value : typeof value === 'number' ? String(value) : '').trim();
// One line of display text: a saved line break becomes ", ", any other run of spaces one space.
const oneLineOf = text => String(text).split(/[\r\n]+/u).map(piece => piece.replace(/\s+/gu, ' ').trim().replace(/^,+|,+$/gu, '').trim())
  .filter(Boolean).join(', ');
// Two places are the same when every part is, in any case and spacing; an empty part is a missing one.
const sameKey = parts => ADDRESS_PLACE_PARTS.map(part => (parts[part] ?? '').normalize('NFC').toLowerCase().replace(/\s+/gu, ' ').trim())
  .join('\u0000');

// The one line a one-field address is filled with: line 1, line 2, city, "state postal code", country.
export function addressOneLine(parts) {
  const at = part => oneLineOf(isObject(parts) ? savedText(parts[part]) : '');
  return [at('address line 1'), at('address line 2'), at('city'), [at('state'), at('postal code')].filter(Boolean).join(' '), at('country')]
    .filter(Boolean).join(', ');
}

// An address item's place, read by meaning; a meaning two labels are tied for is read from neither (the filler's rule).
function itemPlace(fields) {
  const pairs = fieldPairs(fields);
  const values = new Map(pairs);
  const chosen = personalFieldChoices('address', pairs.map(([label]) => ({ label })));
  const parts = {};
  for (const part of ADDRESS_PLACE_PARTS) {
    const text = chosen.has(part) ? savedText(values.get(chosen.get(part))) : '';
    if (text) parts[part] = text;
  }
  return parts;
}
// Person-owned import planning only. The caller must publish the new entries and
// source markers together under the vault's existing write fence. Never route
// addresses or source ids through an agent reply, appearance state or log.
export function planCardBillingAddresses({ cards = [], entries = [], handledSourceIds = [], writable = false } = {}) {
  const result = { creates: [], handledSourceIds: [] };
  if (!writable || !Array.isArray(cards) || !Array.isArray(entries) || !Array.isArray(handledSourceIds)
    || entries.some(row => personalEntryType(row?.type) === 'address' && row.readRefused)) return result;
  const normalizedSplit = split => ({ ...split, country: billingCountryOfSplit(split) === 'US' ? 'United States' : 'Canada' });
  const seen = new Set();
  for (const entry of entries) {
    if (personalEntryType(entry?.type) !== 'address') continue;
    const parts = itemPlace(entry.fields);
    if (!parts['address line 1']) continue;
    const split = splitBillingAddress(addressOneLine(parts));
    seen.add(sameKey(split ? normalizedSplit(split) : parts));
  }
  const handled = new Set(handledSourceIds);
  for (const card of cards) {
    if (personalEntryType(card?.type) !== 'card' || card.pending || card.readRefused || card.readOnly
      || typeof card.id !== 'string' || !card.id || card.id.length > 256 || handled.has(card.id)) continue;
    const split = splitBillingAddress(card.billing);
    if (!split) continue;
    const parts = normalizedSplit(split), key = sameKey(parts);
    // Mark even if an equivalent address already exists. Forgetting an address
    // must not quietly make the next pass restore it from the same card.
    handled.add(card.id);
    result.handledSourceIds.push(card.id);
    if (seen.has(key)) continue;
    seen.add(key);
    result.creates.push({ title: 'Billing address', parts });
  }
  return result;
}

// A profile's home or work place, from its own labels.
function profilePlace(values, which) {
  const parts = {};
  for (const part of ADDRESS_PLACE_PARTS) {
    const label = `${which} ${part}`;
    const text = personalFieldMeaning(PROFILE_TYPE, label) === label ? savedText(values.get(label)) : '';
    if (text) parts[part] = text;
  }
  return parts;
}
const titleOf = (title, fallback) => oneLineOf(savedText(title)) || fallback;

// The rows an address field offers: `entries` are the vault's items ({ title, type,
// fields }; only address items are read), `profiles` the person records ({ title, fields }). Each row is { key, title,
// summary, oneLine, parts }: `parts` is the place by meaning, `oneLine` the place as one line, `summary` that line and,
// when the same place is saved more than once, "also saved as <other titles>" (one row per place). Address items come
// first in the order given without `billing`. With `billing` the open vault UI lists home, work, billing, kept addresses,
// then pending addresses. Typing (`query`) keeps the rows whose title, summary,
// one line or a part holds the text, in any case. The last row is always { key: 'new', title: 'New address…' }.
// A source marked `readRefused: true` (its screen's read refused it) is one row { key, title, summary: 'site-locked',
// locked: true }, with no one line and no parts. An item marked `pending: true` (saved by an agent, not kept yet) says so
// in its summary and carries `pending: true`; a place saved once kept is not marked. The typed text is trimmed and
// matched in NFKC, in any case.
// Billing is supplied only by the open vault UI. Omitting it preserves the terminal broker's list.
export function addressSuggestionRows({ entries, profiles, billing, query } = {}) {
  const sources = [];
  const ownerList = Array.isArray(billing);
  (Array.isArray(entries) ? entries : []).forEach((entry, index) => {
    if (!isObject(entry) || personalEntryType(entry.type) !== 'address') return;
    const title = titleOf(entry.title, UNTITLED_ADDRESS);
    const pending = entry.pending === true;
    sources.push(entry.readRefused === true ? { key: `address:${index}`, title, locked: true, pending }
      : { key: `address:${index}`, title, parts: itemPlace(entry.fields), pending });
  });
  (Array.isArray(profiles) ? profiles : []).forEach((profile, index) => {
    if (!isObject(profile)) return;
    if (profile.readRefused === true) {
      sources.push({ key: `profile:${index}`, title: `${titleOf(profile.title, 'Profile')} (home and work)`, locked: true });
      return;
    }
    const values = new Map(fieldPairs(profile.fields));
    const name = titleOf(profileDisplayName(savedText(profile.title), label => savedText(values.get(label))), 'Profile');
    for (const which of PROFILE_ADDRESS_KINDS) {
      sources.push({ key: `profile:${index}:${which}`, title: ownerList ? `${which === 'home' ? 'Home' : 'Work'} · ${name}` : `${name} (${which})`,
        parts: profilePlace(values, which) });
    }
  });
  if (ownerList) {
    billing.forEach((entry, index) => {
      if (!isObject(entry)) return;
      const line = savedText(entry.line);
      if (!line) return;
      const title = titleOf(entry.title, entry.type === 'bank-account' ? 'Bank account' : 'Card');
      sources.push({ key: `billing:${index}`, title: `Billing address of ${title}`, parts: splitBillingAddress(line),
        oneLine: oneLineOf(line), billing: { index, title } });
    });
    const rank = source => source.key.endsWith(':home') ? 0 : source.key.startsWith('profile:') ? 1
      : source.billing ? 2 : source.pending ? 4 : 3;
    sources.sort((a, b) => rank(a) - rank(b));
  }
  const rows = [];
  const byPlace = new Map();
  for (const source of sources) {
    if (source.locked) {
      rows.push({ key: source.key, title: source.title, locked: true, pending: source.pending === true });
      continue;
    }
    if (!source.oneLine && Object.keys(source.parts ?? {}).length === 0) continue;
    const place = source.parts ? sameKey(source.parts) : `billing\u0000${fold(source.oneLine)}`;
    const first = byPlace.get(place);
    if (first) {
      if (source.title !== first.title && !first.also.includes(source.title)) first.also.push(source.title);
      first.pending = first.pending && source.pending === true;
      if (source.billing) first.billing.push(source.billing);
      continue;
    }
    const row = { key: source.key, title: source.title, oneLine: source.oneLine ?? addressOneLine(source.parts), parts: source.parts, also: [],
      pending: source.pending === true, billing: source.billing ? [source.billing] : [] };
    byPlace.set(place, row);
    rows.push(row);
  }
  const marked = (summary, pending) => (pending ? `${summary} · ${AGENT_PENDING_NOTE}` : summary);
  const listed = rows.map(({ key, title, oneLine, parts, also, locked, pending, billing }) => ({
    ...(locked ? { key, title, summary: marked(SITE_LOCKED_SUMMARY, pending), locked: true } : {
      key, title: key.startsWith('billing:') && billing.length > 1 ? `${title}, and ${billing.length - 1} more` : title,
      summary: marked(also.length ? `${oneLine} · also saved as ${also.join(', ')}` : oneLine, pending), oneLine,
      ...(parts ? { parts: { ...parts } } : {}), ...(billing.length ? { billing } : {}),
    }),
    ...(pending ? { pending: true } : {}),
  }));
  return filterAddressSuggestionRows([...listed, { key: NEW_ADDRESS_KEY, title: NEW_ADDRESS_TITLE }], query);
}

function filterAddressSuggestionRows(rows, query) {
  const typed = fold(String(query ?? '').trim());
  if (!typed) return rows;
  return rows.filter(row => row.key === NEW_ADDRESS_KEY || [row.title, row.summary, row.oneLine ?? '', ...Object.values(row.parts ?? {})]
    .some(text => fold(text).includes(typed)));
}

// Whether a field the person names reads as a whole postal address ('Address', 'Billing address', 'Mailing address'):
// the word "address", without a word that makes it another kind of address (an email, a website, a network, a wallet)
// and without being one part of an address ('Address line 1', 'Address 2'), nor a secret kept about one ('Address PIN',
// 'Address verification code': round 2, F7). The one rule both screens use for a custom field of any entry, logins too.
const NOT_A_PLACE = new Set(['email', 'e', 'mail', 'ip', 'ipv4', 'ipv6', 'mac', 'web', 'website', 'url', 'site', 'domain', 'host', 'server',
  'network', 'wallet', 'bitcoin', 'btc', 'eth', 'ethereum', 'crypto', 'deposit', 'withdrawal', 'receiving', 'payout', 'public', 'contract',
  'token', 'node', 'ens', 'lightning', 'onion', 'smtp', 'imap', 'pop', 'pop3', 'dns', 'gateway', 'proxy', 'reply', 'book', 'memory', 'hex',
  'key', 'line', 'pin', 'password', 'passcode', 'passphrase', 'pwd', 'code', 'secret', 'verification', 'otp', 'cvv', 'cvc', 'csc',
  'security']);
export function isAddressFieldLabel(label) {
  if (typeof label !== 'string') return false;
  const words = label.toLowerCase().replace(/[^\p{L}\p{N}]+/gu, ' ').trim().split(' ').filter(Boolean);
  const at = words.indexOf('address');
  if (at < 0 || words.some(word => NOT_A_PLACE.has(word))) return false;
  return !/^\d+$/u.test(words[at + 1] ?? '');
}

// The place part a saved address item's label means ('Address Line 1' -> 'address line 1'), or null.
export function addressPlacePart(label) {
  const part = personalFieldMeaning('address', label);
  return ADDRESS_PLACE_PARTS.includes(part) ? part : null;
}

// How an address field takes a chosen row, or null when the field is no address field:
//   { fill: 'line' }                       one field holds the whole address (a card's or bank's billing address, a
//                                          custom field read as an address): it takes the row's one line;
//   { fill: 'parts', part, profile? }      the field is one part of a place (an address item's own fields, a profile's
//                                          home or work address): every part is filled, each into its own field.
export function addressFieldTarget(type, label) {
  if (typeof label !== 'string') return null;
  const kind = personalEntryType(type);
  if (kind === PROFILE_TYPE) {
    for (const which of PROFILE_ADDRESS_KINDS) {
      const part = ADDRESS_PLACE_PARTS.find(name => label === `${which} ${name}`);
      if (part && personalFieldMeaning(PROFILE_TYPE, label) === label) return { fill: 'parts', part, profile: which };
    }
  } else if (kind === 'address') {
    const part = personalFieldMeaning('address', label);
    if (ADDRESS_PLACE_PARTS.includes(part)) return { fill: 'parts', part };
  } else if ((kind === 'card' || kind === 'bank-account') && personalFieldMeaning(kind, label) === 'billing address') {
    return { fill: 'line' };
  }
  return isAddressFieldLabel(label) ? { fill: 'line' } : null;
}

// The writes a chosen row makes into a set of parts, as [label, text], for every part of the place: the label the entry
// already holds for that meaning (the one the filler reads), else the schema's own name. A part the row does not hold
// is written empty, so no part of the old place is left beside the new one. `labels` are the entry's saved labels.
export function addressPartWrites(target, labels, row) {
  if (!isObject(target) || target.fill !== 'parts' || !isObject(row) || !isObject(row.parts)) return [];
  const chosen = target.profile ? null : personalFieldChoices('address', (Array.isArray(labels) ? labels : [])
    .filter(label => typeof label === 'string').map(label => ({ label })));
  return ADDRESS_PLACE_PARTS.map(part => [target.profile ? `${target.profile} ${part}` : chosen.get(part) ?? part,
    savedText(row.parts[part])]);
}
