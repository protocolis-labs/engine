// ACCOUNTORDER (the owner, 30 Nov 2026; ACCOUNT-ORDER-DESIGN.md v2, section 6): the person's preference ORDER of sign-in
// accounts per provider, arranged in Broker › Accounts. Pure: no file, vault or kernel is read here.
//
// - The default stays `broker.oauth.<provider>.default` in settings.json. It is null or the order's first account, and only
//   the person's own act makes one: a move into the top place, or choosing it as the default (6.1).
// - The order is stored in its own file beside settings.json (apc-settings.mjs), so an older engine reading settings.json is
//   never touched by it (3.2).
// - Only what the person arranged is stored; accounts never placed are listed after it, at reading time (6.8).
// - A change is ONE move, applied to the order as it is in the file at that moment (6.4).
import { OAUTH_DEFAULT_PROVIDERS, oauthIdentityIdValid } from './apc-settings-schema.mjs';

export const ACCOUNT_ORDER_SCHEMA = 'apc-account-order.v1';
export const ACCOUNT_ORDER_MAX = 200;
// The words both Accounts screens and agent replies use (3.7, 6.1 point 6).
export const ORDER_TOP_WORDS = Object.freeze({
  use: 'Default · used without asking',
  ask: 'Default · suggested first',
  none: 'No default: every sign-in asks',
  // Code-mode's correction (1 Dec): an account deleted outside the engine that still sits on top is never drawn as a
  // default that is used; sign-ins suggest the next account and ask until the person forgets it.
  gone: 'Not in this vault: sign-ins ask · forget it',
  // A screen that cannot read the vault (the app's viewer without the vault's entry ids) cannot tell a deleted top from a
  // vault login it does not list: it says both, never "used without asking".
  unsure: 'Not available: sign-ins ask · forget it if it is gone',
});
export const ORDER_GONE_LABEL = 'Account no longer in this vault';
export const ORDER_UNSURE_LABEL = 'Not a saved account here: a vault login, or no longer in this vault';
// Why an offered account leads (6.9).
export const ORDER_LEAD_REASONS = Object.freeze(['default', 'remembered', 'suggested']);
export const EMPTY_ACCOUNT_ORDER = Object.freeze(Object.fromEntries(OAUTH_DEFAULT_PROVIDERS.map(p => [p, Object.freeze([])])));

const record = value => value !== null && typeof value === 'object' && !Array.isArray(value);

// The file's content, or null for anything that is not exactly a valid order: a wrong schema, an unknown key, an identity of
// another provider or malformed, the same identity twice, too many (6.8: such a file means NO ORDER, never an error).
export function parseAccountOrder(value) {
  if (!record(value) || value.schema !== ACCOUNT_ORDER_SCHEMA || !record(value.providers)) return null;
  if (Object.keys(value).some(key => !['schema', 'providers'].includes(key))) return null;
  const out = {};
  for (const [provider, ids] of Object.entries(value.providers)) {
    if (!OAUTH_DEFAULT_PROVIDERS.includes(provider) || !Array.isArray(ids) || ids.length > ACCOUNT_ORDER_MAX) return null;
    const seen = new Set();
    for (const id of ids) {
      if (!oauthIdentityIdValid(provider, id) || seen.has(id)) return null;
      seen.add(id);
    }
    out[provider] = Object.freeze([...ids]);
  }
  return Object.freeze(Object.fromEntries(OAUTH_DEFAULT_PROVIDERS.map(p => [p, out[p] ?? Object.freeze([])])));
}

// The bytes to store, or null when nothing is worth storing (every provider empty: no file at all).
export function serializeAccountOrder(order) {
  const providers = Object.fromEntries(OAUTH_DEFAULT_PROVIDERS.filter(p => order?.[p]?.length).map(p => [p, [...order[p]]]));
  return Object.keys(providers).length ? `${JSON.stringify({ schema: ACCOUNT_ORDER_SCHEMA, providers }, null, 2)}\n` : null;
}

// A vault login that was set up answers to the account it became (its alias): resolved in place, keeping the earlier place
// when the account is already listed (6.2).
export function resolveOrder(ids, aliases = {}) {
  const out = [];
  for (const id of Array.isArray(ids) ? ids : []) {
    const resolved = typeof aliases?.[id] === 'string' ? aliases[id] : id;
    if (!out.includes(resolved)) out.push(resolved);
  }
  return out;
}

// The order as read: the default (if any) first, then what the person arranged, then the accounts never placed, in the order
// they are listed. Nothing here is written back (6.1 point 5).
export function effectiveOrder({ stored = [], defaultId = null, aliases = {}, listed = [] } = {}) {
  const top = typeof defaultId === 'string' ? (typeof aliases?.[defaultId] === 'string' ? aliases[defaultId] : defaultId) : null;
  let list = resolveOrder(stored, aliases);
  if (top !== null) list = [top, ...list.filter(id => id !== top)];
  for (const id of resolveOrder(listed, aliases)) if (!list.includes(id)) list.push(id);
  return list;
}

// Nothing arranged is nothing stored; a default alone writes no order file (3.2, "the disk is exactly as today").
export function compactStored(stored, defaultId = null) {
  const list = Array.isArray(stored) ? [...stored] : [];
  if (list.length === 0 || (list.length === 1 && list[0] === defaultId)) return [];
  return list.slice(0, ACCOUNT_ORDER_MAX);
}

const moveError = message => Object.assign(new Error(message), { code: 'account_order_move_invalid' });

// ONE move (6.4): `identityId` to the top, to the end, or before or after another account, applied to the order as stored now.
// Answers the new stored list and the new default:
//   - into the top place: that account is the default (the person's own act, 6.1 point 2);
//   - the default moved away from the top: no default (nothing else ever makes one, 6.1 point 3);
//   - anything else: the default is unchanged, and with no default a move never makes one.
export function applyOrderMove({ stored = [], defaultId = null, aliases = {}, listed = [], move } = {}) {
  if (!record(move) || typeof move.identityId !== 'string') throw moveError('a move names one identityId');
  const top = typeof defaultId === 'string' ? (typeof aliases?.[defaultId] === 'string' ? aliases[defaultId] : defaultId) : null;
  const before = effectiveOrder({ stored, defaultId, aliases, listed });
  const id = typeof aliases?.[move.identityId] === 'string' ? aliases[move.identityId] : move.identityId;
  if (!before.includes(id)) throw moveError('that account is not in this order');
  const list = before.filter(item => item !== id);
  let at;
  if (move.to === 'top') at = 0;
  else if (move.to === 'end') at = list.length;
  else if (typeof move.before === 'string') {
    const target = typeof aliases?.[move.before] === 'string' ? aliases[move.before] : move.before;
    at = target === id ? -1 : list.indexOf(target);
    if (at < 0) throw moveError('the account to move before is not in this order');
  } else if (typeof move.after === 'string') {
    // A move DOWN (verifier F1, 1 Dec): "after <row>" can never land in the top place, so it never makes a default, even
    // from a screen that shows an older order.
    const target = typeof aliases?.[move.after] === 'string' ? aliases[move.after] : move.after;
    const index = target === id ? -1 : list.indexOf(target);
    if (index < 0) throw moveError('the account to move after is not in this order');
    at = index + 1;
  } else throw moveError('a move goes to the top, to the end, before or after another account');
  list.splice(at, 0, id);
  let nextDefault = top;
  if (at === 0) nextDefault = id;
  else if (top !== null && list[0] !== top) nextDefault = null;
  const placed = new Set(resolveOrder(stored, aliases));
  if (top !== null) placed.add(top);
  placed.add(id);
  let last = -1;
  list.forEach((item, index) => { if (placed.has(item)) last = index; });
  // What the person arranged is stored, even a lone top: it is what a default chosen elsewhere later goes above (F1).
  const nextStored = list.slice(0, Math.min(last + 1, ACCOUNT_ORDER_MAX));
  return { stored: nextStored, default: nextDefault === top ? defaultId : nextDefault, order: list,
    defaultChanged: nextDefault !== top };
}

// Choosing a default anywhere else (the settings drop-down, an agent's setting) puts that account on top; nothing else moves.
export const withDefaultOnTop = (stored, id) => [id, ...(Array.isArray(stored) ? stored : []).filter(item => item !== id)];
// An account deleted, or a login that became an account: removed, or replaced in place (keeping the earlier place).
export const withoutIds = (stored, ids) => (Array.isArray(stored) ? stored : []).filter(item => !ids.includes(item));
export function replaceInOrder(stored, from, to) {
  const out = [];
  for (const id of Array.isArray(stored) ? stored : []) {
    const next = id === from ? to : id;
    if (!out.includes(next)) out.push(next);
  }
  return out;
}

// The top line of a provider's list in either screen (6.1 point 6).
export function orderTopWords({ defaultId = null, mode = 'ask' } = {}) {
  if (typeof defaultId !== 'string') return ORDER_TOP_WORDS.none;
  return mode === 'use' ? ORDER_TOP_WORDS.use : ORDER_TOP_WORDS.ask;
}

// The rows a screen draws for one provider: every account it lists, in the order, plus one masked row for each stored id it
// cannot show (6.6: an account a screen cannot show keeps its place). `accounts` are {identityId, label} the screen lists.
// Public rank is among linked accounts. A saved-order placeholder still retains its
// internal position/default story but does not claim a visible account number.
export function withLinkedAccountRanks(rows) {
  let rank = 0;
  return rows.map(row => row.shown && !row.gone && typeof row.accountId === 'string' && row.accountId
    ? { ...row, rank: ++rank } : row);
}

export function orderRows({ stored = [], defaultId = null, mode = 'ask', aliases = {}, accounts = [], placeholder = 'Saved account not shown here' } = {}) {
  const byId = new Map(accounts.filter(row => typeof row?.identityId === 'string').map(row => [row.identityId, row]));
  const ids = effectiveOrder({ stored, defaultId, aliases, listed: [...byId.keys()] });
  const top = typeof defaultId === 'string' ? (typeof aliases?.[defaultId] === 'string' ? aliases[defaultId] : defaultId) : null;
  const placed = new Set(resolveOrder(stored, aliases));
  return ids.map((identityId, index) => {
    const row = byId.get(identityId);
    return { identityId, position: index + 1, label: row?.label ?? placeholder, shown: !!row, placed: placed.has(identityId) || identityId === top,
      ...(row?.accountId !== undefined ? { accountId: row.accountId } : {}),
      ...(index === 0 && top === identityId ? { default: true, words: orderTopWords({ defaultId, mode }) } : {}) };
  });
}
