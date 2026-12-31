// ACCOUNTORDER: the glue the Broker app, the app's viewer and the session program share. The engine computes every identity
// (6.6: the app never computes one). Pure order rules live in src/pure/account-order.mjs; the file and its lock in
// src/apc-settings.mjs.
import { identityIdForAccount } from './apc-broker-identities.mjs';
import { OAUTH_DEFAULT_PROVIDERS, oauthPreference } from './pure/apc-settings-schema.mjs';
import { orderRows, orderTopWords, withLinkedAccountRanks, ORDER_GONE_LABEL, ORDER_TOP_WORDS, ORDER_UNSURE_LABEL } from './pure/account-order.mjs';
import { forgetAccountsInOrder, loadApcSettings, readAccountOrderState, readProviderRank } from './apc-settings.mjs';
import { orderedProviders } from './pure/sign-in-accounts.mjs';
import { maskAccountLabel } from './pure/sign-in-accounts.mjs';

const PROVIDER_NAMES = Object.freeze({ google: 'Google', microsoft: 'Microsoft', github: 'GitHub' });

// The account registry the graphical Broker and explicit rank selection share.
// The engine supplies verified stable ids, not rendered labels or screen positions.
export function accountOrderRegistryRows(status) {
  return (Array.isArray(status?.identities) ? status.identities : []).filter(row => {
    if (!OAUTH_DEFAULT_PROVIDERS.includes(row?.provider) || row.profileKind === 'api') return false;
    try { return row.id === identityIdForAccount(row.provider, row.accountId); } catch { return false; }
  }).map(row => ({ identityId: row.id, provider: row.provider, label: row.label || 'Saved account', accountId: row.accountId }));
}

// Every identity a vault entry can have in an order: an account (oauth-profile) and a not-yet-set-up login both hash the
// provider with the entry's own id.
export function orderIdsForEntry(entryId) {
  return OAUTH_DEFAULT_PROVIDERS.flatMap(provider => { try { return [identityIdForAccount(provider, entryId)]; } catch { return []; } });
}

/** An entry was removed from the vault: whatever identity it had leaves the order, and a removed default leaves none. */
export function forgetRemovedEntry(entryId, options = {}) {
  try { return forgetAccountsInOrder(orderIdsForEntry(entryId), options); }
  catch (error) { return { ok: false, code: error?.code ?? 'account_order_unsaved' }; }
}

// Every identity the entries of one vault can have (an account, or a login not yet set up), for `present` below.
export function vaultOrderIds(entryIds) {
  const ids = new Set();
  for (const entryId of Array.isArray(entryIds) ? entryIds : []) for (const id of orderIdsForEntry(entryId)) ids.add(id);
  return ids;
}

/**
 * One screen's view of the order: per provider, the top line and the rows, masked. `accounts` are the accounts the screen
 * lists ({identityId, provider, label, accountId?}); a stored identity it cannot show is one masked placeholder row in its
 * place. `aliases` (from the open vault) follow set-up logins. `present` (a Set of identities, from vaultOrderIds) is what
 * the vault on screen holds: a stored identity it does not hold was deleted outside the engine (or belongs to another
 * vault). Such a row says so (`gone`); on top it is never drawn as a default in use, and the screen offers to forget it.
 */
export function accountOrderView({ accounts = [], aliases = {}, placeholder = 'Saved account not shown here', present = null, unsure = false } = {}, options = {}) {
  let settings;
  try { settings = loadApcSettings(options); }
  catch (error) { return { available: false, reason: 'settings_unreadable', error: String(error?.message ?? error).slice(0, 160), providers: [] }; }
  const { order, state } = readAccountOrderState(options);
  const rank = (() => { try { return options?.providerRank ?? readProviderRank(options); } catch { return null; } })();
  const providerOrder = orderedProviders(OAUTH_DEFAULT_PROVIDERS, rank);
  const providers = providerOrder.map(provider => {
    const { default: defaultId, mode } = oauthPreference(settings, provider);
    const listed = accounts.filter(row => row?.provider === provider && typeof row.identityId === 'string')
      .map(row => ({ identityId: row.identityId, label: maskAccountLabel(row.label || 'Saved account'),
        ...(typeof row.accountId === 'string' ? { accountId: row.accountId } : {}) }));
    const rows = orderRows({ stored: order[provider], defaultId, mode, aliases, accounts: listed, placeholder }).map(row => {
      // Presence wins over a listing: the identity registry can still list an account whose entry left the vault.
      if (!(present instanceof Set)) {
        // Without the vault (`unsure`), a top the list cannot show is never drawn as a default in use (a reviewer, 1 Dec).
        return unsure && row.default && !row.shown ? { ...row, label: ORDER_UNSURE_LABEL, gone: true, unsure: true, words: ORDER_TOP_WORDS.unsure } : row;
      }
      if (present.has(row.identityId)) return row;
      return { ...row, label: ORDER_GONE_LABEL, gone: true, ...(row.default ? { words: ORDER_TOP_WORDS.gone } : {}) };
    });
    const hasDefault = rows[0]?.default === true;
    return { provider, name: PROVIDER_NAMES[provider], mode, default: defaultId,
      top: hasDefault ? (rows[0].gone ? rows[0].words : orderTopWords({ defaultId, mode })) : ORDER_TOP_WORDS.none,
      ...(hasDefault && rows[0].gone ? { defaultGone: true } : {}),
      // A default the list cannot show (another vault's, or one no longer saved) is named, never drawn as an account.
      ...(defaultId !== null && !rows[0]?.shown ? { defaultNotShown: true } : {}), rows: withLinkedAccountRanks(rows) };
  });
  return { available: true, file: state, providers,
    providerRank: Array.isArray(rank) ? { control: true, rank: [...rank] } : { control: true, rank: null } };
}
