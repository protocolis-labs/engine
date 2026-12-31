import { releaseBrokerValue } from './apc-broker-value-release.mjs';
// The credential boundary between the broker's vault and the identity kernel.
// Blind references (broker://, broker://@title, broker-oauth://) are resolved
// here, inside the owner's process, through the shared private fill gate,
// after every target and account has been checked. The kernel receives a
// sealed delivery for exactly one pinned field. No credential
// value is returned to a caller or stored in profile metadata.
import { randomUUID, createHash } from 'node:crypto';
import { ensureDiscoverySaved, linkedProfileMetadata, markDiscoveryPending, profileKind, validGitHubAccount } from './apc-provider-account.mjs';

import {
  accountEntryServes, addressDomain, formatOAuthRef, identityIdForAccount, listBrokerIdentities, oauthOriginOf, parseOAuthRef,
  titleNamesOtherSite, providerForAccountEntry, providerForLogin, providerForOrigin, selectOAuthAccount, servingTier,
} from './apc-broker-identities.mjs';
import { identityKernelRequest, readIdentityKernelStatus } from './apc-identity-kernel.mjs';
import { chooseSiteAccount } from './apc-account-choice.mjs';
import { assertBrokerEntrySite, brokerReferenceEntry, brokerSite, sameBrokerSite } from './apc-broker-site.mjs';
import { listExplicitSiteAccounts, loadApcSettings, normalizeSiteOrigin, readAccountOrder, readProviderRank, rememberSiteAccount, replaceAccountInOrder } from './apc-settings.mjs';
import { providerLoginOrigins } from './pure/sign-in-accounts.mjs';
import { OAUTH_DEFAULT_PROVIDERS, oauthPreference } from './pure/apc-settings-schema.mjs';
import { effectiveOrder, orderTopWords } from './pure/account-order.mjs';
import { providerEvidenceDestinations } from './apc-provider-evidence.mjs';
import { SIGNIN_OFFER_READER, signInOffer } from './apc-signin-links.mjs';
import { titleMatchesDomain } from './apc-extension-human-matching.mjs';

const fail = (code, message) => { throw Object.assign(new Error(message), { code }); };
const originOf = value => {
  let url;
  try { url = new URL(value); } catch { fail('identity_url_invalid', 'an exact HTTPS destination is required'); }
  if (url.protocol !== 'https:' || url.username || url.password) fail('identity_url_invalid', 'an exact HTTPS destination is required');
  return url.origin;
};
const plainMetadata = new Set(['provider', 'account', 'client id', 'scopes']);
const fieldValue = (vault, entry, label) => entry.fields.some(f => f.label === label)
  ? releaseBrokerValue(vault, entry.id, label) : null;

// Browser account discovery must not mistake an API client's token metadata
// for a sign-in profile. Empty scaffold fields do not hold credentials.
const hasProfileField = (vault, entry, label) => entry.fields.some(f => f.label === label)
  && !vault.fieldIsEmpty(entry.id, label);
const browserAccount = (vault, entry) => fieldValue(vault, entry, 'profile kind') !== 'api-client'
  && (['credential entry', 'profile identity'].some(label => hasProfileField(vault, entry, label))
    || !['client id', 'client secret', 'refresh token'].some(label => hasProfileField(vault, entry, label)));
function matchingAccount(vault, entry, ownAccount) {
  if (ownAccount) return ownAccount;
  const profileAccount = fieldValue(vault, entry, 'profile account');
  if (profileAccount) return profileAccount;
  const linkedId = fieldValue(vault, entry, 'credential entry');
  if (!linkedId) return null;
  const linked = vault.list().entries.find(row => row.id === linkedId);
  // Never reveal a protected UserName just to choose an account.
  return linked?.fields.some(field => field.label === 'UserName' && field.protected === false)
    ? releaseBrokerValue(vault, linked.id, 'UserName') : null;
}

// OAUTHACCT (the owner, 16 Nov 2026): the addresses a login holds, read by SHAPE: its UserName first, then any other field
// whose value is an email address. Never its Password, never APC's own fields, and never a PROTECTED value (a hidden
// field is never read for matching, shown or logged; reader, 17 Nov): a protected UserName is known only by the vault's
// own masked form (its domain is not a secret), any other protected field not at all. Values stay here.
export function loginAddresses(vault, entry) {
  const rows = [];
  const fields = [...(entry?.fields ?? [])].sort((a, b) => (b?.label === 'UserName') - (a?.label === 'UserName'));
  for (const field of fields) {
    const label = field?.label;
    if (typeof label !== 'string' || label === 'Password' || /^apc /iu.test(label)) continue;
    if (field.protected !== false) {
      if (label === 'UserName' && addressDomain(entry.usernameMasked)) rows.push({ field: label, address: entry.usernameMasked.trim() });
      continue;
    }
    let value = null;
    try { if (!vault.fieldIsEmpty(entry.id, label)) value = fieldValue(vault, entry, label); } catch { continue; }
    if (addressDomain(value)) rows.push({ field: label, address: value.trim() });
  }
  return rows;
}
// Which provider a login is, and whether it may serve one: with site binding ON exactly as before (providerForLogin);
// OFF, by who it is (providerForAccountEntry, accountEntryServes). Only a login with no saved site is read for addresses.
// Drops the profile's link to `login`: the login's id is kept under REJECTED_LINK on the profile; one save.
export async function dropRejectedLink(vault, identity, login) {
  const profile = vault.entriesByType('oauth-profile').find(row => row.id === identity.accountId);
  if (!profile || !login?.id || vault.readOnly) return false;
  const held = profile.fields.some(field => field.label === REJECTED_LINK) ? String(fieldValue(vault, profile, REJECTED_LINK) ?? '') : '';
  const ids = [...new Set([...held.split(/[\s,]+/u).filter(Boolean), login.id])].join(',');
  if (profile.fields.some(field => field.label === REJECTED_LINK)) vault.updateField(profile.id, REJECTED_LINK, ids, { secret: false });
  else vault.addFieldToEntry(profile.id, { label: REJECTED_LINK, value: ids, secret: false });
  // (The link field itself stays: REJECTED_LINK makes the one eligibility decision refuse that login, so every connect
  // skips the link as it skips any ineligible one, and the audit lists it as rejected_by_provider.)
  await vault.save();
  return true;
}
// GOOGLESIGNIN1212 T8 (the Advisor's ruling): an untitled login used as a provider's password by its address is tried
// ONCE; when the provider's own page says the password is wrong, the profile's link to it is dropped and the login id kept
// on the profile under REJECTED_LINK, so no listing, setup or connect uses it as that provider's password again, across
// restarts (it lives in the vault).
export const REJECTED_LINK = 'rejected credential entry';
export function droppedLogins(vault) {
  const dropped = new Set();
  try {
    for (const profile of vault.list().entries) {
      if (profile.type !== 'oauth-profile' || !profile.fields.some(field => field.label === REJECTED_LINK && field.protected === false)) continue;
      try { for (const id of String(fieldValue(vault, profile, REJECTED_LINK) ?? '').split(/[\s,]+/u)) if (id) dropped.add(id); } catch { /* unreadable: nothing added */ }
    }
  } catch { /* a listing that fails drops nothing */ }
  return dropped;
}
export function loginProvider(vault, entry, { siteBinding = false, dropped = null } = {}) {
  if (siteBinding) return providerForLogin(entry);
  const addresses = entry?.origin ? [] : loginAddresses(vault, entry).map(row => row.address);
  return providerForAccountEntry(entry, { addresses, dropped: dropped ?? droppedLogins(vault) });
}
export function loginServes(vault, entry, provider, { siteBinding = false, dropped = null, chosen = false } = {}) {
  if (siteBinding) return providerForLogin(entry)?.provider === provider;
  const addresses = entry?.origin ? [] : loginAddresses(vault, entry).map(row => row.address);
  return accountEntryServes(entry, provider, { addresses, dropped: dropped ?? droppedLogins(vault), chosen });
}

// OAUTH16 (16 Nov 2026): the vault's saved logins that can become a provider's account (identitySetup with
// credentialEntryId), for a sign-in offer or the default-account setting. Read from the open vault's descriptive
// listing only: titles, masked usernames, origins and field labels. The one value read is a profile's own
// 'credential entry' link (another entry's id, never a credential), so a login already set up is not offered twice;
// its candidate id then aliases the account it became. A locked or unreadable vault answers why, never throws.
const LOGIN_TYPES = new Set([null, undefined, '', 'login']);
const CLIENT_LABELS = ['client id', 'client secret', 'refresh token'];
// OAUTHACCT: `siteBinding` OFF (the default) also recognises a site-less login by an address it holds, read from plain
// values only (loginAddresses); ON keeps OAUTH16's recognition exactly.
export function oauthVaultLogins(vault, { max = 50, siteBinding = false } = {}) {
  if (!vault?.isOpen) return { available: false, reason: 'vault_locked' };
  try {
    const listing = vault.list().entries;
    const linked = new Map(), links = [];
    for (const profile of listing) {
      if (profile.type !== 'oauth-profile') continue;
      const provider = providerForOrigin(profile.origin);
      if (!provider || !profile.fields.some(field => field.label === 'credential entry' && field.protected === false)) continue;
      try {
        const loginId = fieldValue(vault, profile, 'credential entry');
        if (loginId) {
          linked.set(loginId, { provider, identityId: identityIdForAccount(provider, profile.id) });
          links.push({ loginId, provider, identityId: identityIdForAccount(provider, profile.id) });   // every profile (the audit)
        }
      } catch { /* an unreadable link leaves that login listed */ }
    }
    const providers = {}, aliases = {};
    const dropped = siteBinding ? new Set() : droppedLogins(vault);
    let others = null, skippedLinks = null;
    // GOOGLESIGNIN1212 T8 audit: a profile whose linked login is not its provider's password keeps its id and its session;
    // only that password is skipped, and the person sees which link it was (titles and masked names only).
    if (!siteBinding) for (const { loginId, ...link } of links) {   // (the Advisor, (e): every affected profile, not one per login)
      const login = listing.find(row => row.id === loginId);
      if (login && !loginServes(vault, login, link.provider, { dropped, chosen: true })) (skippedLinks ??= []).push({ identityId: link.identityId, provider: link.provider,
        login: { entryId: login.id, title: login.title || '', usernameMasked: login.usernameMasked ?? null },
        why: dropped.has(login.id) ? 'rejected_by_provider' : titleNamesOtherSite(login) ? 'names_another_site' : 'not_this_providers' });
    }
    for (const entry of listing) {
      if (!LOGIN_TYPES.has(entry.type) || entry.fields.some(field => CLIENT_LABELS.includes(field.label))) continue;
      const recognized = loginProvider(vault, entry, { siteBinding, dropped });
      if (!recognized) {
        // GOOGLESIGNIN1212 part 2 / T8: what was NOT offered, and why, for the audit the person sees (titles and masked names only).
        if (!entry.origin && !siteBinding) (others ??= []).push({ entryId: entry.id, title: entry.title || '', usernameMasked: entry.usernameMasked ?? null,
          why: dropped.has(entry.id) ? 'rejected_by_provider' : titleNamesOtherSite(entry) ? 'names_another_site' : 'no_provider_named' });
        continue;
      }
      const { provider, by } = recognized;
      let candidateId;
      try { candidateId = identityIdForAccount(provider, entry.id); } catch { continue; }
      const link = linked.get(entry.id);
      if (link?.provider === provider) { aliases[candidateId] = link.identityId; continue; }
      const rows = providers[provider] ??= [];
      rows.total = (rows.total ?? 0) + 1;
      if (rows.length >= max) continue;
      let site = null;
      try { site = new URL(entry.origin).hostname; } catch {}
      rows.push({ identityId: candidateId, entryId: entry.id, provider, by, title: entry.title || '', usernameMasked: entry.usernameMasked ?? null, site });
    }
    return { available: true, providers: Object.fromEntries(Object.entries(providers)
      .map(([provider, rows]) => [provider, { total: rows.total, logins: [...rows] }])), aliases, ...(others ? { notUsed: others } : {}),
      ...(skippedLinks ? { skippedLinks } : {}) };
  } catch { return { available: false, reason: 'vault_unreadable' }; }
}

// How long a caller waits for the kernel's answer: the command's own bound,
// every wait and hold it asks for, and room for a cold account's first launch
// (the kernel bounds that at 60 s) — under the owner's per-op watchdog (360 s).
const LAUNCH_HEADROOM_MS = 75_000;
const SOCKET_MAX_MS = 330_000;
const answerWithin = (command, steps = []) => {
  let operationMs = Number.isSafeInteger(command.timeoutMs) ? command.timeoutMs : 45_000;
  if (command.action === 'click' && command.download) {
    const askedMs = Number.isSafeInteger(command.download.timeoutMs)
      ? Math.min(Math.max(command.download.timeoutMs, 1_000), 120_000) : 30_000;
    // Match the kernel's entire explicit capture budget. Adding independent
    // waits can exceed the transport's accepted timeout and fall back to 45 s.
    const actMs = operationMs >= 1_000 && operationMs <= 300_000 ? operationMs : 45_000;
    operationMs = Math.min(110_000, Math.max(actMs, askedMs + 15_000));
  }
  return Math.min(SOCKET_MAX_MS, operationMs + LAUNCH_HEADROOM_MS
    + steps.reduce((sum, step) => sum + (Number.isSafeInteger(step?.holdFor) ? step.holdFor : 0)
      + (Number.isSafeInteger(step?.wait) ? step.wait : 0), 0));
};

export function createIdentityBrokerBridge({ getVault, confirmTransfer, sharedFill, sharedComplete,
  kernelRequest = identityKernelRequest, kernelStatus = readIdentityKernelStatus, settingsOptions = {} } = {}) {
  // OAUTHACCT: the person's Site binding setting, read at each decision (default OFF).
  const siteBindingOn = () => loadApcSettings(settingsOptions).broker.siteBinding === true;
  const vaultOpen = () => {
    const vault = getVault();
    if (!vault?.isOpen) fail('broker_locked', 'the broker vault is locked: send {"op":"brokerUnlock"} (with no passphrase it uses the saved one, no prompt; give "passphrase" when none is saved)');
    return vault;
  };
  const register = async entry => {
    await ensureDiscoverySaved(vaultOpen(), entry);
    return kernelRequest({ op: 'register',
    identityId: identityIdForAccount(providerForOrigin(entry.origin), entry.id),
    provider: providerForOrigin(entry.origin), accountId: entry.id, label: entry.title,
    profileKind: profileKind(vaultOpen(), entry),
    ...linkedProfileMetadata(vaultOpen(), entry) });
  };

  // The preference belongs to the relying site, never implicitly to the
  // provider's login page. A caller crossing a provider redirect names it.
  const siteOf = command => {
    const explicit = command.siteOrigin ?? command.relyingPartyUrl;
    if (explicit !== undefined) return normalizeSiteOrigin(explicit);
    return command.url && !providerForOrigin(command.url) ? normalizeSiteOrigin(command.url) : null;
  };
  const selectedIdentity = (entry, command, reason = 'explicit_account') => ({
    id: identityIdForAccount(providerForOrigin(entry.origin), entry.id),
    provider: providerForOrigin(entry.origin), accountId: entry.id,
    siteOrigin: siteOf(command), selectionReason: reason, explicitIdentity: !!command.identityId,
  });
  let discoveryTail = Promise.resolve();
  function discoverAccount(identity, result) {
    const proof = result?.providerAccount;
    if (result?.ok !== true || proof?.provider !== 'github' || proof.origin !== 'https://github.com'
      || !validGitHubAccount(proof.account) || !Number.isFinite(Date.parse(proof.verifiedAt))
      || identity.provider === 'github' || !identity.accountId) return Promise.resolve(result);
    const work = async () => {
      const vault = getVault();
      if (!vault?.isOpen || vault.readOnly) return { ...result,
        accountDiscovery: { provider: 'github', state: 'deferred', reason: 'broker_not_writable' } };
      const source = vault.entriesByType('oauth-profile').find(entry => entry.id === identity.accountId);
      if (!source || providerForOrigin(source.origin) !== identity.provider
        || Object.keys(linkedProfileMetadata(vault, source)).length) return result;
      try {
        const matches = vault.entriesByType('oauth-profile').filter(entry => providerForOrigin(entry.origin) === 'github'
          && fieldValue(vault, entry, 'account')?.toLowerCase() === proof.account.toLowerCase());
        if (matches.length > 1) return { ...result,
          accountDiscovery: { provider: 'github', state: 'conflict', reason: 'multiple_saved_accounts' } };
        let entry = matches[0];
        const profileIdentityId = identity.id ?? identity.identityId;
        if (entry && linkedProfileMetadata(vault, entry).profileIdentityId !== profileIdentityId) {
          return { ...result, accountDiscovery: { provider: 'github', accountId: entry.id,
            state: 'existing', reason: 'different_profile_preserved' } };
        }
        const created = !entry;
        if (!entry) {
          entry = vault.createEntry({ type: 'oauth-profile', title: `GitHub - ${proof.account} (via ${identity.provider})`,
            origin: 'https://github.com', folder: 'Identities/OAuth/GitHub', fields: [
              { label: 'provider', value: 'github', secret: false },
              { label: 'account', value: proof.account, secret: false },
              { label: 'sign-in provider', value: identity.provider, secret: false },
              { label: 'profile account', value: source.id, secret: false },
              { label: 'profile identity', value: profileIdentityId, secret: false },
            ] }).entry;
          markDiscoveryPending(vault, entry);
        }
        const registered = await register(entry);
        if (registered?.ok === false) throw Object.assign(new Error(), { code: 'identity_registration_failed' });
        return { ...result, accountDiscovery: { provider: 'github', account: proof.account,
          accountId: entry.id, identityId: identityIdForAccount('github', entry.id),
          profileIdentityId, state: created ? 'created' : 'existing' } };
      } catch (error) {
        // Successful authentication is not undone by a metadata-save failure.
        return { ...result, accountDiscovery: { provider: 'github', state: 'deferred',
          reason: error?.code === 'broker_vault_conflict' ? error.code : 'account_registration_failed' } };
      }
    };
    const pending = discoveryTail.then(work);
    discoveryTail = pending.then(() => {}, () => {});
    return pending;
  }

  async function completeSelection(identity, result) {
    result = await discoverAccount(identity, result);
    const vault = getVault();
    // GOOGLESIGNIN1212 T10 (P13, P18): never write the remembered site-account preference on a failed, challenged, or
    // no-submit connect reply; preserve existing read/observe remembering where authenticated is not false.
    if (!identity.siteOrigin || !identity.accountId || !vault?.filePath || result?.ok === false
      || result?.authenticated === false || result?.challenge === true || result?.submitted === false) return result;
    if (!identity.explicitIdentity) return { ...result, accountSelection: { accountId: identity.accountId,
      provider: identity.provider, siteOrigin: identity.siteOrigin, reason: identity.selectionReason, remembered: false } };
    const input = { vaultPath: vault.filePath, siteOrigin: identity.siteOrigin,
      provider: identity.provider, accountId: identity.accountId, provenance: 'explicit_identity' };
    try {
      rememberSiteAccount(input, settingsOptions);
      return { ...result, accountSelection: { accountId: identity.accountId, provider: identity.provider,
        siteOrigin: identity.siteOrigin, reason: identity.selectionReason, remembered: true } };
    } catch (error) {
      // A completed sign-in must never become a retry instruction merely
      // because its preference could not be saved.
      return { ...result, accountSelection: { accountId: identity.accountId, provider: identity.provider,
        siteOrigin: identity.siteOrigin, remembered: false, error: error.code ?? 'apc_settings_write_failed' } };
    }
  }

  // Best effort: the account is saved either way, and while the vault is open its link (aliases) already keeps the place.
  function followSetUpLogin(provider, loginId, accountId) {
    try { replaceAccountInOrder({ provider, from: identityIdForAccount(provider, loginId), to: identityIdForAccount(provider, accountId) }, settingsOptions); }
    catch { /* a busy or unreadable settings file leaves the link to resolve it */ }
  }
  async function setup(command, { registerIdentity = true } = {}) {
    const vault = vaultOpen();
    const provider = command.provider;
    const origin = oauthOriginOf(provider);
    const entries = vault.entriesByType('oauth-profile').filter(e => providerForOrigin(e.origin) === provider);
    let profiles = entries.filter(row => browserAccount(vault, row)
      && !['client id', 'client secret'].some(label => hasProfileField(vault, row, label)));
    const apiEntries = entries.filter(row => !profiles.includes(row));
    const explicitId = command.entryId ?? command.accountId;
    const explicitEntry = explicitId ? selectOAuthAccount(entries, { provider, accountId: explicitId }) : null;
    // K6 governs browser profiles. The shared legacy API-client setup still
    // rotates its one client, matches its named account, and updates by ID.
    const apiMetadata = ['clientId', 'clientSecret', 'refreshToken'].some(key => command[key] !== undefined);
    const profileChoice = (rows, message = 'Choose a saved browser account by entryId/accountId, or use create:true for a new profile.') => ({
      ok: false, code: 'identity_profile_choice_required', message,
      accounts: rows.map(row => ({ label: row.title, identityId: identityIdForAccount(provider, row.id) })),
    });
    if ((!registerIdentity || apiMetadata) && command.create !== true && (!explicitId || apiMetadata)) {
      // Main's legacy route could save scopes before any client ID or token.
      // Those old rows have no kind marker. Only an authoritative passive
      // registry read can distinguish them from registered browser profiles.
      const scaffolds = profiles.filter(row => !hasProfileField(vault, row, 'profile kind')
        && hasProfileField(vault, row, 'scopes')
        && !['credential entry', 'profile identity', 'UserName', 'Password', 'client id', 'client secret', 'refresh token']
          .some(label => hasProfileField(vault, row, label))
        && (!explicitId || row.id === explicitId)
        && (typeof command.account !== 'string' || fieldValue(vault, row, 'account') === command.account));
      if (scaffolds.length) {
        const status = await kernelStatus().catch(() => null);
        if (!Array.isArray(status?.identities)) {
          return profileChoice(scaffolds, 'Account type is unknown while identity status is unavailable. Inspect the saved entry before creating another.');
        }
        const legacy = scaffolds.filter(row => !status.identities.some(identity => identity.accountId === row.id
          || (identity.id ?? identity.identityId) === identityIdForAccount(provider, row.id)));
        apiEntries.push(...legacy);
        profiles = profiles.filter(row => !legacy.includes(row));
      }
    }

    const explicitApi = explicitEntry && apiEntries.includes(explicitEntry)
      && !hasProfileField(vault, explicitEntry, 'credential entry');
    const namedApi = typeof command.account === 'string'
      && apiEntries.some(row => fieldValue(vault, row, 'account') === command.account);
    const apiSetup = !registerIdentity || apiMetadata || (command.credentialEntryId === undefined
      && (explicitApi || command.create !== true && !explicitEntry && command.scopes !== undefined && apiEntries.length > 0
        && (profiles.length === 0 || namedApi)));
    let entry = explicitEntry;
    if (apiSetup) {
      if (entry && profiles.includes(entry) && apiMetadata) {
        fail('identity_profile_invalid', 'An API client must use a separate entry from a browser account profile.');
      }
      if (!entry && command.create !== true && typeof command.account === 'string' && command.account.trim()) {
        const matches = apiEntries.filter(row => fieldValue(vault, row, 'account') === command.account);
        if (matches.length > 1) fail('broker_oauth_account_ambiguous', 'multiple profiles use this account; choose an accountId');
        entry = matches[0] ?? null;
      } else if (!entry && command.create !== true && apiEntries.length > 0) {
        entry = selectOAuthAccount(apiEntries, { provider });
      }
      if (!entry && command.create !== true && !apiMetadata && profiles.length > 0) return profileChoice(profiles);
    } else {
      if (!entry && command.create !== true && profiles.length > 0) {
        return profileChoice(profiles);
      }
      if (entry && !profiles.includes(entry)) {
        fail('identity_profile_invalid', 'Choose a browser account profile, not an API-client entry.');
      }
    }
    const linked = entry && fieldValue(vault, entry, 'credential entry');
    const linkedBrowser = command.credentialEntryId !== undefined || linked
      || entry && hasProfileField(vault, entry, 'profile identity');
    const apiClient = apiMetadata || apiSetup && (!entry || apiEntries.includes(entry)) || entry && (fieldValue(vault, entry, 'profile kind') === 'api-client'
      || ['client id', 'client secret', 'refresh token'].some(label => hasProfileField(vault, entry, label)));
    if (linkedBrowser && apiClient) {
      fail('identity_profile_invalid', 'An API-client entry cannot be linked to browser sign-in credentials.');
    }
    let setupSkipped = null, setupName = null;
    if (command.credentialEntryId !== undefined || linked) {
      const credentialId = command.credentialEntryId ?? linked;
      const credential = vault.list().entries.find(e => e.id === credentialId);
      // OAUTHACCT: a login named here (or already linked) is the owner's explicit choice; with site binding OFF it serves
      // the provider unless something in it (a saved site, an address, a title) names another. ON: as before.
      if (!credential || ![null, 'login', 'signup-pending'].includes(credential.type)
        || ['client id', 'client secret', 'refresh token'].some(label => hasProfileField(vault, credential, label))) {
        fail('identity_account_mismatch', 'credential entry must be a saved browser login for the chosen provider, never an API-client entry');
      }
      // GOOGLESIGNIN1212 (the Advisor's ship blocker (a)): the account's NAME is resolved apart from password eligibility.
      // A login that is not this provider's password (a "LinkedIn" login) still names the account: the profile is set up
      // with that name and no credential link (an existing link stays, and connect skips its password).
      if (!loginServes(vault, credential, provider, { siteBinding: siteBindingOn(), chosen: true })) {
        // A NEW choice of a login that is not this provider's password is refused as before; only an EXISTING link (the
        // stranded-profile case) keeps the profile, by its name.
        if (siteBindingOn() || (command.credentialEntryId !== undefined && command.credentialEntryId !== linked)) {
          // (The Leader 13:09Z: refused with the reason and the eligible choices; titles and masked names only.)
          const why = droppedLogins(vault).has(credential.id) ? `the provider rejected its password once`
            : titleNamesOtherSite(credential) ? `"${String(credential.title ?? '').slice(0, 40)}" is another site's login` : `it is not a ${provider} login`;
          const eligible = (oauthVaultLogins(vault).providers?.[provider]?.logins ?? []).slice(0, 5)
            .map(row => [row.title, row.usernameMasked].filter(Boolean).join(' ')).filter(Boolean);
          fail('identity_account_mismatch', `This login is not used as a ${provider} password: ${why}. ${eligible.length
            ? `Eligible ${provider} logins: ${eligible.join('; ')}.` : `No saved login is eligible; set the account up with its address alone.`}`);
        }
        setupSkipped = { entryId: credential.id, title: credential.title || '' };
        setupName = fieldValue(vault, credential, 'UserName') || loginAddresses(vault, credential)[0]?.address || null;
      }
      if (linked && linked !== credential.id) fail('identity_account_mismatch', 'create a separate profile for a different account');
    }
    // Account identity cannot be silently rebound while old session state survives.
    if (entry && command.account !== undefined) {
      const existing = fieldValue(vault, entry, 'account');
      if (existing && existing !== command.account) fail('identity_account_mismatch', 'create a separate profile for a different account');
    }
    const fields = [{ label: 'provider', value: provider, secret: false }];
    // A legacy scopes-only scaffold is still an API client. Retain that
    // distinction before it receives its first token, so repeat setup updates it.
    if (apiSetup && (!entry || apiEntries.includes(entry))) {
      fields.push({ label: 'profile kind', value: 'api-client', secret: false });
    }
    for (const [argument, label, secret] of [
      ['account', 'account', false], ['clientId', 'client id', false], ['scopes', 'scopes', false],
      ['clientSecret', 'client secret', true], ['refreshToken', 'refresh token', true],
      ['credentialEntryId', 'credential entry', false],
    ]) {
      if (argument === 'credentialEntryId' && setupSkipped) continue;   // name only: no link to a login that is not this provider's password
      if (command[argument] !== undefined) {
        if (typeof command[argument] !== 'string' || !command[argument].length || command[argument].length > 8192) {
          fail('broker_input_invalid', 'account fields must be bounded nonempty strings');
        }
        fields.push({ label, value: command[argument], secret });
      }
    }
    if (setupSkipped && setupName && command.account === undefined && !(entry && fieldValue(vault, entry, 'account'))) fields.push({ label: 'account', value: setupName, secret: false });
    if (command.recoveryCodes !== undefined) {
      if (!Array.isArray(command.recoveryCodes) || command.recoveryCodes.length > 32
        || command.recoveryCodes.some(c => typeof c !== 'string' || !c.length || c.length > 8192)) {
        fail('broker_input_invalid', 'recovery codes must be a bounded list of strings');
      }
      command.recoveryCodes.forEach((value, i) => fields.push({ label: `recovery ${String(i + 1).padStart(2, '0')}`, value, secret: true }));
    }
    const updated = !!entry;
    if (entry) {
      for (const field of fields) {
        if (entry.fields.some(f => f.label === field.label)) vault.updateField(entry.id, field.label, field.value, { secret: field.secret });
        else vault.addFieldToEntry(entry.id, field);
      }
    } else {
      const title = typeof command.title === 'string' ? command.title : `${provider} — ${command.account ?? 'Account'}`;
      entry = vault.createEntry({ type: 'oauth-profile', title, origin, folder: 'Identities/OAuth', fields }).entry;
    }
    await vault.save();
    // Registration stores only metadata; it does not start a browser or a sign-in. Keep a failed
    // registration visible in the reply instead of claiming the account is ready when only the vault write happened.
    let registered = true;
    if (registerIdentity) registered = (await register(entry))?.ok !== false;
    // ACCOUNTORDER 6.2: a vault login set up as this account keeps its place in the person's order, under the new identity.
    if (command.credentialEntryId !== undefined) followSetUpLogin(provider, command.credentialEntryId, entry.id);
    return { ok: true, provider, entryId: entry.id, accountId: entry.id,
      identityId: identityIdForAccount(provider, entry.id), updated, registered,
      ...(setupSkipped ? { credentialSkipped: setupSkipped } : {}) };
  }

  function credentialForRef(vault, ref) {
    if (ref.startsWith('broker-oauth://')) {
      const parsed = parseOAuthRef(ref);
      return { entry: selectOAuthAccount(vault.entriesByType('oauth-profile'), parsed), field: parsed.field };
    }
    return brokerReferenceEntry(vault, ref);
  }

  async function resolveOAuthRef(ref) {
    if (!ref.startsWith('broker-oauth://')) return null;
    const vault = vaultOpen();
    credentialForRef(vault, ref); // preserve missing/ambiguous-account refusal
    // A reference alone supplies no page, field fingerprint or write target.
    // Call login/private fill instead; never return raw credentials to a caller.
    fail('broker_transfer_preflight_required', 'OAuth credentials require the shared destination fill gate');
  }

  async function oauthRef(command) {
    const vault = vaultOpen();
    const entry = selectOAuthAccount(vault.entriesByType('oauth-profile'), command);
    const field = command.field;
    if (typeof field !== 'string' || !entry.fields.some(f => f.label === field)) fail('broker_field_invalid', 'saved field not found');
    return { ok: true, provider: command.provider, accountId: entry.id, field,
      ref: formatOAuthRef(command.provider, entry.id, field),
      ...(plainMetadata.has(field) ? { value: releaseBrokerValue(vault, entry.id, field) } : { valueMasked: '••••••••' }) };
  }

  async function choose(command, { login = false, refs = [] } = {}) {
    const vault = getVault();
    let provider = command.provider ?? (command.url ? providerForOrigin(originOf(command.url)) : null);
    if (command.identityId) {
      const status = await kernelStatus();
      let selected = status.identities?.find(i => (i.id ?? i.identityId) === command.identityId);
      // PROVIDERKEEP1112: if the vault holds a matching browser oauth-profile not yet registered in a fresh kernel,
      // register it automatically rather than failing with identity_account_mismatch.
      if (!selected && vault?.isOpen) {
        const match = vault.entriesByType('oauth-profile').find(e => {
          const p = providerForOrigin(e.origin);
          return p && identityIdForAccount(p, e.id) === command.identityId && browserAccount(vault, e);
        });
        if (match && (!provider || provider === providerForOrigin(match.origin))
          && (!command.accountId || command.accountId === match.id)) {
          await register(match);
          selected = { id: command.identityId, provider: providerForOrigin(match.origin), accountId: match.id, label: match.title };
        }
      }
      if (!selected || (provider && provider !== selected.provider) || (command.accountId && command.accountId !== selected.accountId)) {
        fail('identity_account_mismatch', 'identityId must match a registered account and provider');
      }
      const accountEntry = vault?.isOpen && vault.entriesByType('oauth-profile').find(e => e.id === selected.accountId);
      const named = command.account?.trim().toLowerCase();
      if (named && ![selected.label, accountEntry && fieldValue(vault, accountEntry, 'account')]
        .some(value => typeof value === 'string' && value.toLowerCase() === named)) {
        fail('identity_account_mismatch', 'identityId and account name must identify the same saved account');
      }
      return { ...selected, siteOrigin: siteOf(command), selectionReason: 'explicit_account', explicitIdentity: true };
    }
    if (command.accountId || command.account || provider || command.useDifferentAccount === true) {
      if (vault?.isOpen) {
        const all = vault.entriesByType('oauth-profile');
        // An account named alone (a relying site's url names no provider)
        // brings its own provider; it never borrows another account's.
        if (!provider && command.accountId) {
          provider = providerForOrigin(all.find(e => e.id === command.accountId)?.origin);
          if (!provider) fail('broker_oauth_account_absent', 'No matching OAuth account profile.');
        }
        let selected = null;
        const source = refs.length && refs.every(r => r.entry.id === refs[0].entry.id) ? refs[0].entry : null;
        // Legacy title-directed logins get a distinct OAuth account row, linked
        // to their existing credential entry without copying the credential.
        if (login && source && !command.accountId && !command.account && source.type !== 'oauth-profile') {
          const p = provider ?? providerForOrigin(source.origin)
            ?? (siteBindingOn() ? null : loginProvider(vault, source)?.provider ?? null);
          const matches = all.filter(e => providerForOrigin(e.origin) === p && fieldValue(vault, e, 'credential entry') === source.id);
          if (matches.length > 1) fail('broker_oauth_account_ambiguous', 'choose the exact accountId');
          if (!matches.length) {
            const created = await setup({ provider: p, create: true, title: source.title, credentialEntryId: source.id });
            selected = vault.entriesByType('oauth-profile').find(e => e.id === created.entryId);
          } else selected = matches[0];
        }
        let reason = 'explicit_account';
        if (selected === null) {
          const siteOrigin = siteOf(command);
          const explicitAccountId = command.accountId ?? (source?.type === 'oauth-profile' ? source.id : null);
          const rememberedAccountId = !explicitAccountId && !command.account && command.useDifferentAccount !== true
            && siteOrigin && provider && vault.filePath
            ? listExplicitSiteAccounts(loadApcSettings(settingsOptions), vault.filePath, settingsOptions)
              .find(row => row.origin === siteOrigin && row.provider === provider)?.accountId ?? null : null;
          const decision = chooseSiteAccount(all.filter(entry => explicitAccountId || browserAccount(vault, entry)).map(entry => {
            const account = fieldValue(vault, entry, 'account');
            return { accountId: entry.id, provider: providerForOrigin(entry.origin), label: entry.title, account };
          }),
          { provider, accountId: explicitAccountId,
            accountNameFor: row => matchingAccount(vault, all.find(entry => entry.id === row.accountId), row.account),
            account: command.account, rememberedAccountId, useDifferentAccount: command.useDifferentAccount === true, siteOrigin });
          if (!decision.ok) return decision;
          selected = all.find(entry => entry.id === decision.selected.accountId);
          reason = decision.reason;
        }
        await register(selected);
        return selectedIdentity(selected, command, reason);
      }
      // Without vault metadata a provider/name cannot distinguish a saved
      // API client from a browser account. Exact IDs retain the locked path.
      if (!command.accountId) vaultOpen();
      const status = await kernelStatus();
      const matches = (status.identities ?? []).filter(i => (!provider || i.provider === provider)
        && (!command.accountId || i.accountId === command.accountId));
      if (matches.length === 0) fail('identity_account_ambiguous', 'choose one registered accountId');
      const decision = chooseSiteAccount(matches.filter(row => row.provider && row.accountId),
        { provider, accountId: command.accountId, account: command.account,
          useDifferentAccount: command.useDifferentAccount === true, siteOrigin: siteOf(command) });
      if (!decision.ok) return decision;
      return decision.selected;
    }
    if (login) fail('identity_account_required', 'choose a provider and accountId for sign-in');
    return { id: 'default' };
  }

  // A caller that names the account (identityId) is taken at its word: the
  // page's url never re-infers a provider — a site signed in WITH one provider
  // may itself be another (a code host is both).
  const chooseNamed = command => choose(command.identityId
    ? { identityId: command.identityId, accountId: command.accountId, account: command.account, siteOrigin: command.siteOrigin }
    : command);

  // An account's own profile for a read: the one the command names, or the
  // accountless default profile — never another account's.
  async function read(command) {
    originOf(command.url);
    const identity = await chooseNamed(command);
    if (identity.ok === false) return identity;
    const result = await kernelRequest({ op: 'read', identityId: identity.id ?? identity.identityId,
      url: command.url, timeoutMs: command.timeoutMs,
      expectedAuthenticated: command.expectedAuthenticated }, { timeoutMs: answerWithin(command) });
    return completeSelection(identity, result);
  }

  async function login(command) {
    if (command.url !== undefined) originOf(command.url);
    const steps = command.steps ?? [];
    if (!Array.isArray(steps) || steps.length > 16) fail('identity_steps_invalid', 'login requires at most 16 steps');
    if (command.requestId !== undefined && (typeof command.requestId !== 'string'
      || !/^[A-Za-z0-9._:-]{1,128}$/u.test(command.requestId))) {
      fail('identity_request_invalid', 'requestId must be a bounded token');
    }
    const refs = [];
    const vault = getVault();
    for (const step of steps) {
      if (!step || typeof step !== 'object') fail('identity_steps_invalid', 'invalid login step');
      if (step.fill) {
        if (typeof step.fill.value !== 'string') fail('broker_ref_required', 'fill requires a blind credential reference');
        if (/^broker(?:-oauth)?:\/\//u.test(step.fill.value)) refs.push(credentialForRef(vaultOpen(), step.fill.value));
        else if (step.fill.transient !== true || !/^\d{4,10}$/u.test(step.fill.value)) {
          fail('broker_ref_required', 'credentials require broker references; only transient MFA digits may arrive directly');
        }
      }
    }
    const identity = await choose(command, { login: true, refs });
    if (identity.ok === false) return identity;
    const profile = vault?.isOpen && vault.entriesByType('oauth-profile').find(e => e.id === identity.accountId);
    const linkedId = profile && fieldValue(vault, profile, 'credential entry');
    const siteBinding = refs.length > 0 && loadApcSettings(settingsOptions).broker.siteBinding;
    const resolvedSteps = [];
    // Validate every target and account before resolving any secret or dispatch.
    let index = 0;
    for (const step of steps) {
      if (!step.fill) { resolvedSteps.push(step); continue; }
      const transient = step.fill.transient === true && !/^broker/u.test(step.fill.value);
      const source = transient ? null : refs[index++];
      // OAUTHACCT: with site binding OFF, the account's own linked login needs no saved site: it serves the provider by who
      // it is (the link is the owner's explicit choice), unless something in it names another provider. ON: as before.
      const sourceServes = source && (siteBinding || source.entry.type === 'oauth-profile' || source.entry.id !== linkedId
        ? providerForOrigin(source.entry.origin) === identity.provider
        : loginServes(vault, source.entry, identity.provider, { chosen: true }));
      if (source && (!sourceServes
        || (source.entry.id !== identity.accountId && source.entry.id !== linkedId))) {
        fail('identity_account_mismatch', 'credential reference belongs to a different account; link or select that account explicitly');
      }
      const expectedOrigin = step.fill.expectedOrigin ?? oauthOriginOf(identity.provider);
      if (!providerLoginOrigins[identity.provider]?.includes(originOf(expectedOrigin))) {
        fail('identity_origin_mismatch', 'credentials may only fill the chosen provider sign-in origin');
      }
      if (source) assertBrokerEntrySite(source.entry, expectedOrigin, siteBinding);
      resolvedSteps.push({ fill: { selector: step.fill.selector, expectedOrigin: originOf(expectedOrigin),
        ...(source ? { source } : { value: step.fill.value, transient: true }) } });
    }
    const job = continuation(command, 'login', { identityId: identity.id ?? identity.identityId, accountId: identity.accountId,
      steps: resolvedSteps.map(step => step.fill?.source ? { fill: { selector: step.fill.selector, expectedOrigin: step.fill.expectedOrigin,
        entryId: step.fill.source.entry.id, origin: step.fill.source.entry.origin, field: step.fill.source.field } } : step) });
    return runContinuation(job, async () => {
      const id = identity.id ?? identity.identityId;
      if (!job.started) {
        const started = await kernelRequest({ op: 'login', identityId: id, url: command.url, navigate: command.navigate,
          steps: [], requestId: rpcRequestId(job, 'start'), timeoutMs: command.timeoutMs }, { timeoutMs: answerWithin(command) });
        if (started?.ok !== true) return job.result = { ...started, requestId: job.id };
        job.started = true;
      }
      for (; job.index < resolvedSteps.length; job.index++) {
        const step = resolvedSteps[job.index];
        let result;
        if (step.fill?.source) {
          const { entry, field } = step.fill.source;
          result = await fillCredential(job, { entryId: entry.id, field,
            target: { identityId: id, origin: step.fill.expectedOrigin, selector: step.fill.selector } });
          if (result?.ok === true) job.trace.push('fill');
        } else {
          result = await kernelRequest({ op: 'login', identityId: id, navigate: false, steps: [step],
            requestId: rpcRequestId(job, `step:${job.index}`), timeoutMs: command.timeoutMs }, { timeoutMs: answerWithin(command, [step]) });
          if (result?.ok === true && Array.isArray(result.trace)) job.trace.push(...result.trace.filter(item => typeof item === 'string'));
        }
        if (result?.ok !== true) return { ...result, requestId: job.id };
      }
      // A sign-in answers what its steps did and where it landed, as the
      // kernel's own sign-in always has (landedOn, trace).
      const observed = await kernelRequest({ op: 'observe', identityId: id,
        expectedAuthenticated: command.expectedAuthenticated }, { timeoutMs: answerWithin(command) });
      return job.result = { ...await completeSelection(identity, observed?.ok === true ? { ...observed, trace: [...job.trace] } : observed),
        requestId: job.id };
    });
  }

  const continuations = new Map();
  // The steps the kernel names as a person's (`src/pure/signin-step.mjs`, `needsPerson`): a live one is a transaction's state.
  const PERSON_STEPS = new Set(['account_not_signed_in', 'account_chooser', 'consent_more_than_sign_in', 'mfa', 'site_second_step', 'sign_in_method',
    'browser_refused', 'password_rejected', 'locked', 'unrecognised_page', 'consent', 'password_needed']);
  const activeTransactions = new Map(); // `${identityId}|${siteOrigin || 'provider'}` -> live job (Gate 3 / T6)
  const rpcRequestId = (job, phase) => createHash('sha256').update(`${job.id}:${phase}`).digest('hex');
  function continuation(command, kind, resolved) {
    const id = command.requestId ?? randomUUID();
    if (typeof id !== 'string' || !/^[A-Za-z0-9._:-]{1,128}$/u.test(id)) fail('identity_request_invalid', 'requestId must be a bounded token');
    const signature = JSON.stringify({ ...command, requestId: undefined, kind, resolved });
    const previous = continuations.get(id);
    if (previous) {
      if (previous.signature !== signature) fail('identity_request_conflict', 'requestId belongs to a different sign-in');
      if (previous.expiresAt < Date.now()) fail('identity_request_expired', 'sign-in continuation expired');
      return previous;
    }
    for (const [key, job] of continuations) if (job.expiresAt < Date.now()) continuations.delete(key);
    if (continuations.size >= 128) fail('identity_request_capacity', 'too many sign-in continuations');
    const job = { id, signature, index: 0, pending: null, started: false, performed: new Set(), trace: [], expiresAt: Date.now() + 300_000 };
    continuations.set(id, job); return job;
  }
  async function runContinuation(job, run) {
    if (job.terminalError) throw job.terminalError;
    // A repeated requestId returns the stored receipt without running another sign-in step.
    if (job.result) return { ...job.result, repeated: true };
    if (job.running) return job.running;
    job.running = run().catch(error => { throw Object.assign(error, { requestId: job.id }); });
    try { return await job.running; } finally { job.running = null; }
  }
  async function fillCredential(job, command) {
    if (typeof sharedFill !== 'function' || typeof sharedComplete !== 'function') {
      fail('broker_transfer_preflight_required', 'Identity credentials require the shared fill gate');
    }
    let result;
    try { result = job.pending ? await sharedComplete(job.pending) : await sharedFill(command); }
    catch (error) { job.terminalError = Object.assign(error, { requestId: job.id }); throw job.terminalError; }
    if (result?.transferId && ['broker_approval_pending', 'broker_relay_required', 'broker_approval_required'].includes(result.code)) job.pending = { ...job.pending, ...result };
    else if (result?.ok !== true) job.result = { ...(result ?? { ok: false, code: 'broker_transfer_refused' }), requestId: job.id };
    if (result?.ok === true) job.pending = null;
    return result;
  }

  // Select before opening a browser. Only this account's linked credential
  // entry may feed the routine sign-in; MFA and new consent stay pending.
  async function connect(command) {
    if (command.url !== undefined) originOf(command.url);
    const identity = await choose(command, { login: true });
    if (identity.ok === false) return identity;
    const vault = getVault();
    let account = null, source = null, savedCredentialSite, savedAccountProfile = false, addressField = null;
    let credentialSkipped = null, credentialBy = null, identifierFrom = null;   // GOOGLESIGNIN1212 T8
    if (vault?.isOpen) {
      const profile = vault.entriesByType('oauth-profile').find(e => e.id === identity.accountId);
      if (!profile) fail('broker_oauth_account_absent', 'saved account profile is unavailable');
      if (!browserAccount(vault, profile)
        || ['client id', 'client secret'].some(label => hasProfileField(vault, profile, label))) {
        fail('identity_profile_invalid', 'Choose a browser account profile, not an API-client entry.');
      }
      savedAccountProfile = true;
      account = fieldValue(vault, profile, 'account');
      const linkedId = fieldValue(vault, profile, 'credential entry');
      source = linkedId ? vault.list().entries.find(e => e.id === linkedId) : profile;
      // OAUTH16: a linked login belongs to the provider by the same recognition setup used (site, else email or title).
      const bindingOn = siteBindingOn();
      const linkServes = source && (source.type === 'oauth-profile' ? providerForOrigin(source.origin) === identity.provider
        : bindingOn ? providerForLogin(source)?.provider === identity.provider : loginServes(vault, source, identity.provider, { chosen: true }));
      // GOOGLESIGNIN1212 T8 (the a reviewer advisor's finding 1): a link to a login that is not this provider's password (a
      // "LinkedIn" login, one the provider rejected once) never strands the profile. The profile keeps its id and its
      // session; only that password is skipped (said in the reply), and the account signs in without it.
      if (source && !linkServes && source !== profile) {
        // Its address still names the account (an identifier, never its password).
        const skippedName = fieldValue(vault, source, 'UserName') || loginAddresses(vault, source)[0]?.address || null;
        credentialSkipped = { entryId: source.id, title: source.title || '' };
        // The identifier step may still use that login's address field (never its password).
        identifierFrom = fieldValue(vault, source, 'UserName') ? { entryId: source.id, field: 'UserName' }
          : loginAddresses(vault, source)[0] ? { entryId: source.id, field: loginAddresses(vault, source)[0].field } : null;
        source = profile;
        if (!account && skippedName) account = skippedName;
      }
      else if (!source || !linkServes) fail('identity_account_mismatch', 'linked credential must belong to the selected provider');
      if (source !== profile && !bindingOn) credentialBy = servingTier(source, identity.provider, { addresses: source.origin ? [] : loginAddresses(vault, source).map(row => row.address), dropped: droppedLogins(vault), chosen: true });
      if (['client id', 'client secret'].some(label => hasProfileField(vault, source, label))) {
        fail('identity_account_mismatch', 'an API-client entry cannot supply browser sign-in credentials');
      }
      const username = fieldValue(vault, source, 'UserName');
      // OAUTHACCT: binding OFF, a login with no UserName signs in as the address another of its fields holds.
      if (!bindingOn && !username && source.type !== 'oauth-profile') addressField = loginAddresses(vault, source)[0] ?? null;
      const name = username || addressField?.address;
      if (account && name && account.trim().toLowerCase() !== name.trim().toLowerCase()) fail('identity_account_mismatch', 'saved login name differs from the selected OAuth account');
      account ||= name;
      if (bindingOn) {
        const destination = providerLoginOrigins[identity.provider].find(origin => sameBrokerSite(source.origin, origin));
        assertBrokerEntrySite(source, destination, true);
        savedCredentialSite = brokerSite(source.origin);
      }
    }
    const resolvedId = identity.id ?? identity.identityId;
    // A route/hash change does not replace custody of the same account/site sign-in. entryUrl below remains the
    // original recovery entry, while standalone provider connections retain their own transaction namespace.
    const txEntry = command.siteOrigin ? `relying:${new URL(command.siteOrigin).origin}`
      : command.url ? String(command.url) : 'provider';
    const txKey = `${resolvedId}|${txEntry}`;
    // Gate (3) / T6: join a concurrent or live unexpired transaction by `(identityId, siteOrigin)`.
    // On `submit: false`, NEVER continue an old actionable plan: inspect fresh without mutating or executing!
    const namedTx = command.requestId ? continuations.get(command.requestId) : null;
    if (namedTx && namedTx.txKey !== txKey) fail('identity_request_conflict', 'requestId belongs to a different sign-in');
    const liveTx = command.restart !== true ? (namedTx ?? activeTransactions.get(txKey)) : null;
    const reusedTx = liveTx && liveTx.expiresAt > Date.now() && !liveTx.terminalError && !liveTx.result ? liveTx : null;
    // A no-submit call over NO live transaction is a look and nothing else: it never becomes the transaction.
    const lookOnly = command.submit === false && !reusedTx;
    const job = reusedTx ?? continuation(command, 'connect', { identityId: resolvedId, accountId: identity.accountId, sourceId: source?.id, sourceOrigin: source?.origin, account });
    if (!reusedTx) {
      job.entryUrl = command.url ?? null;
      job.txKey = txKey;
      job.expiresAt = Math.max(job.expiresAt, Date.now() + 600_000);
      if (!lookOnly) activeTransactions.set(txKey, job);
    } else if (command.submit !== false && !job.running) {
      // Gate (3): on a non-concurrent resume, always re-inspect the live page before acting (never replay a stale
      // retained plan) and allow re-activating a relying-site button if a previous person step expired and returned!
      job.plan = null;
      job.resuming = true;
      if (command.url && !job.entryUrl) job.entryUrl = command.url;
    }
    const id = identity.id ?? identity.identityId;
    // Inspection is separate from the action continuation, including while that continuation is running.
    // Joining its action result would incorrectly report a submit for this no-submit request.
    if (command.submit === false) {
        if (job.running) await job.running.catch(() => {});
        const live = await kernelRequest({ op: 'privateConnectInspect', identityId: id, account,
          ...(command.siteOrigin ? { siteOrigin: command.siteOrigin } : {}),
          submit: false, timeoutMs: 2_500 }, { timeoutMs: 4_000 });
        return { ok: true, submitted: false, authenticated: false, state: 'not_submitted',
          ...(live?.stepKind ? { stepKind: live.stepKind, pendingAction: live.pendingAction ?? live.stepKind } : {}),
          ...(live?.humanStep ? { humanStep: live.humanStep } : {}),
          ...(live?.challengeId ? { challengeId: live.challengeId } : {}),
          ...(live?.next ? { next: live.next } : {}), requestId: job.id };
    }
    return runContinuation(job, async () => {
      // Each active command shares one budget across inspections and actions.
      // Returning for a broker approval ends that run; an explicit resume gets
      // its own budget without ever replaying a completed transfer or submit.
      const budget = Number.isSafeInteger(command.timeoutMs) && command.timeoutMs >= 1_000
        && command.timeoutMs <= 300_000 ? command.timeoutMs : 45_000;
      const deadline = Date.now() + budget;
      const remaining = () => Math.max(0, deadline - Date.now());
      const stop = async result => {
        let details = result;
        if (!details.stoppedAt || !details.next) {
          details = await kernelRequest({ op: 'privateConnectInspect', identityId: id, stopOnly: true,
            timeoutMs: Math.max(1, Math.min(250, remaining())) }, { timeoutMs: 1_000 }).catch(() => null);
        }
        return { ...result, stoppedAt: details?.stoppedAt ?? {
          origin: job.plan?.surface?.origin ?? null, path: null, title: null, heading: null,
        }, next: result?.next ?? details?.next ?? { op: 'describe', identityId: id },
        ...(details?.humanStep ? { humanStep: details.humanStep } : {}),
        ...(details?.challengeId ? { challengeId: details.challengeId } : {}), requestId: job.id };
      };
      for (let round = 0; round < 12; round++) {
        if (!remaining() || round > 0 && remaining() < 5_000) return stop({ ok: false, code: 'identity_connect_timeout' });
        if (!job.plan) {
          const inspectTimeout = Math.max(1, remaining());
          // Gate (3): pass `url` on initial start (`!job.started`) AND on a resumed entry (`round === 0 && job.resuming`,
          // with `navigate: false` so a live page stays untouched while a restarted/blank kernel re-opens the relying
          // site entry!). On later rounds (`round > 0`) of the same loop, omit `url` so the live page advances naturally.
          const navUrl = job.entryUrl ?? command.url;
          // P18: `submit: false` never navigates (a live person step is left exactly as it is).
          // Gate (3): the entry is LOADED (`navigate: true`) once per transaction, on its first look. Every later look
          // of the same transaction (a resume, a concurrent call) may only hand the entry to a kernel whose page is
          // blank, with `navigate: false`; a live page is never loaded again over a person step in flight.
          const firstLook = !job.started;
          const sendEntry = command.submit !== false && (firstLook || (round === 0 && job.resuming === true));
          const navigate = firstLook ? command.navigate === true : false;
          const plan = await kernelRequest({ op: 'privateConnectInspect', identityId: id, account, transactionId: job.id,
            savedAccountProfile,
            ...(command.siteOrigin ? { siteOrigin: command.siteOrigin } : {}),
            ...(command.submit === false ? { submit: false } : {}),
            verifyProvider: command.expectedAuthenticated == null
              && providerEvidenceDestinations(identity.provider, { account }).some(row => row.expectedAuthenticated !== null),
            ...(sendEntry && navUrl ? { url: navUrl, navigate } : {}),
            ...(savedCredentialSite === undefined ? {} : { savedCredentialSite }),
            expectedAuthenticated: command.expectedAuthenticated, timeoutMs: inspectTimeout }, { timeoutMs: answerWithin({ timeoutMs: inspectTimeout }) });
          job.started = true;
          // GOOGLESIGNIN1212 T8: a login of any tier but a saved provider site or a provider title (the address tier, a
          // person-linked Workspace login) that the provider's own page has just rejected is dropped for good from this
          // provider's passwords, and the agent asks the person. Recorded WHATEVER the session save said (the Advisor, (b));
          // the reply promises "not used again" only when the vault write succeeded.
          if (plan?.stepKind === 'password_rejected' && credentialBy !== null && !['site', 'title'].includes(credentialBy) && source?.type !== 'oauth-profile' && job.filledPassword) {
            const dropped = await dropRejectedLink(vault, identity, source).catch(() => false);
            if (activeTransactions.get(txKey) === job) activeTransactions.delete(txKey);
            return stop({ ok: false, code: 'password_rejected', stepKind: 'password_rejected', droppedLink: dropped,
              next: { say: dropped ? 'The provider said the saved password is wrong; it will not be used again. Ask the person for the password.'
                : 'The provider said the saved password is wrong, and that could not be recorded (the vault could not be written): ask the person for the password, and do not retry with the saved one.' } });
          }
          if (plan?.ok !== true) return stop(plan ?? { ok: false, code: 'identity_operation_failed' });
          if (!plan.planId) {
            const result = await completeSelection(identity, { ...plan, requestId: job.id, ...(credentialSkipped ? { credentialSkipped } : {}) });
            const resumableStop = plan.challenge === true || Boolean(plan.humanStep)
              || ['mfa', 'site_second_step', 'sign_in_method', 'consent_more_than_sign_in', 'site_did_not_accept', 'site_sign_in_pending'].includes(plan.stepKind);
            if (plan.authenticated === true) {
              job.result = result;
              if (activeTransactions.get(txKey) === job) activeTransactions.delete(txKey);
            } else if (plan.submitted === false || !resumableStop) {
              if (activeTransactions.get(txKey) === job) activeTransactions.delete(txKey);
            }
            return result;
          }
          // Gate (3): on a resumed call (`job.resuming === true`), if the page is back on a relying-site `provider`
          // control (e.g. an expired step closed and returned to the entry), retire the old step and allow starting fresh!
          const surfKey = JSON.stringify(plan.surface);
          if (job.resuming === true && plan.surface?.kind === 'provider') {
            job.performed.delete(surfKey);
            job.resuming = false;
          }
          // The press moved the sign-in into a live popup (a person step stands there): answer that step, never
          // "transition pending" and never a second press of the same control.
          if (plan.stepKind && PERSON_STEPS.has(plan.stepKind) && plan.stepKind !== 'unrecognised_page') { /* answered below */ }
          else if (job.performed.has(surfKey)) {
            const live = await kernelRequest({ op: 'privateConnectInspect', identityId: id, stopOnly: true, timeoutMs: 1_000 }, { timeoutMs: 1_500 }).catch(() => null);
            if (live && PERSON_STEPS.has(live.stepKind ?? '') && (live.humanStep || live.challengeId || live.stepKind !== 'mfa')) {
              return { ...live, requestId: job.id };
            }
            return stop({ ok: false, code: 'identity_transition_pending' });
          }
          job.plan = plan; job.index = 0;
        }
        const plan = job.plan;
        const fields = [['usernameSelector', 'UserName'], ['passwordSelector', 'Password']].filter(([selector]) => plan.surface?.[selector]);
        for (; job.index < fields.length; job.index++) {
          if (!remaining()) return stop({ ok: false, code: 'identity_connect_timeout' });
          const [selector, label] = fields[job.index];
          let field = label;
          if (!source) return stop({ ok: false, code: 'broker_locked' });
          let fromEntry = source.id;
          if (field === 'UserName' && vault.fieldIsEmpty?.(source.id, field) && source.type === 'oauth-profile') field = 'account';
          else if (field === 'UserName' && addressField && vault.fieldIsEmpty?.(source.id, field)) field = addressField.field;
          // GOOGLESIGNIN1212 T8: a skipped link's address still fills the identifier when the profile holds none.
          if (field === 'account' && vault.fieldIsEmpty?.(source.id, field) && identifierFrom) { fromEntry = identifierFrom.entryId; field = identifierFrom.field; }
          if (vault.fieldIsEmpty?.(fromEntry, field)) {
            // GOOGLESIGNIN1212 (the owner's rule: set-up works without a stored password): no eligible password for this
            // account is no dead end; the agent asks the person for it.
            if (field === 'Password') return stop({ ok: false, code: 'password_needed', stepKind: 'password_needed',
              ...(credentialSkipped ? { credentialSkipped } : {}),
              next: { say: 'Ask the person for this account\'s password (or to sign it in once from Broker > Accounts); no saved password is this provider\'s.' } });
            return stop({ ok: false, code: 'broker_field_absent' });
          }
          const result = await fillCredential(job, { entryId: fromEntry, field,
            target: { identityId: id, origin: plan.surface.origin, selector: plan.surface[selector] } });
          if (result?.ok === true && field === 'Password') job.filledPassword = true;
          if (result?.ok !== true) {
            const stopped = await stop(result ?? { ok: false, code: 'broker_transfer_refused' });
            if (job.result) job.result = stopped;
            return stopped;
          }
        }
        if (!remaining()) return stop({ ok: false, code: 'identity_connect_timeout' });
        const advanceTimeout = Math.max(1, remaining());
        const advanced = await kernelRequest({ op: 'privateConnectAdvance', identityId: id, planId: plan.planId,
          timeoutMs: advanceTimeout }, { timeoutMs: answerWithin({ timeoutMs: advanceTimeout }) });
        if (advanced?.ok !== true) return job.result = await stop(advanced ?? { ok: false, code: 'identity_operation_failed' });
        job.performed.add(JSON.stringify(plan.surface));
        job.plan = null;
      }
      return stop({ ok: false, code: 'identity_steps_exhausted' });
    });
  }

  // Scoped operations on one chosen account's browser session. None of them
  // reads the vault's values; forget never touches the vault at all.
  const scoped = op => async command => {
    if (!command.identityId && !command.accountId && !command.provider) {
      fail('identity_account_required', `choose the account to ${op}`);
    }
    const identity = await choose(command);
    if (identity.ok === false) return identity;
    const result = await kernelRequest({ op, identityId: identity.id ?? identity.identityId,
      ...(op === 'forget' && command.device === true ? { device: true } : {}),
      ...(op === 'observe' && command.expectedAuthenticated !== undefined
        ? { expectedAuthenticated: command.expectedAuthenticated } : {}) }, { timeoutMs: answerWithin(command) });
    return op === 'observe' ? completeSelection(identity, result) : result;
  };

  async function pin(command) {
    if (!command.identityId && !command.accountId && !command.provider) {
      fail('identity_account_required', 'choose the account to pin');
    }
    const identity = await choose(command);
    if (identity.ok === false) return identity;
    return kernelRequest({ op: 'pin', identityId: identity.id ?? identity.identityId,
      ...(Object.hasOwn(command, 'idle') ? { idle: command.idle } : {}) }, { timeoutMs: answerWithin(command) });
  }

  // The account's page, driven like any other page (2026-09-24): the account
  // is chosen exactly as a read chooses it, then the kernel acts on that
  // account's page. No vault value is read: fills are plain, non-secret text.
  // The session process mints this scope. Neither the session label, the
  // caller's agent name nor a tab ID obtained from another caller grants it.
  const tabScope = randomUUID();
  async function tab(command, epoch = 0) {
    if (typeof command.identityId !== 'string' || !command.identityId) fail('identity_account_required', 'name the exact account');
    return page(command, `${tabScope}:${epoch}`);
  }
  async function page(command, tabOwner = null) {
    const identity = await chooseNamed(command);
    if (identity.ok === false) return identity;
    const id = identity.id ?? identity.identityId;
    if (!id || id === 'default') fail('identity_account_required', 'choose the account whose page to drive');
    return kernelRequest({ ...(tabOwner ? { op: 'tab', tabOwner, tabId: command.tabId, url: command.url } : { op: 'page' }),
      identityId: id, action: command.action, label: command.label,
      value: command.value, phrase: command.phrase, group: command.group, checked: command.checked,
      // POSITION: account-lane clicks and drags must receive the same point and observed surface size as the front door.
      at: command.at, of: command.of, drop: command.drop,
      limit: command.limit, timeoutMs: command.timeoutMs, paths: command.paths, path: command.path,
      viaPhrase: command.viaPhrase, download: command.download, awaitReply: command.awaitReply,
      replyTimeoutMs: command.replyTimeoutMs, pick: command.pick, key: command.key, links: command.links,
      dialog: command.dialog, within: command.within, to: command.to, toPick: command.toPick, times: command.times,
      text: command.text, around: command.around, query: command.query, what: command.what, fields: command.fields, budget: command.budget, sort: command.sort, keys: command.keys, like: command.like, carry: command.carry,
      since: command.since, body: command.body, contains: command.contains,
      // ACCTEVAL: eval's program and its one option.
      source: command.source, expression: command.expression, autoreturn: command.autoreturn,
      // IMAGE27: the picture's bytes inline (the owner sets it; never a caller's key), and the original's file.
      bytes: command.bytes, original: command.original, words: command.words,
      // PROVIDERKEEP1112 part D: waitFor's own words (text and timeoutMs travel above).
      gone: command.gone,
      // PROVIDERKEEP1112 part D, lift 2: closePopup's window id.
      popup: command.popup,
      // PROVIDERKEEP1112 part D (D08): settle's bound.
      ms: command.ms },
    { timeoutMs: answerWithin(command) });
  }

  // PROVIDERKEEP1112 part D, D09: a task read (finish's and verify's) on the account's own page, chosen as page chooses it.
  async function taskRead(command) {
    const identity = await chooseNamed(command);
    if (identity.ok === false) return identity;
    const id = identity.id ?? identity.identityId;
    if (!id || id === 'default') fail('identity_account_required', 'choose the account whose page to read');
    return kernelRequest({ op: 'taskRead', identityId: id, kind: command.kind, input: command.input ?? {} }, { timeoutMs: 30_000 });
  }

  // Move the account's page to a url — the page its actions then act on.
  async function navigate(command) {
    originOf(command.url);
    const identity = await chooseNamed(command);
    if (identity.ok === false) return identity;
    const id = identity.id ?? identity.identityId;
    if (!id || id === 'default') fail('identity_account_required', 'choose the account whose page to move');
    const result = await kernelRequest({ op: 'navigate', identityId: id, url: command.url, timeoutMs: command.timeoutMs,
      ...(Number.isSafeInteger(command.wallPatienceMs) ? { wallPatienceMs: command.wallPatienceMs } : {}) },
    { timeoutMs: answerWithin(command) + 45_000 });
    return completeSelection(identity, result);
  }

  async function respondToChallenge(command) {
    if (!command.identityId) fail('identity_account_required', 'a challenge response requires its exact identityId');
    if (typeof command.challengeId !== 'string' || command.challengeId.length > 64
      || typeof command.code !== 'string' || !/^\d{4,10}$/u.test(command.code)) {
      fail('identity_challenge_invalid', 'a challenge response requires its id and transient MFA digits');
    }
    const identity = await choose({ identityId: command.identityId });
    if (identity.ok === false) return identity;
    const requestId = command.requestId ?? randomUUID();
    const request = { op: 'respondToChallenge', identityId: identity.id ?? identity.identityId,
      challengeId: command.challengeId, code: command.code, requestId,
      expectedAuthenticated: command.expectedAuthenticated };
    try { return await completeSelection(identity, await kernelRequest(request, { timeoutMs: answerWithin(command) })); }
    catch (error) { throw Object.assign(error, { requestId }); }
    finally { request.code = ''; }
  }

  // The owner supplies its actual bound path without opening or inspecting a
  // vault. A separately updated binding must not change this owner's scope.
  // SIGNINSUGGEST01432 (A): beside the provider accounts remembered for a site, a lazy, value-free reader of the saved logins
  // that fit a sign-in form there (src/apc-signin-links.mjs signInOffer). Not enumerable: the provider map is as before.
  function rememberedAccounts(siteOrigin, options = {}) {
    const remembered = rememberedProviderAccounts(siteOrigin, options);
    try {
      Object.defineProperty(remembered, SIGNIN_OFFER_READER, { enumerable: false, value: () => {
        let vault = null;
        try { vault = getVault?.() ?? null; } catch { vault = null; }
        let siteBinding = true;
        try { siteBinding = siteBindingOn(); } catch { siteBinding = true; }
        return signInOffer({ vault, origin: siteOrigin, siteBinding, titleHint: titleMatchesDomain,
          vaultFile: typeof options?.vaultPath === 'string' ? options.vaultPath : null });
      } });
    } catch { /* a frozen map offers nothing more */ }
    return remembered;
  }
  function rememberedProviderAccounts(siteOrigin, { vaultPath } = {}) {
    if (!siteOrigin) return {};
    try {
      if (!vaultPath) return {};
      const origin = normalizeSiteOrigin(siteOrigin);
      return Object.fromEntries(listExplicitSiteAccounts(loadApcSettings(settingsOptions), vaultPath, settingsOptions)
        .filter(row => row.origin === origin)
        .map(row => [row.provider, identityIdForAccount(row.provider, row.accountId)]));
    } catch { return {}; }
  }

  function offerFromKernel(kernel) {
    if (kernel?.unavailable === true || !Array.isArray(kernel?.identities)) return { ok: true,
      accountOfferRows: { available: false, reason: 'Identity registry is unreadable. Inspect and recover the identity registry, then retry.' }, unindexedCount: 0 };
    const accounts = kernel.identities.filter(row => {
      try { return !!row?.provider && !!row.accountId && row.id === identityIdForAccount(row.provider, row.accountId); }
      catch { return false; }
    });
    const unindexedCount = accounts.filter(row => !['browser', 'api'].includes(row.profileKind)).length;
    const accountOfferRows = accounts.flatMap(row => {
      if (row.profileKind !== 'browser') return [];
      const step = row.humanStep;
      const resumable = kernel.online === true && step?.kind === 'enter_code' && step.status === 'waiting'
        && step.canSubmitCode === true && typeof step.id === 'string' && step.id.length > 0 && step.id.length <= 64
        && Date.parse(step.expiresAt) > Date.now();
      const lastVerifiedAt = typeof row.lastVerifiedAt === 'string' && Number.isFinite(Date.parse(row.lastVerifiedAt))
        ? row.lastVerifiedAt : null;
      const state = resumable ? 'needs_code' : kernel.online !== true ? (lastVerifiedAt ? 'ready' : 'needs_sign_in')
        : row.state === 'authenticated' ? 'ready' : 'needs_sign_in';   // GOOGLESIGNIN1212 finding 6: current state, not history
      const identityId = row.id;
      return [{ identityId, provider: row.provider, label: row.label || 'Untitled account', state, lastVerifiedAt,
        ...(resumable ? { pendingAction: 'enter_code', resume: { op: 'identityRespondChallenge', identityId, challengeId: step.id } }
          : state === 'needs_sign_in' ? { resume: { op: 'identityConnect', identityId } } : {}) }];
    });
    return { ok: true, accountOfferRows, unindexedCount };
  }

  // OAUTH16: read only after a sign-in page is detected (the offer's cache holds the answer like the registry's):
  // the vault's provider logins, and a reader of the person's per-provider default and mode for each offer.
  async function offerStatus({ readStatus = kernelStatus } = {}) {
    const offer = offerFromKernel(await readStatus({ passive: true }));
    let vault;
    try { vault = oauthVaultLogins(getVault(), { siteBinding: siteBindingOn() }); } catch { vault = { available: false, reason: 'vault_unreadable' }; }
    return { ...offer, vaultLogins: vault, readPreferences: () => {
      const settings = loadApcSettings(settingsOptions);
      // ACCOUNTORDER: the person's stored order rides with the default and mode (absent when none: offers as before).
      const order = readAccountOrder(settingsOptions);
      return { ...Object.fromEntries(OAUTH_DEFAULT_PROVIDERS.map(provider => [provider,
        order[provider].length ? { ...oauthPreference(settings, provider), order: [...order[provider]] } : oauthPreference(settings, provider)])),
        providerRank: readProviderRank(settingsOptions) };
    } };
  }

  async function status() {
    let kernel = await kernelStatus();
    const vault = getVault();
    // Passive when offline; only an already-running kernel can receive a
    // best-effort backfill. Register failure must never hide the listing.
    if (vault?.isOpen && kernel?.online === true && kernel?.unavailable !== true && Array.isArray(kernel?.identities)) {
      const entries = vault.entriesByType('oauth-profile');
      const identities = [];
      for (const row of kernel.identities) {
        let entry;
        try {
          entry = entries.find(item => item.id === row.accountId && providerForOrigin(item.origin) === row.provider
            && row.id === identityIdForAccount(row.provider, item.id));
        } catch { /* an unclassifiable row stays unindexed */ }
        if (!entry) { identities.push(row); continue; }
        const kind = profileKind(vault, entry);
        const label = entry.title || 'Untitled account';
        if (row.profileKind !== kind || row.label !== label) {
          try {
            const updated = await kernelRequest({ op: 'register', identityId: row.id, provider: row.provider,
              accountId: row.accountId, label, profileKind: kind });
            if (updated?.ok !== true) { identities.push(row); continue; }
          } catch { identities.push(row); continue; }
        }
        identities.push({ ...row, profileKind: kind, label });
      }
      kernel = { ...kernel, identities };
    }
    const accounts = vault?.isOpen ? listBrokerIdentities(vault.list(), kernel) : null;
    const accountOrder = orderStatus();
    return { ...offerFromKernel(kernel), kernel, accounts, ...(accountOrder ? { accountOrder } : {}) };
  }
  // ACCOUNTORDER 6.9: identityStatus lists the person's order per provider (only where a default or an order exists, so an
  // install without either answers as before). No op writes it: the order is the person's, arranged in Broker › Accounts.
  function orderStatus() {
    try {
      const settings = loadApcSettings(settingsOptions), order = readAccountOrder(settingsOptions);
      const rows = OAUTH_DEFAULT_PROVIDERS.flatMap(provider => {
        const { default: chosen, mode } = oauthPreference(settings, provider);
        const ids = effectiveOrder({ stored: order[provider], defaultId: chosen });
        return ids.length ? [[provider, { default: chosen, mode, order: ids, top: orderTopWords({ defaultId: chosen, mode }),
          note: 'The default is the top of your user\'s order (Broker › Accounts); accounts not listed follow it. Only your user arranges it.' }]] : [];
      });
      return rows.length ? Object.fromEntries(rows) : null;
    } catch { return null; }
  }

  return { setup, oauthRef, resolveOAuthRef, read, login, connect, respondToChallenge, page, tab, navigate, taskRead,
    observe: scoped('observe'), close: scoped('close'),
    forget: scoped('forget'), pin, status, offerStatus, rememberedAccounts };
}
