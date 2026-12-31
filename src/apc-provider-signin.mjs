// PROVIDERKEEP1112 Part A (DIAGNOSIS-AND-PLAN.md A2-A5; qa/providerkeep1112/ROWS.md rows 6, 7, 8, 10):
// One-call provider sign-in routed through the account's own persistent Firefox profile (Google, Microsoft, GitHub, Apple).
//
// Invariants:
// - On a relying site showing a provider button (Row 6): if an account is selected (remembered on the site, user's
//   default with mode 'use', named login, or explicit provider/identityId), `signIn` opens the relying site in that
//   account's own persistent profile, activates the provider control there, and completes sign-in in ONE call.
// - On a provider's own page reached in the session lane (Row 7): `signIn` submits ZERO credentials in the session lane
//   when an eligible account profile exists or can be set up. It returns to the relying site in the account's own profile,
//   completes sign-in there, and reports `lane: 'account', laneChanged: true, fromLane: 'session'`.
// - If the chosen vault login has no account profile yet (Row 8): this same `signIn` call creates exactly one browser
//   profile (`identitySetup`) and reuses it on every subsequent call.
// - When no account lane is available (Row 10): returns `null` so `signInOp` falls back cleanly to the existing
//   session-lane password route unchanged.
//
// Security boundary: this module NEVER reads a password value from the vault and NEVER logs credentials.
// All credential delivery inside the account profile flows through `identityBridge.connect` (the sealed broker bridge).
import { maskAccountLabel } from './pure/sign-in-accounts.mjs';
import { releaseBrokerValue } from './apc-broker-value-release.mjs';
import {
  OAUTH_PROVIDER_DESCRIPTORS,
  identityIdForAccount,
  providerForOrigin,
} from './apc-broker-identities.mjs';
import { classifySignInReply, orderedProviders, seenSignInControls } from './pure/sign-in-accounts.mjs';
import { nextActionForStep, nextTextOf } from './pure/signin-step.mjs';
import { sameBrokerSite } from './apc-broker-site.mjs';
import { PERSONAL_ENTRY_TYPES } from './apc-broker-personal.mjs';
import { findBrokerEntries } from './apc-broker-find.mjs';
import { oauthVaultLogins } from './apc-identity-broker-bridge.mjs';
import { providerSignInUrl } from './apc-provider-evidence.mjs';
import { accountOrderRegistryRows } from './apc-account-order.mjs';
import { ACCOUNT_ORDER_MAX, orderRows, withLinkedAccountRanks } from './pure/account-order.mjs';

const SUPPORTED_PROVIDERS = new Set(Object.keys(OAUTH_PROVIDER_DESCRIPTORS));
const loginCapable = entry => !PERSONAL_ENTRY_TYPES.has(entry?.type)
  && entry?.type !== 'oauth-profile'
  && Array.isArray(entry?.fields)
  && entry.fields.some(field => field?.label === 'Password');
const maskWords = (v, max = 80) => `${v ?? ''}`.normalize('NFKC').replace(/[\u0000-\u001f\u007f]/gu, ' ').replace(/\s+/gu, ' ').trim().slice(0, max);

function originOf(url) {
  try {
    const u = new URL(url);
    return ['https:', 'http:'].includes(u.protocol) && !u.username && !u.password ? u.origin : null;
  } catch { return null; }
}

function linkedCredentialId(vault, profile) {
  if (!vault?.isOpen || !profile?.fields?.some(f => f.label === 'credential entry' && f.protected === false)) return null;
  try { return releaseBrokerValue(vault, profile.id, 'credential entry') || null; } catch { return null; }
}

function isBrowserOAuthProfile(vault, entry) {
  if (!entry || entry.type !== 'oauth-profile') return false;
  const hasNonEmpty = label => entry.fields?.some(f => f.label === label) && !vault.fieldIsEmpty?.(entry.id, label);
  if (hasNonEmpty('client id') || hasNonEmpty('client secret') || hasNonEmpty('refresh token')) return false;
  if (entry.fields?.some(f => f.label === 'profile kind' && f.protected === false)) {
    try { if (releaseBrokerValue(vault, entry.id, 'profile kind') === 'api-client') return false; } catch { /* ignore */ }
  }
  return true;
}

/**
 * Extract provider controls visible on the current session-lane surface (main document + frames),
 * matching PROVIDERHINT01428's exact control & frame-origin recognition.
 */
export function surfaceProviderControls(surface) {
  const frames = Array.isArray(surface?.frames) ? surface.frames : [];
  const raw = [
    ...[...new Set(frames.flatMap(row => (Array.isArray(row?.facts?.providerControls) ? row.facts.providerControls : [])))].map(phrase => ({ phrase })),
    ...frames.filter(row => row?.main !== true && typeof row?.origin === 'string').map(row => ({ frameOrigin: row.origin })),
  ];
  return seenSignInControls(raw) ?? [];
}

/**
 * Detect whether the current page is (a) a provider's own sign-in page, (b) a relying site offering provider button(s),
 * or (c) neither. Supports both real provider origins and constructed loopback fixture providers via `providerForOrigin`.
 */
export function detectProviderSignInContext({
  pageUrl = null,
  pageOrigin = null,
  formOrigin = null,
  surface = null,
  command = {},
  providerFor = providerForOrigin,
} = {}) {
  const activeUrl = typeof pageUrl === 'string' && pageUrl ? pageUrl : pageOrigin;
  const activeOrigin = pageOrigin ?? originOf(activeUrl);
  const directProvider = (typeof providerFor === 'function' ? (providerFor(formOrigin ?? activeOrigin) ?? providerFor(activeOrigin)) : null);
  const controls = surfaceProviderControls(surface);
  const classified = activeUrl ? classifySignInReply({ url: activeUrl, controls }, activeUrl) : { page: null, providers: [] };

  // 1. Currently standing on a provider's own sign-in page (Google / Microsoft / GitHub / fixture provider).
  const isProviderPage = (classified.page === 'provider' && classified.providers.length > 0)
    || (directProvider !== null && (directProvider !== 'github' || /\/(?:login|session|login\/oauth\/authorize)(?:\/|$)/iu.test((() => { try { return new URL(activeUrl).pathname; } catch { return ''; } })())));
  if (isProviderPage) {
    const provider = classified.page === 'provider' ? classified.providers[0] : directProvider;
    return { mode: 'provider_page', providers: [provider], controls };
  }

  // 2. Currently standing on a relying site showing provider button(s) (or caller explicitly named provider/identityId).
  const offered = new Set(classified.page === 'relying' ? classified.providers : []);
  if (typeof command.provider === 'string' && SUPPORTED_PROVIDERS.has(command.provider.toLowerCase())) {
    offered.add(command.provider.toLowerCase());
  }
  if (offered.size > 0 || typeof command.identityId === 'string') {
    return { mode: 'relying_page', providers: [...offered], controls };
  }
  return { mode: 'none', providers: [], controls };
}

/**
 * Match `command.login` (by entry id, title, or words) against BOTH saved browser `oauth-profile` entries
 * and regular vault login entries. Returns `{ entry, kind: 'profile' | 'login' }` or `{ ambiguous: [...] }` or `null`.
 */
function resolveNamedAccountOrLogin(vault, loginQuery, allowedProviders, { siteBinding, serves }) {
  if (typeof loginQuery !== 'string' || !loginQuery.trim()) return null;
  const entries = vault.list().entries;
  const wanted = loginQuery.normalize('NFC').trim();
  const wantedLower = wanted.toLowerCase();

  // 1. Exact ID match (profile or login).
  const byId = entries.find(e => e.id === wanted);
  if (byId) {
    if (isBrowserOAuthProfile(vault, byId)) {
      const p = providerForOrigin(byId.origin);
      if (p && (!allowedProviders.length || allowedProviders.includes(p))) return { entry: byId, kind: 'profile', provider: p };
    }
    if (loginCapable(byId)) {
      const p = allowedProviders.find(prov => serves?.(vault, byId, prov, { siteBinding, chosen: true }) === true)
        ?? [...SUPPORTED_PROVIDERS].find(prov => serves?.(vault, byId, prov, { siteBinding, chosen: true }) === true) ?? null;
      return { entry: byId, kind: 'login', provider: p };
    }
    return null;
  }

  // 2. Match browser oauth-profile by title/account.
  const profiles = entries.filter(e => isBrowserOAuthProfile(vault, e))
    .map(e => ({ entry: e, provider: providerForOrigin(e.origin) }))
    .filter(r => r.provider && (!allowedProviders.length || allowedProviders.includes(r.provider)));
  const exactProfile = profiles.filter(r => (r.entry.title ?? '').normalize('NFC').trim().toLowerCase() === wantedLower);
  if (exactProfile.length === 1) return { entry: exactProfile[0].entry, kind: 'profile', provider: exactProfile[0].provider };
  if (exactProfile.length > 1) return { ambiguous: exactProfile.map(r => ({ id: r.entry.id, title: maskAccountLabel(r.entry.title ?? ''), provider: r.provider, kind: 'profile' })) };

  // 3. Match regular vault logins by title or brokerFind words.
  const capable = entries.filter(loginCapable);
  let matchedLogins = capable.filter(e => (e.title ?? '').normalize('NFC').trim().toLowerCase() === wantedLower);
  if (!matchedLogins.length) {
    try {
      const found = findBrokerEntries(capable, wanted, { limit: 6 });
      if (found?.entries?.length) matchedLogins = found.entries.map(r => capable.find(e => e.id === r.id)).filter(Boolean);
    } catch { /* ignore */ }
  }
  if (matchedLogins.length === 1) {
    const entry = matchedLogins[0];
    const p = allowedProviders.find(prov => serves?.(vault, entry, prov, { siteBinding, chosen: true }) === true) ?? null;
    return { entry, kind: 'login', provider: p };
  }
  if (matchedLogins.length > 1) {
    return { ambiguous: matchedLogins.slice(0, 5).map(e => ({ id: e.id, title: maskAccountLabel(e.title ?? ''), kind: 'login' })) };
  }
  return null;
}

/**
 * Find an existing browser `oauth-profile` for a given vault login entry (avoiding duplicate profile creation, Row 8).
 */
export function findLinkedProfileForLogin(vault, provider, loginEntryId) {
  if (!vault?.isOpen || !provider || !loginEntryId) return null;
  for (const entry of vault.entriesByType('oauth-profile')) {
    if (!isBrowserOAuthProfile(vault, entry)) continue;
    if (providerForOrigin(entry.origin) !== provider) continue;
    if (linkedCredentialId(vault, entry) === loginEntryId) return entry;
  }
  return null;
}

/**
 * Decide whether `signIn` should route through the persistent account profile (Parts A2-A5; Rows 6, 7, 8, 10).
 * Pure selection over vault metadata, kernel status, site remembered accounts, and user OAuth preferences.
 */
export function planProviderAccountSignIn({
  context,
  command = {},
  vault,
  settings = {},
  serves,
  providerFor = providerForOrigin,
  kernelStatus = null,
  rememberedAccounts = {},
  preferences = {},
  providerRank = null,
  relyingOrigin = null,
  hasLocalSiteLogin = false,
  hasPasswordForm = true,
} = {}) {
  if (!context || context.mode === 'none' || !vault?.isOpen) return { route: false };
  // On a relying site, explicit form-box targeting (`fields` or `within`) stays on the local form unless caller
  // explicitly named `provider` or `identityId`. On a provider's OWN page (Row 07, Verifier fault #1), account-lane
  // enforcement is UNCONDITIONAL regardless of `fields` or `within`!
  if (context.mode === 'relying_page' && (command.fields || command.within) && !command.provider && !command.identityId && !command.accountId) {
    return { route: false };
  }

  const siteBinding = settings?.siteBinding === true;
  const providers = orderedProviders(context.providers, providerRank);
  const entries = vault.list().entries;
  const statusRows = Array.isArray(kernelStatus?.identities) ? kernelStatus.identities : [];
  const statusById = new Map(statusRows.map(r => [r.id ?? r.identityId, r]));
  const savedProfiles = entries
    .filter(e => isBrowserOAuthProfile(vault, e))
    .map(e => {
      const p = providerForOrigin(e.origin);
      const id = p ? identityIdForAccount(p, e.id) : null;
      const runtime = id ? statusById.get(id) : null;
      // GOOGLESIGNIN1212 finding 6: current evidence orders the choice (signed in now), not a past verification's timestamp.
      const verified = runtime?.state === 'authenticated';
      return {
        entry: e,
        provider: p,
        identityId: id,
        linkedLoginId: linkedCredentialId(vault, e),
        // P05 (the Verifier's CANNOT on 53c2002f8): each choice carries its MASKED address (v***@gmail.com), so accounts can
        // be told apart; the full address never leaves the vault.
        address: (() => { try {
          // The profile's own account name, else (an auto-set-up profile) its linked login's name: masked either way.
          let value = e.fields?.some(f => f.label === 'account' && f.protected === false) ? releaseBrokerValue(vault, e.id, 'account') : '';
          if (value) return maskAccountLabel(value);
          // The vault listing's own masked username for the linked login (a UserName is stored protected; never read here).
          const linkedId = linkedCredentialId(vault, e); const login = linkedId ? entries.find(row => row.id === linkedId) : null;
          return typeof login?.usernameMasked === 'string' && login.usernameMasked ? maskAccountLabel(login.usernameMasked) : null; } catch { return null; } })(),
        verified,
        lastVerifiedAt: runtime?.lastVerifiedAt ?? null,
      };
    })
    .filter(r => r.provider && r.identityId);

  // Explicit number means the Broker's linked provider rank, not the order of site
  // suggestions. Assist only on a matching live registry + vault entry, never create.
  if (command.accountPosition !== undefined) {
    const provider = typeof command.provider === 'string' ? command.provider.toLowerCase() : null;
    const pref = preferences?.[provider];
    const unavailable = () => ({ route: true, refusal: 'provider_account_position_unavailable',
      error: 'That linked account number is not available for this provider. Check Broker → Accounts. No account was selected.' });
    if (!providers.includes(provider) || !pref || !Number.isSafeInteger(command.accountPosition)
      || command.accountPosition < 1 || command.accountPosition > ACCOUNT_ORDER_MAX
      || ['login','identityId','accountId','fields','within'].some(key => command[key] !== undefined)) return unavailable();
    const present = new Set(entries.map(entry => entry.id));
    const accounts = accountOrderRegistryRows(kernelStatus).filter(row => row.provider === provider && present.has(row.accountId));
    const row = withLinkedAccountRanks(orderRows({ stored: pref.order, defaultId: pref.default, accounts }))
      .find(item => item.rank === command.accountPosition);
    const picked = row && savedProfiles.find(item => item.provider === provider && item.identityId === row.identityId && item.entry.id === row.accountId);
    if (!picked) return unavailable();
    return { route:true, provider, source:'profile', identityId:picked.identityId, accountId:picked.entry.id,
      title:picked.entry.title, reason:'explicit_position' };
  }

  const vaultOAuth = oauthVaultLogins(vault, { siteBinding });
  const aliases = vaultOAuth?.available === true && vaultOAuth.aliases ? vaultOAuth.aliases : {};
  const resolveAlias = id => (typeof id === 'string' ? (aliases[id] ?? id) : null);

  // Build sorted provider choice list (Advisor #3: verified profiles FIRST, then saved profiles, then vault logins).
  const collectChoicesFor = targetProviders => {
    const verifiedProfs = [];
    const otherProfs = [];
    const vaultChoices = [];
    for (const p of targetProviders) {
      for (const prof of savedProfiles.filter(row => row.provider === p)) {
        const item = { provider: p, source: 'profile', identityId: prof.identityId, accountId: prof.entry.id, title: prof.entry.title, address: prof.address ?? null, verified: prof.verified };
        if (prof.verified) verifiedProfs.push(item);
        else otherProfs.push(item);
      }
      const vGroup = vaultOAuth?.available === true ? vaultOAuth.providers?.[p] : null;
      for (const vl of Array.isArray(vGroup?.logins) ? vGroup.logins : []) {
        vaultChoices.push({ provider: p, source: 'vault', entryId: vl.entryId, identityId: vl.identityId, title: vl.title, address: vl.usernameMasked ?? null, verified: false });
      }
    }
    return {
      all: [...verifiedProfs, ...otherProfs, ...vaultChoices],
      verifiedCount: verifiedProfs.length,
      savedCount: verifiedProfs.length + otherProfs.length,
      vaultCount: vaultChoices.length,
    };
  };

  const formatChoiceRefusal = (targetProviders, prefixError = null) => {
    const { all, verifiedCount, savedCount, vaultCount } = collectChoicesFor(targetProviders);
    const listed = all.slice(0, 6).map(c => ({
      provider: c.provider,
      title: maskWords(maskAccountLabel(c.title ?? ''), 60),   // P05: a title never carries a full address
      ...(c.address ? { address: c.address } : {}),
      ...(c.verified ? { verified: true } : {}),
      ...(c.source === 'profile' ? { identityId: c.identityId, accountId: c.accountId } : { login: c.entryId }),
    }));
    const first = listed[0];
    const example = first?.identityId
      ? `{"op":"signIn","provider":${JSON.stringify(first.provider)},"identityId":${JSON.stringify(first.identityId)}}`
      : first?.login
        ? `{"op":"signIn","provider":${JSON.stringify(first.provider)},"login":${JSON.stringify(first.login)}}`
        : '{"op":"identityStatus"}';
    return {
      route: true,
      refusal: 'provider_account_choice_required',
      total: all.length,
      verifiedCount,
      savedCount,
      vaultCount,
      choices: listed,
      error: prefixError ?? `${all.length} ${targetProviders.join('/')} accounts/logins are available; a default account set to 'use' in Broker > Accounts makes signIn one call (${savedCount} saved profile${savedCount === 1 ? '' : 's'}, ${verifiedCount} verified, ${vaultCount} vault login${vaultCount === 1 ? '' : 's'}); choose one so signIn uses its persistent account profile instead of typing in the session browser.`,
      next: `Pass one choice to signIn (e.g. ${example}). To make future sign-ins one call without asking, set a default ${targetProviders[0] ?? 'provider'} account to "Use without asking" in Protocolis → Accounts (Broker settings).`,
    };
  };

  const findProfileByIdentityId = id => {
    const resolved = resolveAlias(id);
    return savedProfiles.find(p => p.identityId === resolved || p.entry.id === resolved) ?? null;
  };
  const findVaultLoginByIdentityOrEntryId = (provider, id) => {
    const group = vaultOAuth?.available === true ? vaultOAuth.providers?.[provider] : null;
    const logins = Array.isArray(group?.logins) ? group.logins : [];
    return logins.find(l => l.identityId === id || l.entryId === id) ?? null;
  };

  // 1. Explicit identityId or accountId on the signIn command -> direct account-lane route!
  if (typeof command.identityId === 'string' || typeof command.accountId === 'string') {
    const targetId = command.identityId ?? command.accountId;
    const prof = findProfileByIdentityId(targetId);
    // T5 (the Verifier's hold 4): an explicit account must be of the provider the caller asked for; a mismatch is a named
    // stop, never a silent switch to the profile's own provider.
    const asked = typeof command.provider === 'string' && command.provider.trim() ? command.provider.trim().toLowerCase() : null;
    if (prof && asked && prof.provider !== asked) {
      return { route: true, refusal: 'provider_account_mismatch',
        error: `The chosen account is a ${prof.provider} account, not ${asked}; choose a ${asked} account or drop the provider.` };
    }
    if (prof) {
      return {
        route: true,
        provider: prof.provider,
        source: 'profile',
        identityId: prof.identityId,
        accountId: prof.entry.id,
        title: prof.entry.title,
        reason: 'explicit_identity',
      };
    }
    for (const p of providers.length ? providers : [...SUPPORTED_PROVIDERS]) {
      const vl = findVaultLoginByIdentityOrEntryId(p, targetId);
      if (vl && asked && p !== asked) {
        return { route: true, refusal: 'provider_account_mismatch',
          error: `The chosen login serves ${p}, not ${asked}; choose a ${asked} account or drop the provider.` };
      }
      if (vl) {
        return {
          route: true,
          provider: p,
          source: 'vault',
          entryId: vl.entryId,
          title: vl.title,
          reason: 'explicit_identity',
        };
      }
    }
    return {
      route: true,
      refusal: 'provider_account_not_found',
      error: `No saved provider account or eligible login matches '${maskWords(targetId)}'.`,
    };
  }

  // 2. Explicit `command.login` named by the caller.
  if (typeof command.login === 'string' && command.login.trim()) {
    const matched = resolveNamedAccountOrLogin(vault, command.login, providers, { siteBinding, serves });
    if (matched?.ambiguous) {
      if (context.mode === 'provider_page' || command.provider) {
        return {
          route: true,
          refusal: 'provider_account_choice_required',
          choices: matched.ambiguous,
          error: `Multiple provider accounts/logins match '${maskWords(maskAccountLabel(command.login))}'; pass one id as login or identityId.`,
        };
      }
      return { route: false };
    }
    // P06 / T5 (the Verifier, 13:12Z): a named login or profile of another provider than the one asked is a named stop.
    const askedProvider = typeof command.provider === 'string' && command.provider.trim() ? command.provider.trim().toLowerCase() : null;
    if (askedProvider && matched && !matched.ambiguous && matched.provider && matched.provider !== askedProvider) {
      return { route: true, refusal: 'provider_account_mismatch',
        error: `'${maskWords(maskAccountLabel(command.login))}' is a ${matched.provider} account, not ${askedProvider}; choose a ${askedProvider} account or drop the provider.` };
    }
    if (matched?.kind === 'profile') {
      return {
        route: true,
        provider: matched.provider,
        source: 'profile',
        identityId: identityIdForAccount(matched.provider, matched.entry.id),
        accountId: matched.entry.id,
        title: matched.entry.title,
        reason: 'named_profile',
      };
    }
    if (matched?.kind === 'login') {
      const entry = matched.entry;
      // On a relying site: if the caller explicitly named a login saved FOR THIS RELYING SITE ITSELF
      // (and did NOT ask for a provider), let the ordinary local site password route handle it!
      const savedForRelying = context.mode === 'relying_page'
        && relyingOrigin && typeof entry.origin === 'string' && sameBrokerSite(entry.origin, relyingOrigin)
        && !command.provider;
      if (savedForRelying) return { route: false };

      const targetProvider = (typeof command.provider === 'string' && SUPPORTED_PROVIDERS.has(command.provider.toLowerCase()) ? command.provider.toLowerCase() : null)
        ?? matched.provider;
      const eligible = Boolean(targetProvider) && (matched.provider === targetProvider
        || (typeof serves === 'function' ? serves(vault, entry, targetProvider, { siteBinding, chosen: true }) === true : true));
      if (targetProvider && eligible && (context.mode === 'provider_page' || providers.includes(targetProvider))) {
        // Reuse existing linked profile if one already exists (Row 8: no duplicate profiles!).
        const existing = findLinkedProfileForLogin(vault, targetProvider, entry.id);
        if (existing) {
          return {
            route: true,
            provider: targetProvider,
            source: 'profile',
            identityId: identityIdForAccount(targetProvider, existing.id),
            accountId: existing.id,
            title: existing.title,
            entryId: entry.id,
            reason: 'named_login_existing_profile',
          };
        }
        return {
          route: true,
          provider: targetProvider,
          source: 'vault',
          entryId: entry.id,
          title: entry.title,
          reason: 'named_login_setup',
        };
      }
      // Gate (6) / T5 / P06: an explicit `command.provider` with an ineligible named login gets a named stop on that
      // provider, NEVER falling back to local site login resolution!
      if (askedProvider) {
        return {
          route: true,
          refusal: 'provider_account_mismatch',
          provider: askedProvider,
          error: `Login '${maskWords(maskAccountLabel(command.login))}' is not eligible for ${askedProvider}; choose an eligible ${askedProvider} account or drop provider.`,
        };
      }
      // Advisor #1 / Verifier #1: on a provider's OWN page, NEVER fall through to session-lane typing if ANY profile or eligible login exists!
      if (context.mode === 'provider_page' && collectChoicesFor(providers).all.length > 0) {
        return formatChoiceRefusal(providers, `Login '${maskWords(maskAccountLabel(command.login))}' is not eligible for ${providers[0]}; APC will not type credentials on ${providers[0]}'s page in the session browser while persistent ${providers[0]} accounts/logins exist.`);
      }
      return { route: false };
    }
    // P06 (the Verifier, 13:12Z): a caller who asked for a provider and named a login that matches none gets a named
    // stop, never the local site's password form.
    if (command.provider && !matched) {
      return { route: true, refusal: 'provider_account_not_found',
        error: `No saved ${providers[0] ?? command.provider} account or login matches '${maskWords(maskAccountLabel(command.login))}'.` };
    }
    // Advisor #1 / Verifier #1: on a provider's own page, an unmatched `command.login` refuses cleanly (never falls through to Chrome)
    // whenever any profile or eligible login exists for that provider!
    if (context.mode === 'provider_page' && collectChoicesFor(providers).all.length > 0) {
      return formatChoiceRefusal(providers, `No saved ${providers[0]} account or login matches '${maskWords(maskAccountLabel(command.login))}'; APC will not fall back to typing in the session browser while ${providers[0]} accounts/logins exist.`);
    }
    return { route: false };
  }

  // 3. No explicit login/identityId: choose via (a) site's remembered account, (b) user default, (c) sole provider account/login.
  const candidateProviders = typeof command.provider === 'string' && SUPPORTED_PROVIDERS.has(command.provider.toLowerCase())
    ? [command.provider.toLowerCase()]
    : providers;

  // (a) Site's remembered account for any offered provider (Row 6 case 1 & Row 7).
  for (const p of candidateProviders) {
    const rem = rememberedAccounts?.[p];
    const remId = typeof rem === 'string' ? rem : rem?.identityId;
    if (!remId) continue;
    const prof = findProfileByIdentityId(remId);
    if (prof && prof.provider === p) {
      return {
        route: true,
        provider: p,
        source: 'profile',
        identityId: prof.identityId,
        accountId: prof.entry.id,
        title: prof.entry.title,
        reason: 'remembered',
      };
    }
  }

  // (b) Person's configured default account for an offered provider (Row 6 case 2 & Verifier fault #4).
  // Plan A2: automatic default selection is permitted ONLY when `mode === 'use'`. When `mode === 'ask'` (even on an
  // OAuth-only relying page or a provider's own page!), ask the person by returning a choice reply leading with the default.
  // With an order of providers stored, one set to "use" goes before a higher one set to "ask": the order decides between
  // those that may go ahead and never makes a person be asked where they were not before.
  const decided = Array.isArray(providerRank)
    ? [...candidateProviders.filter(p => preferences?.[p]?.mode === 'use'), ...candidateProviders.filter(p => preferences?.[p]?.mode !== 'use')]
    : candidateProviders;
  // The site remembers an account of a provider it offers, and that account could not be used above: another provider's
  // default could make a second account there, so the person is asked.
  const rememberedHere = Boolean(command.provider) ? null
    : candidateProviders.find(p => typeof rememberedAccounts?.[p] === 'string' && rememberedAccounts[p]) ?? null;
  for (const p of decided) {
    const pref = preferences?.[p];
    const defId = typeof pref?.default === 'string' ? pref.default : null;
    if (!defId) continue;
    if (rememberedHere !== null && p !== rememberedHere && pref.mode === 'use' && (findProfileByIdentityId(defId) || findVaultLoginByIdentityOrEntryId(p, defId))) {
      return formatChoiceRefusal(candidateProviders,
        `This site remembers a ${rememberedHere} account that is not available now; ask the person before signing in with ${p} instead.`);
    }
    const prof = findProfileByIdentityId(defId);
    const vl = prof ? null : findVaultLoginByIdentityOrEntryId(p, defId);
    if (!prof && !vl) continue;

    if (pref.mode !== 'use') {
      // Mode is 'ask': on a provider page, explicit provider ask, or relying page with no local site login / no password box,
      // ask the person with the default account led first (NEVER silently auto-sign-in!).
      if (context.mode === 'provider_page' || Boolean(command.provider) || !hasPasswordForm || !hasLocalSiteLogin) {
        const defaultLabel = maskWords(maskAccountLabel(prof ? prof.entry.title : vl.title), 60);   // P05: never a full address
        return formatChoiceRefusal(
          candidateProviders,
          `Default ${p} account '${defaultLabel}' is set to "Ask first"; ask the person before signing in, or pass its identityId/login explicitly once confirmed.`,
        );
      }
      continue;
    }

    if (prof && prof.provider === p) {
      return {
        route: true,
        provider: p,
        source: 'profile',
        identityId: prof.identityId,
        accountId: prof.entry.id,
        title: prof.entry.title,
        reason: 'default',
      };
    }
    if (vl) {
      const existing = findLinkedProfileForLogin(vault, p, vl.entryId);
      if (existing) {
        return {
          route: true,
          provider: p,
          source: 'profile',
          identityId: identityIdForAccount(p, existing.id),
          accountId: existing.id,
          title: existing.title,
          entryId: vl.entryId,
          reason: 'default',
        };
      }
      return {
        route: true,
        provider: p,
        source: 'vault',
        entryId: vl.entryId,
        title: vl.title,
        reason: 'default_setup',
      };
    }
  }

  // (c) Sole saved profile or sole eligible vault login (on provider page, explicit provider, or relying page with no local site login).
  const autoSelectAllowed = context.mode === 'provider_page' || Boolean(command.provider) || !hasPasswordForm || !hasLocalSiteLogin;
  if (!autoSelectAllowed) return { route: false };

  const { all: allChoices } = collectChoicesFor(candidateProviders);

  if (allChoices.length === 1) {
    const sole = allChoices[0];
    if (sole.source === 'profile') {
      return {
        route: true,
        provider: sole.provider,
        source: 'profile',
        identityId: sole.identityId,
        accountId: sole.accountId,
        title: sole.title,
        reason: 'sole_profile',
      };
    }
    return {
      route: true,
      provider: sole.provider,
      source: 'vault',
      entryId: sole.entryId,
      title: sole.title,
      reason: 'sole_vault_login_setup',
    };
  }

  if (allChoices.length > 1 && (context.mode === 'provider_page' || Boolean(command.provider) || !hasPasswordForm)) {
    // Row 7 + Advisor #3: verified profiles first, total count reported, Broker > Accounts default guidance included.
    return formatChoiceRefusal(candidateProviders);
  }

  // P06 / T5 (the Verifier's CANNOT on 53c2002f8): a caller who ASKED for a provider gets that provider's result or a named
  // stop, never the local site's password form.
  if (command.provider && allChoices.length === 0) {
    return { route: true, refusal: 'provider_account_not_found',
      error: `No ${candidateProviders[0] ?? 'provider'} account is saved or eligible on this computer. Set one up once in Broker > Accounts (its address is enough), or ask the person which account to use.` };
  }
  // No saved profile or eligible vault login for this provider -> fall back cleanly (Row 10).
  return { route: false };
}

/**
 * Execute a planned provider account sign-in through `identityBridge` in one call (Rows 6, 7, 8).
 * Returns `null` if the account lane is unavailable (so `signInOp` falls back to session-lane password route — Row 10).
 */
export async function executeProviderAccountSignIn({
  plan,
  context,
  command = {},
  relyingUrl = null,
  identityBridge,
  vault,
} = {}) {
  if (!plan?.route) return null;
  if (plan.refusal) {
    return {
      ok: false,
      code: plan.refusal,
      lane: 'account',
      ...(Number.isSafeInteger(plan.total) ? { total: plan.total, verifiedCount: plan.verifiedCount, savedCount: plan.savedCount, vaultCount: plan.vaultCount } : {}),
      ...(Array.isArray(plan.choices) ? { choices: plan.choices } : {}),
      error: plan.error,
      ...(plan.next ? { next: plan.next } : {}),
      sessionCredentialsSubmitted: 0,
      secretExposed: false,
    };
  }

  const kernelOfflineRefusal = (code, { id = plan.identityId ?? null, acctId = plan.accountId ?? null, created = false } = {}) => {
    const resolvedCode = code === 'identity_kernel_offline' ? 'identity_kernel_offline' : 'identity_kernel_unavailable';
    return {
      ok: false,
      code: resolvedCode,
      lane: 'account',
      ...(id ? { identityId: id } : {}),
      provider: plan.provider,
      ...(acctId ? { accountId: acctId } : {}),
      ...(created ? { profileCreated: true } : {}),
      error: `The account browser (identity kernel) is not running; signing in on ${plan.provider}'s page in the session Chrome would make ${plan.provider} treat it as a new device and trigger a second-factor phone prompt. Nothing was typed.`,
      next: 'Start or verify the account browser with {"op":"identityStatus"}, then retry signIn.',
      sessionCredentialsSubmitted: 0,
      secretExposed: false,
    };
  };

  // Row 07 vs Row 10 (Leader 15:26Z ruling):
  // - On a provider's own sign-in page, ANY eligible login (existing profile OR setup-eligible vault login) MUST NOT
  //   fall back to typing credentials in Chrome when the identity kernel is offline/unavailable.
  // - On hosted (`hosted_refused`) or non-provider sites without an account bridge, return null for Row 10 fallback.
  if (!identityBridge || typeof identityBridge.connect !== 'function' || typeof identityBridge.setup !== 'function') {
    if (context?.mode === 'provider_page' || plan.source === 'profile') {
      return kernelOfflineRefusal('identity_kernel_unavailable');
    }
    return null;
  }

  let identityId = plan.identityId ?? null;
  let accountId = plan.accountId ?? null;
  let profileCreated = false;

  // A4 / Row 8: auto-setup one persistent browser profile if the selected login has none yet.
  if (plan.source === 'vault') {
    const existing = findLinkedProfileForLogin(vault, plan.provider, plan.entryId);
    if (existing) {
      identityId = identityIdForAccount(plan.provider, existing.id);
      accountId = existing.id;
    } else {
      let created;
      try {
        created = await identityBridge.setup({
          provider: plan.provider,
          create: true,
          credentialEntryId: plan.entryId,
          ...(plan.title ? { title: plan.title } : {}),
        });
      } catch (error) {
        if (error?.code === 'hosted_refused') return null;
        if (['identity_kernel_unavailable', 'identity_kernel_offline'].includes(error?.code)) {
          return kernelOfflineRefusal(error.code);
        }
        return {
          ok: false,
          code: error?.code ?? 'identity_setup_failed',
          lane: 'account',
          provider: plan.provider,
          error: `Could not set up a persistent ${plan.provider} account profile: ${maskWords(error?.message ?? error, 160)}`,
          sessionCredentialsSubmitted: 0,
          secretExposed: false,
        };
      }
      if (!created?.ok || !created.identityId) {
        if (created?.code === 'hosted_refused') return null;
        if (['identity_kernel_unavailable', 'identity_kernel_offline'].includes(created?.code)) {
          return kernelOfflineRefusal(created.code);
        }
        return {
          ok: false,
          code: created?.code ?? 'identity_setup_failed',
          lane: 'account',
          provider: plan.provider,
          error: created?.message ?? created?.error ?? `Could not set up a persistent ${plan.provider} account profile.`,
          sessionCredentialsSubmitted: 0,
          secretExposed: false,
        };
      }
      identityId = created.identityId;
      accountId = created.accountId ?? created.entryId ?? null;
      profileCreated = true;
    }
  }

  // Target URL for the account's persistent profile:
  // - Row 6 & Row 8 (relying site): open the relying site in the account's profile so it presses the provider button there.
  // - Row 7 (provider's own page reached from a relying site): return to the relying site in the account's profile!
  // - Standalone provider login (no relying site): open the provider's own sign-in URL in the account's profile.
  // T4 (a reviewer review 7): a relying entry the account profile cannot reopen (not https) is a named stop; the sign-in is
  // not turned into a standalone provider login that would report `signed_in` for a site it never opened.
  const siteEntryRecoverable = relyingUrl !== null && relyingUrl !== undefined && /^https:/iu.test(relyingUrl);
  if (relyingUrl && !siteEntryRecoverable) {
    return {
      ok: false,
      code: 'entry_not_recoverable',
      stepKind: 'entry_not_recoverable',
      pendingAction: 'entry_not_recoverable',
      lane: 'account',
      laneChanged: true,
      fromLane: 'session',
      identityId,
      provider: plan.provider,
      ...(accountId ? { accountId } : {}),
      ...(relyingUrl ? { relyingUrl } : {}),
      page: { url: relyingUrl },
      sessionCredentialsSubmitted: 0,
      secretExposed: false,
      error: 'The sign-in entry cannot be reopened in the account profile (it is not an https page).',
      next: nextActionForStep({ stepKind: 'entry_not_recoverable', identityId }).instruction,
    };
  }
  const targetUrl = siteEntryRecoverable
    ? relyingUrl
    : providerSignInUrl(plan.provider);
  const siteOrigin = siteEntryRecoverable ? originOf(relyingUrl) : undefined;

  let connected;
  try {
    connected = await identityBridge.connect({
      identityId,
      provider: plan.provider,
      ...(accountId ? { accountId } : {}),
      url: targetUrl,
      navigate: true,
      ...(siteOrigin ? { siteOrigin } : {}),
      ...(command.submit === false ? { submit: false } : {}),
      ...(command.restart === true ? { restart: true } : {}),
      ...(command.requestId ? { requestId: command.requestId } : {}),
      ...(command.expectedAuthenticated ? { expectedAuthenticated: command.expectedAuthenticated } : {}),
      ...(Number.isSafeInteger(command.timeoutMs) ? { timeoutMs: command.timeoutMs } : {}),
    });
  } catch (error) {
    // Leader 15:26Z ruling + Verifier fault #2: NEVER silently fall back to typing in session Chrome when offline/unavailable!
    if (['identity_kernel_unavailable', 'identity_kernel_offline'].includes(error?.code)) {
      return kernelOfflineRefusal(error.code, { id: identityId, acctId: accountId, created: profileCreated });
    }
    if (error?.code === 'hosted_refused') return null;
    return {
      ok: false,
      code: error?.code ?? 'identity_connect_failed',
      lane: 'account',
      laneChanged: true,
      fromLane: 'session',
      identityId,
      provider: plan.provider,
      ...(accountId ? { accountId } : {}),
      profileCreated,
      error: `Account-lane sign-in failed: ${maskWords(error?.message ?? error, 160)}`,
      sessionCredentialsSubmitted: 0,
      secretExposed: false,
    };
  }

  const landedUrl = connected?.accountPage ?? connected?.landedOn ?? targetUrl;
  const base = {
    lane: 'account',
    laneChanged: true,
    fromLane: 'session',
    identityId,
    provider: plan.provider,
    ...(accountId ? { accountId } : {}),
    profileCreated,
    reusedProfile: !profileCreated,
    selectionReason: plan.reason,
    ...(relyingUrl ? { relyingUrl } : {}),
    page: { url: landedUrl },
    sessionCredentialsSubmitted: 0,
    secretExposed: false,
  };

  // T10 (`submit: false`): honour no-submit without claiming signed_in or writing remembered state.
  if (connected?.submitted === false) {
    // The look names the step that stands on the live page (the bridge's stop-only read: nothing pressed, nothing loaded),
    // with that step's own guidance; a look over no live sign-in says so and is its own named step (`submit_disabled`).
    // Never `unknown`, never the Take-control text of an unrecognised page.
    const standing = connected.stepKind && connected.stepKind !== 'submit_disabled' ? connected.stepKind : null;
    const lookNext = nextActionForStep({
      stepKind: standing ?? 'submit_disabled', identityId, challengeId: connected.challengeId ?? null,
      humanStep: connected.humanStep ?? null, hasCodeInput: connected.humanStep?.kind === 'enter_code',
      relyingSite: siteOrigin ?? null, requestId: connected.requestId ?? null,
    });
    return {
      ok: true,
      state: 'not_submitted',
      submitted: false,
      stepKind: standing ?? 'submit_disabled',
      pendingAction: connected.pendingAction ?? standing ?? 'submit_disabled',
      ...base,
      ...(siteOrigin ? { siteSignedIn: false } : {}),
      ...(connected.requestId ? { requestId: connected.requestId } : {}),
      ...(connected?.credentialSkipped ? { credentialSkipped: connected.credentialSkipped } : {}),
      ...(connected.humanStep ? { humanStep: connected.humanStep } : {}),
      ...(connected.challengeId ? { challengeId: connected.challengeId } : {}),
      note: standing
        ? `Inspected ${plan.provider} sign-in in account profile ${identityId}; nothing was submitted (submit:false). The step that stands: ${standing}.`
        : `Inspected ${plan.provider} sign-in in account profile ${identityId}; nothing was submitted (submit:false), and no sign-in step stands.`,
      next: lookNext.instruction,
    };
  }

  // Gate (1) + Gate (2) (T1, P13, P14): for a relying-site request (`siteOrigin` set), require explicit
  // `connected.siteSignedIn === true` (a missing `siteSignedIn` flag is NEVER site success!). Standalone provider setup
  // (no `siteOrigin`) keeps `connected.authenticated === true`. Checkpoint save failure stays visible alongside success.
  const siteVerified = siteOrigin ? connected?.siteSignedIn === true : true;
  if (connected?.ok === true && connected.authenticated === true && siteVerified) {
    return {
      ok: true,
      state: 'signed_in',
      ...(connected?.credentialSkipped ? { credentialSkipped: connected.credentialSkipped } : {}),
      ...base,
      ...(connected.siteSignedIn === true ? { siteSignedIn: true, ...(connected.siteVerifiedBy ? { siteVerifiedBy: connected.siteVerifiedBy } : {}) } : {}),
      ...(typeof connected.sessionSaved === 'boolean' ? { sessionSaved: connected.sessionSaved } : {}),
      ...(connected.checkpointStatus ? { checkpointStatus: connected.checkpointStatus } : {}),
      ...(connected.checkpointWarning ? { checkpointWarning: connected.checkpointWarning } : {}),
      ...(connected.checkpointError ? { checkpointError: connected.checkpointError } : {}),
      ...(connected.warning ? { warning: connected.warning } : {}),
      ...(connected.accountSelection ? { accountSelection: connected.accountSelection } : {}),
      ...(connected.accountDiscovery ? { accountDiscovery: connected.accountDiscovery } : {}),
      note: context?.mode === 'provider_page'
        ? `Switched from the session browser to persistent ${plan.provider} account profile (${identityId}); signed in on ${siteOrigin ?? plan.provider} with zero credentials typed in the session lane.`
        : `Signed in via persistent ${plan.provider} account profile (${identityId}). Continue on this page with identityId:${JSON.stringify(identityId)}.`,
      next: `Continue on this site in the account's own profile by passing "identityId":${JSON.stringify(identityId)} on subsequent ops.`,
    };
  }

  const rawStep = connected?.stepKind ?? connected?.pendingAction ?? connected?.code ?? 'unrecognised_page';
  const namedStep = rawStep === 'unclassified' ? 'unrecognised_page' : rawStep;
  const bridgeNextText = nextTextOf(connected?.next);

  // Gate (5) + Gate (7) (P12, T13, T17): match the exact reply state and next step (code -> code, tap -> tap,
  // consent -> chat ask; NEVER say device tap for consent or for a relying-site code input!).
  if (connected?.challenge === true || connected?.humanStep || ['mfa', 'site_second_step', 'sign_in_method', 'consent_more_than_sign_in'].includes(namedStep)) {
    const isCode = connected?.humanStep?.kind === 'enter_code' || connected?.hasCodeInput === true;
    const isConsent = namedStep === 'consent_more_than_sign_in';
    const isSiteSecond = namedStep === 'site_second_step';
    const isMethod = namedStep === 'sign_in_method';
    const stepKind = isConsent ? 'consent_more_than_sign_in' : isSiteSecond ? 'site_second_step' : isMethod ? 'sign_in_method' : 'mfa';
    const computedNext = nextActionForStep({
      stepKind, identityId, challengeId: connected?.challengeId ?? null, humanStep: connected?.humanStep ?? null,
      hasCodeInput: isCode, consent: connected?.consent ?? null,
      relyingSite: siteOrigin ?? null, requestId: connected?.requestId ?? null,
    });
    return {
      ok: true,
      state: isConsent ? 'consent_needed' : isCode ? 'code_needed' : isMethod ? 'method_needed' : 'person_needed',
      stepKind,
      ...base,
      // Gate (1): a person step on the relying site's sign-in is never a site sign-in; the reply says so.
      ...(siteOrigin ? { siteSignedIn: false } : {}),
      ...(connected.challengeId ? { challengeId: connected.challengeId } : {}),
      ...(connected.humanStep ? { humanStep: connected.humanStep } : {}),
      ...(connected.consent ? { consent: connected.consent } : {}),
      ...(connected.pendingAction ? { pendingAction: connected.pendingAction } : { pendingAction: stepKind }),
      ...(connected.requestId ? { requestId: connected.requestId } : {}),
      ...(connected.credentialSkipped ? { credentialSkipped: connected.credentialSkipped } : {}),
      note: isMethod
        ? `${siteOrigin ? 'The site' : plan.provider} asks how to verify (a choice of methods); the person picks one.`
        : isConsent
        ? `${siteOrigin ?? 'This site'} asks for more than basic sign-in on ${plan.provider} (${identityId}); ask the person in chat whether to allow or deny.`
        : isSiteSecond
          ? `The relying site asked for its own second-step verification in account profile ${identityId} (device cookies are kept in this profile).`
          : `Switched to persistent ${plan.provider} account profile (${identityId}); one-time provider approval is needed so this profile stays remembered.`,
      next: bridgeNextText ?? computedNext.instruction,
    };
  }

  // Gate (7) / T11 (P17): preserve specific provider refusal reasons AND bridge's `.say` / `.instruction`!
  if (connected?.blocked === true || ['browser_refused', 'password_rejected', 'locked'].includes(namedStep)) {
    const code = ['browser_refused', 'password_rejected', 'locked'].includes(namedStep)
      ? namedStep : (connected?.code ?? 'identity_blocked');
    const computedNext = nextActionForStep({ stepKind: namedStep, identityId, requestId: connected?.requestId ?? null });
    return {
      ok: false,
      state: 'rejected',
      code,
      stepKind: namedStep,
      pendingAction: namedStep,
      ...base,
      ...(connected?.stoppedAt ? { stoppedAt: connected.stoppedAt } : {}),
      ...(connected?.requestId ? { requestId: connected.requestId } : {}),
      ...(connected?.droppedLink !== undefined ? { droppedLink: connected.droppedLink } : {}),
      ...(connected?.credentialSkipped ? { credentialSkipped: connected.credentialSkipped } : {}),
      error: `The provider stopped sign-in in account profile ${identityId} (${namedStep}).`,
      next: bridgeNextText ?? computedNext.instruction,
    };
  }

  const finalStep = namedStep === 'unclassified' ? 'unrecognised_page' : (siteOrigin && connected?.authenticated === true && connected?.siteSignedIn !== true ? 'site_did_not_accept' : namedStep);
  const computedFallback = nextActionForStep({ stepKind: finalStep, identityId, relyingSite: siteOrigin ?? null, requestId: connected?.requestId ?? null });
  return {
    ok: false,
    state: 'unknown',
    code: ['site_did_not_accept', 'entry_not_recoverable', 'provider_button_not_found', 'password_needed'].includes(finalStep)
      ? finalStep : (connected?.code ?? 'identity_connect_incomplete'),
    stepKind: finalStep,
    pendingAction: finalStep,
    ...base,
    ...(typeof connected?.providerAccountVerified === 'boolean' ? { providerAccountVerified: connected.providerAccountVerified } : {}),
    ...(siteOrigin ? { siteSignedIn: false } : {}),
    ...(connected?.stoppedAt ? { stoppedAt: connected.stoppedAt } : {}),
    ...(connected?.requestId ? { requestId: connected.requestId } : {}),
    ...(connected?.credentialSkipped ? { credentialSkipped: connected.credentialSkipped } : {}),
    error: `Account-lane sign-in stopped at ${finalStep}.`,
    next: bridgeNextText ?? computedFallback.instruction,
  };
}
