// Pure classification and presentation for the saved-account offer. No page or vault reads.
import { OAUTH_PROVIDER_DESCRIPTORS } from '../apc-broker-identities.mjs';
import { effectiveOrder } from './account-order.mjs';
export const providerLoginOrigins = Object.freeze(Object.fromEntries(
  Object.values(OAUTH_PROVIDER_DESCRIPTORS).map(({ id, loginOrigins }) => [id, loginOrigins])));

// Paths are deliberately narrower than the credential broker's origin allowlist.
export const providerLoginPaths = Object.freeze({
  google: /^\/(?:(?:v\d+\/)?(?:signin|ServiceLogin)|o\/oauth2)(?:\/|$)/iu,
  microsoft: /^\/(?:[^/]+\/oauth2\/(?:[^/]+\/)*authorize|common\/login|oauth20_authorize\.srf|login\.srf)\/?$/iu,
  github: /^\/(?:login|session|login\/oauth\/authorize)\/?$/iu,
  apple: /^\/(?:signin|(?:appleauth\/)?auth(?:\/.*)?|account\/login)\/?$/iu,
});
const names = Object.fromEntries(Object.values(OAUTH_PROVIDER_DESCRIPTORS).map(({ id, label }) => [id, label]));
export function orderedProviders(offered, rank = null) {
  const page = [...new Set((Array.isArray(offered) ? offered : []).filter(provider => typeof provider === 'string'))];
  if (!Array.isArray(rank)) return page;
  const position = new Map(rank.map((provider, index) => [provider, index]));
  return page.sort((a, b) => (position.get(a) ?? Infinity) - (position.get(b) ?? Infinity));
}
const brand = provider => new RegExp(`\\b${provider}\\b`, 'iu');
const signIn = /\b(?:sign[ -]?in|log[ -]?in|se connecter|connexion|iniciar sesi[oó]n|acceder|anmelden|einloggen|entrar|acessar)\b|ログイン|サインイン|登录|登入/iu;
const accountKind = '(?:personal|work(?:\\s+or\\s+school)?|school)';
const providerPhrase = provider => {
  // Qualify an account without accepting arbitrary brand mentions or other hosts (GitHub Enterprise).
  const name = provider === 'google' ? 'google(?:\\s+workspace)?' : provider;
  return new RegExp(`^(?:(?:sign[ -]?in|log[ -]?in|continue)\\s+with|se connecter avec|iniciar sesi[oó]n con|acceder con|anmelden mit|einloggen mit|entrar com|acessar com)\\s+(?:(?:your|an?)\\s+)?(?:${accountKind}\\s+)?${name}(?:\\s+(?:${accountKind}\\s+)?account)?[.!]?$`, 'iu');
};
const negative = /\b(?:consent|permissions?|authori[sz]e|grant access|allow access|wants (?:to )?access|would like (?:to )?access|create (?:an? |your )?account|sign[ -]?up|register|registration|reset (?:your )?password|account recovery|recover(?:y| your account)?|forgot (?:your )?password|new password)\b/iu;
const parse = (value, base) => { try { const u = new URL(value, base); return u.protocol === 'https:' && !u.username && !u.password ? u : null; } catch { return null; } };
function providerFor(url, pathRequired = false) {
  if (!url) return null;
  return Object.keys(providerLoginOrigins).find(p => providerLoginOrigins[p].includes(url.origin)
    && (!pathRequired || providerLoginPaths[p].test(url.pathname))) ?? null;
}
const list = value => Array.isArray(value) ? value : [];
const text = value => typeof value === 'string' ? value : '';

export function classifySignInReply(model, url) {
  const none = { page: null, providers: [], uncertain: false };
  const current = parse(url ?? model?.url);
  const candidateProvider = providerFor(current);
  const originProvider = candidateProvider === 'github' ? providerFor(current, true) : candidateProvider;
  if (current && /\/(?:consent|register|signup|recovery[^/]*)(?:\/|$)/iu.test(current.pathname)) return none;
  if (candidateProvider === 'google' && (/\/signin\/oauth\/(?:v\d+\/)?(?:consent[^/]*|danger|warning)(?:\/|$)/iu.test(current.pathname)
    || /\/(?:usernamerecovery|accountrecovery)(?:\/|$)/iu.test(current.pathname))) return none;
  if (!model || typeof model !== 'object' || Array.isArray(model)) {
    const provider = providerFor(current, true);
    return provider ? { page: 'provider', providers: [provider], uncertain: false } : none;
  }
  const controls = [...list(model.activations), ...list(model.links), ...list(model.controls)];
  const headings = [text(model.title), ...list(model.headings).map(h => text(typeof h === 'string' ? h : h?.text ?? h?.name))].join(' ');
  const fields = list(model.fields);
  const fieldText = fields.map(f => [f?.label, f?.name, f?.type, f?.autocomplete].map(text).join(' ')).join(' ');
  const pageWords = [headings, ...controls.map(c => text(c?.phrase ?? c?.label ?? c?.name))].join(' ');
  // A verification step, blocked sign-in or recovery is not a fresh account
  // choice, even when an email/password control remains beside the prompt.
  if (/couldn.t sign you in|sign[ -]?in (?:was |has been )?blocked|account (?:is |has been )?(?:locked|disabled|suspended)|too many (?:attempts|failed|tries)|incorrect password|wrong password|invalid credentials/iu.test(headings)
    || /enter.{0,35}(?:verification|security|one.time|authentication)?\s*code\b|\b(?:verification code|security code|one[ -]?time[ -]?code|two[ -]?factor|2[ -]?step|authenticator|check your (?:phone|device)|approve.{0,20}(?:request|sign[ -]?in)|confirm your identity|tap yes|match.{0,12}number|choose how you want to sign in|choose (?:a |your )?(?:verification|sign[ -]?in) method)\b/iu.test(`${headings} ${fieldText}`)
    || (/use your passkey|sign in with (?:a |your )?passkey/iu.test(headings)
      && !/\b(?:email|username|identifier|password)\b/iu.test(fieldText))) return none;
  if (originProvider) {
    if (negative.test(headings) || /hasn.t verified this app|unverified app|this app is blocked/iu.test(headings) || /\/consent(?:\/|$)|\/register(?:\/|$)|\/signup(?:\/|$)|\/recovery(?:\/|$)/iu.test(current.pathname)
      || /new-password/iu.test(fieldText) || /\b(?:wants (?:to )?access|grant access|allow access|permissions?|authori[sz]e)\b/iu.test(pageWords)) return none;
    const credentials = /\b(?:email|username|identifier|password|current-password)\b/iu.test(fieldText);
    const chooser = controls.some(c => /@[^\s@]+\.[^\s@]+/u.test(text(c?.phrase ?? c?.label ?? c?.name)))
      || (/\b(?:choose|select|pick)\b.{0,35}\baccount\b/iu.test(headings)
        && controls.some(c => /\b(?:use another account|account)\b/iu.test(text(c?.phrase ?? c?.label ?? c?.name))));
    const providerChoice = /\b(?:choose|select)\b.{0,35}\b(?:sign[ -]?in|account|provider)\b/iu.test(headings)
      && controls.some(c => Object.keys(names).some(p => brand(p).test(text(c?.phrase ?? c?.label ?? c?.name))));
    if (credentials || chooser || providerChoice) return { page: 'provider', providers: [originProvider], uncertain: false };
    return none;
  }
  const credentials = /\b(?:email|username|identifier|password|current-password)\b/iu.test(fieldText);
  const signInForm = controls.some(c => text(c?.form) && signIn.test(text(c?.phrase ?? c?.label ?? c?.name)));
  const context = signIn.test(headings) || credentials || signInForm;
  const found = new Set(); let uncertain = false;
  for (const c of controls) {
    if (!c || typeof c !== 'object') continue;
    const targetUrl = parse(c.href ?? c.url, current?.href);
    const target = providerFor(targetUrl, true);
    const label = text(c.phrase ?? c.label ?? c.name ?? c.ariaLabel);
    const branded = Object.keys(names).filter(p => brand(p).test(label));
    const named = branded.filter(p => providerPhrase(p).test(label.trim()));
    if (target && context && !(target === candidateProvider && !originProvider)) found.add(target);
    named.forEach(p => found.add(p));
    if (!target && !named.length && (branded.length || (!label.trim() && (c.icon || c.image || c.type === 'button' || c.role === 'button')))) uncertain = true;
  }
  return { page: found.size ? 'relying' : null, providers: [...found], uncertain };
}

export const maskAccountLabel = label => text(label).replace(/("(?:[^"\\]|\\.)+"|[^\s@<>()\[\],;:"]+)@([\p{L}\p{N}\p{M}.-]+\.[\p{L}\p{N}\p{M}]{2,})/gu,
  (_email, local, domain) => `${Array.from(local.startsWith('"') ? local.slice(1, -1).replace(/\\(.)/gu, '$1') : local)[0]}***@${domain}`);
const mask = maskAccountLabel;
const rememberedId = (remembered, provider) => {
  const value = remembered?.[provider];
  return typeof value === 'string' ? value : value?.identityId;
};
// OAUTH16 (16 Nov 2026): `vault` lists the vault's provider logins not yet set up as accounts ({available, providers:
// {google: {total, logins}}, aliases} or {available:false, reason}); `preferences` are the person's per-provider default
// and mode ({google: {default, mode}}). Both are optional: without them an offer is exactly ACCOUNTS27's.
const PREFERENCE_PROVIDERS = new Set(['google', 'microsoft', 'github']);
const loginLabel = login => mask(login.usernameMasked || login.title || 'Saved login');
const countWord = n => n === 1 ? 'one' : n === 2 ? 'two' : String(n);
// ACCOUNTORDER (ACCOUNT-ORDER-DESIGN.md v2): `preferences[provider].order` is the person's stored order (absent: none). The
// ranking is the site's remembered account, then the order (6.3); the cut to eight never drops either. `default` (and so
// "use without asking") is set only when the top account itself is offered (6.1 point 4); when it is not, the next available
// account in the order leads as `suggested`, and is asked. With a default or an order, each offered account carries its
// `position` in the order and the one that leads says why (`leads`: default, remembered or suggested, 6.9).
export function accountOffer({ classified, rows, remembered, unindexedCount = 0, vault, preferences, siteLogin = null, providerRank = null } = {}) {
  if (!classified?.page || !Array.isArray(classified.providers) || !classified.providers.length) return {};
  const unavailable = !Array.isArray(rows);
  const vaultOpen = vault?.available === true;
  const aliases = vaultOpen && vault.aliases && typeof vault.aliases === 'object' ? vault.aliases : {};
  const effectiveProviderRank = Array.isArray(providerRank) ? providerRank : null;
  const providers = orderedProviders(classified.providers.filter(p => names[p]), effectiveProviderRank).map(provider => {
    const selected = unavailable ? [] : rows.filter(row => row?.provider === provider && typeof row.identityId === 'string');
    const id = rememberedId(remembered, provider);
    const preference = preferences && PREFERENCE_PROVIDERS.has(provider) ? preferences[provider] ?? null : null;
    const chosen = typeof preference?.default === 'string' ? preference.default : null;
    // A default set on a vault login follows it once it is set up (its link names the account it became).
    const resolved = chosen ? aliases[chosen] ?? chosen : null;
    const defaultSaved = resolved !== null && selected.some(row => row.identityId === resolved);
    const stored = Array.isArray(preference?.order) ? preference.order.filter(item => typeof item === 'string') : [];
    const ordering = chosen !== null || stored.length > 0;
    const group = vaultOpen ? vault.providers?.[provider] : null;
    const allLogins = Array.isArray(group?.logins) ? group.logins.filter(login => typeof login?.identityId === 'string' && typeof login.entryId === 'string') : [];
    // The person's order as read: the default, what was arranged, then every other account (never written).
    const order = ordering ? effectiveOrder({ stored, defaultId: chosen, aliases,
      listed: [...selected.map(row => row.identityId), ...allLogins.map(login => login.identityId)] }) : [];
    const at = identityId => { const index = order.indexOf(identityId); return index < 0 ? Infinity : index; };
    const position = identityId => { const index = order.indexOf(identityId); return index < 0 ? null : index + 1; };
    const defaultLoginAvailable = !defaultSaved && chosen !== null && allLogins.some(login => login.identityId === chosen);
    // The top is not offered: the next available account in the order is suggested, never used without asking.
    // On a site that remembers an account, that account leads instead (6.3): nothing is suggested.
    const rememberedHere = typeof id === 'string' && selected.some(row => row.identityId === id);
    const suggestedId = chosen !== null && !defaultSaved && !defaultLoginAvailable && !rememberedHere
      ? order.find(item => item !== resolved && (selected.some(row => row.identityId === item) || allLogins.some(login => login.identityId === item))) ?? null
      : null;
    // The site's remembered account is the revisit preference: it leads on that site, then the person's order.
    const rank = row => (row.identityId === id ? 2 : 0) + (defaultSaved && row.identityId === resolved ? 1 : 0);
    const ordered = [...selected].sort((a, b) => rank(b) - rank(a) || (ordering ? at(a.identityId) - at(b.identityId) : 0));
    const saved = ordered.slice(0, 8).map(row => ({ identityId: row.identityId, label: mask(row.label || 'Saved account'),
      state: row.state, lastVerifiedAt: row.lastVerifiedAt ?? null, remembered: row.identityId === id,
      ...(defaultSaved && row.identityId === resolved ? { default: true } : {}),
      ...(suggestedId === row.identityId ? { suggested: true } : {}),
      ...(ordering && position(row.identityId) !== null ? { position: position(row.identityId) } : {}),
      ...(row.resume ? { resume: row.resume } : {}) }));
    const block = { provider, ...(effectiveProviderRank ? { rank: orderedProviders(classified.providers.filter(p => names[p]), effectiveProviderRank).indexOf(provider) + 1 } : {}), count: unavailable ? null : selected.length, saved, more: unavailable ? null : Math.max(0, selected.length - saved.length) };
    let defaultLogin = null, suggestedLogin = null;
    if (vault !== undefined) {
      if (vaultOpen) {
        const lead = login => (!defaultSaved && login.identityId === chosen) || login.identityId === suggestedId;
        const ordered = [...allLogins].sort((a, b) => Number(lead(b)) - Number(lead(a)) || (ordering ? at(a.identityId) - at(b.identityId) : 0));
        const logins = ordered.slice(0, 8).map(login => ({ identityId: login.identityId, entryId: login.entryId, label: loginLabel(login),
          ...(login.by ? { by: login.by } : {}), ...(login.site ? { site: login.site } : {}), ...(!defaultSaved && login.identityId === chosen ? { default: true } : {}),
          ...(suggestedId === login.identityId ? { suggested: true } : {}),
          ...(ordering && position(login.identityId) !== null ? { position: position(login.identityId) } : {}) }));
        const total = Number.isSafeInteger(group?.total) ? group.total : allLogins.length;
        block.vault = { count: total, logins, more: Math.max(0, total - logins.length) };
        if (!defaultSaved && chosen) defaultLogin = logins.find(login => login.identityId === chosen) ?? null;
        if (suggestedId) suggestedLogin = logins.find(login => login.identityId === suggestedId) ?? null;
      } else block.vault = { unavailable: true, reason: text(vault?.reason) || 'vault_unavailable' };
    }
    if (preference) {
      block.mode = preference.mode === 'use' ? 'use' : 'ask';
      const savedDefault = defaultSaved ? saved.find(row => row.identityId === resolved) : null;
      if (savedDefault) block.default = { identityId: savedDefault.identityId, label: savedDefault.label, source: 'saved' };
      else if (defaultLogin) block.default = { identityId: defaultLogin.identityId, label: defaultLogin.label, source: 'vault', entryId: defaultLogin.entryId };
      else if (chosen !== null) {
        // 6.1 point 4: the default is not available now (deleted, not listed in time, or a locked vault's login).
        const savedSuggestion = saved.find(row => row.identityId === suggestedId);
        if (savedSuggestion) block.suggested = { identityId: savedSuggestion.identityId, label: savedSuggestion.label, source: 'saved', instead: chosen };
        else if (suggestedLogin) block.suggested = { identityId: suggestedLogin.identityId, label: suggestedLogin.label, source: 'vault', entryId: suggestedLogin.entryId, instead: chosen };
        else if (!rememberedHere) block.defaultUnavailable = chosen;
      }
      if (ordering) {
        // Why the first offered account leads (6.9).
        const first = saved[0] ?? null;
        const leadRow = first?.remembered ? first : block.default
          ? (block.default.source === 'saved' ? saved : block.vault?.logins ?? []).find(row => row.identityId === block.default.identityId)
          : block.suggested ? (block.suggested.source === 'saved' ? saved : block.vault?.logins ?? []).find(row => row.identityId === block.suggested.identityId) : null;
        if (leadRow) leadRow.leads = leadRow.remembered ? 'remembered' : block.default ? 'default' : 'suggested';
      }
    }
    return block;
  });
  const rememberedProvider = providers.find(provider => provider.saved?.some(row => row.remembered))?.provider ?? null;
  if (rememberedProvider && effectiveProviderRank) providers.sort((a, b) => Number(b.provider === rememberedProvider) - Number(a.provider === rememberedProvider));
  const firstSilent = rememberedProvider ?? providers.find(provider => provider.mode === 'use' && provider.default)?.provider ?? null;
  for (const provider of providers) {
    if (!provider.default || provider.mode !== 'use' || provider.provider === firstSilent) continue;
    provider.yields = { to: firstSilent, why: rememberedProvider ? 'remembered' : 'rank' };
  }
  const accounts = { page: classified.page, providers, ...(unavailable ? { unavailable: true, reason: text(rows?.reason) || 'Account status is unavailable.',
    ...(rows?.recovery !== undefined ? { recovery: rows.recovery } : {}) } : {}) };
  const vaultWords = () => {
    let words = '';
    const listed = providers.filter(p => p.vault?.count > 0);
    for (const p of listed) {
      const labels = `${p.vault.logins.map(login => login.label).join(', ')}${p.vault.more ? `, and ${p.vault.more} more` : ''}`;
      words += p.count
        ? ` The vault also has ${countWord(p.vault.count)} ${names[p.provider]} login${p.vault.count === 1 ? '' : 's'} not set up yet: ${labels}; each one's next sets it up.`
        : ` No ${names[p.provider]} account is set up yet, but the vault has ${countWord(p.vault.count)} ${names[p.provider]} login${p.vault.count === 1 ? '' : 's'}: ${labels}. ${p.vault.count === 1 ? 'Its next ({"op":"identitySetup",…}) sets it up and answers the identityId to sign in with.' : 'Ask your user which one to use; then its next ({"op":"identitySetup",…}) sets it up and answers the identityId to sign in with.'}`; // (ROUTEORDER01015: one login is no choice to ask about; several are)
    }
    const locked = providers.find(p => p.vault?.unavailable);
    if (locked) words += locked.vault.reason === 'vault_locked'
      ? ' Vault logins are not listed: the vault is locked ({"op":"brokerUnlock"} lists them).'
      : ' Vault logins could not be listed.';
    return words;
  };
  // ACCOUNTORDER 6.1 point 4: the default is not offered here, so nothing is used without asking.
  const suggestedWords = () => providers.filter(p => !p.default && (p.suggested || p.defaultUnavailable)).map(p => p.suggested
    ? ` The default ${names[p.provider]} account (${p.suggested.instead}) is not available; ${p.suggested.label} is next in your user's order. Suggest it and ask your user: "Should I use ${p.suggested.label}, or another account?"`
    : ` The default ${names[p.provider]} account (${p.defaultUnavailable}) is not available now: ask your user which account to use.`).join('');
  const defaultWords = () => suggestedWords() + providers.filter(p => p.default).map(p => {
    if (p.yields?.why === 'remembered') return ` Default ${names[p.provider]} account: ${p.default.label}. This site remembers a ${names[p.yields.to]} account: do not sign in with ${names[p.provider]} here without asking your user.`;
    if (p.yields?.why === 'rank') return ` Default ${names[p.provider]} account: ${p.default.label}. ${names[p.yields.to]} comes first for your user: use ${names[p.provider]} only if they ask for it.`;
    // One instruction: on a site that remembers another account, that account wins here; the default is only named.
    const site = p.saved.find(row => row.remembered && row.identityId !== p.default.identityId);
    if (site) return ` A default ${names[p.provider]} account (${p.default.label}) exists, but this site remembers ${site.label}: continue as ${site.label} here.`;
    return p.mode === 'use'
    ? ` Default ${names[p.provider]} account: ${p.default.label}, set to use without asking: if your user asked you to log in, sign in with it now (its next) without asking; otherwise suggest it and ask.`
    : ` Default ${names[p.provider]} account: ${p.default.label}. Suggest it and ask your user: "Should I use ${p.default.label}, or another account?"`;
  }).join('');
  if (unavailable) return { accounts, accountMessage: `Saved accounts are unavailable: ${{
    vault_locked: 'the vault is locked. Unlock it with brokerUnlock, then retry.',
    kernel_offline: 'the identity kernel is offline. Retry identityStatus.',
  }[accounts.reason] ?? accounts.reason}${vaultWords()}${defaultWords()}` };
  const all = providers.flatMap(p => p.saved.map(row => ({ ...row, provider: p.provider })));
  const count = providers.reduce((n, p) => n + p.count, 0);
  const preferred = all.find(row => row.remembered) ?? (count === 1 ? all[0] : null);
  const vaultCount = providers.reduce((n, p) => n + (p.vault?.count ?? 0), 0);
  let accountMessage;
  if (preferred) accountMessage = `Saved ${names[preferred.provider]} account ${preferred.label}${preferred.lastVerifiedAt ? ` (last verified ${preferred.lastVerifiedAt})` : ''} — continue as it, or set up a new one.`;
  else if (count > 1) {
    const active = providers.filter(p => p.count > 0);
    const countWords = count === 2 ? 'two' : String(count);
    const more = providers.reduce((n, p) => n + p.more, 0);
    const rest = more ? `, and ${more} more` : '';
    accountMessage = active.length === 1
      ? `There are ${countWords} ${names[active[0].provider]} accounts saved for this: ${all.map(row => row.label).join(', ')}${rest}. Would you like to use one of them, or set up a new one?`
      : `There are ${countWords} saved accounts for this page: ${all.map(row => `${names[row.provider]} ${row.label}`).join(', ')}${rest}. Would you like to use one of them, or set up a new one?`;
  }
  else if (count === 0 && vaultCount > 0) accountMessage = '';
  // (ROUTEORDER01015 #47: this page's own sign-in is the agent's to take, first, WHERE a login is saved for the page's site
  // (round 3: `siteLogin`, checked by the caller in the vault); otherwise, or not known, as before: connecting one leads.)
  else accountMessage = (typeof siteLogin === 'function' ? siteLogin() : siteLogin) === true
    ? `No saved ${providers.map(p => names[p.provider]).join(' or ')} account: a login is saved for this site, so continue with this page's own sign-in ({"op":"signIn"}), or connect one in Protocolis → Accounts.`
    : `No saved ${providers.map(p => names[p.provider]).join(' or ')} account: connect one in Protocolis → Accounts, or continue with this page's own sign-in.`;
  accountMessage = `${accountMessage}${vaultWords()}${defaultWords()}`.trimStart();
  if (Number.isSafeInteger(unindexedCount) && unindexedCount > 0) {
    accounts.unindexedCount = unindexedCount;
    accountMessage += ` ${unindexedCount} saved accounts are not indexed yet: {"op":"identityStatus"} indexes them`;
  }
  return { accounts, accountMessage };
}

// PROVIDERHINT01428 (the owner, 4 Dec 2026: "APC should have at least say, hey, by the way, there's an OAuth you can log in
// with Google"): on a relying sign-in page, one line per provider whose control the page shows AND for which the broker
// holds an account or a vault login, in the offer's (the page's) order. Said, never done. `accounts` is the offer's own
// decoration, with each account's `next` already set; the line's `next` is the one the offer gives the account it names.
// The account named is the one the offer leads with: the site's remembered account, the default, the suggested one, then the
// first listed (the person's order), then the first vault login.
// PROVIDERHINT01428 B1: signIn's look as the decorator reads it. `seen` holds {phrase} (a provider control's words, from any
// frame the look read) and {frameOrigin} (another frame's own document origin). A frame whose origin is a provider's own
// login origin (Google's button library draws its button in an accounts.google.com frame) counts as that provider's
// control: it becomes the plain control "Continue with <Provider>". Any other frame origin adds nothing.
// GitHub is left out of the frame rule (routing seat ruling, 4 Dec 20:05Z): GitHub has no embeddable sign-in button, so a
// visible github.com frame is some other embed and would say a false "also offers GitHub". Its button WORDS still count.
const FRAME_ORIGIN_PROVIDERS = Object.keys(providerLoginOrigins).filter(provider => provider !== 'github');
export function seenSignInControls(seen) {
  if (!Array.isArray(seen)) return null;
  return seen.flatMap(entry => {
    if (typeof entry?.frameOrigin !== 'string') return [entry];
    const provider = FRAME_ORIGIN_PROVIDERS.find(p => providerLoginOrigins[p].includes(entry.frameOrigin));
    return provider && names[provider] ? [{ phrase: `Continue with ${names[provider]}` }] : [];
  });
}

export function providerHintLines(accounts) {
  if (!['relying', 'provider'].includes(accounts?.page) || !Array.isArray(accounts.providers)) return [];
  const onProviderPage = accounts.page === 'provider';
  const out = [];
  for (const block of accounts.providers) {
    const name = names[block?.provider];
    if (!name) continue;
    const saved = Array.isArray(block.saved) ? block.saved : [];
    const logins = Array.isArray(block.vault?.logins) ? block.vault.logins : [];
    const savedCount = Number.isSafeInteger(block.count) ? block.count : 0;
    const vaultCount = Number.isSafeInteger(block.vault?.count) ? block.vault.count : 0;
    if (savedCount + vaultCount === 0 || saved.length + logins.length === 0) continue;
    const lead = saved.find(row => row.remembered) ?? block.default ?? block.suggested ?? saved[0] ?? logins[0];
    const fromVault = !saved.some(row => row.identityId === lead.identityId);
    const holds = fromVault
      ? (vaultCount === 1 ? `a ${name} login (${lead.label}; sets up its persistent account profile automatically)` : `${countWord(vaultCount)} ${name} logins, first ${lead.label} (sets up its persistent account profile automatically)`)
      : (savedCount === 1 ? `a persistent ${name} account profile (${lead.label})` : `${countWord(savedCount)} persistent ${name} account profiles, first ${lead.label}`);
    const laneNext = lead.next && typeof lead.next === 'object' ? lead.next : undefined;
    const oneCallNext = laneNext
      ? { op: 'signIn', provider: block.provider, ...(fromVault ? { login: lead.entryId } : { identityId: lead.identityId }) }
      : undefined;
    const line = onProviderPage
      ? `Use your persistent ${name} account profile instead of typing a password in the session browser (broker holds ${holds}).${oneCallNext ? ' Calling this line\'s next switches to the account profile in one call so your device stays remembered.' : ' APC gives no next for it here: the account lane needs an https page.'}`
      : `Sign in with ${name} via your persistent account profile (broker holds ${holds}).${oneCallNext ? ' One signIn call opens this site in the account\'s own profile and signs in there without re-verifying your device.' : ' APC gives no next for it here: the account lane needs an https page.'}`;
    out.push({
      provider: block.provider,
      lane: 'account',
      primary: true,
      line,
      ...(oneCallNext ? { next: oneCallNext } : {}),
      ...(laneNext ? { accountLaneNext: structuredClone(laneNext) } : {}),
    });
  }
  return out;
}
