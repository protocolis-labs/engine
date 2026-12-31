// One warm owner's account offers. Detection reads only the reply; status may
// read the kernel's own registry, never a vault or the Keychain.
import { accountOffer, classifySignInReply, providerHintLines, providerLoginOrigins, providerLoginPaths, seenSignInControls } from './pure/sign-in-accounts.mjs';

import { OAUTH_PROVIDER_DESCRIPTORS } from './apc-broker-identities.mjs';
import { SIGNIN_OFFER_READER, replyShowsSignInForm } from './apc-signin-links.mjs';

const homes = Object.fromEntries(Object.values(OAUTH_PROVIDER_DESCRIPTORS).map(({ id, home }) => [id, home]));
const names = Object.fromEntries(Object.values(OAUTH_PROVIDER_DESCRIPTORS).map(({ id, label }) => [id, label]));
const urlOf = value => {
  try {
    const url = new URL(value);
    return ['https:', 'http:'].includes(url.protocol) && !url.username && !url.password ? url.href : null;
  } catch { return null; }
};
const transactionKeys = /^(?:state|nonce|redirect_uri|client_id|response_type|code_challenge|code|SAMLRequest|SAMLResponse|RelayState|login_hint)$/iu;
const oneTime = value => [...new URL(value).searchParams.keys()].some(key => transactionKeys.test(key));
const providerAt = value => {
  if (!value) return null;
  const parsed = new URL(value);
  return Object.keys(providerLoginOrigins).find(provider => providerLoginOrigins[provider].includes(parsed.origin)
    && (provider !== 'github' || providerLoginPaths.github.test(parsed.pathname) || oneTime(value))) ?? null;
};
// Transaction-bound hosted login/authorize URLs cannot be replayed in another
// browser profile. Even ordinary entries lose query/hash (including login hints).
// GOOGLESIGNIN1212 T4 (P10): keep clean SPA hash routes (e.g. /#/login, #/signin) while stripping OAuth token /
// transaction fragments (#access_token=, #id_token=, #code=, #state=) and query parameters.
const safeHashRoute = hash => typeof hash === 'string' && /^#\/[A-Za-z0-9._~/-]{1,120}$/u.test(hash)
  && !/(?:token|code|state|nonce|session|ticket)=/iu.test(hash) ? hash : '';
const restartAt = value => {
  if (!value || providerAt(value)) return null;
  const url = new URL(value);
  return oneTime(value) ? `${url.origin}/` : `${url.origin}${url.pathname}${safeHashRoute(url.hash)}`;
};
// OAUTH16: the first kept window an act opened on a provider's own login page (classified from its URL alone).
function popupProvider(response) {
  const opened = response?.opened;
  if (!Array.isArray(opened) || !opened.length) return null;
  for (const row of opened) {
    if (!row || row.kept !== true || typeof row.window !== 'string' || typeof row.url !== 'string') continue;
    const classified = classifySignInReply(null, urlOf(row.url));
    if (classified.page === 'provider') return { window: row.window, provider: classified.providers[0] };
  }
  return null;
}
// PROVIDERHINT01428: the provider controls signIn's own last look of the page saw, as [{phrase}] (the owner puts them on
// signIn's reply under this key; a symbol, so no reply's bytes change).
export const SIGNIN_SEEN_CONTROLS = Symbol.for('apc.signIn.seenControls');
const acts = new Set(['clickPhrase', 'submit', 'press', 'eval', 'runFlow', 'dispatch', 'back', 'forward',
  'fill', 'check', 'select', 'search', 'refine']);

export function createSignInAccountOffers({ status, rememberedAccounts = () => ({}), now = Date.now } = {}) {
  let cached = null, expiresAt = 0, pending = null, generation = 0;
  const signInEntries = new Map();
  let previousUrl = null, previousSignIn = false, flowEntry = null, pendingEntry = null, flowProvider = null, restartCandidate = null;
  const invalidate = () => { cached = null; pending = null; expiresAt = 0; generation += 1; };
  async function rows() {
    if (cached !== null && now() < expiresAt) return cached;
    if (pending) return pending;
    const version = ++generation;
    const save = value => {
      if (version === generation) { cached = value; expiresAt = now() + (Array.isArray(value.rows) ? 30_000 : 2_000); }
      return value;
    };
    const work = (async () => {
      let timer;
      const unavailable = reason => ({ rows: { available: false, reason }, unindexedCount: 0 });
      // A late successful answer repairs a timeout for the next reply, but never
      // overwrites a newer lookup or an explicit invalidation.
      // OAUTH16: the vault's provider logins are cached with the registry rows; the preference reader is kept, and read
      // fresh for each sign-in offer.
      const answer = Promise.resolve().then(() => status()).then(reply => reply?.accountOfferRows
        ? { rows: reply.accountOfferRows, unindexedCount: reply.unindexedCount ?? 0,
          ...(reply.vaultLogins !== undefined ? { vault: reply.vaultLogins } : {}),
          ...(typeof reply.readPreferences === 'function' ? { readPreferences: reply.readPreferences } : {}) }
        : unavailable('Account status is unavailable. Retry identityStatus.'))
        .catch(() => unavailable('Account status could not be read. Retry identityStatus.')).then(save);
      try {
        return await Promise.race([answer,
          new Promise(resolve => { timer = setTimeout(() => resolve(save(unavailable('Account status did not answer within 300 ms. Retry identityStatus.'))), 300); }),
        ]);
      } finally { clearTimeout(timer); }
    })();
    pending = work;
    try { return await work; } finally { if (pending === work) pending = null; }
  }

  // OAUTH16 part 2: the last page op's sign-in offer, so a plain-session hand-off on that page can point at the
  // account's own window (the saved identities it offered); a page op without sign-in clears it.
  let lastSignIn = null;
  // OAUTH16 part 2: the challenge the engine's own handling left on each account's page, as its own replies say it
  // (an account-lane navigate's `wall`): the identity hand-off opens a window only for what is still there.
  const identityWalls = new Map();
  // The account the session's current work is on: the last op carrying an identityId (a hand-off aside); an op on
  // this session's own page without one ends it.
  let laneIdentity = null;
  // PROVIDERKEEP1112 (Advisor point #2): remember sites signed in through a routed account-lane `signIn`, so if the
  // next op on that same site forgets `identityId` and hits the signed-out Chrome session, its reply leads clearly with
  // the persistent account profile's `identityId`.
  const signedInProfileByOrigin = new Map();
  // PROVIDERHINT01428: the provider lines the last relying sign-in page showed, and that page's address (origin + path). A
  // signIn reply that did not end signed in says them again only on that same page, and only while signIn's own read of the
  // page (when it made one) still names the provider's control.
  let hintPage = null;
  const pageAddress = value => { try { const url = new URL(value); return `${url.origin}${url.pathname}`; } catch { return null; } };
  const offer = async function offer({ command, response, pageOp = false, currentUrl = null } = {}) {
    // Record routed sign-in account lane before updating laneIdentity so subsequent ops on that origin know its TRUE state.
    if (command?.op === 'signIn' && response?.ok === true && response?.lane === 'account' && typeof response?.identityId === 'string') {
      laneIdentity = response.identityId;
      const laneState = ['signed_in', 'person_needed', 'code_needed'].includes(response.state) ? response.state : 'unknown';
      for (const candidate of [response.relyingUrl, response.page?.url, currentUrl]) {
        try {
          if (typeof candidate === 'string') {
            const orig = new URL(candidate).origin;
            if (!providerAt(candidate)) signedInProfileByOrigin.set(orig, { identityId: response.identityId, provider: response.provider ?? null, state: laneState, at: now() });
          }
        } catch { /* ignore */ }
      }
      return response;
    }
    if (command?.op !== 'handoff') {
      if (typeof command?.identityId === 'string') laneIdentity = command.identityId;
      else if (pageOp) laneIdentity = null;
    }
    // Advisor #2 + Verifier follow-up #1 & #2: bare page op without `identityId` on an origin with a routed account-lane
    // sign-in attaches `accountLane` with truthful state wording (only says "signed in" when state === 'signed_in'!),
    // rendered on LINE 1 by client-render.mjs across read, describe, find, navigate, etc.
    if (pageOp && command?.op !== 'signIn' && command?.op !== 'help' && !Object.hasOwn(command ?? {}, 'identityId')
      && !command?.op?.startsWith('identity') && response && typeof response === 'object') {
      const targetHref = urlOf(command?.url ?? response.page?.url ?? currentUrl);
      const targetOrigin = targetHref ? (() => { try { return new URL(targetHref).origin; } catch { return null; } })() : null;
      const activeProfile = targetOrigin ? signedInProfileByOrigin.get(targetOrigin) : null;
      if (activeProfile && now() - activeProfile.at < 30 * 60_000) {
        const provName = names[activeProfile.provider] ?? 'account';
        const idJson = JSON.stringify(activeProfile.identityId);
        const notice = activeProfile.state === 'signed_in'
          ? `This site is signed in inside your persistent ${provName} account profile (${activeProfile.identityId}); pass "identityId":${idJson} on ops for this site so they run in the signed-in profile instead of the signed-out session browser.`
          : activeProfile.state === 'code_needed'
            ? `Sign-in on this site is waiting for a verification code in your persistent ${provName} account profile (${activeProfile.identityId}); pass "identityId":${idJson} (or submit the code with identityRespondChallenge) instead of using the signed-out session browser.`
            : activeProfile.state === 'person_needed'
              ? `Sign-in on this site is waiting for the person to approve on their device in your persistent ${provName} account profile (${activeProfile.identityId}); pass "identityId":${idJson} (or resume with identityConnect) instead of using the signed-out session browser.`
              : `Sign-in on this site is in progress in your persistent ${provName} account profile (${activeProfile.identityId}); pass "identityId":${idJson} on ops for this site instead of using the signed-out session browser.`;
        response.accountLane = { identityId: activeProfile.identityId, provider: activeProfile.provider, state: activeProfile.state, siteOrigin: targetOrigin, notice };
        response.next = response.next ? `${notice} ${response.next}` : notice;
      }
    }
    if (typeof command?.identityId === 'string' && response && typeof response === 'object' && (command.op === 'navigate' || Object.hasOwn(response, 'wall'))) {
      const wall = response.wall;
      if (wall && typeof wall === 'object' && wall.kind === 'challenge' && wall.cleared === false) identityWalls.set(command.identityId, { kind: wall.kind, cleared: false, url: response.landedOn ?? response.page?.url ?? null });
      else identityWalls.delete(command.identityId);
    }
    // A broker operation may unlock or attach a different vault, even on failure.
    if (/^(?:identity|broker)/u.test(command?.op ?? '') || Object.hasOwn(command ?? {}, 'identityId')) invalidate();
    if (command?.op === 'help' || Object.hasOwn(command ?? {}, 'identityId') || command?.op?.startsWith('identity')
      || !pageOp || !response || typeof response !== 'object') return response;

    // (ROUTEORDER01015 round 3: one read of the saved logins per site per reply, shared by the sign-in offer and #47's check.)
    const offersRead = new Map();
    const offerAt = (origin, rememberedOf) => {
      if (!offersRead.has(origin)) {
        let read = null;
        try { read = rememberedOf()?.[SIGNIN_OFFER_READER]?.() ?? null; } catch { read = null; }
        offersRead.set(origin, read);
      }
      return offersRead.get(origin);
    };
    const model = response.view?.model ?? response.model ?? null;
    const replyUrl = urlOf(model?.url ?? response.view?.page?.url ?? response.page?.url);
    const classified = classifySignInReply(model, replyUrl);
    const landed = urlOf(currentUrl) ?? replyUrl;
    if (command.op === 'signIn') await signInHints(response, landed);
    else if (hintPage && (pageAddress(landed) !== hintPage.address || (model && classified.page !== 'relying'))) hintPage = null;
    if (landed) {
      if (command.op === 'navigate') {
        const requested = urlOf(command.url);
        pendingEntry = requested && !providerAt(requested)
          ? (oneTime(requested) ? signInEntries.get(new URL(requested).origin) : null) ?? restartAt(requested) : null;
        flowEntry = null;
        flowProvider = null;
        restartCandidate = null;
      } else if (!flowEntry && previousUrl && !providerAt(previousUrl) && acts.has(command.op)
        && response.acted !== false && (!pendingEntry || previousSignIn) && !oneTime(previousUrl)) {
        pendingEntry = restartAt(previousUrl);
      }
      // A callback may land on any origin. Once back on a non-provider page,
      // a later reply confirming a relying sign-in starts its own flow, whether
      // reached by an act or an observed redirect. Transaction hops retain it.
      if (flowEntry && previousUrl && !providerAt(previousUrl) && !oneTime(previousUrl)
        && !providerAt(landed) && !oneTime(landed)) {
        restartCandidate = restartAt(landed);
      }
      if (restartCandidate && classified.page === 'relying' && !oneTime(landed)
        && new URL(restartCandidate).origin === new URL(landed).origin) {
        flowEntry = null; flowProvider = null; pendingEntry = restartAt(landed); restartCandidate = null;
      }
      // Remember a known, reusable sign-in page on the relying origin. Hosted
      // redirects and waits retain the entry whose action initiated the flow.
      if (!flowEntry && classified.page === 'relying' && !oneTime(landed)
        && (!pendingEntry || new URL(pendingEntry).origin === new URL(landed).origin)) {
        pendingEntry = restartAt(landed);
        signInEntries.set(new URL(landed).origin, pendingEntry);
      }
      const reachedProvider = providerAt(landed);
      if (reachedProvider) {
        restartCandidate = null;
        flowEntry ??= pendingEntry;
        pendingEntry = null;
        flowProvider ??= reachedProvider;
      }
      previousUrl = landed;
      previousSignIn = classified.page === 'relying' && !oneTime(landed)
        && (!pendingEntry || new URL(pendingEntry).origin === new URL(landed).origin);
    }
    // SIGNINSUGGEST01432 (A): a site's own sign-in form in the reply (never a provider's own page, which offers its accounts
    // below) says which saved logins fit, as signIn's no-name lookup weighs them: titles and ids, no value, no browser call.
    if (classified.page !== 'provider' && !Object.hasOwn(response, 'savedLogins') && replyShowsSignInForm(model)) {
      const at = urlOf(landed ?? replyUrl);
      if (at) {
        let saved = null;
        try { saved = offerAt(new URL(at).origin, () => rememberedAccounts(new URL(at).origin)); } catch { saved = null; }
        if (saved && typeof saved === 'object') response.savedLogins = saved;
      }
    }
    // OAUTH16: an act that opened a provider's login in a kept window (POPUP0104 opened[]) offers that provider's
    // accounts for the window, from the URL already in the reply: no browser call.
    const popup = popupProvider(response);
    if (!classified.page && !popup) lastSignIn = null;
    if (Object.hasOwn(response, 'accounts') || (!classified.page && !popup)) return response;
    const offered = !classified.page ? { page: 'provider', providers: [popup.provider], uncertain: false }
      : popup && !classified.providers.includes(popup.provider) ? { ...classified, providers: [...classified.providers, popup.provider] } : classified;
    const relyingUrl = flowEntry ?? pendingEntry ?? (classified.page === 'relying' || (!classified.page && landed && !providerAt(landed))
      ? restartAt(classified.page === 'relying' ? replyUrl : landed) : null);
    const handoff = classified.page === 'provider' && flowProvider && classified.providers[0] !== flowProvider;
    let remembered = {};
    try { if (relyingUrl) remembered = rememberedAccounts(new URL(relyingUrl).origin) ?? {}; } catch {}
    const { readPreferences, ...snapshot } = await rows();
    let preferences;
    try { if (readPreferences) preferences = readPreferences() ?? undefined; } catch { preferences = undefined; }
    // (ROUTEORDER01015 round 3, #47: whether a login is saved for the page's site, by the same value-free reader the sign-in
    // offer uses; a locked vault or no reader: not known.)
    // (asked lazily: only a reply that reaches the no-account words reads it)
    const siteLogin = () => {
      try {
        const offer = relyingUrl ? offerAt(new URL(relyingUrl).origin, () => remembered) : null;
        return offer && offer.locked !== true && Array.isArray(offer.logins) ? offer.logins.length > 0 : null;
      } catch { return null; }
    };
    const decoration = accountOffer({ classified: offered, ...snapshot, remembered, preferences, providerRank: preferences?.providerRank ?? null, siteLogin });
    for (const group of decoration.accounts?.providers ?? []) {
      for (const account of group.saved) {
        if (handoff) { delete account.resume; continue; }
        if (account.resume) account.before = account.resume;
        // HELPSCHEMA29 (FC-0240): the account lane goes only to an exact HTTPS
        // destination; a plain-http site gets no next step there.
        if (relyingUrl && new URL(relyingUrl).protocol !== 'https:') continue;
        account.next = { op: 'navigate', url: relyingUrl ?? homes[group.provider], identityId: account.identityId,
          ...(relyingUrl ? { siteOrigin: new URL(relyingUrl).origin } : {}) };
        if (relyingUrl) account.then = `Press this site's Continue with ${names[group.provider]} control, keeping the same identityId and siteOrigin.`;
      }
    }
    for (const group of decoration.accounts?.providers ?? []) {
      // A vault login becomes the provider's account through identitySetup; it answers the identityId to sign in with.
      const lane = relyingUrl && new URL(relyingUrl).protocol === 'https:' ? relyingUrl : null;
      for (const login of group.vault?.logins ?? []) {
        if (handoff || (relyingUrl && !lane)) continue;
        login.next = { op: 'identitySetup', provider: group.provider, credentialEntryId: login.entryId, create: true };
        login.then = lane
          ? `It answers an identityId: navigate {"url":${JSON.stringify(lane)},"identityId":<it>,"siteOrigin":${JSON.stringify(new URL(lane).origin)}} and press this site's Continue with ${names[group.provider]} control, keeping the same identityId and siteOrigin.`
          : `It answers an identityId: navigate {"url":${JSON.stringify(homes[group.provider])},"identityId":<it>} signs in on ${names[group.provider]}.`;
      }
      // ACCOUNTORDER: the account suggested in place of an unavailable default carries its own next, like the default.
      for (const lead of [group.default, group.suggested]) {
        if (!lead || handoff) continue;
        const source = lead.source === 'vault'
          ? group.vault?.logins?.find(login => login.identityId === lead.identityId)
          : group.saved.find(account => account.identityId === lead.identityId);
        if (source?.next) lead.next = source.next;
        if (source?.then) lead.then = source.then;
      }
    }
    if (popup) {
      decoration.accounts.popup = { window: popup.window, provider: popup.provider };
      decoration.accountMessage = `A ${names[popup.provider]} sign-in window opened ("popup":${JSON.stringify(popup.window)}). ${decoration.accountMessage} To sign in there with a saved account, use its next (the account's own lane); to work in the window itself, address it with "popup":${JSON.stringify(popup.window)}.`;
    }
    if (handoff) {
      decoration.accounts.continuation = { provider: flowProvider, entry: relyingUrl, keepCurrentLane: true };
      const listed = decoration.accounts.providers.flatMap(group => group.saved.map(account => account.label));
      decoration.accountMessage = `${decoration.accounts.unavailable ? decoration.accountMessage : `Saved ${names[classified.providers[0]]} accounts: ${listed.join(', ') || 'none'}.`} This is a hand-off from ${names[flowProvider]}; continue the existing sign-in in its current lane. Do not switch account lanes mid-flow.`;
      if (decoration.accounts.unindexedCount) decoration.accountMessage += ` ${decoration.accounts.unindexedCount} saved accounts are not indexed yet: {"op":"identityStatus"} indexes them`;
    }
    Object.assign(response, decoration);
    // PROVIDERKEEP1112 Part A1: lead with the persistent account-profile route on BOTH relying pages (with a provider
    // button) AND provider pages reached in the session lane (never buried as a secondary "also ... instead").
    const hints = !popup && !handoff && ['relying', 'provider'].includes(classified.page)
      ? providerHintLines(decoration.accounts) : [];
    if (hints.length) {
      response.providerHints = hints;
      // Put the account-profile route FIRST in `response.next` when no blocking/error `next` already leads.
      if (response.ok !== false && !Object.hasOwn(response, 'next') && hints[0]?.next) {
        response.next = `${hints[0].line} next: ${JSON.stringify(hints[0].next)}`;
      }
    }
    if (command.op !== 'signIn') hintPage = hints.length && classified.page === 'relying' && pageAddress(landed) ? { address: pageAddress(landed), hints } : null;
    lastSignIn = { url: landed, identityIds: (decoration.accounts?.providers ?? []).flatMap(group => group.saved.map(account => account.identityId)) };
    return response;
  };
  // PROVIDERHINT01428: a signIn reply that did not end signed in, on the page that showed the lines: the lines again, kept to
  // the providers signIn's own last look of the page still names (the owner gives that look's provider controls; none named:
  // no line). With no page shown first, signIn's own look is the page: its named provider controls, decorated as a page
  // reply would be. Without that look (a refusal before any look, a caller with no owner), the page shown first decides.
  async function signInHints(response, landed) {
    if (response.state === 'signed_in' || Object.hasOwn(response, 'providerHints')) return;
    const controls = seenSignInControls(response[SIGNIN_SEEN_CONTROLS]); // (B1: every frame read; a provider's own frame by its origin)
    const address = pageAddress(landed);
    if (!address) return;
    const named = controls ? classifySignInReply({ url: landed, controls }, landed) : null;
    if (named && (named.page === 'provider' || !named.providers.length)) return;
    let hints;
    if (hintPage && hintPage.address === address) {
      hints = named ? hintPage.hints.filter(hint => named.providers.includes(hint.provider)) : hintPage.hints;
    } else if (named?.page === 'relying') {
      const probe = { ok: true, model: { url: landed, controls } };
      await offer({ command: { op: 'describe' }, response: probe, pageOp: true, currentUrl: landed });
      hints = Array.isArray(probe.providerHints) ? probe.providerHints : [];
    } else return;
    if (hints.length) response.providerHints = hints.map(hint => structuredClone(hint));
  }
  offer.lastSignIn = () => lastSignIn;
  offer.identityWall = identityId => identityWalls.get(identityId) ?? null;
  offer.laneIdentity = () => laneIdentity;
  // PROVIDERKEEP1112 Part A3: expose tracked relying-site entry URL so `signIn` on a provider's own page in the session
  // lane returns to the relying site in the account's own persistent profile.
  offer.providerContext = ({ currentUrl = null } = {}) => {
    const here = urlOf(currentUrl);
    const onProvider = here && providerAt(here);
    const relyingUrl = flowEntry ?? pendingEntry ?? (!onProvider && here ? restartAt(here) : null);
    return { relyingUrl, flowProvider, currentUrl: here };
  };
  return offer;
}
