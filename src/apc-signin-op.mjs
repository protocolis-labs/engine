// SIGNIN0104: one call that signs in with a saved login.
//
// The op composes what the engine already does and adds no release rule of its own:
//  - the login is found with the existing resolvers (entry id, the title tiers, brokerFind's words, the
//    saved-site relation, provider-account recognition);
//  - the boxes are found from structure alone (src/apc-signin-fields.mjs), in the page and its frames;
//  - each box is filled by the EXISTING private fill (the transfer gate, its pin, its guards), through the
//    same wrapper a top-level brokerPrivateFill gets;
//  - the form's own control is pressed once by native input; the page's state is then read and said.
//
// This module reads no vault value and returns none. Everything that touches the page or the vault is
// passed in (`deps`), so the whole op runs under test without a browser.

import { routeNext } from './pure/route-order.mjs';
import { assertBrokerEntrySite, brokerSavedOrigin, brokerSite, sameBrokerSite } from './apc-broker-site.mjs';
import { findBrokerEntries } from './apc-broker-find.mjs';
import { PERSONAL_ENTRY_TYPES } from './apc-broker-personal.mjs';
import { chooseSignInFields } from './apc-signin-fields.mjs';
import { signInPersonNext } from './pure/person-can-solve.mjs';
import { AGENT_EVAL_BEFORE_FILL, AGENT_EVAL_FILL_CODE } from './apc-broker-blind-fill-guard.mjs';
import { demoteSignInLink, learnedSignInLinks, personSavedSites, recordSignInLink, savedSiteWords, signInCandidates, signInLinkHost } from './apc-signin-links.mjs';

// OWNER DECISION 1 (DESIGN-FINAL.md section 9), the one switch: with Site binding OFF, a login the caller
// NAMED whose saved site is another site than the form's. 'fill' is what the broker path does today (the
// owner's 14 Oct 2026 ruling, src/apc-broker-private-transfer.mjs); 'refuse' is the extension route's rule.
export const SIGNIN_NAMED_LOGIN_ON_OTHER_SITE = 'fill';

/**
 * D2 (the owner, 3 Dec 2026: "Should we add an auto select remember this device box to the engine? As a feature."; a reviewer
 * 14:27Z / 15:19Z): whether signIn may tick the sign-in form's own "remember this device" box for this login.
 * On a person's own machine: engine.signIn.rememberDevice, on unless set off; settings that cannot be read (null) mean off
 * (a credential rule fails closed); the per-login switch is never read there. Hosted: only that login's own switch, exactly
 * true, whatever the settings say (the table holds it off and it is a safety key).
 */
export function rememberDeviceAllowed({ hosted = false, settings = null, login = null } = {}) {
  if (settings === null || typeof settings !== 'object') return false;
  if (hosted === true) return login?.rememberDevice === true;
  return settings.signIn?.rememberDevice !== false;
}

// `waiting`: a release waits for a person (a transfer mode that asks); a second call finishes the sign-in.
export const SIGNIN_STATES = Object.freeze(['signed_in', 'choose_method', 'code_needed', 'passkey', 'person_needed',
  'rejected', 'filled', 'waiting', 'unknown']);
const FILLABLE = new Set(['credentials', 'username_only', 'password_only']);
const PENDING_CODES = new Set(['broker_approval_pending', 'broker_approval_required', 'broker_relay_required']);
// A pin that no longer names one element or one frame: the page moved between the look and the fill.
const STALE_PIN = /^apc_broker_browser_port_(?:target_not_unique|frame_not_unique|page_changed|disposed)$/u;
const words = (value, max = 80) => `${value ?? ''}`.normalize('NFKC').replace(/[\u0000-\u001f\u007f]/gu, ' ').replace(/\s+/gu, ' ').trim().slice(0, max);
const hostOf = origin => { try { return new URL(origin).host; } catch { return null; } };
const savedSiteOf = entry => (typeof entry?.origin === 'string' && entry.origin.trim() !== '' ? entry.origin.trim() : null);
const loginCapable = entry => !PERSONAL_ENTRY_TYPES.has(entry?.type) && entry?.type !== 'oauth-profile'
  && Array.isArray(entry?.fields) && entry.fields.some(field => field?.label === 'Password');
const listed = rows => rows.map(row => `'${words(row.title, 60)}' (${row.id})`).join(', ');
const shownBoxes = shows => (Array.isArray(shows) && shows.length
  ? shows.map(row => `${row.frame === null ? 'page' : `frame '${words(row.frame, 40)}'`}: ${row.labels.map(label => `'${words(label, 40)}'`).join(', ')}`).join('; ')
  : 'no text or password box');

// SIGNUP0105 (21 Nov 2026, 0.10.5.1; signup-friction TRACE.md F1): the one moment APC knows it is on a sign-up form, it
// says that it can create the account and that the person's yes comes first. Words only: nothing is created here, and the
// chooser cannot tell a new account's form from a password change or reset, or from a sign-in whose password box is marked
// new-password, so the offer says which one it is for and how to sign in on the last.
const signUpNext = site => `If this form makes a new account, APC can create it: brokerSignup {url, identity} files a password its vault generates and keeps, which never reaches you, and brokerFill fills it from the refs it returns (help signup). Creating an account needs the person's yes; signing in does not cover it. Ask first: "Should I create an account on ${site} for you, with a password APC generates and keeps in your vault?" A form that changes or resets a password is not one: stop and tell the person. If it is a sign-in form after all (sites mark a sign-in's password box new-password to stop autofill), name its boxes: signIn {fields:{username:'…', password:'…'}}.`;

/** Each refusal is one sentence that names the next call (DESIGN-FINAL.md section 10). */
export function signInRefusal(code, info = {}) {
  const site = info.site ?? 'this site';
  const sentence = {
    signin_arguments: () => `signIn takes login?, submit?, fields?: ${info.detail ?? 'check the arguments'}.`,
    broker_settings_unavailable: () => 'Broker settings could not be read; nothing was sent.',
    // (ROUTEORDER01015 #22: the broker's own unlock first; it uses the saved passphrase with no prompt. Round 2, the verify's
    // M2: only where the engine's own unlock did not already try exactly that before this signIn (the owner's unlock on
    // demand runs it first unless the agent locked the vault): then brokerUnlock would fail the same way, and the person's
    // step is the one route.)
    // (Round 3, the verify's M2 edge: after the agent's own brokerLock, brokerUnlock leads only where a passphrase is saved.)
    broker_locked: () => info.unlockTried === true
      ? 'The broker vault is locked, and the engine\'s own unlock (the saved passphrase, no prompt) did not open it just now: no passphrase is saved where this engine runs, or it did not open the vault. A person unlocks it (apc broker); then call signIn again.'
      : info.passphraseSaved === false
        ? 'The broker vault is locked (brokerLock), and no passphrase is saved where this engine runs, so brokerUnlock cannot open it without one. A person unlocks it (apc broker); then call signIn again.'
      : routeNext([{ needs: 'agent', say: '{"op":"brokerUnlock"} opens it with the saved passphrase, no prompt;' },
      { needs: 'person', say: 'with no saved passphrase a person unlocks it (apc broker).' }], { lead: 'The broker vault is locked:', tail: 'Then call signIn again.' }),
    signin_unavailable: () => 'The page could not be read for signIn; describe it, then call signIn again (an engine lane without this reader takes brokerFill with the labels describe shows).',
    signin_account_position_unavailable: () => 'A numbered Broker account could not be resolved here. Check Broker → Accounts; the session form was not filled.',
    no_login_named: () => `No saved login matches '${words(info.login)}'. brokerFind lists them.`,
    logins_ambiguous: () => `${info.total ?? info.matches?.length ?? 'Several'} logins match ${info.login ? `'${words(info.login)}'` : site}: ${listed(info.matches ?? [])}. Pass one id as login.`,
    no_login_for_site: () => `No login is saved for ${site}. Pass login.${info.hints?.length
      ? ` ${info.hints.map(row => `A login titled '${words(row.title, 60)}' has no saved site: login:'${words(row.title, 60)}' uses it.`).join(' ')}` : ''}`,
    login_not_a_login: () => `'${words(info.title, 60)}' is not a login (${info.kind ?? 'another kind of record'}); ${info.kind === 'oauth-profile' ? 'a provider account signs in with identityLogin' : 'name a saved login'}.`,
    login_incomplete: () => `The login '${words(info.title, 60)}' has no ${info.field}; a person adds it in apc broker.`,
    login_other_site: () => `This login is saved for ${info.savedSite ?? 'another site'}, not ${site}; brokerFill fills it here if that is meant.`,
    site_locked: () => `This login is locked to ${info.savedSite ?? 'its saved site'}.`,
    site_binding_required: () => `Site binding is on and this login ${info.savedSite ? `is saved for ${info.savedSite}` : 'has no saved site'}, not ${site}; a person sets its site in apc broker.`,
    // LINKTRAPS EF1/EF2/EF6 (a reviewer ruling F1, 2 Dec 2026): a secret goes only to the document that receives the keystrokes,
    // judged by that frame's own origin. Words name the frame and the page around it; no next types a secret elsewhere.
    login_frame_other_site: () => `The sign-in form is in a frame from ${info.frameSite ?? 'another site'} on a page of ${info.pageSite ?? 'this site'}, and ${info.savedSite ? `this login is saved for ${info.savedSite}` : info.login ? 'this login has no saved site' : 'no login is saved for that frame\'s site'}: APC types a saved login only into a frame of the login's own site. Nothing was typed. If the person means to sign in there, they do it themselves.`,
    site_binding_frame_page: () => `This login is saved for ${info.savedSite ?? 'its site'}, and the sign-in form is in a frame of that site on a page of ${info.pageSite ?? 'another site'}; with Site binding on, APC types a saved login only on its own site's page. Nothing was typed.`,
    fields_not_found: () => `No sign-in box on this page. It shows: ${shownBoxes(info.shows)}. Name them: signIn {fields:{username:'…',password:'…'}}.`,
    // EDGEFRAMES F6: within named a frame this page does not show.
    signin_within_absent: () => `No frame on this page is called '${words(info.within, 60)}'; nothing was typed. It shows: ${shownBoxes(info.shows)}. within takes a frame's name as describe shows it.`,
    fields_not_a_sign_in: () => `The password form on this page is a sign-up or new-password form, not a sign-in. It shows: ${shownBoxes(info.shows)}.`,
    fields_ambiguous: () => `${info.forms ?? 'Several'} sign-in forms: ${shownBoxes(info.shows)}. Name the boxes with fields.`,
    field_unmatched: () => `No box on this page is called '${words(info.field)}'. It shows: ${shownBoxes(info.shows)}.`,
    field_ambiguous: () => `${info.forms ?? 'Several'} boxes are called '${words(info.field)}'; use a box's name or id as describe shows it.`,
    field_not_password: () => `'${words(info.field)}' is not a password box; a password is only typed into one.`,
    field_not_text: () => `'${words(info.field)}' is not a text box.`,
    // SIGNINPORTABLE (the owner, 18 Nov 2026): no sign-in reply sends the agent to a window or a hand-off.
    frame_nested: () => 'The sign-in form is in a frame inside a frame, which signIn cannot reach. Stop and tell the person.',
    fields_unreachable: () => `The ${info.what === 'frame' ? 'frame' : 'box'} '${words(info.label, 60)}' cannot be addressed, so signIn cannot reach it. Stop and tell the person.`,
  }[code];
  // EDGEFRAMES F6: sign-in forms in frames are named as candidates name them (frame: the origin its own document reports,
  // frameName), with the route to each: within for a frame, brokerFill for the page's own form.
  // ATTACK-EDGE-FRAMES-BUILD ruling 3: within is offered ONLY for a frame on the login's own site (`own`); a frame of another
  // site is named as such (otherSiteFrames), never as a candidate for the saved login. Naming it explicitly stays the
  // agent's own act (with Site binding OFF, "if it's off, it's off"); the engine never proposes it.
  const framed = code === 'fields_ambiguous' && Array.isArray(info.framed) && info.framed.length ? info.framed : null;
  const ownFrames = framed ? framed.filter(row => row.own === true) : [];
  const otherFrames = framed ? framed.filter(row => row.own !== true) : [];
  const nameOf = row => words(row.frameName, 80);
  const framedNext = () => {
    const parts = [];
    if (ownFrames.length) parts.push(`To sign into one of these frames: signIn {within:'<its frameName>'}`);
    if ((info.forms ?? 0) > framed.length) parts.push("into the page's own form: brokerFill {values} with the labels describe shows, then press its button");
    const routes = parts.length ? `${parts.join('; ')}. ` : '';
    const others = otherFrames.length
      // (Re-attack R2-5: the frame's own name, quoted and escaped as a JSON string, capped as before.)
      ? `${otherFrames.map(row => `${JSON.stringify(nameOf(row))} (${row.frame ?? 'an unknown origin'})`).join(', ')} ${otherFrames.length === 1 ? 'is another site\'s frame' : 'are frames of other sites'}: APC does not type this login there. `
      : '';
    return `${routes ? routes.charAt(0).toUpperCase() + routes.slice(1) : ''}${others}Nothing was typed.`;
  };
  return { ok: false, code, error: sentence ? sentence() : 'signIn refused; describe the page.',
    ...(code === 'fields_not_a_sign_in' ? { next: signUpNext(site) } : {}),
    ...(framed ? {
      ...(ownFrames.length ? { frames: ownFrames.map(row => ({ frame: row.frame, frameName: nameOf(row) })) } : {}),
      ...(otherFrames.length ? { otherSiteFrames: otherFrames.map(row => ({ frame: row.frame, frameName: nameOf(row) })) } : {}),
      next: framedNext() } : {}),
    ...(Array.isArray(info.steps) && info.steps.length ? { steps: [...info.steps] } : {}),
    ...(info.framesUnread > 0 ? { framesUnread: info.framesUnread } : {}),
    secretExposed: false };
}

/**
 * The login, by the existing resolvers only. No value is read.
 * @returns {{entry: object, by: string} | {refusal: string, matches?: object[], total?: number}}
 */
export function resolveSignInLogin({ vault, login, formOrigin, siteBinding, serves, providerForOrigin, pageOrigin = null, learned = [] }) {
  const entries = vault.list().entries;
  const describe = entry => ({ id: entry.id, title: entry.title });
  if (typeof login === 'string') {
    // 1. an exact entry id (the id branch of brokerReferenceEntry).
    const exact = entries.filter(entry => entry.id === login);
    if (exact.length === 1) return { entry: exact[0], by: 'id' };
    // 2. the title tiers of brokerReferenceEntry: whole title, case-folded whole title, substring.
    let titled = [];
    try { titled = login.length <= 128 ? vault.entriesByTitle(login) : []; } catch { titled = []; }
    titled = titled.map(row => entries.find(entry => entry.id === row.id) ?? row).filter(loginCapable);
    const normal = value => (typeof value === 'string' ? value.normalize('NFC').trim() : '');
    const wanted = normal(login);
    const whole = titled.filter(entry => normal(entry.title) === wanted);
    const folded = titled.filter(entry => normal(entry.title).toLowerCase() === wanted.toLowerCase());
    const tier = whole.length ? whole : folded.length ? folded : titled;
    if (tier.length === 1) return { entry: tier[0], by: 'title' };
    if (tier.length > 1) return { refusal: 'logins_ambiguous', matches: tier.slice(0, 5).map(describe), total: tier.length };
    // 3. words, as brokerFind matches them.
    let found = null;
    try { found = findBrokerEntries(entries.filter(loginCapable), login, { limit: 6 }); } catch { found = null; }
    if (found?.total === 1) return { entry: entries.find(entry => entry.id === found.entries[0].id), by: 'words' };
    if (found?.total > 1) return { refusal: 'logins_ambiguous', matches: found.entries.slice(0, 5).map(describe), total: found.total };
    return { refusal: 'no_login_named' };
  }
  // No login named: only a login whose saved site covers the form's own origin (the binding relation), or,
  // on a provider's own sign-in page, an account the existing recognition says serves that provider.
  // SIGNINSUGGEST01432 (C): with Site binding OFF also a login whose extra saved URL (a person's KP2A_URL) covers it, and a
  // login learned on this exact host by an earlier named sign-in (src/apc-signin-links.mjs): person-saved first, then
  // learned, those used here most recently first. One fits: it signs in. Several: the list.
  const capable = entries.filter(loginCapable);
  const candidates = signInCandidates({ vault, formOrigin, pageOrigin: pageOrigin ?? formOrigin, siteBinding, learned, listed: entries });
  const learnedIds = new Set(candidates.filter(row => row.by === 'learned').map(row => row.entry.id));
  const matches = new Set(candidates.map(row => capable.find(entry => entry.id === row.entry.id) ?? row.entry));
  const provider = typeof providerForOrigin === 'function' ? providerForOrigin(formOrigin) : null;
  if (provider && typeof serves === 'function') {
    for (const entry of capable) {
      let serving = false;
      try { serving = serves(vault, entry, provider, { siteBinding }) === true; } catch { serving = false; }
      if (serving) matches.add(entry);
    }
  }
  const rows = [...matches];
  if (rows.length === 1) return { entry: rows[0], by: learnedIds.has(rows[0].id) ? 'learned'
    : provider && !sameBrokerSite(rows[0].origin, formOrigin) && !candidates.some(row => row.entry.id === rows[0].id) ? 'provider' : 'site' };
  // (SIGNINR2 F1: a login learned here is listed with the site a person saved it for.)
  const listed = entry => (learnedIds.has(entry.id) ? { ...describe(entry), usedHereBefore: true, savedFor: savedSiteWords(vault, entry) } : describe(entry));
  if (rows.length > 1) return { refusal: 'logins_ambiguous', matches: rows.slice(0, 5).map(listed), total: rows.length };
  return { refusal: 'no_login_for_site' };
}

/**
 * The binding rules, in one place (DESIGN-FINAL.md section 9). It only ever narrows: the transfer gate and the
 * pin still make every check they make today when the fill is asked for.
 * @returns {{allowed: true, onSavedSite: boolean|null} | {allowed: false, code: string}}
 */
export function signInSitePolicy({ entry, pageOrigin, formOrigin, siteBinding, named,
  namedLoginOnOtherSite = SIGNIN_NAMED_LOGIN_ON_OTHER_SITE }) {
  for (const destination of new Set([pageOrigin, formOrigin])) {
    try { assertBrokerEntrySite(entry, destination, false); }
    catch (error) { if (error?.code === 'broker_site_locked') return { allowed: false, code: 'site_locked' }; throw error; }
  }
  const saved = savedSiteOf(entry);
  const onSavedSite = saved === null ? null : sameBrokerSite(saved, formOrigin);
  // LINKTRAPS EF1/EF6 (ruling F1, scoped by a reviewer to Site binding ON; the owner, 17 Nov: "If it's off, it's off"): the
  // frame that receives the keystrokes is judged by its own origin. With binding OFF there is no origin gate; the site lock
  // above is checked against the frame's own origin as against the page's.
  // ON. The existing private fill requires the saved site to cover the page its target is on, and now the frame too.
  if (siteBinding === true) {
    if (formOrigin === pageOrigin) return sameBrokerSite(saved, pageOrigin) ? { allowed: true, onSavedSite } : { allowed: false, code: 'site_binding_required' };
    // A form in a frame (R7-R9 after the attack): the frame must be the saved site; the page around it on the saved site's
    // own site, or one a PERSON listed for this entry and this frame. (The release gate also checks every frame between.)
    if (!(saved !== null && sameBrokerSite(saved, formOrigin))) return { allowed: false, code: 'login_frame_other_site' };
    const listed = (Array.isArray(entry.allowedRelationships) ? entry.allowedRelationships : [])
      .some(pair => pair?.pageOrigin === pageOrigin && pair?.frameOrigin === formOrigin);
    if (brokerSite(pageOrigin) === brokerSite(saved) || listed) return { allowed: true, onSavedSite };
    return { allowed: false, code: 'site_binding_frame_page' };
  }
  // OFF: a login with no saved site fills on the page asked for; a login saved for this site fills.
  if (saved === null || onSavedSite === true) return { allowed: true, onSavedSite };
  // OFF, saved for another site. Unnamed: it was chosen by the existing recognition for this page, nothing is widened.
  if (named !== true) return { allowed: true, onSavedSite };
  return namedLoginOnOtherSite === 'refuse' ? { allowed: false, code: 'login_other_site' } : { allowed: true, onSavedSite: false };
}

/**
 * SIGNIN0104 (sentence only): a field brokerFill did not find in the page's own document may sit in a frame, where
 * brokerFill does not look. When the look finds it there, the SAME refusal says so and names the op that reaches it.
 * Nothing else about the refusal changes; with no such frame the refusal comes back untouched.
 */
export function brokerFillFrameHint(refusal, surface) {
  if (refusal?.code !== 'broker_field_unmatched' || typeof refusal.field !== 'string' || typeof refusal.error !== 'string') return refusal;
  if (surface?.available !== true || !Array.isArray(surface.frames)) return refusal;
  const normal = value => `${value ?? ''}`.normalize('NFKC').replace(/\s+/gu, ' ').trim().slice(0, 128).toLowerCase();
  const wanted = normal(refusal.field);
  if (!wanted) return refusal;
  const holder = surface.frames.find(frame => frame?.main !== true && Array.isArray(frame?.facts?.boxes)
    && frame.facts.boxes.some(box => [box.label, box.name, box.id].some(value => normal(value) === wanted)));
  if (!holder) return refusal;
  const name = words(holder.name ?? `frame ${holder.index}`, 60);
  return { ...refusal, error: `${refusal.error}; that field is in the frame ${JSON.stringify(name)}, where brokerFill does not look: signIn reaches it (help signIn)` };
}

const formShown = choice => Boolean(choice) && ['credentials', 'password_only', 'username_only', 'ambiguous', 'nested', 'unreachable'].includes(choice.kind);
// READER REMEDY (17 Nov): how long the sign-in form must stay gone on a page whose address did not move before that is
// said as signed in (a form hidden or unmounted while the page waits for its answer comes back). Longer while the form's
// own frame still holds a hidden password box. A moved address decides at once.
export const SIGNIN_GONE_HOLD_MS = 2_000;
// CAPTCHASOLVE1112 part 4 (rows 4.1 to 4.3f): the states the classifier reads that are a check the engine can meet (a captcha,
// or a wall that carries one). A hard block (automation_blocked) is not one, and is never met.
const MEET_STATES = new Set(['captcha', 'bot_challenge']);
const NEXT_CHECK_CLEARED_UNSENT = 'The check is cleared and the form was not sent; run signIn again.';
// A5: when a meeting clears a check after the press and the form is still shown, the sign-in is finished inside this call:
// one more press, never a third.
const MAX_PRESSES_AFTER_CLEAR = 2;
export const SIGNIN_HIDDEN_HOLD_MS = 6_000;

/**
 * What the page shows after the press (DESIGN-FINAL.md section 8). `observed` is the classifier's state, asked
 * only when the look alone does not decide (undefined: not asked yet). null: not decided, look again.
 */
export function signInOutcome({ choice, observed, settled, goneTwice = false, sameForm = true, asked = [], address = null, from = null }) {
  if (!choice) return null;
  // A captcha or a wall is a person's step, whatever words the page shows beside it ("complete the check").
  if (['captcha', 'automation_blocked', 'bot_challenge'].includes(observed)) {
    return { state: 'person_needed', ...(choice.alerts?.length ? { says: choice.alerts[0] } : {}) };
  }
  // Refused: the SAME form that was filled is still there and the page says something beside it. Words on another
  // screen (a passkey prompt, a "Welcome" heading after the username step) are not a refusal (SIGNINTRIAL 17 Nov).
  if (formShown(choice) && choice.alerts.length > 0 && sameForm !== false) return { state: 'rejected', says: choice.alerts[0] };
  if (choice.otp === true || observed === 'otp_challenge') return { state: 'code_needed' };
  if (observed === 'factor_selection') return { state: 'choose_method' };
  if (observed === 'webauthn_challenge') return { state: 'passkey' };
  if (observed === 'push_wait') return { state: 'person_needed' };
  if (observed === 'factor_rejected') return { state: 'rejected' };
  if (formShown(choice) || observed === undefined) return null;
  // The classifier still sees a sign-in form the look did not: not decided.
  if (observed === 'credential_form') return { state: 'unknown' };
  // READER REMEDY (17 Nov): `signed_in` is a reading, never what is left.
  // A box or a choice the page did not show before the press (a code typed a digit at a time, one code box with no
  // word the classifier knows, a question): the page asks for more. Said with those boxes' labels, never as signed in.
  if (Array.isArray(asked) && asked.length > 0) return { state: 'unknown', asks: asked.slice(0, 6), decided: goneTwice === true };
  // The classifier could not read the page (null, or its asks for this phase are spent): nothing is known.
  if (observed === null) return { state: 'unknown' };
  // The form is gone and nothing asks for more: signed in only once the form stayed gone for the hold, or the address
  // moved on (SIGNINTRIAL 17 Nov: busy portals; a settled page alone is not enough, a form put away while the page
  // waits comes back). `settled` no longer decides.
  if (goneTwice !== true) return { state: 'unknown' };
  // SIGNINLANE01419 (a): what would be said as signed in, on a page whose address names a second step on the person's side
  // (an approval in their app, a checkpoint), is that step (3 Dec 2026: LinkedIn's "Check your LinkedIn app" read as
  // signed_in, and each repeat sent the owner another approval push). Only here, after every other reading (the hold, the
  // classifier's sign-in form, new boxes, a refusal): it never turns an ordinary password or code step into a person step.
  if (secondStepAddress(address, { from })) return { state: 'person_needed', secondStep: true };
  return { state: 'signed_in' };
}

const NEXT = Object.freeze({
  rejected: 'The site refused this login. Do not retry; stop and tell the person what the page says.',
  code_needed: 'Ask the person for the code, then fill it into the code box.',
  choose_method: 'Ask the person which method. Choosing one may message their phone.',
  passkey: 'brokerPasskey answers a passkey prompt (help passkey).',
  person_needed: 'A person passes this step. Stop and tell the person.',
  unknown: 'describe the page once: if the sign-in form is gone, the login went through; if it is still there, call signIn once more, and if that does not clear it, stop and tell the person.',
});
// SIGNINLANE01419 (a): the owner's outcome (3 Dec 2026): the engine never says "signed in" while a person's approval is
// pending, and an agent is told not to repeat signIn (each repeat sent him another approval push).
export const NEXT_SECOND_STEP = 'The site is waiting for the person: an approval in their app or on another device, or a check on this '
  + 'page. Do not call signIn again: each call can send them another approval request. Tell the person; once they approve, '
  + 'the page moves on by itself: describe it then.';
// A landing address whose PATH names a second step. Words, never sites; the host and the query are not read (a host named
// "checkpoint" or a ?next=/checkpoint return address is not one). A word is whole: "challenger" or "verified" is not one,
// and a bare plural is a site's own list (a CTF's /challenges, an app's /approvals, /runs/checkpoints), not a step.
// `from`, the sign-in page's own address: a landing that is the page it names to return to (next, return_to, continue
// ...) is the site's page the sign-in was for, not a step (VERIFY-0675310f8 3.4).
const SECOND_STEP_SEGMENT = /(?:^|[/_.-])(?:checkpoint|challenge|challengesv\d+|approve|approval|verify|verification|2fa|mfa|two-?factor|two-?step)(?=$|[/_.-])/iu;
const RETURN_KEYS = /^(?:next|return|returnto|return_to|returnurl|return_url|redirect|redirect_to|redirecturl|redirect_url|continue|goto|dest|destination|target|ru|url|from|back)$/iu;
function returnTarget(from) {
  let base;
  try { base = new URL(from); } catch { return []; }
  const targets = [];
  for (const [key, value] of base.searchParams) {
    if (!RETURN_KEYS.test(key) || !value) continue;
    try { targets.push(new URL(value, base).pathname.replace(/\/+$/u, '')); } catch { /* not an address */ }
  }
  return targets;
}
export function secondStepAddress(address, { from = null } = {}) {
  if (typeof address !== 'string' || address === '') return false;
  let pathname;
  try { pathname = new URL(address).pathname; } catch { return false; }
  if (!SECOND_STEP_SEGMENT.test(pathname)) return false;
  return !returnTarget(from).includes(pathname.replace(/\/+$/u, ''));
}
// (ROUTEORDER01015: what the agent can read itself first; the person after.)
export const NEXT_TRUST_ASKED = routeNext([{ needs: 'agent', say: 'describe the page to see the choice;' },
  { needs: 'person', say: 'then tell the person.' }], { lead: 'The page is asking whether to trust this device; nothing was chosen.' });
const NEXT_ASKS = routeNext([{ needs: 'agent', say: 'describe once to tell which: if they belong to the signed-in page, the login went through;' },
  { needs: 'person', say: 'if they ask for a code or an answer, ask the person.' }],
{ lead: 'The sign-in form is gone and the page now shows the boxes in asks, which it did not show before.', tail: 'Do not call signIn again.' });

// The types of signIn's own arguments. Which keys a command may carry at all is the ingress's rule
// (src/apc-agent-command.mjs: the op's signature plus the common envelope), not repeated here.
function argumentError(command) {
  if (command.login !== undefined && (typeof command.login !== 'string' || !command.login.trim() || command.login.length > 200)) return 'login is a title, an entry id or words';
  if (command.submit !== undefined && typeof command.submit !== 'boolean') return 'submit is true or false';
  if (command.transferSession !== undefined && (typeof command.transferSession !== 'string' || !command.transferSession || command.transferSession.length > 128)) return 'transferSession is the one brokerTransferOpen gave';
  if (command.reload !== undefined && typeof command.reload !== 'boolean') return 'reload is true (load this address again if needed) or false (never)';
  // EDGEFRAMES F6: within names the frame to sign into, as describe and fill candidates print it (frameName).
  if (command.within !== undefined && (typeof command.within !== 'string' || !command.within.trim() || command.within.length > 128)) return 'within is a frame\'s name as describe shows it';
  // PROVIDERKEEP1112 Part A: optional provider / identityId / accountId selectors for persistent account-profile sign-in.
  if (command.provider !== undefined && (typeof command.provider !== 'string' || !['google', 'microsoft', 'github', 'apple'].includes(command.provider.toLowerCase()))) {
    return 'provider is google, microsoft, github or apple';
  }
  if (command.identityId !== undefined && (typeof command.identityId !== 'string' || !command.identityId.trim() || command.identityId.length > 128)) {
    return 'identityId is a registered account id';
  }
  if (command.accountId !== undefined && (typeof command.accountId !== 'string' || !command.accountId.trim() || command.accountId.length > 128)) {
    return 'accountId is a saved account entry id';
  }
  if (command.accountPosition !== undefined && (!Number.isSafeInteger(command.accountPosition) || command.accountPosition < 1 || command.accountPosition > 200
    || !['google','microsoft','github'].includes(command.provider?.toLowerCase())
    || ['login','identityId','accountId','fields','within'].some(key => command[key] !== undefined))) return 'accountPosition takes the Broker account number (1–200) with provider; omit other account or form selectors';
  if (command.fields !== undefined) {
    const fields = command.fields;
    if (!fields || typeof fields !== 'object' || Array.isArray(fields)) return 'fields is {username?, password?}';
    const keys = Object.keys(fields);
    if (keys.length === 0 || keys.some(key => !['username', 'password'].includes(key))) return 'fields is {username?, password?}';
    if (keys.some(key => typeof fields[key] !== 'string' || !fields[key].trim() || fields[key].length > 128)) return 'each of fields is the label describe shows';
    // A broker reference is never a box's name: the login is named with `login`.
    if (keys.some(key => /^broker(?:-oauth|-personal)?:\/\//u.test(fields[key].trim()))) return 'fields names boxes; name the login with login';
  }
  return null;
}

/**
 * @param {object} command the agent's signIn command
 * @param {object} deps what touches the page and the vault:
 *   settings() -> the broker settings (throws when they cannot be loaded)
 *   vault() -> the open vault, or null
 *   surface() -> the runtime's structural read of the page and its frames
 *   privateFill({transferSession, entryId, field, target}) -> the existing private fill's reply
 *   openTransfer() -> {transferSession};  closeTransfer(token)
 *   beforeSend() -> null, or the blind-fill guard's refusal for an op that sends a form
 *   press({frameIndex, frameOrigin, selector, key}) -> {pressed: boolean, reason?}
 *   observe() -> {state, controls} (the classifier; may throw);  settle(ms) -> {settled}
 *   sleep(ms); now(); address(); check()
 *   serves(vault, entry, provider, {siteBinding}); providerForOrigin(origin); titleHint(title, origin)
 *   namedLoginOnOtherSite: 'fill' | 'refuse' (owner decision 1)
 *   reload(refusedAt) -> {reloaded: boolean}, optional: refusedAt loaded once more, a fresh document, only while the page
 *     is still on that exact address (signInOp below)
 */
async function signInAttempt(command, deps, carry) {
  const steps = [];
  const kept = [];
  let login = null;
  let frame = null;
  let framesUnread = 0;
  const reply = (state, more = {}) => ({
    ok: more.ok ?? true, state,
    ...(more.code ? { code: more.code } : {}),
    ...(typeof deps.providerRoute === 'function' ? { lane: 'session' } : {}),
    ...(login ? { login } : {}),
    steps: [...steps],
    ...(kept.length ? { kept: [...kept] } : {}),
    frame: frame && frame.main !== true ? { name: frame.name ?? null, origin: frame.origin ?? null } : null,
    ...(typeof more.says === 'string' && more.says ? { says: words(more.says, 200) } : {}),
    ...(Array.isArray(more.choices) && more.choices.length ? { choices: more.choices.map(choice => words(choice, 80)).filter(Boolean).slice(0, 6) } : {}),
    ...(Array.isArray(more.asks) && more.asks.length ? { asks: more.asks.map(label => words(label, 80) || 'a box with no label').slice(0, 6) } : {}),
    ...(more.evidence ? { evidence: more.evidence } : {}),
    ...(more.deviceTrustAsked === true ? { deviceTrustAsked: true } : {}), // T4: the landed page asks whether to trust this device
    ...(more.pending ? { pending: more.pending } : {}),
    ...(framesUnread > 0 ? { framesUnread } : {}),
    ...((more.next ?? NEXT[state]) ? { next: more.next ?? NEXT[state] } : {}),
    // LINKTRAPS: a refusal's true cause and its sentence, when the op says one.
    ...(typeof more.cause === 'string' ? { cause: more.cause } : {}),
    ...(typeof more.error === 'string' ? { error: more.error } : {}),
    // CAPTCHASOLVE1112 part 4 (rows 4.1 to 4.3f): what the challenge gate ran when signIn met a check, and only then.
    ...(more.challenge && typeof more.challenge === 'object' ? { challenge: more.challenge } : {}),
    secretExposed: false,
  });
  const refuse = (code, info = {}) => signInRefusal(code, { ...info, steps, framesUnread });

  const bad = argumentError(command);
  if (bad) return refuse('signin_arguments', { detail: bad });

  // Settings first, and fail closed: with no readable policy nothing is looked up in the vault.
  let settings = null;
  try { settings = deps.settings(); } catch { settings = null; }
  if (!settings || typeof settings.siteBinding !== 'boolean' || typeof settings.transferMode !== 'string') return refuse('broker_settings_unavailable');
  const vault = deps.vault();
  if (!vault?.isOpen) return refuse('broker_locked', { unlockTried: deps.unlockTried?.() === true,
    ...(typeof deps.passphraseSaved === 'function' ? { passphraseSaved: deps.passphraseSaved() === true } : {}) });

  const fieldsFor = step => {
    if (!command.fields) return null;
    if (step === 0) return command.fields;
    return command.fields.password !== undefined ? { password: command.fields.password } : null;
  };
  // EDGEFRAMES F6 (EF8): `within` keeps only the frames whose name says those words; the page's own document and every
  // other frame are not where the form is looked for. None of that name: said, nothing typed.
  const loose = value => `${value ?? ''}`.normalize('NFKC').toLowerCase().replace(/[^\p{L}\p{N}]+/gu, ' ').trim();
  const withinWords = typeof command.within === 'string' ? loose(command.within) : '';
  const look = async (step = 0) => {
    let surface = await deps.surface();
    if (surface?.available !== true) return { surface: null, choice: null };
    lastLooked = surface;
    let withinAbsent = null;
    if (withinWords) {
      // (A frame is named as describe names it, `frameName`, or by the name signIn's own replies print.)
      const all = Array.isArray(surface.frames) ? surface.frames : [];
      const kept = all.filter(row => row?.main !== true && [row?.frameName, row?.name]
        .some(name => typeof name === 'string' && loose(name).includes(withinWords)));
      if (kept.length === 0) withinAbsent = { shows: chooseSignInFields({ ...surface, frames: all.map(row => (row?.main !== true
        && typeof row?.frameName === 'string' && row.frameName ? { ...row, name: row.frameName } : row)) }, { fields: fieldsFor(step) }).shows };
      surface = { ...surface, frames: kept };
    }
    const choice = chooseSignInFields(surface, { fields: fieldsFor(step) });
    lastLookedFormShown = formShown(choice);
    if (withinAbsent) choice.withinAbsent = withinAbsent;
    framesUnread = choice.framesUnread;
    return { surface, choice };
  };
  // The classifier is asked only when the look alone does not decide, and at most four times in one PHASE (the page as
  // found; the wait after a username step; the read after each press). READER REMEDY (17 Nov): past that nothing is
  // known (null); an earlier answer, about an earlier screen, is never reused for this one.
  let observedOnce;
  let observes = 0;
  // T4: the page the last look saw (where signIn landed when it answers).
  let lastLooked = null;
  // F3 (a reviewer 16:11Z): only on a page where the sign-in form is gone.
  let lastLookedFormShown = true;
  // ATTACK-D2a round 2 (T5j): only the page's own document or the sign-in form's frame says it, never another frame (a chat).
  // Round 4 (F6, F7; the routing seat's ruling): the page's own document only. A statement inside any frame, the sign-in
  // form's own included, is a ruled miss: silence, which a reviewer ruled true.
  const trustAsked = () => !lastLookedFormShown
    && (Array.isArray(lastLooked?.frames) ? lastLooked.frames : []).some(row => row?.main === true && row?.facts?.deviceTrust === true);
  // SIGNINLANE01419 (a): the sign-in page's own address, read once, for the return target it names.
  const startAddress = deps.address?.() ?? null;
  const newPhase = () => { observes = 0; };
  const observe = async () => {
    if (observes >= 4) { observedOnce = { state: null, controls: [] }; return null; }
    observes += 1;
    try { observedOnce = await deps.observe(); } catch { observedOnce = { state: null, controls: [] }; }
    return observedOnce?.state ?? null;
  };
  // H7 rule 3 (19 Nov 2026): a person step that is a captcha or a wall the engine could not clear says the one line (ask
  // the person about the window); a hard block says plainly that the site blocked it. Read from the classifier's own
  // answer that made the step (observedOnce); a prompt on the person's device keeps today's words.
  // (ROUTEORDER01015 round 3: the page's other way in is said only where signIn's own last look of the page it landed on (the
  // form gone) shows one: a provider's sign-in control. A password sign-in there is the one signIn just used.)
  const ownWayShown = () => !lastLookedFormShown
    && (Array.isArray(lastLooked?.frames) ? lastLooked.frames : []).some(row => Array.isArray(row?.facts?.providerControls) && row.facts.providerControls.length > 0);
  const personNext = outcome => (outcome.state === 'person_needed' ? signInPersonNext(observedOnce?.state, { ownWay: ownWayShown() }) : null);
  // The classifier's push wait keeps the routing seat's H7 decision 3 words (19 Nov); only the address rule says this.
  const secondStep = outcome => outcome.secondStep === true;
  const stateReply = (outcome, more = {}) => reply(outcome.state, { ...more, ...(outcome.says ? { says: outcome.says } : {}),
    ...(personNext(outcome) ? { next: personNext(outcome) } : {}),
    ...(secondStep(outcome) ? { code: 'second_step_pending', next: NEXT_SECOND_STEP } : {}),
    // T4 (a reviewer 15:19Z point 3): the outcome word stays; the reply says that the page it landed on asks whether to
    // trust this device, and that nothing was chosen (signIn presses nothing there).
    ...(['signed_in', 'person_needed'].includes(outcome.state) && trustAsked() ? { deviceTrustAsked: true,
      next: [secondStep(outcome) ? NEXT_SECOND_STEP : (personNext(outcome) ?? null), NEXT_TRUST_ASKED].filter(Boolean).join(' ') } : {}),
    ...(Array.isArray(outcome.asks) && outcome.asks.length ? { asks: outcome.asks, next: NEXT_ASKS } : {}),
    ...(outcome.state === 'choose_method' ? { choices: (observedOnce?.controls ?? []).map(control => control?.label).filter(label => typeof label === 'string' && label.trim()) } : {}) });
  // ATTACK-EDGE-FRAMES-BUILD ruling 3: whether a framed sign-in form is on the login's own site: the login named (else the
  // one saved for that frame's site, or serving it as a provider) is saved for the frame's own origin's site (a login with
  // no saved site: the page's own site). Value-free; the vault's list only.
  const ownSiteFrame = (frameOrigin, pageOrigin) => {
    if (typeof frameOrigin !== 'string' || !frameOrigin) return false;
    let resolved = null;
    try {
      resolved = resolveSignInLogin({ vault, login: command.login, formOrigin: frameOrigin, siteBinding: settings.siteBinding,
        serves: deps.serves, providerForOrigin: deps.providerForOrigin });
    } catch { resolved = null; }
    const entry = resolved?.entry;
    if (!entry) return false;
    if (resolved.by === 'provider') return true;
    const saved = savedSiteOf(entry);
    try { return saved === null ? (typeof pageOrigin === 'string' && sameBrokerSite(pageOrigin, frameOrigin)) : sameBrokerSite(saved, frameOrigin); }
    catch { return false; }
  };
  const fieldRefusal = (choice, site, pageOrigin) => {
    const info = { shows: choice.shows, forms: choice.forms, field: choice.field, label: choice.label, what: choice.what, site,
      ...(Array.isArray(choice.framed) ? { framed: choice.framed.map(row => ({ ...row, own: ownSiteFrame(row.frame, pageOrigin) })) } : {}) };
    if (choice.kind === 'nested') return refuse('frame_nested', info);
    if (choice.kind === 'unreachable') return refuse('fields_unreachable', info);
    if (choice.kind === 'ambiguous') return refuse(choice.reason === 'field_ambiguous' ? 'field_ambiguous' : 'fields_ambiguous', info);
    if (['field_unmatched', 'field_not_password', 'field_not_text'].includes(choice.reason)) return refuse(choice.reason, info);
    return refuse(choice.reason === 'not_a_sign_in_form' ? 'fields_not_a_sign_in' : 'fields_not_found', info);
  };

  // ---- the page ----
  let { surface, choice } = await look(0);
  if (surface === null) {
    // A page still loading right after navigate (live recheck, 17 Nov): settle on it and read it once more.
    try { await deps.settle(5_000); } catch { /* read as it is */ }
    ({ surface, choice } = await look(0));
  }
  if (surface === null) return refuse('signin_unavailable');
  // PROVIDERKEEP1112 Part A (Verifier fault #1 + Advisor #1): ask providerRoute UNCONDITIONALLY before any
  // within/fields/fill handling so a provider's own page in the session lane can NEVER bypass account-lane enforcement
  // by passing `fields` or `within`. On a relying site, providerRoute itself honors explicit `fields`/`within`.
  if (typeof deps.providerRoute === 'function') {
    const routed = await deps.providerRoute({ command, surface, choice, settings, vault, startAddress, withinWords });
    if (routed) return routed;
  }
  if (command.accountPosition !== undefined) return refuse('signin_account_position_unavailable');
  if (choice.withinAbsent) return refuse('signin_within_absent', { within: command.within, shows: choice.withinAbsent.shows });
  // READER REMEDY (17 Nov): a lone e-mail box, or a lone box with its one button, is a username step only when the
  // engine's own reading of the page says sign-in. A newsletter, a site search or a contact form is never typed into.
  if (choice.kind === 'username_only' && choice.weak === true && !command.fields && await observe() !== 'credential_form') {
    return refuse('fields_not_found', { shows: choice.shows });
  }
  if (!FILLABLE.has(choice.kind)) {
    // No box to fill. A page already past its form (a second call) is said as it is, never as "no form".
    if (choice.kind === 'none' && choice.reason === 'no_sign_in_form' && !command.fields && !withinWords) {
      // A second call on a page already past its form has nothing left to wait for: read it as held (a person step stays one).
      const outcome = signInOutcome({ address: deps.address?.() ?? null, from: startAddress, choice, observed: await observe(), settled: true, goneTwice: true });
      if (outcome && !['signed_in', 'unknown'].includes(outcome.state)) return stateReply(outcome);
    }
    return fieldRefusal(choice, hostOf(surface.pageOrigin) ?? undefined, surface.pageOrigin);
  }
  frame = choice.frame;
  let pageOrigin = surface.pageOrigin;
  let formOrigin = frame.main ? pageOrigin : frame.origin;
  const site = hostOf(formOrigin) ?? 'this site';

  // ---- the login ----
  // SIGNINSUGGEST01432 (C): an unnamed sign-in also weighs the logins learned on this exact host (Site binding OFF only).
  const formHost = signInLinkHost(formOrigin);
  const learned = typeof command.login !== 'string' && settings.siteBinding !== true ? learnedSignInLinks(vault.filePath, formHost) : [];
  const resolved = resolveSignInLogin({ vault, login: command.login, formOrigin, siteBinding: settings.siteBinding,
    serves: deps.serves, providerForOrigin: deps.providerForOrigin, pageOrigin, learned });
  // LINKTRAPS EF2: an unnamed sign-in whose form sits in a frame of another site than the page: no login saved for that frame's
  // site is the whole answer (the frame never gets the page's login, so "Pass login" is not a step to offer).
  if (resolved.refusal === 'no_login_for_site' && settings.siteBinding === true && formOrigin !== pageOrigin && brokerSite(formOrigin) !== brokerSite(pageOrigin)) {
    return refuse('login_frame_other_site', { site, pageSite: hostOf(pageOrigin), frameSite: hostOf(formOrigin) });
  }
  if (resolved.refusal) {
    let hints = [];
    if (resolved.refusal === 'no_login_for_site' && typeof deps.titleHint === 'function') {
      for (const entry of vault.list().entries.filter(row => loginCapable(row) && savedSiteOf(row) === null)) {
        let named = false;
        try { named = await deps.titleHint(entry.title, formOrigin) === true; } catch { named = false; }
        if (named) hints.push({ id: entry.id, title: entry.title });
      }
      hints = hints.slice(0, 3);
    }
    return refuse(resolved.refusal, { login: command.login, site, matches: resolved.matches, total: resolved.total, hints });
  }
  let entry = resolved.entry;
  if (PERSONAL_ENTRY_TYPES.has(entry.type) || entry.type === 'oauth-profile') return refuse('login_not_a_login', { title: entry.title, kind: entry.type });
  const hasField = label => Array.isArray(entry.fields) && entry.fields.some(field => field?.label === label);
  if (!hasField('Password')) return refuse('login_incomplete', { title: entry.title, field: 'Password' });
  const policy = signInSitePolicy({ entry, pageOrigin, formOrigin, siteBinding: settings.siteBinding,
    named: typeof command.login === 'string', namedLoginOnOtherSite: deps.namedLoginOnOtherSite });
  if (!policy.allowed) return refuse(policy.code, { site, savedSite: hostOf(savedSiteOf(entry)), pageSite: hostOf(pageOrigin), frameSite: hostOf(formOrigin), login: typeof command.login === 'string' });
  login = { id: entry.id, title: entry.title, onSavedSite: policy.onSavedSite,
    ...(resolved.by === 'learned' ? { usedHereBefore: true, savedFor: savedSiteWords(vault, entry) } : {}) };
  // SIGNINSUGGEST01432 (B): what signInOp learns from, or demotes, once the outcome is known (no value; the vault's own path).
  // (A vault bound read-only, a shared one, gets no file written beside it.)
  carry.learn = { vaultPath: typeof vault.filePath === 'string' && vault.readOnly !== true ? vault.filePath : null, entryId: entry.id, host: formHost,
    named: typeof command.login === 'string', by: resolved.by, siteBinding: settings.siteBinding === true,
    ownSite: brokerSite(formOrigin) !== null && brokerSite(formOrigin) === brokerSite(pageOrigin) };

  // ---- fill, press, read ----
  let transferSession = command.transferSession ?? null;
  let opened = false;
  // D2: the box signIn ticked, said in the reply that follows (never a box the page ticked, never a tick not delivered).
  let remembered = null;
  let tickHeld = false;
  const finish = async (answer, { keepSession = false } = {}) => {
    if (opened && !keepSession) { try { await deps.closeTransfer(transferSession); } catch { /* an ended session is closed */ } }
    // D2 F1: the tick's submit guard, read after the press. Blocked: the page changed the ticked box before the form went,
    // so the guard stopped the post; no tick is said and the reply says why.
    if (tickHeld && typeof deps.tickSettle === 'function') {
      tickHeld = false;
      let settled = null;
      try { settled = await deps.tickSettle(); } catch { settled = null; }
      if (settled?.blocked === true) {
        remembered = null;
        return reply('filled', { ok: false, code: 'remember_box_changed', next: NEXT_REMEMBER_CHANGED });
      }
    }
    return remembered && answer && typeof answer === 'object' ? { ...answer, rememberDevice: remembered } : answer;
  };
  // LINKTRAPS (R7): a nested frame is named level by level, outermost first (the pin checks each level's own origin).
  const nestedFrame = chain => chain.reduceRight((inner, level) => ({ selector: level.selector, origin: level.origin, ...(inner ? { frame: inner } : {}) }), null);
  const targetOf = box => ({ origin: pageOrigin, selector: box.selector,
    ...(frame.main ? {} : { frame: Array.isArray(frame.chain) && frame.chain.length > 1 ? nestedFrame(frame.chain) : { selector: frame.selector, origin: frame.origin } }) });
  const fill = async (box, field) => {
    if (transferSession === null) { transferSession = (await deps.openTransfer()).transferSession; opened = true; }
    const answer = await deps.privateFill({ transferSession, entryId: entry.id, field, target: targetOf(box) });
    return answer?.ok === true && answer.filled === true ? null : answer ?? { ok: false };
  };
  // What a fill that did not fill becomes: a wait for a person (re-entry finishes it), or the gate's own refusal.
  const fillRefused = answer => {
    if (typeof answer.transferId === 'string' && (answer.next === 'brokerTransferComplete' || PENDING_CODES.has(answer.code))) {
      return finish(reply('waiting', { ok: false, code: answer.code ?? 'broker_approval_pending',
        pending: { transferSession, transferId: answer.transferId, ...(typeof answer.expiresAt === 'string' ? { expiresAt: answer.expiresAt } : {}) },
        next: 'A person approves this release (apc relay). Then brokerTransferComplete {transferSession, transferId} from pending, then signIn again.' }), { keepSession: true });
    }
    const code = typeof answer.code === 'string' ? answer.code : 'broker_fill_refused';
    // LINKTRAPS (2 Dec 2026): the fill stopped BEFORE typing the password: the agent's eval ran on this document and the form
    // sends by script, so the press would be refused. Nothing was pressed or sent; signInOp decides about a reload.
    if (code === AGENT_EVAL_FILL_CODE) {
      if (presses === 0 && !pressUnconfirmed) { carry.refusedBeforePress = true; carry.refusedAt = deps.address?.() ?? null; }
      return finish(reply(steps.length ? 'filled' : 'unknown', { ok: false, code, cause: AGENT_EVAL_BEFORE_FILL,
        error: SIGNIN_EVAL_ERROR, next: signInEvalNext({ reloadable: false }) }));
    }
    return finish({ ok: false, code, state: steps.length ? 'filled' : 'unknown', ...(login ? { login } : {}), steps: [...steps],
      error: `The broker refused this fill (${code}); ${steps.length ? `done so far: ${steps.join(', ')}` : 'nothing was typed'}. describe the page before calling signIn again.`,
      ...(answer.outcome === 'unknown' ? { retrySafe: false } : {}), secretExposed: false });
  };
  // Only a deliberate Continue can move this attempt to a new destination. A stale
  // selector retry or a later read of a lookalike form must never retarget a release.
  const originalSite = savedSiteOf(entry);
  const framePath = row => row.main ? [] : (row.chain ?? [row]).map(level => level.origin);
  const samePath = (a, b) => {
    const left = framePath(a), right = framePath(b);
    return a.origin === b.origin && left.length === right.length && left.every((origin, i) => origin === right[i]);
  };
  const sameDestination = seen => seen.surface.pageOrigin === pageOrigin && samePath(seen.choice.frame, frame);
  const destinationChanged = () => finish(reply('filled', { ok: false, code: 'signin_destination_changed',
    error: 'The sign-in destination changed. APC stopped before sending the password.',
    next: 'Check the current page and sign-in frame with the person before starting a new sign-in.' }));
  const authorizeContinuation = next => {
    if (sameDestination(next)) return true;
    const page = next.surface.pageOrigin;
    const receiver = next.choice.frame;
    const form = receiver.main ? page : receiver.origin;
    const path = [page, ...framePath(receiver)];
    // A named login, a learned match, or binding being off is not consent to a
    // redirect. Require the same saved login to cover the new destination. The
    // broker still independently pins the whole target and checks the live form.
    if (receiver.origin !== form || path.at(-1) !== form || path.some(origin => !brokerSite(origin)
      || brokerSavedOrigin(origin) !== origin || deps.providerForOrigin?.(origin))) return false;
    if (!vault.isOpen || deps.vault() !== vault) return false;
    const current = vault.list().entries.find(row => row.id === entry.id);
    if (!loginCapable(current) || savedSiteOf(current) !== originalSite
      || (current.agentOrigin === true && brokerSavedOrigin(current.origin) !== form)) return false;
    // A login may have two person-saved websites. Only a top-level handoff
    // from its primary site to an exact extra URL can use that second site.
    // Read the extra URLs uncached; proposals and learned links do not count.
    let liveSettings;
    try { liveSettings = deps.settings(); } catch { return false; }
    if (typeof liveSettings?.siteBinding !== 'boolean' || typeof liveSettings.transferMode !== 'string') return false;
    const extra = settings.siteBinding === false && liveSettings.siteBinding === false && current.agentOrigin !== true
      && frame.main && receiver.main && sameBrokerSite(originalSite, pageOrigin)
      && personSavedSites(vault, current, { stamp: null }).slice(1).some(url => brokerSavedOrigin(url) === form);
    const check = signInSitePolicy({ entry: current, pageOrigin: page, formOrigin: form, siteBinding: !extra,
      named: typeof command.login === 'string', namedLoginOnOtherSite: deps.namedLoginOnOtherSite });
    if (!check.allowed || path.slice(1, -1).some(origin => !sameBrokerSite(current.origin, origin))) return false;
    entry = current;
    pageOrigin = page;
    formOrigin = form;
    login = { id: entry.id, title: entry.title, onSavedSite: check.onSavedSite };
    // The original host never received the password. Do not teach it this login.
    carry.learn = null;
    return true;
  };
  const sameForm = (a, b) => a.frame.index === b.frame.index && samePath(a.frame, b.frame)
    && (a.password?.selector ?? null) === (b.password?.selector ?? null)
    && (a.username?.selector ?? null) === (b.username?.selector ?? null);
  const stillSame = (a, b) => Boolean(a?.frame && b?.frame) && FILLABLE.has(a.kind) && sameForm(a, b);
  // READER REMEDY (17 Nov): what the page asked for, and what it said, at the look before a press, so that a look after
  // it can tell what is NEW. Keys are where a box is and its selector; labels only for the reply; never a value.
  const askedKey = (frameIndex, row) => `${frameIndex}|${row.selector ?? `?${row.label ?? ''}`}`;
  const askedIn = seen => {
    const rows = new Map();
    for (const frameRow of seen?.frames ?? []) {
      const facts = frameRow?.facts ?? {};
      for (const row of [...(Array.isArray(facts.boxes) ? facts.boxes.filter(boxRow => boxRow.search !== true && boxRow.writable !== false) : []),
        ...(Array.isArray(facts.typed) ? facts.typed : [])]) rows.set(askedKey(frameRow.index, row), row.label ?? null);
    }
    return rows;
  };
  const alertsIn = (seen, frameIndex = null) => (seen?.frames ?? []).filter(frameRow => frameIndex === null || frameRow.index === frameIndex)
    .flatMap(frameRow => (Array.isArray(frameRow?.facts?.alerts) ? frameRow.facts.alerts : []));
  let askedBefore = null;
  let alertsBefore = new Set();
  const markBefore = seen => { askedBefore = askedIn(seen); alertsBefore = new Set(alertsIn(seen)); };
  const askedSince = seen => (askedBefore === null ? [] : [...askedIn(seen)].filter(([key]) => !askedBefore.has(key)).map(([, label]) => label || 'a box with no label'));
  let pressUnconfirmed = false;
  // CAPTCHASOLVE1112 part 4 (D5, A1, A5; rows 4.1 to 4.8): a check that stands is MET, inside signIn's own time, before
  // signIn says a person is needed. `deps.meetChallenge(target, { observation })` is the owner's: the challenge gate on the
  // observation that read the check (the wall's own box ticked first when one is registered and no puzzle is showing, then
  // the engine's own solver, armed by the person's engine.challenge.autoSolve switch and never in a passive gate). It
  // answers { resolved, gate } or null; unarmed, the dep is absent and nothing changes. At most once per press; the result
  // rides the reply as `challenge` (what the gate ran, in order; its attempts and outcome; what ended it).
  let meetHeld = false;
  let clearedAfterPress = false;
  let met = null;
  const meet = async (target, observation) => {
    if (typeof deps.meetChallenge !== 'function' || meetHeld) return null;
    meetHeld = true;
    const meeting = await deps.meetChallenge(target, { observation }).catch(() => null);
    if (meeting && typeof meeting === 'object') {
      const gate = meeting.gate && typeof meeting.gate === 'object' ? meeting.gate : {};
      met = { resolved: meeting.resolved === true, stoppedBecause: gate.stoppedBecause ?? null,
        toolsRun: Array.isArray(gate.toolsRun) ? [...gate.toolsRun] : [],
        solverAttempts: Number.isSafeInteger(gate.solverAttempts) ? gate.solverAttempts : null,
        solverOutcome: typeof gate.solverOutcome === 'string' ? gate.solverOutcome : null };
    }
    return meeting;
  };
  const challenge = () => (met ? { challenge: { ...met } } : {});
  // What lateAnswer answers when a meeting cleared the check it found: the caller reads on, it is never a reply.
  const MEETING_CLEARED = Symbol('meeting-cleared');
  // D2 (the owner 3 Dec 2026; a reviewer 14:27Z, 15:19Z): right before the press that sends the password, the ONE
  // "remember this device" box the look found in the password's own form (src/apc-signin-fields.mjs judges it on the page)
  // is ticked once, when the lane allows it for this login (deps.rememberDevice: the setting locally, the login's own
  // switch hosted). Never unticked: a box the page ticked is left; two such boxes are left; no tick without a press.
  // Returns null when no tick was tried, else { box, ticked, interfered }: `interfered` when the page changed the box or
  // what was clicked (ATTACK-D2a F1d: then signIn does not press).
  // Interference that may have left something ticked by signIn's click: not pressed. A click the guard CANCELLED (the box
  // changed as the pointer arrived, or it landed elsewhere) ticked nothing: the sign-in goes on, with no claim (RA5).
  const INTERFERENCE = new Set(['recheck_failed', 'pending', 'gone']);
  const rememberThisDevice = async (seenSurface, current) => {
    if (typeof deps.tick !== 'function' || typeof deps.rememberDevice !== 'function' || !current?.password) return null;
    const facts = (seenSurface?.frames ?? []).find(row => row?.index === current.frame.index)?.facts;
    const passwordRow = (facts?.boxes ?? []).find(row => row?.kind === 'password' && row.selector === current.password.selector);
    if (!passwordRow || !Number.isSafeInteger(passwordRow.form) || passwordRow.form < 0) return null;
    const candidates = (Array.isArray(facts?.remember) ? facts.remember : []).filter(row => row?.form === passwordRow.form);
    if (candidates.length !== 1 || candidates[0].checked === true || typeof candidates[0].selector !== 'string' || !candidates[0].selector) return null;
    let allowed = false;
    try { allowed = deps.rememberDevice(entry) === true; } catch { allowed = false; }
    if (!allowed) return null;
    const box = candidates[0];
    let result = null;
    try {
      result = await deps.tick({ frameIndex: current.frame.index, frameOrigin: current.frame.main ? pageOrigin : current.frame.origin,
        selector: box.selector, label: box.label, ...(box.name !== undefined ? { name: box.name } : {}), ...(box.id !== undefined ? { id: box.id } : {}) });
    } catch { result = null; }
    return { box, ticked: result?.ticked === true, interfered: INTERFERENCE.has(result?.reason) };
  };
  const NEXT_MOVED_AT_TICK = 'The page moved on by itself when signIn ticked its "remember this device" box, before signIn pressed '
    + 'anything; the page may have sent the form itself. describe the page once: if it is signed in, the login went through. Do not '
    + 'call signIn again before you have looked.';
  const NEXT_REMEMBER_CHANGED = 'The page changed its "remember this device" box while signIn ticked it (it became another box, or the click '
    + 'landed elsewhere), so signIn did not press and says no tick. The form is filled and was not sent by signIn: describe the page, '
    + 'and tell the person.';
  const press = async (current, box, step) => {
    const askedAt = deps.address?.() ?? null; // SIGNINPORTABLE: the address the guard is asked about (the reload's only target)
    const refused = await deps.beforeSend();
    if (refused) {
      // SIGNINPORTABLE: refused before anything was pressed on this document: signInOp may load it once more (below).
      if (presses === 0 && !pressUnconfirmed && (refused.code ?? 'form_changed_after_blind_fill') === 'form_changed_after_blind_fill') {
        carry.refusedBeforePress = true; carry.refusedAt = askedAt;
      }
      // LINKTRAPS (2 Dec 2026): the refusal names its true cause. The guard says it (`cause`); a refusal that names none,
      // before any press on the document signIn found, is the eval case SIGNINPORTABLE was built for. On a document signIn
      // itself loaded again (no eval ran there), or when the guard says the form really moved, the words stay a changed form.
      const evalCause = refused.cause === AGENT_EVAL_BEFORE_FILL || (refused.cause === undefined && carry.reloadedDocument !== true);
      if (evalCause && presses === 0) {
        return reply('filled', { ok: false, code: refused.code ?? 'form_changed_after_blind_fill', cause: AGENT_EVAL_BEFORE_FILL,
          error: SIGNIN_EVAL_ERROR, next: signInEvalNext({ reloadable: false }) });
      }
      return reply('filled', { ok: false, code: refused.code ?? 'form_changed_after_blind_fill',
        next: 'A form on this page changed where it sends after the fill. Nothing was pressed; describe the page.' });
    }
    // CAPTCHASOLVE1112 part 1 (owner, 11 Dec 2026; D8, D9): the form's own verification box is ticked first, as a
    // submit-intent press ticks it (the same gesture: the one box the finder names, one trusted click, the form's own
    // confirmation signal). Only a lane that offers it: the session lane, armed by the person's engine.challenge.autoSolve
    // switch and never in a passive gate; a lane without it presses as it did. Best-effort, as the gesture is everywhere:
    // what it answered changes nothing here, the press is the same, and a box that did not confirm is met after the press
    // (part 4). Its answer goes to the owner's journal from the owner's own case, never into this reply (D9).
    const target = { frameIndex: current.frame.index, frameOrigin: current.frame.main ? pageOrigin : current.frame.origin,
      selector: current.submit ? current.submit.selector : box.selector, key: current.submit ? null : 'Enter' };
    const confirmation = typeof deps.confirmVerification === 'function' ? await deps.confirmVerification(target).catch(() => null) : null;
    // CAPTCHASOLVE1112 part 4 (A1; rows 1.9 to 1.12): a tick that did not confirm, with a challenge showing (the picture
    // puzzle the tick opened), is met BEFORE the press, so the press goes with the widget's answer behind it or not at all.
    // Unresolved: no press, and the reply is the person's (4.2) with the gate's result. Resolved: the page is looked at
    // once more, since the widget's own callback may have sent the form itself; then one press.
    if (confirmation?.performed === true && confirmation.confirmed !== true && typeof deps.challengeShowing === 'function'
      && await deps.challengeShowing().catch(() => false) === true && !meetHeld) {
      newPhase();
      const observed = await observe();
      const meeting = await meet(target, observedOnce);
      if (meeting?.resolved !== true) {
        const outcome = signInOutcome({ address: deps.address?.() ?? null, from: startAddress, choice: current, observed, settled: false, sameForm: true });
        return finish(stateReply(outcome ?? { state: 'person_needed' }, challenge()));
      }
      // One meeting per PRESS (the independent check's note 2): the press that follows a resolved pre-press meeting is its
      // own press, and a check that stands after it is met again.
      meetHeld = false;
      const again = await look(stepIndex);
      if (again.surface === null || !FILLABLE.has(again.choice.kind) || !sameForm(again.choice, current)) {
        // It moved at the meeting (the form went on by itself, or changed): read where it landed, never "press again".
        newPhase();
        const outcome = signInOutcome({ address: deps.address?.() ?? null, from: startAddress, choice: again.choice ?? { ...current, kind: 'none' },
          observed: await observe(), settled: true, goneTwice: again.surface !== null && !formShown(again.choice), sameForm: false });
        return finish(outcome && outcome.state !== 'unknown' ? stateReply(outcome, challenge()) : reply('unknown', { next: NEXT_MOVED_AT_TICK, ...challenge() }));
      }
    }
    const sent = await deps.press(target);
    // A press that began and then lost its answer (the page started to leave mid-click) most likely happened: it is
    // never pressed again; what the page shows is read instead (SIGNINTRIAL 17 Nov: two sites moved on after it).
    if (sent?.pressed !== true && sent?.reason === 'unconfirmed') { pressUnconfirmed = true; steps.push(step); return null; }
    if (sent?.pressed !== true) return reply('filled', { next: `The press was not delivered${sent?.reason ? ` (${words(sent.reason, 40)})` : ''}. Press the form's own control${current.submit?.label ? `: clickPhrase '${words(current.submit.label, 60)}'` : ''}.` });
    steps.push(step);
    return null;
  };
  // CAPTCHASOLVE1112 part 4b (A5; rows 4.3 to 4.3f): the one press a cleared check allowed. The form is looked at once more;
  // gone or changed, the outcome is read (lateAnswer). The same form: what the site emptied is refilled once through the
  // op's own fill (a refill the page refuses ends here with 4.3c's reply); the form's control still off ends here too; then
  // one more press, the second and last of this call. A check after it is met once more (meetHeld starts clean). Answers a
  // reply when the call ends here, else null and the outcome is read again.
  const pressAfterClear = async current => {
    const seen = await look(stepIndex);
    if (seen.surface === null || !FILLABLE.has(seen.choice.kind) || !sameForm(seen.choice, current)) return lateAnswer({});
    let now = seen.choice;
    for (const [box, name] of [[now.username, 'UserName'], [now.password, 'Password']]) {
      if (!box || !box.empty) continue;
      if (name === 'UserName' && (!hasField('UserName') || vault.fieldIsEmpty?.(entry.id, 'UserName') === true)) {
        return finish(reply('filled', { ok: false, code: 'signin_check_cleared_unsent', next: NEXT_CHECK_CLEARED_UNSENT, ...challenge() }));
      }
      const failed = await fill(box, name);
      if (failed) return finish(reply('filled', { ok: false, code: 'signin_check_cleared_unsent', next: NEXT_CHECK_CLEARED_UNSENT, ...challenge() }));
      steps.push(name === 'UserName' ? 'username' : 'password');
    }
    const after = await look(stepIndex);
    if (after.surface !== null && FILLABLE.has(after.choice.kind) && sameForm(after.choice, current)) now = after.choice;
    if (now.submit?.disabled === true) {
      return finish(reply('filled', { ok: false, code: 'signin_check_cleared_unsent', next: NEXT_CHECK_CLEARED_UNSENT, ...challenge() }));
    }
    markBefore(after.surface ?? seen.surface);
    clearedAfterPress = false;
    meetHeld = false;
    const unsent = await press(now, now.password, 'submit');
    if (unsent) return unsent;
    presses += 1;
    return null;
  };
  let wroteUsername = false;
  let wrotePassword = false;
  let presses = 0;
  let stepIndex = 0;
  let retried = false;
  const stale = async answer => {
    if (retried || !STALE_PIN.test(`${answer?.code ?? ''}`)) return false;
    retried = true;
    const again = await look(stepIndex);
    if (again.surface === null || !FILLABLE.has(again.choice.kind) || !sameDestination(again)) return false;
    ({ surface, choice } = again); frame = choice.frame;
    return true;
  };

  for (let round = 0; round < 6; round += 1) {
    deps.check?.();
    // The username box, when it is there, writable and empty. A box that already holds something is left as it is.
    if (choice.username) {
      if (choice.username.empty && !wroteUsername) {
        if (!hasField('UserName') || vault.fieldIsEmpty?.(entry.id, 'UserName') === true) return finish(refuse('login_incomplete', { title: entry.title, field: 'UserName' }));
        const failed = await fill(choice.username, 'UserName');
        if (failed) { if (await stale(failed)) continue; return fillRefused(failed); }
        wroteUsername = true;
        steps.push('username');
      } else if (!choice.username.empty && !wroteUsername && !kept.includes('username')) kept.push('username');
    }
    if (choice.kind === 'username_only') {
      if (command.submit === false) return finish(reply('filled', { next: 'Filled, not pressed (submit:false).' }));
      if (presses >= 1) return finish(reply('unknown', { next: 'The page still asks for the username after its control was pressed; describe the page.' }));
      const before = choice;
      const unsent = await press(before, before.username, 'continue');
      if (unsent) return finish(unsent);
      presses += 1; stepIndex = 1;
      newPhase();
      // The next step: a password box, within 10 seconds, in any frame that is read. The press may have started a
      // navigation: the runtime settles on the new document before it is read, as after the final press (real browser,
      // 17 Nov: without it every look in the wait came back unread).
      try { await deps.settle(5_000); } catch { /* an unsettled page is read as it is */ }
      const until = deps.now() + 10_000;
      let next = null;
      let askedOther = false;
      for (;;) {
        await deps.sleep(400);
        deps.check?.();
        let seen = await look(1);
        if (seen.surface === null) {
          try { await deps.settle(1_500); } catch { /* read as it is */ }
          seen = await look(1);
        }
        if (seen.surface !== null) {
          if (seen.choice.kind === 'credentials' || seen.choice.kind === 'password_only') { next = seen; break; }
          const shown = formShown(seen.choice);
          const same = stillSame(seen.choice, before);
          const askOther = shown && !same && !askedOther;
          if (askOther) askedOther = true;
          const outcome = signInOutcome({ address: deps.address?.() ?? null, from: startAddress, choice: seen.choice, observed: !shown || askOther ? await observe() : undefined, settled: false, sameForm: same });
          if (outcome && outcome.state !== 'unknown') return finish(stateReply(outcome));
        }
        if (deps.now() >= until) break;
      }
      if (next === null) return finish(reply('unknown'));
      if (!authorizeContinuation(next)) return destinationChanged();
      ({ surface, choice } = next); frame = choice.frame;
      continue;
    }
    // The password box.
    // (EDGEFRAMES F4: a read-only box whose own onfocus attribute may open it, `readOnly` in the look, is written: the write
    // focuses it, as a person would, and refuses if it stays read-only.)
    if (!choice.password.writable && choice.password.readOnly !== true && choice.password.empty) {
      // Shown but not open yet (a page that opens it once the username is in): one more look, then say so.
      await deps.sleep(600);
      const again = await look(stepIndex);
      if (again.surface !== null && FILLABLE.has(again.choice.kind) && (again.choice.password?.writable || again.choice.password?.readOnly === true)) {
        if (!sameDestination(again)) return destinationChanged();
        ({ surface, choice } = again); frame = choice.frame; continue;
      }
      // EDGEFRAMES F4: nothing typed is never ok.
      return finish(reply(steps.length ? 'filled' : 'unknown', { ...(steps.length ? {} : { ok: false, code: 'password_box_closed' }),
        next: 'The password box is not open for typing; describe the page.' }));
    }
    if (choice.password.empty && !wrotePassword) {
      const failed = await fill(choice.password, 'Password');
      if (failed) { if (await stale(failed)) continue; return fillRefused(failed); }
      wrotePassword = true;
      steps.push('password');
    } else if (!choice.password.empty && !wrotePassword && !kept.includes('password')) kept.push('password');
    if (command.submit === false) return finish(reply('filled', { next: 'Filled, not pressed (submit:false).' }));
    if (presses >= 2) return finish(reply('unknown'));

    // Look once more before the press: the fills must show as filled, and a page that already moved on is read, not pressed.
    markBefore(surface);
    const filled = choice;
    const after = await look(stepIndex);
    let current = filled;
    if (after.surface !== null) {
      if (!FILLABLE.has(after.choice.kind) || !sameForm(after.choice, filled)) {
        if (!formShown(after.choice)) { surface = after.surface; choice = after.choice; break; } // it went on by itself: read the outcome
        return finish(reply('filled', { next: 'The form changed after the fill and was not pressed; describe the page.' }));
      }
      current = after.choice;
      if ((current.password && current.password.empty) || (current.username && current.username.empty && wroteUsername)) {
        return finish(reply('filled', { ok: false, code: 'signin_fill_lost', next: 'A box did not keep what was typed; describe the page before calling signIn again.' }));
      }
      if (current.submit?.disabled === true) {
        // Pages often turn their control on a moment after the boxes change: wait for it, bounded.
        const until = deps.now() + 3_000;
        while (current.submit?.disabled === true && deps.now() < until) {
          await deps.sleep(500);
          deps.check?.();
          const again = await look(stepIndex);
          if (again.surface === null || !FILLABLE.has(again.choice.kind) || !sameForm(again.choice, filled)) break;
          current = again.choice;
        }
      }
      if (current.submit?.disabled === true) {
        const named = current.submit.label ? ` ('${words(current.submit.label, 60)}')` : '';
        // A box the page marks invalid: what the login holds is not what this page asks for. Said by the box's label only.
        const refusedBox = [current.username, current.password].find(row => row?.invalid === true);
        // (ROUTEORDER01015 #24; round 3: another login is offered only where the vault holds one signIn could use HERE. Round 4,
        // the verify's R3-1 and R3-2: a login saved for this form's site or for no site (as signIn's own candidates), whose
        // Password is not empty (the vault's length check; no value read); a login of another site is never offered, since
        // signIn would type it into this page. Otherwise, as before, the person.)
        let another = false;
        try {
          another = vault.list().entries.some(row => row.type === 'login' && row.id !== entry.id
            && (savedSiteOf(row) === null || sameBrokerSite(savedSiteOf(row), formOrigin))
            && vault.fieldIsEmpty(row.id, 'Password') === false);
        } catch { another = false; }
        if (refusedBox) return finish(reply('filled', { ok: false, code: 'login_not_accepted',
          next: another ? routeNext([{ needs: 'agent', say: 'This login may not be the one for this site: brokerFind lists the saved logins; signIn {login} with another.' },
            { needs: 'person', say: 'If none fits, stop and tell the person.' }],
          { lead: `The page does not accept what this login holds for '${words(refusedBox.label, 60)}', so its control${named} stays off.` })
            : `The page does not accept what this login holds for '${words(refusedBox.label, 60)}', so its control${named} stays off. This login may not be the one for this site, and the vault holds no other login. Stop and tell the person.` }));
        return finish(reply('filled', { ok: false, code: 'signin_control_disabled',
          next: routeNext([{ needs: 'agent', say: 'describe the form: a box or tick it requires may be empty; set it (fill or check), then signIn again (a tick that agrees to terms or consents to something is the person\'s to give: ask them first).' },
            { needs: 'person', say: 'If nothing is missing, stop and tell the person.' }],
          { lead: `The form's own control${named} stays off after the fill.` }) })); // (ROUTEORDER01015 #23)
      }
    }
    const addressAtTick = deps.address?.() ?? null;
    const tick = await rememberThisDevice(after.surface ?? surface, current);
    if (tick) {
      // ATTACK-D2a F2 / F1c: what the page is now. It moved at the tick (the box's own handler sent the form or left):
      // read where it landed, never "press again". The same box no longer there, ticked, as judged: interference.
      const now = await look(stepIndex);
      const movedOn = (deps.address?.() ?? null) !== addressAtTick;
      if (now.surface === null || movedOn || !FILLABLE.has(now.choice.kind) || !sameForm(now.choice, current)) {
        // The page itself may or may not have sent the form (its box's own handler): never "signed in", never "press again".
        tickHeld = tick.ticked;
        return finish(reply('unknown', { next: NEXT_MOVED_AT_TICK }));
      }
      const facts = (now.surface.frames ?? []).find(row => row?.index === current.frame.index)?.facts;
      const still = (Array.isArray(facts?.remember) ? facts.remember : []).find(row => row?.selector === tick.box.selector
        && row.name === tick.box.name && row.id === tick.box.id && row.label === tick.box.label);
      if (tick.interfered || (tick.ticked && still?.checked !== true)) {
        return finish(reply('filled', { ok: false, code: 'remember_box_changed', next: NEXT_REMEMBER_CHANGED }));
      }
      if (tick.ticked) { remembered = { ticked: true, label: words(tick.box.label, 80) }; tickHeld = true; }
    }
    const addressBefore = deps.address?.() ?? null;
    markBefore(after.surface ?? surface);
    const unsent = await press(current, current.password, 'submit');
    if (unsent) return finish(unsent);
    presses += 1;

    // ---- the outcome, read from the page ----
    // After the final press, a one-box form that is not the form that was filled (a dashboard's search or tracking
    // box) is not the sign-in form (live recheck, 17 Nov: a portal's "Account Number" box kept the answer "unknown").
    // READER REMEDY (17 Nov): it is still a box the page did not show before the press, so it is said in `asks`.
    const viewOf = seen => (seen.kind === 'username_only' && !stillSame(seen, current) ? { ...seen, kind: 'none' } : seen);
    const movedOn = () => { const now = deps.address?.() ?? null; return addressBefore !== null && now !== null && now !== addressBefore; };
    // The form's own frame still holds a hidden password box: the form may only be put away while the page waits.
    const hiddenHere = seen => (seen?.frames ?? []).some(frameRow => frameRow.index === current.frame.index
      && Array.isArray(frameRow?.facts?.hiddenPassword) && frameRow.facts.hiddenPassword.length > 0);
    // Words beside the form count as the page's answer only when they are NEW since the look before the press and in
    // the form's own document (a banner that stood before, or another frame's notice, is not a refusal).
    const freshWords = seen => [...new Set(alertsIn(seen, current.frame.index).filter(text => !alertsBefore.has(text)))].slice(0, 3);
    const answer = (outcome) => {
      const addressAfter = deps.address?.() ?? null;
      return finish(stateReply(outcome, outcome.state === 'signed_in'
        ? { evidence: { formGone: true, addressChanged: addressBefore !== null && addressAfter !== null && addressAfter !== addressBefore }, ...challenge() }
        : challenge()));
    };
    // One fresh look when the window ends without an answer: what the page shows now decides, never an older look.
    // CAPTCHASOLVE1112 part 4 (D5; rows 4.1 to 4.3f): the check a press brought usually stands BEHIND an unchanged form (no
    // words, the boxes as filled), so the window above never asks the classifier; this read does. A check that stands here
    // is met first, once: cleared, the caller reads the page again (MEETING_CLEARED, never a reply); not cleared, the
    // reply is the person's with the gate's result beside it.
    const lateAnswer = async (extra, { afterMeeting = false } = {}) => {
      let fresh = await look(2);
      if (fresh.surface === null) { try { await deps.settle(1_500); } catch { /* read as it is */ } fresh = await look(2); }
      if (fresh.surface === null) return finish(reply('unknown', extra));
      const view = viewOf(fresh.choice);
      const gone = !formShown(view);
      newPhase();
      const observed = await observe();
      if (!afterMeeting && !meetHeld && !gone && MEET_STATES.has(observedOnce?.state)) {
        const meeting = await meet(current, observedOnce);
        if (meeting?.resolved === true) { clearedAfterPress = true; return MEETING_CLEARED; }
      }
      const outcome = signInOutcome({ address: deps.address?.() ?? null, from: startAddress, choice: { ...view, alerts: freshWords(fresh.surface) }, observed, settled: true,
        goneTwice: gone && movedOn(), sameForm: stillSame(view, current), asked: gone ? askedSince(fresh.surface) : [] });
      return outcome && (outcome.state !== 'unknown' || outcome.asks) ? answer(outcome) : finish(reply('unknown', extra));
    };
    // EDGEFRAMES F7 (a reviewer's ruling, 2 Dec 2026): signIn presses submit ONCE. A press the page did not act on (the same
    // form, still filled, no words, no box marked invalid, its control on) is never pressed again: a second press can be a
    // second failed attempt on the site's lockout counter. The reply says the form is still there and what was seen.
    // A5 (rows 4.3 to 4.3f) and part 4's re-reads: each continues the loop once (a cleared meeting, the press after it); three at most.
    let extraReads = 0;
    for (let attempt = 0; attempt < 1 + extraReads; attempt += 1) {
      newPhase();
      let settled = false;
      try { settled = (await deps.settle(5_000))?.settled !== false; } catch { settled = false; }
      let until = deps.now() + 8_000;
      let extended = false;
      let last = null;
      let lastRead = false;
      let goneSince = null;
      let wallAsked = false;
      for (;;) {
        deps.check?.();
        const seen = await look(2);
        lastRead = seen.surface !== null;
        if (lastRead) {
          const view = viewOf(seen.choice);
          last = view;
          const gone = !formShown(view);
          goneSince = gone ? (goneSince ?? deps.now()) : null;
          // Gone long enough: the address moved on, or the form stayed gone for the hold (longer while it may be hidden).
          const held = gone && (movedOn() || deps.now() - goneSince >= (hiddenHere(seen.surface) ? SIGNIN_HIDDEN_HOLD_MS : SIGNIN_GONE_HOLD_MS));
          const said = freshWords(seen.surface);
          // The form stays with new words beside it, or another form shows: ask once what the page asks for.
          const same = stillSame(view, current);
          const askWall = !gone && !wallAsked && (said.length > 0 || !same);
          if (askWall) wallAsked = true;
          // The classifier is asked on the look that can decide: the form gone for long enough, or words beside it.
          const outcome = signInOutcome({ address: deps.address?.() ?? null, from: startAddress, choice: { ...view, alerts: said }, observed: held || askWall ? await observe() : undefined, settled,
            goneTwice: held, sameForm: same, asked: gone ? askedSince(seen.surface) : [] });
          if (outcome && (outcome.state !== 'unknown' || outcome.decided === true || deps.now() >= until)) {
            // CAPTCHASOLVE1112 part 4 (D5; rows 4.1 and 4.2): a check that stands after the press is met first, once, inside
            // this call's own time; signIn does not answer person_needed before the meeting ran. Resolved: the outcome is
            // read again from the page as it now stands, with a fresh window. Not resolved: the person's reply, with the
            // gate's result beside it.
            if (outcome.state === 'person_needed' && MEET_STATES.has(observedOnce?.state) && !meetHeld) {
              const meeting = await meet(current, observedOnce);
              if (meeting?.resolved === true) { clearedAfterPress = true; newPhase(); until = deps.now() + 8_000; continue; }
              return finish(stateReply(outcome, challenge()));
            }
            return answer(outcome);
          }
        }
        if (deps.now() >= until) {
          // A page that could not be read for the whole window (still navigating) gets one more window.
          if (last === null && !extended) { extended = true; until = deps.now() + 8_000; } else break;
        }
        await deps.sleep(500);
        if (!settled) { try { settled = (await deps.settle(1_500))?.settled !== false; } catch { settled = false; } }
      }
      const untouched = lastRead && last && stillSame(last, current) && last.alerts.length === 0 && last.otp !== true
        && last.password && !last.password.empty && last.password.invalid !== true
        && !(last.username && (last.username.empty || last.username.invalid === true))
        && last.submit?.disabled !== true;
      // CAPTCHASOLVE1112 part 4b (A5; rows 4.3 to 4.3f): a check the meeting cleared, with the same form still shown after
      // the window, as it was (no words beside it, no box marked invalid, its control on), is the sign-in's to finish, here,
      // once: what the site emptied is refilled through the op's own fill, one more press is made (the second and last of
      // this call), and the outcome is read again as after any press. A check that stands after that press is met once more;
      // cleared again: no third press, and the reply names the next call.
      const sameUnchangedForm = lastRead && last && stillSame(last, current) && last.alerts.length === 0 && last.otp !== true
        && !(last.username && (last.username.empty === false && last.username.invalid === true))
        && !(last.password && last.password.invalid === true) && last.submit?.disabled !== true;
      if (clearedAfterPress && !pressUnconfirmed && sameUnchangedForm && presses < MAX_PRESSES_AFTER_CLEAR && extraReads < 3) {
        const again = await pressAfterClear(current);
        if (again && again !== MEETING_CLEARED) return again;
        extraReads += 1;
        continue;
      }
      if (clearedAfterPress) {
        // 4.3c and 4.3f: the check is cleared, the form was not sent, and the engine presses no more in this call.
        return finish(reply('filled', { ok: false, code: 'signin_check_cleared_unsent', next: NEXT_CHECK_CLEARED_UNSENT, ...challenge() }));
      }
      if (!pressUnconfirmed && untouched) {
        const control = current.submit?.label ? ` ('${words(current.submit.label, 60)}')` : '';
        // A check stood behind the unchanged form and the meeting cleared it: read on (the press after it is A5's, above).
        // (The independent check's note 1: after the one press a cleared check allowed, the sentence says so; "never presses
        // twice" is untrue on that one path.)
        const late = await lateAnswer({ next: presses > 1
          ? `signIn pressed the form's control${control} once more after the check cleared, and presses no more in this call (a third press can count as a failed attempt). The form is still on screen, still filled, with no words beside it `
            + 'and its control on. describe the page once: if the form is still there unchanged, stop and tell the person.'
          : `signIn pressed the form's control${control} once. The form is still on screen, still filled, with no words beside it `
            + 'and its control on; signIn never presses twice (a second press can count as a second failed attempt). describe the page once: '
            + 'if the form is still there unchanged, stop and tell the person.', ...challenge() });
        if (late === MEETING_CLEARED && extraReads < 3) { extraReads += 1; continue; }
        if (late === MEETING_CLEARED) return finish(reply('filled', { ok: false, code: 'signin_check_cleared_unsent', next: NEXT_CHECK_CLEARED_UNSENT, ...challenge() }));
        return late;
      }
      const late = await lateAnswer(pressUnconfirmed
        ? { next: 'The press began but its answer was lost. describe the page once: if the sign-in form is gone, the login went through; if it is still there, stop and tell the person.', ...challenge() } : {});
      // A cleared meeting is read on (the outcome, or A5's press above); with a press whose answer was lost, never a second press.
      if (late === MEETING_CLEARED) {
        if (!pressUnconfirmed && extraReads < 3) { extraReads += 1; continue; }
        return finish(reply('filled', { ok: false, code: 'signin_check_cleared_unsent', next: NEXT_CHECK_CLEARED_UNSENT, ...challenge() }));
      }
      return late;
    }
  }
  // The form left before any press (a page that sends itself once filled). READER REMEDY (17 Nov): one more look after
  // the hold; it decides only when the form is still gone, and a box the page did not show before is said in `asks`.
  await deps.sleep(SIGNIN_GONE_HOLD_MS);
  const later = await look(stepIndex);
  const stillGone = later.surface !== null && !formShown(later.choice);
  newPhase();
  const outcome = signInOutcome({ address: deps.address?.() ?? null, from: startAddress, choice: stillGone ? later.choice : choice, observed: await observe(), settled: true, goneTwice: stillGone,
    asked: stillGone && askedBefore !== null ? askedSince(later.surface) : [] });
  return finish(outcome ? stateReply(outcome, outcome.state === 'signed_in' ? { evidence: { formGone: true, addressChanged: false } } : {}) : reply('unknown'));
}

/**
 * SIGNINPORTABLE (the owner, 18 Nov 2026): signIn signs in by itself. The blind-fill guard refuses every press on a document
 * an agent's `eval` ran on when its form sends by script (src/apc-broker-browser-port.mjs, unchanged). When the guard
 * refuses a press before anything was pressed (or, since LINKTRAPS, the password fill stops before typing for the same
 * reason), the op may load the SAME page address once more (`deps.reload(refusedAt)`, the address the guard was asked
 * about; the lane reloads only while the page is still on it): a fresh document, which carries no such mark. It fills and
 * presses there through the same broker path, and that press is checked by the guard exactly as every press is. At most
 * one reload; a second refusal is returned as it is. A lane with no `reload`, or a reload that did not happen (the page
 * moved on), answers the first refusal, as before. `steps` names the reload.
 *
 * LINKTRAPS (the owner, 2 Dec 2026: "Im so sick of these kinds of issues"): THE ENGINE NEVER SPENDS A PAGE THE AGENT DID NOT
 * ASK IT TO SPEND. A reload destroys the page signIn is on; on a single-use address (a setup, invite or e-mailed link) it
 * also spends the address. So signIn reloads by itself only when the address is safe to load again (signInReloadRisk: not
 * reached through a redirect, no one-time path word, parameter or opaque token); otherwise it does not reload and its
 * refusal's `next` names the reload as the agent's choice (`reload:true`). `reload:false` never reloads; `reload:true`
 * reloads even an address that looks single-use. Every reply after a reload says so in words (`reloaded.note`), where it
 * landed, and, when the fresh copy shows no sign-in form, that the page it was on is gone.
 */
const SIGNIN_EVAL_ERROR = 'Nothing was sent. Your own eval ran on this page before signIn filled it, and this form sends by script, '
  + 'so APC does not send a broker-filled value from this copy of the page. The form did not change.';
const RISK_WORDS = Object.freeze({
  reached_by_redirect: 'the page was reached through a redirect, as a one-time link lands',
  unknown_arrival: 'how this page was reached is not known (a window it opened, for one), and it may be a one-time link',
  one_time_path: 'its path reads like a one-time link (setup, invite, verify, reset and the like)',
  one_time_parameter: 'it carries a one-time parameter (a token, code, key or state)',
  opaque_token: 'it carries a long opaque token',
  unreadable: 'its address could not be read',
});
function signInEvalNext({ reloadable, risk = null, unavailable = false } = {}) {
  const wait = 'wait for such a page with describe, read or waitFor {text}, never eval';
  if (risk) return `signIn did not load this address again: ${RISK_WORDS[risk] ?? 'it may work only once'}, and loading it again could spend it. `
    + `If it is an ordinary sign-in page, signIn {reload:true} loads it again and signs in on the fresh page. If it works only once, go back for a `
    + `new link and sign in on it with no eval first (${wait}).`;
  if (unavailable) return `Load the address again (navigate to it, or signIn {reload:true}) and sign in on the fresh page with no eval first (${wait}). `
    + 'If the address works only once, get a new link first.';
  return reloadable ? `signIn {reload:true} loads this address again and signs in on the fresh page; ${wait}.`
    : `Load the address again (signIn {reload:true}, or navigate to it) and sign in on the fresh page with no eval first (${wait}). If the address works only once, get a new link first.`;
}

const ONE_TIME_PATH = /(?:^|[/_.-])(?:setup|invite|invitation|invitations|verify|verification|confirm|confirmation|activate|activation|magic|reset|onboard|onboarding|claim|accept|redeem|token|ticket|onetime|one-time|otp|approve|enroll|enrol)(?=$|[/_.-])/iu;
const ONE_TIME_PARAMETER = /^(?:token|code|key|ticket|nonce|otp|sig|signature|hash|auth|invite|magic|state|jwt|oobcode|t|k)$|token|secret/iu;
const opaque = value => typeof value === 'string' && value.length >= 20 && /^[A-Za-z0-9_\-.~+/=%]+$/u.test(value) && /\d/u.test(value) && /[A-Za-z]/u.test(value);
/**
 * Whether loading `url` again may spend it (pure; read from the address and how the page was reached, never fetched).
 * @returns {null | 'reached_by_redirect' | 'one_time_path' | 'one_time_parameter' | 'opaque_token' | 'unreadable'}
 */
export function signInReloadRisk(url, { redirected = false } = {}) {
  let parsed;
  try { parsed = new URL(url); } catch { return 'unreadable'; }
  if (redirected === true) return 'reached_by_redirect';
  if (ONE_TIME_PATH.test(parsed.pathname)) return 'one_time_path';
  const values = [];
  for (const [name, value] of parsed.searchParams) {
    if (ONE_TIME_PARAMETER.test(name)) return 'one_time_parameter';
    values.push(value);
  }
  const segments = parsed.pathname.split('/').map(segment => { try { return decodeURIComponent(segment); } catch { return segment; } });
  if ([...segments, ...values].some(opaque)) return 'opaque_token';
  return null;
}

// SIGNINSUGGEST01432 (B): the outcomes after which the site took the password: signed in, or the site's own next step
// after it (a code, a choice of method, an approval waiting on the person's device). A refusal by the site demotes.
const LEARN_STATES = new Set(['signed_in', 'code_needed', 'choose_method']);
export function signInLearned(answer, learn) {
  if (!learn || typeof learn.vaultPath !== 'string' || !learn.vaultPath || typeof learn.host !== 'string' || !learn.host) return null;
  const state = answer?.state;
  const took = answer?.ok !== false && (LEARN_STATES.has(state) || (state === 'person_needed' && answer?.code === 'second_step_pending'));
  // (SIGNINR2 F5: learned only after a step in which signIn typed the password: a site that sends a code to any address after
  // a username-only step never refuses a wrong login, so that step teaches nothing.)
  const typedPassword = Array.isArray(answer?.steps) && answer.steps.includes('password');
  // Learned only from a login the agent named (or a learned one used again), with Site binding OFF, on the page's own site.
  try {
    if (took && typedPassword && (learn.named === true || learn.by === 'learned') && learn.siteBinding !== true && learn.ownSite === true) {
      return recordSignInLink(learn.vaultPath, learn.entryId, learn.host) ? 'recorded' : null;
    }
    if (state === 'rejected') return demoteSignInLink(learn.vaultPath, learn.entryId, learn.host) ? 'demoted' : null;
  } catch (error) {
    // The sign-in outcome was decided by the site. Its optional learning can wait.
    if (error?.code !== 'vault_fenced') throw error;
  }
  return null;
}

export async function signInOp(command, deps) {
  return signInCode(await signInWithPassword(command, deps), deps);
}

// The code an authenticator would show, typed by the broker when the page after the password asks for it.
//
// Only after THIS call typed the password of a login, only from a seed that login holds (or the one entry kept for exactly
// that site), only into the one box that asks for a code, and only where the password has just gone (the broker checks that
// itself). A page that says it sent a code wants that one, and gets none from here. At most two codes: a refused one is
// followed by the next period's, once, because a clock near the edge of a period is the ordinary reason.
const NEXT_CODE = Object.freeze({
  otp_absent: 'Ask the person for the code, then fill it into the code box. (Kept in the vault as this login\'s one-time code, the broker types it by itself.)',
  otp_ambiguous: 'Several one-time codes are saved for this site and none in this login: ask the person which, or for the code.',
  code_sent: 'The site says it sent the code: ask the person for it, then fill it into the code box.',
  code_refused: 'The site did not take the code from the vault. Do not try more; tell the person (a wrong setup key, or a computer clock that is off).',
  code_held: 'The site refused this login\'s codes a few minutes ago, so none was typed now: ask the person for the code, or tell him (a wrong setup key, or a computer clock that is off).',
  code_unknown: 'The code was typed and sent; how it ended cannot be seen yet. describe the page once. Do not call signIn again for it.',
});
async function signInCode(first, deps) {
  if (typeof deps.codeSource !== 'function' || first?.state !== 'code_needed' || first.ok === false
    // (typed by this call, or by the one before it that a person approved: the broker itself knows where it went)
    || typeof first.login?.id !== 'string' || ![...(first.steps ?? []), ...(first.kept ?? [])].includes('password')) return first;
  const steps = [...first.steps];
  const boxIn = surface => {
    const frames = (surface?.available === true && Array.isArray(surface.frames) ? surface.frames : []).filter(frame => Array.isArray(frame?.facts?.codes) && frame.facts.codes.length > 0);
    if (frames.length !== 1 || frames[0].facts.codes.length !== 1) return null;
    const [frame] = frames, [box] = frame.facts.codes;
    // A box beside a sign-in's own password is no page of its own: the form still is the password's.
    if (typeof box.selector !== 'string' || (frame.facts.boxes ?? []).some(row => row.kind === 'password' && row.selector !== box.selector)) return null;
    const submits = (frame.facts.submits ?? []).filter(row => row.form === box.form && box.form !== -1 && typeof row.selector === 'string');
    return { frame, box, submit: submits.length === 1 && submits[0].disabled !== true ? submits[0] : null, sent: frame.facts.codeSent === true };
  };
  const alertsOf = surface => (surface?.frames ?? []).flatMap(frame => frame?.facts?.alerts ?? []);
  // (the first answer without what it said about asking a person)
  const cleanFirst = () => { const { code: _code, next: _next, ...rest } = first; return rest; };
  // A site may repeat the code in its refusal: no figure of it goes on to the agent.
  const said = value => words(value, 200).replace(/\p{Nd}/gu, '#');
  let source = null, sourceOrigin = null;
  const codeRefused = saying => { deps.codeRefusal?.note(source.entryId, sourceOrigin);
    return { ...cleanFirst(), state: 'rejected', code: 'code_refused', steps, ...(saying ? { says: said(saying) } : {}), next: NEXT_CODE.code_refused }; };
  let transferSession = null, refused = null;
  // (by the clock, not by tries: on a busy computer a try takes seconds, and the caller waits for all of it)
  const startedAt = deps.now();
  try {
    for (let codes = 0; codes < 2; codes += 1) {
      deps.check?.();
      const surface = await deps.surface(), at = boxIn(surface);
      if (at === null) return codes === 0 ? first : codeRefused(refused);
      if (codes > 0 && deps.now() - startedAt > 50_000) return codeRefused(refused);
      if (at.sent) return { ...cleanFirst(), next: NEXT_CODE.code_sent };
      const origin = at.frame.main ? surface.pageOrigin : at.frame.origin;
      source = deps.codeSource(first.login.id, origin); sourceOrigin = origin;
      if (source?.ok !== true) return { ...first, ...(NEXT_CODE[source?.reason] ? { next: NEXT_CODE[source.reason] } : {}) };
      if (codes === 0 && deps.codeRefusal?.recent(source.entryId, origin) === true) return { ...first, code: 'code_refused', next: NEXT_CODE.code_held };
      const target = { origin: surface.pageOrigin, selector: at.box.selector,
        ...(at.frame.main ? {} : { frame: Array.isArray(at.frame.chain) && at.frame.chain.length > 1 ? at.frame.chain.reduceRight((inner, level) => ({ selector: level.selector, origin: level.origin, ...(inner ? { frame: inner } : {}) }), undefined) : { selector: at.frame.selector, origin: at.frame.origin } }) };
      if (transferSession === null) transferSession = (await deps.openTransfer()).transferSession;
      let filled = null, typedAt = deps.now();
      // A code is typed once in its period: the next one is waited for (a second sign-in within half a minute, a refused code).
      for (const until = deps.now() + 40_000; ;) {
        typedAt = deps.now();
        filled = await deps.privateFill({ transferSession, entryId: source.entryId, field: 'one-time-code', target });
        if (filled?.code !== 'broker_totp_replay' || deps.now() >= until) break;
        deps.check?.();
        await deps.sleep(1_000);
      }
      if (filled?.ok !== true || filled.filled !== true) {
        // Somebody approves releases on this computer: the code waits for him as the password did.
        if (typeof filled?.transferId === 'string') {
          const pending = { transferSession, transferId: filled.transferId, ...(typeof filled.expiresAt === 'string' ? { expiresAt: filled.expiresAt } : {}) };
          transferSession = null;
          return { ...cleanFirst(), ok: false, state: 'waiting', code: filled.code ?? 'broker_approval_pending', steps, pending,
            next: 'A person approves this release (apc relay). Then brokerTransferComplete {transferSession, transferId} from pending, then press the code form\'s own button.' };
        }
        return { ...first, steps, code: typeof filled?.code === 'string' ? filled.code : 'broker_fill_refused' };
      }
      steps.push('code');
      // (from here, not from the start of the typing: on a busy computer that alone takes seconds)
      const filledAt = deps.now();
      // Some pages send themselves at the last digit: a box that is gone is not pressed after.
      await deps.settle(at.submit ? 900 : 2_500).catch(() => null);
      const typed = await deps.surface().catch(() => null), here = boxIn(typed);
      const gone = typed?.available !== true || here === null || here.box.selector !== at.box.selector;
      // Or its box still stands while the page's own request is on its way: a second press would send the same code twice.
      let waitsForPage = !gone && Boolean(deps.sentItself?.(typedAt));
      const itself = gone || waitsForPage;
      const guard = itself ? null : await deps.beforeSend();
      if (guard) return { ...cleanFirst(), steps, next: 'The code is typed and was not sent: press the form\'s own button.' };
      const before = alertsOf(surface), from = deps.address?.() ?? null;
      let sent = itself ? { pressed: true } : await deps.press({ frameIndex: here.frame.index, frameOrigin: here.frame.origin, selector: here.submit?.selector ?? here.box.selector, key: here.submit ? null : 'Enter' });
      let goneSince = null, seen = null;
      for (let until = deps.now() + 12_000; ;) {
        deps.check?.();
        await deps.settle(1_500).catch(() => null);
        seen = await deps.surface().catch(() => null);
        if (seen?.available === true) {
          // The SAME box only: a signed-in page may have a box of its own called "Code".
          const found = boxIn(seen), still = found !== null && found.box.selector === at.box.selector ? found : null;
          // ("Please wait", "Checking your code" is no refusal)
          const fresh = alertsOf(seen).find(words_ => !before.includes(words_) && !/^\W*(?:please wait|one moment|just a moment|checking|verifying|validating|loading|processing|submitting|signing (?:you )?in|bitte warten|un momento|veuillez patienter)/iu.test(words_)) ?? null;
          if (still !== null && fresh !== null) { refused = fresh; break; }
          // What the page sent was no sending of the code, or came to nothing: then its button is pressed after all, once.
          if (still !== null && waitsForPage && deps.now() - filledAt >= 9_000 && deps.sentItself?.(typedAt) !== 'pending') {
            waitsForPage = false;
            if (await deps.beforeSend()) return { ...cleanFirst(), steps, next: 'The code is typed and was not sent: press the form\'s own button.' };
            sent = await deps.press({ frameIndex: still.frame.index, frameOrigin: still.frame.origin, selector: still.submit?.selector ?? still.box.selector, key: still.submit ? null : 'Enter' });
            goneSince = null; until = deps.now() + 12_000; continue;
          }
          if (still !== null) goneSince = null;
          else {
            goneSince ??= deps.now();
            if (deps.now() - goneSince >= SIGNIN_GONE_HOLD_MS) {
              // Another code box with new words beside it: a page built anew after a refusal, or one of its own. Not for a guess.
              if (found !== null && fresh !== null) return { ...cleanFirst(), state: 'unknown', steps, next: NEXT_CODE.code_unknown };
              const observed = await deps.observe().catch(() => null);
              // A lone box is no sign-in form here (a signed-in page's search, news or account-number box), as after the password.
              const read = chooseSignInFields(seen), choice = ['username_only', 'password_only', 'ambiguous'].includes(read.kind) ? { ...read, kind: 'none' } : read;
              // (no address is read here: the code form's own "/verify" would look like one more step)
              const outcome = signInOutcome({ choice: { ...choice, alerts: [] }, observed: observed?.state ?? null, settled: true, goneTwice: true, sameForm: false });
              const state = outcome?.state ?? 'unknown';
              // Back at the sign-in form: the site did not take it, whatever it says.
              if (formShown(choice)) return codeRefused(alertsOf(seen).find(words_ => !before.includes(words_)) ?? null);
              if (['code_needed', 'unknown'].includes(state)) return { ...cleanFirst(), state: 'unknown', steps, next: NEXT_CODE.code_unknown };
              return { ...cleanFirst(), state, steps, ...(state === 'signed_in' ? { evidence: { formGone: true, addressChanged: from !== null && from !== (deps.address?.() ?? null) } } : {}),
                ...(NEXT[state] ? { next: NEXT[state] } : {}) };
            }
          }
        }
        if (deps.now() >= until) {
          // (nothing is called refused while the page's own request is still out: the form may never have gone)
          if (!waitsForPage && seen?.available === true && boxIn(seen)?.box.selector === at.box.selector && sent?.pressed === true) return codeRefused(alertsOf(seen)[0] ?? null);
          if (sent?.pressed !== true) return { ...cleanFirst(), steps, next: 'The code is typed; its form was not sent. describe the page once, then press the form\'s own button.' };
          return { ...cleanFirst(), state: 'unknown', steps, next: NEXT_CODE.code_unknown };
        }
        await deps.sleep(400);
      }
    }
    return codeRefused(refused);
  } finally {
    if (transferSession !== null) await Promise.resolve(deps.closeTransfer(transferSession)).catch(() => {});
  }
}

async function signInWithPassword(command, deps) {
  const carry = { refusedBeforePress: false, refusedAt: null };
  const first = await signInAttempt(command, deps, carry);
  if (!carry.refusedBeforePress) { signInLearned(first, carry.learn); return first; }
  const canReload = typeof deps.reload === 'function';
  const evalCaused = first.cause === AGENT_EVAL_BEFORE_FILL;
  // Not reloaded: the first refusal, with the reload named for the agent to choose.
  const withoutReload = more => ({ ...first, ...(evalCaused ? more : {}) });
  if (!canReload) return withoutReload({ next: signInEvalNext({ unavailable: true }) });
  if (command.reload === false) return withoutReload({ next: signInEvalNext({ reloadable: true }) });
  let arrival = null;
  try { arrival = deps.arrival?.() ?? null; } catch { arrival = null; }
  // (V1, the non-author verify: a lane that reports arrivals but has none for this document, as a window the agent
  // followed, does not know how the page was reached: unknown is not safe to load again.)
  const unknownArrival = typeof deps.arrival === 'function' && (arrival === null || typeof arrival?.redirected !== 'boolean');
  const risk = command.reload === true ? null : unknownArrival ? 'unknown_arrival' : signInReloadRisk(carry.refusedAt, { redirected: arrival?.redirected === true });
  if (risk !== null) return withoutReload({ next: signInEvalNext({ risk }) });
  const reloaded = await deps.reload(carry.refusedAt ?? null);
  if (reloaded?.reloaded !== true) return withoutReload({ next: signInEvalNext({ unavailable: true }) });
  const secondCarry = { refusedBeforePress: false, refusedAt: null, reloadedDocument: true };
  const second = await signInAttempt(command, deps, secondCarry);
  signInLearned(second, secondCarry.learn);
  const steps = [...(Array.isArray(first.steps) ? first.steps : []), 'reloaded', ...(Array.isArray(second.steps) ? second.steps : [])];
  let landed = null;
  try { landed = deps.address?.() ?? null; } catch { landed = null; }
  const moved = landed !== null && carry.refusedAt !== null && landed !== carry.refusedAt;
  const loaded = `signIn loaded this page again (${words(carry.refusedAt, 200)}) to get a copy your eval had not run on; the copy it was on is gone`
    + `${moved ? `, and the address now shows ${words(landed, 200)}` : ''}.`;
  // The fresh copy shows no sign-in form: the page signIn was on is gone (an address that worked only once is used up).
  if (second.ok === false && ['fields_not_found', 'signin_unavailable', 'fields_not_a_sign_in'].includes(second.code)) {
    let says = [];
    try {
      const surface = await deps.surface();
      says = [...new Set((surface?.frames ?? []).flatMap(frame => (Array.isArray(frame?.facts?.alerts) ? frame.facts.alerts : [])))].slice(0, 2);
    } catch { says = []; }
    return { ok: false, code: 'signin_page_gone_after_reload', state: 'unknown', ...(first.login ? { login: first.login } : {}), steps,
      ...(says.length ? { says: words(says.join(' '), 200) } : {}),
      reloaded: { url: carry.refusedAt, landed, note: `${loaded} The fresh copy shows no sign-in form, so the page it was on is gone: if the address worked only once (a setup, invite or e-mailed link), it is used up (expired).` },
      next: 'describe the page once. If it says the link expired, go back to where the link came from for a new one, and sign in on it with no eval first.',
      secretExposed: false };
  }
  return { ...second, steps, reloaded: { url: carry.refusedAt, landed, note: second.state === 'signed_in' ? `${loaded} It signed in there.` : loaded } };
}
