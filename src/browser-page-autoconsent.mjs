// COOKIES (owner, 15 Nov 2026): the cookie-banner policy (engine.cookieBanners accept | reject) answered by DuckDuckGo's
// autoconsent (src/vendor/autoconsent, MPL-2.0, run unmodified). autoconsent recognizes a banner and runs its steps; APC decides
// which rules may run, where a click may land, and which clicks land at all. Four independent checks blocked earlier rounds
// (recognition by words; autoconsent's rule set run whole; generic rules and steps that reach outside the banner). Now:
//   A. admission: a rule bound to no site runs only when upstream's crawl of the top 10,000 sites (coverage.json) saw it on at
//      least AUTOCONSENT_PROVEN_SITES sites AND it names its popup by a selector (its scope); a rule bound to a site runs only on
//      a page of that site; a popup named by a tag or role alone (dialog[open], #app > div[role=alertdialog]) is no scope, and
//      no generated rule (auto_*) runs (round 9); of the platforms built into the bundle only those with a known banner root
//      run (BUILT_IN_ROOTS);
//   B. corroboration and scope (round 9): the scope is what the popup selector matched and nothing else, each such element a
//      consent container (never the document, its body or a root holding the page's own main, article or top heading) whose
//      own words (or accessible name) speak of cookies or tracking; a wait or detect match never widens it. A panel joins only
//      when a settings press inside the popup opened it (shown now, not shown at the press) and speaks of cookies itself;
//   C. the guard, in autoconsent's own isolated world (never the page's, never APC's readers'): a click lands only inside the
//      scope, only on a button whose own words answer as the policy says. No switch, box, radio, select or pressed-state
//      button is ever pressed, and no save: reject is a button whose words reject (reject all, necessary only, decline …),
//      reached at most through a settings button whose own words name cookies, privacy or consent; after the policy's answer,
//      a close or an acknowledgement. A rule's hide or style step is never applied: before a choice it is refused, after one
//      it is skipped and the banner is read as it is. One refused click or hide, or APC's answer ending, halts every later
//      click of that instance;
//   D. reject never runs a rule whose opt-out clicks nothing its opt-in does not; two platforms matched, or two popups, is
//      ambiguity: no answer.
// On APC's clock: autoAction null (APC sends optIn / optOut itself, inside its deadline, after the caller's wall and captcha
// guard), detectRetries 0, no prehide, no cosmetic or heuristic rules, no main-world evaluation (eval requests answered false;
// a rule with an eval step is not sent, unless its only eval is its self-test, which is then left out).
// Speed (owner, 15 Nov 2026), deciding nothing new: autoconsent detects in one pass, and a rule is detected only when one of
// the selectors its detection must match is on the page. Those selectors are read once from each admitted rule (and the three
// built-in platforms' code); a look first asks the page one cheap question, which of them match. None: nothing is installed
// and the answer is null, as autoconsent's would be. Some: only the rules they belong to are sent.
// Frames (owner, 15-16 Nov 2026; 0.10.4 a15): a banner drawn inside a frame is looked at only when the main document's look
// pressed nothing, and only in a frame whose own address a frame rule names (autoconsentFrameLook): an admitted site rule that
// runs in frames (its urlPattern on the frame's address, its host pinned as for a page), or Sourcepoint's own message and
// privacy-manager documents (the bundle's Sourcepoint-frame, decided by address, admitted in frames only, with banner roots of
// its own). No frame named so: nothing more is asked of the page. In such a frame autoconsent runs in an isolated world of the
// frame's own, with every guard above (scope, cookie words, buttons only, halt, corroboration). From any world, a frame's
// document is never reached (a selector chain stops at the frame, as at a frame of another site): the guard does not run in
// that frame's world.
import { randomUUID } from 'node:crypto';
import { readFileSync } from 'node:fs';

export const AUTOCONSENT_VERSION = '18.5.0';
export const AUTOCONSENT_PROVEN_SITES = 10;
// The platforms built into the bundle (lib/cmps). Each runs only with a known banner root (its scope); the rest are disabled:
// Cybotcookiebot and consentmanager.net answer only through main-world evaluation, Sourcepoint-frame is decided by address,
// Admiral by generic class names, and Evidon, Uniconsent, Conversant and tiktok.com were seen on too few sites.
export const BUILT_IN_ROOTS = Object.freeze({
  Onetrust: Object.freeze(['#onetrust-consent-sdk', '#onetrust-banner-sdk', '#onetrust-pc-sdk']),
  'TrustArc-top': Object.freeze(['#truste-consent-track', '#truste-consent-content', '.trustarc-banner-container', '#trustarc-banner-overlay', '.truste_popframe']),
  Klaro: Object.freeze(['.klaro']),
});
// Sourcepoint-frame, in frames only (owner, 16 Nov 2026: admitted with a root guard and a cookie-words guard): its message
// (first layer) and its privacy managers.
export const FRAME_BUILT_IN_ROOTS = Object.freeze({
  'Sourcepoint-frame': Object.freeze(['.message-container', '#notice', '.message.type-modal', '.priv-main-parent', '.privacy-manager-tcfv2']),
});
const BUILT_IN = ['TrustArc-top', 'Cybotcookiebot', 'Sourcepoint-frame', 'consentmanager.net', 'Evidon', 'Onetrust', 'Klaro', 'Uniconsent',
  'Conversant', 'tiktok.com', 'Admiral'];

const BASE_CONFIG = Object.freeze({
  enabled: true,
  autoAction: null,
  disabledCmps: [],
  enablePrehide: false,
  enableCosmeticRules: false,
  enableGeneratedRules: true,
  detectRetries: 0,
  isMainWorld: false,
  prehideTimeout: 2000,
  enableHeuristicDetection: false,
  enablePopupMutationObserver: false,
  visualTest: false,
  logs: Object.freeze({ lifecycle: false, rulesteps: false, detectionsteps: false, evals: false, errors: false, messages: false, waits: false }),
  performanceLoggingEnabled: false,
  heuristicPopupSearchTimeout: 100,
  enableHeuristicHitTest: false,
  heuristicMode: 'off',
});

const VENDOR = new URL('./vendor/autoconsent/', import.meta.url);
// Round 10: the proof a platform rule (one bound to no site) needs before it runs: the platform's own script on the page, by
// its vendor host or its own path or file name (self-hosted plugins included). A proof is a script address only: no host test.
// (gov.uk's banner has no script signature of its own; it takes the generic path.) Any script element
// counts, loaded or not. A platform rule missing here is not admitted at all.
export const PLATFORM_PROOFS = Object.freeze({
  'borlabs': { script: 'borlabs-cookie' },
  'civic-cookie-control': { script: 'civiccomputing\\.com|cookiecontrol[^/]*\\.js' },
  'Complianz banner': { script: 'complianz|cmplz' },
  'Complianz opt-out': { script: 'complianz|cmplz' },
  'Complianz optin': { script: 'complianz|cmplz' },
  'consentmo': { script: 'consentmo' },
  'cookie-script': { script: 'cookie-script\\.com' },
  'cookieconsent2': { script: 'cookieconsent' },
  'cookieconsent3': { script: 'cookieconsent' },
  'cookiehub': { script: 'cookiehub' },
  'cookieyes': { script: 'cookieyes|cookie-law-info' },
  'datagrail': { script: 'datagrail' },
  'Ensighten': { script: 'ensighten' },
  'eu-cookie-compliance-banner': { script: 'eu[-_]cookie[-_]compliance' },
  'funding-choices': { script: 'fundingchoicesmessages\\.google\\.com|fundingchoices' },
  'google-cookiebar': { script: 'cookienotificationbar|/glue/' },
  'iubenda': { script: 'iubenda' },
  'ketch': { script: 'ketchcdn|ketch-tag|ketchjs' },
  'pandectes': { script: 'pandectes' },
  'quantcast': { script: 'quantcast' },
  'real-cookie-banner': { script: 'real-cookie-banner' },
  'shopify': { script: 'cdn\\.shopify\\.com|shopifycloud' },
  'Termly': { script: 'termly' },
});
const evaluates = value => JSON.stringify(value ?? null).includes('"eval"');
// The selectors a rule's steps click, nested steps included.
const clicksOf = steps => {
  const found = new Set();
  const walk = step => {
    if (Array.isArray(step)) { step.forEach(walk); return; }
    if (!step || typeof step !== 'object') return;
    for (const key of ['click', 'waitForThenClick']) if (step[key] !== undefined) found.add(JSON.stringify(step[key]));
    for (const key of ['then', 'else', 'any']) if (step[key] !== undefined) walk(step[key]);
  };
  walk(steps);
  return found;
};

// A rule's scope: the selectors its popup detection names (visible / exists / waitForVisible), and the panels its own answer
// steps wait to see (a settings view beside the first layer), nested steps included. A wait written in XPath never widens
// the scope: an XPath from the document root ignores where it starts and can reach anything on the page.
const selectorsIn = (steps, keys, { xpath = true } = {}) => {
  const found = [];
  const walk = step => {
    if (Array.isArray(step)) { step.forEach(walk); return; }
    if (!step || typeof step !== 'object') return;
    for (const key of keys) {
      const value = step[key];
      const ok = typeof value === 'string' || (Array.isArray(value) && value.every(each => typeof each === 'string'));
      if (ok && (xpath || !JSON.stringify(value).includes('xpath/'))) found.push(value);
    }
    for (const key of ['if', 'then', 'else', 'any']) if (step[key] !== undefined) walk(step[key]);
  };
  walk(steps);
  return found;
};
// Round 11: a platform whose one root also hosts other experiences (Ketch: subscription and communication centres) names its
// consent sections, as its own rule's steps name them; a press must sit inside one.
const CONSENT_SECTIONS = Object.freeze({
  ketch: Object.freeze(["#lanyard_root [aria-describedby='banner-description']", "#lanyard_root [aria-describedby='modal-description']",
    "#lanyard_root [aria-describedby='preference-description']", '#ketch-banner', '#ketch-modal', '#ketch-purposes-modal', '#ketch-preferences']),
});
const scopeOf = rule => {
  const popup = selectorsIn(rule.detectPopup?.length ? rule.detectPopup : rule.detectCmp, ['visible', 'exists', 'waitForVisible']);
  if (popup.length === 0) return null;
  // Round 11: the controls the rule's own opt-in clicks travel with the scope (under reject, a control the accept also presses
  // is a close that consents, never a reject).
  return { popup, waits: selectorsIn([rule.optIn, rule.optOut], ['waitForVisible', 'visible', 'waitFor'], { xpath: false }),
    accepts: [...clicksOf(rule.optIn)].map(each => JSON.parse(each)),
    ...(CONSENT_SECTIONS[rule.name] ? { sections: [...CONSENT_SECTIONS[rule.name]] } : {}) };
};
// A popup named only by words any site uses (consent, modal, dialog, banner, button …) is not a platform's: such a rule never
// runs, however often the crawl saw it. A platform's selector carries a name of its own (onetrust, cky, cmplz, qc-cmp2, ch2 …).
const GENERIC_WORDS = new Set(('cookie cookies consent consents gdpr ccpa privacy notice notification banner bar modal dialog popup pop up overlay '
  + 'wrapper wrap container content contents box window message msg alert accept accepted agree reject decline deny allow btn button buttons '
  + 'close dismiss settings setting preferences preference policy law info information text title footer header main body inner outer root app '
  + 'page site show hide open opened visible active fixed bottom top left right center middle panel layer wall screen backdrop data aria role id '
  + 'class type value href style display none block hidden true false not has nth child of first last div span input section aside iframe ul li '
  + 'form label svg img is where visibility opacity flex grid index html js permission describedby description desc opt in out all only save '
  + 'selected option options toggle success module list item tag code support skip notify essential react alertdialog portal next').split(' '));
const wordsSpecific = text => text.split(/[^A-Za-z0-9]+/u)
  .flatMap(word => word.split(/(?<=[a-z])(?=[A-Z])/u)).map(word => word.toLowerCase())
  .some(word => word.length > 1 && !/^\d+$/u.test(word) && !GENERIC_WORDS.has(word));
// Round 9: the popup element itself must be named. A selector alternative whose last element carries no id, class, attribute
// value or custom-element tag of its own (div[role=alertdialog], dialog[open], [role=dialog]) is generic unless what it sits
// under names something specific (#termly-code-snippet-support div); an app root (#app, #react-root) names nothing.
const splitTop = selector => {
  const out = []; let depth = 0, current = '';
  for (const char of selector) {
    if (char === '(' || char === '[') depth += 1;
    if (char === ')' || char === ']') depth -= 1;
    if (char === ',' && depth === 0) { out.push(current); current = ''; } else current += char;
  }
  out.push(current);
  return out.map(each => each.trim()).filter(Boolean);
};
const lastCompound = selector => {
  let depth = 0;
  for (let index = selector.length - 1; index >= 0; index -= 1) {
    const char = selector[index];
    if (char === ')' || char === ']') depth += 1;
    if (char === '(' || char === '[') depth -= 1;
    if (depth === 0 && /[\s>+~]/u.test(char)) return selector.slice(index + 1);
  }
  return selector;
};
const ownName = compound => {
  const bare = compound.replace(/:(?:not|has|is|where)\([^)]*\)/gu, '');
  return /^[a-z][\w]*-[\w-]*/iu.test(bare) || /[#.][\w-]/u.test(bare)
    || [...bare.matchAll(/\[([\w-]+)\s*[~|^$*]?=/gu)].some(match => !/^(?:role|aria-|type$|tabindex$|style$|open$)/u.test(match[1]));
};
const popupNamed = selectors => selectors.every(selector => {
  const last = Array.isArray(selector) ? selector[selector.length - 1] : selector;
  if (typeof last !== 'string' || last.startsWith('xpath/')) return true;
  return splitTop(last).every(alternative => {
    const own = lastCompound(alternative);
    return ownName(own) || wordsSpecific(alternative.slice(0, alternative.length - own.length).replace(/\[(?:role|aria-[\w-]+)[^\]]*\]/gu, ' '));
  });
});
// COOKIEFRAMES (reader's remedy): a chain stops at a frame (the guard below), so a policy whose own steps chain through a frame
// element (a link before the last whose own element is an iframe, frame or object: the rule's selectors, read as scopeOf reads
// them) can never finish in the main document: it would press what precedes the frame and wait out the step's timeout. That
// policy has nothing to click there, as a rule with no opt-out click has none under reject.
const throughFrame = steps => selectorsIn(steps, ['click', 'waitForThenClick', 'waitForVisible', 'visible', 'exists', 'waitFor'])
  .some(selector => Array.isArray(selector) && selector.slice(0, -1).some(link => typeof link === 'string'
    && splitTop(link).some(alternative => /^(?:i?frame|object)(?![\w-])/iu.test(lastCompound(alternative)))));
const specific = selectors => JSON.stringify(selectors).replace(/xpath\//gu, ' ').split(/[^A-Za-z0-9]+/u)
  .flatMap(word => word.split(/(?<=[a-z])(?=[A-Z])/u)).map(word => word.toLowerCase())
  .some(word => word.length > 1 && !/^\d+$/u.test(word) && !GENERIC_WORDS.has(word));
// A site rule's own site: its pattern must not also match a look-alike of the page's address (the same host with a label
// added after it), so a pattern that does not pin its host never runs.
const hostNamed = (pattern, href) => {
  try {
    const url = new URL(href);
    return !pattern.test(`${url.protocol}//${url.hostname}.lookalike.invalid${url.port ? `:${url.port}` : ''}${url.pathname}${url.search}`);
  } catch { return false; }
};

// The selectors one of which must match for a rule's detection to pass (autoconsent's detectCmp, read as autoconsent runs it:
// steps in order, each that is not optional must pass; a step passes only when every check it carries passes; `any` passes
// when one of its steps does; `if` takes its then or else branch, and passes with no else). An empty list: the detection can
// never pass. Null: no selector can be named (a negated check, a "none visible" check, a cookie test, an if without an else,
// anything unusual), so the rule is always sent. Only the first link of a chain through shadow roots or frames is tested,
// since a chain whose first link matches nothing matches nothing.
const NEVER = Object.freeze([]);
const probesOfSelector = selector => {
  const first = typeof selector === 'string' ? selector : Array.isArray(selector) && typeof selector[0] === 'string' ? selector[0] : null;
  if (first === null) return null;
  return /^(?:aria|text|pierce)\//u.test(first) ? NEVER : [first]; // autoconsent finds nothing for these
};
const unionOf = sets => (sets.some(set => set === null) ? null : [...new Set(sets.flat())]);
const smallestOf = sets => {
  const named = sets.filter(set => set !== null);
  return named.length === 0 ? null : named.reduce((best, set) => (set.length < best.length ? set : best));
};
const sequenceProbes = steps => (Array.isArray(steps)
  ? smallestOf(steps.filter(step => !(step && typeof step === 'object' && step.optional)).map(stepProbes)) : null);
function stepProbes(step) {
  if (!step || typeof step !== 'object' || Array.isArray(step) || step.negated) return null;
  const sets = [];
  if (step.exists) sets.push(probesOfSelector(step.exists));
  if (step.visible && step.check !== 'none') sets.push(probesOfSelector(step.visible));
  if (step.if) {
    if (!(step.if.exists || step.if.visible) || !step.then) return NEVER; // autoconsent refuses the step
    sets.push(step.else ? unionOf([smallestOf([stepProbes(step.if), sequenceProbes(step.then)]), sequenceProbes(step.else)]) : null);
  }
  if (step.any) sets.push(Array.isArray(step.any) ? unionOf(step.any.map(stepProbes)) : null);
  return smallestOf(sets);
}
export function autoconsentDetectProbes(rule) {
  return rule?.detectCmp ? sequenceProbes(rule.detectCmp) : NEVER;
}
// The built-in platforms detect in code (lib/cmps); their detectCmp checks, as written in the vendored bundle (pinned by test).
export const BUILT_IN_DETECT = Object.freeze({
  Onetrust: Object.freeze(['#onetrust-banner-sdk', '#onetrust-pc-sdk']),
  'TrustArc-top': Object.freeze(['#truste-show-consent,#truste-consent-track']),
  Klaro: Object.freeze(['.klaro > .cookie-modal', '.klaro > .cookie-notice']),
});
// Which of the selectors match on the current document, in autoconsent's own world, as autoconsent queries (the document's
// own tree; XPath any node). A selector the page cannot read matches nothing, as in autoconsent. Null while the document is
// still loading: autoconsent would wait for it, so every rule is sent as before.
export const AUTOCONSENT_PRESENT = `function (argument) {
  if (document.readyState === 'loading') return null;
  const found = [];
  const probes = argument.probes;
  for (let index = 0; index < probes.length; index += 1) {
    try {
      const selector = probes[index];
      if (selector.startsWith('xpath/') ? document.evaluate(selector.slice(6), document, null, XPathResult.ANY_TYPE, null).iterateNext()
        : document.querySelector(selector)) found.push(index);
    } catch { /* nothing matched */ }
  }
  return found;
}`;

// The guard (C), run once in autoconsent's world before its bundle: the world's own click and dispatchEvent pass through it.
// Its words are a policy's answers by their whole words (no word anywhere in a sentence counts), a few common languages.
const GUARD = String.raw`
  const held = () => globalThis.__apcAutoconsent || null;
  // COOKIEFRAMES: a frame's document and window are never reached from this world. A chain through a frame (a rule's, or the
  // scope's own) stops at the frame, as at a frame of another site: the guard below does not run in that frame's world, so
  // nothing there may be pressed from here (round 11's j29). A banner inside a frame is answered in that frame's own world.
  for (const name of ['HTMLIFrameElement', 'HTMLFrameElement', 'HTMLObjectElement']) {
    const proto = globalThis[name] && globalThis[name].prototype;
    for (const key of ['contentDocument', 'contentWindow']) {
      const own = proto && Object.getOwnPropertyDescriptor(proto, key);
      if (own && own.get) Object.defineProperty(proto, key, { configurable: true, enumerable: own.enumerable, get() { return null; } });
    }
  }
  // A control's words as a person sees them: its visible text; only a control with none is read by its label, title or value.
  const clean = value => String(value || '').normalize('NFKC').replace(/\s+/gu, ' ').trim().toLowerCase()
    .replace(/^[×✕✖✗╳✘⨯›»→←‹«\s]+(?=\S)/u, '').replace(/[\s.!›»→←‹«]+$/u, '').slice(0, 120);
  const said = el => clean(el.innerText) || clean(el.getAttribute && (el.getAttribute('aria-label') || el.getAttribute('title'))) || clean(el.value) || clean(el.textContent);
  const ACCEPT = /^(?:(?:yes,? )?(?:i )?(?:accept|agree|allow|consent)(?: to)?(?: (?:all|everything|additional|optional|default|recommended))?(?: (?:the )?(?:cookies|settings))?(?: (?:and|&) (?:close|continue|proceed))?|ok(?:ay)?|ok(?:ay)?,? got it|got it|that'?s ok(?:ay)?|i understand|understood|(?:alle )?akzeptieren|alle cookies akzeptieren|zustimmen|einverstanden|(?:tout )?accepter|j'accepte|accepter et (?:fermer|continuer)|aceptar(?: todo| todas| cookies)?|acepto|accett(?:a|o)(?: tutto| tutti)?|(?:alles )?accepteren|akkoord|acceptera(?: alla)?|godk[aä]nn(?: alla)?)$/u;
  const REJECT = /^(?:reject(?: all)?(?: (?:non-?essential|optional|additional|unnecessary|marketing))?(?: cookies)?|decline(?: all)?(?: (?:non-?essential|optional|additional))?(?: cookies)?|i decline|refuse(?: all)?(?: cookies)?|deny(?: all)?(?: cookies)?|disagree(?: and close)?|no,? thanks?|i (?:do not|don'?t) (?:accept|agree)(?: cookies)?|(?:do not|don'?t) (?:accept|agree|consent)|(?:use |allow |accept |only allow |continue with )?(?:only )?(?:the )?(?:strictly )?(?:necessary|essential|required)(?: cookies)?(?: only)?|(?:use|allow|accept) (?:only )?(?:strictly )?(?:necessary|essential|required) (?:cookies )?only|continue without (?:accepting|agreeing|consent(?:ing)?|cookies)|opt[- ]?out|do not sell(?: or share)?(?: my)?(?: personal)?(?: information| data)?|reject optional|(?:alle )?ablehnen|nur (?:notwendige|essenzielle)(?: cookies)?|(?:tout )?refuser|refuser et fermer|continuer sans accepter|rechazar(?: todo| todas| cookies)?|rifiuta(?: tutto| tutti)?|(?:alles )?weigeren|alleen (?:noodzakelijke|functionele)(?: cookies)?|avvisa(?: alla)?|neka(?: alla)?)$/u;
  const SETTINGS = /^(?:customi[sz]e(?: (?:my|your))?(?: (?:cookies|settings|choices|preferences))?|(?:manage|adjust|change|edit)(?: (?:my|your))?(?: (?:cookie|consent|privacy))?(?: (?:preferences|settings|choices|options|cookies|consent))|(?:cookie|consent|privacy) (?:preferences|settings|choices|options)|preferences|settings|options|more options|show purposes|purposes|vendors|partners|(?:show|view) (?:all )?(?:vendors|partners|purposes|details)|details|back|einstellungen|cookie-einstellungen|paramètres|personnaliser|configurar|impostazioni|instellingen|inställningar)$/u;
  // After the policy's own answer, a close or hide of a few words, or an acknowledgement (never a close before a choice).
  const CLOSE_AFTER = /^(?:[×✕✖✗╳✘⨯x]|(?:close|dismiss|hide)(?: [\p{L}-]+){0,4}|schließen|fermer|cerrar|chiudi|sluiten|stäng)$/u;
  const AGREES = /\b(?:accept|agree|allow|consent|yes|subscribe|buy|order|pay|sign)\b/u;
  const ACK = /^(?:ok(?:ay)?|ok(?:ay)?,? got it|got it|i understand|understood|done|akkoord)$/u;
  // Round 9: a switch, box, radio, select or pressed-state button is never pressed, under either policy: reject is answered by a
  // button whose own words reject, and never by settings and a save.
  const CONTROL = 'input:not([type="button" i]):not([type="submit" i]):not([type="reset" i]), select, option, textarea, [role~="switch"], '
    + '[role~="checkbox"], [role~="radio"], [role~="option"], [role~="menuitemcheckbox"], [role~="menuitemradio"], [aria-checked], [aria-pressed]';
  const control = el => Boolean(el.matches?.(CONTROL) || (el.matches?.('label') && el.querySelector?.('input, select')));
  // Round 10, one match only: each element autoconsent's own querySelectorAll (or XPath walk) returned is remembered with the
  // whole result, so a click can tell whether its selector named more than one shown element. The guard's own queries are
  // hushed and leave nothing behind.
  const matched = new WeakMap();
  let quiet = 0;
  const hush = fn => { quiet += 1; try { return fn(); } finally { quiet -= 1; } };
  for (const proto of [Document.prototype, Element.prototype, DocumentFragment.prototype]) {
    const all = proto.querySelectorAll;
    Object.defineProperty(proto, 'querySelectorAll', { configurable: true, writable: true, value: function (selector) {
      const found = all.call(this, selector);
      // Every result replaces what was remembered (an earlier, broader wait must not stand for the click's own query).
      if (quiet === 0 && found.length > 0) { const entry = { list: [...found], selector: String(selector), base: this }; for (const node of entry.list) matched.set(node, entry); }
      return found;
    } });
  }
  const iterate = XPathResult.prototype.iterateNext;
  const walked = new WeakMap();
  Object.defineProperty(XPathResult.prototype, 'iterateNext', { configurable: true, writable: true, value: function () {
    const node = iterate.call(this);
    if (quiet === 0 && node) { const entry = walked.get(this) || { list: [], selector: null, base: null }; walked.set(this, entry); entry.list.push(node); matched.set(node, entry); }
    return node;
  } });
  // A settings button opens the way to a reject button only when its own words name cookies, privacy or consent (never a bare gear).
  const ABOUT_CONSENT = /cookie|privacy|consent|datenschutz|einwilligung|confidentialit|privacidad|privacit|riservatezza|consenso|consentement|toestemming|samtycke/u;
  // The scope (round 9): what the rule's popup selector matched, and nothing else; CSS, xpath/ or a chain through shadow roots and frames.
  const queryIn = (base, selector) => {
    try {
      if (selector.startsWith('xpath/')) {
        const doc = base.ownerDocument || base;
        const found = doc.evaluate(selector.slice(6), base, null, XPathResult.ORDERED_NODE_SNAPSHOT_TYPE, null);
        const out = [];
        for (let index = 0; index < found.snapshotLength && index < 50; index += 1) if (found.snapshotItem(index) instanceof Element) out.push(found.snapshotItem(index));
        return out;
      }
      return [...base.querySelectorAll(selector)].slice(0, 50);
    } catch { return []; }
  };
  const resolve = selector => {
    if (typeof selector === 'string') return queryIn(document, selector);
    let roots = [document];
    for (const step of Array.isArray(selector) ? selector : []) {
      const next = [];
      for (const root of roots) next.push(...queryIn(root === document ? document : (root.shadowRoot || root.contentDocument || root), step));
      roots = next;
      if (roots.length === 0) break;
    }
    return roots.filter(node => node instanceof Element);
  };
  const parentOf = node => node.parentNode instanceof ShadowRoot ? node.parentNode.host : node.parentNode;
  const within = (el, root) => { for (let node = el; node; node = parentOf(node)) if (node === root) return true; return false; };
  // Words a person can see in one root (not hidden, noscript, script, template), and whether they speak of cookies or tracking:
  // a document's name ("Cookie Policy") is no such word. Round 8: each root must speak of cookies itself; personal data
  // alone (marketing emails, surveys, usage data) is not a cookie banner.
  const visibleText = root => {
    const parts = [];
    const walk = node => {
      if (parts.length > 600) return;
      if (node.nodeType === 3) { parts.push(node.data); return; }
      if (node.nodeType === 1) {
        if (node.matches('script, style, noscript, template')) return;
        if (typeof node.checkVisibility === 'function' && !node.checkVisibility({ visibilityProperty: true, opacityProperty: true })) return;
      } else if (node.nodeType !== 11) return;
      for (const child of [...(node.shadowRoot ? node.shadowRoot.childNodes : []), ...node.childNodes]) walk(child);
    };
    walk(root);
    return parts.join(' ');
  };
  const COOKIE_WORDS = /cookie|tracking technolog|similar technolog|store and\/or access information|traceur|rastreo|tracciamento/iu;
  // Its own accessible name counts too (aria-label, or the visible title aria-labelledby names): "Cookie consent".
  const nameOfRoot = root => [root.getAttribute?.('aria-label'), ...String(root.getAttribute?.('aria-labelledby') || '').split(/\s+/u).filter(Boolean)
    .map(id => (root.getRootNode?.() || document).getElementById?.(id)?.innerText)].filter(Boolean).join(' ');
  const speaks = root => COOKIE_WORDS.test((nameOfRoot(root) + ' ' + visibleText(root)).replace(/\s+/gu, ' ').slice(0, 8000)
    .replace(/\bcookies? ?(?:policy|policies|notice|statement|declaration|richtlinie|-?richtlinie|erklärung)\b/giu, ' '));
  // A consent container: never the document, its body, or a root that holds the page's own content (a shared app root): its
  // main or an article, or a top heading outside any dialog (a consent dialog may title itself with an h1).
  const DIALOG = '[role~="dialog"], [role~="alertdialog"], [aria-modal="true"], dialog';
  const dialogOf = el => { for (let node = el; node && node !== document; node = parentOf(node)) if (node.matches?.(DIALOG)) return node; return null; };
  const container = root => root !== document.documentElement && root !== document.body
    && !root.matches?.('main, [role~="main"], article') && !root.querySelector?.('main, [role~="main"], article')
    && !(root.matches?.('h1') && !dialogOf(root)) && ![...(root.querySelectorAll?.('h1') || [])].some(heading => !dialogOf(heading));
  const shownNow = el => el.getClientRects().length > 0 && getComputedStyle(el).visibility !== 'hidden';
  // Each element the popup selector matched that is a consent container and speaks of cookies itself; a wait or detect match
  // never widens it. A panel joins only when a settings press inside the popup opened it: a dialog (or a panel the rule's answer
  // waits for) shown now that was not shown when the press was let through, itself a consent container that speaks of cookies.
  // Round 10: only the rule's own panels (its popup or wait selectors); a dialog that merely names cookies is not one.
  const candidates = scope => [...new Set([...(scope.popup || []), ...(scope.waits || [])].flatMap(resolve))].slice(0, 200);
  const scopeOf = state => (state && state.scope && typeof state.scope === 'object' ? state.scope : { popup: [], waits: [] });
  const scopeRoots = () => {
    const state = held();
    const scope = scopeOf(state);
    const popups = [...new Set((scope.popup || []).flatMap(resolve))].filter(el => container(el) && speaks(el));
    const before = state && state.shownAtSettings;
    const opened = before ? candidates(scope).filter(el => !before.has(el) && !popups.some(popup => within(el, popup)) && shownNow(el)
      && container(el) && speaks(el)) : [];
    return [...popups, ...opened];
  };
  // Round 10: a link that leaves the page (another document or a new window) is never pressed; a same-page anchor is.
  // Round 11: whatever its form, where the page shows it: a javascript: address or an inline handler that sets the location,
  // opens a window or submits, or a submit button whose form goes to another page. (What no attribute shows is caught in the
  // press itself: see the navigation watch below.)
  const NAVIGATES = /\blocation\s*(?:\.\s*href\s*)?=(?!=)|\blocation\s*\.\s*(?:assign|replace)\s*\(|\bwindow\s*\.\s*open\s*\(|\.\s*(?:request)?submit\s*\(|\bnavigation\s*\.\s*navigate\s*\(/u;
  const samePage = address => { try { const to = new URL(address, document.baseURI); return to.origin === location.origin && to.pathname === location.pathname; } catch { return false; } };
  const HANDLERS = ['onclick', 'onmousedown', 'onmouseup', 'onpointerdown', 'onpointerup'];
  const leaves = el => {
    const link = el.closest?.('a[href]');
    if (link) {
      if (/^_(?!self$)/u.test(link.getAttribute('target') || '')) return true;
      const raw = String(link.getAttribute('href') || '').trim();
      if (/^javascript:/iu.test(raw)) { if (NAVIGATES.test(raw)) return true; }
      else if (raw !== '' && !raw.startsWith('#')) {
        try { if (new URL(raw, document.baseURI).href.split('#')[0] !== location.href.split('#')[0]) return true; } catch { return true; }
      }
    }
    const press = [el, el.closest?.('a, button, [role~="button"]')].filter(Boolean);
    if (press.some(node => HANDLERS.some(name => NAVIGATES.test(String(node.getAttribute?.(name) || ''))))) return true;
    const submit = el.closest?.('button, input[type="submit" i], input[type="image" i]');
    if (submit && submit.form) {
      const type = String(submit.getAttribute('type') || 'submit').toLowerCase();
      if (submit.matches('button') && (type === 'button' || type === 'reset')) return false;
      if (String(submit.getAttribute('formmethod') || submit.form.getAttribute('method') || '').toLowerCase() === 'dialog') return false;
      if (/^_(?!self$)/u.test(submit.getAttribute('formtarget') || submit.form.getAttribute('target') || '')) return true;
      // A button's formAction is its own formaction (else the page's address), never its form's: read the form's action then.
      return !samePage((submit.hasAttribute('formaction') ? submit.formAction : submit.form.action) || location.href);
    }
    return false;
  };
  // Round 11, the press itself: a navigation the page starts within a moment of a press APC let through, to another page (not
  // the same page reloaded or re-queried, not a fragment), is stopped where the browser lets it be and reported as leaving the
  // page; nothing more is pressed. The person's own navigations are never touched.
  let pressedAt = -Infinity;
  const pressing = el => { pressedAt = performance.now(); const state = held(); if (state) state.lastPressed = said(el).slice(0, 60); };
  const watch = globalThis.navigation;
  if (watch && typeof watch.addEventListener === 'function') {
    watch.addEventListener('navigate', event => {
      const state = held();
      if (!state || performance.now() - pressedAt > 1500 || event.hashChange || event.userInitiated) return;
      if (event.destination && samePage(event.destination.url)) return;
      if (event.cancelable) event.preventDefault();
      state.queue.push({ type: 'refused', how: 'leaves_page', words: state.lastPressed || '', halted: state.halted === true });
      state.halted = true;
    });
  }
  // Round 11: a close that consents. Under reject, a control the rule's own opt-in clicks (named by an id, class or attribute,
  // not by position), or, before any choice, a close control on a notice that says closing or browsing on is agreeing.
  const POSITIONAL = /:(?:nth-|first-|last-|only-)/u;
  const acceptsToo = el => (scopeOf(held()).accepts || []).some(selector => {
    if (typeof selector === 'string') return !selector.startsWith('xpath/') && alternatives(selector).some(alternative => {
      try { return !POSITIONAL.test(alternative) && el.matches(alternative); } catch { return false; }
    });
    const last = Array.isArray(selector) ? selector[selector.length - 1] : null;
    return typeof last === 'string' && !last.startsWith('xpath/') && !POSITIONAL.test(last) && resolve(selector).includes(el);
  });
  const CLOSE_NAME = /close|schlie|fermer|cerrar|chiudi|sluit|st[aä]ng/iu;
  const IMPLIED = /\b(?:by|if you|when you)\s+(?:closing|dismissing|continuing|continue|using|scrolling|navigating|browsing|clicking)\b[^.]{0,140}\b(?:agree|accept|consent|assume)|\bcontinu\w*\s+(?:to\s+)?(?:browse|browsing|use|using)\b[^.]{0,100}\b(?:agree|accept|consent)|\b(?:durch|indem|wenn)\b[^.]{0,60}\b(?:schließen|weitersurfen|fortfahren|weiter\w*)\b[^.]{0,100}\b(?:stimmen|einverstanden|akzeptieren|zustimm\w*)|\ben\s+(?:continuant|fermant|poursuivant)\b[^.]{0,120}\b(?:acceptez|consentez)/iu;
  const impliedClose = (el, roots) => [el, el.closest?.('a, button, [role~="button"]')].filter(Boolean)
    .some(node => CLOSE_NAME.test(String(node.id || '') + ' ' + String(node.getAttribute?.('class') || '') + ' '
      + String(node.getAttribute?.('aria-label') || '') + ' ' + String(node.getAttribute?.('data-action') || '')))
    && roots.some(root => within(el, root) && IMPLIED.test(visibleText(root).replace(/\s+/gu, ' ').slice(0, 8000)));
  // Round 11: where the rule names its consent sections, a press sits inside one, and the nearest block around it with words of
  // its own (not its buttons') speaks of cookies: an email, newsletter, terms or subscription block beside the banner is not it.
  const OWN_SKIP = 'button, a, input, select, textarea, [role~="button"], [role~="link"], script, style, noscript, template';
  const ownWords = node => {
    const parts = [];
    const walk = child => {
      if (parts.length > 200) return;
      if (child.nodeType === 3) { parts.push(child.data); return; }
      if (child.nodeType !== 1 || child.matches(OWN_SKIP)) return;
      if (typeof child.checkVisibility === 'function' && !child.checkVisibility({ visibilityProperty: true })) return;
      for (const next of child.childNodes) walk(next);
    };
    for (const child of node.childNodes) walk(child);
    return parts.join(' ').replace(/\s+/gu, ' ').trim();
  };
  const inSection = el => {
    const sections = scopeOf(held()).sections;
    if (!Array.isArray(sections) || sections.length === 0) return true;
    const section = sections.flatMap(resolve).find(node => within(el, node));
    if (!section) return false;
    for (let node = parentOf(el); node && node !== section; node = parentOf(node)) {
      if (!(node instanceof Element)) continue;
      const words = ownWords(node);
      if (words.replace(/[^\p{L}]/gu, '').length >= 12) return COOKIE_WORDS.test(words);
    }
    return true;
  };
  // Round 10: a control the platform names a dismiss (close-as-consent: cc-dismiss, ccc-dismiss-button …) is never pressed
  // under reject.
  const dismisses = el => [el, el.closest?.('a, button, [role~="button"]')].filter(Boolean)
    .some(node => /dismiss/iu.test(String(node.id || '') + ' ' + String(node.getAttribute?.('class') || '') + ' '
      + String(node.getAttribute?.('data-role') || '') + ' ' + String(node.getAttribute?.('data-cc') || '')));
  // Round 10, one match only: the last query autoconsent ran that returned this element; more than one of its results shown
  // inside the scope is ambiguity, never the first one.
  // A selector list (a, b) is alternatives: the click stands when one alternative that names this element names it alone.
  const shownIn = (nodes, roots) => nodes.filter(node => node instanceof Element && node.isConnected && shownNow(node) && roots.some(root => within(node, root)));
  const alternatives = selector => {
    const out = []; let depth = 0, quote = '', current = '';
    for (const char of selector) {
      if (quote) { if (char === quote) quote = ''; current += char; continue; }
      if (char === '"' || char === "'") { quote = char; current += char; continue; }
      if (char === '(' || char === '[') depth += 1;
      if (char === ')' || char === ']') depth -= 1;
      if (char === ',' && depth === 0) { out.push(current.trim()); current = ''; } else current += char;
    }
    out.push(current.trim());
    return out.filter(Boolean);
  };
  const ambiguous = (el, roots) => {
    const entry = matched.get(el);
    if (!entry || shownIn(entry.list, roots).length <= 1) return false;
    if (!entry.selector) return true;
    return !alternatives(entry.selector).some(alternative => {
      try {
        return el.matches(alternative) && shownIn([...(entry.base || document).querySelectorAll(alternative)], roots).length === 1;
      } catch { return false; }
    });
  };
  const allowed = el => {
    const state = held();
    if (!state || !state.policy || state.halted === true) return false;
    state.why = null;
    if (control(el)) return false;
    const roots = scopeRoots();
    if (!roots.some(root => within(el, root))) return false;
    // Round 11: the pressed control itself is shown (rendered, and not visibility:hidden), not only counted among shown matches.
    if (!shownNow(el)) { state.why = 'hidden'; return false; }
    if (leaves(el)) { state.why = 'leaves_page'; return false; }
    if (state.policy === 'reject' && (dismisses(el) || acceptsToo(el) || (state.chosen !== true && impliedClose(el, roots)))) { state.why = 'dismiss'; return false; }
    if (!inSection(el)) { state.why = 'not_consent'; return false; }
    if (ambiguous(el, roots)) { state.why = 'ambiguous'; return false; }
    const words = said(el);
    if (state.chosen === true && ((CLOSE_AFTER.test(words) && !AGREES.test(words)) || ACK.test(words))) return true;
    const opens = () => { state.shownAtSettings = new Set(candidates(scopeOf(state)).filter(shownNow)); return true; };
    if (state.policy === 'accept') {
      if (ACCEPT.test(words) && !REJECT.test(words)) { state.chosen = true; return true; }
      return SETTINGS.test(words) ? opens() : false;
    }
    if (REJECT.test(words)) { state.chosen = true; return true; }
    // Settings only before a choice, only toward a reject button, and only when its words name cookies, privacy or consent.
    return state.chosen !== true && SETTINGS.test(words) && ABOUT_CONSENT.test(words) ? opens() : false;
  };
  const refuse = (el, how) => {
    const state = held();
    if (!state) return;
    if (state.why) how = state.why;
    state.queue.push({ type: 'refused', how, words: said(el).slice(0, 60), halted: state.halted === true });
    state.halted = true;
  };
  // Hides (round 9): APC never applies a rule's hide or stylesheet step (autoconsent's own style element) nor an inline style it
  // sets. Before a choice it is refused and halts, as a click is; after one it is skipped (reported, not applied), and the banner
  // is read as it really is.
  const styleStep = (what, how) => {
    const state = held();
    if (!state) return;
    const words = String(what).replace(/\s+/gu, ' ').slice(0, 60);
    if (state.halted === true || state.chosen !== true) {
      state.queue.push({ type: 'refused', how, words, halted: state.halted === true });
      state.halted = true;
    } else state.queue.push({ type: 'skipped', how, words });
  };
  const textOf = Object.getOwnPropertyDescriptor(HTMLElement.prototype, 'innerText');
  Object.defineProperty(HTMLElement.prototype, 'innerText', { configurable: true, enumerable: textOf.enumerable, get: textOf.get, set(value) {
    if (this instanceof HTMLStyleElement && /^autoconsent/u.test(this.id || '')) {
      const before = String(this.textContent || ''), next = String(value);
      styleStep(next.startsWith(before) ? next.slice(before.length) : next, 'hide');
      return;
    }
    textOf.set.call(this, value);
  } });
  const styleOf = Object.getOwnPropertyDescriptor(HTMLElement.prototype, 'style');
  const owners = new WeakMap();
  if (styleOf && styleOf.get) {
    Object.defineProperty(HTMLElement.prototype, 'style', { configurable: true, enumerable: styleOf.enumerable,
      get() { const declaration = styleOf.get.call(this); owners.set(declaration, this); return declaration; }, set: styleOf.set });
  }
  const cssTextOf = Object.getOwnPropertyDescriptor(CSSStyleDeclaration.prototype, 'cssText');
  Object.defineProperty(CSSStyleDeclaration.prototype, 'cssText', { configurable: true, enumerable: cssTextOf.enumerable, get: cssTextOf.get, set(value) {
    const el = owners.get(this);
    if (el) { styleStep(value, 'style'); return; }
    cssTextOf.set.call(this, value);
  } });
  const click = HTMLElement.prototype.click;
  HTMLElement.prototype.click = function () { if (hush(() => allowed(this))) { pressing(this); return click.call(this); } refuse(this, 'click'); };
  const dispatch = EventTarget.prototype.dispatchEvent;
  EventTarget.prototype.dispatchEvent = function (event) {
    if (event && /^(?:click|mouse(?:down|up)|pointer(?:down|up)|auxclick|dblclick)$/u.test(event.type) && this instanceof Element) {
      if (!hush(() => allowed(this))) { refuse(this, event.type); return false; }
      pressing(this);
    }
    return dispatch.call(this, event);
  };
  // Corroboration (B): the scope's visible popup roots, one of them a consent container whose own visible words speak of cookies
  // or tracking (no personal-data branch; a root without cookie words is not the banner).
  globalThis.__apcAutoconsentScope = scope => hush(() => {
    const state = held();
    if (!state) return null;
    state.scope = scope;
    const shown = (scope && Array.isArray(scope.popup) ? scope.popup : []).flatMap(resolve)
      .filter(root => root.getClientRects().length > 0 && getComputedStyle(root).visibility !== 'hidden');
    return { roots: shown.length, cookies: shown.some(root => container(root) && speaks(root)) };
  });
  globalThis.__apcAutoconsentGuard = true;
`;

const installOf = bundle => `function (argument) {
  if (!globalThis.__apcAutoconsentGuard) {
${GUARD}
  }
  const queue = [];
  const keep = message => {
    if (!message || typeof message !== 'object') return;
    const kept = { type: String(message.type) };
    for (const key of ['cmp', 'result', 'id', 'isCosmetic', 'totalClicks', 'duration']) if (message[key] !== undefined) kept[key] = message[key];
    if (message.type === 'report') kept.lifecycle = message.state && message.state.lifecycle;
    queue.push(kept);
    if (queue.length > 500) queue.splice(0, queue.length - 500);
  };
  globalThis.__apcAutoconsent = { seq: argument.seq, queue, policy: argument.policy, chosen: false, halted: false, scope: [] };
  globalThis.autoconsentSendMessage = keep;
  delete globalThis.autoconsentReceiveMessage;
${bundle}
  const receive = globalThis.autoconsentReceiveMessage;
  if (typeof receive !== 'function') return false;
  globalThis.__apcAutoconsent.receive = receive;
  // Round 10: a platform rule runs only where the page carries that platform's own script (a vendor host, or its own path or
  // file name, in any script element's address); a site-bound one only on its site. Read once, here, in the same call.
  const sources = [...document.scripts].map(script => String(script.getAttribute('src') || '')).join(' ');
  const proven = rule => {
    const proof = argument.proofs && argument.proofs[rule.name];
    if (!proof) return true;
    return new RegExp(proof.script, 'iu').test(sources);
  };
  receive({ type: 'initResp', config: argument.config, rules: { autoconsent: argument.rules.filter(proven) } });
  return true;
}`;
export const AUTOCONSENT_DRAIN = `function (argument) {
  const held = globalThis.__apcAutoconsent;
  return held && held.seq === argument.seq ? held.queue.splice(0) : null;
}`;
export const AUTOCONSENT_SIGNAL = `function (argument) {
  const held = globalThis.__apcAutoconsent;
  if (!held || held.seq !== argument.seq || typeof held.receive !== 'function') return false;
  held.receive(argument.message);
  return true;
}`;
export const AUTOCONSENT_SCOPE = `function (argument) {
  const held = globalThis.__apcAutoconsent;
  if (!held || held.seq !== argument.seq || typeof globalThis.__apcAutoconsentScope !== 'function') return null;
  return globalThis.__apcAutoconsentScope(argument.selectors);
}`;
// COOKIEFRAMES (reader's remedy): a frame's look first asks the frame, with the guard alone (no bundle, nothing pressable: no
// policy, halted), whether a banner root of one of its rules is shown and speaks of cookies, as the answer itself requires before
// any press (corroboration B). No: nothing is installed.
export const AUTOCONSENT_FRAME_CHECK = `function (argument) {
  if (!globalThis.__apcAutoconsentGuard) {
${GUARD}
  }
  globalThis.__apcAutoconsent = { seq: argument.seq, queue: [], policy: null, chosen: false, halted: true, scope: [] };
  return globalThis.__apcAutoconsentScope(argument.selectors);
}`;
// When APC's answer ends, the instance's later clicks are refused: nothing lands after APC has returned.
export const AUTOCONSENT_FINISH = `function (argument) {
  const held = globalThis.__apcAutoconsent;
  if (held && held.seq === argument.seq) held.halted = true;
  return true;
}`;

let vendored = null;
// The vendored bundle, rules and crawl coverage, read once.
export function autoconsentVendored() {
  if (vendored) return vendored;
  const bundle = readFileSync(new URL('autoconsent.playwright.js', VENDOR), 'utf8');
  const coverage = JSON.parse(readFileSync(new URL('coverage.json', VENDOR), 'utf8'));
  const sites = name => Math.max(0, ...Object.values(coverage[name] ?? {}).map(region => Number(region?.sites) || 0));
  const proven = name => sites(name) >= AUTOCONSENT_PROVEN_SITES;
  const usable = JSON.parse(readFileSync(new URL('rules.json', VENDOR), 'utf8')).autoconsent
    .filter(rule => rule && !rule.cosmetic)
    .map(rule => {
      if (!evaluates(rule)) return rule;
      const { test, ...rest } = rule;
      return test !== undefined && !evaluates(rest) ? rest : null;
    })
    .filter(Boolean)
    .map(rule => ({ rule, scope: scopeOf(rule), accepts: clicksOf(rule.optIn).size > 0 && !throughFrame(rule.optIn),
      rejects: [...clicksOf(rule.optOut)].some(selector => !clicksOf(rule.optIn).has(selector)) && !throughFrame(rule.optOut),
      probes: autoconsentDetectProbes(rule) }))
    // No popup named, or named only by generic words, or by a tag or role alone: no scope. Round 9: no generated rule (auto_*, the
    // crawler's own) is admitted.
    .filter(each => each.scope !== null && specific(each.scope.popup) && popupNamed(each.scope.popup) && !/^auto_/u.test(each.rule.name));
  const generic = usable.filter(({ rule }) => !rule.runContext?.urlPattern && proven(rule.name) && PLATFORM_PROOFS[rule.name]);
  const sited = [];
  for (const each of usable.filter(({ rule }) => rule.runContext?.urlPattern)) {
    try { sited.push({ ...each, pattern: new RegExp(each.rule.runContext.urlPattern) }); } catch { /* a pattern this engine cannot read is not sent */ }
  }
  const disabled = BUILT_IN.filter(name => !BUILT_IN_ROOTS[name] || !proven(name));
  const scopes = new Map([...generic, ...sited].map(each => [each.rule.name, each.scope]));
  for (const [name, roots] of Object.entries(BUILT_IN_ROOTS)) if (!disabled.includes(name)) scopes.set(name, { popup: [...roots], waits: [] });
  for (const [name, roots] of Object.entries(FRAME_BUILT_IN_ROOTS)) scopes.set(name, { popup: [...roots], waits: [] });
  // The site rules that run in frames (their runContext says so): a frame's look picks among these by the frame's address.
  const framed = sited.filter(each => each.rule.runContext?.frame === true);
  vendored = Object.freeze({ bundle, install: installOf(bundle), generic, sited, framed, disabled, sites, scopes });
  return vendored;
}

export function autoconsentConfig() {
  return Object.freeze({ ...BASE_CONFIG, disabledCmps: [...autoconsentVendored().disabled] });
}

// Sourcepoint's own documents, by address: the bundle's own Sourcepoint-frame detection (lib/cmps/sourcepoint-frame.ts), read
// from the vendored bundle, never copied here: its notice host (with a message id), its privacy-manager host, and its message
// and manager paths with one of their keys. A bundle whose detection is not of this exact shape: no frame is Sourcepoint's.
const SOURCEPOINT_DETECT = new RegExp(String.raw`^async detectCmp\(\) \{ const url = new URL\(location\.href\); if \(url\.searchParams\.has\("message_id"\) && url\.hostname === "([a-z0-9.-]+)"\) \{ this\.ccpaNotice = true; return true; \} if \(url\.hostname === "([a-z0-9.-]+)"\) \{ this\.ccpaPopup = true; return true; \} return \(((?:url\.pathname === "[^"]+"(?: \|\| )?)+)\) && \(((?:url\.searchParams\.has\("[^"]+"\)(?: \|\| )?)+)\); \}$`, 'u');
let sourcepoint = null;
const sourcepointAddresses = () => {
  if (sourcepoint) return sourcepoint;
  const { bundle } = autoconsentVendored();
  // (The platform's name is written once in the bundle: in its own class, before its detection.)
  const at = bundle.split('"Sourcepoint-frame"').length === 2 ? bundle.indexOf('"Sourcepoint-frame"') : -1;
  const text = at < 0 ? '' : bundle.slice(bundle.indexOf('async detectCmp()', at), bundle.indexOf('async detectPopup()', at)).replace(/\s+/gu, ' ').trim();
  const found = SOURCEPOINT_DETECT.exec(text);
  const quoted = part => [...part.matchAll(/"([^"]+)"/gu)].map(each => each[1]);
  sourcepoint = Object.freeze(found ? { notice: found[1], manager: found[2], paths: quoted(found[3]), keys: quoted(found[4]) } : { none: true });
  return sourcepoint;
};
export function sourcepointFrameAddress(href) {
  const known = sourcepointAddresses();
  if (known.none) return false;
  try {
    const url = new URL(`${href ?? ''}`);
    if (url.searchParams.has('message_id') && url.hostname === known.notice) return true;
    if (url.hostname === known.manager) return true;
    return known.paths.includes(url.pathname) && known.keys.some(key => url.searchParams.has(key));
  } catch { return false; }
}

// The look for one frame (by its own address) and policy: the admitted site rules that run in frames and name the address
// (where the policy has something to click), and Sourcepoint-frame when the address is Sourcepoint's; its config runs no other
// built-in platform. Null when no frame rule names the address: the frame is never looked at.
export function autoconsentFrameLook(href, policy) {
  if (policy !== 'accept' && policy !== 'reject') return null;
  const address = `${href ?? ''}`;
  if (!/^https?:/iu.test(address)) return null;
  const fits = each => (policy === 'accept' ? each.accepts : each.rejects);
  const rules = autoconsentVendored().framed.filter(each => each.pattern.test(address) && hostNamed(each.pattern, address) && fits(each))
    .map(each => each.rule);
  const sourcepoint = sourcepointFrameAddress(address);
  if (rules.length === 0 && !sourcepoint) return null;
  const builtIns = sourcepoint ? ['Sourcepoint-frame'] : [];
  return Object.freeze({ rules, builtIns,
    config: Object.freeze({ ...BASE_CONFIG, disabledCmps: BUILT_IN.filter(name => !builtIns.includes(name)) }) });
}

// The rules for one page and policy: the proven platform rules, the rules bound to this site, each only where the policy
// has something to click (accept: an opt-in click; reject: an opt-out click its opt-in does not make).
const entriesFor = (url, policy) => {
  const { generic, sited } = autoconsentVendored();
  const href = `${url ?? ''}`;
  const fits = each => (policy === 'accept' ? each.accepts : policy === 'reject' ? each.rejects : false);
  return [...generic, ...sited.filter(each => each.pattern.test(href) && hostNamed(each.pattern, href))].filter(fits);
};
export function autoconsentRulesFor(url, policy) {
  return entriesFor(url, policy).map(each => each.rule);
}

// The look for one page and policy: every rule that would be sent and the built-in platforms that run, each with the
// selectors one of which its detection needs; the selectors to ask the page about (null when some rule names none: every rule
// is sent, as before). `narrow(found)`: the rules to send given the indexes of the selectors that matched, or null when no
// rule and no built-in platform could be detected (nothing to install).
export function autoconsentLook(url, policy) {
  const entries = entriesFor(url, policy);
  const { disabled } = autoconsentVendored();
  const builtIns = Object.keys(BUILT_IN_ROOTS).filter(name => !disabled.includes(name)).map(name => BUILT_IN_DETECT[name] ?? null);
  const rules = entries.map(each => each.rule);
  if (entries.some(each => each.probes === null) || builtIns.some(probes => probes === null)) return { rules, probes: null, narrow: () => rules };
  const probes = [...new Set([...entries.flatMap(each => each.probes), ...builtIns.flat()])];
  const narrow = found => {
    const hit = new Set(found.map(index => probes[index]));
    const matches = list => list.some(probe => hit.has(probe));
    const sent = entries.filter(each => matches(each.probes)).map(each => each.rule);
    return sent.length > 0 || builtIns.some(matches) ? sent : null;
  };
  return { rules, probes, narrow };
}

// The selectors that scope a recognized popup's clicks (its rule's popup selectors, or a built-in platform's banner root).
export function autoconsentScope(cmp) {
  return autoconsentVendored().scopes.get(`${cmp ?? ''}`) ?? null;
}

/**
 * Answer one cookie banner autoconsent recognizes, as the policy says. `read(declaration, argument, deadlineAtMs)` runs a
 * function declaration in autoconsent's own isolated world of the current document and returns its value. `allowed()` is
 * the caller's guard, asked before anything is installed and again before the answer. `look`, the same kind of reader, asks
 * the page which detection selectors match (a pure read, so APC's readers' isolated world will do; autoconsent's own world is
 * then made only when there is something to answer); `read` when not given. `frame`: a frame's look (autoconsentFrameLook),
 * chosen by the frame's address, so no presence question is asked; `read` is then the frame's own isolated world, and the
 * answer carries inFrame. `left()`: asked only when that frame's document went away after the policy's answer was signalled
 * and before autoconsent's result was read ('closed' | 'still_covered' | null, as the page now shows). Returns null when
 * nothing was pressed (no policy, no banner autoconsent knows, two popups, no popup shown in time, the guard said no, the
 * document changed), else { name, cmp, action, phrase, outcome: 'closed' | 'still_covered' | 'refused' | 'unknown',
 * via: 'autoconsent', clicks?, refused?, inFrame? }.
 */
export async function autoconsentAnswer({ read, look = null, frame = null, left = null, policy, url = '', allowed = async () => true, journal = null, deadlineAtMs,
  clock = Date.now, pause = ms => new Promise(resolve => setTimeout(resolve, ms)), signal = null,
  detectMs = 1_500, popupGraceMs = 700, ambiguityMs = 120, pollMs = 10 } = {}) {
  if ((policy !== 'accept' && policy !== 'reject') || typeof read !== 'function' || !Number.isFinite(deadlineAtMs)) return null;
  const stop = () => signal?.aborted === true || clock() >= deadlineAtMs;
  const askOf = reader => async (declaration, argument) => {
    try { return await reader(declaration, argument, deadlineAtMs); } catch { return undefined; }
  };
  const ask = askOf(read);
  if (stop()) return null;
  // One cheap question first: which selectors the rules' detection needs are on the page. None: autoconsent would detect
  // nothing, so nothing is installed and the caller's guard is not asked. Unreadable or still loading: every rule, as before.
  // A frame's look was chosen by its address: its own rules and config, no presence question.
  const scan = frame ? null : autoconsentLook(url, policy);
  let rules = frame ? frame.rules : scan.rules;
  if (scan !== null && scan.probes !== null) {
    const found = await askOf(typeof look === 'function' ? look : read)(AUTOCONSENT_PRESENT, { probes: scan.probes });
    if (Array.isArray(found) && found.every(index => Number.isSafeInteger(index))) {
      rules = scan.narrow(found);
      if (rules === null) return null;
    }
  }
  if (frame) {
    const popup = [...frame.rules.map(rule => rule.name), ...frame.builtIns].flatMap(name => autoconsentScope(name)?.popup ?? []);
    const seen = await ask(AUTOCONSENT_FRAME_CHECK, { seq: randomUUID(), selectors: { popup, waits: [] } });
    if (!seen || !(seen.roots > 0) || seen.cookies !== true) return null;
  }
  if (stop() || await allowed() !== true || stop()) return null;
  const seq = randomUUID();
  const startedAtMs = clock();
  if (await ask(autoconsentVendored().install, { seq, policy, config: frame ? frame.config : autoconsentConfig(), rules, proofs: PLATFORM_PROOFS }) !== true) return null;
  let detectedAtMs = null, foundAtMs = null, found = null, signalled = false, result = null, clicks = null, nothing = false, failed = false;
  let ambiguous = false, refused = null, unscoped = false, skipped = 0, gone = false;
  const detected = new Set();
  try {
    while (!stop()) {
      const messages = await ask(AUTOCONSENT_DRAIN, { seq });
      if (!Array.isArray(messages)) { gone = true; break; } // the document changed under it
      let answered = false;
      for (const message of messages) {
        if (message.type === 'eval') answered = await ask(AUTOCONSENT_SIGNAL, { seq, message: { type: 'evalResp', id: message.id, result: false } }) === true || answered;
        else if (message.type === 'cmpDetected') { detected.add(`${message.cmp ?? ''}`); if (detectedAtMs === null) detectedAtMs = clock(); }
        else if (message.type === 'popupFound') {
          const cmp = `${message.cmp ?? ''}`.slice(0, 80);
          if (found === null) { found = cmp; foundAtMs = clock(); } else if (cmp !== found && !signalled) ambiguous = true;
        } else if (message.type === 'autoconsentError' && !signalled) ambiguous = true;
        else if (message.type === 'refused' && refused === null) refused = `${message.words ?? ''}`;
        else if (message.type === 'skipped') skipped += 1;
        else if (message.type === 'optOutResult' || message.type === 'optInResult') result = message.result === true;
        else if (message.type === 'autoconsentDone' && Number.isSafeInteger(message.totalClicks)) clicks = message.totalClicks;
        else if (message.type === 'report' && message.lifecycle === 'nothingDetected') nothing = true;
        else if (message.type === 'report' && /Failed$/u.test(`${message.lifecycle ?? ''}`)) failed = true;
      }
      if (!signalled && detected.size > 1) ambiguous = true; // two platforms matched on one page
      if (ambiguous) break;
      if (found !== null && !signalled) {
        if (clock() - foundAtMs < ambiguityMs) { await pause(pollMs); continue; } // a second popup at once is ambiguity
        // B: the popup must be visible in its scope, and its own words must speak of cookies or tracking.
        const selectors = autoconsentScope(found);
        const seen = selectors ? await ask(AUTOCONSENT_SCOPE, { seq, selectors }) : null;
        if (!seen || !(seen.roots > 0) || seen.cookies !== true) { unscoped = true; break; }
        if (stop() || await allowed() !== true) break;
        signalled = await ask(AUTOCONSENT_SIGNAL, { seq, message: { type: policy === 'accept' ? 'optIn' : 'optOut' } }) === true;
        if (!signalled) break;
        continue;
      }
      if (signalled && (result !== null || failed || refused !== null)) break;
      if (!signalled && (nothing || (detectedAtMs !== null ? clock() - detectedAtMs > popupGraceMs : clock() - startedAtMs > detectMs))) break;
      if (!answered) await pause(pollMs); // (an answered eval is read back at once)
    }
  } finally {
    // Nothing of this instance lands after APC's answer has ended.
    await ask(AUTOCONSENT_FINISH, { seq });
  }
  if (!signalled) return null;
  let outcome = refused !== null ? 'refused' : result === true ? 'closed' : result === false || failed ? 'still_covered' : 'unknown';
  // A frame whose document went away after the answer (its page removed it on the choice) took autoconsent's result with it:
  // the page says whether a consent frame is still shown.
  if (outcome === 'unknown' && gone && typeof left === 'function') {
    const now = await Promise.resolve().then(left).catch(() => null);
    if (now === 'closed' || now === 'still_covered') outcome = now;
  }
  // A hide APC skipped: autoconsent's "done" does not say the banner is gone, so the page says whether its popup is still shown.
  if (outcome === 'closed' && skipped > 0) {
    const selectors = autoconsentScope(found);
    const left = selectors ? await ask(AUTOCONSENT_SCOPE, { seq, selectors }) : null;
    if (!left || left.roots > 0) outcome = 'still_covered';
  }
  const action = policy === 'accept' ? 'accepted' : 'rejected';
  const extra = { ...(clicks !== null ? { clicks } : {}), ...(refused !== null ? { refused } : {}), ...(skipped > 0 ? { skippedHides: skipped } : {}),
    ...(frame ? { inFrame: true } : {}) };
  const answer = { name: found, cmp: found, action, phrase: found, outcome, via: 'autoconsent', ...extra };
  try { await journal?.('overlay_closed', { name: found, kind: 'consent', phrase: found, policy, action, outcome, via: 'autoconsent', ...extra }); }
  catch { /* a journal that cannot be written changes nothing */ }
  return answer;
}
