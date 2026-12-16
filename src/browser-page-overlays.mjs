// Evidence in view, and the layers in its way (2026-09-27).
//
// An agent often had the answer — read by find, read or extract — while the
// page never showed it: the words sat below the fold, or a dialog stood over
// them. A person checking the work, or a judge that looks at the screen, saw
// something else. And layers the page puts over itself (a newsletter offer, a
// cookie or consent dialog, an "ad blocker detected" wall) stopped work.
//
// What this module does, generically (a class of layer, never a site):
//   - overlaysInDocument: one look at the layers over the page — a dialog the
//     page says is one (role dialog, aria-modal, an open <dialog>), anything
//     fixed or sticky the pointer meets across the view, a consent tool by its
//     marks — each only where page content lies beneath it (a fixed shell that
//     holds the page, or a background under it, is the page). Each with its
//     name, its kind (consent, newsletter, adblock, dialog), whether it blocks
//     the page (it says so, it takes most of what the pointer meets, it holds
//     the page's scroll still, a backdrop stands under it) or is a bar at an
//     edge, and the one control of its own that closes it. With `words`: where
//     those words are against the view — inside every box that clips them —
//     and what the pointer meets over them. With `screen`: the words a person
//     sees now (secrets masked, covered words left out). With `probe`: whether
//     a layer still stands where it stood. With `verify`: whether a point
//     still holds the control that was measured there.
//   - showEvidence: the words brought into view by trusted wheel input
//     (measured, bounded; a panel inside a panel too), moved out from under a
//     bar, and checked uncovered — `shown` only when a person would see them.
//   - closeOverlays: a layer closed as a person closes it — its own close,
//     dismiss or bypass control (an ad-blocker wall's Continue is no close);
//     else Escape; else a press on its backdrop only where the backdrop itself
//     says it closes the dialog. A consent dialog is answered with its
//     privacy-preserving choice (reject, necessary only) or its close — never
//     accept, and never a close its words say agrees. A press is made only on
//     a point two looks agree on, checked again under the pointer; closed only
//     when the place the layer stood shows the page again.
//
// Every read runs in the caller's isolated reader (readDocument: the runtime's
// #pageRead), never the page's own world; every act is the driver's mouse or
// keyboard. Nothing is drawn into the page.
import { pageFunctionOfText } from './page-function-text.mjs';
import { finishLineAgrees } from './finish-line-meaning.mjs';
import { composeSecretPageFunction } from './browser-kernel-surface-model.mjs';
import { taskRefTools } from './browser-page-taskrefs.mjs';
import { currentOp } from './apc-op-bounds.mjs';
import { fenceInput, inputFence, INPUT_BLOCKED_MESSAGE } from './apc-input-fence.mjs';
import { noteEvidenceLook, noteEvidenceCards, evidenceCardsAsked } from './apc-receipt-marks.mjs';
import { evidenceFrame, LOWER_PART as FRAME_LOWER_PART } from './pure/evidence-frame.mjs';
import { restingView, restingNeed } from './pure/resting-view.mjs';
import { taskRangeLines } from './pure/task-range-options.mjs';
import { tiedPlace } from './pure/counted-edge.mjs';
import { WINDOW_GROW_SCREENS } from './pure/window-grow.mjs';
import { placeChoice, valuePlace } from './pure/value-place.mjs';
import { classifyWallText } from './browser-kernel-wall-vocabulary.mjs';

const frozen = value => Object.freeze(value);

// FINISHNEXT31 aggregate: Node-only provenance; public evidence keeps its
// exact fields. A composite is complete only when every retained part says so.
const EVIDENCE_COMPLETE = Symbol.for('apc.evidenceComplete');
const EVIDENCE_PARTS = Symbol.for('apc.evidenceParts');
const FINISH_MISSING_READ = Symbol.for('apc.finishMissingRead');
export function markFinishMissingRead(value, status, cut) {
  if (Object.isFrozen(value)) {
    const descriptors = Object.getOwnPropertyDescriptors(value);
    delete descriptors[FINISH_MISSING_READ];
    value = Object.create(Object.getPrototypeOf(value), descriptors);
  }
  Object.defineProperty(value, FINISH_MISSING_READ, { value: Object.freeze(cut ? { status, cut } : { status }) });
  return value;
}
// LOOKNOPAUSE: an op whose several-value look has reached its stability loop once.
const LOOK_LOOPED = Symbol.for('apc.lookLooped');
const completeEvidencePart = part =>
    (part?.[EVIDENCE_COMPLETE] ?? part?.complete) === true
    && part?.unknown !== true && !part?.cut && part?.truncated !== true;
function freezeEvidenceParts(value, parts, answers = []) {
  const complete = parts.length > 0 && parts.every(completeEvidencePart);
  Object.defineProperty(value, EVIDENCE_COMPLETE, { value: complete, enumerable: false });
  if (answers.length) Object.defineProperty(value, EVIDENCE_PARTS, {
    value: frozen(answers.map(([key, part]) => frozen([key, completeEvidencePart(part) && part?.evidence?.found === true
      && (!key.startsWith('text:') || finishLineAgrees(key.slice(5), part.evidence.line))]))),
    enumerable: false,
  });
  return frozen(value);
}
async function withinEvidenceParts(parts, ...args) {
  const part = await within(...args);
  parts.push(part);
  return part;
}
// FINISHNEXT31 aggregate end.

export class PageOverlayError extends Error {
  constructor(code, message) {
    super(message);
    this.name = 'PageOverlayError';
    this.code = code;
  }
}
const fail = (code, message) => { throw new PageOverlayError(code, message); };

function within(promise, ms, fallback = null) {
  let timer = null;
  const settled = Promise.resolve(promise).catch(() => fallback);
  return Promise.race([settled, new Promise(resolve => {
    timer = setTimeout(() => resolve(fallback), Math.max(1, ms));
    timer.unref?.();
  })]).finally(() => clearTimeout(timer));
}

const pause = ms => new Promise(resolve => setTimeout(resolve, ms));

// An act whose op ended (its deadline, its client gone: `input.signal`)
// delivers no more input — no pointer move, press, key or turn of the wheel
// after it — and its waits end with it (next3's merge with the op bounds).
const ended = input => input?.signal?.aborted === true;

// EVIDENCESPAN (0.10.4): `also`, for each of a look's words that stand in a finish value's place as a part of it, the
// rest of that value (src/pure/value-span.mjs; at most three pieces each). Null when no word has any: the look is then
// exactly the one it was.
function alsoOf(given, count) {
  if (!Array.isArray(given)) return null;
  const also = Array.from({ length: count }, (_, index) => (Array.isArray(given[index])
    ? given[index].filter(words => typeof words === 'string' && words.trim().length > 0).slice(0, 3).map(words => words.trim().slice(0, 200)) : []));
  return also.some(list => list.length > 0) ? also : null;
}

function deadlineOf(input, fallbackMs) {
  const now = Date.now();
  if (input.deadlineAtMs === undefined) return now + fallbackMs;
  if (!Number.isSafeInteger(input.deadlineAtMs) || input.deadlineAtMs <= now || input.deadlineAtMs - now > 60_000) {
    fail('page_overlay_input_invalid', 'deadline is invalid');
  }
  return input.deadlineAtMs;
}

/**
 * The words that decide what a layer is and which of its controls closes it.
 * Self-contained: serialized into the page function, and used as is here.
 *   adBlock(text)      — the words say an ad blocker was seen
 *   kind(words, marks) — 'adblock' | 'consent' | 'newsletter' | 'dialog'
 *   implied(text)      — what the layer's words say closing or going on means:
 *                        { onClose, onContinue } (agreeing, attesting)
 *   cancelActs(text)   — "Cancel" there is the act (cancelling an order), not a close
 *   closeRank(words, context) — lower is better; null: never press it
 *   destructive(text)  — the layer asks for an act that cannot be undone
 *   closeMarked(marks) — a class, id or data name that says "close" or "dismiss"
 *   chatLike(words)    — a chat or help window's words
 */
export function overlayRulesSource() {
  const norm = value => `${value ?? ''}`.normalize('NFKC').replace(/[\s ]+/gu, ' ').trim().toLowerCase();
  // A control's words without the marks around them ("× Close", "No thanks →").
  const bare = value => norm(value).replace(/^[×✕✖✗╳✘⨯›»→←‹«\s]+(?=\S)/u, '').replace(/[\s.!›»→←‹«]+$/u, '').replace(/\s[×✕✖✗╳✘⨯]$/u, '');
  const AD_BLOCK = /\bad[\s-]?block(?:er|ers|ing|plus)?\b|\bcontent[\s-]?blockers?\b|\b(?:disable|turn off|pause|deactivate|switch off)\s+(?:your\s+|the\s+|any\s+)?(?:ad|content)[\s-]?block|\b(?:white|allow)[\s-]?list\s+(?:us|our\s+(?:site|website|domain)|this\s+(?:site|website|domain))\b|\bwerbe[\s-]?blocker|\bbloqueur\s+de\s+pub|\bbloqueador\s+de\s+anuncios|\bblocco\s+(?:degli\s+)?annunci/u;
  const CONSENT_WORDS = /\b(?:cookies?|consent|gdpr|ccpa|tracking technolog(?:y|ies)|personali[sz]ed (?:ads|advertising|content)|legitimate interests?|privacy (?:choices|preferences|settings|center|centre)|we value your privacy|store and\/or access information)\b/u;
  const NEWSLETTER_WORDS = /\b(?:newsletters?|subscribe|sign ?up (?:for|to)|join (?:our|the) (?:mailing |email )?list|mailing list|email list|get \d+ ?% off|\d+ ?% off (?:your|on)|exclusive (?:offers|deals|discounts)|(?:straight|delivered) to your inbox|enter your email)\b/u;
  // Pressed for any layer: closing words, an icon's cross.
  const CLOSE = /^(?:[×✕✖✗╳✘⨯x]|close(?: (?:this|the))?(?: (?:dialog|modal|window|pop-?up|overlay|banner|message|notice|notification|announcement|alert|ad|advert(?:isement)?|box|panel|form|offer|promo(?:tion)?|newsletter(?: (?:sign-?up|form|pop-?up))?|survey|prompt|sheet|drawer|layer|lightbox))?|dismiss(?: (?:this|the))?(?: [a-z-]+){0,2}|hide(?: (?:this|the))?(?: (?:message|banner|notice|notification|announcement|alert))?)$/u;
  // Declining what a layer offers.
  const DECLINE = /^(?:no,? thanks?(?:[,.!:;—–-]? .{0,60})?|no,? thank you(?:[,.!:;—–-]? .{0,60})?|not now|not right now|maybe later|later|ask me later|remind me later|skip(?: (?:for now|this|it))?|not interested|i'?m not interested|no,? i'?m (?:good|fine|ok)|no,? (?:i|we) (?:don'?t|do not) (?:want|need)(?: .{0,40})?|stay (?:on|with) (?:this|the) (?:page|site)|return to (?:the )?(?:site|page|article)|back to (?:the )?(?:site|page|article)|close and continue|cancel)$/u;
  // Going on past a layer that only informs or offers.
  const CONTINUE = /^(?:continue(?: (?:reading|browsing|to (?:the )?(?:site|website|page|article|content|story)|without (?:disabling|subscribing|signing up|an account|joining)(?: .{0,30})?|anyway))?|got it|ok|okay|i understand|understood)$/u;
  // A consent dialog's privacy-preserving answer.
  const PRIVACY = /^(?:reject(?: all)?(?: (?:non-?essential|optional|additional|unnecessary|marketing))?(?: cookies)?|decline(?: all)?(?: (?:non-?essential|optional|additional))?(?: cookies)?|refuse(?: all)?(?: cookies)?|deny(?: all)?(?: cookies)?|disagree(?: and close)?|i (?:do not|don'?t) (?:accept|agree)|(?:do not|don'?t) (?:accept|agree|consent)|(?:use |allow |accept |only allow |continue with )?(?:only )?(?:the )?(?:strictly )?(?:necessary|essential|required)(?: cookies)?(?: only)?|(?:use|allow|accept) (?:only )?(?:strictly )?(?:necessary|essential|required) (?:cookies )?only|continue without (?:accepting|agreeing|consent(?:ing)?|cookies)(?: .{0,20})?|no,? thanks?)$/u;
  // Never pressed to close anything: it agrees, joins, buys, sends or undoes.
  const NEVER = /^(?:(?:i )?(?:accept|agree|allow|consent)\b|yes\b|subscribe|sign ?(?:me )?up|sign ?in|log ?in|register|join\b|buy|order|pay\b|purchase|check ?out|add to|delete|remove|confirm|submit|send|download|install|enable|disable|turn (?:off|on)|(?:white|allow)[\s-]?list|i'?ve disabled|i have disabled|upgrade|start|try\b|get\b|claim|save|apply|book|reserve|continue with\b)/u;
  const DESTRUCTIVE = /\b(?:delete|remove|erase|discard|unsubscribe|cancel (?:my |your |the )?(?:order|subscription|account|booking|reservation|membership)|pay|purchase|buy|place (?:the |your )?order|submit|transfer|confirm)\b/u;
  // What a layer's words say closing it or going on means: agreeing (to
  // cookies, terms) or attesting (an age, a condition). A sentence (or a
  // line) says so only where closing (or going on) is its condition or its
  // means — "by closing", "if you close", "closing this … means", "close …
  // to accept", "en fermant", "si vous fermez", "fermer … vaut", "al
  // cerrar", "durch das Schließen", "wenn Sie … schließen" — and it agrees
  // there, no agreeing word of it negated ("without accepting", "does not
  // mean", "sans accepter", "ne vaut pas", "sin aceptar", "ohne
  // zuzustimmen"). Both words in one sentence are not enough: "accept
  // cookies or close this banner without accepting" is an ordinary close.
  const WORDS = {
    close: ['close', 'closes', 'closing', 'closed', 'dismiss', 'dismisses', 'dismissing', 'fermer', 'fermant', 'fermez', 'fermeture',
      'cerrar', 'cerrando', 'cierra', 'cierre', 'cierras', 'schließen', 'schliessen', 'schließt', 'schliesst', 'wegklicken'],
    go: ['continue', 'continues', 'continuing', 'use', 'using', 'stay', 'staying', 'browse', 'browsing', 'scroll', 'scrolling', 'proceed',
      'proceeding', 'enter', 'entering', 'remain', 'remaining', 'visit', 'visiting', 'navigating', 'continuer', 'continuant', 'poursuivant',
      'poursuivre', 'poursuivez', 'continuez', 'navigation', 'utilisant', 'continuar', 'continuando', 'seguir', 'navegando', 'navegar', 'usando',
      'fortfahren', 'fortsetzen', 'weitersurfen', 'weiternutzen', 'nutzung', 'weiter', 'besuch'],
    agree: ['agree', 'agrees', 'agreeing', 'agreement', 'accept', 'accepts', 'accepted', 'accepting', 'acceptance', 'consent', 'consents',
      'consenting', 'acknowledge', 'confirm', 'assume', 'assumed', 'deem', 'deemed', 'happy', 'mean', 'means', 'implies', 'implied',
      'constitutes', 'indicates', 'signifies', 'acceptez', 'accepte', 'accepter', 'acceptant', 'acceptation', 'consentez', 'consentir',
      'consentement', 'vaut', 'acepta', 'aceptas', 'aceptar', 'aceptando', 'aceptación', 'consientes', 'consiente', 'consentimiento',
      'implica', 'supone', 'zustimmen', 'zuzustimmen', 'stimmen', 'stimmst', 'zustimmung', 'akzeptieren', 'akzeptiert', 'akzeptierst',
      'einverstanden', 'einwilligung', 'gilt'],
  };
  // What makes closing a condition or a means: a word shortly before it
  // ("by", "if you", "en", "si vous", "al", "durch das", "wenn Sie dieses
  // Banner"), or closing as the sentence's subject ("Closing this…", "Fermer
  // ce bandeau…", "La fermeture…", "Das Schließen…", "Your continued use…").
  const CONDITION = new Set(['by', 'if', 'when', 'whenever', 'once', 'upon', 'after', 'en', 'si', 'lorsque', 'quand', 'dès', 'al',
    'cuando', 'durch', 'mit', 'wenn', 'sobald', 'beim', 'indem', 'falls']);
  const SUBJECT = new Set(['fermer', 'fermeture', 'continuer', 'poursuivre', 'navigation', 'cerrar', 'cierre', 'continuar', 'seguir',
    'navegar', 'nutzung']);
  const LEADING = new Set(['the', 'your', 'continued', 'further', 'la', 'le', 'votre', 'el', 'su', 'das', 'die', 'der', 'ihre', 'weitere']);
  const PURPOSE = new Set(['to', 'pour', 'para', 'um']);
  const NEGATION = new Set(['not', 'no', 'never', 'without', 'nor', 'neither', 'sans', 'pas', 'jamais', 'aucun', 'aucune', 'ni', 'sin',
    'nunca', 'ohne', 'nicht', 'kein', 'keine', 'keinen', 'weder']);
  const sentencesOf = said => said.split(/[.;!?\n]+/u).map(sentence => sentence.trim()).filter(Boolean);
  const tokensOf = sentence => sentence.replace(/n['’]t\b/gu, ' not').split(/[^\p{L}\p{N}]+/u).filter(Boolean);
  const saysAgreeing = (said, first) => sentencesOf(said).some(sentence => {
    const tokens = tokensOf(sentence);
    const agreeing = tokens.map((token, index) => (WORDS.agree.includes(token) ? index : -1)).filter(index => index >= 0);
    if (agreeing.length === 0) return false;
    // Any agreeing word negated just before it: the sentence agrees to nothing.
    if (agreeing.some(index => tokens.slice(Math.max(0, index - 3), index).some(token => NEGATION.has(token)))) return false;
    return tokens.some((token, index) => {
      if (!WORDS[first].includes(token)) return false;
      if (tokens.slice(Math.max(0, index - 4), index).some(before => CONDITION.has(before))) return true;
      const leading = tokens.slice(0, index);
      if (leading.length <= 2 && leading.every(before => LEADING.has(before))
        && (/ing$/u.test(token) || SUBJECT.has(token) || leading.length > 0)) return true;
      // "Close this banner to accept": closing is how one agrees. (Never for
      // going on: "use the buttons to accept or reject" says nothing of it.)
      return first === 'close' && agreeing.some(at => at > index && PURPOSE.has(tokens[at - 1]));
    });
  });
  const ON_CLOSE = { test: said => saysAgreeing(said, 'close') };
  const ON_CONTINUE = { test: said => saysAgreeing(said, 'go') };
  const ATTEST = /\b(?:confirm|certify|declare|verify) (?:that )?(?:you|i) (?:are|am|'re|'m|have|meet)\b|\b(?:you|i) (?:are|am|must be) (?:over |at least |aged? )?\d{2}\b|\b\d{2}\s?\+|\bof legal (?:drinking |smoking |gambling )?age\b|\bage verification\b/u;
  const CANCEL_ACT = /\bcancel(?:l?ing|l?ation)?\b(?:\s+(?:my|your|the|this|that|an?|of|for|#?\S*\d\S*))*\s+(?:order|subscription|booking|reservation|membership|account|plan|appointment|payment|trip|flight|ticket|transfer|registration|policy|delivery|shipment)s?\b/u;
  const CHAT = /\b(?:chat|live chat|chat with us|message us|send us a message|we'?re (?:online|here to help)|how can (?:we|i) help|ask (?:a question|us)|virtual assistant|support team)\b/u;
  const adBlock = text => AD_BLOCK.test(norm(text));
  // A wall, not a mention: it says the blocker was seen, or asks for it to go.
  const ASKS = /\b(?:detected|we (?:noticed|see|detected)|you(?:'re| are) using|looks like you|seems? (?:like )?you|disable|turn (?:it |them |that )?off|pause|deactivate|switch off|whitelist|allowlist|allow ads|support us|please)\b/u;
  const adBlockWall = text => AD_BLOCK.test(norm(text)) && ASKS.test(norm(text));
  // OWNER-APPROVED EXCEPTION (2026-09-27), the one place a vendor is named:
  // the most common consent platforms. A hint only — it corroborates a layer
  // whose own words already speak of privacy or data ("privacy", "partners",
  // "purposes"), and is never the sole reason a layer is called a consent
  // tool, nor a reason to press anything (a press needs a control whose own
  // words say reject, necessary only or close, past every guard).
  const CONSENT_PLATFORM_HINTS = ['onetrust', 'cookiebot', 'didomi', 'usercentrics', 'trustarc', 'quantcast'];
  const WEAK_CONSENT_WORDS = /\b(?:privacy|personal data|your data|data protection|partners|vendors|purposes|tracking|storage|preferences)\b/u;
  const platformHinted = marks => CONSENT_PLATFORM_HINTS.some(name => norm(marks).includes(name));
  // What recognized a layer as a consent tool: its own words ('words'), or
  // weaker words of its own corroborated by a platform's name
  // ('words+platform'); null when it is none.
  const consentBasis = (words, marks = '') => {
    const said = norm(words);
    if (CONSENT_WORDS.test(said)) return 'words';
    if (WEAK_CONSENT_WORDS.test(said) && platformHinted(marks)) return 'words+platform';
    return null;
  };
  // What a layer is, by its own words (a platform's name only corroborates).
  const kind = (words, marks = '') => {
    const said = norm(words);
    if (AD_BLOCK.test(said)) return 'adblock';
    if (consentBasis(said, marks) !== null) return 'consent';
    if (NEWSLETTER_WORDS.test(said)) return 'newsletter';
    return 'dialog';
  };
  const implied = text => {
    // Line breaks kept: a button's words on a line of their own are never
    // read into a sentence beside them.
    const said = `${text ?? ''}`.normalize('NFKC').toLowerCase().replace(/[ \t\u00a0]+/gu, ' ');
    return { onClose: ON_CLOSE.test(said), onContinue: ON_CONTINUE.test(said) || ATTEST.test(said.replace(/\s+/gu, ' ')) };
  };
  const cancelActs = text => CANCEL_ACT.test(norm(text));
  const closeRank = (words, { kind: layer = 'dialog', closeMark = false, submits = false, ownForm = false, navigates = false, sole = false,
    destructive = false, agreesOnClose = false, agreesOnContinue = false, cancelIsAct = false } = {}) => {
    // A control that leaves the page is never pressed, whatever it says.
    if (navigates) return null;
    const said = bare(words);
    const symbol = said === '' || /^[×✕✖✗╳✘⨯]$/u.test(said);
    const closes = CLOSE.test(said) || (closeMark && symbol);
    // One that sends its form is pressed only where the form is a consent
    // layer's own and the control's own words reject, keep only what is
    // necessary, or close — never one that accepts, subscribes, orders or
    // sends, nor a form of any other layer or of the page around it.
    if (submits && !(layer === 'consent' && ownForm && (PRIVACY.test(said) || closes))) return null;
    if (layer === 'consent') {
      if (PRIVACY.test(said)) return 0;
      if (agreesOnClose) return null;
      // Closed without a choice: nothing is agreed to.
      return closes ? 3 : null;
    }
    // A bypass may mention disabling in the negative; instructions may not.
    const bypass = /^(?:continue (?:without\b.{0,60}|to (?:the )?(?:site|website|page|article|content))|i['’]?ll take the risk)$/u.test(said);
    if (!bypass && /\b(?:how to|instructions?|learn more|disabl(?:e|ing)|whitelist|allow ads)\b/u.test(said)) return null;
    if (NEVER.test(said)) return null;
    if (closes) return agreesOnClose ? null : 1;
    if (bypass) return agreesOnContinue ? null : (layer === 'adblock' ? 2 : 4);
    if (DECLINE.test(said)) return said === 'cancel' && cancelIsAct ? null : 2;
    // A wall's generic Continue commonly opens instructions, not the page.
    if (layer === 'adblock') return null;
    if (CONTINUE.test(said) && !agreesOnContinue && (layer === 'newsletter' || layer === 'adblock' || (sole && !destructive))) return 4;
    return null;
  };
  // Opt-in policy for one command's consent recovery. The ordinary dismiss
  // vocabulary above remains unchanged. Accept-all is considered only after
  // the scanner has established modality and exhausted every safer close.
  const automaticConsentRank = (words, context = {}) => {
    const ordinary = closeRank(words, context);
    if (context.kind !== 'consent') return null;
    if (ordinary !== null) return ordinary;
    if (context.navigates || (context.submits && !context.ownForm)) return null;
    const said = bare(words);
    if (context.consentPanel === true) {
      // Saving is a privacy answer only when its own words explicitly decline.
      if (/^save without (?:accepting(?: cookies)?|consent(?:ing)?)$/u.test(said)) return 0;
      return null; // No second settings transition or accept escalation.
    }
    if (/^(?:(?:manage|customi[sz]e|adjust)(?: (?:cookie|consent|privacy))?(?: (?:preferences|settings|choices|options|cookies))?|(?:cookie|consent|privacy) (?:preferences|settings|choices|options)|preferences|settings)$/u.test(said)) return 1;
    if (context.modal === true && context.sole === true && /^accept all(?: cookies)?$/u.test(said)) return 9;
    return null;
  };
  const destructive = text => DESTRUCTIVE.test(norm(text));
  // Whole words in a class, an id or a data name: "close-btn", "modal_dismiss" —
  // never "enclosed" or "closed-captions".
  const closeMarked = marks => /(?:^|[\s_-])(?:close|dismiss)(?:$|[\s_-])|(?:^|[\s_-])(?:btn|button|icon)[-_]?(?:close|dismiss)(?:$|[\s_-])/u.test(norm(marks));
  const chatLike = words => CHAT.test(norm(words));
  return { adBlock, adBlockWall, kind, consentBasis, implied, cancelActs, closeRank, automaticConsentRank, destructive, closeMarked, chatLike, bare };
}

export const overlayRules = overlayRulesSource();

// LIGHTBOX32 (FC-0268): the words dismiss adds for a layer drawn in a frame that did
// not answer, and what holds them back: the layer's kind, the wall words and captcha
// mark over its words and its frame's name and address, the wall read, and a wall or a
// password in what describe finds (its wall needs no absence of forms, so the two reads
// can differ: either one holds it back). Pure: reads only what it is given. Words,
// never an authorization.
export const UNREAD_FRAME_NEXT = 'navigating to this same address may clear it; anything unsaved on this page is lost';
export function overlayHintHeld(layer) {
  const words = [layer.name, layer.says, ...(layer.frames ?? []).map(frame => frame.said)].filter(Boolean).join(' ');
  return layer.agreesOnClose === true || ['consent', 'adblock'].includes(layer.kind) || ['consent', 'adblock'].includes(overlayRules.kind(words))
    || classifyWallText(words, { requireNoForm: false }).kind !== null || /captcha/iu.test(words);
}
export const overlaySurfaceClear = surface => surface?.walled === false && !surface.kind && !surface.demand && !surface.hardBlock
  && !surface.unreadable && !surface.error;
export const overlayLookClear = look => Array.isArray(look?.fields) && !look.wall
  && !look.fields.some(field => field.sensitiveKind === 'password');

/**
 * One look at the page's layers (page-side, isolated world). Options:
 * `words` — where these words are against the view and what covers them;
 * `screen` — the words a person sees now (≤ `limit` characters);
 * `probe` — {box, points}: whether a layer still stands over a place;
 * `verify` — {x, y, words} or {x, y, backdrop: true}: what a point holds now;
 * `light` — where things stand only (a scroll's settling);
 * `budgetMs` — the look's time (default 250 ms).
 */
function overlaysInDocumentSource(options) {
  const input = options !== null && typeof options === 'object' ? { ...options } : {};
  // One synchronous isolated evaluation: page scripts cannot run between
  // these measurements. Reuse the single-ref geometry/coverage reader and
  // capture the screen in this same evaluation, without any page-world code.
  // (FINISHBUDGET, 17 Oct 2026: what every look of one batch finds the same —
  // the layers over the page, the boxes stacked over it, the styles, what the
  // pointer meets at a point — is found once (`shared`, this evaluation's
  // only): on a demo-heavy page each look took 0.5–1 s, nine tenths of it
  // the page's layers measured again for every value.)
  if (Array.isArray(input.refs)) {
    // composeSecretPageFunction names the serialized function overlaysInDocument.
    const shared = {};
    const rows = input.refs.slice(0, 5).map((ref, index) => ({ ref,
      look: overlaysInDocument({ ref, screen: input.screen === true && index === input.refs.length - 1, shared }) }));
    return { rows };
  }
  // Several answers' words in one evaluation, each looked at as one (the
  // same reader, the same checks), the screen with the last. With `batchMs`,
  // the first look always begins, and each after it only when — as the
  // slowest look after the first went (the first finds what the batch's
  // looks share; the second is guessed at an eighth of it: on a measured
  // heavy page nine tenths of a lone look was that shared work) — it and,
  // the screen asked, the screen's own walk after it (it stops 400 ms past
  // its look's own 250 ms) would still end inside that time: the rest answer
  // unlooked, and the screen is taken with the last looked at. With `row`,
  // each found value's row in a holder that turns sideways.
  if (Array.isArray(input.texts)) {
    const begun = Date.now();
    const budget = Number.isSafeInteger(input.batchMs) && input.batchMs > 0 ? input.batchMs : null;
    const texts = input.texts.slice(0, 10);
    const framing = Number.isFinite(input.framedFrom) ? { framedFrom: input.framedFrom } : {};
    const shared = {};
    const rows = [];
    const screenWalk = input.screen === true ? 700 : 0;
    let first = 0, slowest = 0;
    for (const [index, words] of texts.entries()) {
      const guess = index === 1 ? first / 8 : slowest;
      if (budget !== null && index > 0 && Date.now() - begun + guess + screenWalk >= budget) {
        rows.push({ words, look: null, ...(input.finishMissingRead === true ? { cutForTime: true } : {}) });
        continue;
      }
      const lookBegun = Date.now();
      // (Each value with the values beside it in the finish, by its own place in `texts`: FINISHPLACE.)
      rows.push({ words, look: overlaysInDocument({ words, screen: input.screen === true && index === texts.length - 1,
        ...(input.finishMissingRead === true ? { finishMissingRead: true } : {}),
        ...(input.place === true ? { place: true } : {}), ...(Array.isArray(input.near?.[index]) ? { near: input.near[index] } : {}),
        ...(input.row === true ? { row: true } : {}), ...(input.whole === true && index === 0 ? { whole: true } : {}),
        ...(input.card === true ? { card: true } : {}),
        ...(Array.isArray(input.also?.[index]) && input.also[index].length > 0 ? { also: input.also[index] } : {}),
        ...(input.tied !== null && typeof input.tied === 'object' && input.tied.at === index ? { tied: input.tied } : {}), ...framing, shared }) });
      if (index === 0) first = Date.now() - lookBegun;
      else slowest = Math.max(slowest, Date.now() - lookBegun);
    }
    if (input.screen === true && rows[rows.length - 1].look === null) {
      const last = [...rows].reverse().find(row => row.look !== null);
      const seen = overlaysInDocument({ screen: true, ...framing, shared });
      if (last && typeof seen?.screen === 'string') {
        last.look = { ...last.look, screen: seen.screen, ...(seen.screenFramed !== undefined ? { screenFramed: seen.screenFramed } : {}) };
      }
    }
    // (FINISHVIEW a: the held controls' places, in this same evaluation as the values': one read.)
    // (CONDLINE: `lines.values`, how many of the texts are the answer's own values: the page's lines near them, in this evaluation.)
    const linesNear = input.lines !== null && typeof input.lines === 'object' && Number.isSafeInteger(input.lines.values) && input.lines.values > 0
      ? { lines: { entries: input.lines.entries, near: rows.slice(0, input.lines.values).map(row => row.look?.evidence)
        .filter(evidence => evidence?.found === true && Number.isFinite(evidence.top) && Number.isFinite(evidence.bottom))
        .map(evidence => ({ top: evidence.top, bottom: evidence.bottom })) } } : {};
    const heldRead = Array.isArray(input.held) ? overlaysInDocument({ heldOnly: input.held, shared, ...linesNear }) : null;
    return { rows, ...(Array.isArray(heldRead?.held) ? { held: heldRead.held } : {}), ...(Array.isArray(heldRead?.lines) ? { lines: heldRead.lines } : {}) };
  }
  // The batch's shared finds (null for a look of its own).
  const shared = input.shared !== null && typeof input.shared === 'object' ? input.shared : null;
  const secret = __APC_SECRET_DISPLAY_CONTRACT__;
  const rules = (__APC_OVERLAY_RULES__)();
  // This is deliberately instantiated in the isolated evaluation, never in
  // the page world.  Its store is an isolated-world global holding opaque
  // answer references; a page cannot name, enumerate or influence it.
  const refs = typeof input.ref === 'string' && input.ref.length > 0 ? (__APC_TASK_REFS__)() : null;
  if (refs && input.words === undefined) input.words = refs.valueOf(input.ref);
  const started = Date.now();
  const until = started + (Number.isSafeInteger(input.budgetMs) ? Math.min(Math.max(input.budgetMs, 50), 1_500) : 250);
  // A light look (a scroll's settling): where the layers and the words stand,
  // not what the layers hold or how they close.
  const light = input.light === true;
  let complete = true;
  const W = innerWidth || document.documentElement.clientWidth || 0;
  const H = innerHeight || document.documentElement.clientHeight || 0;
  const norm = value => `${value ?? ''}`.normalize('NFKC').replace(/\s+/gu, ' ').trim();
  const lower = value => norm(value).toLowerCase();
  // The characters a page puts inside its words that a person does not read:
  // a soft hyphen's break hint, the zero-width space and joiners a template
  // leaves between a word's parts, a word joiner, a byte-order mark. The
  // nearest-words reader has always split words on them; a value's words are
  // read with them dropped, so the same page text cannot be both "the
  // nearest words" for a value and words the page does not show.
  const unread = /[\u00ad\u200b\u200c\u200d\u2060\ufeff]/u;
  const rendered = value => `${value ?? ''}`.normalize('NFKC').replace(/[\u00ad\u200b\u200c\u200d\u2060\ufeff]/gu, '').replace(/\s+/gu, ' ').trim();
  const asRead = value => rendered(value).toLowerCase();
  const cut = (value, n) => (value.length > n ? `${value.slice(0, n - 1)}…` : value);
  const parentOf = node => node?.parentElement ?? (node?.parentNode?.host ?? null);
  const holds = (outer, inner) => {
    for (let at = inner, depth = 0; at && depth < 400; at = parentOf(at), depth += 1) if (at === outer) return true;
    return false;
  };
  const styles = shared?.styles ?? new Map();
  if (shared) shared.styles = styles;
  const style = element => {
    if (!styles.has(element)) styles.set(element, getComputedStyle(element));
    return styles.get(element);
  };
  const shown = element => element.getClientRects().length > 0 && (typeof element.checkVisibility !== 'function'
    || element.checkVisibility({ visibilityProperty: true, opacityProperty: true }));
  const clip = box => ({ left: Math.max(0, box.left), top: Math.max(0, box.top), right: Math.min(W, box.right), bottom: Math.min(H, box.bottom) });
  const areaOf = box => Math.max(0, box.right - box.left) * Math.max(0, box.bottom - box.top);
  const rectOf = element => {
    const rect = element.getBoundingClientRect();
    return { left: rect.left, top: rect.top, right: rect.right, bottom: rect.bottom };
  };
  const round = box => ({ left: Math.round(box.left), top: Math.round(box.top), right: Math.round(box.right), bottom: Math.round(box.bottom) });
  const inside = (box, x, y) => x >= box.left - 0.5 && x <= box.right + 0.5 && y >= box.top - 0.5 && y <= box.bottom + 0.5;
  // The share of `of` that `over` covers.
  const overlapOf = (over, of) => {
    const width = Math.max(0, Math.min(over.right, of.right) - Math.max(over.left, of.left));
    const height = Math.max(0, Math.min(over.bottom, of.bottom) - Math.max(over.top, of.top));
    return (width * height) / Math.max(1, areaOf(of));
  };
  // What a person's pointer meets at a point, through open shadow roots.
  const hits = shared ? (shared.hits ??= new Map()) : null;
  const hit = (x, y) => {
    const point = hits === null ? null : `${x},${y}`;
    if (point !== null && hits.has(point)) return hits.get(point);
    let at = document.elementFromPoint(x, y);
    for (let depth = 0; at?.shadowRoot && depth < 8; depth += 1) {
      const inner = at.shadowRoot.elementFromPoint(x, y);
      if (!inner || inner === at) break;
      at = inner;
    }
    if (point !== null) hits.set(point, at);
    return at;
  };
  const root = document.scrollingElement ?? document.documentElement;
  const body = document.body;
  const bodyStyle = body ? style(body) : null;
  // FINISHVIEW (a), final finish Part 4: where the controls that show the task's held conditions stand, so a
  // finish can rest with them beside its answer. Found by the control's own STATE, never by words alone (a card's
  // title that says "Xbox One" is no applied filter): a select whose chosen option says the words; a checked box or
  // radio whose label says them; an element marked checked, pressed, selected or current that says them; a chip that
  // says them beside its own remove mark; for a sort, also a button or menu opener whose words hold the sort's words
  // ("Sort by: Price Low To High"). At most three places an entry, in the page's order. Bounded: 300 ms, 20,000
  // elements. Answers { held: [{ entry, kind, how, top, bottom }] } in the view's coordinates.
  // C4.3 / C4.1 (finish evidence): where a word stands in the page's STRUCTURE (a heading, a tab, a table header or
  // caption, the navigation's current item), never in body text: the places of the task's qualifier. Whole word, any
  // case; the element's own words at most 80 characters; at most three, in the page's order.
  const wholeWord = (text, word) => {
    const hay = lower(text), needle = lower(word);
    for (let at = hay.indexOf(needle); needle && at >= 0; at = hay.indexOf(needle, at + 1)) {
      const end = at + needle.length;
      if ((at === 0 || !/[\p{L}\p{N}]/u.test(hay[at - 1])) && (end === hay.length || !/[\p{L}\p{N}]/u.test(hay[end]))) return true;
    }
    return false;
  };
  const structuralPlaces = word => {
    const out = [];
    if (!body || typeof word !== 'string' || !word.trim()) return out;
    const kindOf = element => /^H[1-6]$/u.test(element.tagName) || element.getAttribute('role') === 'heading' ? 'heading'
      : element.getAttribute('role') === 'tab' ? 'tab' : element.tagName === 'TH' ? 'header' : element.tagName === 'CAPTION' ? 'caption' : 'nav';
    const candidates = [...document.querySelectorAll('h1, h2, h3, h4, h5, h6, [role=heading], [role=tab], th, caption, [aria-current]:not([aria-current="false"])')].slice(0, 800);
    for (const element of candidates) {
      if (out.length >= 3 || Date.now() > started + 300) break;
      const text = norm(element.textContent);
      if (!text || text.length > 80 || !wholeWord(text, word) || !shown(element)) continue;
      if (out.some(one => holds(one.element, element) || holds(element, one.element))) continue;
      const box = rectOf(element);
      if (box.bottom - box.top < 4) continue;
      out.push({ element, kind: kindOf(element), text, top: Math.round(box.top), bottom: Math.round(box.bottom) });
    }
    return out;
  };
  // C4.1: the record a value or block stands in, framed whole: its nearest holder (within ten levels) no taller than the
  // view that holds a picture of its own (img, picture, svg, video, canvas, a figure), else a heading beside the value.
  const wholeAround = element => {
    let heading = null;
    for (let at = element?.parentElement, depth = 0; at && at !== body && depth < 10; at = at.parentElement, depth += 1) {
      const box = rectOf(at);
      if (box.bottom - box.top > H * 0.9) break;
      if (at.querySelector('img, picture, svg, video, canvas, figure')) return { top: Math.round(box.top), bottom: Math.round(box.bottom) };
      if (heading === null && [...at.querySelectorAll('h1, h2, h3, h4, h5, h6, [role=heading]')].some(one => !holds(one, element) && !holds(element, one))) {
        heading = { top: Math.round(box.top), bottom: Math.round(box.bottom) };
      }
    }
    return heading;
  };
  // COUNTEDWHOLE (0.10.4): the counted set's tied records, whole. `element` holds the last tied record's words; `tied.before`
  // is the words of the record just before the set's Nth. Walking up from the words, the first holder whose earlier
  // sibling says those words is the last tied record's own row, and that sibling the record before the set: the rows
  // after it, up to the last tied one, are the tied records' rows (the Nth to the last). Their boxes, view coordinates.
  // Null when no such row is found within twelve levels, a row is taller than the view, or the rows between are more
  // than the ties could be (`tied.rows`: how many are tied).
  const tiedAround = (element, tied) => {
    const before = asRead(tied?.before ?? '');
    const most = Number.isSafeInteger(tied?.rows) && tied.rows >= 1 && tied.rows <= 400 ? tied.rows : 1;
    if (!element || !before) return null;
    for (let at = element, depth = 0; at && at !== body && at !== document.documentElement && depth < 12; at = at.parentElement, depth += 1) {
      let prior = null;
      for (let sibling = at.previousElementSibling, seen = 0; sibling && seen < 2 * most + 4; sibling = sibling.previousElementSibling, seen += 1) {
        if (asRead(`${sibling.textContent ?? ''}`.slice(0, 20_000)).includes(before)) { prior = sibling; break; }
      }
      if (prior === null) continue;
      const rows = [];
      for (let row = prior.nextElementSibling; row && rows.length <= 2 * most + 4; row = row.nextElementSibling) {
        rows.push(row);
        if (row === at) break;
      }
      if (rows.at(-1) !== at) return null;
      // (Review F1: fewer rows than are tied is never the set: a tied record that says the words of the record before
      // it stopped the search inside the set. No rows: the words as before.)
      if (rows.length < most) return null;
      const boxes = rows.map(rectOf).filter(box => box.bottom - box.top > 0);
      if (boxes.length === 0 || boxes.some(box => box.bottom - box.top > H)) return null;
      return { rows: boxes.slice(0, 100).map(box => ({ top: Math.round(box.top), bottom: Math.round(box.bottom) })) };
    }
    return null;
  };
  if (typeof input.qualifierOnly === 'string') {
    return { places: structuralPlaces(input.qualifierOnly).map(({ kind, text, top, bottom }) => ({ kind, text: text.slice(0, 80), top, bottom })) };
  }
  if (Array.isArray(input.heldOnly)) {
    const clean = value => lower(value).replace(/[×✕✖⨯╳]/gu, ' ').replace(/\(\s*[\d.,]+\s*\)\s*$/u, '').replace(/^(remove|clear|delete)\s+/u, '')
      .replace(/\s+(filter|selected)$/u, '').replace(/\s+/gu, ' ').trim();
    const entries = input.heldOnly.slice(0, 8).map(one => ({ kind: ['sort', 'qualifier'].includes(one?.kind) ? one.kind : 'filter',
      words: (Array.isArray(one?.words) ? one.words : []).slice(0, 6).map(clean).filter(Boolean) }));
    const marked = element => ['aria-checked', 'aria-pressed', 'aria-selected'].some(name => element.getAttribute(name) === 'true')
      || (element.hasAttribute('aria-current') && !['false', ''].includes(element.getAttribute('aria-current')));
    const removeMark = element => /[×✕✖⨯╳]/u.test(element.textContent ?? '')
      || [...element.querySelectorAll('button, [role=button], a, svg, [aria-label], [title]')].concat([element]).slice(0, 12)
        .some(part => /\b(remove|clear|delete|close)\b/iu.test(`${part.getAttribute?.('aria-label') ?? ''} ${part.getAttribute?.('title') ?? ''}`));
    const opener = element => element.tagName === 'BUTTON' || ['button', 'combobox'].includes(element.getAttribute('role'))
      || element.hasAttribute('aria-haspopup');
    const labelOf = input => norm([...(input.labels ?? [])].map(label => label.textContent).join(' ') || input.getAttribute('aria-label')
      || input.closest('label')?.textContent || '');
    const found = entries.map(() => []);
    const take = (index, element, how) => {
      if (found[index].length >= 3 || found[index].some(one => one.element === element || holds(one.element, element) || holds(element, one.element))) return;
      if (!shown(element)) return;
      const box = rectOf(element);
      if (box.bottom - box.top < 4 || box.bottom - box.top > H * 0.5) return;
      found[index].push({ element, how, top: Math.round(box.top), bottom: Math.round(box.bottom) });
    };
    let visited = 0;
    const walker = body ? document.createTreeWalker(body, NodeFilter.SHOW_ELEMENT) : null;
    for (let element = walker?.nextNode(); element && visited < 20_000 && (visited % 128 !== 0 || Date.now() < started + 300);
      element = walker.nextNode(), visited += 1) {
      if (['SCRIPT', 'STYLE', 'TEMPLATE', 'NOSCRIPT', 'OPTION'].includes(element.tagName)) continue;
      entries.forEach((entry, index) => {
        if (entry.words.length === 0 || entry.kind === 'qualifier') return;
        const says = text => entry.words.includes(clean(text));
        if (element.tagName === 'SELECT') {
          const chosen = element.selectedOptions?.[0];
          if (chosen && says(chosen.textContent)) take(index, element, 'select');
          return;
        }
        if (element.tagName === 'INPUT' && ['checkbox', 'radio'].includes(element.type)) {
          if (element.checked && says(labelOf(element))) take(index, element.closest('label') ?? element, 'checked');
          return;
        }
        if (element.children.length > 8) return;
        const text = element.textContent ?? '';
        if (text.length > 160) return;
        if (marked(element) && says(text)) { take(index, element, 'marked'); return; }
        if (says(text) && removeMark(element)) { take(index, element, 'chip'); return; }
        if (entry.kind === 'sort' && opener(element) && entry.words.some(words => words.length >= 3 && clean(text).includes(words))) take(index, element, 'opener');
      });
    }
    // (C4.3: the qualifier's places in the page's structure, by their own words.)
    entries.forEach((entry, index) => {
      if (entry.kind !== 'qualifier') return;
      for (const place of structuralPlaces(entry.words[0] ?? '')) take(index, place.element, place.kind);
    });
    // C4.1: nothing of the answer shown (a bounded acceptance): the shown block of text that holds the most of the
    // answer's parts, each whole (two at least; ties to the shorter block), and its record framed whole.
    let block = null;
    if (Array.isArray(input.parts) && input.parts.length >= 2) {
      const parts = input.parts.slice(0, 10).map(part => norm(part)).filter(part => part.length >= 2 && part.length <= 200);
      const blockOf = element => {
        let at = element;
        for (let depth = 0; depth < 20 && at.parentElement && at.parentElement !== body; depth += 1) {
          if (!['inline', 'inline-block', 'contents'].includes(style(at).display)) break;
          at = at.parentElement;
        }
        return at;
      };
      const blocks = new Map();
      const textWalker = body ? document.createTreeWalker(body, NodeFilter.SHOW_TEXT) : null;
      let visits = 0;
      for (let node = textWalker?.nextNode(); node && visits < 60_000 && (visits % 256 !== 0 || Date.now() < started + 500); node = textWalker.nextNode(), visits += 1) {
        const element = node.parentElement;
        if (!element || ['SCRIPT', 'STYLE', 'NOSCRIPT', 'TEMPLATE', 'TEXTAREA', 'OPTION'].includes(element.tagName) || !node.data.trim()) continue;
        const at = blockOf(element);
        if (!blocks.has(at)) { if (blocks.size >= 6_000) continue; blocks.set(at, []); }
        blocks.get(at).push(node.data);
      }
      let best = null;
      for (const [at, texts] of blocks) {
        const text = norm(texts.join(' '));
        if (text.length < 2 || text.length > 400 || !shown(at)) continue;
        const held = parts.filter(part => wholeWord(text, part)).length;
        if (held < 2) continue;
        if (best === null || held > best.held || (held === best.held && text.length < best.text.length)) best = { at, held, text };
      }
      // RESTNEXT (0.10.4): `over`: the parts are an answer's values, and a finish showed that many of them where the
      // view stood (the rest left for a continuation that may never come). The block is then the RECORD that holds
      // more of them than were shown: the smallest shown holder, no taller than nine tenths of the view, of the blocks
      // of text that say them (a product's name in its heading, its price in a block of its own: no one block of text
      // holds two). Ten levels up from each block at most. None holds more than were shown: no block.
      const over = Number.isSafeInteger(input.over) && input.over >= 1 ? input.over : null;
      if (over !== null) {
        // (RESTNEXT review, 17 Nov: the parts are VALUES here, so a block says one where the finish's own look would find
        // it: task-answer-search's whole-value edges (valueAt), never a price's prefix ("$84" is not said by "$84.95").
        // A block or record a turn of the page cannot bring into sight is not shown: most of it past the side of a holder
        // that clips or scrolls (a carousel's slide), or its middle past the foot of a holder that clips without
        // scrolling (a folded panel). And records holding as many values are told apart by nothing their sizes say
        // (src/pure/value-place.spec.md: "the shortest record is no better a guess"): of the innermost such records, the
        // first in the page's order (value-place's own order within a rank).)
        const says = (text, value) => {
          const hay = lower(text), needle = lower(value);
          for (let at = hay.indexOf(needle); needle && at >= 0; at = hay.indexOf(needle, at + 1)) {
            const end = at + needle.length;
            if ((at === 0 || !/[\p{L}\p{N}]/u.test(hay[at - 1])) && (end === hay.length || !/[\p{L}\p{N}]/u.test(hay[end]))
              && !(/^\d/u.test(needle) && /(?:\d[.,]|[-−]\s*)$/u.test(hay.slice(0, at)))
              && !(/\d$/u.test(needle) && /^[.,]\d/u.test(hay.slice(end)))) return true;
          }
          return false;
        };
        const sighted = element => {
          const box = rectOf(element), wide = Math.max(1, box.right - box.left), middle = (box.top + box.bottom) / 2;
          for (let at = element.parentElement, depth = 0; at && at !== body && at !== document.documentElement && depth < 60; at = at.parentElement, depth += 1) {
            const look = style(at);
            // (An inline box or one that is only its contents clips nothing, whatever its overflow says.)
            if (['inline', 'contents'].includes(look.display) || !/(auto|scroll|hidden|clip)/u.test(`${look.overflowX} ${look.overflowY}`)) continue;
            const edge = rectOf(at);
            if (Math.max(0, Math.min(box.right, edge.right) - Math.max(box.left, edge.left)) < wide / 2) return false;
            if (/(hidden|clip)/u.test(look.overflowY) && (middle < edge.top || middle > edge.bottom)) return false;
          }
          return true;
        };
        const holders = new Map();
        for (const [at, texts] of blocks) {
          const text = norm(texts.join(' '));
          if (text.length < 2 || text.length > 400 || !shown(at)) continue;
          const said = parts.map((part, index) => (says(text, part) ? index : -1)).filter(index => index >= 0);
          if (said.length === 0 || !sighted(at)) continue;
          for (let up = at, depth = 0; up && up !== body && up !== document.documentElement && depth <= 10; up = up.parentElement, depth += 1) {
            if (!holders.has(up)) { if (holders.size >= 2_000) break; holders.set(up, new Set()); }
            for (const index of said) holders.get(up).add(index);
          }
        }
        const fit = [];
        for (const [at, said] of holders) {
          if (said.size <= over || said.size < 2) continue;
          const box = rectOf(at);
          const tall = box.bottom - box.top;
          if (!(tall > 0) || tall > H * 0.9 || !shown(at) || !sighted(at)) continue;
          fit.push({ at, held: said.size, box });
        }
        const most = fit.reduce((top, one) => Math.max(top, one.held), 0);
        const inner = fit.filter(one => one.held === most && !fit.some(other => other !== one && other.held === most && holds(one.at, other.at)));
        // (Never "the one already in view first": the view a part-shown finish leaves is the window that showed part of
        // the answer, and a card there holding as many values is what this rest look exists to leave.)
        const record = inner.reduce((first, one) => (first === null || (one.at.compareDocumentPosition(first.at) & Node.DOCUMENT_POSITION_FOLLOWING) ? one : first), null);
        if (record) {
          block = { top: Math.round(record.box.top), bottom: Math.round(record.box.bottom), parts: record.held, whole: wholeAround(record.at) };
        }
      } else if (best !== null) {
        const box = rectOf(best.at);
        block = { top: Math.round(box.top), bottom: Math.round(box.bottom), parts: best.held, whole: wholeAround(best.at) };
      }
    }
    // CONDLINE (0.10.4): a record's own page shows no control for a range the task asks for ("less than 5 weeks") and
    // says the value in a line of its own ("4 hours to complete"). `lines` ({ near, entries }: the answer's boxes (with the
    // answer's parts, the block found above), and for each condition the entries above whose words show it): the page's
    // short lines that hold a figure, the forty nearest the answer's place. When every condition has a control found
    // above, no line is needed and NO walk is made.
    // A line is the block of a figure's words (its inline run, up to the first holder that is not inline) and up to two
    // holders above it while their words stay short (a row of a label and its value): at most 120 characters as shown,
    // 4 px to half a view tall, not hidden, not cut short by its own or a holder's hidden or scrolled overflow.
    // NOTHING is judged here: the words are read in Node by the range matcher (src/pure/task-range-options.mjs,
    // taskRangeLines).
    // Bounded: 40,000 text nodes, 2,000 lines, 250 ms for the walk and 150 ms more for the forty.
    let lines = null;
    if (input.lines !== null && typeof input.lines === 'object' && body) {
      const unheld = !Array.isArray(input.lines.entries) || input.lines.entries.some(list => !Array.isArray(list) || !list.some(entry => found[entry]?.length > 0));
      const near = (!unheld ? [] : Array.isArray(input.lines.near) ? input.lines.near : block ? [block] : [])
        .filter(one => Number.isFinite(one?.top) && Number.isFinite(one?.bottom)).slice(0, 10);
      const lineUntil = Date.now() + 250;
      const figure = /\d|★/u;
      const seen = new Set();
      // (An element's words are measured once: a long list is not read again for each of its lines.)
      const shortness = new Map();
      const short = element => {
        if (!shortness.has(element)) shortness.set(element, `${element.textContent ?? ''}`.length <= 160);
        return shortness.get(element);
      };
      const textWalker = near.length > 0 ? document.createTreeWalker(body, NodeFilter.SHOW_TEXT) : null;
      let visits = 0;
      for (let node = textWalker?.nextNode(); node && visits < 40_000 && seen.size < 2_000 && (visits % 256 !== 0 || Date.now() < lineUntil); node = textWalker.nextNode(), visits += 1) {
        if (!figure.test(node.data)) continue;
        let at = node.parentElement;
        if (!at || ['SCRIPT', 'STYLE', 'NOSCRIPT', 'TEMPLATE', 'TEXTAREA', 'OPTION'].includes(at.tagName)) continue;
        for (let depth = 0; depth < 20 && at.parentElement && at.parentElement !== body && ['inline', 'inline-block', 'contents'].includes(style(at).display); depth += 1) at = at.parentElement;
        for (let level = 0; level < 3 && at && at !== body && at !== document.documentElement && short(at); level += 1, at = at.parentElement) seen.add(at);
      }
      const gap = box => Math.min(...near.map(one => Math.max(0, box.top - one.bottom, one.top - box.bottom)));
      const cutOff = (element, box) => {
        const own = style(element);
        if (/(hidden|clip)/u.test(`${own.overflowX} ${own.overflowY}`) && (element.scrollWidth > element.clientWidth + 1 || element.scrollHeight > element.clientHeight + 1)) return true;
        for (let at = element.parentElement, depth = 0; at && at !== body && at !== document.documentElement && depth < 60; at = at.parentElement, depth += 1) {
          const look = style(at);
          if (!/(hidden|clip|auto|scroll)/u.test(`${look.overflowX} ${look.overflowY}`)) continue;
          const holder = rectOf(at);
          if (box.top < holder.top - 1 || box.bottom > holder.bottom + 1 || box.left < holder.left - 1 || box.right > holder.right + 1) return true;
        }
        return false;
      };
      lines = [];
      const boxed = [...seen].map(element => ({ element, box: rectOf(element) }))
        .filter(({ box }) => box.bottom - box.top >= 4 && box.bottom - box.top <= H * 0.5 && box.right - box.left >= 4)
        .map(one => ({ ...one, gap: gap(one.box) })).sort((a, b) => a.gap - b.gap || a.box.top - b.box.top);
      for (const { element, box } of boxed) {
        if (lines.length >= 40 || Date.now() > lineUntil + 150) break;
        const text = rendered(typeof element.innerText === 'string' ? element.innerText : element.textContent);
        if (!text || text.length > 120 || !figure.test(text) || !shown(element) || cutOff(element, box)) continue;
        lines.push({ text, top: Math.round(box.top), bottom: Math.round(box.bottom) });
      }
    }
    const view = overlaysInDocument({ light: true, shared });
    return { held: found.flatMap((places, entry) => places.map(({ how, top, bottom }) => ({ entry, kind: entries[entry].kind, how, top, bottom }))),
      ...(block ? { block } : {}), ...(lines !== null ? { lines } : {}), view: view?.view ?? { height: H }, overlays: view?.overlays ?? [] };
  }
  const rootStyle = style(document.documentElement);
  // The page's scroll held still under a layer: its overflow hidden (or the
  // body pinned) while it has more to show.
  const locked = (/hidden|clip/u.test(`${rootStyle.overflowY} ${bodyStyle?.overflowY ?? ''}`) || bodyStyle?.position === 'fixed')
    && Math.max(root.scrollHeight, body?.scrollHeight ?? 0) > H + 40;
  const DIALOG = '[role~="dialog"], [role~="alertdialog"], dialog[open], [aria-modal="true"]';
  const NATIVE = 'button, a, input, select, textarea, summary, [role~="button"], [role~="link"], [role~="checkbox"], [role~="switch"], [role~="menuitem"], [role~="tab"], [role~="option"]';
  const layered = element => {
    const position = style(element).position;
    return position === 'fixed' || position === 'sticky';
  };
  const marksOf = element => `${element.id ?? ''} ${typeof element.className === 'string' ? element.className : element.getAttribute?.('class') ?? ''}`
    + ` ${[...(element.attributes ?? [])].map(attribute => attribute.name).filter(name => name.startsWith('data-')).join(' ')}`;
  // What the page shows, in words: counted once, rendered (never a script's data).
  let pageWords = shared?.pageWords ?? null;
  const pageWordCount = () => {
    if (pageWords === null) pageWords = `${body?.innerText ?? ''}`.length;
    if (shared) shared.pageWords = pageWords;
    return pageWords;
  };
  // A layer that holds the page itself (an application's fixed shell) is
  // the page, never a layer over it.
  const pageLike = element => !element.matches(DIALOG) && (element.querySelector('main, [role~="main"], article') !== null
    || (`${element.textContent ?? ''}`.length > 4_000 && pageWordCount() > 4_000
      && `${element.innerText ?? ''}`.length > pageWordCount() * 0.6));
  // The layer an element sits in: its outermost fixed or sticky holder that
  // is not the page, else the dialog holding it. (A table's sticky header
  // cells stick while their row stays put: the cells are the layer, taken
  // together below.)
  const layersOf = shared ? (shared.layerOf ??= new Map()) : null;
  const layerOf = element => {
    if (layersOf?.has(element)) return layersOf.get(element);
    const layers = [];
    let dialog = null;
    for (let at = element, depth = 0; at && at !== body && at !== document.documentElement && depth < 80; at = parentOf(at), depth += 1) {
      if (at.nodeType !== 1) continue;
      if (layered(at)) layers.push(at);
      if (dialog === null && at.matches(DIALOG)) dialog = at;
    }
    let found = dialog;
    for (let index = layers.length - 1; index >= 0; index -= 1) {
      if (pageLike(layers[index])) continue;
      found = layers[index];
      break;
    }
    layersOf?.set(element, found);
    return found;
  };
  // Page content under a point, beneath what stands over it: an element in
  // the page's own flow (no layer's), other than the document's root.
  const stacks = shared ? (shared.stacks ??= new Map()) : null;
  const pageBeneath = (x, y, over) => {
    let stack = stacks?.get(`${x},${y}`) ?? null;
    if (stack === null) {
      try { stack = document.elementsFromPoint(x, y); } catch { return false; }
      stacks?.set(`${x},${y}`, stack);
    }
    for (const element of stack.slice(0, 40)) {
      if (element === body || element === document.documentElement) continue;
      // The layer's own parts, and what holds it (a full-height wrapper, a
      // component's host) are no page beneath it.
      if (over.some(layer => layer && (holds(layer, element) || holds(element, layer)))) continue;
      if (layerOf(element) === null) return true;
    }
    return false;
  };
  // What the page marks secret, or reads as one: the element or anything
  // around it, up to the document (through components' hosts).
  const heldSecret = shared?.secrets ?? new Map();
  if (shared) shared.secrets = heldSecret;
  const secretHeld = element => {
    if (!element || element.nodeType !== 1) return false;
    if (heldSecret.has(element)) return heldSecret.get(element);
    const own = Boolean(secret.explicit?.(element) || secret.classify(element));
    const answer = own || secretHeld(parentOf(element));
    heldSecret.set(element, answer);
    return answer;
  };
  // An element's words as a person may be told them: masked whole when it or
  // a holder is secret; else read with every secret inside it masked (a part
  // the page marks, a value the rules read as one).
  const maskedWords = element => {
    if (!element || element.nodeType !== 1) return '';
    if (secretHeld(element)) return '[masked]';
    let said = secret.redact(element, { rendered: true });
    for (const inner of [...element.querySelectorAll('[data-secret], [data-sensitive], [data-private]')].slice(0, 50)) {
      const words = `${inner.innerText ?? ''}`.trim();
      if (words) said = said.split(words).join('[masked]');
    }
    return secret.redactLabelled(said);
  };
  // Every name and line this look says — a layer's name (from its
  // aria-label, aria-labelledby, heading or words), a control's words, what
  // covers some words, a layer's lines — passes here: masked whole where the
  // page marks its element (or a holder) secret, else with each labelled
  // secret ("Password: …") masked.
  const spoken = (words, element = null) => (element && element.nodeType === 1 && secretHeld(element) ? '[masked]'
    : secret.redactLabelled(norm(words)));
  // The page's own words closest to answers it does not say as given (a
  // finish's missing values): for each, the shown block of text holding the
  // largest share of its words — as the page says them, cut to whole words
  // around them — never a secret's. Light DOM and open shadow roots, bounded.
  if (Array.isArray(input.closest)) {
    const skip = new Set(['a', 'an', 'the', 'of', 'in', 'on', 'at', 'to', 'for', 'and', 'or', 'is', 'are', 'was', 'be', 'by', 'with', 'from', 'as', 'it', 'its', 'this', 'that']);
    const wordsOf = value => lower(value).split(/[^\p{L}\p{N}]+/u).filter(word => word.length >= 2 && !skip.has(word));
    const blockOf = element => {
      let at = element;
      for (let depth = 0; depth < 20 && at.parentElement && at.parentElement !== body; depth += 1) {
        if (!['inline', 'inline-block', 'contents'].includes(style(at).display)) break;
        at = at.parentElement;
      }
      return at;
    };
    const blocks = new Map();
    const roots = body ? [body] : [];
    let visits = 0;
    // (FINISHDATE01431: a block's texts are joined by a space, except where two of them meet digit to digit with nothing
    // between (no other text, no space, no line break): the page shows one number there, "1<b>5 December</b>" says "15
    // December", and the line said is the page's, never a number the page does not show.)
    const glued = (last, node, block) => {
      if (!last?.parentElement || !/\p{N}$/u.test(last.data) || !/^\p{N}/u.test(node.data) || blockOf(last.parentElement) !== block) return false;
      // (Two declared cells are read apart, as rangeWithin reads them: a cell's digits never run into the next cell's.)
      const cellOf = element => element.closest?.('td, th, [role="cell"], [role="gridcell"], [role="columnheader"], [role="rowheader"]') ?? null;
      if (cellOf(last.parentElement) !== cellOf(node.parentElement)) return false;
      const between = document.createRange();
      between.setStart(last, last.data.length);
      between.setEnd(node, 0);
      return between.toString() === '' && ![...block.getElementsByTagName('br')].slice(0, 200).some(br => between.intersectsNode(br));
    };
    // (A look bounded in time: its walk half a second, its blocks a little more.)
    for (let at = 0; at < roots.length && visits < 60_000 && Date.now() < started + 500; at += 1) {
      const walker = document.createTreeWalker(roots[at], NodeFilter.SHOW_TEXT);
      let previous = null;
      for (let node = walker.nextNode(); node && visits < 60_000 && (visits % 256 !== 0 || Date.now() < started + 500);
        node = walker.nextNode(), visits += 1) {
        const element = node.parentElement, last = previous;
        previous = node;
        if (!element || ['SCRIPT', 'STYLE', 'NOSCRIPT', 'TEMPLATE', 'TEXTAREA', 'OPTION'].includes(element.tagName) || !node.data.trim()) continue;
        const block = blockOf(element);
        if (!blocks.has(block)) { if (blocks.size >= 6_000) continue; blocks.set(block, []); }
        const parts = blocks.get(block);
        parts.push(parts.length === 0 ? node.data : `${glued(last, node, block) ? '' : ' '}${node.data}`);
      }
      for (const host of roots[at].querySelectorAll('*')) if (host.shadowRoot && roots.length < 300) roots.push(host.shadowRoot);
    }
    const lines = [];
    for (const [block, parts] of blocks) {
      if (Date.now() > started + 800) break;
      const text = norm(parts.join(''));
      if (text.length < 2 || !shown(block) || secretHeld(block)) continue;
      const said = secret.redactLabelled(text);
      lines.push({ text: said, words: new Set(wordsOf(said)) });
    }
    const closest = input.closest.slice(0, 10).map(value => {
      const wanted = [...new Set(wordsOf(value))];
      let best = null;
      for (const line of lines) {
        const matched = wanted.filter(word => line.words.has(word)).length;
        if (matched === 0) continue;
        if (best === null || matched > best.matched || (matched === best.matched && line.text.length < best.text.length)) best = { matched, text: line.text };
      }
      if (best === null || wanted.length === 0) return { value, matched: 0, of: wanted.length };
      // Cut to whole words: from a little before its first word the answer shares.
      let text = best.text;
      if (text.length > 140) {
        const tokens = text.split(' ');
        const first = Math.max(0, tokens.findIndex(token => wanted.some(word => lower(token).includes(word))));
        let from = Math.max(0, first - 4), cutText = '';
        for (let index = from; index < tokens.length && `${cutText} ${tokens[index]}`.trim().length <= 140; index += 1) cutText = `${cutText} ${tokens[index]}`.trim();
        // (A first word too long for any whole-word window: the characters around the first word the answer shares.)
        const hit = Math.max(0, ...wanted.map(word => lower(text).indexOf(word)).filter(index => index >= 0).slice(0, 1));
        text = cutText || text.slice(Math.max(0, hit - 30), Math.max(0, hit - 30) + 140);
      }
      return { value, text, matched: best.matched, of: wanted.length };
    });
    return { closest };
  }
  const byIdElements = element => `${element.getAttribute('aria-labelledby') ?? ''}`.split(/\s+/u).filter(Boolean)
    .map(id => element.getRootNode?.()?.getElementById?.(id) ?? document.getElementById(id)).filter(Boolean);
  const byIds = element => byIdElements(element).map(maskedWords).join(' ');
  const firstLine = text => `${text ?? ''}`.split('\n').map(norm).find(line => line.length > 0) ?? '';
  const INTERACTIVE = 'button, [role~="button"], a, input[type="button"], input[type="submit"], input[type="image"], [aria-label], [title], [class*="close" i], [class*="dismiss" i], [data-dismiss], [data-bs-dismiss], [data-close], [onclick], [tabindex]';
  // Everything under an element that matches, open shadow roots walked too,
  // in the page's order (bounded).
  const allUnder = (element, selector, limit) => {
    const found = [];
    const walk = root => {
      for (const each of root.querySelectorAll(`${selector}, *`)) {
        if (found.length >= limit) return;
        if (each.matches(selector)) found.push(each);
        if (each.shadowRoot) walk(each.shadowRoot);
      }
    };
    if (element.shadowRoot) walk(element.shadowRoot);
    walk(element);
    return found;
  };
  const closeMarked = element => rules.closeMarked(marksOf(element))
    || element.hasAttribute('data-dismiss') || element.hasAttribute('data-bs-dismiss') || element.hasAttribute('data-close');
  const wordsOf = (control, bounded = true) => {
    if (secretHeld(control)) return '[masked]';
    const svgTitle = control.querySelector?.('svg title')?.textContent ?? '';
    const said = norm(byIds(control)) || norm(control.getAttribute('aria-label')) || norm(maskedWords(control))
      || norm(control.value) || norm(control.getAttribute('title')) || norm(control.querySelector?.('img[alt]')?.getAttribute('alt'))
      || norm(control.querySelector?.('[aria-label]')?.getAttribute('aria-label')) || norm(svgTitle);
    const words = spoken(said, control);
    return bounded ? cut(words, 80) : words;
  };
  // DEADEND23B K1: B9's child offer uses only a control's own label or rendered
  // subtree, with the shared masking of private holders (including shadow hosts).
  // Referenced names, values and title/descendant-attribute fallbacks stay out.
  const consentFrameWordsOf = control => {
    // DEADEND23B M1: omit the whole B9 control if an explicit-private holder
    // occurs anywhere above it or in its composed subtree, regardless of boxes
    // or which name wins. Use the shared contract, not a second classification.
    const hasPrivate = ancestors => {
      const pending = [control], seen = new Set();
      for (const node of pending) {
        if (!node || seen.has(node)) continue;
        // An incomplete privacy census cannot authorize a listed name.
        if (seen.size >= 6_000 || Date.now() > until) return true;
        seen.add(node);
        if (node.nodeType === 1 && (secret.explicit(node) || secret.classify(node)?.wholeValue === true)) return true;
        if (ancestors) {
          pending.push(parentOf(node), node.assignedSlot);
        } else {
          if (node.shadowRoot) { pending.push(node.shadowRoot); continue; }
          const assigned = node.tagName === 'SLOT' ? node.assignedNodes?.() : null;
          for (const child of assigned?.length ? assigned : node.childNodes ?? []) {
            if (pending.length >= 6_000) return true;
            pending.push(child);
          }
        }
      }
      return false;
    };
    if (hasPrivate(true) || hasPrivate(false)) return '';
    // DEADEND23B M1 end.
    const label = norm(control.getAttribute('aria-label'));
    if (!label && !norm(control.innerText)) return '';
    const said = label || norm(maskedWords(control));
    return said ? cut(spoken(said, control), 80) : '';
  };
  // Only the isolated reader retains these weak node identities. A page
  // cannot copy an ID onto a replacement node; changing the full accessible
  // name also invalidates it, including changes beyond the displayed prefix.
  let consentControls = null;
  if (input.automaticConsent === true) {
    consentControls = globalThis.__apcConsentControls;
    if (!consentControls || !(consentControls.nodes instanceof WeakMap)) {
      consentControls = { nodes: new WeakMap(), serial: 0,
        nonce: globalThis.crypto?.randomUUID?.() ?? `${Date.now().toString(36)}-${Math.random().toString(36).slice(2)}` };
      globalThis.__apcConsentControls = consentControls;
    }
    consentControls.layers ??= new WeakMap();
  }
  const consentLayerId = element => {
    if (!consentControls) return null;
    let id = consentControls.layers.get(element);
    if (!id) { id = `${consentControls.nonce}:layer:${++consentControls.serial}`; consentControls.layers.set(element, id); }
    return id;
  };
  const consentControlId = control => {
    if (!consentControls) return null;
    const name = wordsOf(control, false);
    let record = consentControls.nodes.get(control);
    if (!record || record.name !== name) {
      record = { name, id: `${consentControls.nonce}:${++consentControls.serial}` };
      consentControls.nodes.set(control, record);
    }
    return record.id;
  };
  const hasFields = form => [...form.elements ?? []].some(field => ['INPUT', 'TEXTAREA', 'SELECT'].includes(field.tagName)
    && !['hidden', 'button', 'submit', 'image', 'reset'].includes(`${field.type ?? ''}`.toLowerCase()));
  const here = `${location.href}`.replace(/#.*$/u, '');
  // A link that leaves the page (a real address, another window) is no close.
  const leaves = control => {
    if (control.tagName !== 'A') return false;
    const href = `${control.getAttribute('href') ?? ''}`.trim();
    if (!href || href.startsWith('#') || /^javascript:/iu.test(href)) return false;
    if (`${control.getAttribute('target') ?? ''}`.toLowerCase() === '_blank') return true;
    try { return new URL(href, location.href).href.replace(/#.*$/u, '') !== here; } catch { return true; }
  };
  // The control a point is on: the nearest button, link or element that
  // behaves as one, holding what the pointer met.
  // (Else the outermost of the elements that show the pointer as a hand
  // around it: a span that behaves as a button.)
  const controlAt = at => {
    let hand = null;
    let handChain = true;
    for (let element = at, depth = 0; element && element !== body && depth < 12; element = parentOf(element), depth += 1) {
      if (element.nodeType !== 1) continue;
      if (element.matches(NATIVE) || closeMarked(element) || element.hasAttribute('onclick') || element.hasAttribute('tabindex')) return element;
      if (handChain && style(element).cursor === 'pointer') hand = element;
      else handChain = false;
    }
    return hand;
  };
  // A point on a control that the pointer meets there (it is not covered).
  const pointOn = control => {
    const seen = clip(rectOf(control));
    if (areaOf(seen) < 4) return null;
    const cx = (seen.left + seen.right) / 2;
    const cy = (seen.top + seen.bottom) / 2;
    const dx = (seen.right - seen.left) / 4;
    const dy = (seen.bottom - seen.top) / 4;
    for (const [x, y] of [[cx, cy], [cx - dx, cy], [cx + dx, cy], [cx, cy - dy], [cx, cy + dy]]) {
      const at = hit(x, y);
      if (at && holds(control, at)) return { x: Math.round(x), y: Math.round(y) };
    }
    return null;
  };
  // A backdrop that says, on itself, that a press on it closes the dialog:
  // no words of its own, no control, and a dismiss mark (or a native dialog
  // asked to close on any press outside it).
  const dismissingBackdrop = element => {
    if (!element || element.nodeType !== 1 || norm(element.innerText ?? '').length > 0) return false;
    if (element.matches(NATIVE) || element.closest(NATIVE) || element.querySelector(NATIVE)) return false;
    return element.hasAttribute('data-dismiss') || element.hasAttribute('data-bs-dismiss') || element.hasAttribute('data-close')
      || /\b(?:close|dismiss)\b/iu.test(`${element.getAttribute('aria-label') ?? ''} ${element.getAttribute('title') ?? ''}`)
      || rules.closeMarked(marksOf(element));
  };
  // Painted: a background a person sees (a colour, a picture, a blur).
  const painted = element => {
    const look = style(element);
    return !/^(?:transparent|rgba\([^)]*,\s*0\))$/u.test(look.backgroundColor) || look.backgroundImage !== 'none'
      || `${look.backdropFilter ?? 'none'}` !== 'none';
  };

  // A point pressed later must still hold what was measured there.
  if (input.verify && !input.verify.layer && typeof input.verify === 'object' && Number.isFinite(input.verify.x) && Number.isFinite(input.verify.y)) {
    const { x, y } = input.verify;
    const at = hit(x, y);
    let verified = false;
    if (at && input.verify.backdrop === true) {
      verified = dismissingBackdrop(at) || (at.tagName === 'DIALOG' && `${at.getAttribute('closedby') ?? ''}`.toLowerCase() === 'any'
        && !inside(rectOf(at), x, y));
    } else if (at) {
      const control = controlAt(at);
      verified = control !== null && wordsOf(control) === `${input.verify.words ?? ''}`
        && (input.verify.words !== '' || closeMarked(control));
    }
    return { verified, ms: Date.now() - started };
  }

  // A layer's controls: a button, a link, or an element that behaves as one
  // (a close mark, a handler, a pointer) holding no button of its own — the
  // button itself, never the cross inside it nor the panel around it — open
  // shadow roots walked too. Each with its words, what it would do beyond
  // closing (send its form, leave the page), and a point the pointer meets it.
  // DEADEND23B B9: an expired own-control census cannot establish an empty modal.
  let consentControlsComplete = true;
  const controlsIn = (element, holder, frameNamesOnly = false) => {
    const controls = [];
    const native = control => control.matches(NATIVE);
    const kept = [];
    const activationSelector = 'button, a, input[type="button"], input[type="submit"], input[type="reset"], input[type="image"], [role~="button"], [role~="menuitem"], [role~="checkbox"], [role~="switch"]';
    const editableSelector = 'textarea, input, [contenteditable]:not([contenteditable="false"]), [role~="textbox"], [role~="searchbox"], [role~="combobox"]';
    const isEditable = node => node.matches('textarea, [contenteditable]:not([contenteditable="false"]), [role~="textbox"], [role~="searchbox"], [role~="combobox"]')
      || node.tagName === 'INPUT' && !['button', 'submit', 'reset', 'image'].includes(`${node.type}`.toLowerCase());
    const containsEditable = node => {
      if (isEditable(node)) return true;
      const descendants = allUnder(node, editableSelector, 100);
      return descendants.length >= 100 || descendants.some(isEditable);
    };
    const insideEditable = node => {
      for (let at = node; at; at = parentOf(at)) if (isEditable(at)) return true;
      return false;
    };
    for (const control of allUnder(element, frameNamesOnly ? activationSelector : INTERACTIVE, 300)) {
      // DEADEND23B K1: omit editors, their wrappers and their descendants,
      // walking ancestors through shadow hosts. Referenced labels are irrelevant.
      if (frameNamesOnly && (insideEditable(control) || containsEditable(control))) continue;
      if (controls.length >= 16 || Date.now() > until + 200) {
        if (input.automaticConsent === true) complete = false;
        if (input.consentFrames === true) consentControlsComplete = false;
        break;
      }
      if (control === holder || kept.some(outer => holds(outer, control))) continue;
      if (control.closest('th, [role~="columnheader"], [role~="rowheader"]')) continue;
      const interactive = frameNamesOnly || native(control) || closeMarked(control) || control.hasAttribute('onclick')
        || control.hasAttribute('tabindex') || style(control).cursor === 'pointer';
      if (!interactive || (!frameNamesOnly && !native(control) && (allUnder(control, NATIVE, 1).length > 0
        || areaOf(clip(rectOf(control))) > W * H * 0.2)) || !shown(control)) continue;
      const frameWords = frameNamesOnly ? consentFrameWordsOf(control) : '';
      if (frameNamesOnly && !frameWords) continue;
      kept.push(control);
      // Sends its form: a submit (a button's default) in a form that holds a
      // field, whatever the control says.
      const form = control.form ?? control.closest('form');
      const type = `${control.getAttribute('type') ?? (control.tagName === 'BUTTON' ? 'submit' : '')}`.toLowerCase();
      const submits = form !== null && ((control.tagName === 'BUTTON' && type === 'submit')
        || (control.tagName === 'INPUT' && ['submit', 'image'].includes(type))) && hasFields(form);
      // The layer's own form (inside it), never the page's around it.
      const ownForm = form !== null && holds(element, form);
      const at = pointOn(control);
      controls.push({ words: frameNamesOnly ? frameWords : wordsOf(control), closeMark: closeMarked(control), submits, ownForm, navigates: leaves(control),
        ...(consentControls ? { controlId: consentControlId(control) } : {}),
        // (GHOSTLAYER32: a control with no point the pointer meets is out of the view (`off`: under a quarter of it, or 16 px, in
        // view), or in view and met nowhere: what the hit test shows is that no press lands on it, not what stands in the way —
        // another element, a scroller's edge, pointer-events off.)
        disabled: control.disabled === true || control.getAttribute('aria-disabled') === 'true', at,
        ...(at === null ? { off: areaOf(clip(rectOf(control))) < Math.max(16, areaOf(rectOf(control)) * 0.25) } : {}) });
    }
    return controls;
  };
  // All safe close candidates, ranked so a next step can be undone and the
  // next candidate tried. The first remains the public close affordance.
  // (`unreached`, when asked for: the controls that would close the layer by their words but have no point the pointer meets
  // now — GHOSTLAYER32, so that a reply never says no control closes a layer that lists one.)
  const closesAmong = (controls, { kind, text, named, onClose, onContinue, modal = false }, unreached = null) => {
    const worded = controls.filter(control => !control.disabled && control.words.length > 1);
    const sole = worded.length <= 1;
    const destructive = rules.destructive(text.slice(0, 2_000));
    const cancelIsAct = rules.cancelActs(`${named} ${text.slice(0, 2_000)}`);
    const closes = [];
    for (const control of controls) {
      if (control.disabled || (control.at === null && unreached === null)) continue;
      const rank = (input.automaticConsent === true && kind === 'consent' ? rules.automaticConsentRank : rules.closeRank)(control.words, { kind, modal, consentPanel: input.consentPanel === true, closeMark: control.closeMark, submits: control.submits, ownForm: control.ownForm,
        navigates: control.navigates, sole, destructive, agreesOnClose: onClose, agreesOnContinue: onContinue, cancelIsAct });
      if (control.at === null) {
        if (rank !== null) unreached.push({ words: control.words || '×', off: control.off === true });
        continue;
      }
      if (rank !== null) closes.push({ words: control.words, ...(control.words ? {} : { mark: true }), at: control.at, rank,
        ...(consentControls ? { controlId: control.controlId } : {}) });
    }
    // Settings is a transition, so exhaust direct privacy answers and closes first.
    const priority = rank => input.automaticConsent === true && kind === 'consent' && rank === 1 ? 4 : rank;
    return closes.sort((a, b) => priority(a.rank) - priority(b.rank));
  };
  // A frame's own document taken as the layer it draws (a consent tool in a
  // frame): its controls and its close, by the holder's kind when its own
  // words say no more.
  if (input.documentLayer === true) {
    const element = body ?? document.documentElement;
    const text = norm(maskedWords(element));
    const controls = controlsIn(element, null, input.consentFrameControls === true);
    const listed = controls.filter(control => !control.disabled && control.words).slice(0, 8).map(control => control.words);
    const own = rules.kind(text.slice(0, 3_000));
    // DEADEND23B S7: only the frame's name or a listed control can identify
    // consent for B9. Body/footer words are not evidence for this promotion.
    const marks = input.consentFrameControls === true
      ? [element, ...element.querySelectorAll('[class], [id]')].slice(0, 60).map(marksOf).join(' ') : '';
    const kind = input.consentFrameControls === true
      ? (input.kind === 'consent' || listed.some(words => rules.consentBasis(words, marks) !== null) ? 'consent' : 'dialog')
      : own !== 'dialog' ? own : ['consent', 'newsletter', 'adblock', 'dialog'].includes(input.kind) ? input.kind : 'dialog';
    const { onClose, onContinue } = rules.implied(maskedWords(element).slice(0, 3_000));
    const closes = closesAmong(controls, { kind, text, named: '', onClose, onContinue });
    const close = closes[0] ?? null;
    return { documentLayer: { kind, close, closes, ...(onClose ? { agreesOnClose: true } : {}),
      controls: listed }, ms: Date.now() - started };
  }

  const units = [];
  const unitOf = new Map();
  const consider = element => {
    if (!element || element.nodeType !== 1) return null;
    if (unitOf.has(element)) return unitOf.get(element);
    if (units.length >= 16 || Date.now() > until + 200) { complete = false; return null; }
    if (!shown(element) || pageLike(element)) { unitOf.set(element, null); return null; }
    const box = clip(rectOf(element));
    // A sticky header cell joins the cells of its row already taken: one layer.
    if (['TH', 'TD'].includes(element.tagName)) {
      const row = element.parentElement;
      const kin = units.find(unit => unit.row === row && row !== null);
      if (kin) {
        kin.box = { left: Math.min(kin.box.left, box.left), top: Math.min(kin.box.top, box.top),
          right: Math.max(kin.box.right, box.right), bottom: Math.max(kin.box.bottom, box.bottom) };
        kin.covers = W > 0 && H > 0 ? areaOf(kin.box) / (W * H) : 0;
        kin.cells.push(element);
        unitOf.set(element, kin);
        return kin;
      }
    }
    if (areaOf(box) < 400 && !['TH', 'TD'].includes(element.tagName)) { unitOf.set(element, null); return null; }
    const unit = { element, box, covers: W > 0 && H > 0 ? areaOf(box) / (W * H) : 0, position: style(element).position, hits: 0, points: [],
      ...(['TH', 'TD'].includes(element.tagName) ? { row: element.parentElement, cells: [element] } : {}) };
    unitOf.set(element, unit);
    units.push(unit);
    return unit;
  };
  // GHOSTLAYER32 (FC-0282): a dialog the page keeps shut — parked past the view's edge, or with no box — is no dialog a person
  // sees (pageDialogGone, src/browser-page-visibility.mjs: its own box decides; aria-hidden only supports it). What says aria-modal
  // counts only where it is not such a dialog: a closed flyout is no modal, and a banner that holds one is not modal for it. A
  // wall's words (a check, a block, a captcha, an ad blocker) keep a dialog as it was.
  const shutMemo = new Map();
  const dialogShut = candidate => {
    if (!shutMemo.has(candidate)) {
      const words = () => `${candidate.getAttribute('aria-label') ?? ''} ${norm(candidate.innerText ?? '').slice(0, 3_000)} ${allUnder(candidate, 'iframe, frame', 8)
        .map(frame => `${frame.getAttribute('title') ?? ''} ${`${frame.getAttribute('src') ?? ''}`.split('?')[0]}`).join(' ')}`;
      shutMemo.set(candidate, (__APC_DIALOG_GONE__)(candidate, { keep: () => (__APC_WALL_READING__)(words()) }).gone);
    }
    return shutMemo.get(candidate);
  };
  // (Whether a holder around its dialogs shows words of its own beside them: a banner that holds a closed panel does.)
  const holderShows = (element, dialogs) => {
    if (dialogs.includes(element)) return false;
    const outer = dialogs.filter(each => !dialogs.some(other => other !== each && other.contains(each)));
    return norm(element.innerText ?? '').length > norm(outer.map(each => each.innerText ?? '').join(' ')).length;
  };
  // 1. Dialogs the page says it shows; consent tools and notices by their marks.
  // (Candidates only: what a layer is comes from its own words, never these.)
  const MARKED = '[class*="cookie" i], [id*="cookie" i], [class*="consent" i], [id*="consent" i]';
  const declared = new Set();
  for (const element of [...document.querySelectorAll(`${DIALOG}, ${MARKED}`)].slice(0, 120)) {
    if (Date.now() > until) { complete = false; break; }
    if (!shown(element)) continue;
    let modal = element.getAttribute('aria-modal') === 'true';
    try { modal = modal || element.matches(':modal'); } catch { /* an old engine */ }
    if (modal && dialogShut(element)) modal = false;
    const layer = layerOf(element);
    const unit = layer ? consider(layer) : modal ? consider(element) : null;
    if (unit && modal) declared.add(unit);
  }
  // 2. What the pointer meets across the view: each layer counts the points
  // it takes (a transparent holder the pointer passes through takes none).
  const POINTS = [];
  for (const fy of [0.02, 0.1, 0.3, 0.5, 0.7, 0.9, 0.98]) for (const fx of [0.1, 0.3, 0.5, 0.7, 0.9]) POINTS.push([W * fx, H * fy]);
  let pagePoints = 0;
  for (const [x, y] of POINTS) {
    const at = hit(x, y);
    if (!at) continue;
    const unit = consider(layerOf(at));
    if (unit) { unit.hits += 1; unit.points.push([x, y]); } else pagePoints += 1;
  }
  const pointsCenter = hit(W / 2, H / 2);
  // A layer stands over the page only where page content lies beneath it: a
  // fixed shell that holds the page, or a background under the page's words,
  // is the page. Asked at the points it takes, else inside its own box.
  const overPage = unit => {
    // The points it took across the view, and a grid inside its own box (a
    // bar's one row of points may all fall between two paragraphs).
    const { left, top, right, bottom } = unit.box;
    const points = [...unit.points];
    for (const fy of [0.15, 0.5, 0.85]) {
      for (const fx of [0.1, 0.3, 0.5, 0.7, 0.9]) points.push([left + (right - left) * fx, top + (bottom - top) * fy]);
    }
    const parts = unit.cells ?? [unit.element];
    return points.some(([x, y]) => {
      const at = hit(x, y);
      return at !== null && parts.some(part => holds(part, at)) && pageBeneath(x, y, parts);
    });
  };
  // Asked of what could be the page itself: a sticky part (a header in the
  // page's flow stands over nothing until it sticks), a fixed layer the size
  // of the view (an application's shell, a background), or one that holds
  // most of the page's words. A popup in a corner over an empty margin is a
  // layer all the same.
  const couldBePage = unit => unit.position === 'sticky' || unit.covers >= 0.9
    || (pageWordCount() > 400 && `${unit.element.innerText ?? ''}`.length > pageWordCount() * 0.5);
  // A covering iframe need not have a fixed wrapper (absolute-positioned
  // promotions are common). An ordinary embedded frame in the flow is not
  // a layer: require visible page content beneath its hit-tested region.
  for (const frame of [...document.querySelectorAll('iframe, frame')].slice(0, 32)) {
    if (!shown(frame)) continue;
    const box = clip(rectOf(frame));
    const unit = { element: frame, box, points: [] };
    if (areaOf(box) >= 400 && overPage(unit)) consider(layerOf(frame) ?? frame);
  }
  // GHOSTLAYER32 (FC-0282): a layer counts by what a person can see of it. A dialog the page keeps shut — parked past the
  // view's edge by a transform or a position, or given no box — blocks nothing and shows nothing, though it says aria-modal:
  // it is no layer. Decided here, where layers are collected, so describe, `blocking`, the covering probe and dismiss all
  // agree; the dialog's own box decides (pageDialogGone, src/browser-page-visibility.mjs: aria-hidden only supports it). This
  // narrows and nothing else: a layer the pointer meets anywhere across the view, a painted backdrop over a good part of it,
  // a dialog with a control in view or in motion toward it, an ad-blocker wall, and any layer a wall's words (a check, a block,
  // a captcha, an ad blocker) or a frame's name apply to, all stay layers as they were.
  const dialogGone = (unit, kind, named, text) => {
    const element = unit.element;
    const dialogs = [...(element.matches(DIALOG) ? [element] : []), ...allUnder(element, DIALOG, 8)];
    if (dialogs.length === 0 || dialogs.length > 8 || unit.hits > 0 || kind === 'adblock') return false;
    // A holder around its dialogs (a backdrop's wrapper) is no more than they are: a painted cover over a good part of the view
    // keeps it (what else it holds is read with each dialog: `within`).
    if (!dialogs.includes(element) && unit.covers >= 0.25 && painted(element)) return false;
    const frameWords = allUnder(element, 'iframe, frame', 8).map(frame => `${frame.getAttribute('title') ?? ''} ${`${frame.getAttribute('src') ?? ''}`.split('?')[0]}`);
    const keep = () => (__APC_WALL_READING__)(`${named} ${text.slice(0, 3_000)} ${frameWords.join(' ')}`);
    return dialogs.every(each => (__APC_DIALOG_GONE__)(each, { keep, within: element }).gone);
  };
  // DEADEND23B B9: consent frame names are read only for a refusal's layer look.
  const consentHolders = input.consentFrames === true ? new Map() : null;
  const described = [];
  for (const unit of units) {
    const element = unit.element;
    // A dialog that says it is modal stands in front whatever lies beneath it.
    if (!declared.has(unit) && couldBePage(unit) && !overPage(unit)) continue;
    // Its words, a component's shadow roots too (a layer drawn inside one).
    const shadowed = allUnder(element, '*', 400).filter(each => each.shadowRoot).slice(0, 8)
      .flatMap(host => [...host.shadowRoot.children].map(child => maskedWords(child))).join('\n');
    const text = norm(`${element.innerText ?? ''}\n${shadowed}`);
    const controls = [];
    // The dialog a layer holds (its backdrop wrapper around it), and what it says of itself. (GHOSTLAYER32: the first that is
    // not kept shut off the view; a closed panel in a banner is not the banner's dialog, and a banner whose dialogs are all shut
    // is named by what it shows.)
    const heldDialogs = [...(element.matches(DIALOG) ? [element] : []), ...allUnder(element, DIALOG, 8)];
    const dialog = heldDialogs.find(each => !dialogShut(each)) ?? (holderShows(element, heldDialogs) ? null : heldDialogs[0] ?? null);
    let modal = false;
    for (const candidate of [element, ...allUnder(element, '[aria-modal="true"], dialog', 12)]) {
      let says = candidate.getAttribute('aria-modal') === 'true';
      try { says = says || candidate.matches(':modal'); } catch { /* an old engine */ }
      // (GHOSTLAYER32: not by a dialog that is not drawn, nor by one kept shut off the view.)
      if (says && shown(candidate) && !dialogShut(candidate)) modal = true;
    }
    const heading = allUnder(element, 'h1, h2, h3, h4, h5, h6, [role~="heading"], [class*="title" i], [class*="heading" i], [class*="headline" i]', 1)[0] ?? null;
    const holder = dialog ?? element;
    // Named as a person reads it, with what the page marks secret masked (a
    // secret heading is said as [masked], never its words).
    const named = spoken(norm(byIds(holder)) || norm(holder.getAttribute('aria-label') ?? '')
      || (heading && shown(heading) ? norm(maskedWords(heading)) : '') || firstLine(maskedWords(element)) || firstLine(shadowed) || (element.matches('iframe, frame') ? element.getAttribute('title') : ''), holder);
    const marks = [element, ...element.querySelectorAll('[class], [id]')].slice(0, 60).map(marksOf).join(' ');
    const kind = rules.kind(`${named} ${text.slice(0, 3_000)}`, marks);
    const recognized = kind === 'consent' ? rules.consentBasis(`${named} ${text.slice(0, 3_000)}`, marks) : null;
    if (dialogGone(unit, kind, named, text)) continue;
    // Frames it holds (a consent tool drawn in a frame): where each stands and
    // whether it is this site's; closed through the frame's own reader.
    const frames = [...(element.matches('iframe, frame') ? [element] : []), ...element.querySelectorAll('iframe, frame')].slice(0, 4).map(frame => {
      const box = clip(rectOf(frame));
      let sameSite = false;
      try { sameSite = !frame.getAttribute('src') || new URL(frame.getAttribute('src'), location.href).origin === location.origin; } catch { sameSite = false; }
      // (`said`: its name and address, all that is known of a frame that does not answer. FC-0268.)
      const held = areaOf(box) >= Math.max(400, areaOf(unit.box) * 0.25) ? { box: round(box), sameSite, said: `${wordsOf(frame)} ${`${frame.getAttribute('src') ?? ''}`.split('?')[0]}` } : null;
      // DEADEND23B B9: retain only; names are read after the zero-own-controls gate.
      if (held && consentHolders) consentHolders.set(held, frame);
      return held;
    }).filter(Boolean);
    // A table's header row that stays in view is the table's, never a layer to close.
    const tablePart = ['THEAD', 'TR', 'TH', 'TD', 'TABLE'].includes(element.tagName) || element.matches('[role~="rowgroup"], [role~="row"]');
    // A chat is said by its words, a box to write in, or a frame titled as one
    // (a frame alone is no chat: consent tools are drawn in frames too).
    const frameTitles = [...(element.matches('iframe, frame') ? [element] : []), ...element.querySelectorAll('iframe[title], frame[title]')].slice(0, 4).map(frame => frame.getAttribute('title')).join(' ');
    const chat = rules.chatLike(`${named} ${text.slice(0, 600)} ${frameTitles}`) || element.querySelector('textarea, [contenteditable]:not([contenteditable="false"])') !== null;
    if (!(light || tablePart)) controls.push(...controlsIn(element, holder));
    const { onClose, onContinue } = rules.implied(maskedWords(element).slice(0, 3_000));
    const unreached = [];
    const closes = closesAmong(controls, { kind, text, named, onClose, onContinue }, unreached);
    const close = closes[0] ?? null;
    // Empty (a backdrop): no words, no controls — and no frame drawing them.
    const empty = text.length === 0 && frames.length === 0 && (light ? element.querySelector(INTERACTIVE) === null : controls.length === 0);
    described.push({ unit, element, dialog, named, kind, recognized, text, modal, controls, close, closes, unreached, empty, tablePart, chat, frames,
      sticky: unit.position === 'sticky', asks: kind === 'adblock' && rules.adBlockWall(`${named} ${text.slice(0, 3_000)}`),
      ...(onClose || onContinue ? { implied: true } : {}), ...(onClose ? { agreesOnClose: true } : {}) });
  }
  // A layer blocks the page when it says so (aria-modal, a modal dialog),
  // when it takes most of what the pointer meets across the view, or a good
  // part of it while the page's scroll is held still. A backdrop — a painted
  // layer with no words and no controls over the page — serves the dialog in
  // front of it: that dialog blocks the page.
  const share = entry => entry.unit.hits / POINTS.length;
  const backdrops = described.filter(entry => entry.empty && entry.unit.covers >= 0.6 && painted(entry.element));
  const layers = described.filter(entry => !entry.empty);
  // (A part of the page that sticks — a header, a table's head — never blocks it by its share.)
  for (const entry of layers) if (!entry.tablePart && !entry.sticky && (share(entry) >= 0.45 || (locked && share(entry) >= 0.2))) entry.modal = true;
  if (backdrops.length > 0) {
    const over = entry => {
      const box = entry.unit.box;
      const at = hit((box.left + box.right) / 2, (box.top + box.bottom) / 2);
      return at !== null && holds(entry.element, at);
    };
    const served = layers.find(entry => entry.dialog !== null && over(entry))
      ?? layers.find(entry => !entry.tablePart && pointsCenter !== null && holds(entry.element, pointsCenter)) ?? null;
    if (served !== null) {
      served.modal = true;
      served.backdrop = backdrops[0].element;
    } else {
      // A painted backdrop over the page with nothing on it: the page is blocked all the same.
      const alone = backdrops[0];
      alone.modal = true;
      alone.named = '';
      layers.push(alone);
    }
  }
  const out = [];
  for (const entry of layers) {
    const { unit, element } = entry;
    if (input.automaticConsent === true && entry.kind === 'consent' && entry.recognized) {
      const { onClose, onContinue } = rules.implied(maskedWords(element).slice(0, 3_000));
      entry.closes = closesAmong(entry.controls, { kind: entry.kind, text: entry.text, named: entry.named, onClose, onContinue });
      if (entry.closes.length === 0 && entry.modal) {
        const accepts = entry.controls.filter(control => !control.disabled && control.at !== null
          && rules.automaticConsentRank(control.words, { kind: 'consent', modal: true, sole: true, consentPanel: input.consentPanel === true,
            navigates: control.navigates, submits: control.submits, ownForm: control.ownForm }) === 9);
        // One recognized accept affordance; no arbitrary choice between controls.
        if (accepts.length === 1) entry.closes.push({ words: accepts[0].words, at: accepts[0].at, rank: 9, controlId: accepts[0].controlId });
      }
      entry.close = entry.closes[0] ?? null;
    }
    const width = unit.box.right - unit.box.left;
    const height = unit.box.bottom - unit.box.top;
    const bar = entry.modal ? null
      : width >= W * 0.5 && height <= H * 0.45 && unit.box.top <= 4 ? 'top'
        : width >= W * 0.5 && height <= H * 0.45 && unit.box.bottom >= H - 4 ? 'bottom'
          : unit.position === 'sticky' ? 'sticky' : null;
    // Where the backdrop itself says a press on it closes the dialog: a
    // native dialog asked to close on any press outside it, or a backdrop
    // with no words and no control that carries a dismiss mark.
    let backdrop = null;
    if (entry.modal && !light) {
      const content = entry.dialog ?? null;
      for (const [fx, fy] of [[0.02, 0.02], [0.98, 0.02], [0.02, 0.98], [0.98, 0.98], [0.5, 0.02], [0.5, 0.98], [0.02, 0.5], [0.98, 0.5]]) {
        const x = W * fx;
        const y = H * fy;
        const at = hit(x, y);
        if (!at) continue;
        if (content !== null && at === content && content.tagName === 'DIALOG') {
          if (!inside(rectOf(content), x, y) && `${content.getAttribute('closedby') ?? ''}`.toLowerCase() === 'any') {
            backdrop = { x: Math.round(x), y: Math.round(y) };
            break;
          }
          continue;
        }
        if (content !== null && holds(content, at)) continue;
        if (!(holds(element, at) || (entry.backdrop && holds(entry.backdrop, at)))) continue;
        if (dismissingBackdrop(at)) { backdrop = { x: Math.round(x), y: Math.round(y) }; break; }
      }
    }
    const name = cut(entry.named, 80) || 'overlay';
    // (GHOSTLAYER32: a layer with no close it can press says where a control that would close it stands: out of the view
    // altogether, or in view with no point a press lands on (`unpressable`: the cause is not claimed). Never a claim that nothing
    // closes it beside a list that holds the control.)
    const unreachedWords = off => entry.closes.length > 0 ? [] : [...new Set(entry.unreached.filter(each => each.off === off).map(each => cut(each.words, 40)))].slice(0, 3);
    const outOfView = unreachedWords(true);
    const unpressable = unreachedWords(false);
    const saidWhole = entry.kind === 'consent' || light ? '' : spoken(maskedWords(element).split('\n').map(norm)
      .filter(line => line && line !== entry.named && !entry.controls.some(control => control.words === line)).join(' · '), element);
    const says = cut(saidWhole, 160);
    // A point where the pointer met it (a clear holder's card, not its middle).
    const met = unit.points[0] ?? (() => {
      const x = (unit.box.left + unit.box.right) / 2;
      const y = (unit.box.top + unit.box.bottom) / 2;
      const at = hit(x, y);
      return at !== null && (holds(element, at) || (unit.cells ?? []).some(cell => holds(cell, at))) ? [x, y] : null;
    })();
    out.push({
      name, kind: entry.kind, ...(consentControls ? { layerId: consentLayerId(element) } : {}), ...(entry.recognized ? { recognized: entry.recognized } : {}), modal: entry.modal, ...(bar ? { bar } : {}),
      covers: Math.round(unit.covers * 100) / 100, box: round(unit.box),
      ...(met ? { spot: { x: Math.round(met[0]), y: Math.round(met[1]) } } : {}),
      ...(says ? { says, ...(saidWhole.length > 160 ? { saysCut: true } : {}) } : {}),
      controls: entry.controls.filter(control => !control.disabled && control.words).slice(0, 8).map(control => control.words),
      ...(outOfView.length > 0 ? { outOfView } : {}), ...(unpressable.length > 0 ? { unpressable } : {}),
      // A part of the page that sticks in view (a table's head, a header with
      // no dialog of its own) is never closed; a sticky consent tool, offer or
      // notice is closed as any other.
      covering: !entry.tablePart && !entry.sticky && !entry.chat && ((entry.frames?.length ?? 0) > 0 || !bar) && overPage(unit),
      closes: entry.tablePart || (entry.sticky && entry.kind === 'dialog' && entry.dialog === null) ? [] : entry.closes,
      close: entry.tablePart || (entry.sticky && entry.kind === 'dialog' && entry.dialog === null) ? null : entry.close,
      ...(backdrop ? { backdrop } : {}), ...(entry.chat ? { chat: true } : {}), ...(entry.tablePart ? { table: true } : {}),
      ...(entry.sticky ? { sticky: true } : {}), ...(entry.asks ? { asks: true } : {}),
      ...(entry.implied ? { implied: true } : {}), ...(entry.agreesOnClose ? { agreesOnClose: true } : {}),
      ...(entry.frames?.length > 0 ? { frames: entry.frames } : {}),
      // DEADEND23B B9: raw controls count, including unnamed/disabled ones, excludes an owned control.
      ...(consentHolders && complete && consentControlsComplete && !light && entry.modal && entry.kind === 'dialog' && entry.controls.length === 0
        && !element.matches('iframe, frame') && entry.frames.length > 0
        ? { consentFrameRead: entry.frames.map(held => ({ box: held.box, kind: rules.consentBasis(wordsOf(consentHolders.get(held)), marksOf(consentHolders.get(held))) !== null ? 'consent' : 'dialog' })) } : {}),
      front: pointsCenter !== null && holds(element, pointsCenter),
      element, backdropElement: entry.backdrop ?? null, ...(unit.cells ? { cells: unit.cells } : {}),
    });
  }
  // In front first: what blocks the page (the one over the view's middle
  // first, then the widest), then the bars.
  out.sort((a, b) => Number(b.modal) - Number(a.modal) || Number(b.front) - Number(a.front) || b.covers - a.covers);
  if (out.some(entry => entry.modal)) {
    const stack = (__APC_FRONT_DIALOGS__)(document, selector => allUnder(document, selector, 60), shown, true,
      () => (__APC_MENU_OPENERS__)(document, selector => allUnder(document, selector, 60), shown, typeof input.menuShown?.opener === 'string' ? { opener: input.menuShown.opener, items: input.menuShown.items } : null));
    const stacked = stack.census.length >= 2;
    const dialogName = modal => {
      const heading = allUnder(modal, 'h1, h2, h3, h4, h5, h6, [role~="heading"]', 1)[0] ?? null;
      return cut(spoken(norm(byIds(modal)) || norm(modal.getAttribute('aria-label') ?? '') || (heading && shown(heading) ? norm(maskedWords(heading)) : ''), modal), 80);
    };
    if (stacked || (stack.census.length === 1 && stack.front.length === 0)) for (const entry of out) {
      if (entry.modal !== true) continue; // (a layer that merely holds the dialogs, a portal root, is no dialog in front)
      const mine = stack.census.filter(modal => holds(entry.element, modal) || holds(modal, entry.element));
      if (mine.length === 0) continue;
      const fronts = mine.filter(modal => stack.front.includes(modal));
      if (fronts.length === 0) { entry.behind = true; if (stacked) entry.stacked = true; continue; }
      entry.inFront = true;
      if (stacked) entry.stacked = true;
      if (stacked && entry.controls.length === 0 && !entry.close
        && allUnder(entry.element, 'button, [role~="button"], a[href], input[type="button"], input[type="submit"], input[type="image"], input[type="reset"]', 12)
          .some(control => shown(control) && control.disabled !== true && control.getAttribute('aria-disabled') !== 'true')) entry.unnamedControl = true;
      const inner = fronts.filter(modal => modal !== entry.element && holds(entry.element, modal) && !holds(modal, entry.element)).map(dialogName).filter(Boolean);
      if (inner.length > 0) entry.frontNames = inner.slice(0, 4);
    }
  }
  // Recovery binds the saved ranked node to the actual hit control. Finding
  // another safe close with the same words elsewhere in the layer is no proof
  // that the saved point remains safe (it may now hold a navigation link).
  if (input.verify?.layer) {
    const wanted = input.verify.layer;
    const { x, y, words } = input.verify;
    const overlaps = (a, b) => a && b && Math.max(0, Math.min(a.right, b.right) - Math.max(a.left, b.left))
      * Math.max(0, Math.min(a.bottom, b.bottom) - Math.max(a.top, b.top))
      / Math.max(1, (b.right - b.left) * (b.bottom - b.top)) >= 0.5;
    const matching = out.filter(entry => entry.name === wanted.name && entry.kind === 'consent'
      && (wanted.layerId === undefined || entry.layerId === wanted.layerId)
      && ['words', 'words+platform'].includes(entry.recognized)
      && overlaps(entry.box, wanted.box) && overlaps(wanted.box, entry.box));
    const layer = matching.length === 1 ? matching[0] : null;
    const dialog = layer ? (layer.element.matches(DIALOG) ? layer.element : allUnder(layer.element, DIALOG, 1)[0] ?? layer.element) : null;
    const at = Number.isFinite(x) && Number.isFinite(y) ? hit(x, y) : null;
    const control = at ? controlAt(at) : null;
    const controlId = control ? consentControlId(control) : null;
    const sameControl = typeof input.verify.controlId === 'string' && controlId === input.verify.controlId;
    const ranked = layer?.closes.find(close => close.controlId === controlId && close.words === words
      && layer.closes.every(other => (other.rank === 1 ? 4 : other.rank) >= (close.rank === 1 ? 4 : close.rank)));
    const verified = Boolean(complete && layer && control && sameControl && holds(dialog, control)
      && wordsOf(control) === words && ranked);
    return { verified, ...(!verified ? { reason: 'moved' } : {}), ms: Date.now() - started };
  }
  // An ad-blocker wall: a layer that blocks the page, or a bar at the view's
  // edge over a good part of it, whose words say it saw an ad blocker or ask
  // for it to go — never words in the page's own flow, never a class or id.
  let adBlock = null;
  const inLayer = out.find(entry => entry.kind === 'adblock' && entry.asks && (entry.modal || (entry.bar && entry.covers >= 0.06)));
  if (inLayer) adBlock = { name: inLayer.name };
  // The layer something belongs to: the layer itself, or the backdrop it stands on.
  const unitHolding = element => out.find(entry => holds(entry.element, element)
    || (entry.cells ?? []).some(cell => holds(cell, element))
    || (entry.backdropElement !== null && holds(entry.backdropElement, element))) ?? null;
  const publicOf = entry => {
    if (!entry) return null;
    const { element: _element, front: _front, backdropElement: _backdrop, cells: _cells, asks: _asks, veil: _veil, consentFrameRead: _consentFrameRead, ...rest } = entry;
    return rest;
  };

  // Whether a layer still stands where it stood: at each point, what the
  // pointer meets is page content, or a layer over under half of that place.
  let probe;
  if (input.probe && typeof input.probe === 'object' && input.probe.box) {
    const was = input.probe.box;
    const points = (Array.isArray(input.probe.points) ? input.probe.points : [])
      .filter(point => Number.isFinite(point?.x) && Number.isFinite(point?.y) && point.x >= 0 && point.x < W && point.y >= 0 && point.y < H);
    let checked = 0;
    let standing = 0;
    for (const { x, y } of points) {
      const at = hit(x, y);
      if (!at) continue;
      checked += 1;
      const layer = layerOf(at) ?? (at.closest?.(DIALOG) ?? null);
      if ((layer !== null && overlapOf(clip(rectOf(layer)), was) >= 0.5)
        || out.some(entry => holds(entry.element, at) && (entry.modal || entry.covering))) standing += 1;
    }
    probe = { checked, standing, freed: checked > 0 && standing === 0 };
  }

  // A scroller that moves an element: its nearest holder that scrolls, else the page.
  const scrolls = element => /(auto|scroll)/u.test(style(element).overflowY) && element.scrollHeight > element.clientHeight + 4;
  // A holder that turns sideways (a carousel of cards, a wide table's wrapper):
  // words past its edge are brought in by a sideways wheel, never read as
  // kept out of sight. FIX11, 12 Oct 2026.
  const scrollsAcross = element => /(auto|scroll)/u.test(style(element).overflowX) && element.scrollWidth > element.clientWidth + 4;
  const scrollerOf = element => {
    for (let at = parentOf(element); at && at !== body && at !== document.documentElement; at = parentOf(at)) {
      if (at.nodeType === 1 && scrolls(at)) return at;
    }
    return null;
  };
  const scrollRootAt = (x, y) => {
    for (let at = hit(x, y); at && at !== body && at !== document.documentElement; at = parentOf(at)) {
      if (at.tagName === 'IFRAME') return undefined;
      if (at.nodeType === 1 && scrolls(at)) return at;
    }
    return null;
  };
  // Where to rest the pointer so a wheel turns this scroller (null: the page):
  // over it, over no layer, a few pixels off each time as a hand rests.
  const aimFor = scroller => {
    const box = scroller === null ? { left: 0, top: 0, right: W, bottom: H } : clip(rectOf(scroller));
    if (box.right - box.left < 8 || box.bottom - box.top < 8) return null;
    for (const fy of [0.5, 0.35, 0.65, 0.2, 0.8]) {
      for (const fx of [0.5, 0.3, 0.7, 0.12, 0.88]) {
        const x = box.left + (box.right - box.left) * fx + (Math.random() - 0.5) * 6;
        const y = box.top + (box.bottom - box.top) * fy + (Math.random() - 0.5) * 6;
        const at = hit(x, y);
        if (!at || out.some(entry => (entry.modal || entry.bar) && (holds(entry.element, at)
          || (entry.cells ?? []).some(cell => holds(cell, at))
          || (entry.backdropElement !== null && holds(entry.backdropElement, at))))) continue;
        if (scrollRootAt(x, y) === scroller) return { x: Math.round(x), y: Math.round(y) };
      }
    }
    return null;
  };
  // Where a wheel rests to turn a holder sideways: over the holder, over no
  // layer, with nothing between that turns (a wheel there would turn that instead).
  const aimAcrossFor = holder => {
    const box = clip(rectOf(holder));
    if (box.right - box.left < 8 || box.bottom - box.top < 8) return null;
    for (const fy of [0.5, 0.35, 0.65, 0.2, 0.8]) {
      for (const fx of [0.5, 0.3, 0.7, 0.12, 0.88]) {
        const x = box.left + (box.right - box.left) * fx + (Math.random() - 0.5) * 6;
        const y = box.top + (box.bottom - box.top) * fy + (Math.random() - 0.5) * 6;
        const at = hit(x, y);
        if (!at || !holds(holder, at) || out.some(entry => (entry.modal || entry.bar) && (holds(entry.element, at)
          || (entry.cells ?? []).some(cell => holds(cell, at))
          || (entry.backdropElement !== null && holds(entry.backdropElement, at))))) continue;
        let between = false;
        for (let up = at; up && up !== holder; up = parentOf(up)) {
          if (up.nodeType === 1 && (scrolls(up) || scrollsAcross(up))) { between = true; break; }
        }
        if (!between) return { x: Math.round(x), y: Math.round(y) };
      }
    }
    return null;
  };
  // A clear pseudo-element over a point (a card's stretched link) paints nothing there.
  const clearPseudo = element => ['::before', '::after'].every(part => {
    const look = getComputedStyle(element, part);
    return look.content === 'none' || look.content === 'normal' || (/^(?:transparent|rgba\([^)]*,\s*0\))$/u.test(look.backgroundColor)
      && look.backgroundImage === 'none' && `${look.backdropFilter ?? 'none'}` === 'none' && /^(?:none|""|'')$/u.test(look.content));
  });
  // What the pointer meets over some words may be clear (a transparent
  // holder, no words of its own, nothing painted, or only a clear
  // pseudo-element over the point): a person sees through it.
  const seeThrough = (at, target, x, y) => {
    for (let element = at, depth = 0; element && depth < 12; element = parentOf(element), depth += 1) {
      if (element.nodeType !== 1 || holds(element, target)) return true;
      const own = [...element.getClientRects()].some(rect => inside(rect, x, y));
      if (!own && clearPseudo(element)) continue;
      const look = style(element);
      const clear = /^(?:transparent|rgba\([^)]*,\s*0\))$/u.test(look.backgroundColor) && look.backgroundImage === 'none'
        && `${look.backdropFilter ?? 'none'}` === 'none' && look.filter === 'none' && look.boxShadow === 'none'
        && !['IMG', 'VIDEO', 'CANVAS', 'SVG', 'svg', 'IFRAME', 'INPUT', 'TEXTAREA', 'SELECT', 'BUTTON'].includes(element.tagName);
      if (!clear) return false;
      if ([...element.childNodes].some(node => node.nodeType === 3 && node.data.trim())) return false;
    }
    return false;
  };
  // The pointer meets the words' own element there: it, or something inside
  // it — or a holder around it only where the element lets the pointer
  // through (pointer-events: none) at a point of its own box.
  const meets = (element, at, x, y) => {
    if (holds(element, at)) return true;
    if (!holds(at, element)) return false;
    return style(element).pointerEvents === 'none' && [...element.getClientRects()].some(rect => inside(rect, x, y));
  };
  // Layers the pointer passes through that still paint over what lies under
  // them (pointer-events: none): a loading veil, a fade, a watermark — found
  // once a look, bounded; each seen over a point only where it paints above
  // what is there (a later stacking level, or the same one later in the page).
  let veils = shared?.veils ?? null;
  const veilsNow = () => {
    if (veils !== null) return veils;
    veils = [];
    if (shared) shared.veils = veils;
    const walker = document.createTreeWalker(body ?? document.documentElement, NodeFilter.SHOW_ELEMENT);
    let seen = 0;
    for (let element = walker.nextNode(); element && seen < 6_000 && veils.length < 24; element = walker.nextNode(), seen += 1) {
      if (veils.some(veil => veil.contains(element))) continue;
      const rect = element.getBoundingClientRect();
      if (rect.right <= 0 || rect.bottom <= 0 || rect.left >= W || rect.top >= H || rect.width * rect.height < W * H * 0.01) continue;
      const look = style(element);
      if (look.pointerEvents !== 'none' || !/^(?:fixed|absolute|sticky)$/u.test(look.position) || !shown(element)) continue;
      let opacity = 1;
      for (let at = element, depth = 0; at && at.nodeType === 1 && depth < 30; at = parentOf(at), depth += 1) opacity *= Number(style(at).opacity) || 0;
      const alpha = (() => {
        const match = /rgba?\(([^)]*)\)/u.exec(look.backgroundColor);
        if (!match) return 0;
        const parts = match[1].split(/[,\s/]+/u).filter(Boolean);
        return parts.length >= 4 ? Number(parts[3]) : 1;
      })();
      const paints = alpha >= 0.35 || look.backgroundImage !== 'none' || `${look.backdropFilter ?? 'none'}` !== 'none';
      if (paints && opacity >= 0.35) veils.push(element);
    }
    return veils;
  };
  // Which of two elements paints above the other where they meet: compared
  // below the nearest holder they share — the stacking level each side sets
  // there (z-index on a positioned box, the one nearest that holder), then a
  // positioned box over one in the flow, then the later in the page.
  const sideOf = (element, shared) => {
    let level = null;
    let positioned = false;
    for (let at = element, depth = 0; at && at !== shared && at.nodeType === 1 && at !== document.documentElement && depth < 400; at = parentOf(at), depth += 1) {
      const look = style(at);
      if (look.position !== 'static') {
        positioned = true;
        if (look.zIndex !== 'auto') level = Number(look.zIndex) || 0;
      }
    }
    return { level: level ?? 0, positioned };
  };
  const paintsAbove = (over, under) => {
    const around = new Set();
    for (let at = under, depth = 0; at && depth < 400; at = parentOf(at), depth += 1) around.add(at);
    let shared = null;
    for (let at = over, depth = 0; at && depth < 400; at = parentOf(at), depth += 1) if (around.has(at)) { shared = at; break; }
    const a = sideOf(over, shared);
    const b = sideOf(under, shared);
    if (a.level !== b.level) return a.level > b.level;
    if (a.positioned !== b.positioned) return a.positioned;
    return Boolean(under.compareDocumentPosition(over) & Node.DOCUMENT_POSITION_FOLLOWING);
  };
  // Opaque boxes stacked over some words, found by where they stand — the
  // pointer passes through one that lets it (pointer-events: none), and a
  // small one may lie between the points a look takes: a fixed, sticky or
  // absolute element, painted opaque (a colour, a picture, a blur — or a
  // picture, a video or a frame itself), whose shown box (what its holders
  // let show) lies over a line of the words and which paints above them by
  // its stacking level or its later place — whatever its share of the view.
  // Found once a look, bounded.
  const alphaOf = color => {
    const value = `${color ?? ''}`.trim();
    if (value === '' || value === 'transparent') return 0;
    const match = /^rgba?\(([^)]*)\)$/u.exec(value);
    const parts = match ? match[1].split(/[,\s/]+/u).filter(Boolean) : null;
    const alpha = parts ? (parts.length >= 4 ? parts[3] : '1') : (/\/\s*([\d.]+%?)\s*\)$/u.exec(value)?.[1] ?? '1');
    return alpha.endsWith('%') ? Number(alpha.slice(0, -1)) / 100 : Number(alpha);
  };
  const REPLACED = ['IMG', 'VIDEO', 'CANVAS', 'svg', 'SVG', 'IFRAME', 'OBJECT', 'EMBED', 'PICTURE'];
  const opaqueBox = element => {
    const look = style(element);
    if (`${look.clipPath ?? 'none'}` !== 'none' || look.visibility !== 'visible') return false;
    let opacity = 1;
    for (let at = element, depth = 0; at && at.nodeType === 1 && depth < 30; at = parentOf(at), depth += 1) opacity *= Number(style(at).opacity);
    if (!(opacity >= 0.6)) return false;
    return REPLACED.includes(element.tagName) || alphaOf(look.backgroundColor) >= 0.6 || look.backgroundImage !== 'none'
      || `${look.backdropFilter ?? 'none'}` !== 'none';
  };
  // What of an element its holders let show: each holder that clips it (one
  // whose overflow is not visible, from its containing block up) cuts its box.
  const shownBoxOf = element => {
    let box = rectOf(element);
    let mode = style(element).position;
    for (let at = parentOf(element), depth = 0; at && at.nodeType === 1 && at !== body && at !== document.documentElement && depth < 60; at = parentOf(at), depth += 1) {
      const look = style(at);
      const contains = look.transform !== 'none' || look.filter !== 'none' || /paint|strict|content/u.test(`${look.contain ?? ''}`);
      if (mode === 'fixed' && !contains) continue;
      if (mode === 'absolute' && look.position === 'static' && !contains) continue;
      if (/(hidden|clip|auto|scroll)/u.test(`${look.overflowX} ${look.overflowY}`)) {
        const holder = rectOf(at);
        box = { left: Math.max(box.left, holder.left), top: Math.max(box.top, holder.top), right: Math.min(box.right, holder.right),
          bottom: Math.min(box.bottom, holder.bottom) };
        if (box.right <= box.left || box.bottom <= box.top) return box;
      }
      mode = look.position === 'fixed' || look.position === 'absolute' ? look.position : 'static';
    }
    return box;
  };
  let stacked = shared?.stacked ?? null;
  const stackedNow = () => {
    if (stacked !== null) return stacked;
    stacked = [];
    if (shared) shared.stacked = stacked;
    let visits = 0;
    let roots = 0;
    const walk = root => {
      const walker = document.createTreeWalker(root, NodeFilter.SHOW_ELEMENT);
      for (let element = walker.nextNode(); element && visits < 40_000 && stacked.length < 200; element = walker.nextNode()) {
        visits += 1;
        if (element.shadowRoot && roots < 60) { roots += 1; walk(element.shadowRoot); }
        const rect = element.getBoundingClientRect();
        if (rect.width < 2 || rect.height < 2 || rect.right <= 0 || rect.bottom <= 0 || rect.left >= W || rect.top >= H) continue;
        const position = style(element).position;
        if (position !== 'fixed' && position !== 'absolute' && position !== 'sticky') continue;
        if (!shown(element) || !opaqueBox(element)) continue;
        const box = shownBoxOf(element);
        if (box.right - box.left >= 2 && box.bottom - box.top >= 2) stacked.push({ element, box });
      }
    };
    if (body) walk(body);
    return stacked;
  };
  // The opaque box over a line of an element's words (null: none): over
  // most of the line's height and a few pixels of its width.
  const boxOver = (element, rect) => {
    const lineHeight = rect.bottom - rect.top;
    const lineWidth = rect.right - rect.left;
    if (lineHeight <= 0 || lineWidth <= 0) return null;
    for (const { element: cover, box } of stackedNow()) {
      const width = Math.min(box.right, rect.right) - Math.max(box.left, rect.left);
      const height = Math.min(box.bottom, rect.bottom) - Math.max(box.top, rect.top);
      if (width < Math.min(6, lineWidth / 2) || height < lineHeight * 0.4) continue;
      if (holds(cover, element) || holds(element, cover)) continue;
      if (paintsAbove(cover, element)) return cover;
    }
    return null;
  };
  const veilOver = (element, x, y) => veilsNow().find(veil => !holds(veil, element) && inside(rectOf(veil), x, y) && paintsAbove(veil, element)) ?? null;
  // What covers an element's words at a point (null: a person sees them
  // there): what the pointer meets, unless it is the words' own element or
  // clear; else a veil painted above them.
  const coverAt = (element, x, y) => {
    if (x < 0 || x >= W || y < 0 || y >= H) return null;
    const at = hit(x, y);
    if (at && !meets(element, at, x, y) && !seeThrough(at, element, x, y)) return at;
    return veilOver(element, x, y);
  };
  // The part of a layer that stands over a point: the largest piece holding
  // what the pointer met that is not most of the view (a clear holder's
  // popup, not the holder).
  const pieceOver = (at, layer) => {
    let piece = at;
    for (let element = at, depth = 0; element && depth < 40; element = parentOf(element), depth += 1) {
      if (element.nodeType !== 1) continue;
      if (areaOf(clip(rectOf(element))) > W * H * 0.6) break;
      piece = element;
      if (element === layer) break;
    }
    return piece;
  };
  let evidence;
  // A1 (FINISHCARD): the card reading is taken LAST, after this look's answer is made, and only in what is left of the look's own
  // time (the screen's bound): no other reading of the look can come back different for it (round 3f's M1: on a page of
  // 390,000 elements the reading, taken before the screen, left the screen empty). No time left: no card is said.
  let cardLater = null;
  const cardEnd = until + 400;
  let missingReadStatus = 'unknown';
  let refLost = null;
  let refMs = null;
  if (refs && !input.words) refLost = 'ref_lost';
  const wanted = typeof input.words === 'string' ? asRead(input.words) : '';
  if (wanted.length > 0) {
    // The words, in the page's text and its open shadow roots: each text that
    // holds them, else the deepest element whose text does (words split
    // across a line's parts).
    const found = [];
    let visited = 0;
    // A text of plain letters (ASCII: its compatibility form is itself) that
    // does not hold the words' first word is passed over cheaply.
    const firstWord = wanted.split(' ')[0];
    // Keep these whole-value boundaries identical to task-answer-search.
    // Match the complete value, not a price prefix or part of another word.
    const valueAt = (text, from = 0) => {
      for (let at = text.indexOf(wanted, from); at >= 0; at = text.indexOf(wanted, at + 1)) {
        const end = at + wanted.length;
        if ((at === 0 || !/[\p{L}\p{N}]/u.test(text[at - 1]))
          && (end === text.length || !/[\p{L}\p{N}]/u.test(text[end]))
          && !(/^\d/u.test(wanted) && /(?:\d[.,]|[-−]\s*)$/u.test(text.slice(0, at)))
          && !(/\d$/u.test(wanted) && /^[.,]\d/u.test(text.slice(end)))) return at;
      }
      return -1;
    };
    // The same mapped range builder serves a text node and split inline
    // text. Never fall back to selecting a whole element on a failed match.
    // `loose` reads a box's edge as the space the screen's text puts there
    // (a flex row's "vs." beside its "Red Sox"), for words nothing holds as given.
    const rangeWithin = (target, unique = false, loose = false) => {
      const nodes = [];
      if (target.nodeType === 3) nodes.push(target);
      else {
        // Inline-block edges separate words, not currency/decimal pieces.
        // Blockified flex/grid children and cells remain hard boundaries.
        const visit = (element, depth = 0) => {
          if (depth > 60 || nodes.length >= 5_000) return;
          const boxes = element.children.length <= 256 && element.childNodes.length <= 600
            ? [...element.children].filter(child => style(child).display !== 'none') : [];
          const separate = boxes.length >= 2 && boxes.every(child => style(child).display === 'inline-block')
            && ![...element.childNodes].some(child => child.nodeType === 3 && child.data.trim());
          let previous = null, spaced = false;
          for (const child of element.childNodes) {
            if (nodes.length >= 5_000) break;
            if (child.nodeType === 3) { nodes.push(child); spaced ||= /\s/u.test(child.data); continue; }
            if (child.nodeType !== 1 || ['SCRIPT', 'STYLE', 'TEMPLATE', 'NOSCRIPT'].includes(child.tagName)) continue;
            const display = style(child).display;
            const boundary = !['inline', 'inline-block', 'contents'].includes(display) || child.tagName === 'BR';
            if (separate && display === 'inline-block') {
              const before = lower(previous?.innerText), words = lower(child.innerText);
              const meet = `${before.slice(-1)}${words.slice(0, 1)}`;
              const cells = /(?:^|\s)(?:gridcell|cell|columnheader|rowheader)(?:\s|$)/u
                .test(`${previous?.getAttribute('role') ?? ''} ${child.getAttribute('role') ?? ''}`);
              // Match verify's apart(): words may separate; digits and marks
              // continuing one price do not. Declared cells always separate.
              if (!spaced && before && words && (cells || (before.length >= 2 && words.length >= 2
                && /^[\p{L}\p{N}]{2}$/u.test(meet) && !/^\p{N}{2}$/u.test(meet)))) nodes.push(null);
              previous = child;
              spaced = false;
            }
            if (boundary) nodes.push(null);
            visit(child, depth + 1);
            if (boundary) nodes.push(null);
          }
        };
        visit(target);
      }
      let flat = '';
      const map = [];
      let space = true;
      for (const node of nodes) {
        if (node === null) { flat += '\n'; map.push(null); space = true; continue; }
        // A base and its combining marks normalize together. The map keeps
        // raw UTF-16 offsets even when a compatibility character expands.
        for (const match of node.data.matchAll(/\P{M}\p{M}*|\p{M}+/gu)) {
          for (const character of match[0].normalize('NFKC').toLowerCase()) {
            // A character a person does not read is not part of the words.
            if (unread.test(character)) continue;
            if (/\s/u.test(character)) {
              if (!space) { flat += ' '; map.push([node, match.index, match.index + match[0].length]); }
              space = true;
              continue;
            }
            space = false;
            flat += character;
            for (let part = 0; part < character.length; part += 1) map.push([node, match.index, match.index + match[0].length]);
          }
        }
      }
      // Each place the value stands, as [start, end) in flat: as given; or,
      // loose, its words with no spaces against the page's with none (each
      // place still whole: no letter or digit, no price's own digits, beside it).
      const places = function* () {
        if (!loose) {
          for (let at = valueAt(flat); at >= 0; at = valueAt(flat, at + 1)) yield [at, at + wanted.length];
          return;
        }
        const kept = [];
        let bare = '';
        for (let at = 0; at < flat.length; at += 1) if (!/\s/u.test(flat[at])) { bare += flat[at]; kept.push(at); }
        const want = wanted.replace(/\s+/gu, '');
        for (let hit = bare.indexOf(want); hit >= 0 && want.length > 0; hit = bare.indexOf(want, hit + 1)) {
          const start = kept[hit], end = kept[hit + want.length - 1] + 1;
          if ((start > 0 && /[\p{L}\p{N}]/u.test(flat[start - 1])) || (end < flat.length && /[\p{L}\p{N}]/u.test(flat[end]))
            || (/^\d/u.test(want) && /(?:\d[.,]|[-−]\s*)$/u.test(flat.slice(0, start)))
            || (/\d$/u.test(want) && /^[.,]\d/u.test(flat.slice(end)))) continue;
          yield [start, end];
        }
      };
      let selected = null;
      for (const [at, end] of places()) {
        const fragments = new Set(map.slice(at, end).filter(Boolean).map(([node]) => node));
        // A Range can include hidden text but report boxes for its visible
        // fragment. Every fragment spelling the value must itself be shown.
        if ([...fragments].some(node => !node.parentElement || !shown(node.parentElement))) continue;
        const [startNode, startOffset] = map[at];
        const [endNode, , endOffset] = map[end - 1];
        const range = document.createRange();
        range.setStart(startNode, startOffset);
        range.setEnd(endNode, endOffset);
        // A ref resolves a member first, then needs one whole-value range
        // inside the resolved element.  Accepting the first of two values in
        // a freshly virtualized member would frame the wrong sibling.
        if (!unique) return range;
        if (selected !== null) return null;
        selected = range;
      }
      return selected;
    };
    // A finish ref narrows the V0 text walk to the member that verify chose.
    // `resolve` independently rechecks the member key, list signature and
    // whole value on every call; no text-only fallback is permitted for a
    // supplied ref.  The range callback keeps its final value check identical
    // to the V0 framing walk below.
    const ref = typeof input.ref === 'string' && input.ref.length > 0 ? input.ref : null;
    const resolveRef = () => {
      if (ref === null) return null;
      const started = globalThis.performance?.now?.() ?? Date.now();
      const answer = refs.resolve(ref, input.words, element => rangeWithin(element, true) !== null);
      const elapsed = (globalThis.performance?.now?.() ?? Date.now()) - started;
      const measured = Number.isFinite(elapsed) && elapsed >= 0 ? Math.round(elapsed * 100) / 100 : null;
      // A fast WeakRef hit after a slow path/member recovery must not erase
      // the recovery cost from this finish receipt.
      if (measured !== null) refMs = Math.max(refMs ?? 0, measured);
      return answer;
    };
    const resolved = resolveRef();
    if (ref !== null && resolved === null) {
      refLost = 'ref_lost';
      evidence = { found: false };
    } else {
      const scoped = resolved?.element ?? null;
      // The answer range is still what proves the exact value, but a list
      // member that can fit in the viewport is the thing a reviewer needs to
      // see.  A taller member remains range-led: requiring all of it would
      // make a valid answer permanently unshowable.
      const memberBox = resolved?.member ? rectOf(resolved.member) : null;
      const memberFrame = memberBox && memberBox.width > 1 && memberBox.height > 1
        && memberBox.width <= W + 1 && memberBox.height <= H + 1 ? resolved.member : null;
    // Inline wrappers do not create value boundaries: "$10<sup>.99</sup>"
    // is the same price as one text node. Stop at its containing text block.
    const textContext = element => {
      let context = element;
      for (let depth = 0; depth < 20; depth += 1) {
        const parent = context.parentElement;
        if (!parent || parent.nodeType !== 1 || parent === body) break;
        if (!['inline', 'inline-block', 'contents'].includes(style(context).display)) break;
        context = parent;
      }
      return context;
    };
    // The element that holds the whole value: its range's common ancestor
    // ("The <b>gate</b> <i>code</i> is 4471": the line, never the first
    // part's own <b>, over whose words the next part would read as a cover).
    const holderOf = range => {
      let at = range.startContainer?.nodeType === 1 ? range.startContainer : range.startContainer?.parentElement ?? null;
      while (at && at !== range.endContainer && !at.contains?.(range.endContainer)) at = at.parentElement;
      return at;
    };
    // (A loose range's own text has no space at a box's edge: it is checked
    // without its spaces.)
    const squash = value => asRead(value).replace(/\s+/gu, '');
    const candidate = (element, target, loose = false) => {
      const range = rangeWithin(target, false, loose);
      if (range === null) return null;
      const holder = holderOf(range) ?? element;
      return { element: holder, frameElement: memberFrame ?? holder, range, current: () => {
        if (holder.isConnected === false || target.isConnected === false || !shown(holder)
          || memberFrame?.isConnected === false || memberFrame && !shown(memberFrame)) return false;
        // A synchronously virtualized member may have replaced the original
        // node between the first lookup and geometry.  Do not frame its old
        // range; the following isolated look may resolve the fresh member.
        if (ref !== null && resolveRef()?.element !== scoped) return false;
        const fresh = rangeWithin(target, false, loose);
        return fresh !== null && fresh.startContainer === range.startContainer && fresh.startOffset === range.startOffset
          && fresh.endContainer === range.endContainer && fresh.endOffset === range.endOffset
          && (loose ? squash(range.toString()) === squash(wanted) : asRead(range.toString()) === wanted);
      } };
    };
    const walkTexts = start => {
      const walker = document.createTreeWalker(start, NodeFilter.SHOW_TEXT);
      for (let node = walker.nextNode(); node && visited < 120_000 && found.length < 40; node = walker.nextNode()) {
        visited += 1;
        const element = node.parentElement;
        if (!element || ['SCRIPT', 'STYLE', 'TEMPLATE', 'NOSCRIPT', 'OPTION'].includes(element.tagName)) continue;
        const data = node.data;
        // eslint-disable-next-line no-control-regex
        if (!/[^\u0000-\u007f]/u.test(data) && !data.toLowerCase().includes(firstWord)) continue;
        if (valueAt(lower(data)) < 0) continue;
        const context = textContext(element);
        const hit = candidate(context, context);
        if (hit !== null) found.push(hit);
      }
    };
    if (scoped ?? body) walkTexts(scoped ?? body);
    let hosts = 0;
    // A host inside another open shadow root (a component inside a
    // component, as a real storefront nests its own web components) is
    // walked too: each newly opened root joins the same worklist a
    // light-DOM scan starts, so nesting of any depth is reached — never
    // only the first shadow layer under the document or a scoped element.
    let stopHosts = false;
    const shadowRoots = (scoped ?? body) ? [scoped ?? body] : [];
    // Only a small, plain body can establish this negative. Reuse the host
    // census and textContent the exact matcher already reads; no second walk.
    // One token, or two alphabetic words: neither can enter the unordered
    // pieces matcher (which needs a number or three distinct content words).
    let plainBody = input.finishMissingRead === true && ref === null && body && !body.shadowRoot
      && /^(?:[a-z0-9]+|[a-z]+ [a-z]+)$/u.test(wanted);
    for (let at = 0; at < shadowRoots.length && !stopHosts; at += 1) {
      const elements = shadowRoots[at].querySelectorAll('*');
      if (plainBody && elements.length > 48) plainBody = false;
      for (const host of elements) {
        if (found.length >= 40 || hosts >= 300 || Date.now() > until + 300) { stopHosts = true; break; }
        const shadow = host.shadowRoot;
        if (plainBody && (shadow || !/^(?:P|DIV|SPAN|MAIN|SECTION|ARTICLE|H[1-6]|UL|OL|LI|B|I|EM|STRONG|BR)$/u.test(host.tagName))) plainBody = false;
        if (!shadow) continue;
        hosts += 1;
        walkTexts(shadow);
        shadowRoots.push(shadow);
      }
    }
    // Words the page says as one block of text a person reads whole, though
    // no single text node spells them: split across the inline parts a
    // template paints around them (a highlight's mark, nested spans), in the
    // document or a component's open shadow root, or carried inside
    // characters a person does not read. Each block of text — the same
    // grouping the nearest-words reader uses — is read as one, with that
    // reader's own folding (whitespace classes collapsed, the unread
    // characters dropped, case as ever), and where the value stands whole in
    // it, it is framed by the same range builder as every other place, its
    // hidden parts still rejected fragment by fragment.
    if (found.length === 0 && (scoped ?? body)) {
      const blockOf = element => {
        let at = element;
        for (let depth = 0; depth < 20 && at.parentElement && at.parentElement !== body; depth += 1) {
          if (!['inline', 'inline-block', 'contents'].includes(style(at).display)) break;
          at = at.parentElement;
        }
        return at;
      };
      const blocks = new Map();
      const blockRoots = [scoped ?? body];
      let blockVisits = 0;
      for (let at = 0; at < blockRoots.length; at += 1) {
        const walker = document.createTreeWalker(blockRoots[at], NodeFilter.SHOW_TEXT);
        for (let node = walker.nextNode(); node && blockVisits < 60_000
          && (blockVisits % 256 !== 0 || Date.now() < until + 300); node = walker.nextNode(), blockVisits += 1) {
          const element = node.parentElement;
          if (!element || ['SCRIPT', 'STYLE', 'NOSCRIPT', 'TEMPLATE', 'TEXTAREA', 'OPTION'].includes(element.tagName) || !node.data.trim()) continue;
          const block = blockOf(element);
          if (!blocks.has(block)) { if (blocks.size >= 6_000) continue; blocks.set(block, []); }
          blocks.get(block).push(node.data);
        }
        for (const host of blockRoots[at].querySelectorAll('*')) if (host.shadowRoot && blockRoots.length < 300) blockRoots.push(host.shadowRoot);
      }
      for (const [block, parts] of blocks) {
        if (found.length >= 20) break;
        if (Date.now() > until + 300) { complete = false; break; }
        if (valueAt(asRead(parts.join(' '))) < 0) continue;
        const hit = candidate(block, block);
        if (hit !== null) found.push(hit);
      }
    }
    // Words split across a line's inline parts ("The <b>gate</b> code"): the
    // range from where they begin to where they end, across its texts —
    // never the whole block that holds them.
    let containsWanted = false;
    if (found.length < 20 && (scoped ?? body)) {
      const raw = (scoped ?? body).textContent;
      const folded = lower(raw);
      containsWanted = folded.includes(wanted);
      // Both exact and whitespace-loose matching need all these letters in
      // order, even across inline nodes. Include hidden text and ignore gaps.
      if (plainBody && !stopHosts && visited <= 256 && raw.length <= 32_768 && !/[^\p{ASCII}]/u.test(raw)) {
        let at = -1;
        for (const letter of wanted.replaceAll(' ', '')) {
          at = folded.indexOf(letter, at + 1);
          if (at < 0) { missingReadStatus = 'complete'; break; }
        }
      }
    }
    if (containsWanted) {
      const deepest = (element, depth) => {
        if (depth > 60 || found.length >= 20) return;
        const deeper = [...element.children].filter(child => !['SCRIPT', 'STYLE', 'TEMPLATE', 'NOSCRIPT'].includes(child.tagName)
          && lower(child.textContent).includes(wanted));
        if (deeper.length === 0) {
          const context = textContext(element);
          const hit = candidate(context, context);
          if (hit !== null) found.push(hit);
          return;
        }
        for (const child of deeper) deepest(child, depth + 1);
      };
      deepest(scoped ?? body, 0);
    }
    // Words a person reads as one run across the page's own boxes (a flex
    // row's "vs." beside its "Red Sox", as the screen's text says them), when
    // nothing holds them as given: the deepest element whose words run through
    // them, read without spaces. Never for a ref (its value is exact).
    const target = squash(wanted);
    if (found.length === 0 && ref === null && (scoped ?? body) && /\s/u.test(wanted) && target.length >= 6
      && squash((scoped ?? body).textContent).includes(target)) {
      const deepestLoose = (element, depth) => {
        // (Within the look's time, as the shadow walk: a long page is left, never waited on.)
        if (depth > 60 || found.length >= 20 || Date.now() > until + 300) { if (Date.now() > until + 300) complete = false; return; }
        const deeper = [...element.children].filter(child => !['SCRIPT', 'STYLE', 'TEMPLATE', 'NOSCRIPT'].includes(child.tagName)
          && squash(child.textContent).includes(target));
        if (deeper.length === 0) {
          const hit = candidate(element, element, true);
          // (FINISHDATE01431: an inline part alone does not see the digit beside it, "1<b>5 December 2026</b>": a match
          // that starts or ends on a digit is refused where its block of text (textContext) runs a digit into it there,
          // with nothing between. What is shown stays the element's own match.)
          // (A declared cell is its own: rangeWithin reads cells apart, so a digit in the next cell is not beside it.)
          const line = hit === null ? null : textContext(element);
          const cell = hit === null ? null : element.closest?.('td, th, [role="cell"], [role="gridcell"], [role="columnheader"], [role="rowheader"]') ?? null;
          const context = cell !== null && line.contains(cell) ? cell : line;
          if (hit !== null && context !== element) {
            const before = document.createRange(), after = document.createRange();
            before.setStart(context, 0); before.setEnd(hit.range.startContainer, hit.range.startOffset);
            after.setStart(hit.range.endContainer, hit.range.endOffset); after.setEnd(context, context.childNodes.length);
            const said = hit.range.toString(), lead = before.toString(), tail = after.toString();
            if ((/^\p{N}/u.test(said) && /\p{N}$/u.test(lead)) || (/\p{N}$/u.test(said) && /^\p{N}/u.test(tail))) return;
          }
          if (hit !== null) found.push(hit);
          return;
        }
        for (const child of deeper) deepestLoose(child, depth + 1);
      };
      deepestLoose(scoped ?? body, 0);
    }
    // An answer the page says in pieces — a row's cells, a card's lines ("Oct
    // 3 · Sat · ALDS Game 1 · @ Rays · L, 0 - 1"), read together in whatever
    // order a person composes them — when nothing holds it as one run: the
    // smallest shown box whose own words, as read, hold every number of the
    // answer and its words (all of them; past seven, all but one in eight),
    // its contents the evidence. Hidden words (a day's long name
    // kept for screen readers) count for nothing. Never for a ref (its value
    // is exact), never past the look's time. FIX10, 12 Oct 2026.
    if (found.length === 0 && ref === null && (scoped ?? body) && Date.now() < until + 300) {
      const skipWords = new Set(['a', 'an', 'the', 'of', 'in', 'on', 'at', 'to', 'for', 'and', 'or', 'is', 'are', 'was', 'be', 'by', 'with', 'from', 'as', 'it', 'its', 'this', 'that', 'vs']);
      const tokensOf = text => text.split(/[^\p{L}\p{N}]+/u).filter(Boolean);
      const pieces = [...new Set(tokensOf(wanted))];
      const numbers = pieces.filter(piece => /\p{N}/u.test(piece));
      const words = pieces.filter(piece => !/\p{N}/u.test(piece) && piece.length >= 2 && !skipWords.has(piece));
      // (A number is held as many times as the answer says it — "1-0" beside
      // "0 - 1" holds both once; an answer of numbers alone is matched as given.)
      const countsOf = list => list.reduce((counts, piece) => counts.set(piece, (counts.get(piece) ?? 0) + 1), new Map());
      const numbersWanted = countsOf(tokensOf(wanted).filter(piece => /\p{N}/u.test(piece)));
      const seedWord = [...words].sort((a, b) => b.length - a.length).find(word => word.length >= 3) ?? null;
      // (FINISHDATE01431 round 3: a number is matched on its edges, on both sides of each place a piece of the answer stands, as
      // the page orders them, not as the answer does. Beside a piece the answer sets a number next to: the number right beside it
      // (only spaces between) on the answer's side holds it; a longer number holding it, a digit next to it ("15 December" for
      // "5 December", "£51.77" for "£1.77"), right beside it on either side says another value, unless one range or list that
      // starts at that number holds it ("5–15 December", "5, 15 and 25 December", "3 of 13 seats"); the number right beside it on
      // the other side holds it ("December 5" for "5 December"); a longer number beside it across punctuation says another value
      // too. A copy of the number across punctuation ("15 December. 5% off") is not the answer's. A time's hour or minutes
      // ("15:30") and a year are no longer numbers holding a day, and a longer number the answer says itself is its own ("7:10"
      // beside "1" in "Oct 1 7:10").)
      const edgesRefuse = (said, flowText) => {
        const saidAll = new Set(said);
        const glued = (longer, number) => {
          if (longer === number) return false;
          for (let at = longer.indexOf(number); at >= 0; at = longer.indexOf(number, at + 1)) {
            const end = at + number.length;
            if ((at > 0 && /\p{N}/u.test(longer[at - 1]) && /^\p{N}/u.test(number))
              || (end < longer.length && /\p{N}/u.test(longer[end]) && /\p{N}$/u.test(number))) return true;
          }
          return false;
        };
        const marks = [...flowText.matchAll(/[\p{L}\p{N}]+/gu)].slice(0, 4000).map(match => ({ token: match[0], start: match.index, end: match.index + match[0].length }));
        const between = (a, b) => (a < b ? flowText.slice(marks[a].end, marks[b].start) : flowText.slice(marks[b].end, marks[a].start));
        // (Right beside: only spaces between, a line break too ("5-15<br>December", a card's day over its month), or one sign
        // inside a figure ("7:10"); snug: the same on one line.)
        const spaces = (a, b) => /^\s+$/u.test(between(a, b));
        const tight = (a, b) => spaces(a, b) || /^[:./-]$/u.test(between(a, b));
        const snug = (a, b) => /^[^\S\n]+$/u.test(between(a, b)) || /^[:./-]$/u.test(between(a, b));
        const inside = at => at >= 0 && at < marks.length;
        const weekday = at => inside(at) && /^(?:mon|tue|tues|wed|thu|thur|thurs|fri|sat|sun)(?:day|sday|nesday|rsday|urday)?$/u.test(marks[at].token);
        const joinWord = at => inside(at) && ['to', 'and', 'or', 'of', 'through', 'thru', 'till', 'until'].includes(marks[at].token);
        // A number that is the hour or the minutes of a time ("15:30") or a year beside a month ("2026") is no longer number
        // holding a day: a date is read by its own shape.
        const timePart = at => (inside(at + 1) && /^:$/u.test(between(at, at + 1)) && /^\p{N}{2}$/u.test(marks[at + 1].token))
          || (inside(at - 1) && /^:$/u.test(between(at - 1, at)) && /^\p{N}{1,2}$/u.test(marks[at - 1].token));
        const year = (at, number) => /^(?:1[89]|2[01])\p{N}{2}$/u.test(marks[at].token) && number.length <= 2;
        // (The time's own other half asks it as a number: "5:30" against "15:30".)
        const holder = (at, number, piece) => inside(at) && !saidAll.has(marks[at].token) && glued(marks[at].token, number)
          && !(timePart(at) && between(Math.min(at, piece), Math.max(at, piece)) !== ':') && !year(at, number);
        // One range or list that STARTS at the holder: its first link, right beside the holder, is a range dash or a joining
        // word ("5–15 December", "5, 15 and 25 December", "3 of 13 seats", "Mon 5 – Fri 15 December"); commas continue it only
        // after that. An earlier range a comma joins on ("Open 9 till 5, 15 December") is another phrase.
        const runHolds = (from, side, number) => {
          let strong = false, last = Number(marks[from].token);
          for (let at = from, steps = 0; steps < 12; steps += 1) {
            let next = at + side;
            if (weekday(next) && spaces(at, next)) { at = next; next += side; }
            if (!inside(next)) return false;
            if (joinWord(next) && spaces(at, next)) {
              at = next; next += side;
              if (!inside(next) || !spaces(at, next)) return false;
              strong = true;
            } else if (/^[^\S\n]*[-‐-―&/][^\S\n]*$/u.test(between(at, next))) strong = true;
            else if (!(strong && /^[^\S\n]*,[^\S\n]*$/u.test(between(at, next)))) return false;
            if (weekday(next) && inside(next + side) && spaces(next, next + side)) next += side;
            if (!inside(next) || !/^\p{N}+$/u.test(marks[next].token)) return false;
            // (A range or list runs upward in the page's order: "5–15", never "15 – 5 left".)
            const value = Number(marks[next].token);
            if (!(side * (value - last) > 0)) return false;
            last = value;
            if (marks[next].token === number) return true;
            at = next;
          }
          return false;
        };
        // Both sides of each place the piece stands, by the page's own order. The number right beside it on the answer's side
        // holds it; a longer number snug beside it on the answer's side says another value unless a range or list starting at it
        // holds the number; the number right beside it on the other side holds it ("Dec 5" for "5 Dec"); a longer number beside
        // it anywhere else says another value too, unless it stands right beside it and a range or list starting at it holds it.
        const refused = (piece, number, side) => {
          let against = false;
          for (let at = 0; at < marks.length; at += 1) {
            if (marks[at].token !== piece) continue;
            const near = at + side, far = at - side;
            const holds = beside => inside(beside) && marks[beside].token === number && tight(at, beside);
            const ranged = beside => runHolds(beside, beside > at ? 1 : -1, number);
            if (holds(near)) return false;
            if (holder(near, number, at) && snug(at, near)) {
              if (ranged(near)) return false;
              against = true;
              continue;
            }
            if (holds(far)) return false;
            for (const beside of [near, far]) {
              if (!holder(beside, number, at)) continue;
              if (spaces(Math.min(at, beside), Math.max(at, beside)) && ranged(beside)) return false;
              against = true;
            }
          }
          return against;
        };
        for (let at = 0; at + 1 < said.length; at += 1) {
          if (/\p{N}/u.test(said[at + 1]) && refused(said[at], said[at + 1], 1)) return true;
          if (/\p{N}/u.test(said[at]) && refused(said[at + 1], said[at], -1)) return true;
        }
        return false;
      };
      if (seedWord !== null && pieces.length >= 2 && (numbers.length >= 1 || words.length >= 3)) {
        const roomFor = Math.max(160, wanted.length * 3);
        const tokensRoom = Math.max(12, tokensOf(wanted).length * 2);
        const allowance = words.length >= 8 ? Math.floor(words.length / 8) : 0;
        const holdsAll = element => {
          const read = asRead(maskedWords(element));
          if (read.length > roomFor) return null;
          const tokens = tokensOf(read);
          if (tokens.length > tokensRoom) return null;
          const have = new Set(tokens), counts = countsOf(tokens.filter(piece => /\p{N}/u.test(piece)));
          // (The edges as the box's block of text renders its words (textContext): inline parts run together, "1<b>5
          // December</b>" is "15 December", and a line break stays one; the words read above part every text node. Asked as a
          // test only, never said.)
          const flowFrom = typeof textContext === 'function' && element.nodeType === 1 ? textContext(element) : element;
          // (Declared cells are read apart, as rangeWithin reads them: "15" in one cell is not beside "December 5" in the next.)
          const cellAt = node => node.parentElement?.closest?.('td, th, [role="cell"], [role="gridcell"], [role="columnheader"], [role="rowheader"]') ?? null;
          const apart = () => {
            const parts = [], walker = document.createTreeWalker(flowFrom, NodeFilter.SHOW_TEXT);
            let cell, count = 0;
            for (let text = walker.nextNode(); text && count < 2000; text = walker.nextNode(), count += 1) {
              const own = cellAt(text);
              if (parts.length > 0 && own !== cell) parts.push(' | ');
              cell = own;
              parts.push(text.data);
            }
            return parts.join('');
          };
          const flowText = (typeof flowFrom.querySelector === 'function' && flowFrom.querySelector('td, th, [role="cell"], [role="gridcell"], [role="columnheader"], [role="rowheader"]')
            ? apart() : typeof flowFrom.innerText === 'string' ? flowFrom.innerText : read).normalize('NFKC').replace(/\p{Cf}+/gu, '').toLowerCase();
          return [...numbersWanted].every(([number, times]) => (counts.get(number) ?? 0) >= times)
            && words.filter(word => !have.has(word)).length <= allowance
            && !edgesRefuse(tokensOf(wanted), flowText);
        };
        const taken = new Set();
        const walker = document.createTreeWalker(scoped ?? body, NodeFilter.SHOW_TEXT);
        let seeds = 0, pieceVisits = 0;
        for (let node = walker.nextNode(); node && seeds < 40 && found.length < 20 && pieceVisits < 60_000
          && (pieceVisits % 256 !== 0 || Date.now() < until + 300); node = walker.nextNode(), pieceVisits += 1) {
          const element = node.parentElement;
          if (!element || ['SCRIPT', 'STYLE', 'NOSCRIPT', 'TEMPLATE', 'TEXTAREA', 'OPTION'].includes(element.tagName)) continue;
          if (!lower(node.data).includes(seedWord) || !shown(element)) continue;
          seeds += 1;
          for (let at = element, depth = 0; at && at !== body && depth < 14; at = at.parentElement, depth += 1) {
            if (taken.has(at)) break;
            // (Hidden words a row keeps — a day's long name, a mobile copy — swell its textContent, so the cheap cut
            // counts its elements: a row or a card holds a few hundred at most; the rendered words decide below.)
            if (!shown(at) || at.getElementsByTagName('*').length > 600) break;
            const holds = holdsAll(at);
            if (holds === null) break;
            if (holds !== true) continue;
            taken.add(at);
            const holder = at;
            const range = document.createRange();
            range.selectNodeContents(holder);
            found.push({ element: holder, frameElement: memberFrame ?? holder, range, pieces: true,
              current: () => holder.isConnected !== false && shown(holder) && holdsAll(holder) === true });
            break;
          }
        }
      }
    }
    // Each place: shown, inside every box that clips it (its own element's
    // too: a line cut short by an ellipsis, a word kept for screen readers
    // in a 1-pixel box), in view, and what the pointer meets over its words.
    const controlContext = hit => {
      for (let at = hit.element; at && at !== body; at = at.parentElement) {
        if (['LABEL', 'BUTTON', 'SELECT', 'OPTION', 'INPUT'].includes(at.tagName)
          || ['button', 'checkbox', 'radio', 'option', 'switch'].includes(at.getAttribute?.('role'))) return 1;
      }
      return 0;
    };
    // FINISHPLACE (17 Oct 2026, dev-b6a112a7): of two or more places the
    // page says the value, the one inside the record that holds a value next
    // to it in the finish (`near`: the one before it and the one after) comes
    // first, and a date said as a range's end ("21 – 22 October 2026") after
    // a date said on its own (src/pure/value-place.mjs ranks them; its source
    // is inlined here). Only when a finish of several values asks (`place`:
    // its batch and frame looks); every other look — find and read's own,
    // evidenceSeen's "is a copy of these words in view", a finish of one
    // value — is the base's, ranks unread. Read only when there are two
    // places or more: a value said once is looked at as ever. Within the
    // look's time; past it, the places keep their order.
    let rankedPlaces = false;
    if (input.place === true && found.length >= 2 && ref === null && Date.now() < until + 300) {
      // (One place per range: two of the look's ways can find the same words.)
      const distinct = [];
      for (const hit of found) {
        if (!distinct.some(other => other.range.startContainer === hit.range.startContainer && other.range.startOffset === hit.range.startOffset
          && other.range.endContainer === hit.range.endContainer && other.range.endOffset === hit.range.endOffset)) distinct.push(hit);
      }
      const placeRules = __APC_VALUE_PLACE__;
      const nearWords = (Array.isArray(input.near) ? input.near.slice(0, 2) : [])
        .map(words => (typeof words === 'string' && asRead(words).length > 0 ? asRead(words) : null));
      const dateLike = placeRules({ value: wanted, places: [] }).dateLike === true;
      if (distinct.length >= 2 && (dateLike || nearWords.some(words => words !== null))) {
        // The words a person reads just before a place: its own text up to
        // it, then the texts before it, back to 64 characters.
        const textBefore = range => {
          const start = range.startContainer;
          let text = start?.nodeType === 3 ? start.data.slice(0, range.startOffset) : '';
          const walker = document.createTreeWalker(body, NodeFilter.SHOW_TEXT);
          try { walker.currentNode = start?.nodeType === 3 ? start : start?.childNodes?.[range.startOffset] ?? start; } catch { return asRead(text).slice(-64); }
          for (let node = walker.previousNode(), steps = 0; node && steps < 40 && asRead(text).length < 64; node = walker.previousNode(), steps += 1) {
            if (['SCRIPT', 'STYLE', 'TEMPLATE', 'NOSCRIPT'].includes(node.parentElement?.tagName)) continue;
            text = `${node.data} ${text}`;
          }
          return asRead(text).slice(-64);
        };
        // Whole words in a text: no letter or digit on either side.
        const holdsWhole = (text, words) => {
          for (let at = text.indexOf(words); at >= 0; at = text.indexOf(words, at + 1)) {
            const end = at + words.length;
            if ((at === 0 || !/[\p{L}\p{N}]/u.test(text[at - 1])) && (end === text.length || !/[\p{L}\p{N}]/u.test(text[end]))) return true;
          }
          return false;
        };
        // A box's words, read once for every place under it: its texts as
        // they run, and with a space between them (a record a script renders
        // with no space between its elements — "<a>Title</a><div>22 October
        // 2026</div>" — still reads its title and date as words apart). Its
        // height first: a box taller than the view is no record, its text
        // never read.
        const boxWords = new Map();
        let late = false;
        const wordsOf = at => {
          if (!boxWords.has(at)) {
            const box = rectOf(at);
            let held = null;
            if (box.bottom - box.top <= H) {
              const parts = [];
              let size = 0;
              const walker = document.createTreeWalker(at, NodeFilter.SHOW_TEXT);
              for (let node = walker.nextNode(); node && size <= 6_000; node = walker.nextNode()) {
                if (['SCRIPT', 'STYLE', 'TEMPLATE', 'NOSCRIPT'].includes(node.parentElement?.tagName)) continue;
                parts.push(node.data);
                size += node.data.length;
              }
              if (size <= 6_000) held = { size, run: asRead(parts.join('')), apart: asRead(parts.join(' ')) };
            }
            boxWords.set(at, held);
          }
          return boxWords.get(at);
        };
        // The smallest box around a place that holds the words, within a
        // view's height.
        const boxHolding = (hit, words) => {
          for (let at = hit.element, depth = 0; at && at !== body && at !== document.documentElement && depth < 12; at = at.parentElement, depth += 1) {
            if (Date.now() > until + 300) { late = true; return null; }
            const held = wordsOf(at);
            if (held === null) return null;
            if (holdsWhole(held.run, words) || holdsWhole(held.apart, words)) return { at, size: held.size };
          }
          return null;
        };
        // Its size when it is a record: no other place's box lies inside it
        // (a list around the record that holds the words is no record of the
        // places it also holds; places of one record share its box — a value
        // a record says twice, a copy kept for screen readers).
        const sides = nearWords.map(words => {
          const boxes = distinct.slice(0, 64).map(hit => (words === null ? null : boxHolding(hit, words)));
          return boxes.map(box => (box !== null && !boxes.some(other => other !== null && other.at !== box.at && box.at.contains(other.at)) ? box.size : null));
        });
        const ranked = placeRules({ value: wanted, places: distinct.slice(0, 64).map((hit, index) => ({
          before: dateLike ? textBefore(hit.range) : '',
          near: sides.map(sizes => sizes[index]) })) });
        if (!late && Array.isArray(ranked.ranks)) {
          // (A place past the ranked ones, were there any, is the last rank.)
          distinct.forEach((hit, index) => { hit.rank = ranked.ranks[index] ?? 3; });
          found.splice(0, found.length, ...distinct);
          rankedPlaces = true;
        }
      }
    }
    found.sort((a, b) => (a.rank ?? 0) - (b.rank ?? 0) || controlContext(a) - controlContext(b));
    // Which ranked place is settled on, and when no later one can change it
    // (src/pure/value-place.mjs placeChoice, inlined): the best rank the view
    // can be turned to, never a covered place over an open one (a dialog's
    // own copy over the card it covers). Unranked, the base's choice below.
    const choosePlace = rankedPlaces ? __APC_PLACE_CHOICE__ : null;
    const asChosen = place => ({ rank: place.rank, inView: place.inView, covered: place.covered, hidden: place.clipped === 'hidden' });
    const places = [];
    // FINISHPREFIX36 (owner leave 9 Nov 2026): words the page itself continues, in the same element, with an ellipsis
    // (`…` or `...`, after optional spaces) are its value cut short (a list's `A Light in the ...`), never the value shown.
    // Such a place is not taken; when every visible place is one, the words are truncated (harden-only: words, never refs).
    let cutPlaces = 0;
    const cutShort = (range, element) => {
      try {
        const after = document.createRange();
        after.setStart(range.endContainer, range.endOffset);
        after.setEnd(element, element.childNodes.length);
        return /^[\s ]*(?:…|\.\.\.)/u.test(after.toString());
      } catch { return false; }
    };
    // (What stands over an element's words, line by line: a place's own lines, and those of the rest of its value.)
    const coverOver = (element, rects) => {
      let covered = false;
      let coverer = null;
      for (const rect of rects.slice(0, 12)) {
        const middle = (rect.top + rect.bottom) / 2;
        const points = [[(rect.left + rect.right) / 2, middle]];
        if (rect.right - rect.left > 40) points.push([rect.left + 6, middle], [rect.right - 6, middle]);
        let over = 0;
        let centre = false;
        for (const [index, [x, y]] of points.entries()) {
          const cover = coverAt(element, x, y);
          if (cover === null) continue;
          over += 1;
          if (index === 0) centre = true;
          coverer ??= cover;
        }
        if (centre || over * 2 > points.length) { covered = true; break; }
        // An opaque box over the line, however small, the pointer passing through it or not.
        const boxed = boxOver(element, rect);
        if (boxed !== null) { covered = true; coverer = boxed; break; }
      }
      return { covered, coverer };
    };
    for (const hit of found) {
      const { element, frameElement, range } = hit;
      // (A place of a later rank than the one settled on is never taken.)
      if (choosePlace && places.length > 0 && choosePlace({ places: places.map(asChosen), next: hit.rank }).enough === true) break;
      if (!hit.current()) continue;
      const rects = [...range.getClientRects()].filter(rect => rect.width > 0 && rect.height > 0);
      if (rects.length === 0) continue;
      if (ref === null && cutShort(range, element)) { cutPlaces += 1; continue; }
      const first = rects[0];
      const whole = frameElement === element ? range.getBoundingClientRect() : rectOf(frameElement);
      let clipped = null;
      let across = null;
      // READING FIVE (0.10.4): kept out of sight for a screen reader's sake — a clip on an absolute or fixed box, or a box
      // under 2 px on BOTH sides with its overflow hidden — rather than folded (a box thin on one side only), slid away or
      // not turned to: said (`reader`), so a finish may stand such words on the extract that returned them.
      const readerKept = (look, box) => !!((look.clip && look.clip !== 'auto' && /absolute|fixed/u.test(look.position))
        || (/(hidden|clip)/u.test(`${look.overflowX} ${look.overflowY}`) && box.right - box.left < 2 && box.bottom - box.top < 2));
      let reader = false;
      for (let at = frameElement; at && at !== body && at !== document.documentElement; at = parentOf(at)) {
        if (at.nodeType !== 1) continue;
        const look = style(at);
        const box = rectOf(at);
        // Kept out of sight: a clip, or a box too small to show a word.
        if ((look.clip && look.clip !== 'auto' && /absolute|fixed/u.test(look.position))
          || (/(hidden|clip)/u.test(`${look.overflowX} ${look.overflowY}`) && (box.right - box.left < 2 || box.bottom - box.top < 2))) {
          clipped = 'hidden';
          reader = readerKept(look, box);
          break;
        }
        const overflow = `${look.overflowX} ${look.overflowY}`;
        if (!/(auto|scroll|hidden|clip)/u.test(overflow)) continue;
        // Every line of the words inside it: across strictly; down, its middle
        // inside and at most a quarter of it out (a tight line-height's glyphs
        // reach past their box; a clamped line lies wholly past it).
        const within1 = rect => rect.left >= box.left - 1 && rect.right <= box.right + 1
          && (rect.top + rect.bottom) / 2 >= box.top && (rect.top + rect.bottom) / 2 <= box.bottom
          && Math.max(0, box.top - rect.top) + Math.max(0, rect.bottom - box.bottom) <= (rect.bottom - rect.top) * 0.25 + 1;
        const outOf = rects.filter(rect => !within1(rect));
        if (outOf.length > 0) {
          // Out of its holder's box: a panel that scrolls brings it; one that does not keeps it out of sight.
          // A holder that scrolls brings every line of them; one that does not keeps them out of sight.
          // Past its side, a holder that turns sideways brings them by a sideways wheel.
          const sideways = outOf.every(rect => rect.left < box.left - 1 || rect.right > box.right + 1) && scrollsAcross(at);
          clipped = /(auto|scroll)/u.test(overflow) && (scrolls(at) || sideways) ? 'scroll' : 'hidden';
          if (sideways) across = at;
          break;
        }
      }
      const inView = clipped === null && whole.top >= -1 && whole.bottom <= H + 1 && whole.left >= -1 && whole.right <= W + 1
        && rects.every(rect => rect.top >= -1 && rect.bottom <= H + 1 && rect.left >= -1 && rect.right <= W + 1);
      // Seen only where every line of the words is: at each line's middle and
      // near its ends, what the pointer meets is the words (or something a
      // person sees through), and no veil paints over them.
      const { covered, coverer } = inView ? coverOver(element, rects) : { covered: false, coverer: null };
      if (!hit.current()) continue;
      places.push({ element, frameElement, first, whole, rects, clipped, reader, across, inView, covered, coverer, current: hit.current, rank: hit.rank ?? 0 });
      if (inView && !covered) break;
    }
    const picked = choosePlace ? choosePlace({ places: places.map(asChosen) }).chosen : null;
    const chosen = Number.isInteger(picked) ? places[picked]
      : places.find(place => place.inView && !place.covered) ?? places.find(place => place.inView)
        ?? places.find(place => place.clipped !== 'hidden') ?? places[0] ?? null;
    if (chosen === null || !chosen.current()) {
      if (ref !== null) refLost = 'ref_lost';
      evidence = { found: false, ...(ref === null && places.length === 0 && cutPlaces > 0 ? { truncated: true }
        : ref === null && found.length > 0 ? { hidden: true } : {}) };
    } else {
      // EVIDENCESPAN (0.10.4, 17 Nov 2026): words that stand in a finish value's place as a PART of it (`also`: the rest
      // of that value, src/pure/value-span.mjs) are not all that says the value. A card's two rows given as one line
      // stood on one row; that row alone was placed and counted in view, and a view ended with the other row cut off
      // below it. Each piece of the rest is looked for beside the place: the smallest box around it, no taller than the
      // view, whose words hold every word and number of the piece, and inside that box the smallest shown one that does
      // (by words and numbers, in any order, as a row's cells are read). Found in a place of its own, shown and cut by no
      // holder, its box is part of the value: the value's box is the two together, it is in view only when both are, and
      // what covers the piece covers the value. A piece the page does not say there, or says only scattered about the
      // words, changes nothing. Never for a ref (its value is exact).
      // SPANWHOLE (main's ruling, 17 Nov): only inside the part's OWN RECORD, established by the rule the frame reads a
      // list with: the nearest holder of the words that is one of three or more like boxes (the same tag, first class
      // and role, shown) stacked at two tops or more. Where no such record is found (two records only, records side by
      // side, a box in no list) there is NO union: the words stand alone, exactly as before this rule existed.
      let spanRecord = null;
      if (ref === null && chosen.clipped === null && Array.isArray(input.also) && input.also.length > 0) {
        const kindOf = node => `${node.tagName}|${(node.getAttribute('class') ?? '').trim().split(/\s+/u)[0]}|${node.getAttribute('role') ?? ''}`;
        for (let at = chosen.element, depth = 0; at && at !== body && at.parentElement && depth < 14 && spanRecord === null; at = at.parentElement, depth += 1) {
          const kind = kindOf(at);
          const like = [...at.parentElement.children].slice(0, 2_000).filter(child => kindOf(child) === kind && shown(child));
          if (like.length >= 3 && new Set(like.map(child => Math.round(rectOf(child).top))).size >= 2) spanRecord = at;
        }
      }
      if (spanRecord !== null) {
        const countsOf = text => text.split(/[^\p{L}\p{N}]+/u).filter(Boolean)
          .reduce((counts, token) => counts.set(token, (counts.get(token) ?? 0) + 1), new Map());
        const span = { left: chosen.whole.left, top: chosen.whole.top, right: chosen.whole.right, bottom: chosen.whole.bottom };
        for (const given of input.also.slice(0, 3)) {
          const want = countsOf(typeof given === 'string' ? asRead(given.slice(0, 200)) : '');
          if (want.size === 0 || Date.now() > until + 300) continue;
          const says = text => {
            const have = countsOf(asRead(text));
            return [...want].every(([token, times]) => (have.get(token) ?? 0) >= times);
          };
          // (A box's words: its texts as they run, or with a space between them, as a row's cells are read. Null: too
          // many for a record.)
          const saysIn = element => {
            const texts = [];
            let size = 0;
            const walker = document.createTreeWalker(element, NodeFilter.SHOW_TEXT);
            for (let node = walker.nextNode(); node && size <= 6_000; node = walker.nextNode()) { texts.push(node.data); size += node.data.length; }
            return size > 6_000 ? null : says(texts.join(' ')) || says(texts.join(''));
          };
          let place = null;
          for (let at = chosen.element, depth = 0; at && at !== body && at !== document.documentElement && depth < 12; at = at.parentElement, depth += 1) {
            const box = rectOf(at);
            if (box.bottom - box.top > H || at.getElementsByTagName('*').length > 600) break;
            const held = saysIn(at);
            if (held === null) break;
            if (held) { place = at; break; }
          }
          const around = place;
          for (let depth = 0; place !== null && depth < 14; depth += 1) {
            const inner = [...place.children].find(child => !['SCRIPT', 'STYLE', 'NOSCRIPT', 'TEMPLATE'].includes(child.tagName)
              && shown(child) && saysIn(child) === true);
            if (!inner) break;
            place = inner;
          }
          // (A place of the part's own RECORD: where, under the box that holds both, the part's branch and the rest's are
          // two of a list's records — three or more like boxes stacked in rows, as the frame reads a list: the same tag,
          // first class and role, shown, at two tops or more — the rest is another record's words, no part of this value.
          // A row's cells stand at one top: never records.)
          if (place !== null && around !== null && place !== around) {
            const branchOf = node => { let at = node; while (at && at.parentElement !== around) at = at.parentElement; return at; };
            const kindOf = node => `${node.tagName}|${(node.getAttribute('class') ?? '').trim().split(/\s+/u)[0]}|${node.getAttribute('role') ?? ''}`;
            const own = branchOf(chosen.element), theirs = branchOf(place);
            const like = own && theirs && own !== theirs && kindOf(own) === kindOf(theirs)
              ? [...around.children].slice(0, 2_000).filter(child => kindOf(child) === kindOf(own) && shown(child)) : [];
            if (like.length >= 3 && new Set(like.map(child => Math.round(rectOf(child).top))).size >= 2) continue;
          }
          // (A place of its own, inside the record: a box around the words themselves holds the piece only scattered
          // about them, and is no place that says it. The words as rendered decide: a copy kept out of sight says nothing.
          // The place is the words' own element or a box the descent took as shown: it needs no look of its own.)
          if (place === null || !holds(spanRecord, place) || (place !== chosen.element && holds(place, chosen.element)) || !says(maskedWords(place))) continue;
          const range = document.createRange();
          range.selectNodeContents(place);
          const rects = [...range.getClientRects()].filter(rect => rect.width > 0 && rect.height > 0);
          if (rects.length === 0) continue;
          const box = range.getBoundingClientRect();
          let cut = false;
          for (let at = place; at && at !== body && at !== document.documentElement && !cut; at = parentOf(at)) {
            if (at.nodeType !== 1) continue;
            const look = style(at);
            if (!/(auto|scroll|hidden|clip)/u.test(`${look.overflowX} ${look.overflowY}`) && !(look.clip && look.clip !== 'auto')) continue;
            const holder = rectOf(at);
            cut = box.left < holder.left - 1 || box.right > holder.right + 1 || box.top < holder.top - 1 || box.bottom > holder.bottom + 1;
          }
          if (cut) continue;
          span.left = Math.min(span.left, box.left); span.top = Math.min(span.top, box.top);
          span.right = Math.max(span.right, box.right); span.bottom = Math.max(span.bottom, box.bottom);
          chosen.span = (chosen.span ?? 0) + 1;
          if (!(box.top >= -1 && box.bottom <= H + 1 && box.left >= -1 && box.right <= W + 1)) chosen.inView = false;
          else if (chosen.inView && !chosen.covered) {
            const over = coverOver(place, rects);
            if (over.covered) { chosen.covered = true; chosen.coverer = over.coverer; }
          }
        }
        if (chosen.span > 0) chosen.whole = span;
      }
      // Who covers the words: the layer the pointer meets there.
      let coveredBy = null;
      if (chosen.covered) {
        const unit = chosen.coverer ? unitHolding(chosen.coverer) : null;
        if (unit) {
          coveredBy = publicOf(unit);
          // A bar or a popup is moved away from by where it stands: the piece
          // of it over the words, when the layer is most of the view.
          if (!unit.modal && unit.covers > 0.6) coveredBy = { ...coveredBy, pieceBox: round(clip(rectOf(pieceOver(chosen.coverer, unit.element)))) };
        } else {
          const layer = chosen.coverer ? layerOf(chosen.coverer) ?? chosen.coverer : null;
          const box = layer ? clip(rectOf(layer)) : { left: 0, top: 0, right: 0, bottom: 0 };
          const text = layer ? norm(maskedWords(layer)) : '';
          coveredBy = { name: (layer ? cut(spoken(firstLine(maskedWords(layer)), layer), 80) : '') || 'an element over the words',
            kind: rules.kind(text.slice(0, 2_000)),
            modal: false, ...(layer && layered(layer) ? { bar: box.top <= 4 ? 'top' : box.bottom >= H - 4 ? 'bottom' : 'sticky' } : {}),
            covers: Math.round((W > 0 && H > 0 ? areaOf(box) / (W * H) : 0) * 100) / 100, box: round(box), controls: [], close: null };
        }
      }
      const scroller = scrollerOf(chosen.frameElement);
      const scrollerBox = scroller === null ? null : clip(rectOf(scroller));
      // Panels inside panels: each is ready to turn once most of it is in
      // view inside the one that holds it (as much as that can show); the
      // outermost that is not is brought in first, by the one around it.
      const chain = [];
      for (let at = scroller; at !== null && chain.length < 8; at = scrollerOf(at)) chain.push(at);
      const visibleIn = (element, holder) => {
        const own = rectOf(element);
        const room = holder === null ? { left: 0, top: 0, right: W, bottom: H } : clip(rectOf(holder));
        const seen = { left: Math.max(own.left, room.left), top: Math.max(own.top, room.top), right: Math.min(own.right, room.right),
          bottom: Math.min(own.bottom, room.bottom) };
        return seen.bottom - seen.top >= Math.min(own.bottom - own.top, (room.bottom - room.top) * 0.8) * 0.9 && seen.right - seen.left >= 24;
      };
      let step = null;
      for (let index = chain.length - 1; index >= 0; index -= 1) {
        const holder = chain[index + 1] ?? null;
        if (!visibleIn(chain[index], holder)) { step = { panel: chain[index], holder }; break; }
      }
      const scrollerShown = step === null;
      const outer = step === null ? null : step.holder;
      const outerBox = outer === null ? { left: 0, top: 0, right: W, bottom: H } : clip(rectOf(outer));
      // The frame around the words (asked with `frame`; evidence-frame.mjs
      // decides from it): where the page stands and how far it turns; when the
      // record that holds them (the nearest holder with two or more like it,
      // stacked in rows) is its list's last, the first content after it (a
      // pager row, "no more results", a footer); and the nearest line above
      // the list that says what the list is, found by how the page is built,
      // never by its words (a heading, a live status line, a short line
      // holding a number, a query box holding words, a select's chosen
      // option), with the query box above it when that is another line.
      // Boxes only: no words leave this look. Bounded walks; a long page is
      // left, never waited on.
      const frameAround = element => {
        // The part a wheel over the page turns: the scrolling element, or body
        // when body is the one that scrolls (html held, body 100% tall and
        // overflow auto): its room, so a turn is never cut to a room of 0.
        const roomOf = turner => Math.max(0, Math.round((turner?.scrollHeight ?? 0) - (turner?.clientHeight ?? H)));
        const turner = roomOf(root) === 0 && body && body !== root && scrolls(body) ? body : root;
        const scrollTop = Math.round(turner?.scrollTop ?? 0);
        const scrollMax = roomOf(turner);
        const kindOf = node => `${node.tagName}|${(node.getAttribute?.('class') ?? '').trim().split(/\s+/u)[0]}|${node.getAttribute?.('role') ?? ''}`;
        let record = null, list = null;
        // (Bare lines alike — no element in any — in a holder that is no list
        // are the lines of one card, never its list: the walk goes on up, to
        // the card's own level within two more; else no record is read.)
        const LISTISH = /^(?:UL|OL|DL|MENU|TABLE|THEAD|TBODY|TFOOT)$/u;
        const listRole = /(?:^|\s)(?:list|listbox|grid|feed|table|rowgroup|tree)(?:\s|$)/u;
        let linesAt = null;
        for (let at = element, depth = 0; at && at !== body && at.parentElement && depth < 14; at = at.parentElement, depth += 1) {
          if (at.nodeType !== 1) continue;
          if (linesAt !== null && depth > linesAt + 2) break;
          const kind = kindOf(at);
          const like = [...at.parentElement.children].slice(0, 2_000).filter(child => kindOf(child) === kind && shown(child));
          if (like.length < 3 || new Set(like.map(child => Math.round(rectOf(child).top))).size < 2) continue;
          if (linesAt === null && like.every(child => child.childElementCount === 0) && !LISTISH.test(at.parentElement.tagName)
            && !listRole.test(at.parentElement.getAttribute('role') ?? '')) { linesAt = depth; continue; }
          record = at; list = like;
          break;
        }
        const out = { scrollTop, scrollMax };
        if (record === null) return out;
        const boxOfText = node => {
          const range = document.createRange();
          range.selectNodeContents(node);
          const rect = range.getBoundingClientRect();
          return rect.width > 0 && rect.height > 0 ? { top: rect.top, bottom: rect.bottom } : null;
        };
        const skipped = node => ['SCRIPT', 'STYLE', 'NOSCRIPT', 'TEMPLATE', 'OPTION'].includes(node.tagName)
          || /^(?:fixed|sticky)$/u.test(style(node).position);
        // A holder too small to be seen (a tracking pixel, a 1 px screen-reader line).
        const seenSize = (rect, wide) => rect.bottom - rect.top >= 8 && rect.right - rect.left >= wide;
        let visits = 0;
        // The first content after the last record, outside it, in document
        // order, below it; never the next of a holder's own kind (the record
        // is a line of a card and the list goes on in the next card).
        if (list[list.length - 1] === record) {
          const recordBottom = rectOf(record).bottom;
          const firstIn = root => {
            const walker = document.createTreeWalker(root, NodeFilter.SHOW_ELEMENT | NodeFilter.SHOW_TEXT, {
              acceptNode: node => node.nodeType === 1 && skipped(node) ? NodeFilter.FILTER_REJECT : NodeFilter.FILTER_ACCEPT });
            for (let node = walker.currentNode; node && visits < 4_000; node = walker.nextNode(), visits += 1) {
              if (node.nodeType === 1 && skipped(node)) return null;
              if (node.nodeType === 3) {
                if (!node.data.trim() || !node.parentElement || !shown(node.parentElement)) continue;
                const holder = node.parentElement.getBoundingClientRect();
                if (holder.bottom - holder.top < 2 || holder.right - holder.left < 2) continue;
                const box = boxOfText(node);
                if (box && box.bottom - box.top >= 8 && box.top >= recordBottom - 2) return box;
              } else if (['IMG', 'INPUT', 'BUTTON', 'SELECT', 'VIDEO', 'CANVAS'].includes(node.tagName) || node.localName === 'svg') {
                if (!shown(node)) continue;
                const rect = rectOf(node);
                if (seenSize(rect, 8) && rect.top >= recordBottom - 2) return { top: rect.top, bottom: rect.bottom };
              }
            }
            return null;
          };
          climb: for (let at = record; at && at !== body && !out.marker && visits < 4_000; at = at.parentElement) {
            for (let next = at.nextElementSibling; next && !out.marker && visits < 4_000; next = next.nextElementSibling) {
              if (at !== record && kindOf(next) === kindOf(at) && shown(next)) break climb;
              const box = firstIn(next);
              if (box) out.marker = round({ left: 0, right: 0, ...box });
            }
          }
        }
        // The nearest line above the list's first record that says what the
        // list is. A line a fixed or sticky holder pins stays in view however
        // the page turns: it is no heading to keep.
        const first = list[0], firstTop = rectOf(first).top;
        const pinned = node => {
          const layer = layerOf(node);
          return layer !== null && layered(layer);
        };
        const queryLike = node => node.nodeType === 1 && (node.tagName === 'INPUT'
          && /^(?:search|text|)$/u.test(`${node.getAttribute('type') ?? ''}`.toLowerCase())
          || /^(?:searchbox|combobox)$/u.test(node.getAttribute('role') ?? '')) && `${node.value ?? ''}`.trim() !== '';
        const headingLike = node => /^H[1-6]$/u.test(node.tagName) || /(?:^|\s)(?:heading|status)(?:\s|$)/u.test(node.getAttribute('role') ?? '')
          || /^(?:polite|assertive)$/u.test(node.getAttribute('aria-live') ?? '');
        const back = document.createTreeWalker(body, NodeFilter.SHOW_ELEMENT | NodeFilter.SHOW_TEXT);
        back.currentNode = first;
        for (let node = back.previousNode(), seen = 0; node && seen < 3_000 && !out.query; node = back.previousNode(), seen += 1) {
          if (node.nodeType === 1 && node.contains(first)) continue;
          let box = null, isQuery = false;
          if (node.nodeType === 3) {
            if (out.heading) continue;
            const holder = node.parentElement;
            if (!holder || !/\p{N}/u.test(node.data) || ['SCRIPT', 'STYLE', 'NOSCRIPT', 'TEMPLATE', 'OPTION', 'TEXTAREA'].includes(holder.tagName)) continue;
            if (`${holder.textContent ?? ''}`.trim().length > 200 || !shown(holder)) continue;
            box = boxOfText(node);
            if (box && box.bottom - box.top < 8) box = null;
          } else if (queryLike(node) && shown(node)) {
            const rect = rectOf(node);
            if (seenSize(rect, 24)) { box = { top: rect.top, bottom: rect.bottom }; isQuery = true; }
          } else if (!out.heading && (headingLike(node) && `${node.textContent ?? ''}`.trim() || node.tagName === 'SELECT') && shown(node)) {
            const rect = rectOf(node);
            if (seenSize(rect, 24)) box = { top: rect.top, bottom: rect.bottom };
          }
          if (!box || box.bottom > firstTop + 2) continue;
          if (box.top < firstTop - H * 0.75) break;
          if (pinned(node.nodeType === 3 ? node.parentElement : node)) continue;
          const at = round({ left: 0, right: 0, ...box });
          if (!out.heading) out.heading = at;
          if (isQuery) out.query = at;
        }
        if (out.query && out.heading && out.query.top === out.heading.top && out.query.bottom === out.heading.bottom) delete out.query;
        return out;
      };
      // The line that says them, as read (secrets masked).
      const block = chosen.element.closest?.('p, li, tr, dd, dt, td, th, h1, h2, h3, h4, h5, h6, blockquote, figcaption, label, pre, caption') ?? chosen.element;
      // A holder the page marks secret (however far up, through components'
      // hosts) masks the whole line; else its own secrets are masked.
      const said = maskedWords(block).split('\n').map(each => spoken(each, block)).filter(Boolean);
      const holding = said.find(line => asRead(line).includes(wanted)) ?? said.join(' ');
      const at = holding.toLowerCase().indexOf(wanted);
      const line = holding.length <= 300 ? holding
        : `${at > 150 ? '…' : ''}${holding.slice(Math.max(0, at - 150), Math.max(0, at) + wanted.length + 150)}${at + wanted.length + 150 < holding.length ? '…' : ''}`;
      // The row the words sit in (asked with `row`; CELLSACROSS, 17 Oct 2026):
      // when it lies in a holder that turns sideways (a wide table's wrapper),
      // whether the words are the row's label (its first worded cell, or a row
      // header), the holder's box, and the row's cells whose words lie out of
      // the holder's box across — each with the words of the header over its
      // column (the header cell across its middle), its own first line, and
      // the box of its words. Boxes and words only; secrets masked; bounded.
      const rowAround = () => {
        const row = chosen.element.closest?.('tr, [role~="row"]') ?? null;
        if (row === null) return null;
        let holder = null;
        for (let up = parentOf(row), depth = 0; up && up !== body && up !== document.documentElement && depth < 30; up = parentOf(up), depth += 1) {
          if (up.nodeType === 1 && scrollsAcross(up)) { holder = up; break; }
        }
        if (holder === null) return null;
        const CELL = /(?:^|\s)(?:cell|gridcell|rowheader|columnheader)(?:\s|$)/u;
        const cells = [...row.children].filter(cell => ['TD', 'TH'].includes(cell.tagName) || CELL.test(cell.getAttribute('role') ?? '')).slice(0, 24);
        const own = cells.find(cell => holds(cell, chosen.element));
        if (!own) return null;
        const firstWords = element => cut(spoken(firstLine(maskedWords(element)), element), 120);
        const label = own === cells.find(cell => firstWords(cell).length > 0) || own.tagName === 'TH'
          || /(?:^|\s)rowheader(?:\s|$)/u.test(own.getAttribute('role') ?? '');
        const box = clip(rectOf(holder));
        const table = row.closest('table, [role~="table"], [role~="grid"], [role~="treegrid"]') ?? holder;
        // (The header cells above the row: never another row's own header. A
        // batch reads each table's header cells once.)
        const tableHeads = shared ? (shared.heads ??= new Map()) : null;
        let heads = null;
        const headsAbove = () => {
          if (heads !== null) return heads;
          let all = tableHeads?.get(table) ?? null;
          if (all === null) {
            all = [...table.querySelectorAll('th, [role~="columnheader"]')].slice(0, 80)
              .map(head => ({ head, box: rectOf(head), words: cut(firstWords(head), 60) })).filter(entry => entry.words.length > 0);
            tableHeads?.set(table, all);
          }
          const rowTop = rectOf(row).top;
          heads = all.filter(entry => !holds(row, entry.head) && entry.box.bottom <= rowTop + 2);
          return heads;
        };
        const out = [];
        for (const cell of cells) {
          if (cell === own || out.length >= 12) continue;
          const range = document.createRange();
          range.selectNodeContents(cell);
          const text = range.getBoundingClientRect();
          if (!(text.width > 0) || (text.left >= box.left - 1 && text.right <= box.right + 1)) continue;
          // (Its column's own header: of the header cells across its middle, the lowest — a group's header spans above it.)
          const middle = (text.left + text.right) / 2;
          const header = headsAbove().filter(head => head.box.left <= middle && head.box.right >= middle)
            .reduce((low, head) => (low === null || head.box.top > low.box.top ? head : low), null)?.words ?? '';
          const words = firstWords(cell);
          if (header && words) out.push({ header, words, left: Math.round(text.left), right: Math.round(text.right) });
        }
        return { label, holder: { left: Math.round(box.left), right: Math.round(box.right) },
          box: { left: Math.round(chosen.whole.left), right: Math.round(chosen.whole.right) }, cells: out };
      };
      const rowSaid = input.row === true ? rowAround() : null;
      // A1 (FINISHCARD), asked with `input.card` by the finish look of a bound task: the titled card the words stand in, by
      // structure alone, for the pure rule in src/pure/answer-card.mjs. Walking up from the words (twelve levels, never past
      // a holder of more than a panel's text), a holder is a card when it is a list item, an article or a row, or when a
      // sibling beside it has its tag and its first class (a repeated holder), and it shows a title that is not the words
      // themselves. Said of it: its headings as it SHOWS them (four at most) or its largest described picture's words;
      // whether it holds a link that leads off this page; its own first lines; each sibling's headings; the nearest heading
      // before it; the page's h1. And of EVERY OTHER place the page shows the words (a price, a rating or a date stands on
      // many cards): each other card they stand in (`also`, five at most), whether a place stands in no card (`loose`),
      // and whether there were more places than this weighs (`more`). Words only, bounded, secrets masked as everywhere
      // in this look. No card around the place the look shows: nothing is said.
      const cardAround = () => {
        const firstWords = element => cut(spoken(firstLine(maskedWords(element)), element), 120);
        // The words a heading SHOWS: its first line, of the texts a person can see. The real Apple Mac page, 4 Dec 2026,
        // writes a card's heading as
        // <h3><span class="visuallyhidden">New 14” with M6</span> <span>MacBook Pro 14” and 16”</span></h3>.
        // A text is SEEN when its holder is shown (a holder that is only its contents is judged by the box around it), its
        // letters have a size (a letter of a pixel, a box of a pixel each way), it is not put off the page's far edge (the
        // left of a page read left to right, the right of one read right to left) or its top, something paints it (a
        // letter or fill colour with alpha, a shadow, a stroke, a background cut to the text), and no holder from it up to
        // `within` (the heading itself, or the card around it) takes it away: a clip on an absolute or fixed box, a clip
        // path on one or one that leaves half the box or less, a cut edge that leaves under half a letter of it (a
        // scrolling holder only when the holder itself is under half a letter), opacity under a tenth all told, a filter
        // of no opacity. Judged text by text, by where the text stands: so a heading of no letter size whose link has one
        // keeps its name, and words moved out of their box by an indent, a zero width, a zero scale or a place far off
        // the page are no part of a title (the second attack's F6, the third's F3 and G2).
        // Round 3c of the third attack: a text counts only where it stands at its heading or in its card (H1: words placed
        // 9,999 px away are none of the title, on a page read either way); a cut edge must leave two letters' width of it
        // (H2); a shadow or a stroke paints only with a colour that has alpha, a shadow only near its letters, a background
        // cut to the text only with a colour or a picture in it (H3).
        const clear = colour => /^transparent$|^rgba\([^)]*,\s*0(?:\.0\d*)?\)$|\/\s*0(?:\.0\d*)?%?\s*\)$/u.test(`${colour}`.trim());
        const rtlPage = (globalThis.scrollX ?? 0) < 0 || [document.documentElement, body].some(one => one && `${style(one).direction}` === 'rtl');
        const boxOf = holder => {
          let at = holder;
          for (let depth = 0; at && depth < 8 && `${style(at).display}` === 'contents'; depth += 1) at = parentOf(at);
          return at;
        };
        // (The opaque stacked boxes of one card: fixed, absolute or sticky, as this look's own list of them is made, here for
        // the card alone, wherever it stands; read once a card.)
        const spent = () => { if (Date.now() >= cardEnd) throw new Error('card: the look has no time left'); };
        const stackedOf = new Map();
        const stackedIn = card => {
          let list = stackedOf.get(card);
          if (!list) {
            spent();
            list = [];
            const walker = document.createTreeWalker(card, NodeFilter.SHOW_ELEMENT);
            for (let element = walker.nextNode(), visits = 0; element && visits < 400; element = walker.nextNode(), visits += 1) {
              if (!/^(?:fixed|absolute|sticky)$/u.test(`${style(element).position}`) || !shown(element) || !opaqueBox(element)) continue;
              const { left, right, top, bottom } = shownBoxOf(element);
              if (right - left >= 2 && bottom - top >= 2) list.push({ element, box: { left, right, top, bottom } });
            }
            stackedOf.set(card, list);
          }
          return list;
        };
        const seenText = (node, within, reach) => {
          const holder = parentOf(node), boxed = holder ? boxOf(holder) : null;
          if (!boxed || !shown(boxed) || `${style(holder).visibility}` !== 'visible') return null;
          const own = style(holder), size = Number.parseFloat(own.fontSize);
          if (!(size >= 1)) return null;
          const range = document.createRange();
          range.selectNodeContents(node);
          if (![...range.getClientRects()].some(rect => rect.width >= 1 && rect.height >= 1)) return null;
          const box = range.getBoundingClientRect();
          const across = globalThis.scrollX ?? 0;
          if (box.bottom + (globalThis.scrollY ?? 0) <= 0 || (rtlPage ? box.left + across >= W : box.right + across <= 0)) return null;
          const far = !reach.some(at => box.left <= at.right + 2 && box.right >= at.left - 2 && box.top <= at.bottom + 2 && box.bottom >= at.top - 2);
          const painted = part => { const lengths = part.replace(/^[^)]*\)/u, '').match(/-?[\d.]+px/gu)?.map(Number.parseFloat) ?? [];
            return !clear(/^\s*(\S+?\([^)]*\))/u.exec(part)?.[1] ?? 'transparent') && lengths.length >= 2 && Math.abs(lengths[0]) <= size * 2 && Math.abs(lengths[1]) <= size * 2; };
          const pictured = image => /url\(|image-set\(/u.test(image) || (image.match(/\b(?:rgba?|hsla?|color|oklch|oklab|lab|lch|hwb)\([^)]*\)/gu) ?? []).some(colour => !clear(colour));
          let ink = !clear(own.webkitTextFillColor ?? own.color) || `${own.textShadow ?? ''}`.split(/,(?![^(]*\))/u).some(painted)
            || Number.parseFloat(own.webkitTextStrokeWidth) > 0 && !clear(own.webkitTextStrokeColor);
          // (An inset clip path: what it leaves of the box, each way.)
          const insetCuts = path => { const parts = /^inset\(([^)]*?)(?:\s+round\b[^)]*)?\)/u.exec(path)?.[1].trim().split(/\s+/u)
            .map(part => (part.endsWith('%') ? Number.parseFloat(part) : /^0[a-z]*$/u.test(part) ? 0 : Number.NaN));
            if (!parts) return false;
            const [top, right = top, bottom = top, left = right] = parts;
            return top + bottom >= 50 || left + right >= 50; };
          let opacity = 1;
          for (let at = holder, depth = 0; at && depth < 16; at = parentOf(at), depth += 1) {
            if (at.nodeType === 1) {
              const look = style(at);
              if (!ink && /text/u.test(`${look.backgroundClip} ${look.webkitBackgroundClip}`) && (pictured(`${look.backgroundImage}`) || !clear(look.backgroundColor))) ink = true;
              if (look.clip && look.clip !== 'auto' && /absolute|fixed/u.test(look.position)) return null;
              if (look.clipPath && look.clipPath !== 'none' && (/absolute|fixed/u.test(look.position)
                || insetCuts(look.clipPath) || /^circle\(\s*0(?:px|%)?\s*[)a]/u.test(look.clipPath))) return null;
              opacity *= Number.parseFloat(look.opacity);
              if (opacity < 0.1 || /opacity\(\s*0(?:\.0\d*)?%?\s*\)/u.test(`${look.filter}`)) return null;
              if (look.display !== 'contents' && look.display !== 'inline') {
                const least = (side, letters) => Math.min(size * letters, side), over = rectOf(at);
                const cutX = `${look.overflowX}`, cutY = `${look.overflowY}`;
                if (/hidden|clip/u.test(cutX) ? Math.min(over.right, box.right) - Math.max(over.left, box.left) < least(box.width, 2)
                  : /scroll|auto/u.test(cutX) && at.clientWidth < size / 2) return null;
                if (/hidden|clip/u.test(cutY) ? Math.min(over.bottom, box.bottom) - Math.max(over.top, box.top) < least(box.height, 0.5)
                  : /scroll|auto/u.test(cutY) && at.clientHeight < size / 2) return null;
              }
            }
            if (at === within) break;
          }
          if (!ink) return null;
          if (far) return false;
          // (Covered, by this look's own standard for covered words: what the pointer meets at the middle of the first line, or
          // at most of three points along it; or an opaque stacked box over the line, whether the pointer passes through it or
          // not, and wherever the line stands, in the window or out of it. Only a box of the card's own counts.)
          const piece = [...range.getClientRects()].find(rect => rect.width >= 1 && rect.height >= 1);
          const { left: start, right: stop, top: upper, bottom: lower } = piece, mid = (upper + lower) / 2;
          const mine = cover => Boolean(cover) && cover !== within && holds(within, cover) && !(Number.parseFloat(style(cover).opacity) < 0.1);
          const met = [(start + stop) / 2, ...(stop - start > 40 ? [start + 6, stop - 6] : [])].map(x => mine(coverAt(holder, x, mid)));
          if (met[0] || met.filter(Boolean).length * 2 > met.length) return false;
          return stackedIn(within).some(({ element: cover, box: { left, right, top, bottom } }) => Math.min(right, stop) - Math.max(left, start) >= Math.min(6, (stop - start) / 2)
            && Math.min(bottom, lower) - Math.max(top, upper) >= (lower - upper) * 0.4 && !holds(cover, holder) && !holds(holder, cover)
            && paintsAbove(cover, holder)) ? false : box;
        };
        // Rounds 3d and 3e of the third attack. Words that are drawn, yet not at their heading or in their card (K1), or under a
        // box of the card's own (K2, L2: above), are not seen, and are told apart from hidden ones (`false`): a heading left
        // with none but those names nothing, and no other heading names its card for it (the card is not said). The same for a
        // heading whose next block stands ABOVE the words before it, in the flow or out of it (K4, L3: the page draws its blocks
        // in another order than it writes them; which is the name is not known), and for one whose FIRST words stand out of
        // the flow with words in the flow after them (round 3f's M2: a rank number, a star, an anchor mark before the name
        // named the card "7."). A row is said whole: a badge or a price on the name's row, inside the heading, is part of
        // its title (K3).
        const LOST = { nodes: [], lost: true };
        let lostHead = false;
        // Round 11 (the routing seat's ruling of 5 Dec 2026, 13:40Z, items 3 and 4). `cutHead`: the heading's words go on
        // BELOW its first line (a name broken over two lines is said by its first line only, so it is marked: the rule does
        // not take a cut first line for another card's whole name). And a heading's words are kept as the page writes them
        // ("4½" is not said "41⁄2"): only its white space is made one.
        let cutHead = false;
        const asWritten = value => `${value ?? ''}`.normalize('NFC').replace(/\s+/gu, ' ').trim();
        // (Said as every name this look says, masked the same; where nothing of it is masked, in the page's own writing.)
        const writtenName = (words, element) => { const plain = spoken(words, element); return plain === norm(words) ? asWritten(words) : plain; };
        // A heading with nothing unseen in it is read as this look reads any name (its first line, masked). One with unseen
        // texts, or with a component's own texts, or with a row of blocks side by side (a flex or grid row: round 3c's H4,
        // "Logitech" for "Logitech M720"), is read from the seen texts themselves, where they stand, in the page's order,
        // open shadow roots and slots walked, up to the first line's end: a new block ends the line only when it stands below
        // the words before it, and the blocks of one row are said in the order they stand across the page (forty texts at
        // most, marked where it stops there). Nothing is cut out of a line by its
        // letters, so no word is ever shortened (the third attack's G1). A heading read that way that holds a secret names
        // nothing.
        const headWords = (heading, within = heading) => {
          spent();
          cutHead = false;
          const masked = `${maskedWords(heading)}`, full = masked.split('\n').map(asWritten).find(line => line.length > 0) ?? '';
          const reach = [...new Set([boxOf(heading), boxOf(within)])].filter(Boolean).map(rectOf);
          // (The line's parts: one, or the blocks of a row, each with where it stands across the page.)
          const rtl = `${style(boxOf(heading) ?? heading).direction}` === 'rtl', parts = [{ at: 0, words: '' }];
          let count = 0, seen = 0, unseen = 0, lost = 0, more = false, ended = false, broke = false, last = null, lastApart = false, walked = false, secretIn = false, upside = false;
          lostHead = false;
          const visit = (node, depth, apart) => {
            if (ended || more) return;
            if (node.nodeType === 3) {
              if (!norm(node.data)) { if (node.data && seen > 0) parts.at(-1).words += ' '; return; }
              // (Words the page does not render at all are no part of its lines: neither seen nor hidden.)
              const holder = parentOf(node), boxed = holder ? boxOf(holder) : null;
              if (!boxed || boxed.getClientRects().length === 0 || `${style(holder).visibility}` !== 'visible') return;
              if ((count += 1) > 40) { more = true; return; }
              const box = seenText(node, within, reach);
              if (!box) { unseen += 1; if (box === false) lost += 1; return; }
              if (broke && seen > 0) {
                if (apart || lastApart || Math.min(box.bottom, last.bottom) - Math.max(box.top, last.top) < Math.min(box.height, last.height) / 2) {
                  upside = lastApart && !apart || box.bottom <= last.top + 1;
                  ended = true;
                  return;
                }
                parts.push({ at: 0, words: '' });
                walked = true;
              }
              if (!parts.at(-1).words.trim()) parts.at(-1).at = rtl ? -box.right : box.left;
              broke = false;
              seen += 1;
              parts.at(-1).words += node.data;
              last = box;
              lastApart = apart;
              if (secretHeld(holder)) secretIn = true;
              return;
            }
            if (node.nodeType !== 1 || depth > 16 || /^(?:SCRIPT|STYLE|TEMPLATE|NOSCRIPT)$/u.test(node.tagName)) return;
            if (node.tagName === 'BR') { broke = true; return; }
            const display = `${style(node).display}`;
            if (display === 'none') return;
            const block = !/^(?:inline|contents|ruby)/u.test(display);
            if (block) broke = true;
            const slotted = node.tagName === 'SLOT' ? node.assignedNodes?.({ flatten: true }) : null;
            if (node.shadowRoot || slotted?.length) walked = true;
            // (A box taken out of the page's flow, absolute or fixed, is no block of a row: it ends the line as before.)
            const out = apart || /absolute|fixed/u.test(`${style(node).position}`);
            for (const child of node.shadowRoot ? node.shadowRoot.childNodes : slotted?.length ? slotted : node.childNodes) visit(child, depth + 1, out);
            if (block) broke = true;
          };
          if (heading.shadowRoot) walked = true;
          for (const child of heading.shadowRoot ? heading.shadowRoot.childNodes : heading.childNodes) visit(child, 0, false);
          const kept = parts.sort((one, other) => one.at - other.at).map(one => asWritten(one.words)).filter(Boolean).join(' ');
          lostHead = upside || seen === 0 && lost > 0;
          cutHead = ended && !upside;
          if (upside) return '';
          // (The first line as this look reads any name; said in the page's own writing where the seen texts are those same
          // words, "4½" and not its compatibility form.)
          if (unseen === 0 && !more && !walked) return cut(writtenName((full && kept && norm(kept) === norm(full) ? kept : full) || (secretIn ? '' : kept), heading), 120);
          if (seen === 0 || secretIn || masked.includes('[masked]')) return '';
          const words = writtenName(kept, heading);
          return cut(more ? `${words}…` : words, 120);
        };
        const ITEM = 'li, [role~="listitem"], article, [role~="article"], tr, [role~="row"]';
        const HEADS = 'h1, h2, h3, h4, h5, h6, [role~="heading"]';
        // A picture's description as a title: said as every name this look says (masked whole where the page marks the
        // picture or a holder secret, each labelled secret masked). A description is not shown text: one that holds a long
        // number (nine digits or more: a card, an account, a phone) is no title and is never said.
        const pictureWords = image => {
          const words = spoken(image.getAttribute('alt'), image);
          return (words.match(/\p{Nd}/gu) ?? []).length >= 9 ? '' : cut(words, 120);
        };
        const titleOf = item => {
          spent();
          // Every heading it shows with words, in the page's order (four at most).
          const headings = [];
          for (const heading of [...item.querySelectorAll(HEADS)].slice(0, 24)) {
            const visible = shown(heading), words = visible ? headWords(heading, item) : '';
            if (visible && !words && lostHead) return LOST;
            if (!words || headings.some(one => one.words === words)) continue;
            headings.push({ words, level: /^H[1-6]$/u.test(heading.tagName) ? Number(heading.tagName.slice(1)) : Number(heading.getAttribute('aria-level')) || 2, node: heading,
              ...(cutHead ? { cut: true } : {}) });
            if (headings.length >= 4) break;
          }
          const link = [...item.querySelectorAll('a[href]')].slice(0, 24).find(one => shown(one) && /\p{L}/u.test(firstWords(one))) ?? null;
          let picture = null, area = 0;
          for (const image of [...item.querySelectorAll('img[alt]')].slice(0, 24)) {
            if (!pictureWords(image) || !shown(image)) continue;
            const box = rectOf(image);
            const size = (box.right - box.left) * (box.bottom - box.top);
            if (size > area) { area = size; picture = image; }
          }
          if (!headings.length && !link && !picture) return null;
          return { ...(headings.length ? { headings: headings.map(({ words, level, cut: below }) => ({ words, level, ...(below ? { cut: true } : {}) })) } : {}), ...(link ? { link: firstWords(link) } : {}),
            ...(picture ? { picture: pictureWords(picture) } : {}), nodes: [...headings.map(one => one.node), link, picture].filter(Boolean) };
        };
        const wordsOf = title => ({ ...(title.headings ? { headings: title.headings } : {}), ...(title.picture ? { picture: title.picture } : {}) });
        // Rounds 11 and 12 (the routing seat's rulings of 5 Dec 2026, 13:40Z and 15:00Z): "the words are not in that card" is
        // said of a sibling card only where the look can PROVE it. Round 11 listed what the look cannot read, and each
        // verify found one more form; so the proof lists what is PLAIN, and anything else leaves the card unproven:
        //  - every element of the card is an ordinary text or layout element (PLAIN below), a picture, or stands in a root
        //    open to the page. A canvas, a field (an input that is not hidden, a textarea, a select), a frame, an svg, a
        //    meter, a video, a component with no open root, any element the list does not name: unproven;
        //  - no ::before or ::after of it draws a letter or a digit (a symbol, an emoji, an icon font's glyph, a quote mark
        //    draw none: the words are compared by their letters and digits alone, so such a mark cannot hide them);
        //  - an element that holds nothing of its own, or nothing the page renders, and still takes room shows something
        //    this look cannot read (a root closed to the page on a plain element): unproven;
        //  - every text of the card, shown or not (a collapsed section, a hidden tab), is read, and by LETTERS AND DIGITS
        //    alone the value's are not in it ("$1,299⁹⁹" and "$1,299.99", "1 299,00 €" and "€1.299,00" are the same);
        //  - within a bound: 400 elements a card, 1,500 in all, 20,000 letters, and the look's own clock.
        // Named limits: words inside a picture; a web font that draws other glyphs than its text; a root closed to the page
        // on a plain element that wraps the page's own slotted text; a card over 400 elements (silent). One mark a sibling,
        // never a value.
        let provenLeft = 1_500;
        const PLAIN = new Set(['div', 'span', 'p', 'a', 'li', 'ul', 'ol', 'dl', 'dt', 'dd', 'table', 'thead', 'tbody', 'tfoot', 'tr', 'td', 'th', 'caption', 'colgroup', 'col',
          'h1', 'h2', 'h3', 'h4', 'h5', 'h6', 'hgroup', 'b', 'i', 'em', 'strong', 'small', 'sup', 'sub', 'u', 's', 'del', 'ins', 'mark', 'abbr', 'cite', 'q', 'dfn', 'time', 'data',
          'br', 'wbr', 'hr', 'label', 'button', 'img', 'picture', 'source', 'figure', 'figcaption', 'section', 'article', 'header', 'footer', 'main', 'nav', 'aside', 'address',
          'blockquote', 'pre', 'code', 'kbd', 'samp', 'var', 'bdi', 'details', 'summary', 'form', 'fieldset', 'legend', 'slot', 'meta', 'link']);
        // Round 13 (the routing seat's ruling of 5 Dec 2026, 16:00Z, on the verify of round 12; each can only add silence):
        //  - `bdo` is off the list, and an element whose style overrides the order of its letters (unicode-bidi:
        //    bidi-override or isolate-override) is unproven: "994$" is shown as "$499";
        //  - a picture's description is text of the card: a picture that fails to load draws it;
        //  - a list item whose marker draws a letter or a digit (an ordered list's number, a counter style, a marker
        //    string or ::marker content with one) is unproven: <ol start="499"> shows "499." beside the card.
        const MARKS = new Set(['none', 'disc', 'circle', 'square', 'disclosure-open', 'disclosure-closed']);
        const markerDraws = (node, look) => {
          if (!/list-item/u.test(`${look.display}`)) return false;
          const type = `${look.listStyleType ?? ''}`.trim();
          if (!MARKS.has(type) && !(/^["']/u.test(type) && !/[\p{L}\p{N}]/u.test(type.normalize('NFKC')))) return true;
          let marker = 'normal';
          try { marker = getComputedStyle(node, '::marker').content; } catch { return true; }
          return draws(marker);
        };
        // (Elements that show nothing of their own by nature: no room they take is a hidden drawing.)
        const VOID = new Set(['br', 'wbr', 'hr', 'img', 'picture', 'source', 'col', 'colgroup', 'meta', 'link', 'slot']);
        const lettersOf = value => `${value ?? ''}`.normalize('NFKC').toLowerCase().replace(/[^\p{L}\p{N}]+/gu, '');
        const draws = content => { const said = `${content}`;
          return said !== 'none' && said !== 'normal' && /[\p{L}\p{N}]/u.test(said.replace(/\b(?:no-)?(?:open|close)-quote\b/gu, '').normalize('NFKC')); };
        const provenWithout = peer => {
          spent();
          let seen = 0, text = '', proven = true;
          const visit = (root, depth) => {
            if (!proven || depth > 8) { proven = false; return; }
            // (What a page never shows as words, a script, a style sheet, a template, is no text of the card.)
            const walker = document.createTreeWalker(root, NodeFilter.SHOW_ELEMENT | NodeFilter.SHOW_TEXT,
              node => (node.nodeType === 1 && /^(?:SCRIPT|STYLE|TEMPLATE|NOSCRIPT)$/u.test(node.tagName) ? NodeFilter.FILTER_REJECT : NodeFilter.FILTER_ACCEPT));
            for (let node = root.nodeType === 1 ? root : walker.nextNode(); node && proven; node = walker.nextNode()) {
              if (node.nodeType === 3) { text += ` ${node.data}`; if (text.length > 20_000) proven = false; continue; }
              if ((seen += 1) > 400 || (provenLeft -= 1) < 0) { proven = false; return; }
              if (seen % 64 === 0) spent();
              const tag = node.localName;
              const hiddenField = tag === 'input' && `${node.type ?? ''}`.toLowerCase() === 'hidden';
              if (!hiddenField && !PLAIN.has(tag) && !(tag.includes('-') && node.shadowRoot)) { proven = false; return; }
              let before = 'none', after = 'none';
              try { before = getComputedStyle(node, '::before').content; after = getComputedStyle(node, '::after').content; } catch { proven = false; return; }
              if (draws(before) || draws(after)) { proven = false; return; }
              const look = style(node);
              if (/bidi-override|isolate-override/u.test(`${look.unicodeBidi ?? ''}`) || markerDraws(node, look)) { proven = false; return; }
              if (tag === 'img') text += ` ${node.getAttribute('alt') ?? ''}`;
              if (node.shadowRoot) { visit(node.shadowRoot, depth + 1); continue; }
              if (hiddenField || VOID.has(tag)) continue;
              // (Nothing of its own that the page renders, no mark drawn before or after it, and still room taken.)
              const marked = pseudo => `${pseudo}` !== 'none' && `${pseudo}` !== 'normal' && `${pseudo}` !== '""' && `${pseudo}` !== "''";
              let renders = false;
              for (let child = node.firstChild; child && !renders; child = child.nextSibling) {
                if (child.nodeType === 1) renders = child.getClientRects().length > 0 || `${style(child).display}` === 'contents';
                else if (child.nodeType === 3 && norm(child.data)) { const range = document.createRange(); range.selectNodeContents(child); renders = range.getClientRects().length > 0; }
              }
              if (!renders && !marked(before) && !marked(after)) {
                const box = rectOf(node);
                if (box.right - box.left >= 8 && box.bottom - box.top >= 8) { proven = false; return; }
              }
            }
          };
          visit(peer, 0);
          const letters = lettersOf(wanted);
          return proven && letters.length > 0 && !lettersOf(text).includes(letters);
        };
        const peersOf = at => {
          const parent = parentOf(at);
          if (!parent || !parent.children) return [];
          const cls = at.classList?.[0] ?? null;
          return [...parent.children].slice(0, 200).filter(one => one !== at && one.tagName === at.tagName
            && (cls === null ? one.classList.length === 0 : one.classList.contains(cls)) && shown(one));
        };
        // (L4: a heading OVER the cards, or the page's own, whose name cannot be told leaves the whole reading unsaid: it is what
        // tells whether the task already names the cards' section.)
        let lostOver = false;
        const headOver = head => { const words = headWords(head); if (!words && lostHead) lostOver = true; return words; };
        const page = { h1: [...document.querySelectorAll('h1')].slice(0, 3).filter(shown).map(one => headOver(one)).filter(Boolean) };
        // The card around one place of the words: its holder, the siblings beside it and its title; null where there is none.
        // (A title that is the words themselves, or holds them, names no card for them: the walk goes on up.)
        const cardOf = element => {
          const own = node => holds(node, element) || holds(element, node);
          for (let at = parentOf(element), depth = 0; at && at !== body && at !== document.documentElement; at = parentOf(at), depth += 1) {
            if (depth >= 12) break;
            if (at.nodeType !== 1) continue;
            spent();
            if (`${at.textContent ?? ''}`.length > 2_500) break;
            const peers = peersOf(at);
            const tagged = at.matches?.(ITEM) === true;
            if (!tagged && peers.length === 0) continue;
            const title = titleOf(at);
            if (title === null) continue;
            if (title.lost) return null;
            if (title.nodes.every(own)) continue;
            return { at, peers, title };
          }
          return null;
        };
        const sayOf = (card, element) => {
          const above = [];
          for (let up = parentOf(card.at), depth = 0; up && depth < 14 && above.length < 4; up = parentOf(up), depth += 1) {
            if (up.nodeType !== 1) continue;
            const heads = [...up.querySelectorAll(HEADS)].slice(0, 80).filter(head => !holds(card.at, head) && !holds(head, element)
              && (card.at.compareDocumentPosition(head) & 2) !== 0 && shown(head) && !card.peers.some(peer => holds(peer, head)));
            const words = heads.length ? headOver(heads.at(-1)) : '';
            if (words && !above.includes(words)) above.push(words);
            if (up === body) break;
          }
          const here = location.origin + location.pathname;
          const linked = [...card.at.querySelectorAll('a[href]')].slice(0, 24).some(one => {
            try { const to = new URL(one.getAttribute('href'), location.href); return to.origin + to.pathname !== here; } catch { return false; }
          });
          // Each sibling's headings (three at most), else its picture's words; and this card's own first lines as it shows them
          // (eight at most): a name the page writes as plain text beside a heading that is not the name.
          const said = title => (title.headings ? title.headings.slice(0, 3).map(one => one.words) : [title.picture ?? ''].filter(Boolean));
          // (A line of a heading that is a PART of the title said for it, a block of the heading's row, is no other line.)
          const heads = (card.title.headings ?? []).map(one => ` ${one.words} `);
          const inTitle = new Set(card.title.nodes.filter(node => node.matches?.(HEADS)).flatMap(node => `${maskedWords(node)}`.split('\n').map(norm).filter(Boolean))
            .filter(line => heads.some(words => words.trim() !== line && words.includes(` ${line} `))));
          const lines = [...new Set(`${maskedWords(card.at)}`.split('\n').map(norm).filter(Boolean))].filter(line => !inTitle.has(line)).slice(0, 8).map(line => cut(spoken(line, card.at), 100));
          // (Round 11: beside each sibling's titles, whether it is proven without the words, and whether a title of it is cut.)
          const beside = card.peers.slice(0, 12).map(peer => { const title = titleOf(peer); const list = title ? said(title) : [];
            return list.length ? { list, without: provenWithout(peer), cut: (title.headings ?? []).slice(0, 3).some(one => one.cut === true) } : null; }).filter(Boolean);
          return { title: wordsOf(card.title), linked, lines,
            peerTitles: beside.map(one => one.list), peerWithout: beside.map(one => one.without), peerCut: beside.map(one => one.cut), above };
        };
        const first = cardOf(chosen.element);
        if (first === null) return null;
        // Every other place the page shows the words, as this look counts a place (current, with a box, not cut short by the
        // page's own ellipsis): its card, once per card. Bounded by the look's own list of places (forty), five other cards
        // and 30 ms; past a bound, or at a place in no card, the reading says so and the rule is silent.
        const holders = new Set([first.at]);
        const also = [];
        let loose = false, more = found.length >= 40;
        const until = performance.now() + 30;
        for (const hit of found) {
          if (loose || more) break;
          if (hit.element === chosen.element) continue;
          let live = false;
          try {
            live = hit.current() && shown(hit.element) && [...hit.range.getClientRects()].some(rect => rect.width > 0 && rect.height > 0)
              && !(ref === null && cutShort(hit.range, hit.element));
          } catch { live = false; }
          if (!live) continue;
          const card = cardOf(hit.element);
          if (card === null) { loose = true; break; }
          if (holders.has(card.at)) continue;
          if (also.length >= 5 || performance.now() > until) { more = true; break; }
          holders.add(card.at);
          also.push(sayOf(card, hit.element));
        }
        const cardRead = { ...sayOf(first, chosen.element), page, ...(also.length ? { also } : {}), ...(loose ? { loose: true } : {}), ...(more ? { more: true } : {}) };
        return lostOver ? null : cardRead;
      };
      if (input.card === true) cardLater = () => { try { return cardAround(); } catch { return null; } };
      evidence = {
        found: true, inView: chosen.inView, covered: chosen.covered, ...(coveredBy ? { coveredBy } : {}),
        ...(chosen.clipped ? { clipped: chosen.clipped, ...(chosen.reader ? { reader: true } : {}) } : {}),
        top: Math.round(chosen.whole.top), bottom: Math.round(chosen.whole.bottom),
        left: Math.round(chosen.whole.left), right: Math.round(chosen.whole.right),
        height: Math.round(Math.min(chosen.whole.bottom - chosen.whole.top, H)),
        width: Math.round(chosen.whole.right - chosen.whole.left),
        rects: chosen.rects.slice(0, 8).map(rect => round(rect)),
        // (EVIDENCESPAN: how many pieces of the rest of the value stand in this box with the words.)
        ...(chosen.span > 0 ? { span: chosen.span } : {}),
        // The holder that turns sideways to bring the words past its edge: its box (as the view shows it), where it
        // stands, and where a wheel rests to turn it (null until it is in view).
        ...(chosen.across ? { across: { box: round(clip(rectOf(chosen.across))), top: Math.round(rectOf(chosen.across).top),
          bottom: Math.round(rectOf(chosen.across).bottom), aim: aimAcrossFor(chosen.across) } } : {}),
        scroller: { inner: scroller !== null, shown: scrollerShown,
          ...(scrollerBox ? { box: round(scrollerBox) } : {}),
          ...(step !== null ? { top: Math.round(rectOf(step.panel).top), outerBox: round(outerBox), outerAim: aimFor(outer) } : {}) },
        aim: aimFor(scroller),
        ...(line ? { line } : {}),
        ...(input.frame === true ? { frame: frameAround(chosen.element) } : {}),
        // (C4.1: the record the value stands in, framed whole when it fits.)
        ...(input.whole === true ? { whole: wholeAround(chosen.element) } : {}),
        // (COUNTEDWHOLE: the counted set's tied rows, when the words are the last tied record's.)
        ...(input.tied !== null && typeof input.tied === 'object' ? { tied: tiedAround(chosen.element, input.tied) } : {}),
        ...(rowSaid !== null ? { row: rowSaid } : {}),
      };
    }
    }
  }
  // The words a person sees now: text in the view the pointer meets (a word
  // under a layer is not seen), a line to a band, secrets masked — marked on
  // the text's element or on a holder around it.
  let screenText, screenFramed;
  if (input.screen === true) {
    const limit = Number.isSafeInteger(input.limit) ? Math.min(Math.max(input.limit, 100), 4_000) : 800;
    const pieces = [];
    const seenElements = new Map();
    const isSecret = secretHeld;
    const range = document.createRange();
    // What a person sees is not only body's own text: every open shadow root
    // a found host itself opens (a component inside a component) is walked
    // too, joining the same worklist body starts — one shared node and time
    // budget across every root, so a shadow-heavy page cannot cost more than
    // a light-DOM one of the same size.
    const screenRoots = body ? [body] : [];
    let screenHosts = 0;
    let visits = 0;
    for (let rootAt = 0; rootAt < screenRoots.length && Date.now() < until + 400; rootAt += 1) {
      const walker = document.createTreeWalker(screenRoots[rootAt], NodeFilter.SHOW_TEXT);
      for (let node = walker.nextNode(); node && visits < 60_000 && Date.now() < until + 400; node = walker.nextNode(), visits += 1) {
        const text = node.data.replace(/[\s​]+/gu, ' ').trim();
        if (!text) continue;
        const element = node.parentElement;
        if (!element || ['SCRIPT', 'STYLE', 'NOSCRIPT', 'TEMPLATE', 'TEXTAREA', 'OPTION'].includes(element.tagName)) continue;
        const outerBox = element.getBoundingClientRect();
        if (outerBox.bottom <= 0 || outerBox.top >= H || outerBox.right <= 0 || outerBox.left >= W) continue;
        if (!seenElements.has(element)) seenElements.set(element, shown(element));
        if (!seenElements.get(element)) continue;
        range.selectNodeContents(node);
        const box = range.getBoundingClientRect();
        if (box.width === 0 || box.bottom <= 0 || box.top >= H || box.right <= 0 || box.left >= W) continue;
        const x = Math.min(W - 1, Math.max(0, (Math.max(0, box.left) + Math.min(W, box.right)) / 2));
        const y = Math.min(H - 1, Math.max(0, (Math.max(0, box.top) + Math.min(H, box.bottom)) / 2));
        if (coverAt(element, x, y) !== null || boxOver(element, { left: x - 3, right: x + 3, top: y - 2, bottom: y + 2 }) !== null) continue;
        pieces.push({ top: box.top, bottom: box.bottom, left: box.left, text: isSecret(element) ? '[masked]' : text });
      }
      if (screenHosts >= 300 || visits >= 60_000 || Date.now() >= until + 400) continue;
      for (const host of screenRoots[rootAt].querySelectorAll('*')) {
        if (screenHosts >= 300) break;
        if (!host.shadowRoot) continue;
        screenHosts += 1;
        screenRoots.push(host.shadowRoot);
      }
    }
    pieces.sort((a, b) => a.top - b.top || a.left - b.left);
    const lines = [];
    let band = null;
    for (const piece of pieces) {
      const middle = (piece.top + piece.bottom) / 2;
      if (band !== null && middle >= band.top && middle <= band.bottom) band.parts.push(piece);
      else { band = { top: piece.top, bottom: piece.bottom, parts: [piece] }; lines.push(band); }
    }
    const spokenLines = lines.map(entry => spoken(entry.parts.sort((a, b) => a.left - b.left).map(part => part.text).join(' ')));
    const said = spokenLines.join('\n');
    screenText = said.length <= limit ? said : `${said.slice(0, limit - 1)}…`;
    // The lines a finish's own frame turn brought into view (below where the
    // view's edge stood before that turn), said apart: a control among them
    // is the list's end the finish framed, not one the agent saw.
    if (Number.isFinite(input.framedFrom)) {
      screenFramed = lines.map((entry, index) => entry.top >= input.framedFrom - 1 ? cut(spokenLines[index], 200) : null)
        .filter(Boolean).slice(-20);
    }
  }
  // Points where a frame's words stand in this view: whether this page puts
  // anything over them (the pointer meets the frame's element there, and no
  // veil paints above it).
  let frameCheck;
  if (input.frameCheck && Array.isArray(input.frameCheck.points)) {
    let coverer = null;
    let checked = 0;
    let cutOff = false;
    let frameElement = null;
    for (const point of input.frameCheck.points.slice(0, 40)) {
      if (!Array.isArray(point) || !Number.isFinite(point[0]) || !Number.isFinite(point[1])) continue;
      const [x, y] = point;
      if (x < 0 || x >= W || y < 0 || y >= H) { coverer = coverer ?? 'out of view'; continue; }
      checked += 1;
      const at = hit(x, y);
      if (!at || !['IFRAME', 'FRAME'].includes(at.tagName)) {
        // A layer over the frame covers it; the page's own content there means
        // a holder cuts the frame off at that point.
        if (at && (layerOf(at) !== null || unitHolding(at) !== null)) coverer = coverer ?? at;
        else cutOff = true;
        continue;
      }
      frameElement = frameElement ?? at;
      const veil = veilOver(at, x, y);
      if (veil) coverer = coverer ?? veil;
    }
    // An opaque box over a line of the frame's words, however small.
    if (frameElement !== null && Array.isArray(input.frameCheck.rects)) {
      for (const rect of input.frameCheck.rects.slice(0, 12)) {
        if (!rect || ![rect.left, rect.top, rect.right, rect.bottom].every(Number.isFinite)) continue;
        const boxed = boxOver(frameElement, rect);
        if (boxed !== null) { coverer = coverer ?? boxed; break; }
      }
    }
    const unit = coverer && typeof coverer === 'object' ? unitHolding(coverer) : null;
    frameCheck = { checked, covered: coverer !== null, ...(cutOff ? { cut: true } : {}), ...(unit ? { coveredBy: publicOf(unit) }
      : coverer && typeof coverer === 'object' ? { coveredBy: { name: cut(spoken(firstLine(maskedWords(layerOf(coverer) ?? coverer)), layerOf(coverer) ?? coverer), 80) || 'an element over the frame',
        kind: rules.kind(norm(maskedWords(layerOf(coverer) ?? coverer)).slice(0, 2_000)), modal: false, box: round(clip(rectOf(layerOf(coverer) ?? coverer))),
        controls: [], close: null } } : coverer ? { reason: coverer } : {}) };
  }
  const answer = {
    view: { width: W, height: H }, locked, complete,
    ...(input.finishMissingRead === true ? { missingReadStatus: Date.now() > until + 300 ? 'cut' : complete ? missingReadStatus : 'unknown' } : {}),
    // The same hit-tested layer/backdrop ownership used for covered evidence,
    // scoped to a retained refine control's point. Never infer coverage from
    // an unrelated modal elsewhere in the document.
    ...(input.coveredPoint && Number.isFinite(input.coveredPoint.x) && Number.isFinite(input.coveredPoint.y)
      ? { coveredLayer: (() => {
        const at = hit(input.coveredPoint.x, input.coveredPoint.y);
        const layer = at ? unitHolding(at) : null;
        return layer ? publicOf(layer) : null;
      })() } : {}),
    ...(input.aim === true ? { pageAim: aimFor(null) } : {}),
    ...(frameCheck ? { frameCheck } : {}),
    overlays: out.slice(0, 6).map(publicOf),
    // DEADEND23B B9: private read instructions, removed by readOverlays before its answer.
    ...(input.consentFrames === true ? { consentFrames: complete && consentControlsComplete ? out.slice(0, 6).flatMap((entry, index) =>
      entry.consentFrameRead ? [{ index, frames: entry.consentFrameRead }] : []) : [] } : {}),
    ...(adBlock ? { adBlock } : {}),
    ...(refLost ? { refLost } : {}),
    ...(refMs !== null ? { refMs } : {}),
    ...(evidence ? { evidence } : {}),
    ...(screenText !== undefined ? { screen: screenText } : {}),
    ...(screenFramed !== undefined ? { screenFramed } : {}),
    ...(probe ? { probe } : {}),
    ms: Date.now() - started,
  };
  if (cardLater !== null && evidence?.found === true && Date.now() < cardEnd) {
    const card = cardLater();
    if (card !== null) evidence.card = card;
    answer.ms = Date.now() - started;
  }
  return answer;
}

export const overlaysInDocument = composeSecretPageFunction(pageFunctionOfText(`${overlaysInDocumentSource.toString()
  .replace('__APC_OVERLAY_RULES__', `(${overlayRulesSource})`)
  .replace('__APC_TASK_REFS__', () => `(${taskRefTools})`)
  .replace('__APC_VALUE_PLACE__', () => `(${valuePlace})`)
  .replace('__APC_PLACE_CHOICE__', () => `(${placeChoice})`)}`));

// ONTOP01015 (D5), IN THE PAGE READER (overlaysInDocument; written here because a page function's comments are sent with
// its text). After the layers are sorted, the modal ones are weighed: two or more modals (`stacked`), or the ONE modal a
// drawn frame outside it veils (it is `behind`). A layer that merely holds the dialogs (a portal root) is no dialog in
// front. A dialog in front that a layer HOLDS (a modal nested in another) is said by its own name, not its holder's
// (`frontNames`). A layer's own text has always carried its mark when cut; `saysCut` says so too (D11). Round 2 of the
// verify, N1: a control with no name, an icon cross with no label, is still something a person can press: a dialog in
// front that holds one says `unnamedControl`, and is not one that only shows progress.
// ONTOP01015 (D5). The dialogs in front, by name: present only where the page holds two or more modal dialogs that are no
// consent layers (the page reader marks each such layer `inFront` or `behind`, by the one function of
// src/pure/dialogs-in-front.mjs). `blocking` itself is chosen exactly as before, because consent recovery acts on it; where
// the layer it names was found behind, its offer says `behind: true`.
export function overlayFront(layers) {
  const weighed = (Array.isArray(layers) ? layers : []).filter(layer => layer?.inFront === true || layer?.behind === true);
  // (`stacked`: two or more modal dialogs were weighed, even where one layer holds them both, a modal nested in another;
  // that one is said by its own name. A single modal behind a frame is weighed but is no stack: nothing is in front.)
  if (!weighed.some(layer => layer.stacked === true)) return null;
  return frozen(weighed.filter(layer => layer.inFront === true).flatMap(layer => (Array.isArray(layer.frontNames) && layer.frontNames.length > 0 ? layer.frontNames : [layer.name])));
}

// ONTOP01015 (D9). For a control that is covered on a page with stacked dialogs: the dialog in front, by name, and its own
// close only where that is a pure dismiss (the overlay rules' first rank: closing words or a cross; never a button that
// does something else). null where the page's dialogs were not weighed.
export function overlayInFront(layers) {
  if (overlayFront(layers) === null) return null;
  const layer = layers.find(each => each.inFront === true);
  if (!layer) return null;
  // (A nested dialog in front is named by its own name; its holder's close is not said to be its own.)
  if (Array.isArray(layer.frontNames) && layer.frontNames.length > 0) return frozen({ name: layer.frontNames[0] });
  return frozen({ name: layer.name, ...(layer.close?.rank === 1 ? { close: layer.close.words ?? '×' } : {}) });
}

// ONTOP01015 (D11; the routing seat's ruling of 7 Dec on the rows' E5). The hint for a describe whose view of a dialog was
// cut (`saysCut`), as the reply's next: where the whole text is (read within "dialog"; a dialog that is BEHIND another is
// not what that word means, so it is named), and how to find words past the cut (describe with a query). Said in plain
// words and as ready calls. null where nothing was cut.
export function overlayCutNext({ dialogs = null, blocking = null, front = null } = {}) {
  // (`blocking` says the same dialog more shortly: its own cut counts only where the view lists no dialog of that name, so a
  // describe that asked for everything and got a dialog's whole text is not told that text was cut; and only for a modal:
  // a layer that is no dialog element is not what `within:"dialog"` reads, so no such call is offered for it.)
  const listed = Array.isArray(dialogs) ? dialogs : [];
  const cut = [...new Set([...listed.filter(dialog => dialog?.saysCut === true).map(dialog => `${dialog.label ?? ''}`),
    ...(blocking?.saysCut === true && blocking.modal === true && !listed.some(dialog => `${dialog?.label ?? ''}` === `${blocking.name ?? ''}`) ? [`${blocking.name ?? ''}`] : [])])];
  if (cut.length === 0) return null;
  const stacked = Array.isArray(front) && front.length > 0;
  const behind = cut.filter(name => name !== '' && ((stacked && !front.includes(name)) || (blocking?.behind === true && blocking.name === name))).slice(0, 2);
  const whole = behind.length === cut.length ? [] : ['read with within set to dialog, {"op":"read","within":"dialog"}'];
  for (const name of behind) whole.push(`a dialog behind is read by its own name: within set to ${name}, ${JSON.stringify({ op: 'read', within: name })}`);
  return `A dialog's text is cut here (saysCut). The whole text: ${whole.join('; ')}. Words past the cut: describe with a query, {"op":"describe","query":"<words>"}.`;
}

// ONTOP01015 (D9). Whether the dialog in front only shows progress: it offers nothing to press and nothing that closes it
// (a control with no name counts as something to press: `unnamedControl`, said by the layers look on a stacked page).
// The next step for a control under it is then to wait and look again, never to dismiss it or to tab past it.
export function overlayInFrontWaits(layers) {
  if (overlayFront(layers) === null) return false;
  const layer = layers.find(each => each.inFront === true);
  return !!layer && !(Array.isArray(layer.frontNames) && layer.frontNames.length > 0) && !layer.close
    && !(Array.isArray(layer.controls) && layer.controls.length > 0) && layer.unnamedControl !== true;
}

// What an agent is told of a layer: its name and kind, and how to close it
// (the words of its own control), else the controls it has.
export function overlayOffer(layer) {
  if (!layer || typeof layer !== 'object') return null;
  return frozen({ name: layer.name, kind: layer.kind, ...(layer.recognized ? { recognized: layer.recognized } : {}), ...(layer.behind === true ? { behind: true } : {}),
    ...(layer.modal ? { modal: true } : {}), ...(layer.bar ? { bar: layer.bar } : {}),
    ...(layer.close?.words ? { close: layer.close.words } : layer.close?.mark ? { close: '×' }
      : Array.isArray(layer.controls) && layer.controls.length > 0 ? { controls: layer.controls.slice(0, 6) } : {}),
    // (GHOSTLAYER32: the control that would close it, where it stands: out of the view, or in view and pressed nowhere; and what was
    // pressed on the layer when it was not closed.)
    ...(!layer.close && Array.isArray(layer.outOfView) && layer.outOfView.length > 0 ? { outOfView: layer.outOfView.slice(0, 3) } : {}),
    ...(!layer.close && Array.isArray(layer.unpressable) && layer.unpressable.length > 0 ? { unpressable: layer.unpressable.slice(0, 3) } : {}),
    ...(Array.isArray(layer.pressed) && layer.pressed.length > 0 ? { pressed: layer.pressed.slice(0, 3) } : {}),
    ...(layer.inFrame ? { inFrame: layer.inFrame } : {}), ...(layer.agreesOnClose ? { agreesOnClose: true } : {}),
    ...(layer.says ? { says: layer.says, ...(layer.saysCut === true ? { saysCut: true } : {}) } : {}) });
}

const overlap = (over, of) => {
  const width = Math.max(0, Math.min(over.right, of.right) - Math.max(over.left, of.left));
  const height = Math.max(0, Math.min(over.bottom, of.bottom) - Math.max(over.top, of.top));
  return (width * height) / Math.max(1, (of.right - of.left) * (of.bottom - of.top));
};
// The same layer in a later look: its kind, over most of where it was (its
// name may change as it runs: a countdown in its heading).
export const sameLayer = (layer, wanted) => Boolean(layer?.box && wanted?.box) && layer.kind === wanted.kind
  && overlap(layer.box, wanted.box) >= 0.5 && overlap(wanted.box, layer.box) >= 0.5;

/** The page's layers now (one isolated look). */
export async function readOverlays(page, input = {}, options = {}) {
  const deadlineAtMs = deadlineOf(input, 4_000);
  if (typeof options.readDocument !== 'function') fail('page_overlay_reader_unavailable', 'no isolated reader');
  const look = await within(options.readDocument(overlaysInDocument, {
    ...(typeof input.words === 'string' ? { words: input.words.slice(0, 200) } : {}),
    ...(input.screen === true ? { screen: true } : {}), ...(Number.isSafeInteger(input.limit) ? { limit: input.limit } : {}),
    ...(input.consentFrames === true ? { consentFrames: true } : {}),
    // (ONTOP01015 D8: the menu opener whose own press showed its menu, from the kernel; src/pure/menu-opener.mjs.)
    ...(typeof input.menuShown?.opener === 'string' ? { menuShown: { opener: input.menuShown.opener, items: input.menuShown.items } } : {}),
  }, deadlineAtMs), Math.max(1, deadlineAtMs - Date.now()), null);
  // DEADEND23B B9: a refusal may name the consent controls held by a control-free modal.
  // The ordinary look stays one read. Frame admission, mapping and contents all share its spare.
  if (!look || typeof look !== 'object') return null;
  if (input.consentFrames !== true) return look;
  const { consentFrames = [], ...answer } = look;
  const stop = () => ended(input) || Date.now() >= deadlineAtMs;
  if (stop() || consentFrames.length === 0 || typeof options.frames !== 'function') return answer;
  let frames;
  try { frames = options.frames(deadlineAtMs); } catch { return answer; }
  if (!frames) return answer;
  for (const candidate of consentFrames.slice(0, 6)) {
    const layer = answer.overlays?.[candidate.index];
    if (!layer || stop()) break;
    for (const heldFrame of candidate.frames.slice(0, 4)) {
      if (stop()) break;
      const held = await within(Promise.resolve().then(() => frameAt(frames, heldFrame.box, stop)),
        Math.max(1, deadlineAtMs - Date.now()), null);
      if (!held || stop()) continue;
      const inside = await within(Promise.resolve().then(() => stop() ? null : frames.read(held.handle, overlaysInDocument,
        { documentLayer: true, consentFrameControls: true, kind: heldFrame.kind, budgetMs: Math.max(1, deadlineAtMs - Date.now()) })),
      Math.max(1, deadlineAtMs - Date.now()), null);
      // An unreadable frame, even one named consent, leaves main's complete answer intact.
      if (stop() || inside?.documentLayer?.kind !== 'consent' || !Array.isArray(inside.documentLayer.controls)) continue;
      answer.overlays[candidate.index] = { ...layer, kind: 'consent', controls: inside.documentLayer.controls.slice(0, 8) };
      break;
    }
  }
  return answer;
}

// A press a person makes on a point: the pointer comes to it; the point is
// checked again under the pointer (still the control measured there — a
// dialog that moved as the pointer came puts another control there); then
// the click. false: nothing pressed.
export async function pressAt(page, point, check, stop = () => false, wait = pause,
  deadlineAtMs = currentOp()?.deadlineAtMs ?? Infinity, signal = currentOp()?.signal) {
  // PRESSHANG32: an operation that abandoned a move delivers no input after it (apc-input-fence).
  const fence = inputFence();
  if (fence) throw new PageOverlayError('input_blocked', fence.error ?? INPUT_BLOCKED_MESSAGE);
  if (stop()) return false;
  // Race only the pre-press movement, never the gesture as a whole: a late
  // acknowledgement can finish the driver's move, but cannot resume a press.
  const move = async (...args) => {
    // (Abandoned: the operation is fenced before this error is seen.)
    const blocked = () => { fenceInput({ error: INPUT_BLOCKED_MESSAGE }); return new PageOverlayError('input_blocked', INPUT_BLOCKED_MESSAGE); };
    if (Date.now() >= deadlineAtMs || signal?.aborted) throw blocked();
    let timer;
    let abort;
    try {
      const moving = page.mouse.move(...args);
      if (!Number.isFinite(deadlineAtMs) && !signal) return await moving;
      await Promise.race([moving, new Promise((_, reject) => {
        if (Number.isFinite(deadlineAtMs)) timer = setTimeout(() => reject(blocked()), Math.max(0, deadlineAtMs - Date.now()));
        abort = () => reject(blocked());
        signal?.addEventListener('abort', abort, { once: true });
        if (signal?.aborted) abort();
      })]);
      if (Date.now() >= deadlineAtMs || signal?.aborted) throw blocked();
    } finally { clearTimeout(timer); signal?.removeEventListener('abort', abort); }
  };
  const x = point.x + (Math.random() - 0.5) * 2;
  const y = point.y + (Math.random() - 0.5) * 2;
  await move(x - 6 - Math.random() * 6, y + 4 + Math.random() * 4, { steps: 3 });
  if (stop()) return false;
  await move(x, y, { steps: 2 });
  if (!(await check({ x, y })) || stop()) return false;
  await page.mouse.down();
  await wait(30 + Math.floor(Math.random() * 60));
  await page.mouse.up();
  return true;
}

// The address without its fragment: a link to "#" moves no document.
const documentAddress = url => `${url ?? ''}`.replace(/#.*$/u, '');

// A frame's view in the page's (options.frames.map): a point of the frame at
// (x0 + x * scaleX, y0 + y * scaleY), and a rectangle likewise.
const toPage = (map, point) => ({ x: map.x0 + point.x * map.scaleX, y: map.y0 + point.y * map.scaleY });
const toFrame = (map, point) => ({ x: (point.x - map.x0) / map.scaleX, y: (point.y - map.y0) / map.scaleY });
const rectToPage = (map, rect) => ({ left: map.x0 + rect.left * map.scaleX, top: map.y0 + rect.top * map.scaleY,
  right: map.x0 + rect.right * map.scaleX, bottom: map.y0 + rect.bottom * map.scaleY });
const insideRect = (outer, rect, slack = 1) => rect.left >= outer.left - slack && rect.right <= outer.right + slack
  && rect.top >= outer.top - slack && rect.bottom <= outer.bottom + slack;

// The frame (options.frames) whose shown part is where a layer's frame
// stands, with its map; null when none is.
async function frameAt(frames, box, stop = () => false) {
  if (stop()) return null;
  for (const handle of (await frames.list().catch(() => [])).slice(0, 16)) {
    if (stop()) return null;
    const map = await frames.map(handle).catch(() => null);
    if (!map || !(map.clip.right > map.clip.left) || !(map.clip.bottom > map.clip.top)) continue;
    if (overlap(map.clip, box) >= 0.8 && overlap(box, map.clip) >= 0.8) return { handle, map };
  }
  return null;
}

/**
 * Close the layers in the way, as a person closes them. `target` (a layer
 * from a look: {kind, box}) closes that one only; else every layer that
 * blocks the page, in front first (≤ `max`, default 3; at most two attempts), and with `bars`, a
 * consent tool, an offer or a notice that does not block it and a bar that
 * closes by its own close or a decline. A press is made on a point two looks
 * agree on, checked again under the pointer. A layer whose words say closing
 * it agrees is never closed by Escape nor by its backdrop. A layer drawn in a
 * frame is closed through that frame's own reader when the frame is this
 * site's; one of another site is said (its close too), never acted on.
 * Closed only when the place the layer stood shows the page again, and still
 * does at least 600 ms later; a press that moved the page to another
 * document is said (`navigated`), never counted a close. Answers `closed`
 * ({name, kind, by}), what still stands (`remaining`), and the layers after.
 * Options: readDocument (the page's isolated reader), documentStamp (a value
 * that changes when a new document loads), frames (the frames' readers).
 */
export async function closeOverlays(page, input = {}, options = {}) {
  const deadlineAtMs = deadlineOf(input, 12_000);
  if (typeof options.readDocument !== 'function') fail('page_overlay_reader_unavailable', 'no isolated reader');
  // PRESSHANG32: an operation fenced after an abandoned move closes nothing more: said at once, with the layer that
  // move was aimed at, and nothing read or pressed.
  const fence = inputFence();
  if (fence) return frozen({ closed: frozen([]), activated: false, reason: 'input_blocked', error: fence.error ?? INPUT_BLOCKED_MESSAGE,
    inputBlocked: fence.inputBlocked ?? null, pressedBy: frozen([]), failed: frozen([]), complete: false, overlays: [] });
  const read = (extra = {}) => stop() ? Promise.resolve(null) : within(Promise.resolve().then(() => stop() ? null : options.readDocument(overlaysInDocument, { budgetMs: Math.min(600, deadlineAtMs - Date.now()), ...extra }, deadlineAtMs)),
    Math.max(1, Math.min(3_000, deadlineAtMs - Date.now())), null);
  const stamp = () => { try { return typeof options.documentStamp === 'function' ? options.documentStamp() : null; } catch { return null; } };
  const frames = options.frames ?? null;
  const max = Number.isSafeInteger(input.max) ? Math.min(Math.max(input.max, 1), 5) : 3;
  const wanted = input.target && typeof input.target === 'object' && input.target.box ? input.target : null;
  const closed = [];
  const closedAt = new Map();
  let remaining = null;
  let navigated = false;
  const stop = () => ended(input) || Date.now() >= deadlineAtMs;
  const wait = ms => new Promise(resolve => {
    if (stop()) { resolve(); return; }
    const done = () => { clearTimeout(timer); input.signal?.removeEventListener('abort', done); resolve(); };
    const timer = setTimeout(done, Math.max(0, Math.min(ms, deadlineAtMs - Date.now())));
    input.signal?.addEventListener('abort', done, { once: true });
  });
  const blocking = layer => layer.modal || layer.covering;
  // Headings can count down while a layer remains. Its control vocabulary
  // and geometry identify that layer across looks; a differently worded
  // step at the same place is still a replacement, never a successful close.
  const identity = (layer, other) => sameLayer(layer, other) && (Array.isArray(layer.controls) && Array.isArray(other.controls)
    ? JSON.stringify(layer.controls) === JSON.stringify(other.controls) : layer.name === other.name);
  let look = await read();
  if (look === null) return frozen({ closed, unknown: true });
  const tried = [];
  // GHOSTLAYER32 (FC-0282): a layer it cannot close never stops it closing the others. `failed`: the layers it could not
  // close, in the order it tried them. After the first of them only the layers the page had when this call began are
  // taken up: what a press on a layer may have opened is said, never pressed on.
  const failed = [];
  const began = look.overlays ?? [];
  const pick = layers => {
    const open = layers.filter(layer => !tried.some(seen => sameLayer(layer, seen))
      && (failed.length === 0 || began.some(seen => sameLayer(layer, seen))));
    if (wanted) return open.find(layer => sameLayer(layer, wanted)) ?? null;
    return open.find(blocking)
      ?? (input.bars === true ? open.find(layer => (layer.close || layer.frames?.length > 0) && !layer.table && !layer.chat
        && (layer.kind !== 'dialog' || (layer.bar && (layer.close?.rank ?? 9) <= 2))) ?? null : null);
  };
  const startAddress = documentAddress(typeof page.url === 'function' ? page.url() : '');
  const startStamp = stamp();
  const moved = () => (typeof page.url === 'function' && documentAddress(page.url()) !== startAddress)
    || (startStamp !== null && stamp() !== startStamp);
  const probe = places => read({ probe: { box: places.box, points: places.points.filter(Boolean) } });
  // PRESSHANG32: kept only for an abandoned move (the normal receipt is unchanged). `landedBy`: every press or key
  // that landed, in order; `attempted`: each layer an input was aimed at, with what landed on it; `moving`: the layer
  // the latest input was aimed at (set before that input, so an abandoned move names its own layer).
  const landedBy = [];
  const attempted = [];
  let moving = null;
  const attempt = layer => {
    let record = attempted.find(item => identity(item.layer, layer));
    if (!record) { record = { layer, pressed: [] }; attempted.push(record); }
    moving = record;
    return record;
  };
  const landed = (layer, by) => {
    attempt(layer).pressed.push(by);
    landedBy.push(by);
  };
  // (A key is never sent in a fenced operation, whatever view the page is.)
  const fenced = () => {
    const now = inputFence();
    if (now) throw new PageOverlayError('input_blocked', now.error ?? INPUT_BLOCKED_MESSAGE);
  };
  try {
  for (let round = 0; round < max && Date.now() < deadlineAtMs - 800 && !stop(); round += 1) {
    let front = pick(look.overlays ?? []);
    if (!front) break;
    tried.push(front);
    // At most two attempts at a layer (as ever): one that took its two uses up no other's. `pressedBy`: what was pressed on it.
    let attempts = 0;
    const pressedBy = [];
    // Where it stood: a point the pointer met it, its middle, and the point
    // its close was pressed at — each must show the page again.
    const places = { box: front.box, points: [{ x: (front.box.left + front.box.right) / 2, y: (front.box.top + front.box.bottom) / 2 }, null,
      ...(front.spot ? [front.spot] : [])] };
    const ways = [];
    const candidates = front.closes?.length ? front.closes : front.close ? [front.close] : [];
    const choose = (layer, candidate) => (layer?.closes ?? (layer?.close ? [layer.close] : []))
      .find(close => close.words === candidate.words && close.rank === candidate.rank);
    const controlWay = (layer, candidate) => ({ by: candidate.words || '×', act: async () => {
      attempt(layer);
      // A control can move when the pointer arrives. A failed point check
      // delivered no click: measure that same candidate again once.
      for (let measure = 0; measure < 2 && !stop(); measure += 1) {
        let at = candidate.at;
        if (!at) return false;
        let steady = false;
        for (let again = 0; again < 4 && !steady && !stop(); again += 1) {
          await wait(120);
          const next = await read();
          const same = next?.overlays?.find(current => identity(current, layer));
          const close = choose(same, candidate);
          if (!close?.at) return false;
          steady = Math.abs(close.at.x - at.x) <= 3 && Math.abs(close.at.y - at.y) <= 3;
          at = close.at;
        }
        if (!steady || stop()) return false;
        places.points[1] = at;
        if (await pressAt(page, at, async point => (await read({ verify: { ...point, words: candidate.words } }))?.verified === true, stop, wait, deadlineAtMs, input.signal)) {
          landed(layer, candidate.words || '×');
          return true;
        }
      }
      return false;
    } });
    if (candidates.length > 0) {
      ways.push(...candidates.map(candidate => controlWay(front, candidate)));
    } else if (front.frames?.length > 0) {
      // Drawn in a frame: its close read through the frame's own reader.
      const held = frames === null ? null : await within(frameAt(frames, front.frames[0].box, stop), Math.max(1, deadlineAtMs - Date.now()), null);
      const inside = held === null || stop() ? null : await within(frames.read(held.handle, overlaysInDocument, { documentLayer: true, kind: front.kind }),
        Math.max(1, Math.min(3_000, deadlineAtMs - Date.now())), null);
      const close = inside?.documentLayer?.close ?? null;
      const agrees = inside?.documentLayer?.agreesOnClose === true;
      if (agrees) front = { ...front, agreesOnClose: true };
      if (held === null || inside === null) front = { ...front, inFrame: 'unread' };
      else if (!frames.sameSite(held.handle)) {
        // Another site's frame: said, with how it closes — never acted on.
        front = { ...front, inFrame: 'another site', ...(close ? { close: { words: close.words, mark: close.mark === true } } : {}),
          controls: inside.documentLayer.controls ?? [] };
      } else if (close?.at) {
        front = { ...front, inFrame: 'this site' };
        ways.push({ by: close.words || '×', act: async () => {
          const map = await within(frames.map(held.handle), Math.max(1, deadlineAtMs - Date.now()), null);
          if (!map) return false;
          const at = toPage(map, close.at);
          if (!(at.x >= map.clip.left && at.x <= map.clip.right && at.y >= map.clip.top && at.y <= map.clip.bottom)) return false;
          places.points[1] = at;
          attempt(front);
          const pressed = await pressAt(page, at, async point => {
            const there = toFrame(map, point);
            return (await within(frames.read(held.handle, overlaysInDocument, { verify: { x: there.x, y: there.y, words: close.words } }),
              Math.max(1, Math.min(1_500, deadlineAtMs - Date.now())), null))?.verified === true;
          }, stop, wait, deadlineAtMs, input.signal);
          if (pressed) landed(front, close.words || '×');
          return pressed;
        } });
      }
    }
    // Escape and a backdrop close a layer as a person might — never one whose
    // words say closing it agrees, nor one drawn in another site's frame.
    const quiet = front.agreesOnClose === true || front.inFrame === 'another site' || front.inFrame === 'unread';
    if (blocking(front) && !quiet) {
      ways.push({ by: 'Escape', act: async () => {
        if (stop()) return false;
        attempt(front);
        fenced();
        await page.keyboard.press('Escape');
        landed(front, 'Escape');
        return true;
      } });
    }
    if (front.backdrop && !quiet && front.kind !== 'adblock') {
      ways.push({ by: 'backdrop', act: async () => {
        attempt(front);
        const pressed = await pressAt(page, front.backdrop,
          async point => (await read({ verify: { x: point.x, y: point.y, backdrop: true } }))?.verified === true, stop, wait, deadlineAtMs, input.signal);
        if (pressed) landed(front, 'backdrop');
        return pressed;
      } });
    }
    const initialLayers = look.overlays ?? [];
    const replacement = snapshot => (snapshot?.overlays ?? []).find(layer => blocking(layer)
      && !initialLayers.some(initial => identity(layer, initial)));
    const cleared = snapshot => snapshot?.complete !== false && snapshot?.probe?.freed === true
      && !(snapshot.overlays ?? []).some(layer => identity(layer, front)) && !replacement(snapshot);
    // Undo an unexpected step before another candidate, including a step
    // that appeared during the final stability look.
    const undoStep = async snapshot => {
      const next = replacement(snapshot);
      if (!next) return true;
      if (stop() || next.agreesOnClose || next.inFrame === 'another site' || next.inFrame === 'unread') return false;
      attempt(next);
      fenced();
      await page.keyboard.press('Escape');
      landed(next, 'Escape');
      await wait(150);
      let restored = await read();
      if (replacement(restored) && next.close?.at && !stop()) {
        await controlWay(next, next.close).act();
        await wait(150);
        restored = await read();
      }
      if (!restored || restored.complete === false || replacement(restored)
        || !(restored.overlays ?? []).some(layer => identity(layer, front))) return false;
      look = restored;
      return true;
    };
    let by = null;
    for (const way of ways) {
      if (attempts >= 2 || Date.now() > deadlineAtMs - 1_200 || stop()) break;
      attempts += 1;
      const pressed = await way.act();
      if (!pressed) continue;
      pressedBy.push(way.by);
      // Gone only when the page shows again where it stood (≤ 1.5 s)…
      const until = Math.min(deadlineAtMs - 900, Date.now() + 1_500);
      let proof = null;
      do {
        await wait(150);
        if (moved()) { navigated = true; break; }
        proof = await probe(places);
      } while ((proof === null || !cleared(proof)) && !replacement(proof) && Date.now() < until && !stop());
      if (navigated) break;
      if (proof !== null) look = proof;
      if (!cleared(proof) || stop()) {
        if (!(await undoStep(proof))) break;
        continue;
      }
      // …and still does at least 600 ms later (a layer that comes back is no
      // close), the page still on its document (a close that redirects is a
      // navigation).
      await wait(600);
      if (moved()) { navigated = true; break; }
      const again = await probe(places);
      if (again !== null) look = again;
      if (cleared(again) && !stop()) { by = way.by; break; }
      if (!(await undoStep(again))) break;
    }
    if (navigated) {
      // A press that took the page to another document is no close: said as it is.
      look = (await read()) ?? look;
      break;
    }
    if (by === null) {
      const record = { ...front, ...(pressedBy.length > 0 ? { pressed: pressedBy } : {}) };
      failed.push(record);
      remaining ??= record;
      continue;
    }
    const entry = frozen({ name: front.name, kind: front.kind, by, ...(front.inFrame ? { inFrame: front.inFrame } : {}) });
    closed.push(entry);
    closedAt.set(entry, front);
    if (wanted) break;
    look = (await read()) ?? look;
  }
  } catch (error) {
    if (error?.code !== 'input_blocked') throw error;
    // Terminal for this operation, including undo/alternate-close paths.
    // The last look is historical; no fresh read or fallback input follows.
    // What landed stays said: the closes shown gone, every press or key that landed, and each layer not closed with
    // what landed on it (the layers it gave up on before keep what they learned).
    const withPressed = (layer, pressed) => ({ ...layer, ...(pressed.length ? { pressed: [...pressed] } : {}) });
    const unfinished = [...failed];
    for (const { layer, pressed } of attempted) {
      if (closed.some(entry => identity(closedAt.get(entry), layer))) continue;
      const at = unfinished.findIndex(item => identity(item, layer));
      if (at < 0) unfinished.push(withPressed(layer, pressed));
      else if (pressed.length) unfinished[at] = withPressed(unfinished[at], pressed);
    }
    const inputBlocked = moving ? withPressed(moving.layer, moving.pressed) : null;
    // The operation stays fenced, and a later close in it names this same layer.
    fenceInput({ error: error.message, inputBlocked: inputBlocked ?? undefined });
    return frozen({ closed: frozen(closed), activated: landedBy.length > 0, reason: 'input_blocked', error: error.message,
      inputBlocked, pressedBy: frozen(landedBy), failed: frozen(unfinished),
      complete: false, overlays: look.overlays ?? [] });
  }
  // The page as it is after: what still blocks it (a look that could not
  // finish proves nothing is left: `complete: false`). A page that moved to
  // another document since is said so.
  if (!navigated && moved()) navigated = true;
  // (An op that ended reads the page no more.)
  const finalLook = stop() ? null : await read();
  const after = finalLook ?? look;
  const complete = finalLook !== null && after.complete !== false;
  // GHOSTLAYER32 (FC-0282): the layers it could not close are read against the whole final look, never kept past it. One that
  // the look no longer finds (another close took it away, or it went) is gone, said closed as the look found it: it is no
  // blocker, and `closed` holds it. A look that could not be made whole keeps them all, as it always did.
  // (Standing: where it was, or by its name and kind where it moved — a layer that slides is not gone.)
  const standing = layer => (after.overlays ?? []).some(current => sameLayer(current, layer) || (current.name === layer.name && current.kind === layer.kind));
  const left = complete ? failed.filter(layer => !standing(layer)) : [];
  const stayed = complete ? failed.filter(standing) : failed;
  if (complete) remaining = stayed[0] ?? null;
  // A close is read against the same look: a layer the final look finds again (it went for two probes and came back) was not closed.
  const done = [...closed.filter(entry => !complete || !standing(closedAt.get(entry))),
    ...left.map(layer => frozen({ name: layer.name, kind: layer.kind, by: 'gone at the final look', ...(layer.inFrame ? { inFrame: layer.inFrame } : {}) }))];
  // The layer it could not close, seen again: what this call learned of it
  // stays with it — drawn in a frame (another site's: said with how that
  // frame closes, never acted on), its words agreeing on close. A later
  // look reads the page's own document only.
  // (The same layer: its kind, its place and its name; the frame's words
  // only where it still holds a frame where that one stood.)
  const fresh = (after.overlays ?? []).find(blocking) ?? null;
  // (Of the layers it could not close, the one standing there now: with one, as it always was.)
  const owned = fresh ? stayed.find(layer => sameLayer(fresh, layer) && fresh.name === layer.name) ?? null : null;
  const same = owned !== null;
  const frameOf = layer => (layer?.frames?.length ?? 0) > 0 ? { kind: 'frame', box: layer.frames[0].box } : null;
  const learned = {};
  if (same && owned.inFrame && frameOf(fresh) && frameOf(owned) && sameLayer(frameOf(fresh), frameOf(owned))) {
    Object.assign(learned, { inFrame: owned.inFrame, ...(owned.close ? { close: owned.close } : {}),
      ...(Array.isArray(owned.controls) ? { controls: owned.controls } : {}) });
  }
  if (same && owned.agreesOnClose === true) learned.agreesOnClose = true;
  if (same && Array.isArray(owned.pressed)) learned.pressed = owned.pressed;
  const stillCovering = same ? { ...fresh, ...learned } : fresh ?? remaining;
  // Any persistent cover makes this dismissal unconfirmed. In particular a
  // smaller replacement must not turn a freed-point probe into plain success.
  const confirmed = stillCovering || !complete || navigated ? [] : done;
  return frozen({ closed: frozen(confirmed), ...(stillCovering ? { stillCovering } : {}), ...(remaining ? { remaining } : {}), ...(navigated ? { navigated: true } : {}),
    // (GHOSTLAYER32: what it closed — each shown gone twice, 600 ms apart — beside a layer it could not close: never lost in `closed: []`.)
    ...(stillCovering && complete && !navigated && done.length > 0 ? { alsoClosed: frozen(done) } : {}),
    overlays: after.overlays ?? [], complete, ...(after.adBlock ? { adBlock: after.adBlock } : {}) });
}

// The pointer rests over the part to turn, then the wheel turns it by
// `delta` (a few deliveries for a long way). Exported: browser-page-surface-
// actions reuses this same trusted input to recover a covered click.
export async function wheelBy(page, aim, delta, stop = () => false, deltaX = 0) {
  // (PRESSHANG32: in an operation fenced after an abandoned move, nothing turns: the caller's next look sees nothing moved.)
  if (stop() || inputFence()) return;
  await page.mouse.move(aim.x, aim.y, { steps: 2 });
  const parts = Math.min(3, Math.max(1, Math.ceil(Math.max(Math.abs(delta), Math.abs(deltaX)) / 1_500)));
  for (let part = 0; part < parts && !stop() && !inputFence(); part += 1) {
    await page.mouse.wheel(deltaX / parts, delta / parts);
    await pause(50 + Math.floor(Math.random() * 50));
  }
}

// COUNTEDWHOLE: a look's tied rows placed by tiedPlace, between the bars that look read (a top or sticky bar from the
// view's top; a bottom bar at its foot). Null when the look measured no rows.
function tiedTurn(look) {
  const rows = look?.evidence?.tied?.rows, height = look?.view?.height;
  if (!Array.isArray(rows) || rows.length === 0 || !(height > 0)) return null;
  const overlays = look.overlays ?? [];
  const topInset = overlays.filter(layer => (layer.bar === 'top' || layer.bar === 'sticky') && layer.box?.top <= 4)
    .reduce((lowest, layer) => Math.max(lowest, Math.min(height, layer.box.bottom)), 0);
  const bottomInset = overlays.filter(layer => layer.bar === 'bottom' && Number.isFinite(layer.box?.top) && layer.box.bottom >= height - 4)
    .reduce((most, layer) => Math.max(most, height - layer.box.top), 0);
  const place = tiedPlace({ viewHeight: height, topInset, bottomInset, rows });
  return place.error ? null : place;
}
// One turn toward words a look found (the page's own, or a frame's in its
// own view): the part to wheel and how far, or null when none will help.
// `align: 'top'` (a list read from its first record): the words a fifth of
// the way down the page's view, under a bar standing at its top, so what
// stands just above them (the list's heading, its count, the filters shown
// on it) and as many records as fit below them are seen together. Words
// already in view above that mark, or near it, stay where they are.
// With `span` (how tall the list's first records are together) and
// `titleOffset` (where the words stand in the first of them), those records
// whole first: the first no lower than keeps the last in view, no higher than
// just under the bar, and at the fifth mark when there is room for both.
// Exported: browser-page-surface-actions reuses the same "out from under a
// bar" step (its coveredBy branch below) to recover a covered click.
export function stepToward(look, movedPast, align = null, least = false) {
  const evidence = look.evidence;
  // `align: 'bottom'` (COUNTEDRANGE: the last record of a counted set, ties included): the words in whole view just
  // above the foot of the view, so the records above them fill the screen. Words already in view stay where they are
  // (a set that fits one view turns nothing).
  if (align?.bottom === true) {
    if (!evidence?.found || evidence.covered || evidence.clipped === 'hidden' || evidence.scroller?.inner || !(look.view?.height > 0)) return null;
    // COUNTEDWHOLE (0.10.4): the tied records' own rows, when the look measured them (`tied.rows`, the Nth record's to the
    // last tied one's): left WHOLE at the view's foot, the first of a tie taller than the view just under the top bar
    // (src/pure/counted-edge.mjs tiedPlace). Rows already whole turn nothing. Without them, the words as before.
    const tied = tiedTurn(look);
    if (tied !== null) return Math.abs(tied.delta) < 2 ? null : { aim: evidence.aim, delta: tied.delta };
    if (!Number.isFinite(evidence.top) || !Number.isFinite(evidence.bottom) || evidence.inView) return null;
    const height = look.view.height;
    const bottomBar = (look.overlays ?? []).filter(layer => layer.bar === 'bottom' && Number.isFinite(layer.box?.top) && layer.box.bottom >= height - 4)
      .reduce((most, layer) => Math.max(most, height - layer.box.top), 0);
    const delta = evidence.bottom - (height - bottomBar - 16);
    return Math.abs(delta) < 2 ? null : { aim: evidence.aim, delta };
  }
  if (align?.top === true && evidence?.found && !evidence.covered && evidence.clipped !== 'hidden'
    && !evidence.scroller?.inner && Number.isFinite(evidence.top) && look.view?.height > 0) {
    const height = look.view.height;
    const topBar = (look.overlays ?? []).filter(layer => layer.bar === 'top' || layer.bar === 'sticky')
      .reduce((lowest, layer) => Math.max(lowest, layer.box.top <= 4 ? layer.box.bottom : 0), 0);
    const context = topBar + Math.max(16, (height - topBar) * 0.2);
    const spanned = align.span > 0;
    const mark = spanned
      ? Math.max(topBar + 8, Math.min(context - align.titleOffset, height - 8 - align.span)) + align.titleOffset
      : context;
    const delta = evidence.top - mark;
    if (evidence.inView && (spanned ? Math.abs(delta) < 40 : delta < 60)) return null;
    return { aim: evidence.aim, delta };
  }
  if (!evidence?.found || (evidence.inView && !evidence.covered)) return null;
  const height = look.view.height;
  if (!evidence.inView) {
    if (evidence.clipped === 'hidden') return null;
    // Past the side of a holder that turns sideways (a carousel): the holder
    // into view first (down the page), then a sideways wheel over it until the
    // words stand a little in from its edge.
    if (evidence.across && !evidence.scroller?.inner) {
      const holder = evidence.across;
      const seen = holder.box.bottom - holder.box.top;
      if (seen < Math.min(24, Math.max(1, (holder.bottom - holder.top) * 0.5)) || holder.aim === null) {
        const delta = holder.top - height * 0.2;
        return Math.abs(delta) < 2 ? null : { aim: evidence.aim, delta };
      }
      const room = Math.min(24, Math.max(4, (holder.box.right - holder.box.left) * 0.1));
      // (`least`: just inside the far edge, the turn that keeps the most of what the holder shows now.)
      const deltaX = evidence.right > holder.box.right
        ? (least ? Math.min(evidence.left - (holder.box.left + room), evidence.right - (holder.box.right - 8)) : evidence.left - (holder.box.left + room))
        : evidence.left < holder.box.left ? evidence.left - (holder.box.left + (least ? 8 : room)) : 0;
      return Math.abs(deltaX) < 2 ? null : { aim: holder.aim, deltaX };
    }
    if (evidence.scroller.inner && !evidence.scroller.shown) {
      // Its panel first, into view in the part that holds it (another
      // panel, else the page).
      const holder = evidence.scroller.outerBox ?? { top: 0, bottom: height };
      return { aim: evidence.scroller.outerAim, delta: (evidence.scroller.top ?? evidence.top) - (holder.top + (holder.bottom - holder.top) * 0.2) };
    }
    const band = evidence.scroller.inner && evidence.scroller.box ? evidence.scroller.box : { top: 0, bottom: height };
    // Below a bar that stands at the top of the view, where it is known.
    const topBar = (look.overlays ?? []).filter(layer => layer.bar === 'top' || layer.bar === 'sticky')
      .reduce((lowest, layer) => Math.max(lowest, layer.box.top <= band.top + 4 ? layer.box.bottom : 0), 0);
    return { aim: evidence.aim, delta: evidence.top - Math.max(band.top + (band.bottom - band.top) * 0.3, topBar + 16) };
  }
  if (evidence.coveredBy && !evidence.coveredBy.modal) {
    // Out from under a bar: into the band the bar leaves free, once a bar
    // (the piece of it over the words, when the layer is most of the view)
    // — above it or below it, whichever keeps the words in view, the nearer
    // when both do.
    const bar = evidence.coveredBy.pieceBox ?? evidence.coveredBy.box;
    if (movedPast.some(seen => sameLayer(seen, evidence.coveredBy)) || evidence.height > height / 2) return null;
    movedPast.push(evidence.coveredBy);
    const up = evidence.bottom - (bar.top - 16);
    const down = evidence.top - (bar.bottom + 16);
    const fits = move => evidence.top - move >= 0 && evidence.bottom - move <= height;
    const ways = [up, down].filter(fits).sort((a, b) => Math.abs(a) - Math.abs(b));
    return ways.length === 0 ? null : { aim: evidence.aim, delta: ways[0] };
  }
  return null;
}

// Coordinates are relative to the current viewport. Each interval is the
// whole measured value/member. Equal-size choices compare answer positions,
// not document order. Oversized values can only have their top presented;
// the final visibility check must still refuse to call the whole value shown.
export function chooseEvidenceWindow(values, height) {
  const valid = values.filter(value => Number.isFinite(value.top) && Number.isFinite(value.bottom)
    && value.bottom >= value.top);
  if (!(height > 0) || valid.length === 0) return { top: 0, refs: [], rest: values.map(value => value.ref) };
  const full = valid.filter(value => value.bottom - value.top <= height);
  if (full.length === 0) {
    const first = valid[0], rest = values.filter(value => value !== first).map(value => value.ref);
    return { top: first.top, refs: [first.ref], rest, ...(rest.length ? { next: { op: 'finish', refs: rest } } : {}) };
  }
  // FINISHVIEW (d), final finish Part 4: far first, head last. Frames are taken only between ops, so each finish of
  // an answer that needs more than one window rests on one of them: the window holding the value lowest on the page
  // goes first and the rest (`next`) are the ones above it, so the continuation's last finish rests on the list's
  // head (its first values, the heading and the controls above them). Among the windows holding that value, the one
  // with the most values, ties to the earlier answer values. One window for all: as before.
  const far = full.reduce((low, value) => (value.top > low.top ? value : low), full[0]);
  let best = [];
  for (const top of full.flatMap(value => [value.top, value.bottom - height])) {
    const fits = full.filter(value => value.top >= top && value.bottom <= top + height);
    if (!fits.includes(far)) continue;
    const earlier = values.find(value => fits.includes(value) !== best.includes(value));
    if (fits.length > best.length || fits.length === best.length && earlier && fits.includes(earlier)) best = fits;
  }
  const low = Math.max(...best.map(value => value.bottom - height));
  const high = Math.min(...best.map(value => value.top));
  // The first value a fifth of the way down, as extract frames a list: what
  // stands just above it (its heading, the count, the filters that made it)
  // in view too, as far as the values allow.
  const top = low <= 0 && high >= 0 ? 0 : Math.min(high, Math.max(low, high - height * 0.2));
  const refs = values.filter(value => best.includes(value)).map(value => value.ref);
  const rest = values.filter(value => !best.includes(value)).map(value => value.ref);
  return { top, refs, rest, ...(rest.length ? { next: { op: 'finish', refs: rest } } : {}) };
}

// FINISHBAND (0.10.5): the plan's window when the look names pinned bars. A bar standing at the view's top (`bar` top, or
// sticky at its top) or foot (`bar` bottom) covers what the page puts under it, and a window the full view's height placed
// the values at its edges under them: reported covered, offered again, and met the same bar on the next finish (an
// out-from-under turn was taken back by the plan's next turn). A named bar takes part only once the reader, in this look,
// has measured a value covered by that very layer (`covering`: the layer's identity, layerKey, from the value's own coverage
// record; never a box's overlap, since the listed box is the outermost fixed holder's and the reader's line test has its own
// thresholds); from then on, for the rest of the look, the window is the band between the bars that took part (the insets
// as topInsetOf and the frame's bottom inset read them): no value the plan holds is placed under such a bar, and a value
// the band does not hold is left for the continuation (`rest`, above or below). A value that is a named bar's own words (in
// view, uncovered, inside its box) stands wherever the page turns: it is never placed or left. With no bar taking part, a
// band that is empty, or a value the view holds whole that the band cannot: the full view's window, as before. No turn, read
// or bound is added: only where the plan's one window lies.
function bandWindow(values, look, covering = null) {
  const height = look?.view.height;
  const full = chooseEvidenceWindow(values, height);
  const overlays = height > 0 ? look.overlays ?? [] : [];
  const tops = overlays.filter(layer => (layer.bar === 'top' || layer.bar === 'sticky') && layer.box?.top <= 4);
  const bottoms = overlays.filter(layer => layer.bar === 'bottom' && Number.isFinite(layer.box?.top) && layer.box.bottom >= height - 4);
  if (tops.length === 0 && bottoms.length === 0) return full;
  // (A bar takes part by its identity, once measured covering; one whose identity another listed layer shares is ambiguous: none.)
  const keyed = layer => overlays.filter(other => layerKey(other) === layerKey(layer)).length === 1;
  const takesPart = layer => typeof covering?.has === 'function' && keyed(layer) && covering.has(layerKey(layer));
  const topsPart = tops.filter(takesPart), bottomsPart = bottoms.filter(takesPart);
  if (topsPart.length === 0 && bottomsPart.length === 0) return full;
  const own = value => value.inView === true && value.covered !== true && [...tops, ...bottoms].some(({ box }) => value.left >= box.left - 1
    && value.right <= box.right + 1 && value.top >= box.top - 1 && value.bottom <= box.bottom + 1);
  const topInset = topsPart.reduce((lowest, layer) => Math.max(lowest, Math.min(height, layer.box.bottom)), 0);
  const bottomInset = bottomsPart.reduce((most, layer) => Math.max(most, height - layer.box.top), 0);
  const band = height - topInset - bottomInset;
  const placed = values.filter(value => !own(value));
  const tall = value => Number.isFinite(value.top) && Number.isFinite(value.bottom) && value.bottom >= value.top
    && value.bottom - value.top <= height && value.bottom - value.top > band;
  if (!(band > 0) || placed.some(tall)) return full;
  const chosen = chooseEvidenceWindow(placed.map((value, at) => ({ ref: at, top: value.top - topInset, bottom: value.bottom - topInset })), band);
  const held = new Set(chosen.refs.map(at => placed[at]));
  // (The bar's own words last, and named apart: they stand still whatever the page turns, so they are never the loop's
  // anchor, whose move says how far the page turned, nor the frame rule's subject.)
  const ownRefs = values.filter(own).map(value => value.ref);
  const refs = [...values.filter(value => held.has(value)).map(value => value.ref), ...ownRefs];
  const rest = values.filter(value => !held.has(value) && !own(value)).map(value => value.ref);
  return { top: chosen.top, refs, rest, ...(rest.length ? { next: { op: 'finish', refs: rest } } : {}), band: true,
    bars: [...topsPart, ...bottomsPart].map(layerKey), ...(ownRefs.length ? { own: ownRefs } : {}) };
}
// FINISHBAND: a layer's identity as the reader gives it, in its overlay list and in a value's coverage record alike (the
// list's entry, publicOf: its name, kind, modality, bar tag, share, box, the point the pointer met it, and whether it covers
// page content). A cover the reader names outside its list carries no point or covering mark: it matches no listed layer.
function layerKey(layer) {
  if (!layer || typeof layer !== 'object') return null;
  return JSON.stringify([layer.name ?? null, layer.kind ?? null, layer.modal === true, layer.bar ?? null, layer.covers ?? null,
    layer.box ?? null, layer.spot ?? null, layer.covering ?? null, layer.layerId ?? null]);
}

// One final screen for several refs. All measurements use the existing
// isolated overlay reader; wheelBy is the same trusted input as single-value
// finish. A foreign document's token is reported with its frame, never
// substituted with a text search in this document.
async function showEvidenceRefs(page, input, options) {
  // FINISHNEXT31 aggregate: early returns have no complete evidence.
  let evidenceParts = [];
  let answerParts = [];
  const frozen = value => freezeEvidenceParts(value, evidenceParts, answerParts);
  // FINISHNEXT31 aggregate end.
  const deadlineAtMs = deadlineOf(input, 15_000);
  const refs = input.refs;
  if (!Array.isArray(refs) || refs.length < 1 || refs.length > 5
    || refs.some(ref => typeof ref !== 'string' || !ref.trim() || ref.length > 256)) {
    fail('page_overlay_input_invalid', 'refs takes 1–5 answer references');
  }
  if (typeof options.readDocument !== 'function') fail('page_overlay_reader_unavailable', 'no isolated reader');
  const stop = () => ended(input) || Date.now() >= deadlineAtMs;
  let refMs = 0, scrolled = 0;
  const measure = async (screen = false) => {
    if (stop()) return refs.map(ref => ({ ref, look: null }));
    const batch = await within(options.readDocument(overlaysInDocument, { refs, screen }, deadlineAtMs),
      Math.max(1, Math.min(2_000, deadlineAtMs - Date.now())), null);
    const rows = refs.map(ref => ({ ref, look: batch?.rows?.find(row => row.ref === ref)?.look ?? null }));
    refMs = Math.max(refMs, ...rows.map(row => row.look?.refMs ?? 0));
    return rows;
  };
  const choice = rows => chooseEvidenceWindow(rows.filter(row => row.look?.evidence?.found
    && row.look.evidence.clipped !== 'hidden').map(row => ({ ref: row.ref,
    top: row.look.evidence.top, bottom: row.look.evidence.bottom })), rows.find(row => row.look)?.look.view.height);
  let rows = await measure(), selected = choice(rows).refs, stuck = 0;
  const movedPast = [];
  for (let turn = 0; turn < 8 && !stop() && Date.now() < deadlineAtMs - 2_000; turn++) {
    const plan = choice(rows);
    selected = plan.refs;
    const anchor = rows.find(row => row.ref === selected[0]);
    if (!anchor) break;
    const evidence = anchor.look.evidence;
    let step = { aim: evidence.aim, delta: plan.top };
    // Inner holders and bars keep their established measurement/input path.
    if (evidence.scroller?.inner || Math.abs(plan.top) < 2) {
      const blocked = rows.find(row => selected.includes(row.ref)
        && (!row.look.evidence.inView || row.look.evidence.covered));
      step = blocked ? stepToward(blocked.look, movedPast) : null;
    }
    const turns = Number.isFinite(step?.delta) && Math.abs(step.delta) >= 2;
    const turnsAcross = Number.isFinite(step?.deltaX) && Math.abs(step.deltaX) >= 2;
    if (!step?.aim || (!turns && !turnsAcross)) break;
    const before = { top: evidence.top, left: evidence.left };
    await wheelBy(page, step.aim, turns ? step.delta : 0, stop, turnsAcross ? step.deltaX : 0);
    await pause(150);
    rows = await measure();
    const now = rows.find(row => row.ref === anchor.ref)?.look?.evidence;
    const moved = Number.isFinite(now?.top) ? before.top - now.top : 0;
    const movedAcross = Number.isFinite(now?.left) && Number.isFinite(before.left) ? before.left - now.left : 0;
    scrolled += Math.round(moved);
    stuck = Math.abs(moved) < 2 && Math.abs(movedAcross) < 2 ? stuck + 1 : 0;
    if (stuck >= 2) break;
  }
  // No per-ref show calls here: those would each leave a different screen.
  rows = await measure();
  const frame = [], unreadFrames = new Set();
  for (const row of rows.filter(row => row.look?.refLost === 'ref_lost')) {
    if (options.frames && !stop()) {
      const handles = await within(options.frames.list(), Math.max(1, deadlineAtMs - Date.now()), []);
      for (const handle of handles.slice(0, 16)) {
        if (stop()) break;
        const look = await within(options.frames.read(handle, overlaysInDocument, { ref: row.ref }),
          Math.max(1, Math.min(1_000, deadlineAtMs - Date.now())), null);
        if (!look) unreadFrames.add(options.frames.label(handle));
        if (look?.evidence?.found) { frame.push({ ref: row.ref, frame: options.frames.label(handle) }); break; }
      }
    }
  }
  // Smooth scrolling and changing layouts need two agreeing measurements.
  // Each read measures the entire set in one isolated task, including the
  // final screen. Frame discovery happens before these final measurements.
  const geometry = measured => JSON.stringify(measured.map(row => [row.ref, row.look?.refLost,
    row.look?.evidence?.found, row.look?.evidence?.top, row.look?.evidence?.bottom,
    row.look?.evidence?.inView, row.look?.evidence?.covered]));
  let stable = false;
  for (let attempt = 0; attempt < 6 && !stop(); attempt++) {
    await pause(120);
    const next = await measure(input.screen === true);
    stable = geometry(rows) === geometry(next);
    rows = next;
    if (stable) break;
  }
  const lost = rows.filter(row => row.look?.refLost === 'ref_lost'
    && !frame.some(other => other.ref === row.ref)).map(row => row.ref);
  const shown = stop() || !stable ? [] : rows.filter(row => row.look?.evidence?.found
    && row.look.evidence.inView && !row.look.evidence.covered).map(row => row.ref);
  const rest = refs.filter(ref => !shown.includes(ref));
  const clipped = rows.filter(row => row.look?.evidence?.clipped
    || row.look?.evidence?.bottom - row.look?.evidence?.top > row.look?.view?.height + 1
    || row.look?.evidence?.width > row.look?.view?.width + 1
    || row.look?.evidence?.rects?.some(rect => rect.right - rect.left > row.look?.view?.width + 1)).map(row => row.ref);
  const hidden = rows.filter(row => row.look?.evidence?.hidden || row.look?.evidence?.clipped === 'hidden').map(row => row.ref);
  // A continuation is only for another showable window, never for a failed
  // selected ref, a foreign frame, a hidden/clipped value or an unknown read.
  const pending = stop() || !stable ? [] : rows.filter(row => rest.includes(row.ref) && !selected.includes(row.ref)
    && !clipped.includes(row.ref) && !hidden.includes(row.ref) && !frame.some(other => other.ref === row.ref)
    && row.look?.complete !== false && row.look?.evidence?.found && !row.look.evidence.covered
    && Number.isFinite(row.look.evidence.top) && Number.isFinite(row.look.evidence.bottom)).map(row => row.ref);
  const blocked = rows.find(row => selected.includes(row.ref) && row.look?.evidence?.covered);
  const screen = rows.find(row => typeof row.look?.screen === 'string')?.look;
  // FINISHNEXT31 aggregate.
  evidenceParts = stable && !stop() && unreadFrames.size === 0 ? rows.map(row => row.look) : [];
  if (evidenceParts.length) answerParts = rows.map(row => [`ref:${row.ref}`, row.look]);
  // FINISHNEXT31 aggregate end.
  return frozen({ found: rows.some(row => row.look?.evidence?.found), shown, rest, selected,
    ...(pending.length ? { next: { op: 'finish', refs: pending } } : {}),
    ...(clipped.length ? { clipped } : {}), ...(hidden.length ? { hidden } : {}),
    inView: selected.length > 0 && rows.filter(row => selected.includes(row.ref)).every(row => row.look?.evidence?.inView),
    covered: Boolean(blocked), ...(blocked ? { coveredBy: blocked.look.evidence.coveredBy } : {}),
    ...(lost.length ? { refLost: 'ref_lost', ref_lost: lost } : {}), ...(frame.length ? { frame } : {}),
    ...(rows.some(row => !row.look || row.look.complete === false) || stop() || !stable || unreadFrames.size ? { unknown: true } : {}),
    ...(unreadFrames.size ? { unreadFrames: [...unreadFrames].slice(0, 6) } : {}), refMs, scrolled,
    line: rows.filter(row => shown.includes(row.ref)).map(row => row.look.evidence.line).filter(Boolean).join('\n'),
    overlays: rows.find(row => row.look)?.look.overlays ?? [],
    ...(rows.some(row => row.look?.adBlock) ? { adBlock: rows.find(row => row.look?.adBlock).look.adBlock } : {}),
    ...(screen?.screen !== undefined ? { screen: screen.screen } : {}) });
}

/**
 * Bring words into view as a person would — the wheel over the part that
 * holds them (the panel's own holder first, when the panel is out of view),
 * measured each turn — then out from under a bar at the view's edge; `shown`
 * only when every line of them is in view, inside every box that clips them,
 * and nothing covers them. A layer that blocks the page is said
 * (`coveredBy`), never scrolled past. Words only in a frame are found and
 * brought in through that frame's own reader (options.frames), carried into
 * the page's view and cut by its holders; a frame that cannot be read in an
 * isolated world is said (`unreadFrames`), never read otherwise. Answers
 * found, shown, inView, covered, coveredBy, line, scrolled (and frame); with
 * `screen`, the words a person sees at the end; `unknown` when the page could
 * not be looked at.
 */
// Several answers' words in one screen (a list's titles and dates, a
// schedule's times): each found by the same isolated reader, the window that
// holds the most of them (the earlier first on a tie) chosen as for refs,
// turned to by the wheel, and each checked seen in the same final look. What
// did not fit is said with a ready finish for it; words the page does not say
// are said too, never framed in their place.
async function showEvidenceTexts(page, input, options) {
  // FINISHNEXT31 aggregate: early returns have no complete evidence.
  let evidenceParts = [];
  let answerParts = [];
  const requested = input.finishMissingRead === true;
  let missingStatus = 'unknown', missingCut;
  const frozen = value => freezeEvidenceParts(requested ? markFinishMissingRead(value, missingStatus, missingCut) : value, evidenceParts, answerParts);
  // FINISHNEXT31 aggregate end.
  const deadlineAtMs = deadlineOf(input, 15_000);
  const texts = Array.isArray(input.texts) ? input.texts.map(text => `${text ?? ''}`.normalize('NFKC').replace(/\s+/gu, ' ').trim()) : [];
  if (texts.length < 1 || texts.length > 10 || texts.some(text => text.length === 0 || text.length > 200)) {
    fail('page_overlay_input_invalid', 'texts takes 1–10 answers\' words, each at most 200 characters');
  }
  if (typeof options.readDocument !== 'function') fail('page_overlay_reader_unavailable', 'no isolated reader');
  const stop = () => ended(input) || Date.now() >= deadlineAtMs;
  let scrolled = 0;
  // One look for all the words, bounded by what it looks for: 2 s and 0.4 s
  // more for each phrase (a heavy page — hundreds of records, as many marker
  // nodes — takes longer for ten than for two), within the op's time. A look
  // that does not answer is taken again in halves, each its own bounded look,
  // and the words are looked at in those parts from then on (FINISHLOOK,
  // 16 Oct 2026: ten phrases on such a page came back unknown — nothing
  // shown, nothing turned — while two on the same screen were shown).
  const lookMs = count => 2_000 + 400 * count;
  // FINISHBUDGET (17 Oct 2026, d3-primevue-country-filter: every look 0.5–1 s
  // on a demo-heavy page, eight values given up whole, their halves queued
  // behind the read still running and given up too, the one-value path after
  // them as well — 15 s, nothing shown). In each read, values with digits or
  // a currency are looked at first: the values a task asks for, and the ones
  // a wide table keeps past its side, are among those a read cut short
  // answers for (the parts and their halves stay in the finish's order).
  // Each read carries its own time (batchMs: its bound less 250 ms for the
  // answer's way back; the page begins no look its looks so far say would end
  // past it, the screen's walk included), so the page answers with the values
  // it looked at and the rest unlooked — and a read whose looks all fit its
  // bound is never cut for a reserve it does not need; a measure is bounded
  // as a whole (a read of every value and one of half of them); and a read
  // given up while the renderer still answers it is waited for, within the
  // measure's time, before any other read is asked — its halves follow it,
  // never queue behind it. (A read cut short answers a different few values
  // as its looks' times vary: the measures that end the finish agree on the
  // values both looked at — below — never on which were reached.)
  const weighs = text => /[\p{N}\p{Sc}]/u.test(text);
  let parts = [texts.map((_, index) => index)];
  let lastMeasureMs = 0;
  // Where the view's bottom edge stood before an end turn that stayed, in the
  // view after it: the final screen says the lines below it apart.
  let framedFrom = null;
  // The values beside each in the finish (the one before it, the one after):
  // of two places the page says a value, the look takes the one inside the
  // record that holds them (FINISHPLACE, src/pure/value-place.mjs).
  const nearOf = index => [texts[index - 1] ?? null, texts[index + 1] ?? null];
  // (EVIDENCESPAN: the rest of each value that stands on a part of it, looked for beside the part in the same read.)
  const also = alsoOf(input.also, texts.length);
  // The read given up that the renderer may still be answering.
  let holding = null;
  const free = async until => {
    if (holding === null) return true;
    const done = await within(holding.then(() => true, () => true), Math.max(1, until - Date.now()), false);
    if (done) holding = null;
    return done;
  };
  const lookAt = async (part, screen, rowed, until) => {
    const indexes = [...part].sort((a, b) => Number(weighs(texts[b])) - Number(weighs(texts[a])) || a - b);
    const asked = indexes.map(index => texts[index]);
    const bound = Math.max(1, Math.min(lookMs(asked.length), until - Date.now(), deadlineAtMs - Date.now()));
    let settled = false;
    // (`indexes`, sorted, are still the values' places in the finish: each
    // asked value carries its own neighbours.)
    const read = Promise.resolve().then(() => options.readDocument(overlaysInDocument, { texts: asked, screen,
      ...(requested ? { finishMissingRead: true } : {}),
      batchMs: Math.max(1, bound - 250), ...(rowed ? { row: true } : {}), ...(input.card === true ? { card: true } : {}),
      ...(texts.length > 1 ? { place: true, near: indexes.map(nearOf) } : {}),
      ...(also !== null ? { also: indexes.map(index => also[index]) } : {}),
      ...(screen && framedFrom !== null ? { framedFrom } : {}) }, deadlineAtMs));
    read.then(() => { settled = true; }, () => { settled = true; });
    const answer = await within(read, bound, null);
    if (!settled) holding = read;
    return { answer, abandoned: !settled, indexes };
  };
  const measure = async (screen = false) => {
    if (stop()) return texts.map(words => ({ ref: words, look: null }));
    const started = Date.now();
    const until = Math.min(deadlineAtMs, started + lookMs(texts.length) + lookMs(Math.ceil(texts.length / 2)));
    const looks = texts.map(() => null);
    const missingReads = requested ? [] : null;
    const retain = (index, entry) => {
      const look = entry?.look ?? null;
      looks[index] = look;
      if (missingReads) {
        if (entry?.cutForTime === true) missingReads[index] = 'time';
        else if (look?.cut || look?.missingReadStatus === 'cut') missingReads[index] = 'cut';
        else if (entry?.words === texts[index]) missingReads[index] = look?.missingReadStatus;
      }
    };
    const kept = [];
    for (const [at, part] of parts.entries()) {
      // (The renderer still answering a read given up: nothing more is asked
      // of it in this measure; the parts left wait for the next.)
      if (stop() || !(await free(until))) { kept.push(...parts.slice(at)); break; }
      // (The screen with the last part's last words, as one look takes it.)
      const last = at === parts.length - 1;
      const { answer: batch, abandoned, indexes } = await lookAt(part, screen && last, screen, until);
      if (!Array.isArray(batch?.rows) && part.length > 1 && !stop()) {
        const halves = [part.slice(0, Math.ceil(part.length / 2)), part.slice(Math.ceil(part.length / 2))];
        if (abandoned && !(await free(until))) { kept.push(...halves); continue; }
        for (const [index, half] of halves.entries()) {
          const answer = stop() || !(await free(until)) ? null : await lookAt(half, screen && last && index === 1, screen, until);
          (answer?.indexes ?? half).forEach((textAt, place) => retain(textAt, answer?.answer?.rows?.[place]));
          kept.push(half);
        }
        continue;
      }
      indexes.forEach((textAt, place) => retain(textAt, batch?.rows?.[place]));
      kept.push(part);
    }
    parts = kept;
    lastMeasureMs = Date.now() - started;
    return texts.map((words, index) => ({ ref: words, look: looks[index], ...(missingReads ? { missingRead: missingReads[index] } : {}) }));
  };
  // (FINISHBAND: the window between the named bars the reader has measured, in this look, covering a value: bandWindow. A
  // bar is admitted only on the RESTING screen: where the ordinary full-view plan, made from this measure, asks for less
  // than 2 px of further movement (the first read, when it is already at rest; else the read after the ordinary plan's own
  // turn), and only by a value that plan holds, measured covered, non-modal, by the layer's identity. A cover seen before
  // the plan arrived (a value the ordinary turn would carry clear of it) admits nothing: it must be measured again at rest.
  // Once admitted, a layer stays admitted for the rest of the look, through its corrective turn, so the ordinary plan cannot
  // undo that turn.)
  const covering = new Set();
  const noteCovers = measured => {
    const eligible = measured.filter(row => row.look?.evidence?.found && row.look.evidence.clipped !== 'hidden');
    const ordinary = chooseEvidenceWindow(eligible.map((row, at) => ({ ref: at, top: row.look.evidence.top, bottom: row.look.evidence.bottom })),
      measured.find(row => row.look)?.look?.view?.height);
    if (!Number.isFinite(ordinary.top) || Math.abs(ordinary.top) >= 2) return;
    for (const at of ordinary.refs) {
      const evidence = eligible[at].look.evidence;
      const by = evidence.covered === true ? evidence.coveredBy : null;
      if (by && typeof by === 'object' && by.modal !== true) covering.add(layerKey(by));
    }
  };
  const movedPast = [];
  const choice = rows => {
    noteCovers(rows);
    const look = rows.find(row => row.look)?.look;
    const values = rows.filter(row => row.look?.evidence?.found && row.look.evidence.clipped !== 'hidden')
      .map(({ ref, look: { evidence } }) => ({ ref, top: evidence.top, bottom: evidence.bottom,
        left: evidence.left, right: evidence.right, inView: evidence.inView, covered: evidence.covered }));
    const band = bandWindow(values, look, covering);
    if (!band.band || !band.rest.length || values.length !== rows.length || !values.every(value => value.inView)) return band;
    const full = chooseEvidenceWindow(values, look.view.height);
    if (Math.abs(full.top) >= 2 || full.rest.length) return band;
    const covered = rows.filter(row => row.look.evidence.covered);
    if (!covered.length) return full;
    // Keep the ordinary out-from-under turn if it can clear every measured cover while
    // keeping all the values in this viewport. The ordinary path spends it once and re-reads.
    if (movedPast.length || rows.some(row => row.look.evidence.scroller?.inner)) return band;
    const step = stepToward(covered[0].look, [], null, true);
    if (!Number.isFinite(step?.delta) || Math.abs(step.delta) < 2) return band;
    const clears = covered.every(({ look: { evidence } }) => {
      const by = evidence.coveredBy;
      if (!band.bars.includes(layerKey(by))) return false;
      const box = by.pieceBox ?? by.box;
      return evidence.bottom - step.delta <= box.top || evidence.top - step.delta >= box.bottom;
    });
    if (!clears) return band;
    // Reserve the opposite edge only for bars measured covering a value. Turning away from a footer
    // cannot push anything deeper under it; a clear row beside it can travel up with the page.
    const ceiling = step.delta > 0 ? Math.max(0, ...look.overlays.filter(layer => (layer.bar === 'top' || layer.bar === 'sticky')
      && layer.box?.top <= 4 && band.bars.includes(layerKey(layer))).map(layer => layer.box.bottom)) : 0;
    const floor = step.delta < 0 ? Math.min(look.view.height, ...look.overlays.filter(layer => layer.bar === 'bottom'
      && layer.box?.bottom >= look.view.height - 4 && band.bars.includes(layerKey(layer))).map(layer => layer.box.top)) : look.view.height;
    const keepsAll = values.every(value => value.top - step.delta >= ceiling && value.bottom - step.delta <= floor);
    return keepsAll ? { ...full, keepScreen: true } : band;
  };
  let rows = await measure(), stuck = 0;
  const noteCuts = measured => {
    if (Date.now() >= deadlineAtMs || measured.some(row => row.missingRead === 'time')) {
      missingStatus = 'cut';
      missingCut = 'time';
    } else if (ended(input) || measured.some(row => row.missingRead === 'cut')) {
      missingStatus = 'cut';
    }
  };
  // A look only (probe): which of these words the page says, turning nothing.
  // (FINISHPREFIX36: words the page says cut short are still words it says, for a look that turns nothing: the
  // owner's search for the part of an answer the page does say stays as it was.)
  if (requested && input.probe === true) noteCuts(rows);
  if (input.probe === true) return frozen({ found: rows.map(row => row.look?.evidence?.found === true || row.look?.evidence?.truncated === true),
    // (SPANWHOLE: asked with `boxes`, where each of the words stands, with the rest of its value when given it [`also`], and
    // the view's height: the owner's own measure of whether the values can stand together at the window's cap, taken in
    // the look that chooses the parts, before any growth is asked for. Nothing more is read or turned for it.)
    ...(input.boxes === true ? { boxes: rows.map(row => {
      const evidence = row.look?.evidence;
      return evidence?.found === true && evidence.clipped !== 'hidden' && Number.isFinite(evidence.top) && Number.isFinite(evidence.bottom)
        ? { top: evidence.top, bottom: evidence.bottom, span: evidence.span ?? 0 } : null;
    }), height: rows.find(row => row.look)?.look.view?.height ?? null } : {}) });
  // Not one look answered, whole or in halves: the first value by the single
  // path (its own bounded reads), the rest named for a finish of their own —
  // unknown only when that look fails too.
  if (rows.every(row => !row.look) && !stop() && deadlineAtMs - Date.now() > 3_000 && await free(deadlineAtMs - 3_000)) {
    if (requested) noteCuts(rows);
    return firstOfTexts(page, input, options, texts, deadlineAtMs, missingStatus, missingCut);
  }
  // The frame around the values (src/pure/evidence-frame.mjs), decided once:
  // before the plan's turn, the turn kept from pushing the list's heading out
  // above the view while every value still fits; with no turn planned and the
  // values in view in its lower part, a small turn bringing in the end of
  // their list (a pager, a footer) just below the edge, else a turn up
  // bringing in the list's query box or heading just above the view. One more
  // look, and only then: values mid-screen are never looked at again for it.
  let framed = false;
  const seenRefs = measured => measured.filter(row => row.look?.evidence?.found && row.look.evidence.inView
    && !row.look.evidence.covered).map(row => row.ref);
  // Of the values seen before a turn, those a measure after it looked at and
  // did not see: lost by the turn. (One its read did not reach — a read cut
  // short — is not known lost.)
  const lostOf = (seenBefore, measured) => {
    const seenNow = seenRefs(measured);
    return seenBefore.filter(ref => measured.some(row => row.ref === ref && row.look) && !seenNow.includes(ref));
  };
  const frameTurn = async (plan, anchorLook, plannedDelta) => {
    framed = true;
    // (FINISHBAND: the bar's own words, which stand still, are not framed.)
    const held = rows.filter(row => plan.refs.includes(row.ref) && !(plan.own ?? []).includes(row.ref) && row.look?.evidence?.found
      && Number.isFinite(row.look.evidence.top) && Number.isFinite(row.look.evidence.bottom));
    const height = anchorLook.view?.height;
    if (held.length === 0 || !(height > 0) || deadlineAtMs - Date.now() < Math.max(3_000, 2 * lastMeasureMs + 1_000)) return null;
    if (plannedDelta === 0 && (held.length !== plan.refs.length - (plan.own ?? []).length || held.some(row => !row.look.evidence.inView || row.look.evidence.covered)
      || Math.max(...held.map(row => row.look.evidence.bottom)) < height * FRAME_LOWER_PART)) return null;
    const by = held.reduce((pick, row) => (plannedDelta === 0 ? row.look.evidence.bottom > pick.look.evidence.bottom
      : row.look.evidence.top < pick.look.evidence.top) ? row : pick);
    if (!(await free(deadlineAtMs - 3_000))) return null;
    // (The row's own place in the finish: a value named twice has two.)
    const byAt = rows.indexOf(by);
    const look = await within(Promise.resolve().then(() => options.readDocument(overlaysInDocument, { words: by.ref, frame: true, light: true,
      ...(texts.length > 1 && byAt >= 0 ? { place: true, near: nearOf(byAt) } : {}),
      ...(also !== null && byAt >= 0 && also[byAt].length > 0 ? { also: also[byAt] } : {}) }, deadlineAtMs)),
      Math.max(1, Math.min(2_000, deadlineAtMs - Date.now() - 1_000)), null);
    const frame = look?.evidence?.found === true && look.evidence.top === by.look.evidence.top ? look.evidence.frame : null;
    if (!frame) return null;
    const topInset = topInsetOf(anchorLook, height);
    // A bar standing at the view's bottom (a cookie bar, a bottom nav): what it covers is not in the frame.
    const bottomInset = (anchorLook.overlays ?? []).filter(layer => layer.bar === 'bottom' && Number.isFinite(layer.box?.top)
      && layer.box.bottom >= height - 4).reduce((most, layer) => Math.max(most, height - layer.box.top), 0);
    const edge = entry => ({ top: entry.top, bottom: entry.bottom });
    const asked = { wordsBoxes: held.map(row => edge(row.look.evidence)), viewHeight: height,
      scrollTop: frame.scrollTop, scrollMax: frame.scrollMax, topInset, bottomInset, plannedDelta,
      ...(frame.marker ? { trailingMarkerBox: edge(frame.marker) } : {}), ...(frame.heading ? { headingBox: edge(frame.heading) } : {}),
      ...(frame.query ? { queryBox: edge(frame.query) } : {}) };
    const answer = evidenceFrame(asked);
    // (The same frame asked again with a bar an up turn brought in: REVEALBAR.)
    return Number.isFinite(answer.delta) && answer.rule !== 'none' ? { ...answer, heading: frame.heading ?? null, topInset,
      again: revealedTopInset => evidenceFrame({ ...asked, revealedTopInset }) } : null;
  };
  // The bottom of the bars standing at the view's top, as a look reads them.
  const topInsetOf = (look, height) => (look?.overlays ?? []).filter(layer => layer.bar === 'top' || layer.bar === 'sticky')
    .reduce((lowest, layer) => Math.max(lowest, layer.box?.top <= 4 ? Math.min(height, layer.box.bottom) : 0), 0);
  // (Room kept for the two agreeing looks that end it, as long as a look takes.)
  const roomToTurn = () => Date.now() < deadlineAtMs - Math.max(2_000, 2 * lastMeasureMs + 300);
  // Values out of view with no time to turn to them: said unknown (why: time), never a quiet `rest`.
  const outOfView = choice(rows).refs.length > 0 && rows.some(row => choice(rows).refs.includes(row.ref)
    && row.look?.evidence?.found && (!row.look.evidence.inView || row.look.evidence.covered));
  const noTime = !stop() && !roomToTurn() && outOfView;
  // ACROSSTURN (17 Oct 2026, d3-primevue-country-filter): a value past the
  // side of a holder that turns sideways (a wide table's wrapper) is brought
  // just inside its far edge — the least turn — and a turn across never
  // costs a value seen before it: one that did is turned back, as far as it
  // went, and none is made again here; the value past the side is left for a
  // finish of its own. (Before, a Balance turned to the wrapper's near edge
  // pushed the row's name out, the next turn brought the name back, and so
  // on for every turn the finish had.)
  let acrossSpent = false;
  // (Any wheel this look gives passes the turn loop's first wheel: LOOKNOPAUSE, below. A look the runtime starts right
  // after it resized the window starts as one that turned.)
  let turned = input.resized === true;
  for (let turn = 0; turn < 8 && !stop() && roomToTurn(); turn++) {
    const plan = choice(rows);
    const anchor = rows.find(row => row.ref === plan.refs[0]);
    if (!anchor) break;
    const evidence = anchor.look.evidence;
    let step = { aim: evidence.aim, delta: plan.top };
    // (FINISHBAND: the band's own plan turn, kept to see whether the page moved for it.)
    const planStep = step;
    let ending = false;
    let toward = null;
    // Inner holders and bars keep their established measurement/input path
    // (as for refs): the page is not turned for words a panel holds.
    if (evidence.scroller?.inner || Math.abs(plan.top) < 2) {
      const blocked = rows.find(row => plan.refs.includes(row.ref) && row.look?.evidence?.found
        && (!row.look.evidence.inView || row.look.evidence.covered));
      toward = blocked ?? null;
      step = blocked ? stepToward(blocked.look, movedPast, null, true) : null;
      if (step === null && !framed && !evidence.scroller?.inner) {
        const end = await frameTurn(plan, anchor.look, 0);
        if (end?.rule === 'end' || end?.rule === 'up') { step = { aim: evidence.aim, delta: end.delta }; ending = end; }
      }
    } else if (!framed) {
      // (A heading answer under 2 px — the page's room read wrong — keeps the plan's turn.)
      const kept = await frameTurn(plan, anchor.look, plan.top);
      if (kept?.rule === 'heading' && Math.abs(kept.delta) >= 2) step = { aim: evidence.aim, delta: kept.delta };
    }
    const turns = Number.isFinite(step?.delta) && Math.abs(step.delta) >= 2;
    const turnsAcross = Number.isFinite(step?.deltaX) && Math.abs(step.deltaX) >= 2;
    if (!step?.aim || (!turns && !turnsAcross)) break;
    if (turnsAcross && !turns && acrossSpent) break;
    const before = { top: evidence.top, left: evidence.left };
    const seenBefore = ending ? seenRefs(rows) : [];
    const seenAcross = turnsAcross && !turns && !ending ? seenRefs(rows) : null;
    const towardLeft = toward?.look?.evidence?.left;
    turned = true;
    await wheelBy(page, step.aim, turns ? step.delta : 0, stop, turnsAcross ? step.deltaX : 0);
    await pause(150);
    rows = await measure();
    if (seenAcross !== null && lostOf(seenAcross, rows).length > 0) {
      const after = rows.find(row => row.ref === toward?.ref)?.look?.evidence;
      const wentX = Number.isFinite(after?.left) && Number.isFinite(towardLeft) ? towardLeft - after.left : step.deltaX;
      if (Math.abs(wentX) >= 2 && !stop()) {
        await wheelBy(page, step.aim, 0, stop, -wentX);
        await pause(150);
        rows = await measure();
      }
      acrossSpent = true;
      break;
    }
    const now = rows.find(row => row.ref === anchor.ref)?.look?.evidence;
    const moved = Number.isFinite(now?.top) ? before.top - now.top : 0;
    const movedAcross = Number.isFinite(now?.left) && Number.isFinite(before.left) ? before.left - now.left : 0;
    scrolled += Math.round(moved);
    // The end's turn never costs a value seen before it, nor the heading it
    // kept (a header that turns fixed once the page scrolls covers it): turned
    // back, as far as it went. An anchor not found after it went the turn's way.
    if (ending) {
      let went = Number.isFinite(now?.top) ? moved : step.delta;
      let last = now;
      const height = rows.find(row => row.look)?.look.view?.height;
      const headingLost = ending.heading !== null && ending.heading.top >= ending.topInset - 1
        && ending.heading.top - went < topInsetOf(rows.find(row => row.look)?.look, height) - 1;
      // REVEALBAR (17 Oct 2026, dev-ca946b99 step): a bar the up turn itself
      // brought in at the view's top (a header that hides while the page
      // turns down and slides in when it turns up) lies over what the turn
      // brought in. Read once it stands still, it is asked of the frame rule
      // again (revealedTopInset): the page turned on by the difference, every
      // value 8 px above the bottom; when no turn brings the target out from
      // under it with every value kept, the up turn is turned back (it showed
      // nothing the bar did not cover). Pages no bar slides in on read nothing
      // more.
      // (A value seen before is lost only when a measure after the turn looked
      // at it and did not see it — lostOf: a read cut short loses nothing.)
      let upLost = false;
      if (ending.rule === 'up' && !headingLost && went <= -2 && height > 0 && typeof ending.again === 'function'
        && lostOf(seenBefore, rows).length === 0) {
        let revealed = topInsetOf(rows.find(row => row.look)?.look, height);
        // (A bar sliding in is read again until two looks agree, at most twice.)
        for (let look = 0; look < 2 && revealed > ending.topInset + 1 && roomToTurn(); look += 1) {
          await pause(150);
          rows = await measure();
          const again = topInsetOf(rows.find(row => row.look)?.look, height);
          const still = Math.abs(again - revealed) <= 1;
          revealed = again;
          if (still) break;
        }
        // (Where the turn stands once the bar stands still.)
        const settled = rows.find(row => row.ref === anchor.ref)?.look?.evidence;
        if (Number.isFinite(settled?.top) && Number.isFinite(last?.top) && Number.isFinite(before.top)) {
          scrolled += Math.round(last.top - settled.top);
          went = before.top - settled.top;
          last = settled;
        }
        if (revealed > ending.topInset + 1 && lostOf(seenBefore, rows).length === 0) {
          const turnOn = ending.again(revealed);
          if (turnOn?.rule !== 'up') upLost = true;
          else if (turnOn.delta - went <= -2 && roomToTurn()) {
            const from = last;
            await wheelBy(page, step.aim, turnOn.delta - went, stop);
            await pause(150);
            rows = await measure();
            last = rows.find(row => row.ref === anchor.ref)?.look?.evidence;
            const more = Number.isFinite(last?.top) && Number.isFinite(from?.top) ? from.top - last.top : turnOn.delta - went;
            went += more;
            scrolled += Math.round(more);
          }
        }
      }
      if ((lostOf(seenBefore, rows).length > 0 || headingLost || upLost) && Math.abs(went) >= 2) {
        await wheelBy(page, step.aim, -went, stop);
        await pause(150);
        rows = await measure();
        const back = rows.find(row => row.ref === anchor.ref)?.look?.evidence;
        if (Number.isFinite(back?.top) && Number.isFinite(last?.top)) scrolled += Math.round(last.top - back.top);
      } else if (went >= 2 && height > 0) framedFrom = Math.round(height - went);
      break;
    }
    // (FINISHBAND: a band plan turn the page did not move for (its end, the way the band asks) is not asked again: the
    // loop ends there, as a stuck one would after two; the base's out-from-under turn spent its one wheel the same way.)
    if ((plan.keepScreen || (plan.band === true && step === planStep)) && Math.abs(moved) < 2 && Math.abs(movedAcross) < 2) break;
    stuck = Math.abs(moved) < 2 && Math.abs(movedAcross) < 2 ? stuck + 1 : 0;
    if (stuck >= 2) break;
  }
  const geometry = measured => JSON.stringify(measured.map(row => [row.ref, row.look?.evidence?.found,
    row.look?.evidence?.top, row.look?.evidence?.bottom, row.look?.evidence?.inView, row.look?.evidence?.covered]));
  // Two measures agree when every value both looked at stands as it did
  // (FINISHBUDGET under jitter, review of 17 Oct 2026: a read cut short
  // answers a different few values each time its looks' times vary, and two
  // measures that counted the unlooked rows rarely agreed — measured to the
  // op's end, nothing shown); with no value looked at by both, as they stand
  // whole. A value the last measure's read did not reach is read from the
  // measure before it, the two agreeing (the page held still between them);
  // the screen is the last measure's own. A measure that reached values none
  // before it had (a part narrowed until it answers, FINISHLOOK) is measured
  // once more, as two that disagree are: the set reached only grows, so this
  // ends.
  const agree = (before, after) => {
    const both = after.map((row, index) => row.look !== null && before[index]?.look != null);
    if (!both.some(Boolean)) return geometry(before) === geometry(after);
    return geometry(before.filter((_, index) => both[index])) === geometry(after.filter((_, index) => both[index]));
  };
  let stable = false;
  let last = rows;
  // LOOKNOPAUSE (0.10.5, 20 Nov 2026): the pause below was written to let the page settle after the engine's own turn. In
  // a look that turned nothing, the loop's first measure is taken at once (no pause before it), with the loop's own
  // arguments and test: agreeing with nothing newly reached, it ends the loop as the paused one would; else it is a pass
  // like any other (what it reached is kept) and the loop's six paused passes follow. Only on the op's first look to come
  // here (turned or not: the looks after it follow the engine's own acts), with room for it in the op and no read given
  // up still answering. (Run 9, that first look: 216 no-turn finishes; in every one the immediate measure agreed and
  // equalled the measure after the pause; none agreed on a page that then moved.)
  const op = currentOp();
  let firstLoop = op === null || typeof op !== 'object';
  if (!firstLoop && op[LOOK_LOOPED] !== true) {
    try { op[LOOK_LOOPED] = true; firstLoop = true; } catch { /* an op that cannot be marked: the base's pause */ }
  }
  const atOnce = firstLoop && !turned && !stop() && holding === null && deadlineAtMs - Date.now() >= Math.max(3_000, 3 * lastMeasureMs + 1_000);
  for (let attempt = atOnce ? -1 : 0; attempt < 6 && !stop(); attempt++) {
    if (attempt >= 0) await pause(120);
    const next = await measure(input.screen === true);
    stable = agree(rows, next);
    const grew = next.some((row, index) => row.look !== null && rows[index]?.look == null);
    rows = stable ? next.map((row, index) => (row.look === null && rows[index]?.look ? rows[index] : row)) : next;
    last = next;
    if (stable && !grew) break;
  }
  const missing = rows.filter(row => row.look && row.look.evidence?.found !== true).map(row => row.ref);
  // FINISHPREFIX36: of those, the words the page says only cut short with an ellipsis.
  const truncated = rows.filter(row => row.look?.evidence?.found !== true && row.look?.evidence?.truncated === true).map(row => row.ref);
  const shown = stop() || !stable ? [] : rows.filter(row => row.look?.evidence?.found
    && row.look.evidence.inView && !row.look.evidence.covered).map(row => row.ref);
  // FINISHFRAMES (16 Oct 2026, the breadth read's evidence class): the page's own document says none of
  // the answers, and a shown frame (the same frame reader, the same frames the single path reads) holds
  // one of them: that answer by the single path, which turns the page and the frame toward it and sees it
  // whole and uncovered, and the rest named for a finish of their own — as when no look answered. Answers
  // no frame holds keep this reply as it is: missing.
  if (options.frames && !stop() && shown.length === 0 && missing.length === texts.length && deadlineAtMs - Date.now() > 3_000) {
    const held = await firstHeldInFrames(options.frames, texts, deadlineAtMs, stop);
    if (held !== null) {
      if (requested) noteCuts(last);
      return firstOfTexts(page, input, options, [held, ...texts.filter(text => text !== held)], deadlineAtMs, missingStatus, missingCut);
    }
  }
  const rest = texts.filter(text => !shown.includes(text) && !missing.includes(text));
  // (FINISHBAND: with the band, a value the band leaves for the continuation whose own coverage record names, by the layer's
  // identity, one of the bars that made the band is not on this screen: it does not say the screen is covered. A value
  // covered by anything else (a dialog, a cover that moves with the page, a layer that is no edge of the band, a layer in the
  // same rectangle as a bar but not that bar), or whose cover's identity is missing, says so as before, by its own name.)
  const held = choice(rows);
  const leftUnderBand = row => held.band === true && !held.refs.includes(row.ref) && row.look.evidence.coveredBy?.modal !== true
    && layerKey(row.look.evidence.coveredBy) !== null && held.bars.includes(layerKey(row.look.evidence.coveredBy));
  const blocked = rows.find(row => row.look?.evidence?.covered && !leftUnderBand(row));
  const screen = last.find(row => typeof row.look?.screen === 'string')?.look;
  // Words a part's look never answered for are said apart (`unlooked`) and
  // stand in `rest` with a finish of their own beside words shown; with none
  // shown, or beside words the page does not say, the look is unknown (never
  // counted as said by the page against the missing).
  const unlooked = rows.filter(row => !row.look).map(row => row.ref);
  // (Each shown value's row in a holder that turns sideways, as the last look read it: CELLSACROSS.)
  const rowsAcross = rows.filter(row => shown.includes(row.ref) && row.look?.evidence?.row).map(row => ({ value: row.ref, ...row.look.evidence.row }));
  // (A1: each shown value's card, as the last look read it, kept on the op for the owner's FINISHCARD wrapper: never on a reply.)
  if (input.card === true) noteEvidenceCards(currentOp(), rows.filter(row => shown.includes(row.ref) && row.look?.evidence?.card).map(row => ({ value: row.ref, ...row.look.evidence.card })));
  // FINISHNEXT31 aggregate: only each part's final read can vouch for it;
  // a recovered older row cannot stand in for an absent final read.
  evidenceParts = stable && !stop() ? last.map(row => row.look) : [];
  if (evidenceParts.length) answerParts = last.map(row => [`text:${row.ref}`, row.look]);
  // FINISHNEXT31 aggregate end.
  if (requested) {
    noteCuts(last);
    if (noTime) { missingStatus = 'cut'; missingCut = 'time'; }
    if (missingStatus !== 'cut' && missing.length && stable && !also && options.finishMissingFrameFree === true
      && new Set(texts).size === texts.length && last.every(row => row.look?.complete === true && !row.look.unknown && !row.look.truncated
        && (!missing.includes(row.ref) || (row.missingRead === 'complete' && row.look.evidence?.found === false
          && !row.look.evidence.hidden && !row.look.evidence.truncated)))) missingStatus = 'complete';
  }
  return frozen({ found: rows.some(row => row.look?.evidence?.found), shown, rest,
    ...(missing.length ? { missing } : {}), ...(truncated.length ? { truncated } : {}), ...(unlooked.length ? { unlooked } : {}),
    // One left is a finish of its own words (the single path: panels, bars).
    ...(rest.length ? { next: { op: 'finish', text: rest.length === 1 ? rest[0] : rest } } : {}),
    covered: Boolean(blocked), ...(blocked ? { coveredBy: blocked.look.evidence.coveredBy } : {}),
    ...((unlooked.length && (shown.length === 0 || missing.length)) || rows.some(row => row.look?.complete === false) || stop() || !stable
      || (noTime && shown.length < choice(rows).refs.length) ? { unknown: true } : {}),
    ...(noTime && shown.length < choice(rows).refs.length ? { why: 'time' } : {}), scrolled,
    // (The final screen's lines this finish's own end turn brought in.)
    ...(Array.isArray(screen?.screenFramed) && screen.screenFramed.length ? { screenFramed: screen.screenFramed } : {}),
    line: rows.filter(row => shown.includes(row.ref)).map(row => row.look.evidence.line).filter(Boolean).join('\n'),
    overlays: (last.find(row => row.look) ?? rows.find(row => row.look))?.look.overlays ?? [],
    ...(rows.some(row => row.look?.adBlock) ? { adBlock: rows.find(row => row.look?.adBlock).look.adBlock } : {}),
    ...(screen?.screen !== undefined ? { screen: screen.screen } : {}), ...(rowsAcross.length ? { rowsAcross } : {}) });
}

// FINISHFRAMES: the first of these words a shown frame holds (each frame read in its own isolated world,
// at most sixteen, each read bounded as the single path bounds it), else null. A frame that does not
// answer is passed over; nothing is turned or read otherwise.
async function firstHeldInFrames(frames, texts, deadlineAtMs, stop) {
  const list = (await frames.list().catch(() => [])).slice(0, 16);
  for (const words of texts) {
    for (const each of list) {
      if (stop() || Date.now() > deadlineAtMs - 3_000) return null;
      let seen = null;
      try {
        seen = await within(Promise.resolve().then(() => frames.read(each, overlaysInDocument, { words })),
          Math.max(1, Math.min(3_000, deadlineAtMs - 3_000 - Date.now())), null);
      } catch { seen = null; }
      if (seen?.evidence?.found === true) return words;
    }
  }
  return null;
}

// The first of several values by the single path, when no look at them all
// (whole or in halves) answered: shown, it stands as the evidence and the rest
// are named for a finish of their own; not said by the page, it is missing;
// else the look is unknown, as the batch's was.
async function firstOfTexts(page, input, options, texts, deadlineAtMs, missingStatus, missingCut) {
  // FINISHNEXT31 aggregate: early returns have no complete evidence.
  let evidenceParts = [];
  const frozen = value => freezeEvidenceParts(input.finishMissingRead === true ? markFinishMissingRead(value, missingStatus, missingCut) : value, evidenceParts);
  // FINISHNEXT31 aggregate end.
  const [first, ...others] = texts;
  const single = await showEvidenceLook(page, { text: first, deadlineAtMs, ...(input.signal ? { signal: input.signal } : {}),
    ...(input.screen === true ? { screen: true } : {}) }, options);
  const shown = single.shown === true;
  const missing = !shown && single.found !== true && single.unknown !== true && !single.unreadFrames;
  const rest = shown || missing ? others : texts;
  // FINISHNEXT31 aggregate: a single fallback cannot vouch for other words.
  evidenceParts = others.length === 0 ? [single] : [];
  // FINISHNEXT31 aggregate end.
  return frozen({ found: single.found === true, shown: shown ? [first] : [], rest,
    ...(missing ? { missing: [first] } : {}), ...((shown || missing) && others.length ? { unlooked: others } : {}),
    ...(rest.length ? { next: { op: 'finish', text: rest.length === 1 ? rest[0] : rest } } : {}),
    covered: single.covered === true, ...(single.coveredBy ? { coveredBy: single.coveredBy } : {}),
    ...(!shown && !(missing && others.length === 0) ? { unknown: true } : {}), scrolled: single.scrolled ?? 0,
    line: shown && single.line ? single.line : '',
    overlays: single.overlays ?? [], ...(single.adBlock ? { adBlock: single.adBlock } : {}),
    ...(typeof single.screen === 'string' ? { screen: single.screen } : {}), ...(shown && single.rowsAcross ? { rowsAcross: single.rowsAcross } : {}) });
}

// A look only: for each answer the page does not say as given, the block of
// its own words holding the most of it (`matched` of the answer's `of` words).
async function closestEvidenceTexts(page, input, options) {
  const deadlineAtMs = deadlineOf(input, 4_000);
  const values = Array.isArray(input.closest) ? input.closest.map(text => `${text ?? ''}`.normalize('NFKC').replace(/\s+/gu, ' ').trim()) : [];
  if (values.length < 1 || values.length > 10 || values.some(text => text.length === 0 || text.length > 200)) {
    fail('page_overlay_input_invalid', 'closest takes 1–10 answers\' words, each at most 200 characters');
  }
  if (typeof options.readDocument !== 'function') fail('page_overlay_reader_unavailable', 'no isolated reader');
  const read = await within(options.readDocument(overlaysInDocument, { closest: values }, deadlineAtMs),
    Math.max(1, Math.min(3_000, deadlineAtMs - Date.now())), null);
  return frozen({ closest: values.map((value, index) => {
    const entry = read?.closest?.[index];
    return typeof entry?.text === 'string' ? { value, text: entry.text, matched: entry.matched, of: entry.of } : { value, matched: 0, of: entry?.of ?? 0 };
  }) });
}

// FINISHVIEW (a), final finish Part 4: where a finish LEAVES the page. Frames are taken only between ops, so the
// finish's resting view is the run's last frames. After the finish's own look has answered (its values shown), one
// read measures the values again with the places of the controls that show the task's held conditions
// (`held`: [{ kind: 'sort'|'filter', words }]) and, when named, the list's first record (`head`); the pure rule
// (src/pure/resting-view.mjs) decides one turn that brings in the most of them, the sort first, every value kept in
// view. One turn, nothing chased, nothing held; a turn that cost a value is turned back. Answers
// { rested: 'held'|'none'|'back', why?, held, sort, head, scrolled }.
async function showEvidenceRest(page, input, options) {
  const clean = text => `${text ?? ''}`.normalize('NFKC').replace(/\s+/gu, ' ').trim();
  const asked = input.rest;
  const values = Array.isArray(asked?.values) ? asked.values.map(clean) : [];
  // (C4.1: nothing of the answer shown: its parts, for the block that holds the most of them.)
  const parts = values.length === 0 && Array.isArray(asked?.parts) ? asked.parts.map(clean) : [];
  if (values.length === 0 && parts.length === 0) fail('page_overlay_input_invalid', 'rest takes 1–10 answers\' words, or 2–10 of their parts');
  if (values.length > 10 || values.some(text => text.length === 0 || text.length > 200)) {
    fail('page_overlay_input_invalid', 'rest takes 1–10 answers\' words, each at most 200 characters');
  }
  if (values.length === 0 && (parts.length < 2 || parts.length > 10 || parts.some(text => text.length === 0 || text.length > 200))) {
    fail('page_overlay_input_invalid', 'rest takes 2–10 of the answer\'s parts, each at most 200 characters');
  }
  const held = Array.isArray(asked.held) ? asked.held : [];
  if (held.length > 8 || held.some(one => !['sort', 'filter', 'qualifier'].includes(one?.kind) || !Array.isArray(one.words)
    || one.words.length < 1 || one.words.length > 6 || one.words.some(words => typeof words !== 'string' || !clean(words) || clean(words).length > 120))) {
    fail('page_overlay_input_invalid', 'rest takes at most 8 held controls, each a kind and 1–6 of its words');
  }
  // RESTNEXT (0.10.4): `over` goes with the parts: they are an answer's values, and the finish showed that many of them
  // where the view stood. The page then answers with the record holding MORE of them than that (overlaysInDocument).
  const counted = parts.length > 0 && asked.over !== undefined;
  if (counted && !(Number.isSafeInteger(asked.over) && asked.over >= 1 && asked.over < parts.length)) {
    fail('page_overlay_input_invalid', 'rest takes over as the count of the parts a finish showed: 1 at least, fewer than the parts');
  }
  const over = counted ? asked.over : null;
  const wantWhole = asked.whole === true || parts.length > 0;
  // COUNTEDRANGE: the last record of the counted set the task rests on (its words), beside the held controls or alone (an
  // answer's values only: with its parts the block is looked for, not the set).
  const edgeWords = values.length > 0 && typeof asked.edge === 'string' && clean(asked.edge) && clean(asked.edge).length <= 200 && !values.includes(clean(asked.edge))
    ? clean(asked.edge) : null;
  // CONDLINE (0.10.4): the task's firm range conditions (`lines`: at most 8, each { condition, entries }: the compiled
  // condition and the places in `held` of the control words that show it). For each that no control found on this page
  // holds, the look also holds the page's own line that states its value inside the range, when it fits beside
  // everything else the view holds (the rule holds a line last, and never in place of anything).
  const lineAsk = Array.isArray(asked.lines) ? asked.lines : [];
  if (lineAsk.length > 8 || lineAsk.some(one => one === null || typeof one !== 'object' || one.condition === null || typeof one.condition !== 'object'
    || !Array.isArray(one.entries) || one.entries.length > 8 || one.entries.some(entry => !Number.isSafeInteger(entry) || entry < 0 || entry > 7))) {
    fail('page_overlay_input_invalid', 'rest takes at most 8 lines, each a range condition and its held entries');
  }
  if (held.length === 0 && !wantWhole && edgeWords === null && lineAsk.length === 0) fail('page_overlay_input_invalid', 'rest takes held controls, or whole, or an edge');
  if (typeof options.readDocument !== 'function') fail('page_overlay_reader_unavailable', 'no isolated reader');
  const head = typeof asked.head === 'string' && clean(asked.head) && clean(asked.head).length <= 200 && !values.includes(clean(asked.head))
    ? clean(asked.head) : null;
  // COUNTEDWHOLE: the edge's tied rows, measured beside its words (the edge is the last of the texts read).
  const tiedAsk = edgeWords !== null ? tiedAskOf(asked.tied) : null;
  const deadlineAtMs = deadlineOf(input, 4_000);
  const stop = () => ended(input) || Date.now() >= deadlineAtMs;
  const heldIn = held.map(one => ({ kind: one.kind, words: one.words.map(clean) }));
  const texts = [...values, ...(head ? [head] : []), ...(edgeWords ? [edgeWords] : [])];
  // (EVIDENCESPAN: a value that stands on a part of it rests with the rest of it too.)
  const also = alsoOf(asked.also, values.length);
  const argument = values.length > 0
    ? { texts, held: heldIn, light: true, ...(also !== null ? { also: texts.map((_, index) => also[index] ?? []) } : {}), ...(asked.whole === true ? { whole: true } : {}), ...(tiedAsk ? { tied: { ...tiedAsk, at: texts.length - 1 } } : {}),
      ...(values.length > 1 ? { place: true, near: texts.map((_, index) => index < values.length ? [values[index - 1] ?? null, values[index + 1] ?? null] : [null, null]) } : {}) }
    : { heldOnly: heldIn, parts, ...(over !== null ? { over } : {}) };
  const read = async (given = argument) => (stop() ? null : within(Promise.resolve().then(() => options.readDocument(overlaysInDocument, given, deadlineAtMs)),
    Math.max(1, Math.min(2_000, deadlineAtMs - Date.now())), null));
  // The answer's boxes: the values' own, or the block that holds the most of its parts.
  const answerOf = look => (values.length > 0
    ? (Array.isArray(look?.rows) ? look.rows.slice(0, values.length).map(row => row?.look?.evidence ?? null) : [])
    : (look?.block && Number.isFinite(look.block.top) && Number.isFinite(look.block.bottom) ? [{ found: true, top: look.block.top, bottom: look.block.bottom }] : []));
  const viewOf = look => (values.length > 0 ? look?.rows?.[0]?.look : look);
  const allShown = look => answerOf(look).length === (values.length || 1)
    && answerOf(look).every(evidence => evidence?.found === true && (values.length === 0 || (evidence.inView === true && evidence.covered !== true)));
  const none = (why, extra = {}) => frozen({ rested: 'none', why, held: 0, sort: 0, qualifier: 0, head: false, whole: false, scrolled: 0, ...extra });
  // (CONDLINE: the page's lines are asked for with the FIRST read only; the reads after a turn measure as before.)
  let look = await read(lineAsk.length > 0
    ? { ...argument, lines: { ...(values.length > 0 ? { values: values.length } : {}), entries: lineAsk.map(one => one.entries) } } : argument);
  if (look === null) return none('unknown');
  if (values.length === 0 && answerOf(look).length === 0) return none('no block holds the answer');
  if (!allShown(look)) return none('answer not shown');
  const view = viewOf(look);
  const height = view?.view?.height;
  const overlays = view?.overlays ?? [];
  const topInset = overlays.filter(layer => (layer.bar === 'top' || layer.bar === 'sticky') && layer.box?.top <= 4)
    .reduce((lowest, layer) => Math.max(lowest, Math.min(height, layer.box.bottom)), 0);
  const bottomInset = overlays.filter(layer => layer.bar === 'bottom' && Number.isFinite(layer.box?.top) && layer.box.bottom >= height - 4)
    .reduce((most, layer) => Math.max(most, height - layer.box.top), 0);
  const headLook = head ? look.rows[values.length]?.look?.evidence : null;
  const wholeBox = values.length > 0 ? look.rows[0]?.look?.evidence?.whole : look.block?.whole;
  const edgeLook = edgeWords ? look.rows[values.length + (head ? 1 : 0)]?.look?.evidence : null;
  if (edgeWords && held.length === 0 && !wantWhole && edgeLook?.found !== true) return none('edge not found');
  const restInput = { viewHeight: height, topInset, bottomInset,
    answer: answerOf(look).map(evidence => ({ top: evidence.top, bottom: evidence.bottom })),
    held: (Array.isArray(look.held) ? look.held : []).filter(one => Number.isSafeInteger(one?.entry) && Number.isFinite(one?.top)
      && Number.isFinite(one?.bottom) && ['sort', 'filter', 'qualifier'].includes(one?.kind)).slice(0, 40)
      .map(({ entry, kind, top, bottom }) => ({ entry, kind, top, bottom })),
    head: headLook?.found === true && Number.isFinite(headLook.top) && Number.isFinite(headLook.bottom) ? { top: headLook.top, bottom: headLook.bottom } : null,
    whole: wantWhole && wholeBox && Number.isFinite(wholeBox.top) && Number.isFinite(wholeBox.bottom) ? { top: wholeBox.top, bottom: wholeBox.bottom } : null,
    ...(edgeWords ? { edge: edgeLook?.found === true && Number.isFinite(edgeLook.top) && Number.isFinite(edgeLook.bottom) ? { top: edgeLook.top, bottom: edgeLook.bottom } : null } : {}),
    // (COUNTEDWHOLE: the tied records whole, from the Nth record's row top to the last tied one's foot. Review F2: never
    // for an edge inside an inner scroller, whose clip the rows are not measured against.)
    ...(edgeLook?.found === true && edgeLook.scroller?.inner !== true && Array.isArray(edgeLook.tied?.rows) && edgeLook.tied.rows.length > 0
      ? { tied: { top: Math.min(...edgeLook.tied.rows.map(row => row.top)), bottom: Math.max(...edgeLook.tied.rows.map(row => row.bottom)) } } : {}) };
  // CONDLINE: one line a condition, at most two, each given to the rule as an entry of kind `line` (entries 8 and 9: the
  // held controls' are 0-7). The rule holds a line LAST of everything, and only by a turn that keeps all the view holds
  // without it (main's ruling after the reader, 17 Nov 2026): the edge, the first record and the record whole are never
  // pushed out for it. With no line found and nothing else asked for, nothing is placed.
  const lineFound = lineAsk.length > 0 && Array.isArray(look.lines) ? taskRangeLines({ lines: look.lines.slice(0, 40), answer: restInput.answer,
    conditions: lineAsk.map(one => ({ condition: one.condition, held: one.entries.some(entry => restInput.held.some(place => place.entry === entry)) })) }).lines : [];
  for (const [index, hit] of lineFound.entries()) restInput.held.push({ entry: 8 + index, kind: 'line', top: look.lines[hit.line].top, bottom: look.lines[hit.line].bottom });
  if (lineFound.length === 0 && held.length === 0 && !wantWhole && edgeWords === null) return none('no line states the condition');
  const plan = restingView(restInput);
  if (plan.error) return none(plan.error);
  // EVIDENCEFIT (0.10.4): the view height at which this resting view would hold more of what the look found (held
  // controls; the counted set's edge and its first record) than this view can: `left: { need, all }`, whole CSS px
  // (src/pure/resting-view.mjs, restingNeed). Absent when no taller view holds more. The runtime reads it to grow the
  // window for the finish's evidence (src/pure/window-grow.spec.md, mode all): a judge or a person sees what an answer
  // rests on only if it stands in the last view.
  // (Review EF3: a need above three of this view is never said: no window grows past three base screens, so nothing
  // is read or attached to find that out. A window already grown is asked by the runtime with its own cap.)
  const taller = restingNeed({ ...restInput, limit: height * WINDOW_GROW_SCREENS });
  // (`aim`: the point this look's own turn works at, for the way back of a growth that gains nothing.)
  const turnAim = values.length > 0 ? view?.evidence?.aim : null;
  const left = Number.isFinite(taller?.need) ? { left: { need: taller.need, all: taller.all,
    ...(Number.isFinite(turnAim?.x) && Number.isFinite(turnAim?.y) ? { aim: { x: turnAim.x, y: turnAim.y } } : {}) } } : {};
  const said = { held: plan.held, sort: plan.sort, qualifier: plan.qualifier, head: plan.head, whole: plan.whole, ...(edgeWords ? { edge: plan.edge === true } : {}),
    ...(plan.tied !== undefined ? { tied: plan.tied === true } : {}), ...(lineFound.length > 0 ? { line: plan.line ?? 0 } : {}), ...left };
  // (Review EF2: asked again at a grown size with `above`, what the view held before the growth in the rule's own
  // precedence [sort, held, qualifier, edge, head, line] (CONDLINE: the line last): a plan that holds no more than that
  // turns NOTHING, so the caller can return the window to its size with the page where the first look left it.)
  if (Array.isArray(asked.above) && asked.above.length === 6 && asked.above.every(value => Number.isSafeInteger(value) && value >= 0)) {
    const now = [plan.sort, plan.held, plan.qualifier, (plan.edge === true ? 1 : 0) + (plan.tied === true ? 1 : 0), plan.head ? 1 : 0, plan.line].map(value => Number(value) || 0);
    let more = false;
    for (let index = 0; index < 6; index += 1) if (now[index] !== asked.above[index]) { more = now[index] > asked.above[index]; break; }
    if (!more) return none('no more than before', said);
  }
  // (Review LF1: `measure`: the growth step's own look. It turns NOTHING: it says what the view holds standing still
  // (the rule asked with no room to turn) and, in `left`, the height at which a view would hold more. The page stays
  // exactly where the resting view left it unless a growth is then made.)
  if (asked.measure === true) {
    const still = restingView({ ...restInput, scrollTop: 0, scrollMax: 0 });
    return none('measured', { held: still.held ?? 0, sort: still.sort ?? 0, qualifier: still.qualifier ?? 0, head: still.head === true, whole: still.whole === true,
      ...(edgeWords ? { edge: still.edge === true } : {}), ...(still.tied !== undefined ? { tied: still.tied === true } : {}),
      ...(lineFound.length > 0 ? { line: still.line ?? 0 } : {}), ...left });
  }
  if (plan.rule !== 'held') return none(plan.why, said);
  const aim = values.length > 0 ? view.evidence.aim : { x: 600, y: Math.max(1, Math.round((height ?? 600) / 2)) };
  if (!aim || stop()) return none('no time');
  const before = answerOf(look)[0].top;
  await wheelBy(page, aim, plan.delta, stop);
  // Where the page stands once it holds still: two agreeing reads, at most four.
  let after = null;
  for (let again = 0; again < 4 && !stop(); again += 1) {
    await pause(again === 0 ? 150 : 120);
    const next = await read();
    if (next === null) break;
    const same = after !== null && answerOf(after)[0]?.top === answerOf(next)[0]?.top;
    after = next;
    if (same) break;
  }
  const nowTop = answerOf(after)[0]?.top;
  const went = Number.isFinite(nowTop) ? before - nowTop : plan.delta;
  const nowIn = after !== null && allShown(after) && (values.length > 0 || answerOf(after).every(box => box.top >= 0 && box.bottom <= height));
  if (!nowIn) {
    // The turn cost a value (a bar that came in, a layout that moved): turned back as far as it went.
    if (Math.abs(went) >= 2 && !stop()) {
      await wheelBy(page, aim, -went, stop);
      await pause(150);
      const back = await read();
      const backTop = answerOf(back)[0]?.top;
      return frozen({ rested: 'back', why: 'a value left the view', held: 0, sort: 0, qualifier: 0, head: false, whole: false,
        scrolled: Number.isFinite(backTop) ? Math.round(before - backTop) : 0 });
    }
    return frozen({ rested: 'back', why: 'a value left the view', held: 0, sort: 0, qualifier: 0, head: false, whole: false, scrolled: Math.round(went) });
  }
  return frozen({ rested: 'held', ...said, scrolled: Math.round(went) });
}

// C4.3: where the task's qualifier stands in the page's structure (a heading, a tab, a table header or caption, the
// navigation's current item). A look only: nothing turns. Answers { places: [{ kind, text, top, bottom }] }.
async function showEvidenceQualifier(page, input, options) {
  const word = `${input.qualifier?.word ?? ''}`.normalize('NFKC').replace(/\s+/gu, ' ').trim();
  if (!word || word.length > 60) fail('page_overlay_input_invalid', 'qualifier takes one word');
  if (typeof options.readDocument !== 'function') fail('page_overlay_reader_unavailable', 'no isolated reader');
  const deadlineAtMs = deadlineOf(input, 1_000);
  const read = await within(Promise.resolve().then(() => options.readDocument(overlaysInDocument, { qualifierOnly: word }, deadlineAtMs)),
    Math.max(1, Math.min(1_000, deadlineAtMs - Date.now())), null);
  return frozen({ places: Array.isArray(read?.places) ? read.places.slice(0, 3) : [] });
}

// The look an op last showed evidence with is noted on that op (Node side
// only; a probe or a closest-words lookup is not such a look): a finish words
// its ad-wall receipt from it.
export async function showEvidence(page, input = {}, options = {}) {
  // A1 (FINISHCARD): the owner's wrapper asked, on this op, that the looks its finish is judged by (never a probe, a closest
  // lookup, a rest or a qualifier look) also read each shown value's card.
  if (input.card !== true && input.probe !== true && input.closest === undefined && input.rest === undefined && input.qualifier === undefined
    && input.refs === undefined && evidenceCardsAsked(currentOp())) input = { ...input, card: true };
  // FINISHNEXT31 operation: retain the FINAL read of each asked part.
  // A retry may replace its own proof; a different word/ref cannot do so.
  // Probes and closest lookups never supply the evidence finish judged.
  // (FINISHVIEW a: the rest look after a finish has answered is no look the finish judged: like a probe, never noted.)
  const evidence = input.probe === true || input.closest !== undefined || input.rest !== undefined || input.qualifier !== undefined ? null
    : currentOp()?.[Symbol.for('apc.finishEvidence')];
  if (evidence) evidence.pending++;
  let look;
  try {
    look = await showEvidenceLook(page, input, options);
    return input.probe === true || input.closest !== undefined || input.rest !== undefined || input.qualifier !== undefined ? look : noteEvidenceLook(currentOp(), look);
  } finally {
    if (evidence) {
      // Admission can omit frames without a failed content read. The
      // runtime reports that cut after this call; include its same census.
      let covered = true;
      if (typeof options.frames?.unread === 'function') {
        try { covered = options.frames.unread() === 0; } catch { covered = false; }
      }
      const refs = Array.isArray(input.refs) ? input.refs : typeof input.ref === 'string' ? [input.ref] : null;
      const keys = refs ? refs.map(ref => `ref:${ref}`)
        : (Array.isArray(input.texts) ? input.texts : [input.text])
          .map(word => `text:${`${word ?? ''}`.normalize('NFKC').replace(/\s+/gu, ' ').trim()}`);
      // A scalar look says only shown=true. Retain which full input produced that
      // particular look, so a successful retry of different words cannot certify it.
      evidence.lastRead = { look, keys };
      const parts = new Map(look?.[EVIDENCE_PARTS] ?? []);
      for (const key of keys) evidence.parts.set(key, covered && (parts.has(key) ? parts.get(key)
        : completeEvidencePart(look) && look?.found === true));
      evidence.pending--;
    }
  }
  // FINISHNEXT31 operation end.
}
// COUNTEDWHOLE: the ask for the tied rows (the words of the record before the set's Nth, how many records are tied), or null.
function tiedAskOf(tied) {
  const before = tied !== null && typeof tied === 'object' ? `${tied.before ?? ''}`.normalize('NFKC').replace(/\s+/gu, ' ').trim() : '';
  return before && before.length <= 200 && Number.isSafeInteger(tied.rows) && tied.rows >= 1 && tied.rows <= 400 ? { before, rows: tied.rows } : null;
}
// COUNTEDWHOLE: what the last look holds of the tied rows: how many were measured (`rows`) and how many stand whole between
// the bars, in one run from the first of them that does (`whole`, from index `from`). Null when the look measured none.
function tiedShown(look) {
  const place = tiedTurn(look);
  if (place === null) return null;
  const standing = place.standing;
  let whole = 0;
  while (whole < standing.length && standing[whole] === standing[0] + whole) whole += 1;
  return { rows: place.of, whole, from: standing.length > 0 ? standing[0] : 0 };
}
async function showEvidenceLook(page, input, options) {
  // FINISHNEXT31 aggregate: early returns have no complete evidence.
  let evidenceParts = [];
  const frozen = value => freezeEvidenceParts(value, evidenceParts);
  // FINISHNEXT31 aggregate end.
  if (input.rest !== undefined) return showEvidenceRest(page, input, options);
  if (input.qualifier !== undefined) return showEvidenceQualifier(page, input, options);
  if (input.refs !== undefined) return showEvidenceRefs(page, input, options);
  if (input.texts !== undefined) return showEvidenceTexts(page, input, options);
  if (input.closest !== undefined) return closestEvidenceTexts(page, input, options);
  const deadlineAtMs = deadlineOf(input, 15_000);
  if (typeof options.readDocument !== 'function') fail('page_overlay_reader_unavailable', 'no isolated reader');
  const words = `${input.text ?? ''}`.normalize('NFKC').replace(/\s+/gu, ' ').trim();
  if (words.length === 0 || words.length > 200) fail('page_overlay_input_invalid', 'text is required and bounded');
  const ref = typeof input.ref === 'string' && input.ref.length > 0 ? input.ref : null;
  // Finish telemetry is a conservative per-finish maximum: an early slow
  // member recovery remains visible even if the final WeakRef check is fast.
  let refMs = null;
  const observeRefMs = receipt => {
    if (Number.isFinite(receipt?.refMs)) refMs = Math.max(refMs ?? 0, receipt.refMs);
    return receipt;
  };
  // (FINISHVIEW b: a one-value finish's neighbour from the record the run read it from: FINISHPLACE's record rule.)
  const placeNear = input.place === true && Array.isArray(input.near) && input.near.some(near => typeof near === 'string' && near.trim())
    ? { place: true, near: input.near.slice(0, 2).map(near => (typeof near === 'string' && near.trim() ? near.slice(0, 200) : null)) } : {};
  // (COUNTEDWHOLE: with `align: 'bottom'` and `tied` [the words of the record before the counted set's Nth, how many
  // records are tied], each look measures the tied records' rows too: the set's edge is placed whole.)
  const tiedAsk = tiedAskOf(input.align === 'bottom' ? input.tied : null);
  // (EVIDENCESPAN: words that stand on a part of the value, with the rest of it.)
  const also = ref === null ? alsoOf([input.also], 1)?.[0] ?? null : null;
  const read = async (extra = {}) => observeRefMs(await within(options.readDocument(overlaysInDocument, { words, ...(ref ? { ref } : {}), ...placeNear,
    ...(also !== null ? { also } : {}),
    ...(tiedAsk ? { tied: tiedAsk } : {}), ...extra }, deadlineAtMs),
    Math.max(1, Math.min(4_000, deadlineAtMs - Date.now())), null));
  const stop = () => ended(input);
  // A look once the page holds still after a turn (a smooth scroll, a
  // header that shrinks): two looks that agree, bounded; light ones. After a
  // turn across, they agree on where the words stand across too (a smooth
  // turn across read while still moving is turned again).
  const settledWith = async (reader, across = false) => {
    let last = await reader({ light: true });
    for (let again = 0; again < 6 && last !== null && Date.now() < deadlineAtMs - 600 && !stop(); again += 1) {
      await pause(120);
      const next = await reader({ light: true });
      if (next === null) break;
      const same = next.evidence?.top === last.evidence?.top && next.evidence?.covered === last.evidence?.covered
        && (!across || next.evidence?.left === last.evidence?.left);
      last = next;
      if (same) break;
    }
    return last;
  };
  let look = await read();
  // (Whether the words stood in view when this look began: the owner's placement of a counted set's edge asks.)
  const startedInView = look?.evidence?.found === true && look.evidence.inView === true;
  if (look === null) return frozen({ found: false, shown: false, unknown: true,
    ...(ref ? { refLost: 'ref_lost' } : {}) });
  // A ref belongs to one isolated document.  Its absence in the top document
  // may still be a frame's ref, but it may never trigger the old text-only
  // frame search (which could frame a duplicate in another member).
  if (look.evidence?.found !== true && options.frames) return showEvidenceInFrames(page, words, input, options, deadlineAtMs, look);
  if (look.refLost === 'ref_lost') return frozen({ found: false, shown: false, refLost: 'ref_lost',
    ...(refMs !== null ? { refMs } : {}) });
  let scrolled = 0;
  let stuck = 0;
  const movedPast = [];
  const align = input.align === 'bottom' ? { bottom: true } : input.align === 'top' ? { top: true, span: Number.isFinite(input.span) && input.span > 0 ? input.span : 0,
    titleOffset: Number.isFinite(input.titleOffset) && input.titleOffset >= 0 ? input.titleOffset : 0 } : null;
  for (let turn = 0; turn < 14 && Date.now() < deadlineAtMs - 1_000 && !stop(); turn += 1) {
    // (Past the side of a holder that turns sideways, a wide table's wrapper:
    // the least turn across brings them in, as for several values —
    // ACROSSTURN, 17 Oct 2026; this path took only turns down or up.)
    const step = stepToward(look, movedPast, align, true);
    const across = Number.isFinite(step?.deltaX) && Math.abs(step.deltaX) >= 2 ? step.deltaX : 0;
    const down = Number.isFinite(step?.delta) && Math.abs(step.delta) >= 2 ? step.delta : 0;
    if (step === null || !step.aim || (down === 0 && across === 0)) break;
    const before = look.evidence.top, beforeLeft = look.evidence.left;
    await wheelBy(page, step.aim, down, stop, across);
    const next = await settledWith(read, across !== 0);
    if (next === null) break;
    look = next;
    const moved = look.evidence?.found ? before - look.evidence.top : 0;
    const movedAcross = look.evidence?.found && Number.isFinite(beforeLeft) ? beforeLeft - look.evidence.left : 0;
    scrolled += Math.round(moved);
    // (A turn down or up is stuck as it always was; one across, when the words moved neither way.)
    if (Math.abs(moved) < 2 && (across === 0 || Math.abs(movedAcross) < 2)) {
      stuck += 1;
      if (stuck >= 2) break;
    } else stuck = 0;
  }
  // The last look whole: what covers the words and how it closes, and (asked)
  // the screen. (An op that ended reads the page no more: unknown.)
  if (stop()) return frozen({ found: look.evidence?.found === true, shown: false, unknown: true, scrolled });
  const final = await read({ ...(input.screen === true ? { screen: true, row: true } : {}), ...(input.card === true ? { card: true } : {}),
    ...(Number.isSafeInteger(input.limit) ? { limit: input.limit } : {}) });
  if (final === null) return frozen({ found: ref ? false : look.evidence?.found === true, shown: false, unknown: true, scrolled,
    ...(ref ? { refLost: 'ref_lost' } : {}), ...(refMs !== null ? { refMs } : {}) });
  const evidence = final.evidence ?? { found: false };
  if (final.refLost === 'ref_lost') return frozen({ found: false, shown: false, refLost: 'ref_lost', scrolled,
    ...(refMs !== null ? { refMs } : {}) });
  // FINISHNEXT31 aggregate: use the raw explicit flag, before public coercion.
  // As for list entries, a scalar whose own line contradicts it cannot vouch for a finish.
  evidenceParts = ref === null && !finishLineAgrees(words, evidence.line) ? [] : [final];
  // FINISHNEXT31 aggregate end.
  const shown = evidence.found === true && evidence.inView === true && evidence.covered !== true;
  // (A1: the shown words' card, kept on the op for the owner's FINISHCARD wrapper: never on a reply.)
  if (input.card === true) noteEvidenceCards(currentOp(), shown && evidence.card ? [{ value: words, ...evidence.card }] : []);
  return frozen({
    found: evidence.found === true, shown, ...(evidence.found ? { inView: evidence.inView === true, covered: evidence.covered === true } : {}),
    ...(input.reportStart === true ? { startedInView } : {}),
    // (Review F2: inside an inner scroller the rows are not measured against its clip: no tied rows are said.)
    ...(tiedAsk ? { tied: evidence.scroller?.inner === true ? null : tiedShown(final) } : {}),
    ...(evidence.coveredBy ? { coveredBy: evidence.coveredBy } : {}), ...(evidence.clipped ? { clipped: evidence.clipped, ...(evidence.reader ? { reader: true } : {}) } : {}),
    ...(evidence.hidden ? { hidden: true } : {}), ...(evidence.truncated ? { truncated: true } : {}),
    ...(evidence.line ? { line: evidence.line } : {}), scrolled,
    ...(typeof final.screen === 'string' ? { screen: final.screen } : {}),
    ...(refMs !== null ? { refMs } : {}),
    complete: final.complete !== false,
    overlays: final.overlays ?? [], ...(final.adBlock ? { adBlock: final.adBlock } : {}),
    // (The row the words sit in, in a holder that turns sideways, as the last look read it: CELLSACROSS.)
    ...(shown && evidence.row ? { rowsAcross: [{ value: words, ...evidence.row }] } : {}),
  });
}

// Words only in a frame: each shown frame read in its own isolated world
// until one holds them; then turned toward them — inside the frame by the
// wheel over its shown part, and the page itself when the words lie outside
// its view — and seen only when every line of them, carried into the page's
// view, lies inside what the frame's holders show, and the page puts nothing
// over them. A frame the reader cannot read is said, never read otherwise.
async function showEvidenceInFrames(page, words, input, options, deadlineAtMs, topLook = null) {
  // FINISHNEXT31 aggregate: early returns have no complete evidence.
  let evidenceParts = [];
  const frozen = value => freezeEvidenceParts(value, evidenceParts);
  // FINISHNEXT31 aggregate end.
  // FINISHNEXT31 aggregate: keep each bounded frame/page result, including null
  // on timeout, before the frame-check projection drops its completeness.
  const frameParts = [topLook];
  const within = (...args) => withinEvidenceParts(frameParts, ...args);
  // FINISHNEXT31 aggregate end.
  const frames = options.frames;
  const topRead = extra => within(options.readDocument(overlaysInDocument, extra, deadlineAtMs),
    Math.max(1, Math.min(4_000, deadlineAtMs - Date.now())), null);
  const unread = [];
  const ref = typeof input.ref === 'string' && input.ref.length > 0 ? input.ref : null;
  let lost = null;
  let handle = null;
  let look = null;
  let refMs = Number.isFinite(topLook?.refMs) ? topLook.refMs : null;
  const observeRefMs = receipt => {
    if (Number.isFinite(receipt?.refMs)) refMs = Math.max(refMs ?? 0, receipt.refMs);
    return receipt;
  };
  const stop = () => ended(input);
  for (const each of (await frames.list().catch(() => [])).slice(0, 16)) {
    if (Date.now() > deadlineAtMs - 1_500 || stop()) break;
    let seen = null;
    try {
      seen = observeRefMs(await within(Promise.resolve().then(() => frames.read(each, overlaysInDocument, { words, ...(ref ? { ref } : {}) })), Math.max(1, Math.min(3_000, deadlineAtMs - Date.now())), null));
    } catch { seen = null; }
    if (seen === null) { unread.push(frames.label(each)); continue; }
    if (seen.refLost === 'ref_lost') lost = seen;
    if (seen.evidence?.found === true) { handle = each; look = seen; break; }
  }
  const lostRef = lost ?? (topLook?.refLost === 'ref_lost' ? topLook : null);
  if (handle === null) return frozen({ found: false, shown: false,
    ...(ref ? { refLost: 'ref_lost', ...(lostRef ? {} : { unknown: true }), ...(refMs !== null ? { refMs } : {}) } : {}),
    ...(unread.length > 0 ? { unreadFrames: unread.slice(0, 6) } : {}),
    // (FINISHPREFIX36: no frame shows the words; the page's own cut-short verdict stands.)
    ...(!ref && topLook?.evidence?.truncated === true ? { truncated: true } : {}) });
  const frame = frames.label(handle);
  const readFrame = async (extra = {}) => observeRefMs(await within(Promise.resolve().then(() => frames.read(handle, overlaysInDocument, { words, ...(ref ? { ref } : {}), ...extra })),
    Math.max(1, Math.min(3_000, deadlineAtMs - Date.now())), null));
  const movedPast = [];
  let map = null;
  let why = null;
  let stuck = 0;
  for (let turn = 0; turn < 14 && Date.now() < deadlineAtMs - 1_200 && !stop(); turn += 1) {
    map = await frames.map(handle).catch(() => null);
    if (map === null) { why = 'the frame is not shown whole (hidden, or turned unevenly)'; break; }
    const top = await topRead({ aim: true });
    if (top === null) { why = 'the page could not be looked at'; break; }
    const view = { left: 0, top: 0, right: top.view.width, bottom: top.view.height };
    const shownPart = map.clip;
    const frameShows = shownPart.right - shownPart.left >= 24 && shownPart.bottom - shownPart.top >= 24;
    const evidence = look.evidence;
    let aim = null;
    let delta = null;
    if (!frameShows) {
      // The frame itself into the page's view first.
      aim = top.pageAim;
      delta = map.y0 - top.view.height * 0.15;
    } else {
      const inner = stepToward(look, movedPast);
      if (inner !== null && inner.aim) {
        // Inside the frame, by the wheel over the frame's shown part.
        const at = toPage(map, inner.aim);
        if (at.x >= shownPart.left && at.x <= shownPart.right && at.y >= shownPart.top && at.y <= shownPart.bottom) {
          aim = at;
          delta = inner.delta * map.scaleY;
        } else if (at.x >= shownPart.left && at.x <= shownPart.right) {
          // That part of the frame out of the page's view: the page turned first.
          aim = top.pageAim;
          delta = at.y - top.view.height * 0.4;
        }
      }
      if (aim === null && evidence.inView && !evidence.covered) {
        // In the frame's view: the page turned so every line of them is in
        // what the frame's holders show.
        const lines = (evidence.rects ?? []).map(rect => rectToPage(map, rect));
        const inShown = lines.length > 0 && lines.every(rect => insideRect(shownPart, rect) && insideRect(view, rect));
        if (inShown) break;
        const first = lines[0];
        if (first && (first.top < 0 || first.bottom > top.view.height)) {
          aim = top.pageAim;
          delta = first.top - top.view.height * 0.3;
        } else { why = 'the words lie outside what the frame shows (cut by its holder)'; break; }
      }
    }
    if (!aim || !Number.isFinite(delta) || Math.abs(delta) < 2) break;
    const before = `${map.y0}:${look.evidence?.top}`;
    await wheelBy(page, aim, delta, stop);
    await pause(150);
    const next = await readFrame();
    if (next === null) { why = 'the frame could not be read again'; break; }
    look = next;
    const nextMap = await frames.map(handle).catch(() => null);
    if (`${nextMap?.y0}:${look.evidence?.top}` === before) {
      stuck += 1;
      if (stuck >= 2) break;
    } else stuck = 0;
  }
  // The last look: the frame's whole, the page over it at every line's points.
  // (An op that ended reads the page no more: unknown.)
  if (stop()) return frozen({ found: true, frame, shown: false, unknown: true });
  const final = await readFrame({ ...(input.screen === true ? { screen: true } : {}) });
  if (final === null) return frozen({ found: false, frame, shown: false, unknown: true,
    ...(ref ? { refLost: 'ref_lost' } : {}), ...(refMs !== null ? { refMs } : {}) });
  map = await frames.map(handle).catch(() => null);
  const evidence = final.evidence ?? { found: false };
  if (final.refLost === 'ref_lost') return frozen({ found: false, frame, shown: false, refLost: 'ref_lost',
    ...(refMs !== null ? { refMs } : {}) });
  const lines = map === null ? [] : (evidence.rects ?? []).map(rect => rectToPage(map, rect));
  const topNow = map === null ? null : await topRead({});
  const view = topNow === null ? null : { left: 0, top: 0, right: topNow.view.width, bottom: topNow.view.height };
  const inShown = map !== null && view !== null && lines.length > 0 && lines.every(rect => insideRect(map.clip, rect) && insideRect(view, rect));
  const points = lines.flatMap(rect => {
    const middle = (rect.top + rect.bottom) / 2;
    return [[(rect.left + rect.right) / 2, middle], ...(rect.right - rect.left > 40 ? [[rect.left + 6, middle], [rect.right - 6, middle]] : [])];
  });
  const over = inShown ? (await topRead({ frameCheck: { points, rects: lines.slice(0, 12) } }))?.frameCheck ?? null : null;
  // FINISHNEXT31 aggregate: the final frame words, page geometry and raw
  // coverage read decide; earlier retries do not poison those final parts.
  evidenceParts = unread.length === 0 && !stop() && (ref !== null || finishLineAgrees(words, evidence.line))
    ? [final, topNow, inShown ? frameParts.at(-1) : null] : [];
  // FINISHNEXT31 aggregate end.
  const pageCovers = over === null ? inShown : over.covered === true;
  if (over?.cut === true) why = 'the words lie outside what the frame shows (cut by its holder)';
  const shown = evidence.found === true && evidence.inView === true && evidence.covered !== true && inShown && over !== null && !pageCovers
    && over.cut !== true;
  return frozen({
    found: evidence.found === true, frame, shown, inView: evidence.inView === true && inShown,
    covered: evidence.covered === true || (inShown && pageCovers),
    ...(evidence.coveredBy ? { coveredBy: evidence.coveredBy } : over?.coveredBy ? { coveredBy: over.coveredBy } : {}),
    ...(evidence.line ? { line: evidence.line } : {}),
    ...(!shown && why ? { why } : !shown && !inShown && evidence.inView ? { why: 'the words lie outside what the frame shows in the page' } : {}),
    ...(typeof final.screen === 'string' ? { screen: final.screen } : {}),
    ...(refMs !== null ? { refMs } : {}),
    overlays: topNow?.overlays ?? [],
  });
}

/**
 * Whether words shown by another look (find's, read's) are seen: in view,
 * inside every box that clips them, uncovered. `{shown, covered?, unknown?}`
 * — a look that cannot be made is unknown, never shown.
 */
export async function evidenceSeen(readDocument, words, deadlineAtMs = Date.now() + 2_000) {
  if (!Number.isFinite(deadlineAtMs) || deadlineAtMs <= Date.now()) deadlineAtMs = Date.now() + 2_000;
  const look = await within(Promise.resolve().then(() => readDocument(overlaysInDocument, { words: `${words ?? ''}`.slice(0, 200) }, deadlineAtMs)),
    Math.max(1, Math.min(2_000, deadlineAtMs - Date.now())), null);
  const evidence = look?.evidence;
  if (!evidence || typeof evidence !== 'object') return frozen({ shown: false, unknown: true });
  if (evidence.found !== true) return frozen({ shown: false, ...(evidence.hidden ? { hidden: true } : {}) });
  if (evidence.covered === true) {
    return frozen({ shown: false, covered: overlayOffer(evidence.coveredBy) ?? { name: 'an element over the words' } });
  }
  return frozen({ shown: evidence.inView === true, ...(evidence.clipped ? { clipped: evidence.clipped } : {}) });
}
