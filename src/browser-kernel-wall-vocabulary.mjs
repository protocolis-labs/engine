// Wall vocabulary — the ONE definition of "this surface is a bot wall".
//
// Five judges used to carry five private copies of the wall wording: observe's
// two in-page checks, the protected public lane's settled-document read,
// navigate()'s 403 title test and the Firefox lane. They drifted. One of them
// ended its pattern in a doubled backslash — a literal backslash, not a word
// boundary — so it matched none of the walls the others caught, and the lane
// that relied on it handed every wall back as a clean document. A judge that
// disagrees with the others is worse than no judge, because nothing says so.
//
// So wall wording lives here and nowhere else (a drift test enforces it), every
// judge calls classifyWallText or runs probeWallInPage, and every question "is
// this state still a wall?" goes through isWalledState. Generic phrases only:
// no site names, no vendor markers, no selectors.

// Words a wall uses to ANNOUNCE a check, or to DEMAND that the visitor pass one.
// Both mean "walled"; the demand subset also decides the challenge class.
const CHALLENGE_PHRASES = Object.freeze([
  'performing security verification',
  'security verification',
  'checking your browser',
  'bot verification',
  'human verification',
  'one more step',
  'unusual traffic',
  'access (?:is )?restricted until',
  'request a review',
  'verify (?:that )?you are (?:a )?human',
  'confirm you are (?:a )?human',
  'are you a robot',
  'complete the security check',
  'press (?:&|and) hold',
  // Walls render in the visitor's locale; these are the sustained-gesture
  // phrasings a mismatched fingerprint has actually produced.
  'appuyez et maintenez',
  'maintenez (?:le bouton )?(?:pour|et)',
  'mantenga (?:el bot[oó]n )?pulsado',
  'drücken (?:und |die )?(?:halten|taste)',
]);

// Phrases that mark a wall in a TITLE but are too common in ordinary body text
// ("just a moment while we process your payment"). Real walls always pair them
// with a body phrase above, so body judges lose nothing by leaving them out.
const TITLE_ONLY_PHRASES = Object.freeze(['just a moment', 'attention required']);

// A hard block is not a challenge: nothing on the page can be waited out or
// answered. Only a judge that asks "is anything in the way at all?" counts it.
// Hard-block wording as sites phrase it (met live: a network-security block
// served in place of a listing). Short surfaces only, as every wall judge
// requires, so a page that merely quotes these words is not one.
const BLOCK_PHRASES = Object.freeze([
  'access denied',
  'you(?:\'|’)?ve been blocked',
  'you have been blocked',
  'blocked by network security',
  'your (?:ip(?: address)?|request|access|connection) (?:has been|was|is|appears to be) blocked',
  '403 forbidden',
]);

// BLOCKHONEST36 (11 Nov 2026): an access-refusal notice — a site refusing this
// session outright, often naming automated or AI-agent access (met live: a short
// page that said "Access restricted" and that continued access by an
// unauthorized AI agent violates the site's conditions of use). It is a block,
// never a challenge, and it counts only where the caller asks for it
// (classifyWallText's `refusal`), so every other judge reads exactly as before.
// Its wording is broader than the block wording above, so its shape is stricter:
// a short surface (under WALL_TEXT_MAX_CHARS even when the caller lifts maxChars),
// no application form where the caller requires none, no concrete information
// (a clock time, a date, opening hours, a price: INFORMATION; a bare code or
// reference id is none), no route to access offered to the visitor (REMEDY: "you
// can request", "you may apply", "request approval", "apply via", "contact ... to",
// "sign in to", "log in to", "subscribe to"), and TWO signals, read in one pass over the surface's
// sentences (lines, and sentences ended by . ! ?) and their clauses (split at
// , ; :), leaving out quoted words, questions and conditional clauses (if, when,
// whenever, unless, whether, once):
// (1) DOMINANCE: notice sentences — a clause states refusal or block wording, or
// refuses this visit — make up at least REFUSAL_NOTICE_SHARE of the surface's own
// text, in characters. The refusal page met live is two notice sentences: share 1.
// Three quarters leaves room beside a notice of that length for a reference code
// or a site name; an ordinary page has its own sentences and falls below it.
// (2) THIS VISIT REFUSED: a notice clause refuses the visitor, the request or the
// session itself (VISIT_REFUSED: "you have been blocked", "you don't have
// permission", "you are not allowed", "your access/request ... has been
// denied/restricted/blocked", "this request blocked", "... blocked for this
// session"; never "restricted to" a group) or names automation (AI agent,
// automated access/requests/traffic/tools, bot, robot, crawler, scraper) in a
// clause that judges it (JUDGED: unauthorized, violates, prohibited, forbidden,
// not permitted/allowed, blocked, denied). A statement of WHO may have access, or a
// "you" in an invitation or a condition ("you may visit", "you can request",
// "if you are a member"), refuses nothing: a policy, not a refusal. The page met
// live has it: "continued access by an unauthorized AI agent violates ...". The
// cost: a notice with neither signal ("Access restricted" alone, "Access to this
// page has been denied."), one beside a time, a date or a price, or one that
// offers a remedy ("contact support to restore access") is not recognised, and
// the engine treats it as it did before. Generic phrases only: no site names.
const REFUSAL_PHRASES = Object.freeze([
  'access (?:is |has been )?(?:restricted|denied|blocked|forbidden)',
  'access to this (?:page|site|website|resource|content|server) (?:is|has been|was) (?:restricted|denied|blocked|forbidden)',
  'unauthori[sz]ed (?:ai agents?|automated (?:access|agents?|tools?|software|clients?|requests?|traffic|browsing)|bots?|robots?|crawlers?|scrapers?|scraping|crawling)',
  'automated (?:access|requests?|queries|traffic|browsing|scraping)(?: \\S+){0,8}? (?:violates?|violating|(?:is|are) (?:prohibited|not (?:permitted|allowed)))',
]);

// The class discriminator: on a surface already known to be a wall, wording
// that asks the VISITOR to act marks the interactive class.
const DEMAND_PHRASES = Object.freeze([
  'press\\s*(?:&\\s*|and\\s*)?hold',
  'hold\\s+to\\s+(?:continue|verify|confirm)',
  '(?:verify|confirm)\\s+(?:that\\s+)?you(?:\'re|\\s+are)\\s+(?:a\\s+)?human',
  'are\\s+you\\s+a\\s+(?:robot|human)',
  'complete\\s+the\\s+security\\s+check',
  '(?:click|check|select|tick)\\s+(?:the\\s+)?(?:box|checkbox)',
  'i\\s+am\\s+(?:a\\s+)?human',
  'appuyez et maintenez',
  'maintenez (?:le bouton )?(?:pour|et)',
  'mantenga (?:el bot[oó]n )?pulsado',
  'drücken (?:und |die )?(?:halten|taste)',
]);

const alternation = phrases => phrases.map(phrase => phrase.replaceAll(' ', '\\s+')).join('|');

// Regex SOURCES, so an in-page probe can build the same pattern inside the page
// from an argument instead of inlining a private copy.
export const WALL_CHALLENGE_SOURCE = `\\b(?:${alternation(CHALLENGE_PHRASES)})\\b`;
export const WALL_BLOCK_SOURCE = `\\b(?:${alternation(BLOCK_PHRASES)})\\b`;
export const WALL_DEMAND_SOURCE = `\\b(?:${DEMAND_PHRASES.join('|')})\\b`;
export const WALL_REFUSAL_SOURCE = `\\b(?:${alternation(REFUSAL_PHRASES)})\\b`;
export const WALL_PATTERN_FLAGS = 'iu';

const CHALLENGE = new RegExp(WALL_CHALLENGE_SOURCE, WALL_PATTERN_FLAGS);
const TITLE = new RegExp(`\\b(?:${alternation([...CHALLENGE_PHRASES, ...TITLE_ONLY_PHRASES])})\\b`, WALL_PATTERN_FLAGS);
const BLOCK = new RegExp(WALL_BLOCK_SOURCE, WALL_PATTERN_FLAGS);
const DEMAND = new RegExp(WALL_DEMAND_SOURCE, WALL_PATTERN_FLAGS);
const REFUSAL = new RegExp(WALL_REFUSAL_SOURCE, WALL_PATTERN_FLAGS);
export const REFUSAL_NOTICE_SHARE = 0.75;
const QUOTED = /["“”„«»][^"“”„«»]{0,120}["“”„«»]/gu;
const CONDITIONAL = /\b(?:if|when|whenever|unless|whether|once)\b/u;
const VISIT_REFUSED = new RegExp(`\\b(?:${[
  "you(?:'ve| have)? been (?:blocked|denied|restricted(?! to\\b)|banned|refused)",
  "you (?:do not|don't) have (?:permission|access|authori[sz]ation)",
  "you (?:are|'re) not (?:allowed|permitted|authori[sz]ed)",
  '(?:your|this) (?:access|request|session|visit|connection|ip(?: address)?|browser|device)(?: to [^,;:]{1,40}?)? (?:has been|have been|is|was) (?:denied|restricted(?! to\\b)|blocked|refused|forbidden)',
  '(?:blocked|denied|refused|restricted) for (?:you|your (?:access|request|session|ip(?: address)?|connection|browser|device)|this (?:request|session|visit|connection|browser|device))',
].join('|')})\\b`, 'u');
const AUTOMATION = /\b(?:ai agents?|automated (?:access|agents?|tools?|software|clients?|requests?|traffic|browsing|queries|scraping)|bots?|robots?|crawl(?:ers?|ing)|scrap(?:ers?|ing))\b/u;
// An automation term refuses this visit only where its own clause judges or refuses it ("restricted to" a group is a
// policy, never a refusal by itself).
const JUDGED = /\b(?:unauthori[sz]ed|violat(?:es?|ed|ing|ion)|prohibited|forbidden|not (?:permitted|allowed)|blocked|denied)\b/u;
// A route to access offered to the visitor (an invitation or a remedy) makes the page no block page: one short closed list.
const REMEDY = /\b(?:you (?:can|may) (?:request|apply|ask|register|subscribe|sign in|log in)|request (?:approval|access)|apply (?:via|at|for|online|through|here)|contact [^,;.]{1,40}? to|(?:sign|log) in to|subscribe to)\b/u;
const INFORMATION = /\b\d{1,2}:\d{2}\b|\b\d{1,2} ?(?:am|pm)\b|\b\d{4}-\d{2}-\d{2}\b|\b\d{1,2}\/\d{1,2}\/\d{2,4}\b|\b(?:jan|feb|mar|apr|may|jun|jul|aug|sep|oct|nov|dec)[a-z]* \d{1,2}\b|\b\d{1,2} (?:jan|feb|mar|apr|may|jun|jul|aug|sep|oct|nov|dec)[a-z]*\b|\bopening hours\b|\bopen (?:daily|from|between|on weekdays)\b|[$€£¥] ?\d/u;
// The rule's test of a (normalized) surface: no concrete information and no route to access offered, then, in one pass
// over its sentences and their clauses, whether notice sentences dominate it and one of them refuses this visit (or
// judges automated access).
function refusalNotice(surface) {
  if (INFORMATION.test(surface) || REMEDY.test(surface)) return false;
  let total = 0, notice = 0, visit = false;
  for (const raw of surface.split(/\n+|(?<=[.!?])\s+/u)) {
    const sentence = raw.replace(/\s+/gu, ' ').trim();
    if (!sentence) continue;
    total += sentence.length;
    if (sentence.endsWith('?')) continue;
    const clauses = sentence.replace(QUOTED, ' ').split(/[,;:]\s*/u).filter(clause => clause && !CONDITIONAL.test(clause));
    const refused = clauses.some(clause => VISIT_REFUSED.test(clause));
    if (!refused && !clauses.some(clause => REFUSAL.test(clause) || BLOCK.test(clause))) continue;
    notice += sentence.length;
    visit ||= refused || clauses.some(clause => AUTOMATION.test(clause) && JUDGED.test(clause));
  }
  return total > 0 && notice / total >= REFUSAL_NOTICE_SHARE && visit;
}

// A wall is short: a real page that happens to quote wall wording is not.
export const WALL_TEXT_MAX_CHARS = 2_000;

const normalized = text => `${text ?? ''}`.normalize('NFKC').trim().toLowerCase();

/**
 * Classify a surface's visible text.
 *   walled — a challenge the engine's tools address (the bot_challenge state);
 *   kind   — 'challenge', 'block', or null;
 *   demand — the wall asks the visitor to act (interactive class evidence).
 * Structural guards keep near misses out: a wall is short, and a surface with
 * an application form is an application, not a wall. Callers that cannot see
 * the DOM pass requireNoForm:false; callers that must scan a long surface (a
 * second kernel's whole-page read) pass maxChars: Infinity. A caller that asks
 * for `refusal` also gets an access-refusal notice as a block (reason
 * 'refusal_wording'), on a short surface the notice dominates and that refuses
 * this visit only; without it the verdict is exactly what it always was.
 */
export function classifyWallText(text, {
  hasApplicationForm = false, requireNoForm = true,
  maxChars = WALL_TEXT_MAX_CHARS, scanChars = 4_096, refusal = false,
} = {}) {
  const surface = normalized(text);
  const scanned = surface.slice(0, scanChars);
  const shaped = surface.length > 0 && surface.length < maxChars
    && !(requireNoForm && hasApplicationForm === true);
  const challenge = shaped && CHALLENGE.test(scanned);
  const blocked = shaped && !challenge && BLOCK.test(scanned);
  const refused = refusal === true && shaped && !challenge && !blocked
    && surface.length < WALL_TEXT_MAX_CHARS && REFUSAL.test(scanned) && refusalNotice(surface);
  const block = blocked || refused;
  return Object.freeze({
    walled: challenge,
    kind: challenge ? 'challenge' : block ? 'block' : null,
    demand: challenge && DEMAND.test(scanned),
    reason: surface.length === 0 ? 'empty'
      : surface.length >= maxChars ? 'too_long_for_a_wall'
        : requireNoForm && hasApplicationForm === true ? 'application_form_present'
          : challenge ? 'challenge_wording' : blocked ? 'block_wording' : refused ? 'refusal_wording' : 'no_wall_wording',
  });
}

/**
 * BLOCKHONEST36: whether the wall probe's own reading (probeWallInPage's verdict with the text the same read
 * returned) is an access-refusal notice its verdict did not already name. Pure: it judges that text again in Node,
 * with the probe's own guards (a short surface, no application form) and the notice's two signals; nothing more
 * is read from the page.
 */
export function probeRefusal(read) {
  return read !== null && typeof read === 'object' && read.walled !== true && read.kind !== 'challenge' && read.kind !== 'block'
    && read.hasForm !== true && Number.isSafeInteger(read.textLength) && read.textLength < WALL_TEXT_MAX_CHARS
    && classifyWallText(read.text, { refusal: true }).reason === 'refusal_wording';
}

/** Wall wording in a document title (a wall's title is often all it has). */
export function isWallTitle(title) {
  return TITLE.test(normalized(title).slice(0, 512));
}

/** Demand wording on a surface already known to be a wall. */
export function hasDemandWording(text) {
  return DEMAND.test(normalized(text).slice(0, 4_096));
}

/**
 * The only way any code asks whether an observed state is still a wall.
 * "Cleared" means: the surface was walled, and this is now false.
 */
export function isWalledState(state) {
  return state === 'bot_challenge' || state === 'captcha';
}

/**
 * The in-page probe. Self-contained on purpose — it is serialized into the
 * page (page.evaluate(probeWallInPage, wallProbeArgs())) and must not close
 * over anything in this module. Read-only: it reads text and asks whether an
 * application form exists; it never writes, dispatches, or keeps state.
 */
export function probeWallInPage(args) {
  const raw = `${document.body?.innerText ?? ''}`.normalize('NFKC').trim().toLowerCase();
  const scanned = raw.slice(0, args.scanChars);
  const hasForm = document.querySelector('form[action], textarea, input[type="text"]') !== null;
  const shaped = raw.length > 0 && raw.length < args.maxChars && !(args.requireNoForm && hasForm);
  const challenge = shaped && new RegExp(args.challengeSource, args.flags).test(scanned);
  const block = shaped && !challenge && new RegExp(args.blockSource, args.flags).test(scanned);
  return {
    walled: challenge,
    kind: challenge ? 'challenge' : block ? 'block' : null,
    demand: challenge && new RegExp(args.demandSource, args.flags).test(scanned),
    textLength: raw.length,
    hasForm,
  };
}

export function wallProbeArgs({ requireNoForm = true, maxChars = WALL_TEXT_MAX_CHARS, scanChars = 4_096 } = {}) {
  return {
    challengeSource: WALL_CHALLENGE_SOURCE, blockSource: WALL_BLOCK_SOURCE,
    demandSource: WALL_DEMAND_SOURCE, flags: WALL_PATTERN_FLAGS,
    requireNoForm, maxChars: Number.isFinite(maxChars) ? maxChars : Number.MAX_SAFE_INTEGER, scanChars,
  };
}
