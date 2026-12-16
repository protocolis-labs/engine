// ACTFAST36 (10 Nov 2026): the engine's own time per command.
//
// No switch (0.10.0, switch-free): `exact` is the rule. APC_ACTFAST36 is read by nothing; actfastSwitchWords answers
// ['exact'] whatever the environment (its `env` parameter stays: the owner and the runtime pass one).
// (History: one switch, APC_ACTFAST36 = off | exact; main's own wait-cut repair, CUTRULE in 0.9.1, replaced the lane's
// `cut`; `eager` was left out. `eager`'s code below and in the owner and the runtime is unreachable: actfastMode is
// never 'eager'. It is listed for removal after the release.) The values as built:
//   off    main, byte for byte: this module changes no function, sends no request and answers "no" to every rule.
//   exact  class 1: page readers that give the same answer with less work (below). Replies are byte-identical.
//   eager  exact, plus class 2: two waits end when what they wait for has happened, and the miss reply's list of
//          names is read without asking the document for its headings once per control (below). Replies can
//          differ where main would have waited longer or run out of its own time; each rule says how.
//
//   cut    (retired: main's CUTRULE, 0.9.1, is the correction now.)
//
// Nothing here is presented to a site: no gesture, pointer timing, identity, wall, challenge, guard or tunnel code
// is read or changed, and the lane does nothing where the kernel's view is not APC's isolated world (Chromium, the
// default layer). That holds for every value (review 2, N1): a recipe's text is chosen PER READ, by the kernel, at
// its isolated transport and only there; a reader sent any other way (the Firefox kernel, the R3 profile, a
// driver-layer view, a frame) is main's function with main's text, untouched. eager's rules answer "no" there and
// nothing is asked.
//
// What ran is recorded (round 2): the switch's value, which recipes were installed and which readers stayed main's,
// and every question a rule was asked with its answer and reason (actfastStatus, actfastRecordLine; the owner
// writes them to actfast.jsonl in its session folder). Off records nothing.
//
// CLASS 1. A page reader is a function whose text is sent to the page. A recipe rewrites named lines of that text,
// each rewrite a different way to compute the same value on a document that cannot change while the reader runs
// (it is synchronous). A recipe applies only when every one of its anchors is found exactly once; otherwise the
// reader is left as main's, so an edit elsewhere can cost the speed and never the answer.
//
// CLASS 2. Two pure rules, each fed what the kernel already observes about the page:
//   quietMiss   a click by words that found no control stops looking when the page is already quiet, where main's
//               own cut rule allows a cut and main's own "is more coming" says no;
//   drawAnchor  the pause after a loading sign goes counts quiet from a change the kernel saw in the last poll.

export const ACTFAST_MODES = Object.freeze(['off', 'exact', 'eager']);

// The lane's words: `exact`, always. No environment variable is read.
export function actfastSwitchWords(_env) {
  return ['exact'];
}

export function actfastMode(env = globalThis.process?.env) {
  const words = actfastSwitchWords(env);
  return words.includes('eager') ? 'eager' : words.includes('exact') ? 'exact' : 'off';
}

// ---------------------------------------------------------------------------------------------------------------
// Class 1: recipes.

// Whether an element lies in one of a list's members. Main asks every member whether it contains the element
// (members x elements `contains` calls: 2.25 million on a list of 1,500 rows). An element is inside a member exactly
// when the member is the element or one of its ancestors in the same tree, so the element's own ancestors are
// looked up in the set of members instead. `contains` and the parent walk both stop at a shadow root.
//
// Round 2 (review finding 3). A page can name an element `parentNode` (a form or an image on `document`, a field in
// a form), and a walk that read `at.parentNode` would then never end. So the walk takes the platform's own getter
// once and calls it, counts its steps, and where it cannot be sure it is main's question it asks main's question:
//   - a member whose `contains` is not the platform's (a form holding a field named `contains`): main's expression,
//     which throws there as main does;
//   - more than ACTFAST_WALK_LIMIT steps (no real tree is that deep): main's expression.
// The set is rebuilt if the list is another array or another length (it is neither inside the reader today).
export const ACTFAST_WALK_LIMIT = 4_096;
const MEMBER_SET = name => `const ${name} = (() => { let list = null, size = -1, set = null, plain = false;
      const parentOf = Object.getOwnPropertyDescriptor(Node.prototype, 'parentNode').get, contains = Node.prototype.contains;
      return element => {
      const members = chosen.members;
      if (members !== list || members.length !== size) {
        list = members; size = members.length; set = new Set(members);
        plain = members.every(member => member.contains === contains);
      }
      if (plain) {
        let at = element;
        for (let steps = 0; at && steps < ${ACTFAST_WALK_LIMIT}; steps += 1) { if (set.has(at)) return true; at = parentOf.call(at); }
        if (!at) return false;
      }
      return chosen.members.some(member => member.contains(element));
    }; })();`;

// Each recipe names the first value of the switch that uses it.
const RECIPES = Object.freeze({
  // extract's reader, which describe also uses to say a page's list in one line.
  extractInDocument: Object.freeze({ from: 'exact', steps: Object.freeze([
    ['    const last = chosen.members[chosen.members.length - 1];\n',
      `    const last = chosen.members[chosen.members.length - 1];\n    ${MEMBER_SET('actfastInMembers')}\n`],
    ['const after = element => !chosen.members.some(member => member.contains(element)) && element.closest(CAROUSEL) === null',
      'const after = element => !actfastInMembers(element) && element.closest(CAROUSEL) === null'],
    ['if (chosen.members.some(member => member.contains(element)) || element.closest(CAROUSEL) !== null || !seen(element)) continue;',
      'if (actfastInMembers(element) || element.closest(CAROUSEL) !== null || !seen(element)) continue;'],
    ['if (!seen(element) || element.closest(CAROUSEL) !== null || chosen.members.some(member => member.contains(element))',
      'if (!seen(element) || element.closest(CAROUSEL) !== null || actfastInMembers(element)'],
    ['    const inMember = element => chosen.members.some(member => member.contains(element));\n',
      `    ${MEMBER_SET('inMember')}\n`],
  ]) }),
  // The names a miss lists (K36). For each control it asks which heading stands above it, and each time asks the
  // document for all its headings again (0.65 ms a time on 3,000 rows: 263 ms of the reader's 300). The list is the
  // same within one read, so it is kept. CLASS 2, eager only: the reader stops at its own 300 ms and at 400
  // controls, so on a page where main ran out of time this one reads further and the reply names more controls
  // (main's are its first ones, in the same order). Where main finished in time the reply is the same bytes.
  phraseMissInDocument: Object.freeze({ from: 'eager', steps: Object.freeze([
    ['  const began = performance.now();\n  const underOf = ',
      '  const began = performance.now();\n  const actfastHeadings = new Map();\n  const underOf = '],
    ['const headings = [...doc.querySelectorAll(\'h1, h2, h3, h4, h5, h6, [role~="heading"]\')].slice(0, 2_000);',
      'const headings = actfastHeadings.get(doc) ?? actfastHeadings.set(doc, [...doc.querySelectorAll(\'h1, h2, h3, h4, h5, h6, [role~="heading"]\')].slice(0, 2_000)).get(doc);'],
  ]) }),
});

export const ACTFAST_RECIPE_NAMES = Object.freeze(Object.keys(RECIPES));

/**
 * A reader's text with its recipe applied, or null when the recipe is not for this value of the switch or does not
 * apply whole (the reader stays main's).
 */
export function actfastText(name, text, { mode = 'eager' } = {}) {
  const recipe = RECIPES[name];
  if (!recipe || typeof text !== 'string' || mode === 'off' || (recipe.from === 'eager' && mode !== 'eager')) return null;
  const { steps } = recipe;
  let out = text;
  for (const [before, after] of steps) {
    const at = out.indexOf(before);
    if (at < 0 || out.indexOf(before, at + before.length) >= 0) return null;
    out = out.slice(0, at) + after + out.slice(at + before.length);
  }
  return out === text ? null : out;
}

const mainText = fn => Function.prototype.toString.call(fn);
let recorder = null;
const noted = new Set(), waiting = [];
// reader function -> { name, main, recipe }: the readers whose recipe applies, for the kernel's isolated transport.
const installed = new Map();
// What the last install did, for the record: each reader named 'recipe' (its recipe's text is what a page gets where
// the kernel sends it into APC's isolated world; anywhere else it gets main's), 'main' (the recipe did not apply
// whole: an anchor moved; a page gets main's reader everywhere) or 'not_for_this_value'.
let lastInstall = Object.freeze({ mode: 'off', readers: Object.freeze({}) });

/** The switch's value and what each reader is, as the last install left them. */
export function actfastStatus() { return lastInstall; }

/**
 * Make named page readers' recipes known to the kernel's isolated transport (actfastIsolatedText). The reader
 * functions are not touched in any way: their text, read by anyone, is main's. Off: nothing is kept and [] is
 * returned. Returns the names whose recipe applied.
 */
export function installActfast(readers, { env = globalThis.process?.env } = {}) {
  const mode = actfastMode(env);
  if (mode === 'off' || !readers || typeof readers !== 'object') return [];
  const names = [], said = {};
  for (const [name, fn] of Object.entries(readers)) {
    if (typeof fn !== 'function') continue;
    const recipe = RECIPES[name];
    const main = mainText(fn);
    const text = actfastText(name, main, { mode });
    if (recipe) said[name] = text !== null ? 'recipe' : recipe.from === 'eager' && mode !== 'eager' ? 'not_for_this_value' : 'main';
    if (text === null) { installed.delete(fn); continue; }
    installed.set(fn, { name, main, recipe: text });
    names.push(name);
  }
  lastInstall = Object.freeze({ mode, readers: Object.freeze(said) });
  return names;
}

/** Undo installActfast for these readers (tests). */
export function uninstallActfast(readers) {
  for (const fn of Object.values(readers ?? {})) {
    const entry = installed.get(fn);
    if (!entry) continue;
    installed.delete(fn);
    for (const key of [...noted]) if (key.startsWith(`${entry.name}|`)) noted.delete(key);
  }
}

// What was sent, said once per reader and kind (review 2, N1): { event: 'reader', reader, sent: 'recipe' | 'main',
// why }. Kept until the owner gives its record writer (actfastRecorder), then written as they happen.
const note = (reader, sent, why = null) => {
  const key = `${reader}|${sent}|${why ?? ''}`;
  if (noted.has(key)) return;
  noted.add(key);
  const event = { event: 'reader', reader, sent, ...(why ? { why } : {}) };
  if (recorder !== null) { try { recorder(event); } catch { /* a record that cannot be written changes nothing */ } }
  else if (waiting.length < 16) waiting.push(event);
};

/** The owner's record writer, for what the kernel's transports report. */
export function actfastRecorder(record) {
  recorder = typeof record === 'function' ? record : null;
  if (recorder === null) return;
  for (const event of waiting.splice(0)) { try { recorder(event); } catch { /* as above */ } }
}

/**
 * The kernel's isolated transport asks, for the text it is about to send: the recipe's text when that text is
 * exactly a reader's main text AND the kernel says its view is APC's isolated world; in every other case the text
 * it was given, unchanged. `isolated` is the kernel's own test (#viewIsolated), asked for this read.
 */
export function actfastIsolatedText(declaration, isolated) {
  if (installed.size === 0 || typeof declaration !== 'string') return declaration;
  for (const entry of installed.values()) {
    if (declaration.length !== entry.main.length || declaration !== entry.main) continue;
    if (isolated === true) { note(entry.name, 'recipe'); return entry.recipe; }
    note(entry.name, 'main', 'not_isolated');
    return declaration;
  }
  return declaration;
}

/** The kernel says a reader went to the page by the driver's own evaluate (not the isolated transport): main's text. */
export function actfastSentMain(fn, why = 'not_isolated') {
  const entry = installed.get(fn);
  if (entry) note(entry.name, 'main', why);
}

// ---------------------------------------------------------------------------------------------------------------
// Class 2: rules. Pure: plain values in, a verdict out; the owner looks at the page and keeps the time.

// How long the page must have gone without any change for a miss to be the answer. Main's own figure ("one that has
// held still for half a second with no sign of work shows what it will show"): main measures it after its first
// look, with two more looks; this measures it up to the first look, from the kernel's change record.
export const QUIET_MISS_MS = 500;
// The least of main's pause that must be left for main's cut question to be begun (it takes a few milliseconds on a
// page that answers; with less than this left it is not asked, and the miss is looked at again as on main).
export const QUIET_CUT_ROOM_MS = 60;
// The pause main gives what replaces a loading sign, and how often main looks for the sign.
export const DRAW_QUIET_MS = 300;
export const DRAW_POLL_MS = 250;

const whole = value => Number.isSafeInteger(value) && value >= 0;

/**
 * quietMiss: a click by words found no control. Stop looking now?
 *   look       the kernel's look at the page's own document: { read, complete, busy, mutatedAtMs, atMs, requests }
 *              (runtime.quietLook). `read: 'read'` only when both of its reads answered, and only where the view is
 *              APC's isolated world. `mutatedAtMs` is the document's last change of any kind as the kernel's change
 *              record has it; a record begun a moment ago says "changed a moment ago", so time the kernel did not
 *              watch is never counted as quiet.
 *   result     the miss, as the look answered it.
 *   navigating a navigation of the main document is pending.
 *   moreComing main's own answer to "is more coming" (the owner's closure: every visible frame's signs, a disabled
 *              match). Anything but false keeps looking.
 *   cut        main's own cut rule for this document (runtime.quietCut: #cutEligible from the document's start:
 *              Chromium, every channel watched since the document began, no socket, stream, service worker or
 *              worker). Anything but true keeps looking: where main would refuse to cut a wait, so does this.
 * Stops only when every one of these holds, asked in this order (the cheap ones first; the last two only of a page
 * that every earlier one calls quiet):
 *   the miss is plain (no control at all says the words, none is disabled, every frame was read, the look was not
 *   cut short and refused nothing: no `refused`, no `reason`); no navigation is pending; the document has loaded;
 *   nothing in it says it is at work (no loading line, bar with no value, spinner, busy region, endless
 *   animation); no request is out; the kernel has watched the document's changes for at least QUIET_MISS_MS and
 *   saw none in that time; main says no more is coming; main's cut rule allows a cut.
 */
const plainMiss = result => (!result || result.activated === true || result.matched !== 0 ? 'not_a_miss'
  : result.disabled === true || result.disabledMatch === true ? 'disabled_match'
    : (result.framesUnread ?? 0) > 0 || result.cut !== undefined || result.truncated === true ? 'look_incomplete'
      : result.refused !== undefined || result.reason !== undefined ? 'look_refused' : null);

// The page's own facts: quiet for how long, or why not.
function quietFacts({ look, result, navigating = false } = {}) {
  const no = why => ({ quiet: false, why });
  const refused = plainMiss(result);
  if (refused !== null) return no(refused);
  if (navigating === true) return no('navigating');
  if (!look || look.read !== 'read') return no(look?.why === 'not_isolated' || look?.why === 'walled' ? look.why : 'unread');
  if (look.complete !== true) return no('loading');
  if (look.busy === true) return no('at_work');
  if (!whole(look.requests) || look.requests > 0) return no('requests');
  if (!whole(look.atMs) || !whole(look.mutatedAtMs) || look.mutatedAtMs > look.atMs) return no('unread');
  const quietMs = look.atMs - look.mutatedAtMs;
  if (!(quietMs >= QUIET_MISS_MS)) return no('changed_lately');
  return { quiet: true, quietMs };
}

export function quietMiss({ look, result, navigating = false, moreComing, cut } = {}) {
  const facts = quietFacts({ look, result, navigating });
  if (facts.quiet !== true) return { stop: false, why: facts.why };
  if (moreComing !== false) return { stop: false, why: 'more_coming', quietMs: facts.quietMs };
  if (cut !== true) return { stop: false, why: 'cut_refused', quietMs: facts.quietMs };
  return { stop: true, why: 'quiet', quietMs: facts.quietMs };
}

/**
 * drawAnchor: a loading sign the act brought has gone; main now gives the page DRAW_QUIET_MS of quiet, counted from
 * this moment. Where the kernel's change record saw the page change within the last poll (the sign going, what
 * replaced it arriving), quiet since that change is the same quiet, and the moment of that change is returned (the
 * kernel's clock). Where the record saw no change in that time (the sign went by a stylesheet, in a frame or a
 * closed root, or this pause follows requests ending and not a sign going), null: count from now, as main does.
 */
export function drawAnchor({ look } = {}) {
  if (!look || look.read !== 'read' || !whole(look.atMs) || !whole(look.mutatedAtMs)) return null;
  return look.mutatedAtMs < look.atMs && look.mutatedAtMs >= look.atMs - DRAW_POLL_MS ? look.mutatedAtMs : null;
}

// ---------------------------------------------------------------------------------------------------------------
// The record. One line per event, closed vocabulary and numbers only: never a word of a page, a phrase or an address.

const RECORD_WHYS = new Set(['quiet', 'not_a_miss', 'disabled_match', 'look_incomplete', 'look_refused', 'navigating', 'unread',
  'not_isolated', 'walled', 'cut_refused', 'loading', 'at_work', 'requests', 'changed_lately', 'more_coming', 'failed',
  'change_seen', 'no_change_seen', 'late']);
const READER_STATES = new Set(['recipe', 'main', 'not_for_this_value']);

/** One record line from an event, or null when the event is not one of these. */
export function actfastRecordLine(event) {
  if (!event || typeof event !== 'object') return null;
  if (event.event === 'start') {
    if (!ACTFAST_MODES.includes(event.mode) || (event.mode === 'off' && event.cut !== true)) return null;
    const readers = Object.fromEntries(Object.entries(event.readers ?? {})
      .filter(([name, state]) => Object.hasOwn(RECIPES, name) && READER_STATES.has(state)));
    return { schema: 'apc-actfast36.v1', event: 'start', mode: event.mode, ...(event.cut === true ? { cut: true } : {}), readers };
  }
  if (event.event === 'reader') {
    if (!Object.hasOwn(RECIPES, event.reader) || !['recipe', 'main'].includes(event.sent)) return null;
    return { schema: 'apc-actfast36.v1', event: 'reader', reader: event.reader, sent: event.sent, ...(RECORD_WHYS.has(event.why) ? { why: event.why } : {}) };
  }
  if (event.event === 'quiet_miss') {
    return { schema: 'apc-actfast36.v1', event: 'quiet_miss', stop: event.stop === true, why: RECORD_WHYS.has(event.why) ? event.why : 'failed',
      ...(whole(event.quietMs) ? { quietMs: event.quietMs } : {}), ...(whole(event.tookMs) ? { tookMs: event.tookMs } : {}) };
  }
  if (event.event === 'draw_anchor') {
    return { schema: 'apc-actfast36.v1', event: 'draw_anchor', credited: event.credited === true, why: RECORD_WHYS.has(event.why) ? event.why : 'failed',
      ...(whole(event.creditMs) ? { creditMs: event.creditMs } : {}) };
  }
  return null;
}

// ---------------------------------------------------------------------------------------------------------------
// The owner's calls. actfastEager is asked first and answers at once, so with the switch off or exact the owner
// awaits nothing it did not await before. The others ask the kernel for its look within the time given, apply the
// rule, record the answer, and say nothing happened on any failure (main's path then runs unchanged).

export function actfastEager(env = globalThis.process?.env) { return actfastMode(env) === 'eager'; }

const tell = (record, event) => { try { if (typeof record === 'function') record(event); } catch { /* a record that cannot be written changes nothing */ } };

/**
 * The quiet-miss question, asked once per miss. The page's own facts first; then, only of a page they call quiet,
 * main's own "is more coming" (the owner's closure over its pending signals, every visible frame's included); then,
 * only if main says no, main's own cut rule (the one question that opens a protocol session). A question that is not
 * supplied or does not answer is a no.
 */
export async function actfastQuietMiss({ runtime, result, deadlineAtMs, moreComing = null, record = null, env = globalThis.process?.env } = {}) {
  if (actfastMode(env) !== 'eager') return false;
  const began = Date.now();
  let verdict = { stop: false, why: 'failed' };
  try {
    const plain = plainMiss(result);
    if (plain !== null) verdict = { stop: false, why: plain };
    else if (typeof runtime?.quietLook !== 'function') verdict = { stop: false, why: 'unread' };
    else {
      const look = await runtime.quietLook({ deadlineAtMs });
      const navigating = runtime.pageRevision?.()?.navigationPending === true;
      const facts = quietFacts({ look, result, navigating });
      // (Review 2, N2.) The question lives inside main's pause, which ends at `deadlineAtMs`. Past it nothing more
      // is asked of the page or of main, and whatever has been learned is not a stop: main's loop has gone on.
      const late = () => Number.isFinite(deadlineAtMs) && Date.now() >= deadlineAtMs;
      if (facts.quiet !== true) verdict = { stop: false, why: facts.why };
      else if (late()) verdict = { stop: false, why: 'late' };
      else {
        const more = typeof moreComing === 'function' ? await moreComing() : true;
        // (Review 3, M1.) Main's cut question is begun only with room for it inside the pause, and is told the
        // pause's end: its waits end there (the kernel bounds them, without a health mark for a late one).
        const room = Number.isFinite(deadlineAtMs) && deadlineAtMs - Date.now() >= QUIET_CUT_ROOM_MS;
        const cut = more === false && room && typeof runtime.quietCut === 'function' ? await runtime.quietCut({ deadlineAtMs }) : false;
        verdict = late() || (more === false && !room) ? { stop: false, why: 'late' } : quietMiss({ look, result, navigating, moreComing: more, cut });
      }
    }
  } catch { verdict = { stop: false, why: 'failed' }; }
  tell(record, { event: 'quiet_miss', ...verdict, tookMs: Math.max(0, Math.round(Date.now() - began)) });
  return verdict.stop === true;
}

/**
 * Main's pause, with the question riding inside it: true as soon as `asked` answers true (the miss is the answer;
 * the pause ends), else false when the whole pause has passed, whatever `asked` said and whether or not it has
 * answered. So a page that is not quiet is paused on exactly as long as main pauses, and the question costs main's
 * window nothing.
 */
export function actfastPause(asked, ms) {
  return new Promise(resolve => {
    const timer = setTimeout(() => resolve(false), ms);
    Promise.resolve(asked).then(stop => { if (stop === true) { clearTimeout(timer); resolve(true); } }, () => {});
  });
}

export async function actfastDrawAnchor({ runtime, deadlineAtMs, record = null, env = globalThis.process?.env } = {}) {
  if (actfastMode(env) !== 'eager' || typeof runtime?.quietLook !== 'function' || !Number.isFinite(deadlineAtMs)) return {};
  try {
    const look = await runtime.quietLook({ deadlineAtMs: Math.min(deadlineAtMs, Date.now() + 400) });
    const anchorAt = drawAnchor({ look });
    if (anchorAt === null) {
      tell(record, { event: 'draw_anchor', credited: false, why: look?.read !== 'read' ? (look?.why === 'not_isolated' || look?.why === 'walled' ? look.why : 'unread') : 'no_change_seen' });
      return {};
    }
    tell(record, { event: 'draw_anchor', credited: true, why: 'change_seen', creditMs: look.atMs - anchorAt });
    return { anchorAt };
  } catch { tell(record, { event: 'draw_anchor', credited: false, why: 'failed' }); return {}; }
}
