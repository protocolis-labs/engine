// PIECES1 / R1 (0.10.4): the owner's side of the ready call. The coordinator's design (16 Nov, after the second review):
// the engine's own compiled reading of the sentence is NEVER the authority for an act with no model in the loop. Here the
// owner only OFFERS, with the describe that read the page, each condition the page itself verifies: offered, shown NOT
// applied, available (not disabled, inert or off-site), a control of the results' own view (a GET to this page, or no form
// at all; never a POST, a dialog, a draft, a pending send, another form on the page). Which offer, if any, is run without a
// model is decided by what a model or the caller STATED (src/apc-drive-ready-call.mjs authorisedCall). Each offer says
// whether the compiled reading alone grounds it (`compiled`): that flag feeds only the shadow record, never an act.
// Pure: JSON in, JSON out. No page read, model, clock or state. Unknown is silent (null).
import { taskPageConditionKey, mentionAskedAt, taskPageConditionsPending } from './pure/task-page-conditions.mjs';
import { readyTaskId, authorisedCall, sameField } from './apc-drive-ready-call.mjs';

const norm = value => typeof value === 'string' ? value.normalize('NFKC').toLowerCase().replace(/\s+/gu, ' ').trim() : '';
const plain = value => value !== null && typeof value === 'object' && !Array.isArray(value);
// The page's sort sense (the conditions-first reader's) and the declared/compiled lexicon's sort want for the same order.
const SORT_WANTS = Object.freeze({ 'price low to high': 'price', 'price high to low': '-price', 'highest rated': 'rating',
  newest: 'date', nearest: 'distance' });

// The compiled reading's firm conditions (for the SHADOW flag only): firm, asked where they stand (the shared answer).
function firmConditions(ledger) {
  if (typeof ledger?.text !== 'string' || !Array.isArray(ledger.conditions)) return [];
  return ledger.conditions.slice(0, 256).filter(condition => plain(condition) && condition.strength === 'firm'
    && typeof condition.kind === 'string' && typeof condition.name === 'string' && typeof condition.words === 'string'
    && Number.isSafeInteger(condition.span?.start) && Number.isSafeInteger(condition.span?.end)
    && condition.span.start >= 0 && condition.span.end > condition.span.start
    && ledger.text.slice(condition.span.start, condition.span.end) === condition.words
    && mentionAskedAt(ledger.text, condition.span.start, condition.span.end, { subject: false }));
}

// Only a call that changes the VIEW of the results runs without a model: a control the page's own read verified as one of
// the results' controls. Inside a form: the form sends a GET to THIS page (`formHere`: a newsletter or sign-up form on the
// same page is not the results'), and every button refine might press (the form's own send, the group's Apply, its
// fallback send) would also send a GET here: a submitter's formmethod/formaction count over the form's
// (src/browser-page-facets.mjs sendOf). A send the page holds back (`pending`) or one in a dialog is never run here.
// No form at all: a plain control of the results. A staged/dialog/hidden control, a draft beside it: never.
const sendsHere = control => !['submitMethod', 'formSubmitMethod', 'formRisk'].some(key => control[key] !== undefined)
  && control.submitElsewhere !== true && control.formSubmitElsewhere !== true;
const formSend = control => control.formSubmitFallback === undefined
  || (control.form === 'get' && plain(control.formSubmitFallback) && control.formSubmitFallback.pending !== true
    && control.formSubmitFallback.dialog === undefined && control.formSubmitFallback.method === undefined && control.formSubmitFallback.elsewhere !== true);
const viewControl = control => plain(control) && control.form !== 'post' && control.form !== 'dialog'
  && (control.form === undefined || control.formHere === true) && sendsHere(control)
  && formSend(control) && control.staged !== true && control.inDialog !== true && control.shown !== false;
function viewGroup(facts, match) {
  // (facts.unsent: choices made in a form and not sent yet: a draft, so nothing runs beside it)
  if (!plain(facts) || facts.unsent > 0) return null;
  if (match.kind === 'sort') return viewControl(facts.sort) ? facts.sort : null;
  const same = (Array.isArray(facts.groups) ? facts.groups : []).filter(group => plain(group) && group.item !== true && norm(group.title) === norm(match.facet));
  return same.length === 1 && viewControl(same[0]) ? same[0] : null;
}

const optionsOf = group => !plain(group) ? [] : Array.isArray(group.options) ? group.options : Array.isArray(group.select?.options) ? group.select.options : [];
// PROVENFILTER (0.10.4): the automatic route exists to apply a FILTER or a SORT of THIS page's results. A filter runs only
// with positive evidence of it in the reader's own facts: it sits in a form whose markup says method="get" (a bare <form>
// says nothing: the HTML default) and that submits to this page (its action absent or here). A sort runs on
// its kind (the reader's own sort control). No link ever runs: a same-origin GET link that acts (delete, log out,
// unsubscribe, add to cart, a language, a currency) is shaped exactly like a facet link. Anything else (a bare radio group,
// a formless select, a checkbox with no such form) is not offered: the notice stands and a model decides.
const provenControl = group => group.form === 'get' && group.formHere === true && group.formGet === true;
// (a sort option that is a link runs only when its address keeps this page's path and differs in the query alone: any
// other sort link, another path of the site included, can act, and gets the notice and a model)
function sortLinkHere(option, page) {
  if (!plain(option) || typeof option.href !== 'string') return true;
  try {
    const here = new URL(page), to = new URL(option.href, here);
    return to.origin === here.origin && to.pathname === here.pathname && to.search !== here.search;
  } catch { return false; }
}

/** found: taskPageConditions' result for this describe; ledger: the bound task's compiled ledger (its text names the task;
 * its firm conditions only flag `compiled`); failed: condition keys a refine of this task came back not done for.
 * Returns { forTask, offers } (each offer { kind: 'facet'|'sort', facet, option, want?, sense?, compiled }) or null. */
// STATEDJOIN: `stated`, the owner's held statement for the bound task (the one list, whoever gave it), rides with the offers
// (also with none) to the drive, whose automatic route reads it as its authority. It never adds an offer.
export function taskReadyOffers({ found, ledger, failed = new Set(), facts, stated = null } = {}) {
  if (typeof ledger?.text !== 'string') return null;
  const held = Array.isArray(stated) && stated.length ? stated.slice(0, 12).map(entry => ({ ...entry })) : null;
  if (!Array.isArray(found?.unapplied)) return held && readyTaskId(ledger.text) ? { forTask: readyTaskId(ledger.text), offers: [], stated: held } : null;
  const forTask = readyTaskId(ledger.text);
  if (!forTask) return null;
  const firm = firmConditions(ledger);
  const offers = [];
  for (const match of found.unapplied) {
    // Only what the page shows NOT applied: a state the read could not see (null) is unknown, and unknown is silent.
    if (!plain(match) || match.applied !== false || typeof match.option !== 'string' || typeof match.facet !== 'string') continue;
    if (!['option', 'sort'].includes(match.kind) || (match.kind === 'sort' && (match.unseen === true || typeof match.sense !== 'string'))) continue;
    const group = viewGroup(facts, match);
    if (!group) continue;
    // (a link choice that leaves the page's origin, downloads or opens another window: the notice keeps it, no call runs it)
    if (optionsOf(group).some(option => norm(option?.label) === norm(match.option) && option?.leaves === true)) continue;
    // (PROVENFILTER: no positive evidence that the control filters this page's results: for a model. A sort runs on its
    // KIND: the reader names a control the page's sort only by a sort label, and every gate above still holds)
    if (match.kind !== 'sort' && !provenControl(group)) continue;
    if (match.kind === 'sort' && !optionsOf(group).filter(option => plain(option) && norm(option.label) === norm(match.option)).every(option => sortLinkHere(option, facts.url))) continue;
    if (failed.has(taskPageConditionKey(match.kind === 'sort' ? null : match.facet, match.option))) continue;
    const option = norm(match.option);
    const want = match.kind === 'sort' ? SORT_WANTS[match.sense] : undefined;
    const compiled = match.kind === 'sort'
      ? want !== undefined && firm.some(condition => condition.kind === 'sort' && condition.want === want)
      : firm.some(condition => (condition.kind === 'facet' && typeof condition.want === 'string' && sameField(condition.name, match.facet)
          && [norm(condition.want), norm(condition.words)].includes(option))
        || (condition.kind === 'toggle' && condition.want === true && [norm(condition.name), norm(condition.words)].includes(option)));
    if (offers.length < 12) offers.push({ kind: match.kind === 'sort' ? 'sort' : 'facet', facet: match.facet, option: match.option,
      ...(want !== undefined ? { want } : {}), ...(match.kind === 'sort' ? { sense: match.sense } : {}), compiled });
  }
  // (a held statement AUTHORISES; it never creates an offer: an offer is only the very option the task's own words met above)
  return offers.length || held ? { forTask, offers, ...(held ? { stated: held } : {}) } : null;
}

/** The ready call a statement authorises on this page ({ refine, keys }, the refine naming its task), or null. With no
 * statement (`stated` empty: no model has spoken and no caller declared), always null: the compiled reading never acts. */
export function taskReadyCall({ found, ledger, failed = new Set(), facts, stated = [] } = {}) {
  const offered = taskReadyOffers({ found, ledger, failed, facts });
  if (!offered) return null;
  const made = authorisedCall(offered.offers, stated);
  return made.refine ? { refine: { ...made.refine, forTask: offered.forTask }, keys: made.keys } : null;
}

/** CONDITIONUP (0.10.4): what the drive is told, with the describe that read the page and beside the notice, of the filters
 * this page offers for a FIRM range the task's sentence asks for and does not show as applied: { forTask, conditions }
 * (conditions: taskPageConditionsPending's rows, { kind: 'range'|'closed-range', facet }; forTask names the bound task, as
 * the offers do), or null. It offers no call and authorises none: a lower gear only does not choose a step past the page. */
export function taskConditionPendingField({ found, ledger } = {}) {
  if (typeof ledger?.text !== 'string') return null;
  const forTask = readyTaskId(ledger.text);
  const conditions = forTask ? taskPageConditionsPending(found) : [];
  return conditions.length ? { forTask, conditions } : null;
}

// A refine reply's criteria that were not done, as condition keys: never offered again in this task.
const DONE = new Set(['applied', 'inside', 'already_applied']);
export function taskReadyCallFailures(command, reply) {
  if (command?.op !== 'refine' || !plain(reply)) return [];
  const asked = [...Object.entries(plain(command.filters) ? command.filters : {}).flatMap(([name, value]) =>
    [value].flat().filter(item => typeof item === 'string').map(item => ({ name, value: item }))),
  ...(typeof command.sort === 'string' ? [{ name: 'sort', value: command.sort }] : [])];
  const criteria = Array.isArray(reply.criteria) ? reply.criteria : null;
  const failed = [];
  for (const { name, value } of asked) {
    const item = criteria?.find(row => norm(row?.name) === norm(name));
    // No per-condition receipt: a reply that is not ok leaves every asked condition not done.
    if (item ? DONE.has(item.status) : reply.ok === true) continue;
    failed.push(taskPageConditionKey(name === 'sort' ? null : name, value));
  }
  return failed;
}
