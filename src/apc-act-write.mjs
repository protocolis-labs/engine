// One rule for "this act was a write that must not be sent again unasked", shared by the places that used to answer
// it each in their own way: the live write evidence and its hold, and the task report's counts. The replay recorder
// judges a recorded step by the same kind of evidence (the requests it saw, the form's method) and falls back to the
// same list of words. The rule judges first by what the act did, and by words only where nothing decisive was seen:
//   1. the act asked for a document with another verb than GET (a form that posts): a write, whatever the control is
//      called;
//   2. a form sent by the submit operation or by Enter that only went to another page by GET, with the page arrived
//      and nothing else sent: not a write (a search). A click is never cleared this way: a link can act on a GET,
//      and nothing seen tells such a link from one that only goes somewhere;
//   3. what was held before this rule existed stays held: the submit operation and a name that starts with a commit
//      verb (src/pure/commit-phrase.mjs). Only rule 2 releases the submit operation; nothing releases a name;
//   4. a click or key whose name says a purchase is being made (moneyActName), seen to send a script's own request
//      that the service did not refuse: a write, held while the page has shown nothing for it;
//   5. otherwise the operation's kind and one list of words decide, as they did.
// A press of rule 4's kind that was seen to send nothing is also marked `late`: the page may send its request after
// the reply. Whoever keeps the task's writes watches for that until the agent next acts (actLateSeen).
// A script's own request cannot be told from a read or a counter by looking at it, so it never makes an act a write by
// itself: rule 4 needs the name too. An act seen to send nothing is still what its name says (its request may come
// after the reply). A write known only by rule 5 is counted but never held (it never was).
// `hold` says how the live hold treats the write: 'always' (rule 3's, as before: until a named confirmation is met),
// 'unanswered' (a posted document under any other name: only while the page has shown nothing for it; an answer that
// comes after the act's reply is seen by actWriteAnswered), 'noted' (the same for an operation that names no control
// a repeat could be compared with: marked while unanswered, a repeat never refused), 'never'.
// No page, no clock, no state.
import { commitPhraseRule } from './pure/commit-phrase.mjs';
import { controlName } from './pure/control-name.mjs';
import { sha256Hex } from './pure/sha256.mjs';

// What the session program saw the act do, carried on the act's reply (never on the wire).
export const ACT_WRITE_FACTS = Symbol.for('apc.actWrite');
// One list for every place that falls back to words.
export const WRITE_WORDS = /\b(?:submit|send|upload|cart|basket|checkout|book|booking|reserve|purchase|buy|pay|place order|register|sign up)\b/iu;
const SENDING_OPS = new Set(['submit', 'upload', 'brokerFill', 'signIn', 'brokerPersonalFill', 'brokerPrivateFill',
  'brokerPrivatePaste', 'brokerTransferComplete', 'dispatch', 'runFlow', 'identityLogin', 'identityConnect',
  'identityRespondChallenge', 'brokerHeadlessLogin']);
// The acts a document request can be laid at the door of.
const MAY_POST = new Set(['clickPhrase', 'press', 'submit', 'search', 'check', 'refine', 'dismiss']);
const NOT_A_WRITE = Object.freeze({ write: false, by: null, hold: 'never', key: null });

const opOf = command => (command?.op === 'identityPage' ? command.action : command?.op);
const nameOf = command => command?.phrase ?? command?.label;
const enter = command => opOf(command) === 'press' && /^(?:enter|return)$/iu.test(command.key ?? '');
// Held before this rule: a click or key press whose name starts with a commit verb.
export const strictCommitName = command => ['clickPhrase', 'press'].includes(command?.op) && typeof nameOf(command) === 'string'
  && commitPhraseRule({ op: 'commit', phrase: nameOf(command) }).commit === true;

// What a later act is compared with. The submit operation is one thing; a named control is its name in the one name
// form (case, spacing and punctuation apart, a leading "click" of a commit phrase left out); a bare key is its key.
export function actWriteKey(command) {
  if (command?.op === 'submit') return 'submit';
  if (['clickPhrase', 'press'].includes(command?.op) && typeof nameOf(command) === 'string') {
    const { phrase } = commitPhraseRule({ op: 'phrase', phrase: nameOf(command) });
    const words = (controlName(`${phrase}`.normalize('NFKC')).name.toLowerCase().match(/[\p{L}\p{N}]+/gu) ?? []).join(' ');
    if (words) return sha256Hex(words);
  }
  if (command?.op === 'press' && typeof command.key === 'string' && command.key) return `press:${command.key.toLowerCase()}`;
  return typeof command?.op === 'string' ? `op:${command.op}` : null;
}

// A name that says a purchase is being made: a money verb first (donate, subscribe, order now, book, reserve,
// withdraw), or an act verb first with a money word after it (complete purchase, make a payment, continue to
// payment), or a localised pay, buy or transfer verb anywhere (jetzt kaufen). Never a name with a record word in it
// (order history, payment methods, order form), a sort (order by price) or a record's own number (order 7731): those
// are places to look, and what they show is often not seen near the control. Cart, basket, search, upload and save
// names are not in it.
const MONEY_VERBS = new Set(['pay', 'buy', 'purchase', 'transfer', 'donate', 'subscribe', 'order', 'book', 'reserve', 'withdraw', 'deposit']);
const MONEY_NOUNS = new Set(['payment', 'donation', 'subscription', 'booking', 'reservation', 'withdrawal']);
const MONEY_LOCAL = new Set(['pagar', 'bezahlen', 'zahlen', 'payer', 'paga', 'betalen', 'zapłać', 'comprar', 'kaufen', 'acheter', 'acquista',
  'kopen', 'kup', 'transferir', 'überweisen', 'transférer', 'trasferisci']);
const MONEY_ACTS = new Set(['complete', 'confirm', 'place', 'make', 'finish', 'finalize', 'finalise', 'submit', 'send', 'process', 'authorize',
  'authorise', 'start', 'proceed', 'continue']);
const RECORD_WORDS = new Set(['history', 'status', 'details', 'detail', 'summary', 'methods', 'method', 'options', 'settings', 'list', 'lists',
  'number', 'tracking', 'info', 'information', 'policy', 'terms', 'help', 'faq', 'overview', 'preferences', 'records', 'receipt', 'receipts',
  'invoice', 'invoices', 'statement', 'statements', 'form', 'forms', 'slip', 'price', 'prices', 'id', 'reference', 'date', 'total', 'type']);
// (These name a record as readily as an act: with a number after them they are the record.)
const RECORD_NOUNS = new Set(['order', 'book', 'purchase', 'reserve']);
export function moneyActName(name) {
  if (typeof name !== 'string') return false;
  let words = controlName(name.normalize('NFKC')).name.toLowerCase().match(/[\p{L}\p{N}]+/gu) ?? [];
  if (['yes', 'ok', 'okay'].includes(words[0])) words = words.slice(1);
  if (words.length === 0 || words.some(word => RECORD_WORDS.has(word))) return false;
  if (words.some(word => MONEY_LOCAL.has(word))) return true;
  if (MONEY_VERBS.has(words[0])) return words[1] !== 'by' && !(RECORD_NOUNS.has(words[0]) && /^\p{N}+$/u.test(words[1] ?? ''));
  return MONEY_ACTS.has(words[0]) && words.slice(1).some(word => MONEY_VERBS.has(word) || MONEY_NOUNS.has(word));
}

const count = value => (Number.isSafeInteger(value) && value >= 0 ? value : null);
/** `facts`: { covered, documentWrites, otherWrites, getNavigations, committed, scriptWrites, scriptRefused, quiet } for the act's own window, or null. */
export function actWriteVerdict(command, facts = null) {
  const verdict = verdictOf(command, facts);
  // A press named for a purchase that was seen to send nothing by its reply, on a page that had not been heard to
  // send a script's request by itself: the request may still come.
  const late = facts && typeof facts === 'object' && facts.quiet === true && count(facts.scriptWrites) === 0 && count(facts.documentWrites) === 0
    && ['clickPhrase', 'press'].includes(command?.op) && !strictCommitName(command) && moneyActName(nameOf(command));
  return late ? { ...verdict, late: true } : verdict;
}
function verdictOf(command, facts) {
  const op = opOf(command);
  if (typeof op !== 'string') return NOT_A_WRITE;
  const seen = facts && typeof facts === 'object' ? facts : null;
  const documentWrites = seen ? count(seen.documentWrites) : null, otherWrites = seen ? count(seen.otherWrites) : null;
  const strict = command.op === 'submit' || strictCommitName(command);
  const key = actWriteKey(command);
  if (documentWrites > 0 && MAY_POST.has(command.op)) return { write: true, by: 'document_request',
    hold: strict ? 'always' : ['clickPhrase', 'press'].includes(command.op) ? 'unanswered' : 'noted', key };
  // (A form sent by the submit operation, or by Enter on a control that no commit verb names.)
  const formSent = command.op === 'submit' || (command.op === 'press' && enter(command) && !strictCommitName(command));
  if (formSent && seen?.covered === true && documentWrites === 0 && otherWrites === 0 && seen.committed === true
    && count(seen.getNavigations) > 0) return { ...NOT_A_WRITE, by: 'get_navigation' };
  if (strict) return { write: true, by: command.op === 'submit' ? 'operation' : 'name', hold: 'always', key };
  if (seen && count(seen.scriptWrites) > 0 && count(seen.scriptRefused) === 0 && ['clickPhrase', 'press'].includes(command.op)
    && moneyActName(nameOf(command))) return { write: true, by: 'script_request', hold: 'unanswered', key };
  if (SENDING_OPS.has(op) || enter(command)) return { write: true, by: 'operation', hold: 'never', key };
  // (An account page's own click or key is counted by its name as it always was, commit verbs included, and never held.)
  if (['clickPhrase', 'press'].includes(op) && (WRITE_WORDS.test(`${command.phrase ?? ''} ${command.label ?? ''}`)
    || (typeof nameOf(command) === 'string' && commitPhraseRule({ op: 'commit', phrase: nameOf(command) }).commit === true))) return { write: true, by: 'word', hold: 'never', key };
  return NOT_A_WRITE;
}

const NO_OUTCOME = new Set(['nothing', 'unreadable', 'none', 'unchanged', 'no_effect']);
const flat = reply => (reply?.result && typeof reply.result === 'object' ? { ...reply, ...reply.result } : reply ?? {});
// A failed act, one whose input is not known to have been given, or one whose named confirmation was asked for and
// not met (or was true already) is never answered by a page, now or later.
export function actAnswerable(reply) {
  const r = flat(reply);
  return r.ok === true && r.unconfirmed !== true && !['unknown', 'unconfirmed'].includes(r.acted)
    && r.confirm?.met !== false && r.confirm?.heldBefore !== true;
}
// For a write held only while unanswered: whether the page answered it where the engine could see. A new document
// arrived, the act landed, the answer came as a file, or its effect was read as a change. Nothing of this is a receipt
// from the service; it only tells an act the page moved on from apart from one the page showed nothing for.
export function actOutcomeSeen(reply, facts = null) {
  if (!actAnswerable(reply)) return false;
  const r = flat(reply);
  if (facts?.committed === true) return true;
  if (r.download && typeof r.download === 'object' && r.download.received === true) return true;
  if ((r.landed && typeof r.landed === 'object') || r._landed === true || (r._landed && typeof r._landed === 'object')) return true;
  const reading = r.effect?.reading;
  return typeof reading === 'string' && !NO_OUTCOME.has(reading) && r.effect?.changed !== false;
}
// A script's own request is answered in the page, and often by something that has no reading of its own: the control
// went away (a receipt took its place), or something by it was seen to change (a line announced itself, a count, a
// state, some words). For rule 4 only; a region that could not be read is no such thing.
export function actShownByControl(reply) {
  if (!actAnswerable(reply)) return false;
  const effect = flat(reply).effect;
  if (!effect || typeof effect !== 'object') return false;
  if (typeof effect.why === 'string' && effect.why.split(', ').includes('target_gone')) return true;
  return Boolean(effect.near) && typeof effect.near === 'object' && Object.values(effect.near).some(seen => Array.isArray(seen) && seen.length > 0);
}

// The two reads around an act, as the session program takes them: the write observer's snapshot (its `actWrites`
// counters) and the page's revision at the act's admission, and again at its reply. Null where nothing listens.
// `covered` says the workers' requests are seen too, so that "nothing else was sent" can be said: on a driver that
// reports them by itself, the observer's word at both ends; on one that does not, only a look taken after the act
// (`looked`: the session program asked the page it is on whether any worker serves it), and only where the act began
// on the same site (the page it left cannot be asked any more).
// Where the page stood when the act was given is a place to count from only if the page was not then on its way to a
// document asked for earlier (what arrives after that is not this act's) and is the same page at the reply. `from`
// is that place with the observer's running counts at the reply: what happens after the reply is told from there.
const whole = value => (Number.isSafeInteger(value) ? value : null);
// A new document is on the page since `base`: by the runtime's count of committed documents where it has one (a page
// of any status), else by its count of documents a server answered with. Never while the page is on its way.
const arrivedSince = (base, now) => now?.navigationPending !== true && (Number.isSafeInteger(now?.committedDocumentId)
  ? now.committedDocumentId > (base.commit ?? 0)
  : Number.isSafeInteger(base.generation) && Number.isSafeInteger(now?.documentGeneration) && now.documentGeneration > base.generation);
const siteOf = address => { try { return new URL(address).origin; } catch { return null; } };
export function actWriteMark(snapshot, revision) {
  const acts = snapshot?.actWrites;
  if (!acts || acts.listening !== true) return null;
  const base = revision && revision.navigationPending !== true && Number.isSafeInteger(acts.binding)
    ? { binding: acts.binding, generation: whole(revision.documentGeneration), commit: whole(revision.committedDocumentId) } : null;
  return { acts, covered: snapshot.observable === true, site: siteOf(revision?.url), base };
}
// Whether the page has been heard to send a script's request by itself. `at` is when its latest one was sent and
// `acted` the agent's own acts before the one now beginning, oldest first, each { from, to } by the same clock (`to`
// null while it runs). A request sent while an act ran, or within `grace` of its end, may be that act's; one sent
// later than that is the page's own. One older than every act remembered says nothing.
export function actSpokeByItself(at, acted, grace = 2_000) {
  if (!Number.isFinite(at) || at <= 0 || !Array.isArray(acted)) return false;
  let before = null;
  for (const act of acted) if (Number.isFinite(act?.from) && act.from <= at) before = act;
  return before !== null && Number.isFinite(before.to) && at > before.to + grace;
}
export function actWriteFacts(mark, snapshot, revision, looked = false) {
  const acts = snapshot?.actWrites;
  if (!mark || !acts || acts.listening !== true) return null;
  const base = mark.base && acts.binding === mark.base.binding ? mark.base : null;
  return { covered: snapshot.observable === true && (mark.acts.workers === true && acts.workers === true ? mark.covered === true
    : looked === true && mark.site !== null && mark.site === siteOf(revision?.url)),
    documentWrites: acts.documentWrites - mark.acts.documentWrites, otherWrites: acts.otherWrites - mark.acts.otherWrites,
    getNavigations: acts.getNavigations - mark.acts.getNavigations,
    scriptWrites: acts.scriptWrites - mark.acts.scriptWrites, scriptRefused: acts.scriptRefused - mark.acts.scriptRefused,
    committed: base !== null && arrivedSince(base, revision),
    // (`quiet`: where the page stood is a place to count from, and whoever took the mark had not heard the page send
    // a script's request by itself.)
    quiet: base !== null && mark.quiet === true,
    from: base && { ...base, starts: whole(acts.navigationStarts), documentWrites: whole(acts.documentWrites),
      scriptWrites: whole(acts.scriptWrites), scriptRefused: whole(acts.scriptRefused), url: typeof revision?.url === 'string' ? revision.url : null } };
}
const sameWatch = (from, acts) => Boolean(from) && acts?.listening === true && acts.binding === from.binding;
// A posted form can be answered after the act's reply (a slow one). Looked at later, from where the page stood:
// 'answered' once a new document is on the page, 'waiting' while the page is still on its way to one, 'unanswered'
// when that ended with no new document (the answer was lost, or was no page). Once the page has set out for a document
// again since the reply (the agent went elsewhere, or the page did), a document that arrives later is not known to be
// this write's answer: it was answered only if a document had come back before the page set out. `now` is the page's
// revision with the observer's counters as `acts`. Unreadable, or another page than the act was given to, is unanswered.
export function actWriteAnswered(from, now) {
  const acts = now?.acts;
  if (!sameWatch(from, acts) || !Number.isSafeInteger(from.starts) || !Number.isSafeInteger(acts.navigationStarts)) return 'unanswered';
  if (acts.navigationStarts !== from.starts) {
    const next = Array.isArray(acts.starts) ? acts.starts.find(start => start?.[0] === from.starts + 1) : null;
    return Number.isSafeInteger(from.generation) && Number.isSafeInteger(next?.[1]) && next[1] > from.generation ? 'answered' : 'unanswered';
  }
  if (now.navigationPending === true) return 'waiting';
  return arrivedSince(from, now) ? 'answered' : 'unanswered';
}
// A script's own purchase request has no page of its own to arrive. Looked at when the agent next acts, from where the
// page stood at the reply: 'answered' if the page has gone somewhere by itself since (another address, a new
// document, or on its way to one) or the service has refused a script's request since (the act then stands as it did
// before rule 4); otherwise 'unanswered'. Unreadable, or another page, is unanswered.
export function actScriptAnswered(from, now) {
  const acts = now?.acts;
  if (!sameWatch(from, acts)) return 'unanswered';
  if (now.navigationPending === true || arrivedSince(from, now)) return 'answered';
  if (typeof from.url === 'string' && typeof now.url === 'string' && now.url !== from.url) return 'answered';
  return Number.isSafeInteger(from.scriptRefused) && Number.isSafeInteger(acts.scriptRefused) && acts.scriptRefused > from.scriptRefused ? 'answered' : 'unanswered';
}
// After a press named for a purchase that was seen to send nothing: whether a script's request to the page's own site
// has been sent since its reply. 'sent', 'none', or 'over' where that cannot be told any more (another page, an
// observer that no longer listens, counts that cannot be read).
export function actLateSeen(from, now) {
  const acts = now?.acts;
  if (!sameWatch(from, acts) || !Number.isSafeInteger(from.scriptWrites) || !Number.isSafeInteger(acts.scriptWrites)) return 'over';
  return acts.scriptWrites > from.scriptWrites ? 'sent' : 'none';
}
// Whether one look at the page is worth taking for an act (actWriteFacts `looked`): only where the workers' cover
// alone stands between the act and rule 2.
export function actWantsLook(command, facts) {
  return Boolean(facts) && facts.covered !== true && actWriteVerdict(command, { ...facts, covered: true }).by === 'get_navigation';
}
// After an act that was cleared because it only went to a page by GET: whether a document has been posted since its
// reply. Asked before the agent's next act of its own, so such a document is the page's doing (the page the act went
// to sent a form on by itself), and the act is then what it was before this rule. Unreadable counts as posted.
export function actPostedSince(from, now) {
  const acts = now?.acts;
  if (!sameWatch(from, acts) || !Number.isSafeInteger(from.documentWrites) || !Number.isSafeInteger(acts.documentWrites)) return true;
  return acts.documentWrites > from.documentWrites;
}
