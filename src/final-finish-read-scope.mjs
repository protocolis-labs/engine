// READSCOPE (final finish Part 3, 0.10.4): what the run read against the set the task names. The owner keeps, per task
// lifetime, a tally of the records of ONE list, the task's set, that its own replies delivered, and at the finish
// compares it with the task's firm `scope` (src/pure/task-read-scope.mjs: "count which country has the most players in
// the top 20"). A set larger than what was read is ONE finding of the task's single push, under the closed list's
// name `reads` (src/pure/finish-push.mjs); this module never turns anything back and keeps no refuse-once memory.
//
// A wrong finding spends the task's only push, so every rule here falls toward SILENCE (main's rulings on two
// independent reviews, 16 Nov 2026):
// - THE SUBJECT. The finding is about one list only: a list of at least N records that a plain `extract` read FROM
//   ITS HEAD (record 1) on the page where it first did so. Another qualifying list anywhere in the task: silent. The
//   finding is raised only when the finish stands on that list's own page (same document and address).
// - WHAT COUNTS AS READ. A plain `extract` (no source, sort, filter, walk or frame): its delivered records, by position
//   (the owner asks the member keys in that same read and removes them from the reply unless the caller asked). The
//   engine's own `describe`, in every presentation: exactly the records its list sample shows (records 1 to k), when
//   the sample's titles are the set's own records.
// - WHAT LEAVES THE SET UNDECIDED, for the rest of the task on that page (no finding, ever; never a fresh count):
//   a channel the tally cannot count, at ANY time in the task (an eval, a screenshot or image, a network, embedded-
//   state, data or document read, a frame's read, a private-lane command, a page where a blind fill typed); a text
//   read (`read`, `scan`: what it showed of the list cannot be told record by record); after anything was read on
//   the page, an act that leaves the run on the same page (a sort, a filter, a click, a page turn without a move); a
//   `find` or an extract that searched, sorted, walked pages or read the page's data; on the set's page, a later list
//   read whose list identity differs from the set's (a live table whose rows changed, rows a scroll appended, a page
//   that re-ordered itself, another list).
// - WHAT KEEPS IT. A scroll, a hover, a wait, a `verify`, a status: the records are the same records.
// - COST. No read at a finish, ever: the tally holds only what the run's own replies delivered. A task with no set
//   does no work here at all (the owner calls nothing).
const MAX_MEMBERS = 2_000;
const MAX_PAGES = 32;
const STAMP = ['ownerGeneration', 'taskEpoch', 'pageId', 'documentGeneration', 'committedDocumentId', 'navigationEpoch', 'address'];
const KEEP = new Set(['finish', 'status', 'help', 'hello', 'ping', 'taskReport', 'taskContract', 'journal', 'scroll', 'waitFor',
  'settle', 'hover', 'verify', 'capability', 'session', 'sessions', 'settings', 'profile', 'artifacts']);
// Channels the tally cannot count: what they showed of the list is unknown.
const CHANNELS = new Set(['eval', 'screenshot', 'image', 'network', 'embeddedState', 'frameworkState', 'readData', 'responses',
  'localStorage', 'document', 'ariaRegion', 'observe', 'firefoxRead', 'read', 'scan']);
const KEYS = ['memberKeys', 'recordKeys', 'listShape', 'listSig'];
const COPY = ['what', 'near', 'fields', 'links', 'budget'];
const NOT_PLAIN = ['from', 'sort', 'where', 'has', 'onlyAt', 'like', 'carry', 'nearFilled', 'pageTurn', 'positions', 'frame',
  'frames', 'count', 'keyScheme', 'then', 'identityId', 'target', 'replay'];
const clone = value => JSON.parse(JSON.stringify(value));
const nonempty = value => typeof value === 'string' && value.length > 0;
const integer = value => Number.isSafeInteger(value) && value >= 0;
const normal = value => `${value ?? ''}`.normalize('NFKC').toLowerCase().replace(/\s+/gu, ' ').trim();
export const readScopesOf = conditions => Array.isArray(conditions) ? conditions.filter(c => c?.kind === 'scope'
  && c.strength === 'firm' && c.rule === 'read-scope' && c.name === 'records'
  && ['first', 'top'].includes(c.scopeMode) && Number.isSafeInteger(c.want) && c.want >= 2 && c.want <= 200
  && typeof c.words === 'string' && c.words.trim() && c.conflict !== true) : [];
const plainExtract = command => command?.op === 'extract' && NOT_PLAIN.every(key => command[key] === undefined)
  && (command.pages === undefined || command.pages === 1)
  && (command.offset === undefined || integer(command.offset) && command.offset <= 100_000);
const recordsOf = value => Array.isArray(value?.items) && !Array.isArray(value.rows)
  ? { name: 'items', records: value.items }
  : Array.isArray(value?.rows) && !Array.isArray(value.items) && Array.isArray(value.columns)
    ? { name: 'rows', records: value.rows } : null;
function stringsOf(value, out = [], depth = 0) {
  if (out.length > 20_000 || depth > 12) return out;
  if (typeof value === 'string') out.push(value);
  else if (Array.isArray(value)) for (const one of value) stringsOf(one, out, depth + 1);
  else if (value && typeof value === 'object') for (const one of Object.values(value)) stringsOf(one, out, depth + 1);
  return out;
}
// A record's cells as words (never an address).
const cellsOf = record => stringsOf(record).map(normal)
  .filter(cell => cell.length >= 4 && /\p{L}/u.test(cell) && !/^(?:https?:|\/|#|mailto:|tel:)/u.test(cell));
const span = (from, to) => (from === to ? `${from + 1}` : `${from + 1} to ${to + 1}`);
const identityOf = (signature, members, command) => JSON.stringify([signature, members, command?.what ?? null, command?.near ?? null]);

export function createFinalFinishReadScope({ binding, lifetime, scrub = value => value, render }) {
  let life = null, pages = new Map(), subject = null, ambiguous = false, pendingAct = null, pending = null, generation = 0;
  const tickets = new WeakMap();
  const clear = () => { generation++; life = null; pages = new Map(); subject = null; ambiguous = false; pendingAct = null; pending = null; };
  // The page as the stamp names it, and the task it is read for; null while a move is pending or nothing is bound.
  const here = () => {
    try {
      const task = lifetime(), value = binding();
      if (!nonempty(task) || value?.pending !== false || !nonempty(value.address)
        || STAMP.some(key => value[key] === undefined || value[key] === null || value[key] === '')) return null;
      return { task, page: JSON.stringify(STAMP.map(key => value[key])), address: value.address };
    } catch { return null; }
  };
  const pageOf = key => {
    let page = pages.get(key);
    if (!page) {
      if (pages.size >= MAX_PAGES) {
        for (const [old] of pages) { if (old !== subject?.page) { pages.delete(old); break; } }
      }
      page = { read: false, undecided: false, samples: [], lists: new Map() };
      pages.set(key, page);
    }
    return page;
  };
  // A new task starts with nothing; an act that left the run on the same page, after a read there, leaves it undecided.
  const settle = () => {
    const now = here();
    if (!now) return null;
    if (now.task !== life) { clear(); life = now.task; }
    if (pendingAct) {
      if (pendingAct.page === now.page && pages.get(now.page)?.read) undecide(now.page);
      pendingAct = null;
    }
    return now;
  };
  const undecide = key => { const page = pageOf(key); page.undecided = true; page.samples = []; };
  const begin = (command, conditions, { privateLane = false } = {}) => {
    const now = settle();
    if (!now || readScopesOf(conditions).length === 0) return null;
    if (privateLane === true) { undecide(now.page); return null; }
    // A page whose set is undecided is never tallied again in this task.
    if (pages.get(now.page)?.undecided) return null;
    const op = command?.op;
    if (KEEP.has(op)) return null;
    if (CHANNELS.has(op) || command?.frame !== undefined || command?.frames === true) { undecide(now.page); return null; }
    // A search over the page's text, or a read that does not return the list's records by position.
    if (op === 'find' || op === 'extract' && !plainExtract(command)) { undecide(now.page); return null; }
    const kind = plainExtract(command) ? 'list' : op === 'describe' ? 'describe' : null;
    if (kind === null) { pendingAct = { page: now.page }; return null; }
    const ticket = Object.freeze({});
    tickets.set(ticket, { kind, generation, page: now.page, command: clone(command), sample: null, want: readScopesOf(conditions)[0].want });
    if (kind === 'list') pending = ticket;
    return ticket;
  };
  const live = ticket => {
    const kept = ticket && tickets.get(ticket);
    if (!kept || kept.generation !== generation) return null;
    const now = settle();
    return now && now.page === kept.page && kept.generation === generation ? kept : null;
  };
  const wantsKeys = ticket => live(ticket)?.kind === 'list';
  const sampled = (ticket, answer) => {
    const registered = ticket && tickets.get(ticket);
    if (!registered || registered.kind !== 'list') return answer;
    const kept = live(ticket);
    try { if (kept) {
      const records = recordsOf(answer), offset = kept.command.offset ?? 0;
      const members = answer?.memberKeys, keys = answer?.recordKeys;
      const bad = answer?.ok === false || answer?.complete === false || answer?.incomplete
        || answer?.region === 'nav' || answer?.whatMatched === false || answer?.nearMissed === true
        || answer?.unmaterialized > 0 || answer?.fieldsEmpty > 0
        || answer?.unmatched === true || answer?.from || answer?.sorted || answer?.where || answer?.has
        || answer?.counted || answer?.pages || answer?.stopped || answer?.nextOffset !== undefined
        || answer?.selectedPage !== undefined && answer.selectedPage !== 1
        || (answer?.offset ?? 0) !== offset;
      if (!bad && records && records.records.length > 0 && records.records.length <= 200
        && integer(answer.count) && answer.count <= MAX_MEMBERS && nonempty(answer.listSig)
        && answer.listSig.length <= 2_048 && Array.isArray(members) && members.length === answer.count
        && members.every(key => nonempty(key) && key.length <= 256) && new Set(members).size === members.length
        && Array.isArray(keys) && keys.length === records.records.length
        && keys.every((key, at) => key === members[offset + at])
        && (answer.shown === undefined || answer.shown === keys.length)) {
        kept.sample = { name: records.name, records: clone(records.records), columns: clone(answer.columns ?? null),
          members: [...members], signature: answer.listSig, offset, command: kept.command };
      }
    } } catch { if (kept) kept.sample = null; }
    if (registered.command.keys === true) return answer;
    const clean = { ...answer };
    for (const key of KEYS) delete clean[key];
    delete clean[Symbol.for('apc.extract.recordFingerprints')];
    return clean;
  };
  // A list read on a page: its records by position. It becomes the task's subject when it is the first list of at
  // least N records read from its head; a second such list makes the task silent. On the subject's page a list read of
  // another identity leaves the page undecided.
  const listRead = (key, sample, want, positions) => {
    const page = pageOf(key);
    page.read = true;
    const identity = identityOf(sample.signature, sample.members, sample.command);
    if (subject && subject.page === key && subject.identity !== identity) { undecide(key); return; }
    let list = page.lists.get(identity);
    if (!list) {
      list = { identity, page: key, members: sample.members, texts: new Map(), seen: new Set(), command: sample.command ?? { op: 'extract' } };
      page.lists.set(identity, list);
    }
    sample.records.forEach((record, at) => list.texts.set(sample.offset + at, cellsOf(record)));
    for (const at of positions) list.seen.add(at);
    if (subject === list) { list.command = sample.command ?? list.command; return; }
    if (Number.isSafeInteger(want) && list.members.length >= want && list.seen.has(0)) {
      if (subject) ambiguous = true; else subject = list;
    }
  };
  const delivered = (ticket, answer, delivery) => {
    const kept = live(ticket);
    if (!kept) { if (pending === ticket) pending = null; return false; }
    if (kept.kind === 'describe') {
      // The engine's own describe: the list sample it shows (its first records' titles), whatever the presentation.
      if (delivery?.delivered !== true || pages.get(kept.page)?.undecided) return false;
      const list = answer?.model?.list;
      // A describe with no list sample read nothing of a list.
      if (!list || !Array.isArray(list.sample) || list.sample.length === 0 || !list.sample.every(nonempty)) return false;
      const page = pageOf(kept.page);
      page.read = true;
      page.samples.push(list.sample.slice(0, 50).map(normal));
      return true;
    }
    if (pending !== ticket) return false;
    pending = null;
    if (delivery?.delivered !== true) return false;
    try {
      const sample = kept.sample, final = recordsOf(answer);
      const exact = answer?.ok === true && sample && final && final.name === sample.name
        && final.records.length > 0 && final.records.length <= sample.records.length
        && JSON.stringify(final.records) === JSON.stringify(scrub(sample.records.slice(0, final.records.length)))
        && JSON.stringify(answer.columns ?? null) === JSON.stringify(scrub(sample.columns));
      let shown = exact;
      if (exact && !['raw', 'raw-v1'].includes(delivery.mode)) {
        const text = scrub({ text: render?.(answer, delivery) })?.text;
        shown = nonempty(text) && nonempty(delivery.renderedText) && (`\n${delivery.renderedText}`).includes(`\n${text}\n`);
      }
      // Bytes the tally cannot place by position: what they showed of the list is unknown.
      if (!shown) { undecide(kept.page); return false; }
      if (pages.get(kept.page)?.undecided) return true;
      listRead(kept.page, sample, kept.want, final.records.map((_, at) => sample.offset + at));
      return true;
    } catch { undecide(kept.page); return false; }
  };
  // No read at a finish: kept for the owner's and the reviewers' callers, it never asks for one.
  const needsList = () => null;
  const listed = () => false;
  const findings = conditions => {
    const now = settle();
    if (!now || !subject || ambiguous || pending) return [];
    // Only on the set's own page (same document and address); a finish anywhere else is silent.
    if (now.page !== subject.page) return [];
    const scopes = readScopesOf(conditions);
    if (scopes.length === 0 || new Set(scopes.map(c => JSON.stringify([c.scopeMode, c.want]))).size !== 1) return [];
    const scope = scopes[0], page = pages.get(subject.page);
    if (!page || page.undecided) return [];
    const end = Math.min(scope.want, subject.members.length);
    if (end < scope.want) return [];
    // The engine's own describe: records 1 to k of its sample, when its titles are the set's own records (a sample of
    // another list counts for nothing).
    const described = new Set();
    for (const sample of page.samples) {
      const fits = sample.every((title, at) => {
        const cells = subject.texts.get(at);
        return !cells || cells.some(cell => cell.includes(title) || title.length >= 4 && title.includes(cell));
      });
      if (fits) sample.forEach((_, at) => described.add(at));
    }
    const unread = [];
    for (let at = 0; at < end; at++) if (!subject.seen.has(at) && !described.has(at)) unread.push(at);
    if (unread.length === 0) return [];
    const ranges = [];
    for (const at of unread) {
      const last = ranges.at(-1);
      if (last && last[1] === at - 1) last[1] = at; else ranges.push([at, at]);
    }
    const first = unread[0], last = unread.at(-1);
    const call = { op: 'extract', ...Object.fromEntries(COPY.filter(key => subject.command[key] !== undefined)
      .map(key => [key, clone(subject.command[key])])), offset: first, limit: last - first + 1 };
    const read = end - unread.length;
    const facts = `The task's answer rests on the ${scope.words} (${scope.want} records): on this page the run read ${read} of them; `
      + `record${unread.length === 1 ? '' : 's'} ${ranges.map(([from, to]) => span(from, to)).join(', ')} ${unread.length === 1 ? 'was' : 'were'} not read.`;
    const line = `${facts} Read ${unread.length === 1 ? 'it' : 'them'}, then finish: ${JSON.stringify(call)}.`;
    return [{ check: 'reads', line, stated: `${facts} This finish stands.`, call, read, want: scope.want, unread }];
  };
  return Object.freeze({ begin, wantsKeys, sampled, delivered, needsList, listed, findings, clear });
}
