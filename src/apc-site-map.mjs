// ENTRYHINTS1112 part 1 (the Advisor's plan, sections 5 and 6): the fourth knowledge store, `site-map`, and the one
// door its sources come through. The rules are src/pure/site-map.mjs; this file is the disk and the clock.
//
// One file a site: <scope>/site-map/<sha256 of the site>.json, 0600, this user's, written whole through a temporary
// file and a rename. Several owners (sessions) may hold the same scope, so the store never writes what it remembers:
// it keeps the CHANGES it was told and, at a write, reads the file as it is then, folds its changes in, and writes that.
// A site forgotten in Settings stays forgotten: a change noted before the forget is dropped, not written after it.
//
// Nothing here is on an agent's reply path: `view` answers from memory once a site has been loaded, `note` only queues.
import { createHash, randomUUID } from 'node:crypto';
import { promises as fs } from 'node:fs';
import path from 'node:path';
import { SITE_MAP_V1, emptySiteMap, foldSiteMap, rankSiteMap, siteMapRerankLabels, siteMapValid, sourceChanges, staleSources } from './pure/site-map.mjs';

export const SITE_MAP_STORE = 'site-map';
export const SITE_MAP_MAX_BYTES = 4 * 1024 * 1024;
export const siteMapFileName = site => `${createHash('sha256').update(`apc-site-map-v1\0${site}`).digest('hex')}.json`;

const WRITE_DELAY_MS = 2_000;
const SITES_HELD = 64;

// The file as custody allows it (a regular file of this user, one name, 0600, within the size cap) and as the rules
// allow it; anything else reads as absent, and `problem` says why so that nothing is written over a link or a stranger's file.
export async function readSiteMapFile(file, site) {
  let info;
  try { info = await fs.lstat(file); } catch (error) { return { record: null, problem: error?.code === 'ENOENT' ? null : 'unreadable' }; }
  if (!info.isFile() || info.nlink !== 1) return { record: null, problem: 'not_a_plain_file' };
  if (typeof process.getuid === 'function' && info.uid !== process.getuid()) return { record: null, problem: 'foreign' };
  if (process.platform !== 'win32' && (info.mode & 0o777) !== 0o600) return { record: null, problem: 'loose' };
  if (info.size > SITE_MAP_MAX_BYTES) return { record: null, problem: 'too_large' };
  let record;
  try { record = JSON.parse(await fs.readFile(file, 'utf8')); } catch { return { record: null, problem: null, corrupt: true }; }
  return siteMapValid(record, site) ? { record, problem: null } : { record: null, problem: null, corrupt: true };
}

export function createSiteMapStore({ sessionScopeRoot, guard = null, now = Date.now, forgetGeneration = () => 0,
  writeDelayMs = WRITE_DELAY_MS, rereadMs = 30_000, setTimer = setTimeout, clearTimer = clearTimeout } = {}) {
  if (typeof sessionScopeRoot !== 'string' || sessionScopeRoot === '') throw new Error('site map: a knowledge scope is required');
  const dir = path.join(sessionScopeRoot, SITE_MAP_STORE);
  const held = new Map();     // site -> { record, pending: [changes], generation, loaded: Promise|null, problem }
  let timer = null, writing = Promise.resolve(), closed = false;
  const counts = { writes: 0, dropped: 0, problems: 0 };
  const fileOf = site => path.join(dir, siteMapFileName(site));

  const slot = site => {
    let entry = held.get(site);
    if (!entry) {
      if (held.size >= SITES_HELD) {
        // The site looked at longest ago, with nothing waiting to be written, makes room.
        for (const [name, other] of held) if (other.pending.length === 0 && other.loaded === null) { held.delete(name); break; }
      }
      entry = { record: emptySiteMap(site), pending: [], generation: forgetGeneration(), loaded: null, problem: null, read: false, readAt: 0 };
      held.set(site, entry);
    } else { held.delete(site); held.set(site, entry); }
    return entry;
  };
  // A forget anywhere drops what this store was told before it, for every site (a few observations, seen again on the
  // next look) rather than risk writing a forgotten site's addresses back.
  const forgotten = entry => {
    const generation = forgetGeneration();
    if (generation === entry.generation) return false;
    counts.dropped += entry.pending.length;
    entry.pending = []; entry.generation = generation; entry.read = false; entry.record = emptySiteMap(entry.record.site);
    return true;
  };

  async function load(site) {
    if (typeof site !== 'string' || site === '') return emptySiteMap('');
    const entry = slot(site);
    forgotten(entry);
    // Another owner of this scope may have written since: a read older than `rereadMs` is taken again.
    if (!entry.read || now() - entry.readAt >= rereadMs) {
      entry.loaded ??= readSiteMapFile(fileOf(site), site).then(read => {
        if (forgetGeneration() !== entry.generation) return;
        entry.record = read.record ?? emptySiteMap(site); entry.problem = read.problem; entry.read = true; entry.readAt = now();
        if (read.problem) counts.problems += 1;
      }).finally(() => { entry.loaded = null; });
      await entry.loaded;
    }
    return view(site);
  }
  // The map as this store knows it now: the file as last read, with the changes not yet written folded in.
  function view(site) {
    const entry = held.get(site);
    if (!entry) return emptySiteMap(site);
    forgotten(entry);
    return entry.pending.length === 0 ? entry.record : foldSiteMap(entry.record, entry.pending);
  }
  // `generation`: the forget generation a read STARTED under (QATAR rework, a reviewer): a result that comes back after a
  // Forget is no new observation, and it is dropped rather than writing a forgotten site's addresses back.
  function note(site, changes, { generation } = {}) {
    if (closed || typeof site !== 'string' || site === '' || !Array.isArray(changes) || changes.length === 0) return false;
    if (generation !== undefined && generation !== forgetGeneration()) { counts.dropped += changes.length; return false; }
    const entry = slot(site);
    forgotten(entry);
    // Only what the rules keep is queued (a change that folds to nothing is not held).
    const before = view(site), after = foldSiteMap(before, changes);
    if (after === before) return false;
    entry.pending.push(...changes);
    if (entry.pending.length > 4 * SITE_MAP_V1.addresses) { counts.dropped += entry.pending.length - 4 * SITE_MAP_V1.addresses; entry.pending.splice(0, entry.pending.length - 4 * SITE_MAP_V1.addresses); }
    if (timer === null && writeDelayMs !== null) { timer = setTimer(() => { timer = null; flush().catch(() => {}); }, writeDelayMs); timer?.unref?.(); }
    return true;
  }
  async function writeOne(site, entry) {
    if (forgotten(entry) || entry.pending.length === 0) return;
    // (A change noted while this write is under way stays queued for the next one.)
    const taken = entry.pending.length, pending = entry.pending.slice(0, taken), file = fileOf(site);
    const read = await readSiteMapFile(file, site);
    if (read.problem) { entry.problem = read.problem; counts.problems += 1; entry.pending = entry.pending.slice(taken); counts.dropped += taken; return; }
    const base = read.record ?? emptySiteMap(site), next = foldSiteMap(base, pending);
    if (forgetGeneration() !== entry.generation) { forgotten(entry); return; }
    if (next !== base) {
      const text = JSON.stringify(next);
      if (Buffer.byteLength(text) > SITE_MAP_MAX_BYTES) { entry.problem = 'too_large'; counts.problems += 1; entry.pending = entry.pending.slice(taken); counts.dropped += taken; return; }
      guard?.(dir);
      await fs.mkdir(dir, { recursive: true, mode: 0o700 });
      const temporary = path.join(dir, `.${path.basename(file)}.${randomUUID()}.tmp`);
      try {
        await fs.writeFile(temporary, text, { flag: 'wx', mode: 0o600 });
        // Last look before the rename: a forget between the read and here wins.
        if (forgetGeneration() !== entry.generation) { await fs.unlink(temporary).catch(() => {}); forgotten(entry); return; }
        await fs.rename(temporary, file);
      } catch (error) { await fs.unlink(temporary).catch(() => {}); throw error; }
      counts.writes += 1;
    }
    entry.record = next; entry.read = true; entry.readAt = now(); entry.problem = null;
    entry.pending = entry.pending.slice(taken);
  }
  function flush() {
    if (timer !== null) { clearTimer(timer); timer = null; }
    writing = writing.then(async () => {
      for (const [site, entry] of [...held]) {
        try { await writeOne(site, entry); } catch { counts.problems += 1; counts.dropped += entry.pending.length; entry.pending = []; }
      }
    });
    return writing;
  }
  async function close() { const done = flush(); closed = true; await done; }
  const status = () => ({ ...counts, sites: held.size, waiting: [...held.values()].reduce((sum, entry) => sum + entry.pending.length, 0),
    problems: [...held].filter(([, entry]) => entry.problem).map(([site, entry]) => ({ site, problem: entry.problem })) });
  return { dir, load, view, note, flush, close, status, generation: () => forgetGeneration() };
}

// The one door for sources (the plan's section 5):
//
//   collect({ site, session, budget, known }) -> [{ url | search | origin, words, from, kind?, authRequired?, evidence? }]
//                                             or { entries: [...], complete?, partial?, capped? }
//
// `add` registers a source under its own `name` and its `from` (one of SITE_MAP_V1.sources); `run` asks every source that
// is due for a site, each inside its own time budget, and folds what comes back into the store as each one finishes. A
// source that throws, overruns or answers nonsense costs nothing but its own result.
//   site     the registrable site
//   session  whatever the owner lends its sources for this run (the page's links, a way to fetch, ...): passed through
//   budget   { untilMs, ms, requests, bytes }: what the source may spend; `signal` aborts at the deadline
//   known    the map as it stands (read only)
// Ruling 211. Freshness is kept under the source's NAME, so two sources of one `from` never date each other, and a
// source is dated only when it READ the site: it answered a list, or an object that does not say `complete: false`
// (what a source answers when it could not run: no way to fetch, stopped before any reply). `run({ waitMs })` gives the
// caller what has finished within that time and lets the rest go on and be folded in when they end; without `waitMs` it
// waits for all of them. Nothing on a reply path waits longer than the caller's `waitMs`.
export function createSiteMapSources({ store, now = Date.now, setTimer = setTimeout, clearTimer = clearTimeout } = {}) {
  const sources = [], last = new Map();
  function add({ name, from, collect, budgetMs = 5_000, requests = 8, bytes = 2 * 1024 * 1024, fresh = null, refusal = null, until = null } = {}) {
    if (typeof name !== 'string' || !/^[a-z][a-z0-9-]{0,39}$/u.test(name) || !SITE_MAP_V1.sources.includes(from) || typeof collect !== 'function') throw new Error('site map source: { name, from, collect } with a lower-case name and a known `from`');
    // ROW36C F4 (ruling 230): how a read the site REFUSED is remembered: { name, fresh }, the name a source name of its own.
    if (refusal !== null && (typeof refusal?.name !== 'string' || !/^[a-z][a-z0-9-]{0,39}$/u.test(refusal.name) || refusal.name === name
      || !(Number.isSafeInteger(refusal.fresh) && refusal.fresh > 0))) throw new Error('site map source: a refusal is { name, fresh }, the name not the source\'s own');
    if (sources.some(source => source.name === name)) throw new Error(`site map source ${name} is already added`);
    sources.push({ name, from, collect, budgetMs, requests, bytes, fresh, refusal, until });
    return () => { const at = sources.findIndex(source => source.name === name); if (at >= 0) sources.splice(at, 1); };
  }
  // A source with a freshness term (section 6) is due when its last full read of the site is older than the term; one
  // without is asked on every run (the engine's own observations cost no request).
  const due = (source, known, at) => {
    // ...and a read the site REFUSED (F4) is remembered under the source's refusal name, for that name's own term: while it
    // is fresh the source is not asked, and sends nothing.
    if (source.refusal != null && Number.isSafeInteger(known?.read?.[source.refusal.name])
      && at - known.read[source.refusal.name] < source.refusal.fresh) return false;
    // ...and a backoff's not-before time (the Verifier on fba904607, row 24: a site's Retry-After was kept in memory
    // only, so a reopen one second later probed again). The stamp under `until.name` IS the time requests may resume.
    if (source.until != null && Number.isSafeInteger(known?.read?.[source.until.name]) && at < known.read[source.until.name]) return false;
    const term = source.fresh ?? SITE_MAP_V1.refreshMs[source.from];
    return term === undefined || staleSources(known, at, { [source.name]: term }).length > 0;
  };
  async function one(source, site, session, control = new AbortController(), notify = () => {}) {
    const at = now();
    // A read the session has closed, or a run cancelled, is over WHEREVER it stands, the map load included (seam review
    // 812fd1fc0: a cancel during a pending load was lost, the collector was then invoked with an aborted signal, and its
    // result folded). So: not started, or settled at once, and the collector never called.
    if (control.signal.aborted) return { name: source.name, skipped: 'cancelled' };
    let known;
    try {
      known = await Promise.race([store.load(site), new Promise((_, reject) => {
        control.signal.addEventListener('abort', () => reject(CANCELLED), { once: true });
      })]);
    } catch (error) {
      if (error === CANCELLED) return { name: source.name, skipped: 'cancelled' };
      throw error;
    }
    if (!due(source, known, at)) return { name: source.name, skipped: 'fresh' };
    if (control.signal.aborted) return { name: source.name, skipped: 'cancelled' };
    let timer = null;
    const budget = Object.freeze({ untilMs: at + source.budgetMs, ms: source.budgetMs, requests: source.requests, bytes: source.bytes, signal: control.signal });
    try {
      const answer = await Promise.race([
        Promise.resolve().then(() => (control.signal.aborted ? null : source.collect({ site, session, budget, known }))),   // never after a cancel
        new Promise((_, reject) => {
        // Over budget, or cancelled from outside (the session closing): the read is over either way, whatever the source does.
        // Over budget: said first, THEN aborted (the abort's own word is `cancelled`, and a real overrun is not that).
        timer = setTimer(() => { reject(new Error('over budget')); control.abort(); }, source.budgetMs); timer?.unref?.();
        control.signal.addEventListener('abort', () => { if (timer !== null) clearTimer(timer); reject(CANCELLED); }, { once: true });   // a cancel is not a budget overrun: said apart
      }),
      ]);
      // Settled is not published: a cancel or a close that landed after the collector answered, before this fold, is still
      // a cancel (seam review 016a4a696). Nothing is notified or noted.
      if (control.signal.aborted) return { name: source.name, skipped: 'cancelled' };
      const listed = Array.isArray(answer), shaped = !listed && answer !== null && typeof answer === 'object' && Array.isArray(answer.entries);
      const reported = listed ? answer : shaped ? answer.entries : null;
      const complete = reported !== null && !(shaped && answer.complete === false);
      const changes = sourceChanges(source.from, reported, now());
      // A refused read (F4) is stamped under the refusal's name, for its own term: it is no completed read of the source.
      const refused = shaped && answer.calibrationRefused === true && source.refusal != null;
      // What this read adds, told to the run's observers as it is folded (F5: an arrival's offer may draw on the site's
      // files and on nothing else that landed in the meantime, so it has to KNOW what the files added).
      try { notify(changes); } catch { /* an observer never fails a read */ }
      const backoffUntil = shaped && Number.isSafeInteger(answer.backoffUntil) && source.until != null ? answer.backoffUntil : null;
      const kept = store.note(site, [...changes, ...(complete ? [{ at: now(), read: source.name }] : []), ...(refused ? [{ at: now(), read: source.refusal.name }] : []),
        ...(backoffUntil !== null ? [{ at: now(), backoff: source.until.name, until: backoffUntil }] : [])]);
      return { name: source.name, reported: reported?.length ?? 0, kept, complete, ...(shaped && answer.capped === true ? { capped: true } : {}),
        ...(shaped && answer.partial === true ? { partial: true } : {}) };
    } catch (error) {
      if (error === CANCELLED) return { name: source.name, skipped: 'cancelled' };
      return { name: source.name, failed: error?.message === 'over budget' ? 'over_budget' : 'threw' };
    } finally { if (timer !== null) clearTimer(timer); }
  }
  // Runs (ROW36C F5, on section 5's one door). A run asks for some of the sources: by name, by `from`, or all but a
  // `from`. While a site has a run open:
  //   - a source in flight is shared by every run that asks for it (an arrival's late run and the siteMap op's all-at-once
  //     run never start one source twice);
  //   - a source that has FINISHED is not started again: its result is joined until the site's last run closes (a second
  //     caller joins the same run, as before);
  //   - a request repeated as-is gets the same promise back.
  // `running(site, only)` answers for the sources a run would ask for. `cancel()` aborts every in-flight read: nothing
  // runs after the session closes.
  const inflight = new Map();      // `${site}\0${source.name}` -> { results: [one result], done, control }
  const CANCELLED = Symbol('cancelled');
  const settled = new Map();       // `${site}\0${source.name}` -> result, kept while the site has a run open
  const composites = new Map();    // `${site}\0${only}\0${except}` -> { done, snapshot }
  const siteBusy = site => [...inflight.keys()].some(key => key.startsWith(`${site}\0`));
  function start(source, site, session) {
    const key = `${site}\0${source.name}`;
    const live = inflight.get(key);
    if (live) return live;
    const joined = settled.get(key);
    if (joined !== undefined) return { results: [joined], done: Promise.resolve(joined), control: null, observers: [] };
    const control = new AbortController();
    const entry = { results: [{ name: source.name, pending: true }], done: null, control, observers: [] };
    entry.done = one(source, site, session, control, changes => { for (const observer of entry.observers) { try { observer(changes); } catch { /* never */ } } })
      .then(result => { entry.results[0] = result; return result; }, error => {
        // A read that failed (the map would not load, a collect that threw) is a finished row, never a pending one.
        const failed = { name: source.name, failed: error?.message === 'over budget' ? 'over_budget' : 'threw' };
        entry.results[0] = failed;
        return failed;
      })
      .finally(() => {
        inflight.delete(key);
        settled.set(key, entry.results[0]);
        if (!siteBusy(site)) for (const held of settled.keys()) if (held.startsWith(`${site}\0`)) settled.delete(held);
      });
    inflight.set(key, entry);
    return entry;
  }
  const chosenBy = (only, except) => sources.filter(source => (only === null || source.name === only || source.from === only)
    && (except === null || source.from !== except));
  function run({ site, session = null, only = null, except = null, waitMs = null, observe = null } = {}) {
    if (closed || typeof site !== 'string' || site === '') return Promise.resolve([]);
    const composite = `${site}\0${only ?? ''}\0${except ?? ''}`;
    let open = composites.get(composite);
    if (open === undefined) {
      const holders = chosenBy(only, except).map(source => start(source, site, session));
      // What a caller is answered with: each asked-for source's result as it stands (pending until it finishes).
      const snapshot = () => holders.flatMap(holder => [...holder.results]);
      const done = Promise.all(holders.map(holder => holder.done))
        .then(() => { const results = snapshot(); last.set(site, { at: now(), results }); return results; })
        .finally(() => composites.delete(composite));
      open = { done, snapshot, holders };
      composites.set(composite, open);
    }
    // `observe(site, changes)`: told what the asked-for sources add, as each folds. It attaches to a run already in flight
    // too (the arrival's files run joins the one the navigation began).
    if (typeof observe === 'function') for (const holder of open.holders) (holder.observers ??= []).push(observe);
    if (!(Number.isFinite(waitMs) && waitMs >= 0)) return open.done;
    // A waiting caller joins the run and is answered with what has finished by then (or everything, sooner).
    return new Promise(resolve => {
      const timer = setTimer(() => resolve(open.snapshot()), waitMs);
      timer?.unref?.();
      open.done.then(results => { clearTimer(timer); resolve(results); }, () => { clearTimer(timer); resolve(open.snapshot()); });
    });
  }
  const running = (site, only = null) => typeof site === 'string' && chosenBy(only, null)
    .some(source => inflight.has(`${site}\0${source.name}`));
  let closed = false;
  function cancel() {
    for (const entry of inflight.values()) { try { entry.control?.abort(); } catch { /* already stopped */ } }
  }
  // The session has closed (F5): stop what is in flight, and ask for nothing again.
  function close() { closed = true; cancel(); for (const key of [...settled.keys()]) settled.delete(key); }
  return { add, run, names: () => sources.map(source => source.name), last: site => last.get(site) ?? null, running, cancel, close };
}

// Ruling 211 (row 11): the list an agent is given, with the bundled embedding model's say (vendor/navrank36, the
// potion-base-2M static model: no service, no request). The model is asked about the first SITE_MAP_V1.rerank candidates
// only and has `timeoutMs` to answer; cold, late, off or failing, the list is the lexical one. `score(task, labels)`
// resolves to one number a label, or to an object with `scores` (src/navrank-runtime.mjs's reply).
export async function rankSiteMapHybrid(record, options = {}, { score = null, timeoutMs = 25, setTimer = setTimeout, clearTimer = clearTimeout } = {}) {
  const task = typeof options.task === 'string' ? options.task : '';
  if (typeof score !== 'function' || task.trim() === '') return rankSiteMap(record, options);
  const labels = siteMapRerankLabels(record, options);
  if (labels.length < 2) return rankSiteMap(record, options);
  let timer = null;
  try {
    const answer = await Promise.race([
      Promise.resolve().then(() => score(task, labels.map(row => row.label))),
      new Promise(resolve => { timer = setTimer(() => resolve(null), timeoutMs); timer?.unref?.(); }),
    ]);
    const values = Array.isArray(answer) ? answer : answer?.scores;
    if (!Array.isArray(values) || values.length !== labels.length || values.some(value => !Number.isFinite(value))) return rankSiteMap(record, options);
    return rankSiteMap(record, { ...options, scores: new Map(labels.map((row, at) => [row.url, values[at]])) });
  } catch { return rankSiteMap(record, options); } finally { if (timer !== null) clearTimer(timer); }
}
