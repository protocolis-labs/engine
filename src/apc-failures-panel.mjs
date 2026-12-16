// The Engine tab's read-only Failures panel (viewer API and TUI). Its only source is FAILLOG22's reader,
// `apc failures status|top|show … --passive --json`, run in-process as an agent caller (stdout is not a terminal)
// and passive (no retention sweep, backup-exclusion change, lock or repair: a poll never changes the log), so the
// reader prints what it prints for an agent: account sites as account-site:<digest>, templates for paths, no
// phrase text. Only the field class is asked for (the owner's real use: route words and placeholders in paths,
// session digests as pointers); benchmark and imported runs stay out. This module never reads a log file, never
// passes --phrases or --local-names, and keeps only the fields below: a field the reader adds later stays out until
// it is named here. Its one write is the person's switch: exactly the reader's own `on` or `off` control command.
export const FAILURES_REFRESH_MS = 5000;
// --passive in the arguments as well as the context: a reader without passive mode refuses the flag (fails closed).
export const FAILURES_ARGV = Object.freeze({
  status: Object.freeze(['status', '--passive', '--json']),
  top: Object.freeze(['top', '--class', 'field', '--passive', '--json']),
  show: id => ['show', id, '--class', 'field', '--passive', '--json'],
  // The switch: the reader's control commands, the only calls made without passive mode.
  on: Object.freeze(['on', '--json']),
  off: Object.freeze(['off', '--json']),
});
// Status (the switch's mode) is re-read with every refresh, so a switch made in another view shows within one.
// The pages show a few rows at a time; the API sends at most TOP classes and RECENT records, never the whole log.
const STATUS_MS = FAILURES_REFRESH_MS, READ_MS = 2000, EVICT_MS = 30_000, PENDING_MS = 60_000, TOP = 40, RECENT = 20;
const CLASS_ID = /^[A-Za-z][A-Za-z0-9_]*(?:\.[A-Za-z0-9_]+){0,7}$/u;
const AT = /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z$/u;
const WORD = /^[A-Za-z0-9._:-]{1,80}$/u;
const SITE = /^[A-Za-z0-9._:-]{1,253}$/u;
const POINTER = /^[A-Za-z0-9._/#:-]{1,200}$/u;
const FAILED = 'The failure log reader failed.';
// The reader refuses top/show while account-site membership is pending, damaged or missing its key. A pending
// marker clears when an engine's own janitor folds it; a passive read never does, so this can also be transient.
const REFUSED = 'Failure log unavailable (membership unresolved). It shows again once the engine\'s account-site records are resolved.';
// The switch reports status's mode and its reason (failureLogPlacement's words). Where the environment decides
// rather than the ON/OFF controls, the switch is shown disabled with the reason. An unknown reason is shown as is.
const SOURCE_WORDS = { not_enabled: 'default', default: 'default', 'control-on': 'turned on', 'control-off': 'turned off',
  env: 'set by APC_FAILURE_LOG', dir: 'folder override', harness: 'benchmark harness', harness_without_dir: 'benchmark harness',
  invalid_apc_failure_log: 'APC_FAILURE_LOG is invalid', invalid_dir: 'folder override not allowed', node_test: 'engine tests' };
const FORCED = {
  env: 'APC_FAILURE_LOG=off is set for the engine, which overrides this switch. Remove it to use the switch.',
  invalid_apc_failure_log: 'APC_FAILURE_LOG is set to something other than on or off, which keeps the log off. Fix it to use the switch.',
  invalid_dir: 'The failure log\'s folder override names a synced or disallowed folder, which keeps the log off. Remove it to use the switch.',
  harness_without_dir: 'A benchmark harness run controls the failure log here.',
  node_test: 'The failure log is off while engine tests run.',
};
const EFFECT = {
  off: 'Turning it off stops new records: running engines pause within a few seconds. Records already logged stay, subject to the log\'s normal retention, until you purge them (apc failures purge).',
  on: 'Turning it on resumes recording in engines the switch paused, and engines started from now on record; an engine that started while the log was off records after it restarts.',
};
const ROOT_REFUSED = 'The knowledge root is refused, so the log runs in its default place. Fix the root to use this switch, or set APC_FAILURE_LOG=off.';
const OVERRIDE_OFF = 'An OFF file in the failure log\'s folder override keeps it off; this switch only changes the standard log. Remove that file to use the switch.';
const SWITCH_FAILED = 'The failure log switch failed; nothing was changed by this panel.';

export const validFailureClass = value => typeof value === 'string' && value.length <= 128 && CLASS_ID.test(value);
const object = value => value !== null && typeof value === 'object' && !Array.isArray(value);
const list = value => Array.isArray(value) ? value.filter(object) : [];
const word = value => typeof value === 'string' && WORD.test(value) ? value : null;
const count = value => Number.isFinite(value) && value >= 0 ? value : 0;
const at = value => typeof value === 'string' && AT.test(value) ? value : null;
// Address templates never carry a query or fragment; cut defensively anyway.
const area = value => typeof value === 'string' && value.startsWith('/') ? value.split(/[?#]/u)[0].slice(0, 256) : null;
const tallies = value => Object.fromEntries(Object.entries(object(value) ? value : {})
  .filter(([name, n]) => WORD.test(name) && Number.isFinite(n)).slice(0, 12));
// Only a closed recovery vocabulary is shown. Today's reader carries none per pointer, so this stays null.
const recovered = pointer => typeof pointer.recovered === 'boolean' ? pointer.recovered
  : ['resolved', 'moved_on', 'finished', 'abandoned', 'capped'].includes(pointer.how) ? pointer.how === 'resolved' : null;
/** The person's switch for one status: mode, why, whether the switch may change it, and what changing it does. */
export function logSwitch(status) {
  if (!object(status) || !['on', 'off'].includes(status.mode)) return null;
  const source = word(status.source) ?? 'unknown', next = status.mode === 'on' ? 'off' : 'on';
  // APC_FAILURE_LOG=on still yields to an OFF control, so only its off form overrides the switch.
  const why = status.knowledge?.state === 'refused' ? ROOT_REFUSED : source === 'env' && status.mode === 'on' ? null : FORCED[source] ?? null;
  return { mode: status.mode, source, label: `${status.mode === 'on' ? 'On' : 'Off'} (${SOURCE_WORDS[source] ?? source})`,
    switchable: why === null, why, next, effect: EFFECT[next] };
}
// The owner can export account sites by name to the reader's output (its policy); the panel still shows none.
function projector(status) {
  const exported = new Set(Array.isArray(status?.policy?.exportAccountSites) ? status.policy.exportAccountSites : []);
  const site = value => typeof value !== 'string' || !SITE.test(value) ? null : exported.has(value) ? 'account-site' : value;
  const rows = report => list(report?.classes).filter(row => validFailureClass(row.id) && row.runClass === 'field');
  const pointer = (item, cls) => ({ at: at(item.at), op: word(item.op), cls, lane: word(item.lane), site: site(item.site),
    area: area(item.path), recovered: recovered(item) });
  return { site, rows, pointer };
}

/** The reader, in-process. A build without it (before FAILLOG22) answers `missing`. */
export async function runFailuresReader(argv, { env = process.env, load = () => import('./apc-failures-cli.mjs'), passive = true } = {}) {
  // Without passive mode only the switch's two commands may run, whoever calls this.
  if (passive !== true && ![FAILURES_ARGV.on, FAILURES_ARGV.off].some(allowed => allowed.join('\0') === argv.join('\0')))
    throw Object.assign(new Error('Only the failure log switch may run without passive mode.'), { code: 'failures_not_passive' });
  let reader;
  try { reader = await load(); } catch { return { missing: true }; }
  let stdout = '', stderr = '';
  const code = await reader.runFailuresCli(argv, { env, passive,
    stdout: { isTTY: false, write: chunk => { stdout += chunk; return true; } },
    stderr: { isTTY: false, write: chunk => { stderr += chunk; return true; } } });
  return { code, stdout, stderr };
}

const statusShape = value => object(value) && typeof value.mode === 'string';
const reportShape = value => object(value) && object(value.header) && Array.isArray(value.classes);
function readerJson(result, shape) {
  if (result?.missing) throw Object.assign(new Error('This engine build has no failure log reader yet.'), { state: 'unavailable' });
  // The reader's diagnostics are fixed sentences; still, only these are ever shown.
  if (result?.code !== 0) throw /membership/u.test(result?.stderr ?? '')
    ? Object.assign(new Error(REFUSED), { state: 'refused' }) : Object.assign(new Error(FAILED), { state: 'error' });
  let value; try { value = JSON.parse(result.stdout); } catch { /* checked below */ }
  if (!shape(value)) throw Object.assign(new Error(FAILED), { state: 'error' });
  return value;
}

/** Top classes and the recent stream from one `top` report: field names chosen here, values checked. */
export function failuresView(report, status) {
  const { site, rows, pointer } = projector(status), merged = new Map();
  for (const row of rows(report)) {
    const item = merged.get(row.id) ?? { id: row.id, count: 0, turnsLost: 0, sites: new Set(), lastSeen: null, pointers: [] };
    item.count += count(row.replies); item.turnsLost += count(row.turnsLost);
    for (const where of list(row.sites)) if (site(where.site)) item.sites.add(site(where.site));
    for (const point of list(row.pointers).map(entry => pointer(entry, row.id))) {
      if (!point.at) continue;
      item.pointers.push(point);
      if (!item.lastSeen || point.at > item.lastSeen) item.lastSeen = point.at;
    }
    merged.set(row.id, item);
  }
  const classes = [...merged.values()];
  const top = classes.map(({ pointers, sites, ...row }) => ({ ...row, sites: sites.size }))
    .sort((a, b) => b.turnsLost - a.turnsLost || b.count - a.count || (b.lastSeen ?? '').localeCompare(a.lastSeen ?? '') || a.id.localeCompare(b.id));
  // The reader keeps each class's newest five pointers; the stream is those, newest first.
  const recent = classes.flatMap(row => row.pointers).sort((a, b) => b.at.localeCompare(a.at) || a.cls.localeCompare(b.cls)).slice(0, RECENT);
  const header = object(report?.header) ? report.header : {};
  return { state: status?.mode === 'off' ? 'off' : 'on', log: logSwitch(status), window: { first: at(header.first), last: at(header.last), records: count(header.records) },
    classes: top.length, top: top.slice(0, TOP), recent };
}

/** One class as `show CLASS` prints it, that class exactly (show also matches by prefix): counts, where, pointers. */
export function failureDetailView(report, id, status) {
  const { site, rows, pointer } = projector(status);
  return { id, rows: rows(report).filter(row => row.id === id).map(row => ({
    id: row.id, runClass: word(row.runClass), count: count(row.replies), turnsLost: count(row.turnsLost), runs: count(row.runs),
    chains: count(row.chains), engineMs: count(row.engineMs), wallMs: count(row.wallMs), distinctSites: count(row.distinctSites),
    sites: list(row.sites).slice(0, 12).map(where => ({ site: site(where.site), area: area(where.path), n: count(where.n) })),
    tiers: tallies(row.tiers), builds: tallies(row.builds), regions: tallies(row.regions),
    pointers: list(row.pointers).slice(0, 5).map(entry => ({ ...pointer(entry, row.id),
      pointer: typeof entry.pointer === 'string' && POINTER.test(entry.pointer) ? entry.pointer : null })),
  })) };
}

/**
 * One panel per viewer or TUI: `read(classId?)` answers the view model. Status is re-read every 30 s, the report
 * at most every 2 s; callers share a run still in progress, and a failed run is never kept.
 */
export function createFailuresPanel({ env = process.env, reader, now = Date.now } = {}) {
  // Under node --test the panel never runs the reader on its own, so a test that opens Engine never reads (or
  // sweeps) the person's real log. A test that wants the reader injects one or hands it an env of its own.
  if (!reader && env.NODE_TEST_CONTEXT !== undefined) {
    const status = { mode: 'off', source: 'node_test' };
    return { read: async () => ({ ok: true, ...failuresView(null, status), detail: null }),
      setMode: async () => { throw Object.assign(new Error(FORCED.node_test), { status: 409, code: 'log_forced' }); } };
  }
  reader ??= (argv, options) => runFailuresReader(argv, { env, ...options });
  const cache = new Map();
  // A switch that ran but did not change the mode: it stays disabled with that reason until status moves.
  let stuck = null;
  const effective = status => {
    const log = logSwitch(status);
    if (stuck && log?.mode === stuck.mode && log.source === stuck.source) return { ...log, switchable: false, why: stuck.why };
    stuck = null;
    return log;
  };
  const cached = (key, ttl, run) => {
    // Settled entries past every TTL go first, so per-class detail entries cannot pile up.
    for (const [name, entry] of cache) if (entry.settled && now() - entry.at >= EVICT_MS) cache.delete(name);
    const hit = cache.get(key);
    if (hit && (hit.settled ? now() - hit.at < ttl : now() - hit.at < PENDING_MS)) return hit.value;
    const entry = { at: now(), settled: false };
    entry.value = run().then(value => { Object.assign(entry, { settled: true, at: now() }); return value; },
      error => { if (cache.get(key) === entry) cache.delete(key); throw error; });
    cache.set(key, entry);
    return entry.value;
  };
  const json = (argv, shape) => Promise.resolve().then(() => reader([...argv])).then(result => readerJson(result, shape));
  return {
    async read(classId = null) {
      if (classId !== null && !validFailureClass(classId)) throw Object.assign(new Error('Unknown failure class.'), { status: 400, code: 'invalid_class' });
      let status = null;
      try {
        // Status and the report are read side by side; the report waits only if status lets it through.
        const top = cached('top', READ_MS, () => json(FAILURES_ARGV.top, reportShape));
        top.catch(() => {});
        status = await cached('status', STATUS_MS, () => json(FAILURES_ARGV.status, statusShape));
        if (status.membership === 'invalid_or_unresolved') throw Object.assign(new Error(REFUSED), { state: 'refused' });
        const view = failuresView(await top, status);
        const detail = classId === null ? null
          : failureDetailView(await cached(`show:${classId}`, READ_MS, () => json(FAILURES_ARGV.show(classId), reportShape)), classId, status);
        return { ok: true, ...view, log: effective(status), detail };
      } catch (error) {
        // Only this module's fixed sentences are shown; a log that is off still says so, and keeps its switch.
        return { ok: true, state: status?.mode === 'off' ? 'off' : error?.state ?? 'error', message: error?.state ? error.message : FAILED,
          log: effective(status), window: null, classes: 0, top: [], recent: [], detail: null };
      }
    },
    /** The person's switch: exactly `apc failures on|off`, refused where the environment decides. Answers read(). */
    async setMode(mode) {
      if (mode !== 'on' && mode !== 'off') throw Object.assign(new Error('The failure log switch takes on or off.'), { status: 400, code: 'invalid_mode' });
      let status;
      try { status = await json(FAILURES_ARGV.status, statusShape); }
      catch (error) { throw Object.assign(new Error(error?.state ? error.message : SWITCH_FAILED), { status: 503, code: 'log_switch_failed' }); }
      const current = effective(status);
      if (!current?.switchable) throw Object.assign(new Error(current?.why ?? SWITCH_FAILED), { status: 409, code: 'log_forced' });
      let written;
      try {
        written = readerJson(await reader([...FAILURES_ARGV[mode]], { passive: false }), value => object(value) && value.mode === mode);
      } catch { throw Object.assign(new Error(SWITCH_FAILED), { status: 500, code: 'log_switch_failed' }); }
      finally { cache.clear(); }
      // Something besides the standard ON/OFF controls can still decide. Say which when the reader shows it (an OFF
      // file in a folder override: the active root is not the one the switch wrote; the paths are compared, never
      // shown), and keep the switch disabled with that reason until status moves.
      let after = null;
      try { after = await json(FAILURES_ARGV.status, statusShape); } catch { /* the read below says what it can */ }
      const stays = logSwitch(after);
      if (stays && stays.mode !== mode) {
        const why = stays.source === 'control-off' && typeof after.root === 'string' && typeof written.root === 'string' && after.root !== written.root
          ? OVERRIDE_OFF : stays.switchable ? `The failure log is still ${stays.label}: something besides this switch keeps it ${stays.mode}.` : stays.why;
        stuck = { mode: stays.mode, source: stays.source, why };
        throw Object.assign(new Error(why), { status: 409, code: 'log_unchanged' });
      }
      return this.read();
    },
  };
}
