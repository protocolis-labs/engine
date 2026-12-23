// KNOWLEDGE32: `apc knowledge status [--json]`: where each learned store lives and what it holds, in numbers and closed
// words only, nothing a page said. `apc knowledge verify --from A --to B [--json]`: two trees compared by content, clock,
// counts and custody, for the manual move. Both are passive: they never sweep, lock, repair or create anything. Labels
// are not printed, only a count: a label can name a site. The log half stays in the failure reader, the one place that
// opens segments.
import { promises as fs, lstatSync, readdirSync, readFileSync } from 'node:fs';
import { createHash } from 'node:crypto';
import path from 'node:path';
import { engineHome } from './engine-home.mjs';
import { knowledgeMemoryRoot, knowledgeRootProblem } from './apc-knowledge.mjs';
import { confirmEntryDigest } from './apc-confirm-memory.mjs';
import { KNOWLEDGE_STORES, knowledgeChainProblemAt, knowledgeRootFenced, physicalPath } from './apc-knowledge-root.mjs';
import { homedir } from 'node:os';
import { failureRootPathAllowed } from './pure/failure-log-policy.mjs';
import { siteMemoryBuried, siteMemoryScopes } from './apc-site-memory.mjs';
import { CONFIRM_MEMORY_MAX_BYTES, confirmMemoryBindable, confirmMemoryExpired, confirmMemoryValid } from './pure/confirm-memory.mjs';
import { routeRulesValid, shapeRulesValid } from './pure/shape-learner.mjs';
import { loadEngineSettings, setEngineSettings } from './apc-settings.mjs';
import { detectHostContext, HOST_MARKERS } from './apc-host-context.mjs';

const repositoryRoot = path.resolve(import.meta.dirname, '..');

const list = directory => { try { return readdirSync(directory, { withFileTypes: true }); } catch { return []; } };
const statOf = file => { try { return lstatSync(file); } catch { return null; } };
const isoSeconds = ms => ms === null ? null : new Date(ms).toISOString().replace(/\.\d{3}Z$/u, 'Z');
const parsed = (file, info, limit) => {
  if (info === null || !info.isFile() || info.size > limit) return null;
  try { return JSON.parse(readFileSync(file, 'utf8')); } catch { return null; }
};
const rulesCounts = (doc, valid) => {
  const rules = doc !== null && valid(doc) ? Object.values(doc.rules) : [];
  return { promoted: rules.filter(rule => rule.state === 'promoted').length, demoted: rules.filter(rule => rule.state === 'demoted').length };
};

/**
 * The memory half of the status, in numbers only; entries and rules are read to judge them and nothing of them leaves
 * here. Live: an entry that binds. Rested: valid and unexpired, but it does not bind (a miss, or three unread reads).
 * Stale: what the store sweeps on sight. An entry under its tombstone counts as nothing. Passive: reads and stats.
 */
export function knowledgeMemoryCounts(memoryRoot, { now = Date.now() } = {}) {
  const counts = { scopes: 0, live: 0, rested: 0, stale: 0, lastWrite: null, rules: { shape: { promoted: 0, demoted: 0, lastWrite: null }, route: { promoted: 0, demoted: 0, lastWrite: null } },
    capability: { scopes: 0, records: 0, lastWrite: null }, procedures: { scopes: 0, recipes: 0, keyed: 0, lastWrite: null } };
  if (memoryRoot === null) return counts;
  let newest = -Infinity, newestCapability = -Infinity, newestProcedure = -Infinity;
  const newestRule = { shape: -Infinity, route: -Infinity };
  for (const scope of siteMemoryScopes(memoryRoot)) {
    const capabilities = path.join(scope, 'capability-store');
    if (statOf(capabilities)?.isDirectory()) {
      counts.capability.scopes++;
      for (const item of list(capabilities)) {
        if (!item.isFile() || !item.name.endsWith('.json') || item.name.startsWith('_')) continue;
        counts.capability.records++;
        newestCapability = Math.max(newestCapability, statOf(path.join(capabilities, item.name))?.mtimeMs ?? -Infinity);
      }
    }
    const procedures = path.join(scope, 'procedure-store');
    if (statOf(procedures)?.isDirectory()) {
      counts.procedures.scopes++;
      if (statOf(path.join(procedures, 'shape-key'))?.isFile()) counts.procedures.keyed++;
      for (const tree of list(procedures).filter(item => item.isDirectory() && /^[a-f0-9]{64}$/u.test(item.name))) {
        for (const item of list(path.join(procedures, tree.name))) {
          if (!item.isFile() || !/^recipe-[a-f0-9]{24}\.json$/u.test(item.name)) continue;
          counts.procedures.recipes++;
          newestProcedure = Math.max(newestProcedure, statOf(path.join(procedures, tree.name, item.name))?.mtimeMs ?? -Infinity);
        }
      }
    }
    const directory = path.join(scope, 'confirm-memory'), listing = statOf(directory);
    if (listing === null || !listing.isDirectory()) continue;
    counts.scopes++;
    for (const [family, name, valid] of [['shape', 'shape-rules.json', shapeRulesValid], ['route', 'route-rules.json', routeRulesValid]]) {
      const file = path.join(directory, name), info = statOf(file), held = rulesCounts(parsed(file, info, 65536), valid);
      counts.rules[family].promoted += held.promoted; counts.rules[family].demoted += held.demoted;
      if (info !== null) newestRule[family] = Math.max(newestRule[family], info.mtimeMs);
    }
    for (const tree of list(directory).filter(item => item.isDirectory() && /^[a-f0-9]{64}$/u.test(item.name))) {
      const siteDir = path.join(directory, tree.name);
      for (const item of list(siteDir)) {
        if (!item.isFile() || !/^[a-f0-9]{16}\.json$/u.test(item.name)) continue;
        const file = path.join(siteDir, item.name), info = statOf(file), entry = parsed(file, info, CONFIRM_MEMORY_MAX_BYTES);
        if (siteMemoryBuried(siteDir, item.name, entry)) continue;
        if (info !== null) newest = Math.max(newest, info.mtimeMs);
        const sound = confirmMemoryValid(entry) && entry.digest === confirmEntryDigest(entry) && entry.pre === item.name.slice(0, 16) && !confirmMemoryExpired(entry, now);
        if (!sound) counts.stale++; else if (confirmMemoryBindable(entry)) counts.live++; else counts.rested++;
      }
    }
  }
  counts.lastWrite = isoSeconds(Number.isFinite(newest) ? newest : null);
  counts.capability.lastWrite = isoSeconds(Number.isFinite(newestCapability) ? newestCapability : null);
  counts.procedures.lastWrite = isoSeconds(Number.isFinite(newestProcedure) ? newestProcedure : null);
  for (const family of ['shape', 'route']) counts.rules[family].lastWrite = isoSeconds(Number.isFinite(newestRule[family]) ? newestRule[family] : null);
  return counts;
}
export const KNOWLEDGE_STATUS_SCHEMA = 'apc-knowledge-status.v1';
export const KNOWLEDGE_VERIFY_SCHEMA = 'apc-knowledge-verify.v1';
const HELP = `apc knowledge status [--json]
  Where the engine keeps what it learns and what is there: act rows, memory entries live and rested, promoted shape and
  route rules, the corpus, capabilities, procedures, last writes, and a tally per source. Numbers and closed words only.
  Reads, never writes. The place comes from APC_KNOWLEDGE_ROOT or the engine.knowledgeRoot setting; absent, each store
  keeps its own default. Only a field run uses it; a root it cannot use is refused, with the reason shown here.
apc knowledge root PATH | --clear
  A person at a terminal sets engine.knowledgeRoot (an absolute path) or clears it; noninteractive and agent calls refuse.
  Under the gate: refused while a session is live, and refused
  with the setting unchanged for a path the engine would not use (a folder that does not exist yet is judged by its
  nearest existing ancestor). Takes effect at the next start. Prints the root as status then sees it.
apc knowledge verify --from A --to B [--json]
  Compares two knowledge trees for a manual move: every store file by content, clock (within 1 s), counts, and custody
  (B as a knowledge root: this user's, 0700, no link, the whole chain; A by its own layout's rules). A folder without the
  log folder inside it is a state root whose log is the per-OS one; B is always a knowledge root, its log inside it, present
  or missing. A folder named by a link, a missing A, a listing
  that cannot be read, or account membership no janitor has folded is a difference, never passed over. Writes nothing;
  exits 1 on any difference.
`;
const usage = message => Object.assign(new Error(message), { exitCode: 2 });

/** The whole report for this environment. */
export async function knowledgeStatus({ env = process.env } = {}) {
  const { knowledgeLogStatus } = await import('./apc-failures-cli.mjs');
  const settings = loadEngineSettings({ env });
  const stateRoot = env.EXP239_STATE_ROOT ?? settings.engine.stateRoot ?? engineHome({ env });
  const memoryRoot = knowledgeMemoryRoot({ stateRoot, env, settings, nodeTest: Boolean(env.NODE_TEST_CONTEXT) });
  const { knowledge, path: logPath, mode, reason, sources, corpus, ...log } = await knowledgeLogStatus({ env });
  const { rules, capability, procedures, ...memory } = knowledgeMemoryCounts(memoryRoot);
  return { schema: KNOWLEDGE_STATUS_SCHEMA, root: { state: knowledge.state, source: knowledge.source, reason: knowledge.reason, path: knowledge.requested },
    stores: { log: { path: logPath, mode, reason, ...log }, memory: { path: memoryRoot, ...memory }, rules: { path: memoryRoot, ...rules }, corpus: { path: logPath, ...corpus },
      capability: { path: memoryRoot, ...capability }, procedures: { path: memoryRoot, ...procedures } }, sources };
}

// ---- verify
const uid = process.getuid?.() ?? null;
const sha256 = bytes => createHash('sha256').update(bytes).digest('hex');
// What belongs to a process (markers, locks, temporaries) is not data. Account membership a janitor has not folded is data
// the move would lose: it is a difference, never skipped (stated policy: start and close one session, then verify again).
const LOG_SKIPPED = /^(?:\.failure-log-open-|\.account-sites-lock|\.janitor)|\.tmp(?:$|-)/u;
const LOG_UNRESOLVED = /^\.account-sites-(?:pending|damaged)-/u;
const STORE_TEMPORARY = /\.tmp(?:$|[-.])/u;
/** A place to verify: a knowledge root (its log inside) or a legacy state root (its log the per-OS one); the reader names the log. */
async function placeOf(folder, env, { knowledge = false } = {}) {
  const state = physicalPath(folder) ?? path.resolve(folder), { knowledgeLogOf } = await import('./apc-failures-cli.mjs');
  return { state, supplied: path.resolve(folder), ...knowledgeLogOf(state, env, { knowledge }) };
}
/**
 * Every store file of one place, keyed by its path relative to the place, with what custody found. A listing that fails
 * for any reason but absence is a problem, never an empty tree; a rejected directory is a problem, never a skipped one.
 */
async function storeFiles({ log, state, legacy, supplied, logProblem }, { env, placement = false }) {
  const files = new Map(), problems = [];
  const problem = (relative, word) => problems.push({ path: relative, problem: word });
  if (logProblem) problem(path.basename(log), logProblem);
  const lstat = async (file, relative) => {
    try { return await fs.lstat(file); }
    catch (error) { if (error.code !== 'ENOENT') problem(relative, 'unreadable'); return null; }
  };
  const listing = async (dir, relative, { absent = true } = {}) => {
    try { return await fs.readdir(dir, { withFileTypes: true }); }
    catch (error) { if (error.code === 'ENOENT' && absent) return []; problem(relative, error.code === 'ENOENT' ? 'missing' : 'unreadable'); return []; }
  };
  const custody = (info, relative) => {
    if (!info.isFile() || info.isSymbolicLink()) problem(relative, 'not_file');
    else if (info.nlink !== 1) problem(relative, 'linked');
    else if (uid !== null && info.uid !== uid) problem(relative, 'foreign');
    else if (process.platform !== 'win32' && (info.mode & 0o777) !== 0o600) problem(relative, 'loose');
  };
  const directory = async (dir, relative, { absent = true } = {}) => {
    const before = problems.length, info = await lstat(dir, relative);
    if (info === null) { if (!absent && problems.length === before) problem(relative, 'missing'); return false; }
    if (info.isSymbolicLink()) { problem(relative, 'link'); return false; }
    if (!info.isDirectory()) { problem(relative, 'not_directory'); return false; }
    if (uid !== null && info.uid !== uid) { problem(relative, 'foreign'); return false; }
    if (!legacy && process.platform !== 'win32' && (info.mode & 0o777) !== 0o700) { problem(relative, 'loose'); return false; }
    return true;
  };
  // The names as supplied, before resolution: a link where a directory was named is refused as the runtime refuses it;
  // the placement policy (synced folders) applies to a knowledge root.
  const suppliedInfo = await lstat(supplied, '.');
  if (suppliedInfo === null && !problems.some(row => row.path === '.')) problem('.', 'missing');
  else if (suppliedInfo?.isSymbolicLink()) problem('.', 'link');
  const fence = { env, home: env.HOME || env.USERPROFILE || homedir(), platform: process.platform };
  if ((placement || !legacy) && (!failureRootPathAllowed(state, fence) || knowledgeRootFenced(state, fence))) problem('.', 'path');
  if (suppliedInfo === null) return { files, problems };
  const beforeState = problems.length, stateInfo = await lstat(state, '.');
  if (!stateInfo?.isDirectory()) { if (problems.length === beforeState) problem('.', stateInfo === null ? 'missing' : 'not_directory'); return { files, problems }; }
  await directory(state, '.', { absent: false }); // a loose or foreign root is a problem; the scan goes on, so a missing log is named too
  if (await directory(log, path.basename(log), { absent: false })) {
    for (const item of (await listing(log, path.basename(log), { absent: false })).sort((a, b) => a.name.localeCompare(b.name))) {
      const relative = path.join(path.basename(log), item.name);
      if (LOG_UNRESOLVED.test(item.name)) { problem(relative, 'unresolved_membership'); continue; }
      if (LOG_SKIPPED.test(item.name)) continue;
      const info = await lstat(path.join(log, item.name), relative);
      if (!info) { if (!problems.some(row => row.path === relative)) problem(relative, 'missing'); continue; }
      custody(info, relative); if (info.isFile()) files.set(relative, { file: path.join(log, item.name), size: info.size, mtimeMs: info.mtimeMs });
    }
  }
  const labels = path.join(state, 'labels');
  const scopes = [state];
  if (await lstat(labels, 'labels') !== null && await directory(labels, 'labels', { absent: false })) for (const item of await listing(labels, 'labels', { absent: false })) {
    if (!item.isFile() && await directory(path.join(labels, item.name), path.join('labels', item.name), { absent: false })) scopes.push(path.join(labels, item.name)); // a plain file is no label
  }
  for (const scope of scopes) for (const store of KNOWLEDGE_STORES) {
    const walk = async dir => {
      if (!await directory(dir, path.relative(state, dir), { absent: false })) return;
      for (const item of (await listing(dir, path.relative(state, dir), { absent: false })).sort((a, b) => a.name.localeCompare(b.name))) {
        const file = path.join(dir, item.name), relative = path.relative(state, file);
        if (item.isDirectory()) await walk(file);
        else if (STORE_TEMPORARY.test(item.name)) continue;
        else { const info = await lstat(file, relative); if (!info) { if (!problems.some(row => row.path === relative)) problem(relative, 'missing'); continue; } custody(info, relative); if (info.isFile()) files.set(relative, { file, size: info.size, mtimeMs: info.mtimeMs }); }
      }
    };
    if (await lstat(path.join(scope, store), path.relative(state, path.join(scope, store))) !== null) await walk(path.join(scope, store));
  }
  return { files, problems };
}
/** Two trees compared. Reads only. `ok` is false on any difference or problem; every finding is a closed word and a relative path. */
export async function verifyKnowledge({ from, to, env = process.env, now = Date.now() } = {}) {
  if (typeof from !== 'string' || typeof to !== 'string' || !path.isAbsolute(from) || !path.isAbsolute(to)) throw usage('verify takes --from A --to B, both absolute');
  const a = await placeOf(from, env), b = await placeOf(to, env, { knowledge: true }); // B is always the knowledge layout
  const chainOf = place => place.legacy ? { problem: null, at: null } : knowledgeChainProblemAt(place.state);
  const chainA = chainOf(a), chainB = chainOf(b);
  const [left, right] = [await storeFiles(a, { env }), await storeFiles(b, { env, placement: true })]; // B is the intended root: the placement policy applies
  const differences = [];
  for (const [relative, file] of left.files) {
    const other = right.files.get(relative);
    if (!other) { differences.push({ path: relative, difference: 'missing_in_b' }); continue; }
    try {
      if (file.size !== other.size || sha256(await fs.readFile(file.file)) !== sha256(await fs.readFile(other.file))) differences.push({ path: relative, difference: 'content' });
      else if (Math.abs(file.mtimeMs - other.mtimeMs) >= 1000) differences.push({ path: relative, difference: 'clock' }); // within a second: a 1 s-granularity volume passes
    } catch { differences.push({ path: relative, difference: 'unreadable' }); }
  }
  for (const relative of right.files.keys()) if (!left.files.has(relative)) differences.push({ path: relative, difference: 'missing_in_a' });
  const { failureStoreCounts } = await import('./apc-failures-cli.mjs');
  // A log the reader refuses (a link) cannot be counted: a difference, reported with everything else, never an abort.
  const counts = async place => ({ log: await failureStoreCounts(place.log).catch(() => null), memory: knowledgeMemoryCounts(place.state, { now }) });
  const countsA = await counts(a), countsB = await counts(b);
  // Last-write times are the clocks compared above, at their own tolerance; the counts compare rows, and say which differ.
  const flat = (value, prefix = '') => Object.entries(value ?? {}).flatMap(([key, item]) => key === 'lastWrite' ? [] : item && typeof item === 'object' ? flat(item, `${prefix}${key}.`) : [[`${prefix}${key}`, item]]);
  const [rowsA, rowsB] = [new Map(flat(countsA)), new Map(flat(countsB))];
  const differing = [...new Set([...rowsA.keys(), ...rowsB.keys()])].filter(key => rowsA.get(key) !== rowsB.get(key)).sort();
  if ((countsA.log === null || countsB.log === null) && !differing.includes('log')) differing.push('log');
  const same = differing.length === 0;
  const side = (place, tree, chain) => ({ state: place.state, log: place.log, layout: place.legacy ? 'legacy' : 'knowledge', files: tree.files.size, custody: tree.problems, chain: place.legacy ? 'legacy' : chain.problem ?? 'ok', chainAt: chain.at });
  const ok = differences.length === 0 && left.problems.length === 0 && right.problems.length === 0 && same && chainA.problem === null && chainB.problem === null;
  return { schema: KNOWLEDGE_VERIFY_SCHEMA, ok, from: side(a, left, chainA), to: side(b, right, chainB), differences, counts: { same, differing, a: countsA, b: countsB } };
}
function verifyText(report) {
  const lines = [`${report.ok ? 'same' : 'DIFFERENT'}: ${report.from.files} files in A, ${report.to.files} in B`,
    `A: ${report.from.state} (${report.from.layout}; log ${report.from.log}; chain ${report.from.chain}${report.from.chainAt ? ` at ${report.from.chainAt}` : ''})`,
    `B: ${report.to.state} (${report.to.layout}; log ${report.to.log}; chain ${report.to.chain}${report.to.chainAt ? ` at ${report.to.chainAt}` : ''})`,
    ...report.differences.slice(0, 20).map(row => `  ${row.difference}: ${row.path}`),
    ...[...report.from.custody.map(row => ({ ...row, side: 'A' })), ...report.to.custody.map(row => ({ ...row, side: 'B' }))].slice(0, 20).map(row => `  custody ${row.side} ${row.problem === 'not_directory' ? 'not a directory' : row.problem}: ${row.path}`),
    report.counts.same ? 'counts agree' : `counts DIFFER: ${report.counts.differing.slice(0, 8).join(', ')}${report.counts.differing.length > 8 ? ', …' : ''}`];
  if (report.differences.length + report.from.custody.length + report.to.custody.length > 20) lines.push('  (more not shown)');
  return `${lines.join('\n')}\n`;
}

const time = value => value === null ? 'none' : new Intl.DateTimeFormat(undefined, { month: 'short', day: 'numeric', hour: 'numeric', minute: '2-digit', hour12: true }).format(new Date(value));
function text(report) {
  const { root, stores: { log, memory, rules, corpus, capability, procedures }, sources } = report;
  const lines = [root.state === 'default' ? 'knowledge root: not set, each store in its own default place'
    : `knowledge root: ${root.path ?? 'not usable'} (${root.state}${root.reason ? `: ${root.reason}` : ''}, from the ${root.source})`,
  `act record: ${log.path} (${log.mode}, ${log.reason})`,
  `  ${log.records} rows, ${log.acts} act rows, last write ${time(log.lastWrite)}`,
  `memory: ${memory.path ?? 'off'}`,
  `  ${memory.live} live, ${memory.rested} rested, ${memory.stale} stale, in ${memory.scopes} scopes, last write ${time(memory.lastWrite)}`,
  `rules: shape ${rules.shape.promoted} promoted, ${rules.shape.demoted} demoted, last write ${time(rules.shape.lastWrite)}`,
  `  route ${rules.route.promoted} promoted, ${rules.route.demoted} demoted, last write ${time(rules.route.lastWrite)}`,
  `corpus: shape ${corpus.shape.rows} rows, route ${corpus.route.rows} rows${corpus.shape.damaged || corpus.route.damaged ? ' (damaged)' : ''}`,
  `capabilities: ${capability.records} records, last write ${time(capability.lastWrite)}`,
  `procedures: ${procedures.recipes} recipes, last write ${time(procedures.lastWrite)}`,
  'by source (confirmed, not observed, unknown, derived only):',
  ...Object.entries(sources).map(([source, row]) => `  ${source}: ${row.confirmed}, ${row.not_observed}, ${row.unknown}, ${row.derived_only}`)];
  return `${lines.join('\n')}\n`;
}

export async function runKnowledgeCli(argv = [], context = {}) {
  const env = context.env ?? process.env, output = context.stdout ?? process.stdout, errorOutput = context.stderr ?? process.stderr;
  try {
    const [action, ...rest] = argv;
    if (action === undefined || action === 'help' || action === '--help' || action === '-h') { output.write(HELP); return action === undefined ? 2 : 0; }
    if (action === 'verify') {
      const value = flag => { const at = rest.indexOf(flag); return at === -1 ? undefined : rest[at + 1]; };
      const known = new Set(['--from', value('--from'), '--to', value('--to'), '--json']);
      if (rest.some(word => !known.has(word))) throw usage('verify takes --from A --to B [--json]');
      const report = await verifyKnowledge({ from: value('--from'), to: value('--to'), env });
      output.write(rest.includes('--json') ? `${JSON.stringify(report)}\n` : verifyText(report));
      return report.ok ? 0 : 1;
    }
    if (action === 'root') {
      const [value, ...more] = rest;
      if (more.length > 0 || value === undefined || (value !== '--clear' && !path.isAbsolute(value))) throw usage('knowledge root takes an absolute PATH, or --clear');
      // The same terminal-person test as the failure reader's person-only controls.
      const agent = detectHostContext(env).host !== 'unknown' || HOST_MARKERS.some(row => row.markers.some(name => typeof env[name] === 'string' && env[name].trim()));
      const person = output.isTTY === true && !agent;
      if (!person) { errorOutput.write('knowledge root refused (settings_person_only): a person at a terminal must change this setting\n'); return 1; }
      const refused = value === '--clear' ? { problem: null } : knowledgeRootProblem(value, { env });
      if (refused.problem !== null) { errorOutput.write(`the knowledge root would be refused (${refused.problem}${refused.at ? ` at ${refused.at}` : ''}): the setting was not changed\n`); return 1; }
      setEngineSettings({ knowledgeRoot: value === '--clear' ? null : value }, { env });
      const report = await knowledgeStatus({ env });
      output.write(`${report.root.state === 'default' ? 'knowledge root cleared' : `knowledge root: ${report.root.path} (${report.root.state}${report.root.reason ? `: ${report.root.reason}` : ''})`}; takes effect at the next start\n`);
      return 0;
    }
    if (action !== 'status') throw usage('knowledge takes status, root or verify');
    if (rest.some(flag => flag !== '--json')) throw usage('knowledge status takes only --json');
    const report = await knowledgeStatus({ env });
    output.write(rest.includes('--json') ? `${JSON.stringify(report)}\n` : text(report));
    return 0;
  } catch (error) {
    // Diagnostics are fixed sentences: nothing read from a store is ever echoed. The settings gate's own sentences pass.
    errorOutput.write(`${error?.exitCode === 2 || error?.code === 'apc_settings_busy' ? error.message : 'knowledge command failed'}\n`);
    return error?.exitCode ?? 1;
  }
}
