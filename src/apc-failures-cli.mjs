// Passive local failure reader. No owner, runtime, browser or socket imports.
import { promises as fs, constants, createReadStream, lstatSync } from 'node:fs';
import { createInterface } from 'node:readline';
import path from 'node:path';
import { homedir } from 'node:os';
import { randomBytes, createHash, createHmac } from 'node:crypto';
import { parse as parseDomain } from 'tldts';
import { resolveApcPaths, resolveApcSettingsPath } from './apc-paths.mjs';
import { canonicalSiteOrigin } from './pure/apc-settings-schema.mjs';
import { detectHostContext, HOST_MARKERS } from './apc-host-context.mjs';
import { failureLogPlacement, canonicalFailureRoot, knowledgeRootDecision } from './pure/failure-log-policy.mjs';
import { KNOWLEDGE_STORES, knowledgeChainProblem, knowledgeFacts, openKnowledgeDirectory, physicallyInside } from './apc-knowledge-root.mjs';
import { withFailureAccountLock, liveFailureSegments } from './apc-failure-lock.mjs';
import { backupStatus } from './apc-failure-backup.mjs';
import { validateFailureRecord, failureRecordIsMembershipProof } from './pure/failure-record.mjs';
import { projectFacts, failureErrorProjection, projectedReply } from './pure/failure-facts.mjs';
import { failureClass } from './pure/failure-class.mjs';
import { actProbeTally, actProbeLines } from './pure/act-probe.mjs';
import { accountRow, accountTallyLine, learnedRuleRow } from './pure/account-lane.mjs'; // ACCOUNT33 // COLLECT32
import { addressTemplate } from './pure/failure-address.mjs';
import { literalTexts, scanTree, matchSites } from './pure/site-literal-scan.mjs';
import { FAILURE_REGISTRY_STATUSES, FAILURE_REGISTRY_KINDS, validateFailureRegistry, resolveFailureClass,
  applyFailureRegistryChange, renderFailureRegistry } from './pure/failure-registry.mjs';
import { SHAPE_CORPUS_SCHEMA, foldShapeRows, shapeCorpusRows, validateShapeCorpus, mergeShapeCorpora } from './pure/shape-learner.mjs';
import { actSourceTally, actSourceLine } from './pure/act-record.mjs'; // BUNDLE31: per-source attribution
import { ROUTE_CORPUS_SCHEMA, foldRouteRows, routeCorpusRows, validateRouteCorpus, mergeRouteCorpora } from './pure/route-learner.mjs';
import { ACT_SHAPE_SOURCES, ACT_SETTLEMENTS } from './pure/act-record.mjs';
import { SHARED_CORPUS_CONTRACT, sharedOwnRows } from './pure/shared-corpus.mjs';
import { corpusOn, corpusPreference, corpusPriorDrop, corpusSharing, corpusSwitchInvalid, corpusSync } from './apc-corpus-client.mjs'; // CORPUS33

const packageRoot = path.resolve(import.meta.dirname, '..');
const DAY = 86_400_000;
const POLICY_SCHEMA = 'apc-failure-policy.v1';
export const SITE_SCAN_EXCLUSIONS = Object.freeze(['src/vendor/**', 'src/task-done-grammar/tldts-r2.cjs', 'apps/protocolis-ui/dist/**']);
// Infrastructure the engine itself calls (never a site it drives): APC's own host, and TypeSafe's API (the Fast-mode chooser).
// GEARS36 (owner's one-key decision, DECISIONS §2): OpenRouter serves the chooser (System One) and the writer on the one key —
// infrastructure the engine itself calls, like TypeSafe's address, never a site it drives.
export const SITE_SCAN_ALLOW = Object.freeze(['protocolis.co', 'typesafe.ai', 'openrouter.ai', 'x.ai']);
const SOURCE_EXTENSIONS = new Set(['.mjs', '.cjs', '.js', '.json', '.md', '.go', '.c', '.h', '.inc', '.swift', '.py', '.sh', '.zsh']);
const DEFAULT_POLICY = Object.freeze({ schema: POLICY_SCHEMA, retentionDays: 90, maxMiB: 256, exportAccountSites: [] });
const READER_HELP = `apc failures [top | show CLASS] [--from DIR...] [--class field|dev|diagnostic] [--json]
  The canonical failure log is ON by default, local only: classes and masked sites only, no page or typed text.
  Turn it off with: apc failures off (or APC_FAILURE_LOG=off); restore with: apc failures on.
  Filter with --since DATE|Nd, --tier TIER, --tier-source declared|any, --site SITE, --build SHA or --tag TAG.
  --passive reads top, show and status without retention cleanup or control changes.
  status; on; off; policy; purge; import DIR... --heldout-list FILE; classify; guard TREE [--base BASE]
  --local-names and --phrases require a person at a terminal.
  Phrase sidecars and phrase digests are written only for dev and diagnostic runs.
  The field class and the canonical partition are template-only regardless of phraseAllowed.
  Field-class and canonical-partition paths keep only ROUTE_WORDS and placeholders; all other literals become :w.
  Field-class and canonical-partition records carry no text-derived digest: no facts.tpl or unmapped.t<hex> suffix.
  Their classes use only closed codes and structured facts; unknown errors become <op>.unmapped.
  Dev/diagnostic records outside canonical retain tpl and <op>.unmapped.t<hex>.
  Historical field/canonical records receive the same closure before grouping.
  export-shapes [--out FILE]: the shape-level learner's shared corpus from the act rows this installation wrote (never
    records an import placed, never a row of the account lane or of an account site) — per act kind, listed control kind, region, near-text class and predicate form: counts
    and the number of distinct sites only, plus one coarse row per form over every near-text class with its distinct
    sites counted once; no site, no digest of a control, no id. Written to stdout, or to FILE (0600).
    Rows with neither a run class nor run metadata are not exported.
    APC_SHAPE_SHARE=off refuses it (this installation opts out of contributing; it keeps reading its own index and
    any corpus it imports).
  import-shapes FILE: folds such a corpus into this log's root (shape-corpus.json) as foreign evidence for the
    shape-level learner — a prior that lowers the confirmation COUNT minimum only; this installation's own rate
    and confirmed sites decide promotion, never the corpus's rate or sites. Never into the exact-control memory;
    the same file is refused a second time; after 4096 imports a new file is refused without eviction. A running
    owner reads it at its next pass.
  export-routes [--out FILE]: the same for the learned routes of the click/check ladder — per act kind, listed control
    kind, region, near-text class and ladder route (pointer, keyboard, ...): counts and distinct sites only. Same rules,
    same opt-out (APC_SHAPE_SHARE=off).
  import-routes FILE: folds such a corpus into this log's root (route-corpus.json) as foreign evidence for the route
    ranking, under the same rules as import-shapes.
  Exports leave out every account-lane row and every row of a known account site.
  corpus [status | sync | on | off]: APC Cloud's shared corpus, with the saved APC Cloud key as the tenant. sync sends both
    exports, replacing what this installation sent, and receives the prior: every other installation's rows, read at the
    next pass like an import. It also runs by itself after a pass, every 6 hours, on the canonical log with a key saved.
    off opts the organisation out: its rows are withdrawn, and it keeps receiving the prior. status reads that choice.
    APC_SHAPE_SHARE=off sends nothing from this installation; APC_CLOUD_CORPUS=off stops the sync and ignores the prior.
    Each switch is on only when it is exactly on; any other value it is set to is off, and status and sync say so
    (invalid_apc_cloud_corpus, invalid_apc_shape_share). What leaves, as status says it too: Each sync is authenticated by
    your organisation's APC Cloud key. Its body carries closed-vocabulary shape and route rows with counts, plus one random
    installation id, made on this machine and derived from nothing, so that a later sync replaces this installation's
    earlier contribution instead of adding to it. No word, URL, site name, account identifier, page text or digest leaves.
  The report and status tally the collect-only probe per form when act rows carry it: rows with room (and on how many
    sites), held, held given a positive derived reading, and the placebo (the same read with no act between). It changes
    no verdict and feeds no learner. APC_SHAPE_PROBE=off writes none.
  The account lane stays in this installation: its rows and rules enter no export, no import and no shared corpus; the
    learners read them with keyed digests and closed tokens only. APC_ACCOUNT_LANE=off shuts reader 1 and the shape read there.
`;
const safeRunText = value => typeof value === 'string' && /^[A-Za-z0-9._-]{1,64}$/.test(value);
const knownClass = value => ['field', 'dev', 'diagnostic'].includes(value);
const siteDomain = token => {
  const parsed = parseDomain(token, { allowPrivateDomains: true });
  return parsed.isIcann || parsed.isPrivate ? parsed.domain : null;
};
export const allowedSiteLiteral = (domain, token = domain) => domain === 'localhost' || token === 'localhost'
  || /^(?:127\.|0\.0\.0\.0$|\[?::1\]?$)/.test(token) || domain.endsWith('.test') || domain === 'test'
  || /^(?:[^.]+\.)?example\.[a-z]+$/.test(domain) || domain === 'example'
  || SITE_SCAN_ALLOW.some(site => domain === site || domain.endsWith(`.${site}`));

function usage(message) { throw Object.assign(new Error(message), { code: 'failure_usage', exitCode: 2 }); }
function parseArguments(argv) {
  const commands = new Set(['top', 'show', 'status', 'on', 'off', 'policy', 'purge', 'import', 'classify', 'guard', 'help', 'export-shapes', 'import-shapes', 'export-routes', 'import-routes', 'corpus']);
  const action = !argv[0] || argv[0].startsWith('--') ? 'top' : argv[0];
  if (!commands.has(action)) usage('failures requires top, show, status, on, off, policy, purge, import, classify, guard, export-shapes, import-shapes, export-routes, import-routes, or corpus');
  const opts = { action, positional: [], from: [] };
  const bools = new Set(['json', 'local-names', 'phrases', 'all', 'help', 'passive']);
  const values = new Set(['since', 'tier', 'tier-source', 'site', 'build', 'tag', 'class', 'level', 'runs', 'heldout-list', 'retention-days', 'max-mib', 'export-account-sites', 'token', 'base', 'weight', 'registry', 'out']);
  for (let i = action === argv[0] ? 1 : 0; i < argv.length; i++) {
    const arg = argv[i];
    if (!arg.startsWith('--')) { opts.positional.push(arg); continue; }
    const key = arg.slice(2);
    if (bools.has(key)) { opts[key] = true; continue; }
    if (key === 'from') {
      const first = i + 1;
      while (i + 1 < argv.length && !argv[i + 1].startsWith('--')) opts.from.push(path.resolve(argv[++i]));
      if (i < first) usage('--from requires a path');
      continue;
    }
    if (!values.has(key)) usage('unknown failures flag');
    if (!argv[i + 1] || argv[i + 1].startsWith('--')) usage('missing failures flag value');
    opts[key] = argv[++i];
  }
  if (opts.class && !knownClass(opts.class)) usage('--class requires field, dev or diagnostic');
  if (opts['tier-source'] && !['declared', 'any'].includes(opts['tier-source'])) usage('--tier-source requires declared or any');
  if (opts.level && !['family', 'op', 'detail', 'area'].includes(opts.level)) usage('invalid --level');
  return opts;
}

async function lstatOrNull(file) { try { return await fs.lstat(file); } catch (error) { if (error.code === 'ENOENT') return null; throw error; } }
async function privateText(file, encoding = 'utf8', maxBytes = Infinity) {
  const stat = await lstatOrNull(file);
  if (!stat) return null;
  if (!stat.isFile() || stat.isSymbolicLink() || stat.nlink !== 1 || (process.getuid && stat.uid !== process.getuid())
    || (process.platform !== 'win32' && (stat.mode & 0o777) !== 0o600)) throw Object.assign(new Error('private control file refused'), { code: 'failure_log_private_file' });
  const handle = await fs.open(file, constants.O_RDONLY | (constants.O_NOFOLLOW ?? 0));
  try {
    const after = await handle.stat();
    if (after.ino !== stat.ino || after.dev !== stat.dev || after.nlink !== 1 || after.size > maxBytes) throw new Error('private control file changed or too large');
    const bytes = await handle.readFile();
    if (bytes.length > maxBytes) throw new Error('private control file too large');
    return encoding === null ? bytes : bytes.toString(encoding);
  } finally { await handle.close(); }
}
async function validControl(root, name) { if (name === 'OFF') { const st = await lstatOrNull(path.join(root, name)); return !!st && st.isFile() && !st.isSymbolicLink() && (!process.getuid || st.uid === process.getuid()); } try { return await privateText(path.join(root, name)) !== null; } catch { return false; } }
async function readPolicy(root) {
  try {
    const raw = await privateText(path.join(root, 'policy.json'));
    if (raw === null) return { ...DEFAULT_POLICY, exportAccountSites: [] };
    const value = JSON.parse(raw);
    if (Object.keys(value).some(key => !['schema', 'retentionDays', 'maxMiB', 'exportAccountSites'].includes(key)) || value.schema !== POLICY_SCHEMA || !Number.isInteger(value.retentionDays) || value.retentionDays < 1 || value.retentionDays > 365
      || !Number.isInteger(value.maxMiB) || value.maxMiB < 16 || value.maxMiB > 4096
      || !Array.isArray(value.exportAccountSites) || value.exportAccountSites.some(site => typeof site !== 'string' || siteDomain(site) !== site)) return { ...DEFAULT_POLICY, exportAccountSites: [] };
    return { schema: POLICY_SCHEMA, retentionDays: value.retentionDays, maxMiB: value.maxMiB, exportAccountSites: [...new Set(value.exportAccountSites)].sort() };
  } catch { return { ...DEFAULT_POLICY, exportAccountSites: [] }; }
}
async function realAncestor(root) {
  let current = root, suffix = [];
  for (let n = 0; n < 64; n++) {
    try { return path.join(await fs.realpath(current), ...suffix.reverse()); } catch (error) { if (error.code !== 'ENOENT') throw error; }
    const parent = path.dirname(current); if (parent === current) break; suffix.push(path.basename(current)); current = parent;
  }
  return root;
}
async function safeWriteRoot(root) {
  if (!path.isAbsolute(root)) usage('failure root must be absolute');
  const relative = path.relative(packageRoot, root);
  if (!relative || (!relative.startsWith(`..${path.sep}`) && relative !== '..' && !path.isAbsolute(relative))) usage('failure root is inside the package');
  if ((await lstatOrNull(root))?.isSymbolicLink()) usage('failure root is a symlink');
  for (const candidate of new Set([root, await realAncestor(root)])) {
    let current = candidate;
    for (let n = 0; n < 64; n++) {
      if (await lstatOrNull(path.join(current, '.git'))) usage('failure root has a repository ancestor');
      const parent = path.dirname(current); if (parent === current) break; current = parent;
    }
  }
  if (/(?:^|[\\/])(?:SYNC|Dropbox|OneDrive[^\\/]*|Desktop|Documents|CloudStorage|Mobile Documents)(?:[\\/]|$)/i.test(root)) usage('failure root is in a sync folder');
  await fs.mkdir(root, { recursive: true, mode: 0o700 });
  if (process.platform !== 'win32') await fs.chmod(root, 0o700);
}
async function atomicText(root, name, value) {
  await safeWriteRoot(root);
  const destination = path.join(root, name);
  const existing = await lstatOrNull(destination);
  if (existing && (!existing.isFile() || existing.isSymbolicLink() || existing.nlink !== 1)) usage('control destination refused');
  const temp = path.join(root, `.${name}.tmp-${process.pid}-${randomBytes(4).toString('hex')}`);
  const handle = await fs.open(temp, constants.O_CREAT | constants.O_EXCL | constants.O_WRONLY | (constants.O_NOFOLLOW ?? 0), 0o600);
  try { await handle.writeFile(value); await handle.sync(); } finally { await handle.close(); }
  try { await fs.rename(temp, destination); } finally { await fs.unlink(temp).catch(() => {}); }
}
// SHAPE29: the shared corpus of the shape-level learner (src/pure/shape-learner.mjs) — counts per shape key and form, the
// number of distinct sites, nothing else — exported from this log's act rows, or imported under the root as foreign evidence.
const isoNow = () => new Date().toISOString().replace(/\.\d{3}Z$/u, 'Z');
async function writeShapeFile(file, text) {
  const existing = await lstatOrNull(file);
  if (existing && (!existing.isFile() || existing.isSymbolicLink() || existing.nlink !== 1)) usage('export destination refused');
  const temp = `${file}.tmp-${process.pid}-${randomBytes(4).toString('hex')}`;
  const handle = await fs.open(temp, constants.O_CREAT | constants.O_EXCL | constants.O_WRONLY | (constants.O_NOFOLLOW ?? 0), 0o600);
  try { await handle.writeFile(text); await handle.sync(); } finally { await handle.close(); }
  try { await fs.rename(temp, file); } finally { await fs.unlink(temp).catch(() => {}); }
}
// A record an import placed (`apc failures import` writes them to a segment of session 00000000): this installation's
// own evidence excludes them, so a corpus exported here never re-exports another installation's rows (fix round 1).
const IMPORTED_RECORD = Symbol.for('apc.failures.importedRecord');
const importedSegment = file => /^seg-\d{8}-00000000-/u.test(path.basename(file));
// ACTUATE30: the route family's corpus is exported and imported the same way (src/pure/route-learner.mjs), its own file.
const CORPORA = Object.freeze({
  shape: { word: 'shape', command: 'import-shapes', file: 'shape-corpus.json', schema: SHAPE_CORPUS_SCHEMA, fold: foldShapeRows, rows: shapeCorpusRows, validate: validateShapeCorpus, merge: mergeShapeCorpora },
  route: { word: 'route', command: 'import-routes', file: 'route-corpus.json', schema: ROUTE_CORPUS_SCHEMA, fold: foldRouteRows, rows: routeCorpusRows, validate: validateRouteCorpus, merge: mergeRouteCorpora },
});
// ACCOUNT33: an account-lane row stays in this installation: of the account lane when it was written, or of a site known as an account site since.
function exportShapes(records, family = CORPORA.shape, accounts = new Set()) {
  const key = randomBytes(32);
  const index = family.fold(records.filter(row => row.kind === 'act' && row[IMPORTED_RECORD] !== true && !accountRow(row, accounts)), site => createHmac('sha256', key).update(site).digest('hex').slice(0, 16));
  return { schema: family.schema, at: isoNow(), rows: family.rows(index) };
}
async function importShapes(positional, root, family = CORPORA.shape) {
  const word = family.word;
  if (positional.length !== 1) usage(`${family.command} requires FILE`);
  const file = path.resolve(positional[0]);
  const stat = await lstatOrNull(file);
  if (!stat || !stat.isFile() || stat.isSymbolicLink()) usage(`${family.command} requires a regular file`);
  if (stat.size > 4 * 1048576) usage(`${word} corpus too large`);
  const bytes = await fs.readFile(file);
  if (bytes.length > 4 * 1048576) usage(`${word} corpus too large`);
  let doc; try { doc = JSON.parse(bytes.toString('utf8')); } catch { usage(`${word} corpus is not JSON`); }
  const valid = family.validate(doc); if (!valid.ok) usage(`${word} corpus refused at ${valid.path}`);
  // An export carries no imports of its own; the stored corpus keeps the digest of every file folded in, and the same file folds in once.
  if (doc.imports !== undefined) usage(`${word} corpus refused at $.imports`);
  const digest = createHash('sha256').update(bytes).digest('hex');
  await safeWriteRoot(root);
  return withFailureAccountLock(root, async () => {
    let text;
    try { text = await privateText(path.join(root, family.file), 'utf8', 4 * 1048576); }
    catch { usage(`stored ${word} corpus unreadable`); }
    let stored = { schema: family.schema, at: doc.at, rows: [] };
    if (text !== null) {
      try { stored = JSON.parse(text); } catch { usage(`stored ${word} corpus invalid`); }
      if (!family.validate(stored).ok) usage(`stored ${word} corpus invalid`);
    }
    if ((stored.imports ?? []).includes(digest)) usage(`${word} corpus already imported (the same file folds in once)`);
    if ((stored.imports ?? []).length >= 4096) usage(`${word} corpus imports full`);
    let merged;
    try { merged = family.merge(stored, doc, { at: isoNow() }); }
    catch { usage(`${word} corpus merge refused`); }
    merged.imports = [...(stored.imports ?? []), digest];
    if (!family.validate(merged).ok) usage(`${word} corpus merge refused`);
    const encoded = JSON.stringify(merged) + '\n';
    if (Buffer.byteLength(encoded, 'utf8') > 4 * 1048576) usage(`${word} corpus too large`);
    await atomicText(root, family.file, encoded);
    return { ok: true, root, imported: doc.rows.length, rows: merged.rows.length };
  });
}
async function touchControl(root, name) {
  await safeWriteRoot(root);
  if (await validControl(root, name)) return;
  const existing = await lstatOrNull(path.join(root, name)); if (existing) usage('invalid control file');
  const h = await fs.open(path.join(root, name), constants.O_WRONLY | constants.O_CREAT | constants.O_EXCL | (constants.O_NOFOLLOW ?? 0), 0o600);
  await h.close();
}
function pidFromSegment(file) { const match = /^seg-\d{8}-[a-f0-9]{8}-(\d+)-[a-f0-9]+-\d+\.jsonl$/.exec(path.basename(file)); return match ? Number(match[1]) : null; }
function alive(pid) { if (!pid) return false; try { process.kill(pid, 0); return true; } catch (error) { return error.code !== 'ESRCH'; } }
async function walk(root, visit, { source = false, membershipRoots = null } = {}) {
  const stat = await lstatOrNull(root); if (!stat || stat.isSymbolicLink()) return;
  if (!stat.isDirectory()) { if (stat.isFile()) await visit(root, stat); return; }
  const entries = await fs.readdir(root, { withFileTypes: true });
  if (membershipRoots && entries.some(entry => membershipMetadataName(entry.name))) membershipRoots.add(root);
  for (const entry of entries) {
    if (entry.isSymbolicLink() || ['.git', 'node_modules', 'sealed'].includes(entry.name)) continue;
    if (source && ['work', '.cache', '.next'].includes(entry.name)) continue;
    await walk(path.join(root, entry.name), visit, { source, membershipRoots });
  }
}
async function refusedInput(root, heldout) {
  if ((await lstatOrNull(root))?.isSymbolicLink()) usage('symlink input refused');
  for (const candidate of new Set([path.resolve(root), await realAncestor(path.resolve(root))])) {
    let current = candidate;
    for (let n = 0; n < 64; n++) {
      const basename = path.basename(current);
      if (basename === 'sealed' || basename === 'failure-log-hosted.noindex' || heldout.has(basename)
        || await lstatOrNull(path.join(current, 'HOSTED'))) usage('failure input is held-out or hosted');
      const parent = path.dirname(current); if (parent === current) break; current = parent;
    }
  }
}
async function heldoutList(root, override, required = false) {
  let list = override ? path.resolve(override) : null;
  if (!list && !required) {
    const pointer = await privateText(path.join(root, 'heldout-list'));
    if (pointer !== null) { list = pointer.trim(); if (!path.isAbsolute(list)) usage('invalid held-out list pointer'); }
  }
  if (!list) { if (required) usage('import requires --heldout-list'); return { list: null, tags: new Set() }; }
  let text; try { text = await fs.readFile(list, 'utf8'); } catch { usage('held-out list is missing or unreadable'); }
  const tags = new Set();
  for (const line of text.split(/\r?\n/)) { const tag = line.trim(); if (!tag || tag.startsWith('#')) continue; if (!safeRunText(tag)) usage('invalid held-out list'); tags.add(tag); }
  return { list, tags };
}
function runProjection(value) {
  const token = value?.token ?? value?.run_token ?? value?.APC_RUN_TOKEN ?? value?.run?.token;
  if (!/^[a-f0-9]{16}$/.test(token ?? '')) return null;
  let cls = value.class ?? value.run_class ?? value.APC_RUN_CLASS ?? value.run?.class;
  if (!['dev', 'diagnostic', 'heldout'].includes(cls)) cls = 'unclassified';
  const result = { token, class: cls };
  for (const key of ['tag', 'system', 'task', 'kit']) {
    const field = value[key] ?? value[`run_${key}`] ?? value[`APC_RUN_${key.toUpperCase()}`] ?? value.run?.[key];
    if (field !== undefined && !safeRunText(field)) return null;
    if (field !== undefined) result[key] = field;
  }
  const pass = value.pass ?? value.run_pass ?? value.APC_RUN_PASS ?? value.run?.pass;
  if (pass !== undefined) { if (!Number.isInteger(pass) || pass < 0 || pass > 99) return null; result.pass = pass; }
  if (/^H-/.test(result.task ?? '') || value.H2H_ALLOW_HELD_OUT) result.class = 'heldout';
  return result;
}
async function runMap(root, tags) {
  const runs = new Map();
  await walk(root, async file => {
    if (path.basename(file) !== 'run.json') return;
    runs.metadataPresent = true;
    try {
      const run = runProjection(JSON.parse(await fs.readFile(file, 'utf8')));
      if (run) {
        const previous = runs.get(run.token);
        if (previous && JSON.stringify(previous) !== JSON.stringify(run)) runs.set(run.token, null);
        else if (!runs.has(run.token)) runs.set(run.token, run);
      }
    } catch { /* unreadable or malformed run metadata is unclassified */ }
  });
  return runs;
}
async function visitSegment(file, visit, counts) {
  const input = createReadStream(file, { encoding: 'utf8' });
  let tail = '';
  try {
    for await (const chunk of input) {
      tail += chunk;
      let end;
      while ((end = tail.indexOf('\n')) !== -1) {
        const line = tail.slice(0, end); tail = tail.slice(end + 1);
        if (!line.trim()) continue;
        let row; try { row = JSON.parse(line); } catch { counts.malformed++; continue; }
        if (row?.schema !== 'apc-failure.v1') { counts.unknownSchema++; continue; }
        const result = validateFailureRecord(row);
        if (!result.ok) { counts.invalid++; continue; }
        counts.records++; await visit(row);
      }
      // A damaged or malicious line cannot grow the streaming buffer forever.
      if (tail.length > 1_048_576) { tail = ''; counts.malformed++; }
    }
    if (tail.trim()) counts.torn++;
  } finally { input.destroy(); }
}
function templateOnlyRecord(row, canonicalPartition = false) {
  if (!canonicalPartition && row.run?.class !== 'field') return row;
  if (row.facts) {
    const { tpl, errorTpl, ...facts } = row.facts;
    row = { ...row, facts: { ...facts, textDerived: false } };
    if (row.kind === 'fail') {
      const classified = failureClass(row.facts);
      if (classified) {
        const { op, ...cls } = classified;
        row = { ...row, cls: { ...cls, ...(row.cls?.facts ? { facts: row.cls.facts } : {}) } };
      }
    }
  }
  if (/^[^.]+\.unmapped\.t[0-9a-f]{8}$/u.test(row.cls?.id ?? '')) {
    const { detail, ...cls } = row.cls;
    row = { ...row, cls: { ...cls, id: row.cls.id.split('.').slice(0, 2).join('.') } };
  }
  if (typeof row.where?.path === 'string') {
    const template = addressTemplate({ host: 'localhost', path: row.where.path, lane: row.op?.lane,
      runClass: 'field', ...(canonicalPartition ? { partition: 'canonical' } : {}) });
    row = { ...row, where: { ...row.where, path: template.path } };
  }
  if (row.phrase) {
    const { d, k, sidecar, ...phrase } = row.phrase;
    row = { ...row, phrase };
  }
  return row;
}
async function readInputs(roots, { policy, heldout, since, external = false, sweep = true, includeLoopback = false, canonicalRoot, shapeRowClass = false } = {}) {
  const records = [], segments = [], accountHints = new Set(), membershipRoots = new Set(), counts = { records: 0, malformed: 0, unknownSchema: 0, invalid: 0, torn: 0, expired: 0, duplicate: 0, heldout: 0, unclassified: 0, hosted: 0, loopback: 0, listed: 0 };
  const seen = new Set(), now = Date.now(), floor = Math.max(now - policy.retentionDays * DAY, since ?? -Infinity);
  let unresolvedProof = false;
  for (const root of roots) {
    await refusedInput(root, heldout);
    // A writer may roll during the sweep. Read protection at each unlink,
    // never reuse a directory snapshot from an earlier candidate or pass.
    const currentSegment = async file => (await liveFailureSegments(path.dirname(file))).has(path.basename(file));
    const sized = [];
    if (sweep) await walk(root, async (file, stat) => {
      const name = path.basename(file);
      if ((name.endsWith('.phrase.jsonl') || /^phrase-key-\d{8}$/.test(name)) && stat.mtimeMs < now - 30 * DAY
        && !await currentSegment(file)) await fs.unlink(file).catch(() => {});
      else if (name.startsWith('seg-') && name.endsWith('.phrase.jsonl')) sized.push({ file, stat, proofFailure: false });
    });
    let map = new Map();
    if (external) {
      let metadataRoot = root;
      // A directly selected failure-log is conventionally two levels below run.json.
      if (path.basename(root) === 'failure-log') metadataRoot = path.basename(path.dirname(root)) === '_harness' ? path.dirname(path.dirname(root)) : path.dirname(root);
      map = await runMap(metadataRoot, heldout);
    }
    await walk(root, async (file, stat) => {
      if (!/^seg-.*\.jsonl$/.test(path.basename(file)) || file.endsWith('.phrase.jsonl')) return;
      // Nested hosted roots are refused too, not silently read.
      await refusedInput(path.dirname(file), heldout);
      segments.push({ file, bytes: stat.size });
      const canonicalRelative = canonicalRoot ? path.relative(canonicalRoot, file) : '..';
      const canonicalPartition = canonicalRoot && canonicalRelative !== '..' && !canonicalRelative.startsWith(`..${path.sep}`) && !path.isAbsolute(canonicalRelative);
      let newest = -Infinity, rows = 0, proofFailure = false;
      await visitSegment(file, row => {
        // Refusal is a property of the whole log, never of the selected report.
        // Keep it before time, duplicate, run, heldout, tier or site filtering.
        if (failureRecordIsMembershipProof(row)) proofFailure = true;
        if (row.cls?.id === 'log.disabled.failure_log_account_proof') unresolvedProof = true;
        if ((row.op?.lane === 'account' || row.kind === 'event' && row.lane === 'account') && row.where?.site) accountHints.add(row.where.site);
        for (const tally of row.rows ?? []) if (tally.lane === 'account' && tally.site) accountHints.add(tally.site);
        rows++; const at = Date.parse(row.at); newest = Math.max(newest, Number.isFinite(at) ? at : 0);
        if (!Number.isFinite(at) || at < floor) { counts.expired++; return; }
        if (seen.has(row.id)) { counts.duplicate++; return; } seen.add(row.id);
        // Historical canonical/field rows may predate the template-only rule.
        // Close stored field provenance before external metadata can relabel it.
        row = templateOnlyRecord(row, canonicalPartition);
        if (external && row.run?.token) {
          // Shape export accepts a writer-stamped class from a standalone root. Existing metadata remains authoritative,
          // including malformed/conflicting metadata: it must never be bypassed by a row's claim. Other readers keep their rule.
          const stamped = shapeRowClass && !map.metadataPresent && knownClass(row.run.class) ? row.run : null;
          row = { ...row, run: map.get(row.run.token) ?? stamped ?? { token: row.run.token, class: 'unclassified' } };
        }
        if (heldout.has(row.run?.tag)) { counts.listed++; return; }
        if (row.run?.class === 'heldout') { counts.heldout++; return; }
        if (!knownClass(row.run?.class)) { counts.unclassified++; return; }
        if (!includeLoopback && row.where?.site === 'loopback') { counts.loopback++; return; }
        if (row.kind === 'tally' && !includeLoopback) { const kept = row.rows.filter(item => item.site !== 'loopback'); counts.loopback += row.rows.length - kept.length; row = { ...row, rows: kept }; }
        if (importedSegment(file)) Object.defineProperty(row, IMPORTED_RECORD, { value: true });
        records.push(row);
      }, counts);
      if (sweep && !proofFailure && rows && newest < now - policy.retentionDays * DAY && stat.mtimeMs < now - 600_000 && !await currentSegment(file)) await fs.unlink(file).catch(() => {});
      else if (sweep) sized.push({ file, stat, proofFailure });
    }, { membershipRoots });
    if (sweep) {
      // Closed segments remain subject to the byte bound even when their
      // writer pid is alive. Only the marker's current segment is protected.
      let total = sized.reduce((sum, row) => sum + row.stat.size, 0);
      for (const row of sized.sort((a, b) => a.stat.mtimeMs - b.stat.mtimeMs || a.file.localeCompare(b.file))) {
        if (total <= policy.maxMiB * 1024 * 1024) break;
        if (row.proofFailure || await currentSegment(row.file)) continue;
        try { await fs.unlink(row.file); total -= row.stat.size; } catch {}
      }
    }
  }
  return { records, segments, counts, accountHints, membershipRoots, unresolvedProof };
}
function sinceTime(value, retentionDays) {
  if (!value) return Date.now() - Math.min(30, retentionDays) * DAY;
  if (/^[1-9][0-9]*d$/.test(value)) return Date.now() - Number(value.slice(0, -1)) * DAY;
  const at = Date.parse(value); if (!Number.isFinite(at)) usage('invalid --since'); return at;
}
const invalidMembershipMetadata = () => Object.assign(new Error(), { code: 'failure_log_membership_metadata' });
const unresolvedMembershipName = name => name.startsWith('.account-sites-pending-') || name.startsWith('.account-sites-damaged-');
const membershipMetadataName = name => name === 'account-sites' || name === '.account-sites-lock' || /^account-key-\d{8}$/u.test(name) || unresolvedMembershipName(name);
async function membershipText(file, encoding = 'utf8') {
  const before = await lstatOrNull(file), text = await privateText(file, encoding), after = await lstatOrNull(file);
  if (!before && text === null && !after) return { text: null, identity: null };
  const identity = stat => stat && [stat.dev, stat.ino, stat.size, stat.mtimeMs, stat.ctimeMs];
  if (text === null || JSON.stringify(identity(before)) !== JSON.stringify(identity(after))) throw invalidMembershipMetadata();
  return { text, identity: identity(after) };
}
async function refuseRetirement(root) {
  if (await lstatOrNull(path.join(root, '.account-sites-lock', 'retiring'))) throw invalidMembershipMetadata();
}
async function accountHistory(root, strict = false) {
  try {
    await refuseRetirement(root);
    let entries;
    try { entries = await fs.readdir(root); }
    catch (error) { if (!strict && error.code === 'ENOENT') return null; throw error; }
    // New proof cannot explain the unknown memberships of a damaged predecessor.
    // Refuse every marker prefix, including incomplete or malformed identities.
    if (entries.some(unresolvedMembershipName)) throw invalidMembershipMetadata();
    const historyFile = await membershipText(path.join(root, 'account-sites'));
    const history = historyFile.text ?? '';
    if (history && !history.endsWith('\n')) throw invalidMembershipMetadata();
    const digests = new Set(), keys = [], keyIds = new Set(), keyIdentities = [];
    for (const line of history.split('\n')) {
      if (!line.trim()) continue;
      const row = JSON.parse(line);
      if (!row || Object.keys(row).some(key => !['k', 'd'].includes(key)) || !/^[a-f0-9]{4}$/u.test(row.k) || !/^[a-f0-9]{32}$/u.test(row.d)) throw invalidMembershipMetadata();
      digests.add(`${row.k}:${row.d}`);
    }
    for (const name of entries.filter(name => /^account-key-\d{8}$/.test(name)).sort()) {
      const keyFile = await membershipText(path.join(root, name), null), key = keyFile.text; if (key?.length !== 32) throw invalidMembershipMetadata();
      const id = createHash('sha256').update(key).digest('hex').slice(0, 4);
      keyIds.add(id); keys.push([id, key]); keyIdentities.push([name, keyFile.identity, key.toString('hex')]);
    }
    // A damaged or missing key makes every unmatched digest unresolved. Do not
    // treat that uncertainty as evidence that a previously public site is safe.
    if ([...digests].some(value => !keyIds.has(value.slice(0, 4)))) throw invalidMembershipMetadata();
    // Catch a concurrent writer moving damage aside between the first listing
    // and our history read; a temporarily absent active file proves nothing.
    if ((await fs.readdir(root)).some(unresolvedMembershipName)) throw invalidMembershipMetadata();
    await refuseRetirement(root);
    return { history, digests, keys, snapshot: JSON.stringify([historyFile.identity, history, keyIdentities]) };
  } catch { throw invalidMembershipMetadata(); }
}
async function membershipSnapshot(roots, canonical, heldout) {
  const privacyRoots = new Set([canonical, ...roots]);
  // Discover nested metadata-only roots before opening the first segment. A
  // purge may erase their last membership entry while segment bytes are buffered.
  for (const root of roots) {
    await refusedInput(root, heldout);
    await walk(root, async file => {
      if (/^seg-.*\.jsonl$/u.test(path.basename(file)) && !file.endsWith('.phrase.jsonl')) privacyRoots.add(path.dirname(file));
    }, { membershipRoots: privacyRoots });
  }
  const snapshot = new Map();
  for (const root of [...privacyRoots].sort()) snapshot.set(root, await accountHistory(root));
  return snapshot;
}
const membershipIdentity = snapshot => JSON.stringify([...snapshot].map(([root, proof]) => [root, proof?.snapshot ?? null]));
async function accountSites(records, roots, env, strict = false, snapshot = null) {
  const sites = new Set();
  for (const row of records) {
    if (row.cls?.id === 'log.disabled.failure_log_account_proof') throw invalidMembershipMetadata();
    if ((row.op?.lane === 'account' || row.kind === 'event' && row.lane === 'account') && row.where?.site) sites.add(row.where.site);
    for (const tally of row.rows ?? []) if (tally.lane === 'account' && tally.site) sites.add(tally.site);
  }
  const allSites = new Set(records.flatMap(row => [row.where?.site, ...(row.rows ?? []).map(tally => tally.site)]).filter(Boolean));
  for (const root of roots) {
    const proof = snapshot ? snapshot.get(root) : await accountHistory(root, strict); if (!proof) continue;
    for (const [id, key] of proof.keys) for (const site of allSites) {
      if (proof.digests.has(`${id}:${createHmac('sha256', key).update(site).digest('hex').slice(0, 32)}`)) sites.add(site);
    }
  }
  const settingsPath = resolveApcSettingsPath({ env, home: env.HOME ?? homedir() });
  try {
    const settings = JSON.parse(await fs.readFile(settingsPath, 'utf8'));
    if (!settings || typeof settings !== 'object' || Array.isArray(settings)
      || settings.siteAccounts !== undefined && !Array.isArray(settings.siteAccounts)) throw invalidMembershipMetadata();
    for (const row of settings.siteAccounts ?? []) {
      if (row === null || typeof row !== 'object' && typeof row !== 'string' || Array.isArray(row)) throw invalidMembershipMetadata();
      if (typeof row === 'object' && 'origin' in row && canonicalSiteOrigin(row.origin) !== row.origin) throw invalidMembershipMetadata();
      const sources = typeof row === 'string' ? [row] : ['site', 'origin', 'url'].filter(key => key in row).map(key => row[key]);
      if (!sources.length) throw invalidMembershipMetadata();
      for (const source of sources) {
        if (typeof source !== 'string' || !source) throw invalidMembershipMetadata();
        const url = new URL(source.includes('://') ? source : `https://${source}`);
        if (!['http:', 'https:'].includes(url.protocol) || !url.hostname) throw invalidMembershipMetadata();
        const site = siteDomain(url.hostname);
        if (site) sites.add(site);
      }
    }
  } catch (error) {
    // Absence is optional; unreadable or damaged account classification is not.
    // A dangling link is damage even though readFile reports ENOENT.
    if (error.code !== 'ENOENT' || await lstatOrNull(settingsPath)) throw invalidMembershipMetadata();
  }
  return sites;
}
// Import publishes membership first, under the canonical key rather than a source key.
async function persistImportedAccountSites(root, sites) {
  // Resolve the complete canonical proof, including keys and preserved damage,
  // before publishing even an import that brings no new account memberships.
  const { history: previous } = await accountHistory(root, true);
  if (!sites.size) return;
  const now = Date.now(), names = (await fs.readdir(root)).filter(name => /^account-key-\d{8}$/u.test(name)).sort().reverse();
  const current = names.find(name => now - Date.parse(name.slice(-8).replace(/(\d{4})(\d{2})(\d{2})/u, '$1-$2-$3') + 'T00:00:00Z') < 90 * DAY);
  const name = current ?? `account-key-${new Date(now).toISOString().slice(0, 10).replaceAll('-', '')}`;
  if (!current) {
    const temporary = path.join(root, `.${name}.tmp-${process.pid}-${randomBytes(4).toString('hex')}`);
    const handle = await fs.open(temporary, constants.O_CREAT | constants.O_EXCL | constants.O_WRONLY | (constants.O_NOFOLLOW ?? 0), 0o600);
    try { await handle.writeFile(randomBytes(32)); await handle.sync(); } finally { await handle.close(); }
    try { await fs.link(temporary, path.join(root, name)); } catch (error) { if (error.code !== 'EEXIST') throw error; }
    finally { await fs.unlink(temporary).catch(() => {}); }
  }
  const key = await privateText(path.join(root, name), null);
  if (key?.length !== 32) throw new Error('canonical account key invalid');
  const keyId = createHash('sha256').update(key).digest('hex').slice(0, 4);
  const known = new Set(previous.split('\n').filter(Boolean));
  const lines = [...sites].map(site => JSON.stringify({ k: keyId, d: createHmac('sha256', key).update(site).digest('hex').slice(0, 32) })).filter(line => !known.has(line));
  if (lines.length) {
    const handle = await fs.open(path.join(root, 'account-sites'), constants.O_CREAT | constants.O_APPEND | constants.O_WRONLY | (constants.O_NOFOLLOW ?? 0), 0o600);
    try {
      const stat = await handle.stat();
      if (!stat.isFile() || stat.nlink !== 1 || process.getuid && stat.uid !== process.getuid() || process.platform !== 'win32' && (stat.mode & 0o777) !== 0o600) throw new Error('canonical account history invalid');
      await handle.writeFile(lines.join('\n') + '\n'); await handle.sync();
    } finally { await handle.close(); }
  }
}

function redactSites(value, account, policy, localNames, key) {
  const digest = site => `account-site:${createHmac('sha256', key).update(site).digest('hex').slice(0, 12)}`;
  const walkValue = item => {
    if (Array.isArray(item)) return item.map(walkValue);
    if (!item || typeof item !== 'object') return item;
    const result = {};
    for (const [name, child] of Object.entries(item)) {
      if (name === 'site' && typeof child === 'string' && !localNames && account.has(child) && !policy.exportAccountSites.includes(child)) result[name] = digest(child);
      else result[name] = walkValue(child);
    }
    return result;
  };
  return walkValue(value);
}
function pointer(record) {
  if (record.run?.tag) return `${record.run.tag}/${record.run.system ?? 'unknown'}/${record.run.task ?? 'unknown'}#c${record.op?.call ?? 0}`;
  return `${record.session?.id8 ?? 'unknown'}/${record.session?.epoch ?? 0}:${record.session?.journalSeq ?? 'none'}`;
}
function filterRecord(row, opts) {
  if (opts.class && row.run?.class !== opts.class) return false;
  if (row.kind !== 'tally' && opts.tier && row.host?.tier !== opts.tier) return false;
  if (row.kind !== 'tally' && opts['tier-source'] === 'declared' && row.host?.tierSource !== 'declared') return false;
  if (opts.site && row.where?.site !== opts.site && !(row.rows ?? []).some(item => item.site === opts.site)) return false;
  if (opts.build && row.build?.commit !== opts.build) return false;
  if (opts.tag && row.run?.tag !== opts.tag) return false;
  return true;
}
function selectedTally(row, opts) {
  return (!opts.site || row.site === opts.site) && (!opts.tier || row.tier === opts.tier)
    && (opts['tier-source'] !== 'declared' || row.tierSource === 'declared');
}
function classAtLevel(id, record, opts) {
  if (opts.level === 'family') return record.cls?.family ?? id.split('.')[1] ?? id;
  if (opts.level === 'op') return id.split('.').slice(0, 2).join('.');
  if (opts.level === 'area') return `${id}:${record.where?.area?.region ?? 'unknown'}`;
  return id;
}
function tallyWindows(records, opts) {
  const windows = new Map();
  for (const row of records.filter(record => record.kind === 'tally')) {
    const key = JSON.stringify([row.id.split('-').slice(0, 3).join('-'), row.session?.id8, row.run, row.window, row.v]);
    let window = windows.get(key);
    if (!window) windows.set(key, window = { window: row.window, parts: row.parts, received: new Map(), rows: [], calls: 0, turns: 0, control: 0, selectedWholeWindow: true, runClass: row.run?.class, kit: row.run?.kit ?? null, runKey: row.run?.token ?? row.session?.id8 ?? row.id });
    if (window.received.has(row.part)) continue; window.received.set(row.part, true);
    for (const original of row.rows) {
      const item = { ...original, tierSource: original.tierSource ?? row.host?.tierSource ?? 'none' };
      if (selectedTally(item, opts)) window.rows.push(item);
      else window.selectedWholeWindow = false;
    }
    if (row.part === 1) for (const name of ['calls', 'turns', 'control', 'dropped', 'suppressed']) window[name] = row[name] ?? 0;
  }
  return [...windows.values()].map(({ received, ...window }) => ({ ...window, complete: received.size === window.parts }));
}
function foldMinimal(records, opts) {
  const groups = new Map(), failureIds = new Map(), costs = new Map(), closedFailureIds = new Set();
  // Select by the shared report filters, before show narrows the current class.
  // Otherwise a chain moves to the shown class (or loses historical costs when
  // its stored class differs from the reclassification used below).
  const selectedFailures = new Set(records.filter(record => record.kind === 'fail' && filterRecord(record, opts)).map(record => record.id));
  for (const record of records) if (record.kind === 'close') {
    // A close has no host or address. Join it to selected failures first, then
    // attribute a multi-failure chain once to its first selected failure.
    const first = record.of?.find(id => selectedFailures.has(id)); if (first && !costs.has(first)) costs.set(first, record.cost ?? {});
    for (const id of record.of ?? []) closedFailureIds.add(id);
  }
  for (const original of records) {
    if (!['fail', 'event', 'client', 'log'].includes(original.kind)) continue;
    const record = original.kind === 'fail' && original.facts ? { ...original, cls: failureClass(original.facts) ?? original.cls } : original;
    if (!record.cls?.id || !filterRecord(record, opts)) continue;
    if (opts.action === 'show' && record.cls.id !== opts.positional[0] && !record.cls.id.startsWith(`${opts.positional[0]}.`)) continue;
    const id = classAtLevel(record.cls.id, record, opts);
    const partitionKey = JSON.stringify([id, record.run?.class, record.run?.kit ?? null]);
    let group = groups.get(partitionKey);
    if (!group) groups.set(partitionKey, group = { id, family: record.cls.family ?? record.cls.id.split('.')[1], replies: 0, quiet: 0, reported: 0, runsSet: new Set(), sitesMap: new Map(), ops: {}, tiers: {}, builds: {}, regions: {}, pointers: [], tierTurnsLost: {}, turnsLost: 0, engineMs: 0, wallMs: 0, chains: 0, firstBuild: record.build?.commit ?? null, runClass: record.run?.class, kit: record.run?.kit ?? null });
    const operation = record.op?.name ?? record.cls.id.split('.')[0]; group.ops[operation] = (group.ops[operation] ?? 0) + 1;
    group.replies++; if (record.cls.quiet) group.quiet++; if (record.cls.reported) group.reported++;
    group.runsSet.add(record.run?.token ?? `${record.session?.key ?? ''}:${record.session?.id8 ?? record.id}`);
    const site = record.where?.site ?? null, template = record.where?.path ?? null;
    const siteKey = JSON.stringify([site, template]);
    const siteRow = group.sitesMap.get(siteKey) ?? { site, path: template, n: 0 }; siteRow.n++; group.sitesMap.set(siteKey, siteRow);
    for (const [key, value] of [['tiers', record.host?.tier ?? 'unknown'], ['builds', record.build?.commit ?? 'unknown'], ['regions', record.where?.area?.region ?? 'unknown']]) group[key][value] = (group[key][value] ?? 0) + 1;
    group.pointers.push({ at: record.at, op: record.op?.name ?? null, lane: record.op?.lane ?? null, site, path: template, pointer: pointer(record) });
    const cost = costs.get(record.id);
    if (cost) { const tier = record.host?.tier ?? 'unknown'; group.tierTurnsLost[tier] = (group.tierTurnsLost[tier] ?? 0) + (cost.turns ?? 0); group.chains++; group.turnsLost += cost.turns ?? 0; group.engineMs += cost.engineMs ?? 0; group.wallMs += cost.wallMs ?? 0; }
    else if (!closedFailureIds.has(record.id)) group.engineMs += record.cost?.engineMs ?? record.ms ?? 0;
    failureIds.set(record.id, id);
  }
  const allRuns = new Set(records.map(record => record.run?.token ?? record.session?.id8).filter(Boolean));
  const classes = [...groups.values()].map(({ runsSet, sitesMap, ...group }) => {
    const sites = [...sitesMap.values()].sort((a, b) => b.n - a.n), distinctSites = new Set(sites.map(row => row.site).filter(Boolean)).size;
    return { ...group, runs: runsSet.size, runsAffectedShare: allRuns.size ? runsSet.size / allRuns.size : 0, distinctSites, sites,
      turnsPerOccurrence: group.replies ? group.turnsLost / group.replies : 0, pointers: group.pointers.sort((a, b) => b.at.localeCompare(a.at)).slice(0, 5) };
  }).sort((a, b) => b.turnsLost - a.turnsLost || b.engineMs - a.engineMs || b.replies - a.replies || a.id.localeCompare(b.id));
  // Fold the deepest pending leaves first, merging any parent already present.
  // A shallower leaf must meet its descendants before applying the evidence floor.
  let ranking = classes;
  if (!opts.level || opts.level === 'detail') {
    const evidence = row => row.replies >= 3 && row.runs >= 2;
    const keyOf = row => JSON.stringify([row.id, row.runClass, row.kit]);
    const pending = new Map(classes.map(row => [keyOf(row), row]));
    for (;;) {
      const depth = Math.max(2, ...[...pending.values()].filter(row => !evidence(row)).map(row => row.id.split('.').length));
      if (depth <= 2) break;
      const children = [...pending.values()].filter(row => !evidence(row) && row.id.split('.').length === depth);
      for (const child of children) {
        pending.delete(keyOf(child));
        const parentId = child.id.split('.').slice(0, -1).join('.'), parentKey = keyOf({ ...child, id: parentId });
        const sibling = pending.get(parentKey);
        const members = sibling ? [sibling, child] : [child];
        const parent = { ...child, id: parentId, sites: [], pointers: [], leafIds: [], ops: {}, tiers: {}, builds: {}, regions: {}, tierTurnsLost: {} };
        for (const field of ['replies', 'quiet', 'reported', 'turnsLost', 'engineMs', 'wallMs', 'chains']) parent[field] = 0;
        for (const row of members) {
          parent.leafIds.push(...(row.leafIds ?? [row.id]));
          for (const field of ['replies', 'quiet', 'reported', 'turnsLost', 'engineMs', 'wallMs', 'chains']) parent[field] += row[field];
          for (const field of ['ops', 'tiers', 'builds', 'regions', 'tierTurnsLost']) for (const [name, n] of Object.entries(row[field])) parent[field][name] = (parent[field][name] ?? 0) + n;
          parent.sites.push(...row.sites); parent.pointers.push(...row.pointers);
        }
        const runs = new Set();
        for (const group of groups.values()) if (parent.leafIds.includes(group.id) && group.runClass === parent.runClass && group.kit === parent.kit) for (const run of group.runsSet) runs.add(run);
        parent.runs = runs.size; parent.runsAffectedShare = allRuns.size ? runs.size / allRuns.size : 0;
        const sites = new Map();
        for (const row of parent.sites) { const key = JSON.stringify([row.site, row.path]); const item = sites.get(key) ?? { site: row.site, path: row.path, n: 0 }; item.n += row.n; sites.set(key, item); }
        parent.sites = [...sites.values()].sort((a, b) => b.n - a.n); parent.distinctSites = new Set(parent.sites.map(row => row.site).filter(Boolean)).size;
        parent.pointers = parent.pointers.sort((a, b) => b.at.localeCompare(a.at)).slice(0, 5); parent.turnsPerOccurrence = parent.turnsLost / parent.replies;
        pending.set(parentKey, parent);
      }
    }
    ranking = [...pending.values()];
  }
  const tallies = tallyWindows(records.filter(row => filterRecord(row, opts)), opts);
  // Per-site denominators use each row once after tally-part reassembly.
  for (const group of [...classes, ...ranking]) for (const site of group.sites) {
    site.total = tallies.filter(window => window.runClass === group.runClass && window.kit === group.kit).flatMap(window => window.rows)
      .filter(row => row.site === site.site && Object.hasOwn(group.ops, row.op) && (!opts.tier || row.tier === opts.tier)).reduce((sum, row) => sum + row.n, 0);
    site.rate = site.total ? site.n / site.total : null;
  }
  const denominators = new Map();
  for (const window of tallies) {
    const tiers = [...new Set(window.rows.map(row => row.tier))];
    if (!window.complete || !window.selectedWholeWindow || tiers.length !== 1) continue;
    const key = JSON.stringify([window.runClass, window.kit, tiers[0]]);
    let value = denominators.get(key); if (!value) denominators.set(key, value = { turns: 0, runs: new Set() });
    value.turns += window.turns; value.runs.add(window.runKey);
  }
  const weights = { light: 1, standard: 1, strong: 1, unknown: 1 };
  if (opts.weight) {
    for (const item of opts.weight.split(',')) { const [tier, text] = item.split('='); const value = Number(text); if (!Object.hasOwn(weights, tier) || !Number.isFinite(value) || value <= 0 || value > 100) usage('invalid --weight'); weights[tier] = value; }
  }
  for (const group of new Set([...classes, ...ranking])) {
    let numerator = 0, weight = 0;
    for (const tier of Object.keys(weights)) {
      const denom = denominators.get(JSON.stringify([group.runClass, group.kit, tier]));
      if (!denom || denom.runs.size < 20 || denom.turns <= 0) continue;
      numerator += ((group.tierTurnsLost[tier] ?? 0) / denom.turns * 100) * weights[tier]; weight += weights[tier];
    }
    group.crossTierScore = weight ? numerator / weight : null;
    group.scoreBasis = opts.tier ? 'turns' : weight ? 'mean turns lost per 100 turns (tiers with at least 20 runs)' : 'turns (insufficient tier denominators)';
    const partitionRuns = new Set(records.filter(row => row.run?.class === group.runClass && (row.run?.kit ?? null) === group.kit).map(row => row.run?.token ?? row.session?.id8).filter(Boolean));
    group.runsAffectedShare = partitionRuns.size ? group.runs / partitionRuns.size : 0;
  }
  const normalized = !opts.tier && ranking.length > 0 && ranking.every(row => row.crossTierScore !== null);
  const rankingUnit = normalized ? 'mean turns lost per 100 turns' : 'turns lost';
  for (const group of new Set([...classes, ...ranking])) { group.rankingUnit = rankingUnit; group.rankScore = normalized ? group.crossTierScore : group.turnsLost; }
  ranking.sort((a, b) => b.rankScore - a.rankScore || b.engineMs - a.engineMs || a.id.localeCompare(b.id));
  return { rankingUnit, ranked: ranking.filter(row => row.replies >= 3 && row.runs >= 2 && row.distinctSites >= 2),
    siteConcentrated: ranking.filter(row => row.replies >= 3 && row.runs >= 2 && row.distinctSites === 1),
    belowEvidence: ranking.filter(row => row.replies < 3 || row.runs < 2 || row.distinctSites === 0), classes, tallies };
}
async function verdictRows(file, heldout) {
  if (!file) return [];
  let text; try { text = await fs.readFile(path.resolve(file), 'utf8'); } catch { usage('--runs is missing or unreadable'); }
  let rows;
  try { const parsed = JSON.parse(text); rows = Array.isArray(parsed) ? parsed : [parsed]; }
  catch { try { rows = text.split(/\r?\n/).filter(Boolean).map(line => JSON.parse(line)); } catch { usage('--runs requires JSONL'); } }
  return rows.filter(row => row && !row.heldout && !heldout.has(row.tag) && (row.run === undefined || typeof row.run === 'string') && ['pass', 'fail', null].includes(row.judged));
}
function joinVerdicts(folded, rows, records) {
  const byRun = new Map(rows.filter(row => typeof row.run === 'string').map(row => [row.run, row]));
  for (const group of new Set([...folded.classes, ...folded.ranked, ...folded.siteConcentrated, ...folded.belowEvidence])) {
    const members = records.filter(row => row.run?.token && row.kind === 'fail' && row.run.class === group.runClass && (row.run.kit ?? null) === group.kit
      && (failureClass(row.facts)?.id ?? row.cls?.id)?.startsWith(group.id));
    const tokens = [...new Set(members.map(row => row.run.token))];
    const judged = tokens.map(token => byRun.get(token)).filter(row => row && ['pass', 'fail'].includes(row.judged));
    group.judgedRuns = judged.length; group.judgedFailShare = judged.length ? judged.filter(row => row.judged === 'fail').length / judged.length : null;
  }
  return rows.filter(row => row.build && records.some(record => record.run?.token === row.run && record.build?.commit && record.build.commit !== row.build)).length;
}
function localTime(value) { return value ? new Intl.DateTimeFormat(undefined, { month: 'short', day: 'numeric', hour: 'numeric', minute: '2-digit', hour12: true }).format(new Date(value)) : 'none'; }
function textReport(report, action) {
  const h = report.header;
  const lines = [`log ${localTime(h.first)} – ${localTime(h.last)} · ${h.segments} segments · ${h.records} records · ${h.unknownSchema} skipped (schema) · input digest ${h.inputDigest}`,
    `excluded: held-out ${h.heldout}, unclassified ${h.unclassified}, listed ${h.listed}, hosted ${h.hosted}, loopback ${h.loopback}; malformed ${h.malformed}, invalid ${h.invalid}, torn ${h.torn}`,
    'builds identify committed source; uncommitted edits cannot be seen'];
  // BUNDLE31: one line per report for the verification sources' tally, only when the scope holds act or request rows.
  const sourcesLine = report.sources ? actSourceLine(report.sources) : null;
  if (sourcesLine) lines.push(sourcesLine);
  const append = (title, rows) => {
    lines.push(title);
    for (const row of rows) {
      const labels = row.registry?.map(item => item.id).join(', ');
      lines.push(`${labels ? `${labels} | ` : ''}${row.id} [${row.runClass}${row.kit ? ` / ${row.kit}` : ''}] · ${row.runs} runs · ${row.replies} replies · ${row.turnsLost} turns lost · mean/100 turns ${row.crossTierScore === null ? 'n/a' : row.crossTierScore.toFixed(3)} · APC ${(row.engineMs / 1000).toFixed(2)} s · wall ${(row.wallMs / 1000).toFixed(2)} s · ${row.distinctSites} sites`);
      for (const label of row.registry ?? []) if (label.firedAfterFix) lines.push(`  ${label.id}: fired after its fix${label.firedAfterFix === 'date' ? ' (by date; ancestry unknown)' : ''}`);
      for (const site of row.sites) lines.push(`  ${site.site ?? 'no address'} ${site.path ?? ''} ${site.n}${site.total ? `/${site.total}` : ''}`);
      if (action === 'show') { lines.push(`  tiers ${JSON.stringify(row.tiers)}; builds ${JSON.stringify(row.builds)}; regions ${JSON.stringify(row.regions)}`); for (const p of row.pointers) lines.push(`  ${localTime(p.at)} ${p.pointer}`); }
    }
  };
  // COLLECT32: one line per probed form, only when the scope holds probe rows.
  if (report.probes) lines.push(...actProbeLines(report.probes));
  if (action === 'show') append('class detail', report.classes);
  else { append(`ranked by ${report.rankingUnit}`, report.ranked); append('site-concentrated: generic fix only', report.siteConcentrated); append('below evidence floor (3 replies, 2 runs, 2 sites)', report.belowEvidence); }
  return lines.join('\n') + '\n';
}

/** Identical scope for T-G3 and the landing guard. No scratch directory is read. */
export async function collectSiteScanFiles(root) {
  const files = new Map();
  const add = async file => {
    const relative = path.relative(root, file).split(path.sep).join('/');
    if (!SOURCE_EXTENSIONS.has(path.extname(file)) || relative.startsWith('src/vendor/') || relative === 'src/task-done-grammar/tldts-r2.cjs' || relative.startsWith('apps/protocolis-ui/dist/')) return;
    const stat = await lstatOrNull(file); if (!stat?.isFile() || stat.isSymbolicLink()) return;
    let text = await fs.readFile(file, 'utf8');
    // Registry class names use the same vocabulary guard. Its evidence contains
    // document filenames (including real TLD extensions), not host rules; the
    // generated view is checked against the renderer separately.
    if (relative === 'failure-registry/registry.json') {
      text = JSON.stringify(JSON.parse(text).classes.map(row => ({ name: row.name })), null, 2);
    }
    files.set(relative, { path: relative, text, kind: file.endsWith('.json') ? 'json' : file.endsWith('.md') ? 'md' : 'js' });
  };
  for (const directory of ['src', 'research/experiments/exp239-warm-session-owner']) await walk(path.join(root, directory), add, { source: true });
  await add(path.join(root, 'failure-registry', 'registry.json'));
  let manifest; try { manifest = JSON.parse(await fs.readFile(path.join(root, 'package.json'), 'utf8')); } catch { usage('guard tree has no readable package.json'); }
  for (const entry of manifest.files ?? []) {
    if (entry.includes('*')) {
      const directory = path.dirname(entry), pattern = path.basename(entry), pieces = pattern.split('*');
      await walk(path.join(root, directory), async file => {
        const basename = path.basename(file);
        if (pieces.length === 2 && basename.startsWith(pieces[0]) && basename.endsWith(pieces[1]) && path.dirname(file) === path.join(root, directory)) await add(file);
      }, { source: true });
    } else await walk(path.join(root, entry), add, { source: true });
  }
  return [...files.values()].sort((a, b) => a.path.localeCompare(b.path));
}
export function siteLiteralCounts(files) {
  const byFile = {};
  for (const hit of scanTree(files, { domainOf: siteDomain, allow: allowedSiteLiteral })) {
    const counts = byFile[hit.path] ??= {}; counts[hit.domain] = (counts[hit.domain] ?? 0) + 1;
  }
  return Object.fromEntries(Object.entries(byFile).sort(([a], [b]) => a.localeCompare(b)).map(([file, counts]) => [file, Object.fromEntries(Object.entries(counts).sort(([a], [b]) => a.localeCompare(b)))]));
}
function ratchetHits(files, baseline, baselineFiles = null) {
  const current = scanTree(files, { domainOf: siteDomain, allow: allowedSiteLiteral }), grouped = new Map();
  for (const hit of current) { const key = `${hit.path}\n${hit.domain}`; const list = grouped.get(key) ?? []; list.push(hit); grouped.set(key, list); }
  const lines = source => new Map(source.map(file => [file.path, file.text.split(/\r?\n/u)]));
  const currentLines = lines(files), previousLines = baselineFiles && lines(baselineFiles), admitted = new Map();
  const signature = (hit, sourceLines) => JSON.stringify([hit.path, hit.domain, sourceLines.get(hit.path)?.[hit.line - 1]?.trim() ?? '']);
  if (baselineFiles) for (const hit of scanTree(baselineFiles, { domainOf: siteDomain, allow: allowedSiteLiteral })) {
    const key = signature(hit, previousLines); admitted.set(key, (admitted.get(key) ?? 0) + 1);
  }
  const hits = []; let failures = 0;
  for (const occurrences of grouped.values()) {
    const first = occurrences[0], extra = occurrences.length - (baseline[first.path]?.[first.domain] ?? 0);
    if (extra <= 0) continue;
    failures += extra;
    // Counts alone cannot identify an insertion's line. Report every candidate
    // rather than falsely naming whichever old occurrence happens to be last.
    if (!baselineFiles) { hits.push(...occurrences); continue; }
    for (const hit of occurrences) {
      const key = signature(hit, currentLines), remaining = admitted.get(key) ?? 0;
      if (remaining) admitted.set(key, remaining - 1); else hits.push(hit);
    }
  }
  return { hits, failures };
}
async function classifyInput(input, output) {
  const lines = createInterface({ input, crlfDelay: Infinity });
  for await (const line of lines) {
    if (!line.trim()) continue;
    let row; try { row = JSON.parse(line); } catch { usage('classify expects JSONL objects'); }
    if (!row || !['owner', 'projected'].includes(row.shape ?? 'owner')) usage('invalid classify shape');
    const reply = projectedReply(row.reply);
    const projectedError = failureErrorProjection({ op: row.op }, reply);
    const derived = { withholdError: projectedError.withholdError, errorTpl: projectedError.errorTpl };
    if (projectedError.shaped) derived.tpl = createHash('sha256').update('apc-failure-tpl-v1').update(projectedError.shaped).digest('hex').slice(0, 16);
    const facts = projectFacts({ command: { op: row.op }, payload: reply, lane: 'chrome', landing: null, flags: { delivered: true }, shape: row.shape ?? 'owner', derived });
    output.write(JSON.stringify({ op: facts.op, cls: failureClass(facts) }) + '\n');
  }
  return 0;
}
async function importRecords(directories, root, policy, list, env) {
  if (!directories.length) usage('import requires a directory');
  await safeWriteRoot(root);
  const sources = [...new Set(directories.map(value => path.resolve(value)))];
  const lockedRoots = new Set([root, ...sources]);
  for (const source of sources) {
    await refusedInput(source, list.tags);
    await walk(source, async file => {
      if (/^seg-.*\.jsonl$/u.test(path.basename(file)) && !file.endsWith('.phrase.jsonl')) lockedRoots.add(path.dirname(file));
    }, { membershipRoots: lockedRoots });
  }
  const roots = [...new Set(await Promise.all([...lockedRoots].map(directory => fs.realpath(directory))))].sort();
  const heldRoots = new Set(roots);
  const locked = index => index === roots.length ? importRecordsLocked(sources, root, policy, list, env, heldRoots)
    : withFailureAccountLock(roots[index], () => locked(index + 1));
  return locked(0);
}
async function importRecordsLocked(sources, root, policy, list, env, heldRoots) {
  const existing = new Set(), candidates = [], totals = { imported: 0, duplicate: 0, invalid: 0, heldout: 0, unclassified: 0, malformed: 0, unknownSchema: 0, records: 0, torn: 0 };
  await walk(root, async file => {
    if (/^seg-.*\.jsonl$/.test(path.basename(file)) && !file.endsWith('.phrase.jsonl')) await visitSegment(file, row => { existing.add(row.id); candidates.push(row); }, totals);
  });
  const accepted = [], memberships = new Set(), metadataRoots = new Set();
  for (const directory of sources) {
    await refusedInput(directory, list.tags);
    const metadataRoot = path.basename(directory) === 'failure-log' ? (path.basename(path.dirname(directory)) === '_harness' ? path.dirname(path.dirname(directory)) : path.dirname(directory)) : directory;
    const runs = await runMap(metadataRoot, list.tags), sourceRecords = [], sourceRoots = new Set([directory]);
    await walk(directory, async file => {
      if (!/^seg-.*\.jsonl$/.test(path.basename(file)) || file.endsWith('.phrase.jsonl')) return;
      await refusedInput(path.dirname(file), list.tags);
      if (!heldRoots.has(await fs.realpath(path.dirname(file)))) usage('failure input changed during import');
      sourceRoots.add(path.dirname(file));
      await visitSegment(file, original => {
        sourceRecords.push(original);
        const run = runs.get(original.run?.token);
        if (run && (list.tags.has(run.tag) || run.class === 'heldout')) { totals.heldout++; return; }
        if (!run || !['dev', 'diagnostic'].includes(run.class)) { totals.unclassified++; return; }
        // Destination privacy applies before the canonical bytes are published,
        // even while run metadata retains its diagnostic/dev provenance.
        const record = templateOnlyRecord({ ...original, run }, true);
        if (!validateFailureRecord(record).ok) { totals.invalid++; return; }
        if (existing.has(record.id)) { totals.duplicate++; return; }
        if (Date.parse(record.at) < Date.now() - policy.retentionDays * DAY) return;
        existing.add(record.id); accepted.push(record); totals.imported++;
      }, totals);
    }, { membershipRoots: sourceRoots });
    candidates.push(...sourceRecords);
    for (const sourceRoot of sourceRoots) {
      if (!heldRoots.has(await fs.realpath(sourceRoot))) usage('failure input changed during import');
      metadataRoots.add(sourceRoot);
    }
  }
  // Account membership can outlive the last flushed tally. Resolve each source
  // key against all available site names, including earlier canonical imports.
  const candidateSites = new Set(candidates.flatMap(row => [row.where?.site, ...(row.rows ?? []).map(item => item.site)]).filter(Boolean));
  // (ACCOUNT33: this root's own history counts too: a site known here as an account site stays out of what is imported into it.)
  for (const site of await accountSites(candidates, [...new Set([...metadataRoots, root])], env, true)) if (candidateSites.has(site)) memberships.add(site);
  await persistImportedAccountSites(root, memberships);
  await atomicText(root, 'heldout-list', list.list + '\n');
  // ACCOUNT33: learner input and rule rows stay local; failure records remain available under the published membership mask.
  const publishable = [];
  for (const record of accepted) {
    const lines = record.kind === 'tally' ? record.rows.filter(line => !accountTallyLine(line, memberships)) : null;
    if ((['act', 'request'].includes(record.kind) && accountRow(record, memberships)) || learnedRuleRow(record) || lines?.length === 0) { totals.imported--; totals.account = (totals.account ?? 0) + 1; continue; }
    publishable.push(lines ? { ...record, rows: lines } : record);
  }
  accepted.length = 0; accepted.push(...publishable);
  if (accepted.length) {
    const day = new Date().toISOString().slice(0, 10).replaceAll('-', '');
    const name = `seg-${day}-00000000-${process.pid}-${randomBytes(4).toString('hex')}-0.jsonl`;
    const handle = await fs.open(path.join(root, name), constants.O_CREAT | constants.O_EXCL | constants.O_WRONLY | (constants.O_NOFOLLOW ?? 0), 0o600);
    try { for (const record of accepted) await handle.writeFile(JSON.stringify(record) + '\n'); await handle.sync(); } finally { await handle.close(); }
  }
  return totals;
}
async function purge(root, opts) {
  const modes = ['all', 'phrases', 'since', 'tag', 'token'].filter(key => opts[key]);
  if (modes.length !== 1) usage('purge requires exactly one of --all, --phrases, --since, --tag, --token');
  if (modes[0] === 'all') {
    try {
      return await withFailureAccountLock(root, async () => {
        if (await liveLogHolder(root)) usage('stop running owners and imports first');
        return purgeUnlocked(root, opts);
      });
    } catch (error) {
      if (error.code === 'EBUSY') usage('stop running owners and imports first');
      throw error;
    }
  }
  return purgeUnlocked(root, opts);
}
async function liveLogHolder(root) {
  for (const name of await fs.readdir(root)) {
    const marker = /^\.(?:failure-log-open|account-sites-pending)-([1-9]\d*)-/u.exec(name);
    if (marker && alive(Number(marker[1]))) return true;
    if (alive(pidFromSegment(name.replace(/\.phrase\.jsonl$/u, '.jsonl')))) return true;
    // The account lock is ours here. A janitor may be holding its own lock
    // before acquiring the account lock, including during staged publication.
    if (name !== '.janitor') continue;
    const lock = path.join(root, name), stat = await lstatOrNull(lock);
    if (stat?.isSymbolicLink()) continue;
    const entries = stat?.isDirectory() ? await fs.readdir(lock) : [''];
    for (const entry of entries) {
      const claim = /^\.reap-([1-9]\d*)-/u.exec(entry), staged = /^pid\.tmp-([1-9]\d*)-[a-f0-9]+$/u.exec(entry);
      if ((claim && alive(Number(claim[1]))) || (staged && alive(Number(staged[1])))) return true;
      if (entry && entry !== 'pid' && !/^pid\.tmp-\d+-[a-f0-9]+$/u.test(entry)) continue;
      try {
        const row = JSON.parse(await privateText(entry ? path.join(lock, entry) : lock));
        const pid = typeof row === 'number' ? row : row?.pid;
        if (Number.isSafeInteger(pid) && pid > 0 && row?.released !== 1 && alive(pid)) return true;
      } catch { /* malformed metadata carries no live pid */ }
    }
  }
  return false;
}
async function purgeUnlocked(root, opts) {
  const mode = ['all', 'phrases', 'since', 'tag', 'token'].find(key => opts[key]), result = { removed: 0, rewritten: 0, skippedLive: [] };
  const unlinkClosed = async file => {
    const name = path.basename(file);
    if ((await liveFailureSegments(root)).has(name)) { result.skippedLive.push(name); return; }
    await fs.unlink(file); result.removed++;
  };
  if (mode === 'all') await fs.mkdir(path.join(root, '.account-sites-lock', 'retiring'), {mode:0o700});
  const entries = await fs.readdir(root).catch(error => error.code === 'ENOENT' ? [] : Promise.reject(error));
  for (const name of entries) {
    if (['ON', 'OFF', 'policy.json'].includes(name)) continue;
    if (mode === 'all' && name.startsWith('.account-sites-pending-')) {
      // --all removes the complete protected set under the membership lock,
      // including invalid/nonempty reservations that no janitor may resolve.
      await fs.rm(path.join(root, name), {recursive:true,force:true}); result.removed++; continue;
    }
    const file = path.join(root, name), stat = await fs.lstat(file);
    if (!stat.isFile() || stat.isSymbolicLink()) continue;
    if (mode === 'all') { await unlinkClosed(file); continue; }
    if (mode === 'phrases') {
      if (name.endsWith('.phrase.jsonl') || name.startsWith('phrase-key-')) await unlinkClosed(file);
      continue;
    }
    if (!/^seg-.*\.jsonl$/.test(name) || name.endsWith('.phrase.jsonl')) continue;
    if (alive(pidFromSegment(file))) { result.skippedLive.push(name); continue; }
    const kept = [], counts = { records: 0, malformed: 0, unknownSchema: 0, invalid: 0, torn: 0 };
    const cutoff = mode === 'since' ? sinceTime(opts.since, 365) : 0;
    await visitSegment(file, row => {
      const remove = mode === 'tag' ? row.run?.tag === opts.tag : mode === 'token' ? row.run?.token === opts.token : Date.parse(row.at) >= cutoff;
      // A partial selection cannot know which older records this proof protects.
      if (!remove || failureRecordIsMembershipProof(row)) kept.push(row); else result.removed++;
    }, counts);
    await atomicText(root, name, kept.map(row => JSON.stringify(row) + '\n').join('')); result.rewritten++;
  }
  return result;
}
async function readPhrases(roots, ids) {
  const rows = [];
  for (const root of roots) await walk(root, async (file, stat) => {
    if (!file.endsWith('.phrase.jsonl') || stat.mtimeMs < Date.now() - 30 * DAY) return;
    const input = createReadStream(file, { encoding: 'utf8' }); const lines = createInterface({ input, crlfDelay: Infinity });
    try { for await (const line of lines) { try { const row = JSON.parse(line); if (ids.has(row.id) && typeof row.phrase === 'string') rows.push({ id: row.id, phrase: row.phrase.slice(0, 80) }); } catch { /* torn line */ } } } finally { lines.close(); input.destroy(); }
  });
  return rows;
}

const REGISTRY_HELP = `apc failures registry [list] [--status S] [--lane L] [--kind K] [--json]
  show ID|ALIAS [--json]
  status [--json]
  add --name N --kind K [--alias A]... [--lane L] [--evidence E]... [--by WHO]
  set ID STATUS [--lane L] [--branch B] [--commit SHA]... [--evidence E]... [--note N] [--by WHO]
  alias ID A... [--by WHO]
  render [--by WHO]
  --registry FILE overrides this checkout's registry; writes retain history.
`;
const registryFailure = message => Object.assign(new Error(message), { code: 'failure_registry_invalid' });
function registryArguments(argv) {
  const action = !argv[0] || argv[0].startsWith('--') ? 'list' : argv[0];
  const flags = {
    list: ['status', 'lane', 'kind'], show: [], status: [],
    add: ['name', 'kind', 'alias', 'lane', 'evidence', 'by'],
    set: ['lane', 'branch', 'commit', 'evidence', 'note', 'by'], alias: ['by'], render: ['by'], help: [],
  };
  if (!Object.hasOwn(flags, action)) usage('unknown failure registry command');
  const opts = { action, positional: [] }, repeated = new Set(['alias', 'commit', 'evidence']);
  for (let i = action === argv[0] ? 1 : 0; i < argv.length; i++) {
    const arg = argv[i];
    if (!arg.startsWith('--')) { opts.positional.push(arg); continue; }
    const key = arg.slice(2);
    if (['help', 'json', 'passive'].includes(key)) { opts[key] = true; continue; }
    if (key !== 'registry' && !flags[action].includes(key)) usage('unknown failure registry flag');
    if (!argv[i + 1] || argv[i + 1].startsWith('--')) usage('missing failure registry flag value');
    if (repeated.has(key)) (opts[key] ??= []).push(argv[++i]);
    else { if (Object.hasOwn(opts, key)) usage('duplicate failure registry flag'); opts[key] = argv[++i]; }
  }
  if (opts.help || action === 'help') return opts;
  const count = opts.positional.length;
  if (action === 'show' ? count !== 1 : action === 'set' ? count !== 2 : action === 'alias' ? count < 2 : count !== 0) usage('invalid failure registry arguments');
  if (action === 'add' && (!opts.name || !opts.kind)) usage('registry add requires --name and --kind');
  if (opts.status && !FAILURE_REGISTRY_STATUSES.includes(opts.status)) usage('invalid failure registry status');
  if (opts.kind && !FAILURE_REGISTRY_KINDS.includes(opts.kind)) usage('invalid failure registry kind');
  return opts;
}
function registryPath(opts, context) {
  return path.resolve(opts.registry ?? context.registryFile ?? path.join(packageRoot, 'failure-registry', 'registry.json'));
}
async function readFailureRegistry(file) {
  const stat = await lstatOrNull(file);
  if (!stat) return null;
  if (!stat.isFile() || stat.isSymbolicLink() || stat.nlink !== 1) throw registryFailure('failure registry file refused');
  const handle = await fs.open(file, constants.O_RDONLY | (constants.O_NOFOLLOW ?? 0));
  try {
    const after = await handle.stat();
    if (after.ino !== stat.ino || after.dev !== stat.dev || after.nlink !== 1) throw registryFailure('failure registry changed while opening');
    let registry;
    try { registry = JSON.parse(await handle.readFile('utf8')); }
    catch { throw registryFailure('invalid failure registry JSON'); }
    const valid = validateFailureRegistry(registry);
    if (!valid.ok) throw registryFailure('invalid failure registry schema');
    return registry;
  } finally { await handle.close(); }
}
function registryLocalTime(date) {
  if (!(date instanceof Date) || !Number.isFinite(date.getTime())) throw registryFailure('invalid registry time');
  const pad = n => String(n).padStart(2, '0');
  return `${date.getFullYear()}-${pad(date.getMonth() + 1)}-${pad(date.getDate())} ${date.getHours() % 12 || 12}:${pad(date.getMinutes())} ${date.getHours() < 12 ? 'AM' : 'PM'}`;
}
async function registryAtomicText(file, text) {
  const old = await lstatOrNull(file);
  if (old && (!old.isFile() || old.isSymbolicLink() || old.nlink !== 1)) throw registryFailure('failure registry destination refused');
  const temporary = `${file}.tmp-${process.pid}-${randomBytes(8).toString('hex')}`;
  const handle = await fs.open(temporary, constants.O_WRONLY | constants.O_CREAT | constants.O_EXCL | (constants.O_NOFOLLOW ?? 0), old ? old.mode & 0o777 : 0o644);
  try {
    try { await handle.writeFile(text); await handle.sync(); } finally { await handle.close(); }
    await fs.rename(temporary, file);
  } finally { await fs.unlink(temporary).catch(error => { if (error.code !== 'ENOENT') throw error; }); }
}
async function runRegistryCli(argv, context, env, output) {
  const opts = registryArguments(argv);
  if (opts.help || opts.action === 'help') { output.write(REGISTRY_HELP); return 0; }
  // render rewrites only the generated view (REGISTRY.md) from the registry as it is: no history, no metadata.
  const writing = ['add', 'set', 'alias', 'render'].includes(opts.action), viewOnly = opts.action === 'render';
  if (writing && (context.passive || opts.passive)) usage('passive mode permits only failure registry reads');
  const file = registryPath(opts, context);
  const missing = () => { output.write('no failure registry in this install\n'); return writing ? 1 : 0; };
  let registry = await readFailureRegistry(file);
  if (!registry) return missing();
  let result;
  if (writing) {
    const lock = `${file}.lock`;
    let handle;
    try { handle = await fs.open(lock, constants.O_WRONLY | constants.O_CREAT | constants.O_EXCL | (constants.O_NOFOLLOW ?? 0), 0o600); }
    catch (error) { if (error.code === 'EEXIST') throw registryFailure('failure registry is locked'); throw error; }
    try {
      // Reload under the lock: concurrent writers cannot overwrite an intervening history entry.
      registry = await readFailureRegistry(file);
      if (!registry) return missing();
      const change = { action: opts.action };
      if (opts.action === 'add') Object.assign(change, { name: opts.name, kind: opts.kind, aliases: opts.alias ?? [], lane: opts.lane ?? '', evidence: opts.evidence ?? [] });
      if (opts.action === 'set') {
        Object.assign(change, { id: opts.positional[0], status: opts.positional[1] });
        for (const key of ['lane', 'branch', 'note']) if (opts[key] !== undefined) change[key] = opts[key];
        if (opts.commit) change.commits = opts.commit;
        if (opts.evidence) change.evidence = opts.evidence;
      }
      if (opts.action === 'alias') Object.assign(change, { id: opts.positional[0], aliases: opts.positional.slice(1) });
      const by = opts.by ?? env.APC_REGISTRY_BY ?? 'unknown', at = registryLocalTime(context.now ? context.now() : new Date());
      const next = viewOnly ? registry : applyFailureRegistryChange(registry, change, { at, by });
      const markdown = renderFailureRegistry(next);
      const view = path.format({ dir: path.dirname(file), name: 'REGISTRY', ext: '.md' });
      if (file === view) throw registryFailure('registry and rendered view must be different files');
      const viewStat = await lstatOrNull(view);
      if (viewStat && (!viewStat.isFile() || viewStat.isSymbolicLink() || viewStat.nlink !== 1)) throw registryFailure('failure registry destination refused');
      if (!viewOnly) await registryAtomicText(file, JSON.stringify(next, null, 2) + '\n');
      try { await registryAtomicText(view, markdown); }
      catch { throw registryFailure(viewOnly ? 'rendered view failed' : 'failure registry saved; rendered view failed; run apc failures registry render'); }
      result = opts.action === 'add' ? next.classes.at(-1) : opts.action === 'render' ? { classes: next.classes.length } : resolveFailureClass(next, change.id);
    } finally {
      try { await handle.close(); } finally { await fs.unlink(lock); }
    }
  } else if (opts.action === 'show') {
    result = resolveFailureClass(registry, opts.positional[0]);
    if (!result) throw registryFailure('unknown failure registry class');
  } else if (opts.action === 'status') {
    const counts = Object.fromEntries(FAILURE_REGISTRY_STATUSES.map(status => [status, 0]));
    for (const row of registry.classes) counts[row.status]++;
    result = { total: registry.classes.length, counts };
  } else result = { classes: registry.classes.filter(row => (!opts.status || row.status === opts.status) && (!opts.lane || row.lane === opts.lane) && (!opts.kind || row.kind === opts.kind)) };
  if (opts.json) output.write(JSON.stringify(result) + '\n');
  else if (opts.action === 'status') output.write(`${result.total} classes\n${Object.entries(result.counts).map(([status, count]) => `${status}: ${count}`).join('\n')}\n`);
  else if (opts.action === 'render') output.write(`rendered ${result.classes} classes\n`);
  else {
    const rows = opts.action === 'list' ? result.classes : [result];
    for (const row of rows) {
      output.write(`${row.id}\t${row.status}\t${row.kind}\t${row.lane}\t${row.name}\n`);
      if (opts.action === 'show') {
        for (const key of ['aliases', 'branch', 'commits', 'landed', 'evidence', 'codes', 'related', 'note', 'history']) if (row[key] !== undefined) output.write(`  ${key}: ${typeof row[key] === 'string' ? row[key] : JSON.stringify(row[key])}\n`);
      }
    }
  }
  return 0;
}

// Only the executable front door installs this adapter. Library callers/tests inject
// ancestry; the default is unknown and never spawns a process.
export function failureRegistryGitAncestry(checkout = packageRoot) {
  const cache = new Map();
  return async (fix, build) => {
    if (!/^[a-f0-9]{7,40}$/i.test(fix ?? '') || !/^[a-f0-9]{7,40}$/i.test(build ?? '')) return null;
    const key = `${fix}:${build}`;
    if (!cache.has(key)) cache.set(key, (async () => {
      const { execFile } = await import('node:child_process');
      return new Promise(resolve => execFile('git', ['merge-base', '--is-ancestor', fix, build],
        { cwd: checkout, timeout: 2000, maxBuffer: 4096, env: { ...process.env, GIT_TERMINAL_PROMPT: '0', GIT_OPTIONAL_LOCKS: '0' } },
        error => resolve(!error ? true : error.code === 1 ? false : null)));
    })());
    return cache.get(key);
  };
}

async function labelFailureReport(report, records, opts, registry, isAncestor = async () => null) {
  // Keep exact-code provenance through report roll-ups; never infer a class from its name.
  const groups = new Map();
  for (const original of records) {
    if (!['fail', 'event', 'client', 'log'].includes(original.kind)) continue;
    const record = original.kind === 'fail' && original.facts ? { ...original, cls: failureClass(original.facts) ?? original.cls } : original;
    if (!record.cls?.id || !filterRecord(record, opts)) continue;
    if (opts.action === 'show' && record.cls.id !== opts.positional[0] && !record.cls.id.startsWith(`${opts.positional[0]}.`)) continue;
    const key = JSON.stringify([classAtLevel(record.cls.id, record, opts), record.run?.class, record.run?.kit ?? null]);
    const selected = groups.get(key) ?? []; selected.push(record); groups.set(key, selected);
  }
  const cache = new Map();
  const ancestry = async (fix, build) => {
    const key = `${fix}:${build}`;
    if (!cache.has(key)) cache.set(key, Promise.resolve().then(() => isAncestor(fix, build)).catch(() => null));
    return cache.get(key);
  };
  const rows = new Set(['classes', 'ranked', 'siteConcentrated', 'belowEvidence'].flatMap(key => report[key] ?? []));
  for (const row of rows) {
    const occurrences = [...new Set([row.id, ...(row.leafIds ?? [])])].flatMap(id => groups.get(JSON.stringify([id, row.runClass, row.kit])) ?? []);
    const labels = [];
    for (const cls of registry.classes) {
      const matched = occurrences.filter(record => cls.codes.includes(record.cls.id));
      if (!matched.length) continue;
      const label = { id: cls.id, status: cls.status };
      if (['landed', 'verified'].includes(cls.status) && cls.commits.length) {
        for (const record of matched) {
          const answers = record.build?.commit ? await Promise.all(cls.commits.map(fix => ancestry(fix, record.build.commit))) : cls.commits.map(() => null);
          if (answers.every(answer => answer === true)) { label.firedAfterFix = 'ancestry'; break; }
          // A known non-descendant is never overridden by the timestamp heuristic.
          // landed is a local calendar date, not UTC midnight. With no ancestry
          // proof, same-day ordering is unknown; only a later local day qualifies.
          const occurredAt = new Date(record.at);
          const occurredDay = Number.isFinite(occurredAt.getTime()) ? registryLocalTime(occurredAt).slice(0, 10) : null;
          if (!answers.includes(false) && answers.some(answer => answer !== true) && cls.landed && occurredDay && occurredDay > cls.landed) label.firedAfterFix ??= 'date';
        }
      }
      labels.push(label);
    }
    if (labels.length) row.registry = labels;
  }
}

// Where this log lives for this environment, as every command reads it. A knowledge root moves `canonical`, and with it
// the controls, the policy and every write; the rule that decides whether this process may use one is the pure policy's.
async function failurePlace(env, { liveRoot } = {}) {
  const home = env.HOME ?? homedir(), platform = process.platform;
  const defaultEnv = { ...env }; delete defaultEnv.EXP239_STATE_ROOT; delete defaultEnv.APC_STATE_ROOT; delete defaultEnv.EXP239_SESSIONS_ROOT;
  let settings = {};
  try { const parsed = JSON.parse(await privateText(resolveApcSettingsPath({ env: defaultEnv, home })) ?? 'null');
    settings = { engine: Object.fromEntries(['stateRoot', 'knowledgeRoot'].map(name => [name, parsed?.engine?.[name]]).filter(([, value]) => typeof value === 'string')) }; } catch {}
  // (`liveRoot`, the status: the root a live process read, or null for none, in place of what env and setting say now.)
  if (liveRoot !== undefined) { env = { ...env, APC_KNOWLEDGE_ROOT: liveRoot ?? '' }; if (liveRoot === null) delete settings.engine.knowledgeRoot; }
  const defaults = resolveApcPaths({ env: defaultEnv, home, packageRoot, settings });
  const knowledgeRoot = settings.engine?.knowledgeRoot ?? null;
  const input = { env, platform, home, defaultStateRoot: defaults.stateRoot, defaultSessionsRoot: defaults.sessionsRoot, nodeTest: Boolean(env.NODE_TEST_CONTEXT), knowledgeRoot,
    knowledgeFacts: knowledgeFacts({ env, knowledgeRoot, packageRoot, dir: env.APC_FAILURE_LOG_DIR }) };
  const knowledge = knowledgeRootDecision(input);
  const canonical = canonicalFailureRoot({ env, platform, home, knowledgeRoot: knowledge.root });
  const root = env.APC_FAILURE_LOG_DIR ? path.resolve(env.APC_FAILURE_LOG_DIR) : canonical;
  const controls = { on: await validControl(canonical, 'ON'), off: await validControl(canonical, 'OFF') || root !== canonical && await validControl(root, 'OFF') };
  return { canonical, root, knowledge, placement: failureLogPlacement({ ...input, controls }) };
}
// Every command that writes a store obeys the same decision, and exits non-zero when it refuses; a sweep or a backup
// change is a mutation too, so a nominal read runs them only where a write would be admitted. With no root asked for,
// nothing here applies. A refused root stops them too: data must not land in a place the
// person did not choose, and APC_FAILURE_LOG=off still stops a log.
// (A read asks with `create: false`: the same chain, judged and never made.)
const storeWriteAdmitted = place => { try { refuseStoreWrite(place, { create: false }); return true; } catch { return false; } };
function refuseStoreWrite({ canonical, root, knowledge, placement }, { create = true } = {}) {
  if (knowledge.state === 'default') return;
  if (knowledge.state === 'refused') usage(`the knowledge root is refused (${knowledge.reason}): nothing was written`);
  if (placement.reason === 'invalid_dir') usage('this folder lies inside the knowledge root: nothing was written');
  if (knowledge.state === 'isolated') {
    if ([root, canonical].some(target => physicallyInside(target, knowledge.requested))) usage('this run may not write the knowledge root: nothing was written');
    return;
  }
  // The same chains the owner opens (its log folder and every store at the default scope): a refusal the owner would meet, this meets.
  if (!create) { const problem = knowledgeChainProblem(knowledge.root); if (problem !== null) usage(`the knowledge root is refused (${problem}): nothing was written`); return; }
  try { for (const name of [path.basename(canonical), ...KNOWLEDGE_STORES]) openKnowledgeDirectory(knowledge.root, name); }
  catch (error) { usage(`the knowledge root is refused (${error?.knowledgeReason ?? 'unreadable'}): nothing was written`); }
}
const isoSeconds = ms => ms === null ? null : new Date(ms).toISOString().replace(/\.\d{3}Z$/u, 'Z');
const newestOf = times => { const known = times.filter(Number.isFinite); return known.length ? Math.max(...known) : null; };
/**
 * KNOWLEDGE32: one log folder in numbers and closed words only, nothing a page said. Passive: the landed reader without its
 * sweep, then stats. Act rows by pairing source and settlement, every cell present; the corpora beside them.
 */
export async function failureStoreCounts(root, canonical = root) {
  const policy = await readPolicy(canonical), list = await heldoutList(root, undefined, false);
  const input = await readInputs([root], { policy, heldout: list.tags, sweep: false, canonicalRoot: canonical });
  const sources = Object.fromEntries(ACT_SHAPE_SOURCES.map(source => [source, Object.fromEntries(ACT_SETTLEMENTS.map(word => [word, 0]))]));
  const runs = {}; let acts = 0, imported = 0;
  for (const row of input.records) {
    if (row.kind !== 'act') continue;
    acts++; if (row[IMPORTED_RECORD] === true) imported++;
    runs[row.run?.class] = (runs[row.run?.class] ?? 0) + 1;
    if (sources[row.pairing?.source]?.[row.pairing?.settlement] !== undefined) sources[row.pairing.source][row.pairing.settlement]++;
  }
  const times = await Promise.all(input.segments.map(row => lstatOrNull(row.file).then(stat => stat?.mtimeMs ?? NaN)));
  const corpus = async family => {
    const file = path.join(root, family.file), stat = await lstatOrNull(file), blank = { rows: 0, imports: 0, damaged: false, lastWrite: null };
    if (!stat) return blank;
    try {
      const doc = JSON.parse(await privateText(file, 'utf8', 4 * 1048576) ?? 'null');
      if (family.validate(doc).ok) return { ...blank, rows: doc.rows.length, imports: (doc.imports ?? []).length, lastWrite: isoSeconds(stat.mtimeMs) };
    } catch { /* counted as damaged below */ }
    return { ...blank, damaged: true, lastWrite: isoSeconds(stat.mtimeMs) };
  };
  return { records: input.records.length, acts, imported, runs, sources, bytes: input.segments.reduce((n, row) => n + row.bytes, 0), segments: input.segments.length,
    excluded: { heldout: input.counts.heldout, listed: input.counts.listed, unclassified: input.counts.unclassified, expired: input.counts.expired },
    lastWrite: isoSeconds(newestOf(times)), corpus: { shape: await corpus(CORPORA.shape), route: await corpus(CORPORA.route) } };
}
/** For `apc knowledge verify`: a folder with the log inside it is a knowledge root; otherwise it is a legacy state root whose log is the per-OS one. */
export function knowledgeLogOf(state, env = process.env, { knowledge = false } = {}) {
  const inside = path.join(state, 'failure-log.noindex');
  let legacy = false, logProblem = null; // B is always the knowledge layout
  if (!knowledge) try { lstatSync(inside); } catch (error) { if (error.code === 'ENOENT') legacy = true; else logProblem = 'unreadable'; }
  return { log: legacy ? canonicalFailureRoot({ env, platform: process.platform, home: env.HOME ?? homedir() }) : inside, legacy, logProblem };
}
/** The log half of `apc knowledge status` for this environment: where it is, whether it is on, and its numbers. */
export async function knowledgeLogStatus({ env = process.env, liveRoot } = {}) {
  const { canonical, root, knowledge, placement } = await failurePlace(env, { liveRoot });
  return { knowledge, path: root, mode: placement.mode, reason: placement.reason, ...await failureStoreCounts(root, canonical) };
}

// Viewers use context.passive:true to enforce the same write-free path as --passive.
export async function runFailuresCli(argv = [], context = {}) {
  const env = context.env ?? process.env, output = context.stdout ?? process.stdout, errorOutput = context.stderr ?? process.stderr;
  let corpusFailed = null;
  try {
    if (argv[0] === 'registry') return await runRegistryCli(argv.slice(1), context, env, output);
    const opts = parseArguments(argv);
    if (opts.action === 'help' || opts.help) { output.write(READER_HELP); return 0; }
    const passive = context.passive === true || opts.passive === true;
    if (passive && !['top', 'show', 'status'].includes(opts.action)) usage('passive mode permits only top, show and status reads');
    const agent = detectHostContext(env).host !== 'unknown' || HOST_MARKERS.some(row => row.markers.some(name => typeof env[name] === 'string' && env[name].trim()));
    const person = output.isTTY === true && !agent;
    if ((opts['local-names'] || opts.phrases) && !person) usage('--local-names and --phrases require a person at a terminal');
    if (opts.action === 'classify') return await classifyInput(context.stdin ?? process.stdin, output);
    const place = await failurePlace(env), { canonical, placement, knowledge } = place, admitted = storeWriteAdmitted(place);
    // CORPUS33: a sync reads and writes the one root it is told to (--from); otherwise this environment's.
    const corpusSyncing = opts.action === 'corpus' && opts.positional[0] === 'sync';
    const root = corpusSyncing && opts.from.length ? (opts.from.length === 1 ? opts.from[0] : usage('corpus sync takes at most one --from root')) : place.root;
    if (['on', 'off', 'purge', 'import', 'import-shapes', 'import-routes'].includes(opts.action) || corpusSyncing
      || opts.action === 'policy' && [opts['retention-days'], opts['max-mib'], opts['export-account-sites']].some(value => value !== undefined)) refuseStoreWrite(place);
    const policyRoot = canonical;
    let policy = await readPolicy(policyRoot);
    const emit = result => { output.write(JSON.stringify(result) + '\n'); return 0; };
    if (opts.action === 'on' || opts.action === 'off') {
      await touchControl(canonical, opts.action === 'on' ? 'ON' : 'OFF');
      if (opts.action === 'on') { await fs.unlink(path.join(canonical, 'OFF')).catch(error => { if (error.code !== 'ENOENT') throw error; }); await backupStatus(canonical, true); }
      if (opts.json) return emit({ mode: opts.action, root: canonical });
      output.write(`failure log ${opts.action}\n`); return 0;
    }
    if (opts.action === 'policy') {
      let changed = false;
      for (const [flag, key, min, max] of [['retention-days', 'retentionDays', 1, 365], ['max-mib', 'maxMiB', 16, 4096]]) if (opts[flag] !== undefined) {
        const value = Number(opts[flag]); if (!Number.isInteger(value) || value < min || value > max) usage('policy value out of range'); policy[key] = value; changed = true;
      }
      if (opts['export-account-sites'] !== undefined) {
        const sites = opts['export-account-sites'] === 'none' ? [] : opts['export-account-sites'].split(',');
        if (sites.some(site => siteDomain(site) !== site)) usage('export account sites must be registrable domains');
        policy.exportAccountSites = [...new Set(sites)].sort(); changed = true;
      }
      if (changed) await atomicText(canonical, 'policy.json', JSON.stringify(policy) + '\n');
      return emit(policy);
    }
    if (opts.action === 'purge') return emit(await purge(canonical, opts));
    if (opts.action === 'import-shapes') return emit(await importShapes(opts.positional, root));
    if (opts.action === 'import-routes') return emit(await importShapes(opts.positional, root, CORPORA.route));
    // CORPUS33: the service's own choice needs no log; a sync with nothing to send reads none.
    const corpusStore = { read: name => privateText(path.join(root, name), 'utf8', 4 * 1048576), write: (name, text) => atomicText(root, name, text),
      remove: name => fs.rm(path.join(root, name), { force: true }),
      create: async (name, text) => {
        await safeWriteRoot(root);
        let handle;
        try { handle = await fs.open(path.join(root, name), constants.O_CREAT | constants.O_EXCL | constants.O_WRONLY | (constants.O_NOFOLLOW ?? 0), 0o600); }
        catch (error) { if (error.code === 'EEXIST') return; throw error; }
        try { await handle.writeFile(text); } finally { await handle.close(); }
      } };
    const corpusAnswer = async result => { if (corpusSyncing && !result.ok) await corpusPriorDrop(corpusStore); if (result.ok) corpusFailed = null; emit(result); return result.ok ? 0 : 2; };
    // The organisation's choice, read once before the log is (a withdraw needs no log) and handed to the exchange, which
    // does not read it again: one bodyless GET per sync (ruling 3 as amended, 5 Nov 2026).
    let corpusChoice = null;
    if (opts.action === 'corpus') {
      if (opts.positional.length > 1 || !['sync', 'status', 'on', 'off', undefined].includes(opts.positional[0])) usage('failures corpus takes status, sync, on or off');
      if (!corpusOn(env)) {
        // Set, but neither exactly on nor off: off as the rollback is (nothing moves, the prior stays unread), and it says so.
        const invalid = corpusSwitchInvalid(env, 'APC_CLOUD_CORPUS');
        if (invalid) { emit({ ok: false, code: invalid, error: 'APC_CLOUD_CORPUS is set to neither on nor off, so the shared corpus is off for this installation.' }); return 2; }
        usage('the shared corpus is off for this installation (APC_CLOUD_CORPUS=off)');
      }
      // A sync refused or failed anywhere, its export included, leaves no received prior.
      if (corpusSyncing) corpusFailed = () => corpusPriorDrop(corpusStore);
      const home = env.HOME ?? homedir();
      if (!corpusSyncing) {
        const read = await corpusPreference({ env, home, contribute: { on: true, off: false }[opts.positional[0]] });
        return corpusAnswer(read.ok && [undefined, 'status'].includes(opts.positional[0]) ? { ...read, contract: SHARED_CORPUS_CONTRACT } : read);
      }
      if (!corpusSharing(env)) return corpusAnswer(await corpusSync({ env, home, docs: null, store: corpusStore }));
      corpusChoice = await corpusPreference({ env, home });
      if (!corpusChoice.ok) return corpusAnswer(corpusChoice);
      if (!corpusChoice.contribute) return corpusAnswer(await corpusSync({ env, home, docs: null, store: corpusStore, preference: corpusChoice }));
    }
    if (opts.action === 'export-shapes' && `${env.APC_SHAPE_SHARE ?? ''}`.trim().toLowerCase() === 'off') usage('shape export is off for this installation (APC_SHAPE_SHARE=off)');
    if (opts.action === 'export-routes' && `${env.APC_SHAPE_SHARE ?? ''}`.trim().toLowerCase() === 'off') usage('route export is off for this installation (APC_SHAPE_SHARE=off)');
    const list = await heldoutList(opts.action === 'import' ? canonical : root, opts['heldout-list'], opts.action === 'import');
    if (opts.action === 'import') return emit(await importRecords(opts.positional, canonical, policy, list, env));
    const roots = opts.from.length ? opts.from : [root];
    let privacyBefore, membershipError;
    try { privacyBefore = await membershipSnapshot(roots, canonical, list.tags); }
    catch (error) {
      if (error.code !== 'failure_log_membership_metadata' || !['status', 'guard'].includes(opts.action)) throw error;
      membershipError = error;
    }
    const input = await readInputs(roots, { policy, heldout: list.tags, since: opts.action === 'status' || opts.action === 'guard' ? undefined : sinceTime(opts.since, policy.retentionDays), external: opts.from.length > 0, sweep: !passive && admitted && opts.from.length === 0, includeLoopback: opts.site === 'loopback', canonicalRoot: canonical, shapeRowClass: opts.action === 'export-shapes' || opts.action === 'export-routes' || corpusSyncing });
    const recheckMembership = async () => {
      if (membershipError) throw membershipError;
      const current = await membershipSnapshot(roots, canonical, list.tags);
      if (membershipIdentity(current) !== membershipIdentity(privacyBefore)) throw invalidMembershipMetadata();
    };
    const resolveAccount = async () => {
      if (input.unresolvedProof) throw invalidMembershipMetadata();
      await recheckMembership();
      const account = await accountSites(input.records, [...privacyBefore.keys()], env, false, privacyBefore);
      for (const site of input.accountHints) account.add(site);
      return account;
    };
    // CORPUS33: the shared corpus takes only chrome-lane rows, and none of the account lane (ACCOUNT33's rule, applied again in
    // exportShapes) or of an account site. Membership that cannot be resolved refuses the sync.
    if (corpusSyncing) {
      const accounts = await resolveAccount(), rows = sharedOwnRows(input.records, [...accounts]);
      const docs = { shape: exportShapes(rows, CORPORA.shape, accounts), route: exportShapes(rows, CORPORA.route, accounts) };
      for (const family of [CORPORA.shape, CORPORA.route]) if (Buffer.byteLength(JSON.stringify(docs[family.word]), 'utf8') > 4 * 1048576) usage(`${family.word} corpus too large`);
      return corpusAnswer(await corpusSync({ env, home: env.HOME ?? homedir(), docs, store: corpusStore, preference: corpusChoice }));
    }
    if (opts.action === 'export-shapes' || opts.action === 'export-routes') {
      const family = opts.action === 'export-routes' ? CORPORA.route : CORPORA.shape;
      const doc = exportShapes(input.records, family, await resolveAccount()), text = JSON.stringify(doc) + '\n';
      // A valid bounded index can still encode beyond the importer's byte limit.
      // Refuse the complete corpus before either output path publishes success.
      if (Buffer.byteLength(text, 'utf8') > 4 * 1048576) usage(`${family.word} corpus too large`);
      if (!opts.out) { output.write(text); return 0; }
      const file = path.resolve(opts.out);
      if (physicallyInside(file, knowledge.requested)) usage('an export never writes into or through the knowledge root, and this destination reaches it or cannot be read: nothing was written');
      await writeShapeFile(file, text);
      if (opts.json) return emit({ ok: true, out: file, rows: doc.rows.length });
      output.write(`${family.word} corpus: ${doc.rows.length} rows written to ${file}\n`); return 0;
    }
    if (opts.action === 'status') {
      let membership = 'valid';
      try { await resolveAccount(); }
      catch (error) { if (error.code !== 'failure_log_membership_metadata') throw error; membership = 'invalid_or_unresolved'; }
      const allTimes = input.records.map(row => row.at).sort();
      const result = { mode: placement.mode, source: placement.reason, root: placement.root ?? root,
        bytes: input.segments.reduce((n, row) => n + row.bytes, 0), oldest: allTimes[0] ?? null,
        partitions: [...new Set(input.records.map(row => row.run?.class ?? 'unclassified'))], policy, membership, backup: await backupStatus(canonical, !passive && admitted),
        ...(knowledge.state === 'default' ? {} : { knowledge: { state: knowledge.state, reason: knowledge.reason } }),
        lastDisableCode: input.records.filter(row => row.kind === 'log' && row.cls?.id?.startsWith('log.disabled.')).at(-1)?.cls.id ?? null, counts: input.counts };
      // COLLECT32: the probe per form over the rows read (the report's filters apply); only when a row carries one.
      const probes = actProbeTally(input.records.filter(row => filterRecord(row, opts)));
      if (Object.keys(probes).length > 0) result.probes = probes;
      if (opts.json) return emit(result);
      output.write(`${result.mode} (${result.source})${result.mode === 'on' ? ': turn it off with "apc failures off"' : result.source === 'control-off' ? ': turn it on with "apc failures on"' : ''}\nroot: ${result.root}\nbytes: ${result.bytes}; oldest: ${localTime(result.oldest)}\npolicy: ${policy.retentionDays} days, ${policy.maxMiB} MiB\nmembership: ${result.membership}\nbackup: ${result.backup}\nlast disable: ${result.lastDisableCode ?? 'none'}\n`);
      if (result.probes) output.write(actProbeLines(result.probes).map(line => `${line}\n`).join(''));
      return 0;
    }
    if (opts.action === 'guard') {
      if (opts.positional.length !== 1) usage('guard requires TREE');
      // Membership controls disclosure only. It cannot stop the source-code
      // ratchet; unresolved history uses the same digest/count form as agents.
      let showNames = false;
      if (person) {
        try { await resolveAccount(); showNames = true; }
        catch (error) { if (error.code !== 'failure_log_membership_metadata') throw error; }
      }
      const files = await collectSiteScanFiles(path.resolve(opts.positional[0]));
      let baseline, baselineFiles = null;
      if (opts.base) { baselineFiles = await collectSiteScanFiles(path.resolve(opts.base)); baseline = siteLiteralCounts(baselineFiles); }
      else {
        try { baseline = JSON.parse(await fs.readFile(path.join(path.resolve(opts.positional[0]), 'tests/fixtures/site-literals-base.json'), 'utf8')).files; }
        catch { baseline = {}; }
      }
      const { hits: newHits, failures } = ratchetHits(files, baseline, baselineFiles);
      const sites = new Set(input.records.flatMap(row => [row.where?.site, ...(row.rows ?? []).map(tally => tally.site)]).filter(site => site && siteDomain(site)));
      const localHits = matchSites(files, sites, { domainOf: siteDomain }).filter(hit => !allowedSiteLiteral(hit.domain, hit.token));
      const hitKey = hit => `${hit.path}:${hit.line}:${hit.domain}:${hit.kind ?? 'domain'}`;
      const byKey = new Map(newHits.map(hit => [hitKey(hit), { ...hit, kind: 'domain' }]));
      // Existing log-site matches are warnings. Only occurrences above the
      // per-file/domain baseline fail; an ordinary visit cannot trip the guard.
      const warningHits = [...new Map(localHits.filter(hit => !byKey.has(hitKey(hit))).map(hit => [hitKey(hit), hit])).values()];
      if (showNames) {
        try { await recheckMembership(); }
        catch (error) { if (error.code !== 'failure_log_membership_metadata') throw error; showNames = false; }
      }
      const key = randomBytes(32), hits = [...byKey.values()].map(hit => ({ path: hit.path, line: hit.line, kind: hit.kind,
        site: showNames ? hit.domain : `site:${createHmac('sha256', key).update(hit.domain).digest('hex').slice(0, 12)}` }));
      const warnings = warningHits.length;
      if (opts.json) output.write(JSON.stringify({ hits, failures, warnings, ...(showNames ? { warningHits: warningHits.map(hit => ({ path: hit.path, line: hit.line, kind: hit.kind, site: hit.domain })) } : {}) }) + '\n');
      else {
        for (const hit of hits) output.write(`${hit.path}:${hit.line} ${hit.site}\n`);
        if (showNames) for (const hit of warningHits) output.write(`${hit.path}:${hit.line} ${hit.domain} (${hit.kind} warning)\n`);
        else if (warnings) output.write(`${warnings} warnings (locations require a person at a terminal)\n`);
      }
      return failures ? 1 : 0;
    }
    const account = await resolveAccount();
    if (opts.action === 'show' && opts.positional.length !== 1) usage('show requires CLASS');
    const selectedFailures = new Set(input.records.filter(row => row.kind === 'fail' && filterRecord(row, opts)).map(row => row.id));
    const records = input.records.filter(row => row.kind === 'close' ? row.of?.some(id => selectedFailures.has(id)) : filterRecord(row, opts));
    const folded = foldMinimal(records, opts);
    const verdicts = await verdictRows(opts.runs, list.tags);
    const buildMismatches = joinVerdicts(folded, verdicts, records);
    const times = records.map(row => row.at).sort();
    const header = { ...input.counts, first: times[0] ?? null, last: times.at(-1) ?? null, segments: input.segments.length,
      buildMismatches, inputDigest: createHash('sha256').update(input.segments.map(row => `${row.file}:${row.bytes}`).sort().join('\n')).digest('hex').slice(0, 16) };
    const report = { header, ...folded };
    // BUNDLE31 (part D): the verification sources' outcomes, one tally per source (history, shape, enumerated, named, derived;
    // the request lane's apart), over the act and request rows in scope; present only when there are any, so a log without
    // them reports byte for byte as before.
    const sources = actSourceTally(records.filter(row => row.kind === 'act' || row.kind === 'request'));
    if (Object.keys(sources).length > 0) report.sources = sources;
    const registry = await readFailureRegistry(registryPath(opts, context));
    if (registry) await labelFailureReport(report, records, opts, registry, context.isAncestor);
    if (opts.phrases) report.phrases = await readPhrases(roots, new Set(records.filter(row => row.kind === 'fail' && Date.parse(row.at) >= Date.now() - 30 * DAY).map(row => row.id)));
    // COLLECT32: the collect-only probe per form, over the act rows in scope; present only when one carries a probe, so a log
    // without them reports byte for byte as before.
    const probes = actProbeTally(records);
    if (Object.keys(probes).length > 0) report.probes = probes;
    // No async work follows this check: snapshots, redaction and publication
    // share the same membership view even if verdicts or sidecars took time.
    await recheckMembership();
    const safe = redactSites(report, account, policy, opts['local-names'], randomBytes(32));
    if (opts['local-names']) output.write('local names: do not paste into a model\n');
    if (opts.json) return emit(safe);
    output.write(textReport(safe, opts.action)); return 0;
  } catch (error) {
    await corpusFailed?.().catch(() => {});
    // Diagnostics never echo a record or an arbitrary user-provided value.
    const message = error?.exitCode === 2 ? error.message : error?.code === 'failure_log_membership_metadata'
      ? 'failure log membership metadata is invalid or unresolved' : error?.code === 'failure_registry_invalid' ? error.message : 'failure log reader failed';
    errorOutput.write(`${message}\n`);
    return error?.exitCode ?? 1;
  }
}
