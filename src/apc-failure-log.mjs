// Passive instrumentation. Public projection runs after delivery; identity
// membership proof is bounded and persisted before its reply can return.
import { withFailureAccountLock as withAccountLock, liveFailureSegments } from './apc-failure-lock.mjs';
import { AsyncResource } from 'node:async_hooks';
import { constants, promises as fs, createReadStream, writeSync, fsyncSync, lstatSync, openSync, fstatSync, closeSync, mkdirSync, rmdirSync, ftruncateSync, unlinkSync, linkSync, readdirSync, opendirSync, readFileSync } from 'node:fs';
import path from 'node:path';
import { homedir } from 'node:os';
import { createHash, createHmac, randomBytes } from 'node:crypto';
import { parse } from 'tldts';
import { resolveApcPaths, resolveApcSettingsPath } from './apc-paths.mjs';
// HOSTEDSWITCH F2 (a reviewer 1 Dec), and a reader the census did not name: hosted, the owner's failure log parses no
// settings file and reads none of the ON/OFF switches or the policy: whether and where it logs comes from the start's
// environment, the record and the hosted table only. On a person's own machine nothing here changes.
import { isHosted as hostedNow, hostedSettings } from './apc-hosted.mjs';
import { AGENT_OP_PARAMETERS, AGENT_PAGE_FREE_OPS } from './apc-agent-command.mjs';
import { MODEL_CAPABILITIES, canonicalModelId, declaredCapability } from './apc-capability-profile.mjs';
import { detectHostContext } from './apc-host-context.mjs';
import { createSealedTypedIndex } from './apc-sealed-typed.mjs';
import { secretDisplayContractSource } from './browser-kernel-surface-model.mjs';
import { personalIn } from './browser-page-facet-address.mjs';
import { projectFacts, failureErrorProjection, phraseShape } from './pure/failure-facts.mjs';
import { failureClass } from './pure/failure-class.mjs';
import { needlesFrom, addressTemplate, needleTokenHit, failureUrlComponents, urlNeedleComponents, normalizeLearnText, wholeSegmentNeedle, wholeSegmentHit, keyRunAfter, NEEDLE_SOURCES, TYPED_INPUT_SOURCES } from './pure/failure-address.mjs';
import { stepChain } from './pure/failure-chain.mjs';
import { failureLogPlacement, failureRootPathAllowed, canonicalFailureRoot, knowledgeRootDecision } from './pure/failure-log-policy.mjs';
import { knowledgeFacts, openKnowledgeDirectory, physicallyInside } from './apc-knowledge-root.mjs';
import { ACT_RECORD_OPS, EXPLORE_RECORD_OPS, ACT_NEAR, ACT_REGIONS, ACT_FORM_CLASSES, actFormClass, actControlInputs, actDelivered, actRecordResult, actRole, actShape, actDescribedInputs, foldActRow, actHintRule, normalizeShown, normalizeGroup, mergeActEntries, listingLabel, listingGroup, ACT_HINT_RENDER, clipShown, actDisqualified, exploreActDelivered, ACT_ROUTES, ACT_ROUTE_OPS, actRecipe, actRouteUsed } from './pure/act-record.mjs';
import { SHAPE_GATES, SHAPE_INDEX_LIMIT, SHAPE_PROPOSAL_FORMS, SHAPE_BINDABLE_FORMS, SHAPE_NEAR_ANY, SHAPE_RULES_SCHEMA, shapeKeyOf, shapeKeyString, shapeKeyFromString,
  shapeCoarseKey, shapeFineKeys, shapeRuleId, shapeRuleIdParts, shapeRowKey, foldShapeRow, mergeShapeAssociations, shapeFormStats, promotionState, proposeForShape,
  shapeIndexBounded, foldShapeCorpus, mergeShapeCorpora, shapeRulesValid, shapeCandidates, shapeForeignCoarse, ROUTE_RULES_SCHEMA, routeRulesValid } from './pure/shape-learner.mjs';
import { shapeRegionProposal, shapePreparedProposal } from './shape-region-proposal.mjs';
import { ROUTE_CONTROL_CLASSES, routeKeyOf, routeFoldKeys, foldRouteRow, mergeRouteAssociations, routeForeignCoarse, routeStats, rankRoutes, routeChoice, routeChoiceAgreed, routeRuleId, routeRuleIdParts, foldRouteCorpus, mergeRouteCorpora } from './pure/route-learner.mjs';
import { requestPairing, requestPairingKeyInputs, requestPairingAddress } from './pure/request-pairing-record.mjs'; // BUNDLE31
import { corpusOn, corpusSharing, corpusSyncAfterPass } from './apc-corpus-client.mjs'; // CORPUS33
import { learnerSnapshot, prepareLearnerSnapshot, learnerPatchKey, learnerPatchEvicted, learnerPatchAct, learnerOwn, learnerAct,
  learnerAnswerStates, learnerAnswerTransitions, packLearnerInput, learnerTransitions, learnerCopyRule, learnerRuleStates, learnerFoldTrusted, learnerShapeStats, learnerRouteStats, learnerReorderStates, learnerRuleRevision } from './apc-learner-snapshot.mjs';
import { learnerWorker } from './apc-learner-owner.mjs';
import { evaluateLearnerPass, prepareLearnerWork, learnerAfterDelivery, LEARNER_ANSWER_MS } from './apc-learner-pass.mjs';
import { confirmCanonical, confirmContainedNote, confirmContainedPools, confirmTypedContains } from './pure/confirm-memory.mjs';
import { validateFailureRecord, failureRecordIsMembershipProof } from './pure/failure-record.mjs';
import { actProbe, actProbeScope, ACT_PROBE_BUDGET_MS } from './pure/act-probe.mjs'; // COLLECT32
import { accountLaneOpen, actSecretField, sealedCandidates, sealedFold, sealedRoll, SEALED_WORDS_MAX, SEALED_CONDITIONS, SEALED_CANDIDATES } from './pure/account-lane.mjs'; // ACCOUNT33
import vocabulary from './pure/failure-vocabulary.json' with { type: 'json' };
import codes from './pure/failure-codes.json' with { type: 'json' };
import { appendClientFailure, failureClientRootAllowed, failureClientPrivateRead, testRunnerProcess } from './apc-failure-client.mjs';
import { backupStatus, backupStatusSync } from './apc-failure-backup.mjs';

const outsideImmediate = AsyncResource.bind(callback => setImmediate(callback));
const envelope = ['op', 'id', 'lease', 'expect', 'presentation', 'consumerId', 'clientAgentId', 'invocationId', 'agentModel',
  'environmentModel', 'settingsModel', 'agentEffort', 'hostfacts', 'batchIndex', 'batchSize', 'outputPrefix', 'hostCtx', 'metaDropped', 'metadataReasons', 'replay'];
const byOp = Object.fromEntries(Object.entries(AGENT_OP_PARAMETERS).map(([op, signature]) => [op, signature.split(/,\s*/u).filter(Boolean).map(x => x.replace(/\?$/u, ''))]));
const engineVocabulary = { ops: Object.keys(byOp), parameters: [...new Set([...envelope, ...Object.values(byOp).flat(), ...vocabulary.aliases])], byOp };
const control = new Set(['hello', 'taskReport', 'ping', 'sessions', 'claim', 'release', 'close']);
const choiceTypes = new Set(['radio', 'checkbox', 'option', 'switch', 'menuitemradio', 'menuitemcheckbox', 'gridcell', 'toggle', 'row', 'treeitem']);
const roleNames = new Set(['button', 'link', 'textbox', 'searchbox', 'combobox', 'radio', 'checkbox', 'option', 'switch', 'menuitemradio', 'gridcell', 'tab', 'menuitem', 'slider', 'spinbutton', 'text', 'image', 'unknown']);
const causes = new Set(['crash', 'oom', 'target_closed', 'deadline']);
const phases = new Set(['queue', 'gesture', 'search', 'click', 'settle', 'view', 'op', 'drain', 'dispatch', 'prepare', 'execute', 'recovery', 'first', 'resent']);
const terminations = new Set(['normal', 'abnormal', 'killed', 'crashed', 'oom', 'oom killed', 'oom protected', 'failed to launch', 'integrity failure', 'evicted for memory', 'unknown']);
const codeList = new Set(Array.isArray(codes) ? codes : Object.values(codes).flat().filter(x => typeof x === 'string'));
const noop = () => {};
const stub = () => ({ replyHook: () => null, journal: noop, close: async () => {}, probeAllowed: () => false, controlKeys: () => null, sealConfirmSpec: () => null, sealedFind: () => null, sealedTyped: () => true, sealedTypedContains: () => true, typedWords: () => true, typedInputWords: () => true, typedInputContains: () => true, shapeProposal: () => null, shapePromotedForms: () => [], shapeCandidates: () => [], shapeNeedsBaseline: () => false, shapeIndex: () => null, routePreference: () => null, routeIndex: () => null, recordRequestPairing: () => false, pageSite: () => null, accountPage: () => null, status: () => ({ mode: 'off' }) });
const normalizedWords = value => typeof value === 'string' ? value.normalize('NFKC').toLowerCase().replace(/\s+/gu, ' ').trim() : '';
// Members of a command that are a secret by name: kept as the marker, never as their value, wherever this file digests or keeps one.
const SECRET_MEMBERS = new Set(['code']);
const markTypedSecrets = command => {
  if (!command || typeof command !== 'object' || Array.isArray(command)) return command;
  let out = null;
  for (const name of SECRET_MEMBERS) if (typeof command[name] === 'string' && command[name]) { out ??= { ...command }; out[name] = '[typed]'; }
  return out ?? command;
};
/** One digest per argument of a command (the chain's "same arguments" test). A one-time code is a secret in logs too (T5): six digits
 * would be read back from their digest by trying them all, so it is digested as the marker History keeps for it, never as its value. */
export function failureArgDigests(rawCommand) {
  const sampled = boundedValue(markTypedSecrets(rawCommand), true);
  return Object.fromEntries(Object.keys(sampled).filter(k => !envelope.includes(k)).map(k => [k, hash(JSON.stringify(sampled[k]) ?? 'null')]));
}
const hash = value => createHash('sha256').update(value).digest('hex');
const emptyHash = hash(''), emptyArgsDigest = hash('{}');
const hmac = (key, value, n = 8) => createHmac('sha256', key).update(value).digest('hex').slice(0, n);
// The digest representation is bounded even when history is strict. These digests
// never leave memory; length plus edge samples preserve useful retry equivalence.
function boundedValue(value, fingerprint = false, budget = { nodes: 128, chars: 4096 }, depth = 0) {
  if (--budget.nodes < 0 || depth > 5) { budget.truncated = true; return null; }
  if (typeof value === 'string') {
    const cap = Math.min(fingerprint ? 256 : 1024, Math.max(0, budget.chars));
    budget.chars -= Math.min(cap, value.length);
    if (!fingerprint) { if (value.length > cap) budget.truncated = true; return value.slice(0, cap); }
    return value.length <= cap ? value : { length: value.length, first: value.slice(0, cap >> 1), last: value.slice(-(cap >> 1) || value.length) };
  }
  if (!value || typeof value !== 'object') return value;
  if (Array.isArray(value)) { if (value.length > 32) budget.truncated = true; return value.slice(0, 32).map(v => boundedValue(v, fingerprint, budget, depth + 1)); }
  const result = {}; let n = 0;
  for (const key in value) {
    if (!Object.hasOwn(value, key)) continue;
    if (++n > 64 || budget.nodes <= 0) { budget.truncated = true; break; }
    if (key.length <= 64) result[key] = boundedValue(value[key], fingerprint, budget, depth + 1);
  }
  return fingerprint ? Object.fromEntries(Object.keys(result).sort().map(k => [k, result[k]])) : result;
}
const boundedDigest = value => hash(JSON.stringify(boundedValue(value, true)) ?? 'null');
const count = value => Number.isFinite(value) && value >= 0 ? Math.min(Math.round(value), Number.MAX_SAFE_INTEGER) : 0;
const iso = at => new Date(Math.floor(at / 1000) * 1000).toISOString().replace('.000Z', 'Z');
const day = at => new Date(at).toISOString().slice(0, 10).replaceAll('-', '');
const engineOp = command => {
  const name = command?.op === 'identityPage' ? command.action : command?.op;
  return Object.hasOwn(byOp, name ?? '') || vocabulary.opAliases.includes(name) ? name : 'unknown';
};
const alive = pid => { try { process.kill(pid, 0); return true; } catch (e) { return e.code !== 'ESRCH'; } };

// Read every surviving segment before retiring a membership key. Unknown or
// torn bytes are uncertainty, never evidence that a site has disappeared.
// (SHAPE29: `onRow` sees every valid row of the segment during this one read — the shape index folds other processes' act
// rows from it, never from a read of its own; a fold that throws never fails the scan.)
// (HINT29: `onAct` sees each valid act row with a described key, for the hint index; INTEG41: both callbacks, one read.)
async function segmentMembership(file, onAct = null, onRow = null) {
  const result = { sites: new Set(), hintSites: new Set(), proofSites: new Set(), opaqueProof: false, complete: true };
  let input, tail = '', rowIndex = 0;
  const segment = path.basename(file), imported = /^seg-\d{8}-00000000-/u.test(segment);
  try {
    input = createReadStream(file, { encoding: 'utf8' });
    for await (const chunk of input) {
      tail += chunk;
      let end;
      while ((end = tail.indexOf('\n')) !== -1) {
        const line = tail.slice(0, end); tail = tail.slice(end + 1); rowIndex++;
        if (!line.trim()) continue;
        let row; try { row = JSON.parse(line); } catch { result.complete = false; continue; }
        if (!row || typeof row !== 'object' || Array.isArray(row)) { result.complete = false; continue; }
        // HINT29: an act row is folded for the describe hint during this same read (the log reads each segment once).
        if (onAct && row.kind === 'act' && typeof row.control?.described === 'string' && validateFailureRecord(row).ok) { try { onAct(row); } catch { /* the fold never stops the read */ } }
        if (typeof row.where?.site === 'string') result.sites.add(row.where.site);
        for (const item of Array.isArray(row.rows) ? row.rows : []) if (typeof item?.site === 'string') result.sites.add(item.site);
        const valid = validateFailureRecord(row).ok;
        if (valid && onRow !== null) { try { onRow(row, { segment, rowIndex, imported }); } catch { /* a fold never fails the scan */ } }
        if (valid && row.kind === 'event' && row.lane === 'account' && row.where?.site) result.hintSites.add(row.where.site);
        if (valid && failureRecordIsMembershipProof(row)) {
          if (row.kind === 'tally') for (const item of row.rows) result.proofSites.add(item.site);
          else result.opaqueProof = true;
        }
      }
      if (tail.length > 1_048_576) { result.complete = false; tail = ''; }
    }
    if (tail.length) result.complete = false;
  } catch { result.complete = false; }
  finally { input?.destroy(); }
  return result;
}

export async function failureOffFile(file) {
  try { const st = await fs.lstat(file); return st.isFile() && !st.isSymbolicLink() && (!process.getuid || st.uid === process.getuid()); }
  catch { return false; }
}
const offFileSync = file => { try { const st = lstatSync(file); return st.isFile() && !st.isSymbolicLink() && (!process.getuid || st.uid === process.getuid()); } catch { return false; } };
export async function failurePrivateFile(file, maxBytes = 65536) {
  try {
    const stat = await fs.lstat(file);
    if (!stat.isFile() || stat.isSymbolicLink() || stat.nlink !== 1 || (process.getuid && stat.uid !== process.getuid())
      || process.platform !== 'win32' && (stat.mode & 0o777) !== 0o600) return null;
    const handle = await fs.open(file, constants.O_RDONLY | (constants.O_NOFOLLOW ?? 0));
    try {
      const opened = await handle.stat();
      if (opened.ino !== stat.ino || opened.dev !== stat.dev || opened.nlink !== 1 || opened.size > maxBytes) return null;
      return await handle.readFile();
    } finally { await handle.close(); }
  } catch { return null; }
}
// The two engine settings placement reads (KNOWLEDGE32 adds the second): each kept only when it is a string.
const placementSettings = parsed => ({ engine: Object.fromEntries(['stateRoot', 'knowledgeRoot'].map(name => [name, parsed?.engine?.[name]]).filter(([, value]) => typeof value === 'string')) });
export async function checkFailureRoot(root, { repositoryRoot, env = process.env, home = env.HOME || homedir() } = {}) {
  if (!failureRootPathAllowed(root, { env, home, platform: process.platform })) throw Object.assign(new Error(), { code: 'failure_log_root_synced' });
  const rel = path.relative(repositoryRoot ?? path.resolve(import.meta.dirname, '..'), root);
  if (!rel || rel !== '..' && !rel.startsWith(`..${path.sep}`) && !path.isAbsolute(rel)) throw Object.assign(new Error(), { code: 'failure_log_root_in_repo' });
  let ancestor = path.resolve(root);
  for (let n = 0; n < 64; n++) {
    try { const stat = await fs.lstat(ancestor); if (ancestor === path.resolve(root) && stat.isSymbolicLink()) throw Object.assign(new Error(), { code: 'failure_log_root_symlink' }); }
    catch (e) { if (e.code !== 'ENOENT') throw e; }
    try { await fs.lstat(path.join(ancestor, '.git')); throw Object.assign(new Error(), { code: 'failure_log_root_in_repo' }); }
    catch (e) { if (e.code !== 'ENOENT') throw e; }
    const parent = path.dirname(ancestor); if (parent === ancestor) break; ancestor = parent;
  }
  let existing = path.resolve(root), tail = [];
  for (;;) {
    try { await fs.lstat(existing); break; }
    catch (e) { if (e.code !== 'ENOENT') throw e; tail.unshift(path.basename(existing)); const parent = path.dirname(existing); if (parent === existing) throw e; existing = parent; }
  }
  const resolved = path.join(await fs.realpath(existing), ...tail);
  const resolvedPackage = await fs.realpath(repositoryRoot ?? path.resolve(import.meta.dirname, '..')).catch(() => repositoryRoot);
  const resolvedRelative = path.relative(resolvedPackage, resolved);
  if (!resolvedRelative || resolvedRelative !== '..' && !resolvedRelative.startsWith(`..${path.sep}`) && !path.isAbsolute(resolvedRelative)) throw Object.assign(new Error(), { code: 'failure_log_root_in_repo' });
  if (!failureRootPathAllowed(resolved, { env, home, platform: process.platform })) throw Object.assign(new Error(), { code: 'failure_log_root_synced' });
  let physical = resolved;
  for (let n = 0; n < 64; n++) {
    try { await fs.lstat(path.join(physical, '.git')); throw Object.assign(new Error(), { code: 'failure_log_root_in_repo' }); }
    catch (e) { if (e.code !== 'ENOENT') throw e; }
    const parent = path.dirname(physical); if (parent === physical) break; physical = parent;
  }
  return root;
}
const policyDefault = () => ({ schema: 'apc-failure-policy.v1', retentionDays: 90, maxMiB: 256, exportAccountSites: [] });
export async function readFailurePolicy(root) {
  try {
    const bytes = await failurePrivateFile(path.join(root, 'policy.json'));
    const value = JSON.parse(bytes?.toString() ?? 'null');
    if (value?.schema !== 'apc-failure-policy.v1' || Object.keys(value).some(k => !['schema', 'retentionDays', 'maxMiB', 'exportAccountSites'].includes(k))
      || !Number.isInteger(value.retentionDays) || value.retentionDays < 1 || value.retentionDays > 365
      || !Number.isInteger(value.maxMiB) || value.maxMiB < 16 || value.maxMiB > 4096 || !Array.isArray(value.exportAccountSites)
      || !value.exportAccountSites.every(site => { const p = parse(site, { allowPrivateDomains: true }); return (p.isIcann || p.isPrivate) && p.domain === site; })) return policyDefault();
    return { schema: value.schema, retentionDays: value.retentionDays, maxMiB: value.maxMiB, exportAccountSites: value.exportAccountSites };
  } catch { return policyDefault(); }
}
// Complete history is validated before any member can be discarded or appended.
// A partial/unknown row can stand for any account site, so keep its exact bytes.
// A bounded metadata witness for the membership history read. A lock, pending proof,
// damage marker or unstable directory makes strict account classification unavailable.
function accountHistorySnapshot(root) {
  try {
    const dirBefore = lstatSync(root, { bigint: true });
    if (!dirBefore.isDirectory() || dirBefore.isSymbolicLink()) return null;
    const names = [];
    const dir = opendirSync(root);
    try {
      for (let entry; (entry = dir.readSync()) !== null;) {
        names.push(entry.name);
        if (names.length > 4096) return null;
      }
    } finally { dir.closeSync(); }
    if (names.some(name => name === '.account-sites-lock' || name.startsWith('.account-sites-pending-') || name.startsWith('.account-sites-damaged-'))) return null;
    const relevant = names.filter(name => name === 'account-sites' || name.startsWith('account-key-') || /^seg-.*\.jsonl$/u.test(name)).sort();
    const entries = relevant.map(name => {
      const st = lstatSync(path.join(root, name), { bigint: true });
      if (!st.isFile() || st.isSymbolicLink() || st.nlink !== 1n || process.getuid && st.uid !== BigInt(process.getuid()) || (st.mode & 0o077n) !== 0n) throw new Error('membership unavailable');
      // Membership proofs are also durable standalone segments before the
      // account-sites append. Track segment creation/replacement, not normal appends.
      return (name.startsWith('seg-') ? [name, st.dev, st.ino, st.nlink] : [name, st.dev, st.ino, st.nlink, st.size, st.mtimeNs, st.ctimeNs]).map(String);
    });
    const dirAfter = lstatSync(root, { bigint: true });
    if (dirBefore.dev !== dirAfter.dev || dirBefore.ino !== dirAfter.ino || dirBefore.mtimeNs !== dirAfter.mtimeNs || dirBefore.ctimeNs !== dirAfter.ctimeNs) return null;
    return JSON.stringify([String(dirAfter.dev), String(dirAfter.ino), entries]);
  } catch { return null; }
}
async function accountHistory(root) {
  const names = await fs.readdir(root), ids = new Set();
  for (const name of names.filter(name => /^account-key-\d{8}$/u.test(name))) {
    let key;
    try { key = await readKey(root, name); }
    catch { throw Object.assign(new Error(), { code: 'failure_log_account_metadata' }); }
    ids.add(key.id);
  }
  const file = path.join(root, 'account-sites');
  try { await fs.lstat(file); } catch (e) { if (e.code === 'ENOENT') return { text: '', rows: [], ids }; throw e; }
  const stored = await failurePrivateFile(file, 16777216), text = stored?.toString();
  if (!stored || !Buffer.from(text).equals(stored) || text && !text.endsWith('\n'))
    throw Object.assign(new Error(), { code: 'failure_log_account_metadata' });
  const rows = [];
  for (const line of text.split('\n')) {
    if (!line.trim()) continue;
    let row; try { row = JSON.parse(line); } catch { throw Object.assign(new Error(), { code: 'failure_log_account_metadata' }); }
    if (!row || Array.isArray(row) || Object.keys(row).some(k => !['k', 'd'].includes(k))
      || !/^[a-f0-9]{4}$/u.test(row.k) || !/^[a-f0-9]{32}$/u.test(row.d) || !ids.has(row.k))
      throw Object.assign(new Error(), { code: 'failure_log_account_metadata' });
    rows.push(row);
  }
  return { text, rows, ids };
}
async function privateAppend(file, text) {
  const handle = await fs.open(file, constants.O_WRONLY | constants.O_APPEND | constants.O_CREAT | (constants.O_NOFOLLOW ?? 0), 0o600);
  try {
    const st = await handle.stat();
    if (!st.isFile() || st.nlink !== 1 || process.getuid && st.uid !== process.getuid() || process.platform !== 'win32' && (st.mode & 0o777) !== 0o600) throw Object.assign(new Error(), { code: 'EACCES' });
    await handle.writeFile(text);
  } finally { await handle.close(); }
}
// Every key validation, including retained membership keys not selected by
// openKey, uses the same verified publication recovery before privateFile.
async function readKey(root, name, now = Date.now()) {
  const file = path.join(root, name), until = Date.now() + 1000;
  do {
    const linked = await fs.lstat(file).catch(() => null);
    if (linked?.isFile() && !linked.isSymbolicLink() && linked.nlink === 2 && linked.size === 32
      && (!process.getuid || linked.uid === process.getuid()) && (process.platform === 'win32' || (linked.mode & 0o777) === 0o600)) {
      // A crash can leave the complete key at both its publication and stage
      // names. Remove only the verified same-inode sibling, never an arbitrary
      // second hardlink or a similarly named file with different bytes.
      const candidates = (await fs.readdir(root)).filter(candidate => candidate.startsWith(`${name}.tmp-`)
        && /^\d+-[a-f0-9]{12}$/u.test(candidate.slice(name.length + 5))
        || name.startsWith('account-key-') && candidate.startsWith(`.${name}.tmp-`) && /^\d+-[a-f0-9]{8}$/u.test(candidate.slice(name.length + 6)));
      const siblings = [];
      for (const candidate of candidates) {
        const stat = await fs.lstat(path.join(root, candidate)).catch(() => null);
        if (stat?.isFile() && !stat.isSymbolicLink() && stat.dev === linked.dev && stat.ino === linked.ino) siblings.push(candidate);
      }
      const current = await fs.lstat(file).catch(() => null);
      if (siblings.length === 1 && current?.dev === linked.dev && current.ino === linked.ino && current.nlink === 2)
        await fs.unlink(path.join(root, siblings[0])).catch(noop);
    }
    const bytes = await failurePrivateFile(file);
    if (bytes?.length === 32) return { name, key: bytes, id: hash(bytes).slice(0, 4) };
    const st = await fs.lstat(file).catch(() => null);
    if (st && now - st.mtimeMs > 10000) throw Object.assign(new Error(), { code: 'failure_log_key_corrupt' });
    await new Promise(resolve => setTimeout(resolve, 20));
  } while (Date.now() < until);
  throw Object.assign(new Error(), { code: 'failure_log_key_corrupt' });
}
async function openKey(root, prefix, period, now) {
  const names = (await fs.readdir(root)).filter(x => new RegExp(`^${prefix}-[0-9]{8}$`, 'u').test(x)).sort().reverse();
  const dateOf = name => Date.parse(name.slice(-8).replace(/(\d{4})(\d{2})(\d{2})/u, '$1-$2-$3') + 'T00:00:00Z');
  const current = names.find(name => now - dateOf(name) < period * 86400000);
  if (current) return { current: await readKey(root, current, now), previous: prefix === 'account-key' && names[1] && now - dateOf(names[1]) < period * 2 * 86400000 ? await readKey(root, names[1], now) : null };
  const name = `${prefix}-${day(now)}`, temporary = `${name}.tmp-${process.pid}-${randomBytes(6).toString('hex')}`;
  const tmp = path.join(root, temporary), file = path.join(root, name);
  const handle = await fs.open(tmp, constants.O_WRONLY | constants.O_CREAT | constants.O_EXCL | (constants.O_NOFOLLOW ?? 0), 0o600);
  try { await handle.writeFile(randomBytes(32)); await handle.sync(); } finally { await handle.close(); }
  try { await fs.link(tmp, file); } catch (e) { if (e.code !== 'EEXIST') throw e; } finally { await fs.unlink(tmp).catch(noop); }
  return { current: await readKey(root, name, now), previous: prefix === 'account-key' && names[0] && now - dateOf(names[0]) < period * 2 * 86400000 ? await readKey(root, names[0], now) : null };
}
async function buildIdentity(env, root) {
  const build = { source: 'package', version: '0.8.0' };
  const keep = (value, source) => { build.source = source; if (/^[0-9a-f]{7,40}$/u.test(value ?? '')) build.commit = value; return build; };
  try { const pkg = JSON.parse(await fs.readFile(path.join(root, 'package.json'), 'utf8')); if (/^[0-9]+\.[0-9]+\.[0-9]+(?:-[A-Za-z0-9.-]+)?$/u.test(pkg.version)) build.version = pkg.version; } catch {}
  if (Object.hasOwn(env, 'APC_ENGINE_COMMIT')) return keep(env.APC_ENGINE_COMMIT, 'env');
  try { return keep((await fs.readFile(path.join(root, 'ENGINE_COMMIT'), 'utf8')).trim(), 'stamp'); } catch {}
  try {
    const file = path.join(root, '.git'), st = await fs.stat(file);
    const git = st.isDirectory() ? file : path.resolve(root, (await fs.readFile(file, 'utf8')).trim().replace(/^gitdir:\s*/u, ''));
    const head = (await fs.readFile(path.join(git, 'HEAD'), 'utf8')).trim();
    if (!head.startsWith('ref: ')) return keep(head, 'git');
    const ref = head.slice(5); if (!/^refs\/[A-Za-z0-9._/-]+$/u.test(ref) || ref.includes('..')) return build;
    let common = git;
    try { common = path.resolve(git, (await fs.readFile(path.join(git, 'commondir'), 'utf8')).trim()); } catch {}
    for (const directory of [git, common]) {
      try { return keep((await fs.readFile(path.join(directory, ref), 'utf8')).trim(), 'git'); } catch {}
      try { const packed = await fs.readFile(path.join(directory, 'packed-refs'), 'utf8'); const line = packed.split('\n').find(line => line.endsWith(` ${ref}`)); if (line) return keep(line.split(' ')[0], 'git'); } catch {}
    }
  } catch {}
  return build;
}
function addressInput(url, lane, needles, strict) {
  try {
    const u = new URL(url), host = u.hostname.replace(/^\[|\]$/gu, ''), parsed = parse(host, { allowPrivateDomains: true });
    const ipKind = host === 'localhost' || host.endsWith('.localhost') || host === '::1' || /^127\./u.test(host) ? 'loopback'
      : /^(?:10\.|192\.168\.|169\.254\.|172\.(?:1[6-9]|2\d|3[01])\.)/u.test(host) || /^(?:f[cd][0-9a-f]{2}:|fe[89ab][0-9a-f]:)/iu.test(host) ? 'private'
        : parsed.isIp ? 'public' : null;
    return { scheme: u.protocol.replace(':', ''), host, registrable: parsed.isIcann || parsed.isPrivate ? parsed.domain : null,
      ipKind, path: u.pathname, lane, needles, strict, query: [...u.searchParams].length, hash: !!u.hash, port: !!u.port };
  } catch { return null; }
}
function areaOf(payload) {
  const target = payload?.target ?? payload?.chosen ?? payload?.candidate;
  const candidates = Array.isArray(payload?.candidates) ? payload.candidates : [];
  const regions = ['nav', 'dialog', 'main', 'page'];
  const region = regions.includes(target?.region) ? target.region : regions.slice().sort((a,b) => candidates.filter(c => c.region === b).length - candidates.filter(c => c.region === a).length)[0];
  const role = target?.type ?? candidates[0]?.type;
  const layer = payload?.coveredBy?.kind ?? payload?.cover?.layer ?? payload?.covered?.kind;
  return { region: candidates.length || target ? region : 'unknown', layer: ['adblock','consent','newsletter','dialog','frame','content','none'].includes(layer) ? layer : 'none',
    frame: target?.inFrame || candidates.some(c => c.inFrame === true) ? 'frame' : 'top', role: roleNames.has(role) ? role : 'unknown', candidates: candidates.length };
}
// Eligibility is a positive grammar, applied independently to every target component.
function phraseComponent(value, needles, prefixes) {
  if (typeof value !== 'string' || value.length > 128) return null;
  const text = value.normalize('NFKC');
  if (text.length > 64 || !/^[\p{L}\p{M} '’&-]+$/u.test(text) || text.trim().split(/ +/u).length > 8) return null;
  const words = needlesFrom({ op: 'search', text });
  const set = needles instanceof Set ? needles : new Set(needles ?? []);
  return words.some(word => needleTokenHit(word, set, prefixes)) ? null : text;
}
export function redactFailurePhrase(value, { scrub = x => x, needles = [], needlePrefixes } = {}) {
  try {
    if (phraseComponent(value, needles, needlePrefixes) === null) return '[withheld]';
    const contract = secretDisplayContractSource(), text = scrub(value);
    const clean = contract.redactLabelled(typeof text === 'string' ? text : '[typed secret]');
    if (personalIn(clean) || contract.credentialShaped(clean)) return '[withheld]';
    return phraseComponent(clean, needles, needlePrefixes) ?? '[withheld]';
  } catch { return '[withheld]'; }
}

export function createFailureLog({ env = process.env, repositoryRoot = path.resolve(import.meta.dirname, '..'), siteAccounts = () => [],
  session = () => null, label = () => 'default', capture = () => ({}), siteOf = () => null, accountSite = () => false,
  phraseAllowed = () => false, scrub = x => x, currentOp = () => null, restartReason = () => null, learned = null, shapeDetails = false, knowledge = null } = {}) {
  try {
    if (env.APC_FAILURE_LOG === 'off') return stub();
    const learnClean = env.APC_LEARN_CLEAN === 'on' ? 'on' : 'off';
    const accountOpen = accountLaneOpen(env); // ACCOUNT33
    const home = env.HOME || env.USERPROFILE || homedir(), platform = process.platform;
    let canonical = canonicalFailureRoot({ env, home, platform });
    let input = { env, home, platform, nodeTest: testRunnerProcess(env) };
    let placement = failureLogPlacement(input), policy = policyDefault();
    // KNOWLEDGE32: the root is read once, here or by the owner that passed it in (lazily, as every owner value here): this
    // log's whole life, init and exit, uses it.
    const ownerKnowledge = () => { try { const value = typeof knowledge === 'function' ? knowledge() : knowledge; return value && typeof value === 'object' ? value : null; } catch { return null; } };
    const settingsKnowledge = () => {
      let configured = null;
      try { configured = (hostedNow() ? hostedSettings() : JSON.parse(failureClientPrivateRead(resolveApcSettingsPath({ env, home, platform })) ?? 'null'))?.engine?.knowledgeRoot ?? null; } catch { /* none */ }
      return { knowledgeRoot: typeof configured === 'string' ? configured : null, facts: knowledgeFacts({ env, knowledgeRoot: typeof configured === 'string' ? configured : null, packageRoot: repositoryRoot, dir: env.APC_FAILURE_LOG_DIR }) };
    };
    // Read now, not at the first need: an exit before init, with the settings file gone since, must still know the root it
    // may not touch (a held-out run's folder inside it is refused, not made again).
    let heldKnowledge = ownerKnowledge() ?? settingsKnowledge();
    const placedInput = (settings, defaults) => {
      heldKnowledge ??= { knowledgeRoot: settings.engine?.knowledgeRoot ?? null, facts: knowledgeFacts({ env, knowledgeRoot: settings.engine?.knowledgeRoot ?? null, packageRoot: repositoryRoot, dir: env.APC_FAILURE_LOG_DIR }) };
      return { env, home, platform, nodeTest: testRunnerProcess(env), defaultStateRoot: defaults.stateRoot, defaultSessionsRoot: defaults.cliSessionsRoot, knowledgeRoot: heldKnowledge.knowledgeRoot, knowledgeFacts: heldKnowledge.facts };
    };
    // Every write that makes or opens something under the root goes through the guarded opener first; an append on an
    // open descriptor re-checks custody at a bounded interval (`knowledgeChainSoon`), the phrase sidecar's open included.
    // With no root to open, a fallback inside a root that was refused (or that this run may not touch) is no fallback: refused, as for the owner.
    const knowledgeChain = () => {
      if (heldKnowledge?.guard) { heldKnowledge.guard(canonical); return; }
      const decision = knowledgeRootDecision(input);
      if (decision.root !== null) openKnowledgeDirectory(decision.root, path.basename(canonical));
      else if (physicallyInside(placement.root, decision.requested)) throw Object.assign(new Error('knowledge root refused: overlap'), { code: 'EACCES', knowledgeReason: 'overlap' });
    };
    let chainCheckedAt = 0;
    const knowledgeChainSoon = () => { if (heldKnowledge?.guard || Date.now() - chainCheckedAt >= 5000) { knowledgeChain(); chainCheckedAt = Date.now(); } };
    let exitOpening = false, exitFlushing = false;
    let initializedDone = false, accountHistoryUnavailable = false, accountHistoryWitness = null;
    let ready = false, disabled = false, proofUnavailable = false, paused = false, closed = false, stderrSaid = false, consecutiveErrors = 0;
    let pending = null, pairingScheduled = false, scheduled = false, draining = false, strict = !!env.EXP239_RESTART_REASON;
    let ring = [], buffer = [], bufferBytes = 0, sideBuffer = [], drops = 0, suppressed = 0, failures = 0, failureDay = day(Date.now());
    let inFlightRecords = [], inFlightSide = [], inFlightBytes = 0, inFlightMainWritten = false, inFlightSideWritten = false, inFlightOffset = 0;
    let key, phraseKey, accountKeys, accountDigests = new Set(), identitySites = new Map(), chains = new Map(), prev = new Map();
    let hostAgent, build, session8, seq = 0, segment = null, rolling = false, segmentName = null, segmentBytes = 0, segmentDay = null, part = 0, writing = null;
    const keyRuns = new Map();
    const knownAccountSites = new Set(), proofAttemptedSites = new Set();
    const accountAttempts = new Map(), accountSitesPending = new Map(), failedAccountSites = new Set(), accountProofSites = new Set();
    let lastKillCheck = 0, accountsAt = -Infinity, accounts = [], accountOrigins = new Set(), lastTally = Date.now(), windowStart = Date.now(), controlN = 0;
    let tallyCalls = 0, tallyTurns = 0, rows = new Map(), timer, janitorTimer;
    const siteCache = new Map(), accountWrites = new Set(), pendingAccounts = new Map(), consumerAt = new Map();
    const needles = new Set(), needlePrefixes = new Set(), nonce = randomBytes(4).toString('hex'), pidNonce = `${process.pid.toString(36)}${randomBytes(3).toString('hex')}`;
    Object.defineProperty(needles, 'prefixes', { value: needlePrefixes });
    const state = { mode: 'opening', reason: null, root: placement.root, dropped: 0, suppressed: 0, maxDrainMs: 0 };
    const openMarker = () => path.join(placement.root, `.failure-log-open-${process.pid}-${nonce}`);
    const markOpenSegment = async name => {
      const temporary = `${openMarker()}.tmp`;
      try {
        await fs.writeFile(temporary, name ? `${name}\n` : '', {flag:'wx',mode:0o600});
        await fs.rename(temporary, openMarker());
      } finally {await fs.unlink(temporary).catch(noop);}
    };
    const warning = code => { if (!stderrSaid) { stderrSaid = true; try { process.stderr.write(`WARMSTATE failure-log off: ${code}\n`); } catch {} } };
    const disable = (code, { quiet = false } = {}) => {
      try {
        if (!disabled && ready && segment && key && !quiet) {
          const row = base('log', Date.now());
          const detail = ['ENOSPC','EACCES'].includes(code) ? code.toLowerCase() : /^failure_log_[a-z_]+$/u.test(code) ? code : 'write_error';
          row.cls = { id: `log.disabled.${detail}` };
          const line = `${JSON.stringify(row)}\n`, handle = segment;
          if (validateFailureRecord(row).ok) void Promise.resolve(writing).then(async () => {
            await membershipBarrier();
            if (pendingAccounts.size || accountWrites.size) return;
            knowledgeChain(); // a diagnostic obeys custody too: refused, it is not written
            return handle.write(Buffer.from(line), 0, Buffer.byteLength(line), segmentBytes);
          }).catch(noop);
        }
      } catch {}
      disabled = true; state.mode = 'off'; state.reason = code; ring = []; buffer = []; bufferBytes = 0; sideBuffer = []; warning(code);
    };
    const ioError = e => { consecutiveErrors++; if (['ENOSPC','EACCES'].includes(e?.code) || consecutiveErrors >= 3) disable(['ENOSPC','EACCES'].includes(e?.code) ? e.code : 'failure_log_write'); };
    const id = () => `f1-${session8}-${pidNonce}-${(seq++).toString(36)}`;
    const runOf = () => placement.partition === 'canonical' ? { class: 'field' } : {
      ...(['dev', 'diagnostic', 'heldout', 'field'].includes(placement.runClass) ? { class: placement.runClass } : {}), // field: a hosted tenant (CORPUS33)
      ...(placement.partition === 'harness' && /^[0-9a-f]{16}$/u.test(env.APC_RUN_TOKEN ?? '') ? { token: env.APC_RUN_TOKEN } : {}),
    };
    const base = (kind, at, profile = null, consumerId = null, captured = {}) => {
      const record = { schema: 'apc-failure.v1', kind, id: id(), at: iso(at), build, run: runOf() };
      const model = canonicalModelId(profile?.model), matched = model ? MODEL_CAPABILITIES.find(row => row.pattern.test(model)) : null;
      const cap = model ? declaredCapability(profile.model) : null;
      const source = ['declared', 'self-reported'].includes(profile?.source) ? profile.source : 'none';
      record.host = { os: ['darwin','linux','win32'].includes(platform) ? platform : 'unknown', agent: hostAgent ??= detectHostContext(env).host,
        family: cap?.family ?? 'unknown', tier: source !== 'none' && ['light','standard','strong','unknown'].includes(profile?.class) ? profile.class : 'unknown', tierSource: source };
      // A routed id is not itself a member of the closed spelling vocabulary.
      if (typeof profile?.model === 'string' && !profile.model.includes('/') && matched && !matched.localSize && vocabulary.models.includes(model)) record.host.model = model;
      record.session = { id8: session8, key: key.id, epoch: count(captured.epoch), opSerial: count(captured.opSerial), journalSeq: Number.isInteger(captured.journalSeq) ? captured.journalSeq : null };
      if (typeof consumerId === 'string') record.session.consumer8 = hmac(key.key, consumerId);
      return record;
    };
    const enqueue = record => {
      if (disabled || paused) return false;
      let encoded = JSON.stringify(record);
      if (Buffer.byteLength(encoded) + 1 > 4096 && ['fail','event','close'].includes(record.kind)) {
        if (record.facts) delete record.facts.relations;
        if (record.cls) delete record.cls.tags;
        record.trunc = true; encoded = JSON.stringify(record);
        if (Buffer.byteLength(encoded) + 1 > 4096) { drops++; return false; }
      }
      if (!validateFailureRecord(record).ok) { drops++; return false; }
      const text = `${encoded}\n`, size = Buffer.byteLength(text);
      if (buffer.length + inFlightRecords.length >= 1000 || bufferBytes + inFlightBytes + size > 1048576) { drops++; strict = true; return false; }
      buffer.push(text); bufferBytes += size; return true;
    };
    const logGap = (detail, n) => { if (n) { const r = base('log', Date.now()); r.cls = { id: `log.${detail}` }; r.n = n; enqueue(r); } };
    // HINT29: the act index — the control as the surface describes it → counts, for describe's hint. Two halves, never mixed:
    // `actLive` holds this process's rows, folded as they are written; `actScanned` holds every other process's rows, rebuilt
    // from scratch by each janitor pass (at the log's start and hourly) during the read it already makes of every segment for
    // its membership inventory (no read of its own; this process's rows on disk are told apart by the per-process part of their
    // id, which a restarted owner with the same session label never shares). Each half keeps at most ACT_INDEX_MAX controls
    // (the live half evicts the least recently touched; a pass keeps the most recent by lastAt). A name whose history ever
    // disqualified it (a readable outcome, a pairing that held) sits in a suppression set eviction never touches. Before the log's first pass, after a pass that could not read
    // a segment, or once a suppression set overflowed, a describe answers with no hints. Digests and counts only.
    const ACT_INDEX_MAX = 8192, ACT_SUPPRESSED_MAX = 65536;
    const actLive = new Map(), actLiveSuppressed = new Set();
    let actScanned = new Map(), actScannedSuppressed = new Set(), actScanReady = false, actScanIncomplete = false, actLiveFull = false, actScannedFull = false;
    // A gap in this process's history (the log switched off while it ran, a reply shed or dropped): a confirmation may have gone
    // unrecorded, so this process answers no hints for the rest of its life.
    let actHistoryGap = false;
    // Folds a row into a half; answers whether its suppression set overflowed.
    const foldActInto = (index, suppressed, row, bound = true) => {
      const described = row.control.described;
      const next = foldActRow(index.get(described), row);
      index.delete(described); index.set(described, next);
      let full = false;
      // Disqualified for good (a readable outcome, a confirmation that held): kept apart from the index, which evicts.
      if (actDisqualified(next)) { if (suppressed.size < ACT_SUPPRESSED_MAX || suppressed.has(described)) suppressed.add(described); else full = true; }
      if (bound && index.size > ACT_INDEX_MAX) index.delete(index.keys().next().value);
      return full;
    };
    const newestOf = (index, cap) => new Map([...index].sort((x, y) => x[1].lastAt - y[1].lastAt).slice(-cap));
    // One janitor pass's fold of every other process's act rows; swapped in whole when the pass's read ends.
    const actScanPass = () => {
      const own = `f1-${session8}-${pidNonce}-`;
      let scanned = new Map(), full = false;
      const suppressed = new Set();
      return {
        fold: row => {
          if (typeof row.id === 'string' && row.id.startsWith(own)) return;
          full = foldActInto(scanned, suppressed, row, false) || full;
          if (scanned.size > 4 * ACT_INDEX_MAX) scanned = newestOf(scanned, ACT_INDEX_MAX);
        },
        end: complete => { actScanned = newestOf(scanned, ACT_INDEX_MAX); actScannedSuppressed = suppressed; actScannedFull = full; actScanIncomplete = !complete; actScanReady = true; },
      };
    };
    // The page's exact scope, keyed: origin, path, query and fragment (a page routed by its query or its hash is another page;
    // a volatile parameter makes a page its own, and the hint silent there, which is the safe side).
    const pageScopeDigest = url => { try { const parsed = new URL(url); return hmac(key.key, `${parsed.origin}${parsed.pathname}${parsed.search}${parsed.hash}`, 16); } catch { return null; } };
    // The controls describe lists (already narrowed to the unambiguous ones: actHintCandidates), keyed as the writer keys them:
    // a hint for each the rule admits, none for two listed controls under one key. Never awaits the log's start (`wait`, for
    // tests, does): a describe before it answers with no hints.
    async function actHints({ url, lane = 'chrome', controls = [], wait = false } = {}) {
      try { heldKnowledge?.guard?.read?.(); } catch { return []; }
      if (lane !== 'chrome' || !Array.isArray(controls) || controls.length === 0) return [];
      if (wait) await initialized;
      if (!initializedDone || closed || disabled || paused || !key?.key) return [];
      if (placement.runClass === 'heldout' || actHistoryGap || !actScanReady || actScanIncomplete || actLiveFull || actScannedFull) return [];
      const page = pageScopeDigest(url);
      if (page === null) return [];
      const keyed = controls.slice(0, 256).filter(control => control && ACT_RECORD_OPS.includes(control.op) && typeof control.label === 'string' && control.label !== '')
        .map(control => ({ control, described: hmac(key.key, JSON.stringify(actDescribedInputs({ page, op: control.op,
          shownDigest: boundedDigest([normalizeShown(control.label), normalizeGroup(control.group ?? ''), control.type ?? null]) })), 16) }));
      const seen = new Map();
      for (const { described } of keyed) seen.set(described, (seen.get(described) ?? 0) + 1);
      const out = [];
      for (const { control, described } of keyed) {
        if (seen.get(described) !== 1 || actLiveSuppressed.has(described) || actScannedSuppressed.has(described)) continue;
        const entry = mergeActEntries(actScanned.get(described), actLive.get(described));
        const kind = control.kind ?? (control.op === 'clickPhrase' ? 'activation' : 'field');
        // A field's group as the text listing shows it (clipped), and its type (a closed vocabulary), so two same-labelled fields are told apart.
        const group = kind === 'field' && typeof control.group === 'string' && normalizeGroup(control.group) !== '' ? { group: clipShown(control.group, ACT_HINT_RENDER.group) } : {};
        const type = kind === 'field' && typeof control.type === 'string' && control.type !== '' ? { type: control.type } : {};
        if (actHintRule(entry)) out.push({ control: control.label, kind, ...group, ...type, unread: entry.unread, of: entry.n });
      }
      return out;
    }
    // SHAPE29 (PAIR29 cut 3, reader 3 of the act record): the shape index — the act rows folded by the shape of the act and
    // its target (`[op, listed, region, near]`, closed tokens only) into associations per predicate form relative to the
    // target (src/pure/shape-learner.mjs). Two halves, never mixed: `shapeLive` holds this process's rows, folded as they
    // are written; `shapeScanned` holds every other process's rows, rebuilt from scratch by each janitor pass (at the log's
    // start and hourly) during the read it already makes of every segment for its membership inventory (no read of its
    // own; this process's rows on disk are told apart by the per-process part of their id) and swapped in whole when a
    // complete pass ends; `shapeForeign` holds another installation's aggregate (`shape-corpus.json` under the root, the
    // import of `apc failures import-shapes`: counts and distinct-site counts, no digest) read at the same pass as foreign
    // evidence. Each half keeps at most SHAPE_INDEX_LIMIT keys. A site enters an association as a keyed digest, never as
    // its template; nothing here holds a word. A form is proposed for a shape only while PROMOTED: a state that needs the
    // evidence gate (this installation's own confirmed settlements on its own distinct sites; the combined count and
    // own rate; foreign evidence contributes only to the count minimum: the pure module's defaults, bounded by APC_SHAPE_MIN_CONFIRMED,
    // APC_SHAPE_MIN_SITES, APC_SHAPE_MIN_RATE) and is lost (demoted) when the rate falls below it, when three reads in a
    // row could not be read, or when its evidence is gone (fix round 1); judged only once a complete pass has brought the
    // other processes' evidence in; persisted as `shape-rules.json` under the confirm-memory root (the memory's custody,
    // read at the first need), and written as a log row (`kind: log`, `cls.id: shape.promoted | shape.demoted`, the key,
    // the form, the counts) on every transition. The corpus is a prior, never the proof: its distinct-site counts are a
    // figure beside the own ones and are never summed across the near classes of a key (the coarse key takes the corpus's
    // own coarse row, else the largest near class's count). A held-out run's rows fold into neither half.
    const shapeGates = (() => {
      const read = (name, fallback, { integer = true, min, max }) => { const raw = env[name]; if (raw === undefined || raw === '') return fallback; const value = Number(raw); return Number.isFinite(value) && (!integer || Number.isSafeInteger(value)) && value >= min && value <= max ? value : fallback; };
      return { minConfirmed: read('APC_SHAPE_MIN_CONFIRMED', SHAPE_GATES.minConfirmed, { min: 1, max: 1_000_000 }), minSites: read('APC_SHAPE_MIN_SITES', SHAPE_GATES.minSites, { min: 1, max: 1_000_000 }),
        minRate: read('APC_SHAPE_MIN_RATE', SHAPE_GATES.minRate, { integer: false, min: 0, max: 1 }) };
    })();
    const shapeLive = new Map(), shapeActLive = new Map();
    const sharedLearner = corpusOn(env) || corpusSharing(env); // Both switches off follows merged main.
    let shapeStates = sharedLearner ? learnerRuleStates() : new Map();
    // The published learner state; `learnerTouched` holds the keys acts changed while the current pass's worker runs.
    let learnedSnapshot = learnerSnapshot(), learnerPass = 0, learnerTouched = null;
    const priorWorker = sharedLearner ? learnerWorker() : null;
    const shapePromoted = new Map(), shapeAcross = new Map(); // SHAPEREGION34: prepared, word-free proposals; never rows on the reply path.
    let shapeActScanned = new Map();
    let shapeScanned = new Map(), shapeForeign = new Map(), shapeScanReady = false, shapeRulesLoaded = false;
    const shapeSiteDigest = site => (typeof site === 'string' && key?.key ? hmac(key.key, `apc-shape-site\0${site}`, 16) : null);
    const shapeTouch = (index, id, assoc, bound = true, prepare = true) => {
      index.delete(id); index.set(id, assoc);
      if (bound && index.size > SHAPE_INDEX_LIMIT) {
        const oldest = index.keys().next().value;
        index.delete(oldest);
        // A removed own half can invalidate a donor even when another half remains.
        if (prepare && index === shapeLive) shapeRefreshPrepared(oldest);
        return oldest; // CORPUS33: retain the evicted key for snapshot invalidation.
      }
    };
    const shapeMerged = id => mergeShapeAssociations(mergeShapeAssociations(shapeLive.get(id) ?? null, shapeScanned.get(id) ?? null), shapeForeign.get(id) ?? null);
    // The association of a shape over every near class (the lookup before the act, when the text near the control is not known): each
    // half folds every row under its coarse key too (own digests united across the near classes, the unread run in the rows' order);
    // the foreign part is the corpus's own coarse row, else the near classes' counts with the sites the largest class's, never summed.
    const shapeCoarse = shape => {
      const cid = shapeKeyString(shapeCoarseKey(shape));
      const own = mergeShapeAssociations(shapeLive.get(cid) ?? null, shapeScanned.get(cid) ?? null);
      return mergeShapeAssociations(own, shapeForeignCoarse(shapeFineKeys(shape).map(fine => shapeForeign.get(shapeKeyString(fine)) ?? null), shapeForeign.get(cid) ?? null));
    };
    const shapeStatesOf = shape => { const states = {}; for (const formClass of SHAPE_PROPOSAL_FORMS) { const rule = shapeStates.get(shapeRuleId(shape, formClass)); if (rule) states[formClass] = rule.state; } return states; };
    // Prepared during evidence work, never by the reply-path fallback.
    function shapePrepare(shape, assoc) {
      const prepared = [], states = shapeStatesOf(shape);
      for (const formClass of SHAPE_PROPOSAL_FORMS) {
        if (states[formClass] !== 'promoted') continue;
        // Eviction can shrink evidence before that key next gets evaluated.
        if (promotionState(shapeFormStats(assoc, formClass), shapeGates, 'promoted') !== 'promoted') continue;
        const proposal = proposeForShape(assoc, shapeGates, { states, forms: [formClass] });
        if (proposal) prepared.push({ ...proposal, near: shape.near });
      }
      const id = shapeKeyString(shape);
      if (prepared.length) shapePromoted.set(id, prepared);
      else shapePromoted.delete(id);
      // A coarse donor speaks at every near class; a fine donor only at its own.
      for (const near of shape.near === SHAPE_NEAR_ANY ? ACT_NEAR : [shape.near]) {
        const groups = [];
        for (const region of ACT_REGIONS) {
          const prefix = `${shape.op}|${shape.listed}|${region}|`;
          groups.push(shapePromoted.get(`${prefix}${near}`) ?? [], shapePromoted.get(`${prefix}${SHAPE_NEAR_ANY}`) ?? []);
        }
        const acrossId = `${shape.op}|${shape.listed}|${near}`;
        const agreement = shapeRegionProposal(groups, { forms: SHAPE_PROPOSAL_FORMS });
        if (agreement) shapeAcross.set(acrossId, agreement);
        else shapeAcross.delete(acrossId);
      }
    }
    function shapeRefreshPrepared(id) {
      const shape = shapeKeyFromString(id);
      if (shape) shapePrepare(shape, shape.near === SHAPE_NEAR_ANY ? shapeCoarse(shape) : shapeMerged(id));
    }
    const shapeRulesLoad = () => {
      if (shapeRulesLoaded) return; shapeRulesLoaded = true;
      try { const memory = memoryOf(); const doc = typeof memory?.readShapeRules === 'function' ? memory.readShapeRules() : null;
        if (shapeRulesValid(doc)) for (const [id, rule] of Object.entries(doc.rules)) shapeStates.set(id, { state: rule.state, at: rule.at }); }
      catch { /* no rules read: every form a candidate */ }
      // ACTUATE30: independent custody and validation; bad route states never discard the forms' states.
      if (routesOn) try { const memory = memoryOf(); const doc = typeof memory?.readRouteRules === 'function' ? memory.readRouteRules() : null;
        if (routeRulesValid(doc)) for (const [id, rule] of Object.entries(doc.rules)) routeStates.set(id, { state: rule.state, at: rule.at }); }
      catch { /* no route states read: every route a candidate */ }
    };
    const shapeRulesWrite = () => {
      try { const memory = memoryOf(); if (typeof memory?.writeShapeRules === 'function') void Promise.resolve(memory.writeShapeRules({ schema: SHAPE_RULES_SCHEMA, rules: Object.fromEntries(shapeStates) })).catch(noop); }
      catch { /* the file follows when it can; the state is this process's */ }
    };
    const routeRulesWrite = () => {
      if (!routesOn) return;
      try { const memory = memoryOf(); if (typeof memory?.writeRouteRules === 'function') void Promise.resolve(memory.writeRouteRules({ schema: ROUTE_RULES_SCHEMA, rules: Object.fromEntries(routeStates) })).catch(noop); }
      catch { /* the file follows when it can; the state is this process's */ }
    };
    // A transition queues its family's write; one slice after delivery writes the current states once (the reply path
    // never builds or validates the whole document).
    let rulesDue = null;
    const rulesPersistSoon = family => {
      if (rulesDue) { rulesDue[family] = true; return; }
      rulesDue = { [family]: true };
      try { learnerAfterDelivery(() => { const due = rulesDue; rulesDue = null; if (due.shape) shapeRulesWrite(); if (due.route) routeRulesWrite(); }); }
      catch { rulesDue = null; }
    };
    const shapeRulesPersist = () => sharedLearner ? rulesPersistSoon('shape') : shapeRulesWrite();
    const routeRulesPersist = () => { if (routesOn) { if (sharedLearner) rulesPersistSoon('route'); else routeRulesWrite(); } };
    // The states of one shape's forms brought up to their evidence: a transition to promoted or demoted is a log row and the
    // persisted rules follow. Only once a complete pass has brought the other processes' rows in (a rate judged on this
    // process's rows alone could demote a well-founded form).
    const shapeEvaluate = (shape, assoc, at, states = shapeStates, events = null, changedForm = null, statsOf = shapeFormStats, prepare = true) => {
      if (!shape) return;
      let changed = false, evicted = null;
      for (const formClass of SHAPE_PROPOSAL_FORMS) {
        if (changedForm !== null && formClass !== changedForm) continue;
        const stats = assoc ? statsOf(assoc, formClass) : null;
        const id = shapeRuleId(shape, formClass), previous = states.get(id)?.state ?? 'candidate';
        // Fix round 1 (lens P2-3): a promoted rule whose evidence is gone (segments retired, a root purged) is demoted — a row and the
        // file as for any transition; a form with no evidence and no promoted state is nothing.
        if (!stats && previous !== 'promoted') continue;
        const next = promotionState(stats, shapeGates, previous);
        if (next === previous || next === 'candidate') continue;
        states.set(id, { state: next, at }); changed = true;
        if (states.size > 2 * SHAPE_INDEX_LIMIT * ACT_FORM_CLASSES.length) {
          const oldest = states.keys().next().value;
          states.delete(oldest);
          (evicted ??= []).push(oldest); // CORPUS33: publish the same eviction in the snapshot.
          const parts = shapeRuleIdParts(oldest);
          if (prepare && parts) shapeRefreshPrepared(shapeKeyString(parts.key));
        }
        const row = base('log', at); row.cls = { id: `shape.${next}` };
        row.shape = { op: shape.op, listed: shape.listed, region: shape.region, near: shape.near, formClass, state: next, confirmed: stats?.confirmed ?? 0, notObserved: stats?.notObserved ?? 0,
          unknown: stats?.unknown ?? 0, n: stats?.n ?? 0, sites: stats?.sites ?? 0, ownSites: stats?.ownSites ?? 0, ownConfirmed: stats?.ownConfirmed ?? 0, ownNotObserved: stats?.ownNotObserved ?? 0, rate: stats?.rate ?? null };
        if (events) events.push(row); else enqueue(row);
      }
      if (prepare) shapePrepare(shape, assoc);
      if (changed && !events) shapeRulesPersist();
      return evicted ?? (changed ? [] : null); // a transition requires a fresh state view
    };
    // A fine key evaluates itself and its coarse key; the coarse key (the corpus's own `any` row, or a promoted rule left without rows) evaluates the coarse alone.
    const shapeEvaluateKey = (shape, at) => { if (!shapeScanReady) return; shapeRulesLoad(); if (shape.near !== SHAPE_NEAR_ANY) shapeEvaluate(shape, shapeMerged(shapeKeyString(shape)), at); shapeEvaluate(shapeCoarseKey(shape), shapeCoarse(shape), at); };
    const shapeEvaluateId = (id, at) => { const shape = shapeKeyFromString(id); if (!shape || !shapeScanReady) return; shapeRulesLoad(); return shapeEvaluate(shape, shape.near === SHAPE_NEAR_ANY ? shapeCoarse(shape) : shapeMerged(id), at); };
    const shapeEvaluateAll = at => {
      if (!shapeScanReady) return; shapeRulesLoad();
      shapePromoted.clear(); shapeAcross.clear();
      if (sharedLearner) return evaluateLearnerPass({ live: shapeLive, scanned: shapeScanned, states: shapeStates,
        keyOfRule: id => shapeKeyString(shapeRuleIdParts(id)?.key),
        evaluate: id => { const shape = shapeKeyFromString(id); if (shape) shapeEvaluateKey(shape, at); } });
      const ids = new Set([...shapeLive.keys(), ...shapeScanned.keys(), ...shapeForeign.keys()]);
      // (lens P2-3) A promoted rule is evaluated whether or not any half still holds its key: with no evidence left it is demoted.
      for (const [id, rule] of shapeStates) { if (rule.state !== 'promoted') continue; const parts = shapeRuleIdParts(id); if (parts) ids.add(shapeKeyString(parts.key)); }
      for (const id of ids) { const shape = shapeKeyFromString(id); if (shape) shapeEvaluateKey(shape, at); }
    };
    // A row folds under its fine key and under its coarse key (fix round 1: the coarse key's own evidence is kept in the rows' order, as one key's).
    const shapeRowOrder = (row, provenance = {}) => {
      const match = /^(f1-[a-f0-9]{8}-[a-z0-9]+)-([a-z0-9]+)$/u.exec(row.id ?? '');
      const sequence = match ? Number.parseInt(match[2], 36) : NaN;
      return match && Number.isSafeInteger(sequence) ? `${match[1]}:${`${sequence}`.padStart(16, '0')}`
        : `${provenance.segment ?? ''}:${`${provenance.rowIndex ?? 0}`.padStart(16, '0')}`;
    };
    // This site's own derived reading decides whether a separate pre-act view is worth taking. Counts only, keyed site digest.
    const shapeActFold = (index, row, at, digest = shapeSiteDigest(row.where?.site)) => {
      if (!digest || !ACT_RECORD_OPS.includes(row.op?.name)) return;
      const id = `${digest}|${row.op.name}`, before = index.get(id) ?? { n: 0, lacking: 0 };
      const read = row.pairing?.derived ?? row.shape?.effect ?? null;
      const lacking = row.pairing?.learned !== 'contrary' && ['ok', 'unconfirmed'].includes(row.pairing?.verdict)
        && [null, 'unreadable', 'nothing', 'none'].includes(read);
      index.delete(id); index.set(id, { n: before.n + 1, lacking: before.lacking + (lacking ? 1 : 0) });
      if (index.size > SHAPE_INDEX_LIMIT) { const gone = index.keys().next().value; index.delete(gone); if (at !== undefined) learnerActChanged(gone); }
      if (at !== undefined) learnerActChanged(id);
      return id;
    };
    const shapeFoldInto = (index, shape, row, bound = true, provenance = {}, at,
      digest = shapeSiteDigest(row.where?.site ?? null), order = shapeRowOrder(row, provenance)) => {
      if (provenance.imported || /^seg-\d{8}-00000000-/u.test(provenance.segment ?? '')) return false;
      let folded = false;
      for (const key of [shape, shapeCoarseKey(shape)]) {
        // Trust only validator-accepted fold output; invalid output resets on its next fold, as in the pure reader.
        const id = shapeKeyString(key), before = index.get(id) ?? null, next = foldShapeRow(before, row, digest, { order, trusted: sharedLearner && learnerFoldTrusted(before) });
        if (next === before) continue;
        const gone = shapeTouch(index, id, next, bound, !sharedLearner); folded = true;
        if (at !== undefined) { learnerChanged('shape', id, at, key, row.pairing.formClass); if (gone !== undefined) learnerEvicted('shape', gone); }
      }
      return folded;
    };
    // (INTEG41: an exploration's row — pairing.context — is task-free evidence and folds into neither half, live or scanned,
    // as it enters neither half of the hint index: the shape learner stays about the agent's own acts, as SHAPE29 landed it.)
    const shapeFoldLive = (row, at) => {
      if (!sharedLearner) {
        if (placement.runClass === 'heldout' || row.run?.class === 'heldout' || row.pairing?.context !== undefined) return;
        shapeActFold(shapeActLive, row);
        const shape = shapeRowKey(row); if (shape === null) return;
        if (shapeFoldInto(shapeLive, shape, row)) shapeEvaluateKey(shape, at);
        // ACTUATE30: the route family's key uses this row's observed control class.
        if (routesOn) for (const routeShape of routeFoldKeys(row)) if (routeFoldInto(routeLive, routeShape, row)) routeEvaluateKey(routeShape, at);
        return;
      }
      if (placement.runClass === 'heldout' || row.run?.class === 'heldout' || row.pairing?.context !== undefined) return;
      const digest = shapeSiteDigest(row.where?.site ?? null);
      shapeActFold(shapeActLive, row, at, digest);
      // REGION32: a route row folds under its own key and the class's `unknown` key (routeFoldKeys), each qualified in that order.
      const shape = shapeRowKey(row), routeShapes = routesOn ? routeFoldKeys(row) : [];
      const order = shape !== null || routeShapes.length ? shapeRowOrder(row) : null;
      if (shape !== null) shapeFoldInto(shapeLive, shape, row, true, undefined, at, digest, order);
      for (const routeShape of routeShapes) routeFoldInto(routeLive, routeShape, row, true, undefined, at, digest, order);
    };
    // Own evidence (fold output) and a prior (a prepared foreign view) are valid by construction: only both need a merge.
    const learnerReading = (merge, own, prior) => own && prior ? merge(own, prior) : own ?? prior ?? null;
    // Publish a changed key with its prepared reading and eligibility together. Only the folded form can change
    // state; a key evicted since its last judgment and replacement passes requalify every form. No per-act key collections.
    const learnerQualifyKey = (family, id, at, view, pending = null, parsed = null, changedForm = null) => {
      if (!pending && !shapeScanReady) return;
      const route = family === 'route', shape = parsed ?? shapeKeyFromString(id);
      if (!shape) return;
      const live = route ? routeLive : shapeLive;
      const scanned = pending ? pending[`${family}Scanned`] : route ? routeScanned : shapeScanned;
      const states = pending ? pending[`${family}States`] : route ? routeStates : shapeStates;
      const merge = route ? mergeRouteAssociations : mergeShapeAssociations;
      const prior = route ? view.routePrior : view.shapePrior;
      const own = learnerOwn(id, live, scanned, merge), assoc = learnerReading(merge, own, prior(id));
      const gone = (route ? routeEvaluate : shapeEvaluate)(shape, assoc, at, states, pending?.events, changedForm, route ? learnerRouteStats : learnerShapeStats, false);
      learnerPatchKey(view, family, id, own, states, assoc, !gone && !pending, shape);
      if (gone) for (const rule of gone) {
        const key = (route ? routeRuleIdParts : shapeRuleIdParts)(rule)?.key;
        if (!key) continue;
        const evicted = shapeKeyString(key), evidence = learnerOwn(evicted, live, scanned, merge);
        learnerPatchKey(view, family, evicted, evidence, states, learnerReading(merge, evidence, prior(evicted)), false, key, true);
      }
    };
    const learnerChanged = (family, id, at, parsed = null, changedForm = null) => {
      learnerTouched?.[family].add(id);
      if (!shapeScanReady) return;
      // A key an eviction left unjudged (as main's shapeTouch leaves it) is judged on every form at its next act.
      if (changedForm !== null && (family === 'route' ? learnedSnapshot.routeKeys : learnedSnapshot.shapeKeys).get(id)?.stale) changedForm = null;
      shapeRulesLoad(); learnerQualifyKey(family, id, at, learnedSnapshot, null, parsed, changedForm);
    };
    // An act that evicts a key only drops it and republishes its evidence with its states unchanged: no judgment and no
    // rules write on the reply path (left with no own evidence, it serves no eligibility meanwhile). Its record is marked
    // stale: its judgment is queued for its next act or the janitor's pass (which judges every promoted key and publishes a
    // fresh view); a pass already running requalifies it while adopting.
    const learnerEvicted = (family, id) => {
      learnerTouched?.[family].add(id);
      if (!shapeScanReady) return;
      const route = family === 'route', merge = route ? mergeRouteAssociations : mergeShapeAssociations;
      const own = learnerOwn(id, route ? routeLive : shapeLive, route ? routeScanned : shapeScanned, merge);
      learnerPatchEvicted(learnedSnapshot, family, id, own, learnerReading(merge, own, (route ? learnedSnapshot.routePrior : learnedSnapshot.shapePrior)(id)));
    };
    const learnerActChanged = id => {
      learnerTouched?.act.add(id);
      if (shapeScanReady) learnerPatchAct(learnedSnapshot, id, learnerAct(id, shapeActLive, shapeActScanned));
    };
    // One janitor pass's fold of every other process's act rows; swapped in whole when the pass's read ends complete.
    const shapeScanPass = () => {
      const own = `f1-${session8}-${pidNonce}-`;
      let scanned = new Map(), routesScanned = new Map();
      const actScanned = new Map();
      return {
        fold: (row, provenance = {}) => {
          // (fix round 1, lens P2-4) A held-out run's rows are read there as warm state is, never folded, as the live fold leaves them.
          if (provenance.imported || /^seg-\d{8}-00000000-/u.test(provenance.segment ?? '') || row?.kind !== 'act' || row.run?.class === 'heldout' || row.pairing?.context !== undefined || typeof row.id === 'string' && row.id.startsWith(own)) return;
          shapeActFold(actScanned, row);
          const shape = shapeRowKey(row); if (shape === null) return;
          shapeFoldInto(scanned, shape, row, false, provenance);
          if (scanned.size > 4 * SHAPE_INDEX_LIMIT) scanned = shapeIndexBounded(scanned, SHAPE_INDEX_LIMIT);
          // ACTUATE30: the route family's scanned half, from the same read.
          if (routesOn) for (const routeShape of routeFoldKeys(row)) {
            routeFoldInto(routesScanned, routeShape, row, false, provenance);
            if (routesScanned.size > 4 * SHAPE_INDEX_LIMIT) routesScanned = shapeIndexBounded(routesScanned, SHAPE_INDEX_LIMIT);
          }
        },
        end: complete => {
          if (!complete) return null;
          if (!sharedLearner) {
            shapeScanned = shapeIndexBounded(scanned, SHAPE_INDEX_LIMIT); shapeActScanned = actScanned;
            if (routesOn) routeScanned = shapeIndexBounded(routesScanned, SHAPE_INDEX_LIMIT); shapeScanReady = true;
            return;
          }
          return { shapeScanned: shapeIndexBounded(scanned, SHAPE_INDEX_LIMIT), shapeActScanned: actScanned,
            routeScanned: routesOn ? shapeIndexBounded(routesScanned, SHAPE_INDEX_LIMIT) : new Map() };
        },
      };
    };
    // Parse, fold and qualify in the worker; the owner adopts its whole snapshot in one assignment. Rows that settled
    // while it ran are re-qualified on the adopted state first, so a busy log never starves a pass.
    // A worker silent for LEARNER_ANSWER_MS suspends learned eligibility: the janitor goes on, and the late answer
    // (before the worker's kill) still publishes. A failed or killed worker clears the states until a good pass.
    const learnerSuspend = clear => {
      shapeScanReady = false;
      shapePromoted.clear(); shapeAcross.clear();
      if (clear) { shapeStates = learnerRuleStates(); routeStates = learnerRuleStates(); process.stderr.write('learner_suspended_worker_unavailable\n'); }
      learnedSnapshot = learnerSnapshot();
      shapeForeign = learnedSnapshot.shapeForeign; routeForeign = learnedSnapshot.routeForeign;
    };
    const shapeImportedLoad = async () => {
      try { const bytes = await failurePrivateFile(path.join(placement.root, 'shape-corpus.json'), 4 * 1048576); shapeForeign = bytes ? foldShapeCorpus(JSON.parse(bytes.toString()), { shared: false }) : new Map(); }
      catch { shapeForeign = new Map(); }
      // ACTUATE30: another installation's route aggregate (`route-corpus.json`, the import of `apc failures import-routes`), the same way.
      if (routesOn) {
        try { const bytes = await failurePrivateFile(path.join(placement.root, 'route-corpus.json'), 4 * 1048576); routeForeign = bytes ? foldRouteCorpus(JSON.parse(bytes.toString()), { shared: false }) : new Map(); }
        catch { routeForeign = new Map(); }
      }
    };
    const shapeForeignLoad = async (scanned, at) => {
      if (!scanned || closed) return;
      shapeRulesLoad();
      const pass = ++learnerPass;
      let answered = false;
      learnerTouched = { shape: new Set(), route: new Set(), act: new Set() };
      // The worker's input is packed in bounded slices from here: `learnerTouched` starts before the first, so every key
      // an act changes meanwhile is requalified at adoption.
      const answer = packLearnerInput({ shapeLive, routeLive, shapeStates, routeStates, shapeActLive, ...scanned }).then(input => {
        if (closed || pass !== learnerPass) return null;
        return priorWorker.run({ root: placement.root, cloud: corpusOn(env), routesOn, at, gates: shapeGates, ...input }, Object.values(input));
      }, () => null).then(async result => {
        if (closed || pass !== learnerPass) return;
        if (!result) { answered = true; learnerTouched = null; learnerSuspend(true); return; }
        const next = await prepareLearnerSnapshot(result.data);
        if (closed || pass !== learnerPass) return;
        const touched = learnerTouched;
        const pending = { ...scanned, shapeStates: null, routeStates: null, events: learnerTransitions() };
        // Acts keep updating the old snapshot while these private records are prepared. Drain their keys in bounded
        // slices; an act during a yield adds its key back, so the final no-yield publication cannot restore old evidence.
        await prepareLearnerWork((function* () {
          pending.shapeStates = yield* learnerAnswerStates(result.data, 'shape');
          pending.routeStates = yield* learnerAnswerStates(result.data, 'route');
          for (const { family, key: shape, form, next: state, stats } of learnerAnswerTransitions(result)) {
            if (touched[family].has(shapeKeyString(shape))) { yield; continue; }
            const row = base('log', at); row.cls = { id: `${family}.${state}` };
            row[family] = { op: shape.op, listed: shape.listed, region: shape.region, near: shape.near,
              [family === 'shape' ? 'formClass' : 'route']: form, state, confirmed: stats?.confirmed ?? 0, notObserved: stats?.notObserved ?? 0,
              unknown: stats?.unknown ?? 0, n: stats?.n ?? 0, sites: stats?.sites ?? 0, ownSites: stats?.ownSites ?? 0,
              ownConfirmed: stats?.ownConfirmed ?? 0, ownNotObserved: stats?.ownNotObserved ?? 0, rate: stats?.rate ?? null };
            pending.events.push(row); yield;
          }
          const ordered = {};
          while (touched.shape.size || touched.route.size || touched.act.size
            || ordered.shape !== learnerRuleRevision(shapeStates) || ordered.route !== learnerRuleRevision(routeStates)) {
            if (closed || pass !== learnerPass) return;
            for (const family of ['shape', 'route']) {
              const ids = touched[family];
              for (const id of ids) {
                ids.delete(id); pending.events.drop(family, id);
                const current = family === 'shape' ? shapeStates : routeStates, states = pending[`${family}States`];
                for (const form of family === 'shape' ? SHAPE_PROPOSAL_FORMS : ACT_ROUTES) learnerCopyRule(states, `${id}|${form}`, current);
                learnerQualifyKey(family, id, at, next, pending); yield;
              }
            }
            for (const id of touched.act) {
              touched.act.delete(id); learnerPatchAct(next, id, learnerAct(id, shapeActLive, scanned.shapeActScanned)); yield;
            }
            // Owner acts precede the replacement pass. Rebuild order only on insertions/deletions, so ongoing
            // count updates requalify their keys without repeatedly visiting the whole rule set.
            for (const family of ['shape', 'route']) {
              const current = family === 'shape' ? shapeStates : routeStates;
              if (ordered[family] === learnerRuleRevision(current)) continue;
              const rebuilt = yield* learnerReorderStates(next, family, pending[`${family}States`], current);
              pending[`${family}States`] = rebuilt.states; ordered[family] = rebuilt.revision;
            }
          }
          if (closed || pass !== learnerPass) return;
          shapeScanned = scanned.shapeScanned; routeScanned = scanned.routeScanned; shapeActScanned = scanned.shapeActScanned;
          shapeForeign = next.shapeForeign; routeForeign = next.routeForeign;
          shapeStates = pending.shapeStates; routeStates = pending.routeStates; shapeScanReady = true;
          learnerTouched = null;
          learnedSnapshot = next;
          answered = true;
          // CORPUS33: count cloud rows only once their snapshot is adopted; sites sums per-row foreign counts.
          if (corpusOn(env) && result.prior && (result.prior.shape || result.prior.route)) {
            const row = base('log', at); row.cls = { id: 'corpus.prior' };
            row.corpus = { shape: result.prior.shape, route: result.prior.route, sites: result.prior.sites, at };
            enqueue(row);
          }
        })());
        if (closed || pass !== learnerPass) return;
        // Transition logging is janitor work too, and can interleave replies after publication.
        await prepareLearnerWork((function* () {
          for (const row of pending.events) { if (closed || pass !== learnerPass) return; enqueue(row); yield; }
        })());
        if (closed || pass !== learnerPass) return;
        if (pending.events.some(row => row.shape)) shapeRulesPersist();
        if (pending.events.some(row => row.route)) routeRulesPersist();
      });
      let timer;
      const late = new Promise(resolve => { timer = setTimeout(resolve, LEARNER_ANSWER_MS); timer.unref?.(); });
      await Promise.race([answer, late]);
      clearTimeout(timer);
      if (!answered && !closed && pass === learnerPass) learnerSuspend(false);
    };
    /**
     * The form the shape-level learner proposes for an act of this shape: the promoted form of the exact key when the text
     * class near the control is known and one is promoted there, else the promoted form over every near class of the
     * `[op, listed, region]`, then agreement among prepared promoted forms across regions; its rate and counts beside it, `source: 'shape'`, the near class it was proposed at (`any`
     * for the latter) and, with the act's `target` words, the candidate the chooser lane's seam takes. `forms` narrows the
     * candidates (the engine binds the three instantiable forms; a chooser lane may ask for any). Null while the log
     * writes nothing, before its first complete pass over the other processes' rows, and when nothing is promoted.
     */
    const mainLearnerRead = () => ({ shapeAcross, shapeScanReady, shapeLive, shapeScanned, shapeForeign, shapeStates, shapeMerged, shapeCoarse, shapeStatesOf,
      shapeActLive, shapeActScanned, routeLive, routeScanned, routeForeign, routeStates, routeMerged, routeCoarse, routeStatesOf });
    function shapeProposal({ op, listed = 'unknown', region = 'unknown', near = 'unknown', forms = SHAPE_BINDABLE_FORMS, target = null } = {}) {
      const { shapeScanReady, shapeMerged, shapeCoarse, shapeStatesOf, shapeAcross } = sharedLearner ? learnedSnapshot : mainLearnerRead();
      try {
        heldKnowledge?.guard?.read?.();
        if (!ready || disabled || paused || closed || state.mode !== 'on' || !key?.key || !shapeScanReady) return null;
        const shape = shapeKeyOf({ op, listed, region, near: ACT_NEAR.includes(near) ? near : 'unknown' });
        if (shape === null) return null;
        if (!sharedLearner) shapeRulesLoad();
        const words = typeof target === 'string' ? target : null;
        if (shape.near !== 'unknown') { const fine = proposeForShape(shapeMerged(shapeKeyString(shape)), shapeGates, { states: shapeStatesOf(shape), forms, target: words }); if (fine) return { ...fine, near: shape.near }; }
        const coarse = shapeCoarseKey(shape), proposal = proposeForShape(shapeCoarse(shape), shapeGates, { states: shapeStatesOf(coarse), forms, target: words });
        if (proposal) return { ...proposal, near: SHAPE_NEAR_ANY };
        return shapePreparedProposal(shapeAcross.get(`${shape.op}|${shape.listed}|${shape.near}`), { forms, target: words });
      } catch { return null; }
    }
    /**
     * Every promoted form of a shape as candidates for the chooser lane (ENUM29's `learned` seam): the instantiable forms from
     * the act's target words, the shows forms from the words the listing already shows (`counts`, `status`, `headings`: the
     * caller's, read from its own describe); `{ form, args, source: 'shape', label }` each, at most eight.
     */
    function shapeCandidatesFor({ op, listed = 'unknown', region = 'unknown', near = 'unknown', target = null, counts = [], status = [], headings = [] } = {}) {
      const { shapeScanReady, shapeMerged, shapeCoarse, shapeStatesOf } = sharedLearner ? learnedSnapshot : mainLearnerRead();
      try {
        heldKnowledge?.guard?.read?.();
        if (!ready || disabled || paused || closed || state.mode !== 'on' || !key?.key || !shapeScanReady) return [];
        const shape = shapeKeyOf({ op, listed, region, near: ACT_NEAR.includes(near) ? near : 'unknown' });
        if (shape === null) return [];
        if (!sharedLearner) shapeRulesLoad();
        const proposals = [];
        for (const scope of [...(shape.near !== 'unknown' ? [shape] : []), shapeCoarseKey(shape)]) {
          const assoc = scope.near === SHAPE_NEAR_ANY ? shapeCoarse(shape) : shapeMerged(shapeKeyString(scope)), states = shapeStatesOf(scope);
          for (const formClass of SHAPE_PROPOSAL_FORMS) { const one = proposeForShape(assoc, shapeGates, { states, forms: [formClass] }); if (one && !proposals.includes(formClass)) proposals.push(formClass); }
        }
        return shapeCandidates({ proposals, target: typeof target === 'string' ? target : null, counts, status, headings });
      } catch { return []; }
    }
    /**
     * The instantiable forms promoted under a shape of this act (what a read before the act must be ready for: a change
     * baseline, a gone line) — the act's shape as far as it is known before the act: the op, and, when given, the listed
     * kind and the region narrow the keys (null or absent: any; fix round 1, lens P2-2: a form promoted under another listed
     * kind of the op costs this act nothing). A bare op string is the op alone.
     */
    function shapePromotedFormsMain(input) {
      try {
        heldKnowledge?.guard?.read?.();
        if (!ready || disabled || paused || closed || state.mode !== 'on' || !key?.key || !shapeScanReady) return [];
        const want = typeof input === 'string' ? { op: input } : input && typeof input === 'object' ? input : null;
        if (!want || !ACT_RECORD_OPS.includes(want.op)) return [];
        const fits = (given, value) => given === undefined || given === null || given === value;
        shapeRulesLoad();
        const forms = new Set();
        for (const [id, rule] of shapeStates) {
          if (rule.state !== 'promoted') continue;
          const parts = shapeRuleIdParts(id);
          if (parts && parts.key.op === want.op && fits(want.listed, parts.key.listed) && fits(want.region, parts.key.region) && SHAPE_BINDABLE_FORMS.includes(parts.formClass)) forms.add(parts.formClass);
        }
        return [...forms];
      } catch { return []; }
    }
    function shapePromotedForms(input) {
      if (!sharedLearner) return shapePromotedFormsMain(input);
      const { shapeScanReady, shapePromoted } = sharedLearner ? learnedSnapshot : mainLearnerRead();
      try {
        heldKnowledge?.guard?.read?.();
        if (!ready || disabled || paused || closed || state.mode !== 'on' || !key?.key || !shapeScanReady) return [];
        const want = typeof input === 'string' ? { op: input } : input && typeof input === 'object' ? input : null;
        if (!want || !ACT_RECORD_OPS.includes(want.op)) return [];
        // The snapshot's promoted-form index: candidate records are never visited.
        if (shapePromoted.size === 0) return [];
        const fits = (given, value) => given === undefined || given === null || given === value;
        const forms = new Map();
        for (const { key: shape, forms: promoted, ordinals } of shapePromoted.values()) {
          if (shape.op !== want.op || !fits(want.listed, shape.listed) || !fits(want.region, shape.region)) continue;
          for (const formClass of promoted) if (SHAPE_BINDABLE_FORMS.includes(formClass)) {
            const ordinal = ordinals[formClass];
            if (!forms.has(formClass) || ordinal < forms.get(formClass)) forms.set(formClass, ordinal);
          }
        }
        return [...forms].sort((a, b) => a[1] - b[1]).map(([form]) => form);
      } catch { return []; }
    }
    /** A separate baseline is permitted only where own reads lack evidence at least half the time, or this site/op is new. */
    function shapeNeedsBaseline({ op, url } = {}) {
      const { shapeScanReady, shapeActLive, shapeActScanned } = sharedLearner ? learnedSnapshot : mainLearnerRead();
      try {
        heldKnowledge?.guard?.read?.();
        if (!ready || disabled || paused || closed || state.mode !== 'on' || !key?.key || !shapeScanReady || !ACT_RECORD_OPS.includes(op)) return false;
        const digest = shapeSiteDigest(getWhere(url, 'chrome')?.site);
        if (!digest) return false;
        const id = `${digest}|${op}`, live = shapeActLive.get(id), scanned = shapeActScanned.get(id);
        const n = (live?.n ?? 0) + (scanned?.n ?? 0), lacking = (live?.lacking ?? 0) + (scanned?.lacking ?? 0);
        return n === 0 || lacking * 2 >= n;
      } catch { return false; }
    }
    /** The index as counts (no digest): per key the merged stats per form, per coarse key the stats over its near classes, the states, the gates (diagnostics and tests). */
    function shapeIndex() {
      const { shapeScanReady, shapeLive, shapeScanned, shapeForeign, shapeStates, shapeMerged, shapeCoarse } = sharedLearner ? learnedSnapshot : mainLearnerRead();
      try {
        heldKnowledge?.guard?.read?.();
        const keys = {}, coarse = {};
        for (const id of new Set([...shapeLive.keys(), ...shapeScanned.keys(), ...shapeForeign.keys()])) {
          const merged = shapeMerged(id), forms = {};
          for (const formClass of SHAPE_PROPOSAL_FORMS) { const stats = shapeFormStats(merged, formClass); if (stats) forms[formClass] = stats; }
          keys[id] = forms;
          const shape = shapeKeyFromString(id), cid = shape ? shapeKeyString(shapeCoarseKey(shape)) : null;
          if (cid && !coarse[cid]) { const over = shapeCoarse(shape), all = {}; for (const formClass of SHAPE_PROPOSAL_FORMS) { const stats = shapeFormStats(over, formClass); if (stats) all[formClass] = stats; } coarse[cid] = all; }
        }
        return { ready: shapeScanReady, gates: { ...shapeGates }, keys, coarse, states: Object.fromEntries([...shapeStates].map(([id, rule]) => [id, rule.state])) };
      } catch { return null; }
    }
    // ACTUATE30 (PAIR29, draft C10 [C020]): learned actuation by shape — SHAPE29's learner family per ROUTE of the click/check
    // ladder (src/pure/route-learner.mjs): the same rows, keyed by observed control class (fine and coarse) as they are written and
    // at the janitor's same read, another installation's aggregate (`route-corpus.json`) as a prior, the same gate (the
    // APC_SHAPE_MIN_* bounds), the same promotion and demotion, judged only after a complete pass; every transition a log row
    // (`kind: log`, `cls.id: route.promoted | route.demoted`, the key, the route, the counts) and the states persisted beside
    // the forms' in their own `route-rules.json`. A default-ON lever: APC_LEARNED_ROUTES=off folds, judges, writes and
    // proposes nothing (the log as INTEG41 wrote it).
    const routesOn = `${env.APC_LEARNED_ROUTES ?? ''}`.trim().toLowerCase() !== 'off';
    const routeLive = new Map();
    let routeStates = sharedLearner ? learnerRuleStates() : new Map();
    let routeScanned = new Map(), routeForeign = new Map();
    const routeMerged = id => mergeRouteAssociations(mergeRouteAssociations(routeLive.get(id) ?? null, routeScanned.get(id) ?? null), routeForeign.get(id) ?? null);
    const routeCoarse = shape => {
      const cid = shapeKeyString(shapeCoarseKey(shape));
      const own = mergeRouteAssociations(routeLive.get(cid) ?? null, routeScanned.get(cid) ?? null);
      return mergeRouteAssociations(own, routeForeignCoarse(shapeFineKeys(shape).map(fine => routeForeign.get(shapeKeyString(fine)) ?? null), routeForeign.get(cid) ?? null));
    };
    const routeStatesOf = shape => { const states = {}; for (const route of ACT_ROUTES) { const rule = routeStates.get(routeRuleId(shape, route)); if (rule) states[route] = rule.state; } return states; };
    const routeFoldInto = (index, shape, row, bound = true, provenance = {}, at,
      digest = shapeSiteDigest(row.where?.site ?? null), order = shapeRowOrder(row, provenance)) => {
      if (provenance.imported || /^seg-\d{8}-00000000-/u.test(provenance.segment ?? '')) return false;
      let folded = false;
      for (const one of [shape, shapeCoarseKey(shape)]) {
        const id = shapeKeyString(one), before = index.get(id) ?? null, next = foldRouteRow(before, row, digest, { order, trusted: sharedLearner && learnerFoldTrusted(before, true) });
        if (next === before) continue;
        const gone = shapeTouch(index, id, next, bound, !sharedLearner); folded = true;
        if (at !== undefined) { learnerChanged('route', id, at, one, actRouteUsed(row)); if (gone !== undefined) learnerEvicted('route', gone); }
      }
      return folded;
    };
    const routeEvaluate = (shape, assoc, at, states = routeStates, events = null, changedForm = null, statsOf = routeStats) => {
      if (!routeKeyOf(shape)) return;
      let changed = false, evicted = null;
      for (const route of ACT_ROUTES) {
        if (changedForm !== null && route !== changedForm) continue;
        const stats = assoc ? statsOf(assoc, route) : null;
        const id = routeRuleId(shape, route), previous = states.get(id)?.state ?? 'candidate';
        if (!id || !stats && previous !== 'promoted') continue;
        const next = promotionState(stats, shapeGates, previous);
        if (next === previous || next === 'candidate') continue;
        states.set(id, { state: next, at }); changed = true;
        if (states.size > 2 * SHAPE_INDEX_LIMIT * ACT_ROUTES.length) { const gone = states.keys().next().value; states.delete(gone); (evicted ??= []).push(gone); }
        const row = base('log', at); row.cls = { id: `route.${next}` };
        row.route = { op: shape.op, listed: shape.listed, region: shape.region, near: shape.near, route, state: next, confirmed: stats?.confirmed ?? 0, notObserved: stats?.notObserved ?? 0,
          unknown: stats?.unknown ?? 0, n: stats?.n ?? 0, sites: stats?.sites ?? 0, ownSites: stats?.ownSites ?? 0, ownConfirmed: stats?.ownConfirmed ?? 0, ownNotObserved: stats?.ownNotObserved ?? 0, rate: stats?.rate ?? null };
        if (events) events.push(row); else enqueue(row);
      }
      if (changed && !events) routeRulesPersist();
      return evicted ?? (changed ? [] : null);
    };
    const routeEvaluateKey = (shape, at) => { if (!routesOn || !shapeScanReady || !routeKeyOf(shape)) return; shapeRulesLoad(); if (shape.near !== SHAPE_NEAR_ANY) routeEvaluate(shape, routeMerged(shapeKeyString(shape)), at); routeEvaluate(shapeCoarseKey(shape), routeCoarse(shape), at); };
    const routeEvaluateId = (id, at) => { const shape = shapeKeyFromString(id); if (!routesOn || !shapeScanReady || !routeKeyOf(shape)) return; shapeRulesLoad(); return routeEvaluate(shape, shape.near === SHAPE_NEAR_ANY ? routeCoarse(shape) : routeMerged(id), at); };
    const routeEvaluateAll = at => {
      if (!routesOn || !shapeScanReady) return; shapeRulesLoad();
      if (!sharedLearner) {
      const ids = new Set([...routeLive.keys(), ...routeScanned.keys(), ...routeForeign.keys()]);
      for (const [id, rule] of routeStates) { if (rule.state !== 'promoted') continue; const parts = routeRuleIdParts(id); if (parts) ids.add(shapeKeyString(parts.key)); }
      for (const id of ids) { const shape = shapeKeyFromString(id); if (routeKeyOf(shape)) routeEvaluateKey(shape, at); }
        return;
      }
      return evaluateLearnerPass({ live: routeLive, scanned: routeScanned, states: routeStates,
        keyOfRule: id => shapeKeyString(routeRuleIdParts(id)?.key),
        evaluate: id => { const shape = shapeKeyFromString(id); if (routeKeyOf(shape)) routeEvaluateKey(shape, at); } });
    };
    /**
     * Rank each observed control class independently. A phrase click only knows 'activation' before binding its target;
     * the returned classes admit a route only for those classes' own evidence, and the ladder verifies the actual native
     * class. Every speaking region within a class must agree. Another class's pointer preference excludes that class alone.
     * Legacy activation keys cannot supply evidence. The existing stats describe the first admitted class, not a pooled rate.
     */
    function routePreferenceMain({ op, listed = null, region = null } = {}) {
      try {
        heldKnowledge?.guard?.read?.();
        if (!routesOn || !ready || disabled || paused || closed || state.mode !== 'on' || !key?.key || !shapeScanReady || !ACT_ROUTE_OPS.includes(op)) return null;
        const wanted = listed === null || listed === undefined || op === 'clickPhrase' && listed === 'activation'
          ? ROUTE_CONTROL_CLASSES : ROUTE_CONTROL_CLASSES.includes(listed) ? [listed] : [];
        if (wanted.length === 0) return null;
        shapeRulesLoad();
        const keys = new Map();
        for (const [id, rule] of routeStates) {
          if (rule.state !== 'promoted') continue;
          const parts = routeRuleIdParts(id);
          if (!parts || parts.key.op !== op || parts.key.near !== SHAPE_NEAR_ANY || !wanted.includes(parts.key.listed)
            || region !== null && region !== undefined && region !== parts.key.region) continue;
          keys.set(shapeKeyString(parts.key), parts.key);
        }
        const byClass = new Map();
        for (const coarse of keys.values()) {
          const ranked = rankRoutes(routeCoarse(coarse), shapeGates, { states: routeStatesOf(coarse) });
          if (ranked.length === 0) continue;
          const choices = byClass.get(coarse.listed) ?? [];
          choices.push(routeChoice(ranked) ?? { route: null });
          byClass.set(coarse.listed, choices);
        }
        const admitted = [];
        for (const controlClass of wanted) {
          const agreed = routeChoiceAgreed(byClass.get(controlClass));
          // REGION32: asked for no region, the class's `unknown` rule must stand too. It alone sees every outcome (routeFoldKeys), so
          // a rule under one region cannot steer acts in another past their misses. On rows with no region this is the same test.
          const pooled = region !== null && region !== undefined ? true : routeStates.get(routeRuleId({ op, listed: controlClass, region: 'unknown', near: SHAPE_NEAR_ANY }, agreed?.route))?.state === 'promoted';
          if (agreed?.route === 'keyboard' && pooled) admitted.push({ controlClass, stats: agreed });
        }
        return admitted.length ? { ...admitted[0].stats, classes: admitted.map(item => item.controlClass), near: SHAPE_NEAR_ANY } : null;
      } catch { return null; }
    }
    function routePreference({ op, listed = null, region = null } = {}) {
      if (!sharedLearner) return routePreferenceMain({ op, listed, region });
      const { shapeScanReady, routePromoted, routeCoarse, routeStatesOf, routeStates } = sharedLearner ? learnedSnapshot : mainLearnerRead(); // (REGION32's pooled check reads the snapshot's states)
      try {
        heldKnowledge?.guard?.read?.();
        if (!routesOn || !ready || disabled || paused || closed || state.mode !== 'on' || !key?.key || !shapeScanReady || !ACT_ROUTE_OPS.includes(op)) return null;
        const wanted = listed === null || listed === undefined || op === 'clickPhrase' && listed === 'activation'
          ? ROUTE_CONTROL_CLASSES : ROUTE_CONTROL_CLASSES.includes(listed) ? [listed] : [];
        if (wanted.length === 0) return null;
        const keys = new Map();
        for (const { key: shape } of routePromoted.values()) {
          if (shape.op !== op || shape.near !== SHAPE_NEAR_ANY || !wanted.includes(shape.listed)
            || region !== null && region !== undefined && region !== shape.region) continue;
          keys.set(shapeKeyString(shape), shape);
        }
        const byClass = new Map();
        for (const coarse of keys.values()) {
          const ranked = rankRoutes(routeCoarse(coarse), shapeGates, { states: routeStatesOf(coarse) });
          if (ranked.length === 0) continue;
          const choices = byClass.get(coarse.listed) ?? [];
          choices.push(routeChoice(ranked) ?? { route: null });
          byClass.set(coarse.listed, choices);
        }
        const admitted = [];
        for (const controlClass of wanted) {
          const agreed = routeChoiceAgreed(byClass.get(controlClass));
          // REGION32: asked for no region, the class's `unknown` rule must stand too. It alone sees every outcome (routeFoldKeys), so
          // a rule under one region cannot steer acts in another past their misses. On rows with no region this is the same test.
          const pooled = region !== null && region !== undefined ? true : routeStates.get(routeRuleId({ op, listed: controlClass, region: 'unknown', near: SHAPE_NEAR_ANY }, agreed?.route))?.state === 'promoted';
          if (agreed?.route === 'keyboard' && pooled) admitted.push({ controlClass, stats: agreed });
        }
        return admitted.length ? { ...admitted[0].stats, classes: admitted.map(item => item.controlClass), near: SHAPE_NEAR_ANY } : null;
      } catch { return null; }
    }
    /** The route family as counts (no digest): per key the merged stats per route, the states, the gates, the lever. */
    function routeIndex() {
      const { shapeScanReady, routeLive, routeScanned, routeForeign, routeStates, routeMerged, routeCoarse } = sharedLearner ? learnedSnapshot : mainLearnerRead();
      try {
        heldKnowledge?.guard?.read?.();
        const keys = {};
        for (const id of new Set([...routeLive.keys(), ...routeScanned.keys(), ...routeForeign.keys()])) {
          const shape = shapeKeyFromString(id), merged = shape?.near === SHAPE_NEAR_ANY ? routeCoarse(shape) : routeMerged(id), routes = {};
          for (const route of ACT_ROUTES) { const stats = routeStats(merged, route); if (stats) routes[route] = stats; }
          keys[id] = routes;
        }
        return { on: routesOn, ready: shapeScanReady, gates: { ...shapeGates }, keys, states: Object.fromEntries([...routeStates].map(([id, rule]) => [id, rule.state])) };
      } catch { return null; }
    }
    const getWhere = (url, lane, force = false) => {
      if (!url) return null;
      try { const arg = addressInput(url, lane, needles, strict || force || lane === 'account'); return arg ? addressTemplate({ ...arg, needlePrefixes, runClass: placement.runClass, partition: placement.partition }) : { site: null, path: null }; }
      catch { return { site: null, path: null }; }
    };
    const siteFor = (url, docGen) => {
      if (!url) return null;
      const cacheKey = `${docGen ?? ''}\u0000${url}`;
      if (siteCache.has(cacheKey)) return siteCache.get(cacheKey);
      const input = addressInput(url, 'chrome', [], false);
      const where = input ? addressTemplate({ ...input, path: '/' }) : { site: null, path: null };
      const result = { site: where.site, path: null };
      siteCache.set(cacheKey, result); if (siteCache.size > 128) siteCache.delete(siteCache.keys().next().value);
      return result;
    };
    const preserveAccountHistory = async () => {
      try { return await accountHistory(placement.root); }
      catch (e) {
        if (e.code !== 'failure_log_account_metadata') throw e;
        const file = path.join(placement.root, 'account-sites');
        // Rename under the membership lock; no byte filtering, truncation or
        // overwrite. The reader treats even malformed damage names as refusal.
        await fs.rename(file, path.join(placement.root, `.account-sites-damaged-${Date.now()}-${process.pid}-${randomBytes(6).toString('hex')}`));
        strict = true; accountHistoryUnavailable = true; accountDigests.clear();
        return null;
      }
    };
    const identityRoute = command => command?.identityId !== undefined || command?.privateLane !== undefined
      || command?.source?.identityId !== undefined || command?.source?.privateLane !== undefined
      || command?.target?.identityId !== undefined || command?.target?.privateLane !== undefined
      || /^identity/u.test(command?.op ?? '') || command?.op === 'firefoxRead';
    const identityUrl = payload => [payload?.landedOn, payload?.page?.url, payload?.model?.url, payload?.finalUrl, typeof payload?.page === 'string' ? payload.page : null]
      .find(value => typeof value === 'string' && value.length <= 8192);
    const resolveSyncPlacement = () => {
      let settings = {};
      try { settings = placementSettings(hostedNow() ? hostedSettings() : JSON.parse(failureClientPrivateRead(resolveApcSettingsPath({env,home,platform})) ?? 'null')); } catch {}
      const pathOptions = {home,platform,packageRoot:repositoryRoot,settings,layoutDecisions:new Map()};
      const clean = {...env}; for (const k of ['EXP239_STATE_ROOT','APC_STATE_ROOT','EXP239_SESSIONS_ROOT']) delete clean[k];
      const defaults = resolveApcPaths({...pathOptions,env:clean});
      input = placedInput(settings,defaults);
      canonical = resolveApcPaths({...pathOptions,env,knowledgeHome:knowledgeRootDecision(input).root}).failureLogRoot;
      placement = failureLogPlacement({...input,
        controls:hostedNow() ? {on:false,off:false} : {on:failureClientPrivateRead(path.join(canonical,'ON')) !== null,off:offFileSync(path.join(canonical,'OFF'))}});
    };
    const earlyIdentitySites = new Set();
    const stickyIdentityProof = (command, payload, at, captured = {}, forcedSite = null) => {
      const identity = identityRoute(command);
      const landed = identityUrl(payload);
      const url = identity ? landed : landed && siteFor(landed)?.site ? landed : captured?.url;
      const where = url ? siteFor(url) : null, site = forcedSite ?? where?.site;
      if (!site || !forcedSite && accountProofSites.has(site) || disabled && proofAttemptedSites.has(site)) return;
      let account = !!forcedSite || identity || !AGENT_PAGE_FREE_OPS.has(command?.op) && (/^broker/u.test(command?.op ?? '') || command?.op === 'sessionAuth');
      if (!identity && !AGENT_PAGE_FREE_OPS.has(command?.op)) {
        try { account ||= accountSite(siteOf(captured?.url)) === true; } catch {}
        // Only the drain refreshes settings; this index has the same 60 s life
        // as its cached accounts array and never performs reply-path I/O.
        try { account ||= accountOrigins.size > 0 && accountOrigins.has(new URL(captured?.url).origin); } catch {}
      }
      if (!account) return;
      if (!ready) resolveSyncPlacement();
      if (placement.mode !== 'on' || (!hostedNow() && offFileSync(path.join(placement.root, 'OFF')))) return;
      // Identity replies must not rely on the deferred delivery ring. A small
      // independent proof segment is complete before replyHook returns, and
      // does not race a main-segment offset or membership-file replacement.
      // One marker per site keeps a failed entry independent of other successes.
      const intent = path.join(placement.root, `.account-sites-pending-${process.pid}-${nonce}-identity-${hash(site).slice(0,32)}`);
      const siteEntry = path.join(intent, 'site');
      let fd, intentCreated = false;
      const writeRecord = row => {
        knowledgeChain(); // a diagnostic fallback obeys custody too
        const file = path.join(placement.root, `seg-${day(at)}-${session8 ?? nonce}-${process.pid}-${nonce}-${part++}.jsonl`);
        fd = openSync(file, constants.O_WRONLY | constants.O_CREAT | constants.O_EXCL | (constants.O_NOFOLLOW ?? 0), 0o600);
        try {
          const st = fstatSync(fd);
          if (!st.isFile() || st.nlink !== 1 || process.getuid && st.uid !== process.getuid()
            || platform !== 'win32' && (st.mode & 0o777) !== 0o600) throw Object.assign(new Error(), {code:'EACCES'});
          const bytes = Buffer.from(`${JSON.stringify(row)}\n`); let offset = 0;
          for (let attempt = 0; offset < bytes.length && attempt < 64; attempt++) {
            const n = writeSync(fd, bytes, offset, bytes.length - offset, offset);
            if (!Number.isInteger(n) || n <= 0 || n > bytes.length - offset) break;
            offset += n;
          }
          if (offset !== bytes.length) throw Object.assign(new Error(), {code:'EIO'});
          fsyncSync(fd);
        } catch (e) { try { unlinkSync(file); } catch {} throw e; }
        finally { closeSync(fd); fd = undefined; }
      };
      let custodyRefused = false;
      const reserveSite = () => {
        try { knowledgeChain(); } catch (error) { custodyRefused = true; throw error; } // terminal: no fallback write below
        try { mkdirSync(intent, {mode:0o700}); } catch (e) { if (e.code !== 'EEXIST') throw e; }
        const stat = lstatSync(intent);
        if (!stat.isDirectory() || stat.isSymbolicLink() || process.getuid && stat.uid !== process.getuid()
          || platform !== 'win32' && (stat.mode & 0o777) !== 0o700) throw Object.assign(new Error(), {code:'EACCES'});
        intentCreated = true;
        // A failed/short entry remains unreadable, preserving the refusal. Its
        // directory is unique to this site, so a different proof cannot erase it.
        let entry;
        try {
          entry = openSync(siteEntry, constants.O_WRONLY | constants.O_CREAT | constants.O_EXCL | (constants.O_NOFOLLOW ?? 0), 0o600);
          const st = fstatSync(entry), bytes = Buffer.from(`${site}\n`);
          if (!st.isFile() || st.nlink !== 1 || bytes.length > 256 || process.getuid && st.uid !== process.getuid()
            || platform !== 'win32' && (st.mode & 0o777) !== 0o600) throw Object.assign(new Error(), {code:'EACCES'});
          let offset = 0;
          for (let attempt = 0; offset < bytes.length && attempt < 64; attempt++) {
            const n = writeSync(entry, bytes, offset, bytes.length-offset, offset);
            if (!Number.isInteger(n) || n <= 0 || n > bytes.length-offset) break;
            offset += n;
          }
          if (offset !== bytes.length) throw Object.assign(new Error(), {code:'EIO'});
        } catch (e) { if (e.code !== 'EEXIST') throw e; }
        finally { if (entry !== undefined) closeSync(entry); }
      };
      try {
        // Before async initialization, leave a durable refusal intent. The
        // queued identity reply will publish its proof once keys are ready.
        if (!ready) {
          if (placement.mode !== 'on' || !failureClientRootAllowed(placement.root, env, home)) return;
          knowledgeChain();
          const madeRoot = mkdirSync(placement.root, {recursive:true, mode:0o700});
          const st = lstatSync(placement.root);
          if (!st.isDirectory() || st.isSymbolicLink() || process.getuid && st.uid !== process.getuid()
            || platform !== 'win32' && (st.mode & 0o777) !== 0o700) return;
          // A canonical root this write created is excluded from backups once, at creation: never an OS call per failure.
          if (madeRoot !== undefined && placement.partition === 'canonical') backupStatusSync(canonical, true);
          reserveSite();
          if (earlyIdentitySites.size < 256) earlyIdentitySites.add(site);
          return;
        }
        proofAttemptedSites.add(site);
        reserveSite();
        const row = base('tally', at), stamp = iso(at);
        Object.assign(row, {window:[stamp,stamp],part:1,parts:1,rows:[{op:'read',lane:'account',tier:row.host.tier,tierSource:row.host.tierSource,site,n:0,fail:0,quiet:0}],calls:0,turns:0,control:0,dropped:0,suppressed:0,v:'ff1'});
        if (!validateFailureRecord(row).ok) throw Object.assign(new Error(), {code:'EIO'});
        writeRecord(row); accountProofSites.add(site); rememberAccountSite(site, false);
        earlyIdentitySites.delete(site);
        unlinkSync(siteEntry); rmdirSync(intent);
      } catch {
        proofAttemptedSites.add(site);
        // Round-4 failure path: retain the refusal intent; if even intent
        // creation failed, persist the closed disable record synchronously.
        if (!intentCreated && !custodyRefused) try {
          const row = ready ? base('log', at) : {schema:'apc-failure.v1',kind:'log',id:`f1-${nonce}-${pidNonce}-${(seq++).toString(36)}`,at:iso(at),build:build ?? {source:'package',version:'0.8.0'},
            run:runOf()};
          row.cls = {id:'log.disabled.failure_log_account_proof'}; writeRecord(row);
        } catch {}
        disable('failure_log_account_proof', { quiet: custodyRefused }); // a custody refusal ends with no diagnostic write at all
      } finally { if (fd !== undefined) try { closeSync(fd); } catch {} }
    };
    const persistAccountProof = async site => {
      if (!site || accountProofSites.has(site)) return;
      // A zero-count account tally proves sticky membership for earlier public
      // records even when the membership file cannot be appended. Its separate
      // segment cannot race main offsets or wait on its own membership barrier.
      const pendingProof = path.join(placement.root, `.account-sites-pending-${process.pid}-${nonce}-proof-${hash(site).slice(0,32)}`);
      // The reader refuses output while this durable intent is unresolved. It
      // remains present if opening or writing the proof segment fails.
      await fs.mkdir(pendingProof, {mode:0o700});
      const siteEntry = path.join(pendingProof,'site');
      const entry = openSync(siteEntry, constants.O_WRONLY | constants.O_CREAT | constants.O_EXCL | (constants.O_NOFOLLOW ?? 0), 0o600);
      try { const text = `${site}\n`; if (Buffer.byteLength(text) > 256 || writeSync(entry,text) !== Buffer.byteLength(text)) throw Object.assign(new Error(),{code:'EIO'}); } finally { closeSync(entry); }
      const row = base('tally', Date.now()), at = iso(Date.now());
      Object.assign(row, {window:[at,at],part:1,parts:1,rows:[{op:'read',lane:'account',tier:row.host.tier,tierSource:row.host.tierSource,site,n:0,fail:0,quiet:0}],calls:0,turns:0,control:0,dropped:0,suppressed:0,v:'ff1'});
      if (!validateFailureRecord(row).ok) throw Object.assign(new Error(), {code:'EIO'});
      const file = path.join(placement.root, `seg-${day(Date.now())}-${session8}-${process.pid}-${nonce}-${part++}.jsonl`);
      const handle = await fs.open(file, constants.O_WRONLY | constants.O_CREAT | constants.O_EXCL | (constants.O_NOFOLLOW ?? 0), 0o600);
      try {
        const stat = await handle.stat();
        if (!stat.isFile() || stat.nlink !== 1 || process.getuid && stat.uid !== process.getuid() || platform !== 'win32' && (stat.mode & 0o777) !== 0o600) throw Object.assign(new Error(), {code:'EACCES'});
        const bytes = Buffer.from(`${JSON.stringify(row)}\n`); let offset = 0;
        for (let attempt = 0; offset < bytes.length && attempt < 64; attempt++) {
          const {bytesWritten} = await handle.write(bytes, offset, bytes.length - offset, offset);
          if (!bytesWritten) throw Object.assign(new Error(), {code:'EIO'});
          offset += bytesWritten;
        }
        if (offset !== bytes.length) throw Object.assign(new Error(), {code:'EIO'});
        accountProofSites.add(site);
        await fs.unlink(siteEntry); await fs.rmdir(pendingProof);
      } catch (e) { await fs.unlink(file).catch(noop); throw e; }
      finally { await handle.close(); }
    };
    const accountKeyPresentSync = () => {
      let fd;
      try {
        const file = path.join(placement.root,accountKeys.current.name), stat = lstatSync(file);
        if (!stat.isFile() || stat.isSymbolicLink() || stat.nlink !== 1 || stat.size !== 32 || process.getuid && stat.uid !== process.getuid()
          || platform !== 'win32' && (stat.mode & 0o777) !== 0o600) return false;
        fd = openSync(file,constants.O_RDONLY | (constants.O_NOFOLLOW ?? 0));
        const opened = fstatSync(fd);
        return opened.ino === stat.ino && opened.dev === stat.dev && opened.nlink === 1 && opened.size === 32 && readFileSync(fd).equals(accountKeys.current.key);
      } catch { return false; }
      finally { if (fd !== undefined) closeSync(fd); }
    };
    const refreshAccountKey = async () => {
      const bytes = await failurePrivateFile(path.join(placement.root,accountKeys.current.name),32);
      if (bytes?.equals(accountKeys.current.key)) return;
      accountKeys = await openKey(placement.root,'account-key',90,Date.now());
      // Keep the sites learned by this owner across purge/rotation. A digest
      // under the replaced key must never make them appear public afterwards.
      accountDigests.clear();
      for (const site of knownAccountSites) accountDigests.add(`${accountKeys.current.id}:${hmac(accountKeys.current.key,site,32)}`);
    };
    const startAccountWrite = joined => {
      if (accountWrites.size || !pendingAccounts.has(joined)) return;
      let write;
      knowledgeChain();
      write = withAccountLock(placement.root, async () => {
        // Retirement and purge share this lock. A long-lived owner must never
        // append its cached digest after another acquisition removed its key.
        await refreshAccountKey();
        const site = accountSitesPending.get(joined), row = {k:accountKeys.current.id,d:hmac(accountKeys.current.key,site,32)};
        const line = JSON.stringify(row) + '\n'; pendingAccounts.set(joined, line); accountDigests.add(`${row.k}:${row.d}`);
        await preserveAccountHistory();
        const file = path.join(placement.root, 'account-sites');
        const handle = await fs.open(file, constants.O_RDWR | constants.O_APPEND | constants.O_CREAT | (constants.O_NOFOLLOW ?? 0), 0o600);
        try {
          const st = await handle.stat();
          if (!st.isFile() || st.nlink !== 1 || process.getuid && st.uid !== process.getuid() || platform !== 'win32' && (st.mode & 0o777) !== 0o600) throw Object.assign(new Error(), {code:'EACCES'});
          const bytes = Buffer.from(line), result = await handle.write(bytes, 0, bytes.length, null);
          if (result.bytesWritten !== bytes.length) {
            await handle.truncate(st.size);
            throw Object.assign(new Error(), {code:'EIO'});
          }
          const current = await fs.lstat(file);
          if (current.ino !== st.ino || current.dev !== st.dev || (await handle.stat()).nlink !== 1) throw Object.assign(new Error(), {code:'EIO'});
          pendingAccounts.delete(joined); accountSitesPending.delete(joined); accountAttempts.delete(joined);
        } finally { await handle.close(); }
      }).catch(async () => {
        const attempts = (accountAttempts.get(joined) ?? 0) + 1;
        accountAttempts.set(joined, attempts);
        // Persist proof before a retry can block or exhaust, including a
        // successful account read that produced no main record to flush.
        await persistAccountProof(accountSitesPending.get(joined));
        // Membership errors never disable unrelated sites. After three bounded
        // attempts the records themselves prove this site's account membership.
        if (attempts >= 3) {
          failedAccountSites.add(accountSitesPending.get(joined));
          pendingAccounts.delete(joined); accountSitesPending.delete(joined);
        }
      }).catch(() => { disable('failure_log_account_proof'); pendingAccounts.delete(joined); accountSitesPending.delete(joined); }).finally(() => accountWrites.delete(write));
      accountWrites.add(write);
    };
    const membershipBarrier = async () => {
      while (pendingAccounts.size || accountWrites.size) {
        if (!accountWrites.size) startAccountWrite(pendingAccounts.keys().next().value);
        if (accountWrites.size) await Promise.allSettled([...accountWrites]);
        // Let the catch/finally bookkeeping finish before retrying.
        if (accountWrites.size) await Promise.resolve();
      }
    };
    const accountProjection = line => {
      if (!line || !failedAccountSites.size) return line;
      const row = JSON.parse(line);
      const strictWhere = where => where?.site && failedAccountSites.has(where.site)
        ? {...where, path: where.path === null ? null : addressTemplate({scheme:'https',host:where.site,registrable:where.site,path:where.path,lane:'account',strict:true}).path} : where;
      if (row.kind === 'tally') for (const item of row.rows) if (failedAccountSites.has(item.site)) item.lane = 'account';
      if (failedAccountSites.has(row.where?.site)) {
        row.where = strictWhere(row.where);
        if (row.op && typeof row.op === 'object') row.op.lane = 'account';
        if (row.kind === 'event') row.lane = 'account';
        if (row.facts) {
          row.facts.lane = 'account';
          const cls = failureClass(row.facts); if (!cls) { drops++; return ''; }
          const { op, ...storedClass } = cls;
          row.cls = { ...row.cls, ...storedClass };
          if (!Object.hasOwn(storedClass, 'detail')) delete row.cls.detail;
        }
        if (row.phrase) { delete row.phrase.d; delete row.phrase.k; delete row.phrase.sidecar; }
      }
      return `${JSON.stringify(row)}\n`;
    };
    const projectAccountRecord = line => {
      try { return accountProjection(line); }
      catch { drops++; return ''; }
    };
    const rememberAccountSite = (site, start = true) => {
      if (!site || !accountKeys) return;
      knownAccountSites.add(site);
      const d = hmac(accountKeys.current.key, site, 32), joined = `${accountKeys.current.id}:${d}`;
      if (accountDigests.has(joined)) {
        if (start && !exitFlushing && pendingAccounts.has(joined)) startAccountWrite(joined);
        return;
      }
      accountDigests.add(joined);
      pendingAccounts.set(joined, `${JSON.stringify({k:accountKeys.current.id,d})}\n`);
      accountSitesPending.set(joined, site);
      if (start && !exitFlushing) startAccountWrite(joined);
    };
    const sourceAddress = (entry, command, payload, checkedAccount = undefined) => {
      if (exitOpening) return { lane: 'account', where: null, url: null };
      const identityKey = command?.identityId ?? command?.source?.identityId ?? command?.target?.identityId;
      const privateLane = command?.privateLane ?? command?.source?.privateLane ?? command?.target?.privateLane;
      const identity = identityRoute(command);
      const identityId = typeof identityKey === 'string' ? identityKey : `${command?.op ?? 'identity'}:${privateLane ?? ''}`;
      if (identity) {
        const url = identityUrl(payload);
        const where = url ? siteFor(url, entry.docGen) : identitySites.has(identityId) ? { site: identitySites.get(identityId), path: null } : null;
        if (where?.site) { rememberAccountSite(where.site); identitySites.set(identityId, where.site); if (identitySites.size > 128) identitySites.delete(identitySites.keys().next().value); }
        return { lane: 'account', where, url };
      }
      if (AGENT_PAGE_FREE_OPS.has(command?.op)) return { lane: /^broker/u.test(command?.op) ? 'account' : 'chrome', where: null, url: null };
      const url = entry.url;
      let where = siteFor(url, entry.docGen), lane = 'chrome';
      if (where?.site) {
        const site = where.site;
        let account = /^broker/u.test(command?.op ?? '') || command?.op === 'sessionAuth';
        if (checkedAccount !== undefined) account ||= checkedAccount;
        else { try { account ||= accountSite(siteOf(url)) === true; } catch {} }
        account ||= accounts.some(row => { try { return new URL(row.origin).origin === new URL(url).origin; } catch { return false; } });
        account ||= knownAccountSites.has(site);
        account ||= accountDigests.size > 0 && [accountKeys.current, accountKeys.previous].filter(Boolean).some(k => accountDigests.has(`${k.id}:${hmac(k.key, site, 32)}`));
        if (account) {
          lane = 'account';
          rememberAccountSite(site);
        }
      }
      return { lane, where, url };
    };
    const tally = (facts, host, site, chain) => {
      const tk = JSON.stringify([facts.op, facts.lane, host.tier, host.tierSource, site]);
      let row = rows.get(tk);
      if (!row) { row = { op: facts.op, lane: facts.lane, tier: host.tier, tierSource: host.tierSource, site, n: 0, fail: 0, quiet: 0 }; rows.set(tk, row); }
      row.n++; if (facts.ok === false) row.fail++; else if (chain.cls) row.quiet++;
    };
    const endConsumer = (consumer, at) => {
      const ended = stepChain(chains.get(consumer), { end: true, at, vocabulary: engineVocabulary.parameters });
      for (const e of ended.emit ?? []) if (e.kind === 'close') {
        const r = base('close', at); for (const k of ['of','how','next','path','cost','recoveryNext']) if (e[k] !== undefined) r[k] = e[k]; enqueue(r);
      }
      chains.delete(consumer); consumerAt.delete(consumer); prev.delete(consumer);
    };
    const expireConsumers = at => {
      for (const [consumer, seen] of consumerAt) { if (at - seen < 600000) break; endConsumer(consumer, at); }
    };
    // MEM29 (cut 2b, reader 1): the values typed in this session — every needle source of kind value (fill and submit values,
    // search and find texts, navigated addresses, a press's key run, a dialog's text, flow bindings) but the agent's own
    // predicate words (`confirm`), and the value a choice landed on — apart from the address needles (a target's words, a
    // page address's query are no typed value). Beside it (fix round 4) the TYPED INPUT alone: what the engine typed or
    // sent into a page or its address bar (`TYPED_INPUT_SOURCES`: a fill's, a submit's or an identity act's value, a
    // press's key run, a dialog's text, a search's text, a flow's bindings, message, credentials and start address, a
    // broker fill's values, replay and recipe slots, eval code's literals, a navigated, opened or downloaded address, and
    // the value a choice landed on) — never a read query (a waitFor or find text, a describe or scan query, extract words,
    // a then-view's texts: what the agent looked for, not what it typed). The confirm memory asks the second set
    // (`typedInputWords`): a remembered predicate whose words carry a typed input is never stored and never read; words
    // the agent only looked for are learned. A reply the log never saw (a full ring, a pause, a failed fold) leaves both
    // sets incomplete: from then on every predicate counts as typed.
    const typedNeedles = new Set(), typedPrefixes = new Set(), inputNeedles = new Set(), inputPrefixes = new Set();
    let typedLost = false;
    // The confirm memory is the owner's, read lazily (a function, as every owner value the log takes; an object is accepted as it is).
    const memoryOf = () => { try { const memory = typeof learned === 'function' ? learned() : learned; return memory && typeof memory === 'object' ? memory : null; } catch { return null; } };
    // A reply the log never saw (a full ring, a pause, a failed fold, a capture that threw): the typed values are no longer
    // known here, and the memory's own set is latched lost too (fix round 3: it is silent for the rest of the process).
    const loseTyped = () => { typedLost = true; try { const memory = memoryOf(); if (typeof memory?.typedLost === 'function') memory.typedLost(); } catch { /* never fails the log */ } };
    const typedSource = command => {
      if (Array.isArray(command)) return command.slice(0, 64).map(typedSource);
      if (!command || typeof command !== 'object') return null;
      const rules = NEEDLE_SOURCES[command.op] ?? NEEDLE_SOURCES[command.op === 'identityPage' ? command.action : ''] ?? {};
      const kept = { op: command.op, ...(command.action !== undefined ? { action: command.action } : {}), ...(command.then !== undefined ? { then: command.then } : {}) };
      for (const [name, kind] of Object.entries(rules)) if (kind === 'value' && name !== 'confirm' && command[name] !== undefined) kept[name] = command[name];
      return kept;
    };
    // The command projected to its typed input alone (a nested `then` act likewise; a then-view's texts never). An
    // upload's paths are projected to their file names: what the page shows, never the folders they came from.
    const fileNames = value => (Array.isArray(value) ? value : [value]).filter(item => typeof item === 'string').map(item => item.split(/[\\/]/u).pop());
    const typedInputSource = command => {
      if (Array.isArray(command)) { if (command.length > 64) sealedTypedIndex.lose(); return command.slice(0, 64).map(typedInputSource); }
      if (!command || typeof command !== 'object') return null;
      const kept = { op: command.op, ...(command.action !== undefined ? { action: command.action } : {}) };
      for (const name of TYPED_INPUT_SOURCES[command.op] ?? []) if (command[name] !== undefined) kept[name] = command.op === 'upload' && (name === 'paths' || name === 'path') ? fileNames(command[name]) : command[name];
      if (command.then && typeof command.then === 'object' && typeof command.then.op === 'string') kept.then = typedInputSource(command.then);
      return kept;
    };
    // Retain only typed input values, excluding the command envelope's op/action metadata.
    const sealedInputValues = command => {
      if (Array.isArray(command)) {
        if (command.length > 64) sealedTypedIndex.lose();
        return command.slice(0, 64).map(sealedInputValues);
      }
      if (!command || typeof command !== 'object') return [];
      const values = [];
      for (const name of TYPED_INPUT_SOURCES[command.op] ?? []) {
        if (command[name] !== undefined) values.push(command.op === 'upload' && (name === 'paths' || name === 'path') ? fileNames(command[name])
          : learnClean === 'on' && (name === 'url' || name === 'startUrl') ? sealedUrlValues(command[name]) : command[name]);
      }
      if (command.then && typeof command.then === 'object' && typeof command.then.op === 'string') values.push(sealedInputValues(command.then));
      return values;
    };
    // Filter before the sealed index expands URL spellings. Bound raw input first,
    // so removing authority words cannot conceal an oversized or malformed source.
    const sealedUrlValues = (value, budget = { nodes: 0, chars: 0 }, depth = 0) => {
      if (++budget.nodes > 256 || depth > 12) throw new Error('sealed URL overflow');
      if (value === null || value === undefined) return value;
      if (['string', 'number', 'boolean'].includes(typeof value)) {
        if (typeof value === 'number' && !Number.isFinite(value)) throw new Error('sealed URL malformed');
        const raw = String(value); budget.chars += raw.length;
        if (raw.length > 8192 || budget.chars > 8192) throw new Error('sealed URL overflow');
        const parts = [...urlNeedleComponents(raw)];
        if (parts.length > 256) throw new Error('sealed URL overflow');
        return parts;
      }
      if (typeof value !== 'object' || !Array.isArray(value) && ![Object.prototype, null].includes(Object.getPrototypeOf(value))) throw new Error('sealed URL malformed');
      return Object.values(value).map(item => sealedUrlValues(item, budget, depth + 1));
    };
    // Main's helper is unchanged when off; on uses the same pools with whole URL segments.
    const noteContained = (source, keyRun) => {
      if (learnClean !== 'on') return confirmContainedNote(containedInputs, source, { keyRun, limit: 4096 });
      for (const [pool, fold] of [[containedInputs.folded, null], [containedInputs.canonical, confirmCanonical]]) {
        if (pool.size >= 4096) return false;
        const words = needlesFrom(source, null, keyRun, { maxTokens: 4096 - pool.size, joinWords: true, learnClean, ...(fold ? { fold } : {}) });
        for (const word of words) {
          const whole = word.replace(/[\uD800-\uDBFF]$/u, ''), spelling = fold ? whole : confirmCanonical(whole);
          pool.add(spelling); containedInputs.all.add(spelling);
          if (pool.size >= 4096) return false;
        }
        if (words.truncated) return false;
      }
      return true;
    };
    // The typed input's containment index (MEM29 fix round 16): the confirm memory's canonical spellings, in bounded pools
    // (`confirmContainedNote`); the log's own needles, prefixes and token matching above are unchanged.
    const containedInputs = confirmContainedPools();
    const sealedTypedIndex = createSealedTypedIndex();
    const sealedTypedDigest = words => key?.key ? { key: hmac(key.key, 'apc-sealed-typed-key', 32), digest: hmac(key.key, `apc-sealed-words\0${sealedFold(words)}`, 32) } : null;
    sealedTypedIndex.bind(sealedTypedDigest);
    try { memoryOf()?.bindSealedDigest?.(sealedTypedDigest); } catch { sealedTypedIndex.lose(); }
    const sealedPending = [], accountTasks = new Set();
    let sealedSequence = 0, sealedPendingChars = 0, sealedPendingNodes = 0, sealedPendingLost = false, sealedScope = false;
    const loseSealed = () => { sealedPendingLost = true; sealedPending.length = 0; sealedPendingChars = 0; sealedPendingNodes = 0; sealedTypedIndex.lose(); };
    const collectSealed = (command, payload, keyRun) => {
      if (sealedPendingLost) return sealedSequence;
      try {
        if (engineOp(command) === 'press' && typeof command?.key === 'string' && command.key.length === 1 && keyRun.length >= 256) throw new Error('key run overflow');
        let chars = 0, nodes = 0, present = false;
        const copy = (item, depth = 0) => {
          if (++nodes > 4096 || depth > 12) throw new Error('sealed input overflow');
          if (typeof item === 'string') { chars += item.length; present ||= item.length > 0; if (item.length > 8192 || chars > 65536) throw new Error('sealed input overflow'); return item; }
          if (typeof item === 'number') { if (!Number.isFinite(item)) throw new Error('sealed input malformed'); present = true; return item; }
          if (typeof item === 'boolean') { present = true; return item; }
          if (item === null || item === undefined) return item;
          if (Array.isArray(item)) { if (item.length > 256) throw new Error('sealed input overflow'); return item.map(next => copy(next, depth + 1)); }
          if (typeof item === 'object' && (Object.getPrototypeOf(item) === Object.prototype || Object.getPrototypeOf(item) === null)) {
            const values = Object.values(item); if (values.length > 256) throw new Error('sealed input overflow'); return values.map(next => copy(next, depth + 1));
          }
          throw new Error('sealed input malformed');
        };
        const values = copy([sealedInputValues(command), keyRunAfter(keyRun, command, engineOp(command)), payload?.chosen, payload?.widget?.chosen]);
        if (!present) return sealedSequence;
        if (sealedPending.length >= 256 || sealedPendingChars + chars > 65536 || sealedPendingNodes + nodes > 4096) throw new Error('sealed input overflow');
        sealedPending.push({ sequence: ++sealedSequence, values, chars, nodes });
        sealedPendingChars += chars; sealedPendingNodes += nodes;
      } catch { loseSealed(); }
      return sealedSequence;
    };
    const withAccountTyped = (memoryThrough, logThrough, work) => {
      const previous = sealedScope;
      sealedScope = true;
      try {
        while (sealedPending.length && sealedPending[0].sequence <= logThrough) {
          const next = sealedPending.shift(); sealedPendingChars -= next.chars; sealedPendingNodes -= next.nodes;
          sealedTypedIndex.note(next.values);
        }
        const memory = memoryOf();
        return typeof memory?.withSealedTyped === 'function' ? memory.withSealedTyped(memoryThrough, work) : work();
      } finally { sealedScope = previous; }
    };
    const collectTyped = (command, payload = null, keyRun = '') => {
      const addTo = (needleSet, prefixSet) => source => {
        if (typedLost || needleSet.size >= 4096) { typedLost = true; return; }
        const words = needlesFrom(source, null, keyRun, { maxTokens: 4096 - needleSet.size, learnClean });
        for (const word of words) { needleSet.add(word); if (prefixSet && !wholeSegmentNeedle(word)) for (let n = 4; n <= word.length; n++) prefixSet.add(word.slice(0, n)); }
        if (words.truncated || needleSet.size >= 4096) typedLost = true;
      };
      const add = addTo(typedNeedles, typedPrefixes), addInput = addTo(inputNeedles, inputPrefixes);
      const addContained = source => { if (!typedLost && !noteContained(source, keyRun)) typedLost = true; };
      add(typedSource(command)); addInput(typedInputSource(command)); addContained(typedInputSource(command));
      for (const value of [payload?.chosen, payload?.widget?.chosen]) if (value != null) { add({ op: 'search', text: value }); addInput({ op: 'search', text: value }); addContained({ op: 'search', text: value }); }
    };
    // Whether words carry a value typed in this session (three characters or more, case-folded, as the log folds needles).
    const normalizedConfirmWords = words => {
      if (learnClean !== 'on') return words;
      const values = Array.isArray(words) ? words : [words], out = [];
      if (values.length > 256) return null;
      let chars = 0;
      for (const text of values) {
        const normalized = normalizeLearnText(text);
        if (!normalized) return null;
        for (const spelling of normalized.spellings) {
          chars += spelling.length;
          if (chars > 32768 || out.length >= 256) return null;
          out.push(spelling);
        }
      }
      return out;
    };
    const hitIn = (needleSet, prefixSet) => words => {
      if (typedLost) return true;
      const normalized = normalizedConfirmWords(words);
      if (learnClean === 'on' && normalized === null) return true;
      for (const text of Array.isArray(normalized) ? normalized : [normalized]) {
        if (typeof text !== 'string') continue;
        const parts = needlesFrom({ op: 'search', text }, null, '', { maxTokens: 4096 });
        if (parts.truncated || parts.some(word => needleTokenHit(word, needleSet, prefixSet)) || learnClean === 'on' && wholeSegmentHit(text, needleSet)) return true;
      }
      return false;
    };
    const typedHit = hitIn(typedNeedles, typedPrefixes), typedInputHit = hitIn(inputNeedles, inputPrefixes);
    // The replies before an act (bounded; the drain would fold them next): what they settle on the memory is in its state
    // before the act looks it up, and their typed values are known.
    // COLLECT32 (fix round 1): a fold reached inline from the owner's reply path (typedInputWords, controlKeys) is marked, so a
    // queued act's probe closure does no read there (the row says why; the drain is the only place a read runs).
    let inlineFold = false;
    const foldQueued = () => {
      inlineFold = true;
      try { for (let n = 0; n < 32 && ring.length; n++) { const queued = ring.shift(); try { if (queued.event) processEvent(queued); else processReply(queued); } catch { drops++; strict = true; loseTyped(); } } }
      finally { inlineFold = false; }
    };
    // The saved accounts, read at most once a minute — or now (`force`: the arm, before it learns; one settings read per learn).
    const refreshAccounts = (force = false, requireAccounts = false) => {
      if (!force && Date.now() - accountsAt < 60000) return true;
      if (!requireAccounts) accountsAt = Date.now();
      try {
        const loaded = siteAccounts(requireAccounts);
        if (requireAccounts && (!Array.isArray(loaded) || loaded.some(row => { try { return typeof row?.origin !== 'string' || !/^https?:$/u.test(new URL(row.origin).protocol); } catch { return true; } }))) {
          if (loaded && typeof loaded.then === 'function') Promise.resolve(loaded).catch(noop);
          return false;
        }
        accounts = Array.isArray(loaded) ? loaded : [];
        if (requireAccounts) accountsAt = Date.now();
      } catch { if (requireAccounts) return false; accounts = []; }
      accountOrigins = new Set();
      for (const row of accounts) try { accountOrigins.add(new URL(row.origin).origin); } catch {}
      return true;
    };
    // MEM29: the keys of the owner's exact-control memory of confirmations, computed here under the log's key (the memory has
    // no digest of its own) from what the act writer keys a row by — the op, the agent's target words and scope, the matched
    // control's description (not its computed role: fix round 4, the role is read only when the effect is, so a read learned
    // with the effect read skipped must match the same control when the role reads later; the row's `control.key` keeps the
    // role) — and, beyond the row's key, the page's exact address (origin, path, query and fragment, as the hint lane's page
    // scope: a page routed by its hash is another page; a fragment that moves on scroll makes the entry silent there, the
    // safe side) and the act's own parameters that decide what it does (a press's key, a check's state, a drag's destination,
    // a click's download and follow, a fill's typeOnly, a dialog's answer; never a typed value: a fill's remembered read is
    // per field, whatever its value). Never the public address template: two hosts, ports, paths or queries never share an
    // entry.
    const memoryTarget = command => [command.phrase ?? command.label ?? null, command.within ?? null, command.group ?? null, command.pick ?? null];
    const memoryAct = command => {
      const op = command.op, dialog = command.dialog === 'accept' || command.dialog?.accept === true ? 'accept'
        : command.dialog === 'dismiss' || command.dialog?.accept === false ? 'dismiss' : null;
      return [op === 'press' ? command.key ?? null : null, op === 'check' ? command.checked !== false : null,
        op === 'drag' && typeof command.to === 'string' ? command.to : null, op === 'drag' ? command.toPick ?? null : null,
        op === 'clickPhrase' ? command.download ?? null : null, op === 'clickPhrase' ? command.follow ?? null : null,
        op === 'fill' ? command.typeOnly ?? null : null, dialog];
    };
    const memoryPage = url => {
      try { const u = new URL(url); return /^https?:$/u.test(u.protocol) && u.origin !== 'null' ? { origin: u.origin, page: `${u.origin}${u.pathname}${u.search}${u.hash}` } : null; } catch { return null; }
    };
    const memoryKeyOf = ({ page, op, role, targetDigest, actDigest }) => hmac(key.key, JSON.stringify(['apc-confirm-memory', page, op, role, targetDigest, actDigest]), 16);
    const memoryKeys = (command, op, page, payload = null, role = null) => {
      const actDigest = boundedDigest(memoryAct(command));
      const keys = { pre: memoryKeyOf({ page, op, role: null, targetDigest: boundedDigest(memoryTarget(command)), actDigest }) };
      if (payload) keys.control = memoryKeyOf({ page, op, role: null, actDigest,
        targetDigest: boundedDigest([...memoryTarget(command), payload.label ?? null, payload.group ?? null, payload.type ?? null]) });
      void role;
      return keys;
    };
    // ACCOUNT33 (src/pure/account-lane.mjs): an entry of the account lane holds no words. `sealConfirmSpec` makes the spec the memory keeps
    // (`{ sealed: { shows?, gone?, formClass }, timeoutMs? }`: keyed digests, a length, a closed token) from a read whose words the arm has
    // already checked; null when the words must not be kept at all: personal or credential-shaped, more likely a value an earlier session
    // blind-filled than a read. `sealedFind` finds such words on the live page: the document's text folded as the read folds it, scanned
    // by the rolling hash, each hit confirmed by the digest; the words live for that read.
    const sealedBase = () => Number.parseInt(hmac(key.key, 'apc-sealed-base', 8), 16) | 1;
    const sealedDigest = words => hmac(key.key, `apc-sealed-words\0${words}`, 32);
    const maskRoll = (roll, digest) => ((Number.parseInt(roll, 16) ^ Number.parseInt(hmac(key.key, `apc-sealed-mask\0${digest}`, 8), 16)) >>> 0).toString(16).padStart(8, '0');
    function sealConfirmSpec(spec, formClass = 'other') {
      try {
        if (!key?.key) return null;
        const value = typeof spec === 'string' ? { shows: spec } : spec;
        if (!value || typeof value !== 'object' || !ACT_FORM_CLASSES.includes(formClass)) return null;
        const contract = secretDisplayContractSource(), sealed = { v: 2, formClass }, base = sealedBase();
        for (const condition of SEALED_CONDITIONS) {
          if (value[condition] === undefined) continue;
          const words = sealedFold(value[condition]);
          if (words === '' || words.length > SEALED_WORDS_MAX || personalIn(words) || words.split(/\s+/u).some(token => contract.credentialShaped(token))) return null;
          const d = sealedDigest(words);
          sealed[condition] = { d, h: maskRoll(sealedRoll(words, base), d), n: words.length };
        }
        if (sealed.shows === undefined && sealed.gone === undefined) return null;
        return { sealed, ...(Number.isSafeInteger(value.timeoutMs) ? { timeoutMs: value.timeoutMs } : {}) };
      } catch { return null; }
    }
    function sealedFind(one, text) {
      try {
        if (!key?.key || !one || typeof text !== 'string' || !/^[0-9a-f]{32}$/u.test(one.d ?? '') || !/^[0-9a-f]{8}$/u.test(one.h ?? '') || !Number.isSafeInteger(one.n) || one.n < 1 || one.n > SEALED_WORDS_MAX) return undefined;
        const candidates = sealedCandidates({ text, n: one.n, h: maskRoll(one.h, one.d), base: sealedBase(), limit: SEALED_CANDIDATES + 1 });
        for (const at of candidates.slice(0, SEALED_CANDIDATES)) {
          const words = text.slice(at, at + one.n);
          if (sealedDigest(words) === one.d) return words;
        }
        return candidates.length > SEALED_CANDIDATES ? undefined : null;
      } catch { return undefined; }
    }
    // The account-lane seal replaces the old forget: what was kept in words for a site before the log knew it as an account site is
    // sealed, once per site per process (a bounded list of the sealed; evicted, a site costs one more listing), after delivery, one
    // site in flight; a site that failed is tried again at its next account row.
    const sealedSites = new Set(), SEALED_SITE_LIMIT = 256;
    let sealFlight = null, sealingSite = null;
    const pendingSeals = new Map();
    const startNextSeal = () => {
      if (closed || sealFlight || pendingSeals.size === 0) return;
      const [site, memory] = pendingSeals.entries().next().value;
      pendingSeals.delete(site);
      sealingSite = site;
      let result;
      try { result = memory.sealSite({ site, keyId: key.id, discardLegacy: accountOpen, seal: spec => sealConfirmSpec(spec, actFormClass(spec, null)) }); } catch { result = null; }
      sealFlight = Promise.resolve(result).then(answer => {
        if (answer?.ok !== true) return;
        sealedSites.add(site);
        if (sealedSites.size > SEALED_SITE_LIMIT) sealedSites.delete(sealedSites.values().next().value);
      }, noop).finally(() => { sealFlight = null; sealingSite = null; startNextSeal(); });
    };
    const sealMemorySite = (memory, site) => {
      if (!site || site === sealingSite || sealedSites.has(site) || typeof memory?.sealSite !== 'function' || !key?.key) return;
      pendingSeals.set(site, memory);
      startNextSeal();
    };
    /**
     * Without a reply: `pre`, the lookup handle before the act (role null, no matched control). With the reply (and the role
     * the writer will read): `control`, the act's own key, the validation after it. On the account lane (ACCOUNT33) the keys say
     * `lane: 'account'` and the caller seals what it keeps. Null off a page
     * with an origin, while the log has no key and whenever it writes nothing (off, paused, disabled, closed): the memory
     * follows the log's switch. Null too (fix round 3) for an act whose target or destination is a scan ref (`target`,
     * `toTarget`: the ref names no control the words would) and for a press with no label (no focused-control identity).
     * `url` is the page the act began on (the arm passes it; the capture's is the page the log sees now). `freshAccounts`
     * (fix round 4: the arm, before it learns) reads the saved accounts now instead of once a minute.
     */
    function controlKeys({ command, payload = null, targetRole = undefined, url = capture()?.url, freshAccounts = false, requireAccountClassification = false, privateRouteAdmission = false } = {}) {
      try {
        heldKnowledge?.guard?.read?.();
        if (!ready || disabled || paused || closed || state.mode !== 'on' || !key?.key || !command || typeof command !== 'object') return null;
        const op = engineOp(command);
        if (!ACT_RECORD_OPS.includes(op) || typeof url !== 'string' || url.length > 8192) return null;
        if (command.target !== undefined || command.toTarget !== undefined || op === 'press' && typeof command.label !== 'string') return null;
        if (privateRouteAdmission) {
          // Admission must not refresh shared caches, fold history, remember account sites, or collect words.
          // Pending history is instead a reason to decline this optional route.
          if (!requireAccountClassification || payload || ring.length || actHistoryGap || accountHistoryUnavailable || proofUnavailable
            || accountHistoryWitness === null || accountHistorySnapshot(placement.root) !== accountHistoryWitness || exitOpening
            || identityRoute(command) || AGENT_PAGE_FREE_OPS.has(command.op) || /^broker/u.test(command.op ?? '') || command.op === 'sessionAuth') return null;
          const loaded = siteAccounts(true);
          if (loaded && typeof loaded.then === 'function') Promise.resolve(loaded).catch(noop);
          if (!Array.isArray(loaded) || loaded.some(row => { try { return typeof row?.origin !== 'string' || !/^https?:$/u.test(new URL(row.origin).protocol); } catch { return true; } })) return null;
          const site = siteOf(url);
          if (site && typeof site.then === 'function') Promise.resolve(site).catch(noop);
          if (typeof site !== 'string' || !site) return null;
          const checked = accountSite(site);
          if (checked && typeof checked.then === 'function') Promise.resolve(checked).catch(noop);
          if (checked !== false) return null;
          const input = addressInput(url, 'chrome', [], false);
          const where = input ? addressTemplate({ ...input, path: '/' }) : null;
          const page = memoryPage(url);
          if (!where?.site || !page || loaded.some(row => new URL(row.origin).origin === page.origin)
            || knownAccountSites.has(where.site)
            || accountDigests.size > 0 && [accountKeys.current, accountKeys.previous].filter(Boolean).some(k => accountDigests.has(`${k.id}:${hmac(k.key, where.site, 32)}`))) return null;
          return memoryKeys(command, op, page.page);
        }
        const dropsBefore = drops;
        foldQueued();
        if (requireAccountClassification && (ring.length || drops !== dropsBefore || actHistoryGap || accountHistoryUnavailable || proofUnavailable
          || accountHistoryWitness === null || accountHistorySnapshot(placement.root) !== accountHistoryWitness)) return null;
        if (!refreshAccounts(freshAccounts === true || requireAccountClassification === true, requireAccountClassification === true)) return null;
        let checkedAccount;
        if (requireAccountClassification) {
          const site = siteOf(url);
          if (site && typeof site.then === 'function') Promise.resolve(site).catch(noop);
          if (typeof site !== 'string' || !site) return null;
          checkedAccount = accountSite(site);
          if (checkedAccount && typeof checkedAccount.then === 'function') Promise.resolve(checkedAccount).catch(noop);
          if (typeof checkedAccount !== 'boolean') return null;
        }
        const reply = payload && typeof payload === 'object' ? payload : null;
        // The account lane (saved accounts, blind-filled or typed-secret sites, known account sites) keys too, and says so (ACCOUNT33).
        const address = sourceAddress({ url, docGen: capture()?.docGen }, command, reply ?? {}, checkedAccount);
        const page = memoryPage(url);
        if (address.lane === 'account' && !accountOpen || !address.where?.site || !page) return null;
        collectTyped(command);
        const keys = { site: address.where.site, origin: page.origin, keyId: key.id, runClass: placement.runClass, ...(address.lane === 'account' ? { lane: 'account' } : {}) };
        if (reply) keys.role = actRole(reply, targetRole);
        return Object.assign(keys, memoryKeys(command, op, page.page, reply, keys.role ?? null));
      } catch { return null; }
    }
    /** Whether words carry a value typed in this session (true whenever the log cannot tell). */
    function typedWords(words) {
      try {
        if (!ready || disabled || paused || closed || state.mode !== 'on') return true;
        foldQueued();
        return ring.length > 0 || typedHit(words);
      } catch { return true; }
    }
    /** Whether words carry a typed INPUT of this session — never a read query (true whenever the log cannot tell). */
    function typedInputWords(words) {
      try {
        if (!ready || disabled || paused || closed || state.mode !== 'on') return true;
        foldQueued();
        return ring.length > 0 || typedInputHit(words);
      } catch { return true; }
    }
    /** Memory-only containment, in addition to the log's unchanged token rule; no partial set can authorize evidence. */
    function sealedTyped(spec) {
      try {
        if (!sealedScope || inlineFold || !ready || disabled || paused || closed || state.mode !== 'on') return true;
        return sealedPending.length > 0 || ring.length > 0 || typedLost || sealedTypedIndex.hit(spec);
      } catch { return true; }
    }
    function typedInputContains(words) {
      try {
        if (!ready || disabled || paused || closed || state.mode !== 'on' || typeof confirmTypedContains !== 'function') return true;
        foldQueued();
        const normalized = normalizedConfirmWords(words);
        return learnClean === 'on' && normalized === null || ring.length > 0 || typedLost || confirmTypedContains(normalized, inputNeedles, inputPrefixes, { contained: containedInputs });
      } catch { return true; }
    }
    function sealedTypedContains(words) {
      try {
        if (!sealedScope || inlineFold || !ready || disabled || paused || closed || state.mode !== 'on') return true;
        const normalized = normalizedConfirmWords(words);
        return learnClean === 'on' && normalized === null || sealedPending.length > 0 || ring.length > 0 || typedLost || sealedTypedIndex.contains(normalized);
      } catch { return true; }
    }
    const processReply = entry => {
      const rawCommand = entry.command ?? {}, rawPayload = entry.payload ?? {}, at = entry.at;
      let command = rawCommand, payload = rawPayload;
      stickyIdentityProof(command, payload, at, entry);
      if (disabled) return;
      const op = engineOp(command);
      if (control.has(op)) { controlN++; return; }
      const consumer = typeof entry.consumerId === 'string' ? hmac(key.key, entry.consumerId) : session8;
      if (Array.isArray(payload.candidates) && payload.candidates.length > 32) strict = true;
      const isChoice = payload.chosen != null || payload.widget?.chosen != null || payload.field === true && payload.focused !== true
        || [payload.type, payload.role, payload.widget?.kind, ...(Array.isArray(payload.candidates) ? payload.candidates.slice(0, 32).map(t => t?.type) : [])].some(t => choiceTypes.has(t))
        || payload.widget?.kind === 'group' && (payload.widget.choiceRow || typeof payload.widget.selected === 'boolean');
      const type = isChoice ? 'option' : null;
      const collectNeedles = command => {
        if (strict || needles.size >= 4096) { strict = true; return; }
        // General address/phrase redaction keeps main's conservative URL word needles.
        const words = needlesFrom(command, type, keyRuns.get(consumer) ?? '', { maxTokens: 4096 - needles.size });
        for (const word of words) {
          needles.add(word);
          for (let n = 4; n <= word.length; n++) needlePrefixes.add(word.slice(0, n));
        }
        if (words.truncated || needles.size >= 4096) strict = true;
      };
      const priorKeyRun = keyRuns.get(consumer) ?? '';
      collectNeedles(command);
      if (isChoice) for (const value of [payload.label, payload.name]) if (typeof value === 'string') collectNeedles({ op: 'search', text: value });
      for (const value of [payload.chosen, payload.widget?.chosen]) if (value != null) collectNeedles({ op: 'search', text: value });
      collectTyped(command, payload, priorKeyRun); // MEM29: the values typed in this session
      const sealedThrough = collectSealed(command, payload, priorKeyRun);
      // This consumer's run after the act (the pure rule the confirm memory's own set shares, fix round 4): a printable key
      // extends it, a read keeps it — even when another consumer reads in between — any other act ends it.
      const keyRun = keyRunAfter(priorKeyRun, command, op);
      if (keyRun === null) keyRuns.delete(consumer); else if (keyRun !== priorKeyRun) keyRuns.set(consumer, keyRun);
      if (keyRuns.size > 256) { keyRuns.delete(keyRuns.keys().next().value); strict = true; }
      // Never parse or decode oversized transient URLs, or scan after saturation.
      if (typeof entry.url === 'string' && entry.url.length > 8192) { strict = true; entry.url = null; }
      if (!strict) try {
        const u = new URL(entry.url);
        for (const decoded of failureUrlComponents(u.search + u.hash)) collectNeedles({ op: 'search', text: decoded });
      } catch {}
      const targetCapped = ['phrase','label','within','to','group','name'].some(k => typeof rawCommand[k] === 'string' && rawCommand[k].length > 128);
      const projectionBudget = { nodes: 256, chars: 8192 };
      command = boundedValue(rawCommand, false, projectionBudget);
      const payloadBudget = { nodes: 256, chars: 8192 };
      payload = boundedValue(rawPayload, false, payloadBudget);
      command.op = rawCommand.op;
      if (rawCommand.action !== undefined) command.action = rawCommand.action;
      if (targetCapped) for (const k of ['phrase','label','within','to','group','name']) if (typeof rawCommand[k] === 'string' && rawCommand[k].length > 128) command[k] = 'x'.repeat(201);
      const address = sourceAddress(entry, command, payload);
      const accountWork = (work, actAddress) => {
        if (!accountOpen || actAddress?.lane !== 'account' || entry.delivered !== true) return null;
        const run = () => { try { return withAccountTyped(entry.sealedThrough, sealedThrough, work); } catch { return null; } };
        if (inlineFold) {
          if (accountTasks.size >= 256) { loseSealed(); return null; }
          let done;
          const pending = new Promise(resolve => { done = resolve; });
          accountTasks.add(pending);
          try { outsideImmediate(() => { try { run(); } finally { accountTasks.delete(pending); done(); } }); }
          catch { accountTasks.delete(pending); done(); loseSealed(); }
          return null;
        }
        return run();
      };
      const askedNeedles = targetCapped ? [] : needlesFrom({ op: 'search', text: [command.phrase, command.label, command.within].filter(x => typeof x === 'string').join(' ') });
      const textDerived = placement.runClass !== 'field' && placement.partition !== 'canonical';
      const projection = failureErrorProjection(command, payload, needles, askedNeedles, {runClass:placement.runClass,partition:placement.partition});
      const derived = { needles, withholdError: projection.withholdError, errorTpl: projection.errorTpl, ...(!textDerived ? {textDerived:false} : {}) };
      if (textDerived && projection.shaped && !targetCapped && !strict && !askedNeedles.truncated) derived.tpl = hash(`apc-failure-tpl-v1${projection.shaped}`).slice(0, 16);
      const prior = prev.get(consumer), asked = strict || targetCapped ? '' : normalizedWords(command.phrase ?? command.label ?? command.text);
      if (!targetCapped && (payload.matched === 0 || payload.matched > 1) && asked) {
        const askedHash = hash(asked), askedWords = new Set(asked.split(' ')), labels = Array.isArray(payload.candidates) ? payload.candidates.map(c => normalizedWords(c.label)) : [];
        derived.relations = { openedWindow: prior?.opened?.includes(askedHash) === true,
          currentPage: prior?.title === askedHash || normalizedWords(payload.page?.title ?? payload.model?.title) === asked,
          partialWords: labels.some(text => text !== asked && text.split(' ').some(word => askedWords.has(word))) };
      }
      const facts = projectFacts({ command, payload, lane: address.lane, landing: entry.landing, flags: { delivered: entry.delivered, ingressRefused: entry.ingressRefused, gateRefused: entry.gateRefused }, vocabulary: engineVocabulary, derived, prev: prev.get(consumer) });
      consumeIdleRecovery(entry, facts);
      const cls = failureClass(facts), record = base('fail', at, entry.profile, entry.consumerId, entry);
      expireConsumers(at);
      const old = chains.get(consumer);
      if (!old && chains.size >= 256) endConsumer(chains.keys().next().value, at);
      const argDigests = failureArgDigests(rawCommand);
      const digest = Object.keys(argDigests).length ? hash(JSON.stringify(argDigests)) : emptyArgsDigest;
      const target = command.phrase ?? command.label ?? command.to;
      const targetDigest = target === undefined ? null : boundedDigest([rawCommand.phrase ?? rawCommand.label ?? rawCommand.to, rawCommand.within ?? null]);
      const chained = stepChain(old, { op, lane: address.lane, tier: record.host.tier, site: address.where?.site ?? null,
        invocationId: entry.invocationId, invocationAt: entry.invocationAt, at, docGen: entry.docGen, argsDigest: digest, targetDigest, argsKeys: Object.keys(command), argDigests, vocabulary: engineVocabulary.parameters,
        id: record.id, failure: !!cls, cls, ok: facts.ok, effect: facts.effect, unconfirmed: facts.unconfirmed, landed: facts.landed,
        engineMs: facts.timing?.durationMs ?? 0, queueMs: facts.timing?.queueMs ?? 0, bytes: count(entry.bytes), key: command.key });
      if (chained.state.tally) chained.state.tally.rows = [];
      chains.delete(consumer); consumerAt.delete(consumer);
      chains.set(consumer, chained.state); consumerAt.set(consumer, at);
      tallyCalls += Math.max(0, (chained.state.calls ?? chained.state.call ?? 0) - (old?.calls ?? old?.call ?? 0));
      tallyTurns += Math.max(0, (chained.state.turns ?? chained.state.turn ?? 0) - (old?.turns ?? old?.turn ?? 0));
      record.op = { name: op, lane: address.lane, call: count(chained.state.call ?? chained.state.calls), turn: count(chained.state.turn ?? chained.state.turns), step: count(chained.state.step) };
      const writeFailure = (row, f, c, isDerived = false) => {
        if (!c) return false;
        if (day(at) !== failureDay) { failureDay = day(at); failures = 0; }
        if (failures++ >= 2000) { suppressed++; return false; }
        row.cls = { id: c.id, family: c.family, ...(c.detail ? { detail: c.detail } : {}), quiet: c.quiet, reported: c.reported, tags: c.tags, v: c.v, facts: 'ff1+r1' };
        row.facts = f;
        if (projectionBudget.truncated || payloadBudget.truncated || targetCapped) row.trunc = true;
        const fullWhere = address.url ? getWhere(address.url, address.lane) : address.where;
        row.where = fullWhere ? { ...fullWhere, area: areaOf(payload) } : null;
        row.cost = { engineMs: count(f.timing?.durationMs), queueMs: count(f.timing?.queueMs), bytes: count(entry.bytes), delivered: entry.delivered };
        if (isDerived) row.derived = true;
        const components = ['phrase','label','within','to','group','name'].filter(k => !(command.op === 'drag' && k === 'to')).map(k => command[k]).filter(x => typeof x === 'string');
        const rawComponents = ['phrase','label','within','to','group','name'].filter(k => !(rawCommand.op === 'drag' && k === 'to')).map(k => rawCommand[k]).filter(x => typeof x === 'string');
        const phrase = components.join(' ');
        let sideLine = null;
        if (phrase) {
          row.phrase = { words: phrase.trim().split(/\s+/u).length, digits: (phrase.match(/\d/gu) ?? []).length, shape: phraseShape(phrase) };
          const allowed = !strict && address.lane === 'chrome' && placement.partition !== 'canonical' && ['dev','diagnostic'].includes(placement.runClass) && entry.phraseAllowed && command.op !== 'check'
            && !(command.op === 'drag') && !choiceTypes.has(type) && !/^(?:broker|identity|challenge|sessionAuth)/u.test(command.op ?? '');
          if (allowed && !targetCapped && !projectionBudget.truncated && rawComponents.every(value => phraseComponent(value, needles, needlePrefixes) !== null)) {
            const clean = rawComponents.map(value => redactFailurePhrase(value, { scrub, needles, needlePrefixes }));
            if (clean.some(text => text === '[withheld]')) return enqueue(row);
            const joined = clean.join(' ');
            if (needlesFrom({ op: 'search', text: joined }).some(word => needleTokenHit(word, needles, needlePrefixes))) return enqueue(row);
            const text = joined.slice(0, 80);
            row.phrase.d = `p:${hmac(phraseKey.key, text, 16)}`; row.phrase.k = phraseKey.id; row.phrase.sidecar = true;
            sideLine = `${JSON.stringify({ id: row.id, phrase: text })}\n`;
          }
        }
        const queued = enqueue(row);
        if (queued && sideLine) sideBuffer.push(sideLine);
        return queued;
      };
      const wroteFailure = writeFailure(record, facts, cls);
      for (const emit of chained.emit ?? []) {
        if (emit.kind === 'sequence' || emit.kind === 'fail' && emit.derived) {
          const kind = emit.seq?.kind ?? emit.facts?.seq?.kind ?? emit.sequence ?? emit.detail;
          if (['retry_after_ok','look_loop'].includes(kind)) {
            if (!facts.delivered) continue;
            const f = { op: facts.op, lane: facts.lane, delivered: facts.delivered, seq: emit.seq ?? { kind } };
            if (typeof facts.ok === 'boolean') f.ok = facts.ok;
            if (facts.timing) f.timing = facts.timing;
            const c = failureClass(f), r = cls ? base('fail', at, entry.profile, entry.consumerId, entry) : record; r.op = record.op;
            if (cls && chained.state.chain && !chained.state.chain.of.includes(r.id)) chained.state.chain.of.push(r.id);
            writeFailure(r, f, c, true);
          }
        } else if (emit.kind === 'close') {
          const r = base('close', at, entry.profile, entry.consumerId, entry);
          for (const k of ['of','how','next','path','cost','recoveryNext']) if (emit[k] !== undefined) r[k] = emit[k];
          enqueue(r);
        }
      }
      tally(facts, record.host, address.where?.site ?? null, { cls: cls ?? (chained.emit.some(e => e.kind === 'sequence') ? {} : null) });
      // PAIR29 cut 2: one content-free record per settled write act — the corpus the learned verification source reads.
      // Same address template, same keyed digests, closed vocabularies only; a refused act leaves its fail row instead.
      const inputDelivered = rawPayload[Symbol.for('apc.inputDelivered')];
      // The page an act began on (kept on its op by the owner) is the act's page: classified as the log classifies any page
      // (its own lane: an account site's path closes), its query and fragment taken as needles and its length bounded as the
      // landing's are; an act that navigated is keyed to the control's page, never the landing's.
      // (INTEG41: read from the act's own reply; an exploration's acts carry none and are the explore op's page.)
      const actStart = actPayload => {
        const startRaw = actPayload[Symbol.for('apc.actPageUrl')];
        if (typeof startRaw !== 'string' || startRaw === '' || startRaw === address.url) return address;
        if (startRaw.length > 8192) { strict = true; return { lane: address.lane, where: null, url: null }; }
        if (!strict) try { const u = new URL(startRaw); for (const decoded of failureUrlComponents(u.search + u.hash)) collectNeedles({ op: 'search', text: decoded }); } catch {}
        return sourceAddress({ ...entry, url: startRaw }, command, payload);
      };
      // HINT29: the name on the page, as the describe listing shows it (the surface's matched label, else the acted control's
      // accessible name as the effect reader read it, else the agent's own words unless a scope chose among same-worded controls),
      // cut as the listing cuts it; never a claim about which same-named control was acted on.
      const describedOf = (actOp, actCommand, actPayload, actPageUrl) => {
        // The matched field as the surface described it: the receipt's own, else the snapshot taken before a follow-up view
        // (an answer that replaced the receipt carries that snapshot).
        const shown = actPayload[Symbol.for('apc.actShown')] && typeof actPayload[Symbol.for('apc.actShown')] === 'object' ? actPayload[Symbol.for('apc.actShown')] : {};
        const readName = actPayload.label ?? shown.label ?? actPayload[Symbol.for('apc.actTargetName')];
        const named = typeof readName === 'string' && readName !== '';
        const scoped = actCommand.within !== undefined || actCommand.pick !== undefined;
        if (!named && scoped) return undefined;
        const shownLabel = listingLabel(actOp, named ? readName : actCommand.phrase ?? actCommand.label ?? '');
        const shownDigest = boundedDigest([normalizeShown(shownLabel), normalizeGroup(listingGroup(actPayload.group ?? shown.group ?? actCommand.group ?? '')), actPayload.type ?? shown.type ?? null]);
        const page = pageScopeDigest(actPageUrl);
        return page === null ? undefined : hmac(key.key, JSON.stringify(actDescribedInputs({ page, op: actOp, shownDigest })), 16);
      };
      // HINT29: an act whose named read held but whose receipt a later answer replaced (a follow-up view past the outer deadline:
      // `acted`, no activation) is still one settled write act: its row is written, the held fact in its pairing, so the name is
      // disqualified durably, for every owner and after a restart; the settlement keeps the deadline's verdict.
      // (Only for the acts without a dispatch witness of their own: a check or fill whose witness says nothing was sent stays out.)
      const heldReplaced = ['clickPhrase', 'submit', 'press', 'drag'].includes(op) && rawPayload.acted === true && rawPayload[Symbol.for('apc.actConfirmHeld')] === true;
      // (EXPLORE29: the same row for the op's own act and for each act of an exploration, its context said.)
      const writeAct = (actOp, actCommand, actPayload, actFacts, actBounded, context = null) => {
        const actAddress = actStart(actPayload);
        const actPageUrl = actAddress.url;
        const act = base('act', at, entry.profile, entry.consumerId, entry);
        act.op = { name: actOp, lane: actAddress.lane, call: record.op.call, turn: record.op.turn, step: record.op.step };
        const actWhere = actPageUrl ? getWhere(actPageUrl, actAddress.lane) : actAddress.where;
        act.where = actWhere ? { ...actWhere, area: areaOf(actBounded) } : null;
        // The projection keeps closed tokens and booleans only, so it may read the reply whole (the bounded
        // copy prunes the nested effect target that carries the control's role).
        const role = actRole(actPayload, actPayload[Symbol.for('apc.actTargetRole')] ?? actPayload.effect?.targetRole);
        // The exact control: the agent's target words and scope (within, group, pick) and the control the surface matched (its
        // label, group and kind as described), all as one bounded digest under the log's key; never the words themselves.
        const controlDigest = boundedDigest([actCommand.phrase ?? actCommand.label ?? actCommand.to ?? null, actCommand.within ?? null, actCommand.group ?? null,
          actCommand.pick ?? null, actPayload.label ?? null, actPayload.group ?? null, actPayload.type ?? null]);
        act.control = { key: hmac(key.key, JSON.stringify(actControlInputs({ site: act.where?.site, path: act.where?.path, op: actOp, role, targetDigest: controlDigest })), 16), role };
        // HINT29: the control as the surface describes it, on the page the act began on: the label as the surface described
        // the matched field, else as the effect reader read the acted control (its accessible name), else as the agent matched
        // it, folded; the group and the field type; the page's exact origin and path as a keyed digest (the public template
        // above merges pages and drops the subdomain). The key describe computes for each control it lists.
        // (INTEG41: an agent's act only. An exploration's row carries no described key, so task-free evidence never enters
        // describe's hint index, live or scanned: the hint stays about the agent's own acts, as HINT29 landed it.)
        // (ACCOUNT33: an account-lane act on a secret field is marked and keys no hint; the shape and route learners take its row as main does.
        // Only a closed nonsecret receipt kind admits an account press. On the chrome lane a receipt's kind changes nothing: main's row.)
        const pressType = typeof actPayload.type === 'string' ? actPayload.type.trim().toLowerCase() : '';
        const secretField = actAddress.lane === 'account' && (actSecretField(actPayload) || pressType === 'password' ||
          (actOp === 'press' && !['none', 'personal-address'].includes(actPayload.sensitiveKind)));
        if (secretField) act.control.secret = true;
        const described = context === null && !secretField ? describedOf(actOp, actCommand, actPayload, actPageUrl) : undefined;
        if (described !== undefined) act.control.described = described;
        // REGION32: the region the act's own receipt named rides beside the reply under a symbol; the pure reader takes plain JSON.
        const actRegionNamed = actPayload[Symbol.for('apc.actRegion')];
        act.shape = actShape(typeof actRegionNamed === 'string' ? { ...actPayload, region: actRegionNamed } : actPayload, role, actFacts.landed, actFacts.opened, { op: actOp, shapeDetails });
        // MEM29: what the exact-control memory did on the act rides beside the reply on a symbol (keys and tokens only);
        // EXPLORE29: the options form carries it beside the act's context.
        const memoryNote = actPayload[Symbol.for('apc.learnedConfirm')];
        act.pairing = actRecordResult({ ...actCommand, op: actOp }, actPayload,
          { learned: memoryNote && typeof memoryNote === 'object' ? memoryNote : null, context },
          { shapeDetails }, { inputDelivered: actPayload[Symbol.for('apc.inputDelivered')],
            askedChecked: actOp === 'check' ? actCommand.checked !== false : undefined }).pairing;
        // COLLECT32: the collect-only probe the owner noted on an agent's own click or press (src/pure/act-probe.mjs): closed form tokens and
        // booleans, on a derived row only, never in a held-out run. The owner's reads are a closure run here, in the drain after
        // the reply was delivered, and only for a row in scope; a throw or a malformed note costs the row nothing.
        // The reads are bounded at ACT_PROBE_BUDGET_MS of elapsed time, measured here: the closure asks how much is left before each
        // read and as it compares (the comparison stops); a read not taken
        // is in the row (`why`). Under an inline fold (the owner's own reply path) nothing is left: nothing is read there.
        const probeNote = actPayload[Symbol.for('apc.shapeProbe')];
        const probeScope = { op: actOp, lane: act.op.lane, pairing: act.pairing, context, runClass: placement.runClass };
        if (!secretField && probeNote !== undefined && (accountOpen || probeScope.lane !== 'account') && actProbeScope(probeScope)) {
          let read = probeNote;
          if (typeof probeNote === 'function') {
            const take = () => { const started = performance.now(); return probeNote(inlineFold ? () => 0 : () => Math.max(0, ACT_PROBE_BUDGET_MS - (performance.now() - started)), { account: probeScope.lane === 'account' }); };
            try { read = actAddress.lane === 'account' && !inlineFold ? accountWork(take, actAddress) : take(); } catch { read = null; }
          }
          const probe = actProbe(read, probeScope);
          if (probe) act.pairing.probe = probe;
        }
        act.cost = { engineMs: count(actFacts.timing?.durationMs), queueMs: count(actFacts.timing?.queueMs) };
        // ACTUATE30: an act whose ladder was handed a route preference says the route that delivered (the receipt's), the route
        // preferred and by whom; no other row changes.
        const routeNote = context === null ? actPayload[Symbol.for('apc.actRoute')] : undefined;
        const recipe = routeNote && typeof routeNote === 'object' ? actRecipe(actOp, actPayload, routeNote) : null;
        if (recipe) act.recipe = recipe;
        // SHAPE29: this process's row folded into the live half of the shape index as it is written (the shape key is closed tokens only).
        if (enqueue(act)) shapeFoldLive(act, at);
        if (typeof act.control.described === 'string') actLiveFull = foldActInto(actLive, actLiveSuppressed, act) || actLiveFull;
        // MEM29 (cut 2b, reader 1): the exact-control memory under custody beside the recipe store — this log keys it
        // (`controlKeys`), it holds no page word, and it never changes a row. The memory is learned and settled by the act
        // arms themselves, synchronously at the end of the act (fix round 3: never from here, where the reply arrives after
        // the next op may have begun); the row's `pairing` says what the memory did from the owner's note. What stays here
        // (ACCOUNT33): an act row that lands on the account lane seals what was kept in words for that site before the log knew it
        // as an account site. Never from a held-out run class, never under a refused ingress or gate.
        const memory = memoryOf();
        if (memory && placement.runClass !== 'heldout' && entry.ingressRefused !== true && entry.gateRefused !== true && actAddress.lane === 'account') {
          const observe = actPayload[Symbol.for('apc.accountObservation')]; // on the delivered reply, as the memory's note
          accountWork(() => {
            try { if (typeof observe === 'function') observe(); } catch { /* an observation never fails the row */ }
            try { sealMemorySite(memory, act.where?.site ?? null); } catch { /* the memory never fails the log */ }
          }, actAddress);
        }
      };
      if (ACT_RECORD_OPS.includes(op) && (actDelivered(op, facts, typeof inputDelivered === 'boolean' ? inputDelivered : null) || heldReplaced)) writeAct(op, rawCommand, rawPayload, facts, payload);
      // EXPLORE29: an exploration's own acts — reversible interactions the engine dispatched through its act path with no task,
      // each carried beside the explore reply under a symbol (never serialized) with its own witness and role — write the same
      // row each, tagged `pairing.context: "explore"`, so the learners tell task-free evidence apart. A hover's row (the opener
      // of a listed menu) is the exploration's alone; an agent's hover writes none. Bounded: 64 acts a reply.
      const explored = op === 'explore' ? rawPayload[Symbol.for('apc.exploreActs')] : null;
      if (Array.isArray(explored)) {
        // At most 32 interactions, each with two presses and one busy retry per press: 128 receipts.
        // Refusals and hover parks are receipts, not delivered rows, so bound rows after eligibility.
        let written = 0;
        for (let i = 0; i < explored.length && i < 128 && written < 64; i++) {
          const each = explored[i];
          const innerCommand = each?.command, innerPayload = each?.payload;
          if (!innerCommand || typeof innerCommand !== 'object' || !innerPayload || typeof innerPayload !== 'object') continue;
          // (Fix r1: the move away after a hover — the pointer parked on a neutral listed target — explores nothing: no row.)
          if (each.park === true) continue;
          const innerOp = engineOp(innerCommand);
          if (!EXPLORE_RECORD_OPS.includes(innerOp)) continue;
          const innerBounded = boundedValue(innerPayload, false, { nodes: 256, chars: 8192 });
          const innerFacts = projectFacts({ command: boundedValue(innerCommand, false, { nodes: 256, chars: 8192 }), payload: innerBounded, lane: address.lane,
            landing: null, flags: { delivered: entry.delivered }, vocabulary: engineVocabulary, derived: { needles, textDerived: false }, prev: null });
          const innerWitness = innerPayload[Symbol.for('apc.inputDelivered')];
          if (!exploreActDelivered(innerOp, innerFacts, typeof innerWitness === 'boolean' ? innerWitness : null, innerPayload)) continue;
          writeAct(innerOp, innerCommand, innerPayload, innerFacts, innerBounded, 'explore');
          written++;
        }
      }
      if (Number.isInteger(entry.opSerial)) {
        const serial = recoverySerial(entry);
        completedSerials.add(serial);
        if (facts.recovered?.kind && wroteFailure) recoveredSerials.add(serial);
        const held = pendingRecoveries.get(serial);
        if (held) { pendingRecoveries.delete(serial); processEvent(held); }
        if (completedSerials.size > 512) completedSerials.delete(completedSerials.values().next().value);
        if (recoveredSerials.size > 512) recoveredSerials.delete(recoveredSerials.values().next().value);
      }
      // Keep only compact digests, never the previous reply or page text.
      prev.set(consumer, { opened: (payload.opened ?? []).slice?.(0, 16)?.map(x => hash(normalizedWords(x?.title))) ?? [], title: payload.page?.title || payload.model?.title ? hash(normalizedWords(payload.page?.title ?? payload.model?.title)) : emptyHash });
      if (prev.size > 128) prev.delete(prev.keys().next().value);
    };
    const recoverySerial = entry => `${entry.epoch ?? 0}:${entry.opSerial}`;
    const recoveredSerials = new Set(), completedSerials = new Set(), pendingRecoveries = new Map(), emittedRecoverySerials = new Set(), idleRecoveries = new Map();
    const consumeIdleRecovery = (entry, facts) => {
      const idle = idleRecoveries.get(entry.epoch ?? 0);
      if (idle && entry.opSerial >= idle.opSerial && facts.recovered?.kind === idle.recovery && facts.recovered.cause === idle.cause) {
        delete facts.recovered;
        idleRecoveries.delete(entry.epoch ?? 0);
      }
    };
    const processEvent = entry => {
      const recovery = entry.kind === 'kernel.recovered' && Number.isInteger(entry.opSerial), serial = recoverySerial(entry);
      if (recovery) {
        if (recoveredSerials.has(serial) || emittedRecoverySerials.has(serial)) return;
        if (entry.pairRecovery && !entry.finalEvent && !completedSerials.has(serial)) {
          if (pendingRecoveries.size < 64 || pendingRecoveries.has(serial)) pendingRecoveries.set(serial, entry);
          else drops++;
          return;
        }
      }
      const r = base('event', entry.at, null, null, entry);
      const name = entry.kind === 'client_gone' ? 'event.session.client_gone.not_begun' : entry.kind === 'restart' ? entry.classId
        : entry.kind === 'kernel.recovered' && entry.recovery && entry.cause ? `event.kernel.recovered.${entry.recovery}.${entry.cause}`
          : entry.kind === 'kernel.loss' && entry.cause ? `event.kernel.loss.${entry.cause}` : `event.${entry.kind.replaceAll('.', '.')}`;
      r.cls = { id: name }; r.inOp = entry.inOp;
      for (const k of ['op','recovery','cause','restoreAttempt','terminationStatus','code','phase','durationMs','signal','exitCode']) if (entry[k] !== undefined) r[k] = entry[k];
      const address = sourceAddress({ url: entry.lastUrl ?? entry.url }, { op: entry.op ?? 'unknown' }, {});
      r.lane = address.lane;
      r.where = address.where ? getWhere(entry.lastUrl ?? entry.url, address.lane, true) : null;
      if (enqueue(r) && recovery) {
        emittedRecoverySerials.add(serial);
        if (emittedRecoverySerials.size > 512) emittedRecoverySerials.delete(emittedRecoverySerials.values().next().value);
        if (!entry.pairRecovery) {
          idleRecoveries.set(entry.epoch ?? 0, {opSerial:entry.opSerial,recovery:entry.recovery,cause:entry.cause});
          if (idleRecoveries.size > 64) idleRecoveries.delete(idleRecoveries.keys().next().value);
        }
      }
    };
    const flushTallies = (rowLimit = Infinity) => {
      if (!ready || disabled || paused) return;
      const all = [];
      for (const row of rows.values()) { if (all.length >= rowLimit) break; all.push(row); }
      if (rows.size > all.length) drops += rows.size - all.length;
      const windowEnd = Date.now(), windowDropped = drops, windowSuppressed = suppressed;
      if (drops) { logGap('dropped', drops); state.dropped += drops; drops = 0; }
      if (suppressed) { logGap('suppressed', suppressed); state.suppressed += suppressed; suppressed = 0; }
      const chunks = []; let chunk = [];
      for (const row of all) { if (Buffer.byteLength(JSON.stringify([...chunk, row])) > 2400 && chunk.length) { chunks.push(chunk); chunk = []; } chunk.push(row); }
      if (chunk.length || !chunks.length) chunks.push(chunk);
      for (let i = 0; i < chunks.length; i++) {
        const r = base('tally', Date.now()); r.window = [iso(windowStart), iso(windowEnd)]; r.part = i + 1; r.parts = chunks.length; r.rows = chunks[i]; r.v = 'ff1';
        if (i === 0) { r.calls = tallyCalls; r.turns = tallyTurns; r.control = controlN; r.dropped = windowDropped; r.suppressed = windowSuppressed; }
        enqueue(r);
      }
      rows = new Map(); tallyCalls = 0; tallyTurns = 0; controlN = 0; windowStart = windowEnd; lastTally = windowEnd;
    };
    const roll = async () => {
      rolling = true; const previous = segment; segment = null;
      await previous?.close().catch(noop);
      knowledgeChain();
      for (let attempt = 0; attempt < 1000; attempt++) {
        const name = `seg-${day(Date.now())}-${session8}-${process.pid}-${nonce}-${part++}.jsonl`;
        // Publish protection before the new file can be seen by a sweep.
        await markOpenSegment(name);
        try { segment = await fs.open(path.join(placement.root, name), constants.O_WRONLY | constants.O_CREAT | constants.O_EXCL | (constants.O_NOFOLLOW ?? 0), 0o600); segmentName = name; break; }
        catch (e) { if (e.code !== 'EEXIST') throw e; }
      }
      if (!segment) throw Object.assign(new Error(), { code: 'failure_log_segment_collision' });
      const st = await segment.stat(); if (!st.isFile() || st.nlink !== 1) throw Object.assign(new Error(), { code: 'EACCES' });
      segmentBytes = 0; segmentDay = day(Date.now()); rolling = false;
    };
    const killCheck = async (force = false) => {
      if (!force && Date.now() - lastKillCheck < 5000) return paused;
      lastKillCheck = Date.now();
      const was = paused;
      paused = hostedNow() ? false : await failureOffFile(path.join(canonical, 'OFF')) || await failureOffFile(path.join(placement.root, 'OFF'))
        || placement.partition === 'canonical' && placement.reason === 'control-on' && !(await failurePrivateFile(path.join(canonical, 'ON')));
      if (paused) { strict = true; actHistoryGap = true; loseTyped(); actLive.clear(); actLiveSuppressed.clear(); actScanned = new Map(); actScannedSuppressed = new Set(); ring = []; buffer = []; sideBuffer = []; bufferBytes = 0; rows.clear(); tallyCalls = 0; tallyTurns = 0; controlN = 0; windowStart = Date.now(); await segment?.close().catch(noop); segment = null; await markOpenSegment(null); state.mode = 'off'; state.reason = 'control-off'; }
      else if (was) { await roll(); state.mode = 'on'; state.reason = placement.reason; }
      return paused;
    };
    const flush = async () => {
      if (writing) return writing;
      if (!ready || disabled || closed || !buffer.length && !sideBuffer.length && !pendingAccounts.size && !accountWrites.size) return;
      writing = (async () => {
        if (await killCheck()) return;
        const capacity = typeof fs.statfs === 'function' ? await fs.statfs(placement.root) : null;
        if (capacity && Number(capacity.bavail) * Number(capacity.bsize) < 2147483648) { disable('failure_log_disk_floor'); return; }
        if (!segment) await roll();
        const st = await segment.stat();
        if (st.nlink > 1) throw Object.assign(new Error(), { code: 'EACCES' });
        if (st.nlink === 0 || segmentBytes + bufferBytes > 8388608 || segmentDay !== day(Date.now())) await roll();
        // No main batch can outrun newly detected sticky account membership.
        // Recheck after the final awaited handle check, immediately before taking
        // the buffer, so an exit cannot inherit an already-published unsafe batch.
        await membershipBarrier();
        const records = buffer.splice(0), side = sideBuffer.splice(0); bufferBytes = 0;
        inFlightRecords = records; inFlightSide = side; inFlightBytes = records.reduce((n, line) => n + Buffer.byteLength(line), 0); inFlightMainWritten = false; inFlightSideWritten = false; inFlightOffset = segmentBytes;
        try {
          knowledgeChainSoon(); // before the sidecar: it is a write under the root too
          if (side.length) await privateAppend(path.join(placement.root, segmentName.replace(/\.jsonl$/u, '.phrase.jsonl')), side.join(''));
          inFlightSideWritten = true;
          let text = Buffer.from(records.join(''));
          if (text.length) {
            let offset = 0;
            while (offset < text.length) {
              await membershipBarrier();
              // No await between the final privacy check/projection and write.
              if (pendingAccounts.size || accountWrites.size) continue;
              if (failedAccountSites.size) {
                const projected = records.map(projectAccountRecord).filter(Boolean), next = Buffer.from(projected.join(''));
                if (!text.equals(next)) {
                  records.splice(0, records.length, ...projected); text = next; offset = 0;
                }
              }
              if (!text.length) break;
              const { bytesWritten } = await segment.write(text, offset, text.length - offset, inFlightOffset + offset);
              if (!bytesWritten) throw Object.assign(new Error(), { code: 'EIO' });
              offset += bytesWritten;
            }
            segmentBytes = inFlightOffset + text.length;
            if (failedAccountSites.size) await segment.truncate(segmentBytes);
          }
          inFlightMainWritten = true; consecutiveErrors = 0;
        } catch (e) {
          if (!disabled) {
            if (!inFlightMainWritten) buffer.unshift(...records);
            bufferBytes = buffer.reduce((n, line) => n + Buffer.byteLength(line), 0);
            if (!inFlightSideWritten) sideBuffer.unshift(...side);
          }
          ioError(e);
        } finally { inFlightRecords = []; inFlightSide = []; inFlightBytes = 0; }
      })().catch(ioError).finally(() => { writing = null; });
      return writing;
    };
    const janitor = async () => {
      if (!ready || disabled) return false;
      knowledgeChain();
      let membershipScanComplete = false;
      // HINT29: a pass begins: the hint index is not ready again until this pass's read ends whole (a pass that throws leaves it off).
      actScanReady = false;
      // The same pid/start/inode fencing as membership: a dead janitor is
      // reclaimed immediately and this acquisition proceeds in the same run.
      await withAccountLock(placement.root, async () => {
        await withAccountLock(placement.root, async () => {
        const names = await fs.readdir(placement.root);
        for (const name of names) {
          const marker = /^\.failure-log-open-([1-9]\d*)-[a-f0-9]{8}(?:\.tmp)?$/u.exec(name);
          if (marker && !alive(Number(marker[1]))) await fs.unlink(path.join(placement.root,name)).catch(noop);
        }
        const damagePresent = names.some(name => name.startsWith('.account-sites-damaged-'));
        let history = damagePresent ? null : await preserveAccountHistory();
        const damaged = !history || damagePresent;
        if (damaged) accountHistoryUnavailable = true;
        const accountFile = path.join(placement.root, 'account-sites');
        const appendRows = async rows => {
          const known = new Set(history.rows.map(row => `${row.k}:${row.d}`)), added = [];
          for (const row of rows) if (!known.has(`${row.k}:${row.d}`)) { known.add(`${row.k}:${row.d}`); added.push(row); }
          const text = added.map(row => JSON.stringify(row) + '\n').join('');
          if (Buffer.byteLength(history.text) + Buffer.byteLength(text) > 16777216) throw Object.assign(new Error(), {code:'EIO'});
          const h = await fs.open(accountFile, constants.O_RDWR | constants.O_APPEND | constants.O_CREAT | (constants.O_NOFOLLOW ?? 0), 0o600);
          try {
            const st = await h.stat();
            if (!st.isFile() || st.nlink !== 1 || process.getuid && st.uid !== process.getuid() || platform !== 'win32' && (st.mode & 0o777) !== 0o600) throw Object.assign(new Error(), {code:'EACCES'});
            if (text) {
              const bytes = Buffer.from(text), { bytesWritten } = await h.write(bytes, 0, bytes.length, null);
              if (bytesWritten !== bytes.length) { await h.truncate(st.size); throw Object.assign(new Error(), {code:'EIO'}); }
            }
            await h.sync();
            const current = await fs.lstat(accountFile);
            if (current.ino !== st.ino || current.dev !== st.dev || (await h.stat()).nlink !== 1) throw Object.assign(new Error(), {code:'EIO'});
          } finally { await h.close(); }
          history = { ...history, text: history.text + text, rows: [...history.rows, ...added] };
          for (const row of added) accountDigests.add(`${row.k}:${row.d}`);
        };
        if (!damaged) {
          await refreshAccountKey();
          for (const name of names.filter(name => name.startsWith('.account-sites-pending-'))) {
            // Only the creator may still be publishing. Unknown identities
            // remain refused; dead creators' site entries are folded durably.
            const creator = /^\.account-sites-pending-([1-9]\d*)-/u.exec(name);
            if (!creator || !Number.isSafeInteger(Number(creator[1])) || alive(Number(creator[1]))) continue;
            const file = path.join(placement.root, name), stat = await fs.lstat(file).catch(() => null);
            if (stat?.isDirectory() && !stat.isSymbolicLink()) {
              if (process.getuid && stat.uid !== process.getuid() || platform !== 'win32' && (stat.mode & 0o777) !== 0o700) continue;
              const entries = await fs.readdir(file).catch(() => []), sites = [];
              let valid = entries.length > 0 && entries.length <= 256;
              for (const entry of entries.slice(0,256)) {
                const bytes = await failurePrivateFile(path.join(file,entry),256), site = bytes?.toString().trim();
                const parsed = site ? parse(site,{allowPrivateDomains:true}) : null;
                if (!bytes || !bytes.equals(Buffer.from(`${site}\n`)) || !(['loopback','ip','private-ip','private-host'].includes(site) || (parsed?.isIcann || parsed?.isPrivate) && parsed.domain === site)) { valid = false; continue; }
                sites.push(site);
              }
              // Empty or partially unreadable observations remain refused until
              // purge --all; never erase a site that could not be recovered.
              if (sites.length) try {
                await appendRows(sites.map(site => ({k:accountKeys.current.id,d:hmac(accountKeys.current.key,site,32)})));
                if (valid) { for (const entry of entries) await fs.unlink(path.join(file,entry)); await fs.rmdir(file); }
              } catch { /* Retain refusal until a later durable fold. */ }
              continue;
            }
            const bytes = await failurePrivateFile(file);
            if (!bytes) continue;
            if (!bytes.length) continue;
            if (!bytes.equals(Buffer.from(bytes.toString())) || !bytes.toString().endsWith('\n')) continue;
            let rows;
            try {
              rows = bytes.toString().split('\n').filter(line => line.trim()).map(JSON.parse);
              if (!rows.length || !rows.every(row => row && !Array.isArray(row) && Object.keys(row).length === 2
                && /^[a-f0-9]{4}$/u.test(row.k) && /^[a-f0-9]{32}$/u.test(row.d) && history.ids.has(row.k))) continue;
            } catch { continue; }
            try { await appendRows(rows); await fs.unlink(file); } catch { /* Retain refusal until a later durable fold. */ }
          }
        }
        const currentRow = site => ({k:accountKeys.current.id,d:hmac(accountKeys.current.key,site,32)});
        const now = Date.now(), files = [], scans = new Map();
        let membershipFilesReadable = true;
        const actPass = actScanPass();
        // SHAPE29: the other processes' act rows fold into the shape index during this same read of every segment; the
        // imported corpus is read beside it; the pass's fold replaces the scanned half only when every segment was read whole.
        const shapePass = shapeScanPass();
        if (!sharedLearner) await shapeImportedLoad();
        for (const name of (await fs.readdir(placement.root)).sort()) {
          if (!/^(?:seg-\d{8}-[a-f0-9]{8}-\d+-[a-f0-9]{8}-\d+(?:\.phrase)?\.jsonl|(?:key|phrase-key|account-key)-\d{8})$/u.test(name)) continue;
          const st = await fs.lstat(path.join(placement.root, name)).catch(e => { if (e.code === 'ENOENT') return null; throw e; });
          if (!st || !st.isFile() || st.isSymbolicLink()) { if (name.startsWith('seg-')) membershipFilesReadable = false; continue; }
          if (name.startsWith('seg-')) scans.set(name, await segmentMembership(path.join(placement.root, name), name.endsWith('.phrase.jsonl') ? null : actPass.fold, shapePass.fold));
          files.push({ name, st });
        }
        actPass.end([...scans.values()].every(scan => scan.complete));
        if (sharedLearner) await shapeForeignLoad(shapePass.end([...scans.values()].every(scan => scan.complete)), now);
        else {
          shapePass.end([...scans.values()].every(scan => scan.complete));
          shapeEvaluateAll(now); routeEvaluateAll(now);
        }
        const proofSites = new Set();
        for (const scan of scans.values()) for (const site of scan.proofSites) proofSites.add(site);
        const membershipSites = new Set(proofSites);
        for (const scan of scans.values()) for (const site of scan.hintSites) membershipSites.add(site);
        let folded = false;
        if (!damaged && membershipSites.size) try { await appendRows([...membershipSites].map(currentRow)); folded = true; } catch { /* Keep one independent proof for each unresolved site. */ }
        membershipScanComplete = !damaged && membershipFilesReadable && [...scans.values()].every(scan => scan.complete && !scan.opaqueProof)
          && (!membershipSites.size || folded);
        if (!membershipScanComplete) accountHistoryUnavailable = true;
        const exempt = new Set(), unresolved = new Set();
        for (const [name, scan] of scans) {
          if (scan.opaqueProof || !scan.complete) exempt.add(name);
          if (!folded) for (const site of scan.proofSites) {
            const digest = currentRow(site).d;
            if (!unresolved.has(digest)) { unresolved.add(digest); exempt.add(name); }
          }
        }
        const allocated = st => Number.isFinite(st.blocks) ? st.blocks * 512 : st.size;
        let total = files.filter(file => !exempt.has(file.name)).reduce((n, file) => n + allocated(file.st), 0);
        const expiredKeys = [];
        for (const file of files.sort((a,b) => a.st.mtimeMs - b.st.mtimeMs)) {
          if (file.name === segmentName || file.name === segmentName?.replace(/\.jsonl$/u, '.phrase.jsonl') || exempt.has(file.name)
            || damaged && !file.name.startsWith('seg-') || now - file.st.mtimeMs < 600000) continue;
          const retention = file.name.startsWith('phrase-key-') || file.name.endsWith('.phrase.jsonl') ? 30 : file.name.startsWith('account-key-') ? 180 : file.name.startsWith('key-') ? 90 : policy.retentionDays;
          if (now - file.st.mtimeMs > retention * 86400000 || file.name.startsWith('seg-') && total > policy.maxMiB * 1048576) {
            if (file.name.startsWith('account-key-')) { if (file.name !== accountKeys.current.name) expiredKeys.push(file); continue; }
            // Other owners can roll while this janitor scans or deletes.
            if ((await liveFailureSegments(placement.root)).has(file.name)) continue;
            await fs.unlink(path.join(placement.root, file.name)).catch(e => { if (e.code !== 'ENOENT') throw e; });
            scans.delete(file.name); total -= allocated(file.st);
          }
        }
        if (damaged || !expiredKeys.length) return;
        // Scan each segment once. Fence the reused inventory against added or
        // changed live files; uncertainty keeps every retiring key this run.
        const sites = new Set(); let complete = true;
        const inventory = new Map(files.map(file => [file.name,file.st]));
        for (const name of await fs.readdir(placement.root)) if (/^seg-.*\.jsonl$/u.test(name)) {
          const scan = scans.get(name), before = inventory.get(name), after = await fs.lstat(path.join(placement.root,name)).catch(() => null);
          if (!scan || !before || !after || before.ino !== after.ino || before.dev !== after.dev || before.size !== after.size
            || before.mtimeMs !== after.mtimeMs || before.ctimeMs !== after.ctimeMs) { complete = false; continue; }
          complete &&= scan.complete;
          for (const site of scan.sites) sites.add(site);
        }
        if (!complete) return;
        const retiring = [];
        for (const file of expiredKeys) {
          const key = await readKey(placement.root, file.name);
          const digests = new Set(history.rows.filter(row => row.k === key.id).map(row => row.d));
          const carry = [...sites].filter(site => digests.has(hmac(key.key, site, 32))).map(currentRow);
          try { if (carry.length) await appendRows(carry); retiring.push({...file,id:key.id}); }
          catch { /* Failed durable carry keeps the key and all its rows. */ }
        }
        if (!retiring.length) return;
        const ids = new Set(retiring.map(file => file.id));
        const next = history.rows.filter(row => !ids.has(row.k)).map(row => JSON.stringify(row) + '\n').join('');
        // An exit reserves its pending filename before observing this fence.
        // Earlier reservations keep keys; later exits use site-bearing proof.
        await fs.mkdir(path.join(placement.root,'.account-sites-lock','retiring'), {mode:0o700});
        const temporary = `${accountFile}.tmp-${process.pid}-${nonce}`;
        try {
          const h = await fs.open(temporary, constants.O_WRONLY | constants.O_CREAT | constants.O_EXCL | (constants.O_NOFOLLOW ?? 0), 0o600);
          try { await h.writeFile(next); await h.sync(); } finally { await h.close(); }
          const current = await failurePrivateFile(accountFile, 16777216);
          if (current ? !current.equals(Buffer.from(history.text)) : history.text !== '') return;
          await fs.rename(temporary, accountFile);
          if (process.platform !== 'win32') {
            const directory = await fs.open(placement.root, constants.O_RDONLY);
            try { await directory.sync(); } finally { await directory.close(); }
          }
          accountDigests = new Set(next.split('\n').filter(Boolean).map(line => { const row = JSON.parse(line); return `${row.k}:${row.d}`; }));
          // A contended exit can publish an independent digest proof without
          // inheriting our lock. Keep keys if any such proof arrived after the
          // initial fold; the next acquisition resolves it before retirement.
          if ((await fs.readdir(placement.root)).some(name => name.startsWith('.account-sites-pending-'))) return;
          for (const file of retiring) await fs.unlink(path.join(placement.root,file.name)).catch(e => { if (e.code !== 'ENOENT') throw e; });
        } finally { await fs.unlink(temporary).catch(noop); }
        });
      }, '.janitor');
      if (sharedLearner) corpusSyncAfterPass({ placement, env, home, platform }); // CORPUS33: a detached child when one is due.
      return membershipScanComplete;
    };
    const drain = async () => {
      scheduled = false; if (!ready || disabled || closed || draining) return;
      draining = true;
      try {
        if (await killCheck()) return;
        const started = performance.now();
        refreshAccounts();
        for (let n = 0; n < 32 && ring.length; n++) {
          if (n && performance.now() - started >= 0.35) break;
          const entry = ring.shift();
          try { if (entry.event) processEvent(entry); else processReply(entry); } catch { drops++; strict = true; actHistoryGap = true; loseTyped(); }
        }
        if (Date.now() - lastTally >= 300000) flushTallies();
        state.lastDrainMs = performance.now() - started;
        state.maxDrainMs = Math.max(state.maxDrainMs, state.lastDrainMs);
        if (buffer.length >= 64) await flush();
      } catch (e) { ioError(e); }
      finally { draining = false; if (ring.length) drainSoon(); }
    };
    function drainSoon() { try { if (!scheduled && !closed && !disabled) { scheduled = true; outsideImmediate(() => { void drain(); }); } } catch {} }
    const push = entry => { try { if (disabled || paused || closed) return; if (ring.length >= 256) { ring.shift(); drops++; strict = true; actHistoryGap = true; loseTyped(); } ring.push(entry); drainSoon(); } catch { loseTyped(); } };
    function replyHook(payload, presentation, landing) {
      try {
        heldKnowledge?.guard?.read?.();
        if (paused) loseTyped(); // MEM29: a reply the log never sees leaves the typed values unknown
        if (proofUnavailable || paused || closed || ready && placement.mode === 'off') return null;
        const captured = capture(), command = presentation?.command ?? presentation?.rejected ?? null;
        const pairedOp = pending?.op === 'identityPage' && command?.op === 'identityPage' ? engineOp(command) : pending?.op;
        const journalSeq = pending && pairedOp === engineOp(command) ? pending.seq : null; pending = null;
        const at = Date.now(), profile = presentation?.capability?.callerProfile?.() ?? null;
        stickyIdentityProof(command, payload, at, captured);
        if (disabled) return null;
        const timing = payload?.timing, capturedArrival = captured?.invocationAt ?? captured?.arrivedAtMs;
        const invocationAt = Number.isFinite(capturedArrival) && capturedArrival >= 0 ? capturedArrival
          : Math.max(0, at - (Number.isFinite(timing?.durationMs) && timing.durationMs >= 0 ? timing.durationMs : 0)
            - (Number.isFinite(timing?.queueMs) && timing.queueMs >= 0 ? timing.queueMs : 0));
        const entry = { at, invocationAt, url: captured?.url, lastUrl: captured?.lastUrl, docGen: captured?.docGen, epoch: captured?.epoch,
          opSerial: captured?.opSerial, journalSeq, landing, invocationId: presentation?.invocationId, consumerId: presentation?.consumerId,
          mode: presentation?.mode, command, ingressRefused: presentation?.ingressRefused === true, gateRefused: presentation?.gateRefused === true,
          profile, phraseAllowed: phraseAllowed() === true, payload, sealedThrough: memoryOf()?.sealedTypedCheckpoint?.() };
        return (bytes, d) => { try { entry.bytes = bytes; entry.delivered = d?.delivered === true; push(entry); } catch { loseTyped(); } };
      } catch { loseTyped(); return null; }
    }
    function journal(entry) {
      try {
        if (disabled || closed || !Number.isInteger(entry?.sequence)) return;
        pending = { seq: entry.sequence, op: entry.op === 'identityPage' ? 'identityPage' : engineOp({ op: entry.op }) };
        if (!pairingScheduled) { pairingScheduled = true; queueMicrotask(() => { pending = null; pairingScheduled = false; }); }
        let kind = ['kernel.loss','kernel.recovered','kernel.failed'].includes(entry.op) ? entry.op
          : ['drain','restart.reopen'].includes(entry.op) && entry.ok === false ? entry.op
            : entry.code === 'client_gone' && entry.durationMs === 0 ? 'client_gone' : null;
        if (!kind) return;
        const captured = capture(), inOp = currentOp();
        const event = { event: true, kind, at: Date.now(), url: captured?.url, lastUrl: captured?.lastUrl, epoch: captured?.epoch,
          opSerial: captured?.opSerial, journalSeq: entry.sequence, inOp: inOp === null ? null : engineOp({ op: inOp }) };
        if (kind === 'kernel.recovered') event.pairRecovery = inOp !== null || completedSerials.has(recoverySerial(event))
          || ring.some(row => !row.event && recoverySerial(row) === recoverySerial(event));
        if (kind === 'client_gone') event.op = engineOp({ op: entry.op });
        if (causes.has(entry.cause)) event.cause = entry.cause;
        if (kind === 'kernel.recovered' && ['page_rotated','browser_relaunched'].includes(entry.state)) event.recovery = entry.state;
        if (Number.isInteger(entry.restoreAttempt) && entry.restoreAttempt >= 0) event.restoreAttempt = entry.restoreAttempt;
        if (terminations.has(entry.terminationStatus)) event.terminationStatus = entry.terminationStatus;
        if (codeList.has(entry.code) && !entry.code.includes('challenge')) event.code = entry.code;
        if (phases.has(entry.phase)) event.phase = entry.phase;
        if (Number.isFinite(entry.durationMs) && entry.durationMs >= 0) event.durationMs = count(entry.durationMs);
        push(event);
      } catch {}
    }
    const close = async () => {
      try {
        await initialized; if (closed) return;
        while (draining) await new Promise(resolve => setTimeout(resolve, 1));
        while (ring.length && ready && !disabled && !paused) await drain();
        while (accountTasks.size) await Promise.allSettled([...accountTasks]);
        for (const [consumer, old] of chains) {
          const ended = stepChain(old, { end: true, at: Date.now(), vocabulary: engineVocabulary.parameters });
          for (const e of ended.emit ?? []) if (e.kind === 'close') { const r = base('close', Date.now()); for (const k of ['of','how','next','path','cost','recoveryNext']) if (e[k] !== undefined) r[k] = e[k]; enqueue(r); }
          chains.delete(consumer);
        }
        for (const held of pendingRecoveries.values()) processEvent({ ...held, finalEvent: true });
        pendingRecoveries.clear();
        await Promise.allSettled([...accountWrites]);
        // Drain completed seals within main's close bound; an unresolved disk operation cannot hold close forever.
        let sealTimer;
        const sealDeadline = new Promise(resolve => { sealTimer = setTimeout(() => resolve(false), 2000); });
        try { while (sealFlight && await Promise.race([sealFlight.then(() => true), sealDeadline])) { /* next queued seal */ } }
        finally { clearTimeout(sealTimer); pendingSeals.clear(); }
        await writing; flushTallies(); await flush(); await writing;
        closed = true; priorWorker?.close(); actLive.clear(); actLiveSuppressed.clear(); actScanned = new Map(); actScannedSuppressed = new Set(); clearInterval(timer); clearInterval(janitorTimer); process.removeListener('exit', flushSync); await segment?.close().catch(noop); segment = null; try { knowledgeChain(); await fs.unlink(openMarker()); } catch { /* refused or gone: a dead pid's marker counts for nothing */ }
      } catch (e) { ioError(e); }
    };
    function provePendingSitesSync() {
      for (const [joined, site] of [...accountSitesPending].slice(0,256)) {
        accountProofSites.delete(site);
        stickyIdentityProof(null, null, Date.now(), {}, site);
        if (disabled || !accountProofSites.has(site)) return false;
        pendingAccounts.delete(joined); accountSitesPending.delete(joined);
      }
      return !pendingAccounts.size;
    }
    function provePendingKeySync() {
      try { if (accountKeyPresentSync()) return true; } catch {}
      return provePendingSitesSync();
    }
    function flushSync() {
      // Exit is the sole synchronous persistence boundary; bounded membership and record writes.
      try {
        if (disabled || paused || closed) return;
        try { if (ready && placement.mode === 'on') knowledgeChain(); } catch { return; }
        exitFlushing = true;
        let exitFd = null, exitAccountLock = null, exitLockStat = null, exitTemporary = null;
        if (!ready || !segment || rolling) {
          // Initialization may still be queued. Re-resolve controls and root with
          // bounded synchronous checks; incomplete privacy history stays closed.
          resolveSyncPlacement();
          if (placement.mode !== 'on' || !failureClientRootAllowed(placement.root,env,home) || (!hostedNow() && offFileSync(path.join(placement.root,'OFF')))) return;
          knowledgeChain();
          const madeRoot = mkdirSync(placement.root,{recursive:true,mode:0o700});
          const rootStat = lstatSync(placement.root);
          if (!rootStat.isDirectory() || rootStat.isSymbolicLink() || process.getuid && rootStat.uid !== process.getuid() || platform !== 'win32' && (rootStat.mode & 0o777) !== 0o700) return;
          if (madeRoot !== undefined && placement.partition === 'canonical') backupStatusSync(canonical, true);
          exitOpening = true; strict = true;
          key ??= {key:randomBytes(32),id:randomBytes(2).toString('hex')};
          session8 ??= hmac(key.key,`${label()}`); build ??= {source:'package',version:'0.8.0'};
          for(let n=0;n<100;n++) {
            const file = path.join(placement.root,`seg-${day(Date.now())}-${session8}-${process.pid}-${nonce}-${part++}.jsonl`);
            try { exitFd = openSync(file,constants.O_WRONLY|constants.O_CREAT|constants.O_EXCL|(constants.O_NOFOLLOW ?? 0),0o600); break; }
            catch(e) { if(e.code !== 'EEXIST') return; }
          }
          if(exitFd === null) return;
          segmentBytes = 0; inFlightRecords = []; inFlightOffset = 0;
          const st = fstatSync(exitFd); if(!st.isFile() || st.nlink !== 1) {closeSync(exitFd);return;}
          ready = true;
        }
        for (const site of [...earlyIdentitySites].slice(0,256)) stickyIdentityProof(null, null, Date.now(), {}, site);
        try {
        // No target text, target hashing, relations or phrase scanning at exit.
        // Fixed entry, field, row and byte limits bound work even for giant targets.
        const exitCalls = new Map();
        for (let n = 0; n < 256 && ring.length; n++) {
          const entry = ring.shift();
          try {
            if (entry.event) { processEvent({ ...entry, url: null, lastUrl: null }); continue; }
            const op = engineOp(entry.command);
            if (control.has(op)) continue;
            const payload = {};
            for (const name of ['ok','matched','activated','unconfirmed','code','reason','refused','acted','unfinished']) {
              const v = entry.payload?.[name];
              if (typeof v === 'boolean' || typeof v === 'number' || typeof v === 'string' && v.length < 64) payload[name] = v;
            }
            if (entry.payload?.recovered && typeof entry.payload.recovered === 'object')
              payload.recovered = {kind:entry.payload.recovered.kind,cause:entry.payload.recovered.cause};
            const privateRoute = entry.command?.identityId !== undefined || entry.command?.privateLane !== undefined
              || entry.command?.source?.identityId !== undefined || entry.command?.source?.privateLane !== undefined
              || entry.command?.target?.identityId !== undefined || entry.command?.target?.privateLane !== undefined
              || /^identity/u.test(entry.command?.op ?? '') || entry.command?.op === 'firefoxRead';
            const address = !privateRoute && typeof entry.url === 'string' && entry.url.length <= 8192
              ? sourceAddress(entry, { op }, payload) : { lane: 'account', where: null, url: null };
            const facts = projectFacts({ command: { op }, payload, lane: address.lane, flags: { delivered: entry.delivered },
              derived: { withholdError: true, errorTpl: null, ...(placement.runClass === 'field' || placement.partition === 'canonical' ? {textDerived:false} : {}) }, vocabulary: engineVocabulary });
            consumeIdleRecovery(entry, facts);
            const cls = failureClass(facts);
            const consumer = typeof entry.consumerId === 'string' && entry.consumerId.length <= 128 ? hmac(key.key, entry.consumerId) : session8;
            const prior = exitCalls.get(consumer) ?? chains.get(consumer) ?? {call: 0, turn: 0, step: 0, arrival: 0};
            const invocation = typeof entry.invocationId === 'string' && entry.invocationId.length <= 256 ? entry.invocationId : null;
            const newCall = !invocation || invocation !== prior.invocation;
            const newTurn = newCall && (!prior.call || entry.invocationAt - prior.arrival > 1000);
            const call = {call: prior.call + Number(newCall), turn: prior.turn + Number(newTurn), step: newCall ? 0 : prior.step + 1, arrival: newCall ? entry.invocationAt : prior.arrival, invocation};
            exitCalls.set(consumer, call); tallyCalls += Number(newCall); tallyTurns += Number(newTurn);
            const projectedHost = base('fail', entry.at, entry.profile, entry.consumerId, entry).host;
            tally(facts, projectedHost, address.where?.site ?? null, {cls});
            if (Number.isInteger(entry.opSerial)) {
              completedSerials.add(recoverySerial(entry));
            }
            if (cls) {
              const row = base('fail', entry.at, entry.profile, entry.consumerId, entry);
              row.cls = { id: cls.id, family: cls.family, ...(cls.detail ? { detail: cls.detail } : {}), quiet: cls.quiet, reported: cls.reported, tags: cls.tags, v: cls.v, facts: 'ff1+r1' }; row.facts = facts;
              row.op = { name: op, lane: address.lane, call: call.call, turn: call.turn, step: call.step }; row.trunc = true;
              row.where = address.where ? { site: address.where.site, path: null } : null;
              row.cost = { engineMs: 0, queueMs: 0, bytes: count(entry.bytes), delivered: entry.delivered };
              if (enqueue(row) && facts.recovered?.kind && Number.isInteger(entry.opSerial)) recoveredSerials.add(recoverySerial(entry));
            }
          } catch {}
        }
        drops += ring.length; ring = [];
        let recoveredCount = 0;
        for (const held of pendingRecoveries.values()) {
          if (recoveredSerials.has(recoverySerial(held))) continue;
          if (recoveredCount++ < 64) processEvent({...held, url:null, lastUrl:null, finalEvent:true});
          else drops++;
        }
        pendingRecoveries.clear();
        for (const [consumer, old] of chains) {
          // Same-invocation chains can contain many steps; never clone them
          // wholesale at exit. Omitted closes are visible as coverage loss.
          if ((old.chain?.path?.length ?? 0) > 32 || (old.chain?.of?.length ?? 0) > 32) { drops++; continue; }
          const ended = stepChain(old, { end: true, at: Date.now(), vocabulary: engineVocabulary.parameters });
          for (const e of ended.emit ?? []) if (e.kind === 'close') {
            const r = base('close', Date.now());
            for (const k of ['of','how','next','path','cost','recoveryNext']) if (e[k] !== undefined) r[k] = e[k];
            enqueue(r);
          }
          chains.delete(consumer);
        }
        // A nonblocking lock fences janitor/import replacement through the
        // record write. Failure to prove pending membership aborts publication.
        if (pendingAccounts.size) {
          // Re-key queued rows if an earlier async append refreshed the key.
          for (const [joined, site] of accountSitesPending) if (pendingAccounts.has(joined))
            pendingAccounts.set(joined, JSON.stringify({k:accountKeys.current.id,d:hmac(accountKeys.current.key,site,32)}) + '\n');
          const lock = path.join(placement.root, '.account-sites-lock');
          try {
            let owned = false;
            try { mkdirSync(lock, {mode: 0o700}); owned = true; exitAccountLock = lock; exitLockStat = lstatSync(lock); }
            catch {
              const proof = path.join(placement.root, `.account-sites-pending-${process.pid}-${nonce}-${randomBytes(6).toString('hex')}`);
              let fd;
              try {
                const lines = []; let size = 0;
                for (const line of pendingAccounts.values()) {
                  size += Buffer.byteLength(line); if (size > 65536) return;
                  lines.push(line);
                }
                fd = openSync(proof, constants.O_WRONLY | constants.O_CREAT | constants.O_EXCL | (constants.O_NOFOLLOW ?? 0), 0o600);
                const st = fstatSync(fd);
                if (!st.isFile() || st.nlink !== 1 || process.getuid && st.uid !== process.getuid() || platform !== 'win32' && (st.mode & 0o777) !== 0o600) return;
                // Reserving the file first closes the retirement race: the
                // janitor either sees this name or we see its retirement fence.
                let retiring = false;
                try { retiring = lstatSync(path.join(lock,'retiring')).isDirectory(); } catch {}
                let keyPresent = false;
                try { keyPresent = accountKeyPresentSync(); } catch {}
                if (retiring || !keyPresent) {
                  if (!provePendingSitesSync()) return;
                  unlinkSync(proof);
                } else {
                  const bytes = Buffer.from(lines.join('')); let offset = 0;
                  for (let attempt = 0; offset < bytes.length && attempt < 64; attempt++) {
                    const n = writeSync(fd, bytes, offset, bytes.length - offset, offset);
                    if (!Number.isInteger(n) || n <= 0 || n > bytes.length - offset) return;
                    offset += n;
                  }
                  if (offset !== bytes.length) return;
                  fsyncSync(fd); pendingAccounts.clear();
                }
              } catch { return; }
              finally { if (fd !== undefined) closeSync(fd); }
            }
            if (owned) {
              const temporary = path.join(lock, `pid.tmp-${process.pid}-${randomBytes(6).toString('hex')}`);
              exitTemporary = temporary;
              const owner = openSync(temporary, constants.O_WRONLY | constants.O_CREAT | constants.O_EXCL | (constants.O_NOFOLLOW ?? 0), 0o600);
              try { const text = JSON.stringify({pid:process.pid,start:`self:${performance.timeOrigin}`,instance:performance.timeOrigin}); if(writeSync(owner,text)!==Buffer.byteLength(text))return; } finally {closeSync(owner);}
              linkSync(temporary,path.join(lock,'pid')); unlinkSync(temporary);
            }
            const current = owned ? lstatSync(lock) : null;
            if (owned && (current.ino !== exitLockStat.ino || current.dev !== exitLockStat.dev)
              || owned && readdirSync(lock).some(name => name.startsWith('.reap-'))) {
              // A reaper that saw pre-publication state must finish first. At
              // process exit it can reclaim our dead ownership after we leave.
              exitAccountLock = null; return;
            }
          } catch { return; }
          if (pendingAccounts.size && !provePendingKeySync()) return;
          if (pendingAccounts.size) {
            const lines = []; let bytes = 0;
            for (const line of pendingAccounts.values()) {
              if (bytes + line.length > 65536) return;
              lines.push(line); bytes += line.length;
            }
            let fd;
            try {
              const file = path.join(placement.root, 'account-sites');
              fd = openSync(file, constants.O_WRONLY | constants.O_APPEND | constants.O_CREAT | (constants.O_NOFOLLOW ?? 0), 0o600);
              const st = fstatSync(fd);
              if (!st.isFile() || st.nlink !== 1 || process.getuid && st.uid !== process.getuid() || platform !== 'win32' && (st.mode & 0o777) !== 0o600) return;
              const text = lines.join('');
              if (writeSync(fd, text) !== Buffer.byteLength(text)) { ftruncateSync(fd, st.size); return; }
              const current = lstatSync(file);
              if (current.ino !== st.ino || current.dev !== st.dev || fstatSync(fd).nlink !== 1) return;
              fsyncSync(fd); pendingAccounts.clear();
            } finally { if (fd !== undefined) closeSync(fd); }
          }
        }
        flushTallies(128);
        // Sidecar lines are <= a few hundred bytes; all metadata is already capped.
        const pendingPhrases = new Set();
        for (const lines of [sideBuffer, inFlightSideWritten ? [] : inFlightSide]) for (const line of lines) {
          try { pendingPhrases.add(JSON.parse(line).id); } catch {}
        }
        const replay = !inFlightMainWritten && inFlightRecords.length > 0;
        const exitLines = [...(replay ? inFlightRecords : []), ...buffer];
        const pieces = []; let bytes = 0, omitted = 0;
        for (let lineIndex = 0; lineIndex < exitLines.length; lineIndex++) {
          const line = exitLines[lineIndex];
          let text;
          try {
            text = projectAccountRecord(line);
            if (!text) { omitted++; continue; }
            if (pendingPhrases.size) {
              const row = JSON.parse(text);
              if (pendingPhrases.has(row.id) && row.phrase) {
                delete row.phrase.d; delete row.phrase.k; delete row.phrase.sidecar;
                text = `${JSON.stringify(row)}\n`;
              }
            }
          } catch { drops++; omitted++; continue; }
          const size = Buffer.byteLength(text); if (bytes + size > 1048576) { omitted += exitLines.length - lineIndex; break; }
          pieces.push(text); bytes += size;
        }
        // flushTallies ran before final projection. Publish its new losses with
        // this exit batch rather than leaving the count only in memory.
        state.dropped += drops; drops = 0;
        // A batch whose OS write completed before its Promise continuation is
        // replayed at the same byte offsets, so IDs cannot appear twice.
        if (bytes || omitted) {
          const offset = exitFd !== null ? 0 : replay ? inFlightOffset : segmentBytes;
          const fd = exitFd ?? segment.fd, payload = Buffer.from(pieces.join('')); let written = 0;
          // Numeric Buffer offsets count bytes even when a legal write is short.
          // Bound syscall work, then retain complete records and mark any loss.
          try {
            for (let attempt = 0; written < payload.length && attempt < 64; attempt++) {
              const n = writeSync(fd, payload, written, payload.length - written, offset + written);
              if (!n) break;
              written += n;
            }
          } catch {}
          if (written < payload.length || omitted) {
            const complete = written ? payload.lastIndexOf(10, written - 1) + 1 : 0;
            let retained = 0; for (let n = 0; n < complete; n++) if (payload[n] === 10) retained++;
            ftruncateSync(fd, offset + complete);
            const loss = base('log', Date.now()); loss.cls = {id:'log.dropped'}; loss.n = omitted + pieces.length - retained;
            const marker = Buffer.from(`${JSON.stringify(loss)}\n`); let marked = 0;
            try {
              for (let attempt = 0; marked < marker.length && attempt < marker.length; attempt++) {
                const n = writeSync(fd, marker, marked, marker.length - marked, offset + complete + marked);
                if (!n) break;
                marked += n;
              }
            } catch {}
            ftruncateSync(fd, offset + complete + (marked === marker.length ? marked : 0));
          } else if (failedAccountSites.size) ftruncateSync(fd, offset + written);
        }
        buffer = []; bufferBytes = 0;
        } finally { if(exitFd !== null) closeSync(exitFd); if (exitAccountLock !== null) {
          try {
            const st = lstatSync(exitAccountLock);
            if (st.ino === exitLockStat?.ino && st.dev === exitLockStat?.dev) {
              if (exitTemporary) try {unlinkSync(exitTemporary);} catch {}
              try {unlinkSync(path.join(exitAccountLock,'pid'));} catch {}
              try {rmdirSync(exitAccountLock);} catch {}
            }
          } catch {}
        } }
      } catch {}
    }
    process.once('exit', flushSync);
    const initialized = new Promise(resolve => outsideImmediate(async () => {
      try {
        if (disabled) return;
        let settings = {};
        try {
          const bytes = hostedNow() ? null : await failurePrivateFile(resolveApcSettingsPath({ env, home, platform }));
          settings = placementSettings(hostedNow() ? hostedSettings() : JSON.parse(bytes?.toString() ?? 'null'));
        } catch {}
        const pathOptions = { home, platform, packageRoot: repositoryRoot, settings, layoutDecisions: new Map() };
        const clean = { ...env }; for (const k of ['EXP239_STATE_ROOT','APC_STATE_ROOT','EXP239_SESSIONS_ROOT']) delete clean[k];
        const defaults = resolveApcPaths({ ...pathOptions, env: clean });
        input = placedInput(settings, defaults);
        const paths = resolveApcPaths({ ...pathOptions, env, knowledgeHome: knowledgeRootDecision(input).root });
        canonical = paths.failureLogRoot;
        const controls = hostedNow() ? { on: false, off: false } : { on: !!(await failurePrivateFile(path.join(canonical, 'ON'))), off: await failureOffFile(path.join(canonical, 'OFF')) };
        placement = failureLogPlacement({ ...input, controls }); state.root = placement.root; state.reason = placement.reason;
        if (placement.mode === 'off') { state.mode = 'off'; ring = []; ready = true; return; }
        await checkFailureRoot(placement.root, { repositoryRoot, env, home });
        knowledgeChain();
        await fs.mkdir(placement.root, { recursive: true, mode: 0o700 });
        const rootStat = await fs.lstat(placement.root);
        if (!rootStat.isDirectory() || rootStat.isSymbolicLink() || process.getuid && rootStat.uid !== process.getuid() || platform !== 'win32' && (rootStat.mode & 0o777) !== 0o700) throw Object.assign(new Error(), { code: 'EACCES' });
        if (placement.partition === 'canonical') await backupStatus(canonical, true);
        policy = hostedNow() ? policyDefault() : await readFailurePolicy(canonical);
        // Register before key/segment publication. Purge checks this live pid
        // under the same lock, including the startup interval before roll().
        await withAccountLock(placement.root, () => fs.writeFile(openMarker(), '', {flag:'wx',mode:0o600}));
        key = (await openKey(placement.root, 'key', 90, Date.now())).current;
        phraseKey = (await openKey(placement.root, 'phrase-key', 30, Date.now())).current;
        try { accountKeys = await openKey(placement.root, 'account-key', 90, Date.now()); }
        catch (e) {
          if (e.code !== 'failure_log_key_corrupt') throw e;
          await withAccountLock(placement.root, async () => {
            for (const name of (await fs.readdir(placement.root)).filter(name => /^account-key-\d{8}$/u.test(name))) {
              try { await readKey(placement.root, name); continue; } catch {}
              await fs.rename(path.join(placement.root, name), path.join(placement.root, `.account-sites-damaged-${name}-${process.pid}-${randomBytes(6).toString('hex')}`));
            }
            await preserveAccountHistory();
          });
          strict = true; accountHistoryUnavailable = true;
          accountKeys = await openKey(placement.root, 'account-key', 90, Date.now());
        }
        try {
          const history = await accountHistory(placement.root);
          for (const row of history.rows) accountDigests.add(`${row.k}:${row.d}`);
        } catch { strict = true; accountHistoryUnavailable = true; } // Janitor preserves damage under the lock; initialization stays nonfatal.
        if (placement.partition === 'harness' && /^[0-9a-f]{16}$/u.test(env.APC_RUN_TOKEN ?? '')) {
          try { const h = await fs.open(path.join(placement.root, 'run-token'), constants.O_WRONLY | constants.O_CREAT | constants.O_EXCL | (constants.O_NOFOLLOW ?? 0), 0o600); try { await h.writeFile(env.APC_RUN_TOKEN); } finally { await h.close(); } }
          catch (e) { if (e.code !== 'EEXIST') throw e; const token = await failurePrivateFile(path.join(placement.root, 'run-token')); if (token?.toString() !== env.APC_RUN_TOKEN) throw Object.assign(new Error(), { code: 'failure_log_run_token' }); }
        }
        build = await buildIdentity(env, repositoryRoot);
        session8 = hmac(key.key, `${label()}`); void session;
        await roll();
        // Prime the current address's suffix parse outside the drain budget.
        try { const c = capture(); if (typeof c?.url === 'string' && c.url.length <= 8192) siteFor(c.url, c.docGen); } catch {}
        hostAgent = detectHostContext(env).host;
        ready = true; if (disabled) return; state.mode = 'on';
        const reason = restartReason();
        if (reason) {
          strict = true; let detail = 'other', signal, exitCode;
          if (reason === 'hung') detail = 'hung';
          else if (/^signal SIG[A-Z0-9]{1,8}$/u.test(reason)) { detail = 'signal'; const value = reason.slice(7); signal = ['SIGTERM','SIGKILL','SIGINT','SIGHUP','SIGQUIT','SIGABRT','SIGSEGV','SIGBUS','SIGILL','SIGFPE','SIGPIPE','SIGUSR1','SIGUSR2'].includes(value) ? value : 'other'; }
          else if (/^exited -?[0-9]{1,3}$/u.test(reason)) { detail = 'exited'; exitCode = Number(reason.slice(7)); }
          const captured = capture(); const event = { event: true, kind: 'restart', classId: `event.owner.restarted.${detail}`, at: Date.now(), inOp: null, url: captured?.url, lastUrl: captured?.lastUrl, epoch: captured?.epoch, opSerial: captured?.opSerial };
          if (signal) event.signal = signal; if (exitCode !== undefined) event.exitCode = exitCode; push(event);
        }
        timer = setInterval(() => { outsideImmediate(async () => { try { await killCheck(); expireConsumers(Date.now()); if (Date.now() - lastTally >= 300000) flushTallies(); await flush(); } catch (e) { ioError(e); } }); }, 1000); timer.unref();
        janitorTimer = setInterval(() => janitor().catch(() => { accountHistoryUnavailable = true; }), 3600000); janitorTimer.unref();
        // Fence the scan itself as well as the history read: a proof segment
        // arriving after the scan must not be accepted without being folded.
        const before = accountHistorySnapshot(placement.root);
        const startupMembershipScan = await janitor().catch(() => { accountHistoryUnavailable = true; return false; });
        try {
          const history = await accountHistory(placement.root);
          const after = accountHistorySnapshot(placement.root);
          if (startupMembershipScan && before !== null && before === after) {
            for (const row of history.rows) accountDigests.add(`${row.k}:${row.d}`);
            accountHistoryWitness = after;
          }
        } catch { accountHistoryUnavailable = true; }
        drainSoon();
      } catch (e) { proofUnavailable = true; disable(e?.code?.startsWith('failure_log_') ? e.code : ['ENOSPC','EACCES'].includes(e?.code) ? e.code : 'construct_failed'); }
      finally { initializedDone = true; resolve(); }
    }));
    // COLLECT32 (fix round 1): the probe's gate, the same decision the writer makes (actProbeScope): a positively classified field run
    // with the log on; a harness partition, a Node test, a directory override or an unclassified run executes nothing.
    const probeAllowed = ({ url = capture()?.url } = {}) => {
      try {
        if (!ready || disabled || paused || closed || state.mode !== 'on' || placement.runClass !== 'field') return false;
        if (accountOpen) return true;
        if (typeof url !== 'string' || url.length > 8192 || accountHistoryUnavailable || proofUnavailable || !refreshAccounts(true, true)) return false;
        foldQueued();
        if (ring.length) return false;
        const site = siteOf(url);
        if (typeof site !== 'string' || !site) return false;
        const account = accountSite(site);
        if (typeof account !== 'boolean') return false;
        const address = sourceAddress({ url }, { op: 'clickPhrase' }, {}, account);
        return !!address.where?.site && address.lane === 'chrome';
      } catch { return false; }
    };
    /**
     * BUNDLE31 (part B): one record per settled write/readback pair of the request lane (src/pure/request-pairing-record.mjs),
     * keyed by the write's address TEMPLATE and the two operation tokens under this log's key — the row carries the keyed
     * digest, never a token or an argument value — with the pairing in closed vocabularies. Fix round 1 (decision 4): the
     * caller passes the catalog's validated address template (`urlTemplate`, the catalog's own `https://…/items/{id}`), never a
     * materialized URL: the row's address and key derive from that template before any argument interpolation, and nothing
     * here templates a URL (the log's heuristic address classes are not applied). Written through the ordinary path
     * (validated, enqueued; never from a held-out run class, never on the account lane). No caller runs a pair today; the
     * recording is here for the executor and the compile-time emission (the next cut). Answers true when the row was enqueued.
     */
    function recordRequestPairing({ urlTemplate, write, readback, source, settlement, heldBefore = null, waitedMs = 0, relation, form = 'before_after_readback', verdict, at = Date.now(), cost = {}, profile = null, consumerId = null } = {}) {
      try {
        if (!ready || disabled || paused || closed || state.mode !== 'on' || !key?.key || placement.runClass === 'heldout') return false;
        const pairing = requestPairing({ source, settlement, heldBefore, waitedMs, relation, form, verdict });
        if (!pairing) return false;
        const template = requestPairingAddress(urlTemplate);
        if (!template) return false;
        // The lane and the site from the template's ORIGIN alone (a URL with no path: no value can ride in it).
        const address = sourceAddress({ url: `${template.origin}/` }, { op: 'request' }, {});
        if (address.lane === 'account' || typeof address.where?.site !== 'string') return false;
        const where = { site: address.where.site, path: template.template };
        const inputs = requestPairingKeyInputs({ site: where.site, path: where.path, write, readback });
        if (!inputs) return false;
        const row = base('request', at, profile, consumerId, {});
        row.op = { name: 'request', lane: address.lane, call: 0, turn: 0, step: 0 };
        row.where = where;
        row.control = { key: hmac(key.key, JSON.stringify(inputs), 16), role: 'request' };
        row.pairing = pairing;
        row.cost = { engineMs: count(cost.engineMs), queueMs: count(cost.queueMs) };
        return enqueue(row);
      } catch { return false; }
    }
    /**
     * BUNDLE31 fix round 1 (decisions 7, 10): `pageSite` — the site the log classifies a page under (the cached site lookup; no key, no
     * digest), so a describe can ask the exact-control memory whether the site has any memory at all BEFORE keying a single
     * listed control. Null when the log is not on or the address is not a site.
     */
    function pageSite({ url } = {}) {
      try {
        heldKnowledge?.guard?.read?.();
        if (!ready || disabled || paused || closed || state.mode !== 'on' || typeof url !== 'string' || url.length > 8192) return null;
        const site = siteFor(url)?.site;
        return typeof site === 'string' ? site : null;
      } catch { return null; }
    }
    // Recheck a page's lane without keying a control or touching the sealed index.
    function accountPage({ url } = {}) {
      try {
        if (!ready || disabled || paused || closed || state.mode !== 'on' || typeof url !== 'string' || url.length > 8192) return null;
        return sourceAddress({ url }, {}, {}).lane === 'account';
      } catch { return null; }
    }
    // A shared learner is ready only after its initial snapshot is adopted (or the initial pass has suspended it).
    return { replyHook, journal, close, probeAllowed, actHints, controlKeys, sealConfirmSpec, sealedFind, sealedTyped, sealedTypedContains, typedWords, typedInputWords, typedInputContains, shapeProposal, shapePromotedForms, shapeNeedsBaseline, shapeCandidates: shapeCandidatesFor, shapeIndex, routePreference, routeIndex, recordRequestPairing, pageSite, accountPage, status: () => ({ ...state, ready: ready && (!sharedLearner || initializedDone), initialized: initializedDone, strict, queued: ring.length, chains: chains.size, buffered: buffer.length, policy }) };
  } catch { try { failureLogConstructFailed(env); } catch {} return stub(); }
}
export function failureLogConstructFailed(env = process.env) {
  try { process.stderr.write('WARMSTATE failure-log off: construct_failed\n'); } catch {}
  try { appendClientFailure({ op: 'log', detail: 'disabled.construct_failed', ms: 0, env }); } catch {}
}
