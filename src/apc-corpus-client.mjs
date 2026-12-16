// CORPUS33 (second provisional [C023]): this installation's side of APC Cloud's shared corpus. A saved, origin-bound APC Cloud key
// is the tenant identity, wherever pages run. `apc failures corpus sync` sends this root's export (the rows that may leave:
// src/pure/shared-corpus.mjs) and receives the prior: every other installation's rows, never its own. The prior replaces
// `cloud-shape-corpus.json` and `cloud-route-corpus.json` under the root, beside the file imports, and the log reads both at its
// next pass (never the reply path). A due sync starts from the end of a janitor pass, as a detached low-priority child.
// APC_SHAPE_SHARE=off sends nothing and withdraws, and keeps the prior. APC_CLOUD_CORPUS=off is the rollback: nothing moves and
// the cloud files are not read. A sync that fails or is refused removes the prior: local evidence only until the next good one.
// What a sync sends is SHARED_CORPUS_CONTRACT (src/pure/shared-corpus.mjs), checked on the exact body before the request that carries it.
import { spawn } from 'node:child_process';
import { randomBytes } from 'node:crypto';
import { closeSync, constants, openSync, readFileSync, statSync, writeSync } from 'node:fs';
import { setPriority } from 'node:os';
import path from 'node:path';
import { resolveApcSettingsPath } from './apc-paths.mjs';
// HOSTEDSWITCH (a reviewer 1 Dec, ruling 1): GOVERNED. In hosted mode the shared corpus is off whatever APC_CLOUD_CORPUS and
// APC_SHAPE_SHARE say (neither is honoured there), so nothing is sent or fetched and the key file beside the settings file is
// never looked for. On a person's own machine nothing here changes.
import { isHosted } from './apc-hosted.mjs';
import { SHARED_CORPUS_SCHEMA, SHARED_PRIOR_FILES as CORPUS_FILES, SHARED_SENT_AT, sharedAnswerValid, sharedExchangeValid, sharedInstallationValid } from './pure/shared-corpus.mjs';

export { CORPUS_FILES };
const INSTALLATION_FILE = 'corpus-installation', STAMP_FILE = 'corpus-sync-at';
export const CORPUS_SYNC_EVERY_MS = 6 * 3_600_000;
const SYNC_TIMEOUT_MS = 60_000;
const apcEntry = path.join(import.meta.dirname, 'apc.mjs');

// Consent is exact, as APC_FAILURE_LOG's is (src/pure/failure-log-policy.mjs): only 'on' turns a switch on. A value that is set
// but is neither 'on' nor 'off' ('ON ', 'On', 'true', '') is off, and `corpusSwitchInvalid` names it for status and sync.
export const corpusOn = env => !isHosted() && env?.APC_CLOUD_CORPUS === 'on';
export const corpusSharing = env => !isHosted() && env?.APC_SHAPE_SHARE === 'on';
const INVALID_SWITCH = Object.freeze({ APC_CLOUD_CORPUS: 'invalid_apc_cloud_corpus', APC_SHAPE_SHARE: 'invalid_apc_shape_share' });
/** The reason code of a switch set to neither exactly 'on' nor 'off' (so off), or null: unset, 'on' and 'off' say themselves. */
export const corpusSwitchInvalid = (env, name) => {
  if (isHosted()) return null; // hosted: the switches are not read, so none is invalid; the corpus is simply off
  const value = env?.[name];
  return Object.hasOwn(INVALID_SWITCH, name) && value !== undefined && value !== 'on' && value !== 'off' ? INVALID_SWITCH[name] : null;
};

/** The file imports and the cloud prior as one doc for the log's fold (the same family's merge). */
export function corpusBeside(stored, cloud, merge) {
  if (!cloud) return stored;
  if (!stored) return cloud;
  try { return merge(stored, cloud, { at: cloud.at }); } catch { return stored; }
}
async function installationOf(store) {
  const made = randomBytes(16).toString('hex');
  await store.create(INSTALLATION_FILE, `${made}\n`);
  // Another first sync may still be writing the exclusively created file.
  for (let attempt = 0; attempt < 100; attempt++) {
    const saved = (await store.read(INSTALLATION_FILE))?.trim();
    if (sharedInstallationValid(saved)) return saved;
    await new Promise(resolve => setTimeout(resolve, 10));
  }
  throw new Error('corpus installation identity unreadable');
}
const parse = text => { try { return JSON.parse(text); } catch { return null; } };
// The account route, or the reason there is none, said once for sync, status, on and off.
async function account(env, home) {
  const { cloudAccount, cloudCall, cloudFailure } = await import('./apc-cloud-call.mjs');
  const route = cloudAccount({ env, home });
  if (!route) return { ok: false, code: 'no_cloud_key', error: 'No APC Cloud API key is saved (Engine settings).' };
  return { ok: true, route, call: (pathname, options) => cloudCall(route, pathname, options), failure: answer => cloudFailure(route, answer) };
}
/** The received prior, gone: a failed or refused exchange leaves no foreign support behind. */
export async function corpusPriorDrop(store) {
  if (typeof store?.remove !== 'function') return;
  for (const name of Object.values(CORPUS_FILES)) { try { await store.remove(name); } catch { /* absent already */ } }
}
/** One exchange. `docs`: `{ shape, route }`, or null to contribute nothing and withdraw what this installation sent. */
export async function corpusSync({ env, home, docs, store, fetchImpl = fetch, preference = null }) {
  // Consent is enforced HERE, not only by callers (Sol, landing review of d9c894b00): without exactly 'on' in
  // APC_CLOUD_CORPUS nothing moves (no request, and the prior is neither read nor removed); without exactly 'on' in
  // APC_SHAPE_SHARE this installation contributes nothing (a withdraw-only exchange).
  if (!corpusOn(env)) return { ok: false, code: corpusSwitchInvalid(env, 'APC_CLOUD_CORPUS') ?? 'corpus_off' };
  if (!corpusSharing(env)) docs = null;
  let result;
  try { result = await exchange({ env, home, docs, store, fetchImpl, preference }); }
  catch (error) { await corpusPriorDrop(store); throw error; }
  if (!result.ok) await corpusPriorDrop(store);
  // Sharing off because APC_SHAPE_SHARE is set to something other than 'on' or 'off': the result says so.
  const invalid = corpusSwitchInvalid(env, 'APC_SHAPE_SHARE');
  return invalid ? { ...result, reason: invalid } : result;
}
// A doc as it goes on the wire: its own `at` fixed (SHARED_SENT_AT), so only the rows vary.
const sent = doc => doc == null ? null : (Object.hasOwn(doc, 'at') ? { ...doc, at: SHARED_SENT_AT } : doc);
async function exchange({ env, home, docs, store, fetchImpl, preference: read = null }) {
  const cloud = await account(env, home);
  if (!cloud.ok) return cloud;
  const installation = await installationOf(store);
  const bodyOf = from => ({ schema: SHARED_CORPUS_SCHEMA, installation, shape: sent(from?.shape), route: sent(from?.route) });
  // Ruling 3 as amended by the core (5 Nov 2026): "No request carrying corpus content is sent unless its body passed the
  // closed-body check on the exact object serialized. A bodyless preference read, under exact consent and with a key saved,
  // may precede it." The exact object is checked here before the POST; a preference the caller already read is not re-read.
  const refused = body => { const valid = sharedExchangeValid(body); return valid.ok ? null : { ok: false, code: 'corpus_body_refused', path: valid.path }; };
  let body = bodyOf(docs);
  const early = refused(body);
  if (early) return early;
  const preference = read?.ok === true && typeof read.contribute === 'boolean' ? read : await corpusPreference({ env, home, fetchImpl });
  if (!preference.ok) return preference;
  if (!preference.contribute) { docs = null; body = bodyOf(null); }
  const late = refused(body);
  if (late) return late;
  const answer = await cloud.call('/v1/corpus/sync', { method: 'POST', body, fetchImpl, timeoutMs: SYNC_TIMEOUT_MS });
  if (answer.status !== 200) return { ok: false, ...cloud.failure(answer) };
  const prior = parse(answer.text), valid = sharedAnswerValid(prior);
  if (!valid.ok) return { ok: false, code: 'corpus_answer_refused', path: valid.path };
  // Each file is one whole snapshot; a reader sees the old one or the new one.
  await store.write(CORPUS_FILES.shape, `${JSON.stringify(prior.shape)}\n`);
  await store.write(CORPUS_FILES.route, `${JSON.stringify(prior.route)}\n`);
  return { ok: true, contributing: prior.contributing, at: prior.at, sent: { shape: docs?.shape?.rows.length ?? 0, route: docs?.route?.rows.length ?? 0 },
    received: { shape: prior.shape.rows.length, route: prior.route.rows.length } };
}
/** The organisation's choice on the service: read it, or set it (`contribute`: a boolean). Off withdraws every installation of the organisation. */
export async function corpusPreference({ env, home, contribute, fetchImpl = fetch }) {
  // No request of any kind without exactly 'on' in APC_CLOUD_CORPUS (consent enforced in the client, not only by callers).
  if (!corpusOn(env)) return { ok: false, code: corpusSwitchInvalid(env, 'APC_CLOUD_CORPUS') ?? 'corpus_off' };
  // An invalid APC_SHAPE_SHARE is named on every answer, a missing key's included.
  const invalid = corpusSwitchInvalid(env, 'APC_SHAPE_SHARE'), cloud = await account(env, home);
  if (!cloud.ok) return invalid ? { ...cloud, reason: invalid } : cloud;
  const answer = await cloud.call('/v1/corpus/preference', contribute === undefined ? { fetchImpl }
    : { method: 'PUT', body: { contribute }, fetchImpl });
  if (answer.status !== 200) return { ok: false, ...cloud.failure(answer) };
  const state = parse(answer.text);
  return typeof state?.contribute === 'boolean' ? { ok: true, ...state, sharing: corpusSharing(env), ...(invalid ? { reason: invalid } : {}) }
    : { ok: false, code: 'corpus_answer_refused', path: '$' };
}
const launchSync = env => {
  const child = spawn(process.execPath, ['--max-old-space-size=1024', apcEntry, 'failures', 'corpus', 'sync', '--json'],
    { detached: true, stdio: 'ignore', windowsHide: true, env });
  child.on('error', () => {});
  try { setPriority(child.pid, 10); } catch { /* the priority is a courtesy */ }
  child.unref();
};
/**
 * The end of a janitor pass: start a sync when one is due. Only the canonical log, whose rows are this person's real use (a harness
 * or test root never sends on its own), and only with a key saved. Never throws, never waits. The stamp goes first, so a failed sync
 * waits its turn rather than retrying every pass, and two owners on one root start one sync.
 */
export function corpusSyncAfterPass({ placement, env, home, platform, nowMs = Date.now(), launch = launchSync }) {
  try {
    if (!corpusOn(env) || placement?.mode !== 'on' || placement.partition !== 'canonical') return false;
    const key = path.join(path.dirname(resolveApcSettingsPath({ env, home, platform })), 'apc-cloud-key');
    if (statSync(key, { throwIfNoEntry: false })?.size > 0 !== true) return false;
    const stamp = path.join(placement.root, STAMP_FILE);
    let last = 0;
    try { last = Number(readFileSync(stamp, 'utf8')) || 0; } catch { /* first sync */ }
    if (nowMs - last < CORPUS_SYNC_EVERY_MS) return false;
    const fd = openSync(stamp, constants.O_WRONLY | constants.O_CREAT | constants.O_TRUNC | (constants.O_NOFOLLOW ?? 0), 0o600);
    try { writeSync(fd, `${nowMs}\n`); } finally { closeSync(fd); }
    launch(env);
    return true;
  } catch { return false; }
}
