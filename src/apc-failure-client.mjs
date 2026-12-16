// Synchronous, best-effort diagnostics used only while the client is exiting.
import { constants, lstatSync, openSync, fstatSync, readFileSync, opendirSync, closeSync, mkdirSync, writeSync, ftruncateSync, existsSync, realpathSync } from 'node:fs';
import path from 'node:path';
// HOSTEDSWITCH 10.17.6 / F2 (a reviewer 1 Dec): hosted, this client parses no settings file and reads none of the ON/OFF
// switches or the policy in the home folder: whether and where it logs comes from the start's environment, the record and
// the hosted table only. On a person's own machine nothing here changes.
import { isHosted as hostedNow, hostedSettings } from './apc-hosted.mjs';
import { homedir } from 'node:os';
import { createHash, randomBytes } from 'node:crypto';
import { clientPlacement, canonicalFailureRoot, failureRootPathAllowed, hasFailureHarnessMarker, knowledgeRootDecision } from './pure/failure-log-policy.mjs';
import { backupStatusSync } from './apc-failure-backup.mjs';
import { knowledgeFacts, openKnowledgeDirectory, physicalPath, physicallyInside } from './apc-knowledge-root.mjs';
const packageRoot = path.resolve(import.meta.dirname, '..');

// A test runner in this process (node --test without isolation, or a test file run directly with node) leaves
// NODE_TEST_CONTEXT unset. Writers that use the process's own environment treat it as a node test context; callers that
// pass their own env (fixtures) decide for themselves. Production processes never carry these flags or a *.test.* main.
export function testRunnerProcess(env, execution) {
  const argv = execution?.argv ?? process.argv, execArgv = execution?.execArgv ?? process.execArgv;
  return (execution !== undefined || env === process.env) && (execArgv.some(arg => arg === '--test' || arg.startsWith('--test-') || arg.startsWith('--experimental-test'))
    || /\.test\.[cm]?js$/u.test(argv[1] ?? ''));
}
const ops = new Set(["click","text","settings","session","taskContract","hello","ping","sessions","status","close","taskReport","recipe","replay","claim","release","firefoxRead","profile","challengeTools","challengeResolve","brokerAttach","brokerUnlock","clearCookies","brokerSignup","brokerCompleteSignup","brokerRemoveEntry","brokerPersonalRef","brokerPersonalFill","brokerTransferOpen","brokerTransferClose","brokerTransferRelease","brokerPrivateDiscover","brokerPrivateCopy","brokerPrivatePaste","brokerPrivateFill","brokerPrivateStore","brokerTransferComplete","brokerFill","brokerUpdateEntry","brokerUpdateField","brokerAudit","brokerByTitle","brokerConfirm","brokerOAuthSetup","brokerOAuthRef","sessionAuth","brokerMarkVerified","brokerHeadlessLogin","brokerLock","brokerList","brokerFind","brokerPasskey","handoff","brokerCreateEntry","brokerAddField","brokerSaveAddress","brokerProposeEntryTidy","identityStatus","identitySetup","identityRead","identityLogin","identityConnect","identityRespondChallenge","identityObserve","identityPage","identityNavigate","identityClose","identityForget","identityShutdown","navigate","observe","read","dismissConsent","settle","dispatch","localStorage","runFlow","eval","ariaRegion","frameworkState","journal","capability","artifacts","help","network","screenshot","image","responses","readData","download","upload","embeddedState","describe","scan","extract","find","document","refine","clickPhrase","primeOrigin","holdChallenge","check","fill","submit","press","back","forward","search","hover","scroll","verify","finish","dismiss","drag","waitFor","advance","readDocument"]);
const privateRead = file => {
  let fd;
  try {
    const st = lstatSync(file);
    if (!st.isFile() || st.isSymbolicLink() || st.nlink !== 1 || st.size > 65536 || process.getuid && st.uid !== process.getuid()
      || process.platform !== 'win32' && (st.mode & 0o777) !== 0o600) return null;
    fd = openSync(file, constants.O_RDONLY | (constants.O_NOFOLLOW ?? 0));
    const opened = fstatSync(fd);
    if (opened.ino !== st.ino || opened.dev !== st.dev || opened.nlink !== 1) return null;
    return readFileSync(fd, 'utf8');
  } catch { return null; } finally { if (fd !== undefined) try { closeSync(fd); } catch {} }
};
function checkedRoot(root, env, home) {
  if (!failureRootPathAllowed(root, { env, home, platform: process.platform })) return false;
  const relative = path.relative(packageRoot, root);
  if (!relative || relative !== '..' && !relative.startsWith(`..${path.sep}`) && !path.isAbsolute(relative)) return false;
  let ancestor = path.resolve(root);
  for (let n = 0; n < 64; n++) {
    try { if (ancestor === path.resolve(root) && lstatSync(ancestor).isSymbolicLink()) return false; } catch (e) { if (e.code !== 'ENOENT') return false; }
    try { lstatSync(path.join(ancestor, '.git')); return false; } catch (e) { if (e.code !== 'ENOENT') return false; }
    const next = path.dirname(ancestor); if (next === ancestor) break; ancestor = next;
  }
  let existing = path.resolve(root), tail = [];
  for (;;) { try { lstatSync(existing); break; } catch(e) { if(e.code !== 'ENOENT') return false; tail.unshift(path.basename(existing)); const parent=path.dirname(existing); if(parent===existing)return false; existing=parent; } }
  let physical;
  try { physical=path.join(realpathSync(existing),...tail); } catch { return false; }
  if(!failureRootPathAllowed(physical,{env,home,platform:process.platform}))return false;
  const packagePhysical=realpathSync(packageRoot),relativePhysical=path.relative(packagePhysical,physical);
  if(!relativePhysical || relativePhysical!=='..' && !relativePhysical.startsWith(`..${path.sep}`) && !path.isAbsolute(relativePhysical))return false;
  for(let n=0;n<64;n++){try{lstatSync(path.join(physical,'.git'));return false;}catch(e){if(e.code!=='ENOENT')return false;}const parent=path.dirname(physical);if(parent===physical)break;physical=parent;}
  return true;
}
export { checkedRoot as failureClientRootAllowed, privateRead as failureClientPrivateRead };
function offFile(file) {
  try { const stat = lstatSync(file); return stat.isFile() && !stat.isSymbolicLink() && (!process.getuid || stat.uid === process.getuid()); }
  catch { return false; }
}
function clientAdmission(root, canonical, date, bytes) {
  let maxMiB = 256;
  try {
    const policy = hostedNow() ? null : JSON.parse(privateRead(path.join(canonical, 'policy.json')) ?? 'null');
    // Only this policy field loosens the client's byte bound. Keep the small
    // exit-path module independent of the owner's async policy/domain reader.
    if (policy?.schema === 'apc-failure-policy.v1' && Number.isInteger(policy.maxMiB) && policy.maxMiB >= 16 && policy.maxMiB <= 4096) maxMiB = policy.maxMiB;
  } catch {}
  // Each admitted client has one record of at most 4 KiB. Account for every
  // seg-* name at that bound, without stat'ing or materializing the retained
  // directory. Reserve the prospective record too, so a full budget refuses.
  const maxSegments = Math.floor(maxMiB * 1048576 / 4096), todayPrefix = `seg-${date}-`, todayLastDigit = date.charCodeAt(7);
  if (bytes > 4096) return false;
  let total = 0, today = 0, dir;
  try {
    // Only ASCII prefixes are inspected. A one-byte filename decoding preserves
    // those bytes and avoids decoding the unused UTF-8 filename tails.
    dir = opendirSync(root, { bufferSize: 32, encoding: 'latin1' });
    for (let entry; (entry = dir.readSync()) !== null;) {
      const name = entry.name;
      if (!name.startsWith('seg-')) continue;
      total++;
      // Retained days normally differ here; avoid a full date-prefix walk for
      // those names while still checking the complete prefix for every match.
      if (name.charCodeAt(11) === todayLastDigit && name.startsWith(todayPrefix)) today++;
      if (today >= 2000 || total >= maxSegments) return false;
    }
    return true;
  } catch { return false; } // Unprovable accounting never admits another file.
  finally { if (dir) try { dir.closeSync(); } catch {} }
}
// execution describes the calling client, not the host that embeds it. Keep env
// raw for admission: resolving a relative state root before policy would erase a
// harness marker. Only filesystem lookups use the explicit child cwd.
export function appendClientFailure({ op, detail, ms, env = process.env, execution } = {}) {
  let fd;
  try {
    if (env.APC_FAILURE_LOG === 'off') return;
    const home = env.HOME || env.USERPROFILE || execution?.home || homedir(), platform = process.platform;
    const atCwd = file => execution?.cwd === undefined ? file : path.resolve(execution.cwd, file);
    // The per-OS place, always: a knowledge root moves the log, never the settings folder this finds.
    const userRoot = path.dirname(canonicalFailureRoot({ env, platform, home }));
    const legacy = existsSync(path.join(packageRoot, 'work'));
    const configRoot = env.APC_SETTINGS_ROOT ?? (platform === 'darwin' ? userRoot : platform === 'win32'
      ? path.join(env.APPDATA || path.join(home, 'AppData', 'Roaming'), 'apc')
      : path.join(env.XDG_CONFIG_HOME && path.isAbsolute(env.XDG_CONFIG_HOME) ? env.XDG_CONFIG_HOME : path.join(home, '.config'), 'apc'));
    let configured = null, knowledgeRoot = null;
    const hosted = hostedNow();
    try {
      const settings = hosted ? hostedSettings() : JSON.parse(privateRead(atCwd(path.join(configRoot, 'settings.json'))) ?? 'null');
      if (typeof settings?.engine?.stateRoot === 'string' && path.isAbsolute(settings.engine.stateRoot)) configured = settings.engine.stateRoot;
      if (typeof settings?.engine?.knowledgeRoot === 'string') knowledgeRoot = settings.engine.knowledgeRoot;
    } catch {}
    const defaultStateRoot = configured ?? (legacy ? path.join(packageRoot, 'work') : userRoot);
    const defaultSessionsRoot = path.join(legacy ? path.join(packageRoot, 'work') : defaultStateRoot, 'warm-sessions');
    const placed = { env, platform, home, defaultStateRoot, defaultSessionsRoot, nodeTest: testRunnerProcess(env, execution), knowledgeRoot,
      knowledgeFacts: knowledgeFacts({ env, home, cwd: execution?.cwd, knowledgeRoot, dir: env.APC_FAILURE_LOG_DIR }) };
    const knowledge = knowledgeRootDecision(placed);
    const canonical = canonicalFailureRoot({ env, platform, home, knowledgeRoot: knowledge.root });
    const input = { ...placed, controls: hosted ? { on: false, off: false } : { on: privateRead(path.join(canonical, 'ON')) !== null, off: offFile(path.join(canonical, 'OFF')) } };
    let marker = null, valid = false, rootChecks = false, runToken = null;
    if (hasFailureHarnessMarker(input)) {
      if (!env.EXP239_STATE_ROOT) return;
      const text = privateRead(atCwd(path.join(path.dirname(env.EXP239_STATE_ROOT), 'faillog.json')));
      if (text === null) return;
      try { marker = JSON.parse(text); } catch { return; }
      valid = marker?.schema === 'apc-failure-marker.v1' && Object.keys(marker).every(k => ['schema','dir','token'].includes(k)) && /^[0-9a-f]{16}$/u.test(marker.token ?? '');
      rootChecks = valid && checkedRoot(marker.dir, env, home);
      if (rootChecks) runToken = privateRead(path.join(marker.dir, 'run-token'));
    }
    const placement = clientPlacement({ ...input, marker, markerValid: valid, rootChecks, runToken, runTokenPrivate: runToken !== null,
      ...(input.knowledgeFacts && marker?.dir ? { knowledgeFacts: { ...input.knowledgeFacts, markerDir: physicalPath(marker.dir) ?? marker.dir, markerDirInside: physicallyInside(marker.dir, input.knowledgeFacts.root) } } : {}) });
    if (placement.mode !== 'on' || !checkedRoot(placement.root, env, home)) return;
    if (!hosted && offFile(path.join(placement.root, 'OFF'))) return;
    // A fallback inside a root that was refused (or that this run may not touch) is no fallback, as for the owner.
    if (knowledge.root === null && physicallyInside(placement.root, knowledge.requested)) return;
    if (knowledge.root !== null) openKnowledgeDirectory(knowledge.root, path.basename(canonical));
    const madeRoot = mkdirSync(placement.root, { recursive: true, mode: 0o700 });
    const st = lstatSync(placement.root);
    if (!st.isDirectory() || st.isSymbolicLink() || process.getuid && st.uid !== process.getuid() || platform !== 'win32' && (st.mode & 0o777) !== 0o700) return;
    // A canonical root this write created is excluded from backups once, at creation: never an OS call per failure.
    if (madeRoot !== undefined && placement.partition === 'canonical') backupStatusSync(canonical, true);
    const name = ops.has(op) ? op : 'unknown';
    const details = ['no_session','unreachable','no_answer.first','no_answer.resent','restart_timeout','not_json','not_object'];
    if (!details.includes(detail) && !(op === 'log' && detail === 'disabled.construct_failed')) return;
    const now = new Date(), date = now.toISOString().slice(0, 10).replaceAll('-', '');
    const nonce = randomBytes(4).toString('hex'), session8 = createHash('sha256').update(randomBytes(32)).digest('hex').slice(0, 8);
    const record = { schema: 'apc-failure.v1', kind: op === 'log' ? 'log' : 'client', id: `f1-${session8}-${process.pid.toString(36)}${nonce.slice(0, 6)}-0`,
      at: now.toISOString().replace(/\.\d{3}Z$/u, 'Z'), build: { source: 'package', version: '0.8.0' }, run: {} };
    if (placement.partition === 'canonical') record.run = { class: 'field' };
    else if (placement.partition === 'harness') record.run = { token: placement.token };
    record.cls = { id: op === 'log' ? 'log.disabled.construct_failed' : `${name}.client.${detail}` };
    if (op !== 'log') record.ms = Number.isFinite(ms) && ms >= 0 ? Math.round(ms) : 0;
    const bytes = Buffer.from(`${JSON.stringify(record)}\n`);
    if (!clientAdmission(placement.root, canonical, date, bytes.length)) return;
    for (let i = 0; i < 100; i++) {
      try { fd = openSync(path.join(placement.root, `seg-${date}-${session8}-${process.pid}-${nonce}-${i}.jsonl`), constants.O_WRONLY | constants.O_CREAT | constants.O_EXCL | (constants.O_NOFOLLOW ?? 0), 0o600); break; }
      catch (e) { if (e.code !== 'EEXIST') return; }
    }
    if (fd === undefined || fstatSync(fd).nlink !== 1) return;
    let offset = 0;
    try {
      for (let attempt = 0; offset < bytes.length && attempt < 64; attempt++) {
        const n = writeSync(fd, bytes, offset, bytes.length - offset, offset);
        if (!Number.isInteger(n) || n <= 0 || n > bytes.length - offset) break;
        offset += n;
      }
    } catch { /* Retain no partial record; mark the lost client reply below. */ }
    if (offset !== bytes.length) {
      ftruncateSync(fd, 0);
      delete record.ms; record.kind = 'log'; record.cls = { id: 'log.dropped' }; record.n = 1;
      const marker = Buffer.from(`${JSON.stringify(record)}\n`); let marked = 0;
      try {
        // At most one call per byte, so legal one-byte writes still record loss.
        for (let attempt = 0; marked < marker.length && attempt < marker.length; attempt++) {
          const n = writeSync(fd, marker, marked, marker.length - marked, marked);
          if (!Number.isInteger(n) || n <= 0 || n > marker.length - marked) break;
          marked += n;
        }
      } catch {}
      ftruncateSync(fd, marked === marker.length ? marked : 0);
    }
  } catch { /* Logging never changes the client's error or exit code. */ }
  finally { if (fd !== undefined) try { closeSync(fd); } catch {} }
}
