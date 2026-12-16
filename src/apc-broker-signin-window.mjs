// Broker's narrow, human-operated window exception: an account's own profile
// shown headed to a person. Imported by the TUI controller (sign-in) and,
// since OAUTH16 part 2 (the owner, 16 Nov 2026), by the owner's identity
// hand-off (src/apc-identity-handoff.mjs) for exactly one case: the person
// acts on that account's own current page (a captcha or challenge) in the
// account's own profile. No other engine or agent path imports it, and no
// Chrome lane is ever launched headed through it.
import { randomUUID } from 'node:crypto';
import { spawnSync } from 'node:child_process';
import { camoufoxLauncher } from './browser-kernel-firefox-lane.mjs';
import { SHUTDOWN_SCHEMA, sha256, readCheckpoint, cookiesToRestore, checkpointText, withCarried, writePrivateFile } from './apc-identity-profile.mjs';

const fail = (code, message) => { throw Object.assign(new Error(message), { code }); };
// A browser's own profile argument names exactly this directory: the value after `-profile` (Firefox, Camoufox) or of
// `--user-data-dir=` (Chromium), ending where the argument ends. A shell, tail or rm that merely names the path, or a
// sibling such as `…/profile-old`, never matches. (Paths may hold spaces, so the value is matched in place, not split.)
export function usesProfile(commandLine, profileDir) {
  const line = `${commandLine ?? ''}`;
  for (const flag of [' -profile ', ' --profile ', ' --user-data-dir=']) {
    for (let at = line.indexOf(flag + profileDir); at !== -1; at = line.indexOf(flag + profileDir, at + 1)) {
      const end = at + flag.length + profileDir.length;
      if (end === line.length || /\s/u.test(line[end])) return true;
    }
  }
  return false;
}
// The browser processes running on exactly this profile directory (their own profile argument names it).
export function killProfileProcesses(profileDir, { list = () => spawnSync('ps', ['-axo', 'pid=,command='], { encoding: 'utf8' }).stdout ?? '',
  kill = pid => process.kill(pid, 'SIGKILL') } = {}) {
  if (typeof profileDir !== 'string' || profileDir.length < 8) return [];
  const killed = [];
  for (const line of `${list()}`.split('\n')) {
    const match = /^\s*(\d+)\s+(.*)$/u.exec(line);
    if (!match || Number(match[1]) === process.pid || !usesProfile(match[2], profileDir)) continue;
    try { kill(Number(match[1])); killed.push(Number(match[1])); } catch { /* already gone */ }
  }
  return killed;
}
const checked = reply => {
  if (reply?.ok !== true) fail(reply?.error?.code ?? 'identity_custody_failed', 'The account profile could not be handed over.');
  return reply;
};
const bounded = (work, ms) => {
  let timer;
  return Promise.race([work, new Promise((_, reject) => {
    timer = setTimeout(() => reject(Object.assign(new Error('The sign-in window did not answer.'),
      { code: 'broker_window_timeout' })), ms);
  })]).finally(() => clearTimeout(timer));
};

// How often an open sign-in window checkpoints its session (only when it changed).
export const WINDOW_CHECKPOINT_MS = 3_000;

export async function openBrokerSignInWindow({ request, identityId, url, onClosed = () => {},
  launcher = camoufoxLauncher, launchTimeoutMs = 65_000, closeTimeoutMs = 10_000, checkpointEveryMs = WINDOW_CHECKPOINT_MS }) {
  const target = new URL(url);
  if (target.protocol !== 'https:' || target.username || target.password) fail('identity_url_invalid', 'An HTTPS sign-in destination is required.');
  const custody = { identityId, leaseId: randomUUID(), holderPid: process.pid };
  let lease, context, stopping = null, closed = false, releasing = null, intentional = false;
  // PROVIDERKEEP1112 B1: the person usually ends this window with its own close button, right after approving the
  // sign-in. That close leaves no moment to checkpoint, so the window checkpoints its session while it is open (every
  // few seconds, when it changed); the next owner merges the newest checkpoint into the profile's store.
  let ticker = null, lastSha = null, ticking = false, carried = [];
  const checkpointNow = async reason => {
    if (closed || !context || !lease) return null;
    const cookies = await bounded(context.cookies(), closeTimeoutMs);
    const text = checkpointText(lease.spec.identity, withCarried(cookies, carried), reason);
    const sha = sha256(JSON.stringify(JSON.parse(text).cookies));
    if (sha !== lastSha) { writePrivateFile(lease.files.checkpointPath, text); lastSha = sha; }
    return text;
  };
  const stopTicker = () => { if (ticker !== null) { clearInterval(ticker); ticker = null; } };
  const release = () => releasing ??= request({ op: 'releaseProfile', ...custody, closed: true }, { timeoutMs: 30_000 })
    .then(checked).catch(error => { releasing = null; throw error; });
  const stoppedUnexpectedly = () => {
    closed = true;
    stopTicker();
    if (intentional) return;
    // No checkpoint of this very moment exists after a native window close or crash; the last running one (seconds old)
    // stands, and the next owner merges it into the profile's store (the store's own cookies win).
    void release().then(() => onClosed({ interrupted: true }), () => onClosed({ interrupted: true, custodyHeld: true }));
  };
  const close = () => {
    if (stopping) return stopping;
    stopping = (async () => {
      if (closed) { await release(); return { closed: true, interrupted: true }; }
      // A failed snapshot or close retains custody. Never announce completion
      // or let the engine reopen a profile whose writer might still be alive.
      stopTicker();
      const cookies = await bounded(context.cookies(), closeTimeoutMs);
      const text = checkpointText(lease.spec.identity, withCarried(cookies, carried), 'close');
      writePrivateFile(lease.files.checkpointPath, text);
      intentional = true;
      try { await bounded(context.close(), closeTimeoutMs); }
      catch (error) { intentional = false; throw error; }
      closed = true;
      writePrivateFile(lease.files.shutdownPath, `${JSON.stringify({ schema: SHUTDOWN_SCHEMA,
        state: 'clean', at: new Date().toISOString(), checkpoint: sha256(text) })}\n`);
      await release();
      return { closed: true, interrupted: false };
    })().catch(error => { stopping = null; throw error; });
    return stopping;
  };
  try {
    lease = checked(await request({ op: 'acquireProfile', ...custody }, { timeoutMs: 120_000 }));
    let abandoned = false;
    // The sole headed launch in this feature. The shared launch contract and
    // every engine launch remain headless; only this separate TUI helper opts in.
    const launching = Promise.resolve().then(() => launcher.launchPersistent({ ...lease.spec, headless: false }));
    launching.then(async late => {
      if (!abandoned) return;
      try { await late.close(); await release(); } catch { /* retain custody */ }
    }, () => { if (abandoned) void release().catch(() => {}); });
    try { context = await bounded(launching, launchTimeoutMs); }
    catch (error) {
      if (error.code === 'broker_window_timeout') { abandoned = true; throw error; }
      await release(); throw error;
    }
    context.on('close', stoppedUnexpectedly);
    let { cookies } = readCheckpoint(lease.files, lease.spec.identity);
    writePrivateFile(lease.files.shutdownPath, `${JSON.stringify({ schema: SHUTDOWN_SCHEMA,
      state: 'running', pid: process.pid, since: new Date().toISOString() })}\n`);
    // A restore the browser refuses never empties the last good checkpoint: what did not restore is carried in it.
    let native = null;
    if (cookies.length) { try { native = await bounded(context.cookies(), closeTimeoutMs); } catch { native = null; } }
    if (cookies.length && native === null) { carried = cookies; cookies = []; }
    else if (cookies.length) cookies = cookiesToRestore(cookies, native);
    if (cookies.length) { try { await bounded(context.addCookies(cookies), closeTimeoutMs); } catch { carried = cookies; } }
    await checkpointNow('window').catch(() => null);
    ticker = setInterval(() => {
      if (ticking) return;
      ticking = true;
      checkpointNow('window').catch(() => null).finally(() => { ticking = false; });
    }, checkpointEveryMs);
    ticker.unref?.();
    const page = context.pages().find(row => !row.isClosed()) ?? await context.newPage();
    await page.goto(target.href, { waitUntil: 'domcontentloaded', timeout: 45_000 });
    // Where the person is now: the window's newest open page (a popup they opened counts).
    const url = () => {
      if (closed) return null;
      try { const open = context.pages().filter(row => !row.isClosed()); return open.at(-1)?.url() ?? null; } catch { return null; }
    };
    return Object.freeze({ close, isClosed: () => closed, url,
      custody: Object.freeze({ leaseId: custody.leaseId, holderPid: custody.holderPid, profileDir: lease.spec?.userDataDir ?? null }) });
  } catch (error) {
    let cleanupHandle = null;
    if (context) {
      try { await close(); }
      catch {
        // OAUTH16 part 2: a window that will not close is ended by its profile (the one process using that
        // directory), then the profile goes back. Only a release that still fails leaves a handle, and it has no page.
        killProfileProcesses(lease?.spec?.userDataDir);
        closed = true; intentional = true; stopTicker();
        // Released only once no process runs on the profile any more; otherwise custody stays held (a private retry).
        const stillRunning = () => killProfileProcesses(lease?.spec?.userDataDir, { kill: () => {} }).length > 0;
        const retry = async () => { if (stillRunning()) fail('identity_close_failed', 'the window still runs on its profile'); return release(); };
        try { await retry(); }
        catch { cleanupHandle = Object.freeze({ close: retry, isClosed: () => true, url: () => null }); }
      }
    }
    // If acquisition itself failed/its answer was lost, do not guess that
    // ownership transferred. Reconcile with the same lease before releasing.
    if (!lease) await request({ op: 'releaseProfile', ...custody, closed: true }, { timeoutMs: 30_000 }).catch(() => {});
    const safe = Object.assign(new Error('The sign-in window could not complete. Check its status before trying again.'),
      { code: typeof error?.code === 'string' ? error.code : 'broker_window_failed' });
    // Private cleanup capability only: never a serialized reply or UI field.
    if (cleanupHandle) Object.defineProperty(safe, 'windowHandle', { value: cleanupHandle });
    throw safe;
  }
}
