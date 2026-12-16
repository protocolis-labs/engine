// LOSSEV29 (FC-0236, 29 Oct 2026): one snapshot of what was busy, taken when the owner records a page or browser loss
// or a recovery that failed: the machine's load and free memory, the owner's resident size and event-loop delay since the
// last snapshot, and the CPU every process under the owner (the owner too, and the orphans of a browser that went away)
// used over a short window (src/pure/loss-evidence.mjs reads the listing). Taken off the op's path: the loss is journaled
// first and recovery never waits for this.
// - Each snapshot names the rows that asked for it (triggers: their journal sequence and kernel epoch). A loss that comes
//   while one is being taken joins it (at most eight named, the rest counted), so no trigger goes unanswered.
// - It is bounded on its own clock: what has not come by the deadline is left out (chrome: null), a late answer is
//   ignored, and a listing still running is killed. A stuck `ps` can never hold the next snapshot.
// - CPU is measured through a window (cumulative readings every SAMPLE_MS for WINDOW_MS: macOS `ps -o time=`,
//   centiseconds; Linux /proc/<pid>/stat utime+stime), each process over the readings that still found it, and also read
//   at the listing (macOS's recent share; the lifetime share everywhere), because recovery may retire the busy process
//   before the window closes (src/pure/loss-evidence.mjs, lossTreeFacts).
import { execFile } from 'node:child_process';
import { readFile } from 'node:fs/promises';
import { freemem, loadavg } from 'node:os';
import { monitorEventLoopDelay, performance } from 'node:perf_hooks';
import { setTimeout as delay } from 'node:timers/promises';
import { cpuSeconds, lossTree, lossTreeFacts } from './pure/loss-evidence.mjs';

const WINDOW_MS = 500;
const SAMPLE_MS = 100;
const READINGS = 6; // the baseline and five more, whatever the clock does
const DEADLINE_MS = 3_500;
const TRIGGERS = 8;
const USER_HZ = 100; // Linux's clock ticks per second for /proc times (USER_HZ is 100 on every mainstream build)
const ms = nanoseconds => Math.round(nanoseconds / 1e5) / 10;
const loop = (() => {
  try { const histogram = monitorEventLoopDelay({ resolution: 20 }); histogram.enable(); return histogram; } catch { return null; }
})();
const pending = [];
let coalesced = 0;
let taking = false;

const listing = (run, args, timeoutMs) => new Promise((resolve, reject) => {
  try {
    run('ps', args, { timeout: timeoutMs, killSignal: 'SIGKILL', maxBuffer: 32 * 1048576, env: { ...process.env, LC_ALL: 'C' } },
      (error, stdout) => (error ? reject(error) : resolve(String(stdout))));
  } catch (error) { reject(error); }
});
// Cumulative CPU seconds per pid, each stamped when it was read (atMs on `clock`): on Linux every pid is its own
// /proc read, so one slow file never shifts another's time; on macOS one `ps` samples them all at once.
async function cpuNow(pids, { platform, run, read, clock }) {
  const out = new Map();
  if (pids.length === 0) return out;
  if (platform === 'linux') {
    await Promise.all(pids.map(async pid => {
      try {
        // "pid (comm) state ppid …": the name may hold spaces and parentheses, so fields count from its last ")".
        const stat = String(await read(`/proc/${pid}/stat`, 'utf8'));
        const fields = stat.slice(stat.lastIndexOf(')') + 2).split(' ');
        const ticks = Number(fields[11]) + Number(fields[12]);
        if (Number.isFinite(ticks)) out.set(pid, { seconds: ticks / USER_HZ, atMs: clock() });
      } catch { /* gone: no reading */ }
    }));
    return out;
  }
  const text = await listing(run, ['-o', 'pid=,time=', '-p', pids.join(',')], 1_500).catch(error => String(error?.stdout ?? ''));
  const atMs = clock();
  for (const line of text.split('\n')) {
    const match = /^\s*(\d+)\s+(\S+)\s*$/u.exec(line);
    const seconds = match ? cpuSeconds(match[2]) : null;
    if (match && seconds !== null) out.set(Number(match[1]), { seconds, atMs });
  }
  return out;
}

export function snapshotLoss({ journal, trigger = null, rootPid = process.pid, profileMarker = null, run = execFile, read = readFile,
  platform = process.platform, windowMs = WINDOW_MS, deadlineMs = DEADLINE_MS } = {}) {
  if (typeof journal !== 'function') return false;
  const askedAt = performance.now(); // monotonic: a wall-clock step never stretches or shrinks a window
  if (trigger && Number.isSafeInteger(trigger.sequence) && Number.isSafeInteger(trigger.epoch)) {
    if (pending.length < TRIGGERS) pending.push({ sequence: trigger.sequence, epoch: trigger.epoch }); else coalesced += 1;
  }
  if (taking) return 'joined';
  taking = true;
  const loopDelay = loop && loop.count > 0 ? { p50Ms: ms(loop.percentile(50)), p99Ms: ms(loop.percentile(99)), maxMs: ms(loop.max) } : null;
  loop?.reset();
  let finished = false, cpuWindowMs = null, sampledAfterMs = null;
  const finish = facts => {
    if (finished) return;
    finished = true;
    clearTimeout(timer);
    const triggers = pending.splice(0), extra = coalesced;
    coalesced = 0;
    taking = false;
    try {
      journal({ ok: true, evidence: { platform, triggers, ...(extra > 0 ? { coalesced: extra } : {}),
        ...(sampledAfterMs !== null ? { sampledAfterMs } : {}), ...(cpuWindowMs !== null ? { cpuWindowMs } : {}),
        load: loadavg(), freeMemMb: Math.round(freemem() / 1048576), ownerRssMb: Math.round(process.memoryUsage().rss / 1048576),
        loopDelay, chrome: facts } });
    } catch { /* evidence never fails what it describes */ }
  };
  const timer = setTimeout(() => finish(null), deadlineMs);
  timer.unref?.();
  if (platform === 'win32') { finish(null); return true; }
  (async () => {
    const text = await listing(run, ['-A', '-ww', '-o', 'pid=,ppid=,rss=,%cpu=,time=,etime=,command='], deadlineMs);
    if (finished) return;
    const tree = lossTree(text, rootPid, { profileMarker }) ?? [];
    const pids = tree.map(row => row.pid);
    // Readings every SAMPLE_MS through the window, so a process recovery retires mid-window keeps the interval it was
    // measured over (a page's renderer is often gone ~200 ms after the loss row). The window opens when the baseline
    // reading is in (a slow first reading never eats it); at most READINGS readings, on the monotonic clock.
    const clock = () => performance.now() - askedAt;
    const baseline = await cpuNow(pids, { platform, run, read, clock });
    if (finished) return;
    const opened = performance.now();
    sampledAfterMs = Math.max(0, Math.round(opened - askedAt));
    const readings = [{ values: baseline }];
    while (readings.length < READINGS && performance.now() - opened < windowMs) {
      await delay(Math.min(SAMPLE_MS, Math.max(1, windowMs - (performance.now() - opened))));
      if (finished) return;
      const values = await cpuNow(pids, { platform, run, read, clock });
      if (finished) return;
      readings.push({ values });
    }
    cpuWindowMs = Math.max(1, Math.round(performance.now() - opened));
    finish(lossTreeFacts(tree, { readings, platform }));
  })().catch(() => finish(null));
  return true;
}
