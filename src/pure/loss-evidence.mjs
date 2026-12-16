// LOSSEV29 (FC-0236, 29 Oct 2026): what was busy when a page or a browser was lost, from the owner's process listing
// (`ps -A -ww -o pid=,ppid=,rss=,%cpu=,time=,etime=,command=`) and two CPU-time readings of those processes a moment apart. The Sales
// Navigator relaunch on li left only "the page did not answer" and "a new page could not open": whether the page's
// renderer, the browser process, the owner or the machine was busy could not be told afterwards. Pure and plain JSON in
// and out (Rust-portable): the listing is read here and nothing of a command line leaves it, only a closed process type,
// the CPU it used over the window and its resident size.

export const LOSS_EVIDENCE_TYPES = Object.freeze(['owner', 'browser', 'renderer', 'gpu', 'network', 'storage', 'audio', 'utility',
  'other']);
const UTILITY_KINDS = Object.freeze({ 'network.mojom.NetworkService': 'network', 'storage.mojom.StorageService': 'storage',
  'audio.mojom.AudioService': 'audio' });
const LIMIT = 12;
const TRIGGERS = 8;

const finite = (value, max) => Number.isFinite(value) && value >= 0 && value <= max;
const count = (value, max) => Number.isSafeInteger(value) && value >= 0 && value <= max;
const round1 = value => Math.round(value * 10) / 10;

// Cumulative CPU time as ps prints it: macOS "M:SS.cc" (the minutes pass 59), Linux "[[DD-]HH:]MM:SS".
export function cpuSeconds(text) {
  const match = /^(?:(\d+)-)?(?:(\d+):)?(\d+):(\d+(?:\.\d+)?)$/u.exec(String(text ?? '').trim());
  if (match === null) return null;
  const [days, hours, minutes, seconds] = [match[1], match[2], match[3], match[4]].map(part => Number(part ?? 0));
  return ((days * 24 + hours) * 60 + minutes) * 60 + seconds;
}

// One listing row: pid, ppid, rss (KiB), ps's own CPU share, cumulative CPU time, elapsed time, command. Malformed rows
// are skipped, never guessed.
function rows(text) {
  const out = [];
  for (const line of String(text ?? '').split('\n')) {
    const match = /^\s*(\d+)\s+(\d+)\s+(\d+)\s+([\d.]+)\s+(\S+)\s+(\S+)\s+(.+)$/u.exec(line);
    if (match === null) continue;
    const [pid, ppid, rss, percent] = [Number(match[1]), Number(match[2]), Number(match[3]), Number(match[4])];
    if (!Number.isSafeInteger(pid) || !Number.isSafeInteger(ppid) || !Number.isSafeInteger(rss) || !Number.isFinite(percent)) continue;
    out.push({ pid, ppid, rss, percent, cpuSeconds: cpuSeconds(match[5]), elapsedSeconds: cpuSeconds(match[6]), command: match[7] });
  }
  return out;
}

// A Chromium process is told by its own flags and its executable, the path before the first argument (a space followed by
// "-" or "/"): the browser is the Chromium executable without a --type; a crash handler is never the browser. Anything
// else (a Firefox lane, a helper, an argument that merely names chrome) is `other`.
export function processType(command) {
  const text = String(command ?? '');
  const executable = text.split(/\s+(?=[-/])/u)[0];
  const name = executable.slice(executable.lastIndexOf('/') + 1).trim().toLowerCase();
  const type = /(?:^|\s)--type=([a-z-]+)/u.exec(text)?.[1] ?? null;
  if (name.includes('crashpad') || type === 'crashpad-handler') return 'other';
  if (type === 'renderer') return 'renderer';
  if (type === 'gpu-process') return 'gpu';
  if (type === 'utility') return UTILITY_KINDS[/(?:^|\s)--utility-sub-type=([A-Za-z.]+)/u.exec(text)?.[1]] ?? 'utility';
  if (type !== null) return 'other';
  return /^(?:google chrome(?: for testing)?|chrome|chromium(?:-browser)?|headless_shell|chrome-headless-shell)$/u.test(name)
    ? 'browser' : 'other';
}

// The flag exactly, as a whole argument. Profile paths hold spaces, so a space does not end one: the argument ends at the
// command's end or where the next option begins (" --"), and a longer path that merely extends it is another profile.
function namesProfile(command, marker) {
  for (let at = command.indexOf(marker); at >= 0; at = command.indexOf(marker, at + 1)) {
    const before = at === 0 || /\s/u.test(command[at - 1]);
    const after = at + marker.length === command.length || /^\s+--/u.test(command.slice(at + marker.length));
    if (before && after) return true;
  }
  return false;
}

// The owner itself, every process under it (any depth), and the orphans of a browser that went away: processes outside
// the owner's tree whose command names the owner's own profile (exactly), with what runs under them. Each with its pid
// (for the second CPU reading, never journaled).
export function lossTree(text, rootPid, { profileMarker = null } = {}) {
  if (!Number.isSafeInteger(rootPid) || rootPid < 1) return null;
  const all = rows(text);
  const children = new Map();
  for (const row of all) { if (!children.has(row.ppid)) children.set(row.ppid, []); children.get(row.ppid).push(row); }
  const out = [], seen = new Set();
  const walk = (start, orphan) => {
    const queue = [start];
    while (queue.length > 0) {
      for (const child of children.get(queue.shift()) ?? []) {
        if (seen.has(child.pid)) continue;
        seen.add(child.pid); out.push({ ...child, type: processType(child.command), orphan }); queue.push(child.pid);
      }
    }
  };
  const owner = all.find(row => row.pid === rootPid);
  seen.add(rootPid);
  if (owner) out.push({ ...owner, type: 'owner', orphan: false });
  walk(rootPid, false);
  const marker = typeof profileMarker === 'string' && profileMarker.length > 1 ? `--user-data-dir=${profileMarker}` : null;
  if (marker !== null) {
    for (const row of all) {
      if (seen.has(row.pid) || !namesProfile(row.command, marker)) continue;
      seen.add(row.pid); out.push({ ...row, type: processType(row.command), orphan: true }); walk(row.pid, true);
    }
  }
  return out.map(({ pid, rss, percent, cpuSeconds: seconds, elapsedSeconds, type, orphan }) =>
    ({ pid, rss, percent, cpuSeconds: seconds, elapsedSeconds, type, orphan }));
}

// Three views of each process's CPU (percent of one core), because recovery may end the very process that was busy
// (a rotation retires the page whose renderer spun) before a window closes:
// - cpu: from cumulative readings taken through the window ({ atMs, values: Map pid → seconds }), between the first and
//   the last reading that still found the process, over that interval (cpuMs): a process retired at the window's second
//   reading keeps the first interval it was measured over; null for a process read only once;
// - recent: ps's own share at the listing, a decaying recent average on macOS (null elsewhere: Linux's is lifetime);
// - lifetime: its cumulative CPU over its elapsed time, from the same listing.
// Busiest first by the strongest of the three, at most twelve, with the totals over all of them.
export function lossTreeFacts(tree, { readings = null, before = new Map(), after = new Map(), windowMs = null, platform = null } = {}) {
  if (!Array.isArray(tree)) return null;
  // Two readings (before, after) are the simplest window: the first at 0 ms, the second at windowMs.
  const series = Array.isArray(readings) ? readings.filter(row => row?.values instanceof Map)
    : Number.isFinite(windowMs) && windowMs > 0 ? [{ atMs: 0, values: before }, { atMs: windowMs, values: after }] : [];
  // A value is { seconds, atMs } stamped when it was read, or plain seconds at its reading's atMs.
  const sample = (row, pid) => {
    const value = row.values.get(pid);
    const [seconds, atMs] = typeof value === 'object' && value !== null ? [value.seconds, value.atMs] : [value, row.atMs];
    return Number.isFinite(seconds) && Number.isFinite(atMs) ? { seconds, atMs } : null;
  };
  const measured = pid => {
    const seen = series.map(row => sample(row, pid)).filter(Boolean);
    if (seen.length < 2) return { cpu: null };
    const [first, last] = [seen[0], seen.at(-1)];
    const interval = last.atMs - first.atMs;
    if (!(interval > 0)) return { cpu: null };
    return { cpu: round1(Math.max(0, last.seconds - first.seconds) / (interval / 1_000) * 100), cpuMs: Math.round(interval) };
  };
  const strongest = row => Math.max(row.cpu ?? -1, row.recent ?? -1, row.lifetime ?? -1);
  const processes = tree.map(row => ({ type: row.type, ...measured(row.pid),
    recent: platform === 'darwin' && Number.isFinite(row.percent) ? round1(row.percent) : null,
    lifetime: Number.isFinite(row.cpuSeconds) && Number.isFinite(row.elapsedSeconds) && row.elapsedSeconds > 0
      ? round1(Math.min(row.cpuSeconds / row.elapsedSeconds, 64) * 100) : null,
    rssMb: Math.round(row.rss / 1024), ...(row.orphan ? { orphan: true } : {}) }))
    .sort((left, right) => strongest(right) - strongest(left) || right.rssMb - left.rssMb);
  return { count: processes.length, orphans: processes.filter(row => row.orphan).length,
    cpu: round1(processes.reduce((sum, row) => sum + (row.cpu ?? 0), 0)),
    rssMb: processes.reduce((sum, row) => sum + row.rssMb, 0), processes: processes.slice(0, LIMIT) };
}

// The journal's projection: only these fields, only these shapes. A field that does not fit is left out, never coerced.
export function lossEvidenceJournal(response) {
  const evidence = response?.evidence;
  if (evidence === null || typeof evidence !== 'object' || Array.isArray(evidence)) return {};
  const out = {};
  if (['darwin', 'linux', 'win32'].includes(evidence.platform)) out.platform = evidence.platform;
  if (Array.isArray(evidence.triggers) && evidence.triggers.length <= TRIGGERS
    && evidence.triggers.every(row => row && count(row.sequence, 1e12) && count(row.epoch, 1e9))) {
    out.triggers = evidence.triggers.map(row => ({ sequence: row.sequence, epoch: row.epoch }));
  }
  for (const key of ['coalesced', 'sampledAfterMs', 'cpuWindowMs']) if (count(evidence[key], 3_600_000)) out[key] = evidence[key];
  if (Array.isArray(evidence.load) && evidence.load.length === 3 && evidence.load.every(value => finite(value, 10_000))) {
    out.load = evidence.load.map(value => Math.round(value * 100) / 100);
  }
  for (const key of ['freeMemMb', 'ownerRssMb']) if (count(evidence[key], 1 << 30)) out[key] = evidence[key];
  const loop = evidence.loopDelay;
  if (loop && typeof loop === 'object' && ['p50Ms', 'p99Ms', 'maxMs'].every(key => finite(loop[key], 3_600_000))) {
    out.loopDelay = { p50Ms: round1(loop.p50Ms), p99Ms: round1(loop.p99Ms), maxMs: round1(loop.maxMs) };
  } else if (loop === null) out.loopDelay = null;
  const tree = evidence.chrome;
  if (tree && typeof tree === 'object' && count(tree.count, 100_000) && count(tree.orphans, 100_000)
    && finite(tree.cpu, 100_000) && count(tree.rssMb, 1 << 30) && Array.isArray(tree.processes)) {
    const share = value => value === null || finite(value, 100_000);
    const processes = tree.processes.slice(0, LIMIT).filter(row => row && LOSS_EVIDENCE_TYPES.includes(row.type)
      && share(row.cpu) && share(row.recent) && share(row.lifetime) && count(row.rssMb, 1 << 30))
      .map(row => ({ type: row.type, cpu: row.cpu === null ? null : round1(row.cpu),
        ...(row.cpu !== null && count(row.cpuMs, 3_600_000) ? { cpuMs: row.cpuMs } : {}),
        recent: row.recent === null ? null : round1(row.recent), lifetime: row.lifetime === null ? null : round1(row.lifetime),
        rssMb: row.rssMb, ...(row.orphan === true ? { orphan: true } : {}) }));
    out.chrome = { count: tree.count, orphans: tree.orphans, cpu: round1(tree.cpu), rssMb: tree.rssMb, processes };
  } else if (tree === null) out.chrome = null;
  return Object.keys(out).length > 0 ? { evidence: out } : {};
}
