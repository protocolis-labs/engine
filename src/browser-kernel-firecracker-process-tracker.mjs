import { createHash } from 'node:crypto';
import { basename, join } from 'node:path';
import {
  lstat, readFile, readlink, rmdir, stat as fsStat, writeFile,
} from 'node:fs/promises';
import { canonicalJson } from './canonical-json.mjs';
import {
  isInstalledBrowserKernelGuardianFirecrackerTrustedPlan,
  readBrowserKernelFirecrackerTrustedPlan,
} from './browser-kernel-firecracker-native-transport.mjs';
import {
  createInstalledBrowserKernelGuardianFirecrackerPlanSource,
} from './browser-kernel-guardian-pinned-plan.mjs';
import { snapshotBrowserKernelPlainData } from './browser-kernel-plain-snapshot.mjs';
import { isBrowserKernelGuardianCgroupLeafHandoff } from './browser-kernel-guardian-cgroup-leaf.mjs';
import { types } from 'node:util';

const UUID = /^[a-f0-9]{8}-[a-f0-9]{4}-[1-8][a-f0-9]{3}-[89ab][a-f0-9]{3}-[a-f0-9]{12}$/u;
const SHA256 = /^[a-f0-9]{64}$/u;
const TOKEN = /^[a-z][a-z0-9_-]{0,63}$/u;
const DIGITS = /^[0-9]+$/u;
const TRACKERS = new WeakSet();
const GUARDIAN_PLAN_SOURCE = createInstalledBrowserKernelGuardianFirecrackerPlanSource();

export class BrowserKernelFirecrackerProcessTrackerError extends Error {
  constructor(code, message) {
    super(message);
    this.name = 'BrowserKernelFirecrackerProcessTrackerError';
    this.code = code;
  }
}

function fail(code, message) {
  throw new BrowserKernelFirecrackerProcessTrackerError(code, message);
}

function checkedPlan(value, guardian = false) {
  const guardianCapability = isInstalledBrowserKernelGuardianFirecrackerTrustedPlan(value);
  let planValue = value;
  if (guardianCapability) {
    try { planValue = readBrowserKernelFirecrackerTrustedPlan(value); } catch {
      fail('browser_kernel_firecracker_process_plan_invalid', 'guardian trusted-plan capability is detached');
    }
  }
  const plan = snapshotBrowserKernelPlainData(planValue, {
    fail, code: 'browser_kernel_firecracker_process_plan_invalid', field: 'process plan',
  });
  if (plan?.schema === 'apc-browser-kernel-firecracker-launch-plan.v3') {
    if (!guardianCapability || !guardian) {
      fail('browser_kernel_firecracker_process_plan_invalid',
        'guardian process plan requires its original trusted plan and owned-leaf tracker');
    }
    let expected;
    try {
      expected = GUARDIAN_PLAN_SOURCE.createPlan({
        instanceId: plan.instanceId,
        leaseId: plan.leaseId,
        targetBindingSha256: plan.targetBindingSha256,
      });
    } catch {
      fail('browser_kernel_firecracker_process_plan_invalid', 'guardian process plan cannot be rerendered');
    }
    if (canonicalJson(plan) !== canonicalJson(expected)) {
      fail('browser_kernel_firecracker_process_plan_invalid', 'guardian process plan is detached from its fixed rendering');
    }
    return plan;
  }
  if (guardian || !plan || plan.schema !== 'apc-browser-kernel-firecracker-launch-plan.v1'
    || !UUID.test(plan.instanceId ?? '') || plan.uid !== 65_532
    || typeof plan.jailRoot !== 'string' || typeof plan.firecrackerPath !== 'string'
    || !SHA256.test(plan.firecrackerSha256 ?? '')
    || !TOKEN.test(plan.cgroupParent ?? '')
    || !Number.isSafeInteger(plan.hostMemoryMaxBytes)
    || !Number.isSafeInteger(plan.hostPidsMax)) {
    fail('browser_kernel_firecracker_process_plan_invalid', 'process plan is invalid');
  }
  return plan;
}

function parsePid(bytes) {
  const text = bytes.toString('ascii');
  if (!DIGITS.test(text) || text.length > 10) {
    fail('browser_kernel_firecracker_process_pid_invalid', 'Firecracker PID file is invalid');
  }
  const pid = Number(text);
  if (!Number.isSafeInteger(pid) || pid < 2 || pid > 4_194_304) {
    fail('browser_kernel_firecracker_process_pid_invalid', 'Firecracker PID is outside its bound');
  }
  return pid;
}

async function defaultReadPid(path) {
  let stat;
  try { stat = await lstat(path); } catch (error) {
    if (error?.code === 'ENOENT') return null;
    fail('browser_kernel_firecracker_process_pid_unavailable', 'PID file cannot be inspected');
  }
  if (!stat.isFile() || stat.isSymbolicLink() || stat.nlink !== 1 || stat.uid !== 0
    || (stat.mode & 0o022) !== 0 || stat.size > 10) {
    fail('browser_kernel_firecracker_process_pid_unsafe', 'PID file identity is unsafe');
  }
  // Jailer creates the root-owned PID file before writing the child PID. The
  // fresh jail/cgroup and bounded resolve deadline already define this as a
  // pending launch state; parsing begins only after at least one byte exists.
  if (stat.size === 0) return null;
  const bytes = await readFile(path);
  try { return parsePid(bytes); } finally { bytes.fill(0); }
}

function parseStartTime(value) {
  const close = value.lastIndexOf(') ');
  if (close < 1) fail('browser_kernel_firecracker_process_identity_invalid', 'process stat is invalid');
  const fields = value.slice(close + 2).trim().split(/\s+/u);
  if (fields.length < 20 || !DIGITS.test(fields[19])) {
    fail('browser_kernel_firecracker_process_identity_invalid', 'process start time is invalid');
  }
  return fields[19];
}

function parseStatus(value, pid) {
  const uid = /^Uid:\s+([0-9]+)\s+([0-9]+)\s+([0-9]+)\s+([0-9]+)$/mu.exec(value);
  const nsPid = /^NSpid:\s+([0-9]+(?:\s+[0-9]+)*)$/mu.exec(value);
  if (!uid || !nsPid) {
    fail('browser_kernel_firecracker_process_identity_invalid', 'process namespace identity is absent');
  }
  const uids = uid.slice(1).map(Number);
  const nsPids = nsPid[1].trim().split(/\s+/u).map(Number);
  if (uids.some(item => !Number.isSafeInteger(item))
    || nsPids.some(item => !Number.isSafeInteger(item)) || nsPids[0] !== pid) {
    fail('browser_kernel_firecracker_process_identity_invalid', 'process namespace identity is invalid');
  }
  return Object.freeze({ uids, nsPids });
}

async function defaultInspect(pid, plan, expectedNetnsIdentity, originalLeafObservation = null) {
  const proc = `/proc/${pid}`;
  let procStat;
  try { procStat = await lstat(proc); } catch (error) {
    if (error?.code === 'ENOENT') return null;
    fail('browser_kernel_firecracker_process_identity_unavailable', 'process identity is unavailable');
  }
  if (!procStat.isDirectory()) {
    fail('browser_kernel_firecracker_process_identity_invalid', 'process identity is not a directory');
  }
  let executablePath;
  let executableStat;
  let statText;
  let statusText;
  let cgroupText;
  let networkNamespaceIdentity;
  let memoryMax;
  let pidsMax;
  try {
    [executablePath, executableStat, statText, statusText, cgroupText,
      networkNamespaceIdentity, memoryMax, pidsMax] = await Promise.all([
      readlink(`${proc}/exe`), fsStat(`${proc}/exe`), readFile(`${proc}/stat`, 'utf8'),
      readFile(`${proc}/status`, 'utf8'), readFile(`${proc}/cgroup`, 'utf8'),
      readlink(`${proc}/ns/net`),
      ...(plan.schema === 'apc-browser-kernel-firecracker-launch-plan.v3'
        ? [originalLeafObservation?.memoryMax, originalLeafObservation?.pidsMax]
        : [readFile(`${cgroupDirectory(plan)}/memory.max`, 'utf8'),
          readFile(`${cgroupDirectory(plan)}/pids.max`, 'utf8')]),
    ]);
  } catch (error) {
    if (error?.code === 'ENOENT') return null;
    fail('browser_kernel_firecracker_process_identity_unavailable', 'process evidence is unavailable');
  }
  const status = parseStatus(statusText, pid);
  const cgroups = cgroupText.trim().split('\n');
  const expectedCgroup = `0::/${plan.cgroupParent}/${plan.instanceId}`;
  return Object.freeze({
    pid,
    startTimeTicks: parseStartTime(statText),
    executablePath,
    executableDevice: String(executableStat.dev),
    executableInode: String(executableStat.ino),
    expectedCgroup,
    cgroupMatched: cgroups.includes(expectedCgroup),
    uidMatched: status.uids.every(uid => uid === plan.uid) && procStat.uid === plan.uid,
    namespacePidMatched: status.nsPids.at(-1) === 1,
    networkNamespaceMatched: networkNamespaceIdentity === expectedNetnsIdentity,
    networkNamespaceIdentity,
    limitsMatched: typeof memoryMax === 'string' && typeof pidsMax === 'string'
      && memoryMax.trim() === String(plan.hostMemoryMaxBytes)
      && pidsMax.trim() === String(plan.hostPidsMax),
  });
}

async function defaultExecutableSha256(pid) {
  let bytes;
  try { bytes = await readFile(`/proc/${pid}/exe`); } catch {
    fail('browser_kernel_firecracker_process_executable_unavailable', 'process executable is unavailable');
  }
  try { return createHash('sha256').update(bytes).digest('hex'); } finally { bytes.fill(0); }
}

function cgroupDirectory(plan) {
  return `/sys/fs/cgroup/${plan.cgroupParent}/${plan.instanceId}`;
}

async function defaultCgroupState(plan) {
  const path = cgroupDirectory(plan);
  let value;
  try { value = await readFile(`${path}/cgroup.events`, 'utf8'); } catch (error) {
    if (error?.code === 'ENOENT') return Object.freeze({ exists: false, populated: false });
    fail('browser_kernel_firecracker_process_cgroup_unavailable', 'cgroup state is unavailable');
  }
  const match = /^populated ([01])$/mu.exec(value);
  if (!match) fail('browser_kernel_firecracker_process_cgroup_invalid', 'cgroup state is invalid');
  return Object.freeze({ exists: true, populated: match[1] === '1' });
}

async function defaultKillCgroup(plan) {
  try { await writeFile(`${cgroupDirectory(plan)}/cgroup.kill`, '1', { encoding: 'ascii' }); } catch {
    fail('browser_kernel_firecracker_process_cgroup_kill_failed', 'cgroup kill failed');
  }
}

async function defaultRemoveCgroup(plan) {
  try { await rmdir(cgroupDirectory(plan)); } catch (error) {
    if (error?.code !== 'ENOENT') {
      fail('browser_kernel_firecracker_process_cgroup_cleanup_failed', 'cgroup removal failed');
    }
  }
}

function sameIdentity(left, right) {
  return Boolean(left && right && left.pid === right.pid
    && left.uidMatched === true && left.namespacePidMatched === true
    && left.cgroupMatched === true && left.networkNamespaceMatched === true
    && right.networkNamespaceMatched === true && left.limitsMatched === true
    && left.startTimeTicks === right.startTimeTicks
    && left.executablePath === right.executablePath
    && left.executableDevice === right.executableDevice
    && left.executableInode === right.executableInode
    && left.expectedCgroup === right.expectedCgroup
    && left.networkNamespaceIdentity === right.networkNamespaceIdentity);
}

function checkedResolvedIdentity(value, plan, executableDigest) {
  if (!value || value.uidMatched !== true || value.namespacePidMatched !== true
    || value.cgroupMatched !== true || value.networkNamespaceMatched !== true
    || value.limitsMatched !== true
    || value.expectedCgroup !== `0::/${plan.cgroupParent}/${plan.instanceId}`
    || executableDigest !== plan.firecrackerSha256) {
    fail('browser_kernel_firecracker_process_identity_invalid', 'Firecracker child identity is detached');
  }
  return Object.freeze({
    pid: value.pid,
    startTimeTicks: value.startTimeTicks,
    executablePath: value.executablePath,
    executableDevice: value.executableDevice,
    executableInode: value.executableInode,
    executableSha256: executableDigest,
    expectedCgroup: value.expectedCgroup,
    networkNamespaceMatched: true,
    networkNamespaceIdentity: value.networkNamespaceIdentity,
  });
}

function checkedLauncher(launcher) {
  if (!launcher || !Number.isSafeInteger(launcher.pid) || launcher.pid < 2
    || !Object.hasOwn(launcher, 'exitCode') || !Object.hasOwn(launcher, 'signalCode')) {
    fail('browser_kernel_firecracker_process_launcher_invalid', 'jailer launcher identity is invalid');
  }
  if (launcher.signalCode !== null || launcher.exitCode !== null && launcher.exitCode !== 0) {
    fail('browser_kernel_firecracker_process_launcher_failed', 'jailer launcher failed');
  }
  return launcher.exitCode === 0;
}

const defaultWait = () => new Promise(resolve => setTimeout(resolve, 20));

/** Bind, supervise and remove the actual Firecracker child created by `--new-pid-ns`. */
export function createBrowserKernelFirecrackerProcessTracker({
  readPid = defaultReadPid,
  inspect = defaultInspect,
  executableSha256 = defaultExecutableSha256,
  cgroupState = defaultCgroupState,
  killCgroup = defaultKillCgroup,
  removeCgroup = defaultRemoveCgroup,
  wait = defaultWait,
  clock = Date.now,
} = {}) {
  if ([readPid, inspect, executableSha256, cgroupState, killCgroup,
    removeCgroup, wait, clock].some(value => typeof value !== 'function')) {
    fail('browser_kernel_firecracker_process_configuration_invalid', 'process tracker ports are invalid');
  }

  async function settleCgroup(plan, deadlineAtMs, { requireOwnedProcess = false } = {}) {
    let killIssued = false;
    let firstObservation = true;
    while (true) {
      const state = await cgroupState(plan);
      if (!state.exists) {
        if (firstObservation && requireOwnedProcess) {
          fail(
            'browser_kernel_firecracker_process_detached',
            'the exact live process has no owned cgroup containment backstop',
          );
        }
        return true;
      }
      if (!state.populated) {
        await removeCgroup(plan);
        const after = await cgroupState(plan);
        if (!after.exists) return true;
        fail('browser_kernel_firecracker_process_cgroup_cleanup_failed', 'cgroup remains after removal');
      }
      if (!killIssued) {
        // cgroup.kill is the authority-safe signal path. A numeric PID can be
        // recycled after the final /proc inspection; the fresh per-instance
        // cgroup cannot retarget a host process through PID reuse.
        await killCgroup(plan);
        killIssued = true;
        // Always reobserve the cgroup once after the kill write, even when the
        // caller's bounded wait has elapsed. This permits immediate empty-state
        // removal without granting an additional wait window.
        firstObservation = false;
        continue;
      }
      firstObservation = false;
      if (clock() >= deadlineAtMs) {
        fail('browser_kernel_firecracker_process_teardown_timeout', 'Firecracker cgroup remains populated');
      }
      await wait();
    }
  }

  const tracker = Object.freeze({
    async prepare(planValue) {
      const plan = checkedPlan(planValue);
      const state = await cgroupState(plan);
      if (state.exists) {
        fail('browser_kernel_firecracker_process_cgroup_reused', 'Firecracker cgroup is not fresh');
      }
      return true;
    },

    async resolve(planValue, launcherValue, expectedNetnsIdentity, deadlineAtMs) {
      const plan = checkedPlan(planValue);
      if (typeof expectedNetnsIdentity !== 'string'
        || !/^net:\[[0-9]+\]$/u.test(expectedNetnsIdentity)) {
        fail('browser_kernel_firecracker_process_identity_invalid', 'expected netns identity is invalid');
      }
      let launcherExitedCleanly = checkedLauncher(launcherValue);
      let stableWrongExecutableObserved = false;
      const pidPath = join(plan.jailRoot, `${basename(plan.firecrackerPath)}.pid`);
      while (clock() < deadlineAtMs) {
        launcherExitedCleanly = checkedLauncher(launcherValue);
        const pid = await readPid(pidPath);
        if (pid !== null) {
          const first = await inspect(pid, plan, expectedNetnsIdentity);
          if (first) {
            const firstDigest = await executableSha256(pid, plan);
            const second = await inspect(pid, plan, expectedNetnsIdentity);
            const secondDigest = second ? await executableSha256(pid, plan) : null;
            if (sameIdentity(first, second)) {
              const expectedExecutable = firstDigest === plan.firecrackerSha256
                && secondDigest === plan.firecrackerSha256;
              if (expectedExecutable) {
                const candidate = checkedResolvedIdentity(second, plan, secondDigest);
                if (launcherExitedCleanly) return Object.freeze({ ...candidate, pidPath });
              } else {
                // The PID file can become visible before the new namespace's PID 1
                // has completed jailer -> Firecracker exec. A stable but unexpected
                // executable is therefore pending evidence until the bounded deadline.
                stableWrongExecutableObserved = true;
              }
            }
          }
        }
        await wait();
      }
      if (stableWrongExecutableObserved) {
        fail(
          'browser_kernel_firecracker_process_identity_invalid',
          'Firecracker child executable did not reach the pinned identity',
        );
      }
      fail(
        'browser_kernel_firecracker_process_unavailable',
        launcherExitedCleanly
          ? 'Firecracker child was not established'
          : 'jailer did not exit cleanly',
      );
    },

    async isAlive(identity, planValue) {
      return sameIdentity(
        await inspect(identity.pid, checkedPlan(planValue), identity.networkNamespaceIdentity),
        identity,
      );
    },

    async terminate(identity, planValue, deadlineAtMs, requestedSignal = 'SIGTERM') {
      const plan = checkedPlan(planValue);
      const current = await inspect(identity.pid, plan, identity.networkNamespaceIdentity);
      if (!sameIdentity(current, identity)) {
        fail('browser_kernel_firecracker_process_detached', 'process identity is detached');
      }
      if (!['SIGTERM', 'SIGKILL'].includes(requestedSignal)) {
        fail('browser_kernel_firecracker_process_signal_failed', 'process signal is unsupported');
      }
      // `requestedSignal` remains a bounded intent label for callers. The
      // implementation deliberately never calls process.kill(pid): only the
      // exact source-owned cgroup is signalled, which closes the PID-reuse gap.
      return settleCgroup(plan, deadlineAtMs, { requireOwnedProcess: true });
    },

    async emergency(planValue, expectedNetnsIdentity, deadlineAtMs) {
      const plan = checkedPlan(planValue);
      const netnsIdentityValid = typeof expectedNetnsIdentity === 'string'
        && /^net:\[[0-9]+\]$/u.test(expectedNetnsIdentity);
      if (netnsIdentityValid) {
        try {
          const pidPath = join(plan.jailRoot, `${basename(plan.firecrackerPath)}.pid`);
          const pid = await readPid(pidPath);
          if (pid !== null) {
            const first = await inspect(pid, plan, expectedNetnsIdentity);
            if (first) {
              const firstDigest = await executableSha256(pid, plan);
              const second = await inspect(pid, plan, expectedNetnsIdentity);
              const secondDigest = second ? await executableSha256(pid, plan) : null;
              if (sameIdentity(first, second)
                && firstDigest === plan.firecrackerSha256
                && secondDigest === plan.firecrackerSha256) {
                const identity = checkedResolvedIdentity(second, plan, secondDigest);
                await tracker.terminate(identity, planValue, deadlineAtMs, 'SIGKILL');
              }
            }
          }
        } catch {
          // PID-file and /proc evidence can only authorize an exact PID signal.
          // They cannot suppress the independent fresh-cgroup containment backstop.
        }
      }
      await settleCgroup(plan, deadlineAtMs);
      return true;
    },

    async abortLauncher(launcherValue, planValue, expectedNetnsIdentity, deadlineAtMs) {
      const plan = checkedPlan(planValue);
      const launcher = launcherValue;
      // A malformed or partially initialized ChildProcess is itself untrusted
      // evidence. It must not prevent cleanup of the already-owned instance
      // cgroup, so containment settlement precedes launcher-shape validation.
      await tracker.emergency(planValue, expectedNetnsIdentity, deadlineAtMs);
      if (!launcher || !Number.isSafeInteger(launcher.pid) || launcher.pid < 2
        || !Object.hasOwn(launcher, 'exitCode') || !Object.hasOwn(launcher, 'signalCode')) {
        fail('browser_kernel_firecracker_process_launcher_invalid', 'jailer launcher identity is invalid');
      }
      // Never signal a numeric PID, including through ChildProcess.kill(). The
      // launcher handle does not carry a kernel-enforced non-reuse identity;
      // the fresh per-instance cgroup is the sole authority-safe kill target.
      // Run that backstop first and unconditionally, so a launcher wait cannot
      // suppress containment cleanup by consuming the deadline or throwing.
      while (clock() < deadlineAtMs
        && launcher.exitCode === null && launcher.signalCode === null) await wait();
      const launcherRemainsAlive = launcher.exitCode === null && launcher.signalCode === null;
      if (launcherRemainsAlive) {
        fail('browser_kernel_firecracker_process_teardown_timeout', 'jailer launcher remains alive');
      }
      return true;
    },
  });
  TRACKERS.add(tracker);
  return tracker;
}

export function isBrowserKernelFirecrackerProcessTracker(value) {
  return Boolean(value && typeof value === 'object' && TRACKERS.has(value));
}

async function defaultReadProcessBirth(pid) {
  try { return parseStartTime(await readFile(`/proc/${pid}/stat`, 'utf8')); } catch (error) {
    if (error?.code === 'ENOENT' || error?.code === 'ESRCH') return null;
    fail('browser_kernel_firecracker_process_identity_unavailable', 'original process birth cannot be observed');
  }
}

/** Guardian-only read-only process evidence. The installed NativePort supplies
 * its private original-handoff lookup and no injected IO. This source factory
 * itself is not installed authority. It has no pathname cgroup operations and
 * cannot terminate anything; the original leaf owner and upstream-writer join
 * remain the only mutation route. Numeric PIDs are observations, never signals.
 */
export function createBrowserKernelGuardianFirecrackerProcessTracker(readOriginalLeaf, {
  readPid = defaultReadPid, readProcessBirth = defaultReadProcessBirth,
  inspect = defaultInspect, executableSha256 = defaultExecutableSha256,
  wait = defaultWait, clock = Date.now.bind(Date), ...unknown
} = {}) {
  if (Object.keys(unknown).length || [readOriginalLeaf, readPid, readProcessBirth,
    inspect, executableSha256, wait, clock].some(value => typeof value !== 'function' || types.isProxy(value))) {
    fail('browser_kernel_firecracker_process_configuration_invalid', 'Guardian tracker requires its owned leaf and read-only ports');
  }
  const entries = new WeakMap(), identities = new WeakMap();
  let lastNow = -1;
  function now() {
    const value = clock();
    if (!Number.isSafeInteger(value) || value < 0 || value < lastNow) {
      fail('browser_kernel_firecracker_process_identity_invalid', 'Guardian tracker clock regressed');
    }
    lastNow = value; return value;
  }
  function checkedDeadline(value) {
    const current = now();
    if (!Number.isSafeInteger(value) || value <= current || value > current + 90_000) {
      fail('browser_kernel_firecracker_process_teardown_timeout', 'Guardian process observation deadline is invalid');
    }
  }
  function original(planValue) {
    const plan = checkedPlan(planValue, true);
    const handoff = readOriginalLeaf(planValue);
    if (!isBrowserKernelGuardianCgroupLeafHandoff(handoff)
      || handoff.binding.instanceId !== plan.instanceId || handoff.binding.leaseId !== plan.leaseId
      || handoff.binding.planSha256 !== plan.planSha256
      || handoff.binding.launchRequestSha256 !== plan.targetBindingSha256) {
      fail('browser_kernel_firecracker_process_detached', 'Guardian tracker has no original plan-bound leaf handoff');
    }
    return { plan, handoff };
  }
  function retained(planValue) {
    const entry = entries.get(planValue);
    const current = original(planValue);
    if (!entry || !entry.prepared || entry.handoff !== current.handoff) {
      fail('browser_kernel_firecracker_process_detached', 'Guardian process preparation lost its original leaf');
    }
    return entry;
  }
  async function birth(pid) {
    if (!Number.isSafeInteger(pid) || pid < 2 || pid > 4_194_304) {
      fail('browser_kernel_firecracker_process_pid_invalid', 'Guardian process hint is invalid');
    }
    const value = await readProcessBirth(pid);
    if (value !== null && (typeof value !== 'string' || !/^[0-9]{1,20}$/u.test(value))) {
      fail('browser_kernel_firecracker_process_identity_invalid', 'Guardian process birth observation is invalid');
    }
    return value;
  }
  function remember(entry, pid, start) {
    if (start === null) return;
    const key = `${pid}:${start}`;
    if (!entry.seen.has(key) && entry.seen.size >= 32) {
      entry.unboundedBirthDebt = true;
      fail('browser_kernel_firecracker_process_detached', 'Guardian process birth census exceeded its bound');
    }
    entry.seen.set(key, Object.freeze({ pid, startTimeTicks: start }));
  }
  async function inspectOwned(entry, pid, expectedNetnsIdentity) {
    const before = await entry.handoff.inspectRuntime();
    const raw = await inspect(pid, entry.plan, expectedNetnsIdentity, before);
    const after = await entry.handoff.inspectRuntime();
    if (raw === null) return null;
    const value = snapshotBrowserKernelPlainData(raw, {
      fail, code: 'browser_kernel_firecracker_process_identity_invalid', field: 'Guardian process observation',
    });
    const member = observation => observation.processes.split('\n').includes(String(pid));
    return Object.freeze({ ...value,
      cgroupMatched: value.cgroupMatched === true && member(before) && member(after),
      limitsMatched: value.limitsMatched === true
        && before.memoryMax === `${entry.plan.hostMemoryMaxBytes}\n`
        && after.memoryMax === before.memoryMax
        && before.pidsMax === `${entry.plan.hostPidsMax}\n` && after.pidsMax === before.pidsMax,
    });
  }
  function sameBirthAndExecutable(left, right) {
    return Boolean(left && right && left.pid === right.pid
      && left.startTimeTicks === right.startTimeTicks
      && left.executablePath === right.executablePath
      && left.executableDevice === right.executableDevice
      && left.executableInode === right.executableInode);
  }
  const mutationRefused = async () => fail('browser_kernel_firecracker_process_owned_lifecycle_required',
    'Guardian termination belongs to its original leaf after upstream writer retirement');
  const tracker = Object.freeze({
    async prepare(planValue) {
      const { plan, handoff } = original(planValue);
      if (entries.has(planValue)) fail('browser_kernel_firecracker_process_cgroup_reused', 'Guardian process preparation is one-use');
      const entry = { plan, handoff, prepared: false, resolving: false,
        seen: new Map(), unboundedBirthDebt: false, gone: false,
        pidPath: join(plan.jailRoot, `${basename(plan.firecrackerPath)}.pid`) };
      entries.set(planValue, entry); // retain even a failed first observation
      const observed = await handoff.inspectRuntime();
      if (observed.populated || observed.processes !== '') {
        fail('browser_kernel_firecracker_process_detached', 'Guardian original precreated leaf is not empty');
      }
      entry.prepared = true; return true;
    },
    async resolve(planValue, launcher, expectedNetnsIdentity, deadlineAtMs) {
      const entry = retained(planValue); checkedDeadline(deadlineAtMs);
      if (entry.resolving || entry.gone || typeof expectedNetnsIdentity !== 'string'
        || !/^net:\[[0-9]+\]$/u.test(expectedNetnsIdentity)) {
        fail('browser_kernel_firecracker_process_identity_invalid', 'Guardian process resolution is detached or overlapping');
      }
      entry.resolving = true;
      try {
        while (now() < deadlineAtMs) {
          const exited = checkedLauncher(launcher);
          const pid = await readPid(entry.pidPath);
          if (pid !== null) {
            // Capture birth BEFORE leaf inspection can fail. Missing/replaced
            // containment cannot erase observation of an uncontained child.
            const firstBirth = await birth(pid); remember(entry, pid, firstBirth);
            if (firstBirth !== null) {
              const first = await inspectOwned(entry, pid, expectedNetnsIdentity);
              const firstDigest = first ? await executableSha256(pid, entry.plan) : null;
              const second = await inspectOwned(entry, pid, expectedNetnsIdentity);
              const secondDigest = second ? await executableSha256(pid, entry.plan) : null;
              const secondBirth = await birth(pid); remember(entry, pid, secondBirth);
              if (sameBirthAndExecutable(first, second) && firstBirth === secondBirth
                && first.startTimeTicks === firstBirth
                && firstDigest === entry.plan.firecrackerSha256 && secondDigest === firstDigest) {
                if (!sameIdentity(first, second) || first.cgroupMatched !== true || second.cgroupMatched !== true) {
                  fail('browser_kernel_firecracker_process_detached', 'pinned Guardian child is outside its original admitted containment');
                }
                const identity = checkedResolvedIdentity(second, entry.plan, secondDigest);
                if (exited) {
                  const result = Object.freeze({ ...identity, pidPath: entry.pidPath });
                  identities.set(result, entry); return result;
                }
              }
            }
          }
          await wait();
        }
        fail('browser_kernel_firecracker_process_unavailable', 'Guardian child was not independently established');
      } finally { entry.resolving = false; }
    },
    async isAlive(identity, planValue) {
      const entry = retained(planValue);
      if (identities.get(identity) !== entry) fail('browser_kernel_firecracker_process_detached', 'Guardian process identity has no original issuance');
      const current = await birth(identity.pid);
      if (current === null || current !== identity.startTimeTicks) return false;
      if (!sameIdentity(await inspectOwned(entry, identity.pid, identity.networkNamespaceIdentity), identity)) {
        fail('browser_kernel_firecracker_process_detached', 'original live Guardian process lost containment or executable identity');
      }
      return true;
    },
    async attestGone(planValue, deadlineAtMs) {
      const entry = retained(planValue); checkedDeadline(deadlineAtMs);
      if (entry.resolving || entry.unboundedBirthDebt) {
        fail('browser_kernel_firecracker_process_detached', 'Guardian process observation debt is not drained');
      }
      if (entry.gone) return true;
      // The caller already joined original Jailer close. Its original pidfile
      // must account for the child even when resolution was cancelled early.
      // Missing pidfile is unknown dispatch debt, never a successful absence.
      const pid = await readPid(entry.pidPath);
      if (pid === null) fail('browser_kernel_firecracker_process_detached', 'Guardian child PID publication is unaccounted for');
      if (![...entry.seen.values()].some(value => value.pid === pid)) {
        remember(entry, pid, await birth(pid));
      }
      while (true) {
        let alive = false;
        for (const value of entry.seen.values()) {
          if (await birth(value.pid) === value.startTimeTicks) alive = true;
        }
        if (!alive) { entry.gone = true; return true; }
        if (now() >= deadlineAtMs) fail('browser_kernel_firecracker_process_teardown_timeout', 'original Guardian process remains alive, possibly outside its leaf');
        await wait();
      }
    },
    terminate: mutationRefused, emergency: mutationRefused, abortLauncher: mutationRefused,
  });
  TRACKERS.add(tracker); return tracker;
}

export function browserKernelFirecrackerProcessTrackerVersion() {
  return 'b4-browser-kernel-firecracker-process-tracker-v1';
}
