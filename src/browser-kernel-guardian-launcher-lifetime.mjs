// Data-only proof grading. This module cannot issue or consume an opaque
// receipt, grant authority, or establish a live executable/containment fact.
import { snapshotBrowserKernelExactRecord, snapshotBrowserKernelPlainData } from './browser-kernel-plain-snapshot.mjs';

const BINDINGS = Object.freeze({ instanceId: 'instanceId', leaseId: 'leaseId',
  launchRequestSha256: 'targetBindingSha256', planSha256: 'planSha256',
  jailerSha256: 'jailerSha256', firecrackerSha256: 'firecrackerSha256' });
const DESCRIPTORS = Object.freeze(['jailerIdentitySha256', 'firecrackerIdentitySha256', 'firecrackerStagingIdentitySha256']);
const SHA256 = /^[a-f0-9]{64}$/u;
const UUID = /^[a-f0-9]{8}-[a-f0-9]{4}-[1-8][a-f0-9]{3}-[89ab][a-f0-9]{3}-[a-f0-9]{12}$/u;
function fail(_code, message) {
  throw Object.assign(new Error(message), { code: 'browser_kernel_guardian_launcher_lifetime_invalid' });
}

export function checkedBrowserKernelGuardianLauncherLifetime(value, planValue) {
  if (arguments.length !== 2) fail(null, 'launcher lifetime grading has invalid arity');
  const options = { fail, code: 'browser_kernel_guardian_launcher_lifetime_invalid', field: 'Guardian launcher lifetime' };
  const plan = snapshotBrowserKernelPlainData(planValue, options);
  const evidence = snapshotBrowserKernelExactRecord(value, [
    'schema', ...Object.keys(BINDINGS), ...DESCRIPTORS, 'browserAuthority', 'proofGrade',
    'originalPid', 'originalSpawnObserved', 'originalCloseObserved', 'exitCode', 'signalCode',
    'liveJailerIdentityObserved',
  ], options);
  if (plan.schema !== 'apc-browser-kernel-firecracker-launch-plan.v3'
    || evidence.schema !== 'apc-browser-kernel-guardian-jailer-lifetime-evidence.v1'
    || evidence.proofGrade !== 'descriptor-dispatch-and-original-child-lifetime'
    || evidence.originalSpawnObserved !== true || evidence.originalCloseObserved !== true
    || evidence.exitCode !== 0 || evidence.signalCode !== null
    || evidence.liveJailerIdentityObserved !== false || evidence.browserAuthority !== false
    || !Number.isSafeInteger(evidence.originalPid) || evidence.originalPid < 2 || evidence.originalPid > 4_194_304
    || Object.entries(BINDINGS).some(([key, field]) => evidence[key] !== plan[field])
    || ['instanceId', 'leaseId'].some(key => typeof evidence[key] !== 'string' || !UUID.test(evidence[key]))
    || [...Object.keys(BINDINGS).slice(2), ...DESCRIPTORS]
      .some(key => typeof evidence[key] !== 'string' || !SHA256.test(evidence[key]))) {
    fail(null, 'launcher lifetime is malformed, detached, or wrongly graded');
  }
  return Object.freeze(evidence);
}
