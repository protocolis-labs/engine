// Inert historical diagnostics only. This codec does not read native evidence,
// attest cleanup, grant authority, or turn a JSON clone into a source capability.
import { snapshotBrowserKernelExactRecord } from './browser-kernel-plain-snapshot.mjs';

const fail = () => { throw Object.assign(new Error('private owner close observation invalid'), {
  code: 'browser_kernel_private_owner_close_observation_invalid',
}); };
const options = { fail, code: 'browser_kernel_private_owner_close_observation_invalid', field: 'close observation' };
const LEGACY_FACTS = Object.freeze(['microvmProcessGone', 'jailerProcessGone', 'cgroupGone', 'controlVsockClosed',
  'proxyVsockClosed', 'networkNamespaceGone', 'jailGone', 'scratchDestroyed', 'profileDestroyed', 'guardianVsockClosed']);
const GUARDIAN_V3_FACTS = Object.freeze(['microvmProcessGone', 'jailerProcessGone', 'cgroupGone', 'controlVsockClosed',
  'proxyVsockClosed', 'networkNamespaceBindingReleased', 'namespaceHelpersReaped',
  'jailGone', 'scratchDestroyed', 'profileDestroyed', 'guardianVsockClosed']);
const DIGESTS = Object.freeze(['launchRequestSha256', 'planSha256', 'processTreeSha256']);

export function snapshotBrowserKernelPrivateOwnerCloseObservation(value) {
  if (arguments.length !== 1) fail();
  if (value === null || value === undefined) return null; // Legacy or unavailable diagnostics.
  const observation = snapshotBrowserKernelExactRecord(value,
    ['schema', 'observedAtMs', 'native', 'observationOnly', 'browserAuthority'], options);
  if (!['apc-browser-kernel-guardian-allocation-teardown-observation.v1',
    'apc-browser-kernel-guardian-allocation-teardown-observation.v2'].includes(observation.schema)
    || !Number.isSafeInteger(observation.observedAtMs) || observation.observedAtMs < 0
    || observation.observationOnly !== true || observation.browserAuthority !== false) fail();
  const facts = observation.schema === 'apc-browser-kernel-guardian-allocation-teardown-observation.v2'
    ? GUARDIAN_V3_FACTS : LEGACY_FACTS;
  const native = snapshotBrowserKernelExactRecord(observation.native,
    ['schema', 'targetId', ...DIGESTS, ...facts, 'targetLifecycle', 'openConnectionCount', 'candidateOnly', 'browserAuthority'], options);
  if (native.schema !== (observation.schema === 'apc-browser-kernel-guardian-allocation-teardown-observation.v2'
    ? 'apc-browser-kernel-guardian-target-teardown-evidence-source.v2'
    : 'apc-browser-kernel-guardian-target-teardown-evidence-source.v1')
    || typeof native.targetId !== 'string' || !/^[a-f0-9]{8}-[a-f0-9]{4}-[1-8][a-f0-9]{3}-[89ab][a-f0-9]{3}-[a-f0-9]{12}$/u.test(native.targetId)
    || DIGESTS.some(key => typeof native[key] !== 'string' || !/^[a-f0-9]{64}$/u.test(native[key]))
    || facts.some(key => native[key] !== true) || native.targetLifecycle !== 'closed'
    || native.openConnectionCount !== 0 || native.candidateOnly !== true || native.browserAuthority !== false) fail();
  // observedAtMs is deliberately not compared with the clock here: it records
  // an earlier fresh source read, not continuing native proof or live authority.
  return Object.freeze({ ...observation, native });
}
