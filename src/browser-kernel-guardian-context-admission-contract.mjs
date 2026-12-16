// Fixed inert wire data only. No digest, candidate or successful validation in
// this module creates context authority or establishes a private connection.
import { snapshotBrowserKernelExactRecord } from './browser-kernel-plain-snapshot.mjs';
import { validateBrowserKernelGuardianContainmentPhase } from './browser-kernel-guardian-containment-phase.mjs';

const CODE = 'browser_kernel_guardian_context_admission_invalid';
const SHA256 = /^[a-f0-9]{64}$/u;
const UUID = /^[a-f0-9]{8}-[a-f0-9]{4}-[1-8][a-f0-9]{3}-[89ab][a-f0-9]{3}-[a-f0-9]{12}$/u;
function fail() { throw Object.assign(new Error('Guardian context admission data is invalid'), { code: CODE }); }
const exact = (value, keys, field) => snapshotBrowserKernelExactRecord(value, keys, { fail, code: CODE, field });
const digest = value => { if (typeof value !== 'string' || !SHA256.test(value)) fail(); return value; };

export function validateBrowserKernelGuardianContextBinding(value) {
  if (arguments.length !== 1) fail();
  const binding = exact(value, ['leaseId', 'authority', 'principalBindingSha256',
    'custodyGenerationSha256', 'authorizationLeaseSha256'], 'Guardian lease binding');
  if (typeof binding.leaseId !== 'string' || !UUID.test(binding.leaseId)) fail();
  const authority = exact(binding.authority, ['policySha256', 'allowedOriginGraphSha256',
    'intentSha256', 'authorityLeaseSha256', 'journalAttemptSha256'], 'Guardian worker authority');
  Object.values(authority).forEach(digest);
  for (const key of ['principalBindingSha256', 'custodyGenerationSha256', 'authorizationLeaseSha256']) digest(binding[key]);
  return binding;
}

export function validateBrowserKernelGuardianContextOptions(value) {
  if (arguments.length !== 1) fail();
  const context = exact(value, ['environmentProfileSha256', 'sessionCapsuleRefSha256',
    'sessionRestorePermitSha256'], 'Guardian context options');
  digest(context.environmentProfileSha256);
  if (context.sessionCapsuleRefSha256 === null) {
    if (context.sessionRestorePermitSha256 !== null) fail();
  } else {
    digest(context.sessionCapsuleRefSha256);
    digest(context.sessionRestorePermitSha256);
  }
  return context;
}

export function validateBrowserKernelGuardianContextAdmissionCandidate(value) {
  if (arguments.length !== 1) fail();
  const candidate = exact(value, ['schema', 'stage', 'guardianPhase', 'binding', 'context',
    'deadlineAtMs'], 'Guardian context admission candidate');
  if (candidate.schema !== 'apc-browser-kernel-guardian-context-admission-candidate.v1'
    || !['bind', 'context_open', 'context_publish'].includes(candidate.stage)
    || !Number.isSafeInteger(candidate.deadlineAtMs) || candidate.deadlineAtMs < 1) fail();
  const phase = validateBrowserKernelGuardianContainmentPhase(candidate.guardianPhase);
  const binding = validateBrowserKernelGuardianContextBinding(candidate.binding);
  if (phase.phase !== 'root_observed_unbound' || phase.leaseId !== binding.leaseId) fail();
  if (candidate.stage === 'bind') {
    if (candidate.context !== null) fail();
  } else validateBrowserKernelGuardianContextOptions(candidate.context);
  return candidate;
}
