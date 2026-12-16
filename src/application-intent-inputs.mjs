import { createHash } from 'node:crypto';
import { canonicalJson } from './canonical-json.mjs';
import { requireExperimentalTaskPlanning } from './experimental-task-planning.mjs';

const hash = value => createHash('sha256').update(value).digest('hex');
const digest = value => hash(canonicalJson(value));
const own = (value, key) => Object.hasOwn(value, key);
const clone = value => JSON.parse(canonicalJson(value));
const plain = value => value !== null && typeof value === 'object' && !Array.isArray(value)
  && [Object.prototype, null].includes(Object.getPrototypeOf(value));
const exactKeys = (value, keys) => plain(value)
  && canonicalJson(Object.keys(value).sort()) === canonicalJson([...keys].sort());

export const applicationIntentInputMode = 'source-public-input-copy.v1';

export class ApplicationIntentInputError extends Error {
  constructor(code) { super(code); this.name = 'ApplicationIntentInputError'; this.code = code; }
}
const fail = code => { throw new ApplicationIntentInputError(code); };

function normalizeIntent(intent) {
  if (typeof intent !== 'string' || !intent.trim() || Buffer.byteLength(intent) > 2_048) {
    fail('app_intent_input_invalid');
  }
  return intent.trim();
}

function candidatesFor({ candidates, operations, arguments: supplied = {} }) {
  if (!Array.isArray(candidates) || candidates.length > 64 || !Array.isArray(operations) || !plain(supplied)) {
    fail('app_intent_input_candidates_invalid');
  }
  const result = candidates.filter(candidate => {
    if (own(supplied, candidate.argumentName)) return false;
    const operation = operations.find(item => item.id === candidate.operationId);
    // The downstream argument map is name-keyed. A function-local parameter
    // cannot silently supply a same-spelled parameter in another operation.
    const consumers = operations.filter(item => item.parameterNames?.includes(candidate.argumentName)
      || item.urlBindings?.some(binding => binding.argumentName === candidate.argumentName));
    return operation?.method === 'GET' && operation.effectClass === 'read'
      && consumers.length === 1 && consumers[0].id === operation.id;
  });
  const ids = new Set();
  for (const candidate of result) {
    const operation = operations.find(item => item.id === candidate.operationId);
    const queryBinding = candidate.queryBinding;
    const formUrlBinding = queryBinding?.kind === 'url-search-param-value'
      && queryBinding.encoding === 'form-url-encoded' && typeof queryBinding.queryKey === 'string';
    const uriComponentBinding = queryBinding?.kind === 'uri-component-argument'
      && queryBinding.encoding === 'uri-component';
    const bindingMatchesOperation = (operation?.urlBindings ?? []).some(binding => (
      binding?.argumentName === candidate.argumentName
      && binding.kind === queryBinding?.kind
      && binding.placeholder === queryBinding?.placeholder
      && binding.encoding === queryBinding?.encoding
      && (formUrlBinding ? binding.queryKey === queryBinding.queryKey : true)
    ));
    if (candidate.schema !== 'apc-application-input-candidate.v1'
      || typeof candidate.candidateId !== 'string' || ids.has(candidate.candidateId)
      || typeof candidate.inputLabel !== 'string' || !candidate.inputLabel.trim()
      || Buffer.byteLength(candidate.inputLabel) > 512
      || typeof candidate.argumentName !== 'string'
      || ['__proto__', 'prototype', 'constructor'].includes(candidate.argumentName)
      || !['identity', 'trim'].includes(candidate.transform) || candidate.candidateOnly !== true
      || candidate.dispatchAuthority !== false
      || typeof queryBinding?.placeholder !== 'string' || !(formUrlBinding || uriComponentBinding)
      || !operation.parameterNames?.includes(candidate.argumentName)
      || !bindingMatchesOperation
      || !/^[a-f0-9]{64}$/u.test(candidate.evidence?.entry?.bodySha256 ?? '')
      || !/^[a-f0-9]{64}$/u.test(candidate.evidence?.source?.bodySha256 ?? '')) {
      fail('app_intent_input_candidate_unclosed');
    }
    ids.add(candidate.candidateId);
  }
  return result.sort((a, b) => a.candidateId.localeCompare(b.candidateId));
}

// Only a compact, untrusted description reaches the proposer. Routes, source
// text, response bodies, authority and the evaluator's ground truth do not.
export function createApplicationIntentInputPacket({ intent, candidates, operations, arguments: supplied = {} }) {
  const selected = candidatesFor({ candidates, operations, arguments: supplied });
  const core = {
    schema: 'apc-application-intent-input-packet.v1',
    instruction: normalizeIntent(intent),
    candidates: selected.map(candidate => ({
      candidateId: candidate.candidateId,
      label: candidate.inputLabel,
      evidenceSha256: digest(candidate),
    })),
  };
  return { ...core, packetSha256: digest(core) };
}

function checkProposal(proposal, packet, candidates) {
  if (!exactKeys(proposal, ['packetSha256', 'bindings']) || proposal.packetSha256 !== packet.packetSha256
    || !Array.isArray(proposal.bindings) || proposal.bindings.length > packet.candidates.length) {
    fail('app_intent_input_proposal_invalid');
  }
  if (proposal.bindings.filter(binding => binding?.copiedText === packet.instruction).length > 1) {
    fail('app_intent_input_copy_unclosed');
  }
  const used = new Set();
  return proposal.bindings.map(binding => {
    if (!exactKeys(binding, ['candidateId', 'copiedText']) || typeof binding.copiedText !== 'string'
      || !binding.copiedText.trim() || Buffer.byteLength(binding.copiedText) > 1_024) {
      fail('app_intent_input_binding_invalid');
    }
    const candidate = candidates.find(item => item.candidateId === binding.candidateId);
    const start = packet.instruction.indexOf(binding.copiedText);
    if (!candidate || used.has(candidate.argumentName) || start < 0
      || packet.instruction.indexOf(binding.copiedText, start + 1) !== -1) {
      fail('app_intent_input_copy_unclosed');
    }
    used.add(candidate.argumentName);
    return {
      candidateId: candidate.candidateId, operationId: candidate.operationId,
      argumentName: candidate.argumentName, candidateSha256: digest(candidate),
      start, end: start + binding.copiedText.length, transform: candidate.transform,
      spanUnit: 'utf16-code-unit',
    };
  });
}

// Deterministic packet and response validation used by the quarantined
// proposer. This helper never invokes a proposer or chooses task semantics.
export function prepareApplicationIntentInputProposal({
  intent, candidates, operations, arguments: supplied = {}, artifactSetSha256,
} = {}) {
  const selected = candidatesFor({ candidates, operations, arguments: supplied });
  const packet = createApplicationIntentInputPacket({
    intent, candidates: selected, operations, arguments: supplied,
  });
  return {
    packet,
    candidates: selected,
    base: {
      schema: 'apc-application-intent-input-binding.v1',
      mode: applicationIntentInputMode,
      packetSha256: packet.packetSha256, intentSha256: hash(packet.instruction),
      argumentsSha256: digest(supplied), artifactSetSha256,
      candidates: selected, bindings: [],
      proposerCalls: 0, semanticGoalVerified: false, dispatchAuthority: false,
    },
  };
}

export function admitApplicationIntentInputProposal({ proposal, packet, candidates } = {}) {
  return checkProposal(proposal, packet, candidates);
}

// This is an intent interpretation, not a semantic verifier, origin grant or
// execution permit. The existing fresh read authority machinery remains causal.
export async function proposeApplicationIntentInputs(value = {}, options = undefined) {
  requireExperimentalTaskPlanning(options?.experimentalTaskPlanning);
  const {
    intent, candidates, operations, arguments: supplied = {}, artifactSetSha256,
    proposer = null,
  } = value;
  const { proposeApplicationIntentInputs: propose } = await import(
    './experimental/task-planning/application-intent-inputs.mjs'
  );
  return propose({ intent, candidates, operations, arguments: supplied, artifactSetSha256, proposer }, options);
}

// Warm admission uses a verified signed planning product and freshly validated
// exact source bytes. Replaying recorded span transforms does not call a model.
export function materializeApplicationIntentInputs({ binding, intent, operations, arguments: supplied = {}, artifactSetSha256 }) {
  if (!binding || binding.status !== 'admitted_interpretation') return { ...supplied };
  const instruction = normalizeIntent(intent);
  if (binding.schema !== 'apc-application-intent-input-binding.v1'
    || binding.mode !== applicationIntentInputMode
    || binding.intentSha256 !== hash(instruction) || binding.argumentsSha256 !== digest(supplied)
    || binding.artifactSetSha256 !== artifactSetSha256
    || binding.semanticGoalVerified !== false || binding.dispatchAuthority !== false
    || !Array.isArray(binding.bindings) || !binding.bindings.length) fail('app_intent_input_reuse_drift');
  const selected = candidatesFor({ candidates: binding.candidates, operations, arguments: supplied });
  const packet = createApplicationIntentInputPacket({ intent, candidates: selected, operations, arguments: supplied });
  if (binding.packetSha256 !== packet.packetSha256) fail('app_intent_input_reuse_drift');
  const proposal = { packetSha256: packet.packetSha256, bindings: binding.bindings.map(item => {
    if (!Number.isSafeInteger(item.start) || !Number.isSafeInteger(item.end)
      || item.start < 0 || item.end <= item.start || item.end > instruction.length) fail('app_intent_input_span_invalid');
    return { candidateId: item.candidateId, copiedText: instruction.slice(item.start, item.end) };
  }) };
  const rechecked = checkProposal(proposal, packet, selected);
  if (canonicalJson(rechecked) !== canonicalJson(binding.bindings)
    || digest(proposal) !== binding.proposalSha256) fail('app_intent_input_reuse_drift');
  const result = { ...supplied };
  for (const item of rechecked) {
    const copied = instruction.slice(item.start, item.end);
    result[item.argumentName] = item.transform === 'trim' ? copied.trim() : copied;
  }
  return result;
}
