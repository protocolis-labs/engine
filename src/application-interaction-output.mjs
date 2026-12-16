import { createHash } from 'node:crypto';

import { canonicalJson } from './canonical-json.mjs';
import { requireExperimentalTaskPlanning } from './experimental-task-planning.mjs';

const SHA256 = /^[a-f0-9]{64}$/u;
const MAX_OUTPUTS = 16;
const MAX_ID_BYTES = 256;
const MAX_LABEL_BYTES = 512;
// JSON escaping may expand each source-context byte to six bytes. Include
// the fixed display-pattern framing without rejecting an otherwise valid plan.
const MAX_DISPLAY_PATTERN_BYTES = (MAX_LABEL_BYTES + MAX_ID_BYTES) * 6 + 256;
const MAX_VALUE_BYTES = 4096;
const MAX_INTENT_BYTES = 2048;
const RESERVED_BODY_KEYS = new Set(['__proto__', 'constructor', 'prototype']);
const DATA_ATTRIBUTE = /^data-[a-z][a-z0-9]*(?:-[a-z0-9]+)*$/u;

const hash = value => createHash('sha256').update(value).digest('hex');
const digest = value => hash(canonicalJson(value));
const clone = value => JSON.parse(canonicalJson(value));
const plain = value => value !== null && typeof value === 'object' && !Array.isArray(value)
  && [Object.prototype, null].includes(Object.getPrototypeOf(value));
const exact = (value, keys) => plain(value)
  && canonicalJson(Object.keys(value).sort()) === canonicalJson([...keys].sort());
const own = (value, key) => Object.hasOwn(value, key);

export class ApplicationInteractionOutputError extends Error {
  constructor(code) {
    super(code);
    this.name = 'ApplicationInteractionOutputError';
    this.code = code;
  }
}

const fail = code => { throw new ApplicationInteractionOutputError(code); };

function bounded(value, code, maximum = MAX_ID_BYTES, { nullable = false } = {}) {
  if (nullable && value === null) return null;
  if (typeof value !== 'string' || !value || Buffer.byteLength(value, 'utf8') > maximum) fail(code);
  return value;
}

function checkedIntent(value) {
  if (typeof value !== 'string' || !value.trim() || Buffer.byteLength(value, 'utf8') > MAX_INTENT_BYTES) {
    fail('application_interaction_output_intent_invalid');
  }
  return value.trim();
}

function checkedDigest(value, code) {
  if (!SHA256.test(value ?? '')) fail(code);
  return value;
}

// DOM target identity remains typed all the way into the signed plan. In
// particular, an attribute-presence selector is never flattened into an ID.
function checkedTarget(value, code) {
  if (!plain(value)) fail(code);
  if (exact(value, ['id', 'kind']) && value.kind === 'element_id') {
    return { kind: 'element_id', id: bounded(value.id, code) };
  }
  if (exact(value, ['kind', 'selector']) && value.kind === 'document_query_selector') {
    const selector = bounded(value.selector, code);
    if (!/^\[([^\]\s]+)\]$/u.test(selector) || !DATA_ATTRIBUTE.test(selector.slice(1, -1))) fail(code);
    return { kind: 'document_query_selector', selector };
  }
  fail(code);
}

const targetKey = target => canonicalJson(target);

function checkedTargetHint(value, target, code) {
  if (!exact(value, ['kind', 'qualification', 'value'])
    || value.qualification !== 'untrusted_implementation_identifier_not_visible_label') fail(code);
  const expected = target.kind === 'element_id'
    ? { kind: 'element_id', value: target.id }
    : { kind: 'attribute_presence_selector', value: target.selector };
  if (value.kind !== expected.kind || value.value !== expected.value) fail(code);
  return clone(value);
}

function exactFlow(flow) {
  if (!plain(flow) || flow.schema !== 'apc-application-interaction-request-flow.v1'
    || !SHA256.test(flow.flowDigest ?? '') || !SHA256.test(flow.sourceSha256 ?? '')
    || flow.candidateOnly !== true || flow.dispatchAuthority !== false || flow.applicationTruthProved !== false
    || !plain(flow.trigger) || flow.trigger.event !== 'click'
    || !Array.isArray(flow.renderedOutputs) || flow.renderedOutputs.length < 1 || flow.renderedOutputs.length > MAX_OUTPUTS) {
    fail('application_interaction_output_flow_invalid');
  }
  const { flowDigest, ...core } = flow;
  if (digest(core) !== flowDigest) fail('application_interaction_output_flow_digest_invalid');
  checkedTarget(flow.trigger.control, 'application_interaction_output_flow_invalid');
  const seenTargets = new Set();
  const outputs = flow.renderedOutputs.map(item => {
    if (!plain(item)
      || !exact(item.expression, ['bodyKey', 'kind']) || item.expression.kind !== 'body_property') {
      fail('application_interaction_output_flow_invalid');
    }
    const target = checkedTarget(item.target, 'application_interaction_output_target_invalid');
    const bodyKey = bounded(item.expression.bodyKey, 'application_interaction_output_body_key_invalid');
    if (seenTargets.has(targetKey(target)) || RESERVED_BODY_KEYS.has(bodyKey)) fail('application_interaction_output_flow_invalid');
    seenTargets.add(targetKey(target));
    return { target, expression: { kind: 'body_property', bodyKey } };
  });
  return { flowDigest, sourceSha256: flow.sourceSha256, outputs };
}

function exactPresentation(presentation, flow) {
  if (!plain(presentation) || presentation.schema !== 'apc-application-interaction-presentation.v1'
    || !SHA256.test(presentation.presentationDigest ?? '') || presentation.candidateOnly !== true
    || presentation.dispatchAuthority !== false || presentation.applicationTruthProved !== false
    || !exact(presentation.entry, ['anchors', 'bodySha256', 'documentDigest', 'url'])
    || presentation.entry.bodySha256 !== presentation.entry.documentDigest || !SHA256.test(presentation.entry.bodySha256)
    || typeof presentation.entry.url !== 'string' || !Array.isArray(presentation.outputPresentations)) {
    fail('application_interaction_output_presentation_invalid');
  }
  let entry;
  try {
    entry = new URL(presentation.entry.url);
  } catch {
    fail('application_interaction_output_presentation_invalid');
  }
  if (entry.protocol !== 'https:' || entry.username || entry.password || entry.hash) {
    fail('application_interaction_output_presentation_invalid');
  }
  const { presentationDigest, ...core } = presentation;
  if (digest(core) !== presentationDigest) fail('application_interaction_output_presentation_digest_invalid');
  if (presentation.outputPresentations.length !== flow.outputs.length) fail('application_interaction_output_presentation_join_invalid');
  const byTarget = new Map();
  for (const item of presentation.outputPresentations) {
    if (!plain(item) || !(item.label === null || typeof item.label === 'string')) {
      fail('application_interaction_output_presentation_invalid');
    }
    const target = checkedTarget(item.target, 'application_interaction_output_target_invalid');
    const key = targetKey(target);
    const sourceTargetHint = checkedTargetHint(item.sourceTargetHint, target,
      'application_interaction_output_presentation_invalid');
    if (byTarget.has(key)
      || (item.label !== null && Buffer.byteLength(item.label, 'utf8') > MAX_LABEL_BYTES)) {
      fail('application_interaction_output_presentation_join_invalid');
    }
    byTarget.set(key, {
      label: item.label,
      sourceTargetHint,
    });
  }
  if (flow.outputs.some(output => !byTarget.has(targetKey(output.target)))) {
    fail('application_interaction_output_presentation_join_invalid');
  }
  return {
    presentationDigest,
    entry: { url: entry.href, bodySha256: presentation.entry.bodySha256 },
    byTarget,
  };
}

function exactNetworkEvidence(operation, operationEvidence = null, flow = null) {
  const evidence = operationEvidence ?? operation?.evidence;
  if (!plain(operation) || typeof operation.id !== 'string' || !operation.id
    || !Array.isArray(evidence) || evidence.length < 1) {
    fail('application_interaction_output_operation_invalid');
  }
  const matches = evidence.filter(item => plain(item) && item.role === 'network-call'
    && Number.isInteger(item.byteStart) && Number.isInteger(item.byteEnd) && item.byteStart >= 0
    && item.byteEnd > item.byteStart && SHA256.test(item.sha256 ?? '')
    && item.provenance?.mode === 'direct' && typeof item.sourceUrl === 'string'
    && item.sourceUrl === item.provenance?.bundleUrl && SHA256.test(item.provenance?.bundleSha256 ?? ''));
  if (matches.length !== 1) fail('application_interaction_output_network_evidence_invalid');
  if (flow !== null) {
    const anchors = Array.isArray(flow.anchors) ? flow.anchors.filter(anchor => anchor?.role === 'network'
      && Number.isInteger(anchor.byteStart) && Number.isInteger(anchor.byteEnd) && SHA256.test(anchor.sha256 ?? '')) : [];
    if (anchors.length !== 1 || anchors[0].byteStart !== matches[0].byteStart
      || anchors[0].byteEnd !== matches[0].byteEnd || anchors[0].sha256 !== matches[0].sha256
      || matches[0].provenance.bundleSha256 !== flow.sourceSha256) {
      fail('application_interaction_output_network_evidence_invalid');
    }
  }
  return { operationId: bounded(operation.id, 'application_interaction_output_operation_invalid'), networkEvidence: clone(matches[0]) };
}

function planOutputs({ operationId, flow, presentation }) {
  return flow.outputs.map((output, index) => {
    const visible = presentation.byTarget.get(targetKey(output.target));
    const identity = {
      operationId,
      flowDigest: flow.flowDigest,
      presentationDigest: presentation.presentationDigest,
      expression: output.expression,
    };
    // Keep the original v1 element-ID output representation and identity
    // byte-for-byte stable. Only selectors need a typed target branch.
    const target = output.target.kind === 'element_id'
      ? { targetId: output.target.id, identity: { ...identity, targetId: output.target.id } }
      : { target: clone(output.target), identity: { ...identity, target: output.target } };
    return {
      outputId: `interaction-output:${digest(target.identity).slice(0, 32)}`,
      ...(Object.hasOwn(target, 'targetId') ? { targetId: target.targetId } : { target: target.target }),
      expression: clone(output.expression),
      label: visible.label,
      sourceTargetHint: clone(visible.sourceTargetHint),
      selectedPart: `part-${index}`,
    };
  });
}

function planCore({ operationId, operationEvidenceDigest, flow, presentation, networkEvidence }) {
  const outputs = planOutputs({ operationId, flow, presentation });
  return {
    schema: 'apc-application-interaction-output-plan.v1',
    operationId,
    operationEvidenceDigest,
    flowDigest: flow.flowDigest,
    sourceSha256: flow.sourceSha256,
    presentationDigest: presentation.presentationDigest,
    entry: presentation.entry,
    networkEvidence,
    outputs,
    candidateOnly: true,
    dispatchAuthority: false,
    applicationTruthProved: false,
  };
}

// Compiles source-declared presentation candidates. It neither selects an
// output nor claims that a server response is the requested application truth.
export function compileInteractionOutputPlan({ operation, flow, presentation } = {}) {
  const checkedFlow = exactFlow(flow);
  const checkedPresentation = exactPresentation(presentation, checkedFlow);
  const checkedOperation = exactNetworkEvidence(operation, null, flow);
  const operationEvidenceDigest = digest(operation.evidence);
  const core = planCore({
    operationId: checkedOperation.operationId,
    operationEvidenceDigest,
    flow: checkedFlow,
    presentation: checkedPresentation,
    networkEvidence: checkedOperation.networkEvidence,
  });
  return Object.freeze({ ...core, planDigest: digest(core) });
}

function validatePlanShape(plan, { operationId = null, operationEvidence = null } = {}) {
  const fields = ['applicationTruthProved', 'candidateOnly', 'dispatchAuthority', 'entry', 'flowDigest', 'networkEvidence',
    'operationEvidenceDigest', 'operationId', 'outputs', 'planDigest', 'presentationDigest', 'schema', 'sourceSha256'];
  if (!exact(plan, fields) || plan.schema !== 'apc-application-interaction-output-plan.v1'
    || plan.candidateOnly !== true || plan.dispatchAuthority !== false || plan.applicationTruthProved !== false
    || !SHA256.test(plan.flowDigest ?? '') || !SHA256.test(plan.sourceSha256 ?? '')
    || !SHA256.test(plan.presentationDigest ?? '') || !SHA256.test(plan.operationEvidenceDigest ?? '') || !SHA256.test(plan.planDigest ?? '')
    || !exact(plan.entry, ['bodySha256', 'url']) || !SHA256.test(plan.entry.bodySha256 ?? '')
    || typeof plan.entry.url !== 'string' || !Array.isArray(plan.outputs)
    || plan.outputs.length < 1 || plan.outputs.length > MAX_OUTPUTS) {
    fail('application_interaction_output_plan_invalid');
  }
  const checkedOperationId = bounded(plan.operationId, 'application_interaction_output_operation_invalid');
  if (operationId !== null && checkedOperationId !== operationId) fail('application_interaction_output_operation_invalid');
  const evidence = operationEvidence ?? [plan.networkEvidence];
  if (operationEvidence !== null && (!Array.isArray(operationEvidence) || digest(operationEvidence) !== plan.operationEvidenceDigest)) {
    fail('application_interaction_output_operation_evidence_invalid');
  }
  const network = exactNetworkEvidence({ id: checkedOperationId, evidence }, evidence);
  if (canonicalJson(network.networkEvidence) !== canonicalJson(plan.networkEvidence)) {
    fail('application_interaction_output_network_evidence_invalid');
  }
  if (plan.sourceSha256 !== network.networkEvidence.provenance.bundleSha256) {
    fail('application_interaction_output_network_evidence_invalid');
  }
  let entry;
  try { entry = new URL(plan.entry.url); } catch { fail('application_interaction_output_plan_invalid'); }
  if (entry.protocol !== 'https:' || entry.username || entry.password || entry.hash) fail('application_interaction_output_plan_invalid');
  const seen = new Set();
  const targets = new Set();
  const outputs = plan.outputs.map((item, index) => {
    if (!plain(item) || !exact(item.expression, ['bodyKey', 'kind']) || item.expression.kind !== 'body_property'
      || !(item.label === null || typeof item.label === 'string')) fail('application_interaction_output_plan_invalid');
    const outputId = bounded(item.outputId, 'application_interaction_output_plan_invalid');
    const idBranch = exact(item, ['expression', 'label', 'outputId', 'selectedPart', 'sourceTargetHint', 'targetId']);
    const selectorBranch = exact(item, ['expression', 'label', 'outputId', 'selectedPart', 'sourceTargetHint', 'target']);
    if (idBranch === selectorBranch) fail('application_interaction_output_plan_invalid');
    const target = idBranch
      ? { kind: 'element_id', id: bounded(item.targetId, 'application_interaction_output_target_invalid') }
      : checkedTarget(item.target, 'application_interaction_output_target_invalid');
    if (idBranch && item.sourceTargetHint?.kind !== 'element_id') fail('application_interaction_output_plan_invalid');
    if (selectorBranch && target.kind !== 'document_query_selector') fail('application_interaction_output_plan_invalid');
    const sourceTargetHint = checkedTargetHint(item.sourceTargetHint, target, 'application_interaction_output_plan_invalid');
    const bodyKey = bounded(item.expression.bodyKey, 'application_interaction_output_body_key_invalid');
    if (item.selectedPart !== `part-${index}` || seen.has(outputId) || targets.has(targetKey(target))
      || (item.label !== null && Buffer.byteLength(item.label, 'utf8') > MAX_LABEL_BYTES)) fail('application_interaction_output_plan_invalid');
    seen.add(outputId);
    targets.add(targetKey(target));
    if (RESERVED_BODY_KEYS.has(bodyKey)) fail('application_interaction_output_plan_invalid');
    const expectedIdentity = { operationId: checkedOperationId, flowDigest: plan.flowDigest,
      presentationDigest: plan.presentationDigest,
      ...(idBranch ? { targetId: target.id } : { target }), expression: { kind: 'body_property', bodyKey } };
    const expectedId = `interaction-output:${digest(expectedIdentity).slice(0, 32)}`;
    if (outputId !== expectedId) fail('application_interaction_output_plan_invalid');
    return { ...clone(item), ...(idBranch ? { targetId: target.id } : { target }), sourceTargetHint };
  });
  const { planDigest, ...core } = plan;
  if (digest(core) !== planDigest) fail('application_interaction_output_plan_digest_invalid');
  return Object.freeze({ ...clone(plan), entry: { url: entry.href, bodySha256: plan.entry.bodySha256 }, outputs });
}

export function validateInteractionOutputPlan(plan, options = {}) {
  return validatePlanShape(plan, options);
}

function candidates(plan) {
  return plan.outputs.map(output => {
    const visibleContext = output.label === null ? 'visible label unavailable'
      : `visible label ${JSON.stringify(output.label)}`;
    // This identifier remains explicitly qualified source context. It is never
    // promoted into a visible label or a semantic assertion about the value.
    const sourceContext = output.sourceTargetHint.kind === 'attribute_presence_selector'
      ? 'untrusted source selector' : 'untrusted source target ID';
    const displayPattern = `${visibleContext}; ${sourceContext} ${JSON.stringify(output.sourceTargetHint.value)}; output <${output.selectedPart}>`;
    const core = {
      planDigest: plan.planDigest,
      outputId: output.outputId,
      kind: 'body_property_leaf',
      selectedPart: output.selectedPart,
      displayPattern,
    };
    return { ...core, candidateId: `output:${digest(core).slice(0, 32)}`, candidateSha256: digest(core) };
  });
}

function packetFor({ intent, plan, artifactSetSha256 }) {
  const instruction = checkedIntent(intent);
  checkedDigest(artifactSetSha256, 'application_interaction_output_artifact_set_invalid');
  const core = {
    schema: 'apc-application-interaction-output-packet.v1',
    instruction,
    operationId: plan.operationId,
    planDigest: plan.planDigest,
    artifactSetSha256,
    candidates: candidates(plan).map(candidate => ({
      candidateId: candidate.candidateId,
      kind: candidate.kind,
      selectedPart: candidate.selectedPart,
      displayPattern: candidate.displayPattern,
      candidateSha256: candidate.candidateSha256,
    })),
  };
  return { ...core, packetSha256: digest(core) };
}

function selectionFor({ status, intent, plan, artifactSetSha256, packet, candidateId = null }) {
  const core = {
    schema: 'apc-application-interaction-output-selection.v1',
    status,
    intentSha256: hash(intent),
    planDigest: plan.planDigest,
    artifactSetSha256,
    operationId: plan.operationId,
    candidateId,
    packetSha256: packet.packetSha256,
    candidateOnly: true,
    dispatchAuthority: false,
    applicationTruthProved: false,
  };
  return Object.freeze({ ...core, selectionDigest: digest(core) });
}

function chosenProposal(value, packet, available) {
  if (!exact(value, ['candidateId', 'packetSha256']) || value.packetSha256 !== packet.packetSha256
    || !(value.candidateId === null || typeof value.candidateId === 'string')) return null;
  if (value.candidateId === null) return null;
  return available.find(candidate => candidate.candidateId === value.candidateId) ?? null;
}

export function validateApplicationInteractionOutputPacket(packet) {
  if (!plain(packet) || typeof packet.instruction !== 'string' || !Array.isArray(packet.candidates)
    || !SHA256.test(packet.packetSha256 ?? '') || packet.candidates.length < 1 || packet.candidates.length > MAX_OUTPUTS) {
    fail('application_interaction_output_packet_invalid');
  }
  const candidates = packet.candidates.map(candidate => {
    if (!exact(candidate, ['candidateId', 'candidateSha256', 'displayPattern', 'kind', 'selectedPart'])
      || candidate.kind !== 'body_property_leaf' || !SHA256.test(candidate.candidateSha256 ?? '')) {
      fail('application_interaction_output_packet_invalid');
    }
    return {
      candidateId: bounded(candidate.candidateId, 'application_interaction_output_packet_invalid'),
      kind: candidate.kind,
      selectedPart: bounded(candidate.selectedPart, 'application_interaction_output_packet_invalid'),
      displayPattern: bounded(candidate.displayPattern, 'application_interaction_output_packet_invalid', MAX_DISPLAY_PATTERN_BYTES),
      candidateSha256: candidate.candidateSha256,
    };
  });
  return { instruction: checkedIntent(packet.instruction), candidates };
}

export function prepareInteractionOutputProposal({ intent, plan, artifactSetSha256 } = {}) {
  const checkedPlan = validatePlanShape(plan);
  const instruction = checkedIntent(intent);
  const artifact = checkedDigest(artifactSetSha256, 'application_interaction_output_artifact_set_invalid');
  const packet = packetFor({ intent: instruction, plan: checkedPlan, artifactSetSha256: artifact });
  return { checkedPlan, instruction, artifact, packet, candidates: candidates(checkedPlan) };
}

export function admitInteractionOutputProposal({ proposal, packet, candidates: available } = {}) {
  return chosenProposal(proposal, packet, available);
}

export function recordInteractionOutputSelection({ status, prepared, candidateId = null } = {}) {
  return selectionFor({ status, intent: prepared.instruction, plan: prepared.checkedPlan,
    artifactSetSha256: prepared.artifact, packet: prepared.packet, candidateId });
}

export async function proposeInteractionOutput(value = {}, options = undefined) {
  requireExperimentalTaskPlanning(options?.experimentalTaskPlanning);
  const { proposeInteractionOutput: propose } = await import('./experimental/task-planning/application-interaction-output.mjs');
  return propose(value, options);
}

export function validateInteractionOutputSelection({ selection, plan, intent, artifactSetSha256 } = {}) {
  const checkedPlan = validatePlanShape(plan);
  const instruction = checkedIntent(intent);
  const artifact = checkedDigest(artifactSetSha256, 'application_interaction_output_artifact_set_invalid');
  const packet = packetFor({ intent: instruction, plan: checkedPlan, artifactSetSha256: artifact });
  if (!exact(selection, ['applicationTruthProved', 'artifactSetSha256', 'candidateId', 'candidateOnly', 'dispatchAuthority',
    'intentSha256', 'operationId', 'packetSha256', 'planDigest', 'schema', 'selectionDigest', 'status'])
    || selection.schema !== 'apc-application-interaction-output-selection.v1'
    || !['selected', 'unavailable'].includes(selection.status) || selection.intentSha256 !== hash(instruction)
    || selection.planDigest !== checkedPlan.planDigest || selection.artifactSetSha256 !== artifact
    || selection.operationId !== checkedPlan.operationId || selection.packetSha256 !== packet.packetSha256
    || selection.candidateOnly !== true || selection.dispatchAuthority !== false || selection.applicationTruthProved !== false
    || !SHA256.test(selection.selectionDigest ?? '')) fail('application_interaction_output_selection_invalid');
  const { selectionDigest, ...core } = selection;
  if (digest(core) !== selection.selectionDigest) fail('application_interaction_output_selection_invalid');
  if (selection.status !== 'selected') {
    if (selection.candidateId !== null) fail('application_interaction_output_selection_invalid');
    return null;
  }
  const candidate = candidates(checkedPlan).find(item => item.candidateId === selection.candidateId);
  if (!candidate) fail('application_interaction_output_selection_invalid');
  const output = checkedPlan.outputs.find(item => item.outputId === candidate.outputId);
  return Object.freeze({ candidate: clone(candidate), output: clone(output) });
}

export function evaluateInteractionOutput({ plan, selection, intent, artifactSetSha256, responseBody } = {}) {
  const checkedPlan = validatePlanShape(plan);
  const selected = validateInteractionOutputSelection({ selection, plan: checkedPlan, intent, artifactSetSha256 });
  if (!selected) fail('application_interaction_output_selection_unavailable');
  if (!plain(responseBody)) fail('application_interaction_output_response_invalid');
  const observations = Object.create(null);
  for (const output of checkedPlan.outputs) {
    const descriptor = Object.getOwnPropertyDescriptor(responseBody, output.expression.bodyKey);
    if (!descriptor || !own(descriptor, 'value') || typeof descriptor.value !== 'string'
      || Buffer.byteLength(descriptor.value, 'utf8') > MAX_VALUE_BYTES) {
      fail('application_interaction_output_response_invalid');
    }
    observations[output.outputId] = descriptor.value;
  }
  return Object.freeze({
    value: observations[selected.output.outputId],
    observations: Object.freeze(observations),
    qualification: 'source_declared_representation_not_independent_application_truth',
    applicationTruthProved: false,
  });
}
