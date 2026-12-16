import { createHash } from 'node:crypto';

import { canonicalJson } from './canonical-json.mjs';
import { requireExperimentalTaskPlanning } from './experimental-task-planning.mjs';

const SHA256 = /^[a-f0-9]{64}$/u;
const PART = /^part-[0-9]{1,3}$/u;
const own = (value, key) => Object.hasOwn(value, key);
const hash = value => createHash('sha256').update(value).digest('hex');
const digest = value => hash(canonicalJson(value));
const plain = value => value !== null && typeof value === 'object' && !Array.isArray(value)
  && [Object.prototype, null].includes(Object.getPrototypeOf(value));
const exactKeys = (value, keys) => plain(value)
  && canonicalJson(Object.keys(value).sort()) === canonicalJson([...keys].sort());
const clone = value => JSON.parse(canonicalJson(value));

const MAX_INTENT_BYTES = 2_048;
const MAX_STATIC_LITERAL_BYTES = 4_096;
const MAX_PROPERTY_BYTES = 256;
const MIN_BODY_PATH_DEPTH = 2;
const MAX_BODY_PATH_DEPTH = 8;
const MAX_EXPRESSION_DEPTH = 8;
const MAX_EXPRESSION_LEAVES = 16;
const MAX_DISPLAY_BYTES = 4_096;

export class ApplicationIntentOutputError extends Error {
  constructor(code) {
    super(code);
    this.name = 'ApplicationIntentOutputError';
    this.code = code;
  }
}

const fail = code => { throw new ApplicationIntentOutputError(code); };

function normalizeIntent(intent) {
  if (typeof intent !== 'string' || !intent.trim() || Buffer.byteLength(intent, 'utf8') > MAX_INTENT_BYTES) {
    fail('app_intent_output_invalid');
  }
  return intent.trim();
}

function operation(value) {
  if (typeof value !== 'string' || !value || Buffer.byteLength(value, 'utf8') > 256) {
    fail('app_intent_output_operation_invalid');
  }
  return value;
}

function staticText(value, field, maximum = MAX_STATIC_LITERAL_BYTES) {
  if (typeof value !== 'string' || !value || Buffer.byteLength(value, 'utf8') > maximum) {
    fail('app_intent_output_projection_invalid');
  }
  return value;
}

function checkedBodyPath(path) {
  if (!Array.isArray(path) || path.length < MIN_BODY_PATH_DEPTH || path.length > MAX_BODY_PATH_DEPTH
    || path.some(part => typeof part !== 'string' || !part || Buffer.byteLength(part, 'utf8') > MAX_PROPERTY_BYTES
      || ['__proto__', 'prototype', 'constructor'].includes(part))) {
    fail('app_intent_output_expression_invalid');
  }
  return [...path];
}

function checkedExpression(value, depth = 0, budget = { literalBytes: 0, leaves: 0 }) {
  if (depth > MAX_EXPRESSION_DEPTH || !plain(value) || typeof value.kind !== 'string') {
    fail('app_intent_output_expression_invalid');
  }
  if (value.kind === 'literal') {
    if (!exactKeys(value, ['kind', 'value']) || typeof value.value !== 'string'
      || (budget.leaves += 1) > MAX_EXPRESSION_LEAVES
      || (budget.literalBytes += Buffer.byteLength(value.value, 'utf8')) > MAX_STATIC_LITERAL_BYTES) {
      fail('app_intent_output_expression_invalid');
    }
    return { kind: 'literal', value: value.value };
  }
  if (value.kind === 'body_property') {
    if (!exactKeys(value, ['bodyKey', 'kind'])) fail('app_intent_output_expression_invalid');
    if ((budget.leaves += 1) > MAX_EXPRESSION_LEAVES) {
      fail('app_intent_output_expression_invalid');
    }
    return { kind: 'body_property', bodyKey: staticText(value.bodyKey, 'body key', MAX_PROPERTY_BYTES) };
  }
  if (value.kind === 'body_path') {
    if (!exactKeys(value, ['kind', 'path']) || (budget.leaves += 1) > MAX_EXPRESSION_LEAVES) {
      fail('app_intent_output_expression_invalid');
    }
    return { kind: 'body_path', path: checkedBodyPath(value.path) };
  }
  if (value.kind === 'concat') {
    if (!exactKeys(value, ['kind', 'left', 'right'])) fail('app_intent_output_expression_invalid');
    return {
      kind: 'concat',
      left: checkedExpression(value.left, depth + 1, budget),
      right: checkedExpression(value.right, depth + 1, budget),
    };
  }
  fail('app_intent_output_expression_invalid');
}

function checkedProjection(projection, operationId) {
  if (!plain(projection) || projection.schema !== 'apc-source-output-projection.v2'
    || projection.status !== 'compiled' || projection.candidateOnly !== true
    || projection.dispatchAuthority !== false || projection.semanticAuthority !== false
    || projection.operationId !== operationId || !SHA256.test(projection.projectionDigest ?? '')
    || !plain(projection.output) || !Array.isArray(projection.metadata)) {
    fail('app_intent_output_projection_invalid');
  }
  if (!exactKeys(projection.output, ['expression', 'kind']) || projection.output.kind !== 'text_expression') {
    fail('app_intent_output_projection_invalid');
  }
  const output = { kind: 'text_expression', expression: checkedExpression(projection.output.expression) };
  if (projection.metadata.length > 16) fail('app_intent_output_projection_invalid');
  const properties = new Set();
  const metadata = projection.metadata.map(item => {
    if (!exactKeys(item, ['expression', 'kind', 'propertyKey']) || item.kind !== 'attribute') {
      fail('app_intent_output_projection_invalid');
    }
    const propertyKey = staticText(item.propertyKey, 'attribute property', MAX_PROPERTY_BYTES);
    if (properties.has(propertyKey)) fail('app_intent_output_projection_invalid');
    properties.add(propertyKey);
    return { kind: 'attribute', propertyKey, expression: checkedExpression(item.expression) };
  });
  return {
    projectionDigest: projection.projectionDigest,
    operationId: projection.operationId,
    output,
    metadata,
  };
}

function leaves(expression, found = new Map(), sequence = []) {
  if (expression.kind === 'body_property' || expression.kind === 'body_path') {
    const identity = expression.kind === 'body_property'
      ? canonicalJson(['property', expression.bodyKey])
      : canonicalJson(['path', expression.path]);
    if (!found.has(identity)) {
      const part = `part-${sequence.length}`;
      found.set(identity, { expression, selectedPart: part });
      sequence.push({ expression, selectedPart: part });
    }
    return { found, sequence };
  }
  if (expression.kind === 'concat') {
    leaves(expression.left, found, sequence);
    leaves(expression.right, found, sequence);
  }
  return { found, sequence };
}

function displayPattern(expression, parts) {
  if (expression.kind === 'literal') return expression.value;
  if (expression.kind === 'body_property' || expression.kind === 'body_path') {
    const identity = expression.kind === 'body_property'
      ? canonicalJson(['property', expression.bodyKey])
      : canonicalJson(['path', expression.path]);
    return `<${parts.get(identity)}>`;
  }
  return `${displayPattern(expression.left, parts)}${displayPattern(expression.right, parts)}`;
}

function candidateId(core) {
  return `output:${digest(core).slice(0, 32)}`;
}

// Expressions remain internal to candidates. Only opaque IDs and a display
// pattern containing source literals plus positional dynamic markers reach a proposer.
export function outputCandidates(projection) {
  const checked = checkedProjection(projection, operation(projection?.operationId));
  const { sequence } = leaves(checked.output.expression);
  const parts = new Map(sequence.map(item => [item.expression.kind === 'body_property'
    ? canonicalJson(['property', item.expression.bodyKey])
    : canonicalJson(['path', item.expression.path]), item.selectedPart]));
  const pattern = displayPattern(checked.output.expression, parts);
  if (Buffer.byteLength(pattern, 'utf8') > MAX_DISPLAY_BYTES) fail('app_intent_output_projection_invalid');
  const raw = [{
    kind: 'full_rendered_text', selectedPart: 'whole-output', expression: checked.output.expression,
  }, ...sequence.map(item => ({
    kind: item.expression.kind === 'body_path' ? 'body_path_leaf' : 'body_property_leaf', ...item,
  }))];
  return raw.map(item => {
    const core = {
      projectionDigest: checked.projectionDigest,
      kind: item.kind,
      selectedPart: item.selectedPart,
      expression: item.expression,
    };
    return Object.freeze({ ...core, candidateId: candidateId(core), displayPattern: pattern });
  });
}

function artifactSet(value) {
  if (!SHA256.test(value ?? '')) fail('app_intent_output_artifact_set_invalid');
  return value;
}

function packetFrom({ intent, projection, operationId, artifactSetSha256 }) {
  const instruction = normalizeIntent(intent);
  const checkedOperation = operation(operationId);
  const checkedArtifactSet = artifactSet(artifactSetSha256);
  const checked = checkedProjection(projection, checkedOperation);
  const candidates = outputCandidates(projection);
  const core = {
    schema: 'apc-application-intent-output-packet.v1',
    instruction,
    operationId: checkedOperation,
    projectionDigest: checked.projectionDigest,
    artifactSetSha256: checkedArtifactSet,
    candidates: candidates.map(candidate => ({
      candidateId: candidate.candidateId,
      kind: candidate.kind,
      selectedPart: candidate.selectedPart,
      displayPattern: candidate.displayPattern,
      candidateSha256: digest({
        projectionDigest: candidate.projectionDigest,
        kind: candidate.kind,
        selectedPart: candidate.selectedPart,
        expression: candidate.expression,
      }),
    })),
  };
  return { ...core, packetSha256: digest(core) };
}

export function createApplicationIntentOutputPacket({ intent, projection, operationId, artifactSetSha256 } = {}) {
  return deepFreeze(packetFrom({ intent, projection, operationId, artifactSetSha256 }));
}

function deepFreeze(value) {
  Object.values(value).forEach(child => { if (child && typeof child === 'object') deepFreeze(child); });
  return Object.freeze(value);
}

function selectionRecord({ status, intent, projection, operationId, artifactSetSha256, packet, candidateId: id = null }) {
  const core = {
    schema: 'apc-application-intent-output-selection.v1',
    status,
    intentSha256: hash(intent),
    projectionDigest: projection.projectionDigest,
    artifactSetSha256,
    operationId,
    candidateId: id,
    packetSha256: packet.packetSha256,
    candidateOnly: true,
    dispatchAuthority: false,
    semanticGoalVerified: false,
  };
  return { ...core, selectionDigest: digest(core) };
}

function checkedProposal(value, packet, candidates) {
  if (!exactKeys(value, ['candidateId', 'packetSha256']) || value.packetSha256 !== packet.packetSha256
    || !(value.candidateId === null || typeof value.candidateId === 'string')) {
    fail('app_intent_output_proposal_invalid');
  }
  if (value.candidateId === null) return null;
  const candidate = candidates.find(item => item.candidateId === value.candidateId);
  if (!candidate) fail('app_intent_output_candidate_unknown');
  return candidate;
}

// Deterministic packet and response validation used by the quarantined
// presentation proposer. It has no callback or task-selection capability.
export function prepareApplicationIntentOutputProposal({
  intent, projection, operationId, artifactSetSha256,
} = {}) {
  const instruction = normalizeIntent(intent);
  const checkedOperation = operation(operationId);
  const checkedArtifactSet = artifactSet(artifactSetSha256);
  const checkedProjectionValue = checkedProjection(projection, checkedOperation);
  const packet = createApplicationIntentOutputPacket({
    intent: instruction, projection, operationId: checkedOperation, artifactSetSha256: checkedArtifactSet,
  });
  return {
    instruction, checkedOperation, checkedArtifactSet, checkedProjection: checkedProjectionValue,
    packet, candidates: outputCandidates(projection),
  };
}

export function admitApplicationIntentOutputProposal({ proposal, packet, candidates } = {}) {
  return checkedProposal(proposal, packet, candidates);
}

export function recordApplicationIntentOutputSelection({
  status, prepared, candidateId = null,
} = {}) {
  return selectionRecord({
    status, intent: prepared.instruction, projection: prepared.checkedProjection,
    operationId: prepared.checkedOperation, artifactSetSha256: prepared.checkedArtifactSet,
    packet: prepared.packet, candidateId,
  });
}

// This is source-declared presentation selection, not semantic verification,
// execution permission, or a substitute for the independent read verifier.
export async function proposeApplicationIntentOutput(value = {}, options = undefined) {
  requireExperimentalTaskPlanning(options?.experimentalTaskPlanning);
  const { intent, projection, operationId, artifactSetSha256, proposer = null } = value;
  const { proposeApplicationIntentOutput: propose } = await import(
    './experimental/task-planning/application-intent-output.mjs'
  );
  return propose({ intent, projection, operationId, artifactSetSha256, proposer }, options);
}

export function validateApplicationIntentOutputSelection(selection, {
  intent, projection, operationId, artifactSetSha256,
} = {}) {
  const instruction = normalizeIntent(intent);
  const checkedOperation = operation(operationId);
  const checkedArtifactSet = artifactSet(artifactSetSha256);
  const checkedProjectionValue = checkedProjection(projection, checkedOperation);
  const packet = createApplicationIntentOutputPacket({
    intent: instruction, projection, operationId: checkedOperation, artifactSetSha256: checkedArtifactSet,
  });
  if (!exactKeys(selection, [
    'artifactSetSha256', 'candidateId', 'candidateOnly', 'dispatchAuthority', 'intentSha256', 'operationId', 'packetSha256',
    'projectionDigest', 'schema', 'selectionDigest', 'semanticGoalVerified', 'status',
  ]) || selection.schema !== 'apc-application-intent-output-selection.v1'
    || !['selected', 'unavailable', 'declined', 'refused'].includes(selection.status)
    || selection.intentSha256 !== hash(instruction) || selection.projectionDigest !== checkedProjectionValue.projectionDigest
    || selection.operationId !== checkedOperation || selection.artifactSetSha256 !== checkedArtifactSet
    || selection.packetSha256 !== packet.packetSha256
    || selection.candidateOnly !== true || selection.dispatchAuthority !== false || selection.semanticGoalVerified !== false
    || !SHA256.test(selection.selectionDigest ?? '')) {
    fail('app_intent_output_selection_invalid');
  }
  const { selectionDigest: ignored, ...core } = selection;
  if (digest(core) !== selection.selectionDigest) fail('app_intent_output_selection_invalid');
  const candidates = outputCandidates(projection);
  if (selection.status !== 'selected') {
    if (selection.candidateId !== null) fail('app_intent_output_selection_invalid');
    return null;
  }
  const candidate = candidates.find(item => item.candidateId === selection.candidateId);
  if (!candidate) fail('app_intent_output_selection_invalid');
  return Object.freeze({ candidate, expression: candidate.expression });
}
