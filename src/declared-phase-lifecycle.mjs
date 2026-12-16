import { createHash } from 'node:crypto';

import { canonicalJson } from './canonical-json.mjs';
import {
  fingerprintClientFlowLifecycleOutcome,
  validateClientFlowLifecycleBaselineEvidence,
} from './client-flow-lifecycle-baseline-evidence.mjs';
import { validateDeclaredInvocationContract } from './declared-invocation-contract.mjs';
import {
  resolveOperationGraphVerifiedProjectionValue,
  validateOperationGraph,
  validateOperationGraphResponseProjection,
} from './operation-graph.mjs';
import { validateOperationGraphCorrelationSettlement } from './operation-graph-correlation-settlement.mjs';
import { validateOperationGraphSettlement } from './operation-graph-settlement.mjs';
import { validateOperationGraphStatusSettlement } from './operation-graph-status-settlement.mjs';

const NAME = /^[A-Za-z_][A-Za-z0-9_.-]{0,63}$/u;
const SHA256_HEX = /^[a-f0-9]{64}$/u;
const ROLE_RANK = new Map([
  ['provision', 0],
  ['mutate', 1],
  ['compensate', 2],
  ['cleanup', 3],
]);
const sha256 = value => createHash('sha256').update(value).digest('hex');

export class DeclaredPhaseLifecycleError extends Error {
  constructor(code, message) {
    super(message);
    this.name = 'DeclaredPhaseLifecycleError';
    this.code = code;
  }
}

function exactKeys(value, expected, field) {
  if (!value || typeof value !== 'object' || Array.isArray(value)
    || canonicalJson(Object.keys(value).sort()) !== canonicalJson([...expected].sort())) {
    throw new DeclaredPhaseLifecycleError('declared_lifecycle_shape_invalid', `${field} has an invalid fixed shape`);
  }
}

function dependencyPath(graph, fromId, targetId, seen = new Set()) {
  if (fromId === targetId) return true;
  if (seen.has(fromId)) return false;
  seen.add(fromId);
  const node = graph.nodes.find(item => item.id === fromId);
  return node?.dependencies.some(dependency => dependencyPath(graph, dependency, targetId, seen)) ?? false;
}

function output(graph, nodeId, outputName, field) {
  const node = graph.nodes.find(item => item.id === nodeId);
  const declared = node?.response.outputs.find(item => item.name === outputName);
  if (!node || !declared || declared.valueType !== 'scalar') {
    throw new DeclaredPhaseLifecycleError(
      'declared_lifecycle_output_unproved',
      `${field} is not one declared scalar response output`,
    );
  }
  return { node, declared };
}

function expectedValue(graph, value, guardIndex, argumentNames, field) {
  if (!value || typeof value !== 'object' || Array.isArray(value)) {
    throw new DeclaredPhaseLifecycleError('declared_lifecycle_guard_invalid', `${field} expected value is invalid`);
  }
  if (value.kind === 'literal') {
    exactKeys(value, ['kind', 'value'], field);
    canonicalJson(value.value, { maxBytes: 16 * 1024 });
    return { kind: 'literal', value: JSON.parse(canonicalJson(value.value)) };
  }
  if (value.kind === 'argument') {
    exactKeys(value, ['kind', 'name'], field);
    if (!argumentNames.has(value.name)) {
      throw new DeclaredPhaseLifecycleError('declared_lifecycle_guard_invalid', `${field} argument is undeclared`);
    }
    return { kind: 'argument', name: value.name };
  }
  if (value.kind === 'response') {
    exactKeys(value, ['kind', 'nodeId', 'output'], field);
    const resolved = output(graph, value.nodeId, value.output, field);
    if (resolved.node.index >= guardIndex) {
      throw new DeclaredPhaseLifecycleError(
        'declared_lifecycle_guard_self_attestation',
        `${field} must precede the fresh guard read`,
      );
    }
    return { kind: 'response', nodeId: value.nodeId, output: value.output };
  }
  throw new DeclaredPhaseLifecycleError('declared_lifecycle_guard_invalid', `${field} expected value kind is unsupported`);
}

function guardAssertion(graph, guard, assertion, argumentNames, field) {
  exactKeys(assertion, ['expected', 'observedOutput'], field);
  output(graph, guard.id, assertion.observedOutput, `${field}.observedOutput`);
  return {
    comparator: 'strict_equal',
    observed: { nodeId: guard.id, output: assertion.observedOutput },
    expected: expectedValue(graph, assertion.expected, guard.index, argumentNames, `${field}.expected`),
  };
}

function normalizeGuard(graph, phase, value, resourceClass, argumentNames) {
  if (value?.kind === 'precondition_correlation_absence') {
    exactKeys(value, ['kind', 'nodeId'], `phase.${phase.effectNodeId}.guard`);
    const guard = graph.nodes.find(node => node.id === value.nodeId);
    if (!guard || guard.role !== 'read' || guard.index >= phase.effect.index
      || !phase.effect.dependencies.includes(guard.id)
      || guard.response.correlation?.cardinality !== 'exactly_zero'
      || guard.response.outputs.length !== 0) {
      throw new DeclaredPhaseLifecycleError(
        'declared_lifecycle_precondition_invalid',
        `${phase.effectNodeId} absence precondition is not one exact-zero correlated read`,
      );
    }
    return {
      kind: 'precondition_correlation_absence',
      nodeId: guard.id,
      correlationDigest: guard.response.correlation.correlationDigest,
      automaticRepeat: false,
    };
  }
  if (value?.kind === 'precondition_status') {
    exactKeys(value, ['expectedStatus', 'kind', 'nodeId'], `phase.${phase.effectNodeId}.guard`);
    const guard = graph.nodes.find(node => node.id === value.nodeId);
    if (!guard || guard.role !== 'read' || guard.index >= phase.effect.index
      || !phase.effect.dependencies.includes(guard.id)
      || !Number.isInteger(value.expectedStatus)
      || !guard.response.successStatuses.includes(value.expectedStatus)) {
      throw new DeclaredPhaseLifecycleError(
        'declared_lifecycle_precondition_invalid',
        `${phase.effectNodeId} absence precondition is not one exact preceding declared-status read`,
      );
    }
    return {
      kind: 'precondition_status',
      nodeId: guard.id,
      expectedStatus: value.expectedStatus,
      automaticRepeat: false,
    };
  }
  if (value?.kind === 'owned_fresh_state_assertion') {
    exactKeys(value, ['identity', 'kind', 'nodeId', 'state'], `phase.${phase.effectNodeId}.guard`);
    const guard = graph.nodes.find(node => node.id === value.nodeId);
    if (!guard || guard.role !== 'readback' || guard.effect.resourceClass !== resourceClass
      || guard.index >= phase.effect.index || !phase.effect.dependencies.includes(guard.id)
      || !Array.isArray(value.state) || value.state.length < 1 || value.state.length > 8) {
      throw new DeclaredPhaseLifecycleError(
        'declared_lifecycle_owned_guard_invalid',
        `${phase.effectNodeId} guard is not one immediately required owned-resource readback`,
      );
    }
    const identity = guardAssertion(
      graph,
      guard,
      value.identity,
      argumentNames,
      `phase.${phase.effectNodeId}.guard.identity`,
    );
    const state = value.state.map((assertion, index) => guardAssertion(
      graph,
      guard,
      assertion,
      argumentNames,
      `phase.${phase.effectNodeId}.guard.state[${index}]`,
    ));
    const observed = [identity, ...state].map(assertion => assertion.observed.output);
    if (new Set(observed).size !== observed.length) {
      throw new DeclaredPhaseLifecycleError(
        'declared_lifecycle_owned_guard_invalid',
        `${phase.effectNodeId} guard duplicates one observed output`,
      );
    }
    return {
      kind: 'owned_fresh_state_assertion',
      nodeId: guard.id,
      identity,
      state,
      automaticRepeat: false,
    };
  }
  throw new DeclaredPhaseLifecycleError(
    'declared_lifecycle_guard_invalid',
    `${phase.effectNodeId} has an unsupported guard policy`,
  );
}

function validateSettlement(graph, settlement) {
  if (settlement?.schema === 'apc-operation-graph-settlement.v1') {
    validateOperationGraphSettlement(graph, settlement);
  } else if (settlement?.schema === 'apc-operation-graph-status-settlement.v1') {
    validateOperationGraphStatusSettlement(graph, settlement);
  } else if (settlement?.schema === 'apc-operation-graph-correlation-settlement.v1') {
    validateOperationGraphCorrelationSettlement(graph, settlement);
  } else {
    throw new DeclaredPhaseLifecycleError(
      'declared_lifecycle_settlement_invalid',
      'declared lifecycle settlement schema is unsupported',
    );
  }
  return JSON.parse(canonicalJson(settlement));
}

function lifecycleBaselineEvidence(values, field) {
  const matches = (values ?? []).filter(item =>
    item?.role === 'authenticated-live-baseline');
  if (matches.length === 0) return null;
  if (matches.length !== 1) {
    throw new DeclaredPhaseLifecycleError(
      'declared_lifecycle_baseline_ambiguous',
      `${field} contains multiple live baseline anchors`,
    );
  }
  try {
    return validateClientFlowLifecycleBaselineEvidence(matches[0]);
  } catch (error) {
    throw new DeclaredPhaseLifecycleError(
      error.code ?? 'declared_lifecycle_baseline_invalid',
      `${field} baseline is invalid: ${error.message}`,
    );
  }
}

export function compileDeclaredPhaseLifecycleCandidate({ graph, settlements, candidate } = {}) {
  validateOperationGraph(graph);
  exactKeys(candidate, ['graphDigest', 'invocationContract', 'phases', 'resourceClass', 'schema'], 'candidate');
  if (candidate.schema !== 'apc-declared-phase-lifecycle-candidate.v1'
    || candidate.graphDigest !== graph.graphDigest || !NAME.test(candidate.resourceClass ?? '')
    || !Array.isArray(candidate.phases) || candidate.phases.length < 2 || candidate.phases.length > 6
    || !Array.isArray(settlements) || settlements.length !== candidate.phases.length) {
    throw new DeclaredPhaseLifecycleError(
      'declared_lifecycle_candidate_invalid',
      'declared lifecycle candidate header, resource, or phase count is invalid',
    );
  }
  const resource = graph.resources.find(item => item.class === candidate.resourceClass);
  const invocationContract = validateDeclaredInvocationContract(graph, candidate.invocationContract);
  const settlementByDigest = new Map(settlements.map(item => [item.settlementDigest, validateSettlement(graph, item)]));
  if (!resource || settlementByDigest.size !== settlements.length) {
    throw new DeclaredPhaseLifecycleError(
      'declared_lifecycle_resource_invalid',
      'declared lifecycle resource or settlement set is invalid',
    );
  }
  const argumentNames = new Set(graph.inputContract.names);
  const phases = candidate.phases.map((raw, index) => {
    exactKeys(raw, ['effectNodeId', 'guard', 'settlementDigest'], `candidate.phases[${index}]`);
    const effect = graph.nodes.find(node => node.id === raw.effectNodeId);
    const settlement = settlementByDigest.get(raw.settlementDigest);
    const readback = graph.nodes.find(node => node.id === settlement?.readbackNodeId);
    if (!effect || !ROLE_RANK.has(effect.role) || effect.effect.resourceClass !== resource.class
      || settlement?.effectNodeId !== effect.id || !readback
      || effect.effect.settlementNodeId !== readback.id) {
      throw new DeclaredPhaseLifecycleError(
        'declared_lifecycle_phase_invalid',
        `declared lifecycle phase ${index} is detached from its graph edge or settlement`,
      );
    }
    const phase = {
      index,
      role: effect.role,
      effectNodeId: effect.id,
      readbackNodeId: readback.id,
      settlementSchema: settlement.schema,
      settlementDigest: settlement.settlementDigest,
      effect,
    };
    return { ...phase, guard: normalizeGuard(graph, phase, raw.guard, resource.class, argumentNames) };
  });
  const roles = phases.map(phase => phase.role);
  const graphEffects = graph.nodes.filter(node => ROLE_RANK.has(node.role));
  if (new Set(roles).size !== roles.length || roles[0] !== 'provision' || roles.at(-1) !== 'cleanup'
    || roles.some((role, index) => index > 0 && ROLE_RANK.get(role) <= ROLE_RANK.get(roles[index - 1]))
    || graphEffects.length !== phases.length
    || graphEffects.some(effect => !phases.some(phase => phase.effectNodeId === effect.id))) {
    throw new DeclaredPhaseLifecycleError(
      'declared_lifecycle_role_set_invalid',
      'declared lifecycle requires one increasing provision-to-cleanup phase set covering every graph effect',
    );
  }
  if (roles.includes('compensate') !== roles.includes('mutate')) {
    throw new DeclaredPhaseLifecycleError(
      'declared_lifecycle_role_set_invalid',
      'mutate and compensate phases must be present together',
    );
  }
  for (let index = 1; index < phases.length; index += 1) {
    if (!dependencyPath(graph, phases[index].effectNodeId, phases[index - 1].readbackNodeId)) {
      throw new DeclaredPhaseLifecycleError(
        'declared_lifecycle_phase_order_invalid',
        `phase ${index} does not descend from the prior independently settled readback`,
      );
    }
  }
  const firstPhase = phases[0];
  const cleanupPhase = phases.at(-1);
  const cleanupIdentitySource = cleanupPhase.guard.identity?.expected;
  const priorSettlement = settlementByDigest.get(phases.at(-2).settlementDigest);
  const identityWasIndependentlySettled = cleanupIdentitySource?.kind === 'response'
    && cleanupIdentitySource.nodeId === phases.at(-2).readbackNodeId
    && priorSettlement?.schema === 'apc-operation-graph-settlement.v1'
    && priorSettlement.identityAssertions.some(assertion => (
      assertion.observed.nodeId === cleanupIdentitySource.nodeId
      && assertion.observed.output === cleanupIdentitySource.output
    ));
  const initialAbsence = (firstPhase.guard.kind === 'precondition_status'
      && [404, 410].includes(firstPhase.guard.expectedStatus))
    || firstPhase.guard.kind === 'precondition_correlation_absence';
  const cleanupSettlement = settlementByDigest.get(cleanupPhase.settlementDigest);
  const firstGuardNode = graph.nodes.find(node => node.id === firstPhase.guard.nodeId);
  const initialBaseline = firstPhase.guard.kind === 'precondition_status'
    ? lifecycleBaselineEvidence(firstGuardNode?.evidence, 'initial guard') : null;
  const terminalBaseline = cleanupPhase.settlementSchema
    === 'apc-operation-graph-status-settlement.v1'
    ? lifecycleBaselineEvidence(cleanupSettlement.evidence, 'terminal settlement')
    : null;
  const hasMetamorphicBaseline = initialBaseline !== null || terminalBaseline !== null;
  const metamorphicBaseline = initialBaseline !== null && terminalBaseline !== null
    && canonicalJson(initialBaseline) === canonicalJson(terminalBaseline)
    && firstPhase.guard.expectedStatus === initialBaseline.provenance.status
    && cleanupSettlement.expectedStatus === terminalBaseline.provenance.status;
  const terminalAbsence = (cleanupPhase.settlementSchema
      === 'apc-operation-graph-status-settlement.v1'
      && [404, 410].includes(cleanupSettlement.expectedStatus))
    || (cleanupPhase.settlementSchema === 'apc-operation-graph-correlation-settlement.v1'
      && cleanupSettlement.cardinality === 'exactly_zero');
  if (hasMetamorphicBaseline && !metamorphicBaseline) {
    throw new DeclaredPhaseLifecycleError(
      'declared_lifecycle_baseline_detached',
      'initial and terminal lifecycle outcomes do not bind the same live baseline',
    );
  }
  if (!(initialAbsence || metamorphicBaseline)
    || cleanupPhase.guard.kind !== 'owned_fresh_state_assertion'
    || !identityWasIndependentlySettled
    || !(terminalAbsence || metamorphicBaseline)) {
    throw new DeclaredPhaseLifecycleError(
      'declared_lifecycle_owned_resource_policy_invalid',
      'owned-resource lifecycle requires an absence precondition, independently settled cleanup identity, fresh cleanup guard, and terminal absence settlement',
    );
  }
  const publicPhases = phases.map(({ effect: _effect, ...phase }) => phase);
  const normalizedCandidate = {
    schema: candidate.schema,
    graphDigest: graph.graphDigest,
    resourceClass: resource.class,
    invocationContract,
    phases: publicPhases.map(phase => ({
      effectNodeId: phase.effectNodeId,
      settlementDigest: phase.settlementDigest,
      guard: phase.guard,
    })),
  };
  const core = {
    schema: 'apc-operation-graph-declared-lifecycle.v1',
    status: 'compiled',
    dispatchAuthority: false,
    riskTier: 'D3',
    graphDigest: graph.graphDigest,
    candidateDigest: sha256(canonicalJson(normalizedCandidate)),
    resourceClass: resource.class,
    invocationContract,
    phases: publicPhases,
    settlements: phases.map(phase => settlementByDigest.get(phase.settlementDigest)),
    recoveryPolicy: {
      automaticAdvance: false,
      automaticMutationRedispatch: false,
      postIntent: 'readback_only',
      approvalPerPhase: true,
    },
    obligations: metamorphicBaseline ? [
      { id: 'declared-natural-phase-set', status: 'satisfied', evidence: roles.join(' -> ') },
      { id: 'invocation-constraints-bound', status: 'satisfied', evidence: invocationContract.contractDigest },
      { id: 'independent-settlement-per-effect', status: 'satisfied', evidence: `${phases.length} settlements` },
      { id: 'initial-live-baseline', status: 'satisfied', evidence: initialBaseline.sha256 },
      { id: 'fresh-owned-cleanup-guard', status: 'satisfied', evidence: phases.at(-1).guard.nodeId },
      { id: 'terminal-live-baseline-restoration', status: 'satisfied', evidence: terminalBaseline.sha256 },
      { id: 'no-invented-role-padding', status: 'satisfied', evidence: `${roles.length} natural declared effects` },
      { id: 'dispatch-separation', status: 'satisfied', evidence: 'dispatchAuthority=false' },
    ] : [
      { id: 'declared-natural-phase-set', status: 'satisfied', evidence: roles.join(' -> ') },
      { id: 'invocation-constraints-bound', status: 'satisfied', evidence: invocationContract.contractDigest },
      { id: 'independent-settlement-per-effect', status: 'satisfied', evidence: `${phases.length} settlements` },
      { id: 'initial-absence-precondition', status: 'satisfied', evidence: phases[0].guard.nodeId },
      { id: 'fresh-owned-cleanup-guard', status: 'satisfied', evidence: phases.at(-1).guard.nodeId },
      { id: 'terminal-absence-settlement', status: 'satisfied', evidence: phases.at(-1).settlementDigest },
      { id: 'no-invented-role-padding', status: 'satisfied', evidence: `${roles.length} natural declared effects` },
      { id: 'dispatch-separation', status: 'satisfied', evidence: 'dispatchAuthority=false' },
    ],
  };
  return { ...core, lifecycleDigest: sha256(canonicalJson(core)) };
}

export function validateDeclaredPhaseLifecycle(graph, lifecycle) {
  exactKeys(lifecycle, [
    'candidateDigest', 'dispatchAuthority', 'graphDigest', 'lifecycleDigest', 'obligations', 'phases',
    'invocationContract', 'recoveryPolicy', 'resourceClass', 'riskTier', 'schema', 'settlements', 'status',
  ], 'lifecycle');
  if (lifecycle.schema !== 'apc-operation-graph-declared-lifecycle.v1'
    || lifecycle.status !== 'compiled' || lifecycle.dispatchAuthority !== false || lifecycle.riskTier !== 'D3'
    || !SHA256_HEX.test(lifecycle.lifecycleDigest ?? '')) {
    throw new DeclaredPhaseLifecycleError('declared_lifecycle_invalid', 'declared lifecycle header is invalid');
  }
  const reconstructed = compileDeclaredPhaseLifecycleCandidate({
    graph,
    settlements: lifecycle.settlements,
    candidate: {
      schema: 'apc-declared-phase-lifecycle-candidate.v1',
      graphDigest: lifecycle.graphDigest,
      resourceClass: lifecycle.resourceClass,
      invocationContract: lifecycle.invocationContract,
      phases: lifecycle.phases.map(phase => ({
        effectNodeId: phase.effectNodeId,
        settlementDigest: phase.settlementDigest,
        guard: phase.guard?.kind === 'precondition_status'
          ? {
              kind: phase.guard.kind,
              nodeId: phase.guard.nodeId,
              expectedStatus: phase.guard.expectedStatus,
            }
          : phase.guard?.kind === 'precondition_correlation_absence'
            ? {
                kind: phase.guard.kind,
                nodeId: phase.guard.nodeId,
              }
            : {
              kind: phase.guard?.kind,
              nodeId: phase.guard?.nodeId,
              identity: {
                observedOutput: phase.guard?.identity?.observed?.output,
                expected: phase.guard?.identity?.expected,
              },
              state: Array.isArray(phase.guard?.state)
                ? phase.guard.state.map(assertion => ({
                    observedOutput: assertion?.observed?.output,
                    expected: assertion?.expected,
                  }))
                : phase.guard?.state,
            },
      })),
    },
  });
  if (canonicalJson(reconstructed) !== canonicalJson(lifecycle)) {
    throw new DeclaredPhaseLifecycleError(
      'declared_lifecycle_digest_mismatch',
      'declared lifecycle does not match its canonical graph, settlements, guards, and digest',
    );
  }
  return lifecycle;
}

function runtimeArguments(graph, values) {
  if (!values || typeof values !== 'object' || Array.isArray(values)
    || canonicalJson(Object.keys(values).sort()) !== canonicalJson(graph.inputContract.names)
    || graph.inputContract.names.some(name => (
      typeof values[name] !== 'string'
      || Buffer.byteLength(values[name], 'utf8') > graph.inputContract.maximumUtf8BytesEach
    ))) {
    throw new DeclaredPhaseLifecycleError(
      'declared_lifecycle_guard_arguments_invalid',
      'declared lifecycle guard arguments do not match the graph contract',
    );
  }
  return values;
}

function runtimeProjectionValue(graph, projections, reference) {
  const node = graph.nodes.find(item => item.id === reference.nodeId);
  const declared = node?.response.outputs.find(item => item.name === reference.output);
  if (!declared || !(projections instanceof Map) || !projections.has(reference.nodeId)) {
    throw new DeclaredPhaseLifecycleError(
      'declared_lifecycle_guard_projection_missing',
      `verified guard projection is missing for ${reference.nodeId}.${reference.output}`,
    );
  }
  try {
    return resolveOperationGraphVerifiedProjectionValue(graph, {
      nodeId: reference.nodeId,
      selector: declared.selector,
      record: projections.get(reference.nodeId),
    });
  } catch (error) {
    throw new DeclaredPhaseLifecycleError(
      'declared_lifecycle_guard_projection_invalid',
      error.message,
    );
  }
}

function runtimeExpected(graph, projections, values, expected) {
  if (expected.kind === 'literal') return expected.value;
  if (expected.kind === 'argument') return values[expected.name];
  if (expected.kind === 'response') return runtimeProjectionValue(graph, projections, expected);
  throw new DeclaredPhaseLifecycleError(
    'declared_lifecycle_guard_invalid',
    'declared lifecycle guard expected value kind is invalid',
  );
}

export function evaluateDeclaredPhaseGuard({
  graph,
  lifecycle,
  phaseIndex,
  arguments: values = {},
  projections = new Map(),
  response = null,
} = {}) {
  validateDeclaredPhaseLifecycle(graph, lifecycle);
  const phase = lifecycle.phases[phaseIndex];
  if (!phase || phase.index !== phaseIndex) {
    throw new DeclaredPhaseLifecycleError(
      'declared_lifecycle_guard_phase_invalid',
      'declared lifecycle guard phase is invalid',
    );
  }
  if (phase.guard.kind === 'precondition_status') {
    const guardNode = graph.nodes.find(node => node.id === phase.guard.nodeId);
    const baseline = lifecycleBaselineEvidence(guardNode?.evidence, 'runtime guard');
    exactKeys(response, baseline
      ? ['body', 'headers', 'nodeId', 'requestDigest', 'responseSha256', 'status', 'verified']
      : ['nodeId', 'requestDigest', 'responseSha256', 'status', 'verified'], 'guard.response');
    if (response.nodeId !== phase.guard.nodeId || response.verified !== true
      || !Number.isInteger(response.status) || !SHA256_HEX.test(response.requestDigest ?? '')
      || !SHA256_HEX.test(response.responseSha256 ?? '')) {
      throw new DeclaredPhaseLifecycleError(
        'declared_lifecycle_guard_response_invalid',
        'declared lifecycle status guard response is unverified or detached',
      );
    }
    let observedFingerprint = null;
    if (baseline) {
      try {
        observedFingerprint = fingerprintClientFlowLifecycleOutcome({
          status: response.status,
          body: response.body,
          headers: response.headers,
        });
      } catch (error) {
        throw new DeclaredPhaseLifecycleError(
          error.code ?? 'declared_lifecycle_baseline_response_invalid',
          `declared lifecycle baseline guard is invalid: ${error.message}`,
        );
      }
      if (observedFingerprint.bodySha256 !== response.responseSha256) {
        throw new DeclaredPhaseLifecycleError(
          'declared_lifecycle_guard_response_detached',
          'declared lifecycle baseline bytes differ from their verified digest',
        );
      }
    }
    const matched = response.status === phase.guard.expectedStatus
      && (!baseline || observedFingerprint.outcomeFingerprintSha256
        === baseline.provenance.outcomeFingerprintSha256);
    const core = {
      schema: 'apc-declared-phase-guard-evaluation.v1',
      lifecycleDigest: lifecycle.lifecycleDigest,
      phaseIndex,
      effectNodeId: phase.effectNodeId,
      guardNodeId: phase.guard.nodeId,
      guardKind: phase.guard.kind,
      expectedStatus: phase.guard.expectedStatus,
      observedStatus: response.status,
      requestDigest: response.requestDigest,
      responseSha256: response.responseSha256,
      ...(baseline ? {
        expectedOutcomeFingerprintSha256:
          baseline.provenance.outcomeFingerprintSha256,
        observedOutcomeFingerprintSha256:
          observedFingerprint.outcomeFingerprintSha256,
      } : {}),
      assertions: [],
      outcome: matched ? 'satisfied' : 'unknown',
    };
    return { ...core, evaluationDigest: sha256(canonicalJson(core)) };
  }
  if (phase.guard.kind === 'precondition_correlation_absence') {
    runtimeArguments(graph, values);
    const record = projections instanceof Map ? projections.get(phase.guard.nodeId) : null;
    exactKeys(
      record,
      ['projection', 'requestDigest', 'responseSha256', 'verified'],
      'guard.projection',
    );
    if (record.verified !== true || !SHA256_HEX.test(record.requestDigest ?? '')
      || !SHA256_HEX.test(record.responseSha256 ?? '')) {
      throw new DeclaredPhaseLifecycleError(
        'declared_lifecycle_guard_projection_invalid',
        'declared lifecycle correlation guard projection is unverified or detached',
      );
    }
    validateOperationGraphResponseProjection(graph, record.projection);
    const observed = record.projection.correlationEvaluation;
    const passed = observed?.correlationDigest === phase.guard.correlationDigest
      && observed?.matchCount === 0;
    const core = {
      schema: 'apc-declared-phase-guard-evaluation.v1',
      lifecycleDigest: lifecycle.lifecycleDigest,
      phaseIndex,
      effectNodeId: phase.effectNodeId,
      guardNodeId: phase.guard.nodeId,
      guardKind: phase.guard.kind,
      expectedStatus: null,
      observedStatus: null,
      requestDigest: record.requestDigest,
      responseSha256: record.responseSha256,
      assertions: [{
        index: 0,
        kind: 'absence',
        observed: { nodeId: phase.guard.nodeId, output: '__apc_correlation' },
        actualDigest: sha256(canonicalJson(observed)),
        expectedDigest: sha256(canonicalJson({
          correlationDigest: phase.guard.correlationDigest,
          matchCount: 0,
        })),
        passed,
      }],
      outcome: passed ? 'satisfied' : 'unknown',
    };
    return { ...core, evaluationDigest: sha256(canonicalJson(core)) };
  }
  const args = runtimeArguments(graph, values);
  const assertions = [phase.guard.identity, ...phase.guard.state].map((assertion, index) => {
    const actual = runtimeProjectionValue(graph, projections, assertion.observed);
    const wanted = runtimeExpected(graph, projections, args, assertion.expected);
    return {
      index,
      kind: index === 0 ? 'identity' : 'state',
      observed: assertion.observed,
      actualDigest: sha256(canonicalJson(actual)),
      expectedDigest: sha256(canonicalJson(wanted)),
      passed: typeof actual === typeof wanted && canonicalJson(actual) === canonicalJson(wanted),
    };
  });
  const core = {
    schema: 'apc-declared-phase-guard-evaluation.v1',
    lifecycleDigest: lifecycle.lifecycleDigest,
    phaseIndex,
    effectNodeId: phase.effectNodeId,
    guardNodeId: phase.guard.nodeId,
    guardKind: phase.guard.kind,
    expectedStatus: null,
    observedStatus: null,
    requestDigest: projections.get(phase.guard.nodeId)?.requestDigest ?? null,
    responseSha256: projections.get(phase.guard.nodeId)?.responseSha256 ?? null,
    assertions,
    outcome: assertions.every(assertion => assertion.passed) ? 'satisfied' : 'unknown',
  };
  return { ...core, evaluationDigest: sha256(canonicalJson(core)) };
}
