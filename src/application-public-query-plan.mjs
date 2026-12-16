import { requireExperimentalTaskPlanning } from './experimental-task-planning.mjs';
import { createHash } from 'node:crypto';
import { canonicalJson } from './canonical-json.mjs';
import { analyzeApplicationFormJsonPostFlows } from './application-form-request-flow.mjs';
import { deriveApplicationFormPresentation } from './application-form-presentation.mjs';
import { outputCandidates } from './application-intent-output.mjs';
import { compileBindingConstraint } from './public-protocol.mjs';
import { deriveApplicationQuerySourceClosure } from './application-public-query-source-closure.mjs';

const sha256 = value => createHash('sha256').update(value).digest('hex');
const digest = value => sha256(canonicalJson(value));
const clone = value => JSON.parse(canonicalJson(value));
const plain = value => value !== null && typeof value === 'object' && !Array.isArray(value)
  && [Object.prototype, null].includes(Object.getPrototypeOf(value));
const exact = (value, fields) => plain(value)
  && canonicalJson(Object.keys(value).sort()) === canonicalJson([...fields].sort());
const fail = code => { throw Object.assign(new Error(code), { code }); };

function instruction(value) {
  if (typeof value !== 'string' || !value.trim() || Buffer.byteLength(value) > 2048) fail('application_query_intent_invalid');
  return value.trim();
}

function checkedSource(item) {
  if (!item || !Buffer.isBuffer(item.body) || item.body.length > 4 * 1024 * 1024
    || item.bodySha256 !== sha256(item.body)) fail('application_query_source_bytes_invalid');
  const url = new URL(item.url ?? item.finalUrl);
  if (url.protocol !== 'https:' || url.username || url.password) fail('application_query_source_url_invalid');
  const text = item.body.toString('utf8');
  if (!Buffer.from(text).equals(item.body)) fail('application_query_source_utf8_invalid');
  return { url: url.href, body: item.body, bodySha256: item.bodySha256,
    bodyExposure: item.bodyExposure,
    credentialAccess: item.credentialAccess ?? item.publisherStorage?.credentialAccess,
    responseReferrerPolicy: item.headers?.['referrer-policy'] ?? item.responseReferrerPolicy ?? null };
}

function formCandidate(entry, artifact, flow, artifactSetSha256, sourceClosure) {
  const presentation = deriveApplicationFormPresentation({ entry, flow });
  if (!presentation) fail('application_query_presentation_unclosed');
  const target = new URL(flow.template, entry.url);
  if (target.protocol !== 'https:' || target.origin !== new URL(entry.url).origin
    || target.username || target.password || target.hash) fail('application_query_destination_unclosed');
  const core = {
    schema: 'apc-application-public-query-candidate.v1',
    entry: { url: entry.url, bodySha256: entry.bodySha256, responseReferrerPolicy: entry.responseReferrerPolicy },
    source: { url: artifact.url, bodySha256: artifact.bodySha256 },
    artifactSetSha256, sourceClosure, flow, presentation, targetUrl: target.href,
    candidateOnly: true, dispatchAuthority: false, applicationTruthProved: false,
  };
  return { ...core, candidateDigest: digest(core) };
}

export function deriveApplicationPublicQueryCandidates({ entry, artifacts, artifactSetSha256, acquisitionClosure }) {
  if (!/^[a-f0-9]{64}$/u.test(artifactSetSha256 ?? '') || !Array.isArray(artifacts)
    || artifacts.length > 128) fail('application_query_artifact_set_invalid');
  const currentEntry = checkedSource(entry);
  const currentArtifacts = artifacts.map(checkedSource);
  const sourceClosure = deriveApplicationQuerySourceClosure({
    entry: currentEntry, artifacts: currentArtifacts, acquisitionClosure,
  });
  if (sourceClosure.status !== 'closed') return { candidates: [], failures: [{
    reasonCode: sourceClosure.reasonCode ?? 'application_query_source_closure_unproved',
  }] };
  const candidates = [], failures = [];
  for (const artifact of currentArtifacts) {
    const analysis = analyzeApplicationFormJsonPostFlows({ source: artifact.body.toString('utf8') });
    for (const flow of analysis.flows) {
      try { candidates.push(formCandidate(currentEntry, artifact, flow, artifactSetSha256, sourceClosure)); }
      catch (error) { failures.push({ sourceUrl: artifact.url, reasonCode: error.code ?? error.message }); }
    }
    failures.push(...analysis.failures.map(item => ({ sourceUrl: artifact.url, ...item })));
  }
  return { candidates, failures };
}

function packets(candidate, intent) {
  const normalized = instruction(intent);
  const inputs = candidate.presentation.inputs.map(input => ({
    ...input, candidateId: `input:${digest({ candidateDigest: candidate.candidateDigest, input }).slice(0, 32)}`,
  }));
  const inputCore = { schema: 'apc-application-intent-input-packet.v1', instruction: normalized,
    candidates: inputs.map(item => ({ candidateId: item.candidateId, label: item.inputLabel })) };
  const outputs = candidate.flow.renderedOutputs.flatMap(output => {
    const presented = candidate.presentation.outputPresentations.find(item => item.target.id === output.target.id);
    if (!presented) fail('application_query_output_presentation_missing');
    const observationId = `observation:${digest({ source: candidate.source, target: output.target }).slice(0, 32)}`;
    const projectionDigest = digest({ candidateDigest: candidate.candidateDigest, output, presented });
    // Candidate generation only. Document labels are context, not synthesized
    // output bytes. Evaluation returns the source expression unchanged.
    const projection = { schema: 'apc-source-output-projection.v2', status: 'compiled',
      operationId: candidate.candidateDigest, projectionDigest, candidateOnly: true,
      dispatchAuthority: false, semanticAuthority: false, metadata: [],
      output: { kind: 'text_expression', expression: output.expression } };
    return outputCandidates(projection).map(item => {
      const displayPattern = presented.label === null
        ? `${item.displayPattern} (unlabeled source-declared output)`
        : `${presented.label} ${item.displayPattern}`;
      return { ...item, observationId, displayPattern };
    });
  });
  if (!inputs.length || !outputs.length || inputs.length > 16 || outputs.length > 64) fail('application_query_candidates_unclosed');
  const outputCore = { schema: 'apc-application-intent-output-packet.v1', instruction: normalized,
    operationId: candidate.candidateDigest, projectionDigest: digest(candidate.flow.renderedOutputs),
    artifactSetSha256: candidate.artifactSetSha256,
    candidates: outputs.map(item => ({ candidateId: item.candidateId, kind: item.kind,
      selectedPart: item.selectedPart, displayPattern: item.displayPattern, candidateSha256: digest(item) })) };
  return { inputs, outputs, input: { ...inputCore, packetSha256: digest(inputCore) },
    output: { ...outputCore, packetSha256: digest(outputCore) } };
}

function copiedInputs(proposal, packet, inputs) {
  if (!exact(proposal, ['packetSha256', 'bindings']) || proposal.packetSha256 !== packet.packetSha256
    || !Array.isArray(proposal.bindings) || proposal.bindings.length !== inputs.length) fail('application_query_input_unresolved');
  if (proposal.bindings.filter(binding => binding?.copiedText === packet.instruction).length > 1) {
    fail('application_query_input_copy_invalid');
  }
  const used = new Set();
  return proposal.bindings.map(binding => {
    if (!exact(binding, ['candidateId', 'copiedText']) || typeof binding.copiedText !== 'string'
      || !binding.copiedText.trim() || Buffer.byteLength(binding.copiedText) > 1024) fail('application_query_input_copy_invalid');
    const input = inputs.find(item => item.candidateId === binding.candidateId);
    const start = packet.instruction.indexOf(binding.copiedText);
    if (!input || used.has(input.argumentName) || start < 0
      || packet.instruction.indexOf(binding.copiedText, start + 1) !== -1) fail('application_query_input_copy_invalid');
    used.add(input.argumentName);
    return { candidateId: input.candidateId, argumentName: input.argumentName,
      start, end: start + binding.copiedText.length, spanUnit: 'utf16-code-unit', transform: input.transform };
  });
}

function selectedOutput(proposal, packet, outputs) {
  if (!exact(proposal, ['packetSha256', 'candidateId']) || proposal.packetSha256 !== packet.packetSha256
    || !outputs.some(item => item.candidateId === proposal.candidateId)) fail('application_query_output_unresolved');
  return clone(outputs.find(item => item.candidateId === proposal.candidateId));
}


function inputValues(candidate, intent, bindings) {
  const constraints = [];
  const values = Object.fromEntries(bindings.map(item => {
    const input = candidate.presentation.inputs.find(input => input.argumentName === item.argumentName);
    const declared = input.constraint;
    // Native text/search controls sanitize line breaks before value reads.
    const value = intent.slice(item.start, item.end).replace(/[\r\n]/gu, '');
    constraints.push(compileBindingConstraint({ value, control: {
      name: declared.controlName, type: declared.controlType, required: declared.required,
      minLength: declared.minLength === null ? null : String(declared.minLength),
      maxLength: declared.maxLength === null ? null : String(declared.maxLength),
      pattern: declared.pattern,
    } }));
    return [item.argumentName, item.transform === 'trim' ? value.trim() : value];
  }));
  return { arguments: values, constraints };
}

export async function compileApplicationPublicQueryPlan(input, { experimentalTaskPlanning } = {}) {
  requireExperimentalTaskPlanning(experimentalTaskPlanning);
  const { compileApplicationPublicQueryPlanImplementation } = await import('./experimental/task-planning/application-public-query-planner.mjs');
  return compileApplicationPublicQueryPlanImplementation(input, {
    deriveApplicationPublicQueryCandidates, packets, copiedInputs, inputValues, selectedOutput, instruction, digest,
  }, { experimentalTaskPlanning });
}

export function validateApplicationPublicQueryPlan({ plan, intent, sourceArtifacts, artifactSetSha256 }) {
  if (!exact(plan, ['schema', 'candidate', 'intent', 'inputPacketSha256', 'outputPacketSha256', 'inputBinding',
    'outputSelection', 'dispatchAuthority', 'applicationTruthProved', 'planDigest'])
    || plan.schema !== 'apc-application-public-query-plan.v1' || plan.intent !== instruction(intent)
    || plan.dispatchAuthority !== false || plan.applicationTruthProved !== false
    || plan.candidate.artifactSetSha256 !== artifactSetSha256) fail('application_query_plan_invalid');
  const { planDigest, ...core } = plan;
  if (digest(core) !== planDigest) fail('application_query_plan_digest_invalid');
  if (!Array.isArray(sourceArtifacts)) fail('application_query_current_source_missing');
  const current = sourceArtifacts.map(checkedSource);
  if (new Set(current.map(item => item.url)).size !== current.length) fail('application_query_current_source_ambiguous');
  const entry = current.find(item => item.url === plan.candidate.entry.url);
  const source = current.find(item => item.url === plan.candidate.source.url);
  if (!entry || !source) fail('application_query_current_source_missing');
  const currentEntry = checkedSource(entry), currentSource = checkedSource(source);
  if (currentEntry.bodySha256 !== plan.candidate.entry.bodySha256
    || currentSource.bodySha256 !== plan.candidate.source.bodySha256) fail('application_query_source_drift');
  const analysis = analyzeApplicationFormJsonPostFlows({ source: currentSource.body.toString('utf8') });
  const flow = analysis.flows.find(item => item.flowDigest === plan.candidate.flow.flowDigest);
  if (!flow || analysis.failures.length) fail('application_query_source_retranslation_failed');
  const sourceSet = plan.candidate.sourceClosure?.sourceSet;
  if (!Array.isArray(sourceSet) || !sourceSet.length) fail('application_query_source_closure_missing');
  const allSources = sourceSet.map(expected => {
    const item = current.find(item => item.url === expected.url && item.bodySha256 === expected.bodySha256);
    if (!item) fail('application_query_current_source_missing');
    return item;
  });
  const sourceClosure = deriveApplicationQuerySourceClosure({ entry: currentEntry, artifacts: allSources,
    acquisitionClosure: plan.candidate.sourceClosure.acquisitionClosure });
  if (sourceClosure.status !== 'closed') fail(sourceClosure.reasonCode ?? 'application_query_source_closure_unproved');
  const candidate = formCandidate(currentEntry, currentSource, flow, artifactSetSha256, sourceClosure);
  if (canonicalJson(candidate) !== canonicalJson(plan.candidate)) fail('application_query_candidate_drift');
  const packet = packets(candidate, intent);
  const proposal = { packetSha256: packet.input.packetSha256, bindings: plan.inputBinding.map(item => {
    if (!Number.isSafeInteger(item.start) || !Number.isSafeInteger(item.end) || item.start < 0
      || item.end <= item.start || item.end > plan.intent.length) fail('application_query_span_invalid');
    return { candidateId: item.candidateId, copiedText: plan.intent.slice(item.start, item.end) };
  }) };
  const bindings = copiedInputs(proposal, packet.input, packet.inputs);
  const output = selectedOutput({ packetSha256: packet.output.packetSha256,
    candidateId: plan.outputSelection.candidateId }, packet.output, packet.outputs);
  if (plan.inputPacketSha256 !== packet.input.packetSha256 || plan.outputPacketSha256 !== packet.output.packetSha256
    || canonicalJson(bindings) !== canonicalJson(plan.inputBinding)
    || canonicalJson(output) !== canonicalJson(plan.outputSelection)) fail('application_query_interpretation_drift');
  return { candidate, ...inputValues(candidate, plan.intent, bindings), outputSelection: output };
}

export function evaluateApplicationQueryOutputs({ plan, responseBody }) {
  if (!plain(responseBody)) fail('application_query_response_not_object');
  let leaves = 0;
  function evaluate(expression, depth = 0) {
    if (depth > 8) fail('application_query_output_depth');
    if (expression.kind === 'concat') return evaluate(expression.left, depth + 1) + evaluate(expression.right, depth + 1);
    if (++leaves > 512) fail('application_query_output_budget');
    if (expression.kind === 'literal') return expression.value;
    if (expression.kind === 'body_property') {
      const descriptor = Object.getOwnPropertyDescriptor(responseBody, expression.bodyKey);
      if (!descriptor || !Object.hasOwn(descriptor, 'value') || typeof descriptor.value !== 'string') {
        fail('application_query_output_value_invalid');
      }
      return descriptor.value;
    }
    if (expression.kind !== 'body_path' || !Array.isArray(expression.path)
      || expression.path.length < 2 || expression.path.length > 8) fail('application_query_output_value_invalid');
    let current = responseBody;
    for (const part of expression.path) {
      if (typeof part !== 'string' || !part || Buffer.byteLength(part, 'utf8') > 256
        || ['__proto__', 'prototype', 'constructor'].includes(part)
        || current === null || typeof current !== 'object' || Array.isArray(current)
        || ![Object.prototype, null].includes(Object.getPrototypeOf(current))) {
        fail('application_query_output_value_invalid');
      }
      const descriptor = Object.getOwnPropertyDescriptor(current, part);
      if (!descriptor || !Object.hasOwn(descriptor, 'value')) fail('application_query_output_value_invalid');
      current = descriptor.value;
    }
    if (typeof current !== 'string') fail('application_query_output_value_invalid');
    return current;
  }
  const observations = Object.create(null);
  for (const output of plan.candidate.flow.renderedOutputs) {
    const id = `observation:${digest({ source: plan.candidate.source, target: output.target }).slice(0, 32)}`;
    observations[id] = evaluate(output.expression);
  }
  return { value: evaluate(plan.outputSelection.expression), observations,
    qualification: 'source_declared_representation_not_independent_application_truth',
    actualDomExecution: false, applicationTruthProved: false };
}
