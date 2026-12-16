import { createHash } from 'node:crypto';
import { types as utilTypes } from 'node:util';

import { parse as parseHtml } from 'parse5';

import { canonicalJson } from './canonical-json.mjs';
import { requireExperimentalTaskPlanning } from './experimental-task-planning.mjs';
import {
  evaluateSourceTextExpression,
  sourceTextExpressionAccessPaths,
  sourceTextExpressionProperties,
  validateSourceTextExpression,
} from './source-text-expression.mjs';

const SHA256 = /^[a-f0-9]{64}$/u;
const MAX_DOCUMENT_BYTES = 2 * 1024 * 1024;
const MAX_OUTPUTS = 16;
const MAX_ID_BYTES = 256;
const MAX_CONTEXT_TEXT_BYTES = 512;
const MAX_HEADINGS = 4;
const MAX_DOCUMENT_NODES = 10_000;
const MAX_DOCUMENT_DEPTH = 256;
const MAX_VALUE_BYTES = 4096;
const MAX_INTENT_BYTES = 2048;
const MAX_DISPLAY_BYTES = ((MAX_CONTEXT_TEXT_BYTES * (MAX_HEADINGS + 1)) + MAX_ID_BYTES) * 6 + 2048;
const RESERVED_BODY_KEYS = new Set(['__proto__', 'constructor', 'prototype']);
const PATH_HINT_QUALIFICATION = 'untrusted_public_source_identifiers_not_visible_label_or_application_truth';

const hash = value => createHash('sha256').update(value).digest('hex');
const digest = value => hash(canonicalJson(value));
const clone = value => JSON.parse(canonicalJson(value));
const plain = value => value !== null && typeof value === 'object' && !Array.isArray(value)
  && !utilTypes.isProxy(value) && [Object.prototype, null].includes(Object.getPrototypeOf(value));
const exact = (value, keys) => plain(value)
  && canonicalJson(Object.keys(value).sort()) === canonicalJson([...keys].sort());

export class ApplicationPageDataOutputError extends Error {
  constructor(code) {
    super(code);
    this.name = 'ApplicationPageDataOutputError';
    this.code = code;
  }
}

const fail = code => { throw new ApplicationPageDataOutputError(code); };

function deepFreeze(value) {
  if (value && typeof value === 'object' && !Object.isFrozen(value)) {
    for (const child of Object.values(value)) deepFreeze(child);
    Object.freeze(value);
  }
  return value;
}

function bounded(value, code, maximum = MAX_ID_BYTES, { nullable = false } = {}) {
  if (nullable && value === null) return null;
  if (typeof value !== 'string' || !value || Buffer.byteLength(value, 'utf8') > maximum) fail(code);
  return value;
}

function exactAccessPath(value, expected, code) {
  if (!Array.isArray(value) || utilTypes.isProxy(value) || Object.getPrototypeOf(value) !== Array.prototype
    || !Array.isArray(expected) || value.length !== expected.length || value.length < 1 || value.length > 8
    || Object.getOwnPropertySymbols(value).length !== 0) fail(code);
  const names = Object.getOwnPropertyNames(value);
  if (names.length !== value.length + 1 || !names.includes('length')) fail(code);
  for (let index = 0; index < value.length; index += 1) {
    const descriptor = Object.getOwnPropertyDescriptor(value, String(index));
    if (!descriptor || !descriptor.enumerable || !Object.hasOwn(descriptor, 'value')
      || bounded(descriptor.value, code) !== expected[index] || RESERVED_BODY_KEYS.has(descriptor.value)) fail(code);
  }
  return expected;
}

function checkedDigest(value, code) {
  if (!SHA256.test(value ?? '')) fail(code);
  return value;
}

function checkedIntent(value) {
  if (typeof value !== 'string' || !value.trim() || Buffer.byteLength(value, 'utf8') > MAX_INTENT_BYTES) {
    fail('application_page_data_output_intent_invalid');
  }
  return value.trim();
}

function checkedUrl(value, code) {
  let parsed;
  try { parsed = new URL(value); } catch { fail(code); }
  if (!['http:', 'https:'].includes(parsed.protocol) || parsed.username || parsed.password || parsed.hash) fail(code);
  return parsed.href;
}

function exactEntry(entry) {
  if (!plain(entry) || !exact(entry, ['body', 'bodySha256', 'url']) || !Buffer.isBuffer(entry.body)
    || entry.body.length > MAX_DOCUMENT_BYTES || !SHA256.test(entry.bodySha256 ?? '') || hash(entry.body) !== entry.bodySha256) {
    fail('application_page_data_output_entry_invalid');
  }
  const text = entry.body.toString('utf8');
  if (!Buffer.from(text, 'utf8').equals(entry.body)) fail('application_page_data_output_entry_invalid');
  return { url: checkedUrl(entry.url, 'application_page_data_output_entry_invalid'), bodySha256: entry.bodySha256, text };
}

function exactNetworkEvidence(operation, flow, evidence = operation?.evidence) {
  if (!plain(operation) || !bounded(operation.id, 'application_page_data_output_operation_invalid')
    || !Array.isArray(evidence)) fail('application_page_data_output_operation_invalid');
  if (evidence.filter(item => item?.role === 'network-call').length !== 1) {
    fail('application_page_data_output_network_evidence_invalid');
  }
  const matches = evidence.filter(item => plain(item) && item.role === 'network-call'
    && item.provenance?.mode === 'direct' && item.sourceUrl === flow.source.url
    && item.provenance?.bundleUrl === flow.source.url && item.provenance?.bundleSha256 === flow.source.bodySha256
    && Number.isInteger(item.byteStart) && Number.isInteger(item.byteEnd) && item.byteStart >= 0 && item.byteEnd > item.byteStart
    && SHA256.test(item.sha256 ?? ''));
  const anchors = Array.isArray(flow.anchors) ? flow.anchors.filter(item => plain(item) && item.role === 'network-call'
    && Number.isInteger(item.byteStart) && Number.isInteger(item.byteEnd) && item.byteStart >= 0 && item.byteEnd > item.byteStart
    && SHA256.test(item.sha256 ?? '')) : [];
  if (matches.length !== 1 || anchors.length !== 1 || matches[0].byteStart !== anchors[0].byteStart
    || matches[0].byteEnd !== anchors[0].byteEnd || matches[0].sha256 !== anchors[0].sha256) {
    fail('application_page_data_output_network_evidence_invalid');
  }
  return clone(matches[0]);
}

function exactFlow(flow, entry) {
  if (!plain(flow) || flow.schema !== 'apc-application-page-data-read-flow.v1'
    || !SHA256.test(flow.flowDigest ?? '') || flow.candidateOnly !== true || flow.dispatchAuthority !== false
    || flow.applicationTruthProved !== false || !exact(flow.source, ['bodySha256', 'url'])
    || !exact(flow.document, ['bodySha256', 'url']) || !SHA256.test(flow.source.bodySha256 ?? '')
    || !SHA256.test(flow.document.bodySha256 ?? '') || !Array.isArray(flow.renderedOutputs)
    || flow.renderedOutputs.length < 1 || flow.renderedOutputs.length > MAX_OUTPUTS) {
    fail('application_page_data_output_flow_invalid');
  }
  const { flowDigest, ...core } = flow;
  if (digest(core) !== flowDigest || checkedUrl(flow.source.url, 'application_page_data_output_flow_invalid') !== flow.source.url
    || checkedUrl(flow.document.url, 'application_page_data_output_flow_invalid') !== entry.url
    || flow.document.bodySha256 !== entry.bodySha256) fail('application_page_data_output_flow_invalid');
  const targets = new Set();
  const outputs = flow.renderedOutputs.map((item, index) => {
    if (!plain(item) || !exact(item.target, ['kind', 'selector']) || item.target.kind !== 'document_query_selector') {
      fail('application_page_data_output_flow_invalid');
    }
    const selector = bounded(item.target.selector, 'application_page_data_output_target_invalid');
    let expression;
    let bodyProperties;
    let accessPaths;
    try {
      expression = validateSourceTextExpression(item.expression);
      bodyProperties = sourceTextExpressionProperties(expression);
      accessPaths = sourceTextExpressionAccessPaths(expression);
    } catch { fail('application_page_data_output_flow_invalid'); }
    if (accessPaths.length < 1 || targets.has(selector)) fail('application_page_data_output_flow_invalid');
    for (const bodyKey of bodyProperties) {
      bounded(bodyKey, 'application_page_data_output_body_key_invalid');
      if (RESERVED_BODY_KEYS.has(bodyKey)) fail('application_page_data_output_flow_invalid');
    }
    targets.add(selector);
    for (const path of accessPaths) {
      if (!Array.isArray(path) || path.length < 1 || path.length > 8
        || path.some(bodyKey => typeof bodyKey !== 'string' || !bodyKey || RESERVED_BODY_KEYS.has(bodyKey)
          || Buffer.byteLength(bodyKey, 'utf8') > MAX_ID_BYTES)) fail('application_page_data_output_flow_invalid');
    }
    return { index, selector, expression, bodyProperties, accessPaths,
      ...(expression.kind === 'body_property' ? { bodyKey: expression.bodyKey } : {}) };
  });
  return { flowDigest, source: clone(flow.source), document: clone(flow.document), anchors: clone(flow.anchors), outputs };
}

function textContext(node, kind, inheritedHidden = false) {
  const attrs = Object.fromEntries((node.attrs ?? []).map(item => [item.name, item.value]));
  const hidden = inheritedHidden || node.tagName === 'template' || Object.hasOwn(attrs, 'hidden') || Object.hasOwn(attrs, 'inert');
  const childNodes = node.childNodes ?? [];
  if (!node.sourceCodeLocation || childNodes.length === 0 || !childNodes.every(child => child.nodeName === '#text'
    && child.sourceCodeLocation && typeof child.value === 'string')) return null;
  const text = childNodes.map(child => child.value).join('').trim();
  if (!text || Buffer.byteLength(text, 'utf8') > MAX_CONTEXT_TEXT_BYTES) return null;
  return {
    kind,
    text,
    visibility: hidden ? 'hidden_or_inert_document_context_not_visible_label' : 'document_text_visibility_unverified_not_visible_label',
  };
}

function deriveDocumentContext(entry) {
  const errors = [];
  let document;
  try {
    document = parseHtml(entry.text, {
      scriptingEnabled: true, sourceCodeLocationInfo: true,
      onParseError: error => errors.push(error),
    });
  } catch { fail('application_page_data_output_document_context_invalid'); }
  if (errors.some(error => error.code !== 'missing-doctype')) fail('application_page_data_output_document_context_invalid');
  let title = null;
  const headings = [];
  const pending = [{ node: document, hidden: false, depth: 0 }];
  let visited = 0;
  while (pending.length > 0) {
    const { node, hidden, depth } = pending.pop();
    if (++visited > MAX_DOCUMENT_NODES || depth > MAX_DOCUMENT_DEPTH) {
      fail('application_page_data_output_document_context_invalid');
    }
    if (!node || typeof node !== 'object') continue;
    const tag = String(node.tagName ?? '').toLowerCase();
    const attrs = Object.fromEntries((node.attrs ?? []).map(item => [item.name, item.value]));
    const nestedHidden = hidden || tag === 'template' || Object.hasOwn(attrs, 'hidden') || Object.hasOwn(attrs, 'inert');
    if (tag === 'title' && title === null) title = textContext(node, 'document_title', nestedHidden);
    if (/^h[1-6]$/u.test(tag) && headings.length < MAX_HEADINGS) {
      const context = textContext(node, `document_${tag}`, nestedHidden);
      if (context !== null) headings.push(context);
    }
    const children = node.childNodes ?? [];
    for (let index = children.length - 1; index >= 0; index -= 1) {
      pending.push({ node: children[index], hidden: nestedHidden, depth: depth + 1 });
    }
    // Template contents are not document descendants. Their title/heading
    // elements must not impersonate this document's own context.
  }
  return { title, headings };
}

function planOutputs(operationId, flow, schema) {
  if (schema === 'apc-application-page-data-output-plan.v1') return flow.outputs.map(output => {
    const selectedPart = `part-${output.index}`;
    const identity = { operationId, flowDigest: flow.flowDigest, selectedPart, bodyKey: output.bodyKey };
    return {
      outputId: `page-data-output:${digest(identity).slice(0, 32)}`,
      targetId: `page-data-target:${digest({ ...identity, role: 'target' }).slice(0, 32)}`,
      expression: { kind: 'body_property', bodyKey: output.bodyKey },
      sourcePropertyHint: {
        kind: 'public_body_property_name', value: output.bodyKey,
        qualification: 'untrusted_public_source_identifier_not_visible_label_or_application_truth',
      },
      selectedPart,
    };
  });
  if (schema === 'apc-application-page-data-output-plan.v2') return flow.outputs.map(output => {
    const selectedPart = `part-${output.index}`;
    const identity = { operationId, flowDigest: flow.flowDigest, selectedPart, expression: output.expression };
    return {
      outputId: `page-data-output:${digest(identity).slice(0, 32)}`,
      targetId: `page-data-target:${digest({ ...identity, role: 'target' }).slice(0, 32)}`,
      expression: clone(output.expression),
      sourcePropertyHints: output.bodyProperties.map(bodyKey => ({
        kind: 'public_body_property_name', value: bodyKey,
        qualification: 'untrusted_public_source_identifier_not_visible_label_or_application_truth',
      })),
      selectedPart,
    };
  });
  return flow.outputs.map(output => {
    const selectedPart = `part-${output.index}`;
    const identity = { operationId, flowDigest: flow.flowDigest, selectedPart, expression: output.expression };
    return {
      outputId: `page-data-output:${digest(identity).slice(0, 32)}`,
      targetId: `page-data-target:${digest({ ...identity, role: 'target' }).slice(0, 32)}`,
      expression: clone(output.expression),
      sourceAccessPathHints: output.accessPaths.map(path => ({
        kind: 'public_body_access_path', path: [...path], qualification: PATH_HINT_QUALIFICATION,
      })),
      selectedPart,
    };
  });
}

function planCore({ operationId, operationEvidenceDigest, flow, entry, networkEvidence, documentContext }) {
  const schema = flow.outputs.every(output => output.expression.kind === 'body_property')
    ? 'apc-application-page-data-output-plan.v1'
    : flow.outputs.some(output => output.accessPaths.some(path => path.length > 1))
      ? 'apc-application-page-data-output-plan.v3'
      : 'apc-application-page-data-output-plan.v2';
  return {
    schema, operationId, operationEvidenceDigest,
    flowDigest: flow.flowDigest, sourceSha256: flow.source.bodySha256,
    entry: { url: entry.url, bodySha256: entry.bodySha256 }, networkEvidence, documentContext,
    outputs: planOutputs(operationId, flow, schema), candidateOnly: true, dispatchAuthority: false, applicationTruthProved: false,
  };
}

export function compilePageDataOutputPlan({ operation, flow, entry } = {}) {
  const checkedEntry = exactEntry(entry);
  const checkedFlow = exactFlow(flow, checkedEntry);
  const networkEvidence = exactNetworkEvidence(operation, checkedFlow);
  const operationId = bounded(operation.id, 'application_page_data_output_operation_invalid');
  const core = planCore({ operationId, operationEvidenceDigest: digest(operation.evidence), flow: checkedFlow,
    entry: checkedEntry, networkEvidence, documentContext: deriveDocumentContext(checkedEntry) });
  if (core.schema !== 'apc-application-page-data-output-plan.v1'
    && core.outputs.reduce((count, output) => count + 1 + (core.schema === 'apc-application-page-data-output-plan.v2'
      ? output.sourcePropertyHints.length : output.sourceAccessPathHints.length), 0) > MAX_OUTPUTS) {
    fail('application_page_data_output_candidate_budget_invalid');
  }
  return deepFreeze({ ...core, planDigest: digest(core) });
}

function validContextItem(item, kind = null) {
  return plain(item) && exact(item, ['kind', 'text', 'visibility']) && (kind === null || item.kind === kind)
    && typeof item.text === 'string' && item.text.length > 0 && Buffer.byteLength(item.text, 'utf8') <= MAX_CONTEXT_TEXT_BYTES
    && ['document_text_visibility_unverified_not_visible_label', 'hidden_or_inert_document_context_not_visible_label'].includes(item.visibility);
}

function validatePlanShape(plan, { operationId = null, operationEvidence = null } = {}) {
  const fields = ['applicationTruthProved', 'candidateOnly', 'dispatchAuthority', 'documentContext', 'entry', 'flowDigest',
    'networkEvidence', 'operationEvidenceDigest', 'operationId', 'outputs', 'planDigest', 'schema', 'sourceSha256'];
  if (!exact(plan, fields) || !['apc-application-page-data-output-plan.v1', 'apc-application-page-data-output-plan.v2', 'apc-application-page-data-output-plan.v3'].includes(plan.schema)
    || plan.candidateOnly !== true
    || plan.dispatchAuthority !== false || plan.applicationTruthProved !== false || !SHA256.test(plan.planDigest ?? '')
    || !SHA256.test(plan.flowDigest ?? '') || !SHA256.test(plan.sourceSha256 ?? '') || !SHA256.test(plan.operationEvidenceDigest ?? '')
    || !exact(plan.entry, ['bodySha256', 'url']) || !SHA256.test(plan.entry.bodySha256 ?? '')
    || !plain(plan.documentContext) || !exact(plan.documentContext, ['headings', 'title'])
    || !(plan.documentContext.title === null || validContextItem(plan.documentContext.title, 'document_title'))
    || !Array.isArray(plan.documentContext.headings) || plan.documentContext.headings.length > MAX_HEADINGS
    || !plan.documentContext.headings.every(item => validContextItem(item) && /^document_h[1-6]$/u.test(item.kind))
    || !Array.isArray(plan.outputs) || plan.outputs.length < 1 || plan.outputs.length > MAX_OUTPUTS) {
    fail('application_page_data_output_plan_invalid');
  }
  const checkedOperationId = bounded(plan.operationId, 'application_page_data_output_operation_invalid');
  if (operationId !== null && checkedOperationId !== operationId) fail('application_page_data_output_operation_invalid');
  const entryUrl = checkedUrl(plan.entry.url, 'application_page_data_output_plan_invalid');
  const evidence = operationEvidence ?? [plan.networkEvidence];
  if (operationEvidence !== null && (!Array.isArray(operationEvidence) || digest(operationEvidence) !== plan.operationEvidenceDigest)) {
    fail('application_page_data_output_operation_evidence_invalid');
  }
  const network = exactNetworkEvidence({ id: checkedOperationId, evidence }, {
    source: { url: plan.networkEvidence.sourceUrl, bodySha256: plan.sourceSha256 },
    anchors: [{ role: 'network-call', byteStart: plan.networkEvidence.byteStart, byteEnd: plan.networkEvidence.byteEnd,
      sha256: plan.networkEvidence.sha256 }],
  }, evidence);
  if (canonicalJson(network) !== canonicalJson(plan.networkEvidence)) fail('application_page_data_output_network_evidence_invalid');
  const seenOutputIds = new Set();
  const seenTargets = new Set();
  const outputs = plan.outputs.map((output, index) => {
    const legacy = plan.schema === 'apc-application-page-data-output-plan.v1';
    const paths = plan.schema === 'apc-application-page-data-output-plan.v3';
    const expectedFields = legacy
      ? ['expression', 'outputId', 'selectedPart', 'sourcePropertyHint', 'targetId']
      : paths
        ? ['expression', 'outputId', 'selectedPart', 'sourceAccessPathHints', 'targetId']
        : ['expression', 'outputId', 'selectedPart', 'sourcePropertyHints', 'targetId'];
    if (!exact(output, expectedFields)) fail('application_page_data_output_plan_invalid');
    const outputId = bounded(output.outputId, 'application_page_data_output_plan_invalid');
    const targetId = bounded(output.targetId, 'application_page_data_output_target_invalid');
    let expression;
    let bodyProperties;
    let accessPaths;
    try {
      expression = validateSourceTextExpression(output.expression);
      bodyProperties = sourceTextExpressionProperties(expression);
      accessPaths = sourceTextExpressionAccessPaths(expression);
    } catch { fail('application_page_data_output_plan_invalid'); }
    if (accessPaths.length < 1 || output.selectedPart !== `part-${index}` || seenOutputIds.has(outputId)
      || seenTargets.has(targetId) || bodyProperties.some(bodyKey => RESERVED_BODY_KEYS.has(bodyKey))) {
      fail('application_page_data_output_plan_invalid');
    }
    for (const bodyKey of bodyProperties) bounded(bodyKey, 'application_page_data_output_body_key_invalid');
    for (const path of accessPaths) exactAccessPath(path, path, 'application_page_data_output_body_key_invalid');
    if (legacy) {
      if (expression.kind !== 'body_property' || canonicalJson(expression) !== canonicalJson(output.expression)
        || !exact(output.sourcePropertyHint, ['kind', 'qualification', 'value'])
        || output.sourcePropertyHint.kind !== 'public_body_property_name'
        || output.sourcePropertyHint.qualification !== 'untrusted_public_source_identifier_not_visible_label_or_application_truth'
        || output.sourcePropertyHint.value !== expression.bodyKey) fail('application_page_data_output_plan_invalid');
    } else if (paths) {
      if (!Array.isArray(output.sourceAccessPathHints) || output.sourceAccessPathHints.length !== accessPaths.length
        || output.sourceAccessPathHints.some((hint, hintIndex) => !exact(hint, ['kind', 'path', 'qualification'])
          || hint.kind !== 'public_body_access_path' || hint.qualification !== PATH_HINT_QUALIFICATION
          || exactAccessPath(hint.path, accessPaths[hintIndex], 'application_page_data_output_plan_invalid') !== accessPaths[hintIndex])) {
        fail('application_page_data_output_plan_invalid');
      }
    } else if (!Array.isArray(output.sourcePropertyHints) || output.sourcePropertyHints.length !== bodyProperties.length
      || output.sourcePropertyHints.some((hint, hintIndex) => !exact(hint, ['kind', 'qualification', 'value'])
        || hint.kind !== 'public_body_property_name'
        || hint.qualification !== 'untrusted_public_source_identifier_not_visible_label_or_application_truth'
        || hint.value !== bodyProperties[hintIndex])) {
      fail('application_page_data_output_plan_invalid');
    }
    const identity = legacy
      ? { operationId: checkedOperationId, flowDigest: plan.flowDigest, selectedPart: output.selectedPart, bodyKey: expression.bodyKey }
      : { operationId: checkedOperationId, flowDigest: plan.flowDigest, selectedPart: output.selectedPart, expression };
    if (outputId !== `page-data-output:${digest(identity).slice(0, 32)}`
      || targetId !== `page-data-target:${digest({ ...identity, role: 'target' }).slice(0, 32)}`) {
      fail('application_page_data_output_plan_invalid');
    }
    seenOutputIds.add(outputId);
    seenTargets.add(targetId);
    return clone({ ...output, expression });
  });
  if (plan.schema === 'apc-application-page-data-output-plan.v2') {
    if (outputs.every(output => output.expression.kind === 'body_property')) fail('application_page_data_output_plan_invalid');
    if (outputs.some(output => sourceTextExpressionAccessPaths(output.expression).some(path => path.length > 1))) {
      fail('application_page_data_output_plan_invalid');
    }
    if (outputs.reduce((count, output) => count + 1 + output.sourcePropertyHints.length, 0) > MAX_OUTPUTS) {
      fail('application_page_data_output_candidate_budget_invalid');
    }
  }
  if (plan.schema === 'apc-application-page-data-output-plan.v3') {
    if (!outputs.some(output => sourceTextExpressionAccessPaths(output.expression).some(path => path.length > 1))) {
      fail('application_page_data_output_plan_invalid');
    }
    if (outputs.reduce((count, output) => count + 1 + output.sourceAccessPathHints.length, 0) > MAX_OUTPUTS) {
      fail('application_page_data_output_candidate_budget_invalid');
    }
  }
  const { planDigest, ...core } = plan;
  if (digest(core) !== planDigest) fail('application_page_data_output_plan_digest_invalid');
  return deepFreeze({ ...clone(plan), entry: { url: entryUrl, bodySha256: plan.entry.bodySha256 }, outputs });
}

export function validatePageDataOutputPlan(plan, options = {}) {
  // Structural/digest validation, not authentication. With operationEvidence,
  // also checks its exact digest. A signed consumer must FIRST retranslate the
  // current source/document and require equality with compilePageDataOutputPlan;
  // self-rehashing an invented plan cannot establish that source correspondence.
  return validatePlanShape(plan, options);
}

function candidates(plan) {
  const context = canonicalJson(plan.documentContext);
  if (plan.schema === 'apc-application-page-data-output-plan.v1') return plan.outputs.map(output => {
    const displayPattern = `untrusted public source body-property identifier, not a visible label or application truth: ${JSON.stringify(output.sourcePropertyHint.value)}; untrusted document title/heading context: ${context}; output <${output.selectedPart}>`;
    const core = { planDigest: plan.planDigest, outputId: output.outputId, kind: 'body_property_leaf',
      selectedPart: output.selectedPart, displayPattern };
    return { ...core, candidateId: `output:${digest(core).slice(0, 32)}`, candidateSha256: digest(core) };
  });
  if (plan.schema === 'apc-application-page-data-output-plan.v3') {
    const expressionPattern = (expression, parts) => {
      if (expression.kind === 'literal') return expression.value;
      if (expression.kind === 'body_property') return `<${parts.get(canonicalJson([expression.bodyKey]))}>`;
      if (expression.kind === 'body_path') return `<${parts.get(canonicalJson(expression.path))}>`;
      return `${expressionPattern(expression.left, parts)}${expressionPattern(expression.right, parts)}`;
    };
    const all = [];
    for (const output of plan.outputs) {
      const accessPaths = sourceTextExpressionAccessPaths(output.expression);
      const parts = new Map(accessPaths.map((path, index) => [canonicalJson(path), `part-${output.selectedPart.slice(5)}-${index}`]));
      const pattern = expressionPattern(output.expression, parts);
      if (Buffer.byteLength(pattern, 'utf8') > MAX_DISPLAY_BYTES) fail('application_page_data_output_plan_invalid');
      const sourceContext = `untrusted document title/heading context: ${context}; output <${output.selectedPart}>`;
      const raw = [{
        kind: 'full_rendered_text', selectedPart: `whole-${output.selectedPart}`, expression: output.expression,
        displayPattern: `untrusted complete source-declared rendered text: ${JSON.stringify(pattern)}; ${sourceContext}`,
      }, ...accessPaths.map((path, index) => {
        const direct = path.length === 1;
        const expression = direct ? { kind: 'body_property', bodyKey: path[0] } : { kind: 'body_path', path: [...path] };
        return {
          kind: direct ? 'body_property_leaf' : 'body_path_leaf', selectedPart: parts.get(canonicalJson(path)), expression,
          displayPattern: `untrusted public source body-access path, not a visible label or application truth: ${canonicalJson(path)}; untrusted static rendered context: ${JSON.stringify(pattern)}; ${sourceContext}`,
        };
      })];
      for (const item of raw) {
        const core = { planDigest: plan.planDigest, outputId: output.outputId, kind: item.kind,
          selectedPart: item.selectedPart, expression: item.expression, displayPattern: item.displayPattern };
        all.push({ ...core, candidateId: `output:${digest(core).slice(0, 32)}`, candidateSha256: digest(core) });
      }
    }
    if (all.length > MAX_OUTPUTS) fail('application_page_data_output_candidate_budget_invalid');
    return all;
  }
  const expressionPattern = (expression, parts) => {
    if (expression.kind === 'literal') return expression.value;
    if (expression.kind === 'body_property') return `<${parts.get(expression.bodyKey)}>`;
    return `${expressionPattern(expression.left, parts)}${expressionPattern(expression.right, parts)}`;
  };
  const all = [];
  for (const output of plan.outputs) {
    const properties = sourceTextExpressionProperties(output.expression);
    const parts = new Map(properties.map((bodyKey, index) => [bodyKey, `part-${output.selectedPart.slice(5)}-${index}`]));
    const pattern = expressionPattern(output.expression, parts);
    if (Buffer.byteLength(pattern, 'utf8') > MAX_DISPLAY_BYTES) fail('application_page_data_output_plan_invalid');
    const sourceContext = `untrusted document title/heading context: ${context}; output <${output.selectedPart}>`;
    const raw = [{
      kind: 'full_rendered_text', selectedPart: `whole-${output.selectedPart}`, expression: output.expression,
      displayPattern: `untrusted complete source-declared rendered text: ${JSON.stringify(pattern)}; ${sourceContext}`,
    }, ...properties.map((bodyKey, index) => ({
      kind: 'body_property_leaf', selectedPart: parts.get(bodyKey), expression: { kind: 'body_property', bodyKey },
      displayPattern: `untrusted public source body-property identifier, not a visible label or application truth: ${JSON.stringify(bodyKey)}; untrusted static rendered context: ${JSON.stringify(pattern)}; ${sourceContext}`,
    }))];
    for (const item of raw) {
      const core = { planDigest: plan.planDigest, outputId: output.outputId, kind: item.kind,
        selectedPart: item.selectedPart, expression: item.expression, displayPattern: item.displayPattern };
      all.push({ ...core, candidateId: `output:${digest(core).slice(0, 32)}`, candidateSha256: digest(core) });
    }
  }
  if (all.length > MAX_OUTPUTS) fail('application_page_data_output_candidate_budget_invalid');
  return all;
}

function packetFor({ intent, plan, artifactSetSha256 }) {
  const instruction = checkedIntent(intent);
  checkedDigest(artifactSetSha256, 'application_page_data_output_artifact_set_invalid');
  const core = {
    schema: 'apc-application-page-data-output-packet.v1', instruction, operationId: plan.operationId,
    planDigest: plan.planDigest, artifactSetSha256,
    candidates: candidates(plan).map(candidate => ({ candidateId: candidate.candidateId, kind: candidate.kind,
      selectedPart: candidate.selectedPart, displayPattern: candidate.displayPattern, candidateSha256: candidate.candidateSha256 })),
  };
  return { ...core, packetSha256: digest(core) };
}

function selectionFor({ status, intent, plan, artifactSetSha256, packet, candidateId = null }) {
  const core = {
    schema: 'apc-application-page-data-output-selection.v1', status, intentSha256: hash(intent), planDigest: plan.planDigest,
    artifactSetSha256, operationId: plan.operationId, candidateId, packetSha256: packet.packetSha256,
    candidateOnly: true, dispatchAuthority: false, applicationTruthProved: false,
  };
  return Object.freeze({ ...core, selectionDigest: digest(core) });
}

function selectedProposal(value, packet, available) {
  if (!exact(value, ['candidateId', 'packetSha256']) || value.packetSha256 !== packet.packetSha256
    || !(value.candidateId === null || typeof value.candidateId === 'string')) return null;
  return value.candidateId === null ? null : available.find(candidate => candidate.candidateId === value.candidateId) ?? null;
}

export function validateApplicationPageDataOutputPacket(packet) {
  if (!plain(packet) || typeof packet.instruction !== 'string' || !Array.isArray(packet.candidates)
    || packet.candidates.length < 1 || packet.candidates.length > MAX_OUTPUTS || !SHA256.test(packet.packetSha256 ?? '')) {
    fail('application_page_data_output_packet_invalid');
  }
  const instruction = checkedIntent(packet.instruction);
  const compact = packet.candidates.map(candidate => {
    if (!exact(candidate, ['candidateId', 'candidateSha256', 'displayPattern', 'kind', 'selectedPart'])
      || !['body_property_leaf', 'body_path_leaf', 'full_rendered_text'].includes(candidate.kind) || !SHA256.test(candidate.candidateSha256 ?? '')) {
      fail('application_page_data_output_packet_invalid');
    }
    return { candidateId: bounded(candidate.candidateId, 'application_page_data_output_packet_invalid'), kind: candidate.kind,
      selectedPart: bounded(candidate.selectedPart, 'application_page_data_output_packet_invalid'),
      displayPattern: bounded(candidate.displayPattern, 'application_page_data_output_packet_invalid', MAX_DISPLAY_BYTES),
      candidateSha256: candidate.candidateSha256 };
  });
  return { instruction, candidates: compact };
}

export function preparePageDataOutputProposal({ intent, plan, artifactSetSha256 } = {}) {
  const checkedPlan = validatePlanShape(plan);
  const instruction = checkedIntent(intent);
  const artifact = checkedDigest(artifactSetSha256, 'application_page_data_output_artifact_set_invalid');
  const packet = packetFor({ intent: instruction, plan: checkedPlan, artifactSetSha256: artifact });
  return { checkedPlan, instruction, artifact, packet, candidates: candidates(checkedPlan) };
}

export function admitPageDataOutputProposal({ proposal, packet, candidates: available } = {}) {
  return selectedProposal(proposal, packet, available);
}

export function recordPageDataOutputSelection({ status, prepared, candidateId = null } = {}) {
  return selectionFor({ status, intent: prepared.instruction, plan: prepared.checkedPlan,
    artifactSetSha256: prepared.artifact, packet: prepared.packet, candidateId });
}

export async function proposePageDataOutput(value = {}, options = undefined) {
  requireExperimentalTaskPlanning(options?.experimentalTaskPlanning);
  const { proposePageDataOutput: propose } = await import('./experimental/task-planning/application-page-data-output.mjs');
  return propose(value, options);
}

export function validatePageDataOutputSelection({ selection, plan, intent, artifactSetSha256 } = {}) {
  const checkedPlan = validatePlanShape(plan);
  const instruction = checkedIntent(intent);
  const artifact = checkedDigest(artifactSetSha256, 'application_page_data_output_artifact_set_invalid');
  const packet = packetFor({ intent: instruction, plan: checkedPlan, artifactSetSha256: artifact });
  if (!exact(selection, ['applicationTruthProved', 'artifactSetSha256', 'candidateId', 'candidateOnly', 'dispatchAuthority',
    'intentSha256', 'operationId', 'packetSha256', 'planDigest', 'schema', 'selectionDigest', 'status'])
    || selection.schema !== 'apc-application-page-data-output-selection.v1' || !['selected', 'unavailable'].includes(selection.status)
    || selection.intentSha256 !== hash(instruction) || selection.planDigest !== checkedPlan.planDigest
    || selection.artifactSetSha256 !== artifact || selection.operationId !== checkedPlan.operationId
    || selection.packetSha256 !== packet.packetSha256 || selection.candidateOnly !== true || selection.dispatchAuthority !== false
    || selection.applicationTruthProved !== false || !SHA256.test(selection.selectionDigest ?? '')) {
    fail('application_page_data_output_selection_invalid');
  }
  const { selectionDigest, ...core } = selection;
  if (digest(core) !== selection.selectionDigest) fail('application_page_data_output_selection_invalid');
  if (selection.status !== 'selected') {
    if (selection.candidateId !== null) fail('application_page_data_output_selection_invalid');
    return null;
  }
  const candidate = candidates(checkedPlan).find(item => item.candidateId === selection.candidateId);
  if (!candidate) fail('application_page_data_output_selection_invalid');
  const output = checkedPlan.outputs.find(item => item.outputId === candidate.outputId);
  return deepFreeze({ candidate: clone(candidate), output: clone(output) });
}

export function evaluatePageDataOutput({ plan, selection, intent, artifactSetSha256, responseBody } = {}) {
  const checkedPlan = validatePlanShape(plan);
  const selected = validatePageDataOutputSelection({ selection, plan: checkedPlan, intent, artifactSetSha256 });
  if (!selected) fail('application_page_data_output_selection_unavailable');
  if (!plain(responseBody)) fail('application_page_data_output_response_invalid');
  const observations = Object.create(null);
  if (checkedPlan.schema !== 'apc-application-page-data-output-plan.v1') {
    try {
      for (const output of checkedPlan.outputs) {
        observations[output.outputId] = evaluateSourceTextExpression(output.expression, responseBody, {
          maxValueBytes: MAX_VALUE_BYTES, maxResultBytes: MAX_VALUE_BYTES,
        });
      }
      const value = evaluateSourceTextExpression(selected.candidate.expression, responseBody, {
        maxValueBytes: MAX_VALUE_BYTES, maxResultBytes: MAX_VALUE_BYTES,
      });
      return Object.freeze({ value, observations: Object.freeze(observations),
        qualification: 'source_declared_representation_not_independent_application_truth', applicationTruthProved: false });
    } catch { fail('application_page_data_output_response_invalid'); }
  }
  for (const output of checkedPlan.outputs) {
    const descriptor = Object.getOwnPropertyDescriptor(responseBody, output.expression.bodyKey);
    if (!descriptor || !Object.hasOwn(descriptor, 'value') || descriptor.get || descriptor.set || descriptor.enumerable !== true
      || typeof descriptor.value !== 'string' || Buffer.byteLength(descriptor.value, 'utf8') > MAX_VALUE_BYTES) {
      fail('application_page_data_output_response_invalid');
    }
    observations[output.outputId] = descriptor.value;
  }
  return Object.freeze({ value: observations[selected.output.outputId], observations: Object.freeze(observations),
    qualification: 'source_declared_representation_not_independent_application_truth', applicationTruthProved: false });
}
