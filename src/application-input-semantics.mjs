import { createHash } from 'node:crypto';

import { parse } from '@babel/parser';
import traverseModule from '@babel/traverse';
import { Parser } from 'htmlparser2';

import { canonicalJson } from './canonical-json.mjs';
import { analyzeApplicationFormRequestFlows } from './application-form-request-flow.mjs';
import { validateInteractionRequestSource } from './application-interaction-request-evidence.mjs';

const traverse = traverseModule.default;
const SHA256_HEX = /^[a-f0-9]{64}$/u;
const MAX_ENTRY_BYTES = 2 * 1024 * 1024;
const MAX_ARTIFACTS = 24;
const MAX_ARTIFACT_BYTES = 4 * 1024 * 1024;
const MAX_CANDIDATES = 64;
const MAX_HTML_ID_BYTES = 256;
const MAX_LABEL_BYTES = 512;
const PUBLIC_INPUT_TYPES = new Set(['text', 'search']);
const RESERVED_FORM_ELEMENT_NAMES = new Set(['__proto__', 'prototype', 'constructor', 'length', 'item', 'namedItem']);

const sha256 = value => createHash('sha256').update(value).digest('hex');

function exactPublicBody(value) {
  return value?.bodyExposure === 'public_static'
    && value?.credentialAccess !== true
    && value?.publisherStorage?.credentialAccess !== true;
}

function sourceBytes(value) {
  if (!value || typeof value.source !== 'string' || !SHA256_HEX.test(value.bodySha256 ?? '')) return null;
  const bytes = Buffer.from(value.source, 'utf8');
  if (bytes.length > MAX_ARTIFACT_BYTES || sha256(bytes) !== value.bodySha256) return null;
  if (Buffer.isBuffer(value.body) && !value.body.equals(bytes)) return null;
  return bytes;
}

function entryBytes(entry) {
  if (!entry || !exactPublicBody(entry) || !Buffer.isBuffer(entry.body)
    || !SHA256_HEX.test(entry.bodySha256 ?? '') || entry.body.length > MAX_ENTRY_BYTES
    || sha256(entry.body) !== entry.bodySha256 || typeof entry.finalUrl !== 'string') return null;
  return entry.body;
}

function anchor(source, start, end, role) {
  if (!Number.isInteger(start) || !Number.isInteger(end) || start < 0 || end <= start || end > source.length) return null;
  const prefix = Buffer.byteLength(source.slice(0, start), 'utf8');
  const snippet = Buffer.from(source.slice(start, end), 'utf8');
  return { role, byteStart: prefix, byteEnd: prefix + snippet.length, sha256: sha256(snippet) };
}

function staticString(node) {
  return node?.type === 'StringLiteral' && typeof node.value === 'string' ? node.value : null;
}

function staticMember(node, property) {
  return node?.type === 'MemberExpression' && node.computed === false
    && node.property?.type === 'Identifier' && node.property.name === property;
}

function directDocumentControl(node) {
  return node?.type === 'CallExpression' && node.optional !== true
    && node.arguments?.length === 1 && staticString(node.arguments[0]) !== null
    && staticMember(node.callee, 'getElementById')
    && node.callee.object?.type === 'Identifier' && node.callee.object.name === 'document'
    ? node.arguments[0].value : null;
}

function directTrimValue(node, binding, scope) {
  if (node?.type !== 'CallExpression' || node.optional === true || node.arguments?.length !== 0
    || !staticMember(node.callee, 'trim')) return null;
  const value = node.callee.object;
  if (!staticMember(value, 'value') || value.object?.type !== 'Identifier') return null;
  const inputBinding = scope.getBinding(value.object.name);
  return inputBinding === binding ? value.object : null;
}

function directSubmitRegistration(path) {
  const node = path.node;
  if (node.optional === true || node.arguments?.length !== 2
    || staticString(node.arguments[0]) !== 'submit'
    || !staticMember(node.callee, 'addEventListener')) return null;
  const handler = node.arguments[1];
  if (handler?.type === 'Identifier') {
    const binding = path.scope.getBinding(handler.name);
    if (!binding?.path?.isFunctionDeclaration?.() || binding.constant !== true
      || binding.constantViolations.length !== 0) return null;
    return { kind: 'named', binding, handlerPath: binding.path, registrationPath: path };
  }
  if (handler?.type === 'ArrowFunctionExpression' || handler?.type === 'FunctionExpression') {
    return { kind: 'inline', binding: null, handlerPath: path.get('arguments.1'), registrationPath: path };
  }
  return null;
}

function parsedEntryControls(entrySource) {
  const labels = new Map();
  const controls = new Map();
  const rawControls = [];
  const elementIds = new Map();
  const forms = new Map();
  const formStack = [];
  const elementStack = [];
  let disabledDepth = 0;
  let hiddenDepth = 0;
  let templateDepth = 0;
  let nestedForm = false;
  let activeLabel = null;
  let parser;
  try {
    parser = new Parser({
      onopentag(name, attributes) {
        const tag = name.toLowerCase();
        const elementId = typeof attributes.id === 'string' ? attributes.id : null;
        const inheritedDisabled = disabledDepth > 0;
        const inheritedHidden = hiddenDepth > 0;
        const inert = templateDepth > 0;
        const disabledContainer = tag === 'fieldset' && Object.hasOwn(attributes, 'disabled');
        const hiddenContainer = Object.hasOwn(attributes, 'hidden');
        const templateContainer = tag === 'template';
        elementStack.push({ tag, disabledContainer, hiddenContainer, templateContainer });
        if (disabledContainer) disabledDepth += 1;
        if (hiddenContainer) hiddenDepth += 1;
        if (templateContainer) templateDepth += 1;
        if (elementId && Buffer.byteLength(elementId, 'utf8') <= MAX_HTML_ID_BYTES) {
          elementIds.set(elementId, (elementIds.get(elementId) ?? 0) + 1);
        }
        if (tag === 'label') {
          activeLabel = {
            for: typeof attributes.for === 'string' ? attributes.for : null,
            start: parser.startIndex,
            text: [],
            inert,
          };
          return;
        }
        if (tag === 'form') {
          if (formStack.length > 0) nestedForm = true;
          const form = { id: elementId, start: parser.startIndex, end: null, inert, hidden: inheritedHidden };
          if (elementId) {
            const prior = forms.get(elementId) ?? [];
            prior.push(form);
            forms.set(elementId, prior);
          }
          formStack.push(form);
          return;
        }
        if (!['input', 'select', 'textarea', 'button', 'fieldset', 'object', 'output'].includes(tag)) return;
        const id = typeof attributes.id === 'string' && Buffer.byteLength(attributes.id, 'utf8') <= MAX_HTML_ID_BYTES
          ? attributes.id : null;
        const type = String(attributes.type ?? 'text').toLowerCase();
        const candidate = {
          id,
          tag,
          type,
          disabled: Object.hasOwn(attributes, 'disabled') || inheritedDisabled,
          hidden: Object.hasOwn(attributes, 'hidden') || inheritedHidden,
          inert,
          name: typeof attributes.name === 'string' ? attributes.name : null,
          formId: Object.hasOwn(attributes, 'form')
            ? (typeof attributes.form === 'string' && attributes.form.length > 0 ? attributes.form : null)
            : formStack.at(-1)?.id ?? null,
          start: parser.startIndex,
          end: parser.endIndex + 1,
        };
        rawControls.push(candidate);
        if (id) {
          const prior = controls.get(id) ?? [];
          prior.push(candidate);
          controls.set(id, prior);
        }
      },
      ontext(value) {
        if (activeLabel) activeLabel.text.push(value);
      },
      onclosetag(name) {
        const tag = name.toLowerCase();
        if (tag === 'label' && activeLabel) {
          const label = activeLabel;
          activeLabel = null;
          const text = label.text.join(' ').replace(/\s+/gu, ' ').trim();
          if (label.for && text && Buffer.byteLength(label.for, 'utf8') <= MAX_HTML_ID_BYTES
            && Buffer.byteLength(text, 'utf8') <= MAX_LABEL_BYTES) {
            const prior = labels.get(label.for) ?? [];
            prior.push({ text, start: label.start, end: parser.endIndex + 1, inert: label.inert });
            labels.set(label.for, prior);
          }
        }
        if (tag === 'form') {
          const form = formStack.pop();
          if (form) form.end = parser.endIndex + 1;
        }
        const closed = elementStack.pop();
        if (!closed || closed.tag !== tag) {
          nestedForm = true;
          return;
        }
        if (closed.disabledContainer) disabledDepth -= 1;
        if (closed.hiddenContainer) hiddenDepth -= 1;
        if (closed.templateContainer) templateDepth -= 1;
      },
    }, { decodeEntities: true, lowerCaseAttributeNames: true, lowerCaseTags: true });
    parser.write(entrySource);
    parser.end();
  } catch {
    return { direct: [], controls: [], forms, elementIds, ambiguous: true };
  }
  const result = [];
  for (const [id, items] of controls) {
    const label = labels.get(id);
    if (items.length !== 1 || elementIds.get(id) !== 1 || label?.length !== 1 || label[0].inert) continue;
    const control = items[0];
    if (control.tag !== 'input' || !PUBLIC_INPUT_TYPES.has(control.type) || control.disabled || control.hidden || control.inert) continue;
    const labelAnchor = anchor(entrySource, label[0].start, label[0].end, 'input-label');
    const inputAnchor = anchor(entrySource, control.start, control.end, 'input-control');
    if (!labelAnchor || !inputAnchor) continue;
    result.push({ ...control, inputLabel: label[0].text, labelAnchor, inputAnchor });
  }
  return {
    direct: result.sort((left, right) => left.id.localeCompare(right.id)),
    controls: rawControls,
    forms,
    elementIds,
    ambiguous: nestedForm || formStack.length !== 0 || elementStack.length !== 0,
  };
}

function descriptorControl(entryControls, descriptor, input) {
  if (!descriptor || typeof descriptor.formId !== 'string' || !input?.control) return null;
  const forms = entryControls.forms.get(descriptor.formId);
  if (!forms || forms.length !== 1 || forms[0].inert || forms[0].hidden
    || entryControls.elementIds.get(descriptor.formId) !== 1) return null;
  if (input.control.kind === 'element_id') {
    const direct = entryControls.direct.filter(control => control.id === input.control.id);
    return direct.length === 1 && direct[0].formId === descriptor.formId ? direct[0] : null;
  }
  if (input.control.kind !== 'form_element' || input.control.formId !== descriptor.formId
    || typeof input.control.name !== 'string' || /^\d+$/u.test(input.control.name)
    || RESERVED_FORM_ELEMENT_NAMES.has(input.control.name)) return null;
  const matched = entryControls.controls.filter(control => control.formId === descriptor.formId
    && (control.id === input.control.name || control.name === input.control.name));
  if (matched.length !== 1 || matched[0].type === 'radio') return null;
  const direct = entryControls.direct.filter(control => control.id === matched[0].id
    && control.formId === matched[0].formId);
  return direct.length === 1 ? direct[0] : null;
}

function parseArtifact(source) {
  try {
    return parse(source, {
      sourceType: 'unambiguous',
      allowAwaitOutsideFunction: true,
      errorRecovery: false,
      plugins: ['typescript', 'jsx', 'decorators-legacy', 'classProperties', 'classPrivateProperties', 'classPrivateMethods', 'dynamicImport', 'topLevelAwait', 'importAttributes'],
    });
  } catch {
    return null;
  }
}

function operationEvidence(operation, source, artifact) {
  if (!operation || typeof operation.id !== 'string' || operation.id.length === 0
    || operation.method !== 'GET' || operation.effectClass !== 'read'
    || operation.representation !== 'bundle' || operation.sourceUrl !== artifact.url
    || !Number.isInteger(operation.nodeStart) || !Array.isArray(operation.urlBindings)) return null;
  const evidence = operation.evidence?.find(item => item?.role === 'network-call'
    && item.sourceUrl === artifact.url && item.representation === 'bundle'
    && item.provenance?.mode === 'direct' && item.provenance?.bundleUrl === artifact.url
    && item.provenance?.bundleSha256 === artifact.bodySha256);
  if (!evidence || !Number.isInteger(evidence.byteStart) || !Number.isInteger(evidence.byteEnd)
    || evidence.byteEnd <= evidence.byteStart || !SHA256_HEX.test(evidence.sha256 ?? '')) return null;
  const bytes = Buffer.from(source, 'utf8');
  if (evidence.byteEnd > bytes.length || sha256(bytes.subarray(evidence.byteStart, evidence.byteEnd)) !== evidence.sha256) return null;
  return {
    role: 'network-call', byteStart: evidence.byteStart, byteEnd: evidence.byteEnd, sha256: evidence.sha256,
  };
}

function functionForBinding(binding) {
  return binding?.path?.isFunctionDeclaration?.() ? binding.path : null;
}

function operationCandidates({ operations, artifact, source, ast, targetFunctionPath, targetBinding }) {
  const byStart = new Map();
  traverse(ast, {
    CallExpression(path) {
      if (Number.isInteger(path.node.start)) byStart.set(path.node.start, path);
    },
  });
  const candidates = [];
  for (const operation of operations) {
    const networkAnchor = operationEvidence(operation, source, artifact);
    if (!networkAnchor) continue;
    const path = byStart.get(operation.nodeStart);
    if (!path || path.node.callee?.type !== 'Identifier' || path.node.callee.name !== 'fetch'
      || path.getFunctionParent()?.node !== targetFunctionPath.node
      || operation.functionHint !== targetFunctionPath.node.id?.name) continue;
    const expectedNetworkAnchor = anchor(source, path.node.start, path.node.end, 'network-call');
    if (!expectedNetworkAnchor || expectedNetworkAnchor.byteStart !== networkAnchor.byteStart
      || expectedNetworkAnchor.byteEnd !== networkAnchor.byteEnd
      || expectedNetworkAnchor.sha256 !== networkAnchor.sha256) continue;
    for (const binding of operation.urlBindings) {
      if (binding?.kind !== 'url-search-param-value'
        || typeof binding.placeholder !== 'string' || typeof binding.queryKey !== 'string'
        || binding.encoding !== 'form-url-encoded' || typeof binding.argumentName !== 'string') continue;
      const parameterIndex = targetFunctionPath.node.params.findIndex(parameter => (
        parameter?.type === 'Identifier' && parameter.name === binding.argumentName
      ));
      if (parameterIndex < 0 || targetFunctionPath.scope.getBinding(binding.argumentName) === undefined
        || targetBinding.constant !== true || targetBinding.constantViolations.length !== 0) continue;
      const parameter = targetFunctionPath.node.params[parameterIndex];
      const parameterAnchor = anchor(source, parameter.start, parameter.end, 'function-parameter');
      if (!parameterAnchor) continue;
      candidates.push({ operation, binding, parameterAnchor, networkAnchor: expectedNetworkAnchor });
    }
  }
  return candidates;
}

function candidateCore({ control, entry, artifact, getAnchor, registrationAnchor, trimAnchor, invokeAnchor, operation, binding, parameterAnchor, networkAnchor }) {
  return {
    schema: 'apc-application-input-candidate.v1',
    argumentName: binding.argumentName,
    inputLabel: control.inputLabel,
    operationId: operation.id,
    transform: 'trim',
    queryBinding: {
      kind: 'url-search-param-value',
      placeholder: binding.placeholder,
      queryKey: binding.queryKey,
      encoding: 'form-url-encoded',
    },
    evidence: {
      entry: {
        url: entry.finalUrl,
        bodySha256: entry.bodySha256,
        anchors: [control.labelAnchor, control.inputAnchor],
      },
      source: {
        url: artifact.url,
        bodySha256: artifact.bodySha256,
        anchors: [getAnchor, registrationAnchor, trimAnchor, invokeAnchor, parameterAnchor, networkAnchor],
      },
    },
    candidateOnly: true,
    dispatchAuthority: false,
  };
}

function freshDescriptor(operation, source, ast) {
  if (!operation?.formRequestFlow || typeof operation.formRequestFlow !== 'object') return null;
  const derived = analyzeApplicationFormRequestFlows({ source, ast }).flows;
  const expected = canonicalJson(operation.formRequestFlow);
  const flow = derived.find(candidate => canonicalJson(candidate) === expected);
  if (!flow || flow.sourceSha256 !== sha256(source) || flow.flowDigest !== operation.formRequestFlow.flowDigest
    || canonicalJson(flow.anchors) !== canonicalJson(operation.formRequestFlow.anchors)) return null;
  return flow;
}

function descriptorOperationEvidence(operation, flow, source, artifact) {
  if (!operation || operation.sourceUrl !== artifact.url || operation.nodeStart !== flow.fetchStart
    || canonicalJson(operation.parameterNames) !== canonicalJson(flow.symbols)
    || canonicalJson(operation.urlBindings) !== canonicalJson(flow.urlBindings)) return null;
  const fromOperation = operationEvidence(operation, source, artifact);
  const fromFlow = flow.anchors.find(item => item?.role === 'network');
  if (!fromOperation || !fromFlow || fromOperation.byteStart !== fromFlow.byteStart
    || fromOperation.byteEnd !== fromFlow.byteEnd || fromOperation.sha256 !== fromFlow.sha256) return null;
  return fromOperation;
}

function descriptorCandidate({ control, entry, artifact, operation, flow, input, networkAnchor }) {
  const core = {
    schema: 'apc-application-input-candidate.v1',
    argumentName: input.argumentName,
    inputLabel: control.inputLabel,
    operationId: operation.id,
    transform: input.transform,
    queryBinding: input.queryBinding,
    formRequestFlow: flow,
    evidence: {
      entry: {
        url: entry.finalUrl,
        bodySha256: entry.bodySha256,
        anchors: [control.labelAnchor, control.inputAnchor],
      },
      source: {
        url: artifact.url,
        bodySha256: artifact.bodySha256,
        anchors: [...flow.anchors, ...input.anchors, networkAnchor],
      },
    },
    candidateOnly: true,
    dispatchAuthority: false,
  };
  return { candidateId: `app-input:${sha256(canonicalJson(core)).slice(0, 32)}`, ...core };
}

function descriptorCandidatesForArtifact({ entryControls, entry, artifact, operations, source, ast }) {
  const results = [];
  for (const operation of operations) {
    const flow = freshDescriptor(operation, source, ast);
    if (!flow) continue;
    const networkAnchor = descriptorOperationEvidence(operation, flow, source, artifact);
    if (!networkAnchor) continue;
    for (const input of flow.inputs) {
      if (!['identity', 'trim'].includes(input?.transform)
        || input?.queryBinding?.kind !== 'url-search-param-value'
        || input.queryBinding.encoding !== 'form-url-encoded'
        || !flow.symbols.includes(input.argumentName)) continue;
      const control = descriptorControl(entryControls, flow, input);
      if (!control) continue;
      results.push(descriptorCandidate({ control, entry, artifact, operation, flow, input, networkAnchor }));
    }
  }
  return results;
}

function interactionCandidates({ entry, artifacts, operations }) {
  const sourceArtifacts = [...artifacts, {
    url: entry.finalUrl,
    body: entry.body,
    bodySha256: entry.bodySha256,
  }];
  const results = [];
  for (const operation of operations) {
    if (!operation?.interactionRequestFlow) continue;
    let current;
    try { current = validateInteractionRequestSource(operation, sourceArtifacts); } catch { continue; }
    for (const input of current.flow.inputs) {
      const presentation = current.presentation.inputs.find(item => (
        item.argumentName === input.argumentName
        && canonicalJson(item.control) === canonicalJson(input.control)
        && item.transform === input.transform
      ));
      const queryBinding = current.flow.request.urlBindings.find(item => (
        item?.kind === 'uri-component-argument' && item.argumentName === input.argumentName
        && item.encoding === 'uri-component'
      ));
      if (!presentation || !queryBinding) continue;
      const core = {
        schema: 'apc-application-input-candidate.v1',
        argumentName: input.argumentName, inputLabel: presentation.inputLabel,
        operationId: operation.id, transform: input.transform,
        queryBinding: {
          kind: queryBinding.kind, placeholder: queryBinding.placeholder,
          encoding: queryBinding.encoding,
        },
        interactionRequestFlow: current.flow,
        evidence: {
          entry: {
            url: current.presentation.entry.url, bodySha256: current.presentation.entry.bodySha256,
            anchors: [...current.presentation.entry.anchors, ...presentation.anchors],
          },
          source: {
            url: current.networkEvidence.sourceUrl, bodySha256: current.flow.sourceSha256,
            anchors: [...current.flow.anchors, ...input.anchors, current.networkEvidence],
          },
        },
        candidateOnly: true, dispatchAuthority: false,
      };
      results.push({ candidateId: `app-input:${sha256(canonicalJson(core)).slice(0, 32)}`, ...core });
    }
  }
  return results;
}

function candidatesForArtifact({ entryControls, entry, artifact, operations }) {
  if (!exactPublicBody(artifact)) return [];
  const bytes = sourceBytes(artifact);
  if (!bytes || typeof artifact.url !== 'string') return [];
  const source = artifact.source;
  const ast = parseArtifact(source);
  if (!ast) return [];
  const descriptorCandidates = descriptorCandidatesForArtifact({
    entryControls, entry, artifact, operations, source, ast,
  });
  const controls = entryControls.direct;
  const inputBindings = new Map();
  const submitHandlers = [];
  traverse(ast, {
    VariableDeclarator(path) {
      if (path.parentPath.node.kind !== 'const' || path.node.id?.type !== 'Identifier') return;
      const controlId = directDocumentControl(path.node.init);
      if (controlId === null || path.scope.getBinding('document')) return;
      const binding = path.scope.getBinding(path.node.id.name);
      if (!binding || binding.constant !== true || binding.constantViolations.length !== 0) return;
      const getAnchor = anchor(source, path.node.init.start, path.node.init.end, 'get-element-by-id');
      if (getAnchor) inputBindings.set(binding, { controlId, getAnchor });
    },
    CallExpression(path) {
      const handler = directSubmitRegistration(path);
      if (handler) submitHandlers.push(handler);
    },
  });
  const results = [];
  for (const [inputBinding, input] of inputBindings) {
    const control = controls.find(item => item.id === input.controlId);
    if (!control) continue;
    const references = inputBinding.referencePaths;
    if (references.length !== 1) continue;
    const inputReference = references[0];
    const valueMember = inputReference.parentPath;
    const trimMember = valueMember?.parentPath;
    const trimCall = trimMember?.parentPath;
    const maybeAwait = trimCall?.parentPath;
    const invoke = maybeAwait?.isAwaitExpression?.() ? maybeAwait.parentPath : maybeAwait;
    if (!valueMember?.isMemberExpression?.() || !staticMember(valueMember.node, 'value')
      || !trimMember?.isMemberExpression?.() || !staticMember(trimMember.node, 'trim')
      || !trimCall?.isCallExpression?.() || trimCall.node.arguments.length !== 0
      || !invoke?.isCallExpression?.() || invoke.node.arguments.length !== 1
      || invoke.node.arguments[0] !== (maybeAwait?.isAwaitExpression?.() ? maybeAwait.node : trimCall.node)
      || invoke.node.callee?.type !== 'Identifier') continue;
    if (directTrimValue(trimCall.node, inputBinding, trimCall.scope) !== inputReference.node) continue;
    const targetBinding = invoke.scope.getBinding(invoke.node.callee.name);
    const targetFunctionPath = functionForBinding(targetBinding);
    const handlerPath = invoke.getFunctionParent();
    const handler = submitHandlers.find(item => item.handlerPath.node === handlerPath?.node);
    if (!targetFunctionPath || !handler || targetBinding === handler.binding
      || targetBinding.constant !== true || targetBinding.constantViolations.length !== 0
      || targetBinding.referencePaths.length !== 1 || targetBinding.referencePaths[0].node !== invoke.node.callee) continue;
    if (handler.kind === 'named') {
      const handlerReferences = handler.binding.referencePaths;
      if (handlerReferences.length === 0 || handlerReferences.some(reference => {
        const parent = reference.parentPath;
        return !parent?.isCallExpression?.() || parent.node.arguments?.[1] !== reference.node
          || staticString(parent.node.arguments[0]) !== 'submit' || !staticMember(parent.node.callee, 'addEventListener');
      })) continue;
    }
    const registration = handler.registrationPath.node;
    const registrationAnchor = anchor(source, registration.start, registration.end, 'submit-registration');
    const trimAnchor = anchor(source, trimCall.node.start, trimCall.node.end, 'input-value-trim');
    const invokeAnchor = anchor(source, invoke.node.start, invoke.node.end, 'function-invocation');
    if (!registrationAnchor || !trimAnchor || !invokeAnchor) continue;
    for (const match of operationCandidates({
      operations, artifact, source, ast, targetFunctionPath, targetBinding,
    })) {
      const invokedParameter = targetFunctionPath.node.params[0];
      if (invokedParameter?.type !== 'Identifier'
        || match.binding.argumentName !== invokedParameter.name) continue;
      const core = candidateCore({
        control, entry, artifact, getAnchor: input.getAnchor, registrationAnchor, trimAnchor, invokeAnchor,
        operation: match.operation, binding: match.binding, parameterAnchor: match.parameterAnchor,
        networkAnchor: match.networkAnchor,
      });
      const candidateId = `app-input:${sha256(canonicalJson(core)).slice(0, 32)}`;
      results.push({ candidateId, ...core });
    }
  }
  return [...descriptorCandidates, ...results];
}

// This performs no DOM operation, input materialization, intent parsing, or request dispatch.
// It only emits bounded, current-source facts that a separate semantic proposer may select.
export function deriveApplicationInputCandidates({ entry, artifacts, operations } = {}) {
  const entryBody = entryBytes(entry);
  if (!entryBody || !Array.isArray(artifacts) || artifacts.length > MAX_ARTIFACTS
    || !Array.isArray(operations)) return [];
  const entryControls = parsedEntryControls(entryBody.toString('utf8'));
  if (entryControls.ambiguous || entryControls.direct.length === 0) return [];
  const candidates = artifacts.flatMap(artifact => candidatesForArtifact({
    entryControls, entry, artifact, operations,
  })).concat(interactionCandidates({ entry, artifacts, operations }));
  const unique = new Map();
  for (const candidate of candidates) unique.set(candidate.candidateId, candidate);
  return [...unique.values()]
    .sort((left, right) => left.candidateId.localeCompare(right.candidateId))
    .slice(0, MAX_CANDIDATES);
}
