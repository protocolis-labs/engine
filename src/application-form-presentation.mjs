import { createHash } from 'node:crypto';
import { Parser } from 'htmlparser2';
import { parse as parseHtml } from 'parse5';

import { canonicalJson } from './canonical-json.mjs';

const SHA256_HEX = /^[a-f0-9]{64}$/u;
const NAME = /^[A-Za-z_][A-Za-z0-9_.-]{0,127}$/u;
const MAX_ENTRY_BYTES = 2 * 1024 * 1024;
const MAX_ID_BYTES = 256;
const MAX_LABEL_BYTES = 512;
const MAX_INPUTS = 16;
const MAX_OUTPUTS = 16;
const INPUT_TYPES = new Set(['text', 'search']);
const FORM_CONTROL_TAGS = new Set(['input', 'select', 'textarea', 'button', 'output']);
const OUTPUT_TARGET_TAGS = new Set(['article', 'dd', 'div', 'li', 'output', 'p', 'section', 'span', 'strong', 'td']);
const RESERVED_FORM_NAMES = new Set(['__proto__', 'prototype', 'constructor', 'length', 'item', 'namedItem']);
const VOID = new Set(['area', 'base', 'br', 'col', 'embed', 'hr', 'img', 'input', 'link', 'meta', 'param', 'source', 'track', 'wbr']);
const DATA_SELECTOR = /^\[data-[a-z][a-z0-9]*(?:-[a-z0-9]+)*\]$/u;

const sha256 = value => createHash('sha256').update(value).digest('hex');
const clone = value => JSON.parse(canonicalJson(value));

function byteAnchor(source, start, end, role) {
  if (!Number.isInteger(start) || !Number.isInteger(end) || start < 0 || end <= start || end > source.length) return null;
  const prefix = Buffer.byteLength(source.slice(0, start), 'utf8');
  const bytes = Buffer.from(source.slice(start, end), 'utf8');
  return { role, byteStart: prefix, byteEnd: prefix + bytes.length, sha256: sha256(bytes) };
}

function visible(node) {
  for (let current = node; current; current = current.parent) {
    if (['template', 'script', 'style', 'head'].includes(current.tag) || Object.hasOwn(current.attributes, 'hidden')
      || String(current.attributes['aria-hidden'] ?? '').toLowerCase() === 'true') return false;
    const style = String(current.attributes.style ?? '').replace(/\s+/gu, '').toLowerCase();
    if (/(?:^|;)(?:display:none|visibility:hidden)(?:!important)?(?:;|$)/u.test(style)) return false;
  }
  return true;
}

function enabled(node) {
  for (let current = node; current; current = current.parent) {
    if (Object.hasOwn(current.attributes, 'disabled')) return false;
  }
  return true;
}

function textParts(node, output = []) {
  for (const child of node.children) {
    if (child.kind === 'text') output.push(child);
    else if (!['script', 'style', 'template'].includes(child.tag)) textParts(child, output);
  }
  return output;
}

function labelText(node) {
  const valid = current => {
    for (const child of current.children) {
      if (child.kind === 'text') continue;
      // An embedded live/output/control node would make the label dependent on
      // unmodeled runtime state rather than the shipped static document.
      if (!visible(child) || !enabled(child) || ['input', 'select', 'textarea', 'button', 'output', 'script', 'style', 'template'].includes(child.tag)
        || typeof child.attributes.id === 'string') return false;
      if (!valid(child)) return false;
    }
    return true;
  };
  if (!valid(node)) return null;
  const value = textParts(node).map(item => item.value).join(' ').replace(/\s+/gu, ' ').trim();
  return value || null;
}

function parseDocument(source) {
  // htmlparser2 follows browser error correction for nested forms, which would
  // erase the author spelling we must fail closed on. This lexical guard is
  // intentionally conservative (including inert text that resembles markup).
  let lexicalFormDepth = 0;
  for (const token of source.matchAll(/<\s*(\/)?\s*form(?:\s[^>]*)?>/giu)) {
    if (token[1]) lexicalFormDepth = Math.max(0, lexicalFormDepth - 1);
    else if (lexicalFormDepth++ > 0) return null;
  }
  const root = { kind: 'element', tag: '#document', attributes: {}, children: [], parent: null, start: 0, end: source.length };
  const stack = [root];
  const elements = [];
  const text = [];
  let malformed = false;
  let nestedForm = false;
  let parser;
  try {
    parser = new Parser({
      onopentag(name, attributes) {
        const tag = String(name).toLowerCase();
        if (tag === 'form' && stack.some(item => item.tag === 'form')) nestedForm = true;
        const node = {
          kind: 'element', tag, attributes: { ...attributes }, children: [], parent: stack.at(-1),
          start: parser.startIndex, end: null,
        };
        stack.at(-1).children.push(node);
        elements.push(node);
        if (!VOID.has(tag)) stack.push(node);
        else node.end = parser.endIndex + 1;
      },
      ontext(value) {
        const node = { kind: 'text', value, parent: stack.at(-1), start: parser.startIndex, end: parser.endIndex + 1 };
        stack.at(-1).children.push(node);
        text.push(node);
      },
      onclosetag(name) {
        const tag = String(name).toLowerCase();
        if (VOID.has(tag)) return;
        const node = stack.pop();
        if (!node || node.tag !== tag) { malformed = true; return; }
        node.end = parser.endIndex + 1;
      },
    }, { decodeEntities: true, lowerCaseAttributeNames: true, lowerCaseTags: true });
    parser.write(source);
    parser.end();
  } catch {
    return null;
  }
  if (malformed || nestedForm || stack.length !== 1 || elements.some(item => item.end === null)) return null;
  return { root, elements, text };
}

function exactEntry(entry) {
  if (!entry || typeof entry.url !== 'string' || !Buffer.isBuffer(entry.body)
    || !SHA256_HEX.test(entry.bodySha256 ?? '') || entry.body.length > MAX_ENTRY_BYTES
    || sha256(entry.body) !== entry.bodySha256) return null;
  try { new URL(entry.url); } catch { return null; }
  return { source: entry.body.toString('utf8'), bodySha256: entry.bodySha256, url: entry.url };
}

// Named event dispatch needs a parser-proven initialization surface. Preserve
// source locations and browser tree construction without executing a page.
function parseInteractionDocument(source) {
  const errors = [];
  let tree;
  try { tree = parseHtml(source, { scriptingEnabled: true, sourceCodeLocationInfo: true,
    onParseError: error => errors.push(error) }); } catch { return null; }
  if (errors.some(error => error.code !== 'missing-doctype')) return null;
  const root = { kind: 'element', tag: '#document', attributes: {}, children: [], parent: null, start: 0, end: source.length };
  const elements = [];
  let count = 0;
  let valid = true;
  function visit(nodes, parent, depth) {
    if (depth > 128) { valid = false; return; }
    for (const node of nodes) {
      if (++count > 50000) { valid = false; return; }
      if (node.nodeName === '#text') {
        const location = node.sourceCodeLocation;
        if (location) parent.children.push({ kind: 'text', value: node.value, parent,
          start: location.startOffset, end: location.endOffset });
        continue;
      }
      if (!node.tagName) continue;
      if (node.namespaceURI !== 'http://www.w3.org/1999/xhtml') { valid = false; continue; }
      const location = node.sourceCodeLocation;
      if (!location?.startTag) {
        if (!['html', 'head', 'body'].includes(node.tagName)) valid = false;
        visit(node.childNodes ?? [], parent, depth + 1);
        continue;
      }
      const attributes = Object.fromEntries((node.attrs ?? []).map(attribute => [attribute.name, attribute.value]));
      if (Object.hasOwn(attributes, 'shadowrootmode') || Object.hasOwn(attributes, 'shadowroot')) valid = false;
      const item = { kind: 'element', tag: node.tagName, attributes, children: [], parent,
        start: location.startTag.startOffset, openEnd: location.startTag.endOffset,
        closingStart: location.endTag?.startOffset ?? null,
        end: location.endTag?.endOffset ?? location.endOffset };
      parent.children.push(item);
      elements.push(item);
      visit(node.content?.childNodes ?? node.childNodes ?? [], item, depth + 1);
    }
  }
  visit(tree.childNodes ?? [], root, 0);
  return valid ? { root, elements, source } : null;
}

function interactionTarget(target) {
  if (!target || typeof target !== 'object' || Object.keys(target).length !== 2) return null;
  if (target.kind === 'element_id' && typeof target.id === 'string' && target.id
    && Buffer.byteLength(target.id, 'utf8') <= MAX_ID_BYTES) {
    return { attribute: 'id', value: target.id, hintKind: 'element_id' };
  }
  if (target.kind === 'document_query_selector' && typeof target.selector === 'string'
    && DATA_SELECTOR.test(target.selector) && Buffer.byteLength(target.selector, 'utf8') <= MAX_ID_BYTES) {
    return { attribute: target.selector.slice(1, -1), value: target.selector, hintKind: 'attribute_presence_selector' };
  }
  return null;
}

function interactionExecutableSurface(document, { sourceUrl, sourceSha256, entryUrl, targets }) {
  // More executable documents need a broader closure mechanism, not a domain
  // allowlist. Do not assume unrelated scripts or native actions are harmless.
  if (document.elements.some(node => ['base', 'iframe', 'object', 'embed'].includes(node.tag)
    || node.tag === 'meta' && /^\s*refresh\s*$/iu.test(node.attributes['http-equiv'] ?? ''))) return null;
  const scripts = document.elements.filter(node => node.tag === 'script');
  if (scripts.length !== 1) return null;
  const script = scripts[0];
  for (let parent = script.parent; parent; parent = parent.parent) if (parent.tag === 'template') return null;
  const type = script.attributes.type;
  const module = type === 'module';
  if (!Object.hasOwn(script.attributes, 'src') || type !== undefined && !module
    || ['async', 'defer', 'nomodule'].some(name => Object.hasOwn(script.attributes, name))) return null;
  let resolved;
  try { resolved = new URL(script.attributes.src, entryUrl); } catch { return null; }
  if (!['http:', 'https:'].includes(resolved.protocol) || resolved.username || resolved.password || resolved.hash
    || resolved.href !== sourceUrl || !SHA256_HEX.test(sourceSha256 ?? '')
    || !Number.isInteger(script.closingStart) || !/^\s*$/u.test(document.source.slice(script.openEnd, script.closingStart))
    || !module && targets.some(target => target.end > script.start)) return null;
  const witness = byteAnchor(document.source, script.start, script.end, 'interaction-bound-source-script');
  return witness ? { kind: module ? 'external_module' : 'external_classic_synchronous',
    sourceUrl: resolved.href, sourceSha256, anchors: [witness] } : null;
}

function normalizedFlow(flow) {
  if (!flow || flow.schema !== 'apc-application-form-json-post-flow.v2'
    || !flow.form || !Array.isArray(flow.inputs) || !Array.isArray(flow.renderedOutputs)
    || flow.inputs.length < 1 || flow.inputs.length > MAX_INPUTS
    || flow.renderedOutputs.length < 1 || flow.renderedOutputs.length > MAX_OUTPUTS) return null;
  const form = flow.form.kind === 'element_id' && typeof flow.form.id === 'string'
    ? { kind: 'element_id', id: flow.form.id }
    : flow.form.kind === 'document_query_selector' && flow.form.selector === 'form'
      ? { kind: 'document_query_selector', selector: 'form' } : null;
  if (!form || Buffer.byteLength(form.kind === 'element_id' ? form.id : form.selector, 'utf8') > MAX_ID_BYTES) return null;
  const argumentsSeen = new Set();
  const inputs = [];
  for (const input of flow.inputs) {
    if (!NAME.test(input?.argumentName ?? '') || argumentsSeen.has(input.argumentName)
      || !['identity', 'trim'].includes(input.transform) || !input.control || typeof input.control !== 'object') return null;
    let control;
    if (input.control.kind === 'element_id' && typeof input.control.id === 'string') {
      control = { kind: 'element_id', id: input.control.id };
    } else if (input.control.kind === 'form_element' && typeof input.control.name === 'string') {
      control = { kind: 'form_element', name: input.control.name };
    } else return null;
    if (Buffer.byteLength(control.kind === 'element_id' ? control.id : control.name, 'utf8') > MAX_ID_BYTES
      || (control.kind === 'form_element' && RESERVED_FORM_NAMES.has(control.name))) return null;
    argumentsSeen.add(input.argumentName);
    inputs.push({ argumentName: input.argumentName, control, transform: input.transform });
  }
  const targetIds = new Set();
  const outputs = [];
  for (const output of flow.renderedOutputs) {
    if (output?.target?.kind !== 'document_get_element_by_id' || typeof output.target.id !== 'string'
      || !output.target.id || Buffer.byteLength(output.target.id, 'utf8') > MAX_ID_BYTES
      || targetIds.has(output.target.id)) return null;
    targetIds.add(output.target.id);
    if (Object.hasOwn(output, 'sink') && (!output.sink || Object.keys(output.sink).length !== 1
      || output.sink.kind !== 'html_output_value')) return null;
    outputs.push({ target: { kind: 'document_get_element_by_id', id: output.target.id },
      ...(output.sink ? { sink: { kind: 'html_output_value' } } : {}) });
  }
  return { form, inputs, outputs };
}

function formFor(document, form) {
  const forms = document.elements.filter(item => item.tag === 'form');
  if (form.kind === 'document_query_selector') {
    return forms.length === 1 && visible(forms[0]) && enabled(forms[0]) ? forms[0] : null;
  }
  const allId = document.elements.filter(item => item.attributes.id === form.id);
  if (allId.length !== 1 || allId[0].tag !== 'form' || !visible(allId[0]) || !enabled(allId[0])) return null;
  return allId[0];
}

function associatedWithForm(control, form) {
  const explicit = control.attributes.form;
  if (typeof explicit === 'string') return explicit.length > 0 && explicit === form.attributes.id;
  for (let current = control.parent; current; current = current.parent) if (current === form) return true;
  return false;
}

function inputConstraint(control) {
  if (control.tag !== 'input' || !INPUT_TYPES.has(String(control.attributes.type ?? 'text').toLowerCase())) return null;
  const integer = value => value === undefined ? null : /^(?:0|[1-9][0-9]{0,6})$/u.test(String(value)) ? Number(value) : null;
  const minLength = integer(control.attributes.minlength);
  const maxLength = integer(control.attributes.maxlength);
  if ((control.attributes.minlength !== undefined && minLength === null)
    || (control.attributes.maxlength !== undefined && maxLength === null)
    || (minLength !== null && maxLength !== null && minLength > maxLength)) return null;
  const pattern = control.attributes.pattern === undefined ? null : String(control.attributes.pattern);
  if (pattern !== null && Buffer.byteLength(pattern, 'utf8') > 4096) return null;
  return {
    schema: 'apc-public-control-constraint.v1', controlName: control.attributes.name ?? null,
    controlType: String(control.attributes.type ?? 'text').toLowerCase(), required: Object.hasOwn(control.attributes, 'required'),
    minLength, maxLength, min: null, max: null, step: null, stepBase: null,
    pattern, enabledValues: null, status: 'source_declared',
  };
}

function labelFor(document, target, role) {
  const id = target.attributes.id;
  if (typeof id !== 'string' || !id) return null;
  const labels = document.elements.filter(item => item.tag === 'label' && item.attributes.for === id);
  if (labels.length !== 1 || !visible(labels[0]) || !enabled(labels[0])) return null;
  const label = labels[0];
  const value = labelText(label);
  const labelAnchor = byteAnchor(document.source, label.start, label.end, role);
  return value && Buffer.byteLength(value, 'utf8') <= MAX_LABEL_BYTES && labelAnchor ? { value, anchors: [labelAnchor] } : null;
}

// A wrapping label contributes only its static text, never the embedded
// control's current/default value. Competing labels or controls are ambiguous.
function inputLabelFor(document, target) {
  const explicit = document.elements.filter(node => node.tag === 'label'
    && node.attributes.for === target.attributes.id);
  const enclosing = [];
  for (let parent = target.parent; parent; parent = parent.parent) {
    if (parent.tag === 'label') enclosing.push(parent);
  }
  if (!enclosing.length) return labelFor(document, target, 'input-label');
  if (enclosing.length !== 1 || explicit.some(label => label !== enclosing[0])) return null;
  const label = enclosing[0];
  if (!visible(label) || !enabled(label) || Object.hasOwn(label.attributes, 'for')
    && label.attributes.for !== target.attributes.id) return null;
  const parts = [];
  let targetCount = 0;
  const visit = node => {
    for (const child of node.children) {
      if (child === target) { targetCount += 1; continue; }
      if (child.kind === 'text') { parts.push(child.value); continue; }
      if (!visible(child) || !enabled(child) || FORM_CONTROL_TAGS.has(child.tag)
        || ['label', 'script', 'style', 'template', 'meter', 'progress'].includes(child.tag)
        || typeof child.attributes.id === 'string' || !visit(child)) return false;
    }
    return true;
  };
  if (!visit(label) || targetCount !== 1) return null;
  const value = parts.join(' ').replace(/\s+/gu, ' ').trim();
  const witness = byteAnchor(document.source, label.start, label.end, 'input-wrapping-label');
  return value && Buffer.byteLength(value, 'utf8') <= MAX_LABEL_BYTES && witness
    ? { value, anchors: [witness] } : null;
}

function contextualOutputLabel(document, target, targetIds) {
  const parent = target.parent;
  if (!parent || parent.kind !== 'element' || parent.tag !== 'p' || !visible(parent) || !enabled(parent)) return null;
  const outputChildren = parent.children.filter(child => child.kind === 'element'
    && targetIds.has(child.attributes.id));
  if (outputChildren.length !== 1 || outputChildren[0] !== target) return null;
  const targetIndex = parent.children.indexOf(target);
  if (parent.children.some(child => child.kind === 'element' && child !== target)
    || parent.children.slice(targetIndex + 1).some(child => child.kind === 'text' && child.value.trim())) return null;
  const before = parent.children.slice(0, targetIndex);
  if (!before.length || before.some(child => child.kind !== 'text')) return null;
  const value = before.map(child => child.value).join('').replace(/\s+/gu, ' ').trim();
  const anchors = before.map(child => byteAnchor(document.source, child.start, child.end, 'output-context-label'));
  return value && Buffer.byteLength(value, 'utf8') <= MAX_LABEL_BYTES && anchors.every(Boolean) ? { value, anchors } : null;
}

// This validates current HTML facts only. Labels are proposal candidates; they never
// classify a server operation, create dispatch authority, or expose response values.
export function deriveApplicationFormPresentation({ entry, flow } = {}) {
  const current = exactEntry(entry);
  const normalized = normalizedFlow(flow);
  if (!current || !normalized) return null;
  const typedValueSink = normalized.outputs.some(output => output.sink?.kind === 'html_output_value');
  const parsed = typedValueSink ? parseInteractionDocument(current.source) : parseDocument(current.source);
  if (!parsed) return null;
  parsed.source = current.source;
  const form = formFor(parsed, normalized.form);
  if (!form) return null;
  const formAnchor = byteAnchor(current.source, form.start, form.end, 'form');
  if (!formAnchor) return null;

  const inputs = [];
  for (const input of normalized.inputs) {
    let matches;
    if (input.control.kind === 'element_id') {
      matches = parsed.elements.filter(item => item.attributes.id === input.control.id);
    } else {
      // Form named access is ambiguous when either ID or name collides, including
      // hidden/template/non-input controls. Do not approximate the browser collection.
      matches = parsed.elements.filter(item => item.attributes.id === input.control.name
        || item.attributes.name === input.control.name);
    }
    if (matches.length !== 1) return null;
    const control = matches[0];
    if (!FORM_CONTROL_TAGS.has(control.tag) || !visible(control) || !enabled(control)
      || !associatedWithForm(control, form)) return null;
    const constraint = inputConstraint(control);
    if (Object.hasOwn(control.attributes, 'readonly')) return null;
    const label = inputLabelFor(parsed, control);
    const controlAnchor = byteAnchor(current.source, control.start, control.end, 'input-control');
    if (!constraint || !label || !controlAnchor) return null;
    inputs.push({
      argumentName: input.argumentName, control: input.control, transform: input.transform,
      inputLabel: label.value, constraint, anchors: [...label.anchors, controlAnchor],
    });
  }

  const targetIds = new Set(normalized.outputs.map(item => item.target.id));
  const outputPresentations = [];
  for (const output of normalized.outputs) {
    const matches = parsed.elements.filter(item => item.attributes.id === output.target.id);
    if (matches.length !== 1 || !OUTPUT_TARGET_TAGS.has(matches[0].tag)
      || !visible(matches[0]) || !enabled(matches[0])) return null;
    const target = matches[0];
    if (output.sink && target.tag !== 'output') return null;
    const targetAnchor = byteAnchor(current.source, target.start, target.end, 'output-target');
    const explicit = labelFor(parsed, target, 'output-explicit-label');
    const contextual = explicit ? null : contextualOutputLabel(parsed, target, targetIds);
    const label = explicit ?? contextual;
    if (!targetAnchor) return null;
    outputPresentations.push({ target: output.target, label: label?.value ?? null,
      ...(!label ? { sourceTargetHint: { kind: 'element_id', value: output.target.id,
        qualification: 'untrusted_implementation_identifier_not_visible_label' } } : {}),
      ...(output.sink ? { sink: output.sink } : {}),
      anchors: [...(label?.anchors ?? []), targetAnchor] });
  }

  const core = {
    schema: 'apc-application-form-presentation.v1',
    entry: {
      url: current.url, bodySha256: current.bodySha256, documentDigest: current.bodySha256,
      anchors: [byteAnchor(current.source, 0, current.source.length, 'document'), formAnchor],
    },
    form: normalized.form,
    inputs,
    outputPresentations,
    candidateOnly: true,
    dispatchAuthority: false,
  };
  if (core.entry.anchors.some(item => item === null)) return null;
  return { ...core, presentationDigest: sha256(canonicalJson(core)) };
}

// Shared document facts for non-form interactions. This deliberately does not
// turn an implementation ID into a visible label or assign a response field a
// semantic role. A source analyzer and execution verifier must separately bind
// this candidate to the exact request and current source bytes.
export function deriveApplicationInteractionPresentation({ entry, flow, sourceUrl = null } = {}) {
  const current = exactEntry(entry);
  const id = value => typeof value === 'string' && value.length > 0
    && Buffer.byteLength(value, 'utf8') <= MAX_ID_BYTES;
  if (!current || flow?.schema !== 'apc-application-interaction-request-flow.v1'
    || flow.trigger?.event !== 'click' || !interactionTarget(flow.trigger.control)
    || flow.request?.method !== 'GET'
    || !Array.isArray(flow.inputs) || flow.inputs.length > MAX_INPUTS
    || !Array.isArray(flow.renderedOutputs) || flow.renderedOutputs.length < 1
    || flow.renderedOutputs.length > MAX_OUTPUTS) return null;
  const namedDispatch = flow.dispatch?.kind === 'named_async_no_input';
  if (flow.inputs.length === 0 && !namedDispatch) return null;
  if (namedDispatch && !Buffer.from(current.source, 'utf8').equals(entry.body)) return null;
  const parsed = namedDispatch ? parseInteractionDocument(current.source) : parseDocument(current.source);
  if (!parsed) return null;
  parsed.source = current.source;
  // Inline handlers would add execution paths not represented by this source
  // descriptor. Their existence is a closure gap, never a site-level ban.
  if (parsed.elements.some(node => Object.keys(node.attributes).some(name => /^on[a-z]/iu.test(name)))) return null;
  const eligible = node => {
    if (!visible(node) || !enabled(node)) return false;
    for (let cursor = node; cursor; cursor = cursor.parent) {
      if (Object.hasOwn(cursor.attributes, 'inert')) return false;
    }
    return true;
  };
  const exactTarget = descriptor => {
    const target = interactionTarget(descriptor);
    if (!target) return null;
    const matches = parsed.elements.filter(node => target.attribute === 'id'
      ? node.attributes.id === target.value : Object.hasOwn(node.attributes, target.attribute));
    return matches.length === 1 && eligible(matches[0]) ? matches[0] : null;
  };
  const trigger = exactTarget(flow.trigger.control);
  if (!trigger || trigger.tag !== 'button' || String(trigger.attributes.type ?? '').toLowerCase() !== 'button') return null;
  const triggerAnchor = byteAnchor(current.source, trigger.start, trigger.end, 'interaction-trigger');
  const argumentsSeen = new Set();
  const controlsSeen = new Set([trigger]);
  const inputs = [];
  for (const input of flow.inputs) {
    if (!NAME.test(input?.argumentName ?? '') || argumentsSeen.has(input.argumentName)
      || input.transform !== 'identity' || input.control?.kind !== 'element_id'
      || !id(input.control.id)) return null;
    const control = exactTarget(input.control);
    if (!control || controlsSeen.has(control) || Object.hasOwn(control.attributes, 'readonly')) return null;
    const constraint = inputConstraint(control);
    const label = labelFor(parsed, control, 'input-label');
    const controlAnchor = byteAnchor(current.source, control.start, control.end, 'input-control');
    if (!constraint || !label || !controlAnchor) return null;
    argumentsSeen.add(input.argumentName);
    controlsSeen.add(control);
    inputs.push({ argumentName: input.argumentName, control: clone(input.control), transform: input.transform,
      inputLabel: label.value, constraint, anchors: [...label.anchors, controlAnchor] });
  }
  const targetIds = new Set(flow.renderedOutputs.map(output => output?.target?.id));
  const outputsSeen = new Set();
  const outputPresentations = [];
  for (const output of flow.renderedOutputs) {
    const reference = interactionTarget(output?.target);
    if (!reference) return null;
    const target = exactTarget(output.target);
    if (!target || outputsSeen.has(target) || controlsSeen.has(target) || !OUTPUT_TARGET_TAGS.has(target.tag)) return null;
    const targetAnchor = byteAnchor(current.source, target.start, target.end, 'output-target');
    if (!targetAnchor) return null;
    const explicit = labelFor(parsed, target, 'output-explicit-label');
    const contextual = explicit || reference.attribute !== 'id' ? null : contextualOutputLabel(parsed, target, targetIds);
    const label = explicit ?? contextual;
    outputsSeen.add(target);
    outputPresentations.push({ target: clone(output.target), label: label?.value ?? null,
      labelEvidence: explicit ? 'explicit_label' : contextual ? 'contextual_text' : 'unavailable',
      sourceTargetHint: { kind: reference.hintKind, value: reference.value,
        qualification: 'untrusted_implementation_identifier_not_visible_label' },
      anchors: [...(label?.anchors ?? []), targetAnchor] });
  }
  if (namedDispatch) {
    const targets = [...controlsSeen, ...outputsSeen];
    for (const target of targets) {
      for (let parent = target.parent; parent; parent = parent.parent) if (targets.includes(parent)) return null;
    }
  }
  const executableSurface = namedDispatch ? interactionExecutableSurface(parsed, {
    sourceUrl, sourceSha256: flow.sourceSha256, entryUrl: current.url, targets: [...controlsSeen, ...outputsSeen],
  }) : null;
  if (namedDispatch && !executableSurface) return null;
  const core = {
    schema: 'apc-application-interaction-presentation.v1',
    entry: { url: current.url, bodySha256: current.bodySha256, documentDigest: current.bodySha256,
      anchors: [byteAnchor(current.source, 0, current.source.length, 'document'), triggerAnchor] },
    trigger: clone(flow.trigger), inputs, outputPresentations,
    ...(executableSurface ? { executableSurface } : {}),
    qualification: 'static_document_candidates_not_native_actionability_or_semantic_truth',
    candidateOnly: true, dispatchAuthority: false, applicationTruthProved: false,
  };
  if (core.entry.anchors.some(item => item === null)) return null;
  return { ...core, presentationDigest: sha256(canonicalJson(core)) };
}
