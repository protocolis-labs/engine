import { declaredCapability } from './apc-capability-profile.mjs';

export const CAPABILITY_RANK = Object.freeze({ unknown: -1, light: 0, standard: 1, strong: 2 });
const model = value => typeof value === 'string' && value.trim() && value.length <= 256
  && !/[\x00-\x1f\x7f]/u.test(value) ? declaredCapability(value.trim()) : null;
export function settingsModelForHost(value, host = 'unknown') {
  return typeof value === 'string' ? value : value && typeof value === 'object' && !Array.isArray(value)
    ? Object.hasOwn(value, host) ? value[host] : value.default : null;
}
export const createEvidenceState = () => ({ pins: {}, subagent: false });

// Advance once at ingress. A missing bridge is a veto, not permission to use a
// stronger remaining declaration. Only an attested model epoch clears pins.
export function advanceEvidence(previous = createEvidenceState(), input = {}) {
  const state = { pins: input.resetPins ? {} : { ...previous.pins }, subagent: previous.subagent ||
    input.hostCtx?.subagent === 'true' || input.hostfacts?.subagentActive === true };
  const mode = input.mode ?? 'PRODUCT', facts = input.hostfacts;
  const channel = [['environment', input.environmentModel], ['settings', settingsModelForHost(input.settingsModel, input.hostCtx?.host)],
    ['session', input.agentModel]].find(([, value]) => model(value));
  const declared = channel ? model(channel[1]) : null;
  const declaredSource = !channel ? 'none' : channel[0] === 'session' ? 'self-report'
    : mode === 'ARM' ? 'harness' : state.subagent && input.binding !== 'call' ? 'inherited'
      : channel[0] === 'settings' ? 'settings' : input.hostCtx?.declared === 'true' ? 'env-scoped' : 'env';
  const anchors = [];
  if (mode !== 'ARM') {
    for (const source of ['bridge-call', 'bridge-session']) {
      const applicable = facts && source === `bridge-${facts.binding}` &&
        (facts.binding === 'call' || !state.subagent);
      const current = applicable ? model(facts.requestModel) : null;
      if (current && !state.pins[source]) state.pins[source] = current;
      const pin = state.pins[source];
      // Model-free metadata does not invent a declaration. It still vetoes
      // another declaration, and a retained pin still vetoes missing evidence.
      if (pin || applicable && (current || declared)) {
        const value = current && pin ? CAPABILITY_RANK[current.class] < CAPABILITY_RANK[pin.class] ? current : pin : null;
        anchors.push({ source: value ? source : 'veto', provenance: source, value: value ?? { class: 'unknown', model: null, family: null }, valid: !!value });
      }
    }
  }
  // Self-reports are request-local, PRODUCT-only fallback evidence. ARM keeps
  // them solely in layers.selfReport; bridge pins (including vetoes) take priority.
  if (declared && (declaredSource !== 'self-report' || mode !== 'ARM' && !anchors.length)) anchors.push({ source: declaredSource, provenance: declaredSource, value: declared, valid: true });
  let selected = null;
  for (const anchor of anchors) if (!selected || CAPABILITY_RANK[anchor.value.class] < CAPABILITY_RANK[selected.value.class]) selected = anchor;
  let cls = selected?.value.class ?? 'unknown', boundBy = selected?.source ?? 'none';
  const response = mode === 'ARM' ? null : model(facts?.responseModel);
  // Unknown response ids abstain; response presence never opens an epoch.
  if (response && response.class !== 'unknown' && CAPABILITY_RANK[response.class] < CAPABILITY_RANK[cls]) {
    cls = response.class; boundBy = 'response';
  }
  const precedence = ['harness', 'bridge-call', 'bridge-session', 'env-scoped', 'env', 'settings', 'inherited', 'self-report'];
  const provenance = precedence.find(source => anchors.some(a => a.valid && a.provenance === source &&
    CAPABILITY_RANK[a.value.class] >= CAPABILITY_RANK[cls])) ?? 'none';
  const cap = typeof input.cap === 'string' ? { class: input.cap } : input.cap;
  const downgrade = cap && CAPABILITY_RANK[cap.class] < CAPABILITY_RANK[cls] ? cap : null;
  const selfReported = selected?.source === 'self-report';
  const bridge = selected && ['bridge-call', 'bridge-session', 'veto'].includes(selected.source);
  const view = Object.freeze({ class: cls, boundBy, provenance, binding: input.binding ?? 'shared', mode,
    confidence: !selected ? 0 : selfReported ? 0.6 : selected.source === 'settings' || channel?.[0] === 'settings' && mode === 'ARM' ? 0.8 : 1,
    source: !selected ? 'none' : selfReported ? 'self-reported' : 'declared',
    model: selected?.value.model ?? null, family: selected?.value.family === 'unknown' ? null : selected?.value.family ?? null,
    selfReported: !!selfReported, declared: !!selected, declaredClass: selected?.value.class ?? null,
    effectiveClass: downgrade?.class ?? cls, identityClass: selected?.value.class ?? 'unknown',
    channel: bridge ? 'bridge' : selected ? channel?.[0] ?? null : null, downgrade,
    layers: Object.freeze({ identity: anchors.map(a => ({ source: a.source, class: a.value.class })),
      response: response?.class ?? null, selfReport: model(input.agentModel)?.class ?? null, coping: cap?.class ?? null }) });
  return { state, view };
}
