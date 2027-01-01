// Owner-only structural policy. Evidence is captured by a pinned browser port,
// never read from agent command fields. These heuristics do not authenticate a
// page's script or protect against compromise of the saved site itself.
import { brokerSite, brokerSavedOrigin } from './apc-broker-site.mjs';
import { assessPersonalTierOne, brokerPersonalHumanOnlyReason, brokerPersonalRememberCandidate, isAddressLikeSource } from './apc-broker-personal-policy.mjs';

const escalate = reason => Object.freeze({ status: 'escalate', reason });
const credentialKinds = new Set(['password', 'username', 'one-time-code', 'secret']);

export function brokerCredentialKind(field) {
  if (typeof field !== 'string') return 'unknown';
  const name = field.toLowerCase().replace(/[\s_-]/gu, '');
  if (['password', 'passphrase', 'pin', 'passcode'].includes(name)) return 'password';
  if (['username', 'email', 'emailaddress', 'login', 'phone', 'phonenumber', 'telephone'].includes(name)) return 'username';
  if (['otp', 'totp', 'onetimecode', 'verificationcode', 'securitycode'].includes(name)) return 'one-time-code';
  if (['apikey', 'secret', 'clientsecret', 'accesstoken', 'refreshtoken', 'token', 'privatekey', 'credential'].includes(name)) return 'secret';
  return 'unknown';
}

// Only the vault adapter may assign this purpose to its OAuth-profile
// account field. A generic saved "account" label may be an account number.
const sourceCredentialKind = source => source?.field === 'account' && source.credentialKind === 'username'
  ? 'username' : brokerCredentialKind(source?.field);

// Deliberate conservative IDN rule instead of claiming complete TR39 coverage.
// ASCII distance is a diagnostic only: every cross-site destination escalates.
export function brokerDomainRisk(saved, destination) {
  try {
    const a = new URL(saved).hostname, b = new URL(destination).hostname;
    // A literal same-host IDN is no more ambiguous than the saved credential
    // itself. Children, aliases and other IDNs remain review-only.
    if (a === b) return null;
    if (a.split('.').some(label => label.startsWith('xn--')) || b.split('.').some(label => label.startsWith('xn--'))) return 'internationalized_domain';
    const x = new URL(brokerSite(saved) ?? brokerSavedOrigin(saved)).hostname, y = new URL(brokerSite(destination) ?? brokerSavedOrigin(destination)).hostname;
    // The same registrable domain is not a look-alike; the exact-origin rules
    // decide whether a sibling host, parent or port may pass.
    if (x === y) return null;
    const skeleton = host => host.replace(/rn/gu, 'm').replace(/[01]/gu, value => value === '0' ? 'o' : 'l');
    if (skeleton(x) === skeleton(y)) return 'lookalike_domain';
    if (Math.abs(x.length - y.length) <= 1) {
      let previous = Array.from({ length: y.length + 1 }, (_, i) => i);
      for (let i = 1; i <= x.length; i += 1) {
        const next = [i];
        for (let j = 1; j <= y.length; j += 1) next[j] = Math.min(next[j - 1] + 1, previous[j] + 1, previous[j - 1] + Number(x[i - 1] !== y[j - 1]));
        previous = next;
      }
      if (previous[y.length] <= 1) return 'lookalike_domain';
    }
    return null;
  } catch { return 'site_unknown'; }
}

// Exact host/port matching, with only www equivalence and one-way HTTPS upgrade.
export function sameCredentialOrigin(saved, current) {
  try {
    const a = new URL(saved), b = new URL(current);
    if (!brokerSavedOrigin(saved) || !brokerSavedOrigin(current)) return false;
    return a.hostname.replace(/^www\./u, '') === b.hostname.replace(/^www\./u, '')
      && a.port === b.port && (a.protocol === b.protocol || (a.protocol === 'http:' && b.protocol === 'https:'));
  } catch { return false; }
}

// A short allow-list covers the ordinary identity hosts beneath a credential's
// saved host. It is deliberately an exact child label, never a general
// subdomain relationship: private-suffix tenants and sibling hosts stay out.
const LOGIN_CHILD_LABELS = new Set(['login', 'secure', 'accounts', 'auth', 'id', 'sso', 'signin']);
export function childOfSavedHost(saved, current) {
  try {
    const a = new URL(saved), b = new URL(current);
    if (a.protocol !== 'https:' || b.protocol !== 'https:' || a.port !== b.port
      || brokerSite(saved) !== brokerSite(current)) return false;
    const parent = a.hostname.replace(/^www\./u, '');
    const labels = b.hostname.split('.');
    return labels.length === parent.split('.').length + 1
      && LOGIN_CHILD_LABELS.has(labels[0]) && labels.slice(1).join('.') === parent;
  } catch { return false; }
}

const credentialChildAllowed = source => ['password', 'username', 'one-time-code'].includes(sourceCredentialKind(source));
const exactSavedOrigin = (source, origin) => source?.adoptedOrigin ? source.adoptedOrigin === origin : sameCredentialOrigin(source?.origin, origin);
const savedPageMatch = (source, origin) => exactSavedOrigin(source, origin)
  || (source.adoptedOrigin === undefined && credentialChildAllowed(source) && childOfSavedHost(source.origin, origin));

// An approval is one complete tuple, never independent page/frame/form grants.
// allowedOrigins is display/migration metadata, not an authorization source.
function relationshipReason(source, pageOrigin, target) {
  const relationships = Array.isArray(source.allowedRelationships) ? source.allowedRelationships.slice(0, 32) : [];
  const savedPage = savedPageMatch(source, pageOrigin);
  const pages = relationships.filter(pair => sameCredentialOrigin(pair.pageOrigin, pageOrigin));
  if (!savedPage && !pages.length) return 'different_saved_site';
  // A login child may be a top-level page, but a cross-origin identity frame
  // is admitted only by a page that remains at the saved exact origin.
  const savedFrame = savedPage && (sameCredentialOrigin(pageOrigin, target.origin)
    && (!source.adoptedOrigin || (exactSavedOrigin(source, pageOrigin) && exactSavedOrigin(source, target.origin)))
    || (sameCredentialOrigin(source.origin, pageOrigin) && source.adoptedOrigin === undefined && credentialChildAllowed(source)
      && childOfSavedHost(source.origin, target.origin)));
  const pairs = pages.filter(pair => sameCredentialOrigin(pair.frameOrigin, target.origin));
  if (!savedFrame && !pairs.length) return 'cross_site_frame';
  const forms = [...new Set((Array.isArray(target.forms) ? target.forms : []).map(form => form?.origin))];
  const savedTuple = savedFrame && forms.every(origin => source.adoptedOrigin
    ? exactSavedOrigin(source, target.origin) && exactSavedOrigin(source, origin)
    : sameCredentialOrigin(target.origin, origin)
      || (credentialChildAllowed(source) && sameCredentialOrigin(source.origin, target.origin)
        && childOfSavedHost(source.origin, origin)));
  const approvedTuple = pairs.some(pair => Array.isArray(pair.formOrigins)
    && forms.every(current => pair.formOrigins.some(saved => sameCredentialOrigin(saved, current))));
  return savedTuple || approvedTuple ? null : 'cross_site_form_action';
}
export function assessBrokerTierOne(destination, evidence) {
  const personal = assessPersonalTierOne(destination, evidence);
  if (personal !== null) return personal;
  if (destination?.action !== 'fill') return escalate('action_requires_review');
  const sources = destination.sources ?? (destination.source ? [destination.source] : []);
  const targets = evidence?.targets;
  if (!sources.length || !Array.isArray(targets) || targets.length !== sources.length || targets.length > 64
    || (destination.fieldCount !== undefined && destination.fieldCount !== targets.length)) return escalate('target_evidence_unavailable');
  // An absent/redacted document origin is uncertainty, not evidence of a
  // cross-site frame. Require both observed origins before comparing them.
  if (targets.some(target => !target || !brokerSavedOrigin(target.origin) || !brokerSavedOrigin(target.topOrigin))) {
    return escalate('target_evidence_unavailable');
  }
  for (let index = 0; index < targets.length; index += 1) {
    const source = sources[index], target = targets[index];
    if (source?.kind !== 'vault' || !brokerSavedOrigin(source.savedSite) || !brokerSavedOrigin(source.origin)) return escalate('saved_site_unknown');
    if (source.agentOrigin === true) return escalate('agent_provided_origin');
    const risk = brokerDomainRisk(source.origin, destination.origin);
    if (risk === 'internationalized_domain' || risk === 'lookalike_domain') return escalate(risk);
    const routeReason = relationshipReason(source, destination.origin, target);
    if (routeReason === 'different_saved_site') return escalate(routeReason);
    if (!sameCredentialOrigin(destination.origin, target.topOrigin)) return escalate('cross_site_frame');
    if (routeReason === 'cross_site_frame') return escalate(routeReason);
    for (const current of [target.origin, target.topOrigin, ...(target.forms ?? []).map(form => form?.origin)]) {
      const domainRisk = brokerDomainRisk(source.origin, current);
      if (domainRisk === 'internationalized_domain' || domainRisk === 'lookalike_domain') return escalate(domainRisk);
    }
    const takesCode = target.code === true && sourceCredentialKind(source) === 'one-time-code';
    if (target.writable !== true || (!takesCode && !credentialKinds.has(target.kind))) return escalate('non_credential_field');
    if (!takesCode && sourceCredentialKind(source) !== target.kind) return escalate('credential_kind_mismatch');
    if (!Array.isArray(target.forms) || target.forms.length > 33 || (!target.forms.length && target.formless !== true)) return escalate('form_unavailable');
    for (const form of target.forms) {
      if (!form || typeof form.origin !== 'string' || brokerSite(form.origin) === null) return escalate('insecure_form_action');
    }
    if (routeReason) return escalate(routeReason);
  }
  return Object.freeze({ status: 'pass', reason: 'same_origin_credential' });
}

// Remember the complete page/frame/action relationship, never a bag of anchors.
export function brokerRememberCandidate(destination, evidence) {
  const sources = destination?.sources ?? (destination?.source ? [destination.source] : []);
  // The broker's passkey (D-526): a person may let this site's later sign-ins
  // go without asking ("Always ...?" at the relay, this time only by default);
  // a registration adds a credential to their account and is never remembered.
  if (destination?.action === 'passkey-register') return null;
  if (destination?.action === 'passkey-sign-in') {
    const [source] = sources;
    return sources.length === 1 && source?.kind === 'vault' && typeof source.entryId === 'string' && source.entryId
      && source.agentOrigin !== true && source.canRemember !== false && source.onSavedSite === true
      && brokerSite(destination.origin) !== null
      ? Object.freeze({ origin: destination.origin, entryId: source.entryId, passkey: true }) : null;
  }
  if (sources.some(source => source?.type === 'card' || isAddressLikeSource(source))) {
    return brokerPersonalRememberCandidate(destination, evidence);
  }
  const adoption = sources.some(source => source?.agentOrigin === true);
  if (!sources.length || new Set(sources.map(s => s.entryId)).size !== 1
    || sources.some(s => !s.entryId || s.kind !== 'vault' || s.canRemember === false)
    || (!adoption && !['different_saved_site', 'cross_site_frame', 'cross_site_form_action'].includes(assessBrokerTierOne(destination, evidence).reason))
    || !Array.isArray(evidence?.targets) || evidence.targets.length !== sources.length) return null;
  // Adoption establishes the saved origin itself, not a broad child-host or
  // page/frame/form relationship selected by an agent.
  if (adoption && sources.some((source, index) => source.origin !== destination.origin
    || source.origin !== evidence.targets[index]?.origin
    || source.origin !== evidence.targets[index]?.topOrigin
    || (evidence.targets[index]?.forms ?? []).some(form => source.origin !== form?.origin))) return null;
  const relationships = evidence.targets.map(target => ({ pageOrigin: destination.origin, frameOrigin: target.origin,
    formOrigins: [...new Set((target.forms ?? []).map(form => form.origin))].sort() }));
  const remembered = sources.map((s, index) => ({ ...s, ...(adoption ? { agentOrigin: false } : {}),
    allowedRelationships: [...(s.allowedRelationships ?? []), relationships[index]] }));
  const candidate = { ...destination, ...(destination.sources ? { sources: remembered } : { source: remembered[0] }) };
  return assessBrokerTierOne(candidate, evidence).status === 'pass'
    ? Object.freeze({ origin: destination.origin, entryId: sources[0].entryId, relationships,
      ...(adoption ? { adoption: true, defaultSelected: true }
        : (sources.some(source => brokerSite(source.origin) === brokerSite(destination.origin)
          && !sameCredentialOrigin(source.origin, destination.origin)) ? { defaultSelected: true } : {})) }) : null;
}

// Check human-only risks independently: an earlier origin mismatch must not
// hide a non-credential target or an unrelated effective form destination.
export function brokerHumanOnlyReason(destination, evidence) {
  const sources = destination?.sources ?? (destination?.source ? [destination.source] : []);
  if (assessPersonalTierOne(destination, evidence) !== null) return brokerPersonalHumanOnlyReason(destination, evidence);
  if (sources.some(source => source.agentOrigin === true)) return 'agent_provided_origin';
  if (sources.some(source => source.kind === 'page' && !sameCredentialOrigin(source.origin, destination?.origin))) return 'different_saved_site';
  const ruleReason = assessBrokerTierOne(destination, evidence).reason;
  if (['different_saved_site', 'cross_site_frame', 'cross_site_form_action', 'saved_site_unknown', 'site_unknown', 'insecure_form_action', 'target_evidence_unavailable'].includes(ruleReason)) return ruleReason;
  if (destination?.action !== 'fill' || evidence?.targets?.length !== sources.length) return null;
  for (let i = 0; i < sources.length; i++) {
    const target = evidence.targets[i], source = sources[i];
    if (source.kind !== 'vault') continue;
    for (const origin of [destination.origin, target?.origin, target?.topOrigin, ...(target?.forms ?? []).map(form => form?.origin)]) {
      const risk = brokerDomainRisk(source.origin, origin);
      if (risk === 'internationalized_domain' || risk === 'lookalike_domain') return risk;
    }
    const takesCode = target?.code === true && sourceCredentialKind(source) === 'one-time-code';
    if (target?.writable !== true || (!takesCode && !credentialKinds.has(target?.kind))) return 'non_credential_field';
    if (Array.isArray(target.forms) && target.forms.every(form => brokerSite(form?.origin))
      && relationshipReason(source, destination.origin, target) === 'cross_site_form_action') return 'cross_site_form_action';
  }
  return null;
}

// A model may not clear these: the rule failure is structural (a secret
// aimed at a non-credential field, a form that posts to another origin, or a
// destination the agent itself chose). Only a person can accept them.
export const HUMAN_ONLY_ESCALATIONS = Object.freeze(new Set(['non_credential_field', 'saved_field_unconfirmed', 'cross_site_form_action', 'agent_provided_origin', 'internationalized_domain', 'lookalike_domain', 'different_saved_site', 'cross_site_frame', 'saved_site_unknown', 'site_unknown', 'insecure_form_action', 'target_evidence_unavailable']));
// Fixed codes the reviewer may receive as context. Nothing else passes.
export const BROKER_ESCALATION_CODES = Object.freeze(new Set([
  'action_requires_review', 'target_evidence_unavailable', 'saved_site_unknown', 'agent_provided_origin',
  'internationalized_domain', 'lookalike_domain', 'site_unknown', 'different_saved_site', 'cross_site_frame',
  'non_credential_field', 'saved_field_unconfirmed', 'credential_kind_mismatch', 'form_unavailable', 'insecure_form_action',
  'cross_site_form_action', 'form_method_requires_review', 'form_target_requires_review',
  'payment_destination',
]));

// What terminal relay approval names for a person: each entry's title and
// field and the website it is saved for (to compare with the destination the
// relay also shows). Entries an agent created are marked. Never a value.
export function brokerApprovalSources(destination, entries = []) {
  const sources = destination?.sources ?? (destination?.source ? [destination.source] : []);
  const plain = value => String(value ?? '').replace(/[\u0000-\u001f\u007f]/gu, ' ').slice(0, 64);
  const named = sources.slice(0, 8).map(source => {
    if (source?.kind !== 'vault') return `a value copied from ${plain(source?.origin ?? 'a page')}`;
    const title = (Array.isArray(entries) ? entries : []).find(row => row?.id === source.entryId)?.title;
    return `"${plain(title ?? 'unknown entry')}" ${plain(source.field)} (saved for ${plain(source.origin ?? 'no website')}`
      + `${source.agentOrigin === true ? ', an entry the agent created' : ''})`;
  });
  return named.length ? `${named.join('; ')}${sources.length > 8 ? `; and ${sources.length - 8} more` : ''}`
    : 'the selected private fields';
}

// What a person approves, in their words, for the actions they must tell apart:
// a registration adds a credential to their account; a sign-in uses one once.
export const BROKER_HUMAN_ACTIONS = Object.freeze({
  'passkey-register': origin => `add a new passkey of the broker's to your account at ${origin}`,
  'passkey-sign-in': origin => `sign in once with the broker's passkey at ${origin}`,
});

// Binding ON retains main's exact projections; only an explicit OFF setting
// adds informational agent-origin facts. Unknown binding mode uses main.
// Human approval names the selected saved metadata, never credential values
// or caller selectors. Keep this separate from the model's categorical view.
export function brokerApprovalDestination(destination, entries = [], siteBinding = true) {
  const sources = destination?.sources ?? (destination?.source ? [destination.source] : []);
  const named = sources.map(source => ({ kind: source.kind,
    ...(typeof source.origin === 'string' ? { origin: source.origin } : {}),
    ...(source.kind === 'vault' ? { entryId: source.entryId, field: source.field,
      ...(siteBinding === false && source.agentOrigin === true ? { agentOrigin: true } : {}),
      savedSite: siteBinding !== false && source.agentOrigin === true ? null : source.savedSite ?? null,
      onSavedSite: (siteBinding === false || source.agentOrigin !== true) && source.onSavedSite === true && source.savedSite != null } : {}) }));
  const humanAction = Object.hasOwn(BROKER_HUMAN_ACTIONS, destination?.action ?? '')
    ? BROKER_HUMAN_ACTIONS[destination.action](String(destination.origin ?? '').replace(/[\u0000-\u001f\u007f]/gu, ' ').slice(0, 256)) : null;
  return { action: destination?.action, origin: destination?.origin,
    ...(Array.isArray(destination?.frameOrigins) ? { frameOrigins: [...destination.frameOrigins] } : {}),
    ...(named.length === 1 ? { source: named[0] } : named.length > 1 ? { sources: named, fieldCount: named.length } : {}),
    ...(humanAction ? { humanAction } : {}),
    humanSources: brokerApprovalSources(destination, entries) };
}

// The reviewer's view of a destination: owner-derived facts only. No agent
// selector, no batch field names, no identity handle, no entry id; a saved
// field label is reduced to its category.
export function brokerReviewerDestination(destination, escalationCode = null, siteBinding = true) {
  const sources = destination?.sources ?? (destination?.source ? [destination.source] : []);
  const reviewed = sources.map(source => ({ kind: source.kind,
    ...((siteBinding === false || source.agentOrigin !== true) && typeof source.origin === 'string' ? { origin: source.origin } : {}),
    ...(source.kind === 'vault' ? { field: sourceCredentialKind(source),
      ...(siteBinding === false && source.agentOrigin === true ? { agentOrigin: true } : {}),
      savedSite: siteBinding !== false && source.agentOrigin === true ? null : source.savedSite ?? null,
      onSavedSite: (siteBinding === false || source.agentOrigin !== true) && source.onSavedSite === true && source.savedSite != null } : {}) }));
  return { action: destination?.action, origin: destination?.origin,
    ...(Array.isArray(destination?.frameOrigins) ? { frameOrigins: [...destination.frameOrigins] } : {}),
    ...(reviewed.length === 1 ? { source: reviewed[0] } : reviewed.length > 1 ? { sources: reviewed, fieldCount: reviewed.length } : {}),
    ...(escalationCode !== null && BROKER_ESCALATION_CODES.has(escalationCode) ? { escalationCode } : {}) };
}

export const BROKER_REVIEW_REDACTION = '[redacted]';
// Redact every string value only after constructing the reviewer's allowlisted
// copy. Never mutate the private destination or rule evidence used for routing.
export function brokerReviewerInput(destination, pageText, redactValues, escalationCode = null, siteBinding = true) {
  const values = [...new Set(redactValues.filter(value => typeof value === 'string' && value.length))]
    .sort((a, b) => b.length - a.length);
  const pattern = values.length ? new RegExp(values.map(value => value.replace(/[.*+?^${}()|[\]\\]/gu, '\\$&')).join('|'), 'gu') : null;
  const scrub = value => typeof value === 'string' ? (pattern ? value.replace(pattern, () => BROKER_REVIEW_REDACTION) : value)
    : Array.isArray(value) ? value.map(scrub)
      : value && typeof value === 'object' ? Object.fromEntries(Object.entries(value).map(([key, item]) => [key, scrub(item)])) : value;
  return scrub({ destination: brokerReviewerDestination(destination, escalationCode, siteBinding), pageText });
}

export const defaultSobrietySettings = () => ({ sobrietyPolicy: 'tiered', sobrietyEscalation: 'human' });
export function validSobrietySettings(value) {
  return value && ['model', 'tiered', 'human'].includes(value.sobrietyPolicy)
    && ['model', 'human', 'model-or-human', 'none'].includes(value.sobrietyEscalation);
}

// Reserved host-private adapter. No tool command accepts a sampling response.
// This owner has no MCP client connection on which to negotiate capabilities.
export function createBrokerSamplingReviewer() {
  return Object.freeze({ review: async () => Object.freeze({ status: 'indeterminate', reason: 'mcp_sampling_unavailable' }) });
}
