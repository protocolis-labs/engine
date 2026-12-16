import {assessFreshness, formatFreshnessLine} from './pure/page-freshness.mjs';

const keys = ['schema', 'surface', 'phase', 'ageMs', 'ageBasis', 'caution', 'outcome', 'confidence', 'evidence'];
const evidenceCodes = new Set(['age_over_caution', 'age_over_likely_bar', 'bound_deadline_passed', 'site_explicit_expiry', 'site_explicit_wrong_value', 'generic_rejection', 'returned_to_start', 'bound_success', 'clock_uncertain']);
const safeAge = n => Number.isSafeInteger(n) && n >= 0;
const surface = s => s === 'one_time_code' || s === 'sign_in';

// Reconstruct the policy from closed evidence rather than trusting an asserted outcome.
function validate(value) {
  try {
    if (!value || typeof value !== 'object' || Array.isArray(value) ||
        Reflect.ownKeys(value).length !== keys.length || !keys.every(k => Object.hasOwn(value, k)) ||
        value.schema !== 'apc.freshness-observation.v1' || !surface(value.surface) ||
        !['read', 'before_dispatch', 'after_dispatch'].includes(value.phase) ||
        !(value.ageMs === null || safeAge(value.ageMs)) ||
        !['prompt_observed', 'document_commit', 'first_observed', 'unknown'].includes(value.ageBasis) ||
        ![null, 'default_age', 'declared_deadline'].includes(value.caution) ||
        ![null, 'accepted', 'rejected_value', 'expired_state', 'unknown'].includes(value.outcome) ||
        !['observation', 'site_reported', 'likely'].includes(value.confidence) ||
        !Array.isArray(value.evidence) || value.evidence.length > 4 ||
        new Set(value.evidence).size !== value.evidence.length || !value.evidence.every(e => evidenceCodes.has(e))) return null;
    const has = code => value.evidence.includes(code);
    const expected = assessFreshness({kind:value.surface, ageMs:value.ageMs,
      clockQuality: value.ageMs !== null || value.caution === 'declared_deadline' ? 'consistent' : 'wall_jump',
      phase:value.phase, deadline:value.caution === 'declared_deadline' ? {bound:true, passed:true} : null,
      outcome:{correlated:true, wrongValue:has('site_explicit_wrong_value'), explicitExpiry:has('site_explicit_expiry'),
        genericRejection:has('generic_rejection'), returnedToStart:has('returned_to_start'), success:has('bound_success')}});
    const result = Object.fromEntries(keys.map(k => [k, k === 'evidence' ? [...value.evidence] : value[k]]));
    if (JSON.stringify(result) !== JSON.stringify(expected) || Buffer.byteLength(JSON.stringify(result), 'utf8') > 512) return null;
    Object.freeze(result.evidence);
    return Object.freeze(result);
  } catch { return null; }
}

export function projectFreshness(value) {
  const result = validate(value);
  return result && formatFreshnessLine(result) ? result : null;
}

// The caller supplies the pre-dispatch snapshot; no raw record fields are copied.
export function projectFreshnessJournal(snapshot) {
  try {
    if (!snapshot || snapshot.clockQuality && snapshot.clockQuality !== 'consistent') return {};
    const record = snapshot.record;
    const kind = record?.surface?.kind;
    if (!surface(kind) && kind !== 'unknown') return {};
    const page = record.arrivalBasis === 'commit' && safeAge(snapshot.pageAgeMs);
    const prompt = surface(kind) && safeAge(snapshot.promptAgeMs);
    if (!page && !prompt) return {};
    const result = {...(page ? {pageAgeMs:snapshot.pageAgeMs} : {}), surfaceClass:kind,
      ...(prompt ? {promptAgeMs:snapshot.promptAgeMs} : {}), ageBasis:prompt ? 'prompt_observed' : 'document_commit'};
    const observation = validate(snapshot.freshness);
    if (prompt && observation && observation.phase === 'after_dispatch' && observation.surface === kind &&
        observation.ageMs === snapshot.promptAgeMs && ['accepted', 'rejected_value', 'expired_state'].includes(observation.outcome)) {
      result.freshnessOutcome = {kind:observation.outcome, confidence:observation.confidence, evidence:[...observation.evidence]};
    }
    return result;
  } catch { return {}; }
}

// Accept only the already-projected journal vocabulary at the append boundary.
export function closedFreshnessJournal(value) {
  try {
    if (!value || typeof value !== 'object' || Array.isArray(value)) return {};
    const allowed = ['pageAgeMs', 'surfaceClass', 'promptAgeMs', 'ageBasis', 'freshnessOutcome'];
    if (Reflect.ownKeys(value).some(k => !allowed.includes(k))) return {};
    const has = key => Object.hasOwn(value, key);
    if (!has('surfaceClass') || !has('ageBasis') ||
        !['one_time_code', 'sign_in', 'unknown'].includes(value.surfaceClass) ||
        !['prompt_observed', 'document_commit'].includes(value.ageBasis) ||
        (has('pageAgeMs') && !safeAge(value.pageAgeMs)) ||
        (has('promptAgeMs') && (!safeAge(value.promptAgeMs) || !surface(value.surfaceClass))) ||
        (!has('pageAgeMs') && !has('promptAgeMs')) ||
        value.ageBasis !== (has('promptAgeMs') ? 'prompt_observed' : 'document_commit')) return {};
    const result = {...(has('pageAgeMs') ? {pageAgeMs:value.pageAgeMs} : {}), surfaceClass:value.surfaceClass,
      ...(has('promptAgeMs') ? {promptAgeMs:value.promptAgeMs} : {}), ageBasis:value.ageBasis};
    if (has('freshnessOutcome')) {
      const out = value.freshnessOutcome;
      if (!out || typeof out !== 'object' || Array.isArray(out) || Reflect.ownKeys(out).length !== 3 ||
          !['kind', 'confidence', 'evidence'].every(k => Object.hasOwn(out,k)) || !has('promptAgeMs') ||
          !['accepted', 'rejected_value', 'expired_state'].includes(out.kind) || !Array.isArray(out.evidence)) return {};
      const evidence = out.evidence;
      const hasEvidence = code => evidence.includes(code);
      const expected = assessFreshness({kind:value.surfaceClass, ageMs:value.promptAgeMs, clockQuality:'consistent', phase:'after_dispatch',
        deadline:hasEvidence('bound_deadline_passed') ? {bound:true, passed:true} : null,
        outcome:{correlated:true, wrongValue:hasEvidence('site_explicit_wrong_value'), explicitExpiry:hasEvidence('site_explicit_expiry'),
          genericRejection:hasEvidence('generic_rejection'), returnedToStart:hasEvidence('returned_to_start'), success:hasEvidence('bound_success')}});
      if (!expected || expected.outcome !== out.kind || expected.confidence !== out.confidence ||
          JSON.stringify(expected.evidence) !== JSON.stringify(evidence)) return {};
      result.freshnessOutcome = {kind:out.kind, confidence:out.confidence, evidence:[...evidence]};
    }
    return result;
  } catch { return {}; }
}
