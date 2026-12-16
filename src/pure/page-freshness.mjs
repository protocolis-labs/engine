// Defaults of judgment, not measured transaction or code lifetimes.
export const OTP_CAUTION_AGE_MS = 300000;
export const OTP_LIKELY_AGE_MS = 600000;
export const SIGN_IN_CAUTION_AGE_MS = 300000;

const safeMs = value => Number.isSafeInteger(value) && value >= 0;
const boolean = value => typeof value === 'boolean';
const kinds = new Set(['one_time_code', 'sign_in']);
const phases = new Set(['read', 'before_dispatch', 'after_dispatch']);
const MAX_RECORDS = 32;
const CLOCK_TOLERANCE_MS = 1000;

// This boundary takes only structural facts, never text or field values.
export function classifySurface(facts) {
  if (!facts || facts.complete !== true || facts.ambiguous !== false ||
      !boolean(facts.signInForm) || !boolean(facts.cardContext) || facts.cardContext ||
      !Number.isSafeInteger(facts.codeFieldCount) || facts.codeFieldCount < 0 ||
      !Number.isSafeInteger(facts.passwordFieldCount) || facts.passwordFieldCount < 0) return 'unknown';
  if (facts.codeFieldCount === 1 && facts.passwordFieldCount === 0) return 'one_time_code';
  if (facts.codeFieldCount === 0 && facts.passwordFieldCount === 1 && facts.signInForm) return 'sign_in';
  return 'unknown';
}

// Result contains only closed values and validated numbers; callers cannot supply prose.
export function assessFreshness(input = {}) {
  if (!input || typeof input !== 'object' || Array.isArray(input)) return null;
  const {kind, ageMs, clockQuality, phase = 'read', outcome = {}, deadline = null} = input;
  if (!kinds.has(kind) || !phases.has(phase)) return null;
  const reliable = clockQuality === 'consistent' && safeMs(ageMs);
  const age = reliable ? ageMs : null;
  const cautionAge = kind === 'one_time_code' ? OTP_CAUTION_AGE_MS : SIGN_IN_CAUTION_AGE_MS;
  const old = reliable && age >= cautionAge;
  const passed = deadline?.bound === true && deadline?.passed === true && clockQuality === 'consistent';
  const result = {schema:'apc.freshness-observation.v1', surface:kind, phase, ageMs:age,
    ageBasis: age === null ? 'unknown' : 'prompt_observed', caution:passed ? 'declared_deadline' : old ? 'default_age' : null,
    outcome:null, confidence:'observation', evidence:[]};
  if (phase !== 'after_dispatch') return result;
  const correlated = outcome?.correlated === true;
  const wrong = correlated && outcome.wrongValue === true;
  const expiry = correlated && outcome.explicitExpiry === true;
  const generic = correlated && outcome.genericRejection === true;
  const returned = correlated && outcome.returnedToStart === true;
  const success = correlated && outcome.success === true;
  if (!reliable || !correlated || (wrong && expiry) || (success && (wrong || expiry || generic || returned))) {
    result.outcome = 'unknown';
  } else if (wrong) {
    result.outcome = 'rejected_value'; result.confidence = 'site_reported'; result.evidence = ['site_explicit_wrong_value'];
  } else if (expiry) {
    result.outcome = 'expired_state'; result.confidence = passed ? 'likely' : 'site_reported';
    result.evidence = passed ? ['bound_deadline_passed', 'site_explicit_expiry'] : ['site_explicit_expiry'];
  } else if (success) {
    result.outcome = 'accepted'; result.evidence = ['bound_success'];
  } else if (kind === 'one_time_code' && age >= OTP_LIKELY_AGE_MS && (generic || returned)) {
    result.outcome = 'expired_state'; result.confidence = 'likely';
    result.evidence = ['age_over_likely_bar', returned ? 'returned_to_start' : 'generic_rejection'];
  } else {
    result.outcome = 'unknown';
    if (generic) result.evidence = ['generic_rejection'];
    else if (returned) result.evidence = ['returned_to_start'];
  }
  return result;
}

function ageWords(ms) {
  const seconds = Math.floor(ms / 1000);
  const minutes = Math.floor(seconds / 60);
  return minutes ? `${minutes}m${seconds % 60 ? ` ${seconds % 60}s` : ''}` : `${seconds}s`;
}

export function formatFreshnessLine(value) {
  if (!value || !kinds.has(value.surface) || !phases.has(value.phase)) return null;
  const safeAge = safeMs(value.ageMs) && value.ageBasis === 'prompt_observed';
  const age = safeAge ? ageWords(value.ageMs) : null;
  const evidence = Array.isArray(value.evidence) ? value.evidence : [];
  if (value.outcome === 'rejected_value' && value.confidence === 'site_reported' && evidence.includes('site_explicit_wrong_value')) {
    if ((!age || value.ageMs < (value.surface === 'one_time_code' ? OTP_CAUTION_AGE_MS : SIGN_IN_CAUTION_AGE_MS)) && value.caution !== 'declared_deadline') return null;
    return age && value.ageMs >= (value.surface === 'one_time_code' ? OTP_CAUTION_AGE_MS : SIGN_IN_CAUTION_AGE_MS)
      ? `Freshness: the site reports that the submitted value was rejected; this prompt was first observed ${age} ago.`
      : 'Freshness: the site reports that the submitted value was rejected.';
  }
  if (value.outcome === 'expired_state' && value.confidence === 'likely' && age && value.surface === 'one_time_code' && value.ageMs >= OTP_LIKELY_AGE_MS && evidence.includes('age_over_likely_bar') && (evidence.includes('generic_rejection') || evidence.includes('returned_to_start'))) {
    return `Freshness: submitted ${age} after this code prompt was first observed, and the site rejected it without saying why. A prompt this old has likely expired.`;
  }
  if (value.outcome === 'expired_state' && evidence.includes('site_explicit_expiry') && (value.confidence === 'site_reported' || value.confidence === 'likely')) return 'Freshness: the site reports that this step expired.';
  if (value.caution === 'declared_deadline') return 'Freshness: the deadline shown for this step has passed; server acceptance is unknown.';
  if (!age || value.caution !== 'default_age') return null;
  const label = value.surface === 'one_time_code' ? 'code' : 'sign-in';
  if (value.phase === 'after_dispatch' && value.outcome === 'unknown' && (evidence.includes('generic_rejection') || evidence.includes('returned_to_start'))) return `Freshness: submitted after ${age} on this observed prompt; the page reported a generic rejection. The cause is unknown.`;
  if (value.phase !== 'read') return `Freshness: before this act, the ${label} prompt had been observed for ${age}; this does not establish validity.`;
  return `Freshness: this ${label} prompt was first observed ${age} ago; no transaction lifetime was observed.`;
}

// The store never performs I/O or obtains a clock. Metadata is supplied by the owner.
export function createPageFreshnessStore() {
  const records = new Map();
  const active = new Map();
  const tickets = new WeakMap();
  let generation = 0;
  function key(meta) { return `${meta.pageKey}:${meta.documentEpoch}`; }
  function valid(meta) {
    return meta && typeof meta.pageKey === 'string' && /^[A-Za-z0-9_-]{1,64}$/.test(meta.pageKey) &&
      safeMs(meta.documentEpoch) && safeMs(meta.firstObservedAtMs) && safeMs(meta.nowMs) && safeMs(meta.tickMs) &&
      (meta.firstObservedAtTickMs === undefined || safeMs(meta.firstObservedAtTickMs)) &&
      (meta.arrivalBasis === 'first_observed' && meta.arrivedAtMs === null && meta.arrivedAtTickMs === null ||
       meta.arrivalBasis === 'commit' && safeMs(meta.arrivedAtMs) && safeMs(meta.arrivedAtTickMs));
  }
  function admitted(ticket) {
    const entry = ticket && tickets.get(ticket);
    return entry && entry.generation === generation && entry.revision === entry.state.revision && records.get(entry.key) === entry.state && active.get(entry.pageKey) === entry.key ? entry.state : null;
  }
  function clock(state, meta) {
    if (!valid(meta) || key(meta) !== state.key) return false;
    const wall = meta.nowMs - state.wall;
    const tick = meta.tickMs - state.tick;
    const anchorWall = meta.nowMs - state.anchorWall;
    const anchorTick = meta.tickMs - state.anchorTick;
    const commitMismatch = meta.arrivalBasis === 'commit' &&
      Math.abs((meta.nowMs - meta.arrivedAtMs) - (meta.tickMs - meta.arrivedAtTickMs)) > CLOCK_TOLERANCE_MS;
    if (wall < 0 || tick < 0 || anchorWall < 0 || anchorTick < 0 ||
        commitMismatch || Math.abs(wall - tick) > CLOCK_TOLERANCE_MS || Math.abs(anchorWall - anchorTick) > CLOCK_TOLERANCE_MS) state.record.clockQuality = 'wall_jump';
    if (state.record.clockQuality !== 'consistent') return false;
    state.wall = meta.nowMs; state.tick = meta.tickMs; state.record.updatedAtMs = meta.nowMs;
    return true;
  }
  function capture(meta) {
    if (!valid(meta) || meta.firstObservedAtMs > meta.nowMs || (meta.arrivalBasis === 'commit' && (meta.arrivedAtMs > meta.nowMs || meta.arrivedAtTickMs > meta.tickMs))) return null;
    const id = key(meta);
    const prior = active.get(meta.pageKey);
    if (prior && prior !== id) {
      const previous = records.get(prior);
      if (previous && meta.documentEpoch <= previous.record.documentEpoch) return null;
    }
    let state = records.get(id);
    if (!state) {
      const commitMismatch = meta.arrivalBasis === 'commit' &&
        Math.abs((meta.nowMs - meta.arrivedAtMs) - (meta.tickMs - meta.arrivedAtTickMs)) > CLOCK_TOLERANCE_MS;
      const observedMismatch = meta.firstObservedAtTickMs !== undefined &&
        (meta.firstObservedAtTickMs > meta.tickMs || meta.firstObservedAtMs > meta.nowMs ||
         Math.abs((meta.nowMs - meta.firstObservedAtMs) - (meta.tickMs - meta.firstObservedAtTickMs)) > CLOCK_TOLERANCE_MS);
      state = {key:id, wall:meta.nowMs, tick:meta.tickMs, anchorWall:meta.nowMs, anchorTick:meta.tickMs,
        control:null, promptKind:null, promptTick:null, revision:0,
        record:{schema:'apc.document-freshness.v1', pageKey:meta.pageKey, documentEpoch:meta.documentEpoch,
          firstObservedAtMs:meta.firstObservedAtMs, arrivedAtMs:meta.arrivalBasis === 'commit' ? meta.arrivedAtMs : null,
          arrivalBasis:meta.arrivalBasis, surface:{kind:'unknown'}, prompt:null, lastInputAtMs:null,
          clockQuality:commitMismatch || observedMismatch ? 'wall_jump' : 'consistent', updatedAtMs:meta.nowMs}};
      records.set(id,state);
    } else {
      // Supersede in-flight reads even when the new sample exposes a bad clock.
      state.revision++;
      if (!clock(state,meta)) return null;
      if (state.record.arrivalBasis === 'first_observed' && meta.arrivalBasis === 'commit') {
        state.record.arrivalBasis = 'commit'; state.record.arrivedAtMs = meta.arrivedAtMs;
      }
    }
    active.set(meta.pageKey,id);
    records.delete(id); records.set(id,state);
    while (records.size > MAX_RECORDS) {
      const oldest = records.keys().next().value;
      const evicted = records.get(oldest); records.delete(oldest);
      if (active.get(evicted.record.pageKey) === oldest) active.delete(evicted.record.pageKey);
    }
    state.revision++;
    const ticket = Object.freeze({}); tickets.set(ticket,{key:id,state,pageKey:meta.pageKey,generation,revision:state.revision}); return ticket;
  }
  function observe(ticket, facts, control = null) {
    const state = admitted(ticket); if (!state) return false;
    const kind = classifySurface(facts);
    if (kind === 'unknown') { state.record.surface = {kind}; return true; }
    const validControl = control !== null && typeof control === 'object' ? control : null;
    const replaced = state.record.prompt && (state.promptKind !== kind || (state.control !== null && validControl !== null && state.control !== validControl));
    if (!state.record.prompt || replaced) {
      state.record.prompt = {firstObservedAtMs:state.wall}; state.promptTick = state.tick;
      state.promptKind = kind; state.control = validControl;
    }
    if (validControl !== null) state.control = validControl;
    state.record.surface = {kind}; return true;
  }
  function snapshot(ticket, meta) {
    const state = admitted(ticket); if (!state || !valid(meta) || key(meta) !== state.key) return null;
    const consistent = clock(state,meta);
    const record = {...state.record, surface:{...state.record.surface}, prompt:state.record.prompt ? {...state.record.prompt} : null};
    const result = {record, clockQuality:record.clockQuality};
    if (consistent && state.record.arrivalBasis === 'commit' && meta.nowMs >= state.record.arrivedAtMs) result.pageAgeMs = meta.nowMs - state.record.arrivedAtMs;
    if (consistent && state.record.prompt && meta.nowMs >= state.record.prompt.firstObservedAtMs && meta.tickMs >= state.promptTick) result.promptAgeMs = meta.nowMs - state.record.prompt.firstObservedAtMs;
    return result;
  }
  function noteInput(ticket, meta) {
    const state = admitted(ticket); if (!state || !clock(state,meta)) return false;
    state.record.lastInputAtMs = meta.nowMs; return true;
  }
  function resetTask() { generation++; }
  function clearOwner() { generation++; records.clear(); active.clear(); }
  return Object.freeze({capture, observe, snapshot, noteInput, resetTask, clearOwner, size:() => records.size});
}
