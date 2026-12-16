import {assessFreshness, createPageFreshnessStore} from './pure/page-freshness.mjs';
import {projectFreshness, projectFreshnessJournal} from './page-freshness-projection.mjs';

// All handles are opaque and only the store retains page identity or control identity.
export function createPageFreshnessObserver({metadata, binding, factsOf}) {
  const store = createPageFreshnessStore();
  const reads = new WeakMap();
  const inputs = new WeakMap();
  let generation = 0;
  let active = null;
  const primitive = v => typeof v === 'string' && v.length > 0 || Number.isSafeInteger(v) && v >= 0;
  function bound() {
    const b = binding();
    if (!b || !primitive(b.ownerGeneration) || !primitive(b.taskEpoch)) return null;
    return {ownerGeneration:b.ownerGeneration, taskEpoch:b.taskEpoch};
  }
  function same(b) {
    const current = bound();
    return !!current && current.ownerGeneration === b.ownerGeneration && current.taskEpoch === b.taskEpoch;
  }
  function current(entry) {
    if (!entry || entry.generation !== generation || !same(entry.binding)) return null;
    return store.snapshot(entry.ticket, metadata());
  }
  function readEntry(handle) { return handle && reads.get(handle); }
  function inputEntry(handle) { return handle && inputs.get(handle); }
  function beginRead() {
    try {
      const b = bound(); if (!b) return null;
      const ticket = store.capture(metadata()); if (!ticket || !same(b)) return null;
      const handle = Object.freeze({});
      reads.set(handle, {ticket, binding:b, generation});
      active = null;
      return handle;
    } catch { active = null; return null; }
  }
  function observeRead(handle, model) {
    try {
      const entry = readEntry(handle);
      if (!current(entry)) return false;
      const observed = factsOf(model);
      // Check again after the callback: it may have changed owner state.
      if (!current(entry)) return false;
      if (!store.observe(entry.ticket, observed?.facts, observed?.control)) return false;
      active = handle;
      return true;
    } catch { active = null; return false; }
  }
  function assess(snapshot, phase, outcome) {
    return assessFreshness({kind:snapshot?.record?.surface?.kind, ageMs:snapshot?.promptAgeMs,
      clockQuality:snapshot?.clockQuality, phase, outcome});
  }
  function readNotice(handle = active) {
    try { const s = current(readEntry(handle)); return s ? projectFreshness(assess(s, 'read')) : null; }
    catch { return null; }
  }
  function beginInput(observed = null) {
    try {
      let entry = readEntry(active), snapshot = current(entry);
      if (!snapshot) {
        // A dispatch may precede any full read; capture only known document age.
        const b = bound(); if (!b) return null;
        const ticket = store.capture(metadata()); if (!ticket || !same(b)) return null;
        entry = {ticket, binding:b, generation};
        if (!store.observe(ticket, null)) return null;
        snapshot = current(entry); if (!snapshot) return null;
      }
      // The dispatch target must be independently identified by the existing gather.
      const proven = observed && observed.control !== null && typeof observed.control === 'object';
      if (!store.observe(entry.ticket, proven ? observed.facts : null, proven ? observed.control : null)) return null;
      snapshot = current(entry); if (!snapshot) return null;
      const handle = Object.freeze({});
      inputs.set(handle, {ticket:entry.ticket, binding:entry.binding, generation, snapshot, settled:false, confirmed:false});
      return handle;
    } catch { return null; }
  }
  function settleInput(handle, confirmed) {
    try {
      const entry = inputEntry(handle);
      if (!entry || entry.settled) return {};
      entry.settled = true;
      entry.confirmed = confirmed === true;
      // Journal facts are from the pre-dispatch snapshot even if navigation occurred.
      try { if (entry.confirmed && current(entry)) store.noteInput(entry.ticket, metadata()); } catch {}
      return projectFreshnessJournal(entry.snapshot);
    } catch { return {}; }
  }
  function actNotice(handle, options = {}) {
    try {
      const entry = inputEntry(handle);
      if (!entry || !entry.settled || !entry.confirmed || !current(entry)) return null;
      const supplied = options?.outcome;
      if (supplied === undefined) return projectFreshness(assess(entry.snapshot, 'before_dispatch'));
      if (!supplied || typeof supplied !== 'object' || Array.isArray(supplied)) return null;
      const names = ['correlated', 'wrongValue', 'explicitExpiry', 'genericRejection', 'returnedToStart', 'success'];
      if (Reflect.ownKeys(supplied).some(k => !names.includes(k)) || names.some(k => k in supplied && typeof supplied[k] !== 'boolean')) return null;
      const outcome = Object.fromEntries(names.filter(k => Object.hasOwn(supplied, k)).map(k => [k, supplied[k]]));
      entry.assessment = assess(entry.snapshot, 'after_dispatch', outcome);
      return projectFreshness(entry.assessment);
    } catch { return null; }
  }
  function journalInput(handle) {
    try { const entry = inputEntry(handle); return entry?.settled ? projectFreshnessJournal({...entry.snapshot, freshness:entry.assessment}) : {}; }
    catch { return {}; }
  }
  function guard(handle) {
    try { return !!current(readEntry(handle) || inputEntry(handle)); } catch { return false; }
  }
  function resetTask() { generation++; active = null; store.resetTask(); }
  function clearOwner() { generation++; active = null; store.clearOwner(); }
  function readTicket() { return guard(active) ? active : null; }
  return Object.freeze({beginRead, observeRead, readNotice, readTicket, beginInput, settleInput, actNotice, guard, journalInput, resetTask, clearOwner});
}
