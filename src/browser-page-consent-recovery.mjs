// A command-local consent close or one bounded settings transition, followed by one retry of the
// caller's original operation. Recognition stays in browser-page-overlays;
// no sites, selectors, page text logs, persisted consent or recursive retries.
import { overlaysInDocument, pressAt, sameLayer } from './browser-page-overlays.mjs';

const recognized = layer => layer?.kind === 'consent'
  && ['words', 'words+platform'].includes(layer.recognized);
const address = page => {
  try { return `${page.url()}`.replace(/#.*$/u, ''); } catch { return null; }
};
const rectOf = box => {
  if (!box) return null;
  const rect = { left: box.left ?? box.x, top: box.top ?? box.y,
    right: box.right ?? ((box.left ?? box.x) + box.width), bottom: box.bottom ?? ((box.top ?? box.y) + box.height) };
  return Object.values(rect).every(Number.isFinite) && rect.right > rect.left && rect.bottom > rect.top ? rect : null;
};
const touches = (a, b) => Math.min(a.right, b.right) > Math.max(a.left, b.left)
  && Math.min(a.bottom, b.bottom) > Math.max(a.top, b.top);

/** Ports are isolated reads, trusted input and the caller's current gate/wall guard. */
export function createConsentRecovery({ readDocument, page, allowed, settle, journal, deadlineAtMs = Date.now() + 4_000,
  signal, documentStamp } = {}) {
  let spent = false;
  let pending = null;
  let activated = false;
  let activeLayer = null;
  const stop = () => signal?.aborted === true || Date.now() >= deadlineAtMs;
  const bounded = async work => {
    if (stop()) return null;
    let timer;
    let abort;
    try {
      return await Promise.race([Promise.resolve().then(work).catch(() => null), new Promise(resolve => {
        timer = setTimeout(() => resolve(null), Math.max(1, deadlineAtMs - Date.now()));
        abort = () => resolve(null);
        signal?.addEventListener('abort', abort, { once: true });
      })]);
    } finally { clearTimeout(timer); signal?.removeEventListener('abort', abort); }
  };
  const mayAct = async () => !stop() && typeof allowed === 'function' && await bounded(allowed) === true && !stop();
  const read = input => bounded(() => readDocument(overlaysInDocument, { automaticConsent: true, ...input }, deadlineAtMs));
  const stamp = () => { try { return documentStamp?.() ?? null; } catch { return null; } };
  const emit = async outcome => {
    if (!pending) return;
    const row = { ...pending, outcome };
    pending = null;
    // A journal sink cannot change the raw refine reply or trigger more input.
    try { await journal?.('overlay_closed', row); } catch { /* caller owns journal availability */ }
  };
  const recover = async reply => {
    const blocking = reply?.blocking;
    if (spent || reply?.reason !== 'control_covered' || !recognized(blocking)
      || typeof blocking.close !== 'string' || !blocking.close || !(await mayAct())) return false;
    const beforeAddress = address(page);
    const beforeStamp = stamp();
    const moved = () => address(page) !== beforeAddress || (beforeStamp !== null && stamp() !== beforeStamp);
    const look = await read({});
    if (stop() || moved() || look?.complete === false) return false;
    const cover = rectOf(reply.coveredBy?.rect ?? reply.coveredBy?.box);
    const matches = (Array.isArray(look?.overlays) ? look.overlays : []).filter(layer => recognized(layer) && layer.name === blocking.name
      && (!cover || (rectOf(layer.box) && touches(layer.box, cover))));
    if (matches.length !== 1) return false;
    const layer = matches[0];
    const candidates = (layer.closes?.length ? layer.closes : layer.close ? [layer.close] : [])
      .filter(close => typeof close.words === 'string' && (close.words || close.mark === true) && Number.isFinite(close.at?.x) && Number.isFinite(close.at?.y));
    // The scanner ranks safe current controls. A fallback is only the exact
    // recognized suggestion; it cannot become another dialog's generic Close.
    const choice = candidates.filter(close => close.rank === 0 || close.rank === 1 || close.rank === 3 || (close.words || '×') === blocking.close)
      .sort((a, b) => (a.rank === 1 ? 4 : a.rank) - (b.rank === 1 ? 4 : b.rank))[0];
    if (!choice || (choice.rank === 9 && (layer.modal !== true || candidates.length !== 1))) return false;
    spent = true;
    pending = { name: layer.name, kind: layer.kind, phrase: choice.words || '×', acceptAll: choice.rank === 9 };
    const settings = choice.rank === 1;
    if (settings) pending.sequence = [{ action: 'open_settings', phrase: choice.words, outcome: 'unknown' }];
    const operate = async (target, button, consentPanel = false) => {
      activeLayer = target;
      let changedControl = false;
      const clicked = await pressAt(page, button.at, async point => {
        if (stop() || moved() || !(await mayAct())) return false;
        const verification = { consentPanel, verify: { ...point, words: button.words, controlId: button.controlId,
          layer: { name: target.name, kind: target.kind, box: target.box, layerId: target.layerId } } };
        const check = await read(verification);
        changedControl = check?.verified === false && check?.reason === 'moved';
        if (check?.verified !== true || moved() || !(await mayAct())) return false;
        // A guard may yield to a pointer-triggered replacement. Rebind again.
        const finalCheck = await read(verification);
        changedControl = finalCheck?.verified === false && finalCheck?.reason === 'moved';
        return finalCheck?.verified === true && !stop() && !moved();
      }, () => stop() || moved(), undefined, deadlineAtMs, signal);
      if (!clicked) { await emit(moved() ? 'navigated' : changedControl ? 'aborted:moved' : 'not_clicked'); return null; }
      activated = true;
      if (moved()) { await emit('navigated'); return null; }
      const settled = await bounded(async () => {
        const verdict = await settle?.();
        return verdict !== false && verdict?.settled !== false;
      });
      if (moved()) { await emit('navigated'); return null; }
      if (settled !== true || stop()) { await emit('unknown'); return null; }
      const after = await read({ consentPanel: settings });
      if (!(await mayAct())) { await emit('unknown'); return null; }
      if (moved()) { await emit('navigated'); return null; }
      return after;
    };
    try {
      const after = await operate(layer, choice);
      if (!pending) return false;
      if (!settings) {
        pending.outcome = !Array.isArray(after?.overlays) || after?.complete === false ? 'unknown'
          : after.overlays.some(current => sameLayer(current, layer)) ? 'still_covered' : 'closed';
        return true;
      }
      if (!Array.isArray(after?.overlays) || after.complete === false) { await emit('unknown'); return false; }
      // Only a fresh or changed recognized panel can be the settings result.
      // Keep other pre-existing dialogs out, and refuse ambiguous transitions.
      const present = (a, b) => typeof a?.layerId === 'string' && typeof b?.layerId === 'string'
        ? a.layerId === b.layerId : sameLayer(a, b);
      const unchanged = (a, b) => present(a, b) && sameLayer(a, b) && a.name === b.name
        && JSON.stringify(a.controls ?? []) === JSON.stringify(b.controls ?? []);
      const panels = after.overlays.filter(current => recognized(current)
        && !(look.overlays ?? []).some(previous => unchanged(current, previous)));
      if (panels.length !== 1) {
        pending.sequence[0].outcome = panels.length === 0 ? 'not_opened' : 'ambiguous';
        await emit('still_covered'); return false;
      }
      pending.sequence[0].outcome = 'opened';
      const panel = panels[0];
      const buttons = (panel.closes?.length ? panel.closes : panel.close ? [panel.close] : [])
        .filter(button => (button.rank === 0 || button.rank === 3)
          && typeof button.words === 'string' && (button.words || button.mark === true)
          && Number.isFinite(button.at?.x) && Number.isFinite(button.at?.y))
        .sort((a, b) => a.rank - b.rank);
      const answer = buttons[0];
      if (!answer) {
        if (panel.agreesOnClose === true || panel.inFrame) { await emit('still_covered'); return false; }
        const step = { action: 'close_settings', phrase: 'Escape', outcome: 'not_clicked' };
        pending.sequence.push(step);
        // No privacy answer and no named close: Escape is the bounded panel
        // dismissal, never another settings opener or an acceptance fallback.
        const fresh = await read({ consentPanel: true });
        const isCurrent = look => look?.complete !== false && Array.isArray(look?.overlays)
          && typeof panel.layerId === 'string' && look.overlays[0]?.layerId === panel.layerId
          && unchanged(look.overlays[0], panel) && !look.overlays[0].agreesOnClose && !look.overlays[0].inFrame
          && look.overlays.filter(entry => unchanged(entry, panel)).length === 1;
        const current = isCurrent(fresh);
        if (!current || moved() || !(await mayAct()) || typeof page?.keyboard?.press !== 'function') {
          await emit('still_covered'); return false;
        }
        const boundAgain = await read({ consentPanel: true });
        if (!isCurrent(boundAgain)) { await emit('still_covered'); return false; }
        const escaped = await bounded(async () => {
          if (stop() || moved()) return false;
          await page.keyboard.press('Escape');
          const verdict = await settle?.();
          return verdict !== false && verdict?.settled !== false;
        });
        step.outcome = 'unknown';
        if (moved()) { await emit('navigated'); return false; }
        if (escaped !== true || !(await mayAct())) { await emit('unknown'); return false; }
        const final = await read({ consentPanel: true });
        if (moved()) { await emit('navigated'); return false; }
        if (!(await mayAct())) { await emit('unknown'); return false; }
        if (Array.isArray(final?.overlays) && final.complete !== false) {
          step.outcome = final.overlays.some(entry => present(entry, panel)) ? 'still_covered' : 'closed';
        }
        await emit('still_covered'); return false;
      }
      const privacy = answer.rank === 0;
      const step = { action: privacy ? 'privacy_choice' : 'close_settings', phrase: answer.words || '×', outcome: 'unknown' };
      pending.sequence.push(step);
      const final = await operate(panel, answer, true);
      if (!pending) return false;
      if (!Array.isArray(final?.overlays) || final.complete === false) { await emit('unknown'); return false; }
      step.outcome = final.overlays.some(current => present(current, panel)) ? 'still_covered' : 'closed';
      // A safe close merely restores the original cover. A privacy choice must
      // clear the opened panel and the original consent before retrying once.
      const remains = final.overlays.some(current => recognized(current)
        && (sameLayer(current, panel) || sameLayer(current, layer)
          || !(look.overlays ?? []).some(previous => unchanged(current, previous))));
      pending.outcome = remains ? 'still_covered' : 'closed';
      if (!privacy || remains) { await emit('still_covered'); return false; }
      return true;
    } catch (error) {
      if (error?.code === 'input_blocked') {
        const step = { activated: false, reason: 'input_blocked', error: error.message, outcome: 'not_clicked' };
        if (pending?.sequence?.length) Object.assign(pending.sequence.at(-1), step);
        recover.blocked = { activated, reason: 'input_blocked', error: error.message,
          blocking: { name: activeLayer.name, kind: activeLayer.kind,
            transition: pending?.sequence?.map(entry => ({ ...entry })) ?? [{ action: 'close', phrase: pending.phrase, ...step }] } };
        // A settings opener may already have landed before this second
        // press was abandoned. Preserve that history in the journal.
        await emit(pending?.sequence?.length > 1 ? 'unknown' : 'not_clicked');
        return false;
      }
      // A driver rejection may arrive after input was delivered. Never claim
      // no click, and never retry an operation after that uncertain delivery.
      await emit(moved() ? 'navigated' : 'unknown');
      return false;
    }
  };
  recover.finish = async reply => {
    if (pending) await emit(reply?.reason === 'control_covered' ? 'still_covered' : pending.outcome ?? 'still_covered');
  };
  return recover;
}

/** Return the original or retry reply unchanged, including a second cover. */
export async function retryConsentCovered(action, recover) {
  const reply = await action();
  if (!(await recover(reply))) return recover.blocked ? { ...reply, ...recover.blocked } : reply;
  let retried;
  try { retried = await action(); return retried; }
  finally { await recover.finish?.(retried); }
}
