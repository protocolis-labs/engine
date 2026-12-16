// Sign-in uses APC's browser driver for input, just like identityLogin. Page
// evaluation only binds and checks controls; it never writes a value or clicks.
// A plan holds exact DOM nodes, so the driver cannot retarget a replacement
// form. Short-lived capture guards also refuse a changed page at input/click.
export async function applyGuardedIdentityInput(page, prepare, metadata, values, {
  changedReason = 'page_changed', afterFillReason = changedReason, timeoutMs = 4_000, skipFilled = false,
} = {}) {
  const deadline = Date.now() + timeoutMs;
  const remaining = () => {
    const ms = deadline - Date.now();
    if (ms <= 0) throw new Error('identity input deadline');
    return ms;
  };
  const plan = await page.evaluateHandle(prepare, metadata);
  const handles = [];
  const trace = [];
  try {
    const ready = await plan.evaluate(p => p.ok ? p.check() : { ok: false, reason: p.reason });
    if (!ready.ok) return ready;
    const names = await plan.evaluate(p => Object.keys(p.fields));
    // Validate every supplied value before transferring any of them. Values
    // remain in the private driver call; they never enter inspection closures.
    if (!skipFilled && names.some(name => typeof values[name] !== 'string' || values[name] === '')) {
      return { ok: false, reason: 'saved_credential_required' };
    }
    const fields = await plan.getProperty('fields');
    handles.push(fields);
    const targets = [];
    for (const name of names) {
      const handle = await fields.getProperty(name);
      handles.push(handle);
      const field = handle.asElement();
      if (!field) return { ok: false, reason: changedReason };
      targets.push(field);
    }
    const buttonHandle = await plan.getProperty('button');
    handles.push(buttonHandle);
    const button = buttonHandle.asElement();
    await plan.evaluate(p => {
      p.rejected = false;
      const guard = event => {
        const inputEvent = event.type === 'beforeinput' || event.type === 'keydown';
        const expectedTarget = inputEvent ? p.inputTarget : p.button;
        if (!p.check().ok || !expectedTarget || !event.composedPath().includes(expectedTarget)) {
          p.rejected = true;
          event.preventDefault();
          event.stopImmediatePropagation();
        }
      };
      const events = ['beforeinput', 'keydown', 'pointerdown', 'mousedown', 'pointerup', 'mouseup', 'click'];
      for (const event of events) window.addEventListener(event, guard, true);
      p.dispose = () => { for (const event of events) window.removeEventListener(event, guard, true); };
    });
    for (let i = 0; !skipFilled && i < names.length; i += 1) {
      if (!await plan.evaluate(p => !p.rejected && p.check().ok)) return { ok: false, reason: changedReason };
      await plan.evaluate((p, name) => { p.inputTarget = p.fields[name]; }, names[i]);
      await targets[i].fill(values[names[i]], { timeout: remaining() });
      trace.push('fill');
      if (!await plan.evaluate(p => !p.rejected && p.check().ok)) return { ok: false, reason: afterFillReason };
    }
    if (button) {
      if (!await plan.evaluate(p => !p.rejected && p.check().ok)) return { ok: false, reason: afterFillReason };
      await button.click({ timeout: remaining() });
      // Successful navigation destroys the old document; its guard has already
      // run at click dispatch. A surviving document can report a refused click.
      const rejected = await plan.evaluate(p => p.rejected).catch(() => null);
      if (rejected) return { ok: false, reason: afterFillReason };
      trace.push('click');
    }
    return { ok: true, trace };
  } catch {
    // Driver errors may include a filled value. Never return their text, and
    // never retry an action whose outcome may already have reached the site.
    return { ok: false, reason: 'sign_in_action_outcome_unknown' };
  } finally {
    await plan.evaluate(p => p.dispose?.()).catch(() => {});
    await Promise.allSettled(handles.map(handle => handle.dispose()));
    await plan.dispose().catch(() => {});
  }
}
