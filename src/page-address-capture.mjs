// ADDRESSSAVE (owner, 16 Nov 2026): the page side of saving an address the agent typed into a form, run only in APC's
// isolated world (the page never sees it). Self-contained for serialization: the runtime composes it with the autofill
// port's own field reader (`inspect`, src/apc-broker-autofill-port.mjs inspectCandidate), so a box is named by the reader
// the broker fills with, never by a second list. It keeps no value: what the agent typed stays in Node.
//   'arm'  (args.value: the words just typed) the box that holds them: the focused box, else the one box in a form that
//          does; its reader token and section; its form, held by id, with one capture listener for the browser's trusted
//          `submit` of a held form. Null when no such box, no form, or the reader names nothing.
//   'take' which held forms submitted since the last take, and whether each is still in the page; null-free when this
//          document holds nothing (another document: Node decides by the requested navigation).
export function addressCaptureInDocument(op, args, inspect) {
  try {
    const key = Symbol.for('apc.addressCapture.v1');
    let state = globalThis[key];
    if (op === 'take') {
      if (!state) return { document: null, forms: [] };
      const forms = [];
      for (const [id, held] of state.forms) {
        const connected = held.form.isConnected === true;
        forms.push({ form: id, submitted: held.submitted > 0, connected });
        held.submitted = 0;
        if (!connected) state.forms.delete(id);
      }
      return { document: state.document, forms };
    }
    if (op !== 'arm' || typeof inspect !== 'function') return null;
    if (!state) {
      const bytes = new Uint8Array(16);
      crypto.getRandomValues(bytes);
      state = { document: Array.from(bytes, byte => byte.toString(16).padStart(2, '0')).join(''), forms: new Map(), ids: new WeakMap(),
        next: 0, listening: false };
      Object.defineProperty(globalThis, key, { value: state, writable: false, configurable: false, enumerable: false });
    }
    const squash = value => `${value ?? ''}`.normalize('NFKC').replace(/\s+/gu, ' ').trim().toLowerCase();
    const wanted = squash(args?.value);
    if (!wanted) return null;
    const formOf = node => (node?.form && node.form.localName === 'form' && node.form.isConnected === true ? node.form : null);
    const holds = node => Boolean(node) && node.isConnected === true && formOf(node) !== null && (node.localName === 'select'
      ? [node.value, node.selectedOptions?.[0]?.textContent].some(value => squash(value) === wanted)
      : ['input', 'textarea'].includes(node.localName) && squash(node.value) === wanted);
    let target = document.activeElement;
    while (target?.shadowRoot?.activeElement) target = target.shadowRoot.activeElement;
    if (!holds(target)) {
      // Focus moved on (a box that advances when full, a list that closed): the one form box holding the words, or none.
      const holders = [...document.querySelectorAll('form input, form select, form textarea')].slice(0, 400).filter(holds);
      target = holders.length === 1 ? holders[0] : null;
    }
    if (!target) return null;
    const read = inspect(target);
    if (read?.state !== 'ok' || typeof read.field !== 'string') return null;
    const form = formOf(target);
    let id = state.ids.get(form);
    if (id === undefined) {
      if (state.forms.size >= 16) return null;
      id = String(++state.next);
      state.ids.set(form, id);
      state.forms.set(id, { form, submitted: 0 });
    }
    if (!state.listening) {
      document.addEventListener('submit', event => {
        try {
          if (event.isTrusted !== true) return;
          for (const held of state.forms.values()) if (held.form === event.target) held.submitted += 1;
        } catch { /* a listener never fails the page */ }
      }, true);
      state.listening = true;
    }
    // The form's own attributes (a box named "action" or "method" shadows the properties).
    const actionOf = (node, attribute) => {
      try { const url = new URL(node.getAttribute(attribute) || document.URL, document.baseURI); return `${url.origin}${url.pathname}`; } catch { return null; }
    };
    const methodOf = node => (`${node.getAttribute('method') ?? 'get'}`.trim().toLowerCase() === 'post' ? 'post' : 'get');
    const action = actionOf(form, 'action');
    const method = methodOf(form);
    // Whether another form here would send to the same address the same way (its action, or a submit button's formaction):
    // then a navigation to that address, once this document is gone, cannot say which form sent it.
    const shared = action !== null && [...document.forms].slice(0, 64).some(other => other !== form && methodOf(other) === method
      && (actionOf(other, 'action') === action || [...other.querySelectorAll('[formaction]')].slice(0, 16).some(button => actionOf(button, 'formaction') === action)));
    return { document: state.document, form: id, field: read.field, role: read.role ?? null, action, method, shared };
  } catch {
    return null;
  }
}
