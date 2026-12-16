import { verificationCheckboxNote } from './pure/verification-checkbox-note.mjs';

// An iframe element is outside its child document. Describe alone reads its
// container attributes; the same pure rule decides whether to add a note.
export async function noteVerificationFrame(scope, facts, context, deadlineAtMs) {
  if (!facts?.fields?.some(field => field.type === 'checkbox' && !field.verificationNote)
    || typeof scope?.frameElement !== 'function') return;
  const ms = Math.min(200, deadlineAtMs - Date.now());
  if (ms <= 0) return;
  let expired = false, timer;
  const read = async () => {
    let handle;
    try {
      handle = await scope.frameElement();
      if (expired) return;
      const ancestors = await handle.evaluate(element => {
        const rows = [];
        for (let at = element, depth = 0; at && depth < 12; depth += 1,
          at = at.parentElement ?? at.getRootNode?.().host) {
          rows.push({ tag: at.localName, id: at.getAttribute('id') ?? '', class: at.getAttribute('class') ?? '',
            src: at.localName === 'iframe' ? at.getAttribute('src') ?? '' : '' });
        }
        return rows;
      });
      if (expired) return;
      for (const field of facts.fields) {
        const note = verificationCheckboxNote(field, ancestors, context);
        if (note && !field.verificationNote) field.verificationNote = note;
      }
    } catch { /* an unread frame container adds no assertion */ }
    finally { await handle?.dispose?.().catch(() => {}); }
  };
  try { await Promise.race([read(), new Promise(resolve => { timer = setTimeout(() => { expired = true; resolve(); }, ms); })]); }
  finally { clearTimeout(timer); }
}
