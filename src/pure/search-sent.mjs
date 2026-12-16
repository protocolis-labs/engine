// M4 (screen 1, run 92620): a gear's OWN search step (fill + press Enter, src/pure/fast-surface.mjs) answered ok and ok while the
// site sent nothing (it wanted another box filled too), and the gear went on as if it had searched. The op's reply to an outside
// caller stays truthful (the key was pressed); the drive judges SENT from the same evidence the engine's submit uses
// (submitComposer: the address moved, the words echoed outside the box, the box emptied with new text), plus the page redrawn:
//   - the address moved; or
//   - the typed words now appear in the page outside the box they were typed in, and did not before; or
//   - the box no longer holds the typed words (emptied or replaced); or
//   - the page's model changed in anything but a field's own value (results redrawn without the address changing).
// Anything else is NOT SENT. A page that cannot be read (no model before or after) is never judged: unknown is SENT (never a false
// "not sent"). Pure; no I/O.
import { fieldLabel } from './fast-surface.mjs';
const norm = text => String(text ?? '').replace(/\s+/gu, ' ').trim().toLowerCase();
const without = model => {
  if (!model || typeof model !== 'object') return null;
  const { modelDigest, since, documentIdentity, fields, ...rest } = model;
  return JSON.stringify({ ...rest, fields: (Array.isArray(fields) ? fields : []).map(({ value, ...field }) => field) });
};
const outsideText = (model, label) => {
  const parts = [];
  const take = list => { for (const item of Array.isArray(list) ? list : []) parts.push(typeof item === 'string' ? item : item?.phrase ?? item?.text ?? item?.label ?? ''); };
  parts.push(model?.title ?? ''); take(model?.headings); take(model?.links); take(model?.activations); take(model?.dialogs);
  for (const field of Array.isArray(model?.fields) ? model.fields : []) if (fieldLabel(field ?? {}) !== label) parts.push(field?.label ?? '', field?.placeholder ?? '', field?.value ?? '');
  return norm(parts.join(' \u0001 '));
};
export function searchSent({ urlBefore, urlAfter, modelBefore, modelAfter, label, text } = {}) {
  if (typeof urlBefore === 'string' && typeof urlAfter === 'string' && urlBefore !== urlAfter) return true;
  const a = without(modelBefore), b = without(modelAfter);
  if (a === null || b === null || !norm(text)) return true;
  if (a !== b) return true;
  // The box is found the way the step names it (fieldLabel: label, else placeholder, else name, cut to 90).
  const typed = (Array.isArray(modelAfter.fields) ? modelAfter.fields : []).find(field => fieldLabel(field ?? {}) === label);
  if (!typed) return true;   // a box that cannot be found is never judged: unknown is SENT
  if (!norm(typed.value)) return true;   // the box was emptied: the engine submit's own evidence
  const wanted = norm(text);
  if (outsideText(modelAfter, label).includes(wanted) && !outsideText(modelBefore, label).includes(wanted)) return true;
  return false;
}
