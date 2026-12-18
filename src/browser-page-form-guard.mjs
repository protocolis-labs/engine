import { compactChoice } from './browser-page-compact-choice.mjs';

// Called only in the isolated handle world. No form values are returned by the
// preflight, persisted, or placed on DOM attributes. Forget old documents with the form.
export function rememberFormField(node, { value, compact }) {
  const form = node.form;
  if (!form || !node.isConnected || !node.matches('input,textarea,select') || node.matches('input[type=password],input[type=hidden],[autocomplete~=one-time-code]')) return;
  const forms = globalThis.__apcFormChecks ??= new WeakMap();
  let record = forms.get(form);
  if (!record) forms.set(form, record = { fields: new Map() });
  if (!record.fields.has(node) && record.fields.size >= 128) { record.overflow = true; return; }
  const selected = compact ? globalThis.__apcCompactChoices?.get(node) : null;
  // A successful refill of a uniquely identified replacement supersedes its detached predecessor.
  for (const [old, prior] of record.fields) {
    if (!old.isConnected && prior.id && prior.id === node.id && prior.name === node.name && prior.type === node.type
      && node.ownerDocument.getElementById(node.id) === node) record.fields.delete(old);
  }
  record.fields.set(node, { value, type: node.type, name: node.name, id: node.id, compact, selected,
    option: node.tagName === 'SELECT' ? node.selectedOptions[0] : null });
}

function formChangedSource(node) {
  const submit = node.closest?.('button,input[type=submit i],input[type=image i]');
  if (!submit?.form || !['submit','image'].includes(submit.type)) return false;
  const record = globalThis.__apcFormChecks?.get(submit.form);
  if (!record) return false;
  if (record.overflow) return true;
  for (const [field, prior] of record.fields) {
    if (!field.isConnected || field.form !== submit.form || field.type !== prior.type || field.name !== prior.name
      || field.matches(':disabled') || field.value !== prior.value || field.getAttribute('aria-invalid') === 'true') return true;
    if (prior.option && (field.selectedOptions.length !== 1 || field.selectedOptions[0] !== prior.option)) return true;
    // Check the exact originally recorded confirmation, then apply the same live
    // evidence reader as describe. A failed or superseded pick is not proof.
    if (prior.compact && (!prior.selected || globalThis.__apcCompactChoices?.get(field) !== prior.selected
      || __APC_COMPACT_CHOICE__(field) === null)) return true;
  }
  return false;
}

// The isolated handle transport serializes the function, not module imports.
export const formChanged = new Function(`return (${formChangedSource.toString()
  .replace('__APC_COMPACT_CHOICE__', () => `(${compactChoice})`)});`)();
