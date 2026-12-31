import { compactChoice } from './browser-page-compact-choice.mjs';

// Called only in the isolated handle world. No form values are returned by the
// preflight, persisted, or placed on DOM attributes. Forget old documents with the form.
export function rememberFormField(node, { value, compact, said = null }) {
  const form = node.form;
  if (!form || !node.isConnected || !node.matches('input,textarea,select') || node.matches('input[type=password],input[type=hidden],[autocomplete~=one-time-code]')) return;
  const forms = globalThis.__apcFormChecks ??= new WeakMap();
  let record = forms.get(form);
  if (!record) forms.set(form, record = { fields: new Map() });
  if (!record.fields.has(node) && record.fields.size >= 128) { record.overflow = true; return; }
  const selected = compact ? globalThis.__apcCompactChoices?.get(node) : null;
  // A successful refill of a uniquely identified replacement supersedes its detached predecessor.
  for (const [old, prior] of record.fields) {
    if (old.isConnected || prior.id !== node.id || prior.name !== node.name || prior.type !== node.type) continue;
    // (identified by its id, or, where the page gives none, by a name only this box of the form has)
    if (prior.id ? node.ownerDocument.getElementById(node.id) === node
      : prior.name && [...form.elements].filter(field => field.name === node.name).length === 1) record.fields.delete(old);
  }
  record.fields.set(node, { value, type: node.type, name: node.name, id: node.id, compact, selected, said,
    option: node.tagName === 'SELECT' ? node.selectedOptions[0] : null });
}

// A checkbox or radio that `check` set. Held only against a change the page made by itself: a click a person or an agent
// makes on a choice (a trusted one) sets it free again, and one that is drawn anew says nothing, as before.
export function rememberFormChoice(node, { checked, said = null }) {
  const form = node.form;
  if (!form || !node.isConnected || !node.matches('input[type=checkbox i],input[type=radio i]') || node.checked !== checked) return;
  const forms = globalThis.__apcFormChecks ??= new WeakMap();
  let record = forms.get(form);
  if (!record) forms.set(form, record = { fields: new Map() });
  // (kept apart from the filled boxes: a long list of ticks never uses up their room)
  const choices = record.choices ??= new Map();
  const free = choice => { for (const [old, prior] of choices)
    if (old === choice || choice.type === 'radio' && prior.type === 'radio' && prior.name === choice.name) choices.delete(old); };
  free(node);
  if (choices.size >= 128) return;
  choices.set(node, { checked, type: node.type, name: node.name, said });
  if (record.listening) return;
  record.listening = true;
  form.ownerDocument.addEventListener('click', event => {
    const choice = event.composedPath()[0];
    if (event.isTrusted && choice?.form === form && ['checkbox', 'radio'].includes(choice.type)) free(choice);
  }, true);
}

function formChangedSource(node) {
  const submit = node.closest?.('button,input[type=submit i],input[type=image i]');
  if (!submit?.form || !['submit','image'].includes(submit.type)) return false;
  const record = globalThis.__apcFormChecks?.get(submit.form);
  if (!record) return false;
  if (record.overflow) return true;
  // Which box, in the words the fill itself named it by, and what became of it. Never what it holds, and nothing read
  // from the page: a label can carry a person's name.
  for (const [field, prior] of record.fields) {
    const box = now => ({ field: prior.said, now });
    if (!field.isConnected || field.form !== submit.form) return box('replaced');
    if (field.type === prior.type && field.name === prior.name && !field.matches(':disabled') && field.value !== prior.value) return box(field.value === '' ? 'emptied' : 'rewritten');
    if (field.getAttribute('aria-invalid') === 'true') return box('marked_invalid');
    if (!field.isConnected || field.form !== submit.form || field.type !== prior.type || field.name !== prior.name
      || field.matches(':disabled') || field.value !== prior.value || field.getAttribute('aria-invalid') === 'true') return true;
    if (prior.option && (field.selectedOptions.length !== 1 || field.selectedOptions[0] !== prior.option)) return true;
    // Check the exact originally recorded confirmation, then apply the same live
    // evidence reader as describe. A failed or superseded pick is not proof.
    if (prior.compact && (!prior.selected || globalThis.__apcCompactChoices?.get(field) !== prior.selected
      || __APC_COMPACT_CHOICE__(field) === null)) return true;
  }
  for (const [choice, prior] of record.choices ?? []) {
    if (choice.isConnected && choice.form === submit.form && !choice.matches(':disabled') && choice.checked !== prior.checked)
      return { field: prior.said, now: prior.checked ? 'unticked' : 'ticked' };
  }
  return false;
}

// The isolated handle transport serializes the function, not module imports.
export const formChanged = new Function(`return (${formChangedSource.toString()
  .replace('__APC_COMPACT_CHOICE__', () => `(${compactChoice})`)});`)();
