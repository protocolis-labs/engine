// Prepared associations only. Reply-path reads never decode, merge, freeze or fill a cache.
import { shapeKeyString } from './pure/shape-learner.mjs';

// Own history and decoded foreign evidence are immutable by construction. A new form may share
// their arrays and stream summaries; freeze its new wrappers only, without traversing that history.
export function freezeLearnerForm(form, a, b) {
  if (!form || form === a || form === b || Object.isFrozen(form)) return;
  if (form.foreign !== a?.foreign && form.foreign !== b?.foreign && !Object.isFrozen(form.foreign)) Object.freeze(form.foreign);
  Object.freeze(form);
}
export function freezeLearnerRead(value, own = null, foreign = null) {
  if (!value || value === own || value === foreign) return value;
  for (const name in value.forms) freezeLearnerForm(value.forms[name], own?.forms[name], foreign?.forms[name]);
  Object.freeze(value.forms);
  return Object.freeze(value);
}

export function learnerAssociationReaders(records, foreign, prior) {
  return {
    merged: id => records.get(id)?.merged ?? foreign.get(id) ?? null,
    coarse: key => {
      const id = key ? `${key.op}|${key.listed}|${key.region}|any` : null;
      return records.get(id)?.coarse ?? prior.get(id) ?? null;
    },
    states: key => records.get(shapeKeyString(key))?.stateNames ?? EMPTY_STATES,
  };
}

export const EMPTY_STATES = Object.freeze({});
