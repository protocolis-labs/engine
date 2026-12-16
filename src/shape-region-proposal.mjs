import { shapeCandidate, SHAPE_BINDABLE_FORMS } from './pure/shape-learner.mjs';

// Prepared promotions only: each region/near key earned its own evidence gate.
// Never pool counts or let a caller's form filter hide a speaking disagreement.
export function shapeRegionProposal(groups, { forms = SHAPE_BINDABLE_FORMS, target = null } = {}) {
  let agreed = null;
  for (const rules of groups) for (const rule of rules) {
    if (agreed && agreed.formClass !== rule.formClass) return null;
    agreed ??= rule;
  }
  return shapePreparedProposal(agreed, { forms, target });
}

// The prepared agreement still honors the current caller's forms and words.
export function shapePreparedProposal(rule, { forms = SHAPE_BINDABLE_FORMS, target = null } = {}) {
  if (!rule || !forms.includes(rule.formClass)) return null;
  const candidate = target === null ? null : shapeCandidate(rule.formClass, target);
  return { ...rule, ...(candidate ? { candidate } : {}) };
}
