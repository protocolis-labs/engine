// The fold copies its changed form. Admit each immutable form through the same validator as an ordinary fold,
// retaining successful admissions across unchanged forms; a rejected output is reset by the next ordinary fold.
import { ACT_FORM_CLASSES, ACT_ROUTES } from './pure/act-record.mjs';
import { shapeAssociationValid, shapeFormStats } from './pure/shape-learner.mjs';
import { routeStats } from './pure/route-learner.mjs';

const shape = new WeakSet(), route = new WeakSet(), forms = new WeakSet();
export function learnerFoldTrusted(assoc, routes = false) {
  if (!assoc || typeof assoc !== 'object' || Array.isArray(assoc)) return false;
  const accepted = routes ? route : shape;
  if (accepted.has(assoc)) return true;
  const classes = routes ? ACT_ROUTES : ACT_FORM_CLASSES;
  // This uses the authoritative wrapper validation as well as its form validator below.
  if (!shapeAssociationValid({ lastAt: assoc.lastAt, forms: {} }, classes) || !assoc.forms || typeof assoc.forms !== 'object' || Array.isArray(assoc.forms)) return false;
  for (const name in assoc.forms) {
    if (!Object.hasOwn(assoc.forms, name)) continue;
    const form = assoc.forms[name];
    if (!classes.includes(name)) return false;
    if (!forms.has(form)) {
      if (!shapeAssociationValid({ lastAt: assoc.lastAt, forms: { [name]: form } }, classes)) return false;
      forms.add(form);
    }
  }
  accepted.add(assoc);
  return true;
}

// Non-null statistics already proved the entire immutable association with the ordinary validator.
// Remember that proof so its next live fold does not validate the same history again.
export function learnerShapeStats(assoc, form) {
  const stats = shapeFormStats(assoc, form);
  if (stats !== null) shape.add(assoc);
  return stats;
}
export function learnerRouteStats(assoc, form) {
  const stats = routeStats(assoc, form);
  if (stats !== null) route.add(assoc);
  return stats;
}
