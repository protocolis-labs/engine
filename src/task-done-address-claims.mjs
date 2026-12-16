// Host-side join, outside the proof core: which query leaves of the current
// address are an obligation's own requested value.
//
// The proof core accepts an address leaf as requested only when the obligation
// declares it (`addressLeaves`), and nothing declares one at compile time: a
// task sentence does not name a site's parameter. This module supplies that
// declaration from ONE observation class, `get-form-binding`. The core still
// performs the exact typed equality of every declared leaf itself, and every
// leaf this join does not claim stays exactly as the core sees it today.
//
// One entry point: claimObligationAddressLeaves({contract, projection, source}).
//   contract    the admitted task contract (never changed in place);
//   projection  the adapted projection the core will read (its presentation
//               receipts and its address);
//   source      the reader's raw projection (its controls and their forms).
//
// A leaf is claimed for an obligation only when ALL of these hold:
//   1. the obligation is a QUERY or a DATEFIELD and declares no leaf itself;
//   2. its own display receipt is present in this finish (role `query`, or
//      `constraint:<role>`), complete and displayed, and every such receipt
//      names one element;
//   3. the reader has exactly one control with that element identity; it is
//      enabled and named; its form was read completely, submits with GET, and
//      its action resolves to the current document's origin and path with no
//      fragment;
//   4. that form holds exactly one control with that name, and the address
//      holds the leaf at that parameter path exactly once;
//   5. the leaf's value, the control's shown value, the receipt's value and
//      the obligation's `want` are one string, character for character.
// The join never marks a leaf neutral, never claims a leaf for an obligation
// without its receipt, and never reads the page.
import { isDeepStrictEqual as same } from 'node:util';
import { addressLeaves } from './task-proof-values.mjs';

export const ADDRESS_CLAIM_SOURCE = 'get-form-binding';
// CORE-4 (ruling B): the second observation class, the address's one exact query leaf (see claimObligationAddressLeaves).
export const ADDRESS_LEAF_SOURCE = 'address-leaf';

const text = value => typeof value === 'string' && value.length > 0;
const list = value => Array.isArray(value) ? value : [];
const kindOf = obligation => String(obligation?.kind ?? '').replace(/^O-/u, '');
// The kinds whose requested value a site applies through its own controls, and
// which a loaded address therefore has to carry for a document-load snapshot.
const ADDRESS_KINDS = new Set(['QUERY', 'DATEFIELD', 'COUNTFIELD', 'LOCATION', 'FILTER', 'RANGE', 'SORT']);
const addressKind = obligation => ADDRESS_KINDS.has(kindOf(obligation))
  || (kindOf(obligation) === 'WINDOW' && obligation.requiresFilterRoute === true);
const CLAIMABLE = { QUERY: { type: 'string', role: () => 'query' }, DATEFIELD: { type: 'date', role: obligation => `constraint:${obligation.role}` } };

// The parameter path a control's name submits under, by the core's own parser.
function parameterPath(name) {
  const parsed = addressLeaves(`https://address-claims.invalid/?${encodeURIComponent(name)}=x`);
  return parsed.complete && parsed.leaves.length === 1 ? parsed.leaves[0].path : null;
}

function claimFor(obligation, { receipts, controls, address, current }) {
  const rule = CLAIMABLE[kindOf(obligation)];
  if (!rule) return { reason: 'kind_has_no_address_binding' };
  if (obligation.addressLeaves !== undefined) return { reason: 'obligation_declares_its_own_leaves' };
  if (!text(obligation.want) || (kindOf(obligation) === 'DATEFIELD' && !text(obligation.role))) return { reason: 'requested_value_unavailable' };
  const shown = receipts.filter(receipt => receipt?.role === rule.role(obligation));
  if (!shown.length) return { reason: 'display_receipt_absent' };
  if (!shown.every(receipt => receipt.complete === true && receipt.inView === true && receipt.hitTest === true && receipt.covered === false)) {
    return { reason: 'display_receipt_incomplete' };
  }
  const nodes = [...new Set(shown.map(receipt => receipt.nodeId))];
  if (nodes.length !== 1 || !text(nodes[0])) return { reason: 'display_receipt_names_several_elements' };
  const owners = controls.filter(control => control?.nodeId === nodes[0]);
  if (owners.length !== 1) return { reason: 'receipt_control_not_unique' };
  const control = owners[0], form = control.form;
  if (!text(control.name)) return { reason: 'control_has_no_name' };
  if (control.disabled !== false) return { reason: 'control_disabled_or_unknown' };
  if (!form || typeof form !== 'object' || form.complete !== true || !Array.isArray(form.controls)) return { reason: 'form_absent_or_incomplete' };
  if (form.method !== 'get') return { reason: 'form_method_not_get' };
  let action;
  try { action = new URL(form.action); } catch { return { reason: 'form_action_unresolved' }; }
  if (action.origin !== current.origin || action.pathname !== current.pathname || action.hash !== '') return { reason: 'form_action_elsewhere' };
  const named = form.controls.filter(field => field?.name === control.name);
  if (named.length !== 1 || named[0].nodeId !== control.nodeId) return { reason: 'control_name_not_unique_in_form' };
  const path = parameterPath(control.name);
  if (!path) return { reason: 'parameter_path_unresolved' };
  const leaves = address.leaves.filter(leaf => same(leaf.path, path));
  if (leaves.length !== 1 || leaves[0].multiplicity !== 1) return { reason: 'address_leaf_not_exactly_once' };
  const value = leaves[0].value;
  if (value !== obligation.want) return { reason: 'address_leaf_differs_from_requested_value' };
  if (control.native?.value !== value) return { reason: 'control_value_differs_from_address_leaf' };
  if (!shown.every(receipt => receipt.rawValue === value)) return { reason: 'receipt_value_differs_from_address_leaf' };
  return { claim: { path, type: rule.type, value: obligation.want }, controlNodeId: control.nodeId, formNodeId: form.nodeId ?? null };
}

export function claimObligationAddressLeaves({ contract, projection, source } = {}) {
  const obligations = list(contract?.obligations), claims = [], declined = [];
  const result = carried => ({ contract: claims.length ? {
    ...structuredClone(contract), obligations: obligations.map((obligation, index) => {
      const own = claims.filter(claim => claim.index === index);
      return own.length ? { ...structuredClone(obligation), addressLeaves: own.map(claim => ({ path: [...claim.path], type: claim.type, value: claim.value })) }
        : structuredClone(obligation);
    }),
  } : contract, claims: claims.map(({ index, ...claim }) => claim), declined, carried });
  let current, address;
  try { current = new URL(projection?.address?.href); address = addressLeaves(current.href, { sameDocumentTargets: list(projection?.address?.sameDocumentTargets) }); }
  catch { return result(false); }
  if (projection.address.complete !== true || address.complete !== true) return result(false);
  const receipts = list(projection.presentation?.receipts).filter(receipt => receipt?.finishId === projection.presentation?.finishId);
  const controls = list(source?.controls);
  // CERT8 lane C (DR-122, C1): the search form's own leaves. The submitting form is the one whose text value is the
  // requested query: exactly one control of the reader's inventory holds it, its form was read completely, submits
  // with GET and its action resolves to this document's origin and path. A leaf of that form (its hidden inputs and
  // its non-text controls' current values, stated as the form's `formLeaves`) whose name and value the address
  // carries does not count as another leaf below. No form holding the query, or two: leaves stay what they are.
  const formOwnLeaf = leaf => {
    const query = obligations.find(o => kindOf(o) === 'QUERY');
    if (!query || typeof query.want !== 'string') return false;
    const holders = controls.filter(control => ['search', 'text'].includes(control?.type)
      && control.native?.value === query.want && control.form?.complete === true && control.form.method === 'get');
    if (holders.length !== 1) return false;
    let action; try { action = new URL(holders[0].form.action); } catch { return false; }
    if (action.origin !== current.origin || action.pathname !== current.pathname || action.hash !== '') return false;
    return list(holders[0].form.formLeaves).some(formLeaf => text(formLeaf?.name) && formLeaf.value === leaf.value
      && same(leaf.path, parameterPath(formLeaf.name)));
  };
  for (const [index, obligation] of obligations.entries()) {
    const id = obligation?.id ?? `${kindOf(obligation)}:${index}`;
    if (!addressKind(obligation)) continue;
    let found = claimFor(obligation, { receipts, controls, address, current });
    // CORE-4 (ruling B): where the page states no search source (no P.search) and no query display receipt exists,
    // the QUERY's leaf is the ONE leaf of the current address whose value is the requested query, character for
    // character, seen once (the class `address-leaf`). The core checks the declared leaf by its own typed equality.
    if (!found.claim && found.reason === 'display_receipt_absent' && kindOf(obligation) === 'QUERY' && !projection.search) {
      const carrying = address.leaves.filter(leaf => leaf.value === obligation.want);
      // CERT9 lane e (CERT9-e-2, round-2 review fix): a form control holding the query submits it under its own name,
      // so every text or search control of a form that holds the query must be named for this leaf. A box named q
      // holding the value beside a tag leaf of the same value (a site-refilled box on a browse page) claims nothing.
      // The core decides the route by its own rule (it also needs a control of a GET form here named for the leaf).
      const holders = controls.filter(control => ['search', 'text'].includes(control?.type) && control.native?.value === obligation.want
        && control.form && typeof control.form === 'object');
      if (carrying.length === 1 && carrying[0].multiplicity === 1
        && holders.every(control => text(control.name) && same(parameterPath(control.name), carrying[0].path)))
        found = { claim: { path: [...carrying[0].path], type: 'string', value: obligation.want }, controlNodeId: null, formNodeId: null, source: ADDRESS_LEAF_SOURCE };
    }
    if (!found.claim) { declined.push({ obligation: id, kind: kindOf(obligation), reason: found.reason }); continue; }
    // Two obligations never share one leaf: the second has no leaf of its own.
    if (claims.some(claim => same(claim.path, found.claim.path))) { declined.push({ obligation: id, kind: kindOf(obligation), reason: 'address_leaf_already_claimed' }); continue; }
    claims.push({ index, obligation: id, kind: kindOf(obligation), ...(text(obligation.role) ? { role: obligation.role } : {}), ...found.claim,
      source: found.source ?? ADDRESS_CLAIM_SOURCE, controlNodeId: found.controlNodeId, formNodeId: found.formNodeId });
  }
  // The document-load reading of "the address carries the obligations": every
  // obligation a site applies through its controls is claimed, and the address
  // holds no leaf beyond the claimed ones and the submitting form's own. Declared
  // leaves count as the core counts them; an unclaimed leaf of any kind (a neutral
  // one too) abstains.
  const declared = obligations.flatMap(obligation => list(obligation?.addressLeaves));
  const carried = obligations.every((obligation, index) => !addressKind(obligation)
      || claims.some(claim => claim.index === index) || list(obligation.addressLeaves).length > 0)
    && address.leaves.every(leaf => [...claims, ...declared].some(claim => same(claim.path, leaf.path)) || formOwnLeaf(leaf));
  return result(carried);
}
