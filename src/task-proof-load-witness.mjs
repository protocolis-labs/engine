// CORE-5 (the director's ruling DR-103, 11 Oct 2026): the load-time witness of a results population.
//
// The observed-load routes of the proof core (FIRST's observed start, L2, CLOSED's load-state neutrality and the
// F-DOC freshness route) rest on the host's statement that no op since the document loaded could have redefined the
// list: every op on the document only watched or showed it (`effect: 'extent-only'`). An agent's usual flow reads the
// page before it finishes (an extract, a find, a screenshot, an eval capture), and those ops can change what the list
// holds (a scroll can drop a windowed list's first members from the DOM; a script can re-sort it or toggle a control).
//
// The witness replaces that statement by an observation, never by an assumption about the op. For a host-bound task
// only, the host takes ONE read of a newly loaded document at the load's settle (the end of the op during which it
// loaded, before any op begins on it, inside that op's spare time): the projection of the existing proof read with no
// answers. At the gated finish the same summary of the finish's own projection must equal it:
//   (a) the same document (the host compares identity, generation and epoch) at the same address;
//   (b) rule R's facts select the same one list, and it is the list the finish measured;
//   (c) the first members in order (up to twelve: the requested N and every member the page marks before them) hold
//       the same identities, titles, marks, owner path labels, stated positions and drawn state;
//   (d) every control and chip the load-time read stated is there with the same state (a control the page enabled since
//       is let through: an enabled control is read at least as strictly; one disabled since fails);
//   (e) every op begun on the document since is one that only reads or watches (TASK_PROOF_LOAD_WITNESS_OPS, or the
//       owner's read-only set): no navigation, submit, fill, check, select, press or click.
// Only then are those ops stated as the observed-load routes need them (the host's marks, `basis: 'load-witness'`).
// Anything missing, unreadable or different keeps today's route. Pure functions; nothing here reads a page.

/** prefixMax: the most members compared (the core's read-sequence bound); readMs: the load-time read's own bound;
 * minMs: less spare time than this in the loading op and no read is taken. */
export const TASK_PROOF_LOAD_WITNESS = Object.freeze({ prefixMax: 12, readMs: 1_500, minMs: 250 });
/** The ops (beside the owner's read-only set) that may stand between the load and the finish under the witness:
 * each reads or watches the page. Any change one makes to the population or a control is caught by (b) to (d). */
// CERT8 (the director's ruling DR-129, 16 Oct 2026): `dismiss` closes a dialog or overlay the page put over itself, as the
// agent card teaches; it stands under the witness like a watch op, since the witness's own comparison (the first members'
// identities, every control's load state) refuses if what it closed was the population or one of its controls.
export const TASK_PROOF_LOAD_WITNESS_OPS = Object.freeze(['extract', 'find', 'screenshot', 'image', 'eval', 'scroll', 'waitFor', 'settle',
  'hover', 'network', 'readData', 'ariaRegion', 'dismiss']);
/** The mark basis the host states for an op admitted by the witness. */
export const TASK_PROOF_LOAD_WITNESS_BASIS = 'load-witness';

const record = value => value !== null && typeof value === 'object' && !Array.isArray(value);
const canonical = value => Array.isArray(value) ? value.map(canonical)
  : record(value) ? Object.fromEntries(Object.keys(value).sort().map(key => [key, canonical(value[key])])) : value === undefined ? null : value;
const same = (a, b) => JSON.stringify(canonical(a)) === JSON.stringify(canonical(b));
const candidate = list => record(list) && record(list.population) && list.population.titleTier !== 'none'
  && typeof list.population.titleTier === 'string' && list.population.main === true && list.population.chrome === false
  && list.population.nested === false && Number.isSafeInteger(list.population.members) && list.population.members >= 3;
// What the observed-load rules read of a member at the start of the population (FIRST's organic count and order, L2's
// stated positions, the prefix's drawn state). Geometry is not compared: a scroll moves every box.
const memberFacts = member => record(member) ? {
  identity: member.identityTuple ?? null, identityComplete: member.identityComplete === true, title: member.title ?? null,
  titleTier: member.titleTier ?? null, ownerId: member.ownerId ?? null, markers: member.markers ?? null, ownerPathLabels: member.ownerPathLabels ?? null,
  ariaPosinset: member.ariaPosinset ?? null, ariaRowindex: member.ariaRowindex ?? null, ariaSetsize: member.ariaSetsize ?? null,
  dataIndex: record(member.position) ? member.position.dataIndex ?? null : null,
  skeleton: member.skeleton ?? null, undrawn: member.undrawn ?? null, materialised: member.materialised ?? null } : null;
// A control's state as the reader states it (its label and visibility are not state).
const controlFacts = control => ({ type: control.type ?? null, name: control.name ?? null, native: control.native ?? null, aria: control.aria ?? null,
  disabled: control.disabled ?? null, indeterminate: control.indeterminate ?? null, loadState: control.loadState ?? null,
  defaultValue: control.defaultValue ?? null, selected: Array.isArray(control.selectedOptions) ? control.selectedOptions.map(option => option?.value ?? null) : null });

/** The witness summary of one decoded proof projection (the reader's own shape), or {complete: false, reason}. */
export function loadWitnessSummary(projection) {
  if (!record(projection) || !Array.isArray(projection.lists)) return { complete: false, reason: 'projection' };
  const caps = Array.isArray(projection.availability?.capsHit) ? projection.availability.capsHit : [];
  if (!Array.isArray(projection.controls) || caps.includes('controls')) return { complete: false, reason: 'controls' };
  const address = typeof projection.location?.href === 'string' && projection.location.href ? projection.location.href : null;
  if (address === null) return { complete: false, reason: 'address' };
  const lists = projection.lists.filter(candidate);
  if (lists.length !== 1 || typeof lists[0].id !== 'string' || !lists[0].id) return { complete: false, reason: 'population' };
  const list = lists[0], members = Array.isArray(list.members) ? list.members : [];
  const controls = {}, chips = [];
  for (const control of projection.controls) {
    if (!record(control) || typeof control.id !== 'string' || !control.id || Object.hasOwn(controls, control.id)) return { complete: false, reason: 'controls' };
    controls[control.id] = controlFacts(control);
  }
  for (const chip of Array.isArray(projection.chips) ? projection.chips : []) {
    if (!record(chip) || typeof chip.id !== 'string' || !chip.id) return { complete: false, reason: 'chips' };
    chips.push({ id: chip.id, text: chip.text ?? null });
  }
  const { titleTier, main, chrome, nested } = list.population;
  return { complete: true, address,
    population: { listId: list.id, facts: { titleTier, main, chrome, nested }, count: list.population.members,
      prefix: members.slice(0, TASK_PROOF_LOAD_WITNESS.prefixMax).map(memberFacts) },
    controls, chips };
}

/**
 * Whether the finish's summary equals the load-time witness for the first `n` results of the list the finish
 * measured (`listId`). Returns {holds, why}: why names the first clause that did not hold (null when it holds).
 * The document's identity (a) and the ops (e) are the host's to compare: it holds both records.
 */
export function loadWitnessCompare({ witness, finish, listId, n } = {}) {
  const fail = why => ({ holds: false, why });
  if (!record(witness) || witness.complete !== true) return fail('witness');
  if (!record(finish) || finish.complete !== true) return fail('finish');
  if (!Number.isSafeInteger(n) || n < 1 || n > TASK_PROOF_LOAD_WITNESS.prefixMax) return fail('selection');
  if (witness.address !== finish.address) return fail('address');
  const before = witness.population, after = finish.population;
  if (typeof listId !== 'string' || before.listId !== listId || after.listId !== listId || !same(before.facts, after.facts)) return fail('population');
  // Every member compared is one the load-time read held; a member the page marks (an advertisement) is not counted
  // toward n, so the compared start must still hold n unmarked members.
  const prefix = before.prefix, marked = prefix.filter(member => !Array.isArray(member?.markers) || member.markers.length > 0).length;
  if (prefix.length - marked < n) return fail('prefix');
  if (after.prefix.length < prefix.length || !same(prefix, after.prefix.slice(0, prefix.length))) return fail('members');
  // A control the page enabled after its load (disabled then, enabled now) is compared as it was: an enabled control is
  // read by every rule at least as strictly as a disabled one (a disabled field is skipped where a form's fields are
  // read), so only that direction is let through; a control disabled since the load fails.
  for (const [id, facts] of Object.entries(witness.controls)) {
    const now = Object.hasOwn(finish.controls, id) ? finish.controls[id] : null;
    if (!now || !same(facts, facts.disabled === true && now.disabled === false ? { ...now, disabled: true } : now)) return fail('controls');
  }
  for (const chip of witness.chips) if (!finish.chips.some(other => other.id === chip.id && other.text === chip.text)) return fail('chips');
  return { holds: true, why: null };
}
