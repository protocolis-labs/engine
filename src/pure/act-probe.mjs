// COLLECT32 (pair session, 2 Nov 2026): the collect-only probe's record and its tally. The shape-level learner reads a form only
// once it is promoted, and promotes only on rows a read produced, so with nothing promoted nothing is read: the loop is idle. The
// owner therefore reads the two bindable forms — a change at the act's words, those words gone — on every agent's own clickPhrase
// and press that names no read, on views the act already takes, and notes per form (ACCOUNT33: on logged-in pages too; the row is
// closed tokens and stays in this installation):
//   room     the read could be taken after this act (boolean);
//   held     it held on the act's settled view (null: no room, or the read could not say);
//   placebo  the same read from the previous act's settled view to the look before this act, the same documents and nothing that
//            acted between them: what the page does on its own (null: no such view, or the read had no room there).
//   bucket   the size of the look before the act, closed (small, medium, large by its characters: ACT_PROBE_BUCKETS), so a bench can
//            stratify by page size without a word or a number of the page.
//   why      the form was not read, all or nothing (its act read and its placebo both taken, or neither): `act_budget` or
//            `placebo_budget` when the act's after-reply budget (ACT_PROBE_BUDGET_MS of elapsed time, measured by the act writer) ran
//            out before or inside that read; `size` when the views are larger than a change read may compare (ACT_PROBE_VIEW_CHARS);
//            `secret` when the typed-value exclusion cannot be checked: a blind fill the engine cannot name stands on the page, or a
//            secret is live and the act's words are too long to check (the probe never scrubs a view: it keeps closed tokens, so it
//            has nothing to scrub and reads the views as they are; ACCOUNT33 rule A', DESIGN-account33.md); `unwitnessed` when the session's virtual passkey authenticator is attached (the engine can answer a
//            ceremony with no op and no receipt): the act is read, the placebo is not. The sampling bias is in the data, counted in
//            the status, never hidden; the rates are over complete rows (no why, or `unwitnessed`: complete for the act's read) only.
// Only a positively classified field run probes (actProbeScope): a harness partition, a Node test, a directory override or an
// unclassified run executes nothing and records nothing (fix round 1, the knowledge lane's decision).
// The row stays `derived`, so no learner reads it (shape-learner's shapeRowEvidence, route-learner's, the hint fold): nothing here
// changes a verdict, a reply, a promotion or the memory. Closed form tokens and booleans only; never a word.
// Plain JSON in and out; no I/O, no clock (JS today, Rust later).

// The forms, in the order a row carries them: the shape learner's bindable forms (SHAPE_BINDABLE_FORMS).
export const ACT_PROBE_FORMS = Object.freeze(['aroundTarget', 'goneTarget']);
export const ACT_PROBE_OPS = Object.freeze(['clickPhrase', 'press']);
export const ACT_PROBE_LANES = Object.freeze(['chrome', 'account']); // ACCOUNT33
// A derived reading that saw the act's effect (the shape lane's own list of read effects: owner shapeLacking).
export const ACT_PROBE_POSITIVE = Object.freeze(['target_state', 'region_state', 'new_node']);
// A form whose placebo cannot hold on a row the act had room for: the gone read holds only where the words are no longer shown,
// and an act on a shown control has them shown (DESIGN-collect32.md, trap 1). Its rate is printed, marked, never a control.
export const ACT_PROBE_BLIND = Object.freeze(['goneTarget']);
// The after-reply work per act (the reads the act writer runs in its drain) is bounded at this much wall time; the cheaper form
// (the gone read, a text search) is read first, the change read after it, each read only while the budget lasts.
export const ACT_PROBE_BUDGET_MS = 25;
// A change read compares two views only when their texts together are at most this long: a read that could not finish inside the
// budget is never started (the scrub of a typed secret and the comparison are both linear in the text; measured in
// cut6/collect32-latency.mjs). The owner keeps the same number (SHAPE_PROBE_VIEW_CHARS), pinned equal by test.
export const ACT_PROBE_VIEW_CHARS = 32_768;
export const ACT_PROBE_WHY = Object.freeze(['act_budget', 'placebo_budget', 'size', 'secret', 'unwitnessed']);
// The one why that leaves the act's read in place: only the placebo is withheld.
export const ACT_PROBE_WHY_PLACEBO_ONLY = Object.freeze(['unwitnessed']);
/**
 * The engine answered something in this op, as its reply shows (the owner drains the runtime's receipts into the reply): a dialog
 * answered, a window opened or held back, a navigation, a download, a passkey ceremony the broker answered (`challenge`, the
 * passkey steps' receipt). Any of them lies between two views, so neither that op's kept view nor a placebo waiting on it stands.
 */
export function actProbeEngineAnswered(response) {
  return Boolean(response && typeof response === 'object' && (response.dialogs?.length > 0 || response.opened?.length > 0 || response.held?.length > 0
    || typeof response.page?.url === 'string' || response.navigating === true || response.download !== undefined || response.challenge !== undefined));
}
// The size of the look before the act, by its characters (the owner keeps the same bounds, SHAPE_PROBE_BUCKET_CHARS, pinned equal).
export const ACT_PROBE_BUCKETS = Object.freeze(['small', 'medium', 'large']);
export const ACT_PROBE_BUCKET_CHARS = Object.freeze({ small: 8_192, medium: 32_768 });
export const actProbeBucket = chars => (!Number.isFinite(chars) || chars <= ACT_PROBE_BUCKET_CHARS.small ? 'small' : chars <= ACT_PROBE_BUCKET_CHARS.medium ? 'medium' : 'large');
// A derived reading that read the control's region and saw no effect (the rate a bound form would be judged on, beside the positive).
export const ACT_PROBE_NEGATIVE = Object.freeze(['unreadable', 'nothing', 'none', 'unchanged', 'no_effect']);
const object = value => value !== null && typeof value === 'object' && !Array.isArray(value);
const tri = value => (value === true || value === false ? value : null);

/**
 * Whether a row may carry a probe: an agent's own (no context) clickPhrase or press, on either lane, whose pairing is derived (no
 * learner reads it), in a positively classified field run (`runClass: 'field'`: never a harness, a test, a directory override or
 * an unclassified run). The act writer asks this before it runs the owner's reads at all.
 */
export function actProbeScope({ op = null, lane = null, pairing = null, context = null, runClass = null } = {}) {
  return ACT_PROBE_OPS.includes(op) && ACT_PROBE_LANES.includes(lane) && context === null && runClass === 'field' && object(pairing)
    && pairing.source === 'derived' && pairing.context === undefined;
}
/**
 * The probe a row carries, from the owner's note (the reads already run): both forms in order, each `{ form, room, held,
 * placebo }`, no verdict without room. Null — nothing on the row — outside actProbeScope, or unless the note is the owner's own
 * shape. A malformed note never costs the row.
 */
export function actProbe(note, scope = {}) {
  if (!actProbeScope(scope) || !Array.isArray(note) || note.length !== ACT_PROBE_FORMS.length) return null;
  const out = [];
  for (let i = 0; i < ACT_PROBE_FORMS.length; i++) {
    const entry = note[i];
    if (!object(entry) || entry.form !== ACT_PROBE_FORMS[i]) return null;
    if (!ACT_PROBE_BUCKETS.includes(entry.bucket)) return null;
    const why = ACT_PROBE_WHY.includes(entry.why) ? entry.why : null;
    const room = (why === null || ACT_PROBE_WHY_PLACEBO_ONLY.includes(why)) && entry.room === true;
    out.push({ form: ACT_PROBE_FORMS[i], room, held: room ? tri(entry.held) : null, placebo: why === null ? tri(entry.placebo) : null, bucket: entry.bucket, ...(why ? { why } : {}) });
  }
  return out;
}

/** The validator's invariant on a row's probe (path or null): derived, an agent's click or press, both forms, no verdict without room, a why with nothing read (a placebo-only why: no placebo). */
export function actProbeError(record) {
  const p = record?.pairing;
  if (!object(p) || p.probe === undefined) return null;
  if (p.source !== 'derived' || p.context !== undefined || !ACT_PROBE_LANES.includes(record.op?.lane) || !ACT_PROBE_OPS.includes(record.op?.name)
    || !Array.isArray(p.probe) || p.probe.length !== ACT_PROBE_FORMS.length
    || p.probe.some((entry, i) => entry?.form !== ACT_PROBE_FORMS[i] || entry.room !== true && entry.held !== null || !ACT_PROBE_BUCKETS.includes(entry.bucket)
      || entry.why !== undefined && (!ACT_PROBE_WHY.includes(entry.why) || entry.placebo !== null || entry.room !== false && !ACT_PROBE_WHY_PLACEBO_ONLY.includes(entry.why)))) return '$.pairing.probe';
  return null;
}

const emptyTally = () => ({ rows: 0, complete: 0, act_budget: 0, placebo_budget: 0, size: 0, secret: 0, unwitnessed: 0, small: 0, medium: 0, large: 0, room: 0, sites: 0, held: 0, unread: 0,
  positive: 0, heldPositive: 0, positiveUnread: 0, negative: 0, heldNegative: 0, negativeUnread: 0, placeboRead: 0, placebo: 0 });
/**
 * Per form, over the act rows given: rows probed, complete (no why) and each why, the size buckets; then over complete rows
 * only: room and on how many distinct sites (a count; never a site); held and unread (room, no verdict); positive (every room
 * row whose derived reading saw the effect), held and unread among them; negative (the reading saw none) the same; placebo
 * reads (a verdict) and holds. Forms with no probed row are absent; an empty object when no row carries a probe.
 */
export function actProbeTally(rows) {
  const tally = {}, sites = {};
  for (const row of Array.isArray(rows) ? rows : []) {
    const probe = row?.kind === 'act' ? row.pairing?.probe : undefined;
    if (!Array.isArray(probe)) continue;
    const positive = ACT_PROBE_POSITIVE.includes(row.pairing?.derived), negative = ACT_PROBE_NEGATIVE.includes(row.pairing?.derived);
    for (const entry of probe) {
      if (!object(entry) || !ACT_PROBE_FORMS.includes(entry.form)) continue;
      const t = tally[entry.form] ??= emptyTally();
      t.rows += 1;
      if (ACT_PROBE_BUCKETS.includes(entry.bucket)) t[entry.bucket] += 1;
      if (ACT_PROBE_WHY.includes(entry.why)) { t[entry.why] += 1; if (!ACT_PROBE_WHY_PLACEBO_ONLY.includes(entry.why)) continue; }
      t.complete += 1;
      if (entry.room === true) {
        t.room += 1;
        if (typeof row.where?.site === 'string' && row.where.site !== '') (sites[entry.form] ??= new Set()).add(row.where.site);
        if (entry.held === true) t.held += 1;
        else if (entry.held !== false) t.unread += 1;
        if (positive) { t.positive += 1; if (entry.held === true) t.heldPositive += 1; else if (entry.held !== false) t.positiveUnread += 1; }
        if (negative) { t.negative += 1; if (entry.held === true) t.heldNegative += 1; else if (entry.held !== false) t.negativeUnread += 1; }
      }
      if (typeof entry.placebo === 'boolean') { t.placeboRead += 1; if (entry.placebo) t.placebo += 1; }
    }
  }
  for (const [form, set] of Object.entries(sites)) tally[form].sites = set.size;
  return Object.fromEntries(ACT_PROBE_FORMS.filter(form => tally[form]).map(form => [form, tally[form]]));
}

const share = (part, whole) => (whole > 0 ? `${part}/${whole} (${Math.round((100 * part) / whole)}%)` : `${part}/0`);
/** One line per form of a tally, for the text report (no word of a page: counts and closed form tokens). */
export function actProbeLines(tally) {
  if (!object(tally)) return [];
  return ACT_PROBE_FORMS.filter(form => object(tally[form])).map(form => {
    const t = tally[form];
    return `probe ${form}: ${t.rows} rows, ${t.complete} complete (${t.act_budget} act_budget, ${t.placebo_budget} placebo_budget, ${t.size} size, ${t.secret} secret; ${t.unwitnessed} unwitnessed, complete without a placebo; small/medium/large ${t.small}/${t.medium}/${t.large});`
      + ` of the complete: room ${share(t.room, t.complete)} on ${t.sites} sites; held ${share(t.held, t.room)}, ${t.unread} unread;`
      + ` held given a positive derived reading ${share(t.heldPositive, t.positive)}, ${t.positiveUnread} unknown; given a negative one ${share(t.heldNegative, t.negative)}, ${t.negativeUnread} unknown;`
      + ` placebo ${share(t.placebo, t.placeboRead)}`
      + (ACT_PROBE_BLIND.includes(form) ? ' (blind: it cannot hold on a shown control)' : '');
  });
}
