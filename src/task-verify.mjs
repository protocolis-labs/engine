import { facetNameScore, sortWanted } from './browser-page-facets.mjs';
import { fieldRoleMatches, fieldDateEvidence, taskDetailName, taskLocationMatches, taskLocationRelated } from './task-fields.mjs';
import { taskRuleAllowed } from './task-precision.mjs';
import { containsTaskValue } from './task-answer-search.mjs';
import { selectTaskAnswerOccurrences } from './task-answer-refs.mjs';
import { normalizeVerifyAnswer, deriveTaskAnswerValues } from './task-answer-values.mjs';

export const TASK_LOOK_SCHEMA = 'apc-task-look.v2';
export const TASK_VERIFY_SCHEMA = 'apc-task-verify.v2';
export const EVIDENCE_RULES = Object.freeze(['facet_pair', 'toggle_pair', 'range_pair', 'sort_results', 'date_role_pair',
  'location_role_pair', 'count_role_pair', 'shown_attribute', 'first_result', 'answer_count', 'action_confirmation', 'grounded_words', 'lineage']);
const list = value => Array.isArray(value) ? value : [];
const norm = value => String(value ?? '').normalize('NFKC').toLowerCase().replace(/\s+/gu, ' ').trim();
const same = (a, b) => a != null && b != null && norm(a) === norm(b);
const scalar = value => value && typeof value === 'object' && 'value' in value ? value.value : value;
const finite = value => typeof value === 'number' && Number.isFinite(value);
const words = value => String(value?.words ?? value?.text ?? value?.title ?? '');
const visible = value => value?.visible === true && !value.stale && !value.pending && !value.covered && value.hitTest !== false;
const usable = (value, look) => visible(value) && !list(look.overlays).some(layer => layer.visible === true && overlap(value.box, layer.box));
const itemsOf = look => list(look.items?.list ?? look.items).filter(value => usable(value, look)).filter(item => !item.sponsored);
const revisionKey = revision => typeof revision === 'string' ? revision : JSON.stringify(Object.fromEntries(Object.entries(revision ?? {}).sort(([a], [b]) => a.localeCompare(b))));
export const sameTaskRevision = (a, b) => !!a && !!b && revisionKey(a) === revisionKey(b);
const current = look => look.schema === TASK_LOOK_SCHEMA && look.settled === true && look.complete === true
  && !!look.revision?.url && look.revision.documentGeneration != null && !!look.revision.digest && !look.busy && !look.wall;
const unit = value => ({ '$': 'usd', '€': 'eur', '£': 'gbp', mile: 'mi', miles: 'mi', kilometer: 'km', kilometers: 'km' }[norm(value)] ?? norm(value));
const unitsMatch = (condition, value) => !condition.unit || !!value.unit && unit(condition.unit) === unit(value.unit);
function matches(actual, want, condition = {}) {
  actual = scalar(actual);
  if (condition.kind === 'location') return taskLocationMatches(actual, want);
  if (want && typeof want === 'object' && !Array.isArray(want)) {
    if (finite(want.min) && finite(want.max) && want.min > want.max) return false;
    if (actual && typeof actual === 'object' && finite(actual.min) && finite(actual.max) && actual.min > actual.max) return false;
    if (actual && typeof actual === 'object') return ['min', 'max'].every(side => want[side] == null || finite(actual[side])
      && (side === 'min' ? actual[side] >= want[side] : actual[side] <= want[side])
      && !(condition.exclusive?.[side] && actual[side] === want[side]));
    return finite(actual) && (want.min == null || (condition.exclusive?.min ? actual > want.min : actual >= want.min))
      && (want.max == null || (condition.exclusive?.max ? actual < want.max : actual <= want.max));
  }
  if (Array.isArray(want)) return want.every(value => matches(actual, value));
  if (Array.isArray(actual)) return actual.some(value => matches(value, want));
  return typeof want === 'number' || typeof want === 'boolean' ? actual === want : same(actual, want);
}
function controlMatches(condition, actual) {
  return matches(actual, condition.want, condition) && (condition.kind !== 'facet' || !Array.isArray(actual) || actual.every(value => (Array.isArray(condition.want) ? condition.want : [condition.want]).some(want => matches(value, want))));
}
const mismatchStatus = (condition, actual, draft = false) => draft || condition.kind === 'location' && taskLocationRelated(scalar(actual), condition.want) ? 'set' : 'contradicted';
const includes = (text, wanted) => typeof wanted === 'string' && !!wanted.trim() && containsTaskValue(String(text ?? ''), wanted);
const proof = (rule, source, extra = {}) => ({ rule, source: source?.id ?? null, words: words(source), ...extra });
const overlap = (a, b) => a && b && a.x < b.x + b.width && a.x + a.width > b.x && a.y < b.y + b.height && a.y + a.height > b.y;
const base = () => ({ holds: false, strong: [], supports: [], vetoes: [], ambiguous: false, available: false });
function veto(evidence, reason, source, status = 'contradicted', extra = {}) {
  evidence.vetoes.push({ reason, words: words(source), status, ...extra });
}
function inventoryComplete(look) { return look.facets?.inventoryComplete === true || look.facets?.complete === true; }
function namedControls(condition, look) {
  const all = list(look.controls).filter(visible);
  const scored = all.map(control => ({ control, score: facetNameScore(condition.name, control.name) })).filter(entry => entry.score >= 60);
  return { all, scored, exact: scored.filter(entry => entry.score === 100) };
}
function recordsFor(control, condition, look) {
  const ids = [control.id, ...list(control.elementIds)];
  return list(control.records).filter(record => {
    if (record.kind === 'url') return !control.staged && !control.commitHeld && !control.awaitingGo;
    if (record.kind === 's1') return sameTaskRevision(record.revision, look.revision) && record.key && record.resultsMatch === true && !!record.listSig && record.listSig === look.items?.listSig;
    if (record.kind === 'submitted-field') return !!control.formId && record.formId === control.formId && record.submitted === true
      && sameTaskRevision(record.revision, look.revision) && record.id && !ids.includes(record.id);
    if (!['chip', 'summary'].includes(record.kind) || !record.id || ids.includes(record.id) || record.inPanel || record.inForm) return false;
    return record.visible !== false && (!record.name || same(record.name, condition.name))
      && (record.value === undefined || matches(record.value, condition.want, condition));
  });
}
// A price is comparable only when it is a plain own value in the same unit.
function orderValue(item, field) {
  const raw = item.values?.[field];
  if (item.struck || item.from || raw?.struck || raw?.from || raw?.unreadable || raw?.ambiguous) return null;
  const value = scalar(raw);
  return finite(value) || ['date', 'name'].includes(field) && typeof value === 'string' && value ? value : null;
}
function comparableItems(a, b, field) {
  const av = orderValue(a, field), bv = orderValue(b, field);
  const au = a.values?.[field]?.unit, bu = b.values?.[field]?.unit;
  return av != null && bv != null && typeof av === typeof bv && ((!au && !bu) || !!au && !!bu && unit(au) === unit(bu));
}
const beats = (a, b, wanted) => comparableItems(a, b, wanted.field)
  && (wanted.dir === 'asc' ? orderValue(a, wanted.field) < orderValue(b, wanted.field) : orderValue(a, wanted.field) > orderValue(b, wanted.field));
function orderEvidence(condition, look) {
  const wanted = sortWanted(condition.want), items = itemsOf(look);
  const values = items.map(item => orderValue(item, wanted.field));
  // Keep sort's existing adjacent-pair caveat threshold; selected answers are
  // checked against every readable unanswered peer below.
  let wrong = 0;
  for (let i = 1; i < items.length; i++) if (beats(items[i], items[i - 1], wanted)) wrong++;
  const plain = items.every(item => comparableItems(item, items[0], wanted.field));
  return { wanted, items, values, wrong, ordered: !!wanted.field && items.length >= 3 && plain && !wrong
    && look.items?.complete === true && items.length === list(look.items?.list ?? look.items).filter(item => !item.sponsored).length && !items.some(item => item.skipped) };
}
function ownsAnswer(item, occurrence, look) {
  const key = occurrence?.member?.key ?? occurrence?.itemId;
  return !!key && (item.key === key || item.id === key)
    && (item.frame ?? null) === (occurrence.frame ?? null)
    && (!occurrence.member?.listSig || occurrence.member.listSig === look.items?.listSig);
}
// A results heading describes a query/category, not the identity of any card.
// The reader's structural signal also covers cards extract could not group.
function committedSearch(look) {
  if (look.search?.committed === true) return true;
  try {
    return [...new URL(look.revision?.url).searchParams].some(([name, value]) =>
      /^(?:q|query|search|keywords?|search_query)$/iu.test(name) && value.trim());
  } catch { return false; }
}
function detailHeadingSource(look) {
  if (!look.heading || committedSearch(look)
    || /^(?:top\s+\d+\b|(?:search\s+)?results\b|best\s+.+\s+(?:near|in)\b)/iu.test(look.heading)) return null;
  if (!validTaskLineage(look) && (look.resultsPresent === true || look.items?.listSig || list(look.items?.list ?? look.items).length
    || look.items?.count > 0 || list(look.controls).length || look.sort || look.resultCount?.number > 0)) return null;
  return { words: look.heading, title: look.heading };
}
function answerIdentitySource(look, occurrence) {
  if (!occurrence) return null;
  if (occurrence.member?.key || occurrence.itemId) {
    const item = itemsOf(look).find(item => ownsAnswer(item, occurrence, look));
    // The extract title identifies the member; snippets can name other subjects.
    return item?.title ? { ...item, words: item.title } : null;
  }
  return occurrence.where === 'main' && occurrence.frame == null ? detailHeadingSource(look) : null;
}
function sourceNames(source, condition) {
  const tokens = subjectTokens(condition.words ?? condition.want);
  const identifying = subjectTokens(source?.title ?? words(source));
  return !!source && tokens.length > 0 && tokens.every(token => identifying.includes(token));
}
function answerIdentityGrounded(look, occurrence, conditions) {
  const source = answerIdentitySource(look, occurrence);
  return !!source && list(conditions).filter(condition => condition.kind === 'words').every(condition => sourceNames(source, condition));
}
function answerMembers(look, answer) {
  return selectTaskAnswerOccurrences(look, answer, { conditions: look.taskConditions ?? [] }).flatMap(({ occurrence }) =>
    itemsOf(look).filter(item => ownsAnswer(item, occurrence, look)));
}
function itemVetoes(condition, look, evidence, answer) {
  if (!['range', 'facet', 'toggle', 'location', 'count', 'date'].includes(condition.kind)) return;
  const parsed = itemsOf(look).filter(item => item.values?.[condition.name] != null);
  const itemMatches = value => matches(value, condition.want, condition) && !(condition.kind === 'range' && condition.unit && value?.unit && !unitsMatch(condition, value));
  const wrong = parsed.filter(item => !itemMatches(item.values[condition.name]));
  const selected = answerMembers(look, answer);
  for (const item of selected) if (item.values?.[condition.name] != null && !itemMatches(item.values[condition.name])) {
    veto(evidence, 'answer_item_contradiction', item, mismatchStatus(condition, item.values[condition.name]), { actual: item.values[condition.name], want: condition.want });
  }
  const firmWrong = wrong.filter(item => mismatchStatus(condition, item.values[condition.name]) === 'contradicted');
  if (parsed.length >= 3 && firmWrong.length > parsed.length / 2) veto(evidence, 'items_conflict', firmWrong[0], 'contradicted', { parsed: parsed.length, items: wrong.map(item => ({ id: item.id, words: words(item), value: item.values[condition.name] })) });
  else if (wrong.length) evidence.supports.push(proof('item_sample', wrong[0], { reason: 'minority_item_outside' }));
}
function controlEvidence(condition, look, answer) {
  const evidence = base();
  const fieldKind = ['date', 'location', 'count'].includes(condition.kind);
  const scored = namedControls(condition, look);
  let controls = fieldKind ? list(look.fields).filter(visible).filter(field => fieldRoleMatches(condition, field)) : scored.scored.map(entry => entry.control);
  if (!fieldKind && !scored.exact.length && scored.scored.some(entry => entry.score < 100) && (!inventoryComplete(look) || scored.scored.length > 1)) {
    evidence.ambiguous = true; veto(evidence, 'qualified_title', scored.scored[0].control, 'open');
  }
  if (!fieldKind && scored.exact.length) controls = scored.exact.map(entry => entry.control);
  if (controls.length > 1) evidence.ambiguous = true;
  evidence.available = controls.length > 0;
  const rule = fieldKind ? `${condition.kind}_role_pair` : `${condition.kind}_pair`;
  for (const control of controls) {
    if (list(look.overlays).some(layer => layer.visible === true && overlap(control.box, layer.box))) { veto(evidence, 'covered_evidence', control, 'open'); continue; }
    if (!['native', 'aria'].includes(control.stateFrom) || !control.id || control.value == null) continue;
    evidence.supports.push(proof(rule, control, { reason: 'state', actual: control.value }));
    let match = controlMatches(condition, control.value);
    if (condition.kind === 'date') {
      const date = fieldDateEvidence(condition, control); match = date.matches;
      if (!match) veto(evidence, date.reason, control, ['yearless_date', 'ambiguous_date', 'date_endpoint_unproven'].includes(date.reason) ? 'set' : 'contradicted');
    }
    if (condition.kind === 'range') {
      if (!unitsMatch(condition, control)) veto(evidence, 'unit_unproven', control, 'set');
      if (condition.exclusive && ['min', 'max'].some(side => condition.exclusive[side] && scalar(control.value)?.[side] === condition.want?.[side])) {
        veto(evidence, 'inclusive_strict_bound', control, 'set'); match = true;
      }
      if (condition.radius && (!condition.radius.center || !same(condition.radius.center, control.radius?.center) || control.radius?.committed !== true)) veto(evidence, 'radius_center_unproven', control, 'set');
      if (condition.radius && /\bhow many\b/iu.test(look.task ?? '') && JSON.stringify(control.value) !== JSON.stringify(condition.want)) veto(evidence, 'radius_not_exact', control, 'contradicted');
    }
    if (condition.kind === 'location' && (control.combobox?.expanded === true || control.suggestionRequired && !control.suggestionSelected)) veto(evidence, 'location_not_chosen', control, 'set');
    if (condition.kind === 'count' && (control.donePending || control.inPanel || control.inDialog)) veto(evidence, 'count_uncommitted', control, 'set');
    const draft = control.staged || control.commitHeld || control.awaitingGo;
    if (draft) veto(evidence, 'staged_draft', control, 'set');
    if (!match && condition.kind !== 'date') veto(evidence, 'control_disagrees', control, mismatchStatus(condition, control.value, draft), { actual: control.value, want: condition.want });
    const records = recordsFor(control, condition, look);
    if (match && records.length) evidence.strong.push(proof(rule, control, { state: { id: control.id, value: control.value }, records, revision: look.revision }));
  }
  const chips = list(look.chips).filter(visible).filter(chip => !chip.inPanel);
  if (chips.some(chip => !chip.name && !chip.facet && matches(chip.value, condition.want, condition))
    && scored.all.filter(control => list(control.options).some(option => matches(option.label ?? option, condition.want, condition))).length >= 2) {
    veto(evidence, 'ambiguous_chip', chips.find(chip => !chip.name && !chip.facet), 'open');
  }
  for (const chip of chips.filter(chip => same(chip.name ?? chip.facet, condition.name))) {
    if (!(Array.isArray(condition.want) ? condition.want.some(want => matches(chip.value, want, condition)) : matches(chip.value, condition.want, condition))) veto(evidence, 'record_disagrees', chip, mismatchStatus(condition, chip.value, controls.some(control => control.staged)), { actual: chip.value, want: condition.want });
    else evidence.supports.push(proof(rule, chip, { reason: 'record_only' }));
  }
  for (const summary of list(look.summary).filter(visible)) {
    if (summary.inForm || summary.inPanel || !same(summary.role ?? summary.name, condition.role ?? condition.name) || summary.value == null) continue;
    if (controls.some(control => control.id === summary.id || list(control.elementIds).includes(summary.id))) continue;
    if (!matches(summary.value, condition.want, condition)) veto(evidence, 'record_disagrees', summary,
      mismatchStatus(condition, summary.value, controls.some(control => control.staged || control.commitHeld || control.awaitingGo)), { actual: summary.value, want: condition.want });
  }
  itemVetoes(condition, look, evidence, answer);
  return evidence;
}
export function validTaskLineage(look) {
  const lineage = look.lineage;
  if (!lineage || !lineage.fromPageKey || !lineage.listSig || !lineage.item?.key || lineage.item.sponsored || !sameTaskRevision(lineage.toRevision, look.revision)) return false;
  return look.revision.url === lineage.item.href || includes(look.heading ?? look.title, lineage.item.title);
}
function conditionEvidence(condition, look, allConditions, answer, earlier) {
  if (['facet', 'toggle', 'range', 'date', 'location', 'count'].includes(condition.kind)) {
    const evidence = controlEvidence(condition, look, answer);
    if (validTaskLineage(look)) {
      const prior = list(look.lineage.conditions).find(row => row.id === condition.id && row.status === 'held' && row.rule);
      const detail = look.detailValues?.[condition.name];
      const groups = namedControls(condition, look).scored;
      for (const { control } of groups) if (!controlMatches(condition, control.value)) veto(evidence, 'lineage_variant', control, mismatchStatus(condition, control.value), { actual: control.value, want: condition.want });
      const rechecked = ['range', 'toggle'].includes(condition.kind) ? detail != null && matches(detail, condition.want, condition) && (condition.kind !== 'range' || unitsMatch(condition, detail)) : true;
      if (condition.kind === 'range' && detail != null && !unitsMatch(condition, detail)) veto(evidence, 'unit_unproven', { words: JSON.stringify(detail) }, 'set');
      if (detail != null && !matches(detail, condition.want, condition)) veto(evidence, 'lineage_detail_disagrees', { words: JSON.stringify(detail) }, mismatchStatus(condition, detail));
      if (prior && rechecked && groups.every(({ control }) => ['native', 'aria'].includes(control.stateFrom) && controlMatches(condition, control.value))) {
        evidence.strong.push(proof('lineage', look.lineage.item, { priorRule: prior.rule, revision: look.revision, fromPageKey: look.lineage.fromPageKey }));
      }
    }
    return evidence;
  }
  const evidence = base();
  if (condition.kind === 'sort') {
    const order = orderEvidence(condition, look), sort = look.sort;
    if (visible(sort) && ['native', 'aria'].includes(sort.stateFrom)) {
      evidence.available = true;
      evidence.supports.push(proof('sort_results', sort, { reason: 'state' }));
      if (sort.awaitingGo || sort.staged || sort.commitHeld) veto(evidence, 'awaitingGo', sort, 'set');
      if (!same(sort.field, order.wanted.field) || sort.dir !== order.wanted.dir) veto(evidence, 'control_disagrees', sort);
      else if ((order.ordered || sort.resultsChanged === true && sameTaskRevision(sort.resultsRevision, look.revision)) && sort.source !== 'extract') evidence.strong.push(proof('sort_results', sort, { records: [{ kind: 'results', listSig: look.items?.listSig }], revision: look.revision }));
    }
    if (order.wrong >= 2 && order.values.filter(value => finite(value) || ['date', 'name'].includes(order.wanted.field) && typeof value === 'string').length >= 3) veto(evidence, 'order_conflict', { words: order.values.join(' | ') });
    else if (order.wrong) evidence.supports.push({ rule: 'sort_results', reason: 'one_wrong_pair', words: order.values.join(' | ') });
    if (visible(sort) && look.search?.committed && (includes(words(look.search), String(condition.want)) || sortWanted(words(look.search)).field === order.wanted.field && sortWanted(words(look.search)).dir === order.wanted.dir)) veto(evidence, 'searched_not_sorted', look.search, 'open');
  } else if (condition.kind === 'pick') {
    const count = allConditions.find(row => row.kind === 'answer-count' && row.want > 1);
    // A plural cheapest/best task picks a set, not the first value in the
    // answer array. Reuse its peer comparisons, including unreadable vetoes.
    if (count) return conditionEvidence(count, look, allConditions, answer, earlier);
    const sortCondition = allConditions.find(row => row.kind === 'sort');
    const order = sortCondition && orderEvidence(sortCondition, look);
    const selected = answerMembers(look, answer)[0] ?? (!look.selection?.stale && !look.selection?.pending && look.selection?.committed === true ? itemsOf(look).find(item => item.id === look.selection?.itemId) : null);
    if (selected) evidence.supports.push(proof('first_result', selected));
    if (order && selected) {
      const peers = order.items.filter(item => comparableItems(item, selected, order.wanted.field));
      if (peers.some(item => beats(item, selected, order.wanted))) veto(evidence, 'not_first_result', selected);
      else if (peers.length < 3) veto(evidence, 'too_few_readable', selected, 'set');
      else if (order.items.indexOf(selected) !== order.items.findIndex(item => !item.skipped) || selected.skipped) veto(evidence, 'not_first_result', selected, 'set');
      else if (earlier.some(row => row.kind === 'sort' && row.status === 'held') && look.provenList?.listSig === look.items?.listSig) evidence.strong.push(proof('first_result', selected));
    } else if (validTaskLineage(look) && look.lineage.pickHeld === true) evidence.strong.push(proof('lineage', look.lineage.item));
  } else if (condition.kind === 'show') {
    const detail = condition.want === true ? condition.name : condition.want;
    const candidates = list(look.text).filter(value => usable(value, look)).filter(text => text.value != null && includes(words(text), String(text.value)) && taskDetailName(text.attribute) === taskDetailName(detail));
    for (const text of candidates) {
      const member = text.member?.key ?? text.itemId;
      const ownItem = itemsOf(look).find(item => item.key === member || item.id === member);
      const section = text.sectionKey && (text.sectionKey === member && ownItem && (!look.provenList || text.member?.listSig === look.provenList.listSig) || text.sectionKey === 'main' && (validTaskLineage(look) || !look.provenList && !member));
      const requested = list(answer?.values).some(entry => includes(words(text), String(entry?.value ?? entry)) && includes(String(text.value), String(entry?.value ?? entry)));
      if (!requested) continue;
      if (!section || !answerIdentityGrounded(look, text, allConditions) || taskDetailName(text.label ?? text.heading) !== taskDetailName(detail) || ['nav', 'panel', 'header', 'footer', 'aside'].includes(text.where)
        || /\b(?:call us|to book)\b/iu.test(`${words(text)} ${text.context ?? ''}`)) veto(evidence, 'detail_not_bound', text, 'open');
      else if (selectTaskAnswerOccurrences(look, answer, { conditions: allConditions }).some(({ occurrence }) => occurrence
        && (occurrence === text || occurrence.ref && occurrence.ref === text.ref
          || !occurrence.ref && occurrence.id === text.id))) evidence.strong.push(proof('shown_attribute', text));
    }
  } else if (condition.kind === 'answer-count') {
    const members = answerMembers(look, answer), distinct = [...new Map(members.map(item => [item.key ?? item.id, item])).values()];
    const sortCondition = allConditions.find(row => row.kind === 'sort'), sorted = !!sortCondition;
    const order = sorted ? orderEvidence(sortCondition, look) : null;
    const badValues = order && distinct.some(item => order.items.some(other => !distinct.includes(other) && beats(other, item, order.wanted)));
    const unreadable = order && distinct.some(item => orderValue(item, order.wanted.field) == null
      || order.items.some(other => orderValue(other, order.wanted.field) != null && !comparableItems(item, other, order.wanted.field)));
    const required = Math.max(condition.valuesNeeded ?? 0, condition.want * Math.max(1, allConditions.filter(row => row.kind === 'show').length + 1));
    if (condition.want > 3 || required > 3) veto(evidence, 'answer_capacity', { words: String(required) }, 'open');
    else if (distinct.length !== condition.want) veto(evidence, 'answer_count_members', { words: distinct.map(words).join(' | ') });
    else if (badValues) veto(evidence, 'answer_count_values', { words: distinct.map(words).join(' | ') });
    else if (unreadable) veto(evidence, 'answer_count_unreadable', { words: distinct.map(words).join(' | ') }, 'set');
    else if (look.provenList?.listSig && look.provenList.listSig === look.items?.listSig && (!sorted || earlier.some(row => row.kind === 'sort' && row.status === 'held'))) evidence.strong.push({ rule: 'answer_count', words: distinct.map(words).join(' | '), members: distinct.map(item => item.key ?? item.id) });
  } else if (condition.kind === 'act') {
    for (const action of list(look.actions).filter(visible)) {
      if (!['dialog', 'status', 'alert'].includes(action.role) || !same(action.name, condition.name)) continue;
      if (!includes(words(action), condition.target) || allConditions.some(row => ['facet', 'toggle'].includes(row.kind) && row.want != null && !matches(action.values?.[row.name], row.want, row))) veto(evidence, 'action_target_unproven', action);
      else evidence.strong.push(proof('action_confirmation', action));
    }
  } else if (condition.kind === 'words') {
    const tokens = subjectTokens(condition.words ?? condition.want);
    const selected = selectTaskAnswerOccurrences(look, answer, { conditions: allConditions });
    const sources = selected.length ? selected.map(({ occurrence }) => answerIdentitySource(look, occurrence))
      : [detailHeadingSource(look)].filter(Boolean);
    const grounds = source => sourceNames(source, condition);
    if (tokens.some(token => /^\d/u.test(token) || /^(?:one|two|three|four|five|six|seven|eight|nine|ten|price|phone|address)$/u.test(token))) veto(evidence, 'uncompiled_detail_or_count', condition, 'open');
    else if (tokens.length && sources.length && sources.every(grounds)) evidence.strong.push(...sources.map(source => proof('grounded_words', source)));
    else veto(evidence, 'ungrounded_words', condition, 'open');
  }
  return evidence;
}
// Conservative English inflections for subject words; never substring matching.
function subjectTokens(value) {
  return (norm(value).match(/[\p{L}\p{N}]+/gu) ?? []).map(token =>
    token.length > 4 && token.endsWith('ies') ? `${token.slice(0, -3)}y`
      : /(?:ches|shes|xes|zes|sses)$/u.test(token) ? token.slice(0, -2)
        : token.length > 3 && /s$/u.test(token) && !/(?:ss|us|is)$/u.test(token) ? token.slice(0, -1) : token);
}
function searchedVeto(condition, look, evidence) {
  if (!look.search?.committed || !visible(look.search)) return;
  for (const control of list(look.controls).filter(visible)) for (const option of list(control.options)) {
    const label = option.label ?? option;
    if (!includes(words(look.search), String(label))) continue;
    const asked = condition.kind === 'words' ? includes(condition.words, String(label)) : same(control.name, condition.name) && matches(label, condition.want);
    if (asked && !matches(control.value, label)) veto(evidence, 'searched_not_filtered', look.search, 'open', { name: control.name, want: label, actual: control.value });
  }
}
function conditionVerdict(condition, look, all, answer, earlier, precision) {
  const evidence = conditionEvidence(condition, look, all, answer, earlier);
  searchedVeto(condition, look, evidence);
  let status = evidence.strong.length ? 'held' : evidence.supports.length || condition.status === 'held' || condition.holdStamp ? 'set' : 'open';
  if (evidence.vetoes.length) status = evidence.vetoes.find(entry => entry.status === 'contradicted')?.status
    ?? (evidence.vetoes.some(entry => entry.status === 'open') ? 'open' : 'set');
  if (evidence.ambiguous && status !== 'contradicted') status = 'open';
  if (!evidence.available && !evidence.strong.length && inventoryComplete(look)
    && list(look.facets?.notOffered ?? look.facets?.absent).some(name => same(name, condition.name))
    && !list(look.controls).some(control => visible(control) && facetNameScore(condition.name, control.name) >= 60)
    && !list(look.fields).some(field => visible(field) && fieldRoleMatches(condition, field))) status = 'n/a';
  if (!current(look)) status = 'open';
  if (condition.strength === 'proposed' && condition.kind !== 'words' && status === 'held') status = 'set';
  evidence.holds = status === 'held';
  const rule = status === 'held' ? evidence.strong[0].rule : null;
  return { id: condition.id, kind: condition.kind, name: condition.name, want: condition.want, status, rule,
    advisory: condition.kind === 'words', calibrated: !!rule && taskRuleAllowed(precision, rule), evidence,
    by: status === 'held' ? evidence.strong : [], caveats: status === 'held' && !taskRuleAllowed(precision, rule) ? ['uncalibrated_rule'] : [] };
}
export function criterionHolds(condition, look = {}, options = {}) {
  return conditionVerdict(condition, look, [condition], options.answer, [], options.precision).evidence;
}
export function sortHolds(condition, look = {}) { return criterionHolds(typeof condition === 'string' ? { kind: 'sort', want: condition } : condition, look); }
export const wantedSort = sortWanted;
export function groundAnswer(answer, look = {}) {
  if (!current(look)) return { ok: false, status: 'look_not_current', values: [] };
  if (!list(answer?.values).length) return { ok: false, status: 'answer_values_required', values: [] };
  // The isolated look reads five values. Keep their evidence when lenient
  // prose derives more, and disclose the unread remainder without framing it.
  const remaining = Math.max(0, answer.values.length - 5);
  const values = selectTaskAnswerOccurrences(look, { ...answer, values: answer.values.slice(0, 5) }, { conditions: look.taskConditions ?? [] }).map(selected => {
    const { value, occurrence: text } = selected;
    if (!text) return { value, status: selected.status, source: null, words: '' };
    const eligible = answerIdentityGrounded(look, text, look.taskConditions) && (validTaskLineage(look) ? text.where === 'main'
      : !look.provenList ? text.where === 'main' && !text.member && !text.itemId
        : text.member?.listSig === look.provenList.listSig && !text.member?.sponsored
          && itemsOf(look).some(item => ownsAnswer(item, text, look)));
    const status = eligible ? 'located' : 'answer_outside_list';
    return { value, status, source: eligible ? text.id ?? text.ref ?? null : null, words: eligible ? String(text.pageWords ?? words(text)) : '',
      ...(typeof text.ref === 'string' && text.ref ? { ref: text.ref, pageValue: text.pageValue ?? String(value) } : {}),
      ...(eligible ? { member: text.member ?? null, selection: selected.reason } : {}) };
  });
  return { ok: !remaining && values.every(value => value.status === 'located'),
    status: remaining ? 'answer_values_limited' : values.find(value => value.status !== 'located')?.status ?? 'located',
    values, ...(remaining ? { remaining } : {}) };
}
export function verifyTask(checklist, inputLook = {}, { precision, answer } = {}) {
  answer = Array.isArray(answer) ? { values: answer } : answer;
  const all = list(checklist?.conditions), look = { ...inputLook, taskConditions: all, task: checklist?.text ?? checklist?.task ?? '' };
  if (look.provenList && !sameTaskRevision(look.provenList.revision, look.revision)) look.provenList = null;
  const results = [];
  // Sort proof precedes pick regardless of the task's textual clause order.
  for (const condition of [...all.filter(row => row.kind === 'sort'), ...all.filter(row => row.kind !== 'sort')]) {
    const result = conditionVerdict(condition, look, all, answer, results, precision); results.push(result);
    if (result.status === 'held' && look.items?.listSig && (condition.kind === 'sort'
      || result.evidence.strong.some(entry => entry.records?.some(record => record.kind === 's1' && record.resultsMatch || record.resultsChanged)))) {
      look.provenList = { listSig: look.items.listSig, revision: look.revision };
    }
  }
  const conditions = all.map(condition => results.find(row => row.id === condition.id));
  const answerResult = groundAnswer(answer, look);
  const caveats = [];
  for (const row of conditions) {
    for (const support of row.evidence.supports.filter(entry => ['minority_item_outside', 'one_wrong_pair'].includes(entry.reason))) caveats.push({ id: row.id, reason: support.reason, words: all.find(condition => condition.id === row.id)?.words, page: support.words });
    if (row.status === 'held' && row.calibrated) continue;
    const original = all.find(condition => condition.id === row.id);
    caveats.push({ id: row.id, reason: row.status === 'held' ? 'uncalibrated_rule' : row.evidence.vetoes[0]?.reason ?? row.status,
      words: original.words, ...(row.evidence.vetoes[0]?.words ? { page: row.evidence.vetoes[0].words } : {}) });
  }
  if (list(checklist?.unparsed).length) caveats.push({ reason: 'unparsed_task_words' });
  if (list(checklist?.cues).length) caveats.push({ reason: 'unresolved_task_cues' });
  if (list(checklist?.dropped).some(row => row.strength === 'firm')) caveats.push({ reason: 'dropped_firm_condition' });
  if (!all.length) caveats.push({ reason: 'no_registered_conditions' });
  if (!current(look)) caveats.push({ reason: 'look_not_current' });
  if (look.blocking && look.blocking.closable !== true) caveats.push({ reason: 'blocking_layer' });
  if (!answerResult.ok) caveats.push({ reason: answerResult.status, ...(answerResult.remaining ? { remaining: answerResult.remaining } : {}) });
  // V2 deliberately has no successful terminal branch, even with forged
  // calibration or an empty checklist. V4 must explicitly enable D1-D8.
  return { schema: TASK_VERIFY_SCHEMA, status: 'uncertain', complete: false, conditions, caveats, answer: answerResult,
    provenList: look.provenList ?? null, revision: look.revision ?? null, next: null };
}
export function pageVerdictReply(verdict, values, searches = [], { previousVerify, revision, stable = true, answer, look, documentCurrent = stable } = {}) {
  const caveats = [...verdict.caveats];
  // The values searched were derived from a long or descriptive answer: finding
  // them never proves the rest of its claims. Truncation is said, never silent.
  if (answer !== undefined) {
    try {
      const entries = normalizeVerifyAnswer(answer), derived = deriveTaskAnswerValues(entries.entries);
      if (JSON.stringify(values) !== JSON.stringify(entries.entries)) caveats.push({ reason: 'answer_values_derived',
        words: 'Framed values do not verify every claim in the supplied answer.' });
      for (const warning of [...entries.warnings, ...derived.warnings]) caveats.push({ reason: 'answer_truncated', words: warning });
    } catch { caveats.push({ reason: 'answer_values_derived', words: 'Framed values do not verify every claim in the supplied answer.' }); }
  }
  const repeated = previousVerify && previousVerify.revision === revision && JSON.stringify(previousVerify.answer) === JSON.stringify(values);
  if (repeated) caveats.push({ reason: 'repeated_verify' });
  if (!stable) caveats.push({ reason: 'page_changed' });
  if (!values.length) caveats.push({ reason: 'answer_not_supplied' });
  let absent = false, near = false;
  values.forEach((value, index) => {
    const search = searches[index]?.result ?? searches[index];
    if (search?.found === false && search.complete === true && search.ok !== false && !search.error) {
      const variant = search.nearVariant === true || search.nearVariants?.length > 0;
      near ||= variant; absent ||= !variant;
      caveats.push({ reason: variant ? 'value_near_variant' : 'value_not_found', words: value });
    } else if (search?.found !== true || search.ok === false || search.error) caveats.push({ reason: 'value_search_unknown', words: value });
  });
  const retry = stable && absent && !near && !repeated && !caveats.some(row => ['look_not_current', 'page_changed', 'value_search_unknown'].includes(row.reason))
    && !verdict.conditions.some(row => row.status === 'contradicted');
  const shown = stable ? list(verdict.answer?.values).filter(value => ['located', 'answer_outside_list'].includes(value.status) && typeof value.ref === 'string' && value.ref)
    .sort((a, b) => Number(b.status === 'located') - Number(a.status === 'located')) : [];
  // Display has no evidentiary authority. A fresh physical reference can be
  // framed even when an incomplete inventory or an ungrounded subject vetoes
  // the verdict. finish re-resolves the reference before trusted scrolling.
  if (documentCurrent && look) {
    const selected = selectTaskAnswerOccurrences(look, { values });
    const display = [];
    for (const [index, value] of values.entries()) {
      const search = searches[index]?.result ?? searches[index];
      if (search?.found !== true || search.ok === false || search.error || shown.some(row => row.value === value)) continue;
      const row = list(look.answers).find(row => norm(row.value) === norm(value));
      const resolvable = hit => typeof hit?.ref === 'string' && hit.ref && hit.visible === true
        && hit.where !== 'hidden' && !hit.stale && !hit.pending;
      const hit = [selected[index]?.occurrence, ...list(row?.occurrences)].find(resolvable);
      if (hit) display.push({ value, ref: hit.ref, status: 'display_only', located: selected[index]?.occurrence === hit });
    }
    shown.push(...display.sort((a, b) => Number(b.located) - Number(a.located)));
  }
  if (shown.length > 5) caveats.push({ reason: 'answer_show_limited', remaining: shown.length - 5 });
  if (shown.some(value => value.status === 'display_only')) caveats.push({ reason: 'answer_display_only', words: 'Framed page text does not establish the task conditions.' });
  const ungrounded = caveats.filter(row => row.reason === 'ungrounded_words');
  if (ungrounded.length > 3) {
    const merged = ungrounded.slice(2);
    const keep = new Set(ungrounded.slice(0, 2));
    for (let i = caveats.length - 1; i >= 0; i--) if (caveats[i].reason === 'ungrounded_words' && !keep.has(caveats[i])) caveats.splice(i, 1);
    caveats.push({ reason: 'ungrounded_words', ids: merged.map(row => row.id), words: merged.map(row => row.words).filter(Boolean).join('; '), count: merged.length });
  }
  return { ok: true, status: retry ? 'open' : 'uncertain', caveats, show: shown.length ? [{ op: 'finish', refs: shown.slice(0, 5).map(value => value.ref) }] : [],
    ...(retry ? { next: { op: 'verify', answer: values } } : {}) };
}
export const verify = verifyTask;
