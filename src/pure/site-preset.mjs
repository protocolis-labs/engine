// SITEPRESET (C14, 0.10.4; L104S m2wl-37): the site's own pre-set. A results page can arrive with an option of a
// filter group already set by the site, in the very group where the task names another option (GameStop's Xbox One
// memory page arrives with Platform "Xbox Series X" ticked; the run answered from that list). Nothing else sees it:
// the conditions-first hint and final finish's witness read only the task's own option's state.
// Pure: JSON in, JSON out. No page read, model, clock or state. Unknown is silent. The engine unticks nothing: the
// answer is a line and the READY calls the agent may run, the untick of each pre-set first, then the set of the task's
// own option when it is not set.
import { taskPageConditions } from './task-page-conditions.mjs';

const norm = value => String(value ?? '').normalize('NFKC').toLowerCase().replace(/[‘’ʼ]/gu, "'")
  .replace(/[“”]/gu, '"').replace(/\s+/gu, ' ').trim();
const escape = text => text.replace(/[.*+?^${}()|[\]\\]/gu, '\\$&');
const wordy = text => new RegExp(`(?<![\\p{L}\\p{N}])${escape(text)}(?![\\p{L}\\p{N}])`, 'u');
const safe = value => typeof value === 'string' && value.length > 0 && value.length <= 80
  && !/[\p{Cc}\p{Cf}]/u.test(value) && !['__proto__', 'constructor', 'prototype'].includes(norm(value));
// An option that means no narrowing at all ("All", "Any platform", "Universal") is never a contradiction.
const ALL_KIND = /^(?:all|any|every|everything|universal|both|show all|view all|no preference)(?![\p{L}\p{N}])/u;
// At most three pre-set options are named, each with its own untick call.
export const SITE_PRESET_MAX = 3;
// What this run touched is kept as a bounded set of label keys; it ends with the task's lifetime (the owner's).
export const SITE_PRESET_TOUCHED_MAX = 256;

/** The key a label is remembered by: its words in one case and spacing, a trailing count ("(2)", "[2]") aside. */
export function sitePresetKey(label) {
  return norm(label).replace(/\s*(?:\(\s*\d[\d,]*\s*\)|\[\s*\d[\d,]*\s*\])$/u, '').trim();
}

/** The labels an operation of this task touched, as keys: what a refine asked or applied, what a click, check, press
 * or select named. The owner adds them to its bounded set; an option the run touched is never called a pre-set. */
export function sitePresetTouchedBy(command, reply) {
  if (!command || typeof command !== 'object') return [];
  const out = [];
  const add = value => { if (typeof value === 'string' && value.trim()) out.push(sitePresetKey(value)); };
  if (command.op === 'refine') {
    const filters = command.filters && typeof command.filters === 'object' && !Array.isArray(command.filters) ? command.filters : {};
    for (const value of Object.values(filters)) [].concat(value).forEach(add);
    for (const item of Array.isArray(reply?.criteria) ? reply.criteria : []) {
      [item?.option, ...[].concat(item?.chosen ?? []), ...[].concat(item?.asked ?? [])].forEach(add);
    }
    return out;
  }
  // A refused act touched nothing; an act whose outcome is unknown may have, and counts.
  if (!['clickPhrase', 'click', 'check', 'press', 'select', 'tap'].includes(command.op) || reply?.ok === false) return [];
  for (const name of ['phrase', 'text', 'label', 'option', 'value']) add(command[name]);
  if (typeof command.target === 'string') add(command.target);
  else if (command.target && typeof command.target === 'object') for (const name of ['phrase', 'text', 'label', 'name']) add(command.target[name]);
  return out;
}

// A group where several options can be set at once: options a reader marks multi (checkboxes, switches, toggle
// buttons), with no radio among them; a list of links only where the page itself shows two of them set. A
// single-choice group stays silent (setting the task's option replaces the other; the hint already names it).
function multiChoice(group, options) {
  if (group.kind !== 'options' || group.multi === false || options.some(option => option?.kind === 'radio')) return false;
  if (group.multi === true) return true;
  return options.filter(option => option?.kind === 'link' && (option.checked === true || option.selected === true)).length >= 2;
}
const unsupported = (group, titles) => group.shown === false || group.inDialog === true || group.staged === true || group.collapsed === true
  || group.beyond === true || Object.hasOwn(group, 'searchAt') || group.optionScan?.exhaustive === false
  || (titles.get(norm(group.title)) ?? 0) > 1;
const unknownState = option => option.hidden === true || option.stateless === true || option.indeterminate === true
  || option.disabled === true || (Object.hasOwn(option, 'checked') && typeof option.checked !== 'boolean');
// The ready call that takes one pre-set off: a checkbox or switch is unchecked; a toggle button or a link is pressed.
const untick = option => ['checkbox', 'switch'].includes(option.kind) || option.kind === undefined
  ? { op: 'check', phrase: option.label, checked: false } : { op: 'clickPhrase', phrase: option.label };

/**
 * The pre-sets on this page: per group the task speaks about (it names an option T of it, asked for), the options S
 * the page shows set that are not T, not wider or narrower than T ("Xbox" beside "Xbox One"), not an "All" kind,
 * not named anywhere in the task, and not touched by this run (`touched`: keys from sitePresetKey). Answers
 * `{ presets: [{ facet, set, task, calls }], key }`; `presets` empty is silence.
 */
export function taskPagePresets({ text, facts, address, touched = [] } = {}) {
  const none = { presets: [], key: '' };
  if (typeof text !== 'string' || !text.trim() || !facts || typeof facts !== 'object' || !Array.isArray(facts.groups)
    || facts.complete === false || facts.inventory?.complete === false || facts.inventory?.scan?.scope === 'modal') return none;
  let found;
  try { found = taskPageConditions({ text, facts, address, applied: [] }); } catch { return none; }
  const task = norm(text);
  const done = new Set([...(touched ?? [])].filter(value => typeof value === 'string').map(sitePresetKey));
  const groups = facts.groups.filter(group => group && group.item !== true && typeof group.title === 'string');
  const titles = new Map();
  for (const group of groups) titles.set(norm(group.title), (titles.get(norm(group.title)) ?? 0) + 1);
  const named = new Map();
  for (const match of Array.isArray(found?.matches) ? found.matches : []) {
    if (match?.kind !== 'option' || typeof match.facet !== 'string' || typeof match.option !== 'string') continue;
    named.set(norm(match.facet), [...(named.get(norm(match.facet)) ?? []), match.option]);
  }
  const presets = [];
  let calls = 0;
  for (const [title, taskLabels] of named) {
    const group = groups.find(one => norm(one.title) === title);
    const options = Array.isArray(group?.options) ? group.options.filter(option => option && typeof option.label === 'string') : [];
    if (!group || unsupported(group, titles) || options.length < 2 || !multiChoice(group, options)) continue;
    const wanted = taskLabels.map(sitePresetKey);
    const own = options.filter(option => wanted.includes(sitePresetKey(option.label)));
    // The task's own option must be read with a known state.
    if (own.length !== taskLabels.length || own.some(unknownState)) continue;
    const set = [];
    for (const option of options) {
      if (!(option.checked === true || option.selected === true) || unknownState(option)) continue;
      const key = sitePresetKey(option.label);
      if (!key || wanted.includes(key) || ALL_KIND.test(key) || done.has(key)) continue;
      // Wider or narrower ("Xbox" beside "Xbox One", a parent and its child): not a contradiction the engine can judge.
      if (wanted.some(one => wordy(one).test(key) || wordy(key).test(one))) continue;
      // The task names it somewhere (an alternative, an exclusion, a comparison): the agent's to weigh, not ours.
      if (wordy(key).test(task)) continue;
      set.push(option);
    }
    if (!set.length || !safe(group.title) || set.some(option => !safe(option.label)) || own.some(option => !safe(option.label))) continue;
    const named3 = set.slice(0, Math.max(0, SITE_PRESET_MAX - calls));
    if (!named3.length) break;
    calls += named3.length;
    const unset = own.filter(option => option.checked !== true && option.selected !== true).map(option => option.label);
    const setCall = unset.length ? { op: 'refine', filters: { [group.title]: unset.length === 1 ? unset[0] : unset } } : null;
    presets.push({ facet: group.title, set: named3.map(option => option.label), more: set.length - named3.length,
      task: own.map(option => option.label), calls: [...named3.map(untick), ...(setCall ? [setCall] : [])] });
  }
  return { presets, key: presets.map(one => one.set.map(label => `preset|${norm(one.facet)}|${norm(label)}`).join('\n')).sort().join('\n') };
}

/** The one line for a describe (and a finish): each group's pre-set options, the task's option, and the ready calls
 * in order (each untick first, then the set of the task's option when it is not set). Null when there is none. */
export function taskPagePresetsLine(found) {
  const presets = Array.isArray(found?.presets) ? found.presets : [];
  if (!presets.length) return null;
  const said = presets.map(one => {
    const list = one.set.map(label => JSON.stringify(label)).join(' and ');
    const more = one.more > 0 ? ` (and ${one.more} more)` : '';
    return `${one.facet} ${list}${more} ${one.set.length > 1 ? 'are' : 'is'} set on this page, not by this run, while the task names `
      + `${one.task.map(label => JSON.stringify(label)).join(' and ')}`;
  }).join('; ');
  const calls = presets.flatMap(one => one.calls).map(call => JSON.stringify(call)).join(', then ');
  return `${said}. If the list must hold only what the task names, ready calls in order: ${calls}.`;
}
