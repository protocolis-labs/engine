// TASKSHAPE bundled model (0.10.4): a small head on the sentence embedding the engine already ships.
// Asked only where the sentence rule (src/task-reads-multi.mjs) finds nothing and the sentence has no wording the rule
// reads as not asked for. One-sided like the rule: it can say multi-part, never short.
// The head (weights, bias, threshold) is a JSON file trained offline (tools/train-task-shape-head.mjs) on the bundled
// embedding named in TASK_EMBEDDING; with no valid head file the model is absent and says nothing.
import { readFile } from 'node:fs/promises';
import { embedTaskText, TASK_EMBEDDING } from './navrank-runtime.mjs';
export { TASK_EMBEDDING };
const HEAD = new URL('../vendor/taskshape/head.json', import.meta.url);
// v2: numbers counted as numbers and whole-word month and weekday names; a v1 head was trained on other cues.
export const HEAD_SCHEMA = 'apc.task-shape-head.v2';
// Counted cues beside the embedding: the same general wording classes the rule reads, as numbers.
export const CUES = 8, FEATURES = 64 + CUES;
// (third pass) The head reads what a sentence asks for, not how long the sentence is. The word, and/then and comma
// counts stay in the cue vector but are held at zero for every head: on the public data (sentences that state a goal,
// almost never with a comma) they stood in for the number of conditions, and a sentence that names its route step by
// step ("open X, choose Y, follow Z, and read W") then scored as many-part. A head that weights them is refused.
export const LENGTH_CUES = Object.freeze([0, 2, 3]);
const finite = (list, length) => Array.isArray(list) && list.length === length && list.every(Number.isFinite);
// One test for every head, loaded from the file or passed in by a caller.
export function taskShapeHeadValid(head) {
  return Boolean(head) && typeof head === 'object' && head.schema === HEAD_SCHEMA && head.embedding === TASK_EMBEDDING
    && finite(head.weights, FEATURES) && Number.isFinite(head.bias) && Number.isFinite(head.threshold) && head.threshold > 0 && head.threshold < 1
    && finite(head.mean, CUES) && finite(head.scale, CUES) && head.scale.every(value => value > 0)
    && LENGTH_CUES.every(i => head.weights[64 + i] === 0);
}
let head;
export async function loadTaskShapeHead(url = HEAD) {
  if (head !== undefined && url === HEAD) return head;
  let loaded = null;
  try { const parsed = JSON.parse(await readFile(url, 'utf8')); if (taskShapeHeadValid(parsed)) loaded = parsed; } catch { loaded = null; }
  if (url === HEAD) head = loaded;
  return loaded;
}
const MONTH = 'january|february|march|april|june|july|august|september|october|november|december';
const WEEKDAY = '(?:monday|tuesday|wednesday|thursday|friday|saturday|sunday)s?';
// A short month name, or "may", is a month only beside a number ("Dec 5", "May 2024", "9 Jan").
const SHORT_MONTH = 'jan|feb|mar|apr|may|jun|jul|aug|sept?|oct|nov|dec';
const DATE = new RegExp(String.raw`\b(?:${MONTH}|${WEEKDAY})\b|\b(?:${SHORT_MONTH})\.?(?=\s*\d)|(?<=\d(?:st|nd|rd|th)?\s+)(?:${SHORT_MONTH})\b`, 'giu');
const NUMBER = /\d+(?:[.,:]\d+)*/gu;
export function taskShapeCues(text) {
  const low = text.toLowerCase(), words = text.trim().split(/\s+/u).filter(Boolean).length;
  return [words, (text.match(NUMBER) ?? []).length, (low.match(/\b(and|then)\b/gu) ?? []).length, (text.match(/,/gu) ?? []).length,
    (low.match(/\b(cheapest|lowest|highest|best|most|least|newest|latest|oldest|nearest|closest|largest|smallest|top)\b/gu) ?? []).length,
    (low.match(/\b(under|over|below|above|less than|more than|at least|at most|between|within)\b/gu) ?? []).length,
    (low.match(/\b(compare|each|all|both|every)\b/gu) ?? []).length,
    (low.match(DATE) ?? []).length];
}
// The cues a head reads: the counted cues with the length cues held at zero (the trainer uses the same).
export const taskShapeHeadCues = text => taskShapeCues(text).map((value, i) => LENGTH_CUES.includes(i) ? 0 : value);
const featureVector = (embedded, text, scaling) => [...embedded,
  ...taskShapeHeadCues(text).map((value, i) => scaling ? (value - scaling.mean[i]) / (scaling.scale[i] || 1) : value)];
export async function taskShapeFeatures(text, scaling = null) {
  return featureVector(await embedTaskText(text), text, scaling);
}
export async function taskShapeModel(text, options = {}) {
  // The cached head is read directly: `await loadTaskShapeHead()` over an already loaded head still costs microtask turns.
  const loaded = options.head !== undefined ? (taskShapeHeadValid(options.head) ? options.head : null) : head !== undefined ? head : await loadTaskShapeHead();
  if (!loaded || typeof text !== 'string' || !text.trim()) return { present: Boolean(loaded), multi: false, score: null };
  const x = featureVector(await embedTaskText(text), text, loaded);   // not through the async taskShapeFeatures wrapper: a turn
  const z = x.reduce((sum, value, i) => sum + value * loaded.weights[i], loaded.bias);
  const score = 1 / (1 + Math.exp(-z));
  return { present: true, multi: score >= loaded.threshold, score: Math.round(score * 1000) / 1000 };
}
