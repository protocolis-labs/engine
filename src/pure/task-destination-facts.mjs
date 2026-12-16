// MIDDLEGEAR36 ON-only extraction. String material stays private to the drive;
// the returned scalar facts are the only projection admitted to the kit.
import { taskPathSpans } from './task-path-spans.mjs';
import { stepClassOf } from './fast-choice.mjs';

const key = text => typeof text === 'string' ? text.replace(/\s+/gu, ' ').trim().toLowerCase() : '';
const substantial = text => (text.match(/[\p{L}\p{N}]/gu) ?? []).length >= 3;
export function destinationWordsMatch(left, right) {
  const a = key(left), b = key(right);
  return substantial(a) && substantial(b) && (a.includes(b) || b.includes(a));
}
const normalPath = value => value.replace(/%[0-9a-f]{2}/giu, escaped => escaped.toUpperCase()).replace(/\/+$/u, '') || '/';
const pathContains = (page, wanted) => wanted === '/' ? page === '/'
  : `/${page.replace(/^\/+|\/+$/gu, '')}/`.includes(`/${wanted.replace(/^\/+|\/+$/gu, '')}/`);
function pathname(value) {
  try {
    const url = new URL(value);
    return ['http:', 'https:'].includes(url.protocol) ? normalPath(url.pathname) : null;
  } catch { return null; }
}
function taskPath(value) {
  if (!value.startsWith('/') || value.startsWith('//') || /[\\?#]/u.test(value)) return null;
  try { return normalPath(new URL(value, 'https://path.invalid').pathname); } catch { return null; }
}
const paths = task => taskPathSpans({ op: 'scan', text: task }).spans.map(({ start, end }) => task.slice(start, end));
export function destinationPathMet(task, url) {
  const spans = paths(typeof task === 'string' ? task : '');
  if (!spans.length) return null;
  const page = pathname(url);
  return page !== null && spans.every(span => {
    const wanted = taskPath(span);
    return wanted !== null && pathContains(page, wanted);
  });
}
function advancePaths(destinations, completed, task, url) {
  const spans = paths(typeof task === 'string' ? task : ''), page = pathname(url);
  if (page === null) return completed;
  while (completed < destinations.length) {
    const words = destinations[completed].words;
    // The complete extracted words must themselves be a caller's scanned path.
    if (!spans.includes(words)) break;
    const wanted = taskPath(words);
    if (wanted === null || !pathContains(page, wanted)) break;
    completed++;
  }
  return completed;
}
export function advanceDestination({ destinations = [], completed = 0, words, task = '', url } = {}) {
  let next = completed;
  // A single enacted action satisfies at most one named hop, including repeated names.
  if (next < destinations.length && destinationWordsMatch(words, destinations[next].words)) next++;
  return advancePaths(destinations, next, task, url);
}
export function taskDestinationFacts({ task = '', url, destinations = [], completed = 0,
  phrases = [], actions = [], elements = [] } = {}) {
  const count = destinations.length;
  const next = advancePaths(destinations, completed, task, url);
  const phraseKeys = [...new Set(phrases.map(key).filter(substantial))];
  const source = count ? 'destinations' : phraseKeys.length ? 'phrases' : 'none';
  const terms = count ? next < count ? [destinations[next].words] : [] : phraseKeys;
  const namedLinks = [];
  for (const [index, action] of actions.entries()) {
    if (action?.op !== 'CLICK' || stepClassOf(action, elements) !== 'navigate') continue;
    if (terms.some(term => destinationWordsMatch(action.words, term))) namedLinks.push(index);
  }
  return { destinationCount: count, destinationMet: next === count, destinationSource: source,
    destinationPathMet: destinationPathMet(task, url), namedLinkCount: namedLinks.length,
    namedLink: namedLinks.length === 1 ? namedLinks[0] : null, completed: next, namedLinks };
}
