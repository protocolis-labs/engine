// UF24 opening (24 Oct 2026, first-step bench): a task that states its first move in words needs no model for it — rung 1
// of the ladder (rules first, the chooser second). "use the site's search box to search for the package 'requests'" is
// SEARCH "requests"; "type 'Sagrada Fam' into the search box" is FILL the search field. Measured on 28 dev start pages: it
// applies to 8, all right; it stays silent where the task's first verb is not a search or type (open, click, browse,
// find …), where the words are not quoted, or where the page already holds them. See fast-opening.spec.md; golden
// vectors in tests/vectors/fast-opening.vectors.json. Pure: JSON in, JSON out; no clock, no I/O, no site strings.

// The task's action verbs, in the order they first appear; only the first decides.
const VERBS = /\b(search(?:es|ed|ing)?|look(?:s|ed|ing)? (?:up|for)|type|enter|open|click|go to|select|choose|sort|filter|scroll|hover|browse|visit|navigate|locate|identify|drag|fill|find|read|report|press|check)\b/iu;
const QUOTED = /"([^"]{1,80})"|“([^”]{1,80})”|‘([^’]{1,80})’|(?<![\p{L}\p{N}])'([^']{1,80})'(?![\p{L}\p{N}])/u;

const low = value => String(value ?? '').toLowerCase().replace(/\s+/gu, ' ').trim();

// The sentence that starts at `at`: up to the next ". " followed by a capital, or the end.
function sentenceFrom(text, at) {
  const rest = text.slice(at);
  const end = rest.search(/[.!?](?=\s+\p{Lu})/u);
  return end < 0 ? rest : rest.slice(0, end);
}

function alreadyHeld({ words, state, elements }) {
  const want = low(words);
  if (elements.some(e => e.kind === 'field' && low(e.value) === want)) return true;
  try {
    const url = new URL(String(state?.url ?? ''));
    for (const value of url.searchParams.values()) if (low(value) === want) return true;
  } catch { /* no address */ }
  return false;
}

// openingStep({task, state, elements}) → {op: 'SEARCH', target: null, text, why} | {op: 'FILL', target, text, why} | null.
export function openingStep({ task = '', state = {}, elements = [] } = {}) {
  const text = String(task ?? '').replace(/\s+/gu, ' ').trim();
  const verb = text.match(VERBS);
  if (!verb) return null;
  const word = verb[1].toLowerCase();
  const searching = word.startsWith('search') || word.startsWith('look');
  const typing = word === 'type' || word === 'enter';
  if (!searching && !typing) return null;
  const quoted = sentenceFrom(text, verb.index).match(QUOTED);
  const words = quoted ? (quoted[1] ?? quoted[2] ?? quoted[3] ?? quoted[4]).trim() : null;
  if (!words || alreadyHeld({ words, state, elements })) return null;
  if (searching) return { op: 'SEARCH', target: null, text: words, why: `the task's first move: ${verb[1]} "${words}"` };
  const field = elements.find(e => e.kind === 'field' && e.search) ?? elements.find(e => e.kind === 'field' && e.ops.includes('FILL'));
  return field ? { op: 'FILL', target: field.i, text: words, why: `the task's first move: ${verb[1]} "${words}" into "${field.label}"` } : null;
}
