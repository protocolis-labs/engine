// WITNESSJOINS F8 (0.10.4, 16 Nov 2026): the agent's STATEMENT is the authority for the finish's checks, never the engine's
// own compiled reading of the sentence. The ask tells the agent to state the answer's qualifier as {"kind":"words",...} and
// the answer's count as {"kind":"count",...}; until now no check read either (src/pure/finish-qualifier.mjs said a stated
// qualifier takes precedence, and nothing made it so). Pure: plain JSON in, plain JSON out; no I/O, no clock, no globals.
// Each entry is read by the ONE parser (src/task-finish-declared.mjs declaredEntry); an entry it rejects is no statement.
import { declaredEntry } from '../task-finish-declared.mjs';

const entriesOf = stated => (Array.isArray(stated) ? stated : []).slice(0, 32).map(input => {
  try { return declaredEntry(input).entry ?? null; } catch { return null; }
}).filter(Boolean);

/** The finish's statement: what was stated earlier in the task (`held`, the owner's held list) joined with the finish's own
 * `stated`; null when NOTHING was stated (no held list and no `stated` on the finish). `[]` is a statement: of none. */
export function finishStatement(held, own) {
  const heldList = Array.isArray(held) ? held : null, ownList = Array.isArray(own) ? own : null;
  if (heldList === null && ownList === null) return null;
  return [...(heldList ?? []), ...(ownList ?? [])];
}

/** The qualifier the agent stated (the first `words` entry's first want), as the qualifier check's cue `{ word, noun: null,
 * stated: true }`; null when the statement holds no `words` entry (then the compiled cue stands, as before). The owner takes
 * it only where the compiled reading also finds a qualifier: a stated word alone creates no check. */
export function statedQualifierCue(stated) {
  for (const entry of entriesOf(stated)) {
    if (entry.kind !== 'words') continue;
    const word = [entry.want].flat().find(value => typeof value === 'string' && value.trim());
    if (word) return { word: word.normalize('NFKC').replace(/\s+/gu, ' ').trim().slice(0, 80), noun: null, stated: true };
  }
  return null;
}

// A stated count stands in for the compiled list count ONLY when it is plainly the answer list's own size (correction round,
// after the non-author review): its name is the list's own noun as the compiled reading has it ("the top 5 results": a
// stated {"kind":"count","name":"results","want":5}), or it carries no name. Any other stated count (a threshold, "more than
// 10 comments"; an attribute; an input, "2 adults") is IGNORED, and so is one outside the list counts the check weighs
// (2..20): an ignored stated count never changes what the compiled checks do.
const COUNT_KINDS = ['listCount', 'answer-count'];
const counted = condition => COUNT_KINDS.includes(condition?.kind) && condition.strength === 'firm' && Number.isSafeInteger(condition.want)
  && condition.want >= 2 && condition.want <= 20;
const singular = word => word.length > 4 && word.endsWith('ies') ? `${word.slice(0, -3)}y` : word.length > 3 && word.endsWith('s') && !word.endsWith('ss') ? word.slice(0, -1) : word;
const wordsOf = text => `${text ?? ''}`.normalize('NFKC').toLowerCase().split(/[^\p{L}\p{N}]+/u).filter(Boolean);
// The list's own noun: the first plural word of the count's own words or of the three words after it ("top 20 newest
// posts", "5 results"), as the compiled reading has it; null when it names none.
function listNoun(condition, text) {
  const after = typeof text === 'string' && Number.isSafeInteger(condition?.span?.end) ? wordsOf(text.slice(condition.span.end)).slice(0, 3) : [];
  const noun = [...wordsOf(condition?.words), ...after].find(word => /^\p{L}{3,}s$/u.test(word) && !word.endsWith('ss'));
  return noun ? singular(noun) : null;
}
/** The answer list's size the agent stated, `{ want }`, where it stands in for the compiled list count of `ledger`
 * ({ text, conditions }); null otherwise (then the compiled reading stands, exactly as before). */
export function statedListCount(stated, ledger) {
  const nouns = (Array.isArray(ledger?.conditions) ? ledger.conditions : []).filter(counted).map(one => listNoun(one, ledger.text));
  if (nouns.length === 0) return null;
  for (const entry of entriesOf(stated)) {
    if (entry.kind !== 'count' || !Number.isSafeInteger(entry.want) || entry.want < 2 || entry.want > 20) continue;
    if (typeof entry.name !== 'string') return { want: entry.want };
    const name = wordsOf(entry.name).at(-1);
    if (name && nouns.includes(singular(name))) return { want: entry.want };
  }
  return null;
}
