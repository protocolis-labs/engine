// PAGESEEDS (0.10.3 candidate 2): the page as a witness of what the task asks for.
// A phrase of the task that equals exactly one option a filter on the CURRENT page offers is a condition final
// finish may check, beside the compiled, caller-stated and applied-refine ones. Seeds are intent, never evidence:
// the witness (src/final-finish-witness.mjs) still decides from the page's committed state whether anything is said.
// Only what the witness can check is passed on: an option of a read filter group, and a sort whose control was read.
import { taskPageConditions, mentionAsked } from './pure/task-page-conditions.mjs';

const MAX_SEEDS = 6;

// Worker 1's review (14 Nov 2026, B1): a task may NAME an option without asking for it ("Explain what the Platform
// option Orion Two means"). The matcher refuses negations, state questions and options that are the SUBJECT of an
// explanation (its `mentionAsked`, the one vocabulary for that; each mention judged on its own, worker 1's recheck B2).
// Asked again here on the task's own text, as the seed's last gate. What passes is still only a tentative observation (the witness words it so), never a correction.

export function finalFinishPageSeeds({ text, facts, address } = {}) {
  if (typeof text !== 'string' || !text.trim() || !facts || typeof facts !== 'object') return [];
  let found;
  try { found = taskPageConditions({ text, facts, address, applied: new Set() }); } catch { return []; }
  const seeds = [];
  for (const match of Array.isArray(found?.unapplied) ? found.unapplied : []) {
    if (typeof match?.facet !== 'string' || typeof match?.option !== 'string') continue;
    if (match.kind === 'option' && !mentionAsked(text, match.option)) continue;
    if (match.kind === 'option') seeds.push({ kind: 'facet', name: match.facet, want: match.option, facet: match.facet, source: 'page' });
    // (NEARESTSORT, 0.10.4: the task's own words for the order ride along, so a page option that names a field and no
    // way, "Distance" for "nearest", is the same intent as the compiled condition, src/final-finish-witness.mjs sortIntent.)
    else if (match.kind === 'sort' && match.unseen !== true) seeds.push({ kind: 'sort', name: 'sort', want: match.option,
      ...(typeof match.words === 'string' && match.words ? { words: match.words } : {}), source: 'page' });
    if (seeds.length >= MAX_SEEDS) break;
  }
  return seeds;
}
