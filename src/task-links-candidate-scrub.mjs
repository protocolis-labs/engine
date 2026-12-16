import { canonicalJson } from './canonical-json.mjs';
// Call immediately before any lexical matching. Keep the entire row verbatim
// or drop it; a masked spelling never becomes a second matching candidate.
export function scrubTaskLinkCandidates(rows, scrub) {
  return rows.filter(row => canonicalJson(scrub(row)) === canonicalJson(row));
}
