// Pure rule for the REST of a finish value that stands on a part of it (EVIDENCESPAN, 0.10.4, 17 Nov 2026).
//
// A finish value the page does not say as given ("Harriers 118, Moles 97": two rows of one card) stands on the longest
// part of it the page does say ("Harriers 118"). The page's look then found, placed and counted in view that part alone,
// and a view could end with the part's foot on its edge and the rest of the value cut off below it (recorded: the last
// game card of a scoreboard, its second team row out of view, judged "only partially visible"). The rest of the value is
// what this rule says: the value without the part, cut where an answer joins values (the separators the finish's own
// parts are cut at: a dash, a bar or a dot between spaces, brackets, a semicolon, colon or comma before a space). The
// look searches for each beside the part (src/browser-page-overlays.mjs, `also`); what it finds is the same value's
// extent.
//
// The part must stand whole in the value as given (case and spacing folded): no letter or digit beside it. A part that
// does not (a block of the page's own words taken in the value's place), and a part that is the whole value, has no
// rest. At most three pieces, each with a letter-or-digit run of two characters or a digit; a piece is given as the
// value says it, its edge punctuation dropped.
// No DOM, no globals, no clock: plain JSON in, plain JSON out.
const SEPARATOR = /\s+[—–|·-]\s+|\s*[()[\]]\s*|;\s+|:\s+|,\s+/u;
// What an answer adds that no page says beside the part: its own numbering or bullet before a line ("1.", "2)", "•"),
// dropped as the finish's parts drop it (the owner's answerPartsOf).
const NUMBERING = /^\s*(?:\(?\d{1,3}[.)]|[-–•*·])\s+/u;
const WORD = /[\p{L}\p{N}]/u;

export function valueRest(input) {
  if (input === null || typeof input !== 'object' || Array.isArray(input) || typeof input.value !== 'string' || typeof input.part !== 'string'
    || input.value.length > 2_000 || input.part.length > 2_000) return { error: 'bad_input' };
  const read = words => words.normalize('NFKC').replace(/\s+/gu, ' ').trim();
  const value = read(input.value).replace(NUMBERING, ''), part = read(input.part);
  if (part.length === 0) return { rest: [] };
  // (Case folded only where folding keeps every character's place.)
  const folded = value.toLowerCase().length === value.length && part.toLowerCase().length === part.length;
  const hay = folded ? value.toLowerCase() : value, needle = folded ? part.toLowerCase() : part;
  let at = -1;
  for (let from = hay.indexOf(needle); from >= 0; from = hay.indexOf(needle, from + 1)) {
    const end = from + needle.length;
    if ((from === 0 || !WORD.test(hay[from - 1])) && (end === hay.length || !WORD.test(hay[end]))) { at = from; break; }
  }
  if (at < 0) return { rest: [] };
  const rest = [];
  for (const side of [value.slice(0, at), value.slice(at + part.length)]) {
    for (const cut of side.split(SEPARATOR)) {
      const piece = cut.replace(/^[^\p{L}\p{N}]+|[^\p{L}\p{N}]+$/gu, '');
      if (piece.length > 200 || !(/\p{N}/u.test(piece) || /[\p{L}\p{N}]{2}/u.test(piece))) continue;
      if (piece.toLowerCase() === part.toLowerCase() || rest.some(other => other.toLowerCase() === piece.toLowerCase())) continue;
      rest.push(piece);
    }
  }
  return { rest: rest.slice(0, 3) };
}
