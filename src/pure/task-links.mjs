// Closed output-only vocabulary. No stemming or URL matching.
export const TASK_LINKS_V1 = Object.freeze({
  version: 'task-links.v3', promoted: 4, compact: 8,
  stop: Object.freeze(('the and for with from into onto that this these those then than ' +
    'are was were have has had not but you your our its their them they what which where when how ' +
    'please find show open go get read look search tell give list click select navigate visit check').split(' ')),
});
const stop = new Set(TASK_LINKS_V1.stop);
const lexical = text => `${text ?? ''}`.normalize('NFKC').toLowerCase().match(/[\p{L}\p{N}][\p{L}\p{N}\p{M}]*/gu) ?? [];
export function taskLinkWords(text) {
  return typeof text === 'string' ? [...new Set(lexical(text).filter(word => [...word].filter(c => /[\p{L}\p{N}]/u.test(c)).length >= 3 && !stop.has(word)))] : [];
}
export function taskLinksEligible(input = {}) {
  const ordinary = input.compactLinks === true && input.full === undefined && input.linkLimit === undefined;
  const rankedFull = input.navigationRankFull === true && (input.full === undefined || input.full === true)
    && (input.linkLimit === undefined || Number.isSafeInteger(input.linkLimit));
  return (ordinary || rankedFull) && input.query === undefined
    && input.withElements !== true && input.refine !== true && input.integrity !== true;
}
// Candidates already carry document-local identity. Do not collapse equal names
// or addresses across frames, including two frames with the same display name.
export function selectTaskLinks(baseline, candidates, text) {
  const words = new Set(taskLinkWords(text));
  if (!words.size) return baseline;
  const matched = candidates.filter(row => row.visible && row.link.foreground !== true
    && lexical(row.link.phrase).some(word => words.has(word)));
  matched.sort((a, b) => Number(b.link.region === 'main') - Number(a.link.region === 'main'));
  const promoted = matched.slice(0, TASK_LINKS_V1.promoted);
  if (!promoted.length) return baseline;
  const foreground = baseline.filter(row => row.link.foreground === true);
  // The ordinary prefix shares eight slots with foreground entries in main.
  // Its separate overflow allowance remains exactly the baseline membership.
  const slots = Math.max(0, TASK_LINKS_V1.compact - Math.min(foreground.length, TASK_LINKS_V1.compact));
  const ordinary = [], seen = new Set();
  for (const row of [...promoted, ...baseline.filter(row => row.link.foreground !== true)]) {
    if (ordinary.length >= slots) break;
    if (!seen.has(row.id)) { seen.add(row.id); ordinary.push(row); }
  }
  return [...foreground, ...ordinary];
}
