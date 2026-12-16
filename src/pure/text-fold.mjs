// One spelling fold, used only at a caller's name-comparison decision.
export function foldPunctuation(input = {}) {
  const fold = value => `${value ?? ''}`.replace(/\u2033/gu, '"').normalize('NFKC')
    .replace(/[\u2018\u2019\u201a\u201b\u2032\u02bc]/gu, "'")
    .replace(/[\u201c\u201d\u201e\u201f\u2033]/gu, '"')
    .replace(/[\u2010-\u2015\u2212]/gu, '-')
    .replace(/\u2026/gu, '...').replace(/[\u00a0\u2007\u202f\u2009]/gu, ' ');
  if (input.op === 'fold') return { text: fold(input.text) };
  if (input.op === 'matches') {
    const normalize = text => fold(text).replace(/\s+/gu, ' ').trim().toLowerCase();
    const wanted = normalize(input.phrase);
    return { indices: wanted ? (input.names ?? []).flatMap((name, index) => normalize(name) === wanted ? [index] : []) : [] };
  }
  return {};
}
