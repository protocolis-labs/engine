// Whether a list row's words say a phrase (FC-0292, spec: src/list-row-words.spec.md, vectors:
// tests/vectors/listrows32-row-words.vectors.json). Pure: two normalised strings in, a boolean out. It imports nothing
// and uses no name from outside itself, because its source also runs in the page.
export function listRowSays(text, phrase) {
  if (phrase.length === 0) return false;
  const opens = /^[\p{L}\p{M}\p{N}_]/u.test(phrase), closes = /[\p{L}\p{M}\p{N}_]$/u.test(phrase);
  const named = phrase.split(/[^\p{L}\p{M}\p{N}_'\u2019]+/u);
  for (let at = text.indexOf(phrase); at >= 0; at = text.indexOf(phrase, at + 1)) {
    const before = text.slice(0, at);
    if (opens && /[\p{L}\p{M}\p{N}_]$/u.test(before)) continue;
    if (closes && /^[\p{L}\p{M}\p{N}_]/u.test(text.slice(at + phrase.length))) continue;
    // A negation right before the words turns them around. "no" beside a number is part of a name or a number.
    const negation = /(?:^|[^\p{L}\p{M}\p{N}_'\u2019])(not|no|never|without|don['\u2019]t) $/u.exec(before)?.[1];
    if (negation && !named.includes(negation) && !(negation === 'no' && (/\p{N} no $/u.test(before) || /^\p{N}/u.test(phrase)))) continue;
    return true;
  }
  return false;
}
