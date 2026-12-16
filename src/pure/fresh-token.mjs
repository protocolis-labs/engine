// A newly drawn value holder must name the complete typed token.
export function freshToken(input = {}) {
  if (input.op !== 'contains' || typeof input.value !== 'string' || Array.from(input.value).length < 3
    || typeof input.text !== 'string') return { matches: false };
  const boundary = character => character === undefined || /[\s<>()[\],;:"']/u.test(character);
  let from = 0;
  while (from <= input.text.length - input.value.length) {
    const at = input.text.indexOf(input.value, from);
    if (at < 0) break;
    if (boundary(input.text[at - 1]) && boundary(input.text[at + input.value.length])) return { matches: true };
    from = at + 1;
  }
  return { matches: false };
}
