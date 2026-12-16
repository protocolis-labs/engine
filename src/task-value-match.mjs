// Self-contained for serialization into isolated DOM readers. Offsets refer to
// normalized page text, preserving the displayed span for answer references.
// Like answer-number matching below, a suffix cannot steal the currency of
// the following amount: "Product 0 $30" contains $30, never 0 $.
// Keep this gate fix within the reader's existing amount/locale vocabulary.
export const TASK_PRICE_PATTERN = '(?:(?:US\\$|USD|EUR|GBP|CAD|AUD|[$€£¥₹₩])\\s?\\d[\\d,]*(?:\\.\\d{1,2})?(?!\\d)|\\d[\\d,]*(?:\\.\\d{1,2})?\\s?(?:USD|EUR|GBP|CAD|AUD|[$€£¥₹₩])(?![a-z]|\\s*[+\\-−]?\\s*\\d))';

// A bare title/review integer is not a price. This shared scalar parser is
// embedded in the page reader and also used by the host look adapter.
export const taskPriceNumber = new Function(`return function taskPriceNumber(value) {
  if (typeof value !== 'string') return null;
  const text = value.normalize('NFKC').trim();
  if (!new RegExp(${JSON.stringify(`^(?:${TASK_PRICE_PATTERN})$`)}, 'iu').test(text)) return null;
  const number = Number(text.replace(/US\\$|USD|EUR|GBP|CAD|AUD|[$€£¥₹₩,\\s]/giu, ''));
  return Number.isFinite(number) ? number : null;
}`)();

export function taskValueOffsets(line, wanted) {
  const norm = value => String(value ?? '').normalize('NFKC').replace(/\s+/gu, ' ').trim().toLowerCase();
  const text = norm(line);
  wanted = norm(wanted);
  if (!wanted) return [];
  // Only unambiguous decimal forms: comma/space groups must contain exactly
  // three digits. Decimal commas and scientific notation are not inferred.
  const source = '[+\\-−]?\\s*(?:[$€£¥]|(?:usd|eur|gbp|jpy)\\b)?\\s*[+\\-−]?\\s*(?:\\d{1,3}(?:[, ]\\d{3})+|\\d+)(?:\\.\\d+)?(?:\\s*(?:[$€£¥]|usd|eur|gbp|jpy)(?!\\s*[+\\-−]?\\s*\\d))?';
  const whole = new RegExp(`^(?:${source})$`, 'u');
  const canonical = value => {
    const compact = value.replace(/\b(?:usd|eur|gbp|jpy)\b/gu, code => ({ usd: '$', eur: '€', gbp: '£', jpy: '¥' })[code]).replace(/[\s,]/gu, '').replace(/−/gu, '-');
    const currencies = [...compact.matchAll(/[$€£¥]/gu)].map(match => match[0]);
    if (new Set(currencies).size > 1) return null;
    const currency = currencies[0] ?? null;
    const amount = compact.replace(/[$€£¥]/gu, '');
    if (!/^[+-]?\d+(?:\.\d+)?$/u.test(amount)) return null;
    const negative = amount.startsWith('-');
    let [integer, fraction = ''] = amount.replace(/^[+-]/u, '').split('.');
    integer = integer.replace(/^0+(?=\d)/u, '');
    fraction = fraction.replace(/0+$/u, '');
    return { currency, amount: `${negative && (integer !== '0' || fraction) ? '-' : ''}${integer}${fraction ? '.' + fraction : ''}` };
  };
  const target = whole.test(wanted) ? canonical(wanted) : null;
  const found = [];
  if (target) {
    for (const match of text.matchAll(new RegExp(source, 'gu'))) {
      const leading = match[0].length - match[0].trimStart().length;
      const offset = match.index + leading;
      const token = match[0].trim();
      const end = offset + token.length;
      // Do not recover a partial amount out of malformed numbers, identifiers,
      // signed values, or an unsupported currency-bearing expression.
      if (/[\p{L}\p{N}.,$€£¥_\/]/u.test(text[offset - 1] ?? '')
        || /[\p{L}\p{N}_%]/u.test(text[end] ?? '')
        || /^(?:[.,\/]\d|\s+(?:thousand|million|billion|trillion)\b)/u.test(text.slice(end))
        || /(?:\d[.,]|[-−+]\s*)$/u.test(text.slice(0, offset))) continue;
      const value = canonical(token);
      // A currency-bearing answer needs that currency on the same occurrence;
      // an equal review count, phone fragment or rating is not a price.
      if (!value || value.amount !== target.amount || (target.currency && value.currency !== target.currency)) continue;
      found.push({ offset, length: token.length });
      if (found.length >= 21) break;
    }
    return found;
  }
  for (let at = text.indexOf(wanted); at >= 0; at = text.indexOf(wanted, at + 1)) {
    const end = at + wanted.length;
    if ((at === 0 || !/[\p{L}\p{N}]/u.test(text[at - 1]))
      && (end === text.length || !/[\p{L}\p{N}]/u.test(text[end]))
      && !(/^\d/u.test(wanted) && /(?:\d[.,]|[-−]\s*)$/u.test(text.slice(0, at)))
      && !(/\d$/u.test(wanted) && /^[.,]\d/u.test(text.slice(end)))) {
      found.push({ offset: at, length: wanted.length });
      if (found.length >= 21) break;
    }
  }
  return found;
}

// Embed the helper so this function remains independently serializable.
export const containsTaskValue = new Function(`return function containsTaskValue(line, wanted) { return (${taskValueOffsets})(line, wanted).length > 0; }`)();
