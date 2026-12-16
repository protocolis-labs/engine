// Veto only a local contradiction to an existing owner match. Never try to
// reconstruct a record or require a new matcher to prove an answer correct.
const symbols = new Map([
  ['$', ['usd', 'cad', 'aud', 'nzd', 'hkd', 'sgd']], ['€', ['eur']], ['£', ['gbp']],
  ['¥', ['jpy', 'cny']], ['₹', ['inr']],
]);
const currencyCodes = new Set([...symbols.values()].flat().concat('chf'));
const currency = word => currencyCodes.has(word) || (word !== '¤' && /^\p{Sc}$/u.test(word));
const units = new Map();
for (const group of [
  's sec secs second seconds', 'min mins minute minutes', 'h hr hrs hour hours',
  'day days', 'week weeks wk wks', 'month months', 'year years yr yrs', 'night nights',
  'person people', 'seat seats', 'ticket tickets', 'item items', 'session sessions', 'ride rides',
  'm meter meters metre metres', 'km kilometer kilometers kilometre kilometres', 'mi mile miles',
  'ft foot feet', 'cm', 'mm', 'kg kilogram kilograms', 'g gram grams', 'lb lbs pound pounds',
  'oz', 'l liter liters litre litres', 'ml', 'mph', 'kwh', '°c', '°f', '%',
]) {
  const names = group.split(' ');
  for (const name of names) units.set(name, names[0]);
}

function unit(word) {
  const [, name, power] = word?.match(/^([\p{L}°%]+)([23]?)$/u) ?? [];
  if (units.has(name)) return units.get(name) + power;
}

function clauses(text) {
  return text.normalize('NFKC').toLowerCase().replace(/’/gu, "'")
    .replace(/\b(?:cannot|can't)\b/gu, 'can not').replace(/\bwon't\b/gu, 'will not')
    .replace(/\b(is|are|was|were|do|does|did|could|should|would|must|has|have|had)n't\b/gu, '$1 not')
    .split(/[;|!?\n]+|\.(?=\s|$)/u).map(clause => tokens(clause)).filter(words => words.length);
}

// Keep negation attached to the following word and units attached to their
// own figure. Bare amounts have no implicit currency, unit or denominator.
function tokens(clause) {
  // Start the operand at its attached sign, including before a currency
  // symbol or leading decimal point. A separated dash is still punctuation.
  const matches = [...clause.matchAll(/([+−±-]?)(\.?\d+(?:[.,:]\d+)*|\p{Sc})|°?\p{L}+[23]?|[%/]/gu)];
  const words = matches.map(([token, , operand]) => operand?.startsWith('.') ? `0${operand}` : operand ?? token);
  const result = [];
  let negative = false;
  for (let i = 0; i < words.length; i++) {
    let word = words[i];
    // Attach across whitespace only, including to figures and unit signs.
    // A standalone “No” — or No (...) cannot negate the following clause;
    // bare “No 10” may be an identifier rather than a denial.
    if (/^(?:not|never|no)$/u.test(word) && matches[i + 1] && words[i + 1] !== '/'
      && !(word === 'no' && /^\d/u.test(words[i + 1]))
      && !/^(?:only|just|merely)$/u.test(words[i + 1])
      && /^\s+$/u.test(clause.slice(matches[i].index + word.length, matches[i + 1].index))) {
      negative = !negative;
      continue;
    }
    if (word === 'without') { word = 'with'; negative = !negative; }
    const part = { word, negative };
    const start = i;
    negative = false;
    if (currency(word) && /^\d/u.test(words[i + 1])) {
      part.currency = word;
      part.word = word = words[++i];
    }
    if (/^\d/u.test(word)) {
      // Compare the same operand, whether its sign precedes the symbol or
      // the digits. A different sign alone is not a polarity veto.
      const sign = matches[start][1] || matches[i][1];
      part.word = sign + (/^\d+\.\d+$/u.test(word) ? word.replace(/\.?0+$/u, '') : word);
      if (!part.currency && currency(words[i + 1])) part.currency = words[++i];
      if (unit(words[i + 1])) part.unit = unit(words[++i]);
      if (['/', 'per'].includes(words[i + 1]) && unit(words[i + 2])) {
        part.per = unit(words[i + 2]);
        i += 2;
      }
    }
    result.push(part);
  }
  return result;
}

function conflicts(a, b) {
  if (a.negative !== b.negative) return true;
  if (a.currency && b.currency && a.currency !== b.currency) {
    // A symbol and a code can denote the same currency (e.g. $ and USD).
    if (!symbols.get(a.currency)?.includes(b.currency) && !symbols.get(b.currency)?.includes(a.currency)) return true;
  }
  return (a.unit && b.unit && a.unit !== b.unit) || (a.per && b.per && a.per !== b.per);
}

function contradicted(claim, page) {
  let conflict = false;
  for (const clause of page) {
    for (let i = 0; i <= clause.length - claim.length; i++) {
      if (!claim.every((part, j) => part.word === clause[i + j].word)) continue;
      if (!claim.some((part, j) => conflicts(part, clause[i + j]))) return false;
      conflict = true;
    }
  }
  return conflict;
}

export function finishLineAgrees(value, line) {
  if (!line || typeof line !== 'string' || typeof value !== 'string') return true;
  const page = clauses(line);
  return !clauses(value).some(claim => contradicted(claim, page));
}
