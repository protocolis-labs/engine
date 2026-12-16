// FC-0083: infer one column reference from independently identified shown rows.
// Plain JSON, deterministic work bounds, no DOM, I/O, clocks, or retained state.
// See column-alias.spec.md and tests/vectors/column-alias.vectors.json.
const LIMIT = { arrays: 4, tables: 4, records: 128, rows: 50, retainedRows: 100, columns: 48, fields: 64, text: 512, name: 100, phrase: 400, steps: 100000 };
const object = value => value !== null && typeof value === 'object' && !Array.isArray(value);
const text = value => value.replace(/\s+/gu, ' ').trim();
const tokens = value => [...value.matchAll(/[\p{L}\p{N}]+/gu)].map(match => ({ word: match[0].normalize('NFKC').toLowerCase(), start: match.index, end: match.index + match[0].length }));
const nameKey = value => tokens(value).map(token => token.word).join(' ');
// Match PRIVATE_COLUMN's letter boundaries: a numeric suffix (PIN2) does
// not turn a secret name into an eligible displayed name or source field.
const privateName = value => /(?:^|[^\p{L}])(?:password|passwd|passphrase|pwd|pin|secret|token|key|api ?key|credential|credentials|bearer|authorization|cvv|cvc|card (?:number|no)|account (?:number|no)|routing|ssn)(?:[^\p{L}]|$)/u.test(nameKey(value.replace(/([a-z])([A-Z])/gu, '$1 $2')));
const ordinalName = value => /^(?:#|no\.?|row|row number|row no|index|ordinal|sequence|serial number|rank|position)$/iu.test(text(value));
const safeText = value => typeof value === 'string' && value.length > 0 && value.length <= LIMIT.text
  && text(value).length > 0 && !/(?:\.{3}|…|≈|[•●∙·◦‣⁃▪■□⬤█▓▒░*＊✱✲✳✴]|x{3}|x{2}[0-9]|[-_]{3}|\b(?:redacted|masked|hidden|withheld|suppressed|confidential)\b)/iu.test(value);
const availableText = value => safeText(value) && !/^(?:[—–-]|n\/a|na|null|loading|tbd|pending)$/iu.test(text(value));
const cleanCell = cell => object(cell) && cell.complete === true && cell.rounded !== true && cell.masked !== true && cell.truncated !== true
  && cell.placeholder !== true && cell.skeleton !== true && availableText(cell.text);
const booleanWord = value => /^(?:true|false|yes|no|on|off|enabled|disabled)$/iu.test(text(String(value)));

// Decimal equivalence does not discard leading zeroes, signs, symbols or locale.
// Trailing fractional zeroes are lossless; exponents and unsafe integer numbers abstain.
function decimal(value) {
  if (typeof value === 'number' && (!Number.isFinite(value) || (Number.isInteger(value) && !Number.isSafeInteger(value)))) return null;
  const raw = typeof value === 'number' ? String(value) : typeof value === 'string' ? text(value) : '';
  if (raw.length > 40 || !/^-?(?:0|[1-9][0-9]*)(?:\.[0-9]+)?$/u.test(raw)) return null;
  const [whole, fraction = ''] = raw.split('.');
  const tail = fraction.replace(/0+$/u, '');
  const result = tail ? `${whole}.${tail}` : whole;
  return result === '-0' ? '0' : result;
}

// R3a: the decimal digits, not a floating-point conversion, establish equality.
// A mark is retained so different currencies in one column cannot agree by accident.
const ISO_CURRENCIES = new Set(('AED AFN ALL AMD ANG AOA ARS AUD AWG AZN BAM BBD BDT BGN BHD BIF BMD BND BOB BRL BSD BTN BWP BYN BZD CAD CDF CHF CLP CNY COP CRC CUP CVE CZK DJF DKK DOP DZD EGP ERN ETB EUR FJD FKP GBP GEL GHS GIP GMD GNF GTQ GYD HKD HNL HTG HUF IDR ILS INR IQD IRR ISK JMD JOD JPY KES KGS KHR KMF KPW KRW KWD KYD KZT LAK LBP LKR LRD LSL LYD MAD MDL MGA MKD MMK MNT MOP MRU MUR MVR MWK MXN MYR MZN NAD NGN NIO NOK NPR NZD OMR PAB PEN PGK PHP PKR PLN PYG QAR RON RSD RUB RWF SAR SBD SCR SDG SEK SGD SHP SLE SOS SRD SSP STN SVC SYP SZL THB TJS TMT TND TOP TRY TTD TWD TZS UAH UGX USD UYU UZS VED VES VND VUV WST XAF XCD XOF XPF YER ZAR ZMW ZWG').split(' '));
export function columnAliasCurrency(value) {
  if (typeof value !== 'string' || value.length > LIMIT.text) return null;
  const raw = text(value);
  const prefix = raw.match(/^([$€£¥]|[A-Z]{3})\s*(.+)$/u);
  const suffix = prefix ? null : raw.match(/^(.+?)\s*([$€£¥]|[A-Z]{3})$/u);
  const match = prefix ?? (suffix ? [suffix[0], suffix[2], suffix[1]] : null);
  if (!match || (match[1].length === 3 && !ISO_CURRENCIES.has(match[1]))) return null;
  if (!/^-?(?:0|[1-9][0-9]*|[1-9][0-9]{0,2}(?:,[0-9]{3})+)(?:\.[0-9]+)?$/u.test(match[2])) return null;
  const amount = decimal(match[2].replace(/,/gu, ''));
  return amount === null ? null : { amount, mark: match[1] };
}

// Explicit metadata, when supplied, still must agree. It also admits the
// previously supported explicitly named decimal-comma locales.
function metadataMatch(field, column) {
  return object(field) && typeof field.unit === 'string' && field.unit.length > 0 && field.unit === column.unit
    && field.scale !== undefined && field.scale === column.scale && (typeof field.scale === 'number' || typeof field.scale === 'string')
    && decimal(field.scale) !== null && Number(field.scale) > 0
    && typeof field.locale === 'string' && field.locale === column.locale && ['en-US', 'en-GB', 'de-DE', 'fr-FR'].includes(field.locale);
}

function displayedDecimal(value, meta) {
  let raw = text(value);
  const signs = { USD: ['USD', '$'], EUR: ['EUR', '€'], GBP: ['GBP', '£'], CAD: ['CAD', 'CA$', 'C$'], AUD: ['AUD', 'A$'] };
  const marks = signs[meta.unit];
  if (!marks) return null;
  let found = false;
  for (const mark of marks) {
    if (raw.startsWith(mark)) { raw = raw.slice(mark.length).trim(); found = true; break; }
    if (raw.endsWith(mark)) { raw = raw.slice(0, -mark.length).trim(); found = true; break; }
  }
  if (!found && /[^0-9.,\s-]/u.test(raw)) return null;
  if (meta.locale === 'en-US' || meta.locale === 'en-GB') {
    if (!/^-?(?:0|[1-9][0-9]*|[1-9][0-9]{0,2}(?:,[0-9]{3})+)(?:\.[0-9]+)?$/u.test(raw)) return null;
    return decimal(raw.replace(/,/gu, ''));
  }
  if (meta.locale === 'de-DE') {
    if (!/^-?(?:0|[1-9][0-9]*|[1-9][0-9]{0,2}(?:\.[0-9]{3})+)(?:,[0-9]+)?$/u.test(raw)) return null;
    return decimal(raw.replace(/\./gu, '').replace(',', '.'));
  }
  if (!/^-?(?:0|[1-9][0-9]*|[1-9][0-9]{0,2}(?: [0-9]{3})+)(?:,[0-9]+)?$/u.test(raw)) return null;
  return decimal(raw.replace(/ /gu, '').replace(',', '.'));
}

// This key restricts informative distinctness only: pair equality remains exact.
// Currency notation alone cannot prove variation, including grouped ISO amounts.
function exactTextKey(value) {
  const raw = text(value);
  const currency = columnAliasCurrency(raw);
  if (currency) return `number:${currency.amount}`;
  const mark = '(?:\\p{Sc}|USD|EUR|GBP|CAD|AUD|CA\\$|C\\$|A\\$)';
  const prefix = raw.match(new RegExp(`^(${mark})\\s*(.+)$`, 'u'));
  const suffix = raw.match(new RegExp(`^(.+?)\\s*(${mark}|%)$`, 'u'));
  if (!prefix && !suffix) return /[\p{Sc}%]/u.test(raw) ? null : `text:${raw}`;
  const amount = decimal(prefix ? prefix[2] : suffix[1]);
  // Changing a mark or adding one cannot create a second informative amount.
  // Collapsing these keys is conservative; it never equates unequal row pairs.
  return amount === null ? null : `number:${amount}`;
}

// Normalize each retained scalar / displayed cell once. Matching and identity
// indexes below reuse these facts; they never reparse a field x column x row grid.
function scalar(value) {
  if ((typeof value !== 'number' && typeof value !== 'string') || booleanWord(value)
    || (typeof value === 'string' && (value.length >= 200 || !availableText(value)))) return null;
  const raw = typeof value === 'string' ? text(value) : null;
  const number = decimal(value);
  return { raw, number, numeric: typeof value === 'number', informative: raw === null ? null : exactTextKey(raw) };
}
function cellValue(cell, column) {
  if (!cleanCell(cell) || booleanWord(cell.text)) return null;
  return { raw: text(cell.text), number: decimal(cell.text), currency: columnAliasCurrency(cell.text),
    explicit: column.unit !== undefined && metadataMatch(column, column) ? displayedDecimal(cell.text, column) : null };
}
function equalValue(value, cell, field, column) {
  if (!value || !cell) return null;
  const metadata = field?.unit !== undefined || column.unit !== undefined;
  if (metadata && !metadataMatch(field, column)) return null;
  if (value.raw !== null && value.raw === cell.raw) {
    const amount = value.number ?? (metadata ? cell.explicit : null);
    return amount === null ? value.informative : `number:${amount}`;
  }
  if (value.number !== null && value.number === cell.number) return `number:${value.number}`;
  if (value.number !== null && (metadata ? value.number === cell.explicit
    : value.numeric && value.number === cell.currency?.amount)) return `number:${value.number}`;
  return null;
}

// Classification is separate from R3/R3a equality: no amount is converted.
// Strip at most one recognized currency, scale and percent decoration. A
// complete number must remain; number-led product/category text stays TEXT.
function quantityDomain(value) {
  let raw = text(value), currency = null, scale = null, percent = false, signed = false;
  // Four decorations at most (including a sign OR negative parentheses).
  // Each successful pass consumes one; duplicates and residual text fail closed.
  for (let pass = 0; pass < 5; pass += 1) {
    const prefix = raw.match(/^(CA\$|C\$|A\$|\p{Sc}|[A-Z]{3})\s*/u);
    const suffix = raw.match(/\s*(CA\$|C\$|A\$|\p{Sc}|[A-Z]{3})$/u);
    const mark = prefix ?? suffix;
    if (mark && (mark[1].length !== 3 || !/^[A-Z]{3}$/u.test(mark[1]) || ISO_CURRENCIES.has(mark[1]))) {
      if (currency !== null) return null;
      currency = mark[1];
      raw = (prefix ? raw.slice(prefix[0].length) : raw.slice(0, -suffix[0].length)).trim();
      continue;
    }
    // R3b: localized scale words are quantities, never unit conversions.
    const magnitude = raw.match(/\s*(mil millones|thousand|tausend|millionen|millions|million|milliarden|milliarde|milliards|milliard|millones|millón|billion|tsd|mio|mrd|mds|md|mil|mm|bn|mn|[KMB])\.?$/iu);
    if (magnitude) {
      if (scale !== null) return null;
      scale = magnitude[1].toLowerCase(); raw = raw.slice(0, -magnitude[0].length).trim();
      continue;
    }
    if (raw.endsWith('%')) {
      if (percent) return null;
      percent = true; raw = raw.slice(0, -1).trim();
      continue;
    }
    if (raw.startsWith('(') && raw.endsWith(')')) {
      if (signed) return null;
      signed = true; raw = raw.slice(1, -1).trim();
      continue;
    }
    if (/^[+-]/u.test(raw)) {
      if (signed) return null;
      signed = true; raw = raw.slice(1);
      continue;
    }
    break;
  }
  // Recognize R3a's decimal-comma/grouped forms without interpreting an amount.
  const number = /^(?:(?:[0-9]+|[0-9]{1,3}(?:,[0-9]{3})+)(?:\.[0-9]*)?|\.[0-9]+)$/u.test(raw)
    || /^(?:[0-9]+|[0-9]{1,3}(?:\.[0-9]{3})+|[0-9]{1,3}(?: [0-9]{3})+)(?:,[0-9]+)?$/u.test(raw);
  return number ? { currency, scale, percent } : null;
}

// true = equal, false = comparable and different, null = unavailable or
// incomparable. Only quantity pairs can require unsupported unit conversion;
// any pair containing TEXT uses R3 exact equality after layout whitespace.
function compareRetainedValue(value, cell, field, column, marks) {
  if (!value || !cell) return null;
  const metadata = field?.unit !== undefined || column.unit !== undefined;
  if (metadata && !metadataMatch(field, column)) return null;
  if (value.raw === null && value.number === null) return null;
  const source = quantityDomain(value.raw ?? value.number), shown = quantityDomain(cell.raw);
  if (source && shown && cell.currency && marks.size > 0 && !marks.has(cell.currency.mark)) return null;
  if (equalValue(value, cell, field, column) !== null || (value.raw !== null && value.raw === cell.raw)) return true;
  if (!source || !shown) return false;
  if (value.number !== null && (cell.number !== null
    || (metadata ? cell.explicit !== null : value.numeric && cell.currency !== null))) return false;
  if (source.currency === shown.currency && source.scale === shown.scale && source.percent === shown.percent) return false;
  return null;
}

// After inference, retained rows can disprove the selected binding. Build exact
// R3/R3a identity indexes once, then intersect fixed-size (at most 128-bit) masks:
// O(records * identity columns + retained rows * identity columns), never a
// retained-row x record scan. Both dimensions have their existing hard caps.
function confirmsRetainedRows(table, wanted, profile, identities, records, spend, state) {
  if (table.retainedRows === undefined) return true; // All supplied rows were evidence.
  const independent = identities.filter(part => part.name !== wanted.name && part.index !== profile.index);
  if (!spend(identities.length + records.length)) return false;
  const byBit = new Map(records.map((_, index) => [1n << BigInt(index), index]));
  const all = (1n << BigInt(records.length)) - 1n;
  const indexes = [];
  for (const { key, profile: identity } of independent) {
    const raw = new Map(), number = new Map(), currency = new Map();
    const metadata = key.meta?.unit !== undefined || identity.column.unit !== undefined;
    const allowed = !metadata || metadataMatch(key.meta, identity.column);
    const add = (map, tag, bit) => { if (tag !== null) map.set(tag, (map.get(tag) ?? 0n) | bit); };
    for (let record = 0; record < key.values.length; record += 1) {
      if (!spend()) return false;
      const value = key.values[record], bit = 1n << BigInt(record);
      if (!allowed || !value) continue;
      // Exact text can carry notation that has no informative/equality key.
      // Ask the shared equality rule before indexing that literal spelling.
      if (value.raw !== null && equalValue(value,
        cellValue({ text: value.raw, complete: true }, identity.column), key.meta, identity.column) !== null) add(raw, value.raw, bit);
      add(number, value.number, bit);
      if (value.numeric) add(currency, value.number, bit);
    }
    indexes.push({ identity, raw, number, currency, metadata });
  }
  const marks = new Set(profile.cells.flatMap(cell => cell?.currency ? [cell.currency.mark] : []));
  if (!spend(profile.cells.length)) return false;
  for (const row of table.retainedRows) {
    if (!spend()) return false;
    let matches = all;
    for (const { identity, raw, number, currency, metadata } of indexes) {
      if (!spend()) return false;
      const cell = cellValue(row.cells[identity.index], identity.column);
      if (!cell) { matches = 0n; break; }
      matches &= (raw.get(cell.raw) ?? 0n) | (number.get(cell.number) ?? 0n)
        | (metadata ? number.get(cell.explicit) ?? 0n : currency.get(cell.currency?.amount) ?? 0n);
      if (matches === 0n) break;
    }
    // No unique independent identity, missing source value, or incomplete
    // display is not a contradiction. Never use the candidate itself to pair.
    const record = byBit.get(matches);
    const shown = row.cells[profile.index];
    if (record === undefined || !cleanCell(shown) || !Object.hasOwn(records[record], wanted.field)
      || records[record][wanted.field] == null) continue;
    if (!spend()) return false;
    const cell = cellValue(shown, profile.column);
    if (compareRetainedValue(wanted.values[record], cell, wanted.meta, profile.column, marks) === false) {
      state.code = 'contradicted';
      return false;
    }
  }
  return true;
}

function referenceSpan(phrase, fields, operation) {
  const words = tokens(phrase);
  const spans = [];
  for (const field of fields) {
    const parts = tokens(field).map(token => token.word);
    if (parts.length === 0 || parts.length > 8) continue;
    for (let at = 0; at + parts.length <= words.length; at += 1) {
      if (!parts.every((part, offset) => words[at + offset].word === part)) continue;
      const span = { field, start: words[at].start, end: words[at + parts.length - 1].end, at, count: parts.length };
      if (!spans.some(held => held.start === span.start && held.end === span.end && nameKey(held.field) === nameKey(field))) spans.push(span);
    }
  }
  // Multiple and overlapping field names are not resolved by longest-match or cascading.
  if (spans.length !== 1) return null;
  const span = spans[0];
  const before = words.slice(0, span.at).map(token => token.word).join(' ');
  const after = words.slice(span.at + span.count).map(token => token.word).join(' ');
  const directionWords = words.filter(token => /^(?:ascending|descending|asc|desc)$/u.test(token.word));
  if (directionWords.length > 1) return null;
  let direction = directionWords.length ? (/^(?:ascending|asc)$/u.test(directionWords[0].word) ? 'asc' : 'desc') : null;
  const prefix = /^(?:(?:the )?column|sort(?: table)? by(?: (?:ascending|descending|asc|desc))?|sort(?: table)? (?:ascending|descending|asc|desc) by)?$/u;
  const checkPrefix = /^(?:check|select|show)(?: (?:the )?column)?$/u;
  const suffix = /^(?:(?:column)?(?: ?(?:ascending|descending|asc|desc))?|(?:ascending|descending|asc|desc) column)$/u;
  if ((!prefix.test(before) && !(operation === 'check' && checkPrefix.test(before))) || !suffix.test(after)) return null;
  if (operation === 'sort') {
    const lead = phrase.slice(0, span.start);
    const reverse = lead.trim() === '-' && lead.endsWith('-');
    if (reverse) {
      if (directionWords.length || phrase.slice(span.end).trim()) return null;
      direction = 'desc';
    } else if (lead.includes('-')) return null;
    if (direction === null) return null;
  }
  return { ...span, ...(direction ? { direction } : {}) };
}

function inferColumnAlias(input, state) {
  if (!object(input) || !['clickPhrase', 'check', 'sort'].includes(input.operation) || typeof input.phrase !== 'string'
      || input.phrase.length === 0 || input.phrase.length > LIMIT.phrase || !Array.isArray(input.arrays) || !Array.isArray(input.tables)
      || input.arrays.length === 0 || input.arrays.length > LIMIT.arrays || input.tables.length === 0 || input.tables.length > LIMIT.tables) return null;
  let spare = input.budgetSteps === undefined ? LIMIT.steps : input.budgetSteps;
  if (!Number.isSafeInteger(spare) || spare <= 0) return null;
  spare = Math.min(spare, LIMIT.steps);
  const spend = (amount = 1) => { spare -= amount; if (spare < 0) state.code = 'bounds'; return spare >= 0; };
  const fields = new Set();
  for (const array of input.arrays) {
    if (!spend() || !object(array) || array.cut === true || array.complete === false || !Array.isArray(array.records)
        || array.records.length < 2 || array.records.length > LIMIT.records) return null;
    for (const record of array.records) {
      if (!spend() || !object(record)) return null;
      let count = 0;
      for (const field in record) {
        if (!Object.hasOwn(record, field)) continue;
        count += 1;
        if (!spend()) return null;
        if (count > LIMIT.fields || field.length > LIMIT.name) { state.code = 'bounds'; return null; }
        if (field.length === 0) return null;
        if (!privateName(field) && array.fields?.[field]?.private !== true) fields.add(field);
      }
    }
  }
  if (!spend(fields.size * Math.max(1, input.phrase.length))) return null;
  const span = referenceSpan(input.phrase, [...fields], input.operation);
  if (!span) return null;
  const candidates = [], confirmations = new Map();
  let relevantBindings = 0;
  for (let tableIndex = 0; tableIndex < input.tables.length; tableIndex += 1) {
    const table = input.tables[tableIndex];
    if (!spend() || !object(table) || table.complete !== true || table.current !== true || table.stale === true
        || typeof table.id !== 'string' || !table.id || table.id.length > LIMIT.name || typeof table.document !== 'string' || !table.document || table.document.length > LIMIT.text
        || typeof table.frame !== 'string' || !table.frame || table.frame.length > LIMIT.text || !Array.isArray(table.columns) || table.columns.length < 2 || table.columns.length > LIMIT.columns
        || !Array.isArray(table.rows) || table.rows.length < 2 || table.rows.length > LIMIT.rows) return null;
    if (!table.columns.every(column => object(column) && typeof column.name === 'string' && column.name.length > 0 && column.name.length <= LIMIT.name)
        || !table.rows.every(row => object(row) && Array.isArray(row.cells) && row.cells.length === table.columns.length)) return null;
    if (table.retainedRows !== undefined) {
      if (!Array.isArray(table.retainedRows) || table.retainedRows.length < table.rows.length
        || table.retainedRows.length > LIMIT.retainedRows || !spend(table.retainedRows.length)) return null;
      if (!table.retainedRows.every(row => object(row) && Array.isArray(row.cells) && row.cells.length === table.columns.length)) return null;
    }
    // A single column pass builds normalized cells and the lookup keys used by
    // every identity join and uniqueness check. No data field is a row identity
    // for its own proposed alias.
    const profiles = [];
    for (let index = 0; index < table.columns.length; index += 1) {
      if (!spend(table.rows.length)) return null;
      const column = table.columns[index];
      const cells = table.rows.map(row => cellValue(row.cells[index], column));
      const values = cells.map(cell => cell?.number ?? null);
      const ordinal = values.every(value => value !== null) && new Set(values).size === table.rows.length
        && values.every(value => Number.isSafeInteger(Number(value)) && Number(value) >= 0)
        && Math.max(...values.map(Number)) - Math.min(...values.map(Number)) === table.rows.length - 1;
      const marks = new Set(cells.flatMap(cell => cell?.currency ? [cell.currency.mark] : []));
      profiles.push({ cells, column, index, name: nameKey(column.name), eligible: !ordinal && marks.size <= 1
        && column.synthetic !== true && column.private !== true && !ordinalName(column.name) && !privateName(column.name) && safeText(column.name) });
    }
    for (const array of input.arrays) {
      const keys = [...new Set(array.records.flatMap(record => Object.keys(record)))];
      if (keys.length > LIMIT.fields) { state.code = 'bounds'; return null; }
      if (!spend(keys.length * array.records.length)) return null;
      const keyed = keys.map(field => ({ field, name: nameKey(field), meta: array.fields?.[field],
        eligible: !privateName(field) && array.fields?.[field]?.private !== true,
        values: array.records.map(record => Object.hasOwn(record, field) ? scalar(record[field]) : null) }));
      const requested = keyed.filter(key => key.eligible && key.name === nameKey(span.field));
      if (requested.length !== 1) continue;
      const wanted = requested[0];
      const identities = [];
      for (const profile of profiles) {
        if (!profile.eligible) continue;
        if (!spend(keyed.length)) return null;
        const named = keyed.filter(key => key.eligible && key.name === profile.name);
        if (named.length !== 1) continue;
        const key = named[0], index = new Map();
        // Record index, not a row-by-record scan. Exact strings and decimal
        // keys are only candidates; equalValue retains the full evidence bars.
        key.values.forEach((value, record) => {
          if (!value) return;
          for (const tag of [value.raw === null ? null : `t:${value.raw}`, value.number === null ? null : `n:${value.number}`]) {
            if (tag === null) continue;
            if (!index.has(tag)) index.set(tag, []);
            index.get(tag).push(record);
          }
        });
        if (!spend(key.values.length + profile.cells.length)) return null;
        const matches = [];
        for (const cell of profile.cells) {
          if (!cell) { matches.push(new Set()); continue; }
          const tags = [`t:${cell.raw}`, ...[cell.number, cell.explicit, cell.currency?.amount].filter(value => value != null).map(value => `n:${value}`)];
          const records = new Set(tags.flatMap(tag => index.get(tag) ?? []));
          if (!spend(records.size)) return null;
          matches.push(new Set([...records].filter(record => equalValue(key.values[record], cell, key.meta, profile.column) !== null)));
        }
        identities.push({ index: profile.index, name: key.name, matches, key, profile });
      }
      let requestedBound = false, requestedMappings = 0;
      const localCandidates = [], pairings = new Map(), supported = [];
      // Index all named identities once. A pair can omit the proposed field's
      // named columns and the candidate column, but must agree with every other
      // identity. Support counts make those exclusion joins independent of the
      // number of fields x columns x rows.
      for (let row = 0; row < table.rows.length; row += 1) {
        const records = new Map();
        for (const part of identities) {
          if (!spend(part.matches[row].size + 1)) return null;
          for (const record of part.matches[row]) {
            if (!records.has(record)) records.set(record, new Set());
            records.get(record).add(part.index);
          }
        }
        supported.push(records);
      }
      const pairsFor = (fieldName, columnIndex) => {
        const excluded = identities.filter(part => part.name === fieldName || part.index === columnIndex).map(part => part.index);
        if (!spend(identities.length)) return null;
        if (identities.length === excluded.length) return null;
        const pairingKey = excluded.join(',');
        if (pairings.has(pairingKey)) return pairings.get(pairingKey);
        const pairs = [], used = new Set();
        for (const row of supported) {
          if (!spend(row.size * (excluded.length + 1))) return null;
          const matches = [...row].filter(([, support]) => support.size
            + excluded.filter(index => !support.has(index)).length === identities.length).map(([record]) => record);
          if (matches.length !== 1 || used.has(matches[0])) break;
          used.add(matches[0]); pairs.push(matches[0]);
        }
        const result = pairs.length === table.rows.length ? pairs : null;
        pairings.set(pairingKey, result);
        return result;
      };
      for (const profile of profiles) {
        if (!profile.eligible) continue;
        const pairs = pairsFor(wanted.name, profile.index);
        if (spare < 0) return null;
        if (!pairs || pairs.some(record => !Object.hasOwn(array.records[record], wanted.field))) continue;
        requestedBound = true;
        const agrees = (key, candidate, paired = pairs) => {
          if (!paired || !spend(paired.length)) return false;
          const values = paired.map((record, row) => equalValue(key.values[record], candidate.cells[row], key.meta, candidate.column));
          return values.every(value => value !== null) && new Set(values).size >= 2
            && !values.every(value => /^(?:number|text):[01]$/u.test(value));
        };
        if (!agrees(wanted, profile)) continue;
        requestedMappings += 1;
        // Uniqueness is checked on the same independent pairs, even when a
        // rival's named identity would otherwise hide its conflicting values.
        if (profiles.some(other => other !== profile && other.eligible && agrees(wanted, other))
          || keyed.some(other => other !== wanted && other.eligible
            && (agrees(other, profile) || agrees(other, profile, pairsFor(other.name, profile.index))))) continue;
        if (spare < 0) return null;
        if (profile.name === wanted.name) continue;
        const binding = { alias: { said: input.phrase.slice(span.start, span.end), column: text(profile.column.name), inferred: 'matching shown rows' },
          phrase: input.phrase.slice(0, span.start) + text(profile.column.name) + input.phrase.slice(span.end),
          tableId: table.id, tableIndex, document: table.document, frame: table.frame, columnIndex: profile.index,
          ...(span.direction ? { direction: span.direction } : {}) };
        localCandidates.push(binding);
        confirmations.set(binding, () => confirmsRetainedRows(table, wanted, profile, identities, array.records, spend, state));
      }
      if (spare < 0) return null;
      if (requestedMappings === 1) candidates.push(...localCandidates);
      if (requestedBound) relevantBindings += 1;
    }
  }
  if (relevantBindings !== 1 || candidates.length !== 1 || spare < 0) return null;
  return confirmations.get(candidates[0])() ? candidates[0] : null;
}

// Optional diagnostics are a closed local code; the result's JSON contract is
// unchanged. No page/record strings can reach the owner journal through it.
export function columnAlias(input, onAbstain) {
  const state = { code: 'evidence' };
  if (input && (input.arrays?.length > LIMIT.arrays || input.tables?.length > LIMIT.tables
    || input.phrase?.length > LIMIT.phrase || (input.budgetSteps !== undefined && (!Number.isSafeInteger(input.budgetSteps) || input.budgetSteps <= 0))
    || input.arrays?.some?.(array => array?.records?.length > LIMIT.records)
    || input.tables?.some?.(table => table?.columns?.length > LIMIT.columns || table?.rows?.length > LIMIT.rows || table?.retainedRows?.length > LIMIT.retainedRows))) state.code = 'bounds';
  const result = inferColumnAlias(input, state);
  if (result === null && typeof onAbstain === 'function') onAbstain(state.code);
  return result;
}
