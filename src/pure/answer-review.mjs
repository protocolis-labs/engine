// Review the selected reply, not the fact that a page contained some of its words.
// These are reasons to recheck, never a proof of relevance, a licence to delete a
// row, or an instruction to take a value from a neighbouring result.
const clean = s => s.replace(/[*_`]/gu, '').replace(/\s+/gu, ' ').trim();
const key = s => clean(s).toLowerCase();
const refusal = /^(?:(?:access )?blocked(?:[.!:]|$)|(?:i |we )?(?:could(?:n't| not)|cannot|can't|unable to)\b|no (?:matching|results|evidence)\b|the page (?:doesn't|does not) (?:show|say|list))/iu;
const partial = /\b(?:partial (?:list|results)|(?:page|site) (?:shows|lists|has) only \d+|only \d+ (?:matches|results)|no other matches)\b/iu;
const dateRow = /^(?:[a-z]+,\s*)?(\d{4}-\d\d-\d\d|\d{1,2}\/\d{1,2}(?:\/\d{2,4})?|(?:jan|feb|mar|apr|may|jun|jul|aug|sep|oct|nov|dec)[a-z]* \d{1,2}(?:,? \d{4})?)\s*(?:[|:–—]| - )\s*(.+)$/iu;
const numbered = /^\d{1,3}[.)]\s+/u;
const duration = /\d\s*(?:minutes?|hours?|days?|weeks?|months?|years?|wks?|hrs?|mins?|h\s*\d{1,2}\s*m|h)\b/iu;
const stars = /\d(?:\.\d+)?\s*(?:stars?\b|★|\/\s*5\b)|\b(?:rating|rated)\s*:?\s*\d|\b[0-5]\.\d+\b(?!\s*(?:miles?|km|kg|hours?|days?|weeks?|minutes?|litres?|liters?)\b)/iu;
const amount = /(?:[$£€]\s*\d|\d\s*(?:USD|GBP|EUR|dollars?|pounds?|euros?)\b)/iu;
const measure = /(?<![\d.,])([$£€])?\b(\d{1,3}(?:,\d{3}){1,2}|\d{1,8})(\.\d+)?\s*(minutes?|hours?|days?|weeks?|months?|years?|stars?|reviews?|ratings?|votes?|pounds?|euros?|dollars?|kg|km|miles?|ml|litres?|liters?|gb)?\b/giu;
// Compare only like units. The number in a repeated search criterion is not a result.
function quantities(text) {
  const result = [];
  for (const match of text.matchAll(measure)) {
    if (!match[1] && !match[4]) continue;
    const lead = text.slice(Math.max(0, match.index - 24), match.index);
    const before = /\b(no more than|no less than|less than|more than|at most|at least|under|over|above|below|up to)\s*$/iu.exec(lead)?.[1];
    const after = /^\s*or (higher|lower|more|less)\b/iu.exec(text.slice(match.index + match[0].length))?.[1];
    const unit = match[1] || match[4].replace(/s$/iu, '').toLowerCase();
    result.push({ n: Number(match[2].replaceAll(',', '') + (match[3] ?? '')), unit: unit === 'dollar' ? '$' : unit === 'euro' ? '€' : unit, bound: (before || after)?.toLowerCase() });
  }
  return result;
}
function inBounds(n, { bound, n: limit }) {
  if (['under', 'below', 'less than'].includes(bound)) return n < limit;
  if (['over', 'above', 'more than'].includes(bound)) return n > limit;
  return ['at least', 'no less than', 'more', 'higher'].includes(bound) ? n >= limit : n <= limit;
}
// A price can occur on the page but belong to another variant. Compare only
// unambiguous pairs of unlike units; never assemble a pair across page lines.
function mismatchedPairs(text, block) {
  if (!block || !amount.test(text)) return false;
  const pairs = new Map();
  const pair = line => {
    const cells = quantities(line);
    if (cells.length !== 2 || cells.some(cell => cell.bound) || cells[0].unit === cells[1].unit) return null;
    return cells;
  };
  for (const line of block.lines.values()) {
    if (!line.includes(' - ') && !line.includes(' | ')) continue;
    const cells = pair(line);
    if (!cells) continue;
    for (const [a, b] of [cells, cells.slice().reverse()]) {
      const id = `${a.unit}:${a.n}:${b.unit}`;
      pairs.set(id, pairs.has(id) && pairs.get(id) !== b.n ? null : b.n);
    }
  }
  if (pairs.size < 3) return false;
  for (const line of text.split(/(?:[;\n]|\.\s+|\band\b)/iu)) {
    const cells = pair(line);
    if (!cells) continue;
    for (const [a, b] of [cells, cells.slice().reverse()]) {
      const other = pairs.get(`${a.unit}:${a.n}:${b.unit}`);
      if (other != null && other !== b.n && pairs.has(`${b.unit}:${b.n}:${a.unit}`)) return true;
    }
  }
  return false;
}
function measurementGaps(task, text, gaps) {
  const limits = quantities(task).filter(value => value.bound).slice(0, 16);
  // A comparison may explicitly mention alternatives it rejected. They are
  // not offered matches. Keep other lines eligible for the bound check.
  const proposed = text.split(/[;\n]|(?<=[.!?])\s+/u).filter(line => !/\b(?:excluded|not eligible|ineligible|does not qualify|not a match|ruled out|over the limit)\b/iu.test(line));
  const values = limits.length ? quantities(proposed.join('\n')).filter(value => !value.bound) : [];
  const outside = limits.find(limit => values.some(value => value.unit === limit.unit && !inBounds(value.n, limit)));
  if (outside) gaps.push(`a listed measurement falls outside the requested bound (${outside.unit} limit: ${outside.n})`);
  if ((limits.some(({ unit }) => duration.test(`1 ${unit}`)) || /\b(?:give|report|provide|include|show)\b[^.?!]{0,100}\bduration\b/iu.test(task)) && !duration.test(text)) gaps.push('duration not shown');
  if (/\d\s*stars?\b|\brating (?:of |above |over |under |at least )?\d/iu.test(task) && !stars.test(text)) gaps.push('rating not shown');
  if (amount.test(task) && limits.length && !amount.test(text)) gaps.push('price not shown');
  if (/\bdeadline\b/iu.test(task) && text.includes('|') && !/\b(?:deadline|due|apply by|closing|date)\b|\d[/-]\d/iu.test(text)) gaps.push('requested deadline missing from the table');
  if (/\bpopular\b/iu.test(task) && !/\b(?:popularity|rank(?:ed|ing)?|votes?|reviews?|ratings?|views?|visits?|followers?)\b|\([\d,.]+[km]\)/iu.test(text))
    gaps.push('popularity is not established by these results');
}

function listGaps(task, lines, gaps, checked) {
  if (lines.length < 2) return;
  const records = new Map();
  for (const line of lines) {
    const match = dateRow.exec(line.replace(numbered, ''));
    if (!match || match[2].length < 12) continue;
    const record = key(match[2]);
    if (records.has(record)) {
      const sameDate = records.get(record) === key(match[1]);
      // An event or service can recur. Different dates alone are not a conflict.
      if (!sameDate && !/\b(?:transactions?|payments?|transfers?|filings?|changes?|updates?|charges?|orders?|records?)\b/iu.test(task)) continue;
      gaps.push(sameDate ? 'duplicate records may be present' :
        'the same record appears under different dates; confirm whether these are distinct');
      break;
    }
    records.set(record, key(match[1]));
  }
  const listed = lines.every(line => numbered.test(line));
  if (listed) {
    const n = /\b(?:list|show|give|find) (?:me )?(?:the )?(?:top )?(\d{1,3})\b/iu.exec(task);
    const distinct = new Set(lines.map(line => key(line.replace(numbered, ''))));
    if (distinct.size < lines.length) gaps.push('duplicate list entries');
    if (n && distinct.size < Number(n[1]) && !lines.some(line => partial.test(line))) gaps.push('fewer distinct entries than requested');
  }
  if (checked) return;
  // A mixed list of structured results in which only some titles reflect the
  // requested category merits a second look. Do not assume synonyms are wrong.
  const subject = /\b(?:what are|list|show(?: me)?|find) (?:the )?([\p{L}-]{3,}) ([\p{L}-]{3,})s (?:happening |available )?(?:in|near|around|for)\b/iu.exec(task);
  if (!subject || !listed && !lines.every(line => line.includes(' | '))) return;
  const titles = lines.map(line => key(line.split(' | ', 1)[0]));
  if (titles.some(title => title.includes(key(subject[1])) && title.includes(key(subject[2]))) &&
    titles.some(title => !title.includes(key(subject[1])) && !title.includes(key(subject[2]))))
    gaps.push('not every result clearly matches the requested category');
}

// A labelled assertion about an item must not be grounded by an isolated
// navigation label or a different field. Free text is never used to fill it in.
function attributionGap(task, lines, blocks) {
  for (const line of lines.slice(0, 20)) {
    const pair = /^([^:]{2,80}):\s+(.{1,100})$/u.exec(line) ?? /^(.{2,80}?) is [“‘"'](.{3,100})[”’"'][.!]?$/iu.exec(line);
    if (!pair) continue;
    const value = key(pair[2]), label = key(pair[1]);
    const field = label.split(' ').at(-1);
    if (field.length < 3 || !task.includes(field)) continue;
    let isolated = false, caption = false, supported = false;
    for (const block of blocks) {
      for (const row of block.rows) for (const cell of row.values()) {
        if (!cell) continue;
        if (key(cell.name).includes(field) && key(cell.value) === value) supported = true;
        else if (/\b(?:caption|alt|image|menu|navigation|breadcrumb)\b/iu.test(cell.name)
          && (key(cell.value) === value || value.length >= 12 && key(cell.value).includes(value))) caption = true;
      }
      if (block.lines.has(pair[2])) isolated = true;
    }
    if (!supported && (caption || isolated && /^(?:slogan|tagline|motto|headline|description)$/u.test(field) && value.split(' ').length < 4)) return true;
  }
  return false;
}

export function answerReview(task, answer, blocks, checked = false) {
  if (typeof task !== 'string' || ![answer].flat().every(v => typeof v === 'string')) return [];
  const text = [answer].flat().join('\n');
  if (!text.trim() || text.length > 100_000) return [];
  const lines = text.split('\n').map(clean).filter(Boolean), gaps = [];
  if (!checked && !refusal.test(lines[0]) && !partial.test(text)) {
    measurementGaps(task, text, gaps);
    if (mismatchedPairs(text, blocks.at(-1))) gaps.push('a price and measurement appear on different source rows');
  }
  listGaps(task, lines, gaps, checked);
  if (attributionGap(key(task), lines, blocks)) gaps.push('field attribution is unclear; a label or caption is not proof');
  return gaps;
}

export const reviewPrompt = gaps => `Recheck your draft: ${gaps.join('; ')}. Use the page evidence for each requested item and field. Include the values that establish eligibility, not just the search terms. Keep only supported matches, say if fewer are shown, and explain conflicting records once. If you cannot confirm a part, say which part and why. Do not invent or shorten values.`;

export function qualifyAnswer(answer, gaps) {
  if (!gaps.length) return answer;
  const note = `Unconfirmed: ${gaps.join('; ')}.`;
  return Array.isArray(answer) ? [...answer, note] : `${note} Proposed answer:\n${answer}`;
}
