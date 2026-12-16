// WAITCHANGE23. Text facts in, text facts out: no DOM, clock, I/O or retained
// state. The owner chooses the baseline, reads the page and masks evidence.
import { ACTION_NOTICE_RULES, actionNoticeText } from './action-notice.mjs';

// Keep the comparison self-contained so the isolated page world can use the
// same raw-fact rules without disclosing those facts to its caller.
export function createViewChange(ACTION_NOTICE_RULES, actionNoticeText) {
const lineText = value => value.normalize('NFKC').replace(/\s+/gu, ' ').trim();
const clock = /^(\p{Nd}+:\p{Nd}{2}(?::\p{Nd}{2})?)(?:\s*[ap]\.?m\.?)?$/iu;
const unicodeMediaClock = /^(\p{Nd}+:\p{Nd}{2}(?::\p{Nd}{2})?) \/ (\p{Nd}+:\p{Nd}{2}(?::\p{Nd}{2})?)$/u;
function validClock(value) {
  // Nd blocks are runs of ten digits (some adjacent blocks share a run).
  // At most fifty predecessor steps, independent of line length.
  return value.split(':').slice(1).every(part => {
    let code = part.codePointAt(0), offset = 0;
    while (/^\p{Nd}$/u.test(String.fromCodePoint(code - 1))) { code--; offset++; }
    return offset % 10 <= 5;
  });
}
const mediaClock = new RegExp(ACTION_NOTICE_RULES.mediaCounterPattern, 'u');
const dotOnly = /^[.·•∙●⋯・ ]+$/u;
const trailingDotMarks = new Set(['.', '⋯', '・']);

// The notice policy's progress words and position chatter, plus clock-only
// lines. Words beside a clock and ordinary two-number counters remain facts.
function isViewChangeNotice(text) {
  if (typeof text !== 'string') return false;
  const line = lineText(text);
  const clockMatch = line.match(clock), mediaMatch = line.match(unicodeMediaClock);
  return !line || dotOnly.test(line) || !!clockMatch && validClock(clockMatch[1])
    || mediaClock.test(line) || !!mediaMatch && validClock(mediaMatch[1]) && validClock(mediaMatch[2])
    || !actionNoticeText(line, {}, ACTION_NOTICE_RULES);
}

const quietRoles = new Set(['timer', 'marquee', 'progressbar', 'status']);
const quietDescription = /(?:^|[^\p{L}\p{N}_])(?:carousel|slide)(?:$|[^\p{L}\p{N}_])/iu;
const relativeUnits = ['year', 'quarter', 'month', 'week', 'day', 'hour', 'minute', 'second'];
const shapeLanguages = new Map();
// The caller owns the wait's classification map. Its keys are already retained
// snapshot strings, including long paragraphs; release clears the map.
function longNotice(text, notices) {
  if (!notices.has(text)) notices.set(text, isViewChangeNotice(text));
  return notices.get(text);
}

function shapeLanguage(language) {
  let locale;
  try { locale = new Intl.RelativeTimeFormat(language || undefined).resolvedOptions().locale; }
  catch { locale = new Intl.RelativeTimeFormat().resolvedOptions().locale; }
  if (shapeLanguages.has(locale)) return shapeLanguages.get(locale);
  const segmenter = new Intl.Segmenter(locale, { granularity: 'word' });
  const vocabulary = new Set(), narrow = new Set(), derived = new Set();
  const longWords = new Set(), singular = new Map(), plural = new Map(), shortWords = new Map();
  const plurals = new Intl.PluralRules(locale);
  // Locale data supplies unit inflections and abbreviations. Words shared by
  // every unit (such as the locale's past/future connective) are not units.
  for (const style of ['long', 'short', 'narrow']) {
    const formatter = new Intl.RelativeTimeFormat(locale, { numeric: 'always', style });
    for (const value of [-100, -21, -11, -5, -3, -2, -1, -0.5, 0.5, 1, 2, 3, 5, 11, 21, 100]) {
      const byWord = new Map(), byUnit = new Map();
      for (const unit of relativeUnits) {
        const words = new Set();
        for (const part of formatter.formatToParts(value, unit)) {
          if (part.type !== 'literal') continue;
          for (const word of segmenter.segment(lineText(part.value))) {
            if (word.isWordLike && /\p{L}/u.test(word.segment)) {
              words.add(word.segment.toLocaleLowerCase(locale));
              if (style === 'narrow' && /^[\p{Script=Latin}\p{Script=Cyrillic}\p{Script=Greek}]$/u.test(word.segment)) narrow.add(word.segment);
            }
          }
        }
        byUnit.set(unit, words);
        for (const word of words) byWord.set(word, (byWord.get(word) ?? 0) + 1);
      }
      for (const [word, count] of byWord) if (count < relativeUnits.length) {
        vocabulary.add(word);
        if (style === 'long') longWords.add(word);
      }
      for (const [unit, words] of byUnit) {
        const units = [...words].filter(word => byWord.get(word) < relativeUnits.length);
        if (style === 'long') {
          if (value === -1 && plurals.select(value) === 'one') singular.set(unit, units);
          if (value === -2 && plurals.select(value) === 'other') plural.set(unit, units);
        } else {
          if (!shortWords.has(unit)) shortWords.set(unit, new Set());
          for (const word of units) shortWords.get(unit).add(word);
        }
      }
    }
  }
  // A shared additive ending in the locale's long forms supplies a plural
  // marker; differing endings (e.g. German n/en) are inflections, not a safe
  // abbreviation suffix. Unchanged singular/plural pairs supply no marker.
  const endings = new Set();
  for (const [unit, one] of singular) {
    const other = plural.get(unit);
    if (one.length !== 1 || other?.length !== 1) { endings.add(''); continue; }
    if (one[0] !== other[0]) endings.add(other[0].startsWith(one[0]) ? other[0].slice(one[0].length) : '');
  }
  const suffix = endings.size === 1 ? [...endings][0] : '';
  // Main already accepts period variants through tokenization. Extend only
  // multi-letter abbreviations, never narrow letters or long-form words.
  for (const words of shortWords.values()) for (const word of words) {
    if (suffix && /^\p{L}{2,}$/u.test(word) && !longWords.has(word) && !word.endsWith(suffix)
      && !vocabulary.has(word + suffix)) derived.add(word + suffix);
  }
  const escape = word => word.replace(/[.*+?^${}()|[\]\\]/gu, '\\$&');
  // Cheap candidate scan only: Intl word boundaries decide whether a unit
  // is a whole word. Alphabetic narrow forms must fill the lexical run.
  const unitCandidate = new RegExp([...vocabulary, ...derived].filter(word => !/^[\p{Script=Latin}\p{Script=Cyrillic}\p{Script=Greek}]$/u.test(word))
    .sort((a, b) => b.length - a.length).map(escape).join('|'), 'iu');
  const tokenizer = /\p{Nd}+(?:[.,]\p{Nd}+)?|[\p{L}\p{M}_]+|\s+|[^\p{L}\p{M}\p{Nd}_\s]/gu;
  const result = { locale, segmenter, sentences: new Intl.Segmenter(locale, { granularity: 'sentence' }), vocabulary, narrow, derived, tokenizer, unitCandidate };
  // Only an optimization of immutable Intl facts; bound arbitrary document langs.
  if (shapeLanguages.size >= 16) shapeLanguages.delete(shapeLanguages.keys().next().value);
  shapeLanguages.set(locale, result);
  return result;
}

// Scan numbers separately so R2's spaceless "3min" keeps its numeric token.
// Only potential unit runs need the cached word segmenter; ordinary runs
// stay whole. Each distinct stem is shaped once across all three views.
function shaped(stem, language) {
  const tokens = [];
  for (const part of stem.matchAll(language.tokenizer)) {
    const value = part[0], first = tokens.length;
    const candidate = /^[\p{L}\p{M}_]+$/u.test(value)
      && (language.vocabulary.has(value.toLocaleLowerCase(language.locale)) || language.unitCandidate.test(value));
    const words = candidate ? language.segmenter.segment(value) : [{ segment: value, index: 0 }];
    for (const word of words) {
      const value = word.segment, start = part.index + word.index, end = start + value.length;
      const previous = tokens.at(-1)?.value === ' ' ? tokens.at(-2) : tokens.at(-1);
      // Derived abbreviations extend quantified suffixes only. Bare prefix
      // labels such as "Hrs 40" retain main's answer; base units are untouched.
      let type = /^\p{Nd}+(?:[.,]\p{Nd}+)?$/u.test(value) ? 'number'
        : language.vocabulary.has(value.toLocaleLowerCase(language.locale))
          || previous?.type === 'number' && language.derived.has(value.toLocaleLowerCase(language.locale)) ? 'unit' : 'text';
      if (type === 'unit' && /^[\p{Script=Latin}\p{Script=Cyrillic}\p{Script=Greek}]$/u.test(value)) {
        const previous = tokens.at(-1)?.value === ' ' ? tokens.at(-2) : tokens.at(-1);
        if (!language.narrow.has(value) || previous?.type !== 'number' || !/^\p{Nd}+$/u.test(previous.value)
          || /\p{Sc}/u.test((tokens.at(-1)?.value === ' ' ? tokens.at(-3) : tokens.at(-2))?.value ?? '')
          || /\p{Sc}/u.test((tokens.at(-1)?.value === ' ' ? tokens.at(-4) : tokens.at(-3))?.value ?? '')
            && (tokens.at(-1)?.value === ' ' ? tokens.at(-3) : tokens.at(-2))?.value === ' ') type = 'text';
      }
      // Adjacent pieces of a unit share one position. Rejoin non-unit word
      // segments inside this run so connectives/ordinary words stay literal.
      if (type === 'unit' && tokens.at(-1)?.type === 'unit'
        || type === 'text' && tokens.length > first && tokens.at(-1)?.type === 'text') {
        tokens.at(-1).value += value; tokens.at(-1).end = end;
      } else tokens.push({ value, start, end, type, time: false });
    }
  }
  const clockRanges = [], markRanges = [];
  for (const match of stem.matchAll(/(?<![\p{L}\p{N}_:])\p{Nd}+:\p{Nd}{2}(?::\p{Nd}{2})?(?![\p{L}\p{N}_:])/gu))
    if (validClock(match[0])) clockRanges.push([match.index, match.index + match[0].length]);
  for (const match of stem.matchAll(/(?<!\p{Nd})\p{Nd}+(?:[.,]\p{Nd}+)?(?:\+\p{Nd}+(?:[.,]\p{Nd}+)?)?(?:′+|['’](?![\p{L}\p{N}]))/gu)) markRanges.push([match.index, match.index + match[0].length]);
  // Each list is ordered; two cursors avoid a search through prior ranges.
  let c = 0, m = 0;
  for (let i = 0; i < tokens.length; i++) {
    const token = tokens[i];
    if (token.type !== 'number') continue;
    while (c < clockRanges.length && clockRanges[c][1] <= token.start) c++;
    while (m < markRanges.length && markRanges[m][1] <= token.start) m++;
    const left = tokens[i - 1]?.value === ' ' ? tokens[i - 2] : tokens[i - 1];
    const right = tokens[i + 1]?.value === ' ' ? tokens[i + 2] : tokens[i + 1];
    token.time = left?.type === 'unit' || right?.type === 'unit'
      || !!clockRanges[c] && token.start >= clockRanges[c][0] && token.end <= clockRanges[c][1]
      || !!markRanges[m] && token.start >= markRanges[m][0] && token.end <= markRanges[m][1];
  }
  return { tokens, shape: JSON.stringify(tokens.map(token => token.type === 'number' ? 0 : token.type === 'unit' ? 1 : token.value)),
    quietKey: JSON.stringify(tokens.map(token => token.type === 'unit' || token.time ? null : token.value)) };
}

function quietRegion(region) {
  return region && (String(region.role ?? '').toLowerCase().split(/\s+/u).some(role => quietRoles.has(role))
    || quietDescription.test(String(region.roleDescription ?? '')));
}

function recordShape(record) {
  record.checkBudget();
  if (!record.shapeCache.has(record.stem)) record.shapeCache.set(record.stem, shaped(record.stem, record.shapeLanguage));
  return record.shapeCache.get(record.stem);
}
const lazyRecord = {
  get tokens() { return recordShape(this).tokens; },
  get shape() { return recordShape(this).shape; },
  get quietKey() { return recordShape(this).quietKey; },
};
function records(text, metadata, language, cache, lazy = false, check = () => {}, normalized = false) {
  const source = Array.isArray(metadata) ? metadata : text.split(/\r\n|[\n\r]/u).map(text => ({ text }));
  return source.flatMap((item, index) => {
    check();
    if (!item || typeof item.text !== 'string') return [];
    const text = normalized ? item.text : lineText(item.text);
    let end = text.length, dots = 0;
    while (end > 0 && (trailingDotMarks.has(text[end - 1]) || text[end - 1] === ' ')) {
      if (text[end - 1] !== ' ') dots++;
      end--;
    }
    const stem = dots ? text.slice(0, end).trimEnd() : text;
    const record = { text, stem, dots,
      regions: Array.isArray(item.regions) ? item.regions : [],
      ...(typeof item.display === 'string' ? { display: item.display } : {}),
      masks: Array.isArray(item.masks) ? item.masks : [], index };
    if (!lazy) {
      if (!cache.has(stem)) cache.set(stem, shaped(stem, language));
      return [{ ...record, ...cache.get(stem) }];
    }
    // LONGWAIT29: unchanged article lines need counts/positions, not linguistic
    // tokenization. Materialize shapes only when the policy actually uses them.
    return [Object.assign(Object.create(lazyRecord), record, { shapeCache: cache, shapeLanguage: language, checkBudget: check })];
  });
}

function progressState(before, previous, after, supplied, language) {
  const progress = [...new Set(supplied.filter(item => typeof item === 'string'))].slice(-16);
  const known = new Set(progress), eligible = new Map();
  function add(stem) {
    if (!stem || known.has(stem)) return;
    if (!eligible.has(stem)) {
      let words = 0, sentences = 0;
      for (const part of language.segmenter.segment(stem)) if (part.isWordLike && ++words > 5) break;
      if (words <= 5) for (const part of language.sentences.segment(stem)) if (part.segment.trim() && ++sentences > 1) break;
      eligible.set(stem, words <= 5 && sentences === 1);
    }
    if (!eligible.get(stem)) return;
    if (progress.length === 16) known.delete(progress.shift());
    progress.push(stem); known.add(stem);
  }
  for (const line of [...before, ...previous, ...after]) if (line.dots >= 2) add(line.stem);
  // A new two-dot observation filters both sides now. A first 0/1-dot
  // pairing becomes history for the NEXT poll; the pairing itself is quiet.
  const active = new Set(progress);
  const old = new Map();
  for (const line of difference(previous, after)) {
    if (!old.has(line.stem)) old.set(line.stem, []);
    old.get(line.stem).push(line);
  }
  for (const line of difference(after, previous)) {
    const matches = old.get(line.stem);
    if (matches?.length) { matches.pop(); add(line.stem); }
  }
  return { active, progress };
}

function region(lines, anchor, around, anchoredRegions, selected, progress, notices = null, check = () => {}) {
  const notice = text => {
    check();
    return notices ? longNotice(text, notices) : isViewChangeNotice(text);
  };
  const kept = lines.filter(line => line === selected || !notice(line.text) && !progress.has(line.stem)
    && (line.regions.some(item => anchoredRegions.has(item?.id)) || line.regions.every(item => !quietRegion(item))));
  if (anchor === null) return { found: true, lines: kept };
  const at = kept.indexOf(selected);
  return at < 0 ? { found: false, lines: [] }
    : { found: true, lines: kept.slice(Math.max(0, at - around), at + around + 1) };
}

function modifications(added, removed, ticking, beforeSource, afterSource, selected, progress, anchorGone) {
  const buckets = new Map(), byIndex = new Map(), consumed = new Set(), kept = [];
  for (const line of removed) {
    const key = line.shape + line.quietKey;
    if (!buckets.has(key)) buckets.set(key, { lines: [], next: 0 });
    buckets.get(key).lines.push(line); byIndex.set(line.index, line);
  }
  for (const line of added) {
    const bucket = buckets.get(line.shape + line.quietKey);
    while (bucket && bucket.next < bucket.lines.length && consumed.has(bucket.lines[bucket.next])) bucket.next++;
    let paired = bucket?.lines[bucket.next++];
    if (!paired) {
      const old = byIndex.get(line.index), tick = ticking.get(line.index);
      if (old && !consumed.has(old) && old.shape === line.shape && tick?.shape === line.shape && tick.before === old.stem
        && line.tokens.every((token, i) => token.value === old.tokens[i].value || token.type === 'unit'
          || token.type === 'number' && (token.time && old.tokens[i].time || tick.positions.includes(i)))) paired = old;
    }
    if (paired) consumed.add(paired); else kept.push(line);
  }
  const beforeAt = new Map(beforeSource.map(line => [line.index, line]));
  const afterAt = new Map(afterSource.map(line => [line.index, line]));
  function sameNeighbour(index) {
    const a = beforeAt.get(index), b = afterAt.get(index);
    return !a && !b || a && b && a.shape === b.shape;
  }
  for (const line of removed) {
    const slot = afterAt.get(line.index);
    if (!anchorGone && !consumed.has(line) && slot && slot !== selected
      && slot.regions.every(item => !quietRegion(item))
      && (dotOnly.test(slot.text) || progress.has(slot.stem))
      && sameNeighbour(line.index - 1) && sameNeighbour(line.index + 1)) consumed.add(line);
  }
  return { added: kept, removed: removed.length - consumed.size };
}

// SHAPE29: a bound around read needs an insertion/removal, not a replacement
// of an unrelated line. Unique unchanged lines align the two documents in
// O(n log n); gaps of equal size are substitutions. Use the whole document
// for alignment so a fixed-radius window does not hide inserted result rows.
function structuralWindowChange(before, after, beforeWindow, afterWindow, selectedBefore, selectedAfter) {
  const positions = lines => {
    const out = new Map();
    for (const line of lines) out.set(line.text, out.has(line.text) ? null : line.index);
    return out;
  };
  const a = positions(before), b = positions(after), candidates = [];
  for (const line of before) if (a.get(line.text) === line.index && Number.isInteger(b.get(line.text)))
    candidates.push({ a: line.index, b: b.get(line.text), prior: -1 });
  const tails = [];
  for (let i = 0; i < candidates.length; i++) {
    let lo = 0, hi = tails.length;
    while (lo < hi) { const mid = (lo + hi) >>> 1; if (candidates[tails[mid]].b < candidates[i].b) lo = mid + 1; else hi = mid; }
    candidates[i].prior = lo ? tails[lo - 1] : -1; tails[lo] = i;
  }
  const anchors = [];
  for (let i = tails.at(-1) ?? -1; i >= 0; i = candidates[i].prior) anchors.push(candidates[i]);
  anchors.reverse(); anchors.push({ a: before.length, b: after.length });
  let priorA = -1, priorB = -1;
  for (const next of anchors) {
    const removed = next.a - priorA - 1, added = next.b - priorB - 1;
    const oldWindow = beforeWindow.filter(line => line.index > priorA && line.index < next.a).length;
    const newWindow = afterWindow.filter(line => line.index > priorB && line.index < next.b).length;
    // Pure insertions/removals identify their location. A mixed gap spanning
    // outside the window is ambiguous: a distant insertion must not license
    // a local text replacement (especially among repeated unchanged lines).
    if (removed !== added && (removed === 0 && newWindow > 0 || added === 0 && oldWindow > 0
      || removed === oldWindow && added === newWindow)) return true;
    priorA = next.a; priorB = next.b;
  }
  // The selected control's own explicit state words may change in place.
  // Loading/progress words are deliberately absent: they do not prove an act.
  const state = /\b(?:unchecked|checked|unselected|selected|collapsed|expanded|disabled|enabled|unpressed|pressed|inactive|active|closed|open|off|on)\b/giu;
  const old = selectedBefore?.text, now = selectedAfter?.text;
  return typeof old === 'string' && typeof now === 'string' && old !== now
    && old.replace(state, '<state>') === now.replace(state, '<state>')
    && JSON.stringify(old.match(state)) !== JSON.stringify(now.match(state));
}

// A bound read follows the baseline occurrence, never the first occurrence
// newly found after input. Unique unchanged context must keep the selected
// line on the same side of every such line. Crossings or repeated target
// words cannot identify a replacement control, so they supply no verdict.
function structuralAnchor(before, after, anchor, baselineIndex) {
  const matches = lines => lines.filter(line => line.text.toLowerCase().includes(anchor));
  const old = matches(before), next = matches(after);
  if (old.length !== 1 || next.length > 1 || baselineIndex !== undefined && old[0].index !== baselineIndex) return null;
  const selectedBefore = old[0], selectedAfter = next[0] ?? null;
  const positions = lines => {
    const out = new Map();
    for (const line of lines) out.set(line.text, out.has(line.text) ? null : line.index);
    return out;
  };
  const a = positions(before), b = positions(after);
  let context = 0;
  for (const line of before) {
    if (line === selectedBefore || a.get(line.text) !== line.index || !Number.isInteger(b.get(line.text))) continue;
    const then = b.get(line.text);
    if (selectedAfter && (line.index < selectedBefore.index) !== (then < selectedAfter.index)) return null;
    context++;
  }
  // No context can prove a structural replacement's continuity. A sole
  // control can still change its own state; an unchanged same-slot anchor
  // among same-count substitutions cannot satisfy the structural read.
  if (!context && (!selectedAfter || selectedBefore.index !== selectedAfter.index
    || before.length > 1 && (before.length !== after.length || selectedBefore.text !== selectedAfter.text))) return null;
  return { selectedBefore, selectedAfter };
}

function counts(lines) {
  const out = new Map();
  for (const line of lines) out.set(line.text, (out.get(line.text) ?? 0) + 1);
  return out;
}

function difference(lines, other) {
  const remaining = counts(other), different = [];
  for (const line of lines) {
    const count = remaining.get(line.text) ?? 0;
    if (count > 0) remaining.set(line.text, count - 1);
    else different.push(line);
  }
  return different;
}

// Tick state belongs to one occurrence, never to every line sharing its
// numeric shape. Source indices survive filtering/windowing. Ambiguous moves
// or insertions reset this conservative correspondence instead of borrowing
// the history of another counter or answer.
function advanceTicks(previous, current, ticks) {
  const prior = new Map(ticks.filter(item => Number.isSafeInteger(item?.index) && item.index >= 0
    && typeof item.shape === 'string' && typeof item.before === 'string' && typeof item.current === 'string'
    && Number.isSafeInteger(item.changes) && item.changes > 0 && Array.isArray(item.positions))
    .map(item => [item.index, { ...item, positions: [...new Set(item.positions.filter(n => Number.isSafeInteger(n) && n >= 0))].slice(0, 16) }]));
  const oldAt = new Map(previous.map(line => [line.index, line]));
  const oldWords = new Set(previous.map(line => line.stem)), currentWords = new Set(current.map(line => line.stem));
  const next = [], ticking = new Map();
  for (const line of current) {
    const old = oldAt.get(line.index);
    if (!old) continue;
    const saved = prior.get(line.index);
    if (old.stem === line.stem && !saved) continue;
    if (old.stem !== line.stem && (oldWords.has(line.stem) || currentWords.has(old.stem))) continue;
    if (old.shape !== line.shape) continue;
    const continuing = saved && saved.shape === line.shape && saved.current === old.stem;
    if (old.stem === line.stem) {
      if (continuing) { next.push({ ...saved, changes: Math.min(2, saved.changes) }); ticking.set(line.index, saved); }
      continue;
    }
    if (continuing) ticking.set(line.index, saved);
    const positions = continuing ? [...saved.positions] : [];
    for (let i = 0; i < line.tokens.length; i++) if (line.tokens[i].type === 'number'
      && line.tokens[i].value !== old.tokens[i].value && !positions.includes(i) && positions.length < 16) positions.push(i);
    if (positions.length) next.push({ index: line.index, shape: line.shape, before: continuing ? saved.before : old.stem,
      current: line.stem, changes: continuing ? Math.min(2, saved.changes + 1) : 1, positions });
  }
  return { ticks: next, ticking };
}

function boundedAdded(lines) {
  const out = [];
  let used = 0;
  for (const line of lines) {
    const left = 300 - used - (out.length ? 1 : 0);
    if (out.length === 6 || left <= 0) break;
    // Count UTF-16 units as existing read bounds do, without splitting a
    // Unicode scalar. A Rust port can count each scalar with len_utf16().
    let kept = '';
    for (const char of line) {
      if (kept.length + char.length > left) break;
      kept += char;
    }
    if (!kept) break;
    used += kept.length + (out.length ? 1 : 0);
    out.push(kept);
    if (kept.length < line.length) break;
  }
  return out;
}

function viewChange(input) {
  if (!input || typeof input !== 'object' || typeof input.before !== 'string' || typeof input.after !== 'string'
    || !(input.change === true || typeof input.change === 'string' && lineText(input.change))
    || !(input.around === undefined || Number.isSafeInteger(input.around) && input.around >= 0 && input.around <= 50)) {
    return { error: 'bad_input' };
  }
  const anchor = input.change === true ? null : lineText(input.change).toLowerCase();
  const check = input.checkBudget ?? (() => {});
  check();
  const language = shapeLanguage(input.language), cache = new Map();
  check();
  const beforeRecords = records(input.before, input.beforeLines, language, cache, input.lazyShapes === true, check, input.normalizedLines === true);
  const afterRecords = records(input.after, input.afterLines, language, cache, input.lazyShapes === true, check, input.normalizedLines === true);
  const previousRecords = input.lazyShapes === true && input.previous === input.before && input.previousLines === input.beforeLines
    ? beforeRecords : typeof input.previous === 'string' ? records(input.previous, input.previousLines, language, cache, input.lazyShapes === true, check, input.normalizedLines === true) : beforeRecords;
  let selectedBefore = anchor === null ? null : beforeRecords.find(line => line.text.toLowerCase().includes(anchor));
  let selectedAfter = anchor === null ? null : afterRecords.find(line => line.text.toLowerCase().includes(anchor));
  if (input.structural === true && anchor !== null) {
    const retained = structuralAnchor(beforeRecords, afterRecords, anchor, input.anchorIndex);
    if (!retained) return { met: null, unknown: true, anchorAmbiguous: true, added: [], removed: 0, anchorGone: false };
    ({ selectedBefore, selectedAfter } = retained);
  }
  const anchoredRegions = new Set();
  for (const line of [selectedBefore, selectedAfter]) for (const item of line?.regions ?? [])
    if (quietRegion(item) && item.id !== undefined && item.id !== null) anchoredRegions.add(item.id);
  // The selected anchor's stem shape continues a numeric or dot frame, even
  // when the normalized anchor words themselves no longer occur.
  if (input.structural !== true) {
    if (selectedBefore && !selectedAfter) selectedAfter = afterRecords.find(line => line.shape === selectedBefore.shape);
    else if (selectedAfter && !selectedBefore) selectedBefore = beforeRecords.find(line => line.shape === selectedAfter.shape);
  }
  const { active: progressSet, progress } = progressState(beforeRecords, previousRecords, afterRecords,
    Array.isArray(input.progress) ? input.progress : [], language);
  const { ticks, ticking } = advanceTicks(previousRecords, afterRecords, Array.isArray(input.ticks) ? input.ticks : []);
  check();
  const notices = input.lazyShapes === true ? input.notices ?? new Map() : null;
  const before = region(beforeRecords, anchor, input.around ?? 6, anchoredRegions, selectedBefore, progressSet, notices, check);
  const after = region(afterRecords, anchor, input.around ?? 6, anchoredRegions, selectedAfter, progressSet, notices, check);
  const anchorGone = anchor !== null && before.found && !after.found;
  const { added: textAdded, removed } = modifications(difference(after.lines, before.lines), difference(before.lines, after.lines),
    ticking, beforeRecords, afterRecords, selectedAfter, progressSet, anchorGone);
  // PRIVACY23 S3: a masked value can change while its displayed spelling
  // stays identical. Only the same value in the selected baseline/window may
  // carry that verdict; new nodes and unanchored chatter cannot borrow it.
  check();
  const priorMasks = new Set(before.lines.flatMap(line => line.masks.map(mask => mask?.id)));
  const changed = line => line.masks.filter(mask => mask?.changed === true && typeof mask.id === 'string'
    && priorMasks.has(mask.id) && typeof mask.kind === 'string' && typeof mask.present === 'boolean'
    && Number.isSafeInteger(mask.length) && mask.length >= 0);
  const textAdditions = new Set(textAdded);
  // Raw comparisons decide the wait before projecting its public evidence.
  // Legacy callers without raw facts retain their explicit S3 mask seam.
  const added = after.lines.filter(line => textAdditions.has(line)
    || input.rawComparison !== true && changed(line).length > 0);
  const display = added.map(line => typeof line.display === 'string' ? line.display : line.text);
  const evidence = input.unboundedEvidence === true ? display : boundedAdded(display);
  const masks = added.slice(0, evidence.length).flatMap(line => changed(line).map(mask => ({
    text: '[masked]',
    kind: mask.kind, present: mask.present, length: mask.length, changed: true,
  }))).slice(0, 6);
  const structural = input.structural === true ? structuralWindowChange(beforeRecords, afterRecords, before.lines, after.lines, selectedBefore, selectedAfter) : true;
  return { met: structural && (added.length > 0 || removed > 0 || anchorGone),
    added: evidence, removed, anchorGone, ...(masks.length ? { masks } : {}), ...(Array.isArray(input.ticks) ? { ticks } : {}), ...(Array.isArray(input.progress) ? { progress } : {}) };
}

return { viewChange, isViewChangeNotice };
}

export const { viewChange, isViewChangeNotice } = createViewChange(ACTION_NOTICE_RULES, actionNoticeText);
