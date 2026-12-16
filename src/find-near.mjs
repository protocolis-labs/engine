// Pure TU-OBS2 helpers; imported once even when off. No DOM or project imports.
// NFKC, whitespace collapse and lowercase match find's own `norm`. In particular,
// combining accents and compatibility letters compare identically on both sides.
// Only Unicode letter words >=3 letters; fixed English stop list; no fuzzy match.
export function nearestFindLines(lines, wanted, around, snippet) {
  // (HIDDENMARKS01431, round 2: find's own `norm` goes through the one name form, which drops invisible format characters;
  // this one did not, so on a page that holds them it matched nothing and its offsets were another line's. The one form.)
  const norm = text => `${text ?? ''}`.normalize('NFKC').replace(/\p{Cf}+/gu, '').replace(/\s+/gu, ' ').trim().toLowerCase();
  const stop = new Set(['the', 'and', 'for', 'with', 'from', 'that', 'this', 'are', 'was', 'were',
    'has', 'have', 'had', 'not', 'but', 'can', 'could', 'would', 'should', 'will', 'all', 'any',
    'its', 'into', 'out', 'you', 'your', 'our', 'their', 'they', 'them', 'then', 'than']);
  const words = [...new Set(norm(wanted).match(/[\p{L}\p{N}_]+/gu) ?? [])]
    .filter(word => /^\p{L}{3,}$/u.test(word) && !stop.has(word));
  if (!words.length) return [];
  const wantedWords = new Set(words);
  const best = [];
  // One pass over held lines; build each qualifying snippet BEFORE scoring.
  // O(C + L*(W + 300)), W<=50. Only three candidates retained. Context is
  // materialized only for the winners, using the very same hit snippet function.
  for (let first = 0; first < lines.length; first += 1) {
    const text = lines[first];
    let token;
    for (const match of norm(text).matchAll(/[\p{L}\p{N}_]+/gu)) {
      if (wantedWords.has(match[0])) { token = match; break; }
    }
    if (!token) continue;
    // Normalized offsets deliberately match the hit path's flat-text offsets.
    // (HIDDENMARKS01431 round 2: where the line holds a format character the form is shorter than the line, and the
    // snippet crops the LINE: the offsets are counted back onto it. A line that holds none has the offsets it had.)
    let at = token.index, span = token[0].length;
    if (/\p{Cf}/u.test(text)) {
      const onLine = wantedAt => {
        let said = 0, gap = true;
        for (let index = 0; index < text.length;) {
          if (said >= wantedAt) return index;
          const point = String.fromCodePoint(text.codePointAt(index));
          index += point.length;
          if (/\p{Cf}/u.test(point)) continue;
          if (/\s/u.test(point)) { if (!gap) { said += 1; gap = true; } continue; }
          gap = false;
          said += point.normalize('NFKC').length;
        }
        return text.length;
      };
      const from = onLine(at);
      span = Math.max(1, onLine(at + span) - from);
      at = from;
    }
    const { line } = snippet(first, first, at, span, text, 0);
    const held = new Set(norm(line).match(/[\p{L}\p{N}_]+/gu) ?? []);
    const overlap = words.filter(word => held.has(word));
    if (!overlap.length) continue;
    const candidate = { first, at, span, text, words: overlap };
    const place = best.findIndex(other => other.words.length < overlap.length);
    if (place >= 0) best.splice(place, 0, candidate);
    else if (best.length < 3) best.push(candidate);
    if (best.length > 3) best.pop();
  }
  return best.map(({ first, at, span, text, words }) => {
    const { first: ignored, ...hit } = snippet(first, first, at, span, text, around);
    return { ...hit, words };
  });
}

// Called only on first enabled use. The original page source stays untouched.
// Extract the HIT's existing crop/context statements, then call that one local
// function from hits and nearest alike. Fail closed if upstream anchors move.
export function withFindNearSource(source) {
  const start = source.indexOf('    const line = text.length <= 300 ? text');
  const endMarker = '      after: lines.slice(last + 1, last + 1 + around).map(cut) });';
  const end = source.indexOf(endMarker, start) + endMarker.length;
  if (start < 0 || end < endMarker.length) throw new Error('find hit snippet anchor changed');
  const block = source.slice(start, end);
  const snippet = block.replaceAll('wanted.length', 'length').replace('hits.push(', 'return (');
  source = source.slice(0, start) + '    hits.push(snippet(first, last, inLine, wanted.length, text, around));' + source.slice(end);
  source = source.replace('  const hits = [];',
    `  const snippet = (first, last, inLine, length, text, around) => {\n${snippet}\n  };\n  const hits = [];`);
  const anchor = '  if (taskValues) {\n    const terms =';
  if (!source.includes(anchor)) throw new Error('find miss anchor changed');
  return source.replace(anchor, `  if (matches === 0) {
    const near = (${nearestFindLines})(lines, wanted, around, snippet);
    return { complete, matches, hits: [], coverage: { shadowRoots: hosts, frames: 1, complete: complete && hosts < 500,
      ...(hosts >= 500 ? { shadowRootsAtLeast: true } : {}) }, ...(near.length ? { near } : {}) };
  }
${anchor}`);
}

// At most 17 readers, each with <=3 candidates. Stable ties preserve reader
// order (top, then frames), then the document order retained by the page helper.
export function mergeFindNear(answers, readers, complete) {
  const coverage = { shadowRoots: 0, frames: 0, topRead: false, complete };
  const best = [];
  for (let index = 0; index < answers.length; index += 1) {
    const answer = answers[index];
    if (!answer?.coverage) { coverage.complete = false; continue; }
    coverage.shadowRoots += answer.coverage.shadowRoots;
    coverage.frames += answer.coverage.frames;
    if (!readers[index]?.scope && !readers[index]?.frame) coverage.topRead = true;
    coverage.complete &&= answer.coverage.complete;
    if (answer.coverage.shadowRootsAtLeast) coverage.shadowRootsAtLeast = true;
    for (const near of answer.near ?? []) {
      const candidate = { ...near, ...(readers[index].frame ? { frame: readers[index].frame } : {}) };
      const place = best.findIndex(other => other.words.length < candidate.words.length);
      if (place >= 0) best.splice(place, 0, candidate);
      else if (best.length < 3) best.push(candidate);
      if (best.length > 3) best.pop();
    }
  }
  return { coverage, ...(best.length ? { near: best } : {}) };
}

export function renderFindNear(answer, lines, shortHref) {
  const { coverage } = answer;
  if (answer.matches !== 0) return;
  // coverage.frames counts documents read: the top document (or the selected
  // frame) and each embedded frame. Only embedded frames are named as frames.
  const roots = `${coverage.shadowRootsAtLeast ? 'at least ' : ''}${coverage.shadowRoots} open shadow root${coverage.shadowRoots === 1 ? '' : 's'}`;
  const embedded = coverage.frameOnly ? 0 : Math.max(0, coverage.frames - (coverage.topRead === true ? 1 : 0));
  const counts = `${roots}${embedded ? `, ${embedded} embedded frame${embedded === 1 ? '' : 's'}` : ''}`
    + (coverage.framesNotShown ? `, ${coverage.framesNotShown} frame${coverage.framesNotShown === 1 ? '' : 's'} not shown and not read` : '')
    + (coverage.framesUnchecked ? `, ${coverage.framesUnchecked} frame${coverage.framesUnchecked === 1 ? '' : 's'} could not be checked` : '');
  lines[0] += coverage.frames === 0
    ? ` — text unavailable: no document was read; ${counts}`
    : coverage.frameOnly
    ? ` — read ${coverage.complete ? 'the selected frame' : 'part of the selected frame'}: its text, ${counts} (hidden panels and attributes are not searched)`
    : coverage.complete
    ? ` — read the whole page: its text, ${counts} (hidden panels and attributes are not searched)`
    : ` — read ${coverage.topRead === true ? 'its text' : 'embedded text only'}, ${counts} (hidden panels and attributes are not searched)`;
  for (const near of answer.near ?? []) {
    for (const line of near.before ?? []) lines.push(`  ${line}`);
    lines.push(` · nearest, with ${near.words.map(word => JSON.stringify(word)).join(', ')}: > ${near.line}${near.frame ? `  (frame ${shortHref(near.frame)})` : ''}`);
    for (const line of near.after ?? []) lines.push(`  ${line}`);
  }
}
