// GRID23 (FC-0104, FC-0105): positioned items on a labelled visual grid. The pure half: JSON in, JSON out, no DOM, no clock,
// no randomness (Rust-portable; spec: axis-grid.spec.md; vectors: tests/vectors/axis-grid.vectors.json).
//
// ONE function, `axisGridKernel`, self-contained, so the isolated readers copy it into the page whole (browser-page-grid.mjs)
// and the tests call the very same text. It returns the steps the reader calls in order:
//   token(text, vocab)        a short text run's ordered readings (a letter, an integer, a time, a weekday or month word);
//   gate(readings)            the cheap test: are there 6+ runs in consecutive sequences of 3+ (no layout read yet)?
//   axes(runs)                runs with boxes → label axes: 3+ runs on one line, regular pitch, consecutive values;
//   pairs(axes)               one row of column labels × one column of row labels, bounded;
//   fits(pair, box)           does a container's own box carry that lattice (each label's own box 3/4 inside its own band,
//                             labels on an edge)? (H5: the bands are anchored on the labels' own boxes)
//   bands(pair, box)          the lattice: column and row bands of the container's box, half-open;
//   seated / anchored / misfit (H5) an item sits in one cell (3/4 inside one band); a lattice is anchored when at least as
//                             many items sit as not; misfit ranks the containers that fit (labels' and items' shares outside);
//   cellOf(lattice, box)      an item's cell (its centre; a spanning item: the band of its start edge);
//   cellShaped(lattice, box)  a box that is one cell (a background cell, or a cell-sized item);
//   alike(a, b)               (RC3) two lattices of one pair whose band edges all lie within a quarter band: ONE lattice;
//   stacked(items)            (RC2) two occupants of one cell, one over the other (overlapping by half the smaller box each way);
//   sized(items)              (round 2c, rule A) occupants of two kinds by size (a spread over max(1 px, 4%) either way);
//   words(items)              each item's words: its own name, else its distinguishing tokens, else its picture words, else "item";
//   signature(item)           (H2) an item's own words whatever the other items carry: the key the reader remembers words by;
//   shaped(words, vocab)      (H1) do the words have an address's shape (two parts, each an ordered label)? No page read;
//   address(lattice, c, r)    a cell's words: column label + row label ("e2"), or "col, row" when either is longer than 2;
//   parse(grids, words)       words → exactly one cell of exactly one grid, or why not (none, several grids, ambiguous);
//   diff(before, after)       occupancy as multisets: moved only when unambiguous, else removed/appeared (round H-1c: the
//                             act's whole diff; its node diff, `nodeDiff`, is gone: identity is decided in the act's read);
//   compact(grids) / compactDiff(diff)   the reply forms under their byte caps, `more: true` when cut.
// Nothing here reads a class name, an id, a tag name or a site's words to decide a grid or a cell: geometry and the page's own
// axis texts decide. Class tokens and picture-file words are only ever an item's WORDS (ruling 8).
export function axisGridKernel() {
  const LIMITS = {
    runChars: 12,          // an axis label is at most 12 characters
    minLabels: 3,          // at least 3 labels on each axis, so at least 3×3 cells
    maxLabels: 64,         // at most 64 labels on an axis
    maxCells: 1024,        // a lattice of at most 1,024 cells
    gapTolerance: 0.12,    // each gap between neighbouring labels within 12% of the axis's median gap
    alignTolerance: 0.25,  // labels on one line: centre (or edge) within 25% of the median run size, at least 2 px
    alignMinPx: 2,
    stepTolerance: 0.12,   // a container's band size within 12% of the labels' pitch
    cellTolerance: 0.15,   // a cell-shaped box: size and corner within 15% of one cell
    maxWindows: 16,        // the cheap test's sequences measured (their first 3 runs each)
    maxBoxes: 400,         // box reads for the whole read, every stage together (G12): past it, no grid is said
    maxRuns: 160,          // runs whose boxes are read
    maxAxes: 8,            // axes of each orientation kept
    maxGrids: 2,           // more qualifying grids than this: none is said (the design's guard)
    minOccupants: 1,       // a grid holds at least one item
    describeBytes: 2048,   // aggregate grid payload a describe (ruling 6, main support)
    actBytes: 1024,        // an act's diff (ruling 6, main support)
    diffEntries: 8,        // entries of each diff list
    itemsChars: 1200,      // one grid's items text before the aggregate cap
    labelShare: 0.75,      // H5 (spec)
    itemShare: 0.75,       // H5
    maxCandidates: 4,      // H5
  };
  // (Cost round, step 1: NFKC is the identity on plain ASCII, so it is skipped there.)
  const ASCII = /^[\x00-\x7f]*$/u;
  const tidy = value => { const text = `${value ?? ''}`; return (ASCII.test(text) ? text : text.normalize('NFKC')).replace(/\s+/gu, ' ').trim(); };
  const lower = value => tidy(value).toLowerCase();
  const median = values => {
    const sorted = [...values].sort((a, b) => a - b);
    const mid = Math.floor(sorted.length / 2);
    return sorted.length === 0 ? 0 : sorted.length % 2 ? sorted[mid] : (sorted[mid - 1] + sorted[mid]) / 2;
  };
  const bytes = value => {
    const text = JSON.stringify(value);
    let count = 0;
    for (const char of text) { const code = char.codePointAt(0); count += code < 0x80 ? 1 : code < 0x800 ? 2 : code < 0x10000 ? 3 : 4; }
    return count;
  };

  // ---- readings of one run ------------------------------------------------------------------------------------------
  // Kinds: int (1-3 digits), lower / upper (one letter; its code point), time (minutes of the day: "9 AM", "10:30", "14:00"),
  // weekday (0-6, period 7) and month (0-11, period 12) from the vocabulary the reader built with Intl for the document's
  // language ({weekdays: [[long, short, narrow] × 7 from Sunday], months: [[long, short, narrow] × 12]}). A run may read
  // several ways (a narrow "T" is Tuesday or Thursday, "M" a letter or Monday): every reading is kept, the sequence decides.
  // (Cost round, step 1.) `lexicon(vocab)`: ONE map from a weekday or month form, lowercased and without a final dot, to the
  // indexes it names per kind, built once per vocabulary (the reader builds it with the vocabulary, once per world and
  // language); `able(text)`: whether a run could read as anything at all, by length and character class alone (an ASCII run
  // must be an integer, a time, one letter or a word of letters and dots; anything else is left to `token`). Neither changes a
  // reading: `token` answers exactly as before, faster.
  const lexicons = new WeakMap();
  const lexicon = vocab => {
    if (vocab && vocab.lookup instanceof Map) return vocab.lookup;
    const keep = vocab !== null && (typeof vocab === 'object' || typeof vocab === 'function');
    if (keep && lexicons.has(vocab)) return lexicons.get(vocab);
    const map = new Map();
    for (const [kind, table] of [['weekday', vocab?.weekdays], ['month', vocab?.months]]) {
      if (!Array.isArray(table)) continue;
      table.forEach((forms, index) => {
        if (!Array.isArray(forms)) return;
        for (const form of forms) {
          const key = `${form ?? ''}`.toLowerCase().replace(/\.$/u, '');
          let entry = map.get(key);
          if (!entry) map.set(key, entry = { weekday: [], month: [] });
          if (entry[kind][entry[kind].length - 1] !== index) entry[kind].push(index);
        }
      });
    }
    if (keep) lexicons.set(vocab, map);
    return map;
  };
  const LABELISH = /^(?:\d[\d:\s.apmAPM]*|[A-Za-z][A-Za-z.]*)$/u;
  const able = text => { const said = `${text ?? ''}`; return !ASCII.test(said) || LABELISH.test(said.trim()); };
  const token = (text, vocab = null) => {
    const said = tidy(text);
    if (!said || said.length > LIMITS.runChars) return [];
    const first = said.charCodeAt(0);
    if (first < 128 && !(first >= 48 && first <= 57) && !((first | 32) >= 97 && (first | 32) <= 122)) return [];
    const out = [];
    if (/^\d{1,3}$/u.test(said)) out.push({ kind: 'int', values: [Number(said)] });
    if (/^\p{L}$/u.test(said)) {
      const upper = said.toUpperCase(), lowerCase = said.toLowerCase();
      if (upper !== lowerCase) out.push({ kind: said === lowerCase ? 'lower' : 'upper', values: [said.codePointAt(0)] });
    }
    const time = /^(\d{1,2})(?::([0-5]\d))?\s*(am|pm|a\.m\.|p\.m\.)?$/iu.exec(said);
    if (time && (time[2] !== undefined || time[3] !== undefined)) {
      let hour = Number(time[1]);
      const minute = Number(time[2] ?? 0);
      const half = `${time[3] ?? ''}`.toLowerCase().replace(/\./gu, '');
      if (half && (hour < 1 || hour > 12)) return out;
      if (!half && hour > 23) return out;
      if (half === 'pm' && hour !== 12) hour += 12;
      if (half === 'am' && hour === 12) hour = 0;
      out.push({ kind: 'time', values: [hour * 60 + minute] });
    }
    if (vocab && /^\p{L}[\p{L}.]*$/u.test(said)) {
      const entry = lexicon(vocab).get(said.toLowerCase().replace(/\.$/u, ''));
      if (entry) for (const kind of ['weekday', 'month']) if (entry[kind].length > 0) out.push({ kind, values: [...entry[kind]] });
    }
    return out;
  };
  const periodOf = kind => (kind === 'weekday' ? 7 : kind === 'month' ? 12 : 0);
  // The unique way a list of readings (in screen order) is one consecutive sequence of `kind`, or null. Times: any constant
  // step of 5 minutes or more. Every other kind: +1 or -1 (cyclic for weekdays and months).
  const sequence = (readings, kind) => {
    const options = readings.map(list => (list.find(reading => reading.kind === kind)?.values ?? []));
    if (options.some(values => values.length === 0)) return null;
    const period = periodOf(kind);
    const found = [];
    const steps = kind === 'time'
      ? [...new Set(options[0].flatMap(a => options[1].map(b => b - a)))].filter(step => Math.abs(step) >= 5)
      : [1, -1];
    for (const start of options[0]) {
      for (const step of steps) {
        const values = [start];
        let ok = true;
        for (let at = 1; at < options.length && ok; at += 1) {
          let next = values[at - 1] + step;
          if (period) next = ((next % period) + period) % period;
          if (options[at].includes(next)) values.push(next); else ok = false;
        }
        if (ok) found.push({ step, values });
        if (found.length > 1) return null;
      }
    }
    return found.length === 1 ? found[0] : null;
  };
  // The cheap test, before any layout read: runs of one kind whose values are consecutive IN DOCUMENT ORDER (each next label
  // within the next 4 runs of that kind, one direction, one step), 3 or more long: "windows". Fewer than 2 windows (a grid
  // needs a row of column labels and a column of row labels): null, and no box is read. Else the windows, longest first, at
  // most maxWindows; the reader then measures only the first 3 runs of each.
  const gate = readingsList => {
    const windows = [];
    for (const kind of ['weekday', 'month', 'lower', 'upper', 'time', 'int']) {
      const able = [];
      readingsList.forEach((readings, index) => { const reading = readings.find(item => item.kind === kind); if (reading) able.push({ index, values: reading.values }); });
      if (able.length < LIMITS.minLabels) continue;
      const period = periodOf(kind);
      const norm = value => (period ? ((value % period) + period) % period : value);
      const used = new Set();
      for (let i = 0; i < able.length; i += 1) {
        if (used.has(i)) continue;
        let best = null;
        for (const first of able[i].values) {
          for (let j = i + 1; j < able.length && j <= i + 4; j += 1) {
            if (used.has(j)) continue;
            for (const second of able[j].values) {
              let step = second - first;
              if (period) { step = norm(step); if (step === period - 1) step = -1; }
              if (kind === 'time' ? Math.abs(step) < 5 : Math.abs(step) !== 1) continue;
              const chain = [i, j];
              let value = second;
              for (let k = j + 1; k < able.length && k <= chain[chain.length - 1] + 4 && chain.length < LIMITS.maxLabels; k += 1) {
                if (used.has(k)) continue;
                const want = norm(value + step);
                if (able[k].values.includes(want)) { chain.push(k); value = want; }
              }
              if (chain.length >= LIMITS.minLabels && (!best || chain.length > best.length)) best = chain;
            }
          }
        }
        if (best) { best.forEach(at => used.add(at)); windows.push({ kind, runs: best.map(at => able[at].index) }); }
      }
    }
    if (windows.length < 2) return null;
    windows.sort((a, b) => b.runs.length - a.runs.length || a.runs[0] - b.runs[0]);
    return windows.slice(0, LIMITS.maxWindows);
  };

  // ---- axes ---------------------------------------------------------------------------------------------------------
  // runs: [{id, text, readings, box: {x, y, width, height}}]. An axis: 3-64 runs on one line (orientation h: one row of
  // column labels, ordered by x; v: one column of row labels, ordered by y), aligned (centre, or start or end edge, within
  // max(2 px, 25% of the median run size across the line)), each gap within 12% of the median gap, the values one
  // consecutive sequence. Longest first; a run serves one axis of each orientation at most.
  const axes = runs => {
    const out = { h: [], v: [] };
    const centre = (box, orientation) => (orientation === 'h' ? box.x + box.width / 2 : box.y + box.height / 2);
    for (const orientation of ['h', 'v']) {
      const across = orientation === 'h'
        ? [box => box.y + box.height / 2, box => box.y, box => box.y + box.height]
        : [box => box.x + box.width / 2, box => box.x, box => box.x + box.width];
      const size = box => (orientation === 'h' ? box.height : box.width);
      const lines = [];
      for (const line of across) {
        const sorted = [...runs].sort((a, b) => line(a.box) - line(b.box));
        let group = [];
        const flush = () => { if (group.length >= LIMITS.minLabels) lines.push(group); group = []; };
        for (const run of sorted) {
          if (group.length === 0) { group.push(run); continue; }
          const tolerance = Math.max(LIMITS.alignMinPx, LIMITS.alignTolerance * median(group.map(item => size(item.box))));
          if (Math.abs(line(run.box) - median(group.map(item => line(item.box)))) <= tolerance) group.push(run); else { flush(); group.push(run); }
        }
        flush();
      }
      const kinds = ['weekday', 'month', 'lower', 'upper', 'time', 'int'];
      const found = [];
      for (const line of lines) {
        const ordered = [...line].sort((a, b) => centre(a.box, orientation) - centre(b.box, orientation)).slice(0, 4 * LIMITS.maxLabels);
        for (const kind of kinds) {
          const able = ordered.filter(run => run.readings.some(reading => reading.kind === kind));
          if (able.length < LIMITS.minLabels) continue;
          // Chains: from each pair of neighbours (i, j), extend at the same pitch; each run's position within 12% of it.
          for (let i = 0; i < able.length; i += 1) {
            // (The second label is one of the next three runs on the line: labels are neighbours, a few runs between at most.)
            for (let j = i + 1; j < able.length && j <= i + 3; j += 1) {
              const pitch = centre(able[j].box, orientation) - centre(able[i].box, orientation);
              if (pitch <= 0) continue;
              const chain = [able[i], able[j]];
              let last = able[j];
              for (let k = j + 1; k < able.length && chain.length < LIMITS.maxLabels; k += 1) {
                const gap = centre(able[k].box, orientation) - centre(last.box, orientation);
                if (Math.abs(gap - pitch) <= LIMITS.gapTolerance * pitch) { chain.push(able[k]); last = able[k]; }
                else if (gap > pitch * (1 + LIMITS.gapTolerance)) break;
              }
              if (chain.length < LIMITS.minLabels) continue;
              const gaps = chain.slice(1).map((run, at) => centre(run.box, orientation) - centre(chain[at].box, orientation));
              const middle = median(gaps);
              if (gaps.some(gap => Math.abs(gap - middle) > LIMITS.gapTolerance * middle)) continue;
              const said = sequence(chain.map(run => run.readings), kind);
              if (!said) continue;
              found.push({ orientation, kind, ids: chain.map(run => run.id), labels: chain.map(run => tidy(run.text)), values: said.values,
                ascending: said.step > 0, step: middle, centres: chain.map(run => centre(run.box, orientation)), across: chain.map(run => (orientation === 'h' ? run.box.y + run.box.height / 2 : run.box.x + run.box.width / 2)),
                spans: chain.map(run => (orientation === 'h' ? [run.box.x, run.box.width] : [run.box.y, run.box.height])) });
            }
          }
        }
      }
      // Longest first, then the earlier line; a run is used once per orientation; a chain inside a longer one is dropped.
      found.sort((a, b) => b.ids.length - a.ids.length || a.centres[0] - b.centres[0]);
      const used = new Set();
      for (const axis of found) {
        if (axis.ids.some(id => used.has(id))) continue;
        axis.ids.forEach(id => used.add(id));
        out[orientation].push(axis);
        if (out[orientation].length >= LIMITS.maxAxes) break;
      }
    }
    return out;
  };
  // Column-label rows × row-label columns, bounded by the cell cap.
  const pairs = found => {
    const out = [];
    for (const h of found.h) for (const v of found.v) {
      if (h.ids.some(id => v.ids.includes(id))) continue;
      if (h.labels.length * v.labels.length > LIMITS.maxCells) continue;
      out.push({ h, v });
    }
    return out;
  };

  // ---- lattice ------------------------------------------------------------------------------------------------------
  // A container's box carries the pair's lattice when: its width divided into as many column bands as there are column labels
  // gives a band within 12% of the labels' pitch (rows likewise); each label's own box lies at least 3/4 inside its own band,
  // in order (H5, spec); and the column labels lie on the top or bottom edge band (the first or last row band, or one band
  // outside it), the row labels on the left or right edge band.
  const bands = (pair, box) => {
    const columns = pair.h.labels.length, rows = pair.v.labels.length;
    return { x: box.x, y: box.y, width: box.width, height: box.height, columns, rows, bw: box.width / columns, bh: box.height / rows,
      columnLabels: pair.h.labels, rowLabels: pair.v.labels, ascending: [pair.h.ascending !== false, pair.v.ascending !== false] };
  };
  // H5: the share of [from, from + length) inside band `index` (no length: its point in or out).
  const share = (start, size, index, from, length) => {
    const low = start + index * size, high = low + size;
    if (!(length > 0)) return from >= low && from < high ? 1 : 0;
    return Math.max(0, Math.min(high, from + length) - Math.max(low, from)) / length;
  };
  const labelSpans = axis => (Array.isArray(axis.spans) ? axis.spans : axis.centres.map(value => [value, 0]));
  const fits = (pair, box) => {
    if (!box || !(box.width > 0) || !(box.height > 0)) return false;
    const lattice = bands(pair, box);
    if (Math.abs(lattice.bw - pair.h.step) > LIMITS.stepTolerance * pair.h.step) return false;
    if (Math.abs(lattice.bh - pair.v.step) > LIMITS.stepTolerance * pair.v.step) return false;
    const own = (axis, start, size) => labelSpans(axis).every(([from, length], index) => share(start, size, index, from, length) >= LIMITS.labelShare);
    if (!own(pair.h, box.x, lattice.bw) || !own(pair.v, box.y, lattice.bh)) return false;
    const edge = (values, start, end, size) => values.every(value => (value >= start - size && value < start + size))
      || values.every(value => (value > end - size && value <= end + size));
    if (!edge(pair.h.across, box.y, box.y + box.height, lattice.bh)) return false;
    if (!edge(pair.v.across, box.x, box.x + box.width, lattice.bw)) return false;
    return true;
  };
  // H5: an item sits in a cell: where it fits in one band, at least 3/4 of it inside one band (spanning: G11's rule).
  const seated = (lattice, box) => {
    const one = (start, size, from, length) => {
      if (length > 1.25 * size) return true;
      return share(start, size, Math.floor((from + length / 2 - start) / size), from, length) >= LIMITS.itemShare;
    };
    return one(lattice.x, lattice.bw, box.x, box.width) && one(lattice.y, lattice.bh, box.y, box.height);
  };
  // H5: anchored when at least as many items sit in its cells as not.
  const anchored = (lattice, items) => {
    const sitting = items.filter(item => seated(lattice, item.box)).length;
    return sitting * 2 >= items.length;
  };
  // H5: the labels' mean share outside their bands plus the one-band items' mean share outside theirs (0: all inside).
  const misfit = (pair, lattice, items) => {
    const mean = list => (list.length === 0 ? 0 : list.reduce((sum, value) => sum + value, 0) / list.length);
    const labels = [...labelSpans(pair.h).map(([from, length], index) => 1 - share(lattice.x, lattice.bw, index, from, length)),
      ...labelSpans(pair.v).map(([from, length], index) => 1 - share(lattice.y, lattice.bh, index, from, length))];
    const off = (start, size, from, length) => (length > 1.25 * size ? 0 : 1 - share(start, size, Math.floor((from + length / 2 - start) / size), from, length));
    const placed = items.map(item => off(lattice.x, lattice.bw, item.box.x, item.box.width) + off(lattice.y, lattice.bh, item.box.y, item.box.height));
    return mean(labels) + mean(placed);
  };
  // An item's cell: [column, row]. A box within one band in a dimension: its centre's band. A box longer than 1.25 bands: the
  // band of its start edge (a two-hour event starts in its first hour). Outside the lattice: null.
  const cellOf = (lattice, box) => {
    const index = (start, size, count, from, length) => {
      const point = length > 1.25 * size ? from + Math.min(size * 0.25, length / 2) : from + length / 2;
      const at = Math.floor((point - start) / size);
      return at >= 0 && at < count ? at : null;
    };
    const column = index(lattice.x, lattice.bw, lattice.columns, box.x, box.width);
    const row = index(lattice.y, lattice.bh, lattice.rows, box.y, box.height);
    return column === null || row === null ? null : [column, row];
  };
  const cellBox = (lattice, column, row) => ({ x: lattice.x + column * lattice.bw, y: lattice.y + row * lattice.bh, width: lattice.bw, height: lattice.bh });
  const cellShaped = (lattice, box) => {
    const at = cellOf(lattice, box);
    if (!at) return null;
    const cell = cellBox(lattice, at[0], at[1]);
    const t = LIMITS.cellTolerance;
    return Math.abs(box.width - cell.width) <= t * cell.width && Math.abs(box.height - cell.height) <= t * cell.height
      && Math.abs(box.x - cell.x) <= t * cell.width && Math.abs(box.y - cell.y) <= t * cell.height ? at : null;
  };
  // H4: a TRACK spans the whole lattice in one dimension (each end within a quarter band of the lattice's edge) and is at most
  // 1.25 bands in the other: a row or a column wrapper, walked INTO, never an item. 'row', 'column' or null.
  const track = (lattice, box) => {
    const whole = (start, length, size, from, extent) => Math.abs(from - start) <= 0.25 * size && Math.abs(from + extent - (start + length)) <= 0.25 * size;
    const across = whole(lattice.x, lattice.width, lattice.bw, box.x, box.width), down = whole(lattice.y, lattice.height, lattice.bh, box.y, box.height);
    if (across && !down && box.height <= 1.25 * lattice.bh) return 'row';
    if (down && !across && box.width <= 1.25 * lattice.bw) return 'column';
    return null;
  };
  const alike = (a, b) => [a.x - b.x, a.x + a.width - b.x - b.width].every(d => Math.abs(d) < (1 - LIMITS.labelShare) * a.bw)
    && [a.y - b.y, a.y + a.height - b.y - b.height].every(d => Math.abs(d) < (1 - LIMITS.labelShare) * a.bh);
  const over = (p, m, q, n) => Math.min(p + m, q + n) - Math.max(p, q) >= Math.min(m, n) / 2;
  const stacked = items => items.some((a, i) => items.some((b, j) => j > i && a.at[0] === b.at[0] && a.at[1] === b.at[1]
    && over(a.box.x, a.box.width, b.box.x, b.box.width) && over(a.box.y, a.box.height, b.box.y, b.box.height)));
  // (Round 2c, rule A) occupants of two kinds by SIZE: their widths, or their heights, spread more than max(1 px, 4% of the largest).
  const sized = items => ['width', 'height'].some(key => {
    const values = items.map(item => item.box[key]);
    const high = Math.max(...values), low = Math.min(...values);
    return values.length > 1 && high - low > Math.max(1, 0.04 * high);
  });
  // H4: the canonical order of a lattice's cells, whatever the page's markup order: rows, then columns, each in the ascending
  // order of its own label sequence (a flipped board lists as the unflipped one). A sort key.
  const rank = (lattice, at) => {
    const [ascColumns, ascRows] = Array.isArray(lattice.ascending) ? lattice.ascending : [true, true];
    const column = ascColumns ? at[0] : lattice.columns - 1 - at[0], row = ascRows ? at[1] : lattice.rows - 1 - at[1];
    return row * lattice.columns + column;
  };
  // G11: an item OCCUPIES its cell(s): in each dimension, a box within one band covers at least half of it (where in the band
  // does not matter: an item moving between cells is still the item), and a box across bands has both edges on band
  // boundaries (within 5% of a band: a calendar event's margins). A mark at a point (a chart's dot, a scatter's points) is
  // too small; a bar ending at a value has a free end off the boundaries. One piece left on a board still occupies its cell.
  // (A bar whose value lands within 5% of a boundary is a cell-aligned block: geometry cannot tell it from an event.)
  const occupies = (lattice, box) => {
    const fit = (start, size, from, length) => {
      if (length > 1.25 * size) {
        const near = edge => { const r = (((edge - start) / size) % 1 + 1) % 1; return Math.min(r, 1 - r) <= 0.05; };
        return near(from) && near(from + length);
      }
      return length >= 0.5 * size;
    };
    return fit(lattice.x, lattice.bw, box.x, box.width) && fit(lattice.y, lattice.bh, box.y, box.height);
  };
  // A cell's words: "e2" (column then row, joined) when both labels are at most 2 characters and one is letters, the other
  // digits (the join reads back one way only); else "Tue, 10 AM" or "2, 3" (column, comma, row).
  const joinable = (c, r) => c.length <= 2 && r.length <= 2
    && ((/^\p{L}+$/u.test(c) && /^\p{N}+$/u.test(r)) || (/^\p{N}+$/u.test(c) && /^\p{L}+$/u.test(r)));
  // H7: when a column label is also a row label (numbers on both axes, letters on both), "c, r" reads both ways: such a grid
  // prints every cell with its axes named, "column 2, row 3", which parse takes in either order and never reversed.
  const marked = lattice => {
    const columns = new Set((lattice.columnLabels ?? []).map(lower));
    return (lattice.rowLabels ?? []).some(label => columns.has(lower(label)));
  };
  const address = (lattice, column, row) => {
    const c = lattice.columnLabels[column], r = lattice.rowLabels[row];
    if (joinable(c, r)) return `${c}${r}`;
    return marked(lattice) ? `column ${c}, row ${r}` : `${c}, ${r}`;
  };

  // ---- item words ---------------------------------------------------------------------------------------------------
  // items: [{name, tokens, picture}] (name already through the display contract). Words: the name; else the tokens some but
  // not all of the grid's items carry (sorted as given, at most 3); else the picture-file words; else "item". Tokens with a
  // digit, longer than 12 characters or not letters, hyphens or underscores never count (the reader drops them too).
  const usable = token => typeof token === 'string' && /^[\p{L}][\p{L}_-]{0,11}$/u.test(token) && !/\p{N}/u.test(token);
  // H2: an item's own words, whatever the other items carry: its name, else its usable tokens and picture words.
  const signature = item => {
    const name = tidy(item?.name);
    if (name) return `n\u0000${name}`;
    const tokens = [...new Set((Array.isArray(item?.tokens) ? item.tokens : []).filter(usable))].sort();
    const picture = (Array.isArray(item?.picture) ? item.picture : []).filter(usable);
    return `t\u0000${tokens.join(' ')}\u0000${picture.join(' ')}`;
  };
  const words = items => {
    const counts = new Map();
    const tokenSets = items.map(item => [...new Set((Array.isArray(item.tokens) ? item.tokens : []).filter(usable))]);
    tokenSets.forEach(set => set.forEach(token => counts.set(token, (counts.get(token) ?? 0) + 1)));
    return items.map((item, index) => {
      const name = tidy(item.name);
      if (name) return name.length > 40 ? `${name.slice(0, 39)}…` : name;
      const distinct = tokenSets[index].filter(token => counts.get(token) < items.length).slice(0, 3);
      if (distinct.length > 0) return distinct.join(' ');
      const picture = (Array.isArray(item.picture) ? item.picture : []).filter(usable).slice(0, 3);
      if (picture.length > 0) return picture.join(' ');
      return 'item';
    });
  };

  // ---- addresses ----------------------------------------------------------------------------------------------------
  // grids: [{columns: [labels], rows: [labels]}]. The words name a cell when they split into a column label and a row label
  // (either order) joined by nothing, a space, a comma, "at" or "x". Answers {grid, column, row} for exactly one cell of
  // exactly one grid; {several: [grid indexes]} when one address names a cell in several grids; {ambiguous: [addresses]}
  // when the words split more than one way in one grid (numeric axes reversed); null when they name no cell.
  // Every way the words split into two parts: joined by nothing, a comma, "at", "x" or a space.
  const splits = text => {
    const out = [];
    for (let at = 1; at < text.length; at += 1) {
      const a = text.slice(0, at), b = text.slice(at);
      out.push([a, b]);
      for (const joint of [/^\s*,\s*/u, /^\s+at\s+/u, /^\s*x\s*/u, /^\s+/u]) {
        const match = joint.exec(b);
        if (match && match[0].length > 0) out.push([a, b.slice(match[0].length)]);
      }
    }
    return out;
  };
  // H1: an address's shape: some split into two parts, each an ordered label.
  const shaped = (said, vocab = null) => {
    const text = tidy(said);
    if (!text || text.length > 64) return false;
    return splits(text).some(([a, b]) => {
      const left = a.trim(), right = b.trim();
      return left !== '' && right !== '' && token(left, vocab).length > 0 && token(right, vocab).length > 0;
    });
  };
  // H7: "column X, row Y" (or "row Y, column X"; a comma or a space between) names its axes: only that reading is taken.
  const MARKED = /^(column|row)\s+(.+?)\s*(?:,\s*|\s+)(column|row)\s+(.+)$/u;
  const parse = (grids, said) => {
    const text = lower(said);
    if (!text || text.length > 64) return null;
    const named = MARKED.exec(text);
    const axesNamed = named && named[1] !== named[3] ? (named[1] === 'column' ? [named[2], named[4]] : [named[4], named[2]]).map(part => part.trim()) : null;
    const pieces = axesNamed ? [] : splits(text);
    const hits = [];
    grids.forEach((grid, index) => {
      const columns = grid.columns.map(lower), rows = grid.rows.map(lower);
      const found = new Set();
      if (axesNamed) {
        const c = columns.indexOf(axesNamed[0]), r = rows.indexOf(axesNamed[1]);
        if (c >= 0 && r >= 0) found.add(`${c}:${r}`);
      }
      for (const [a, b] of pieces) {
        const left = a.trim(), right = b.trim();
        if (!left || !right) continue;
        const ca = columns.indexOf(left), rb = rows.indexOf(right), ra = rows.indexOf(left), cb = columns.indexOf(right);
        if (ca >= 0 && rb >= 0) found.add(`${ca}:${rb}`);
        if (ra >= 0 && cb >= 0) found.add(`${cb}:${ra}`);
      }
      for (const key of found) { const [column, row] = key.split(':').map(Number); hits.push({ grid: index, column, row }); }
    });
    if (hits.length === 0) return null;
    const gridsHit = [...new Set(hits.map(hit => hit.grid))];
    if (gridsHit.length > 1) return { several: gridsHit };
    if (hits.length > 1) return { grid: gridsHit[0], ambiguous: hits.map(hit => ({ column: hit.column, row: hit.row })) };
    return hits[0];
  };

  // ---- occupancy diff -----------------------------------------------------------------------------------------------
  // before/after: [{item, at}] (words and address). Multisets: removed = before − after, appeared = after − before. A word
  // that lost exactly one place and gained exactly one is `moved` {item, from, to}; any other count stays removed/appeared
  // (two identical items: no pairing is invented). An empty diff is "no observed change", never "not dropped" (ruling 7).
  const diff = (before, after) => {
    const key = entry => `${entry.item}\u0000${entry.at}`;
    const minus = (left, right) => {
      const counts = new Map();
      for (const entry of right) counts.set(key(entry), (counts.get(key(entry)) ?? 0) + 1);
      return left.filter(entry => { const count = counts.get(key(entry)) ?? 0; if (count) { counts.set(key(entry), count - 1); return false; } return true; });
    };
    const removed = minus(before, after), appeared = minus(after, before);
    const moved = [];
    const lost = new Map(), gained = new Map();
    removed.forEach(entry => lost.set(entry.item, [...(lost.get(entry.item) ?? []), entry]));
    appeared.forEach(entry => gained.set(entry.item, [...(gained.get(entry.item) ?? []), entry]));
    const pairedOut = new Set(), pairedIn = new Set();
    for (const [item, from] of lost) {
      const to = gained.get(item) ?? [];
      if (from.length === 1 && to.length === 1) { moved.push({ item, from: from[0].at, to: to[0].at }); pairedOut.add(from[0]); pairedIn.add(to[0]); }
    }
    return { moved, removed: removed.filter(entry => !pairedOut.has(entry)).map(entry => ({ item: entry.item, at: entry.at })),
      appeared: appeared.filter(entry => !pairedIn.has(entry)).map(entry => ({ item: entry.item, at: entry.at })) };
  };

  // ---- reply forms --------------------------------------------------------------------------------------------------
  // A grid as describe says it: {name, columns, rows, items, empty?, more?}. items: each item's words then its cells, grouped
  // ("wp a2 b2 c2 · bp a7 …"), in the page's order of first appearance; `empty` only when the observation was whole (an
  // exact count of the page's cells, kept when the items' words are cut for bytes). The
  // payload of all grids together stays within describeBytes (JSON bytes); what is cut says more: true, never silently.
  const compact = grids => {
    const out = [];
    let spent = 2;
    for (const grid of grids) {
      const groups = new Map();
      for (const entry of grid.items) groups.set(entry.item, [...(groups.get(entry.item) ?? []), entry.at]);
      const parts = [...groups].map(([item, cells]) => `${item} ${cells.join(' ')}`);
      let items = parts.join(' · ');
      let more = grid.complete !== true;
      if (items.length > LIMITS.itemsChars) { items = `${items.slice(0, LIMITS.itemsChars - 1)}…`; more = true; }
      const entry = { name: grid.name, ...(grid.places ? { places: [...grid.places] } : { columns: grid.columns, rows: grid.rows }), ...(typeof grid.example === 'string' ? { example: grid.example } : {}), items,
        ...(grid.occupancy === 'unknown' ? { occupancy: 'unknown' } : grid.complete === true ? { empty: grid.empty } : {}), ...(more ? { more: true } : {}) };
      let size = bytes(entry) + 1;
      while (spent + size > LIMITS.describeBytes && entry.items.length > 0) {
        const cut = Math.max(0, entry.items.length - Math.max(16, spent + size - LIMITS.describeBytes));
        entry.items = cut > 0 ? `${entry.items.slice(0, cut - 1)}…` : '';
        entry.more = true;
        size = bytes(entry) + 1;
      }
      while (spent + size > LIMITS.describeBytes && entry.places?.length > 1) {
        entry.places.length = Math.max(1, Math.floor(entry.places.length * 0.8));
        delete entry.empty;
        entry.more = true;
        size = bytes(entry) + 1;
      }
      if (spent + size > LIMITS.describeBytes) { if (out.length > 0) out[out.length - 1].more = true; break; }
      out.push(entry);
      spent += size;
    }
    return out;
  };
  const compactDiff = found => {
    const out = {};
    let more = found.more === true;
    for (const key of ['moved', 'removed', 'appeared', 'changed']) {
      const list = Array.isArray(found[key]) ? found[key] : [];
      if (list.length > LIMITS.diffEntries) more = true;
      if (list.length > 0) out[key] = list.slice(0, LIMITS.diffEntries);
    }
    while (bytes(out) > LIMITS.actBytes) {
      const key = ['changed', 'appeared', 'removed', 'moved'].find(name => Array.isArray(out[name]) && out[name].length > 0);
      if (!key) break;
      out[key] = out[key].slice(0, -1);
      if (out[key].length === 0) delete out[key];
      more = true;
    }
    if (more) out.more = true;
    if (Object.keys(out).length === 0) return { unchanged: true };
    return out;
  };
  return { LIMITS, tidy, lexicon, able, token, gate, axes, pairs, fits, bands, share, seated, anchored, misfit, cellOf, cellBox, cellShaped, track, alike, stacked, sized, rank, occupies, joinable, marked, address,
    signature, words, shaped, parse, diff, compact, compactDiff, bytes };
}
