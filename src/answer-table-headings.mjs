import { ownerTextNormal as norm } from './pure/finish-push.mjs';

// Keep the whole row and both ways a browser can report adjacent equal cells
// (expanded, or once for a spanning cell). Only the table's own visible headings
// may supply labels. Unlabelled observations can still make a match ambiguous.
export function tableAnswerRows(reply, budget) {
  if (!Array.isArray(reply.rows) || reply.pages || reply.from === 'data' || reply.hidden || reply.cellsCut
    || reply.frameHint || reply.frame || reply.popup || reply.fieldsMissing) return null;
  const columns = Array.isArray(reply.columns) ? reply.columns.slice(1) : [];
  const named = reply.ownTableHeadings === true && columns.length >= 2 && columns.length < 20
    && columns.every(h => typeof h === 'string' && h.trim() && h.length <= 120)
    && new Set(columns.map(h => norm(h).toLowerCase())).size === columns.length;
  const rows = [];
  let chars = 0;
  for (const row of reply.rows.slice(0, 200)) {
    if (!Array.isArray(row) || row.length < 3 || row.length > 20 || columns.length && row.length !== columns.length + 1
      || row.some(v => typeof v !== 'string' || !v.trim() || v.length > 300 || /…|\[masked\]/iu.test(v))) continue;
    const [label, ...values] = row.map(norm);
    if (!/\p{L}/u.test(label) || values.some(v => !/\d/u.test(v))) continue;
    const shape = v => v.replace(/[\d,.]+/gu, '#').toLowerCase();
    const sharedUnit = /[\p{L}\p{Sc}%]/u.test(values[0]) && values.every(v => shape(v) === shape(values[0]));
    const sharedHeading = named && columns[0].toLowerCase().split(/\s+/u).some(word =>
      word.length >= 3 && columns.every(h => h.toLowerCase().split(/\s+/u).includes(word)));
    const headings = named && (sharedHeading || sharedUnit) ? columns : null;
    const groups = [];
    for (const [i, value] of values.entries()) {
      if (groups.at(-1)?.value === value) groups.at(-1).end = i + 1;
      else groups.push({ value, start: i, end: i + 1 });
    }
    const keys = new Set();
    for (const cells of [values, groups.map(g => g.value)]) {
      for (const sep of [' ', ' | ']) keys.add([label, ...cells].join(sep));
    }
    chars += [...keys, ...values, ...columns.filter(h => typeof h === 'string')].reduce((n, s) => n + s.length, label.length);
    if (chars > budget) return null;
    rows.push({ keys, label, values, groups, headings });
  }
  const complete = rows.length === reply.rows.length && !reply.truncated && !reply.offset && reply.complete !== false;
  return rows.length ? { chars, rows, complete } : null;
}

function rowLabel(row) {
  return row.headings && [row.label, ...row.values.map((v, i) => row.headings[i] + ': ' + v)].join(' | ');
}

function agreed(lines) {
  const distinct = new Set(lines);
  if (!distinct.size || distinct.size === 1 && distinct.has(null)) return undefined;
  return distinct.size === 1 ? distinct.values().next().value : null;
}

export function tableAnswerLabels(blocks, selected) {
  const tables = blocks.map(b => b.tableRows).filter(Boolean);
  if (!tables.length) return [];
  const rows = tables.flatMap(table => table.rows);
  const keys = selected.map(norm);
  const labels = keys.map(key => agreed(rows.filter(row => row.keys.has(key)).map(rowLabel)));
  if (keys.length < 2 || labels.some(label => label !== undefined)) return labels;

  // Separate cells need the complete table sequence and a unique interpretation.
  // A coincidental isolated weight or a reordered subset cannot name a column.
  const candidates = [];
  for (const table of tables) {
    if (!table.complete) continue;
    for (const collapsed of [false, true]) {
      const sequence = [];
      for (const row of table.rows) {
        const groups = collapsed ? row.groups : row.values.map((value, i) => ({ value, start: i, end: i + 1 }));
        for (const group of groups) sequence.push({ row, ...group });
      }
      const cellValues = new Set(sequence.map(cell => cell.value));
      let cursor = 0;
      const positions = [];
      for (const [index, key] of keys.entries()) {
        if (!cellValues.has(key)) continue;
        if (sequence[cursor]?.value !== key) { cursor = -1; break; }
        positions.push([index, cursor++]);
      }
      if (cursor !== sequence.length) continue;
      const candidate = sequence.map(({ row, value, start, end }) => {
        const matches = rows.filter(other => [...other.keys].some(key => row.keys.has(key)));
        if (!agreed(matches.map(rowLabel))) return null;
        return row.label + ' | ' + row.headings.slice(start, end).join(' / ') + ': ' + value;
      });
      candidates.push({ candidate, positions });
    }
  }
  if (!candidates.length) return labels;
  const projections = candidates.map(({ candidate, positions }) => {
    const projected = keys.map(() => undefined);
    for (const [index, sequenceIndex] of positions) projected[index] = candidate[sequenceIndex];
    return projected;
  });
  return keys.map((_, index) => agreed(projections.map(projected => projected[index])) ?? null);
}
