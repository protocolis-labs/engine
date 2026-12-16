// TU-OBS3. Pure validation shared by the page reader and compact rendering.
// ARIA counts include headers. Only a declared, indexed header prefix proves H;
// ARIA has no separate header-row-count attribute. Never infer H from the first
// data index (the rendered window may start anywhere).
export function rowPositionFacts(headers, data, declared) {
  const index = value => typeof value === 'string' && value.length <= 16 && /^[1-9]\d*$/u.test(value)
    && Number.isSafeInteger(Number(value)) ? Number(value) : null;
  if (!headers.length || headers.length > 256 || !data.length || data.length > 2_000) return null;
  const prefix = headers.map(index).sort((a, b) => a - b);
  if (prefix.some((value, at) => value !== at + 1)) return null;
  const total = declared === '-1' ? null : index(declared);
  if (total === null && declared !== '-1') return null;
  const positions = data.map(index);
  if (positions.some(value => value === null || value <= headers.length || (total !== null && value > total))
    || new Set(positions).size !== positions.length) return null;
  const firstRow = Math.min(...positions) - headers.length;
  const lastRow = Math.max(...positions) - headers.length;
  const totalRows = total === null ? null : total - headers.length;
  return { renderedRows: data.length, ...(totalRows === null ? {} : { totalRows }),
    firstRow, lastRow, lastIsFinal: totalRows !== null && lastRow === totalRows };
}

// A bounded visibility walk includes the selected root and its outside ancestors.
// Rectangles are required only on the candidate: display:contents ancestors may
// have none. Hidden/inert/ARIA and computed display/visibility/opacity all count.
export function gridRowShown(node, deadlineAtMs = Infinity) {
  if (!node || Date.now() >= deadlineAtMs) return false;
  const rects = node.getClientRects?.() ?? [];
  if (rects.length > 32 || !Array.from(rects).some(rect => rect.height > 0 && rect.width > 0)) return false;
  if (typeof node.checkVisibility === 'function' && !node.checkVisibility({ visibilityProperty: true, opacityProperty: true })) return false;
  let at = node;
  for (let depth = 0; at && depth < 32; depth += 1, at = at.parentElement ?? at.getRootNode?.()?.host ?? null) {
    if (Date.now() >= deadlineAtMs) return false;
    if (at.hasAttribute?.('hidden') || at.hasAttribute?.('inert') || at.getAttribute?.('aria-hidden') === 'true') return false;
    const style = getComputedStyle(at);
    if (style.display === 'none' || style.visibility === 'hidden' || style.visibility === 'collapse' || style.opacity === '0') return false;
  }
  return at === null ? true : null;
}

// One selected grid; no selector queries. At most 4,096 descendants (+1
// overflow probe), 32 ownership/visibility ancestors, 256 headers/2,000 data.
function gridPositionsSource(root, deadlineAtMs = Infinity) {
  const calculate = __APC_ROW_POSITION_FACTS__;
  const shown = node => (__APC_GRID_ROW_SHOWN__)(node, deadlineAtMs);
  const role = (node, names) => `${node?.getAttribute?.('role') ?? ''}`.split(/\s+/u).some(value => names.includes(value));
  if (Date.now() >= deadlineAtMs || !root || !role(root, ['grid', 'treegrid', 'table']) || shown(root) !== true) return {};
  const rows = new Map();
  const walker = document.createTreeWalker(root, NodeFilter.SHOW_ELEMENT);
  for (let visits = 0, node = walker.nextNode(); node; node = walker.nextNode()) {
    if (++visits > 4_096 || Date.now() >= deadlineAtMs) return {};
    if (!role(node, ['row', 'columnheader', 'gridcell', 'cell', 'rowheader'])) continue;
    let at = node, row = null, nested = false;
    for (let depth = 0; at && at !== root && depth < 32; depth += 1, at = at.parentElement) {
      if (role(at, ['grid', 'treegrid', 'table'])) { nested = true; break; }
      if (!row && role(at, ['row'])) row = at;
    }
    if (nested) continue;
    if (at !== root) return {};
    if (!row) { if (role(node, ['columnheader'])) return {}; continue; }
    if (!rows.has(row)) {
      if (rows.size >= 2_256) return {};
      rows.set(row, { index: row.getAttribute('aria-rowindex'), header: false, data: false, rendered: shown(row), shownCell: false });
    }
    const entry = rows.get(row);
    if (entry.rendered === null) return {};
    // A header-area filter row belongs to the reader's header region, not data.
    if (!entry.header && row.closest?.('thead') && role(node, ['gridcell', 'cell', 'rowheader'])) return {};
    // Declarations, including hidden headers, establish the header boundary.
    entry.header ||= role(node, ['columnheader']);
    entry.data ||= role(node, ['gridcell', 'cell', 'rowheader']);
    if (entry.rendered && role(node, ['gridcell', 'cell', 'rowheader']) && shown(node)) entry.shownCell = true;
  }
  const headerRows = [...rows].filter(([, entry]) => entry.header).map(([row]) => row);
  const headerAreas = headerRows.map(row => row.parentElement).filter(holder => holder && holder !== root
    && [...rows].some(([row, entry]) => entry.data && !entry.header && !holder.contains(row)));
  if ([...rows].some(([row, entry]) => !entry.header && entry.data && headerAreas.some(area => area.contains(row)))) return {};
  const headers = [], data = [];
  let pastHeaders = false;
  for (const entry of rows.values()) {
    if (entry.header && entry.data) return {};
    if (entry.header) {
      if (pastHeaders || Number(entry.index) !== headers.length + 1) return {};
      headers.push(entry.index);
    } else {
      pastHeaders = true;
      if (entry.rendered === false && [...rows].some(([row, candidate]) => candidate === entry && row.getClientRects?.().length
        && (typeof row.checkVisibility !== 'function' || row.checkVisibility({ visibilityProperty: true, opacityProperty: true })))) return {};
      if (entry.rendered) {
        if (!entry.data || !entry.shownCell) return {};
        data.push(entry.index);
      }
    }
  }
  return calculate(headers, data, root.getAttribute('aria-rowcount')) ?? {};
}

// No serialization or dynamic construction at module load. Callers request the
// closed page function only inside their opt-in branch; subsequent reads reuse it.
let gridPositionsCache;
export function getGridPositionsInPage() {
  if (!gridPositionsCache) gridPositionsCache = new Function(`return (${gridPositionsSource.toString()
    .replace('__APC_ROW_POSITION_FACTS__', () => `(${rowPositionFacts})`)
    .replace('__APC_GRID_ROW_SHOWN__', () => `(${gridRowShown})`)});`)();
  return gridPositionsCache;
}
export function gridPositionsInPage(root, deadlineAtMs) { return getGridPositionsInPage()(root, deadlineAtMs); }

export function gridWindowExplainsIncomplete(answer) {
  return answer.complete === false && gridRowsText(answer) !== null
    && answer.incompleteReasons?.length === 1 && answer.incompleteReasons[0] === 'virtual_window'
    && answer.lastRow - answer.firstRow + 1 === answer.renderedRows
    && answer.collectionCount === 1 && !answer.also?.length && !answer.next && !answer.morePages
    && !answer.stopped && !answer.truncated && !answer.unmaterialized && !answer.fieldsEmpty && !answer.undrawn;
}

export function gridRowsText(answer) {
  const { firstRow, lastRow, renderedRows, totalRows } = answer;
  if (![firstRow, lastRow, renderedRows].every(Number.isSafeInteger) || firstRow < 1 || lastRow < firstRow || renderedRows < 1) return null;
  const known = Number.isSafeInteger(totalRows) && totalRows >= lastRow;
  // A non-contiguous window is stated as endpoints, never as a contiguous range.
  const span = lastRow - firstRow + 1 === renderedRows ? `${firstRow}–${lastRow}` : `first ${firstRow}, last ${lastRow}`;
  return `${renderedRows} rendered rows: ${span}${known ? ` of ${totalRows}` : ''}${known && answer.lastIsFinal === true && lastRow === totalRows ? " (the grid's last row)" : ''}`;
}
