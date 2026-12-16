// The finish report's evidence (agent-side/FINISH-AND-STEER-DESIGN.md, Amendment 2, R-1 and R-6; the frozen contract
// agent-side/FREEZE-FINISH-AND-STEER-93da1b7cb.md). Pure: one checked act's reply and the owner journal's private flags in,
// null or the fields fit to publish out. Two cases and no others:
//   A  NOT SENT: the owner's journal witnesses a refusal before any input: {op, refusal, basis}.
//   B  A STATIONARY GRID DRAG: a drag by cell whose press and release the grid took as its own, read settled, the pressed
//      item on the cell it left: {op, from, to, observedCell, item, basis}.
// Nothing else a reply says is evidence: a wrong destination, a foreign or unobserved contact, a lost or replaced identity,
// a partial read, input already sent, an unmet predicate. No cause, no lasting state, no page words but the item's own.
import { gridDragBinding } from './grid-drag-binding.mjs';
export { gridDragBinding };
import { axisGridKernel } from './pure/axis-grid.mjs';

export const UNSUPPORTED_GRID_ADDRESS_SENTENCE = 'The engine did not send the drag because the grid does not show the requested address.';
export const REPORT_BASIS = 'engine action record';
export const REPORT_OPS = Object.freeze(['clickPhrase', 'press', 'submit', 'drag', 'check', 'fill', 'refine', 'navigate']);

// The refusal classes the engine itself writes. A class outside this list is said as refused_before_input: the witness
// stands, its wording is not published (a reply's code, refused, reason or error may hold page or private text).
const REFUSALS = new Set([
  'commit_guard_refused', 'commit_near_match', 'commit_name_unread', 'commit_target_unknown', 'commit_unnamed',
  'session_leased', 'stale_target', 'radio_cannot_be_unchecked', 'not_on_screen',
  'position_unavailable','position_invalid','page_unread','surface_not_found','surface_pick','surface_ambiguous','surface_gone','surface_resized','position_outside','position_off_view','named_control_at','covered_at','commit_near_match','commit_name_unread','commit_target_unknown',
  'cell_empty', 'cell_marked', 'cell_items', 'cell_changed', 'cell_ambiguous', 'covered', 'grid_gone', 'grid_split', 'grid_ambiguous',
  'reading_ambiguous', 'place_unsupported', 'hit_unverified',
]);
const cellWords = value => typeof value === 'string' && value.length > 0 && value.length <= 40 && value.trim() === value;
const itemWords = value => typeof value === 'string' && value.trim().length > 0 && value.length <= 60;

// DO THE WORDS ASKED NAME THE CELL THE RECEIPT RESOLVED? Asked of the grid's own address grammar (axis-grid's parse), never
// of a second reading kept here: the receipt's cell is taken apart as the grid prints it (address: "b3", "column 2, row 3",
// "Tue, 10 AM") into its column and row labels, and the words must parse to that one cell and no other way. Where the grid
// prints its axes by name (a label stands on both), unnamed words read two ways there: only named ones count. Anything this
// cannot match is no offer, never a wrong one.
const GRID = axisGridKernel();
const lowered = value => GRID.tidy(value).toLowerCase();
function cellLabels(cell) {
  const named = /^column (.+), row (.+)$/u.exec(cell);
  if (named) return [{ column: named[1], row: named[2], named: true }];
  const joined = /^(\p{L}{1,2})(\p{N}{1,2})$/u.exec(cell) ?? /^(\p{N}{1,2})(\p{L}{1,2})$/u.exec(cell);
  if (joined) return [{ column: joined[1], row: joined[2], named: false }];
  const ways = [];
  for (let at = cell.indexOf(', '); at > 0; at = cell.indexOf(', ', at + 1)) ways.push({ column: cell.slice(0, at), row: cell.slice(at + 2), named: false });
  return ways.filter(way => way.column.trim() !== '' && way.row.trim() !== '');
}
function sameCell(asked, resolved) {
  if (typeof asked !== 'string' || typeof resolved !== 'string') return false;
  return cellLabels(resolved).some(({ column, row, named }) => {
    if (named && lowered(column) !== lowered(row) && !/^(?:column|row)\s/u.test(lowered(asked))) return false;
    const read = GRID.parse([{ columns: [column], rows: [row] }], asked);
    return !!read && read.grid === 0 && read.column === 0 && read.row === 0 && read.ambiguous === undefined && read.several === undefined;
  });
}

function refusalClass(op, reply) {
  for (const value of [reply.refused, reply.code]) if (typeof value === 'string' && REFUSALS.has(value)) return value;
  // A complete zero-match look for a click: the closed class no_match (a cut or partly unread look is no witness).
  if (op === 'clickPhrase' && reply.matched === 0 && reply.activated === false && !reply.cut && !reply.truncated && !reply.framesUnread
    && reply.refused === undefined && reply.code === undefined) return 'no_match';
  return 'refused_before_input';
}

function stationaryDrag(reply, flags, command, binding) {
  if (reply.ok !== false || reply.dragged !== true || reply.dropped !== false || reply.moved !== false || reply.reached !== false) return null;
  if (flags && flags.inputDelivered === false) return null;
  if (reply.released !== undefined || reply.abandoned !== undefined) return null;
  const { receivers, taken, grid } = reply;
  if (!receivers || receivers.press !== 'own' || receivers.release !== 'own') return null;
  if (!taken || taken.from !== 'cell' || taken.to !== 'cell') return null;
  // (The pressed item retained on the cell it left, read settled: that is the evidence. Another piece moving by itself
  // (grid.others) says nothing against it; `unchanged` is the whole grid's and is not required.)
  if (!grid || typeof grid !== 'object' || grid.evidence !== 'settled' || grid.gone !== undefined) return null;
  if (grid.identity !== undefined && grid.identity !== 'retained') return null;
  if (grid.contents !== undefined) return null;
  if (!cellWords(reply.cell) || !cellWords(reply.toCell) || !itemWords(grid.item)) return null;
  if (grid.from !== reply.cell || grid.to !== reply.cell) return null;
  // The act the report names and the receipt must be one act: both requested ends agree.
  // (By the cells the receipt RESOLVED them to: "B3" and "column b, row 3" are b3; "e3" is not e2.)
  const bound = binding ?? gridDragBinding(grid);
  if (bound && (bound.fromCell !== reply.cell || bound.toCell !== reply.toCell)) return null;
  if (command != null) {
    if (command.op !== 'drag') return null;
    if (bound) {
      if (bound.phrase !== command.phrase || bound.to !== command.to) return null;
    } else if (!sameCell(command.phrase, reply.cell) || !sameCell(command.to, reply.toCell)) return null;
  }
  return { op: 'drag', from: reply.cell, to: reply.toCell, observedCell: grid.to, item: grid.item, basis: REPORT_BASIS };
}

export function reportEvidenceForAct(op, reply, journalFlags, originalCommand, binding) {
  if (!REPORT_OPS.includes(op) || !reply || typeof reply !== 'object') return null;
  // A: both independent journal facts, from the owner's own record (a reply's public fields cannot stand in for them).
  if (journalFlags && journalFlags.refusedBeforeInput === true && journalFlags.inputDelivered === false) {
    return { op, refusal: refusalClass(op, reply), basis: REPORT_BASIS };
  }
  return op === 'drag' ? stationaryDrag(reply, journalFlags, originalCommand, binding) : null;
}

// R-6: the engine's sentence, past tense, made from the evidence above and nothing else.
export function reportSentence(evidence) {
  if (!evidence || evidence.basis !== REPORT_BASIS) return null;
  if (evidence.op === 'drag' && evidence.refusal === 'place_unsupported') return UNSUPPORTED_GRID_ADDRESS_SENTENCE;
  if (typeof evidence.refusal === 'string') return `The engine did not send this ${evidence.op}: ${evidence.refusal.replaceAll('_', ' ')}.`;
  if (evidence.op === 'drag' && cellWords(evidence.from) && cellWords(evidence.to) && cellWords(evidence.observedCell) && itemWords(evidence.item)) {
    return `The drag from ${evidence.from} to ${evidence.to} was sent. At the settled read ${evidence.item} remained on ${evidence.observedCell}.`;
  }
  return null;
}
