// PIECES3 (0.10.4, router item R4: slice 3 of build/ITEM-pieces-routing-main.md): ONE list of the task's pieces, used
// for doing as well as for checking. Each piece is a condition of the task (compiled from its sentence, applied by the
// run's own refine, stated by a caller, or the task's words meeting an option the page offers), and beside it what the
// page's evidence says of it on the last read: applied, not applied (with the exact call that applies it, or none
// where the page offers no way), or unknown. The owner keeps the list current at each describe, from the facts that
// describe already read, and final finish writes its own fresh verdicts into the same list; the drive reads the list
// off the describe reply. Pure: JSON in, JSON out. No page read, model, clock or state.
//
// A row has the finding shape the final-finish parts feed the one push with ({ piece: { kind, name?, words? },
// outcome: 'way' | 'no_way', line?, call? }), plus `backed` ('applied' | 'not' | 'unknown'), `reason` for an unknown
// row, and `piece.source` ('compiled', 'applied-refine', 'caller' or 'page'). A 'page' piece is the task's words
// meeting a control: a question, never a stated request, so a router never runs its call by itself.

export const TASK_PIECES_SCHEMA = 'apc-task-pieces.v1';
const MAX_PIECES = 16;
const SOURCES = new Set(['compiled', 'applied-refine', 'caller', 'page']);
const plain = value => value !== null && typeof value === 'object' && !Array.isArray(value);
const norm = value => typeof value === 'string' ? value.normalize('NFKC').trim().toLowerCase().replace(/\s+/gu, ' ') : '';
const pieceOf = condition => ({ kind: condition.kind, ...(typeof condition.name === 'string' && condition.name ? { name: condition.name } : {}),
  ...(typeof condition.words === 'string' && condition.words ? { words: condition.words } : {}),
  ...(SOURCES.has(condition.source) ? { source: condition.source } : {}) });
const samePiece = (a, b) => plain(a) && plain(b) && a.kind === b.kind && norm(a.name) === norm(b.name);

/** The list from a witness result (src/final-finish-witness.mjs): `verdicts` (held, actionable, no_way, unknown), and
 * the result's `findings` where the witness gives them (each finding lends its line to the row of its piece; one that
 * no verdict stands for, such as what the run read, is a row of its own). One row per piece: the same field and want
 * met twice (the run's refine and the task's sentence) is one piece. Answers `{ schema, pieces, remaining }`, or null
 * when there is no piece. `remaining`: the rows the page does not show as applied. */
export function taskPiecesFrom({ verdicts, findings } = {}) {
  const rows = [], seen = new Set();
  for (const verdict of Array.isArray(verdicts) ? verdicts.slice(0, 64) : []) {
    const condition = verdict?.condition;
    if (!plain(condition) || typeof condition.kind !== 'string' || !condition.kind) continue;
    let identity;
    try { identity = JSON.stringify([condition.kind === 'sort' ? 'sort' : norm(condition.name), condition.want ?? null]); }
    catch { continue; }
    if (seen.has(identity)) continue;
    seen.add(identity);
    const piece = pieceOf(condition);
    rows.push(verdict.status === 'held' ? { piece, backed: 'applied' }
      : verdict.status === 'actionable' && plain(verdict.command) ? { piece, backed: 'not', outcome: 'way', call: verdict.command }
      : verdict.status === 'no_way' ? { piece, backed: 'not', outcome: 'no_way' }
      : { piece, backed: 'unknown', ...(typeof verdict.reason === 'string' ? { reason: verdict.reason } : {}) });
    if (rows.length >= MAX_PIECES) break;
  }
  for (const finding of Array.isArray(findings) ? findings.slice(0, 16) : []) {
    if (!plain(finding) || !plain(finding.piece) || typeof finding.piece.kind !== 'string' || !['way', 'no_way'].includes(finding.outcome)) continue;
    const line = typeof finding.line === 'string' && finding.line.trim() ? finding.line : null;
    const row = rows.find(one => one.outcome === finding.outcome && samePiece(one.piece, finding.piece));
    if (row) { if (line && row.line === undefined) row.line = line; continue; }
    if (rows.length >= MAX_PIECES) continue;
    rows.push({ piece: pieceOf(finding.piece), backed: 'not', outcome: finding.outcome,
      ...(line ? { line } : {}), ...(finding.outcome === 'way' && plain(finding.call) ? { call: finding.call } : {}) });
  }
  if (!rows.length) return null;
  return { schema: TASK_PIECES_SCHEMA, pieces: rows, remaining: rows.filter(row => row.backed !== 'applied').length };
}

/** The drive's side: the current list a batch's replies carry, from its last describe (a describe of its own, or the
 * look an act brought back as `view`). Null when no reply carries one: then nothing is known of this page's pieces. */
export function taskPiecesOf(commands, replies) {
  if (!Array.isArray(replies)) return null;
  for (let at = replies.length - 1; at >= 0; at--) {
    const reply = replies[at];
    if (!plain(reply)) continue;
    const list = commands?.[at]?.op === 'describe' ? reply.taskPieces : reply.view?.op === 'describe' ? reply.view.taskPieces : undefined;
    if (plain(list) && list.schema === TASK_PIECES_SCHEMA && Array.isArray(list.pieces)) return list;
  }
  return null;
}
