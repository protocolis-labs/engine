// GRID23 (FC-0104, FC-0105): drag by a labelled grid's cell words, and the act's occupancy diff. The literal drag
// (browser-page-surface-actions: dragByLabel, DRAGFX23) is untouched; this branch is entered only when an end that no
// element names is a cell of a labelled grid (browser-page-grid-reader), read by the engine's isolated reader.
//
// The rules (GRID23-judgement-sol.md, adopted verbatim; the ruling numbers in brackets):
// - Per end: a literal element first; a cell only when the literal lookup found nothing for that end [9]. A source cell gives
//   the item standing in it (one: it; several: the one a press at the cell's centre lands on, else `pick`, else refused [7]);
//   an empty cell is refused, saying it holds nothing. A destination cell is a point: its centre [1].
// - Several grids answering the words: refused, asking for `within` (a grid's name); words that split into more than one
//   cell (numeric axes reversed): refused [9]. `within` chooses the grid for either end [9].
// - Just before any input, after any scroll, the grid is read again and the words resolved again on it as it is now (an item
//   re-rendered, a board flipped): points and hit owners fresh, never a pre-scroll box [9]; a cell whose point lies under
//   anything that is not the grid's own is refused by that layer's words, nothing sent [9].
// - The gesture: one shared point-to-point branch, the pointer always released once pressed [1].
// - DRAGFX23's evidence keeps its rules [2]; its scope for a point target is the grid's container and the element under the
//   point inside it, never the body [9]. The occupancy diff is the grid's surface snapshot after DRAGFX23's pause and its
//   settling (said as that snapshot, not the page's final state [10]); an incomplete or lost observation is never "nothing
//   moved" [10].
// After the first real run and the other family's gate (coordinator's clauses G1-G12):
// - G1/G3/G9: identity is the NODE. The node that took the press is ours; its cell before and after is our move; its words are
//   the ones of the look before the act. Everything else that changed is the page's own (`others`), never ours.
// - G2: a node the page replaced is no identity: a move is only inferred (`identity: "replaced"`) under ruling 7's condition.
// - G4: the after read is of a page at rest: two consecutive reads that agree (the same nodes in the same cells), at most three
//   reads 150 ms apart; else `evidence: "lost"`.
// - G6/G10: the press goes only where the hit is the source (the item at the source cell, or the named element), and the
//   release only where the hit, read after the press, is the grid's own content at the requested cell (or inside the named
//   destination); a moved grid is re-resolved once; otherwise the pointer goes back to the source and is released there.
// - G7/G8: dropped, moved, reached (and so ok) are true only when the pressed node is seen in the requested cell; a retained
//   handle that is not the pressed node gives no evidence; a lost read gives no positive flag.
// Round H-1 (H1, H2, H5, H10, the ruling on G2 against G7, G7 restated):
// - H1: per end, a literal match inside a grid's container keeps its precedence (`item`); one outside every container loses
//   to a unique cell parse when the other end resolved on that grid or `within` names it; else refused `reading_ambiguous`
//   before any input. Every reply of this branch says `taken: {from, to}` (cell / item / literal).
// - H10 (a): the press only when the node under the pointer is the node resolved for the source; else resolved once more
//   and asked once more; else refused before input (`press_foreign`, `press_covered`, `press_changed`).
// - The flags (dragOnGrid's comment): moved from the pressed node's cells only, with settled evidence; reached needs the
//   verified release; dropped = reached; a re-made node under the ruling's four conditions.
import { pageFunctionOfText } from './page-function-text.mjs';
import { composeSecretPageFunction } from './browser-kernel-surface-model.mjs';
import { PAGE_GRIDS_TEXT } from './browser-page-grid-reader.mjs';
import { bindGridDrag } from './grid-drag-binding.mjs';
import { supportedDragPoint } from './browser-drag-hit-point.mjs';
import { axisGridKernel } from './pure/axis-grid.mjs';
import { dragEvidenceInDocument } from './browser-page-drag.mjs';
import { actionNoticeInDocument } from './browser-page-action-notice.mjs';

const frozen = value => Object.freeze(value);
const sleep = ms => new Promise(resolve => setTimeout(resolve, ms));
const kernel = axisGridKernel();

// On drag's end lookup (its count, in the page): the ends no element named, resolved on the page's labelled grids. Answers null
// when there is no grid or some such end names no cell (the literal miss then stands, main's reply); else the held state
// with a plain `summary` for the caller. Item words are not read here.
// H1 (amends ruling 9): per end, a literal match INSIDE a grid's container keeps its precedence (an item's own words: taken
// `item`); a literal match OUTSIDE every container (a list of moves printing bare addresses) loses to a unique cell parse
// when the other end resolved on that grid (a cell of it, or an item of it; two such ends on one grid resolve together) or
// `within` names it; else, both readings existing, the drag is refused before any input (`contested`). An end no element
// names is a cell or nothing, as before. Every summary says how each end is taken: `cell`, `item` or `literal`.
// Round H-1b: B7: a match counts as an item's own words only inside an ITEM; a match inside a container the parse names but
// in no item is that grid's own text (a printed name, a title, a live region), never a literal reading; an end whose words
// parse as a cell never drops to the base drag. B4/K4: `within` scopes literal membership (a match inside another grid is no
// candidate; an end named only there: `elsewhere`); ends on two grids, literal items included, are `split` (refused before
// input). `every`: every grid's container, for the press check. Round H-1c (C11): an end whose cell is covered (under an
// element that is not the grid's own) is `covered`: refused before input.
// A band's syntax can name a hole. Keep that refusal distinct from a word
// that never parsed, and count ambiguity among the supported readings only.
function parseGridPlace(kernel, grids, words) {
  if (!grids.some(grid => grid.addresses)) return kernel.parse(grids, words);
  const hits = [], missing = [];
  const text = kernel.tidy(words).toLowerCase();
  for (const [index, grid] of grids.entries()) {
    // (G-3: an address the page's own names contest has no one referent: the competing addresses are said, nothing is chosen.)
    if (Array.isArray(grid.contested) && grid.contested.some(name => kernel.tidy(name).toLowerCase() === text)) {
      return { grid: index, ambiguous: grid.contested.map(cell => ({ grid: index, cell })) };
    }
    const parsed = kernel.parse([grid], words);
    const readings = parsed?.ambiguous ?? (parsed ? [parsed] : []);
    if (grid.places) {
      for (const [name, place] of grid.places) {
        if (kernel.tidy(name).toLowerCase() === text && !readings.some(v => v.column === place.at[0] && v.row === place.at[1])) {
          readings.push({ column: place.at[0], row: place.at[1], name });
        }
      }
    }
    for (const { column, row, name } of readings) {
      const cell = name ?? kernel.address(grid.lattice, column, row);
      (grid.places && !grid.places.has(cell) ? missing : hits).push({ grid: index, column, row, cell });
    }
  }
  if (!hits.length) return missing.length ? { grid: missing[0].grid, unsupported: true } : null;
  const selected = [...new Set(hits.map(hit => hit.grid))];
  if (selected.length > 1) return { several: selected };
  return hits.length === 1 ? hits[0] : { grid: selected[0], ambiguous: hits };
}

export function pageGridEnds(input) {
  const reader = __APC_PAGE_GRIDS__;
  const sourceNodes = Array.isArray(input.sourceNodes) ? input.sourceNodes : [];
  const targetNodes = Array.isArray(input.targetNodes) ? input.targetNodes : [];
  // An end is looked for on a grid only when nothing named it or its words have an address's shape.
  const shapes = reader({ shapes: [input.from, input.to] }).shapes ?? [false, false];
  const wanted = [input.sources === 0 || shapes[0] === true, input.targets === 0 || shapes[1] === true];
  if (!wanted[0] && !wanted[1]) return null;
  const seen = reader({ names: false });
  if (seen.grids.length === 0) return null;
  const kernel = seen.kernel;
  const all = seen.grids;
  let grids = all;
  const within = typeof input.within === 'string' ? kernel.tidy(input.within).toLowerCase() : '';
  if (within) {
    const said = element => {
      for (let at = element, depth = 0; at && depth < 8; at = at.parentElement, depth += 1) {
        const ids = `${at.getAttribute?.('aria-labelledby') ?? ''}`.split(/\s+/u).filter(Boolean).slice(0, 4);
        const name = kernel.tidy(ids.map(id => document.getElementById(id)?.textContent ?? '').join(' ')
          || at.getAttribute?.('aria-label') || at.getAttribute?.('title') || '').toLowerCase();
        if (name && name.includes(within)) return true;
      }
      return false;
    };
    grids = grids.filter(grid => grid.name.toLowerCase().includes(within) || said(grid.node));
    if (grids.length === 0) return null;
  }
  const parse = __APC_PARSE_GRID_PLACE__;
  const inside = (node, root) => { for (let at = node; at; at = at.parentElement) if (at === root) return true; return false; };
  const gridHolding = node => grids.findIndex(grid => inside(node, grid.node));
  const itemHolding = node => grids.findIndex(grid => grid.items.some(item => inside(node, item.node)));
  const read = [['source', input.from, sourceNodes, input.sources], ['destination', input.to, targetNodes, input.targets]].map(([end, words, nodes, count], at) => {
    const scoped = nodes.filter(node => !all.some(grid => !grids.includes(grid) && inside(node, grid.node)));
    const parsed = wanted[at] ? parse(kernel, grids, words) : null;
    if (parsed?.unsupported) return { end, state: 'unsupported', parsed };
    if (count > 0 && scoped.length === 0 && !parsed) return { end, state: 'elsewhere' };
    const named = parsed ? (parsed.several ?? [parsed.grid]) : [];
    const own = scoped.filter(node => itemHolding(node) >= 0 || !named.includes(gridHolding(node)));
    const items = own.filter(node => itemHolding(node) >= 0);
    if (own.length > 0 && (items.length > 0 || !parsed)) {
      if (own.length > 1) return parsed ? { end, state: 'contested', parsed, literal: own.length } : { end, state: 'many' };
      return { end, state: 'literal', taken: items.length > 0 ? 'item' : 'literal', grid: items.length > 0 ? itemHolding(own[0]) : gridHolding(own[0]), cellish: !!parsed };
    }
    if (!parsed) return { end, state: 'none' };
    return { end, state: own.length > 0 ? 'contested' : 'parsed', parsed, literal: own.length };
  });
  const unique = entry => (entry.parsed && !entry.parsed.several && !entry.parsed.ambiguous ? entry.parsed.grid : -1);
  // A missing guide can remove an entire label from the parser's vocabulary.
  // Only diagnose the literal miss when the other end independently names one
  // grid with an explicit place list. Never infer a cell or an input point.
  if (!read.some(entry => entry.state === 'unsupported') && read.some(entry => entry.state === 'none' || entry.state === 'many')) {
    const missing = read.findIndex((entry, at) => entry.state === 'none' && shapes[at]);
    if (missing >= 0) {
      const other = read[1 - missing];
      const index = other.taken === 'item' ? other.grid : other.state === 'parsed' ? unique(other) : -1;
      if (grids[index]?.addresses) return { unsupportedAddress: true };
    }
    return null;
  }
  if (read.every(entry => entry.state === 'literal' && !entry.cellish)) return null;
  const onGrid = entry => (entry.state === 'literal' ? entry.grid : entry.state === 'parsed' ? unique(entry) : -2);
  for (const [entry, other] of [[read[0], read[1]], [read[1], read[0]]]) {
    if (entry.state !== 'contested') continue;
    const grid = unique(entry);
    const otherGrid = other.state === 'contested' ? unique(other) : onGrid(other);
    entry.state = grid >= 0 && (within !== '' || otherGrid === grid) ? 'parsed' : 'refused';
  }
  const ends = {};
  const taken = {};
  for (const entry of read) {
    const key = entry.end === 'source' ? 'from' : 'to';
    if (entry.state === 'unsupported') {
      ends[entry.end] = { state: 'unsupported', grid: entry.parsed.grid, name: grids[entry.parsed.grid].name };
      taken[key] = 'cell';
      continue;
    }
    if (entry.state === 'none' || entry.state === 'many') continue;
    if (entry.state === 'literal' || entry.state === 'elsewhere') { taken[key] = entry.taken ?? 'literal'; continue; }
    if (entry.state === 'refused') {
      const parsed = entry.parsed;
      const grid = parsed.several ? null : grids[parsed.grid];
      ends[entry.end] = { state: 'contested', literal: entry.literal, ...(grid ? { name: grid.name } : { grids: parsed.several.map(at => grids[at].name).slice(0, 4) }),
        ...(grid && !parsed.ambiguous ? { cell: parsed.cell ?? kernel.address(grid.lattice, parsed.column, parsed.row) } : {}) };
      continue;
    }
    taken[key] = 'cell';
    const parsed = entry.parsed;
    if (parsed.several) { ends[entry.end] = { state: 'several_grids', grids: parsed.several.map(at => grids[at].name).slice(0, 4) }; continue; }
    const grid = grids[parsed.grid];
    if (parsed.ambiguous) {
      ends[entry.end] = { state: 'ambiguous', grid: parsed.grid, name: grid.name,
        cells: parsed.ambiguous.slice(0, 4).map(cell => cell.cell ?? kernel.address(grid.lattice, cell.column, cell.row)) };
      continue;
    }
    const cell = parsed.cell ?? kernel.address(grid.lattice, parsed.column, parsed.row);
    const covered = grid.covers.some(cover => cover.address === cell);
    if (entry.end === 'source') {
      const count = grid.items.filter(item => item.at[0] === parsed.column && item.at[1] === parsed.row).length;
      const marked = (grid.marks ?? []).some(mark => mark.address === cell);
      // (An item the reading lists at the address is tried: the press point's own hit test says whether something tops it.)
      ends.source = { state: count > 0 ? 'item' : covered ? 'covered' : marked ? 'marked' : 'empty', grid: parsed.grid, name: grid.name, cell, count };
    } else ends.destination = { state: covered ? 'covered' : 'cell', grid: parsed.grid, name: grid.name, cell };
  }
  const chosen = [ends.source?.grid, ends.destination?.grid].filter(at => Number.isSafeInteger(at));
  const literalGrid = read.find(entry => entry.state === 'literal' && entry.grid >= 0)?.grid;
  const selected = chosen.length > 0 ? chosen[0] : Number.isSafeInteger(literalGrid) ? literalGrid : 0;
  const on = new Set([...chosen, ...read.filter(entry => entry.state === 'literal' && entry.grid >= 0).map(entry => entry.grid)]);
  const split = on.size > 1 || read.some(entry => entry.state === 'elsewhere');
  const summary = { ...ends, ...(split ? { split: true } : {}), grids: grids.length, taken };
  return { nodes: grids.map(grid => grid.node), every: all.map(grid => grid.node), selected, summary, item: null, destination: null };
}
export const PAGE_GRID_ENDS_TEXT = `(${pageGridEnds.toString().replace('__APC_PAGE_GRIDS__', () => PAGE_GRIDS_TEXT)
  .replace('__APC_PARSE_GRID_PLACE__', () => parseGridPlace.toString())})`;
// drag's count of its ends (dragByLabel), asked on the held lookup: the literal counts, and where an end matched nothing,
// whether it is a grid's cell (`grid`: the summary; the held state kept on the lookup for the act's later reads).
function gridEndCountsSource(found, input) {
  const counts = { sources: found.sources.length, targets: found.targets.length };
  try { found.grid = __APC_GRID_ENDS__({ from: input.from, to: input.to, sources: counts.sources, targets: counts.targets, within: input.within,
    sourceNodes: found.sources, targetNodes: found.targets }); }
  catch (error) { found.grid = null; }
  if (found.grid?.unsupportedAddress) counts.unsupportedAddress = true;
  else if (found.grid) counts.grid = found.grid.summary;
  return counts;
}
export const gridEndCounts = pageFunctionOfText(`${gridEndCountsSource.toString().replace('__APC_GRID_ENDS__', () => PAGE_GRID_ENDS_TEXT)}`);

// On the held lookup (found.grid), in the page, through the display contract: the selected grid read again.
//   op 'before': the ends resolved on the grid as it is now, their points and what each lands on; the look the act starts
//                from (its nodes, cells and words: G1/G3) kept on the lookup;
//   op 'press':  what a press at the point would land on: it must be the source; that node is ours (G8, G10);
//   op 'contact': what a release at the point would land on, read after the press: the grid's own content at the requested
//                cell, or the named destination (G6, G10); else why; `home`: the same at the press point (B1 a, B6);
//   op 'after':  the occupancy now; when it agrees with the previous after read (G4, B10, C1), the act's diff;
//   op 'stop':   (C3) the gesture's listeners removed, on an exit where no after read took them.
// Round H-1b. `press` installs the gesture's listeners (K2: window, capture, passive; trusted events only) and the first
// `after` takes and removes them (`receive`), so no call is added.
// Round H-1c (CLAUSES-G-H.md C1-C13; no comment inside the page function):
// - C2: the release is a TERMINAL event only (`pointerup`, `mouseup`, `drop`); a hover never stands in: none seen, the release
//   is `unobserved`. `ownAt` decides "the grid's own" by MEMBERSHIP of the last read's model (the reader's items, its `parts`
//   and its C11 `covers`), never by a box's shape: the pressed node is own; else, walking from the hit up to the container, the
//   first element the model knows decides: a dialog or a cover is foreign; an item is own when it stands in the cell; a part is
//   own when it is that cell's or lattice-wide and no control and no element with words of its own that the model does not know
//   was crossed below it; the container itself is own; an element the model does not know, with nothing known below the
//   container, is foreign.
// - C6: each observed receiver carries the type of the event that furnished it: `pointer`, `mouse` or `drag` (a drop).
// - C3: the engine counts its own listeners in its world (`listening`): every after and stop answer says the count left.
// - C1: the receiver is the node that took the trusted press (the event's target), never an ancestor standing in for it. Each
//   after read makes a SAMPLE of it (the node, retained or not, the item holding it, its place, its box when no item holds it,
//   its membership of a literal target); two reads agree only when their rosters (nodes, cells, words, boxes) and samples agree.
// - C10 + C5: identity = the node AND its words: the receiver is retained while it is connected, the item holding it carries
//   the words the pressed item had at the press, and that item does not stand where another item of those words stood at the
//   look (a re-render keyed by index gives a node another item's role); else it is REPLACED (B3 ii applies). The diff is by
//   OCCUPANCY: (words, cell) multisets of the look and of now (words of NOW: a stationary item changing its words is seen); a
//   retained receiver's own entry taken out of both (its move is its place), a replaced one's move inferred from the source.
// - C9: a retained receiver held by no item and not rendered (no client rect) has no place: unknown, never "off the board".
// Round 2c (C12 b): a release whose deciding element is a LAYER (a wordless box over the lattice) that the PRESS read's model did
// not know and that is still connected when the first after read takes the receivers is FOREIGN: the page's drag machinery is
// the grid's own only while it goes away with the gesture. Contact (before the release) judges it as before.
// Round H-1d (CLAUSES-G-H.md, K2 amended, D1-D5; no comment inside the page function):
// - D2: `ownAt` is ONE walk up from the hit: the pressed node or a known item is own only when no control the model does not know
//   was crossed below it (an item also only at the cell); a part as before (no unknown control or worded element crossed).
// - D1: the receiver's own rectangle is part of each sample when it is not its holding item's node; its cell must be the
//   holder's, else its place is unknown. Held by no item, it is retained only inside the pressed item node whose own words
//   (`signOf`: name, title, alt, class, text, picture), taken at the press, are unchanged. The `usurped` rule is gone (D3).
// - D3: the after answer carries the WHOLE occupancy diff (for the exact-roster test) and the moves of other retained nodes whose
//   words are unchanged (`nodes`; none when any node changed its words); `gone` only of a disconnected receiver.
// - D5: a release is recorded even when no press was observed; the `home` contact answers `observed` when the listeners already
//   hold a release.
// Round H-1e (CLAUSES-G-H.md, K8; where it differs from the lines above, this wins):
// - K8-a: the followed node is the ITEM node that held the press (`state.pressed`), the pressed node (`node`) inside it. It is
//   `retained` while connected with its own appearance (`ownOf`: name, title, alt, text, picture; not the class), its reader
//   words (not withheld) and its class (`ACTS`, unless it is still an item) unchanged since the press; a changed one is still
//   located when it stands where it stood (a stationary item). Its place: its cell as an item, else where its BOX stands (R4),
//   null only off the lattice; the pressed node's own box must stand in that cell, and must still be inside it, else unknown.
// - K8-b: `others` by NODE between the look and this read: `moved` (same node, two cells; `now` when its words changed too),
//   `removed` (a look item node DISCONNECTED), `appeared` (an item node neither item, cover nor part of the look), `changed`
//   (same node, same cell, words changed); a node replaced in place by one of the same words is no change; anything else seen
//   (a reclassified or departed node still connected, a cover that came, went or moved, a flat full-cell box appearing on a
//   painted grid) is only `more`; and while a look item still on the page is no longer read as one (the reading of the
//   population changed under the act), no node is said to have appeared: only `more`. `sole`: the cell of the one item carrying the pressed item's words, when they were unique at
//   the look and are now and the pressed node is disconnected (never withheld, never the placeholder "item").
// Round H-1f (the gate's claim-by-claim check of `more`): a COVER the page re-makes in place (the look's cover node disconnected,
//   a new cover node in the same cell with the same words; under a withheld drag the same own appearance) is no change, as an
//   item re-made in place is (K8-b): it no longer sets `more`.
function gridActReadSource(found, argument) {
  const secret = __APC_SECRET_DISPLAY_CONTRACT__;
  const withheld = argument.withheld === true;
  const say = node => (withheld ? '[masked]' : secret.redact(node, { rendered: true }));
  const sayWords = words => (withheld ? '[masked]' : secret.redactLabelled(words));
  const state = found.grid;
  const op = argument.op;
  const tidy = value => `${value ?? ''}`.normalize('NFKC').replace(/\s+/gu, ' ').trim();
  // Follow the same observable slot and host boundaries as a composed pointer event.
  const parentOf = node => node.assignedSlot ?? node.parentElement ?? node.getRootNode?.()?.host ?? null;
  const inside = (node, root) => { for (let at = node; at; at = parentOf(at)) if (at === root) return true; return false; };
  const rectOf = node => { try { const rect = node.getBoundingClientRect(); return { x: rect.left, y: rect.top, width: rect.width, height: rect.height }; } catch (error) { return { x: 0, y: 0, width: 0, height: 0 }; } };
  const pathOf = node => { const out = []; for (let at = node; at; at = parentOf(at)) out.push(at); return out; };
  const wordsOf = node => {
    const raw = tidy(node?.getAttribute?.('aria-label') || node?.getAttribute?.('title') || node?.textContent || '').slice(0, 60);
    return raw ? tidy(sayWords(raw)) : null;
  };
  const keyOf = node => `${node.getElementsByTagName ? node.getElementsByTagName('*').length : 0}:${tidy(node.textContent).slice(0, 80)}`;
  const ownOf = node => {
    if (!node?.getAttribute) return '';
    let paint = '';
    try { paint = getComputedStyle(node).backgroundImage; } catch (error) { paint = ''; }
    const picture = node.querySelector?.('img, image');
    return [node.getAttribute('aria-label'), node.getAttribute('title'), node.getAttribute('alt'), tidy(node.textContent).slice(0, 80), paint,
      picture?.getAttribute('src') ?? picture?.getAttribute('href') ?? ''].join('\n');
  };
  const signOf = node => (node?.getAttribute ? `${ownOf(node)}\n${node.getAttribute('class') ?? ''}` : '');
  const acts = node => !!state.ACTS && !!node?.matches?.(state.ACTS);
  const LIVE = Symbol.for('apc.grid23.listening');
  const listening = () => globalThis[LIVE] ?? 0;
  const modelOf = grid => ({ node: grid.node, items: grid.items, parts: grid.parts, covers: grid.coversAll ?? grid.covers, layers: grid.layers, places: grid.places });
  const knew = (model, element) => model.node === element || model.parts.has(element) || model.items.some(entry => entry.node === element) || model.covers.some(cover => cover.node === element);
  // THE BOARD'S OWN CONTEXT: the page commands the bound board stood in, and its dialog, as they were before any input. A path
  // that reaches the board through another command or dialog was taken THERE, whatever of the grid it struck first: the same
  // rule as for a release through the pressed item (`sourceContext`), for every other receiver. It is asked in the one place
  // every own verdict passes (the event, the contact checks, the choice of a drop point).
  const boardContext = (model, path) => { const at = path.indexOf(model.node);
    return at < 0 || !Array.isArray(state.boardCommands) || (sameCommands(path.slice(at).filter(pageCommand), state.boardCommands)
      && (path.slice(at).find(isDialog) ?? null) === state.boardDialog); };
  // Snapshot only the initial endpoint paths. Common ancestors are visited and stored once.
  // An item introduced during a drag inherits the initial context of its support or board.
  const bindGridPath = (node, bindings) => {
    const missing = [];
    let parent = node;
    while (parent && !bindings.has(parent)) {
      missing.push(parent);
      parent = parentOf(parent);
    }
    let context = bindings.get(parent) ?? { owner: null, dialog: null, commands: null };
    for (let i = missing.length - 1; i >= 0; i--) {
      const element = missing[i];
      const owner = marksAct(element) ? element : context.owner;
      const dialog = element.matches?.(state.DIALOG) ? element : context.dialog;
      const commands = pageCommand(element) ? { element, next: context.commands } : context.commands;
      if (owner !== context.owner || dialog !== context.dialog || commands !== context.commands) {
        context = { owner, dialog, commands };
      }
      bindings.set(element, context);
    }
  };
  const boundReceiver = (anchor, support, board, path, event, structure) => {
    const bindings = state.gridPathBindings;
    if (!bindings) return false;
    const initial = bindings.get(anchor) ?? bindings.get(support?.node) ?? bindings.get(board);
    if (!initial) return false;
    const owner = event ? event.owner : path.find(marksAct) ?? null;
    const dialog = event ? event.dialog : path.find(isDialog) ?? null;
    if (dialog !== initial.dialog) return false;
    const contactHolder = event && state.contact && state.transientOwners?.get(anchor);
    if (contactHolder && !path.includes(contactHolder)) return false;
    if (owner !== initial.owner) {
      // A projected part can belong to a temporary grid layer. The part and its
      // holder must be below the original board, with the original owner outside.
      if (!structure || !owner || !state.model || knew(state.model, anchor)) return false;
      const anchorIndex = path.indexOf(anchor), ownerIndex = path.indexOf(owner);
      if (ownerIndex < anchorIndex || ownerIndex >= path.indexOf(board) ||
          bindings.has(owner) || knew(state.model, owner) ||
          (path.slice(ownerIndex + 1).find(marksAct) ?? null) !== initial.owner) return false;
      // The event must retain the holder admitted at contact. An early terminal
      // without a contact read uses the grid model sampled at dispatch.
      if (event && state.contact && state.transientOwners?.get(anchor) !== owner) return false;
      if (!event && op === 'contact') state.transientOwners.set(anchor, owner);
    }
    let expected = initial.commands;
    for (const element of event ? event.commands : path) {
      if (!event && !pageCommand(element)) continue;
      if (expected?.element !== element) return false;
      expected = expected.next;
    }
    return !expected;
  };
  // Without before this is boolean. A release can also return a new layer whose detachment the first after-read must check.
  const ownAt = (model, path, cell, pressed, before = null, event = false) => {
    if (!path[0] || !model || !boardContext(model, path)) return false;
    const top = typeof cell === 'string' ? path.indexOf(model.node) : -1;
    // The initial look chooses a point before it can bind the selected endpoints.
    const choosing = op === 'before' && !argument.retry && !event;
    if (!choosing && !state.gridPathBindings) return false;
    const support = model.places?.get(cell);
    const matchesBinding = (anchor, structure = false) => choosing || boundReceiver(anchor, support, model.node, path, event, structure);
    let crossed = false, held = false;
    for (let at = 0; at < path.length; at += 1) {
      const element = path[at];
      if (pressed && element === pressed) return !held;
      if (at === top) return !model.places && at === 0 && matchesBinding(element);
      if (at < top) {
        if (element.matches?.(state.DIALOG) || model.covers.some(cover => cover.node === element)) return false;
        const item = model.items.find(entry => entry.node === element);
        if (item) return !held && item.address === cell && matchesBinding(element);
        if (model.parts.has(element)) {
          if (crossed || (model.places && (!support || !(event ? path.includes(support.node) : inside(path[0], support.node)))) ||
              ![cell, ''].includes(model.parts.get(element))) return false;
          if (!matchesBinding(element, true)) return false;
          // A newly observed drag layer is its own only if gone by the first after-read (C12b).
          if (before) {
            const layers = path.slice(at, top).filter(node => model.layers?.has(node) && !before.layers?.has(node) && !knew(before, node));
            if (layers.length) return layers;
          }
          return true;
        }
      }
      if (marksAct(element)) held = crossed = true;
      else if (state.worded(element, true)) crossed = true;
    }
    return false;
  };
  // Compare the acting owner, command chain and dialog with the source binding taken before input.
  const sourceContext = (owner, commandsMatch, dialog) => commandsMatch && owner === state.namedOwner && dialog === state.sourceDialog;
  const onSourceBoard = path => !state.sourceOnBoard || path.includes(state.model?.node);
  const readGrid = (container, names = true) => __APC_PAGE_GRIDS__({ say, sayWords, container, names, memory: !withheld });
  const watch = () => {
    if (state.watch) state.watch.stop();
    const seen = { press: null, release: null };
    const until = Date.now() + 30_000;
    const types = ['pointerdown', 'mousedown', 'pointerup', 'mouseup', 'drop'];
    let on = true;
    const note = event => {
      if (Date.now() > until) { stop(); return; }
      if (event.isTrusted !== true) return;
      const type = event.type, down = type.endsWith('down');
      // (The receiver's act owner is taken NOW, in the event: a role put on or taken off afterwards changes nothing of who took it.)
      const record = () => { const whole = (typeof event.composedPath === 'function' ? event.composedPath() : [event.target]).filter(node => node && node.nodeType === 1);
        const receiver = whole[0] ?? null;
        // (The page commands the event passed through, on its whole path: which COMMAND took it, whatever it is called later.)
        const commands = whole.filter(node => pageCommand(node));
        const sourceCommandsMatch = sameCommands(commands, state.namedCommands);
        const targetCommandsMatch = sameCommands(commands, state.targetCommands);
        // Decide both possible addressed destinations while the trusted event is in flight. Only an
        // undecided C12(b) layer needs to be carried to the after-read, never the whole element path.
        // A terminal event can reach the page before the driver checks contact. In that case only,
        // read the bound board as it stands at the event. A pre-press model cannot identify a new layer.
        let model = state.contact;
        if (!down && !model && state.model?.node?.isConnected) {
          const board = state.model.node;
          try {
            const current = readGrid(board, false).grids.find(entry => entry.node === board);
            if (current) model = modelOf(current);
          } catch { /* The release was observed even when its board could not be read. */ }
        }
        const onPressed = !!state.pressed && whole.includes(state.pressed);
        const owner = whole.find(marksAct) ?? null;
        const dialog = whole.find(isDialog) ?? null;
        const sourceOwn = onPressed && onSourceBoard(whole) && sourceContext(owner, sourceCommandsMatch, dialog);
        const addressOwn = cell => !down && !!model && (!onPressed || sourceOwn) &&
          ownAt(model, whole, cell, state.pressed, state.model, { owner, dialog, commands });
        // A source return can still identify the bound item when the grid no longer reads.
        // Require the bound item and board in the event path, the same acting owner and the original command chain.
        const homeOwn = model ? (!onPressed || onSourceBoard(whole)) && addressOwn(state.homeCell)
          : !down && sourceOwn && whole.includes(state.model?.node);
        const toOwn = addressOwn(state.toCell);
        const onNamedTarget = (!state.targetOnBoard || whole.includes(state.model?.node)) &&
          ((!!found.targets?.[0] && whole.includes(found.targets[0])) || (!!state.targetOwner && whole.includes(state.targetOwner)));
        return { receiver, sourceCommandsMatch, targetCommandsMatch, sourceOwn, onPressed, onNamedTarget, homeOwn, toOwn, owner, dialog, words: receiver ? wordsOf(receiver) : null,
          kind: type === 'drop' ? 'drag' : type.startsWith('mouse') ? 'mouse' : 'pointer' }; };
      if (down) { if (!seen.press && !seen.release) seen.press = record(); } else if (!seen.release) seen.release = record();
    };
    const stop = () => { if (!on) return; on = false; globalThis[LIVE] = listening() - types.length; for (const type of types) window.removeEventListener(type, note, true); };
    for (const type of types) window.addEventListener(type, note, { capture: true, passive: true });
    globalThis[LIVE] = listening() + types.length;
    state.watch = { seen, stop };
  };
  // An ACT OWNER is the nearest element the page itself marks as something to act on: a native control, anything focusable or
  // editable, or ANY element given a role (other than none / presentation). No list of role names decides it.
  // ONE PREDICATE, the reader's own (`isActing`: a control by kind or focus, or a role read by its tokens), at the first look, at
  // the press, at the last contact check and in the event record. A role spelt empty, blank, or only none/presentation marks
  // nothing here either: a wrapper so marked is no owner, so a label inside it that the page moves into a command belongs to
  // that command from then on.
  const marksAct = element => typeof state.isActing === 'function' && !!element && typeof element.matches === 'function' && state.isActing(element) === true;
  const isDialog = node => !!state.DIALOG && node.matches?.(state.DIALOG);
  const nearest = (node, matches) => {
    for (let at = node; at; at = parentOf(at)) if (matches(at)) return at;
    return null;
  };
  const actOwner = node => nearest(node, marksAct);
  const dialogOf = node => nearest(node, isDialog);
  // A NAMED END IS BOUND TO ITS PAGE COMMANDS, not only to its nearest acting element: a picture or a group that carries the
  // name can be moved by the page from one command into another and stay "the same owner". The commands around an end (the
  // reader's own C-1 predicate) are taken before the pointer moves, checked again before any input, and compared with the
  // commands the event itself passed through. The command and its artwork moving together change nothing.
  const pageCommand = element => typeof state.command === 'function' && !!element && typeof element.matches === 'function' && state.command(element) === true;
  const commandsAround = node => pathOf(node).filter(pageCommand);
  const sameCommands = (left, right) => Array.isArray(left) && Array.isArray(right) && left.length === right.length && left.every((node, at) => node === right[at]);
  const receive = () => {
    const seen = state.watch ? state.watch.seen : null;
    if (state.watch) { state.watch.stop(); state.watch = null; }
    const pressed = state.pressed;
    const press = seen?.press ?? null, release = seen?.release ?? null;
    const target = argument.literal === true && argument.home !== true ? found.targets[0] : null;
    const addressOwn = argument.home === true ? release?.homeOwn : release?.toOwn;
    const ownAtRead = addressOwn === true || (Array.isArray(addressOwn) && addressOwn.every(layer => layer.isConnected === false));
    // (The named target's own act owner as it stood before any input.)
    const targetOwner = target ? (state.targetOwner !== undefined ? state.targetOwner : actOwner(target)) : null;
    const fine = !!release?.receiver && (target
      ? release.sourceOwn === true || (release.onNamedTarget === true
        && release.dialog === (state.targetDialog !== undefined ? state.targetDialog : dialogOf(target)) && release.owner === targetOwner && release.targetCommandsMatch)
      : ownAtRead);
    // K2: "own" is said of the ACTUAL receiver: for a named source, the element the event reached must belong to the named act.
    const ownPress = !!press && !!pressed && press.sourceOwn === true;
    const out = { press: !press ? 'unobserved' : ownPress ? 'own' : 'foreign', release: !release ? 'unobserved' : fine ? 'own' : 'foreign' };
    if (press) out.pressEvent = press.kind;
    if (release) out.releaseEvent = release.kind;
    // (The receiver's words as it showed them when it took the event: a control that renames itself by acting is named by
    // what the person pressed.)
    if (out.press === 'foreign' && press.words) out.pressedBy = press.words;
    if (out.release === 'foreign' && release.words) out.releasedBy = release.words;
    state.taker = press?.receiver ?? null;
    if (out.press === 'foreign' && state.model) {
      const other = state.model.items.find(entry => inside(state.taker, entry.node));
      if (other) Object.assign(state, { pressed: other.node, words: null, sign: null, own: null, acts: null });
    }
    return out;
  };
  if (op === 'stop') { if (state.watch) { state.watch.stop(); state.watch = null; } return { listening: listening() }; }
  if (op === 'after' && !state.receivers) state.receivers = receive();
  const told = op === 'after' ? { receivers: state.receivers, listening: listening() } : {};
  const container = state.nodes[state.selected];
  const gone = { gone: true, ...told };
  if (!container || container.isConnected === false) return gone;
  const seen = readGrid(container);
  const grid = seen.grids.find(entry => entry.node === container) ?? null;
  if (!grid) return gone;
  const kernel = seen.kernel;
  Object.assign(state, { DIALOG: seen.DIALOG, CONTROL: seen.CONTROL, ACTS: seen.ACTS, worded: seen.worded, isActing: seen.isActing, command: seen.command });
  const lattice = grid.lattice;
  const parse = __APC_PARSE_GRID_PLACE__;
  const findPoint = __APC_SUPPORTED_DRAG_POINT__;
  const view = { width: innerWidth, height: innerHeight };
  const onView = point => point.x >= 0 && point.y >= 0 && point.x < view.width && point.y < view.height;
  const stack = (x, y) => (typeof document.elementsFromPoint === 'function' ? [...document.elementsFromPoint(x, y)]
    : [document.elementFromPoint(x, y)]).filter(Boolean);
  const itemOf = node => grid.items.find(entry => inside(node, entry.node)) ?? null;
  const resolve = words => {
    const parsed = parse(kernel, [grid], words);
    if (!parsed || parsed.unsupported || parsed.ambiguous || parsed.several) return null;
    const cell = parsed.cell ?? kernel.address(lattice, parsed.column, parsed.row);
    const support = grid.places?.get(cell);
    return { parsed, cell, support, box: support?.box ?? kernel.cellBox(lattice, parsed.column, parsed.row) };
  };
  const centreOf = box => ({ x: box.x + box.width / 2, y: box.y + box.height / 2 });
  const coverOf = cell => grid.covers.find(cover => cover.address === cell);
  // An item can be painted above a sibling tile. In that case require its
  // place to be present in the hit stack at this point, including after press.
  // Painted boards without per-place nodes retain their container semantics.
  const supportedAt = (place, hits) => !place.support || hits.some(node => inside(node, place.support.node));
  const targetOwn = (place, hits) => hits.length > 0 && supportedAt(place, hits) &&
    ownAt(modelOf(grid), pathOf(hits[0]), place.cell, null);
  if (op === 'before') {
    // A RETRY reads the ends again (the source moved under the pointer). It may not quietly rebind a NAMED end: the bindings
    // taken before the pointer first moved are checked here, before this read clears them. A source redrawn in place and a
    // command moved whole with its artwork still pass.
    if (argument.retry === true) {
      for (const [node, owner, commands, dialog, onBoard] of [
        [found.sources?.[0], state.sourceOwner, state.sourceCommands, state.namedSourceDialog, state.namedSourceOnBoard],
        [found.targets?.[0], state.targetOwner, state.targetCommands, state.targetDialog, state.targetOnBoard],
      ]) {
        if (commands && (!node || actOwner(node) !== owner || !sameCommands(commandsAround(node), commands)
          || dialogOf(node) !== dialog || (onBoard && !inside(node, container)))) return { refused: 'named_changed' };
      }
      // (Nor the board's own context: the commands and the dialog it stood in at the first look.)
      if (Array.isArray(state.boardCommands) && (!sameCommands(commandsAround(container), state.boardCommands) || dialogOf(container) !== state.boardDialog)) return { refused: 'named_changed' };
    }
    const out = { complete: grid.complete === true };
    if (!argument.retry) state.gridPathBindings = null;
    const initialPaths = [container];
    if (state.watch) { state.watch.stop(); state.watch = null; }
    Object.assign(state, { after: null, pressed: null, receivers: null, taker: null, contact: null, home: null, homeCell: null, toCell: null, model: null, words: null, sign: null, own: null, acts: null, chosenDrop: null, stoodAt: null, targetOwner: undefined, targetCommands: null, targetDialog: undefined, sourceOwner: undefined, sourceCommands: null, namedSourceDialog: null, namedSourceOnBoard: false, targetOnBoard: false, named: null, namedOwner: null, namedCommands: null, sourceOnBoard: false, sourceDialog: null,
      boardCommands: commandsAround(container), boardDialog: dialogOf(container) });
    if (typeof argument.source === 'string') {
      const source = resolve(argument.source);
      if (!source) return { ...out, refused: 'cell_changed', end: 'source' };
      const here = grid.items.filter(item => item.at[0] === source.parsed.column && item.at[1] === source.parsed.row);
      out.cell = source.cell;
      // (A cover with no item of the reading at the address: covered. With an item there, the press point's hit test decides: a
      // cover that lies UNDER the item takes nothing.)
      if (here.length === 0 && coverOf(source.cell)) return { ...out, refused: 'covered', end: 'source', coveredBy: wordsOf(coverOf(source.cell).node) };
      if (here.length === 0) return { ...out, refused: (grid.marks ?? []).some(mark => mark.address === source.cell) ? 'cell_marked' : 'cell_empty', end: 'source' };
      const centre = centreOf(source.box);
      let item = here.length === 1 ? here[0] : null;
      if (!item) {
        const hit = stack(centre.x, centre.y)[0];
        item = here.find(entry => hit && inside(hit, entry.node)) ?? null;
        if (!item && Number.isSafeInteger(argument.pick) && argument.pick >= 0 && argument.pick < here.length) item = here[argument.pick];
        if (!item) return { ...out, refused: 'cell_items', end: 'source', items: here.slice(0, 8).map(entry => entry.item) };
      }
      const clamp = (value, low, high) => Math.min(Math.max(value, low), high);
      let press = { x: clamp(centre.x, item.box.x + 1, item.box.x + item.box.width - 1), y: clamp(centre.y, item.box.y + 1, item.box.y + item.box.height - 1) };
      const hits = onView(press) ? stack(press.x, press.y) : [];
      // A-1: the item's own act. A control nested INSIDE the addressed item is another act: the point must be one where the item
      // itself takes the pointer; a point elsewhere on the item is tried, and with none the address is refused as covered.
      const itemOwner = actOwner(item.node);
      const onItem = hit => inside(hit, item.node) && actOwner(hit) === itemOwner;
      const good = hits.length && onItem(hits[0]) && supportedAt(source, hits);
      if (onView(press) && !good) {
        // Preserve a real cover's refusal. Search when the requested node is
        // clipped away at the selected point or lacks its place beneath it.
        // A real cover (what tops the item there is not the grid's own item) keeps its refusal. A neighbouring ITEM's sprite over
        // the middle is no cover: another point of the item is tried first (G-2: the middle is the first candidate, not the rule).
        const covered = hits.some(node => inside(node, item.node)) && !inside(hits[0], item.node) && !itemOf(hits[0]);
        const alternate = !covered && findPoint(item.node, item.box,
          (hit, x, y) => onItem(hit) && supportedAt(source, stack(x, y)));
        if (alternate) press = alternate;
        else out.pressCover = hits[0] ? wordsOf(hits[0]) ?? '' : '';
      }
      initialPaths.push(item.node, source.support?.node);
      state.item = item.node;
      const commands = commandsAround(item.node);
      const dialog = dialogOf(item.node);
      if (argument.retry && state.addressedSourceContext && (itemOwner !== state.addressedSourceContext.owner ||
          dialog !== state.addressedSourceContext.dialog || !sameCommands(commands, state.addressedSourceContext.commands))) {
        return { ...out, refused: 'named_changed' };
      }
      state.addressedSourceContext = { owner: itemOwner, commands, dialog };
      state.itemWords = item.item;
      out.press = press;
      out.item = item.item;
      out.pressOnView = onView(press);
    }
    if (typeof argument.destination === 'string') {
      const destination = resolve(argument.destination);
      if (!destination) return { ...out, refused: 'cell_changed', end: 'destination' };
      let drop = centreOf(destination.box);
      out.toCell = state.toCell = destination.cell;
      if (coverOf(destination.cell)) return { ...out, refused: 'covered', end: 'destination', coveredBy: wordsOf(coverOf(destination.cell).node) };
      let hits = onView(drop) ? stack(drop.x, drop.y) : [];
      const ownItem = node => grid.items.some(entry => inside(node, entry.node));
      if (onView(drop) && !targetOwn(destination, hits)) {
        const alternate = destination.support && findPoint(destination.support.node, destination.box,
          (hit, x, y) => targetOwn(destination, stack(x, y)));
        if (alternate) { drop = alternate; hits = stack(drop.x, drop.y); }
        else out.dropCover = hits[0] ? wordsOf(hits[0]) ?? '' : '';
      }
      out.drop = drop;
      out.dropOnView = onView(drop);
      state.chosenDrop = destination.support ? drop : null;
      initialPaths.push(hits[0], destination.support?.node);
      state.destination = hits.find(node => inside(node, container) && !ownItem(node)) ?? container;
    }
    // A mixed grid/literal gesture also verifies its literal end before any
    // input. This uses the same page read as the grid end and survives scroll.
    for (const [literal, node, key] of [[!argument.source, found.sources?.[0], 'press'], [!argument.destination, found.targets?.[0], 'drop']]) {
      if (!literal || !node) continue;
      const box = rectOf(node);
      // The named element, or the item that holds it (B8: the press binds to the item under the pointer).
      // K8 for a named end: IDENTITY IS THE ACT THE NAMED ELEMENT BELONGS TO. Its act owner is the nearest control that holds it
      // (by the page's own semantics: tag, role, tabindex), or none. A point is the named end's when what takes the pointer there
      // lies in the named element (for a source inside an item: in its item) AND has the same act owner: artwork of the same
      // control or the same inert piece, never another control, whether a sibling, or nested inside the named element.
      // (Written limit: a bare element made clickable by script alone carries no semantics and reads as artwork.)
      const holder = itemOf(node);
      const ownerOf = actOwner;
      const owner = ownerOf(node);
      const point = findPoint(node, box, hit => (inside(hit, node) || (!!owner && inside(hit, owner)) || (key === 'press' && !!holder && inside(hit, holder.node))) && ownerOf(hit) === owner);
      out[key] = point ?? centreOf(box);
      out[key + 'OnView'] = onView(out[key]);
      // (Both named ends are bound here, at the first look, before the pointer has moved at all.)
      if (key === 'press') { state.sourceOwner = owner; state.sourceCommands = commandsAround(node); state.namedSourceDialog = dialogOf(node); state.namedSourceOnBoard = inside(node, container); }
      if (key === 'drop') { state.chosenDrop = point; state.targetOwner = owner; state.targetCommands = commandsAround(node); state.targetDialog = dialogOf(node); state.targetOnBoard = inside(node, container); }
      // No point of the named end takes the pointer: refused before input. Where another ITEM of the grid tops a named source,
      // the press check says so in its own word (`press_foreign`), as before.
      const top = !point && out[key + 'OnView'] ? stack(out[key].x, out[key].y)[0] : null;
      if (!point && out[key + 'OnView'] && !(key === 'press' && top && itemOf(top))) out.literalUnsupported = key === 'drop' ? 'target' : 'source';
    }
    if (!argument.retry) {
      const bindings = new WeakMap();
      for (const node of initialPaths) if (node) bindGridPath(node, bindings);
      state.gridPathBindings = bindings;
    }
    state.look = grid.items.map(entry => ({ node: entry.node, at: entry.address, item: entry.item, box: entry.box, acts: acts(entry.node), flat: entry.flat === true, ...(withheld ? { own: ownOf(entry.node) } : {}) }));
    state.covered = (grid.coversAll ?? grid.covers).map(cover => ({ node: cover.node, at: cover.address, words: wordsOf(cover.node), ...(withheld ? { own: ownOf(cover.node) } : {}) }));
    state.known = new Set([...grid.parts.keys(), ...(grid.coversAll ?? grid.covers).map(cover => cover.node)]);
    state.partsAt = grid.parts;
    return out;
  }
  if (op === 'press') {
    const hit = stack(argument.point.x, argument.point.y)[0] ?? null;
    let node, words;
    if (!boardContext({node:container}, pathOf(container))) return { pressed:false, final:true, reason:'press_changed' };
    if (argument.literal === true) {
      const element = found.sources[0];
      // A hover can move the named words into another command while the node and the item around both stay the same: the
      // press is not sent, and a retry does not quietly adopt the other command.
      if (state.sourceCommands && (actOwner(element) !== state.sourceOwner || !sameCommands(commandsAround(element), state.sourceCommands)
        || dialogOf(element) !== state.namedSourceDialog || (state.namedSourceOnBoard && !inside(element, container)))) {
        return { pressed: false, final: true, reason: 'press_changed' };
      }
      if (hit && dialogOf(hit) !== state.namedSourceDialog) return { pressed:false, final:true, reason:'press_changed' };
      const holding = element ? itemOf(element) : null;
      const under = hit ? itemOf(hit) : null;
      if (!element || (!holding && (state.every ?? []).some(other => other !== container && inside(element, other)))) return { pressed: false, reason: 'press_foreign', coveredBy: null };
      // (B8, as before the generic round: a named element inside an ITEM is pressed through its item, wherever in it the point falls.)
      // (The same identity at the press: within the item, the same act owner as the named element.)
      const ownerOf = actOwner;
      if (!hit || ownerOf(hit) !== ownerOf(element) || (holding ? under !== holding : !inside(hit, element))) {
        return { pressed: false, reason: under ? 'press_foreign' : 'press_covered', coveredBy: under ? under.item : hit ? wordsOf(hit) : null };
      }
      node = holding?.node ?? element;
      words = holding?.item ?? null;
    } else {
      const source = resolve(argument.source);
      const item = hit ? itemOf(hit) : null;
      if (!source || !item || item.address !== source.cell || actOwner(hit) !== actOwner(item.node) || (source.support && !supportedAt(source, stack(argument.point.x, argument.point.y)))) {
        return { pressed: false, reason: 'press_foreign', coveredBy: hit && !item ? wordsOf(hit) : item ? item.item : null };
      }
      // A-1: the item is the NODE the first read bound. Another node under the pointer is taken (resolved once more) only when
      // that node is gone or no longer stands at the address (a board re-made or turned). While it still stands there, what
      // tops it is not what was asked for, whatever words it shows.
      const initial = state.addressedSourceContext;
      if (initial && (dialogOf(hit) !== initial.dialog || (item.node === state.item &&
        (actOwner(hit) !== initial.owner || !sameCommands(commandsAround(hit), initial.commands))))) return { pressed:false, final:true, reason:'press_changed' };
      const first = state.item && state.item !== item.node ? grid.items.find(entry => entry.node === state.item) : null;
      if (first && state.item.isConnected === true && first.address === source.cell) return { pressed: false, final: true, reason: 'press_foreign', coveredBy: item.item ?? null };
      // (And the node itself must still say what the first read said of it: a member renamed under the pointer is not reported
      // by its old words.)
      if (state.item === item.node && typeof state.itemWords === 'string' && item.item !== state.itemWords) return { pressed: false, final: true, reason: 'press_changed' };
      node = item.node;
      words = item.item;
    }
    const same = argument.literal === true || node === state.item;
    // Where a pressed node that is no item stood, by the look's own covers and parts and by its ancestry NOW, before any input
    // (a page that re-parents it afterwards changes nothing of where it was).
    let stoodAt = null;
    if (!grid.items.some(entry => entry.node === node)) {
      const cover = (state.covered ?? []).find(entry => entry.node === node || inside(node, entry.node));
      if (cover) stoodAt = cover.at;
      else if (state.partsAt instanceof Map) for (let up = node; up && up !== container && !stoodAt; up = parentOf(up)) stoodAt = state.partsAt.get(up) || null;
    }
    Object.assign(state, { pressed: node, stoodAt, sourceOnBoard: inside(node, container),
      sourceDialog: dialogOf(hit), named: argument.literal === true ? found.sources[0] : node, namedOwner: actOwner(argument.literal === true ? found.sources[0] : node), namedCommands: commandsAround(argument.literal === true ? found.sources[0] : node), model: modelOf(grid), key: keyOf(node), words, sign: signOf(node), own: ownOf(node), acts: acts(node) });
    state.homeCell = state.look.find(entry => entry.node === node)?.at ?? null;
    if (same) watch();
    return { pressed: true, same };
  }
  if (op === 'contact') {
    const point = argument.point;
    const pressed = state.pressed;
    state.contact = modelOf(grid);
    state.transientOwners = new WeakMap();
    if (argument.home === true) {
      const hit = stack(point.x, point.y)[0] ?? null;
      const from = state.look ? state.look.find(entry => entry.node === pressed) : null;
      state.home = from ? from.at : null;
      const path = pathOf(hit);
      const sourceOK = !path.includes(pressed) || (onSourceBoard(path) && sourceContext(actOwner(hit),
        sameCommands(path.filter(pageCommand), state.namedCommands), dialogOf(hit)));
      const fine = !!hit && sourceOK && ownAt(state.contact, path, state.home, pressed);
      return { ...(fine ? { verified: true } : { verified: false, coveredBy: hit ? wordsOf(hit) : null }), ...(state.watch?.seen.release ? { observed: true } : {}) };
    }
    const hits = stack(point.x, point.y).filter(node => !(pressed && inside(node, pressed)));
    const hit = hits[0] ?? null;
    const foreign = { verified: false, reason: 'contact_foreign', coveredBy: hit ? wordsOf(hit) : null };
    if (argument.literal === true) {
      const target = found.targets[0];
      // (And at the release: on the named target, in the act it belongs to, never on a control nested in it.)
      // The named target's act owner and dialog AS THEY STOOD BEFORE ANY INPUT: a page that moves the named words into another
      // control after the press does not make that control the target.
      const targetOwner = state.targetOwner !== undefined ? state.targetOwner : actOwner(target);
      const targetDialog = state.targetDialog !== undefined ? state.targetDialog : dialogOf(target);
      const onTarget = node => node && target && (!state.targetOnBoard || inside(node, container)) && (inside(node, target) || (!!targetOwner && inside(node, targetOwner))) && dialogOf(node) === targetDialog
        && actOwner(node) === targetOwner && (state.targetCommands === null || sameCommands(commandsAround(node), state.targetCommands));
      if (onTarget(hit)) return { verified: true };
      const chosen = state.chosenDrop;
      if (!argument.again && chosen && onTarget(stack(chosen.x, chosen.y).find(node => !(pressed && inside(node, pressed))))) {
        return { ...foreign, point: chosen };
      }
      return foreign;
    }
    const destination = resolve(argument.destination);
    if (!destination) return { verified: false, reason: 'cell_changed' };
    const box = destination.box;
    if (!(point.x >= box.x && point.x < box.x + box.width && point.y >= box.y && point.y < box.y + box.height)) {
      if (argument.again === true) return { verified: false, reason: 'grid_moved' };
      const shifted = destination.support ? findPoint(destination.support.node, box, (node, x, y) =>
        targetOwn(destination, stack(x, y).filter(n => !(pressed && inside(n, pressed))))) : centreOf(box);
      return { verified: false, reason: 'grid_moved', ...(shifted ? { point: shifted } : {}) };
    }
    if (targetOwn(destination, hits)) return { verified: true };
    const chosen = state.chosenDrop;
    if (destination.support && !argument.again && chosen &&
        targetOwn(destination, stack(chosen.x, chosen.y).filter(node => !(pressed && inside(node, pressed))))) {
      return { ...foreign, point: chosen };
    }
    return foreign;
  }
  const pressed = state.pressed;
  const taker = state.taker;
  const now = grid.items.map(entry => ({ node: entry.node, at: entry.address, item: entry.item, box: entry.box, acts: acts(entry.node), flat: entry.flat === true, ...(withheld ? { own: ownOf(entry.node) } : {}) }));
  const look = state.look ?? [];
  const mine = look.find(entry => entry.node === pressed) ?? null;
  const fromCell = mine ? mine.at : null;
  // Where a pressed node that is no item of the look stood at the look, when the look placed it (a cover, a mark, a part).
  const stoodAt = !mine && typeof state.stoodAt === 'string' && state.stoodAt ? state.stoodAt : null;
  // T-5 (the token layer shifted): where every other item of the look moved by the very step our item moved, the page moved the
  // layer: no single item's drop is attributable to the press.
  const stepOf = entry => { const after = now.find(other => other.node === entry.node); return entry.box && after?.box ? [after.box.x - entry.box.x, after.box.y - entry.box.y] : null; };
  const ownStep = mine ? stepOf(mine) : null;
  // A peer the page made anew is followed by its words, when one lost peer and one new node carry them.
  const lookNodes = new Set(look.map(entry => entry.node));
  const fresh = now.filter(entry => !lookNodes.has(entry.node));
  const lost = look.filter(entry => entry.node !== pressed && !now.some(other => other.node === entry.node));
  const remadeSteps = lost.map(entry => { const same = fresh.filter(other => other.item === entry.item); return same.length === 1 && lost.filter(other => other.item === entry.item).length === 1 && entry.box && same[0].box ? [same[0].box.x - entry.box.x, same[0].box.y - entry.box.y] : null; }).filter(Boolean);
  const peers = [...look.filter(entry => entry.node !== pressed).map(stepOf).filter(Boolean), ...remadeSteps];
  const layerShift = !!ownStep && (Math.abs(ownStep[0]) > 1 || Math.abs(ownStep[1]) > 1) && peers.length >= 1
    && peers.every(step => Math.abs(step[0] - ownStep[0]) <= 1 && Math.abs(step[1] - ownStep[1]) <= 1);
  const words = state.words ?? (mine ? mine.item : null);
  const node = state.receivers?.press === 'own' && taker ? taker : pressed;
  const live = !!pressed && pressed.isConnected === true;
  const linked = live && !!node && node.isConnected === true && inside(node, pressed);
  const ours = live ? now.find(entry => entry.node === pressed) ?? null : null;
  const same = live && (typeof state.own !== 'string' || ownOf(pressed) === state.own)
    && (ours ? withheld || words === null || ours.item === words : typeof state.sign !== 'string' || signOf(pressed) === state.sign);
  const classed = !!ours || (typeof state.acts === 'boolean' ? acts(pressed) === state.acts : !mine || acts(pressed) === mine.acts);
  const shown = linked && pressed.getClientRects().length > 0 && node.getClientRects().length > 0;
  const cellAt = rect => {
    if (grid.places) {
      const { x, y } = centreOf(rect);
      if (!onView({ x, y })) return undefined;
      const hits = stack(x, y);
      const found = [...grid.places].filter(([, place]) => hits.some(hit => inside(hit, place.node)));
      if (found.length === 1) return found[0][0];
      return found.length || hits.some(hit => inside(hit, container)) ? undefined : null;
    }
    const spot = kernel.cellOf(lattice, rect);
    return spot ? kernel.address(lattice, spot[0], spot[1]) : null;
  };
  const box = shown && !ours ? rectOf(pressed) : null;
  const mark = shown && node !== pressed ? rectOf(node) : null;
  const cellNow = ours ? ours.at : box ? cellAt(box) : null;
  const standing = shown && (!mark || cellAt(mark) === cellNow) ? cellNow : undefined;
  const retained = live && (same && classed || standing !== undefined && standing === fromCell);
  const place = retained ? standing : undefined;
  const target = argument.literal === true && argument.home !== true ? found.targets[0] : null;
  let inTarget = null;
  if (target && shown && retained) {
    const own = rectOf(node), spot = rectOf(target);
    const x = own.x + own.width / 2, y = own.y + own.height / 2;
    inTarget = inside(node, target) || (x >= spot.x && x < spot.x + spot.width && y >= spot.y && y < spot.y + spot.height &&
      stack(x, y).some(hit => inside(hit, target)));
  }
  const close = (a, b) => (!a && !b) || (!!a && !!b && Math.abs(a.x - b.x) <= 1 && Math.abs(a.y - b.y) <= 1 && Math.abs(a.width - b.width) <= 1 && Math.abs(a.height - b.height) <= 1);
  const sample = { node, retained, linked, place, mark, box, inTarget };
  const previous = state.after;
  state.after = { now, sample };
  const sameNodes = !!previous && previous.now.length === now.length && previous.now.every(entry => now.some(other => other.node === entry.node));
  const was = previous ? previous.sample : null;
  const still = sameNodes && was.node === node && was.retained === retained && was.linked === linked && was.place === place && was.inTarget === inTarget
    && close(was.mark, mark) && close(was.box, box) && previous.now.every(entry => {
      const other = now.find(candidate => candidate.node === entry.node);
      return other.at === entry.at && other.item === entry.item && close(other.box, entry.box);
    });
  if (!still) return { agree: false, motion: sameNodes, ...told };
  const looked = new Map(look.map(entry => [entry.node, entry]));
  const current = new Map(now.map(entry => [entry.node, entry]));
  const renamed = (before, after) => (withheld ? before.own !== after.own : before.item !== after.item);
  const others = { moved: [], removed: [], appeared: [], changed: [] };
  let more = false, shifted = false;
  for (const before of look) {
    if (before.node === pressed) continue;
    const after = current.get(before.node);
    if (!after) { if (before.node.isConnected === true) more = shifted = true; else others.removed.push({ item: before.item, at: before.at, ...(withheld ? { own: before.own } : {}) }); continue; }
    if (after.acts !== before.acts) { more = true; continue; }
    if (after.at !== before.at) others.moved.push({ item: before.item, from: before.at, to: after.at, ...(renamed(before, after) ? { now: after.item } : {}) });
    else if (renamed(before, after)) others.changed.push({ at: before.at, was: before.item, now: after.item });
  }
  // (The one member that takes the pressed item's place when its node is gone, by words unique before and after: the reply
  // names it as the replacement, so its arrival on an occupied cell is not a further change.)
  const aloneOf = (list, word) => list.filter(entry => entry.item === word);
  const heir = !withheld && !live && !(node && node.isConnected === true) && typeof words === 'string' && words !== 'item' && aloneOf(look, words).length === 1
    && aloneOf(now, words).length === 1 && !(state.covered ?? []).some(entry => entry.words === words) && !grid.covers.some(cover => wordsOf(cover.node) === words) ? aloneOf(now, words)[0].node : null;
  const onOccupied = new Set();
  for (const after of now) {
    if (after.node === pressed || looked.has(after.node)) continue;
    if (shifted || state.known?.has(after.node) || (after.flat && look.some(entry => !entry.flat))) { more = true; continue; }
    const arrival = { item: after.item, at: after.at, ...(withheld ? { own: after.own } : {}) };
    // (A control that shows up standing where another item stands is what the next look calls a cover, not an arrival of an
    // item: but first it may be the SAME piece made again where it stood, which the pairing below takes.)
    if (after.acts === true && after.node !== heir && now.some(other => other !== after && other.at === after.at)) onOccupied.add(arrival);
    others.appeared.push(arrival);
  }
  for (let at = others.removed.length - 1; at >= 0; at -= 1) {
    const lost = others.removed[at];
    const same = others.appeared.findIndex(entry => entry.at === lost.at && entry.item === lost.item && entry.own === lost.own);
    if (same >= 0) { others.removed.splice(at, 1); others.appeared.splice(same, 1); }
  }
  // Only an arrival on an occupied cell that no remake accounts for is "more".
  for (let at = others.appeared.length - 1; at >= 0; at -= 1) if (onOccupied.has(others.appeared[at])) { others.appeared.splice(at, 1); more = true; }
  for (const list of [others.removed, others.appeared]) for (const entry of list) delete entry.own;
  if (retained && !same && mine && ours && renamed(mine, ours)) others.changed.push({ at: mine.at, was: mine.item, now: ours.item });
  const covered = (grid.coversAll ?? grid.covers).map(cover => ({ node: cover.node, at: cover.address, words: wordsOf(cover.node), ...(withheld ? { own: ownOf(cover.node) } : {}) }));
  const coveredBefore = state.covered ?? [];
  const remade = entry => entry.node.isConnected !== true && covered.some(other => other.at === entry.at && other.words === entry.words && other.own === entry.own
    && !coveredBefore.some(prior => prior.node === other.node));
  if (covered.length !== coveredBefore.length || coveredBefore.some(entry => !covered.some(other => other.node === entry.node && other.at === entry.at) && !remade(entry))) more = true;
  const holding = cell => now.some(entry => entry.at === cell && (withheld || entry.item === words));
  const left = !live && fromCell !== null && !holding(fromCell);
  const alone = (list, word) => list.filter(entry => entry.item === word);
  const sole = !withheld && !live && !(node && node.isConnected === true) && typeof words === 'string' && words !== 'item' && alone(look, words).length === 1
    && alone(now, words).length === 1 && !coveredBefore.some(entry => entry.words === words) && !grid.covers.some(cover => wordsOf(cover.node) === words) ? alone(now, words)[0].at : null;
  return { agree: true, complete: grid.complete === true, retained, known: place !== undefined, place: place ?? null,
    ourItem: mine ? mine.item : null, ourFrom: fromCell, stoodAt, layerShift, others, more, lost: left, sole, inTarget, altered: retained && !(same && classed), ...told,
    contents: !!pressed && pressed.isConnected === true && typeof state.key === 'string' && keyOf(pressed) !== state.key && (!retained || inside(node, pressed)) };
}
// (Exported: a page function is printed as composed, never read from its source with names the page lacks.)
export const gridActRead = composeSecretPageFunction(pageFunctionOfText(gridActReadSource.toString()
  .replace('__APC_PAGE_GRIDS__', () => PAGE_GRIDS_TEXT).replace('__APC_PARSE_GRID_PLACE__', () => parseGridPlace.toString())
  .replace('__APC_SUPPORTED_DRAG_POINT__', () => supportedDragPoint.toString())));

/**
 * The shared point-destination gesture (ruling 1): pointer to `start`; `beforePress(again)` must answer true or nothing is
 * pressed (its answer is returned); H10 (a): it may answer `{point, end?}` once (the source was resolved again: it stands
 * there now), and the pointer goes there and asks once more (`again`: true), which must answer true; pressed, past the drag
 * threshold, across in steps to `end`, a moment over it; `beforeRelease(point, again)` reads what a release there would land
 * on (G6): verified, release there; `point` (the target moved), go there once and read again; else back to the PRESS point
 * (B6), read there with `beforeRelease(start, false, true)` (B1 a), and released there: `released` "source" when that point
 * was verified, "unverified" when no verified point existed. Trusted input only (the view's own mouse).
 * C3/K3, the error path: when anything throws once the press may have been sent (the driver's own `down` included), the
 * pointer goes back to the PRESS point, is read there like any release, and is released there (`landing.reason`
 * "act_failed"); if that move or that release throws too, nothing more is sent: `released` "failed". Never an unchecked
 * release.
 */
export async function pointDrag(page, start, end, { beforePress = null, beforeRelease = null } = {}) {
  let down = false, pressing = false;
  try {
    await page.mouse.move(start.x, start.y, { steps: 2 });
    if (beforePress) {
      const ask = again => Promise.resolve().then(() => beforePress(again)).catch(() => ({ pressed: false, reason: 'press_unverified' }));
      let ready = await ask(false);
      if (ready && ready !== true && ready.point) {
        start = ready.point;
        if (ready.end) end = ready.end;
        await page.mouse.move(start.x, start.y, { steps: 2 });
        ready = await ask(true);
      }
      if (ready !== true) return { pressed: false, released: false, refusal: ready };
    }
    down = pressing = true;
    await page.mouse.down();
    pressing = false;
    await page.mouse.move(start.x + 6, start.y + 6, { steps: 3 });
    await page.mouse.move(end.x, end.y, { steps: 14 });
    await sleep(120);
    let point = { x: end.x + 2, y: end.y + 2 };
    await page.mouse.move(point.x, point.y, { steps: 2 });
    let landing = { verified: true };
    if (beforeRelease) {
      const read = again => Promise.resolve().then(() => beforeRelease(point, again)).catch(() => ({ verified: false, reason: 'contact_unverified' }));
      landing = await read(false);
      if (landing.verified !== true && landing.point) {
        point = landing.point;
        await page.mouse.move(point.x, point.y, { steps: 4 });
        landing = await read(true);
      }
      if (landing.verified !== true) {
        // B6/B1 (a): back to the PRESS point, verified there like any release; with no verified point, released there all the same.
        await page.mouse.move(start.x, start.y, { steps: 8 });
        const back = await Promise.resolve().then(() => beforeRelease(start, false, true)).catch(() => ({ verified: false }));
        landing = { ...landing, released: back?.verified === true ? 'source' : 'unverified' };
      }
    }
    await page.mouse.up();
    down = false;
    return { pressed: true, released: true, landing };
  } catch (error) {
    if (!down) throw error;
    let released = 'failed', back = null;
    try {
      await page.mouse.move(start.x, start.y, { steps: 8 });
      back = beforeRelease ? await Promise.resolve().then(() => beforeRelease(start, false, true)).catch(() => ({ verified: false })) : null;
      // D5: a release the page's listeners already observed (the driver lost its acknowledgement) is never sent twice.
      if (back?.observed === true) released = 'observed';
      else { await page.mouse.up(); released = back?.verified === true ? 'source' : 'unverified'; }
    } catch { /* said: released "failed" (dragOnGrid corrects it when the page observed that release) */ }
    return { pressed: true, released: released !== 'failed', landing: { verified: false, reason: 'act_failed', released,
      ...(back ? { home: back.verified === true } : {}), ...(pressing ? { pressFailed: true } : {}) } };
  }
}

const said = value => `"${`${value ?? ''}`.slice(0, 60)}"`;
// C13: the one hint of a pressed reply that claims nothing for any reason but a settled, own / own, unchanged board.
const NOT_KNOWN = 'the input was sent; what the page did with it is not known: describe the grid before sending this drag again';
// Round H-1d (K2 amended): a positive reply whose release was not taken by the grid's own content (foreign, or not observed).
const MOVE_SHOWN = 'the move is shown; the release was not seen on the grid\'s own content: look at the grid before continuing';
// Round H-1d (D5): the driver rejected the press and the page's listeners saw none: the input is not known to have been sent.
const NOT_PRESSED = 'the press was not confirmed and the page showed no press: describe the grid before sending this drag again';

/**
 * drag on a grid: `ends` is drag's held end lookup with `grid` set, `counts` its counts with `grid` (the summary). `tools`
 * from dragByLabel: {base, deadlineAtMs, stillWanted, noticeKey, noteControlRegion}.
 *
 * The reply's flags (the contract K1-K6, rounds H-1b and H-1c; CLAUSES-G-H.md):
 * - `receivers: {press, release, pressEvent, releaseEvent}` (K2, C2, C6): what took the trusted press and the release (a
 *   terminal event only), from the page's own events (listeners in the engine's world, capture phase, passive, for the gesture
 *   only): `own`, `foreign` (with `pressedBy` / `releasedBy`, the receiver's words) or `unobserved`; each observed one with the
 *   type of the event that furnished it (`pointer`, `mouse`, `drag`). Anything but `own` on either: no positive flag.
 * - `moved`: settled evidence (two reads agreeing on nodes, cells, words, positions and the receiver's sample), both receivers
 *   own, and the place of the RETAINED receiver differs before and after (a cell; or off the board). from = to is `moved: false`.
 * - `reached` (K1, strict): moved, the release verified at contact (G6), and the retained receiver in the requested cell (or
 *   inside the named destination). Never inferred.
 * - A receiver that is not retained (gone, its item's words changed, or its item in a same-word item's former cell: C1, C10):
 *   `moved` and `dropped` (the owner's `ok`) true with `identity: "replaced"` only under the ruling's four conditions, read on
 *   the words of both observations (C5); `reached` false.
 * - `dropped` = `reached`, or the replaced ruling. `abandoned` (a closed word) with `released`: `source` (the press point,
 *   verified), `unverified` (no verified point existed: released at the press point) or `failed` (C3: the release itself could
 *   not be sent); `abandoned: "act_failed"` is the error path (C3): never a positive flag.
 * - `taken: {from, to}` (H1, B7): `cell`, `item` (an element inside an ITEM of a grid, by its own words) or `literal`.
 * - `grid.evidence`: `settled` / `partial` (C9 included: a retained receiver with no place) / `evidence_lost`; `grid.bound`
 *   (C8): the scheduled time after the release of the LAST read taken (300 ms, then every 150 ms; the read was never taken
 *   earlier): a change the page makes after it is in the next look, never in this reply; `grid.contents: "changed"` (B9).
 * - `next` (C13): a pressed reply with no positive flag and anything but a settled, own / own, unchanged board says the input
 *   was sent and what the page did is not known: describe before sending it again.
 * - `cleanup` (C3): `listeners_left` when the engine's own count of its listeners is not 0 after the act, `listeners_unknown`
 *   when the call that removes them could not run.
 * Round H-1d (CLAUSES-G-H.md: K2 amended, D1-D6; where it differs from the lines above, this wins):
 * - K2 amended: the receivers are DISCLOSURE. A press that is not `own` attributes nothing (no positive flag; the pressed item's
 *   move, if any, is listed under `others`, no `grid.to` unless it stayed on its source); so does the error path (C3). With an
 *   own press, `moved`, `reached` and `ok` follow K1's evidence alone; a positive reply whose release is not `own` carries
 *   `next` = MOVE_SHOWN. "Own" (`ownAt`): one walk up from the hit: an unknown control crossed below the pressed node or a
 *   known item makes it foreign (a part: an unknown control or worded element, as before).
 * - D1: the receiver's own rectangle is read when it is not its holding item's node; its cell must be the holder's, else its
 *   place is unknown (`partial`). Held by no item, it is retained only inside the pressed item node with that node's own words
 *   (`signOf`) unchanged since the press.
 * - D3: (i) retained in the requested cell: `reached`; (ii) retained elsewhere with the word-by-cell roster changed exactly as
 *   requested: `ok` and `moved`, `identity: "ambiguous"`, `reached` false, `grid.to` the requested cell; (iii) `gone` only of a
 *   disconnected receiver; (iv) under `replaced` / `ambiguous`, `grid.to` only when the conditions hold (else the occupancy
 *   change is said under `others`); (v) other retained nodes that moved are said under `others` by node for every word whose
 *   occupancy shows no change (never W under `replaced` / `ambiguous`; never when any node changed its words).
 * - D5: a release the page observed is never sent again (`released: "observed"`) and a cleanup release the page observed is
 *   never `failed`; a press the driver rejected and the page never saw says NOT_PRESSED, never "the input was sent".
 * - D6: a retained receiver settled in a cell that is neither its source nor the requested cell is read on every 150 ms up to
 *   the read scheduled 1,800 ms after the release before it is said as a destination; a deadline first: `partial`, no `to`.
 * Round H-1e (K8; where it differs from the lines above, this wins): D3 (ii) and `identity: "ambiguous"` are gone; every flag,
 * `grid.to` and pairing is about the followed ITEM node (K8-a); a disconnected one is inferred (`replaced`: moved and ok, never
 * reached, `to` the requested cell) only when its words were unique before and after (`sole`, K8-b); `gone` only of that item
 * node; `others` by node with `changed` and `more` (K8-b); a followed node in a third cell waits for D6 whatever the words read.
 */
export async function dragOnGrid(page, input, ends, counts, tools) {
  const { base, deadlineAtMs, stillWanted, noticeKey } = tools;
  const summary = counts.grid;
  const contested = ['source', 'destination'].filter(end => summary[end]?.state === 'contested');
  const source = summary.source && summary.source.state !== 'contested' ? summary.source : null;
  const destination = summary.destination && summary.destination.state !== 'contested' ? summary.destination : null;
  const taken = summary.taken && Object.keys(summary.taken).length > 0 ? { taken: frozen({ ...summary.taken }) } : {};
  const cells = { ...(source?.cell ? { cell: source.cell } : {}), ...(destination?.cell ? { toCell: destination.cell } : {}) };
  const refuse = (refused, next, extra = {}) => frozen({ ...base, dragged: false, dropped: false,
    matched: source ? (source.state === 'item' ? 1 : 0) : counts.sources, targets: destination ? 1 : counts.targets, ...cells, ...taken, refused, ...extra, next });
  for (const end of [source, destination]) {
    if (end?.state === 'unsupported') return refuse('place_unsupported', `the labels do not identify a place there on grid ${said(end.name)}; nothing was sent`,
      destination?.state === 'unsupported' ? { targets: 0 } : {});
    if (end?.state === 'several_grids') return refuse('grid_ambiguous', `those words name a cell in several grids (${end.grids.map(said).join(', ')}): add within, a grid's name; nothing was sent`);
    if (end?.state === 'ambiguous') return refuse('cell_ambiguous', `those words name more than one cell of grid ${said(end.name)} (${end.cells.map(said).join(', ')}): give the column and the row apart; nothing was sent`);
  }
  // H1: an end whose words name an element outside every grid AND a cell, with nothing tying the drag to that grid.
  if (contested.length > 0) {
    const reading = end => {
      const entry = summary[end];
      const where = entry.cell ? `cell ${said(entry.cell)} of grid ${said(entry.name)}` : entry.name ? `cells of grid ${said(entry.name)}` : `cells of grids ${entry.grids.map(said).join(', ')}`;
      return `the ${end === 'source' ? 'phrase' : 'to'} names ${entry.literal === 1 ? 'an element' : `${entry.literal} elements`} outside the grid and ${where}`;
    };
    return refuse('reading_ambiguous', `${contested.map(reading).join('; ')}, and nothing ties the drag to that grid: add within (the grid's name) to take the cell; nothing was sent`,
      { readings: frozen(Object.fromEntries(contested.map(end => [end === 'source' ? 'from' : 'to', frozen(['literal', 'cell'])]))) });
  }
  if (summary.split) return refuse('grid_split', 'the two ends name cells of two different grids: one drag moves within one grid; nothing was sent');
  // C11: a requested cell under an element that is not the grid's own (describe says "(covered)").
  const covered = [source, destination].find(end => end?.state === 'covered');
  if (covered) return refuse('covered', `cell ${said(covered.cell)} of grid ${said(covered.name)} is covered by an element that is not the grid's own: nothing was sent`);
  // R1: a cell where only a mark stands (a highlight, a faint shape) holds no item: refused before input, never called empty.
  if (source?.state === 'marked') return refuse('cell_marked', `cell ${said(source.cell)} of grid ${said(source.name)} holds a mark (a highlight, a faint shape or a box the reading does not take for an item), not an item: nothing was sent; look at the page`);
  if (source?.state === 'empty') return refuse('cell_empty', `cell ${said(source.cell)} of grid ${said(source.name)} holds nothing to pick up (describe says what each cell holds); nothing was sent`);
  const held = [];
  const take = async pick => { const handle = (await ends.evaluateHandle(pick)).asElement(); held.push(handle); return handle; };
  const remaining = () => Math.max(1, deadlineAtMs - Date.now());
  const withheld = input.withheld === true;
  let noticeHeld = false;
  // C3: `watching` while a press check may have installed the gesture's listeners and no after read has taken them; `live`
  // the engine's own count of its listeners left in this world; `pressedOn` once the gesture pressed.
  let watching = false, live = 0, pressedOn = null, receivers = null, bound = 300, before = null;
  const act = async () => {
    const readBefore = (retry = false) => ends.evaluate(gridActRead, { op: 'before', retry, withheld,
      ...(source ? { source: input.phrase } : {}), ...(destination ? { destination: input.to } : {}),
      ...(Number.isSafeInteger(input.pick) ? { pick: input.pick } : {}) });
    const refuseRead = read => {
      if (read.refused === 'named_changed') return refuse('press_changed', 'the named end now belongs to another command: nothing was pressed; describe again');
      if (read.gone) return refuse('grid_gone', 'the grid changed or left the page before the drag: nothing was sent; describe again');
      if (read.refused === 'cell_changed') return refuse('cell_changed', `the ${read.end === 'source' ? 'phrase' : 'to'} no longer names one cell of the grid as it is now: nothing was sent; describe again`);
      if (read.refused === 'cell_marked') return refuse('cell_marked', `cell ${said(read.cell)} holds a mark (a highlight, a faint shape or a box the reading does not take for an item), not an item now: nothing was sent; look at the page`, { matched: 0 });
      if (read.refused === 'cell_empty') return refuse('cell_empty', `cell ${said(read.cell)} holds nothing to pick up now: nothing was sent; describe again`, { matched: 0 });
      if (read.refused === 'cell_items') return refuse('cell_items', `cell ${said(read.cell)} holds ${read.items.length} items (${read.items.map(said).join(', ')}) and a press at its centre lands on none of them: add pick (0 is the first); nothing was sent`);
      if (read.refused === 'covered') return refuse('covered', `cell ${said(read.end === 'source' ? read.cell : read.toCell)} is covered by ${read.coveredBy ? said(read.coveredBy) : 'an element'}, not the grid's own: nothing was sent`, { matched: 1, coveredBy: read.coveredBy || null });
      return null;
    };
    const refuseCover = read => {
      if (read.literalUnsupported) return refuse('hit_unverified', `no verified point on the named ${read.literalUnsupported}; nothing was sent`);
      if (read.pressCover !== undefined) return refuse('covered', `cell ${said(read.cell)}'s item is under ${read.pressCover ? said(read.pressCover) : 'another layer'}, which would take the press: nothing was sent`, { matched: 1, coveredBy: read.pressCover || null });
      if (read.dropCover !== undefined) return refuse('covered', `cell ${said(read.toCell)} is under ${read.dropCover ? said(read.dropCover) : 'another layer'}, which would take the drop: nothing was sent`, { matched: 1, coveredBy: read.dropCover || null });
      return null;
    };
    before = await readBefore();
    let refusal = refuseRead(before);
    if (refusal) return refusal;
    // Scrolled into view first (the page's own scroll), then everything read again: G8 binds the node at the source NOW.
    const first = source ? await take(found => found.grid.item) : await take(found => found.sources[0]);
    await first.scrollIntoViewIfNeeded({ timeout: Math.min(2_000, remaining()) }).catch(() => {});
    before = await readBefore();
    refusal = refuseRead(before);
    if (refusal) return refusal;
    if (destination && before.dropOnView === false) {
      const grid = await take(found => found.grid.nodes[found.grid.selected]);
      await grid.scrollIntoViewIfNeeded({ timeout: Math.min(2_000, remaining()) }).catch(() => {});
      before = await readBefore();
      refusal = refuseRead(before);
      if (refusal) return refusal;
    }
    const item = source ? await take(found => found.grid.item) : first;
    if (typeof tools.noteControlRegion === 'function') tools.noteControlRegion(item, base);
    const spot = destination ? null : await take(found => found.targets[0]);
    const boxCentre = async handle => { const box = await handle.boundingBox(); return box ? { x: box.x + box.width / 2, y: box.y + box.height / 2 } : null; };
    const start = before.press ?? await boxCentre(item);
    const end = before.drop ?? (spot ? await boxCentre(spot) : null);
    const notOnScreen = frozen({ ...base, dragged: false, dropped: false, matched: 1, ...cells, ...taken, refused: 'not_on_screen' });
    if (!start || !end || before.pressOnView === false || before.dropOnView === false) return notOnScreen;
    refusal = refuseCover(before);
    if (refusal) return refusal;
    const target = spot ?? await take(found => found.grid.destination);
    const evidence = await item.evaluateHandle(dragEvidenceInDocument, { destination: target, withheld, phrase: input.phrase, to: input.to });
    held.push(evidence);
    stillWanted(input);
    noticeHeld = true;
    await page.evaluate(actionNoticeInDocument, { op: 'begin', key: noticeKey, act: 'drag', withheld, dragEvidence: evidence }).catch(() => {});
    let pressedSame = true;
    let pressAt = start;
    let refusedBefore = null;
    const gesture = await pointDrag(page, start, end, {
      // G8/G10/H10 (a): the press goes only onto the node resolved for the source, as it is now; that node is ours. If the
      // node under the pointer is another (the board flipped or re-rendered since the look), the ends are resolved once more
      // and asked once more; else nothing is pressed.
      beforePress: async again => {
        watching = true;
        const answer = await ends.evaluate(gridActRead, { op: 'press', point: pressAt, withheld, ...(source ? { source: input.phrase } : { literal: true }) });
        watching = answer.pressed === true && answer.same === true;
        if (watching) return true;
        if (again || answer.final === true) return answer.pressed === true ? { pressed: false, reason: 'press_changed' } : answer;
        if (source) pressedSame = false; // DRAGFX23 retained the previously resolved item.
        const fresh = await readBefore(true);
        refusedBefore = refuseRead(fresh);
        if (!refusedBefore && (!fresh.press || !fresh.drop || fresh.pressOnView === false || fresh.dropOnView === false)) refusedBefore = notOnScreen;
        if (!refusedBefore) refusedBefore = refuseCover(fresh);
        if (refusedBefore) return { pressed: false, reason: refusedBefore.refused };
        // K8: resolved once more, the source must still be the item the first read named (a board that re-renders its pieces keeps
        // their words). Another thing standing at that address now (a panel shown on hover) is not what was asked for.
        if (source && typeof before?.item === 'string' && typeof fresh.item === 'string' && fresh.item !== before.item) return { pressed: false, reason: 'press_changed' };
        before = fresh;
        pressAt = fresh.press;
        return { point: fresh.press, end: fresh.drop };
      },
      // G6/G10: the release only onto the grid's own content at the requested cell, or inside the named destination; B1 (a):
      // the fallback point (`home`) read the same way.
      beforeRelease: (point, again, home) => ends.evaluate(gridActRead, { op: 'contact', point, again, withheld,
        ...(home === true ? { home: true } : destination ? { destination: input.to } : { literal: true }) }),
    });
    if (!gesture.pressed) {
      await page.evaluate(actionNoticeInDocument, { op: 'cancel', key: noticeKey, act: 'drag' }).catch(() => {});
      noticeHeld = false;
      if (refusedBefore) return refusedBefore;
      const why = gesture.refusal ?? {};
      if (why.reason === 'press_changed') return refuse('press_changed', 'the item under the pointer changed again after the source was resolved once more (the board keeps changing): nothing was pressed; describe again', { matched: 1 });
      return refuse(why.reason ?? 'press_unverified', `a press at the source would land on ${why.coveredBy ? said(why.coveredBy) : 'something else'}, not on what was named: nothing was pressed`,
        { matched: 1, ...(why.coveredBy ? { coveredBy: why.coveredBy } : {}) });
    }
    const releasedAt = Date.now();
    const landing = gesture.landing ?? { verified: true };
    const home = landing.verified !== true;
    pressedOn = { abandoned: home ? { abandoned: landing.reason ?? 'contact_unverified', released: landing.released ?? 'unverified',
      ...(landing.coveredBy ? { coveredBy: landing.coveredBy } : {}) } : {} };
    await sleep(300);
    // DRAGFX23's reading, kept for what the page said (notices, new text) and only from the node that took the press (G8).
    let after = null;
    if (pressedSame) {
      try {
        after = await evidence.evaluate(reader => reader.read());
        if (after.detached) after = await evidence.evaluate(reader => reader.read({}));
      } catch { after = null; }
    }
    const notice = await page.evaluate(actionNoticeInDocument, { op: 'take', key: noticeKey, act: 'drag' }).catch(() => null);
    noticeHeld = false;
    // G4 + B10: at rest = two consecutive reads that agree (C1: the receiver's sample too); three reads 150 ms apart from 300 ms;
    // while the same nodes are seen moving, every 150 ms up to 1,800 ms. C8: `bound` is the scheduled time of the last read.
    // D6: an agreeing pair whose retained item stands in a cell that is neither its source nor the requested cell (K8-a: whatever
    // the words read) is `waiting`: the reads go on every 150 ms to the one scheduled at 1,800 ms; a stop short of it (the
    // deadline) is `partial` with no place.
    const fromOf = answer => answer.ourFrom ?? (source ? before.cell ?? null : null);
    const between = answer => answer.retained === true && answer.known === true && typeof answer.place === 'string' && answer.place !== fromOf(answer)
      && (destination ? answer.place !== before.toCell : answer.inTarget !== true);
    let observed = null, motion = false, waiting = null;
    for (let read = 0; read < 11; read += 1) {
      if (read > 0) {
        if (Date.now() + 150 >= deadlineAtMs || (read >= 3 && !waiting && !(motion && Date.now() + 150 - releasedAt <= 1_800))) break;
        await sleep(150);
      }
      bound = 300 + 150 * read;
      const answer = await ends.evaluate(gridActRead, { op: 'after', withheld, ...(before.toCell ? { toCell: before.toCell } : {}),
        ...(destination ? {} : { literal: true }), ...(home ? { home: true } : {}) }).catch(() => ({ gone: true }));
      if (Number.isSafeInteger(answer.listening)) { watching = false; live = answer.listening; }
      if (answer.receivers) receivers = answer.receivers;
      if (answer.gone) { observed = null; waiting = null; break; }
      if (answer.motion) motion = true;
      if (!answer.agree) { waiting = null; continue; }
      if (bound < 1_800 && between(answer)) { waiting = answer; continue; }
      observed = answer; waiting = null; break;
    }
    const stopped = observed === null && waiting !== null;
    if (stopped) observed = waiting;
    receivers = frozen({ press: 'unobserved', release: 'unobserved', ...(receivers ?? {}) });
    const failed = landing.reason === 'act_failed';
    const evidenceWord = observed === null ? 'evidence_lost'
      : !stopped && observed.complete === true && before.complete === true && (observed.known || !observed.retained) ? 'settled' : 'partial';
    // D5: the page's own record outranks the driver's acknowledgement.
    let abandoned = pressedOn.abandoned;
    if (abandoned.released === 'failed' && receivers.release !== 'unobserved') {
      abandoned = { ...abandoned, released: landing.home === true ? 'source' : landing.home === false ? 'unverified' : 'observed' };
    }
    const unsent = failed && landing.pressFailed === true && receivers.press === 'unobserved' ? NOT_PRESSED : NOT_KNOWN;
    if (observed === null) {
      // A lost or never-resting read carries no positive flag (G9).
      return frozen({ ...base, dragged: true, dropped: false, moved: false, reached: false, matched: 1, ...cells, ...taken, ...abandoned, receivers,
        grid: frozen({ evidence: 'evidence_lost', bound, ...(before.item ? { item: before.item } : {}), ...(before.cell ? { from: before.cell } : {}) }), next: unsent });
    }
    // K8-a: our move is the place of the item NODE that held the press, followed from the look to the last read (its class and
    // own appearance unchanged, the pressed node still inside it and in its cell; R4: where its box stands). K8-b: with that node
    // disconnected, a move is inferred (`identity: "replaced"`) only when its words were UNIQUE among the items at the look and
    // are unique now, standing in the requested cell (`sole`); then `reached` stays false. K2 amended: an own PRESS attributes
    // the move, the release is disclosed; the error path (C3) attributes nothing.
    const settled = evidenceWord === 'settled';
    const own = receivers.press === 'own' && receivers.release === 'own';
    const attributed = receivers.press === 'own' && !failed;
    const placeBefore = fromOf(observed);
    const placeNow = observed.retained && observed.known && !stopped ? observed.place : undefined;
    // K1: a move is the followed node leaving the place it was SEEN in. A pressed node that is no item (a control standing over
    // the grid, named by its words) was seen where the look put it as a cover or a part: standing there still is no move.
    const movedByNode = attributed && settled && observed.layerShift !== true && placeNow !== undefined && placeNow !== (placeBefore ?? observed.stoodAt ?? null);
    const reached = movedByNode && landing.verified === true && (destination ? placeNow === before.toCell : observed.inTarget === true);
    const ruled = attributed && !observed.retained && destination !== null && settled && landing.verified === true
      && placeBefore !== null && placeBefore !== before.toCell && observed.sole === before.toCell;
    const moved = ruled || movedByNode;
    const dropped = reached || ruled;
    const ourItem = observed.ourItem ?? before.item ?? null;
    // K8-b: `others` by NODE (the page read's node diff); the re-made node our inferred move stands in is ours, not an appearance.
    const byNode = observed.others;
    const arrival = ruled ? byNode.appeared.findIndex(entry => entry.at === before.toCell && entry.item === ourItem) : -1;
    const rest = { moved: [...byNode.moved], removed: [...byNode.removed], appeared: byNode.appeared.filter((entry, at) => at !== arrival), changed: [...byNode.changed] };
    // K2 amended: a retained item's move our press did not make is the board's change, said under `others`, never as ours.
    if (observed.retained && !attributed && placeNow !== undefined && placeNow !== placeBefore) rest.moved.push({ item: ourItem, from: placeBefore, to: placeNow });
    const captured = destination && dropped ? rest.removed.filter(entry => entry.at === before.toCell) : [];
    const others = { ...rest, removed: rest.removed.filter(entry => !captured.includes(entry)), ...(observed.more ? { more: true } : {}) };
    const othersSaid = kernel.compactDiff(others);
    const to = ruled ? before.toCell : observed.retained && (attributed || placeNow === placeBefore) ? placeNow : undefined;
    const contents = observed.contents === true;
    const gone = observed.lost === true && !ruled;
    const unchanged = !moved && placeNow !== undefined && placeNow === placeBefore && !gone && !contents && observed.altered !== true && othersSaid.unchanged === true;
    const grid = { ...(ourItem ? { item: ourItem } : {}), ...(placeBefore ? { from: placeBefore } : {}), ...(to !== undefined ? { to } : {}), evidence: evidenceWord, bound,
      ...(observed.retained ? {} : { identity: 'replaced' }), ...(gone ? { gone: true } : {}),
      ...(captured.length > 0 ? { captured: captured.slice(0, kernel.LIMITS.diffEntries) } : {}),
      ...(othersSaid.unchanged === true ? {} : { others: othersSaid }), ...(contents ? { contents: 'changed' } : {}), ...(unchanged ? { unchanged: true } : {}) };
    if (!moved && settled && own && observed.retained && source && destination) {
      bindGridDrag(grid, input.phrase, input.to, before.cell, before.toCell);
    }
    const notices = after ? [...new Set([...(notice?.notices ?? []), ...(after.notices ?? [])])] : [...new Set(notice?.notices ?? [])];
    const revealed = withheld || !dropped || !after ? '' : [after.revealed, ...notices].filter(Boolean).join('\n').slice(0, 1_000);
    // C13 and K2 amended: no hint on a positive reply whose release was own, nor on a settled own / own unchanged board.
    // Round H-1f (real run 10, Z14 and Z15; K7: an under-claim is a limit only WITH the hint): a reply that says our item moved
    // but does not claim the requested move (`dropped` false: a wrong destination by node) withholds what the page's own board
    // may show (a page that swaps nodes shows the requested move by its words): it carries the hint as well.
    const positive = moved || dropped || reached;
    const next = positive ? (receivers.release !== 'own' ? MOVE_SHOWN : dropped ? null : NOT_KNOWN) : settled && own && unchanged && !home ? null : unsent;
    return frozen({ ...base, dragged: true, dropped, moved, reached, matched: 1, ...cells, ...taken, ...abandoned, receivers,
      grid: frozen(grid), ...(notices.length ? { notice: notices.join(' · ').slice(0, 1_000) } : {}), ...(revealed ? { revealed } : {}), ...(next ? { next } : {}) });
  };
  let reply, failure = null;
  try {
    reply = await act();
  } catch (error) {
    // C3: a throw once the gesture pressed still answers: what was observed, no positive flag, the hint.
    if (pressedOn === null) failure = error;
    else reply = frozen({ ...base, dragged: true, dropped: false, moved: false, reached: false, matched: 1, ...cells, ...taken, ...pressedOn.abandoned,
      receivers: frozen({ press: 'unobserved', release: 'unobserved', ...(receivers ?? {}) }),
      grid: frozen({ evidence: 'evidence_lost', bound, ...(before?.item ? { item: before.item } : {}), ...(before?.cell ? { from: before.cell } : {}) }), next: NOT_KNOWN });
  } finally {
    if (noticeHeld) await page.evaluate(actionNoticeInDocument, { op: 'cancel', key: noticeKey, act: 'drag' }).catch(() => {});
    for (const handle of held) await handle?.dispose?.().catch?.(() => {});
  }
  // C3: the listeners are removed on every exit; the reply says when the engine's own count is not 0 after.
  let cleanup = null;
  if (watching) {
    const stopped = await ends.evaluate(gridActRead, { op: 'stop' }).catch(() => null);
    if (Number.isSafeInteger(stopped?.listening)) live = stopped.listening; else cleanup = 'listeners_unknown';
  }
  if (!cleanup && live > 0) cleanup = 'listeners_left';
  if (failure) throw failure;
  return cleanup ? frozen({ ...reply, cleanup }) : reply;
}
