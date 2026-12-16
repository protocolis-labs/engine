// Pure readings of the owner's own operation journal for the director's ruling DR-159 (see agent-state-ops.spec.md
// beside this file). No I/O, no globals, no clock: every input comes in as plain JSON, every answer goes out as plain
// JSON (agentStateOps), and the golden vectors in tests/vectors/agent-state-ops.vectors.json are the contract any
// implementation must pass.
//   classify: whether one op the agent sent can change the state of the page it acts on (it types, fills, selects,
//     checks, presses or clicks a control, sends keys, drags, uploads, runs a script, or anything else that is not a
//     read, a navigation or a watch). Unknown ops and unknown shapes can change it (fail closed).
//   statement: of a task's ops in the order the owner began them, the state-changing ones begun BEFORE the measured
//     document was first seen (on an earlier document, or the op that loaded it), and whether the journal states none.
//     Ops begun on the measured document after it loaded are not listed: they cannot have made its load state, and
//     the load-time witness and the record's own marks judge what they did to it.

/** The ops that go to an address and act on nothing in the page. The address of the measured document is the proof
 * core's to read (every leaf it carries is accounted there). */
const NAVIGATION = Object.freeze(['navigate', 'back', 'forward']);
/** The ops that only read or watch the page (and the extract below, unless it turns pages). A scroll or a hover moves
 * the view or the pointer and commits no choice; readData and download fetch a same-origin address as a navigation does. */
const WATCH = Object.freeze(['extract', 'find', 'screenshot', 'image', 'scroll', 'waitFor', 'settle', 'hover', 'network', 'readData',
  'ariaRegion', 'download']);
/** The views an op may carry (`then`): each reads the page after the op's act. An extract view that turns pages clicks. */
const VIEWS = Object.freeze(['describe', 'read', 'extract', 'find', 'waitFor', 'query']);

const record = value => value !== null && typeof value === 'object' && !Array.isArray(value);
// More than one page asked: the owner clicks each next page (readPages), a click on a control.
const turnsPages = pages => Number.isSafeInteger(pages) && pages > 1;
// The view an op carries, judged as an op of its own: null when it changes nothing, else the reason.
function viewChanges(command) {
  const spec = command.then;
  if (spec === undefined || spec === null || spec === false) return null;
  if (spec === true) return null; // the shorthand for "describe"
  if (typeof spec === 'string') {
    if (!VIEWS.includes(spec)) return 'then';
    // A shorthand view's arguments stand beside `then` (an extract view's pages are the op's own `pages`).
    return spec === 'extract' && turnsPages(command.pages) ? 'then_pages' : null;
  }
  if (!record(spec)) return 'then';
  if (typeof spec.op === 'string') {
    if (!VIEWS.includes(spec.op)) return 'then';
    return spec.op === 'extract' && (turnsPages(spec.pages) || spec.pageTurn === true) ? 'then_pages' : null;
  }
  // The keyed forms ({find: words}, {waitFor: words}, {query: words}) read only.
  if (typeof spec.find === 'string' || typeof spec.waitFor === 'string' || typeof spec.query === 'string') return null;
  return 'then';
}

function classify(input) {
  const command = input.command;
  if (!record(command) || typeof command.op !== 'string' || command.op.length === 0) return { changing: true, reason: 'unknown' };
  // The owner's own read-only set (and the finish, which turns the wheel and presses nothing).
  if (input.read === true) return { changing: false, reason: 'read' };
  const view = viewChanges(command);
  if (NAVIGATION.includes(command.op)) return view ? { changing: true, reason: view } : { changing: false, reason: 'navigation' };
  if (WATCH.includes(command.op)) {
    if (command.op === 'extract' && (turnsPages(command.pages) || command.pageTurn === true)) return { changing: true, reason: 'pages' };
    return view ? { changing: true, reason: view } : { changing: false, reason: 'watch' };
  }
  return { changing: true, reason: 'acts' };
}

function statement(input) {
  const { ops, firstOperation, complete } = input;
  if (!Array.isArray(ops)) return { none: false, before: [], reason: 'malformed' };
  if (!Number.isSafeInteger(firstOperation)) return { none: false, before: [], reason: 'no_document' };
  const before = [];
  for (const op of ops) {
    if (!record(op) || !Number.isSafeInteger(op.ownerOperation)) return { none: false, before: [], reason: 'malformed' };
    // Fail closed: an op not stated as unchanging counts.
    if (op.ownerOperation < firstOperation && op.changing !== false)
      before.push({ ownerOperation: op.ownerOperation, op: typeof op.op === 'string' ? op.op : null });
  }
  if (complete !== true) return { none: false, before, reason: 'incomplete' };
  return before.length ? { none: false, before, reason: 'changed' } : { none: true, before, reason: 'none' };
}

/** One JSON-in/JSON-out entry: ops classify and statement. */
export function agentStateOps(input) {
  if (!record(input) || !['classify', 'statement'].includes(input.op)) return { error: 'unknown_op' };
  return input.op === 'classify' ? classify(input) : statement(input);
}
