// HOLD THE PAGE FUNCTIONS (0.10.6; speed-hold/HOLD-FUNCTIONS-DESIGN.md with its four amendments and
// speed-hold/RULING-AMENDMENT-4.md; the tests of record tests/hold-functions0106*.test.mjs state the protocol). The engine
// sends each page function as source text on every call. Here a function the ENGINE REGISTERED as its own is kept, after
// its first whole send, in ONE Map the engine holds by protocol handle in a world it made for its own reads; later calls in
// that world send a short form and the key. Nothing is put on any global, document or prototype; the page's own world, the
// agent's world and any world the engine cannot positively call its own keep nothing.
//
// WHICH TEXT MAY BE HELD (Amendment 4): only an exact text registered below, by the engine's own modules, under a key given
// with it. Nothing here reads, scans, parses or hashes a text to decide: every unregistered text is sent whole on every
// call, whatever it looks like. That a registered text is safe to keep as ONE function object for many calls is proven
// outside the product, by the parser audit over this registry's whole inventory (tests/hold-functions0106-registry.test.mjs).

export const HELD_TOKEN = 'apc-held-functions.v1';
export const HELD_MIN_BYTES = 2048;
export const HELD_MAX_BYTES = 8 * 1024 * 1024;
export const HELD_MAX_COUNT = 32;

// ---- the registry --------------------------------------------------------------------------------------------------------
// A key names exactly one text and a text has exactly one key, for the life of the process. The same pair again is nothing;
// any other use of either throws before anything changes. Host-internal: no operation, page, agent or configuration text
// reaches this function.
const byKey = new Map();
const byLength = new Map();

// The length is only an index into the closed inventory. Comparing the complete
// text is the sole admission test. A builder takes no arguments, is declared at
// module load and never sees the text being looked up. Enumerating for audit
// forces even builders whose size has never appeared in a request.
// AT A CALL AND AT A DECLARATION a builder that fails is simply no match: an unregistered text goes whole, whatever its length,
// and no engine module fails to load or to answer because a catalogue entry has drifted from its source. Only the
// enumeration (registeredHeldFunctions, which the audit of record reads) lets the failure through.
const builtText = entry => { try { return entry.text; } catch { return null; } };
export function declareHeldFunction(key, length, build) {
  if (typeof key !== 'string' || !key || !Number.isSafeInteger(length) || length < 1 || typeof build !== 'function')
    throw new TypeError('expected a held key, declaration length and builder');
  let text, bytes, failed = null;
  const entry = {
    key,
    length,
    // (A builder that cannot give its text, or gives one of another length, has failed for good: the same error every time.)
    get text() {
      if (failed !== null) throw failed;
      if (text === undefined) {
        try {
          const built = build();
          if (typeof built !== 'string' || built.length !== length) {
            throw new Error(`held declaration length changed: ${key} (declared ${length}, built ${typeof built === 'string' ? built.length : typeof built})`);
          }
          text = built;
          bytes = Buffer.byteLength(text);
        } catch (error) { failed = error; throw error; }
      }
      return text;
    },
    get bytes() { return bytes; }, // read only after an exact match
  };
  const known = byKey.get(key);
  if (known) {
    // (The same key declared again, as when this module's importer is loaded twice: the same text, or neither can be built.)
    if (known.length === length && builtText(known) === builtText(entry)) return;
    throw new Error('held key already names another declaration');
  }
  const peers = byLength.get(length) ?? [];
  const mine = peers.length > 0 ? builtText(entry) : null;
  if (mine !== null && peers.some(peer => builtText(peer) === mine)) throw new Error('held declaration already has another key');
  byKey.set(key, entry);
  peers.push(entry);
  byLength.set(length, peers);
}

export function registerHeldFunction(key, text) {
  if (typeof text !== 'string') throw new TypeError('expected declaration text');
  declareHeldFunction(key, text.length, () => text);
}

// Whether a text is one the catalogue holds: the same exact-text test a call makes. Nothing is sent and no world is asked.
// (A seam that has another way to shorten a declaration asks this first: a held text goes by the hold alone.)
export function isHeldDeclaration(text) {
  if (typeof text !== 'string') return false;
  const entry = byLength.get(text.length)?.find(candidate => builtText(candidate) === text);
  return entry !== undefined && entry.bytes >= HELD_MIN_BYTES && entry.bytes <= HELD_MAX_BYTES;
}
// For the audit and for whoever re-measures the catalogue on a changed tree: every declaration, its declared length and
// what its builder gives now. Nothing here admits anything.
export function heldDeclarationAudit() {
  return [...byKey.values()].map(entry => { try { return { key: entry.key, declared: entry.length, built: entry.text.length }; }
    catch (error) { return { key: entry.key, declared: entry.length, error: String(error?.message ?? error) }; } });
}

export function registeredHeldFunctions() {
  return Object.freeze([...byKey.values()].map(({ key, text }) => Object.freeze({ key, text })));
}

const TABLE_MAKE = 'function () { return new Map(); }';
// THE WHOLE FORM. The function's text is evaluated as an ARGUMENT, outside every scope of the wrapper: no binding here is
// visible to it (its `this`, its free names and its `arguments` are what they are when it is sent alone). The last three
// arguments are the table, the key and the keys to drop; the rest, and the receiver, are the caller's.
const wholeForm = text => `((f) => function () { const n = arguments.length, t = arguments[n - 3]; for (const k of arguments[n - 1]) t.delete(k); t.set(arguments[n - 2], f); return f.apply(this, Array.from(arguments).slice(0, n - 3)); })((${text}\n))`;
// THE SHORT FORM. A miss answers [tag, 0]; a value [tag, 1, value]; undefined [tag, 1] (JSON would lose it).
const SHORT = `function () { const n = arguments.length, f = arguments[n - 2].get(arguments[n - 1]); if (typeof f !== 'function') return ['${HELD_TOKEN}', 0]; const v = f.apply(this, Array.from(arguments).slice(0, n - 2)); return v === undefined ? ['${HELD_TOKEN}', 1] : ['${HELD_TOKEN}', 1, v]; }`;
// Where the caller's send awaits its answer, the envelope must hold the SETTLED value, taken exactly as the protocol takes
// it: `await` adopts a promise or any thenable, whatever its `then` returns.
const SHORT_AWAITED = `async function () { const n = arguments.length, f = arguments[n - 2].get(arguments[n - 1]); if (typeof f !== 'function') return ['${HELD_TOKEN}', 0]; const v = await f.apply(this, Array.from(arguments).slice(0, n - 2)); return v === undefined ? ['${HELD_TOKEN}', 1] : ['${HELD_TOKEN}', 1, v]; }`;

// ---- which world may hold ----------------------------------------------------------------------------------------------
// Only a world its maker registered here, with the maker's own test of it asked again at every call (the engine's private
// world, and not the agent's). A context number or an object id is no proof.
const allowed = new WeakMap();
export function heldWorldMade(world, stillOwn) {
  if (world !== null && typeof world === 'object' && typeof stillOwn === 'function') allowed.set(world, stillOwn);
  return world;
}
const ownWorld = world => {
  if (world === null || typeof world !== 'object') return false;
  const test = allowed.get(world);
  try { return typeof test === 'function' && test() === true && typeof world.objectId === 'string' && typeof world.session?.send === 'function'; }
  catch { return false; }
};

// One state per world, found by its session AND its global's object id (the same id on another session is another world).
const bySession = new WeakMap();
const GONE = /Cannot find context|Could not find object|Execution context was destroyed|context with given id|No frame for given id|Target closed|Session closed/iu;
function stateOf(world) {
  let worlds = bySession.get(world.session);
  if (worlds === undefined) bySession.set(world.session, worlds = new Map());
  let state = worlds.get(world.objectId);
  if (state !== undefined) return state;
  // A world this one replaces while it is still alive gives its table back, by the table's own object id; a world known
  // gone is sent nothing.
  for (const [id, old] of worlds) {
    if (old.gone === null && typeof old.tableId === 'string') {
      try { Promise.resolve(world.session.send('Runtime.releaseObject', { objectId: old.tableId })).catch(() => {}); } catch { /* nothing held */ }
    }
    worlds.delete(id);
  }
  // keys: key -> bytes, in the order stored (reserved when a store is ADMITTED, so many first stores at once cannot pass
  // the limits together); flying: the keys whose store has not been answered yet.
  // late: key -> how many of its store attempts were never answered and may still run: never dropped while any remains.
  state = { table: null, tableId: null, refused: false, gone: null, keys: new Map(), bytes: 0, drops: [], storing: new Map(), flying: new Set(), late: new Map() };
  worlds.set(world.objectId, state);
  return state;
}
// The table is made once per world, by a send of the seam's own (no one caller's deadline or stop cancels it for the
// others). Each caller waits for it under its OWN bound. A world gone while it was being made is gone for every caller.
function tableOf(state, world, awaitPromise, shared) {
  if (state.table === null) {
    state.table = Promise.resolve().then(() => shared({ functionDeclaration: TABLE_MAKE, objectId: world.objectId,
      // (The send point's own promise policy, as on every send it makes.)
      arguments: [], returnByValue: false, awaitPromise, silent: true, userGesture: false, generatePreview: false }))
      .then(reply => {
        const id = reply?.result?.objectId;
        if (reply?.exceptionDetails !== undefined || typeof id !== 'string') { state.refused = true; return null; }
        state.tableId = id;
        return id;
      }, error => { if (GONE.test(`${error?.message ?? error}`)) state.gone = error; else state.refused = true; return null; });
  }
  return state.table;
}
const never = () => {};
const unbound = wait => wait;
function defer() { let resolve = never; const promise = new Promise(done => { resolve = done; }); return { promise, resolve }; }

/**
 * One call of a page function, held where it may be.
 * `params`: the Runtime.callFunctionOn parameters the caller was about to send; `send(params)`: the caller's own bounded send.
 * `check()`: the caller's stop test, asked again after any wait. `bound(wait)`: the caller's own bound on a wait for work
 * shared with other callers (it rejects with the caller's own error when the caller's time is up; the shared work goes on
 * for the others). `shared(params)`: the seam's send for work no one caller owns (making the table).
 * `attempt(params)`: for a store, `{ reply, done }`: the reply bounded for this caller, and a promise that settles (never
 * rejects) only when that request itself has ended.
 * Answers null (send it whole, as today) or a protocol reply in the shape the caller already reads. A page exception is
 * answered as it is and never tried again; an error of the send is thrown as the send threw it; a world found GONE is
 * thrown to every caller of that world, and nothing more is sent there.
 */
export async function heldCall(world, params, send, { check = never, bound = unbound, shared = null, attempt = null } = {}) {
  if (!ownWorld(world) || typeof params?.functionDeclaration !== 'string' || params.returnByValue !== true) return null;
  const declaration = params.functionDeclaration;
  const entry = byLength.get(declaration.length)?.find(candidate => builtText(candidate) === declaration);
  if (entry === undefined || entry.bytes < HELD_MIN_BYTES || entry.bytes > HELD_MAX_BYTES) return null;
  const state = stateOf(world);
  if (state.gone !== null) throw state.gone;
  if (state.refused) return null;
  const tableId = await bound(tableOf(state, world, params.awaitPromise === true,
    typeof shared === 'function' ? shared : request => world.session.send('Runtime.callFunctionOn', request)));
  check();
  if (state.gone !== null) throw state.gone;
  if (tableId === null) return null;
  const { key, bytes } = entry;
  const own = Array.isArray(params.arguments) ? params.arguments : [];
  const guard = async promise => {
    try { return await promise; }
    catch (error) { if (GONE.test(`${error?.message ?? error}`)) state.gone = error; throw error; }
  };
  // THE STOP IS ASKED AT THE DISPATCH ITSELF: the check and the send are one synchronous step, so a caller cannot end
  // between being found live and its request leaving. (A send that throws at once is answered as a rejection.)
  const marked = request => { check(); let sent; try { sent = send(request); } catch (error) { sent = Promise.reject(error); } return guard(sent); };
  // A first store of the same text already on its way: wait for it (it never rejects) under this caller's own bound, then
  // go by the short form. The clock is asked after every wait and again right before every send of this caller's: a wait
  // that ends in the same turn as the caller's time does not let the caller run late.
  while (state.storing.has(key)) { await bound(state.storing.get(key)); check(); if (state.gone !== null) throw state.gone; }
  let reserved = false;
  if (state.keys.has(key)) {
    check();
    const reply = await marked({ ...params, functionDeclaration: params.awaitPromise === true ? SHORT_AWAITED : SHORT,
      arguments: [...own, { objectId: tableId }, { value: key }] });
    if (reply?.exceptionDetails !== undefined || reply?.result === undefined) return reply;
    const value = reply.result.value;
    if (!Array.isArray(value) || value[0] !== HELD_TOKEN) return reply;
    if (value[1] === 1) return { ...reply, result: value.length > 2 ? { type: typeof value[2], value: value[2] } : { type: 'undefined' } };
    // A miss: the world does not have it (now). One whole send, here, and no more.
    check();
    if (state.storing.has(key)) return null;
    if (state.flying.has(key)) reserved = true;   // an unanswered store's room is still held: store again in that room
    else if (state.keys.has(key)) { state.bytes -= state.keys.get(key); state.keys.delete(key); }
  }
  check();
  if (!reserved) {
    // ROOM, decided here and now, before anything is sent: oldest first, a hit never moved an entry. An entry whose own
    // store has not been answered is never dropped (its send may yet run after the drop): where room would need that,
    // this call goes whole and is not kept.
    const dropping = [];
    let count = state.keys.size, size = state.bytes;
    for (const [oldest, held] of state.keys) {
      if (count < HELD_MAX_COUNT && size + bytes <= HELD_MAX_BYTES) break;
      if (state.flying.has(oldest)) return null;
      dropping.push(oldest); count -= 1; size -= held;
    }
    if (count >= HELD_MAX_COUNT || size + bytes > HELD_MAX_BYTES) return null;
    for (const oldest of dropping) { state.bytes -= state.keys.get(oldest); state.keys.delete(oldest); state.drops.push(oldest); }
    state.keys.set(key, bytes); state.bytes += bytes; state.flying.add(key);
  }
  const settled = defer();
  state.storing.set(key, settled.promise);
  // The keys dropped ride on this send and on every whole send until one that carried them is answered.
  const drops = state.drops.filter(dropped => dropped !== key).slice(0, 256);
  let stored = false;
  // THE STORE ATTEMPT. Where the seam can say when the request ITSELF has finished (`attempt`: its reply, bounded for this
  // caller, and `done`, which settles only at the request's own end), an unanswered attempt is accounted for until then.
  // Where it cannot, until the world ends.
  let tried = null;
  try {
    const request = { ...params, functionDeclaration: wholeForm(params.functionDeclaration),
      arguments: [...own, { objectId: tableId }, { value: key }, { value: drops }] };
    // (No wait stands between the check above the room decision and this dispatch: one synchronous step. An attempt that
    // throws at once is an attempt that ended at once.)
    try { tried = typeof attempt === 'function' ? attempt(request) : null; }
    catch (error) { tried = { reply: Promise.reject(error), done: Promise.resolve() }; }
    const reply = tried !== null && typeof tried?.reply?.then === 'function' ? await guard(tried.reply) : await marked(request);
    // (The store precedes the call in the whole form: answered at all, the function is held, whatever it answered.)
    stored = reply?.result !== undefined || reply?.exceptionDetails !== undefined;
    if (stored) state.drops = state.drops.filter(dropped => !drops.includes(dropped) && dropped !== key);
    return reply;
  } finally {
    // ANSWERED: this attempt is over; the entry may be dropped in its turn, unless an EARLIER attempt for the same key is
    // still unaccounted for. NOT ANSWERED (the caller's time ended, the send failed): the request was not cancelled and
    // may still run in the world. Only ITS OWN end settles it: a later hit, or a later answered store of the same key,
    // settles nothing of it. Until then (or, where the seam cannot say, for as long as the world lasts) the key stays
    // charged and is never dropped. No call is replayed for it.
    if (!stored && state.gone === null) {
      state.late.set(key, (state.late.get(key) ?? 0) + 1);
      if (tried !== null && typeof tried?.done?.then === 'function') {
        tried.done.then(() => {
          const left = (state.late.get(key) ?? 1) - 1;
          if (left > 0) state.late.set(key, left);
          else { state.late.delete(key); if (!state.storing.has(key)) state.flying.delete(key); }
        }, () => {});
      }
    }
    if (stored && !state.late.has(key)) state.flying.delete(key);
    state.storing.delete(key);
    settled.resolve();
  }
}
