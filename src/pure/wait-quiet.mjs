// Pure rule for when a wait on words ends (see wait-quiet.spec.md beside this file): the words shown (or gone), the
// agent's timeout, the op's own time, or a page that went quiet without showing them. A wait used to sit out its whole
// timeout when the words never came: 60 s on a page whose rows its look could not see, 10 s on a blocked page (Claude
// Opus 5.5 frontier dev read, 17 Oct 2026). A page with nothing at work in it or its frames for about three seconds is
// not about to show them: the wait answers then (settled), and the agent's timeout stays the most it waits. What
// counts as at work is the page's own business, read generously: a request or a stream it has open, a socket, a
// status poll it keeps (its next call due), a call it began a moment ago, a change in what it or a frame shows, a
// spinner, a loading line, a document still loading — and a document the look could not read is never taken for
// still (quiet long enough beside one, the wait gives up and says frames went unread). No DOM, no globals, no clock: the caller looks at the page and keeps the time, this decides. Plain JSON in
// and out (waitQuiet). The golden vectors in tests/vectors/wait-quiet.vectors.json are the contract any
// implementation must pass (JS today; Rust later).

// How long a page must have been quiet, within the wait itself, to end it without the words.
const QUIET_MS = 2_750;
// A page quiet this long within the wait while a document still did not answer (a frame set aside as silent, one
// holding its own thread, one past the sixteen a look reads): the wait gives up then, and says so — never settled.
const UNREAD_GIVE_UP_MS = 10_000;
// Less than this left of the op's own time: the wait ends, so the op can still answer.
const OP_RESERVE_MS = 1_500;
// A request in flight is work up to this old (a slow search API, a script still loading); a stream (an event
// stream, a socket's handshake, a body sent in parts) is work however old.
const REQUEST_HORIZON_MS = 30_000;
// A small answer the page has not read this long after it came is done (its body never "finishes" for the driver).
const BODY_GRACE_MS = 1_000;
// A service worker's own fetch is the page's only when it starts this soon after the document was asked for.
const WORKER_WINDOW_MS = 1_000;
// A page that has just asked a server (an XHR or a fetch) may ask again in a few seconds — a status poll every 2–5 s
// whose second call has not come yet: its quiet counts only from this long after the call began (a wait settles no
// sooner than 6 s after it).
const CALL_HOLD_MS = 3_250;
// A cadence: two starts of one endpoint at least this far apart, at most CADENCE_MAX_MS; its next call is due until
// twice the gap has passed since the last.
const CADENCE_MIN_MS = 100;
const CADENCE_MAX_MS = 30_000;
// Kinds of request that never draw words (pictures, sound, fonts, a beacon).
const IGNORED_TYPES = new Set(['image', 'media', 'font', 'texttrack', 'manifest', 'ping']);
const STREAM_TYPES = new Set(['eventsource', 'websocket']);
const CALL_TYPES = new Set(['xhr', 'fetch']);
// A line that says the document is still at work (mirrors the owner's pending signals: a strong word on its own, or
// a working verb ending in an ellipsis).
const LOADING_STRONG = /^(?:loading|please wait|just a moment|one moment)\b|\bplease wait\b/iu;
const LOADING_WORKING = /^(?:initiali[sz]ing|fetching|searching|processing|updating|saving|submitting|sending|uploading|downloading|connecting|generating|calculating|preparing|working|thinking)\b.*(?:\.{2,}|…)$/iu;
const LOADING_LINE_MAX = 60;
const LIMITS = { frames: 16, requests: 2_048, calls: 512, sockets: 64 };

const count = value => Number.isSafeInteger(value) && value >= 0;
const time = value => count(value);
const timeOrNull = value => value === null || value === undefined || time(value);
const bool = value => typeof value === 'boolean';
const boolOrAbsent = value => value === undefined || bool(value);

// step: whether the wait ends after this look, and why.
function step({ gone = false, present, waitedMs, timeoutMs, leftMs = null, aborted = false, quiet = null }) {
  if (typeof gone !== 'boolean' || typeof aborted !== 'boolean' || ![true, false, null].includes(present)
    || !count(waitedMs) || !count(timeoutMs) || !(leftMs === null || count(leftMs))) return { error: 'bad_input' };
  if (quiet !== null && !(typeof quiet === 'object' && count(quiet.quietMs) && count(quiet.unread))) return { error: 'bad_input' };
  // The words as the wait wants them: shown (or, gone: true, no longer shown). A look that failed (null) is
  // unknown, never proof either way.
  if (present !== null && present !== gone) return { done: true, met: true, why: 'met' };
  if (aborted) return { done: true, met: false, why: 'aborted' };
  if (waitedMs >= timeoutMs) return { done: true, met: false, why: 'timeout' };
  if (leftMs !== null && leftMs < OP_RESERVE_MS) return { done: true, met: false, why: 'op_time' };
  // Quiet without the words: only a wait for words to appear, only when they were looked for and not seen, only when
  // every document was read (a frame that did not answer may be at work), and only quiet seen within this wait.
  // A document left unread never lets it settle; quiet long enough beside one, the wait gives up and says so.
  if (!gone && present === false && quiet !== null) {
    const quietMs = Math.min(quiet.quietMs, waitedMs);
    if (quiet.unread === 0 && quietMs >= QUIET_MS) return { done: true, met: false, why: 'settled', quietMs };
    if (quiet.unread > 0 && quietMs >= UNREAD_GIVE_UP_MS) return { done: true, met: false, why: 'unread', quietMs, unread: quiet.unread };
  }
  return { done: false };
}

// plan: whether this wait's looks should look at the page's quiet at all (a wait that can never settle — gone: true,
// or a timeout no longer than the quiet a settle needs — never pays for it).
function plan({ gone = false, timeoutMs }) {
  if (!bool(gone) || !count(timeoutMs)) return { error: 'bad_input' };
  return { quiet: gone === false && timeoutMs > QUIET_MS };
}

// print: what a document shows, as a wait compares it between looks — its length and a 32-bit FNV-1a hash of its
// UTF-16 code units (hex, 8 digits) — and whether a short line of it says it is still loading or at work.
function print({ text }) {
  if (typeof text !== 'string') return { error: 'bad_input' };
  let hash = 0x811c9dc5;
  for (let at = 0; at < text.length; at += 1) {
    hash ^= text.charCodeAt(at);
    hash = Math.imul(hash, 0x01000193) >>> 0;
  }
  let loading = false;
  for (const raw of text.split('\n')) {
    const line = raw.replace(/\s+/gu, ' ').trim();
    if (line.length === 0 || line.length > LOADING_LINE_MAX) continue;
    if (LOADING_STRONG.test(line) || LOADING_WORKING.test(line)) { loading = true; break; }
  }
  return { print: `${text.length}:${hash.toString(16).padStart(8, '0')}`, loading };
}

const READS = new Set(['read', 'unread', 'replaced']);
const FRAME_READS = new Set(['read', 'unread', 'replaced', 'refused', 'hidden']);
const validMain = main => main !== null && typeof main === 'object' && READS.has(main.read)
  && boolOrAbsent(main.complete) && boolOrAbsent(main.busy) && boolOrAbsent(main.loading)
  && timeOrNull(main.changedAtMs) && timeOrNull(main.mutatedAtMs);
const validFrame = frame => frame !== null && typeof frame === 'object' && FRAME_READS.has(frame.read)
  && boolOrAbsent(frame.loading) && timeOrNull(frame.changedAtMs);
const validRequest = request => request !== null && typeof request === 'object' && typeof request.type === 'string'
  && time(request.startedAtMs) && timeOrNull(request.respondedAtMs) && timeOrNull(request.endedAtMs)
  && (request.endpoint === null || request.endpoint === undefined || typeof request.endpoint === 'string')
  && boolOrAbsent(request.smallBody) && boolOrAbsent(request.streaming) && boolOrAbsent(request.fromWorker)
  && boolOrAbsent(request.mainNavigation) && boolOrAbsent(request.beacon);
const validCall = call => call !== null && typeof call === 'object' && typeof call.endpoint === 'string' && time(call.startedAtMs);
const validSocket = socket => socket !== null && typeof socket === 'object' && time(socket.openedAtMs)
  && timeOrNull(socket.closedAtMs);
const listOf = (value, limit, valid) => Array.isArray(value) && value.length <= limit && value.every(valid);

// quiet: how long the page has been quiet, from the facts of one look (see the spec's "quiet" rules), and how many
// documents the look could not read.
function quiet(input) {
  const { nowMs, anchorAtMs = 0, main, frames = [], framesBeyond = 0, requests = [], calls = [], sockets = [] } = input;
  if (!time(nowMs) || !time(anchorAtMs) || !validMain(main) || !listOf(frames, LIMITS.frames, validFrame) || !count(framesBeyond)
    || !listOf(requests, LIMITS.requests, validRequest) || !listOf(calls, LIMITS.calls, validCall)
    || !listOf(sockets, LIMITS.sockets, validSocket)) return { error: 'bad_input' };
  const unread = (main.read === 'unread' ? 1 : 0) + frames.filter(frame => frame.read === 'unread').length + framesBeyond;
  const held = why => ({ quietMs: 0, unread, held: why });
  // A request is the page's when it began with this document (a service worker's own only at its start) and is of a
  // kind that can draw words (the document's own navigation always) — never a known analytics or ad beacon (the
  // caller says which: `beacon`). Any other, however often it repeats, is the page at work.
  const counted = request => request.startedAtMs >= anchorAtMs
    && !(request.fromWorker === true && request.startedAtMs - anchorAtMs > WORKER_WINDOW_MS)
    && (request.mainNavigation === true || (!IGNORED_TYPES.has(request.type) && request.beacon !== true));
  const mine = requests.filter(counted);
  const inFlight = mine.filter(request => request.endedAtMs === null || request.endedAtMs === undefined);
  // A small answer left unread past its grace is done: it ended when it came.
  const released = request => request.smallBody === true && request.streaming !== true && time(request.respondedAtMs)
    && nowMs - request.respondedAtMs >= BODY_GRACE_MS;
  // The XHR and fetch calls this document began (answered ones from the longer history too), once each.
  const starts = new Map();
  const noteStart = (endpoint, startedAtMs) => {
    if (typeof endpoint !== 'string' || startedAtMs < anchorAtMs) return;
    const list = starts.get(endpoint) ?? starts.set(endpoint, new Set()).get(endpoint);
    list.add(startedAtMs);
  };
  for (const request of mine) if (CALL_TYPES.has(request.type)) noteStart(request.endpoint ?? `#${request.startedAtMs}`, request.startedAtMs);
  for (const call of calls) noteStart(call.endpoint, call.startedAtMs);

  // At work now, in this order.
  if (main.read === 'replaced' || frames.some(frame => frame.read === 'replaced')) return held('replaced');
  if (main.complete === false) return held('loading');
  if (main.busy === true || main.loading === true || frames.some(frame => frame.read === 'read' && frame.loading === true)) return held('busy');
  if (inFlight.some(request => request.streaming === true || STREAM_TYPES.has(request.type))) return held('stream');
  if (inFlight.some(request => nowMs - request.startedAtMs < REQUEST_HORIZON_MS && !released(request))) return held('request');
  if (sockets.some(socket => socket.closedAtMs === null || socket.closedAtMs === undefined)) return held('socket');
  let lastCallAt = null;
  for (const set of starts.values()) {
    const sorted = [...set].sort((left, right) => left - right);
    const last = sorted[sorted.length - 1];
    lastCallAt = lastCallAt === null ? last : Math.max(lastCallAt, last);
    if (sorted.length < 2) continue;
    const gap = last - sorted[sorted.length - 2];
    if (gap >= CADENCE_MIN_MS && gap <= CADENCE_MAX_MS && nowMs - last < 2 * gap) return held('poll');
  }
  if (lastCallAt !== null && nowMs < lastCallAt + CALL_HOLD_MS) return held('call');

  // Otherwise quiet since the latest thing that happened.
  let latest = anchorAtMs;
  const note = at => { if (time(at)) latest = Math.max(latest, at); };
  for (const request of mine) {
    note(request.startedAtMs);
    note(request.respondedAtMs);
    note(request.endedAtMs);
  }
  if (lastCallAt !== null) note(lastCallAt + CALL_HOLD_MS);
  for (const socket of sockets) { note(socket.openedAtMs); note(socket.closedAtMs); }
  note(main.changedAtMs);
  note(main.mutatedAtMs);
  for (const frame of frames) if (frame.read === 'read') note(frame.changedAtMs);
  return { quietMs: Math.max(0, nowMs - latest), unread };
}

// The one entry: { op, ... } in, plain JSON out; an unknown op answers { error: 'unknown_op' }.
export function waitQuiet(input) {
  switch (input?.op) {
    case 'step': return step(input);
    case 'plan': return plan(input);
    case 'print': return print(input);
    case 'quiet': return quiet(input);
    default: return { error: 'unknown_op' };
  }
}
