// CAPTCHAHANDOFF1112 (Advisor ruling 157): what a person's live view may send to the session's page, checked on the
// server before anything is dispatched. Shared by the challenge view and later live views (LIVEVIEW1112).
// Coordinates arrive as fractions of the streamed viewport (0 <= f < 1), so the frame's pixel size never matters.
// Never journalled, logged or returned: callers report counts only (liveViewCounts).
export const LIVE_VIEW_TEXT_MAX = 256;
export const LIVE_VIEW_WHEEL_MAX = 2000;
export const LIVE_VIEW_NAMED_KEYS = Object.freeze(['Enter', 'Backspace', 'Delete', 'ArrowLeft', 'ArrowRight', 'ArrowUp',
  'ArrowDown', 'Home', 'End', 'Escape']);
// Advisor ruling 170: step 1 forwards clicks, moves with a button held and today's keys (printable ASCII and the ten named
// keys). Step 2 adds hover, wheel, any printable key, Tab/Shift+Tab and text (composition, paste) under ruling 157.
export const LIVE_VIEW_STEP1 = Object.freeze({ hover: false, wheel: false, text: false, tab: false, unicode: false });
export const LIVE_VIEW_STEP2 = Object.freeze({ hover: true, wheel: true, text: true, tab: true, unicode: true });
// LIVEVIEW1112: a view a person may take control in also sends its three presses: take control, give back, stay.
export const LIVE_VIEW_CONTROL = Object.freeze({ ...LIVE_VIEW_STEP2, control: true });
export const LIVE_VIEW_CONTROL_ACTIONS = Object.freeze(['take', 'give', 'stay']);
export const LIVE_VIEW_BATCH_MAX = 64;

const refuse = why => { const error = new Error(`live view input refused: ${why}`); error.code = 'live_view_input_refused'; throw error; };
const fraction = value => typeof value === 'number' && Number.isFinite(value) && value >= 0 && value < 1;
const CONTROL = /[\p{Cc}]/u;
const codePoints = text => [...text].length;

/** The one event a viewer may send, normalized; throws live_view_input_refused otherwise. */
export function liveViewEvent(command, features = LIVE_VIEW_STEP1) {
  if (!command || typeof command !== 'object' || Array.isArray(command)) refuse('not an event');
  // The frame the person was looking at (its id from the frame's header): the event is mapped through THAT frame.
  if (command.frame !== undefined && !(Number.isSafeInteger(command.frame) && command.frame >= 0)) refuse('not a frame');
  const shown = command.frame === undefined ? {} : { frame: command.frame };
  return { ...checkedEvent(command, features), ...shown };
}
function checkedEvent(command, features) {
  if (command.ctrl || command.alt || command.meta || command.ctrlKey || command.altKey || command.metaKey) refuse('chords are not sent');
  if (command.action === 'done') return { action: 'done' };
  if (features.control === true && LIVE_VIEW_CONTROL_ACTIONS.includes(command.action)) return { action: command.action };
  if (command.action !== undefined) refuse('unknown action');
  const { kind } = command;
  // The person's gesture ended where the view cannot place it (outside the picture, cancelled, the window lost): let go.
  if (kind === 'release') return { kind };
  if (kind === 'down' || kind === 'move' || kind === 'up') {
    if (!fraction(command.fx) || !fraction(command.fy)) refuse('pointer outside the view');
    return { kind, fx: command.fx, fy: command.fy };
  }
  if (kind === 'wheel') {
    if (!features.wheel) refuse('wheel is not forwarded');
    if (!fraction(command.fx) || !fraction(command.fy)) refuse('pointer outside the view');
    const { dx = 0, dy = 0 } = command;
    if (![dx, dy].every(d => typeof d === 'number' && Number.isFinite(d) && Math.abs(d) <= LIVE_VIEW_WHEEL_MAX)) refuse('wheel out of bounds');
    return { kind, fx: command.fx, fy: command.fy, dx, dy };
  }
  if (kind === 'key') {
    const { key } = command;
    if (typeof key !== 'string' || !key) refuse('no key');
    const named = LIVE_VIEW_NAMED_KEYS.includes(key) || (features.tab && key === 'Tab');
    if (!named && (codePoints(key) !== 1 || CONTROL.test(key) || /^\p{Cf}$/u.test(key))) refuse('not a printable key');
    if (!named && !features.unicode && !/^[\x20-\x7e]$/u.test(key)) refuse('not a forwarded key');
    if (command.shift && key !== 'Tab') refuse('shift is sent only with Tab');
    return { kind, key, ...(command.shift && key === 'Tab' ? { shift: true } : {}) };
  }
  if (kind === 'text') {
    if (!features.text) refuse('text is not forwarded');
    const { text } = command;
    if (typeof text !== 'string' || !text) refuse('no text');
    if (codePoints(text) > LIVE_VIEW_TEXT_MAX) refuse('text too long');
    if (CONTROL.test(text)) refuse('control character in text');
    return { kind, text };
  }
  refuse('unknown kind');
}

/** The runtime action for a checked event, in CSS pixels of `box` (the streamed viewport). */
export function liveViewAction(event, box) {
  if (!box || ![box.x, box.y, box.width, box.height].every(Number.isFinite) || box.width <= 0 || box.height <= 0) refuse('no view');
  const at = () => ({ x: box.x + event.fx * box.width, y: box.y + event.fy * box.height });
  if (event.kind === 'down' || event.kind === 'move' || event.kind === 'up') return { kind: event.kind, ...at() };
  if (event.kind === 'wheel') return { kind: 'wheel', ...at(), dx: event.dx, dy: event.dy };
  if (event.kind === 'key') return { kind: 'key', key: event.key, ...(event.shift ? { shift: true } : {}) };
  if (event.kind === 'text') return { kind: 'insert', text: event.text };
  if (event.kind === 'release') return { kind: 'release' };
  refuse('unknown kind');
}

/** Counts only: what a receipt may say about a person's input. */
export function liveViewCounts(events) {
  const counts = { pointer: 0, wheel: 0, keys: 0, texts: 0 };
  for (const event of events) {
    if (event.kind === 'wheel') counts.wheel += 1;
    else if (event.kind === 'key') counts.keys += 1;
    else if (event.kind === 'text') counts.texts += 1;
    else if (event.kind) counts.pointer += 1;
  }
  return counts;
}

/** A batch the page sends: at most LIVE_VIEW_BATCH_MAX checked events, in order; all refused if one is. */
export function liveViewBatch(body, features = LIVE_VIEW_STEP1) {
  const events = body && typeof body === 'object' && Array.isArray(body.events) ? body.events : null;
  if (!events || events.length === 0 || events.length > LIVE_VIEW_BATCH_MAX) refuse('not a batch');
  return events.map(event => liveViewEvent(event, features));
}

// CAPTCHAHANDOFF1112 step 2 (a reviewer's W01/A03 finding): a pushed frame is labelled with the top-level document that
// was committed WHEN IT WAS CAPTURED, or dropped. `frameAt` is the frame's capture time (CDP metadata.timestamp, seconds
// since the epoch); `committedAt` and `paintedAt` are when the engine learned of the latest main-frame commit and of that
// document's first paint (seconds since the epoch, null when none happened since the stream began). A frame captured
// before the new document painted may still show the old one's pixels (the browser holds them across a same-origin
// navigation), so it is dropped; so is a frame with no capture time once any commit has happened.
export function attributedFrame({ frameAt, committedAt = null, paintedAt = null, slackSeconds = 0.01 }) {
  if (committedAt === null) return true;
  if (!Number.isFinite(frameAt)) return false;
  if (paintedAt === null || paintedAt < committedAt) return false;
  return frameAt > Math.max(committedAt, paintedAt) + slackSeconds;
}
