// ONCE PER READER (0.10.4, c4): a once-per-task line is said once to each READER of this task's replies, not once to
// whoever asked first. Two readers: the engine's drive (its own opening look, and its own agent), and a caller that is
// not the drive (an outside agent calling the ops through the CLI). The drive's opening look used to use up the line,
// and its reply reaches no model, so an outside agent never heard it.
//
// This file is the ONLY place that
//   - counts a once-per-task line (createOncePerReader: first / clear / snapshot / restore), and
//   - reads the reader stamp (readerOf, readsReaderReply, forDriveReader). The stamp is NEVER an authority: no gate, admission, gear,
//     lane or continuation consults it. Spoofing it costs a caller one line heard once more or once less.
//   - says which reply is a picture (isPictureOp, ASKSEEN): a once-per-task line is said on a reply read as text.
// The stamp's wire key is `reader` (value 'drive'); the drive's client puts it on the commands it sends to an owner whose
// hello said `readsReader: true`, and the owner takes it off the command at intake (takeReaderStamp) before any validation.
// A private-lane op (account, broker, identity) neither carries nor honours it.

export const READERS = Object.freeze(['drive', 'caller']);
// (READSCOPE, final finish Part 3: 'reads', the stated line of a set not all read, after the task's push is spent.)
// (ANSWERPARTS: 'answers', the stated line of a part the finish's own account leaves without a value, after the task's
// push is spent; 'answersask', the outside agent's ask for that account.)
export const KINDS = Object.freeze(['condfirst', 'sitepreset', 'qualifier', 'reads', 'stated', 'answers', 'answersask']);
// TOOLASK (0.10.4): a kind said to the caller reader only. `stated` is the outside agent's ask for the task's conditions
// (and the line of what it stated): the engine's own agent has its own ask in its request, so the drive is never told it
// and nothing is recorded for the drive. Spoofing the stamp still costs only a line heard once more or once less.
// (ANSWERPARTS: `answersask` likewise: the own agent's ask is its tool's argument.)
export const CALLER_ONLY_KINDS = Object.freeze(['stated', 'answersask']);
export const READER_WIRE_KEY = 'reader';
const STAMP = Symbol.for('apc.reader');

// An op of the account lane: it never reaches a once-per-task line, so it neither carries nor honours the stamp. (Its one
// rule lives in ./private-lane.mjs, which the drive reads without reading anything of the stamp.)
import { isPrivateLaneOp } from './private-lane.mjs';
export { isPrivateLaneOp };

// ASKSEEN (0.10.4): a once-per-task line is said on a reply its reader reads as TEXT. A picture op answers with a picture
// (a file's path and size, or the picture's bytes): the two ops IMAGE27 answers so, the view's (`screenshot`) and one
// image's (`image`). Such a reply carries no once-per-task line and uses none up: the line waits for that reader's next
// text reply. (Recorded 17 Nov 2026: a capture tool's screenshot beside the agent, unstamped as any caller's op is, took the
// task's one ask on every Adaptive run, `asked:screenshot:2`, and the outside agent never read it.) Like the stamp, never
// an authority: it decides only whether a line goes on this reply or on the next.
export const PICTURE_OPS = Object.freeze(['image', 'screenshot']);
export function isPictureOp(command) {
  return command !== null && typeof command === 'object' && !Array.isArray(command) && PICTURE_OPS.includes(command.op);
}

// Intake: the wire key comes off the command whatever it holds (no op's input rule ever sees it). Returns 'drive' for
// the one value that means it, else null (the caller reader).
export function takeReaderStamp(command) {
  if (command === null || typeof command !== 'object' || Array.isArray(command) || !Object.hasOwn(command, READER_WIRE_KEY)) return null;
  const value = command[READER_WIRE_KEY];
  delete command[READER_WIRE_KEY];
  return value === 'drive' ? 'drive' : null;
}

// Writes the stamp on an op's own object (its command or its op context), as a symbol: never a parameter, never JSON.
export function stampReader(slot, stamp, command = slot) {
  if (slot === null || typeof slot !== 'object' || stamp !== 'drive' || isPrivateLaneOp(command)) return false;
  Object.defineProperty(slot, STAMP, { value: 'drive', configurable: true });
  return true;
}

export function readerOf(slot) {
  return slot !== null && typeof slot === 'object' && slot[STAMP] === 'drive' ? 'drive' : 'caller';
}

// The hello reply says this owner reads the stamp, only to a hello that carried it (any other hello is byte for byte
// what it was).
export function readsReaderReply(command, payload) {
  return readerOf(command) === 'drive' && payload !== null && typeof payload === 'object' && payload.ok === true
    ? { ...payload, readsReader: true } : payload;
}

// F8 (0.10.4): a reply member meant for the drive alone (the ready-call offers and the echoed held list, `taskConditionOffers`,
// which an outside caller reads as the notice, never as this member): kept on a drive reader's reply, taken off any other's,
// so another caller's reply is what it would be without it. Like readsReaderReply, a reply's shape, never an authority: a
// spoofed stamp costs a caller a few hundred bytes; a missing one costs the drive its no-model call (it fails closed).
export function forDriveReader(slot, payload, key) {
  if (payload === null || typeof payload !== 'object' || !Object.hasOwn(payload, key) || readerOf(slot) === 'drive') return payload;
  const { [key]: dropped, ...rest } = payload;
  return rest;
}

export function createOncePerReader({ bound = 128 } = {}) {
  const said = new Set();
  const compose = (reader, kind, key) => `${reader}|${kind}|${key}`;
  return {
    // true exactly once per (reader, kind, key) per task, and records it; false when it was said or the record is full.
    first(reader, kind, key) {
      if (!READERS.includes(reader) || !KINDS.includes(kind) || typeof key !== 'string') return false;
      if (reader !== 'caller' && CALLER_ONLY_KINDS.includes(kind)) return false;
      const entry = compose(reader, kind, key);
      if (said.has(entry) || said.size >= bound) return false;
      said.add(entry);
      return true;
    },
    // Whether it was already said (never records): a read for a caller that may not say it yet.
    told(reader, kind, key) { return said.has(compose(reader, kind, key)); },
    clear() { said.clear(); },
    size() { return said.size; },
    // What was said, as plain strings: a restore carries it.
    snapshot() { return [...said]; },
    restore(list) {
      said.clear();
      if (!Array.isArray(list)) return;
      for (const entry of list) {
        if (typeof entry !== 'string' || said.size >= bound) continue;
        const [reader, kind] = entry.split('|');
        if (READERS.includes(reader) && KINDS.includes(kind)) said.add(entry);
      }
    },
  };
}
