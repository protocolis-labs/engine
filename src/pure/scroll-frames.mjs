// Pure rules for a scroll toward words the page's own document does not hold (see scroll-frames.spec.md beside this
// file): which shown frame it turns, when it turns none, and the one line that names the scrollers a shown frame
// holds. No I/O, no globals, no clock: every input comes in as plain JSON and every answer goes out as plain JSON
// (scrollFrames). The golden vectors in tests/vectors/scroll-frames.vectors.json are the contract any implementation
// must pass (JS today; Rust → WASM later).

const MAX_FRAMES = 16;
const MAX_SCROLLERS = 8;
const SHOWN_FRAMES = 2;
const SHOWN_SCROLLERS = 4;
const LINE_LIMIT = 400;

const whole = value => Number.isSafeInteger(value) && value >= 0;
const text = value => typeof value === 'string';
const squash = value => `${value}`.normalize('NFKC').replace(/\s+/gu, ' ').trim();
const clip = (value, limit) => (value.length <= limit ? value : `${value.slice(0, limit - 1)}…`);

function frameOk(frame) {
  return frame !== null && typeof frame === 'object' && !Array.isArray(frame) && whole(frame.index)
    && text(frame.name) && frame.name.length <= 200
    && (frame.holds === undefined || typeof frame.holds === 'boolean')
    && (frame.read === undefined || typeof frame.read === 'boolean')
    && (frame.scrollers === undefined || (Array.isArray(frame.scrollers) && frame.scrollers.length <= MAX_SCROLLERS
      && frame.scrollers.every(scroller => scroller !== null && typeof scroller === 'object' && !Array.isArray(scroller)
        && (scroller.name === undefined || scroller.name === null || text(scroller.name))
        && (scroller.first === undefined || scroller.first === null || text(scroller.first))
        && (scroller.page === undefined || typeof scroller.page === 'boolean'))));
}
function framesOk(frames) {
  return Array.isArray(frames) && frames.length <= MAX_FRAMES && frames.every(frameOk)
    && new Set(frames.map(frame => frame.index)).size === frames.length;
}

// How the agent names a frame back to scroll {frame}, read {frame} and find {frame}: its name when no other shown
// frame has that name (a title, its name, its label: "Fixed output", "srcdoc"), else its place among the shown frames
// (the zero-based index those ops take). A name that is empty, or longer than 60 characters (cut, it would name no
// frame), is never one.
function labelsOf(frames) {
  const counts = new Map();
  for (const frame of frames) {
    const key = squash(frame.name).toLowerCase();
    counts.set(key, (counts.get(key) ?? 0) + 1);
  }
  return new Map(frames.map(frame => {
    const name = squash(frame.name);
    return [frame.index, name.length > 0 && name.length <= 60 && counts.get(name.toLowerCase()) === 1 ? name : frame.index];
  }));
}

// choose: the page's own document does not hold the words (the caller looked there first). Exactly one shown frame
// holds them: that frame is turned, and the reply names it (`use: 'frame'`). Two or more: none is turned (an ad or a
// second demo is never chosen silently) — the reply lists them for the agent to name one (`use: 'refuse'`). None:
// the page's own scrolling search goes on, as before (a list that draws its rows only as they come into view).
// A shown frame not looked into (`read: false`: one set aside as silent, or one whose look ran out of its time before
// it saw the words) may hold them too: the one that holds them is still turned, and the answer says how many were not
// read (`unread`) — never a silent "only this one" (review round, 17 Oct 2026).
function choose({ frames }) {
  if (!framesOk(frames)) return { error: 'bad_input' };
  const labels = labelsOf(frames);
  const holding = frames.filter(frame => frame.holds === true);
  const unread = frames.filter(frame => frame.read === false && frame.holds !== true).length;
  if (holding.length === 1) {
    return { use: 'frame', index: holding[0].index, frame: labels.get(holding[0].index), ...(unread > 0 ? { unread } : {}) };
  }
  if (holding.length >= 2) return { use: 'refuse', frames: holding.slice(0, 8).map(frame => labels.get(frame.index)) };
  return { use: 'main' };
}

// hint: a scroll that turned the page's own document (or nothing) while a shown frame holds scrollers of its own
// says so in one line: each such frame (the first two) by the label scroll {frame} takes, and its scrollers (the first
// four) by their name — an aria label or the heading above — and their first words; its own page when its document
// scrolls. Nothing when no shown frame holds a scroller.
function hint({ frames }) {
  if (!framesOk(frames)) return { error: 'bad_input' };
  const labels = labelsOf(frames);
  const said = frames.filter(frame => Array.isArray(frame.scrollers) && frame.scrollers.length > 0).slice(0, SHOWN_FRAMES)
    .map(frame => {
      const label = labels.get(frame.index);
      const parts = frame.scrollers.slice(0, SHOWN_SCROLLERS).map(scroller => {
        if (scroller.page === true) return 'its page';
        const name = text(scroller.name) ? clip(squash(scroller.name), 32) : '';
        const first = text(scroller.first) ? clip(squash(scroller.first), 24) : '';
        if (name && first && name.toLowerCase() !== first.toLowerCase()) return `"${name}" (${first}${first.endsWith('…') ? '' : '…'})`;
        if (name || first) return `"${name || first}"`;
        return 'a list';
      });
      const more = frame.scrollers.length > SHOWN_SCROLLERS ? ` +${frame.scrollers.length - SHOWN_SCROLLERS}` : '';
      return `frame ${JSON.stringify(label)} scrolls ${parts.join(' · ')}${more} — scroll {frame:${JSON.stringify(label)}}`;
    });
  if (said.length === 0) return {};
  return { line: clip(said.join('; '), LINE_LIMIT) };
}

const OPS = { choose, hint };

export function scrollFrames(input) {
  if (input === null || typeof input !== 'object' || Array.isArray(input) || !Object.hasOwn(OPS, input.op)) {
    return { error: 'bad_op' };
  }
  const { op, ...rest } = input;
  return OPS[op](rest);
}
