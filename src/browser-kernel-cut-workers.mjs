// The cut rule's worker question (SCANCOST32 corrected, 11 Nov 2026). A leaf: it imports nothing.
//
// The kernel's cut rule (#cutEligible in src/browser-kernel-playwright-runtime.mjs) answers "may a wait be ended
// early here?"; its one consumer is refine's hold window. As first landed it said no while the browser listed any
// worker but one extension id (the one Chrome 156 ran beside every page). Chrome 157 runs three of its own and the
// pinned Chrome for Testing build another, so it said no on every document and the feature was off. This file is
// the correction: which workers cannot be a page's, so that only those are passed over.
//
// Only a worker whose origin is NOT a web origin is passed over: a browser extension's (`chrome-extension://` with a
// real id), and then only while no frame of any open page has that extension's origin (an extension page embedded
// in the page makes that extension's worker count). The engine launches Chromium with --disable-extensions, so the
// extensions met here are the browser's own component extensions: what switched the feature off.
// Everything else refuses, as before the correction:
//   - any http: or https: worker the rule cannot tie to the page refuses, whatever the frame tree says at that
//     moment, with its own closed word, `web_worker` (a cross-origin frame's worker can be listed before the driver
//     has that frame in its tree, so comparing a web worker's origin with the frames is not safe until that order is
//     proved in a browser; review of 11 Nov);
//   - an address with no origin to compare (blob:, data:, about:, opaque, empty, unparsable) refuses.
// The rule's other checks are not touched: the page's own dedicated workers (page.workers()), the controller,
// sockets, streams, answers a service worker served, and requests the runtime saw on the context from a service
// worker (the only requests it marks as a worker's). A shared worker's fetches are not recorded at all (the drivers
// do not attach to shared workers), and a dedicated worker's are recorded as its page's; so the request record
// cannot stand in for this list, which is why any web-origin worker in it refuses.

/** The origin of an address, or null where it has none that can be compared. (Node says 'null' for an extension's.) */
export function workerOriginOf(address) {
  try {
    const url = new URL(`${address}`);
    if (url.protocol === 'blob:') return url.pathname.startsWith('blob:') ? null : workerOriginOf(url.pathname);
    if (url.protocol === 'chrome-extension:') return /^[a-p]{32}$/u.test(url.hostname) ? `chrome-extension://${url.hostname}` : null;
    return (url.protocol === 'http:' || url.protocol === 'https:') && url.origin !== 'null' ? url.origin : null;
  } catch { return null; }
}

/** Whether an address is of a web origin (http: or https:, a blob: of one included). */
export function workerWebAddress(address) {
  try {
    const url = new URL(`${address}`);
    const inner = url.protocol === 'blob:' ? new URL(url.pathname) : url;
    return inner.protocol === 'http:' || inner.protocol === 'https:';
  } catch { return false; }
}

/**
 * Whether a worker at `address` cannot be a page's own, given the address of every frame of every open page: only an
 * extension's worker whose extension origin no frame has. A web origin never (see the header); no origin never.
 */
export function workerNotThePages(address, frameAddresses) {
  const origin = workerOriginOf(address);
  if (origin === null || !origin.startsWith('chrome-extension://') || !Array.isArray(frameAddresses) || frameAddresses.length === 0) return false;
  return !frameAddresses.some(frame => workerOriginOf(frame) === origin);
}

/**
 * The rule's question, asked of one worker address: true only for a worker that cannot be a page's. `pages()` gives
 * the open pages (the driver's); their frames are read when the question is asked. A worker of a web origin is
 * refused with the word `web_worker`, told to `refuse` (the rule's own `no`). Anything that fails: false.
 */
export function cutWorkerNotThePages(pages, address, refuse = null) {
  try {
    if (workerWebAddress(address)) { if (typeof refuse === 'function') refuse('web_worker'); return false; }
    const frames = [];
    for (const page of pages() ?? []) for (const frame of page?.frames?.() ?? []) frames.push(`${frame.url()}`);
    return workerNotThePages(`${address ?? ''}`, frames);
  } catch { return false; }
}

// ---------------------------------------------------------------------------------------------------------------
// Why the rule said no, for the journal. A refusal is silent and costs time only, which is how the rule could be off
// for a browser version without anyone seeing it. The rule keeps how its last asking ended on the kernel runtime
// (`cutRefusal`: null after a yes, else `{ why, atMs }`), and the owner writes a refine's refusal into that refine's
// journal row, never into a reply.

// Closed words. `records`: the rule's records said no before anything was asked (the page's channels not watched
// since its document began, an eviction, a socket, a stream, a service worker's request or answer; or not Chromium,
// or no page).
// `web_worker`: an http: or https: worker in the browser's lists that the rule cannot tie to the page (it may be).
export const CUT_REFUSALS = Object.freeze(['records', 'page_worker', 'context_worker', 'controlled', 'listed_worker', 'web_worker', 'failed']);

/**
 * For a journal row: { cutRefused: why } when the op is a refine and the rule's last answer since the op began
 * (`timing.t0`, the owner's clock) was a no; else {}. A refine whose window did cut says `heldFor` in its reply and
 * has no refusal here. `runtimeOf()` gives the kernel runtime (read lazily: it may not be built yet).
 */
export function cutRefusalJournal(op, timing, runtimeOf) {
  try {
    if (op !== 'refine') return {};
    const said = (typeof runtimeOf === 'function' ? runtimeOf() : runtimeOf)?.cutRefusal;
    if (!said || !CUT_REFUSALS.includes(said.why) || !Number.isFinite(timing?.t0) || !(said.atMs >= timing.t0)) return {};
    return { cutRefused: said.why };
  } catch { return {}; }
}
