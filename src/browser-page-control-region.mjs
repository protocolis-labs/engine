// REGION32 (owner's leave, 2 Nov 2026; second provisional [C012]): the region of the control an act hit. Six BUNDLE31 rounds
// showed a listing cannot prove which control an act hit; only the act can, so the region is read from the matched control
// itself, where the act holds it, and rides on the act's receipt as one additive field.
//
// The field is a symbol. A receipt reaches an agent by more roads than the owner's act arms (the identity kernel's answers, a
// whole receipt spread into an early return, the text renderer, which knows the word `region`), and a symbol survives every
// spread and no serialization, so no road can carry it into a reply. The owner keeps it on the op root as it keeps the other
// facts that ride beside a reply; the act record reads it from there. See `Project Support/pairing-2026-10-29/cut6/DESIGN-region32.md`.
import { IsolatedHandle } from './browser-kernel-isolated-dom.mjs';

export const ACT_REGION = Symbol.for('apc.actRegion');
const REGIONS = new Set(['nav', 'dialog', 'main', 'page']);
// The latest read for a receipt wins: the control a fill follows into is the one its receipt names.
const latest = new WeakMap();

/**
 * The surface model's landmark logic (gatherSurfaceFacts' `region`: its selectors, in its order), asked of the control's own
 * ancestors, across a shadow root's host as a person sees the page. `page` says the top document holds the control in no
 * landmark. A frame's document that shows none says nothing: the frame may stand in any landmark of its parent. Self-contained
 * (serialized), read in APC's isolated world.
 */
export function controlRegionInPage(node) {
  const inside = selector => {
    for (let at = node, hops = 0; at && hops < 32; hops += 1) {
      if (at.closest?.(selector)) return true;
      // A document fragment's host only: a Document's `host` would be a page's own named element, and a page's `nodeType` fails closed.
      const root = at.getRootNode?.();
      at = root?.nodeType === 11 ? root.host : null;
    }
    return false;
  };
  if (inside('nav, header, footer, aside, [role~="navigation"], [role~="banner"], [role~="contentinfo"]')) return 'nav';
  if (inside('[role~="dialog"], [role~="alertdialog"], dialog[open]')) return 'dialog';
  if (inside('main, article, [role~="main"]')) return 'main';
  const view = node.ownerDocument?.defaultView;
  return view && view.top === view ? 'page' : null;
}

/**
 * Send the read and go on: it is never waited on, so the act pays no round trip. It goes out before the act's own first look at
 * the control, so its answer stands on `receipt` by the time that look returns; one that comes later is no region (absent, read
 * as `unknown`). Only a handle of APC's isolated world is read: the page sees nothing, and a lane with the driver's own handles
 * (the identity kernel, a driver page layer) is sent nothing more than it was. A second call for a receipt is about the control
 * the act moved to: it takes the first read's field away at once, and that read, answering late, writes nothing.
 */
export function noteControlRegion(target, receipt) {
  try {
    const token = {};
    latest.set(receipt, token);
    delete receipt[ACT_REGION];
    if (!(target instanceof IsolatedHandle)) return;
    const said = region => {
      if (latest.get(receipt) !== token) return;
      if (REGIONS.has(region)) receipt[ACT_REGION] = region;
      else delete receipt[ACT_REGION];
    };
    Promise.resolve(target.evaluate(controlRegionInPage)).then(said, () => said(null)).catch(() => {});
  } catch { /* A handle already disposed: no region. */ }
}

/** A region another read of the control already brought back (a labelled press's focus check): the same closed values. */
export function noteRegionRead(region, receipt) {
  if (!REGIONS.has(region)) return;
  latest.set(receipt, {});
  receipt[ACT_REGION] = region;
}

/** One press, its receipt carrying the region of the control it was aimed at. Same receipt, same object, when none was read. */
export async function pressNotingRegion(target, press) {
  const noted = {};
  noteControlRegion(target, noted);
  const pressed = await press();
  return noted[ACT_REGION] === undefined || pressed === null || typeof pressed !== 'object' ? pressed : { ...pressed, ...noted };
}
