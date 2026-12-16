// Explicitly selected embedded documents. Selectors acquire once; retained
// handles, actual origins and document roots prevent later retargeting.
import { personalOriginOf } from './apc-broker-personal.mjs';
import { ApcBrokerBrowserPortError, pinPrivateBrokerDocument } from './apc-broker-browser-port.mjs';
const fail = () => { throw new ApcBrokerBrowserPortError('apc_broker_autofill_frame_invalid', 'Personal autofill embedded destination changed or is invalid.'); };
export function personalFramesOf(value) {
  if (value === undefined) return [];
  if (!Array.isArray(value) || !value.length || value.length > 8) fail();
  return value.map(row => {
    if (!row || typeof row !== 'object' || Array.isArray(row)
      || Object.keys(row).some(key => !['selector', 'origin', 'within'].includes(key))
      || typeof row.selector !== 'string' || !row.selector.length || row.selector.length > 4096
      || (row.within !== undefined && (typeof row.within !== 'string' || !row.within.length || row.within.length > 4096))) fail();
    try { if (personalOriginOf(row.origin) !== row.origin) fail(); } catch { fail(); }
    return Object.freeze({ selector: row.selector, origin: row.origin, ...(row.within === undefined ? {} : { within: row.within }) });
  });
}
const frameState = element => {
  if (element.localName !== 'iframe' || !element.isConnected || element.ownerDocument !== document
    || element.closest('[hidden],[inert]') || element.getAttribute('aria-hidden') === 'true') return null;
  const style = getComputedStyle(element);
  if (style.display === 'none' || style.visibility !== 'visible' || !element.getClientRects().length) return null;
  return JSON.stringify(['src', 'srcdoc', 'sandbox', 'allow', 'name', 'referrerpolicy'].map(name => element.getAttribute(name)));
};
export async function pinAutofillFrames(page, frames, within) {
  const scopes = [];
  const dispose = async () => { await Promise.allSettled(scopes.flatMap(row => [row.document.dispose(), row.element?.dispose()])); };
  try {
    const main = page.mainFrame();
    scopes.push({ frame: main, within, document: await pinPrivateBrokerDocument(page) });
    for (const request of personalFramesOf(frames)) {
      const locator = main.locator(request.selector);
      if (await locator.count() !== 1) fail();
      const element = await locator.elementHandle();
      let documentPort;
      try {
        const state = await element.evaluate(frameState);
        const frame = await element.contentFrame();
        if (!state || !frame || frame.parentFrame() !== main || new URL(frame.url()).origin !== request.origin
          || scopes.some(row => row.frame === frame)) fail();
        documentPort = await pinPrivateBrokerDocument(page, { frame });
        scopes.push({ frame, within: request.within, origin: request.origin, selector: request.selector, element, state, document: documentPort });
      } catch (error) { await element?.dispose(); await documentPort?.dispose(); throw error; }
    }
    const validate = async () => {
      for (const row of scopes) {
        await row.document.validate();
        if (row.element && (row.frame.parentFrame() !== main || new URL(row.frame.url()).origin !== row.origin
          || await row.element.contentFrame() !== row.frame || await row.element.evaluate(frameState) !== row.state)) fail();
      }
    };
    await validate();
    return { scopes, validate, dispose };
  } catch { await dispose(); fail(); }
}
