// PROVIDERKEEP1112 B3 (11 Dec 2026). The owner: a provider account kept as a profile must not ask for the phone on
// every sign-in. A provider's second-step page (Google's phone prompt, Microsoft's approval, GitHub's code) usually has
// one box: "Don't ask again on this device", "Don't ask again for 90 days", "Trust this browser". When the account lane
// meets that page and the person's setting allows it (engine.signIn.rememberDevice: on unless set off; unreadable
// settings mean off), the box is ticked once, before the person approves. The next sign-in from this profile is then
// a known device.
//
// Narrow on purpose:
//  - only on a provider's own origin;
//  - only when exactly ONE box on the page is named for device trust (SIGN_IN_SESSION_RULES.deviceTrust, the rule the
//    surfaces already use);
//  - never untick, and never press anything else: the approval stays the person's;
//  - a trusted click through the driver (locator.check), verified afterwards.
// Whether "stay signed in" may be pressed is unchanged (src/apc-signin-action.mjs, `persist`).
import { SIGN_IN_SESSION_RULES } from './apc-signin-surface.mjs';

const BOXES = 'input[type="checkbox"],[role="checkbox"]';

/** The engine setting, read for the account lane (a local daemon): on unless set off; unreadable means off. */
export function rememberDeviceSetting(readEngine) {
  try {
    const engine = readEngine();
    return engine !== null && typeof engine === 'object' && engine.signIn?.rememberDevice !== false;
  } catch { return false; }
}

/** Tick the one device-trust box on a provider's page. Returns { ticked, reason } and never throws. */
export async function tickDeviceTrust(page, { providerOrigins = [], timeoutMs = 3_000 } = {}) {
  let origin = null;
  try { origin = new URL(page.url()).origin; } catch { origin = null; }
  if (origin === null || !providerOrigins.includes(origin)) return { ticked: false, reason: 'not_provider_page' };
  let found;
  try {
    found = await page.evaluate(({ boxes, rule }) => {
      const pattern = new RegExp(rule, 'iu');
      const words = value => `${value ?? ''}`.normalize('NFKC').replace(/\s+/gu, ' ').trim();
      const nameOf = element => {
        const labelledBy = (element.getAttribute('aria-labelledby') ?? '').split(/\s+/u).filter(Boolean)
          .map(id => document.getElementById(id)?.textContent ?? '').join(' ');
        return words(element.getAttribute('aria-label') || labelledBy || [...(element.labels ?? [])].map(label => label.innerText).join(' ')
          || element.closest('label')?.innerText || element.innerText || '');
      };
      const all = [...document.querySelectorAll(boxes)];
      const named = all.map((element, index) => ({ element, index })).filter(row => pattern.test(nameOf(row.element)));
      if (named.length !== 1) return { count: named.length };
      const { element, index } = named[0];
      const checked = element.matches('input') ? element.checked : element.getAttribute('aria-checked') === 'true';
      return { count: 1, index, checked, disabled: element.matches(':disabled') || element.getAttribute('aria-disabled') === 'true' };
    }, { boxes: BOXES, rule: SIGN_IN_SESSION_RULES.deviceTrust });
  } catch { return { ticked: false, reason: 'unreadable' }; }
  if (found.count === 0) return { ticked: false, reason: 'no_box' };
  if (found.count > 1) return { ticked: false, reason: 'several_boxes' };
  if (found.checked) return { ticked: false, reason: 'already_ticked' };
  if (found.disabled) return { ticked: false, reason: 'disabled' };
  const box = page.locator(BOXES).nth(found.index);
  try { await box.check({ timeout: timeoutMs }); } catch { return { ticked: false, reason: 'not_clickable' }; }
  let checked = false;
  try {
    checked = await box.evaluate(element => (element.matches('input') ? element.checked : element.getAttribute('aria-checked') === 'true'));
  } catch { checked = false; }
  return checked ? { ticked: true } : { ticked: false, reason: 'did_not_stay_ticked' };
}
