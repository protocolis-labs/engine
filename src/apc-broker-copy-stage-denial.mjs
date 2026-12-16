// Engine-side COPYSTAGE refusals. The desktop vault keeps its sealed formatter;
// all codes other than these four and the revised mode guidance go straight to it.
import * as sealed from './apc-broker-denial.mjs';
import { comparedText } from './pure/compared-text.mjs';

const guidance = {
  apc_broker_browser_port_mode_invalid: ['mode is field (the default: the box or display source names), selection (the text selected inside it) or copy-button (its own copy button, clicked once: its copy event is read, or, in a browser with no window, what the click leaves on that browser\'s own clipboard).', 'Try field first, then selection; copy-button for a value the page shows only behind its copy button.'],
  apc_broker_browser_port_other_pages_open: ['Nothing was clicked: another page is open in this browser (named under pages by origin and title; one with no origin is still loading and has no address yet), so what a copy button leaves on the clipboard could not be told from what that page writes.', 'Finish with the other pages and close them, then run the copy again; or reveal the value on the page and capture it as a field or a selection (look with describe).'],
  apc_broker_browser_port_copy_frame_may_write: ['Nothing was clicked: the page holds a frame of another site that is allowed to write the clipboard (named under frame), so what is read after the click could be that frame\'s.', 'Reveal the value on the page and capture it as a field or a selection (look with describe), or the person presses the button and runs apc credentials create-from-clipboard.'],
  apc_broker_browser_port_copy_not_alone: ['Nothing was captured. The button was clicked once, and by then the page was no longer alone: another page had opened (named under pages where it is still open), or a frame of another site that may write the clipboard had appeared (named under frame). Nothing was read into the vault; what the click wrote is still on that browser\'s own clipboard.', 'Look at the page with describe; then reveal the value on the page and capture it as a field or a selection, or the person presses the button and runs apc credentials create-from-clipboard.'],
  apc_broker_browser_port_copy_unchanged: ['Nothing was captured: with this click the clipboard did not change, or was left empty. The button wrote nothing, or the same value was already there.', 'Reveal the value on the page and capture it as a field or a selection (look with describe), or the person presses the button and runs apc credentials create-from-clipboard.'],
};
const hasGuidance = code => typeof code === 'string' && Object.hasOwn(guidance, code);
export const isBrokerSafeErrorCode = code => hasGuidance(code) || sealed.isBrokerSafeErrorCode(code);
export function brokerDenialDetails(code, options) {
  if (!hasGuidance(code)) return sealed.brokerDenialDetails(code, options);
  const [message, action] = guidance[code];
  return { reason: code, message, action };
}

const namedOrigin = value => {
  if (typeof value !== 'string' || !/^https?:\/\/[^\s/?#]{1,255}$/u.test(value)) return '';
  // A serialized origin has neither userinfo nor path, even for malformed adapter input.
  try { return new URL(value).origin === value ? value : ''; } catch { return ''; }
};
// (Round 3 of the verify, the routing seat's ruling: a page is named by origin and title, where it has no title by its
// origin only, NEVER a path, query or fragment. Held here too, where the reply is built, whatever the caller passed: no
// title without an origin, and no title that holds an address: a scheme with "://", or the origin's host with a path.)
const namedTitle = (origin, value) => {
  const title = comparedText(typeof value === 'string' ? value : '').replace(/[\u0000-\u001f\u007f-\u009f\u2028\u2029]+/gu, ' ').replace(/ {2,}/gu, ' ').trim().slice(0, 80);
  return origin === '' || /[a-z][a-z0-9+.-]*:\/\//iu.test(title) || title.includes(`${origin.replace(/^https?:\/\//u, '')}/`) ? '' : title;
};
const copyStageNames = error => ({
  ...(['apc_broker_browser_port_other_pages_open', 'apc_broker_browser_port_copy_not_alone'].includes(error?.code) && Array.isArray(error.pages) ? { pages: error.pages.slice(0, 8).map(page => ({
    origin: namedOrigin(page?.origin), title: namedTitle(namedOrigin(page?.origin), page?.title) })) } : {}),
  ...(['apc_broker_browser_port_copy_frame_may_write', 'apc_broker_browser_port_copy_not_alone'].includes(error?.code) && typeof error.frame === 'string' ? { frame: namedOrigin(error.frame) } : {}),
});

export function withBrokerDenial(reply) {
  const base = sealed.withBrokerDenial(reply);
  if (reply?.ok !== false || !hasGuidance(reply.code)) return base;
  // Keep the sealed rule/reason and its specific message (e.g. review errors).
  // Replace only the default guidance. Re-project names even on the final pass.
  const { pages, frame, ...rest } = base;
  const [message, action] = guidance[reply.code];
  return { ...rest, message: reply.message ?? (base.message === sealed.brokerDenialDetails(reply.code).message ? message : base.message),
    action, ...copyStageNames(reply) };
}

// Raw exceptions are not replies: never carry their message, action, extra
// fields or values. The sealed formatter still decides safe rules and checks.
function stageDetails(error) {
  const { ok, ...details } = withBrokerDenial({ ok: false, code: error.code, reason: error.reason, ruleCode: error.ruleCode });
  return { ...details, ...copyStageNames(error) };
}
export function brokerSafeError(error) {
  const safe = sealed.brokerSafeError(error);
  return hasGuidance(error?.code) ? Object.assign(safe, stageDetails(error)) : safe;
}
export function brokerErrorReply(error) {
  const reply = sealed.brokerErrorReply(error);
  return hasGuidance(error?.code) ? { ...reply, ...stageDetails(error) } : reply;
}
