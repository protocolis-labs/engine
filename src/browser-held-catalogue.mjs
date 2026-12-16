// Closed inventory of exact final declarations. Only fixed engine inputs belong here.
import { declareHeldFunction, registerHeldFunction } from './browser-held-functions.mjs';
import { gatherSurfaceFacts, getForegroundSurfaceFacts, taskLinksFactsReader } from './browser-kernel-surface-model.mjs';
import { facetsInDocument } from './browser-page-facets.mjs';
import { visibleTextInPage, findInDocument, keyFactsInDocument } from './browser-page-surface-actions.mjs';
import { ariaRegionInPage } from './browser-kernel-aria-region.mjs';
import { overlaysInDocument } from './browser-page-overlays.mjs';

import { verificationFactsReader } from './verification-checkbox-describe.mjs';
import { ARIA_ENGINE_VERSION } from './vendor/playwright-aria/aria-engine.generated.mjs';
import { prepareCandidates } from './browser-page-named-click.mjs';
import { describeReadinessInPage, framesetDisplayContract, dragEndsInDocument, unmarkedPhraseTargetsInDocument,
  unmarkedPhraseTargetStillEligible, unmarkedPhraseActivationInfo } from './browser-page-surface-actions.mjs';
import { passkeyStepSurface } from './apc-passkey-step.mjs';
import { boundedInDocument } from './browser-page-bounded.mjs';
import { iconTargets, widgetAtEffects } from './browser-page-widgets.mjs';
import { actionNoticeInDocument } from './browser-page-action-notice.mjs';
import { dragEvidenceInDocument } from './browser-page-drag.mjs';
import { motionFactsInPage } from './browser-page-motion.mjs';

// Exact protocol forms from the sealed isolated DOM. A change to either sender
// leaves its new bytes inline until its catalogue entry has been reviewed again.
// Use literal functions to preserve the wire whitespace and keep the two
// substitutable operands explicit. Only the closed rows below and in the
// runtime call these builders.
const invokeForm = function (call) {
  const engine = globalThis.__apcAriaEngine;
  if (!engine || engine.version !== __VERSION__) return { __apcMissing: true };
  return engine.kit.invoke(call, (__READER__));
};
export function isolatedInvokeText(fn) {
  return String(invokeForm).replace('__VERSION__', () => JSON.stringify(ARIA_ENGINE_VERSION))
    .replace('__READER__', () => String(fn));
}
const actedRegionForm = function (input) {
  const read = (__READER__);
  const answer = read.call(globalThis, input);
  return answer && answer.missing === 'engine' ? { __apcMissing: true } : answer;
};

export const HELD_CATALOGUE = Object.freeze([
  ['apc:describe:surface-facts', gatherSurfaceFacts],
  ['apc:facets:scan', facetsInDocument],
  ['apc:read:visible-text', visibleTextInPage],
  ['apc:find:in-document', findInDocument],
  ['apc:read:key-facts', keyFactsInDocument],
  ['apc:aria:region', ariaRegionInPage],
  ['apc:overlays:read', overlaysInDocument],
].map(([key, fn]) => Object.freeze([key, `${fn}`])));
for (const [key, text] of HELD_CATALOGUE) registerHeldFunction(key, text);

// Each source length is in JavaScript code units, as on the wire. (EDGEFRAMES, 2 Dec 2026: the surface model grew 643 for
// the CSS-masked password box (F4) and the card security-code kind (F8a); every program built from it is re-declared.)
// (FRICTION23 D9, 5 Dec 2026: the surface model grew 648 for the box written from an entry the agent may not read, and the
// region reader 630 to keep that box masked; every program built from either is re-declared.)
// The audit forces
// every zero-argument builder and checks the length as well as the complete text.
const links = () => taskLinksFactsReader(gatherSurfaceFacts, framesetDisplayContract);
const foregroundLinks = () => taskLinksFactsReader(getForegroundSurfaceFacts(), framesetDisplayContract);
declareHeldFunction('apc:describe:verified', 585730, () => String(verificationFactsReader(gatherSurfaceFacts)));
declareHeldFunction('apc:describe:foreground', 610619, () => String(getForegroundSurfaceFacts()));
declareHeldFunction('apc:describe:foreground:verified', 612447, () => String(verificationFactsReader(getForegroundSurfaceFacts())));
declareHeldFunction('apc:describe:links', 593299, () => String(links()));
declareHeldFunction('apc:describe:links:verified', 595127, () => String(verificationFactsReader(links())));
declareHeldFunction('apc:describe:foreground:links', 620016, () => String(foregroundLinks()));
declareHeldFunction('apc:describe:foreground:links:verified', 621844, () => String(verificationFactsReader(foregroundLinks())));
declareHeldFunction('apc:read:passkey-step', 6264, () => String(passkeyStepSurface));
declareHeldFunction('apc:read:bounded-control', 763571, () => String(boundedInDocument()));
declareHeldFunction('apc:read:widget-at-effects', 356701, () => String(widgetAtEffects()));
declareHeldFunction('apc:aria:acted-region', 190303, () => String(actedRegionForm).replace('__READER__', () => String(ariaRegionInPage)));
declareHeldFunction('apc:invoke:prepare-candidates', 40865, () => isolatedInvokeText(prepareCandidates));
declareHeldFunction('apc:invoke:describe-readiness', 2098, () => isolatedInvokeText(describeReadinessInPage));
declareHeldFunction('apc:invoke:surface-facts', 584091, () => isolatedInvokeText(gatherSurfaceFacts));
declareHeldFunction('apc:invoke:action-notice', 212226, () => isolatedInvokeText(actionNoticeInDocument));
declareHeldFunction('apc:invoke:icon-targets', 189489, () => isolatedInvokeText(iconTargets()));
declareHeldFunction('apc:invoke:drag-evidence', 189458, () => isolatedInvokeText(dragEvidenceInDocument));
declareHeldFunction('apc:invoke:drag-ends', 17146, () => isolatedInvokeText(dragEndsInDocument));
declareHeldFunction('apc:invoke:unmarked-targets', 10456, () => isolatedInvokeText(unmarkedPhraseTargetsInDocument));
declareHeldFunction('apc:invoke:unmarked-eligible', 10542, () => isolatedInvokeText(unmarkedPhraseTargetStillEligible));
declareHeldFunction('apc:invoke:unmarked-activation', 31996, () => isolatedInvokeText(unmarkedPhraseActivationInfo));
declareHeldFunction('apc:invoke:motion-facts', 2148, () => isolatedInvokeText(motionFactsInPage));
