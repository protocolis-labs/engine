import { composeSecretPageFunction } from './browser-kernel-surface-model.mjs';

// The deep focus check before a keyboard batch: small and self-contained, as it
// runs before every key. It reads focus without restoring focus the page moved.
// A target inside a closed shadow root is found through its own root's focus.
export function keyTargetOnTarget(target) {
  if (target.isConnected !== true || target.disabled === true || target.getAttribute?.('aria-disabled') === 'true') return false;
  let active = target.ownerDocument.activeElement;
  for (let depth = 0; active?.shadowRoot?.activeElement && depth < 32; depth += 1) active = active.shadowRoot.activeElement;
  for (let at = active, depth = 0; at && depth < 80; at = at.parentElement ?? at.getRootNode?.()?.host ?? null, depth += 1) {
    if (at === target) return true;
  }
  const own = target.getRootNode?.();
  const ownActive = own && own !== target.ownerDocument ? own.activeElement : null;
  return Boolean(ownActive && (ownActive === target || target.contains(ownActive)));
}

// What holds the focus instead, masked as every page read is. Asked only when
// the check above failed.
function keyTargetStateSource(target) {
  const secret = __APC_SECRET_DISPLAY_CONTRACT__;
  let active = target.ownerDocument.activeElement;
  for (let depth = 0; active?.shadowRoot?.activeElement && depth < 32; depth += 1) active = active.shadowRoot.activeElement;
  let privateFocus = false;
  for (let at = active, depth = 0; at && depth < 80; at = at.parentElement ?? at.getRootNode?.()?.host ?? null, depth += 1) {
    if (secret.explicit(at)) privateFocus = true;
  }
  const clean = text => secret.redactLabelled(`${text ?? ''}`).replace(/\s+/gu, ' ').trim().slice(0, 120);
  return { focus: active ? { tag: `${active.tagName ?? ''}`.toLowerCase(), label: privateFocus ? '[masked]'
      : clean(active.getAttribute?.('aria-label') || active.getAttribute?.('title')
        || [...(active.labels ?? [])].map(label => label.textContent).join(' ') || active.getAttribute?.('name')) }
      : { tag: 'none', label: '' } };
}
export const keyTargetState = composeSecretPageFunction(keyTargetStateSource);

// A handle whose own type/press confirms focus after its focus step (APC's
// isolated driver) is not asked again by its callers before the same keys.
export const KEY_TARGET_CHECKED = Symbol.for('apc.keyTargetChecked');
export const checksOwnKeys = target => target?.[KEY_TARGET_CHECKED] === true;

export function keyTargetError(state) {
  const error = new Error('keyboard target no longer holds focus');
  error.code = 'page_key_focus_elsewhere';
  error.focus = state?.focus ?? { tag: 'unknown', label: '' };
  return error;
}

export async function requireKeyTarget(target, onTarget = null) {
  if ((onTarget ?? await target.evaluate(keyTargetOnTarget).catch(() => null)) === true) return;
  throw keyTargetError(await target.evaluate(keyTargetState).catch(() => null));
}
