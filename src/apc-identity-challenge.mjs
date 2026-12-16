// Only human-action metadata leaves the kernel. The DOM snapshot and controls
// below stay private; submitted codes are never part of a snapshot or reply.
import { applyGuardedIdentityInput } from './apc-identity-input.mjs';

export function describeIdentityChallenge(value) {
  const text = `${value ?? ''}`.normalize('NFKC').slice(0, 12000);
  if (/wants (?:to )?access|would like (?:to )?access|permissions requested|review permissions|grant access|authorize this (?:app|application)|share my email|hide my email/iu.test(text)) {
    return { kind: 'consent', direction: 'user_approval' };
  }
  // Method choices list possible factors; they do not mean a prompt was sent.
  if (/choose how you want to sign in|choose (?:a |your )?(?:verification|sign.in) method|select (?:a |your )?verification (?:method|option)/iu.test(text)
    || (/(?:use your passkey|sign in with (?:a |your )?passkey)/iu.test(text) && /try another way|fingerprint|face recognition|screen lock/iu.test(text)
      && !/enter (?:your |the )?password|forgot (?:your )?password/iu.test(text))) {
    return { kind: 'verify', direction: 'user_approval' };
  }
  if (/enter the number (?:shown|displayed)|number (?:shown|displayed) (?:to sign in|on your)|\btap (?:the number )?\d{1,3}\b|\bmatch(?:ing)? (?:the )?numbers?\b|select (?:the )?matching number/iu.test(text)) {
    const explicit = [...text.matchAll(/\b(?:tap|select|enter) (?:the number )?(\d{1,3})(?!\d)\b/giu)].map(match => match[1]);
    const candidates = [...explicit, ...text.split(/\r?\n/u).map(line => line.trim()).filter(line => /^\d{1,3}$/u.test(line))];
    const numbers = [...new Set(candidates)];
    return { kind: 'number_match', direction: 'agent_to_user', ...(numbers.length === 1 ? { number: numbers[0] } : {}) };
  }
  if (/check your (?:phone|device|app)|approve (?:the |this )?(?:sign.?in|request|notification)|tap yes|confirm (?:it.?s you )?on your (?:phone|device)|sent a (?:notification|prompt) to/iu.test(text)) {
    return { kind: 'approve_on_device', direction: 'user_approval' };
  }
  if (/enter (?:the |a |your )?(?:\d-digit )?(?:verification |security |sign.?in |authentication |one.?time )?code\b|(?:verification|security|authentication) code|authenticator app|one.?time pass(?:word|code)/iu.test(text)) {
    return { kind: 'enter_code', direction: 'user_to_agent' };
  }
  if (/2-step verification|two-step verification|two-factor|multi-factor|verify (?:it.?s|that it.?s) you|additional verification|confirm your identity/iu.test(text)) {
    return { kind: 'verify', direction: 'user_approval' };
  }
  return null;
}

// Read-only inspection and control binding. Its
// snapshot includes document lifetime, URL, wording and form identity, never
// input values. A navigation or replacement form invalidates the old response.
export function identityChallengeSurface(command = {}) {
  const inspect = () => {
    const text = (document.body?.innerText ?? '').normalize('NFKC').slice(0, 12000);
    const visible = el => {
      if (!el || el.getClientRects().length === 0 || el.disabled || el.readOnly
        || el.getAttribute('aria-disabled') === 'true' || el.closest('[inert]')) return false;
      for (let at = el; at; at = at.parentElement) {
        const style = getComputedStyle(at);
        if (style.visibility === 'hidden' || style.display === 'none' || style.opacity === '0') return false;
      }
      return true;
    };
    const label = el => (el.getAttribute('aria-label') || el.innerText || el.value || '').trim().replace(/\s+/gu, ' ');
    const allInputs = [...(document.querySelectorAll?.('input') ?? [])].filter(visible);
    const codes = allInputs.filter(el => el.autocomplete === 'one-time-code'
      || /^(?:otp|totp|otc|code|verificationcode|securitycode|app_otp|totpPin|idvPin|idTxtBx_SAOTCC_OTC)$/iu.test(el.id) || /^(?:otp|totp|otc|code|pin)$/iu.test(el.name));
    const buttons = [...(document.querySelectorAll?.('button,input[type="submit"],[role="button"]') ?? [])]
      .filter(el => visible(el) && /^(?:continue|next|verify|verify code|confirm|sign in|log in|submit)$/iu.test(label(el)));
    const field = codes.length === 1 ? codes[0] : null;
    const submit = buttons.length === 1 ? buttons[0] : null;
    const origin = location.origin ?? '';
    const snapshot = JSON.stringify([location.href, performance.timeOrigin, text,
      field && [field.id, field.name, field.type, field.autocomplete, field.form?.action],
      submit && [submit.id, submit.name, label(submit), submit.form?.action], codes.length, buttons.length]);
    const canRespond = !!field && !!submit && !allInputs.some(el => el.type === 'password');
    return { text, origin, snapshot, canRespond, field, submit };
  };
  const initial = inspect();
  if (command.mode !== 'prepare') {
    const { text, origin, snapshot, canRespond } = initial;
    return { text, origin, snapshot, canRespond };
  }
  const check = () => {
    const current = inspect();
    return current.snapshot === command.snapshot && current.origin === command.origin && current.canRespond
      && current.field === initial.field && current.submit === initial.submit
      ? { ok: true } : { ok: false, reason: 'challenge_changed' };
  };
  const ready = check();
  if (!ready.ok) return ready;
  return { ok: true, fields: { code: initial.field }, button: initial.submit, check };
}

// The code stays in the private driver call, bound to the observed challenge.
export async function submitIdentityChallenge(page, { snapshot, origin, code }) {
  if (typeof code !== 'string' || !/^\d{4,10}$/u.test(code)) return { ok: false, reason: 'code_invalid' };
  const result = await applyGuardedIdentityInput(page, identityChallengeSurface,
    { mode: 'prepare', snapshot, origin }, { code }, {
      changedReason: 'challenge_changed', afterFillReason: 'challenge_changed_after_fill',
    });
  return result.ok ? { ok: true } : result;
}
