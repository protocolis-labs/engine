// STEALTHSWITCH1612 (the owner, 16 Dec 2026): "the stealth and challenge code is going to be included and it should be on by
// default but we do need controls inside of settings to be able to toggle on and off stealth features and automatic solves".
// engine.stealth is one word of its own, "on" (absent: the default) or "off". The person's to change; an agent cannot.
// Automatic solves already have their own switch (engine.challenge.autoSolve); this file is the stealth switch only.
//
// Off means, for new browser sessions and from the next operation where noted:
// - the stock Playwright driver instead of the hardened (Patchright) one (a new session; APC_DRIVER_IMPL at the owner's start);
// - no fake host graphics report: a person's "fake" reads as "off" (their explicit "on", the real GPU, is kept);
// - no key-by-key search typing and no arrival motion on an origin's first page;
// - no hardened Firefox kernel: it serves no wall, and firefoxRead and brokerHeadlessLogin are refused, said as such.
// It does not change the browser build, the network tunnel, the profile, passkeys or the challenge settings.
export const STEALTH_MODES = Object.freeze(['on', 'off']);
export const STEALTH_DEFAULT = 'on';

/** The person's choice as the engine acts on it: only an explicit "off" turns stealth off. */
export function stealthMode(engine) {
  return engine !== null && typeof engine === 'object' && engine.stealth === 'off' ? 'off' : STEALTH_DEFAULT;
}

/** readBrowserFeatures' answer with stealth applied. */
export function browserFeaturesWithStealth(features, mode) {
  if (mode !== 'off') return features;
  return { ...features, hostGraphics: features.hostGraphics === 'fake' ? 'off' : features.hostGraphics, searchTyping: 'off' };
}

/** A presentation switch with stealth applied: arrival motion is off while stealth is off. */
export function presentationSwitchWithStealth(name, value, mode) {
  return mode === 'off' && name === 'arrivalMotion' ? 'off' : value;
}

/** The owner's start environment with stealth applied: stealth off starts the stock driver. */
export function ownerEnvWithStealth(env, mode) {
  return mode === 'off' ? { ...env, APC_DRIVER_IMPL: 'playwright' } : env;
}

/** The answer to an op on the hardened Firefox kernel while stealth is off (nothing is launched). */
export function stealthOffRefusal(op) {
  return Object.freeze({ ok: false, code: 'stealth_off', acted: false,
    error: `${op} uses the hardened Firefox browser, and stealth features are off in Settings. Use the session's browser instead.` });
}
