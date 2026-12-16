import { AsyncLocalStorage } from 'node:async_hooks';

// Observe input points on the runtime's OWN objects. Never substitute a page,
// frame, locator or handle: driver internals, events, arguments and caches all
// retain their native identities. Both replay layers register in this one weak
// table, so composition order cannot create a second object or method hook.
const hooks = new WeakMap();
const calls = new AsyncLocalStorage();
const acts = new Set(['click', 'dblclick', 'fill', 'clear', 'check', 'uncheck', 'setChecked', 'selectOption',
  'type', 'press', 'pressSequentially', 'hover', 'tap', 'dragTo', 'dispatchEvent', 'goto', 'goBack', 'goForward']);
const children = new Set(['locator', 'frameLocator', 'getByRole', 'getByText', 'getByLabel', 'getByPlaceholder',
  'getByAltText', 'getByTitle', 'getByTestId', 'nth', 'first', 'last', 'filter', 'and', 'or', 'elementHandle',
  'elementHandles', '$', '$$', 'waitForSelector', 'mainFrame', 'frames', 'frame', 'evaluateHandle', 'asElement', 'contentFrame',
  'ownerFrame', 'page', 'parentFrame', 'childFrames', 'frameElement', 'opener', 'all', 'getProperty', 'getProperties', 'waitForEvent']);
const deviceKeys = ['mouse', 'keyboard', 'touchscreen'];
// REPLAYDESIGN27: preparatory handle calls that reach the page before an act's first input (a scroll into view, a
// focus, a blur, a text selection, a file set). The observing layer alone learns of them; the dispatching layer never.
const preparatory = new Set(['scrollIntoViewIfNeeded', 'focus', 'blur', 'selectText', 'setInputFiles']);

export function observeRecipeIdentity(value, options) {
  if (!value || typeof value !== 'object') return value;
  if (Array.isArray(value) || value instanceof Map) {
    for (const child of value.values()) observeRecipeIdentity(child, options);
    return value;
  }
  let state = hooks.get(value);
  if (!state) {
    state = { methods: new Set(), devices: false };
    hooks.set(value, state);
  }
  for (const [key, option] of Object.entries(options)) if (option !== undefined) {
    state[key] = key === 'device' ? { ...state.device, ...option } : option;
  }
  const methods = new Set([...acts, ...preparatory, ...children]);
  if (state.device) {
    for (let proto = value; proto && proto !== Object.prototype; proto = Object.getPrototypeOf(proto)) {
      for (const key of Object.getOwnPropertyNames(proto)) if (key !== 'constructor' && !key.startsWith('_')) methods.add(key);
    }
  }
  for (const key of methods) {
    if (state.methods.has(key)) continue;
    const member = value[key];
    if (typeof member !== 'function') continue;
    Object.defineProperty(value, key, { configurable: true, writable: true, value: function (...args) {
      // Driver public methods sometimes call another public method. Each layer
      // observes only its outermost input, independently (isolated primitives
      // can still dispatch beneath an observation-only hook).
      const prior = calls.getStore();
      const work = () => member.apply(this, args);
      const input = (state.device || acts.has(key)) && !args.some(arg => arg?.trial === true);
      let result;
      if (input) {
        if (state.device?.kind === 'mouse' && ['move', 'click', 'dblclick'].includes(key)) state.point = { x: args[0], y: args[1] };
        const dispatch = state.dispatch && !prior?.has(state.dispatch) ? state.dispatch : null;
        const observe = state.observe && !prior?.has(state.observe) ? state.observe : null;
        if (dispatch || observe) {
          const nested = new Set(prior); if (dispatch) nested.add(dispatch); if (observe) nested.add(observe);
          result = calls.run(nested, () => {
            const submit = () => dispatch ? dispatch(work) : work();
            return observe ? observe(value, key, submit, state.device, state.point) : submit();
          });
        } else result = work();
      } else if (!state.device && preparatory.has(key) && state.observe && !prior?.has(state.observe)) {
        const nested = new Set(prior); nested.add(state.observe);
        result = calls.run(nested, () => state.observe(value, key, work, null, null));
      } else result = work();
      if (!children.has(key)) return result;
      const adopt = child => observeRecipeIdentity(child, { dispatch: state.dispatch, observe: state.observe });
      return result?.then ? result.then(adopt) : adopt(result);
    } });
    state.methods.add(key);
  }
  if (!state.devices && !state.device) {
    state.devices = true;
    for (const key of deviceKeys) {
      let owner = value, descriptor;
      while (owner && !(descriptor = Object.getOwnPropertyDescriptor(owner, key))) owner = Object.getPrototypeOf(owner);
      if (!descriptor) continue;
      Object.defineProperty(value, key, { configurable: true, enumerable: descriptor.enumerable, get() {
        const input = descriptor.get ? descriptor.get.call(this) : descriptor.value;
        return observeRecipeIdentity(input, { dispatch: state.dispatch, observe: state.observe, device: { page: value, kind: key } });
      } });
    }
  }
  return value;
}
