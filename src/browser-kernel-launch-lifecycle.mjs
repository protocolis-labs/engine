import { BROWSER_KERNEL_POC_BUDGETS } from './browser-kernel-contract.mjs';

// Match the already-budgeted cold product attestation, not a new grant field.
export const BROWSER_KERNEL_MAX_LAUNCH_MS = BROWSER_KERNEL_POC_BUDGETS.commandDeadlineMs;

export class BrowserKernelLaunchError extends Error {
  constructor(code) { super(code); this.name = 'BrowserKernelLaunchError'; this.code = code; }
}
const failure = code => new BrowserKernelLaunchError(`browser_kernel_launch_${code}`);

export function browserKernelLaunchBudget({ deadlineAtMs, now }) {
  if (!Number.isSafeInteger(deadlineAtMs) || !Number.isSafeInteger(now)
    || now < 0 || deadlineAtMs <= now) throw failure('deadline');
  return Math.min(BROWSER_KERNEL_MAX_LAUNCH_MS, deadlineAtMs - now);
}

/** One source-owned startup attempt; no browser is published after retirement.
 * Software timing/close is not native process-tree or teardown attestation.
 */
export class BrowserKernelLaunchLifecycle {
  #clock;
  #timers;
  #used = false;
  #retired = false;
  #pending = null;
  #browser = null;
  #closing = null;
  #settlement = null;
  #settled = false;
  #lastNow = -1;
  #cancel = null;

  constructor({ clock = Date.now, timers = { setTimeout, clearTimeout } } = {}) {
    if (typeof clock !== 'function' || typeof timers?.setTimeout !== 'function'
      || typeof timers?.clearTimeout !== 'function') throw failure('configuration');
    this.#clock = clock; this.#timers = timers;
  }

  #now() {
    const now = this.#clock();
    if (!Number.isSafeInteger(now) || now < 0 || now < this.#lastNow) throw failure('deadline');
    this.#lastNow = now;
    return now;
  }

  #remaining(deadline, began) {
    const now = this.#now();
    if (!Number.isSafeInteger(now) || now < began || now >= deadline) throw failure('deadline');
    return deadline - now;
  }

  async #wait(promise, deadline, began, cancellation = null) {
    // Consume every owned promise before clock/timer setup can throw. The
    // originals still participate in the race and retain their failures.
    promise.catch(() => {});
    cancellation?.catch(() => {});
    let timer;
    try {
      const remaining = this.#remaining(deadline, began);
      let expire;
      const expiry = new Promise((_, reject) => { expire = reject; });
      timer = this.#timers.setTimeout(() => expire(failure('deadline')), remaining);
      const result = await Promise.race([promise, expiry,
        ...(cancellation === null ? [] : [cancellation])]);
      this.#remaining(deadline, began);
      return result;
    } catch (error) {
      // Retire synchronously if timer/clock setup fails, before a prepared
      // launch continuation can reach its spawn microtask.
      if (cancellation !== null) this.cancel();
      throw error;
    } finally { if (timer !== undefined) this.#timers.clearTimeout(timer); }
  }

  #closeOnce() {
    if (this.#browser === null) return Promise.resolve();
    if (this.#closing === null) {
      this.#closing = Promise.resolve().then(() => this.#browser.close());
      // A late result has no waiting caller, but its failure must not become
      // an unhandled rejection. close() still observes this same rejection.
      this.#closing.catch(() => {});
    }
    return this.#closing;
  }

  cancel() {
    this.#retired = true;
    this.#cancel?.(failure('retired'));
  }

  async run({ deadlineAtMs, prepare, launch, verify,
    publish = (browser, result) => ({ browser, result }) }) {
    if (this.#used || this.#retired) throw failure('retired');
    this.#used = true;
    if ([prepare, launch, verify, publish].some(fn => typeof fn !== 'function')) throw failure('configuration');
    const began = this.#now();
    const deadline = began + browserKernelLaunchBudget({ deadlineAtMs, now: began });
    const current = () => {
      if (this.#retired) throw failure('retired');
      return this.#remaining(deadline, began);
    };
    const cancellation = new Promise((_, reject) => { this.#cancel = reject; });
    const work = (async () => {
      current();
      await prepare(current(), current, deadline);
      current();
      // Store the pending handle before invoking launch. cancel() either
      // prevents this microtask from spawning, or owns its eventual result.
      this.#pending = Promise.resolve().then(() => launch(current())).then(browser => {
        if (!browser || typeof browser.close !== 'function') throw failure('browser_shape');
        this.#browser = browser;
        if (this.#retired) this.#closeOnce();
        return browser;
      });
      const browser = await this.#pending;
      current();
      const result = await verify(browser, current(), current, deadline);
      current();
      return { browser, result };
    })();
    try {
      const { browser, result } = await this.#wait(work, deadline, began, cancellation);
      current();
      // Publication is synchronous with the final retirement/deadline check.
      // The runtime must not adopt a browser in a later promise continuation.
      const published = publish(browser, result);
      if (published !== null && published !== undefined && typeof published.then === 'function') {
        // Async publication would escape the completed deadline race and its
        // rejection would bypass this catch. Consume it, retire, and close.
        Promise.resolve(published).catch(() => {});
        throw failure('publication_async');
      }
      return published;
    }
    catch (error) {
      this.cancel();
      this.#closeOnce();
      throw error;
    }
  }

  get settled() { return this.#settled; }

  async close({ deadlineAtMs, beforeClose = async () => {} }) {
    this.cancel();
    try {
      if (typeof beforeClose !== 'function') throw failure('configuration');
      const began = this.#now();
      const deadline = began + browserKernelLaunchBudget({ deadlineAtMs, now: began });
      // Do not claim closed while an unresolved launch can still create a browser.
      // Context cleanup and browser close have one owner and one settlement.
      if (this.#settlement === null) {
        this.#settlement = Promise.resolve(this.#pending).catch(() => {}).then(async () => {
          let failed = false, primary;
          try { await beforeClose(); } catch (error) { failed = true; primary = error; }
          try { await this.#closeOnce(); } catch (error) {
            if (!failed) { failed = true; primary = error; }
          }
          if (failed) throw primary;
        }).finally(() => { this.#settled = true; });
      }
      return await this.#wait(this.#settlement, deadline, began);
    } catch (error) {
      // Invalid/expired cleanup or a hanging context must still initiate best-
      // effort browser close. Only the independent outer owner can prove exit.
      this.#closeOnce();
      throw error;
    }
  }
}
