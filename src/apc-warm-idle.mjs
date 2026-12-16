// Warm-session idle monitor: decides when an idle warm owner should close.
// The owner supplies the ports; this module touches no processes, profiles,
// settings files or vaults. Wiring contract:
// - readIdleTimeoutMs() is polled on a plain interval OUTSIDE the owner's
//   command queue, so settings changes apply live; nothing here queues a
//   sleep. null means "never close"; a positive safe integer is an
//   inactivity duration in ms.
// - Commands call activity() at start AND end; watchdog pings must not.
// - isBusy() covers pending/active commands, any live lease and closing.
// - beforeIdle() is a synchronous optional receipt hook; failure is reported
//   without preventing the close. It is called once immediately before onIdle.
// - check() fires onIdle() at most once, only when the limit has elapsed
//   and isBusy() is false; onIdle may be async, and both rejections and
//   sync throws are contained via onError, never unhandled.
// - A config read that throws or returns an invalid value inhibits shutdown
//   and exposes a generic error code (never the config contents); polling
//   continues so a repaired setting applies without a restart.
export function createWarmSessionIdleMonitor({
  readIdleTimeoutMs, isBusy, onIdle, beforeIdle = () => {}, onError = () => {}, clock = Date.now, pollMs = 1000,
}) {
  if (typeof readIdleTimeoutMs !== 'function' || typeof isBusy !== 'function'
    || typeof beforeIdle !== 'function' || typeof onIdle !== 'function' || typeof onError !== 'function'
    || typeof clock !== 'function') {
    throw new TypeError('readIdleTimeoutMs, isBusy, beforeIdle, onIdle, onError and clock must be functions');
  }
  const CONFIG_ERROR = 'apc_idle_config_invalid';
  const CALLBACK_ERROR = 'apc_idle_callback_failed';
  const genericError = code => Object.assign(
    new Error('idle monitor inhibited: operation unavailable or unsafe'), { code });

  let lastActivityAt = clock();
  let closing = false;
  let errorCode;
  let timer = null;

  const stopTimer = () => {
    if (timer !== null) {
      clearInterval(timer);
      timer = null;
    }
  };

  const readLimit = () => {
    let value;
    try {
      value = readIdleTimeoutMs();
    } catch {
      value = undefined;
    }
    if (value === null || (Number.isSafeInteger(value) && value > 0)) {
      errorCode = undefined;
      return value;
    }
    errorCode = CONFIG_ERROR;
    onError(genericError(CONFIG_ERROR));
    return undefined;
  };

  const check = () => {
    if (closing) return false;
    const limit = readLimit();
    if (limit === undefined || limit === null) return false;
    if (clock() - lastActivityAt < limit) return false;
    if (isBusy()) return false;
    closing = true;
    stopTimer();
    try { beforeIdle(); } catch { onError(genericError(CALLBACK_ERROR)); }
    try {
      Promise.resolve(onIdle()).catch(() => onError(genericError(CALLBACK_ERROR)));
    } catch {
      onError(genericError(CALLBACK_ERROR));
    }
    return true;
  };

  if (Number.isSafeInteger(pollMs) && pollMs > 0) {
    timer = setInterval(check, pollMs);
    if (typeof timer.unref === 'function') timer.unref();
  }

  return {
    activity: () => { lastActivityAt = clock(); },
    status: () => {
      const limit = readLimit();
      const idleMs = clock() - lastActivityAt;
      return {
        idleTimeoutMs: limit === undefined ? null : limit,
        lastActivityAt,
        remainingMs: limit > 0 ? Math.max(0, limit - idleMs) : null,
        closing,
        ...(errorCode ? { errorCode } : {}),
      };
    },
    stop: () => { closing = true; stopTimer(); },
    check,
  };
}
