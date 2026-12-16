// Native inserts one JSON-encoded correlation ID. No vault data crosses IPC.
((requestId) => {
  document.getElementById('protocolis-close-blocked')?.remove();
  const reply = (ok) => window.__TAURI_INTERNALS__?.invoke('close_ready', { requestId, ok: ok === true });
  Promise.resolve()
    .then(() => window.protocolisPrepareClose?.())
    // The last preference change reaches the app's file before it quits (bounded; never changes the answer).
    .then((ok) => Promise.resolve().then(() => window.__protocolisFlushPreferences?.()).then(() => ok, () => ok))
    .then(reply, () => reply(false))
    // A missing/broken IPC bridge is handled by the native fail-closed timeout.
    .catch(() => {});
})(__PROTOCOLIS_CLOSE_REQUEST__);
