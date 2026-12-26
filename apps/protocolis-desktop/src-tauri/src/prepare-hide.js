// Native inserts one JSON-encoded correlation ID. Closing the window saves but keeps the vault open: the app goes on
// running behind it. A page without the lifecycle (locked, or older) is asked for the ordinary save instead.
((requestId) => {
  document.getElementById('protocolis-close-blocked')?.remove();
  const reply = (ok) => window.__TAURI_INTERNALS__?.invoke('close_ready', { requestId, ok: ok === true });
  Promise.resolve()
    .then(() => window.protocolisLocalLifecycle
      ? window.protocolisLocalLifecycle.close().then(result => result === 'saved' || result === 'clean')
      : window.protocolisPrepareClose?.())
    .then(reply, () => reply(false))
    // A missing/broken IPC bridge is handled by the native fail-closed timeout.
    .catch(() => {});
})(__PROTOCOLIS_CLOSE_REQUEST__);
