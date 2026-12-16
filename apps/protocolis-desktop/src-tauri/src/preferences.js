// The page keeps its interface preferences in localStorage, which belongs to one origin, port included. The viewer's
// port changes between launches, so those preferences live in the app's own file and this script carries them across
//. Native inserts {launch, keys, values}; it runs before the page's scripts in every document of the
// main window and acts only on the loopback viewer page. Only the listed keys cross, each checked natively; nothing
// from the session, the viewer token or a vault is read here.
((seed) => {
  if (location.protocol !== 'http:' || location.hostname !== '127.0.0.1' || window.top !== window) return;
  let local, session;
  try { local = window.localStorage; session = window.sessionStorage; } catch { return; }
  const MARK = 'protocolis.preferences.launch';
  const read = (key) => { try { const value = local.getItem(key); return typeof value === 'string' ? value : null; } catch { return null; } };
  const apply = (values) => { for (const key of seed.keys) if (typeof values[key] === 'string') local.setItem(key, values[key]); };
  const call = (args) => window.__TAURI_INTERNALS__.invoke('remember_preferences', args);
  // The first document of this origin in this launch takes the stored values. A reload keeps the page's own, which
  // already hold every change made since. A key the store does not have is never removed: the page's value is adopted.
  const seeded = session.getItem(MARK) !== seed.launch;
  try {
    if (seeded) { apply(seed.values); session.setItem(MARK, seed.launch); }
  } catch { return; }
  let stored = null; // what the native store is known to hold
  let queue = Promise.resolve()
    .then(() => call({ action: 'read' }))
    .then((native) => {
      // The inserted values date from when the window was built. If the store has moved on since (the viewer came
      // back on another port during this launch), the store wins and the page starts again with it.
      if (seeded && seed.keys.some((key) => (native[key] ?? null) !== (seed.values[key] ?? null))) {
        apply(native);
        location.reload();
        return;
      }
      stored = {};
      for (const key of seed.keys) stored[key] = native[key] ?? null;
      check();
    })
    .catch(() => {});
  function check() {
    if (!stored) return queue;
    for (const key of seed.keys) {
      const value = read(key);
      if (value === null || value === stored[key]) continue;
      stored[key] = value; // a refused value is not sent again until it changes
      queue = queue.then(() => call({ action: 'write', key, value })).catch(() => {});
    }
    return queue;
  }
  setInterval(check, 400);
  window.addEventListener('pagehide', check);
  // The close handshake waits for the last change, but never for long.
  window.__protocolisFlushPreferences = () => Promise.race([check(), new Promise((done) => setTimeout(done, 1000))]);
})(__PROTOCOLIS_PREFERENCES__);
