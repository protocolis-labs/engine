const byId = id => document.querySelector('#' + id);
let revision = 0;

async function review(generation, current) {
  const status = byId('status');
  const result = byId('terms-result');
  const save = byId('save-terms'), decline = byId('decline'), agree = byId('agree');
  const invoke = (action, digest = null) => window.__TAURI_INTERNALS__.invoke('desktop_terms', { action, generation, digest });
  status.textContent = 'Loading local engine terms…';
  let doc;
  try { doc = await invoke('read'); } catch { /* fail closed below */ }
  if (!current()) return;
  if (doc?.required !== true || !/^1\.\d+\.\d+$/.test(doc.engine) || doc.version !== '1.0'
      || !/^[0-9a-f]{64}$/.test(doc.digest) || typeof doc.terms !== 'string' || !doc.terms.trim()
      || typeof doc.license !== 'string' || !doc.license.trim()) {
    status.textContent = 'Could not verify the local terms. Quit and update the engine before trying again.';
    return;
  }
  status.textContent = '';
  byId('terms-title').textContent = `Protocolis terms ${doc.version} · Engine ${doc.engine}`;
  byId('terms-text').textContent = doc.terms;
  byId('license-text').textContent = doc.license;
  result.textContent = '';
  let busy = false;
  function disable(value) {
    busy = value;
    agree.disabled = decline.disabled = save.disabled = value;
  }
  async function choose(event, action) {
    if (!event.isTrusted || busy || !current()) return;
    disable(true);
    result.textContent = action === 'accept' ? 'Checking agreement…' : '';
    try {
      const message = await invoke(action, action === 'accept' ? doc.digest : null);
      if (current() && action === 'save') result.textContent = message;
    } catch {
      if (current()) result.textContent = action === 'save' ? 'Could not save a copy in Downloads.'
        : 'The decision could not be confirmed. Quit and reopen Protocolis to check its status.';
    } finally {
      if (current() && action === 'save') disable(false);
    }
  }
  save.onclick = event => choose(event, 'save');
  decline.onclick = event => choose(event, 'decline');
  agree.onclick = event => choose(event, 'accept');
  disable(false);
  byId('terms-review').hidden = false;
}

function render() {
  const hash = location.hash;
  const mine = ++revision;
  byId('terms-review').hidden = true;
  byId('agree').disabled = true;
  const params = new URLSearchParams(hash.slice(1));
  const error = params.get('error');
  byId('status').textContent = error ? 'Protocolis could not connect to APC.' : 'Connecting to APC…';
  byId('detail').textContent = error || '';
  byId('retry').hidden = !error;
  const request = /^#terms=([1-9]\d*)$/.exec(hash);
  if (request) void review(Number(request[1]), () => mine === revision && hash === location.hash);
}
addEventListener('hashchange', render);
addEventListener('pagehide', () => { revision++; });
render();
