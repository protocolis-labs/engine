// CAPTCHAHANDOFF1112 (Advisor rulings 154-162, 170): a person's live view of a session's WHOLE page, on this computer's
// screen, with the person's own input reaching the page. The reusable core: the challenge view uses it for a person's yes on
// a verification step; later live views (LIVEVIEW1112) can use it as is.
//
// - A local server on 127.0.0.1 serves four paths under a 192-bit token (the page, its state, its frames, its events),
//   checks Host and Origin, and sets a tight CSP, as the challenge view's server did.
// - The token is never in a process argument or environment (155). It sits only in an owner-only start file (0600) inside
//   the view's fresh profile folder (0700, under the session state); the viewer opens the file, which replaces itself
//   with the token page. The page itself is served once: a second load is refused.
// - The viewer is the pinned Chrome as an app window with that fresh profile (158): no extensions, sync, first-run screens,
//   keyring or background networking; its sandbox stays on. It gets the screen variables from src/apc-user-display.mjs
//   and nothing else changes; the session's browser stays headless. xdg-open of the same start file is the fallback.
// - Above the frame the viewer draws one bar: "Live view of <origin>" and Done (156). The origin is the top-level page's,
//   read by the engine for EACH frame (it comes with the frame) and set as text when that frame is drawn: never stale. It
//   is the bar's only writer (and the window title's); nothing else on the page sets it. When a frame's host differs from
//   the last frame's, the bar also shows "Now on <origin>" (a check's redirect may leave the site: the view follows it). No other APC text or control. The picture fits the window's width AND height at
//   any size (a tiled window shows the whole page), and its element box is the picture, so clicks map through it.
// - Input is checked on the server by src/pure/live-view.mjs (157, by step: 170) and sent in ordered batches, one request
//   in flight, moves merged; nothing the person types or clicks is kept. Coordinates are fractions of the page's CSS
//   viewport, so device scale and frame size never matter.
// - Closing stops the frames, releases the port, ends the viewer's whole process group and removes the profile (162).
//   A frame that cannot be read for a moment (the page is reloading) is retried; only a closed view (410) or a lost server
//   ends the page. If the server goes away, the page says "View closed" and closes its window; the viewer's wrapper then removes the
//   profile folder. The person closing the window is reported (onViewerExit), never as a clear. Stale profile folders are
//   swept at session start (sweepLiveViewProfiles).
import http from 'node:http';
import { execFile, spawn as spawnChild } from 'node:child_process';
import { randomBytes, timingSafeEqual } from 'node:crypto';
import { chmodSync, mkdirSync, readdirSync, rmSync, writeFileSync } from 'node:fs';
import path from 'node:path';
import { pathToFileURL } from 'node:url';
import { LIVE_VIEW_STEP1, liveViewBatch } from './pure/live-view.mjs';

export const LIVE_VIEW_PROFILE_PREFIX = 'live-view-';
const FRAME_WAIT_MS = 1000;
const LAUNCH_SETTLE_MS = 1500;
const KILL_GRACE_MS = 1500;
// ENGINEGAPS1215: the input release and the frame stream's stop each get this long before the close goes on without
// them (the port is closed and the viewer's process group ended regardless). `closeSteps` records how each went.
export const LIVE_VIEW_CLOSE_STEP_MS = 3000;
async function timedStep(step, ms) {
  const started = Date.now();
  let timer;
  const outcome = await Promise.race([
    Promise.resolve().then(step).then(() => 'done', () => 'failed'),
    new Promise(resolve => { timer = setTimeout(() => resolve('timed_out'), ms); timer.unref?.(); }),
  ]);
  clearTimeout(timer);
  return { outcome, ms: Math.max(0, Date.now() - started) };
}
const BODY_MAX = 16 * 1024;

/** Remove every live-view profile folder left in a session state folder (a crashed engine's). */
export function sweepLiveViewProfiles(stateDirectory, fs = { readdirSync, rmSync }) {
  let removed = 0;
  try {
    for (const name of fs.readdirSync(stateDirectory)) {
      if (!name.startsWith(LIVE_VIEW_PROFILE_PREFIX)) continue;
      try { fs.rmSync(path.join(stateDirectory, name), { recursive: true, force: true }); removed += 1; } catch { /* next */ }
    }
  } catch { /* no folder */ }
  return removed;
}

// The page's input script, by step. Step 1 (ruling 170): clicks, moves with a button held, printable ASCII and the ten
// named keys. Step 2 adds hover, wheel, Tab, any printable key, composition and paste.
const viewerPage = (token, features) => `<!doctype html><meta charset="utf-8"><title>APC live view</title>
<style>html,body{margin:0;height:100%;background:#20232a;color:#fff;font:14px system-ui;overflow:hidden}
header{display:flex;align-items:center;gap:12px;height:40px;padding:0 12px;background:#111;border-bottom:1px solid #444;box-sizing:border-box}
#origin{flex:1;overflow:hidden;white-space:nowrap;text-overflow:ellipsis}#moved{color:#111;background:#fd5;padding:2px 8px;border-radius:3px;font-weight:600}#moved:empty{display:none}main{height:calc(100% - 40px);display:flex;align-items:flex-start;justify-content:center}
img{display:block;max-width:100%;max-height:100%;width:auto;height:auto;touch-action:none;user-select:none}
#keys{position:fixed;left:-9999px;top:0;width:1px;height:1px;opacity:0}#closed{padding:24px}</style>
<header><span id="origin"></span><span id="moved" role="status"></span><button id="done">Done</button></header><main><img id="view" draggable="false" alt=""></main>
<textarea id="keys" autocomplete="off" autocapitalize="off" spellcheck="false"></textarea>
<script>
const F=${JSON.stringify(features)},base='/${token}',img=document.querySelector('#view'),keys=document.querySelector('#keys');
let stopped=false,busy=false,queue=[],button=false,shown='',shownFrame=0;
const closed=()=>{if(stopped)return;stopped=true;document.title='View closed';document.body.innerHTML='<p id="closed"></p>';document.querySelector('#closed').textContent='View closed.';setTimeout(()=>window.close(),400);};
async function flush(){if(busy||stopped||!queue.length)return;busy=true;const events=queue.splice(0,64);
try{const r=await fetch(base+'/event',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({events})});if(r.status===410)closed();}catch{closed();}
busy=false;flush();}
const send=e=>{if(stopped)return;if(!e.action)e.frame=shownFrame;const last=queue[queue.length-1];if(e.kind==='move'&&last&&last.kind==='move')queue[queue.length-1]=e;else queue.push(e);flush();};
async function frame(){if(stopped)return;try{const r=await fetch(base+'/frame');if(r.status===204||r.status===503){setTimeout(frame,200);return;}if(!r.ok)throw Error();const o=decodeURIComponent(r.headers.get('X-APC-Origin')||''),id=Number(r.headers.get('X-APC-Frame'))||0,b=await r.blob(),u=URL.createObjectURL(b);await new Promise(res=>{img.onload=res;img.onerror=res;img.src=u;});shownFrame=id;if(o){const host=x=>{try{return new URL(x).hostname}catch{return x}};if(shown&&host(shown)!==host(o))document.querySelector('#moved').textContent='Now on '+o;shown=o;document.querySelector('#origin').textContent='Live view of '+o;document.title='Live view of '+o;}URL.revokeObjectURL(u);}catch{closed();return;}frame();}frame();
const at=e=>{const b=img.getBoundingClientRect();const fx=(e.clientX-b.left)/b.width,fy=(e.clientY-b.top)/b.height;return b.width>0&&b.height>0&&fx>=0&&fx<1&&fy>=0&&fy<1?{fx,fy}:null;};
img.addEventListener('pointerdown',e=>{const p=at(e);if(!p)return;e.preventDefault();keys.focus();button=true;img.setPointerCapture(e.pointerId);send({kind:'down',...p});});
img.addEventListener('pointerup',e=>{if(!button)return;button=false;const p=at(e);e.preventDefault();send(p?{kind:'up',...p}:{kind:'release'});});
const letGo=()=>{if(!button)return;button=false;send({kind:'release'});};img.addEventListener('pointercancel',letGo);img.addEventListener('lostpointercapture',letGo);window.addEventListener('blur',letGo);
img.addEventListener('pointermove',e=>{if(!button&&!F.hover)return;const p=at(e);if(p)send({kind:'move',...p});});
if(F.wheel)img.addEventListener('wheel',e=>{const p=at(e);if(!p)return;e.preventDefault();send({kind:'wheel',...p,dx:Math.max(-2000,Math.min(2000,e.deltaX)),dy:Math.max(-2000,Math.min(2000,e.deltaY))});},{passive:false});
const NAMED=['Enter','Backspace','Delete','ArrowLeft','ArrowRight','ArrowUp','ArrowDown','Home','End','Escape'];
keys.addEventListener('keydown',e=>{if(e.isComposing||e.key==='Process'||e.ctrlKey||e.metaKey||e.altKey)return;
if(e.key==='Tab'){e.preventDefault();if(F.tab)send({kind:'key',key:'Tab',shift:e.shiftKey});return;}
if(NAMED.includes(e.key)||(F.unicode?[...e.key].length===1:/^[\\x20-\\x7e]$/.test(e.key))){e.preventDefault();send({kind:'key',key:e.key});}});
keys.addEventListener('input',e=>{if(!e.isComposing)keys.value='';});
if(F.text){keys.addEventListener('compositionend',e=>{if(e.data&&[...e.data].length<=256)send({kind:'text',text:e.data});keys.value='';});
keys.addEventListener('paste',e=>{e.preventDefault();const t=(e.clipboardData&&e.clipboardData.getData('text/plain'))||'';if(t&&[...t].length<=256)send({kind:'text',text:t});});}
else keys.addEventListener('paste',e=>e.preventDefault());
document.querySelector('#done').onclick=()=>{send({action:'done'});};
</script>`;

// LIVEVIEW1112: where a view's one holder asks after it has loaded. No token is in these.
export const LIVE_VIEW_HELD_PATHS = Object.freeze({ state: '/view/state', frame: '/view/frame', event: '/view/event' });
const startFile = url => `<!doctype html><meta charset="utf-8"><title>APC live view</title><script>location.replace(${JSON.stringify(url)});</script>`;

// Chrome as a viewer only: its own fresh profile, nothing that talks to the network on its own; the sandbox stays on.
// ENGINEGAPS1215: --disable-infobars keeps the pinned Chrome for Testing's own "only for automated testing … Download
// Chrome" bar out of the viewer window (verified on 156.0.8078.73 under Xvfb); the bar described the viewer executable,
// never the person's browser.
export const LIVE_VIEW_CHROME_SWITCHES = Object.freeze(['--no-first-run', '--no-default-browser-check', '--disable-extensions', '--disable-infobars',
  '--disable-sync', '--disable-background-networking', '--disable-component-update', '--disable-default-apps',
  '--disable-features=Translate,MediaRouter,OptimizationHints', '--password-store=basic']);
export function liveViewPlatformSwitches(displayEnv = {}) {
  if (displayEnv.WAYLAND_DISPLAY && !displayEnv.DISPLAY) return ['--ozone-platform=wayland'];
  if (displayEnv.WAYLAND_DISPLAY) return ['--ozone-platform-hint=auto'];
  return displayEnv.DISPLAY ? ['--ozone-platform=x11'] : [];
}

/**
 * One live view.
 * - `frame()` returns the page's current frame (JPEG bytes): step 1's capture stream. `frames(onFrame)` (step 2) starts
 *   a pushed stream instead and returns its stop function. One of the two.
 * - `input(events)` gets one ordered batch of checked events (src/pure/live-view.mjs).
 * - `origin()` is the top-level page's origin; `onDone()` runs on the person's Done; `onViewerExit()` when the viewer
 *   window went away while the view was open (the person closed it).
 */
export function createLiveView({ stateDirectory, origin, frame = null, frames = null, input, release = async () => {}, onDone = async () => {},
  onViewerExit = () => {}, size = () => null, features = LIVE_VIEW_STEP1, frameAncestors = ["'none'"], viewerExecutable = null, platform = process.platform,
  displayEnv = {}, random = () => randomBytes(24).toString('hex'), serverFactory = http.createServer, spawn = spawnChild,
  open = null, fs = { mkdirSync, chmodSync, writeFileSync, rmSync }, kill = process.kill.bind(process),
  settleMs = LAUNCH_SETTLE_MS, closeStepMs = LIVE_VIEW_CLOSE_STEP_MS,
  // LIVEVIEW1112: the general view draws its own page (`page(token, features)`), tells it its state with every frame
  // reply (`status()`: a small object, sent as text in X-APC-View), and takes the page's presses (`onAction(name)`).
  page = viewerPage, status = null, onAction = null, clock = Date.now,
  // LIVEVIEW1112 (ruling 194; Packaging on 31c97c031, rows 10 and 22). `holder`: the page that redeems the one-use
  // address is the view's only client. Its load mints a key that only that page holds; every later request goes to a
  // fixed path that names no token and must carry the key (anything else: 403, and it is no sign of life); every reply
  // forbids its address as a referrer. `embedded`: an embedding host frames the address itself, so nothing is opened on
  // this computer and no start file is written.
  holder = false, embedded = false,
  // `onSeen()` runs each time the view's page makes contact (after `seenAt` moved): the caller's liveness timer follows it.
  onSeen = null } = {}) {
  let server = null, stopFrames = null, profile = null, child = null, closing = null, loaded = false, stopping = false, key = null;
  let closeSteps = null;
  const holds = given => { if (key === null || typeof given !== 'string') return false; const a = Buffer.from(given), b = Buffer.from(key); return a.length === b.length && timingSafeEqual(a, b); };
  let latest = null, served = 0, pulling = null, counter = 0, seenAt = null;
  // The frames served, by id: what an event names as the frame it was displayed on (R02). Bounded: the newest 64.
  const shownFrames = new Map();
  const waiters = new Set();
  const token = random();
  const base = `/${token}`;
  // Who may embed the view page (LIVEVIEW1112 passes its own origin); 'none' by default. Origins only, never a wildcard.
  const ancestors = (Array.isArray(frameAncestors) && frameAncestors.length ? frameAncestors : ["'none'"]).map(String);
  if (!ancestors.every(item => /^(?:'none'|'self'|https?:\/\/[a-z0-9.-]+(?::\d{1,5})?)$/iu.test(item))
    || (ancestors.includes("'none'") && ancestors.length > 1)) throw new Error('live view frame-ancestors must be origins');

  // A pushed frame: its bytes, its CSS size and the document it shows ({ origin, document }; see the runtime's attribution).
  const onFrame = (bytes, css = null, shows = null) => {
    latest = { seq: ++counter, bytes, css: css ?? latest?.css ?? null, origin: shows?.origin ?? null, document: shows?.document ?? null };
    for (const wake of waiters) wake();
    waiters.clear();
  };
  const pushedFrame = () => new Promise(resolve => {
    if (latest && latest.seq > served) { resolve(latest); return; }
    const timer = setTimeout(() => { waiters.delete(wake); resolve(latest); }, FRAME_WAIT_MS);
    const wake = () => { clearTimeout(timer); resolve(latest); };
    waiters.add(wake);
  });
  // Step 1: one capture at a time, shared by concurrent requests. Step 2: a pushed frame, and one capture when none came
  // within the wait (a page that does not paint pushes nothing). A frame may name the origin of the page it shows
  // ({ bytes, origin }); the bar takes it with that frame (ruling 156).
  const pulledFrame = () => (pulling ??= Promise.resolve().then(frame)
    .then(got => (got ? { seq: ++counter, bytes: Buffer.isBuffer(got) ? got : got.bytes, origin: Buffer.isBuffer(got) ? null : got.origin ?? null,
      css: Buffer.isBuffer(got) ? null : got.css ?? null, document: Buffer.isBuffer(got) ? null : got.document ?? null } : null))
    .finally(() => { pulling = null; }));
  const nextFrame = async () => {
    if (!frames) return pulledFrame();
    const pushed = await pushedFrame();
    if (pushed && pushed.seq > served) return pushed;
    return frame ? (await pulledFrame()) ?? pushed : pushed;
  };

  function handler(req, res) {
    const host = `127.0.0.1:${server?.address()?.port}`;
    const at = holder ? LIVE_VIEW_HELD_PATHS : { state: `${base}/state`, frame: `${base}/frame`, event: `${base}/event` };
    const allowed = [base, at.state, at.frame, at.event];
    if (!server || req.headers.host !== host || !allowed.includes(req.url)
      || (req.headers.origin && req.headers.origin !== `http://${host}`)) { res.writeHead(404); res.end(); return; }
    res.setHeader('Cache-Control', 'no-store'); res.setHeader('X-Content-Type-Options', 'nosniff');
    if (holder) {
      res.setHeader('Referrer-Policy', 'no-referrer');
      // One view, one holder: only the page that redeemed the address has the key. Refused before anything is read,
      // and a refused request does not count as the view's connection.
      if (req.url !== base && !holds(req.headers['x-apc-view-key'])) { res.writeHead(403); res.end(); return; }
    }
    if (loaded && (!holder || req.url !== base)) { seenAt = clock(); try { onSeen?.(); } catch { /* the caller's timer */ } }
    if (req.method === 'GET' && req.url === base) {
      // The view is loaded once: a second load (another process that found the address) is refused.
      if (loaded) { res.writeHead(410); res.end(); return; }
      loaded = true; seenAt = clock(); try { onSeen?.(); } catch { /* the caller's timer */ }
      if (profile) try { fs.rmSync(path.join(profile, 'start.html'), { force: true }); } catch { /* removed with the profile */ }
      res.setHeader('Content-Type', 'text/html; charset=utf-8');
      res.setHeader('Content-Security-Policy', `default-src 'none'; script-src 'unsafe-inline'; style-src 'unsafe-inline'; img-src blob:; connect-src 'self'; frame-ancestors ${ancestors.join(' ')}`);
      if (holder) { key = random(); res.end(page('', features, { key, paths: LIVE_VIEW_HELD_PATHS })); return; }
      res.end(page(token, features)); return;
    }
    if (req.method === 'GET' && req.url === at.state) {
      res.setHeader('Content-Type', 'application/json'); res.end(JSON.stringify({ origin: String(origin() ?? '') })); return;
    }
    if (req.method === 'GET' && req.url === at.frame) {
      nextFrame().then(next => {
        if (!server) { res.writeHead(410); res.end(); return; }
        // (Told with the frame it describes, like the origin: the bar has one writer, the frame being drawn. With no
        // frame in the reply no origin is named, and the bar keeps the one of the frame it shows.)
        if (status) res.setHeader('X-APC-View', encodeURIComponent(JSON.stringify(status(next ? String(next.origin ?? origin() ?? '') : '') ?? null)));
        if (!next) { res.writeHead(204); res.end(); return; }
        served = next.seq; res.setHeader('Content-Type', 'image/jpeg');
        shownFrames.set(next.seq, { css: next.css ?? null, document: next.document ?? null });
        for (const id of shownFrames.keys()) { if (shownFrames.size <= 64) break; shownFrames.delete(id); }
        res.setHeader('X-APC-Frame', String(next.seq));
        // The origin of the page this frame shows, as text in a header the page sets on the bar with this frame.
        res.setHeader('X-APC-Origin', encodeURIComponent(String(next.origin ?? origin() ?? '')));
        res.end(next.bytes);
      }).catch(() => { if (!res.headersSent) res.writeHead(server ? 503 : 410); res.end(); });
      return;
    }
    if (req.method !== 'POST' || req.url !== at.event || req.headers['content-type'] !== 'application/json') { res.writeHead(404); res.end(); return; }
    let body = '', size = 0;
    req.on('data', data => { size += data.length; if (size > BODY_MAX) req.destroy(); else body += data; });
    req.on('end', async () => {
      // Once closing has begun no new input is admitted: what was admitted before is ahead of the close's release.
      if (!server || stopping) { res.writeHead(410); res.end(); return; }
      // Every refused batch lets go of whatever is held down in the page (a reviewer's 13:41Z invariant).
      const refused = async status => { await Promise.resolve().then(release).catch(() => {}); if (!res.headersSent) res.writeHead(status); res.end('{"ok":false}'); };
      let events;
      try { events = liveViewBatch(JSON.parse(body), features); } catch { await refused(400); return; }
      try {
        // Each event is mapped through the frame it names (R02) and carries that frame's document; the caller's runtime
        // delivers it only while that document is the live one at dispatch. A frame not served or evicted refuses the batch.
        for (const event of events) {
          if (event.frame === undefined) continue;
          const shown = shownFrames.get(event.frame);
          if (!shown) { await refused(400); return; }
          if (shown.css) event.css = shown.css;
          if (shown.document !== null && shown.document !== undefined) event.document = shown.document;
        }
        // In order: input up to a press, the press, then what follows it. `done` ends the batch as before.
        let run = [];
        for (const event of events) {
          if (event.action === undefined) { run.push(event); continue; }
          if (run.length) { await input(run); run = []; }
          if (event.action === 'done') { await onDone(); break; }
          await onAction?.(event.action);
        }
        if (run.length) await input(run);
        res.setHeader('Content-Type', 'application/json'); res.end('{"ok":true}');
      } catch { await refused(server ? 400 : 410); }
    });
  }

  function makeProfile(url) {
    const dir = path.join(stateDirectory, `${LIVE_VIEW_PROFILE_PREFIX}${random().slice(0, 16)}`);
    fs.mkdirSync(dir, { mode: 0o700 }); fs.chmodSync(dir, 0o700);
    const file = path.join(dir, 'start.html');
    fs.writeFileSync(file, startFile(url), { mode: 0o600, flag: 'wx' });
    return { dir, file };
  }
  const removeProfile = dir => { if (dir) try { fs.rmSync(dir, { recursive: true, force: true }); } catch { /* swept at next start */ } };

  // The app window: a wrapper shell leads the process group, so closing ends every viewer process, and it removes the
  // profile folder itself when Chrome exits (also when the engine is gone). Resolves true once it is running.
  function launchApp(file, dir) {
    return new Promise(resolve => {
      const view = size();
      const args = [`--user-data-dir=${dir}`, `--app=${pathToFileURL(file).href}`, ...LIVE_VIEW_CHROME_SWITCHES,
        ...liveViewPlatformSwitches(displayEnv),
        ...(view ? [`--window-size=${Math.ceil(view.width)},${Math.ceil(view.height) + 40}`] : [])];
      let settled = false;
      const done = ok => { if (!settled) { settled = true; resolve(ok); } };
      let launched;
      try {
        launched = spawn('/bin/sh', ['-c', '"$@"; rm -rf -- "$APC_LIVE_VIEW_PROFILE"', 'apc-live-view', viewerExecutable, ...args],
          { detached: true, stdio: 'ignore', env: { ...process.env, ...displayEnv, APC_LIVE_VIEW_PROFILE: dir } });
      } catch { done(false); return; }
      child = launched;
      launched.once('error', () => { if (child === launched) child = null; done(false); });
      launched.once('exit', () => {
        const wasOpen = child === launched && server !== null && settled;
        if (child === launched) child = null;
        done(false);
        if (wasOpen) onViewerExit();
      });
      setTimeout(() => done(child === launched), settleMs).unref?.();
    });
  }
  const defaultOpen = file => new Promise((resolve, reject) => {
    const [command, args] = platform === 'darwin' ? ['open', [file]]
      : platform === 'win32' ? ['cmd.exe', ['/d', '/c', 'start', '""', file]] : ['xdg-open', [file]];
    execFile(command, args, { timeout: 5000, env: { ...process.env, ...displayEnv } }, error => (error ? reject(error) : resolve()));
  });

  const view = {
    get open() { return server !== null; },
    /** The CSS size of the last pushed frame (step 2's screencast), or null: clicks map through it. */
    get frameSize() { return latest?.css ?? null; },
    get how() { return child ? 'app' : server ? (embedded ? 'embedded' : 'opener') : null; },
    /** LIVEVIEW1112: when the page last asked for anything (null before it has loaded): the connection's own liveness. */
    get seenAt() { return seenAt; },
    get loaded() { return loaded; },
    /** LIVEVIEW1112: answers the page's waiting frame request now, so a change of state reaches the bar at once. */
    poke() { for (const wake of waiters) wake(); waiters.clear(); },
    /** LIVEVIEW1112: the address an embedding host frames (ruling 194); one use, like the window's. */
    get address() { return server ? `http://127.0.0.1:${server.address().port}${base}` : null; },
    /** Opens the view on this computer's screen: { ok: true, how } or { ok: false, reason: 'opener_failed' }. */
    async show() {
      if (server) return { ok: true, how: child ? 'app' : embedded ? 'embedded' : 'opener' };
      const candidate = serverFactory(handler);
      await new Promise((resolve, reject) => { candidate.once('error', reject); candidate.listen(0, '127.0.0.1', resolve); });
      server = candidate;
      if (frames) {
        try { stopFrames = await frames(onFrame); } catch { await view.close(); return { ok: false, reason: 'opener_failed' }; }
      }
      // LIVEVIEW1112 (ruling 155; row 10): an embedded view is given to its host by the operator's reply alone. No
      // window, no opener and no start file: the address is never on disk.
      if (embedded) return { ok: true, how: 'embedded' };
      const url = `http://127.0.0.1:${server.address().port}${base}`;
      if (viewerExecutable && platform === 'linux') {
        const first = makeProfile(url);
        profile = first.dir;
        if (await launchApp(first.file, first.dir)) return { ok: true, how: 'app' };
        removeProfile(first.dir); profile = null;
        if (!server) return { ok: false, reason: 'opener_failed' };
      }
      try {
        // The platform opener only ever gets the private start file. An injected opener (a function, never a process:
        // unit fixtures) also gets the address, and the start file is then best effort.
        let fallback = null;
        try { fallback = makeProfile(url); profile = fallback.dir; } catch (error) { if (!open) throw error; }
        await (open ?? defaultOpen)(fallback?.file ?? null, url);
        return { ok: true, how: 'opener' };
      } catch { await view.close(); return { ok: false, reason: 'opener_failed' }; }
    },
    /** Stops the frames, releases the port, ends the viewer's process group and removes its profile. */
    /** ENGINEGAPS1215: how each step of the last close went ({ release, frames, viewer }: outcome and ms), or null. */
    get closeSteps() { return closeSteps; },
    close() {
      stopping = true;
      closing ??= (async () => {
        closeSteps = {};
        closeSteps.release = await timedStep(release, closeStepMs);
        const closingServer = server; server = null;
        for (const wake of waiters) wake();
        waiters.clear();
        const stop = stopFrames; stopFrames = null;
        if (stop) closeSteps.frames = await timedStep(stop, closeStepMs);
        if (closingServer) {
          closingServer.close(); closingServer.closeIdleConnections?.(); closingServer.closeAllConnections?.();
        }
        const viewer = child; child = null;
        const viewerStarted = Date.now();
        if (viewer?.pid) {
          // The whole group: the wrapper exits at once, Chrome's processes later; the profile is removed only once none is
          // left (a Chrome still shutting down writes its profile again).
          const alive = () => { try { kill(-viewer.pid, 0); return true; } catch { return false; } };
          const gone = async ms => { const end = Date.now() + ms; while (alive() && Date.now() < end) await new Promise(r => setTimeout(r, 50)); return !alive(); };
          try { kill(-viewer.pid, 'SIGTERM'); } catch { /* gone */ }
          const ended = await gone(KILL_GRACE_MS);
          if (!ended) { try { kill(-viewer.pid, 'SIGKILL'); } catch { /* gone */ } }
          closeSteps.viewer = { outcome: ended ? 'done' : (await gone(KILL_GRACE_MS)) ? 'killed' : 'timed_out', ms: Math.max(0, Date.now() - viewerStarted) };
        }
        removeProfile(profile); profile = null; latest = null;
      })();
      return closing;
    },
  };
  return view;
}
