import { stat, readFile } from 'node:fs/promises';
import { createDropPage } from './browser-page-file-drop-cdp.mjs';
import path from 'node:path';
import { PATH_REFUSED_CODE, PATH_REFUSED_MESSAGE, pathRefused } from './apc-protected-paths.mjs';

export function dropFallbackEligible(receipt) {
  return receipt?.dispatched !== true && receipt?.attached === false && receipt?.matched === 0
    && !(Number(receipt.activationMatched) > 1) && !(Array.isArray(receipt.candidates) && receipt.candidates.length > 1)
    && (receipt.opened !== true || (receipt.via === 'file_chooser' && receipt.chooser === false));
}

export function dropFallbackDeadline(deadlineAtMs, dropDeadlineAtMs, now) {
  // The caller can provide separate room inside its operation. Never borrow
  // it from the unchanged attachment window, or invent room beyond the caller.
  const end = Number.isSafeInteger(dropDeadlineAtMs) ? dropDeadlineAtMs : deadlineAtMs;
  return Math.min(end, now + 3000);
}

function dropFileNameCount(text, name) {
  if (!name) return 0;
  const escaped = name.replace(/[.*+?^${}()|[\]\\]/gu, '\\$&');
  return (text.match(new RegExp(`(?<![\\p{L}\\p{N}_.-])${escaped}(?![\\p{L}\\p{N}_.-])`, 'gu')) ?? []).length;
}

export function dropHasFileName(text, name) {
  return dropFileNameCount(text, name) > 0;
}

export function classifyDropEvidence(baseline, current, files) {
  if (!current) return { state: 'unconfirmed', received: false };
  baseline = current.scopeBaseline ?? baseline;
  // Receipt requires a growing count of exact filename occurrences across
  // the entire scoped subtree. Progress or wording beside an old name is not
  // a new occurrence, even when it changes that name's line/node/element.
  const named = files.some(file => dropFileNameCount(current.text ?? '', file.name)
    > dropFileNameCount(baseline?.text ?? '', file.name));
  if (!named && current.requestFileEvidence !== true) return { state: 'unconfirmed', received: false };
  // Changed lines only classify page-authored acceptance/rejection after
  // independent file-specific evidence has already established receipt.
  const oldLines = (baseline?.text ?? '').split(/\n/u);
  const changed = (current.text ?? '').split(/\n/u).filter(line => {
    const index = oldLines.indexOf(line);
    if (index < 0) return true;
    oldLines.splice(index, 1);
    return false;
  }).join('\n');
  const rejected = /\b(?:reject(?:ed|ion)?|refus(?:ed|al)|unsupported|not (?:allowed|accepted|uploaded)|unsuccessful|invalid|only (?:images?|files?)|wrong (?:type|format)|too (?:large|big)|failed)\b/iu.test(changed);
  const accepted = /\b(?:accepted|uploaded|complete(?:d)?|success(?:ful(?:ly)?)?)\b/iu.test(changed);
  return { state: rejected ? 'rejected' : accepted ? 'accepted' : 'received', received: true,
    evidence: rejected ? 'target_rejection' : named ? 'target_file_name' : 'page_request_body' };
}

// CDP supplies only request bodies, never URL/header/referrer evidence.
// R5d requires the entire file in one request: raw bytes or whole-file
// base64/base64url/hex. Prefixes, separate chunks, names and number arrays
// cannot prove receipt. A partial local copy cannot verify a whole body.
// Empty files cannot prove content (every body contains an empty sequence).
export function dropRequestHasFile(request, files) {
  const bodies = [];
  if (typeof request.postData === 'string') bodies.push(Buffer.from(request.postData));
  if (Array.isArray(request.postDataEntries) && request.postDataEntries.length
    && request.postDataEntries.every(entry => typeof entry.bytes === 'string' && entry.bytes.length > 0)) {
    bodies.push(Buffer.concat(request.postDataEntries.map(entry => Buffer.from(entry.bytes, 'base64'))));
  }
  const contents = files.flatMap(file => {
    const size = file.bytes ?? file.content?.length ?? 0;
    return size > 0 && file.content?.length === size ? [file.content] : [];
  });
  const encoded = contents.flatMap(bytes => [bytes.toString('base64'), bytes.toString('base64url')]);
  const hex = contents.map(bytes => bytes.toString('hex'));
  const matchesText = text => encoded.some(value => text.includes(value))
    || hex.some(value => text.toLowerCase().includes(value));
  const structured = value => {
    if (typeof value === 'string') return matchesText(value) || contents.some(bytes => Buffer.from(value).includes(bytes));
    if (Array.isArray(value)) return value.some(structured);
    return value !== null && typeof value === 'object' && Object.values(value).some(structured);
  };
  return bodies.some(body => {
    if (contents.some(bytes => body.includes(bytes))) return true;
    const text = body.toString('utf8');
    if (matchesText(text)) return true;
    try { if (structured(JSON.parse(text))) return true; } catch {}
    const headers = request.headers ?? {};
    const type = Object.entries(headers).find(([name]) => name.toLowerCase() === 'content-type')?.[1] ?? '';
    return /application\/x-www-form-urlencoded/iu.test(type)
      && [...new URLSearchParams(text).values()].some(structured);
  });
}

class DropStopped extends Error {
  constructor(reason) { super(reason); this.reason = reason; }
}

// Every protocol/DOM operation is independently bounded. Late resource creation
// is cleaned up by its continuation, even after this race has returned.
async function bounded(promise, deadlineAtMs, clock, signal) {
  // The port is invoked before this function sees its promise. Even if it
  // exhausted the budget synchronously, observe a later failure from that port.
  const pending = Promise.resolve(promise);
  pending.catch(() => {});
  if (signal?.aborted) throw new DropStopped('aborted');
  const duration = deadlineAtMs - clock();
  if (!(duration > 0)) throw new DropStopped('deadline');
  let timer;
  let onAbort;
  const stopped = new Promise((_, reject) => {
    timer = setTimeout(() => reject(new DropStopped('deadline')), duration);
    onAbort = () => reject(new DropStopped('aborted'));
    signal?.addEventListener('abort', onAbort, { once: true });
  });
  try { return await Promise.race([pending, stopped]); }
  finally { clearTimeout(timer); signal?.removeEventListener('abort', onAbort); }
}

function check(deadlineAtMs, clock, signal) {
  if (signal?.aborted) throw new DropStopped('aborted');
  if (!(deadlineAtMs > clock())) throw new DropStopped('deadline');
}

async function dispose(handle) { try { Promise.resolve(handle?.dispose?.()).catch(() => {}); } catch {} }

async function resource(promise, run, release = dispose) {
  let abandoned = false;
  Promise.resolve(promise).then(handle => { if (abandoned) release(handle); }, () => {});
  try { return await run(promise); } catch (error) { abandoned = true; throw error; }
}

// This function is serialized into each frame, including opaque blank/srcdoc
// documents. No cross-origin DOM access is used to enumerate child frames.
export function findDropTargets({ phrase, explicit }) {
  const normalize = text => `${text ?? ''}`.normalize('NFKC').toLowerCase().replace(/\s+/gu, ' ').trim();
  const wanted = normalize(phrase);
  const visible = node => {
    const style = getComputedStyle(node);
    const rect = node.getBoundingClientRect();
    return style.display !== 'none' && style.visibility !== 'hidden' && rect.width > 0 && rect.height > 0;
  };
  const ownWords = node => [node.getAttribute('aria-label'), node.getAttribute('title'),
    ...(node.getAttribute('aria-labelledby') ?? '').split(/\s+/u).filter(Boolean).map(id => document.getElementById(id)?.innerText),
    node.innerText?.slice(0, 8192)].map(normalize).filter(Boolean);
  const handling = node => {
    for (let at = node; at; at = at.parentElement) if (typeof at.ondrop === 'function' || typeof at.ondragover === 'function'
      || at.hasAttribute('ondrop') || at.hasAttribute('ondragover')) return true;
    return typeof document.ondrop === 'function' || typeof document.ondragover === 'function'
      || typeof window.ondrop === 'function' || typeof window.ondragover === 'function';
  };
  const positive = node => handling(node) || /\b(?:drop|drag)\b/iu.test(ownWords(node).join(' '));
  const all = [];
  const scan = root => {
    for (const node of root.querySelectorAll('*')) {
      if (all.length >= 12000) break;
      all.push(node);
      if (node.shadowRoot) scan(node.shadowRoot);
    }
  };
  scan(document);
  let list = all.filter(node => !['HTML', 'HEAD', 'SCRIPT', 'STYLE', 'META', 'LINK'].includes(node.tagName) && visible(node));
  if (wanted) {
    const scored = list.map(node => {
      const words = ownWords(node);
      const label = normalize(node.getAttribute('aria-label') || node.getAttribute('title'));
      return { node, score: label === wanted ? 4 : words.some(value => value === wanted) ? 3
        : words.some(value => value.includes(wanted)) ? 1 : 0 };
    }).filter(item => item.score > 0);
    const best = Math.max(0, ...scored.map(item => item.score));
    list = scored.filter(item => item.score === best).map(item => item.node);
    list = list.filter(node => !list.some(other => other !== node && node.contains(other)));
  } else {
    list = list.filter(node => typeof node.ondrop === 'function' || typeof node.ondragover === 'function'
      || node.hasAttribute('ondrop') || node.hasAttribute('ondragover')
      || /\b(?:drop|drag)\b/iu.test(ownWords(node).join(' ')));
    list = list.filter(node => !list.some(other => other !== node && node.contains(other)));
    if (list.length === 0 && document.body && visible(document.body) && (document.ondrop || window.ondrop)) list = [document.body];
  }
  // Named alternatives remain ambiguous even if just one has a drop affordance.
  return { nodes: list.slice(0, 33), count: list.length, positives: list.slice(0, 33).map(positive) };
}

async function resolveTarget(page, input, run) {
  const phrase = input.viaPhrase ?? input.label ?? input.phrase ?? '';
  const found = [];
  let total = 0;
  for (const frame of page.frames()) {
    let handle;
    try {
      handle = await resource(frame.evaluateHandle(findDropTargets, { phrase, explicit: input.drop === true }), run);
      const facts = await run(handle.evaluate(value => ({ count: value.count, positives: value.positives })));
      total += facts.count;
      if (facts.count === 1) {
        const node = (await resource(handle.evaluateHandle(value => value.nodes[0]), run)).asElement();
        if (node) found.push({ frame, node, positive: facts.positives[0] === true });
      }
    } catch (error) {
      for (const target of found) await dispose(target.node);
      throw error;
    } finally { await dispose(handle); }
  }
  // A labelled frame element and a zone in that very frame denote one
  // destination. Keep the deepest zone and still hit-test every ancestor.
  try {
    const containers = new Set();
    for (const child of found) {
      for (let frame = child.frame; frame.parentFrame(); frame = frame.parentFrame()) {
        const parents = found.filter(item => item.frame === frame.parentFrame());
        if (!parents.length) continue;
        const element = await resource(frame.frameElement(), run);
        try {
          for (const parent of parents) {
            if (await run(parent.node.evaluate((node, embedded) => node === embedded, element))) containers.add(parent);
          }
        } finally { await dispose(element); }
      }
    }
    for (const parent of containers) { total -= 1; await dispose(parent.node); }
    const targets = found.filter(item => !containers.has(item));
    if (total !== 1 || targets.length !== 1) {
      for (const target of targets) await dispose(target.node);
      return { matched: total };
    }
    return { matched: 1, ...targets[0] };
  } catch (error) {
    for (const target of found) await dispose(target.node);
    throw error;
  }
}

// Same-process frames use Chrome's native absolute boxes. Remote renderers
// must first certify the content-quad bridge and its inverse hit tests.
async function hitPoint(target, run) {
  await run(target.node.scrollIntoViewIfNeeded());
  // Only remote-renderer geometry needs our affine bridge. Same-process
  // frames retain Chrome's native absolute-box path below.
  if (target.frame.sessionRoot.parentFrame()) return run(target.node.dropPoint());
  const box = await run(target.node.boundingBox());
  if (!box || !(box.width > 0 && box.height > 0)) throw new DropStopped('target_not_visible');
  const x = box.x + box.width / 2;
  const y = box.y + box.height / 2;
  const local = await run(target.node.evaluate(node => {
    const rect = node.getBoundingClientRect();
    const x = rect.left + rect.width / 2;
    const y = rect.top + rect.height / 2;
    const top = node.getRootNode().elementFromPoint?.(x, y) ?? document.elementFromPoint(x, y);
    return node.isConnected && x >= 0 && y >= 0 && x < innerWidth && y < innerHeight
      && (top === node || node.contains(top));
  }));
  if (!local) throw new DropStopped('target_obscured');
  for (let frame = target.frame; frame.parentFrame(); frame = frame.parentFrame()) {
    const element = await resource(frame.frameElement(), run);
    try {
      const frameBox = await run(element.boundingBox());
      if (!frameBox) throw new DropStopped('frame_not_visible');
      const pass = await run(element.evaluate((node, point) => {
        const rect = node.getBoundingClientRect();
        const localX = rect.left + (point.x - point.box.x) * rect.width / point.box.width;
        const localY = rect.top + (point.y - point.box.y) * rect.height / point.box.height;
        const top = document.elementFromPoint(localX, localY);
        return node.isConnected && localX >= 0 && localY >= 0 && localX < innerWidth && localY < innerHeight
          && (top === node || node.contains(top));
      }, { x, y, box: frameBox }));
      if (!pass) throw new DropStopped('frame_obscured');
    } finally { await dispose(element); }
  }
  return { x, y };
}

// A listener owner is the nearest local ancestor with its own page drop
// handler. Inspect the same isolated DOM object; depth:0 never borrows a
// descendant's handler, and body/document/window cannot widen receipt scope.
async function listenerOwner(target, run) {
  let at = await resource(target.node.evaluateHandle(node => node), run);
  try {
    while (await run(at.evaluate(node => node && node !== document.body && node !== document.documentElement))) {
      let listeners = [];
      try { ({ listeners = [] } = await run(at.session.send('DOMDebugger.getEventListeners', { objectId: at.objectId, depth: 0 }))); }
      catch { return null; }
      if (listeners.some(listener => listener.type === 'drop')) {
        const owner = at; at = null; return owner;
      }
      const parent = await resource(at.evaluateHandle(node => node.parentElement), run);
      await dispose(at); at = parent;
    }
    return null;
  } finally { await dispose(at); }
}

function installProbe(node, owner) {
  const doc = node.ownerDocument;
  // The only retained state lives in a remote isolated-world object, never
  // on a page node/window/event. No event handlers or property hooks exist.
  const scope = owner && owner !== doc.body && owner !== doc.documentElement && owner.contains(node) ? owner : node;
  // Count the full subtree: clipping could expose an old name when unrelated
  // text ahead of it shrinks, or conceal a genuinely added occurrence.
  const snapshot = () => ({ text: `${scope.innerText ?? scope.textContent ?? ''}` });
  const baseline = snapshot();
  return { read: () => {
    if (!node.isConnected || node.ownerDocument !== document) return null;
    return { ...snapshot(), scopeBaseline: baseline };
  } };
}

async function fileFacts(paths, run) {
  const facts = [];
  for (const filePath of paths) {
    const info = await run(stat(filePath));
    // Keep the existing whole-copy bound. Larger files still dispatch, but
    // without complete local bytes only newly naming text can prove receipt.
    let content = null;
    if (info.size > 0 && info.size <= 8 * 1024 * 1024) content = await run(readFile(filePath));
    facts.push({ name: path.basename(filePath), bytes: info.size, content });
  }
  return facts;
}

/** Add a single, observable drop act around the unchanged attachment lane. */
export async function uploadWithDrop(page, input, { context = null, clock = Date.now } = {}, attach) {
  // H1: the one choke point every upload route (the account lane's attachByLabel, the Chrome
  // lane's attachFiles; chooser, file control and drop) passes before it touches the page.
  const offered = Array.isArray(input?.paths) ? input.paths : [input?.path];
  if (offered.some(value => typeof value === 'string' && pathRefused(value))) {
    throw Object.assign(new Error(PATH_REFUSED_MESSAGE), { code: PATH_REFUSED_CODE });
  }
  // R4b: the account lane cannot deliver a page-visible native drop. Keep
  // its attachment route unchanged; an explicit drop never activates it.
  if (context === null) {
    if (input.drop !== true) return attach(input);
    return { schema: 'apc-page-action.v1', action: 'upload', candidateOnly: true, via: 'drop', attached: false,
      matched: 0, dispatched: false, trusted: false, state: 'refused', received: false,
      refused: 'drop_unavailable_on_account_lane', message: 'Use a file chooser or the Chrome lane to attach this file.' };
  }
  // The internal K12 callback belongs to its caller's attachment attempt.
  // Only the outer, owned-page transport may decide to follow it with a drop.
  if (input.dropzoneOnly === true && input.drop !== true) return attach(input);
  let deadlineAtMs = input.deadlineAtMs;
  const run = promise => bounded(promise, deadlineAtMs, clock, input.signal);
  const paths = Array.isArray(input.paths) ? input.paths : [input.path];
  let target;
  let probe;
  let session;
  let dispatched = false;
  let dragStarted = false;
  let geometryRefused = false;
  let isolatedPage;
  let owner;
  let settleAt = 0;
  let dispatchWallTime = Infinity;
  let networkEvidence = false;
  let networkClosed = false;
  const networkSubscriptions = [];
  let wakeNetwork;
  const networkReady = new Promise(resolve => { wakeNetwork = resolve; });
  let dropPending = false;
  let dropError;
  let legacyStarted = false;
  let legacyCompleted = false;
  let legacyResult;
  let fallbackReady = false;
  let files = [];
  let point;
  const trusted = context !== null;
  const receipt = extra => ({ schema: 'apc-page-action.v1', action: 'upload', candidateOnly: true, via: 'drop', attached: false,
    matched: target?.matched ?? 0, dispatched, trusted, state: 'unconfirmed', received: false,
    files: files.map(({ name, bytes }) => ({ name, bytes })), ...extra });
  const cleanBound = async operation => {
    let timer;
    try { await Promise.race([Promise.resolve(operation).catch(() => {}), new Promise(resolve => {
      timer = setTimeout(resolve, Math.min(50, Math.max(0, deadlineAtMs - clock())));
    })]); } finally { clearTimeout(timer); }
  };
  const cancelSession = async active => {
    if (!active) return;
    try {
      if (!geometryRefused || dragStarted) await cleanBound(active.send('Input.dispatchDragEvent', { type: 'dragCancel', x: point?.x ?? 0, y: point?.y ?? 0,
        data: { items: [], files: [], dragOperationsMask: 1 } }));
    } catch {} finally { try { Promise.resolve(active.detach()).catch(() => {}); } catch {} }
  };
  const token = `apc-drop-${Math.random().toString(36).slice(2)}`;
  const observeRequests = async active => {
    const seen = new Map();
    const onRequest = event => {
      const prior = seen.get(event.requestId);
      if (prior) prior.reused = true;
      const identity = { reused: Boolean(prior) };
      seen.set(event.requestId, identity);
      // Wall time is generated by Chromium when the request begins. Queued
      // pre-dispatch events, redirects of older requests, worker traffic,
      // unavailable identities and events outside the settle bound fail closed.
      if (networkClosed || !dispatched || clock() >= settleAt || prior || event.redirectResponse
        || typeof event.requestId !== 'string' || !event.requestId
        || event.frameId !== target.frame.id || active !== target.frame.session
        || !Number.isFinite(event.wallTime) || event.wallTime < dispatchWallTime) return;
      const prove = request => {
        if (!networkClosed && !identity.reused && clock() < settleAt && dropRequestHasFile(request, files) && clock() < settleAt) {
          networkEvidence = true; wakeNetwork();
        }
      };
      prove(event.request ?? {});
      if (!networkEvidence && event.request?.hasPostData && typeof event.request.postData !== 'string') {
        // Some bodies are omitted from the event. An unavailable/truncated
        // body cannot prove bytes; retrieval never inspects a response or URL.
        Promise.resolve(active.send('Network.getRequestPostData', { requestId: event.requestId }))
          .then(body => prove({ ...event.request, postData: body.postData }), () => {});
      }
    };
    active.on('Network.requestWillBeSent', onRequest);
    networkSubscriptions.push([active, onRequest]);
    await run(active.send('Network.enable', { maxPostDataSize: 8 * 1024 * 1024 }));
  };
  const legacy = async value => {
    legacyStarted = true;
    legacyResult = await attach(value);
    legacyCompleted = true;
    return legacyResult;
  };
  try {
    check(deadlineAtMs, clock, input.signal);
    session = await resource(context.newCDPSession(page), run, cancelSession);
    isolatedPage = await createDropPage(session, run, token);
    target = await resolveTarget(isolatedPage, input, run);
    if (target.matched === 1) {
      owner = await listenerOwner(target, run);
      target.positive ||= owner !== null;
    }
    if (input.drop !== true) {
      if (target.matched !== 1 || !target.positive) return await legacy(input);
      const result = await legacy(input);
      if (!dropFallbackEligible(result)) return result;
      deadlineAtMs = dropFallbackDeadline(input.deadlineAtMs, input.dropDeadlineAtMs, clock());
      check(deadlineAtMs, clock, input.signal);
      const fresh = await resolveTarget(isolatedPage, input, run);
      if (fresh.matched === 1 && owner) fresh.positive = true;
      try {
        if (fresh.matched !== 1 || !fresh.positive || fresh.frame !== target.frame) return result;
        const same = await run(target.node.evaluate((old, next) => old.isConnected && old.ownerDocument === document && old === next, fresh.node));
        if (!same) return result;
      } finally { await dispose(fresh.node); }
      fallbackReady = true;
    }
    if (target.matched !== 1) return receipt({ reason: target.matched > 1 ? 'ambiguous_drop_target' : 'drop_target_not_found' });
    point = await hitPoint(target, run);
    files = await fileFacts(paths, run);
    for (const active of isolatedPage.sessions()) await observeRequests(active);
    let baseline;
    check(deadlineAtMs, clock, input.signal);
    const data = { items: [], files: paths, dragOperationsMask: 1 };
    for (const type of ['dragEnter', 'dragOver', 'drop']) {
      check(deadlineAtMs, clock, input.signal);
      const connected = await run(target.node.evaluate(node => node.isConnected && node.ownerDocument === document));
      if (!connected) throw new DropStopped('target_replaced');
      check(deadlineAtMs, clock, input.signal);
      if (type === 'drop') {
        // Drag handlers may move the zone or place an overlay over it. The
        // final gesture uses a freshly hit-tested point on the bound node.
        point = await hitPoint(target, run);
        await dispose(owner);
        owner = await listenerOwner(target, run);
        probe = await resource(target.node.evaluateHandle(installProbe, owner), run);
        baseline = await run(probe.evaluate(state => state.read()));
        check(deadlineAtMs, clock, input.signal);
        settleAt = Math.min(deadlineAtMs, clock() + 800);
        dispatchWallTime = clock() / 1000;
        dispatched = true; // An uncertain dispatch is still an act, never a retry cue.
      }
      dragStarted = true;
      const sent = session.send('Input.dispatchDragEvent', { type, x: point.x, y: point.y, data });
      if (type === 'drop') {
        // Observe in parallel with the reply: an awaited page request may
        // navigate while CDP's reply is late or lost. Neither extends settle.
        dropPending = true;
        Promise.resolve(sent).then(() => { dropPending = false; }, error => { dropPending = false; dropError = error; });
      } else await run(sent);
    }
    let evidence = { state: 'unconfirmed', received: false };
    let lastRead = null;
    while (clock() < settleAt && !input.signal?.aborted) {
      let current;
      try {
        const reading = probe.evaluate(state => state.read());
        current = await bounded(Promise.race([reading, networkReady.then(() => null)]),
          Math.min(settleAt, clock() + 50), clock, input.signal);
        // Once network proof exists, give current DOM wording a bounded chance
        // to express acceptance/rejection (the page may await its POST first).
        if (networkEvidence && current === null) current = await bounded(reading,
          Math.min(settleAt, clock() + 50), clock, input.signal);
      } catch { current = null; }
      if (current) lastRead = current;
      evidence = classifyDropEvidence(baseline, dropPending || dropError ? null : current, files);
      if (evidence.received) return receipt(evidence);
      const remaining = settleAt - clock();
      if (remaining <= 0) break;
      await run(new Promise(resolve => setTimeout(resolve, Math.min(25, remaining))));
    }
    // Network proof is independent of the dispatch reply and old document.
    // It can confirm a page POST even when a subsequent navigation destroys
    // every DOM object. Navigation itself contributes no receipt fact.
    if (networkEvidence) evidence = classifyDropEvidence(baseline,
      { ...(lastRead ?? {}), requestFileEvidence: true }, files);
    return receipt({ ...evidence, ...(!evidence.received && dropPending ? { reason: 'deadline' }
      : !evidence.received && dropError ? { reason: dropError.reason ?? 'drop_failed' } : {}) });
  } catch (error) {
    if (error?.reason === 'drop_geometry_unverified' && !dispatched) {
      geometryRefused = true;
      const nextStep = 'drop onto the zone directly, or attach the file through its chooser';
      return receipt({ ok: false, state: 'refused', reason: error.reason, refused: error.reason,
        message: `Frame geometry could not be verified; ${nextStep}.`, nextStep });
    }
    if (legacyStarted && !legacyCompleted) throw error;
    if (legacyCompleted && !fallbackReady) return legacyResult;
    if (input.drop !== true && !dispatched && !target?.positive && error?.reason !== 'aborted') return await legacy(input);
    return receipt({ reason: error?.reason ?? 'drop_failed' });
  } finally {
    networkClosed = true;
    for (const [active, listener] of networkSubscriptions) {
      active.off('Network.requestWillBeSent', listener);
      try { await cleanBound(active.send('Network.disable')); } catch {}
    }
    await dispose(probe);
    await dispose(owner);
    await dispose(target?.node);
    if (isolatedPage) await cleanBound(isolatedPage.close());
    await cancelSession(session);
  }
}
