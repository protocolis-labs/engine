import { getDomain } from 'tldts';
import { createHash, createHmac, randomBytes } from 'node:crypto';
import { warmLinkNameAllowed, webOrigin } from './pure/warm-route-plan.mjs';
import { recipeLocationMatches } from './apc-recipe-replay.mjs';

// Keys are owner-local context, never properties that can reach wire output.
const recipePinKeys = new WeakMap();
export function bindRecipePinShapeKey(pin, key, slotDigests) {
  if (pin && typeof pin === 'object' && Buffer.isBuffer(key) && key.length === 32) recipePinKeys.set(pin, { key, slotDigests });
  return pin;
}

const normalized = value => `${value ?? ''}`.normalize('NFKC').replace(/\s+/gu, ' ').trim().toLowerCase();
const nameRelation = (name, phrase) => {
  const nameWords = normalized(name), phraseWords = normalized(phrase);
  if (!nameWords || !phraseWords) return null;
  if (nameWords === phraseWords) return 'equal';
  const stem = phraseWords.replace(/\s*\.\.\.$/u, '').trim();
  if (stem && nameWords.startsWith(stem)) return 'prefix';
  return nameWords.includes(phraseWords) ? 'contains' : null;
};
const destinationOf = identity => {
  const combined = typeof identity?.destination === 'string' ? identity.destination : '';
  const split = combined.lastIndexOf('|');
  return { url: (split >= 0 ? combined.slice(0, split) : combined) || identity?.address || identity?.formAction || null,
    target: identity?.windowTarget ?? (split >= 0 ? combined.slice(split + 1) : '') };
};

// These pins stay owner-local. The builder alone decides which fields may be
// persisted; names are deliberately absent and destinations remain transient.
export function activationRecipePin(identity, phrase) {
  if (!identity) return null;
  const destination = destinationOf(identity);
  const relation = nameRelation(identity.name, phrase);
  if (!relation) return null;
  return { ...(identity.role ? { role: identity.role } : {}),
    ...(identity.region ? { region: identity.region } : {}),
    ...(relation ? { nameRel: relation } : {}),
    ...(destination.url ? { destination: destination.url } : {}),
    ...(destination.target ? { windowTarget: destination.target } : {}),
    ...(identity.formMethod ? { form: { method: identity.formMethod } } : {}) };
}

export function recipePinIsCurrent(pin) {
  if (!pin || typeof pin !== 'object' || pin.refused === true) return false;
  try { return typeof pin.isCurrent !== 'function' || pin.isCurrent() === true; }
  catch { return false; }
}

export function matchesRecipePin(identity, pin, phrase) {
  if (!recipePinIsCurrent(pin) || !identity) return false;
  if (identity.protectedField === true) return false;
  if (Object.hasOwn(pin, 'warmOrigin')) {
    if (typeof pin.warmOrigin !== 'string' || webOrigin(pin.warmOrigin) !== pin.warmOrigin) return false;
    const destination = destinationOf(identity);
    if (identity.role !== 'link' || pin.nameRel !== 'equal' || nameRelation(identity.name, phrase) !== 'equal'
      || pin.warmName !== identity.name || !warmLinkNameAllowed(identity.name) || webOrigin(destination.url) !== pin.warmOrigin
      || pin.warmHref !== undefined && destination.url !== pin.warmHref) return false;
  }
  if (Object.hasOwn(pin, 'formMethod') && (identity.formMethod ?? null) !== pin.formMethod) return false;
  if (pin.role !== undefined && identity.role !== pin.role) return false;
  if (pin.region !== undefined && identity.region !== pin.region) return false;
  if (pin.nameRel !== undefined && nameRelation(identity.name, phrase) !== pin.nameRel) return false;
  const destination = destinationOf(identity);
  if (pin.windowTarget !== undefined && destination.target !== pin.windowTarget) return false;
  if (Object.hasOwn(pin, 'destShape')) {
    if (pin.destShape === null) return destination.url === null;
    if (!recipeLocationMatches(destination.url, pin.destShape, recipePinKeys.get(pin)?.key, recipePinKeys.get(pin)?.slotDigests)) return false;
  }
  return true;
}

export function matchesRetainedIdentity(identity, original, phrase, recipePin = null) {
  if (!identity || identity.name !== original.name || identity.role !== original.role) return false;
  // The pre-existing recovery contract is name + role. Extended checks belong
  // only to a replay admission, never ordinary clicks or the warm flow tail.
  if (!recipePin) return true;
  for (const key of ['region', 'destination']) {
    if (Object.hasOwn(original, key) && identity[key] !== original[key]) return false;
  }
  return original.nameRel === undefined || nameRelation(identity.name, phrase) === original.nameRel;
}

const siteOf = value => {
  const url = new URL(value);
  if (!['http:', 'https:', 'ws:', 'wss:'].includes(url.protocol) || !url.hostname) throw new Error('unobservable site');
  return getDomain(url.hostname, { allowPrivateDomains: true }) ?? url.hostname;
};

// Capture diagnostics retain only closed categories. In particular an unusual
// verb, resource type, or extension may itself be a private value, so none is
// copied literally. These helpers are called only by an opted-in observer.
function requestCategory(request, method, page) {
  const verb = method.toUpperCase();
  const category = { method: /^(?:GET|HEAD|OPTIONS|POST|PUT|PATCH|DELETE|CONNECT|TRACE)$/u.test(verb) ? verb : 'OTHER',
    resourceType: 'unknown', sameSite: null, pathDepth: 'unknown', extension: 'unknown' };
  try {
    const type = request.resourceType?.();
    if (typeof type === 'string') category.resourceType = /^(?:document|stylesheet|image|media|font|script|texttrack|xhr|fetch|eventsource|websocket|manifest|other)$/u.test(type) ? type : 'other';
  } catch { /* Optional diagnostics cannot invalidate the write witness. */ }
  try {
    const url = new URL(request.url());
    try { category.sameSite = siteOf(url.href) === siteOf(page.url()); } catch {}
    const parts = url.pathname.split('/').filter(Boolean);
    category.pathDepth = parts.length < 5 ? parts.length : '5+';
    const leaf = parts.at(-1) ?? '', dot = leaf.lastIndexOf('.');
    const extension = dot < 0 ? '' : leaf.slice(dot + 1).toLowerCase();
    category.extension = !extension ? 'none'
      : /^(?:html?|xhtml|pdf)$/u.test(extension) ? 'document'
      : /^(?:[cm]?js|wasm)$/u.test(extension) ? 'script'
      : extension === 'css' ? 'style'
      : /^(?:png|jpe?g|gif|webp|svg|ico|avif|bmp)$/u.test(extension) ? 'image'
      : /^(?:mp[34]|webm|ogg|wav|m4[av]|mov)$/u.test(extension) ? 'media'
      : /^(?:woff2?|ttf|otf|eot)$/u.test(extension) ? 'font'
      : /^(?:json|xml|csv|tsv|txt)$/u.test(extension) ? 'data'
      : /^(?:zip|gz|tar|bz2|xz|7z)$/u.test(extension) ? 'archive' : 'other';
  } catch { /* Unreadable requests still get an explicitly unknown category. */ }
  return category;
}

// Every page an observer is bound to gets a number of its own, across observers (snapshot().actWrites.binding).
let actBindings = 0;
// Additive observation retains counters only: context requests include workers,
// while page WebSockets expose outgoing frames. Unsupported worker coverage is
// explicit so a driver cannot silently certify an incomplete write witness.
export function createRecipeWriteObserver({ mode = 'on-request', captureDir = process.env.APC_RECIPE_CAPTURE_DIR, clock = Date.now } = {}) {
  // Off is a construction-time decision. It allocates no diagnostic state and
  // never attaches listeners or invokes a coverage probe, even if miscalled.
  if (mode === 'off') {
    // Repeat protection still needs a private, value-free form identity when
    // replay observation is disabled. Keep this lane free of listeners and
    // request state; only the owner-local keyed digest remains.
    const writeDigestKey = randomBytes(32);
    return {
      bind() {}, markInput() {}, async refresh() {}, snapshot: () => ({ observable: false }),
      digestForm(canonical) {
        if (typeof canonical !== 'string' || canonical.length === 0 || canonical.length > 32_768) return null;
        return createHmac('sha256', writeDigestKey).update(canonical).digest('hex');
      },
    };
  }
  let page = null, current = () => false, observable = false, sequence = 0, generation = 0;
  let anySiteWrites = 0;
  // What an act did, for the one rule every place that judges an act shares (src/apc-act-write.mjs). Four counters
  // only, in every mode that listens, to any site: a document asked for with another verb than GET or HEAD (a form that
  // posts, a navigation by POST); any other such request and every socket frame sent (a script's own, a beacon); a
  // main-frame document asked for with GET; and each time the main frame set out for a document (a redirect's next hop
  // is the same setting out), with the document generation at that moment for the last eight. And two for a script's
  // own request by fetch or XMLHttpRequest to the page's own site (not a beacon, not a socket): how many were sent
  // with a verb that writes, and how many of those the service refused (a status from 400 to 499). No address, payload or name is kept. Read
  // explicitly (snapshot().actWrites).
  let actDocumentWrites = 0, actOtherWrites = 0, actGetNavigations = 0, actNavigationStarts = 0, actBinding = 0;
  // (And when the latest of them was sent, by the clock, in the document that is still the page's: a page that sends
  // such a request with no act of the agent behind it is one whose later requests cannot be laid at a click's door.)
  let actScriptWrites = 0, actScriptRefused = 0, actScriptWriteAt = 0, actScriptWriteIn = null;
  // Keep only a keyed visible-form identity for write-evidence comparison.
  // Request bodies are never read into the snapshot: scripts have no visible
  // form identity and therefore remain conservative.
  const writeDigestKey = randomBytes(32);
  const actScriptRequests = new WeakSet(), actScriptAnswers = new WeakSet();
  const actStarts = [];
  const actSetOut = () => {
    actNavigationStarts += 1;
    actStarts.push(Object.freeze([actNavigationStarts, currentGeneration()]));
    if (actStarts.length > 8) actStarts.shift();
  };
  // R4 (B2): the warm route's replay counter, Automatic only: `any` counts every write to any site except preflights
  // (OPTIONS) and `foreignDocument` the document (form or navigation) requests to another site that `sequence` also
  // counts. `sequence` and `anySiteWrites` keep their meaning.
  let routeAny = 0, routeForeignDocument = 0;
  // B3 (prototype): the route's own split of `any`, stricter than REPLAYDESIGN27's: a write is the page's own only when
  // it is not the act's AND the document it is counted in has committed (a write between a new document's witnessed
  // response and its commit is the OLD document's, so the act's). Own writes are kept by document generation.
  let routeAnyAct = 0;
  const routeOwnByGeneration = new Map(), routeOwnIds = new Map();
  const routeNote = (document, request = null) => {
    const now = generationOf === null ? null : currentGeneration();
    // (attack 1) only a POST can be the page's own telemetry; DELETE, PUT, PATCH and the rest are never tolerated.
    let method = null;
    try { method = typeof request?.method === 'function' ? String(request.method()).toUpperCase() : null; } catch { method = 'UNREADABLE'; }
    // B16 (prototype, family 20): judged against the route's own input generation, which the engine's own looking never
    // moves (routeInputGeneration); every other test as before.
    if (actWrite(document, request, routeInputGeneration) || now === null || now !== navGeneration || method !== null && method !== 'POST') { routeAnyAct += 1; return; }
    routeOwnByGeneration.set(now, (routeOwnByGeneration.get(now) ?? 0) + 1);
    while (routeOwnByGeneration.size > 16) routeOwnByGeneration.delete(routeOwnByGeneration.keys().next().value);
    // B3 rule set 4 (attack 3: B, C; attack 4, finding 1). Where each own write went, by document generation: the origin,
    // path and sorted query parameter NAMES (never a value) of a
    // POST whose address could be read; null for one that cannot be named (a socket frame, an unreadable address).
    // Memory only and bounded: 33 a document (a document with more than 32 own writes is never vouched for), 16 documents.
    let id = null;
    try { if (request !== null && method === 'POST') { const url = new URL(String(request.url())); id = `${url.origin} ${url.pathname} ?${[...new Set(url.searchParams.keys())].map(encodeURIComponent).sort().join('&')}`; } } catch { id = null; }
    const ids = routeOwnIds.get(now) ?? [];
    if (ids.length < 33) ids.push(id);
    routeOwnIds.set(now, ids);
    while (routeOwnIds.size > 16) routeOwnIds.delete(routeOwnIds.keys().next().value);
  };
  // B3 (prototype; attack finding 7): the main frame's document requests, Automatic only. The route requires a replayed
  // click to be answered by ONE document request, to the committed address, that no redirect led to. A request whose
  // frame cannot be read is kept as a redirect hop (fails closed). Bounded: the last 8, by a running number.
  let routeNavCount = 0;
  const routeNavs = [];
  const routeNav = (request, bound) => {
    let url = null, hop = true;
    try {
      if (request.isNavigationRequest?.() !== true) return;
      let framed = null;
      try { framed = request.frame?.() ?? null; } catch { framed = null; }
      if (framed !== null) {
        if (framed !== bound.mainFrame?.()) return;
        url = String(request.url()); hop = request.redirectedFrom?.() != null;
      }
    } catch { url = null; hop = true; }
    routeNavCount += 1;
    routeNavs.push(Object.freeze({ n: routeNavCount, url, hop }));
    if (routeNavs.length > 8) routeNavs.shift();
  };
  let workerEvents = false, workerCovered = false, probeGeneration = 0;
  // REPLAYDESIGN27 (26 Oct 2026): writes are attributed to the agent's act by document generation. `actSequence`
  // counts the witnessed writes that started in the document generation of the most recent input the runtime
  // dispatched (and every document request, whatever its generation); the rest are the page's own — a landing's
  // load-time telemetry, a startup script — which any visitor who navigates there causes too. Without a generation
  // reader (bind's `documentGeneration`) every write is the act's and the witness is the one-counter witness it was.
  let actSequence = 0, inputGeneration = -1, generationOf = null;
  // B16 (prototype, family 20): the route's split (routeNote alone) keeps a second input generation. Every input mark
  // moves it, except one made while the engine only looks (describe, read, find, a one-page extract, waitFor, finish,
  // a route's look step: `lookInputs`, set by the owner and the warm session for that op alone). An unreadable generation
  // still fails closed. inputGeneration, which everything the recording's own witness decides reads, moves as before.
  let routeInputGeneration = -1, lookInputs = 0;
  const currentGeneration = () => {
    try { const value = generationOf(); return Number.isSafeInteger(value) ? value : null; } catch { return null; }
  };
  // The page's own writes by document generation (a bounded, recent window): the owner tells a landing's own writes
  // from an intermediate document's, which no step may be permitted on.
  const ownByGeneration = new Map();
  const noteOwn = () => {
    const now = currentGeneration();
    if (now === null) return;
    ownByGeneration.set(now, (ownByGeneration.get(now) ?? 0) + 1);
    while (ownByGeneration.size > 16) ownByGeneration.delete(ownByGeneration.keys().next().value);
  };
  // Fails closed: an unreadable generation; a request without an attached frame (a service worker's or another
  // worker's — work the input may have scheduled that finishes after the navigation); a detached frame's; and a
  // frame of ANOTHER page of this context (another tab's request is never this page's own) are the act's.
  const actWrite = (document, request = null, input = inputGeneration) => {
    if (generationOf === null || document) return true;
    if (request !== null) {
      let framed = null, owner = null;
      try { framed = request.frame?.() ?? null; } catch { framed = null; }
      if (framed === null || framed.isDetached?.() === true) return true;
      try { owner = typeof framed.page === 'function' ? framed.page() : page; } catch { owner = null; }
      if (owner !== page) return true;
    }
    const now = currentGeneration();
    return now === null || now <= input || now === replacedGeneration;
  };
  // A main-frame navigation the generation did not advance for (a document replaced without a witnessed response —
  // a javascript: navigation, a same-document URL change) leaves its generation unattributable: until the next
  // witnessed document, every write in it is the act's.
  let navGeneration = null, replacedGeneration = null;
  let releaseBinding = () => {};
  // No category map, request inspection, or snapshot field in the default lane.
  const categories = typeof captureDir === 'string' && captureDir ? new Map() : null;
  return {
    bind(nextPage, isCurrent, { serviceWorkerRequestsObservable = true, documentGeneration = null } = {}) {
      const boundGeneration = ++generation;
      actBinding = ++actBindings;
      actScriptWriteAt = 0;
      releaseBinding();
      generationOf = typeof documentGeneration === 'function' ? documentGeneration : null;
      inputGeneration = -1; replacedGeneration = null; navGeneration = generationOf === null ? null : currentGeneration();
      routeInputGeneration = -1; lookInputs = 0; // B16 (prototype)
      const listeners = new Set();
      releaseBinding = () => {
        for (const release of [...listeners]) release();
      };
      const listen = (emitter, event, listener) => {
        emitter.on(event, listener);
        const release = () => {
          listeners.delete(release);
          try { emitter.off?.(event, listener); } catch { /* Retired generations remain inert. */ }
        };
        listeners.add(release);
        return release;
      };
      page = nextPage; current = isCurrent; observable = false;
      workerEvents = serviceWorkerRequestsObservable === true;
      workerCovered = workerEvents;
      probeGeneration += 1;
      const active = () => boundGeneration === generation && current();
      try {
        const context = nextPage?.context?.();
        if (typeof page?.on !== 'function' || typeof page?.url !== 'function'
          || typeof context?.on !== 'function' || typeof current !== 'function') return;
        const seen = new WeakSet();
        const requestStarted = request => {
          try {
            if (!active() || seen.has(request)) return;
            seen.add(request);
            const method = request.method();
            if (typeof method !== 'string' || !method) throw new Error('unobservable method');
            if (categories) {
              const category = requestCategory(request, method, nextPage);
              const key = JSON.stringify(category), previous = categories.get(key);
              if (previous) previous.count = Math.min(Number.MAX_SAFE_INTEGER, previous.count + 1);
              else categories.set(key, { ...category, count: 1 });
            }
            // The runtime is the method-policy point: recorder rows contain a
            // synthetic POST, so the builder's check is defence in depth only.
            const verb = method.toUpperCase();
            if (mode === 'always') routeNav(request, nextPage);
            // (A write whose answer is still on its way is watched only until the page sets out anew. Unreadable
            // counts as setting out.)
            try { if (request.isNavigationRequest?.() === true && request.frame?.() === nextPage.mainFrame?.() && request.redirectedFrom?.() == null) actSetOut(); }
            catch { actSetOut(); }
            if (verb === 'GET' || verb === 'HEAD') {
              // (A main-frame document asked for with GET: the act went to another page and sent nothing by it.)
              try { if (verb === 'GET' && request.isNavigationRequest?.() === true && request.frame?.() === nextPage.mainFrame?.()) actGetNavigations += 1; }
              catch { /* an unreadable frame is no GET navigation: the rule then has no clean evidence */ }
              return;
            }
            if (mode === 'always') anySiteWrites += 1;
            // Document POSTs include cross-site form submissions. Conservatively
            // count a document request even when its frame has already detached.
            const document = request.resourceType?.() === 'document' || request.isNavigationRequest?.() === true;
            // (A preflight is the browser's own question, never the act's write.)
            if (document) actDocumentWrites += 1; else if (verb !== 'OPTIONS') actOtherWrites += 1;
            if (mode === 'always') {
              if (verb !== 'OPTIONS') { routeAny += 1; routeNote(document, request); }
              // Exactly the cross-site part of what `sequence` counts below.
              if (document && siteOf(request.url()) !== siteOf(nextPage.url())) routeForeignDocument += 1;
            }
            if (verb === 'OPTIONS' && siteOf(request.url()) === siteOf(nextPage.url())) return;
            if (document || siteOf(request.url()) === siteOf(nextPage.url())) {
              // (A script's own write to the page's site, as the witness below counts it; another site's is not told
              // from a counter of visits.)
              if (!document && ['fetch', 'xhr'].includes(request.resourceType?.())) { actScriptWrites += 1; actScriptWriteAt = clock(); actScriptWriteIn = currentGeneration(); actScriptRequests.add(request); }
              sequence += 1;
              if (actWrite(document, request)) actSequence += 1; else noteOwn();
            }
          } catch { if (boundGeneration === generation) observable = false; }
        };
        // REPLAYDESIGN27: the main frame's navigations against the generation (a witnessed document advances it before
        // its frame commits); one it did not advance for makes that generation unattributable. Unreadable fails closed.
        if (generationOf !== null) listen(nextPage, 'framenavigated', frame => {
          try {
            if (!active() || frame !== nextPage.mainFrame?.()) return;
            const now = currentGeneration();
            if (now !== null && now === navGeneration) replacedGeneration = now;
            navGeneration = now;
          } catch { if (boundGeneration === generation) replacedGeneration = currentGeneration(); }
        });
        listen(context, 'request', requestStarted);
        // Some drivers emit the page request first. The WeakSet avoids duplicate
        // counts without retaining a URL, payload, body, or request strongly.
        listen(nextPage, 'request', requestStarted);
        // (The answer to a script's own write: only whether the service refused it. An answer that cannot be read is
        // no refusal, and never the observer's failure.)
        const scriptAnswered = response => {
          try {
            if (!active()) return;
            const request = response.request?.();
            if (!request || !actScriptRequests.has(request) || actScriptAnswers.has(request)) return;
            actScriptAnswers.add(request);
            const status = response.status?.();
            if (status >= 400 && status < 500) actScriptRefused += 1;
          } catch { /* unreadable: no refusal */ }
        };
        listen(context, 'response', scriptAnswered);
        listen(nextPage, 'response', scriptAnswered);
        listen(nextPage, 'websocket', socket => {
          try {
            if (!active()) return;
            const sameSite = siteOf(socket.url()) === siteOf(nextPage.url());
            if (typeof socket.on !== 'function') throw new Error('unobservable socket');
            const releaseFrames = listen(socket, 'framesent', () => {
              try {
                if (!active()) return;
                actOtherWrites += 1;
                if (mode === 'always') { anySiteWrites += 1; routeAny += 1; routeNote(false); }
                if (sameSite) { sequence += 1; if (actWrite(false)) actSequence += 1; else noteOwn(); }
              }
              catch { if (boundGeneration === generation) observable = false; }
            });
            // Closed sockets must not remain strongly held by a long-lived
            // page binding. Live sockets still detach when that page retires.
            let releaseClose = () => {};
            releaseClose = listen(socket, 'close', () => { releaseFrames(); releaseClose(); });
          } catch { if (boundGeneration === generation) observable = false; }
        });
        listen(context, 'close', () => { if (boundGeneration === generation) observable = false; });
        observable = true;
      } catch { observable = false; }
    },
    // An input the runtime dispatched into the current document (the recipe act capture's hook, activateWidget's
    // device click): every write that starts in this document from now on is the act's. An unreadable generation
    // fails closed — every later write is the act's.
    markInput() {
      if (generationOf === null) return;
      const now = currentGeneration();
      inputGeneration = now === null ? Number.MAX_SAFE_INTEGER : now;
      if (lookInputs === 0 || now === null) routeInputGeneration = inputGeneration; // B16 (prototype)
    },
    // B16 (prototype): the engine's own looking begins (true) or ends (false); nested scopes count.
    lookInputs(on) { lookInputs = on === true ? lookInputs + 1 : Math.max(0, lookInputs - 1); },
    async refresh(probeCoverage, { seal = false } = {}) {
      // Only finish needs to drain renderer-sent events when the driver already
      // covers workers. A failed seal probe must not certify a stale snapshot.
      if (workerEvents && !seal) {
        // A failed seal invalidates that finish's snapshot only. The next
        // ordinary refresh still has driver coverage without another probe;
        // request-observer failures remain in the separate observable flag.
        workerCovered = true;
        return;
      }
      const boundGeneration = generation, probe = ++probeGeneration;
      workerCovered = false;
      try {
        const covered = await probeCoverage(workerEvents);
        if (boundGeneration === generation && probe === probeGeneration) workerCovered = covered === true;
      } catch { /* unreadable or timed out: keep this snapshot unobservable */ }
    },
    digestForm(canonical) {
      if (typeof canonical !== 'string' || canonical.length === 0 || canonical.length > 32_768) return null;
      return createHmac('sha256', writeDigestKey).update(canonical).digest('hex');
    },
    snapshot() {
      const diagnostic = categories ? { requestCategories: [...categories.values()].map(category => ({ ...category })) } : null;
      const attributed = generationOf === null ? null : { actSequence, ownByGeneration: Object.fromEntries(ownByGeneration) };
      let covered = false;
      try { covered = observable && workerCovered && current() && page?.isClosed?.() !== true; } catch { /* coverage lost */ }
      const result = { observable: covered, sequence, ...attributed, ...diagnostic };
      // Non-enumerable: nothing that spreads or serializes the snapshot changes. `listening` is the observer alone;
      // `observable` above also needs the workers' requests covered; `workers` says whether the driver reports them
      // by itself (then `observable` is always current) or it stands only as of the last look (refresh). `binding`
      // numbers the page it listens to (no two alike in one process): the page's own numbers (its documents) mean
      // nothing across a change of page.
      let listening = false;
      try { listening = observable && current() && page?.isClosed?.() !== true; } catch { /* lost */ }
      const actWitness = { listening, workers: workerEvents, binding: actBinding, documentWrites: actDocumentWrites, otherWrites: actOtherWrites, getNavigations: actGetNavigations, navigationStarts: actNavigationStarts, starts: Object.freeze([...actStarts]),
        scriptWrites: actScriptWrites, scriptRefused: actScriptRefused, scriptWriteAt: actScriptWriteIn === currentGeneration() ? actScriptWriteAt : 0 };
      Object.defineProperty(result, 'actWrites', { value: Object.freeze(actWitness) });
      // The private witness is read explicitly by the automatic recorder. A
      // public spread or JSON serialization retains the explicit replay ABI.
      if (mode === 'always') {
        Object.defineProperty(result, 'anySiteWrites', { value: anySiteWrites });
        // Read explicitly by the owner for the warm route, like anySiteWrites (non-enumerable: the snapshot's ABI is unchanged).
        const routeWrites = { any: routeAny, foreignDocument: routeForeignDocument, anyAct: routeAnyAct, ownByGeneration: Object.freeze(Object.fromEntries(routeOwnByGeneration)),
          ownIds: Object.freeze(Object.fromEntries([...routeOwnIds].map(([at, ids]) => [at, Object.freeze(ids.slice())]))),
          navCount: routeNavCount, navs: Object.freeze(routeNavs.slice()) };
        // B16 (prototype): the switch for `lookInputs`, non-enumerable (no spread or serialization carries it).
        Object.defineProperty(routeWrites, 'look', { value: on => { lookInputs = on === true ? lookInputs + 1 : Math.max(0, lookInputs - 1); } });
        Object.defineProperty(result, 'routeWrites', { value: Object.freeze(routeWrites) });
      }
      return result;
    },
  };
}
