import { currentFinalFinishRun } from './final-finish-run.mjs';
// AGENTEFFORT36 BEGIN
import { agentEffortFacts } from './pure/gearbox.mjs';
// AGENTEFFORT36 END
import { reasoningPassback } from './apc-agent-reasoning-compat.mjs';
// UF24 (APC Ultra Fast Mode, 24 Oct 2026): the fast chooser's model, named by the host — nothing bundled, off unless
// configured. RESOLVER18's provider (src/resolver-provider.mjs at ceb1a47f9^), revived for `apc drive`, plus TypeSafe.
// Three kinds of route:
// - chat (the default): an OpenAI-compatible POST {url}/chat/completions — e.g. the xAI pool at http://127.0.0.1:8645/v1
//   (grok-4.20-0309-non-reasoning; its reply carries usage.cost_in_usd_ticks), any such service;
// - ollama: Ollama's own POST {url}/api/chat with think:false (its OpenAI-compatible endpoint spends the budget on
//   thinking and answers empty);
// - typesafe: TypeSafe's System One, POST {url} (the endpoint the host names) with typed Choice questions, each
//   answered with a choice, probabilities and a confidence. It writes no text: a chat route does.
// Configured by the host (fastConfig): APC_FAST_API (chat | ollama | typesafe), APC_FAST_URL, APC_FAST_MODEL,
// APC_FAST_KEY_FILE; the text writer APC_FAST_WRITER_URL / _MODEL / _KEY_FILE / _API (default: the chooser itself when it
// is a chat route); APC_FAST_MIN_CONFIDENCE (0.5), APC_FAST_ACTION_CONFIDENCE (0.5) and APC_FAST_DONE_CONFIDENCE (0.9): a TypeSafe whole-action choice's bar,
// APC_FAST_MAX_STEPS (14), APC_FAST_TIMEOUT_MS (8000), APC_FAST_FIRST_TIMEOUT_MS (30000, at most 120000).
// APC_DRIVE_MODE (fast | ultrafast) explicitly selects the drive mode independently of the chooser's route.
// GEARS36 (one key): on an openrouter.ai or api.x.ai chooser the compact hand-back writer is derived on the same key —
// APC_FAST_HANDBACK_MODEL (or engine.fast.handbackModel) names its model, default DEFAULT_COMPACT_MODEL / XAI_COMPACT_MODEL; an explicit
// APC_FAST_WRITER_* always wins. APC_FAST_ROUTE (chooser) and APC_FAST_WRITER_ROUTE (explicit writer) declare a route kind
// (openrouter | xai | other) for a proxied base, else the host decides. APC_AGENT_MODE (on | off) / APC_AGENT_MODE_MODEL are read and
// used by the in-engine agent. Status facts: fastStatus / gearFacts / fastProbe (closed tokens; model names via recordedModel).
// A key is read once from its file; it is never logged, returned or put in argv. One request per question, a hard
// bound: a slow or failing route hands the step to the agent. A derived compact route can retry an unavailable model once on
// its route default. A route's first exchange has the longer bound
// (a cold start), and a drive opens it with a warm-up question that carries nothing of the task (FASTWARM29). One
// exception, outside this file: a Standard start under stepper-gears on an UNDECLARED task opens the chooser's route with
// the task-shape question (the task and the start address) in place of that warm-up (src/apc-breakdown-standard.mjs).
import { readFileSync } from 'node:fs';
import { readFastSettings, readAgentModeSettings } from './apc-settings.mjs';
import { OPENROUTER_KEY_PREFIX, OPENROUTER_SYSTEM_ONE_URL, modelIdOf } from './pure/apc-settings-schema.mjs';
export { OPENROUTER_KEY_PREFIX, OPENROUTER_SYSTEM_ONE_URL };
import { restoreDriveSystemTrust } from './apc-drive-process.mjs';
// Core's ruling: ONE recordedModel in the engine (MIDDLEGEAR36 1b's closed form) and ONE definition of the two compact defaults, both in
// apc-capability-profile.mjs; the provider imports and re-exports them (the profile never imports the provider: cycle + the drive's closure).
import { recordedModel as profileRecordedModel, DEFAULT_COMPACT_MODEL, XAI_COMPACT_MODEL, declaredModelValue } from './apc-capability-profile.mjs';
export { DEFAULT_COMPACT_MODEL, XAI_COMPACT_MODEL };
export { recordedModel } from './apc-capability-profile.mjs';
import { setRouteProvenance, routeProvenanceOf } from './pure/route-provenance.mjs';
export { inheritRoute, sameRoute } from './pure/route-provenance.mjs';

export const OPENROUTER_HOST = 'openrouter.ai';
export const TYPESAFE_HOST = 'api.typesafe.ai';
export const OPENROUTER_CHAT_URL = 'https://openrouter.ai/api/v1';
const XAI_HOST = 'api.x.ai';
export const WARM_PROMPT = 'Reply with the single word ready.';
export const DEFAULT_AGENT_MODEL = Object.freeze({ openrouter: 'x-ai/grok-4.6', xai: 'grok-4.6' });
// HANDBACKTIER36 D2: the fast hand-back model per route kind and declared agent family. Closed; xAI only in v1 (the id
// AUTONR1105 measured). No entry means the tier runs as inherit (tierReason no_fast_model).
export const FAST_AGENT_MODEL = Object.freeze({ xai: Object.freeze({ grok: 'grok-4.20-0309-non-reasoning' }) });
// ROUTEFAST36 F1: the fast hand-back per route kind with its request shape. OpenRouter has no separate non-reasoning Grok id:
// x-ai/grok-4.20 does not reason by default and ANY explicit effort turns reasoning on (benchmark probe, 10 Nov), so its stage
// sends reasoning {enabled:false} and never an effort. FAST_AGENT_MODEL above keeps v3's meaning (plain ids, no shape).
const FAST_AGENT_ROUTES = Object.freeze({
  xai: Object.freeze({ grok: Object.freeze({ model: FAST_AGENT_MODEL.xai.grok }) }),
  openrouter: Object.freeze({ grok: Object.freeze({ model: 'x-ai/grok-4.20', reasoning: 'off' }) }),
});
const AGENT_EFFORTS = new Set(['low', 'medium', 'high', 'xhigh']);
// These exact xAI IDs accept low/high reasoning_effort. Do not infer support
// from a model family or add the field to the default without route evidence.
const XAI_AGENT_EFFORT_MODELS = new Set(['grok-3-mini', 'grok-3-mini-fast']);
// Explicitly selected documented syntax only; suffixes/aliases are not inferred.
// https://docs.x.ai/developers/model-capabilities/text/reasoning
const XAI_DOCUMENTED_AGENT_EFFORTS = new Map([
  ['grok-4.5', ['low', 'medium', 'high']],
  ['grok-4.6', ['low', 'medium', 'high', 'xhigh']],
  ['grok-4.7', ['low', 'medium', 'high', 'xhigh']],
]);

// Describes request syntax already used below, not provider-served reasoning.
export function agentEffortLevels(routeKind, model, { documentedXai = false } = {}) {
  if (routeKind === 'xai' && documentedXai === true && XAI_DOCUMENTED_AGENT_EFFORTS.has(model))
    return [...XAI_DOCUMENTED_AGENT_EFFORTS.get(model)];
  return routeKind === 'openrouter' ? ['low', 'medium', 'high', 'xhigh']
    : routeKind === 'xai' && XAI_AGENT_EFFORT_MODELS.has(model) ? ['low', 'high'] : [];
}

export function selectAgentModel({ settingsModel, declaredModel, routeKind } = {}) {
  return modelIdOf(settingsModel) ?? modelIdOf(declaredModel) ?? DEFAULT_AGENT_MODEL[routeKind] ?? null;
}

// CALLRETRY36: a transient provider failure (408, 429, 5xx, a thrown fetch our own wall did not abort) is retried after 250 ms,
// 1 s, 3 s and 8 s, at most 13 s of waiting in all, or after a whole-second Retry-After that fits. A closed refusal code from a hop
// we own is final whatever its status (the adapter relay's {"error":{"code"}} body, engine/provider-relay.mjs r3c-r6), so it is
// never retried; only the first 2 KB of a failed body are read to find one. Nothing changes on a call that succeeds.
const RETRY_WAITS_MS = Object.freeze([250, 1000, 3000, 8000]);
const RETRY_WAIT_CAP_MS = 13_000;
const RETRY_BODY_BYTES = 2048;
const CLOSED_REFUSALS = new Set(['relay_call_cap', 'accounting_failed', 'invalid_model', 'budget_exhausted', 'cancelled',
  'upstream_http_4xx', 'upstream_http_3xx', 'bad_request', 'too_large', 'forbidden',
  // Until adapter r7 passes upstream 4xx through under its own code: behind r6 this code also carries a provider 401/402.
  'provider_request_failed']);
const transientStatus = status => status === 408 || status === 429 || status >= 500 && status <= 599;
const retryAfterMs = value => typeof value === 'string' && /^\d+$/u.test(value.trim()) ? Number(value.trim()) * 1000 : null;
async function headText(reply, limit) {
  const reader = typeof reply.body?.getReader === 'function' ? reply.body.getReader() : null;
  if (!reader) { const text = await reply.text(); return typeof text === 'string' ? text.slice(0, limit) : ''; }
  const bytes = new Uint8Array(limit);
  let size = 0;
  try {
    while (size < limit) {
      const { done, value } = await reader.read();
      if (done || !(value instanceof Uint8Array)) break;
      const take = value.subarray(0, limit - size); bytes.set(take, size); size += take.length;
    }
  } finally { try { Promise.resolve(reader.cancel()).catch(() => {}); } catch { /* the remainder is never read */ } }
  return new TextDecoder().decode(bytes.subarray(0, size));
}
function closedRefusal(text) {
  try { const code = JSON.parse(text)?.error?.code; return typeof code === 'string' && CLOSED_REFUSALS.has(code); } catch { return false; }
}
// SLOWCALL36: a call attempt with no complete reply after hedgeMs sends ONE second, byte-identical request; the first SUCCESSFUL
// complete reply (an ok status whose body was read: a relay can send its headers at once and hold the body) wins and the other
// is aborted; a failure (a non-ok status such as a 429 drawn by the extra request, a thrown fetch, an unreadable body) waits for
// the other request, and when both fail the later one stands. hedgeMs = max(4 s, 5 x the median of this route object's NORMAL
// successful attempts' own times: attempts that sent no second request) once it has 2 of them. Before that only a LOW-effort
// call (effort 'low', or a reasoning-off route) gets a second request, after a fixed 4 s, once a route object: a model asked to
// think may take long, and a duplicate would only cost money. A second blind one is allowed only on evidence that the model is
// normally fast: the first blind pair was won by its second request in under 4 s of that request's own time. At most one a
// call attempt and 6 a route object; none when less than the delay of the wall remains; none during a retry's wait. Only the
// timer's firing creates the second request: a call answered before it keeps its awaits, request bytes and result bytes.
const HEDGE_FLOOR_MS = 4000, HEDGE_FACTOR = 5, HEDGE_AFTER_CALLS = 2, HEDGE_CAP = 6;
const HEDGE_BLIND_MS = 4000, HEDGE_BLIND_CAP = 1, HEDGE_BLIND_FAST_CAP = 2;
function hedgeAfterMs(calls) {
  if (calls.length < HEDGE_AFTER_CALLS) return null;
  const sorted = [...calls].sort((a, b) => a - b), mid = sorted.length >> 1;
  const median = sorted.length % 2 ? sorted[mid] : (sorted[mid - 1] + sorted[mid]) / 2;
  return Math.max(HEDGE_FLOOR_MS, HEDGE_FACTOR * median);
}
const unsettled = () => new Promise(() => {});   // a request that lost: its result never reaches the race

// A separate frozen route, with no changes to chooser/writer contracts. All
// transport errors are closed; the remote model name is never receipt metadata.
export function createAgentRoute({ key, url, model, routeKind, fetchImpl = globalThis.fetch,
  clock = () => Date.now(), sleep = ms => new Promise(resolve => setTimeout(resolve, ms)), reasoning,
  setTimer = (fn, ms) => setTimeout(fn, ms), clearTimer = id => clearTimeout(id) } = {}) {
  // ROUTEFAST36 F2: a reasoning-off route on OpenRouter sends reasoning {enabled:false} and never an effort; elsewhere ignored.
  const reasoningOff = reasoning === 'off' && routeKind === 'openrouter';
  if (!DEFAULT_AGENT_MODEL[routeKind] || !httpUrl(url) || !modelIdOf(model)
    || !((typeof key === 'string' && key.trim()) || (key == null && loopbackUrl(url))) || typeof fetchImpl !== 'function')
    return Object.freeze({ error: 'agent_config' });
  const endpoint = `${url.trim().replace(/\/+$/u, '')}/chat/completions`;
  const headers = { 'content-type': 'application/json', ...(key ? { authorization: `Bearer ${key}` } : {}) };
  const state = { servedModel: model, fallback: null };
  // SLOWCALL36: normal attempt times; second requests; blind ones; whether a blind pair showed the model is normally fast.
  const slow = { calls: [], hedges: 0, blind: 0, fast: false };
  const blindCap = () => slow.fast ? HEDGE_BLIND_FAST_CAP : HEDGE_BLIND_CAP;
  async function chat(messages, { tools, effort = 'default', wallMs = 1_200_000,
    documentedXai = false, reasoningEcho = 'off' } = {}) {
    const started = clock(), elapsed = () => Math.max(0, clock() - started);
    const remaining = () => Math.max(0, wallMs - elapsed());
    let retries = 0, waited = 0, fellBack = false, fault, hedges = 0;
    const fail = error => ({ error, ms: elapsed(), ...(fault ? { fault } : {}), ...(retries ? { retries } : {}), ...(hedges ? { hedges } : {}) });
    if (!Array.isArray(messages) || !Array.isArray(tools)) return fail('agent_chat_error');
    if (!Number.isFinite(wallMs) || wallMs <= 0) return fail('agent_wall');
    for (;;) {
      if (remaining() <= 0) return fail('agent_wall');
      const body = { model: state.servedModel, messages, tools, tool_choice: 'auto', max_tokens: 8000 };
      if (reasoningOff && body.model === model) body.reasoning = { enabled: false };   // not on a model-unavailable fallback
      else if (AGENT_EFFORTS.has(effort)) {
        if (routeKind === 'openrouter') body.reasoning = { effort };
        else if (agentEffortLevels(routeKind, body.model, { documentedXai }).includes(effort)) body.reasoning_effort = effort;
      }
      // Race includes body decoding: even a transport ignoring abort cannot hold
      // the caller past its remaining wall. No next retry starts after expiry.
      const controller = new AbortController();
      let timer, outer, hedgeTimer, hedge = null, payload;
      const first = { controller, done: false };
      // SLOWCALL36: the attempt's start is the wall's one clock read (as remaining() computed it), not an extra read.
      const sent = clock(), left = Math.max(0, wallMs - Math.max(0, sent - started));
      const timeout = new Promise(resolve => { outer = resolve; timer = setTimeout(() => {
        controller.abort(); hedge?.second.controller.abort(); resolve({ error: 'agent_wall' });
      }, Math.max(1, Math.ceil(left))); });
      // SLOWCALL36: every result of a request passes this one synchronous gate. With no second request it returns the result
      // itself. With two, the first SUCCESSFUL complete reply (an ok status with its body read) wins and aborts the other; any
      // other result (a non-ok status, a thrown fetch, an unreadable body) waits for the other request; when both fail the later
      // one stands; a loser's result never reaches the race.
      const settle = (own, result) => {
        if (hedge === null) { first.done = true; return result; }
        if (hedge.won !== null) return hedge.won === own ? result : unsettled();
        if (result.answer !== undefined) {
          hedge.won = own; (own === first ? hedge.second : first).controller.abort();
          // The route's first blind pair, won by its second request in under 4 s of that request's own time: normally fast.
          if (own === hedge.second && hedge.at !== undefined && clock() - hedge.at < HEDGE_BLIND_MS) slow.fast = true;
          return result;
        }
        if (hedge.failed === null) { hedge.failed = own; return unsettled(); }
        return result;
      };
      const exchange = async own => {
        try {
          await restoreDriveSystemTrust();
          if (own.controller.signal.aborted) return settle(own, { error: 'agent_wall' });
          let reply;
          try {
            const finalRun = currentFinalFinishRun();
            if (finalRun?.engaged()) {
              payload ??= JSON.stringify(body);
              if (!finalRun.admitModel({ optional: own !== first })) return settle(own, { error: 'agent_wall' });
              reply = await fetchImpl(endpoint, { method: 'POST', headers, body: payload,
                signal: AbortSignal.any([own.controller.signal, finalRun.signal]) });
            } else reply = await fetchImpl(endpoint, { method: 'POST', headers, body: payload ??= JSON.stringify(body), signal: own.controller.signal });
          }
          catch { return settle(own, { error: own.controller.signal.aborted ? 'agent_wall' : 'agent_chat_error', thrown: true, fault: 'transport' }); }
          if (!reply.ok) {
            let bodyText = '', closed = false, retryAfter = null;
            if ([400, 402, 404].includes(reply.status)) {
              try { bodyText = await reply.text(); } catch { /* closed HTTP failure below */ }
            } else if (transientStatus(reply.status)) {
              try { retryAfter = reply.headers?.get?.('retry-after') ?? null; } catch { /* no Retry-After */ }
              try { closed = closedRefusal(await headText(reply, RETRY_BODY_BYTES)); } catch { /* no closed code */ }
            }
            return settle(own, { status: reply.status, bodyText, closed, retryAfter, fault: 'http' });
          }
          try { return settle(own, { answer: await reply.json() }); }
          catch { return settle(own, own.controller.signal.aborted ? { error: 'agent_wall' }
            : { error: 'agent_chat_error', retryBody: true, fault: 'body_json' }); }
        } catch { return settle(own, { error: own.controller.signal.aborted ? 'agent_wall' : 'agent_chat_error', fault: 'transport' }); }
      };
      // SLOWCALL36: only this timer's firing creates the second request; its result reaches the race through `outer`. With 2
      // normal attempts the route's own rule; before that, a low-effort call's blind 4 s: once a route object, twice with the
      // first blind pair's evidence. The clock reads for that evidence are on the hedge path only.
      const blind = slow.calls.length < HEDGE_AFTER_CALLS;
      const hedgeMs = slow.hedges >= HEDGE_CAP ? null : !blind ? hedgeAfterMs(slow.calls)
        : (effort === 'low' || reasoningOff) && slow.blind < blindCap() ? HEDGE_BLIND_MS : null;
      if (hedgeMs !== null) hedgeTimer = setTimer(() => {
        hedgeTimer = undefined;
        if (first.done || hedge !== null || slow.hedges >= HEDGE_CAP || (blind && slow.blind >= blindCap())
          || remaining() < hedgeMs) return;
        const finalRun = currentFinalFinishRun();
        if (finalRun?.engaged() && (finalRun.remaining() <= 0 || finalRun.snapshot().modelInvocations >= 3)) return;
        slow.hedges++; hedges++; if (blind) slow.blind++;
        hedge = { second: { controller: new AbortController() }, won: null, failed: null,
          ...(blind && slow.blind === 1 ? { at: clock() } : {}) };
        exchange(hedge.second).then(outer);
      }, hedgeMs);
      let response;
      try { response = await Promise.race([exchange(first), timeout]); }
      finally { clearTimeout(timer); if (hedgeTimer !== undefined) clearTimer(hedgeTimer); }
      fault = response.fault;
      if (remaining() <= 0 || response.error === 'agent_wall') return fail('agent_wall');
      const choice = Array.isArray(response.answer?.choices) ? response.answer.choices[0] : null;
      const message = choice?.message;
      if (!response.error && !response.status) {
        // BODYRETRY36: an unusable successful HTTP body shares the call's retry budget.
        // Classify only failures; a usable reply keeps the original awaits and result bytes.
        const shape = message && ((message.content !== null && message.content !== undefined && typeof message.content !== 'string')
          || (message.tool_calls !== undefined && !Array.isArray(message.tool_calls)));
        if (!message || shape || (message.content === undefined && message.tool_calls === undefined)) {
          const error = response.answer?.error;
          const hasError = error !== null && typeof error === 'object' && !Array.isArray(error);
          const code = error?.code, numeric = typeof code === 'number' ? code : typeof code === 'string' && /^\d+$/u.test(code) ? Number(code) : null;
          fault = hasError ? 'body_error' : shape ? 'body_shape' : 'body_empty';
          response = { error: 'agent_chat_error', retryBody: true,
            closed: typeof code === 'string' && CLOSED_REFUSALS.has(code)
              || numeric >= 400 && numeric <= 499 && numeric !== 408 && numeric !== 429
              || choice?.finish_reason === 'content_filter' };
        }
      }
      if ((response.thrown === true || response.retryBody === true || transientStatus(response.status)) && response.closed !== true && retries < RETRY_WAITS_MS.length) {
        const delay = retryAfterMs(response.retryAfter) ?? RETRY_WAITS_MS[retries];
        if (waited + delay <= RETRY_WAIT_CAP_MS) {
          if (remaining() <= delay) return fail('agent_wall');
          retries++; waited += delay;
          try { await sleep(delay); } catch { return fail('agent_chat_error'); }
          continue;
        }
      }
      if (modelUnavailable(`http ${response.status}`, response.bodyText, body.model)) {
        if (body.model !== DEFAULT_AGENT_MODEL[routeKind] && state.fallback === null) {
          state.servedModel = DEFAULT_AGENT_MODEL[routeKind]; state.fallback = 'route_default'; fellBack = true;
          continue;
        }
        return fail('agent_model_unavailable');
      }
      if (response.error || response.status) return fail(fellBack ? 'agent_model_unavailable' : 'agent_chat_error');
      const usage = response.answer?.usage;
      let passback = {};
      if (reasoningEcho === 'preserve' && message.tool_calls?.length) {
        try { passback = reasoningPassback(message); }
        catch (error) { return fail(error?.code === 'agent_reasoning_overflow' ? 'agent_reasoning_overflow' : 'agent_chat_error'); }
      }
      const out = { message: { role: 'assistant', content: message.content ?? '', ...(message.tool_calls ? { tool_calls: message.tool_calls } : {}), ...passback },
        usage: { promptTokens: count(usage?.prompt_tokens), completionTokens: count(usage?.completion_tokens),
          reasoningTokens: count(usage?.completion_tokens_details?.reasoning_tokens), cachedTokens: count(usage?.prompt_tokens_details?.cached_tokens) },
        served: recordedModel(body.model), ms: elapsed(), effortSent: body.reasoning?.effort ?? body.reasoning_effort ?? 'default',
        ...(retries ? { retries } : {}), ...(hedges ? { hedges } : {}) };
      // SLOWCALL36: a normal successful attempt's own time; an attempt that sent a second request never feeds the median.
      if (hedge === null) slow.calls.push(Math.max(0, out.ms - Math.max(0, sent - started)));
      // H3 (22 Nov 2026, review finding 4): the provider's own terminal facts, passed through on the message as one
      // non-enumerable symbol property, so no request, retry, wire byte or JSON form of the reply changes: the stop reason exactly
      // as the provider gave it (`finish_reason`), and whether a structured refusal was present (no text of it). Absent: none given.
      const terminal = { ...(typeof choice?.finish_reason === 'string' ? { stop: choice.finish_reason } : {}),
        ...(message.refusal !== undefined && message.refusal !== null && message.refusal !== '' ? { refusal: true } : {}) };
      if (Object.keys(terminal).length > 0) Object.defineProperty(out.message, Symbol.for('apc.agent.terminal'), { value: Object.freeze(terminal) });
      return out;
    }
  }
const boundedChat = (...args) => {
    const finalRun = currentFinalFinishRun();
    return finalRun?.engaged() ? finalRun.wait(() => chat(...args)) : chat(...args);
  };
  const route = Object.freeze({ kind: 'agent', model, routeKind, chat: boundedChat });
  setRouteProvenance(route, { routeKind, state });
  return route;
}

function host(url) {
  try { return new URL(url.trim()).host.toLowerCase(); } catch { return null; }
}
const hostKind = value => value === OPENROUTER_HOST ? 'openrouter' : value === TYPESAFE_HOST ? 'typesafe' : value === XAI_HOST ? 'xai' : 'other';
// Core's ruling (6 Nov ~4:45 PM): ONE route-kind source. A route's kind is DECLARED by the host (APC_FAST_ROUTE for the chooser,
// APC_FAST_WRITER_ROUTE for an explicit writer — a proxied OpenRouter base declares 'openrouter') or else derived from its host as before.
// The closed set is the chat kinds; the TypeSafe protocol keeps its own 'typesafe' host token.
const ROUTE_KINDS = Object.freeze(['openrouter', 'xai', 'other']);
const declaredKind = value => (typeof value === 'string' && value.trim() ? (ROUTE_KINDS.includes(value.trim()) ? value.trim() : 'invalid') : null);
const kindOf = (declared, url) => declared ?? hostKind(host(url));
export const routeKindOf = route => routeProvenanceOf(route)?.routeKind ?? hostKind(routeProvenanceOf(route)?.host);
const keyPrefix = key => key?.startsWith(OPENROUTER_KEY_PREFIX) ? 'openrouter' : 'unknown';
// No route/config public keys change. GEARS36's runtime facts (the key's prefix token, the fallback state) ride on MIDDLEGEAR36's
// ONE private provenance record per route (src/pure/route-provenance.mjs), so inheritRoute() carries them to a wrapper; configFacts
// holds per-config facts (compactWriter, writerSource, env) keyed by the fastConfig result. Closed tokens and model names only.
const configFacts = new WeakMap();
// Credentials and URL stay private; chooser/writer public shapes remain unchanged.
const agentSources = new WeakMap();

const TIMEOUT_MS = 8_000;
// FASTWARM29 (29 Oct 2026): a remote chooser that sat idle can need a cold start. TypeSafe answered a first call after
// idle in about 17 s and every later one in 0.1–0.2 s, so the 8 s bound handed every cold first step to the agent (fast)
// or stopped the run (ultrafast). Until a route has had one exchange, its bound is FIRST_TIMEOUT_MS.
const FIRST_TIMEOUT_MS = 30_000;
const FIRST_TIMEOUT_CAP_MS = 120_000;
// The warm-up: one fixed question with nothing of the task, the page or the person in it; it only wakes the route.
const WARM_STATE = Object.freeze({ task: 'warm-up', step: 'ready' });
const WARM_QUESTIONS = Object.freeze({ ready: Object.freeze({ type: 'choice', criteria: Object.freeze({ yes: 'ready', no: 'not ready' }) }) });
const KEEP_ALIVE = '30m';
const CHAT_APIS = new Set(['chat', 'openai', 'ollama']);

function readKey(keyFile) {
  if (typeof keyFile !== 'string' || !keyFile.trim()) return { key: null };
  try {
    const key = readFileSync(keyFile.trim(), 'utf8').trim();
    return key ? { key } : { error: 'key file is empty' };
  } catch { return { error: 'key file cannot be read' }; }
}

const count = value => (Number.isSafeInteger(value) && value >= 0 ? value : 0);
const httpUrl = value => typeof value === 'string' && /^https?:\/\/\S+$/u.test(value.trim());
// GEAR 3: a keyless agent route is allowed ONLY on a loopback host — a local proxy that holds the key (the benchmark's forwarders,
// a host's own key-holding proxy). A remote host always needs a key.
const loopbackUrl = value => { try { return ['127.0.0.1', 'localhost', '::1', '[::1]'].includes(new URL(String(value).trim()).hostname); } catch { return false; } };

const modelId = modelIdOf;
// Facts name a model through the profile's recordedModel; null stays null ("no writer"), Core-approved guard.
const recordedModel = value => (value === null || value === undefined ? null : profileRecordedModel(value));

// (Sol r8) the error must name the WHOLE configured id: 'vendor/model-vision' never names 'vendor/model'.
const escapeRx = text => text.replace(/[.*+?^${}()|[\]\\/]/gu, '\\$&');
// (a sentence's closing period is not part of the id: '.' ends it unless another id character follows)
// (Sol r9) the id ends at the end of the text or at a non-id character; ONE closing period is allowed only when the text ends or a non-id
// character follows it (`vendor/model..vision` and `vendor/model.v2` are other ids).
const namesModel = (text, model) => new RegExp(`(?<![A-Za-z0-9._:~/-])${escapeRx(model)}(?=$|[^A-Za-z0-9._:~/-]|\\.(?:$|[^A-Za-z0-9._:~/-]))`, 'u').test(text);
function modelUnavailable(failure, bodyText, model) {
  if (typeof bodyText !== 'string') return false;
  if (failure === 'http 402' || failure === 'http 404') return namesModel(bodyText, model);
  if (failure !== 'http 400') return false;
  let message = bodyText;
  try { message = JSON.parse(bodyText)?.error?.message; } catch { /* Non-JSON errors use their text. */ }
  return typeof message === 'string' && namesModel(message, model)
    && /not a valid model|no endpoints? found|does not exist|is not available|model not found|unknown model/i.test(message);
}

function post(options) {
  const finalRun = currentFinalFinishRun();
  return finalRun?.engaged() ? finalRun.wait(() => postExchange(options)) : postExchange(options);
}
async function postExchange({ fetchImpl, endpoint, headers, body, timeoutMs, clock, fallbackBody = false }) {
  const startedAt = clock();
  const elapsed = () => Math.max(0, clock() - startedAt);
  const bound = AbortSignal.timeout(timeoutMs);
  let reply;
  try {
    await restoreDriveSystemTrust();
    const finalRun = currentFinalFinishRun();
    if (finalRun?.engaged()) {
      const payload = JSON.stringify(body);
      if (!finalRun.admitModel()) return { error: 'final_finish_stopped', expired: true, ms: elapsed() };
      reply = await fetchImpl(endpoint, { method: 'POST', headers, body: payload,
        signal: AbortSignal.any([bound, finalRun.signal]) });
    } else reply = await fetchImpl(endpoint, { method: 'POST', headers, body: JSON.stringify(body), signal: bound });
  } catch (error) {
    return { error: error?.name === 'TimeoutError' || bound.aborted ? 'timeout' : 'network', ms: elapsed(), expired: bound.aborted };
  }
  try {
    if (!reply.ok) {
      // Preserve the scheduling of every old path: only a possible compact-route fallback reads text.
      if (fallbackBody && [400, 402, 404].includes(reply.status)) {
        let bodyText = '';
        try { bodyText = await reply.text(); } catch { /* the HTTP error still wins */ }
        return { error: `http ${reply.status}`, ms: elapsed(), bodyText };
      }
      return { error: `http ${reply.status}`, ms: elapsed() };
    }
    return { answer: await reply.json(), ms: elapsed() };
  } catch (error) {
    return { error: error?.name === 'TimeoutError' || bound.aborted ? 'timeout' : 'bad_reply', ms: elapsed(), expired: bound.aborted };
  }
}

// createChatRoute → {kind: 'chat', api, model, ask(prompt, {maxTokens})} or {error}. ask answers {text, ms,
// promptTokens, completionTokens, costTicks?} or {error, ms}. Engine-built compact routes also answer with served.
export function createChatRoute({ url, model, keyFile = null, api = 'chat', fetchImpl = globalThis.fetch,
  timeoutMs = TIMEOUT_MS, firstTimeoutMs = FIRST_TIMEOUT_MS, clock = () => Date.now() } = {}) {
  const checked = checkChatRoute({ url, model, keyFile, api, fetchImpl });
  return checked.error ? checked : chatRoute({ ...checked, url, model, keyFile, fetchImpl, timeoutMs, firstTimeoutMs, clock });
}
// HANDSHAKE35 fix-r6: a chat route's checks, in their own order, ending in its one key-file read → {kind, key} | {error}.
// fastPlan runs the same function, so availability and the constructor cannot answer differently.
function checkChatRoute({ url, model, keyFile = null, api = 'chat', fetchImpl = globalThis.fetch, checkedKey }) {
  const kind = typeof api === 'string' && api.trim() ? api.trim().toLowerCase() : 'chat';
  if (!httpUrl(url) || typeof model !== 'string' || !model.trim()) return { error: 'a chat route needs a URL and a model' };
  if (!CHAT_APIS.has(kind)) return { error: `unknown chat api ${kind}` };
  if (typeof fetchImpl !== 'function') return { error: 'no fetch' };
  const { key, error } = checkedKey ?? readKey(keyFile);
  return error ? { error } : { kind, key };
}
// GEARVERDICT0105 G2 (second review, finding 3): the provider's own terminal facts on a successful chat reply, passed through
// as ONE non-enumerable symbol property of the reply object, in the form and under the name the agent route uses
// (Symbol.for('apc.agent.terminal'): { stop: the stop reason exactly as the provider gave it (chat completions `finish_reason`,
// Ollama `done_reason`), refusal: true when a structured refusal was present, no text of it }). Absent: none given. No request,
// retry, effort, routing, error path or JSON form of the reply changes.
function terminated(out, stop, refusal) {
  const terminal = { ...(typeof stop === 'string' ? { stop } : {}),
    ...(refusal !== undefined && refusal !== null && refusal !== '' ? { refusal: true } : {}) };
  if (Object.keys(terminal).length > 0) Object.defineProperty(out, Symbol.for('apc.agent.terminal'), { value: Object.freeze(terminal) });
  return out;
}
function chatRoute({ url, model, kind, key, keyFile = null, routeDefault = null, routeKind = null, fetchImpl = globalThis.fetch, timeoutMs = TIMEOUT_MS, firstTimeoutMs = FIRST_TIMEOUT_MS,
  clock = () => Date.now() }) {
  const base = url.trim().replace(/\/+$/u, '');
  const name = model.trim();
  const state = { fallback: null, servedModel: name };
  const kindOfRoute = kindOf(routeKind, url);
  const ollama = kind === 'ollama';
  const endpoint = ollama ? `${base}/api/chat` : `${base}/chat/completions`;
  const headers = { 'content-type': 'application/json', ...(key ? { authorization: `Bearer ${key}` } : {}) };
  // (A local model's first load is a cold start too: the route's first exchange has the longer bound.)
  let exchanged = false;
  async function ask(prompt, { maxTokens = 120, purpose = null, reasoning = null } = {}) {
    if (typeof prompt !== 'string' || !prompt) return { error: 'bad_prompt', ms: 0 };
    const tokens = Number.isSafeInteger(maxTokens) ? maxTokens : 120;
    const compact = purpose === 'compact_handback';
    const body = ollama
      ? { model: state.servedModel, stream: false, think: false, keep_alive: KEEP_ALIVE, options: { temperature: 0, num_predict: tokens },
        messages: [{ role: 'user', content: prompt }] }
      : { model: state.servedModel, max_tokens: tokens, temperature: 0, messages: [{ role: 'user', content: prompt }] };
    // The ROUTE KIND (declared, else from the host) selects the route; compact purpose only disables that provider's reasoning — so a
    // proxied OpenRouter base that declares its kind gets it too. Malformed URLs keep the existing transport failure path.
    // WRITEROFF36: a caller's explicit reasoning 'off' (the drive's writer words) sets only this; receipts stay compact-keyed.
    if ((compact || reasoning === 'off') && !ollama && kindOfRoute === 'openrouter') {
      body.reasoning = { enabled: false };
    }
    const bound = exchanged ? timeoutMs : Math.max(timeoutMs, firstTimeoutMs);
    exchanged = true;   // reserved as the request leaves: one first-exchange allowance per route, concurrent callers included
    let servedModel = body.model;
    let { answer, error: failure, ms, bodyText } = await post({ fetchImpl, endpoint, headers, body, timeoutMs: bound, clock,
      fallbackBody: !!routeDefault && body.model !== routeDefault });
    if (routeDefault && body.model !== routeDefault && modelUnavailable(failure, bodyText, body.model)) {
      state.fallback = 'route_default';
      state.servedModel = routeDefault;
      servedModel = routeDefault;
      const retry = await post({ fetchImpl, endpoint, headers, body: { ...body, model: routeDefault },
        timeoutMs: Math.max(timeoutMs, firstTimeoutMs), clock });
      answer = retry.answer; failure = retry.error; ms += retry.ms;
    }
    if (failure) return { error: failure, ms };
    // Capture this exchange's sent model; another concurrent ask may change the route state.
    // (Sol r7: the reply's `model` is remote metadata — it names the call only when it is a well-formed model id; empty, a URL, or any
    // other text falls back to the model THIS exchange sent, so the receipt never names the rejected model or carries an arbitrary string.)
    // (Sol r8) `served` is the model THIS exchange sent — engine configuration validated as an id, never the reply's metadata.
    // (Sol r7–r10, converged) `served` is the model the ENGINE sent on this exchange — the configured model, or after a fallback the route
    // default. The reply's own `model` field is remote metadata and NEVER reaches `served` or a receipt: no filter can tell a model id
    // from a key or a host name, so it is not read at all.
    // `served` on every engine-built compact route (routeDefault) and on every compact-purpose answer of any chat route — always the model
    // the engine sent, recorded per Core's ruling (an engine/table id, else 'configured'); the reply's own `model` is never read.
    const served = routeDefault || compact ? { served: recordedModel(servedModel) } : {};
    if (ollama) {
      const text = answer?.message?.content;
      return typeof text === 'string' ? terminated({ text, ms, promptTokens: count(answer.prompt_eval_count), completionTokens: count(answer.eval_count),
        ...(compact ? { reasoningTokens: 0 } : {}), ...served }, answer?.done_reason, undefined)
        : { error: 'bad_reply', ms };
    }
    const message = answer?.choices?.[0]?.message;
    const text = compact && message && message.content === null ? '' : message?.content;
    if (typeof text !== 'string') return { error: 'bad_reply', ms };
    const ticks = answer?.usage?.cost_in_usd_ticks;
    return terminated({ text, ms, promptTokens: count(answer?.usage?.prompt_tokens), completionTokens: count(answer?.usage?.completion_tokens),
      ...(Number.isSafeInteger(ticks) && ticks >= 0 ? { costTicks: ticks } : {}),
      ...(compact ? { reasoningTokens: count(answer?.usage?.completion_tokens_details?.reasoning_tokens) } : {}), ...served },
      answer?.choices?.[0]?.finish_reason, message?.refusal);
  }
  const route = Object.freeze({ kind: 'chat', api: ollama ? 'ollama' : 'chat', model: name, ask });
  agentSources.set(route, Object.freeze({ key, keyFile, url: base, routeKind: kindOfRoute, api: ollama ? 'ollama' : 'chat', fetchImpl, clock }));
  setRouteProvenance(route, { host: URL.canParse(base) ? new URL(base).host : null,
    keyFile: typeof keyFile === 'string' && keyFile.trim() ? keyFile.trim() : null, keyPrefix: keyPrefix(key), state, routeKind: kindOfRoute });
  return route;
}

// createTypeSafeRoute → {kind: 'typesafe', model, systemOne({state, questions}), warm()} or {error}. systemOne answers
// {answers, ms, promptTokens, completionTokens} or {error, ms}; warm answers {ok, ms[, error]}.
export function createTypeSafeRoute({ url, model = 'jev-latest', keyFile, fetchImpl = globalThis.fetch,
  timeoutMs = TIMEOUT_MS, firstTimeoutMs = FIRST_TIMEOUT_MS, clock = () => Date.now() } = {}) {
  const checked = checkTypeSafeRoute({ url, keyFile, fetchImpl });
  return checked.error ? checked : typeSafeRoute({ url, model, keyFile, key: checked.key, fetchImpl, timeoutMs, firstTimeoutMs, clock });
}
// HANDSHAKE35 fix-r6: a TypeSafe route's checks, in their own order, ending in its one key-file read → {key} | {error}.
function checkTypeSafeRoute({ url, keyFile, fetchImpl = globalThis.fetch }) {
  if (!httpUrl(url)) return { error: 'a TypeSafe route needs its System One URL (APC_FAST_URL)' };
  if (typeof fetchImpl !== 'function') return { error: 'no fetch' };
  const { key, error } = readKey(keyFile);
  if (error || !key) return { error: error ?? 'TypeSafe needs APC_FAST_KEY_FILE (a file holding the key)' };
  return { key };
}
function typeSafeRoute({ url, model = 'jev-latest', key, keyFile = null, routeKind = null, fetchImpl = globalThis.fetch, timeoutMs = TIMEOUT_MS,
  firstTimeoutMs = FIRST_TIMEOUT_MS, clock = () => Date.now() }) {
  const name = typeof model === 'string' && model.trim() ? model.trim() : 'jev-latest';
  const headers = { 'content-type': 'application/json', authorization: `Bearer ${key}` };
  let exchanged = false, warming = null, down = false;
  function exchange(body) {
    const bound = exchanged ? timeoutMs : Math.max(timeoutMs, firstTimeoutMs);
    exchanged = true;   // reserved as the request leaves: one first-exchange allowance per route, concurrent callers included
    return post({ fetchImpl, endpoint: url.trim(), headers, body, timeoutMs: bound, clock });
  }
  // warm(): the route's first exchange, once, as the fixed warm-up question. A drive sends it as it starts, so a cold
  // start overlaps the browser's start and first navigation; the first real question waits for it, and that wait counts
  // in the question's ms (the step really waited). A warm-up that hangs for the whole first-exchange bound marks the
  // route down for this drive: its questions answer timeout at once instead of waiting another bound each.
  function warm() {
    // (Down only when the warm-up's own deadline fired — post's `expired`, never a reading of the clock — so a timeout
    // thrown early by the fetch layer is not a hang, and a clock that jumps cannot hide one.)
    warming ??= exchanged ? Promise.resolve({ ok: true, ms: 0, skipped: true })
      : exchange({ model: name, state: WARM_STATE, questions: WARM_QUESTIONS }).then(r => {
        if (r.error === 'timeout' && r.expired === true) down = true;
        return r.error ? { ok: false, ms: r.ms, error: r.error } : { ok: true, ms: r.ms };
      });
    return warming;
  }
  async function systemOne({ state, questions }) {
    let waited = 0;
    if (warming) { const startedAt = clock(); await warming; waited = Math.max(0, clock() - startedAt); }
    if (down) return { error: 'timeout', ms: waited };
    const { answer, error: failure, ms } = await exchange({ model: name, state, questions });
    if (failure) return { error: failure, ms: waited + ms };
    if (!answer?.answers || typeof answer.answers !== 'object') return { error: 'bad_reply', ms: waited + ms };
    return { answers: answer.answers, ms: waited + ms, promptTokens: count(answer.usage?.input_tokens),
      completionTokens: count(answer.usage?.output_tokens), served: typeof answer.model === 'string' ? answer.model : null };
  }
  const route = Object.freeze({ kind: 'typesafe', api: 'typesafe', model: name, systemOne, warm });
  setRouteProvenance(route, { host: URL.canParse(url.trim()) ? new URL(url.trim()).host : null,
    keyFile: typeof keyFile === 'string' && keyFile.trim() ? keyFile.trim() : null, keyPrefix: keyPrefix(key), state: { fallback: null, servedModel: name }, routeKind: kindOf(routeKind, url) });
  return route;
}

// HANDSHAKE35 fix-r6: everything fastConfig decides before it builds a route, in base's order: the off decision, the
// chooser's checks ending in its key-file read, then the writer's checks ending in its key-file read. The checks are
// the route constructors' own functions (checkTypeSafeRoute/checkChatRoute), so the first error is base's error with
// base's text. The only I/O is that read (and Engine settings when the host names no chooser, as fastConfig always
// did); no route, no network. fastConfig builds its routes from the plan's checked values, so it reads each key once.
const hostApi = env => typeof env.APC_FAST_API === 'string' && env.APC_FAST_API.trim() ? env.APC_FAST_API.trim().toLowerCase() : null;
// The Engine settings fastPlan would read for this env (none when the host names a chooser): one snapshot a drive can
// hand to both fastAvailability and fastConfig, so the two answer from the same facts.
export function fastSettingsSnapshot({ env = process.env } = {}) {
  return !hostApi(env) && !env.APC_FAST_URL ? readFastSettings({ env }) : undefined;
}
function fastPlan({ env: given = process.env, settings, selectedMode, fetchImpl = globalThis.fetch } = {}) {
  let env = given, mode = 'fast', savedHandbackModel = null, personWriter = false, personHandbackIgnored = false, savedPersonKeyPrefix = null;
  const requestedMode = typeof env.APC_DRIVE_MODE === 'string' ? env.APC_DRIVE_MODE : '';
  const envMode = ['fast', 'ultrafast'].includes(requestedMode) ? requestedMode : null;
  let api = hostApi(env);
  if (!api && !env.APC_FAST_URL) {
    // The person's Engine settings (UF24, 25 Oct): a TypeSafe key and endpoint, and the mode; a host's environment wins.
    const person = settings ?? readFastSettings({ env: given });
    savedHandbackModel = person.handbackModel;
    // The legacy physical slot can change provider family while a drive holds
    // its startup snapshot. Never send the replacement key to the old route.
    if (typeof person.keyFile === 'string' && /(?:^|[\\/])fast-key$/u.test(person.keyFile))
      savedPersonKeyPrefix = person.keyPrefix === 'openrouter' ? 'openrouter' : 'typesafe';
    if (person.mode === 'standard' && (!(selectedMode || envMode) || !person.keySet)) return { off: true, why: `fast mode is off: ${person.why ?? (person.keySet ? 'the mode is Standard (Engine settings)' : 'no TypeSafe key is set (Engine settings) and the host names no chooser')}` };
    env = { ...env, APC_FAST_API: 'typesafe', APC_FAST_URL: person.url, APC_FAST_KEY_FILE: person.keyFile, ...(person.model ? { APC_FAST_MODEL: person.model } : {}) };
    // Only the person's two-slot route derives this split. Host writer settings
    // keep their precedence, and all one-key routes keep the landed construction.
    if (person.openRouterKeyFile && !env.APC_FAST_WRITER_URL) {
      personWriter = true;
      const chosen = typeof env.APC_FAST_HANDBACK_MODEL === 'string' && env.APC_FAST_HANDBACK_MODEL.trim()
        ? env.APC_FAST_HANDBACK_MODEL.trim() : savedHandbackModel ?? null;
      personHandbackIgnored = chosen !== null && modelId(chosen) === null;
      env = { ...env, APC_FAST_WRITER_URL: OPENROUTER_CHAT_URL,
        APC_FAST_WRITER_KEY_FILE: person.openRouterKeyFile,
        APC_FAST_WRITER_MODEL: modelId(chosen) ?? DEFAULT_COMPACT_MODEL,
        APC_FAST_WRITER_API: 'chat', APC_FAST_WRITER_ROUTE: 'openrouter' };
    }
    api = 'typesafe';
    mode = person.mode;
  }
  // A host-supplied chooser bypasses settings, but must still carry the host's mode into every drive transport.
  if (envMode) mode = envMode;
  if (selectedMode) mode = selectedMode;
  const chooser = api === 'typesafe'
    ? checkTypeSafeRoute({ url: env.APC_FAST_URL, keyFile: env.APC_FAST_KEY_FILE, fetchImpl })
    : checkChatRoute({ url: env.APC_FAST_URL, model: env.APC_FAST_MODEL, keyFile: env.APC_FAST_KEY_FILE, api: api ?? 'chat', fetchImpl });
  if (chooser.error) return { error: `chooser: ${chooser.error}` };
  if (savedPersonKeyPrefix !== null
    && (chooser.key.startsWith(OPENROUTER_KEY_PREFIX) ? 'openrouter' : 'typesafe') !== savedPersonKeyPrefix)
    return { error: 'chooser: saved key changed during configuration' };
  // (route kind) a declared kind outside the closed set is a configuration error with fixed text — the value is never echoed.
  const chooserRouteKind = declaredKind(env.APC_FAST_ROUTE), writerRouteKind = declaredKind(env.APC_FAST_WRITER_ROUTE);
  if (chooserRouteKind === 'invalid') return { error: 'chooser: route kind must be openrouter, xai or other' };
  if (env.APC_FAST_WRITER_URL && writerRouteKind === 'invalid') return { error: 'writer: route kind must be openrouter, xai or other' };
  let writer = null, writerSource = api === 'typesafe' ? null : 'chooser', writerRoute = null;
  if (env.APC_FAST_WRITER_URL) {
    writerSource = 'explicit';
    writerRoute = { url: env.APC_FAST_WRITER_URL, model: env.APC_FAST_WRITER_MODEL, keyFile: env.APC_FAST_WRITER_KEY_FILE };
    writer = checkChatRoute({ url: env.APC_FAST_WRITER_URL, model: env.APC_FAST_WRITER_MODEL, keyFile: env.APC_FAST_WRITER_KEY_FILE,
      api: env.APC_FAST_WRITER_API || 'chat', fetchImpl });
    if (writer.error) return { error: `writer: ${writer.error}` };
  }
  return { available: true, mode, env, api, chooser, writer, writerSource, writerRoute, savedHandbackModel, chooserRouteKind,
    writerRouteKind: env.APC_FAST_WRITER_URL ? writerRouteKind : null, personWriter, personHandbackIgnored };
}

// fastAvailability({env, settings, selectedMode}) → {off: true, why} | {error} | {available: true, mode}: exactly
// fastConfig's off/error answer for the same inputs (the same plan), without building a route or exposing a key.
export function fastAvailability(options = {}) {
  const plan = fastPlan(options);
  return plan.available ? { available: true, mode: plan.mode } : plan;
}

// fastConfig({env, fetchImpl}) → {chooser, writer, minConfidence, maxSteps} when the host configured fast mode, or
// {off: true, why} (nothing configured) or {error} (configured wrongly). Never reads a key it does not need.
export function fastConfig({ env: given = process.env, fetchImpl = globalThis.fetch, clock, settings, selectedMode } = {}) {
  const plan = fastPlan({ env: given, settings, selectedMode, fetchImpl });
  if (!plan.available) return plan;
  const { env, api, mode, chooser: checkedChooser, writer: checkedWriter } = plan;
  const timeoutMs = Number.isSafeInteger(Number(env.APC_FAST_TIMEOUT_MS)) && Number(env.APC_FAST_TIMEOUT_MS) > 0
    ? Number(env.APC_FAST_TIMEOUT_MS) : TIMEOUT_MS;
  const firstTimeoutMs = Number.isSafeInteger(Number(env.APC_FAST_FIRST_TIMEOUT_MS)) && Number(env.APC_FAST_FIRST_TIMEOUT_MS) > 0
    ? Math.min(Number(env.APC_FAST_FIRST_TIMEOUT_MS), FIRST_TIMEOUT_CAP_MS) : FIRST_TIMEOUT_MS;
  const common = { fetchImpl, timeoutMs, firstTimeoutMs, ...(clock ? { clock } : {}) };
  const chooser = api === 'typesafe'
    ? typeSafeRoute({ url: env.APC_FAST_URL, model: env.APC_FAST_MODEL, keyFile: env.APC_FAST_KEY_FILE, key: checkedChooser.key, routeKind: plan.chooserRouteKind, ...common })
    : chatRoute({ url: env.APC_FAST_URL, model: env.APC_FAST_MODEL, keyFile: env.APC_FAST_KEY_FILE, routeKind: plan.chooserRouteKind, ...checkedChooser, ...common });
  let writer = chooser.kind === 'chat' ? chooser : null;
  if (checkedWriter) writer = chatRoute({ ...plan.writerRoute, ...(plan.personWriter ? { routeDefault: DEFAULT_COMPACT_MODEL } : {}), routeKind: plan.writerRouteKind, ...checkedWriter, ...common });
  // Core's two roles: existing typed/answer writers retain main's route. Only the
  // compact stage derives a default, reusing the chooser's already checked key.
  let compactWriter = writer, writerSource = plan.writerSource, handbackModelIgnored = plan.personHandbackIgnored;
  const chooserHost = host(env.APC_FAST_URL);
  if (!env.APC_FAST_WRITER_URL && (chooserHost === OPENROUTER_HOST || (chooserHost === XAI_HOST && chooser.kind === 'chat'))) {
    const nonempty = value => typeof value === 'string' ? value.trim() || null : null;
    const routeDefault = chooserHost === OPENROUTER_HOST ? DEFAULT_COMPACT_MODEL : XAI_COMPACT_MODEL;
    // (Sol r8) a configured hand-back model that is not a model id is IGNORED (the route default serves) and reported as a closed fact.
    const chosen = nonempty(env.APC_FAST_HANDBACK_MODEL) ?? nonempty(plan.savedHandbackModel);
    handbackModelIgnored = chosen !== null && modelId(chosen) === null;
    const model = modelId(chosen) ?? routeDefault;
    if (chooser.kind === 'chat' && model === chooser.model) {
      compactWriter = chooser; writerSource = 'chooser';
    } else {
      const compactRoute = { url: chooserHost === OPENROUTER_HOST ? OPENROUTER_CHAT_URL : env.APC_FAST_URL,
        model, keyFile: env.APC_FAST_KEY_FILE };
      const checked = checkChatRoute({ ...compactRoute, api: 'chat', fetchImpl, checkedKey: checkedChooser });
      compactWriter = chatRoute({ ...compactRoute, ...checked, routeDefault, routeKind: chooserHost === OPENROUTER_HOST ? 'openrouter' : 'xai', ...common });
      writerSource = 'derived';
    }
  }
  const confidence = Number(env.APC_FAST_MIN_CONFIDENCE);
  const action = Number(env.APC_FAST_ACTION_CONFIDENCE);
  const finish = Number(env.APC_FAST_DONE_CONFIDENCE);
  const steps = Number(env.APC_FAST_MAX_STEPS);
  const config = { chooser, writer, minConfidence: Number.isFinite(confidence) && confidence >= 0 && confidence <= 1 ? confidence : 0.5,
    actionConfidence: Number.isFinite(action) && action >= 0 && action <= 1 ? action : 0.5,
    doneConfidence: Number.isFinite(finish) && finish >= 0 && finish <= 1 ? finish : 0.9,
    maxSteps: Number.isSafeInteger(steps) && steps >= 1 && steps <= 40 ? steps : 14, mode };
  // Private facts for gearFacts(); the agent-mode setting is read there, lazily — fastConfig keeps base's I/O (one key read).
  configFacts.set(config, Object.freeze({ compactWriter, writerSource, handbackModelIgnored, env: given }));
  return config;
}

function statusFacts({ mode, chooserHost, chooserModel, prefix, writerHost, writerModel, writerSource, agentMode, agentAvailable = false, handbackModelIgnored = false }) {
  return { available: true, mode, keyKind: chooserHost, keyPrefix: prefix,
    keyMismatch: (chooserHost === 'openrouter') !== (prefix === 'openrouter'),
    // (Sol r8) every model value in a fact is a model id or null — never a configured string that is not an id.
    chooserHost, chooserModel: recordedModel(chooserModel), writerHost, writerModel: recordedModel(writerModel), writerSource,
    handbackModelIgnored: handbackModelIgnored === true,
    gears: { chooser: true, compact: writerSource !== null, agent: agentAvailable }, agentMode: { ...agentMode, model: recordedModel(agentMode?.model) } };
}

// Injected host configs keep their existing writer; fastConfig results carry the
// compact route privately so their public object and frozen route shapes stay main's.
export function compactWriterOf(config) {
  return configFacts.get(config)?.compactWriter ?? config?.writer ?? null;
}

function agentPlan(config, env) {
  if (!config || config.off || config.error) return { available: false };
  const writer = config.writer ?? compactWriterOf(config);
  const source = agentSources.get(writer);
  const declared = declaredKind(env.APC_AGENT_MODE_ROUTE);
  if (declared === 'invalid') return { available: false, error: 'agent_config' };
  const nonempty = value => typeof value === 'string' && value.trim() ? value.trim() : null;
  const overrideUrl = nonempty(env.APC_AGENT_MODE_URL), overrideKey = nonempty(env.APC_AGENT_MODE_KEY_FILE);
  const overridden = overrideUrl !== null || overrideKey !== null || declared !== null;
  if (!overridden) {
    return source?.api === 'chat' && (source.key || loopbackUrl(source.url)) && DEFAULT_AGENT_MODEL[source.routeKind]
      ? { available: true, source } : { available: false };
  }
  const url = overrideUrl ?? source?.url;
  const routeKind = declared ?? (overrideUrl ? kindOf(null, overrideUrl) : source?.routeKind);
  if (!httpUrl(url)) return { available: false, error: 'agent_config' };
  if (!DEFAULT_AGENT_MODEL[routeKind]) return { available: false };
  const checked = overrideKey ? readKey(overrideKey) : { key: source?.key };
  if (checked.error || (!checked.key && !loopbackUrl(url))) return { available: false, error: 'agent_config' };
  return { available: true, overridden: true, source: { ...source, url, key: checked.key ?? null, routeKind } };
}

// These public projections never return key material, paths or URLs. Availability
// is independent of the toggle; construction is lazy on the enabled path.
export function agentAvailability(config, { env = configFacts.get(config)?.env ?? process.env } = {}) {
  const { available, error } = agentPlan(config, env);
  return { available, ...(error ? { error } : {}) };
}
export function agentModeConfig(config, { env = configFacts.get(config)?.env ?? process.env,
  declaredModel, agentMode = readAgentModeSettings({ env }), fetchImpl, clock } = {}) {
  if (!agentMode.enabled) return { enabled: false, available: false };
  // Standard bypasses chooser construction in the CLI. Resolve its configured
  // writer here without warming or sending any request, only on the enabled path.
  config ??= fastConfig({ env, selectedMode: 'standard', ...(fetchImpl ? { fetchImpl } : {}), ...(clock ? { clock } : {}) });
  const plan = agentPlan(config, env);
  if (!plan.available) return { enabled: true, available: false, ...(plan.error ? { error: plan.error } : {}) };
  const source = plan.source;
  const model = selectAgentModel({ settingsModel: agentMode.model, declaredModel, routeKind: source.routeKind });
  const route = createAgentRoute({ ...source, model, ...(fetchImpl ? { fetchImpl } : {}), ...(clock ? { clock } : {}) });
  if (!route.error) stageSources.set(route, { source, fetchImpl, clock });
  return route.error ? { enabled: true, available: false, error: route.error } : { enabled: true, available: true, route };
}

// HANDBACKTIER36 D5: a second agent route on the SAME source (key and URL) as a route agentModeConfig built, for another
// model. The source never leaves this module: the WeakMap is private and the route object carries no key or URL.
const stageSources = new WeakMap();
export function agentStageRoute(route, model, { reasoning } = {}) {
  const held = stageSources.get(route);
  if (!held || !modelIdOf(model)) return Object.freeze({ error: 'agent_config' });
  const stage = createAgentRoute({ ...held.source, model, ...(held.fetchImpl ? { fetchImpl: held.fetchImpl } : {}), ...(held.clock ? { clock: held.clock } : {}),
    ...(reasoning === 'off' ? { reasoning } : {}) });
  if (stage.error) return Object.freeze({ error: 'agent_config' });
  stageSources.set(stage, held);
  return stage;
}

// HANDBACKTIER36 D1-D3 (pure): which model a resumed hand-back runs on. An explicit model implies the fast tier with that id
// (trimmed like APC_AGENT_MODEL, then modelIdOf); otherwise tier fast reads the closed map by route kind and the declared
// model's family, which the caller supplies (fix 4: no taxonomy import here). {} means inherit.
export function selectHandbackModel({ routeKind, family, tier = 'inherit', explicitModel } = {}) {
  if (explicitModel !== undefined) {
    const id = typeof explicitModel === 'string' ? modelIdOf(explicitModel.trim()) : null;
    if (!id) return { tierReason: 'model_invalid' };
    // F3: an explicit id equal to this route kind's entry takes the entry's shape; any other id runs as in v3.
    const entry = Object.values(FAST_AGENT_ROUTES[routeKind] ?? {}).find(row => row.model === id);
    return entry?.reasoning ? { model: id, reasoning: entry.reasoning } : { model: id };
  }
  if (tier !== 'fast') return {};
  const entry = family ? FAST_AGENT_ROUTES[routeKind]?.[family] : undefined;
  return entry ? { ...entry } : { tierReason: 'no_fast_model' };
}

// (Sol r9) the new host-facing status functions answer configuration errors with CLOSED tokens: base's error text can echo raw input
// (an api name, a URL). fastAvailability/fastConfig keep base's text, unchanged.
function closedConfigError(answer) {
  if (!answer?.error) return answer;
  const text = String(answer.error);
  return { error: text.startsWith('chooser: ') ? 'chooser_config' : text.startsWith('writer: ') ? 'writer_config' : text === 'no configuration' ? 'no_configuration' : 'config' };
}
export function fastStatus(options = {}) {
  const config = fastConfig(options);
// AGENTEFFORT36 BEGIN
  if (config.off || config.error) { const facts = agentEffortFacts(); if (facts.agentEffort) return { ...closedConfigError(config), ...facts }; }
// AGENTEFFORT36 END
  if (config.off || config.error) return closedConfigError(config);
  const { writerFallback, writerServedModel, ...facts } = gearFacts(config);
  return facts;
}

export function writerFallback(route) { return routeProvenanceOf(route)?.state?.fallback ?? null; }

export function gearFacts(config) {
// AGENTEFFORT36 BEGIN
  if (config == null || config.off || config.error) { const facts = agentEffortFacts(); if (facts.agentEffort) return { ...(config == null ? { error: 'no_configuration' } : closedConfigError(config)), ...facts }; }
// AGENTEFFORT36 END
  if (config == null) return { error: 'no_configuration' };
  if (config.off || config.error) return closedConfigError(config);
  const { chooser, mode } = config;
  const writer = compactWriterOf(config);
  const saved = configFacts.get(config);
  const env = saved?.env ?? process.env;
  const agentMode = readAgentModeSettings({ env });
  let agent = agentPlan(config, env);
  // An unusable agent-only override cannot erase the main facts while Agent
  // mode is off. Keep the one-key availability and every existing fact intact.
  if (agent.error && !agentMode.enabled) agent = agentPlan(config, { ...env,
    APC_AGENT_MODE_URL: undefined, APC_AGENT_MODE_KEY_FILE: undefined, APC_AGENT_MODE_ROUTE: undefined });
  if (agent.error) return { error: agent.error };
  return { ...statusFacts({ mode, chooserHost: routeKindOf(chooser), chooserModel: chooser.model,
    prefix: routeProvenanceOf(chooser)?.keyPrefix ?? 'unknown',
    writerHost: writer ? routeKindOf(writer) : null,
    writerModel: writer?.model ?? null, writerSource: saved?.writerSource ?? (writer ? writer === chooser ? 'chooser' : 'explicit' : null),
    agentAvailable: agent.available,
    // (Sol r2 P1) where gear 3 is available the fact names the model the drive resolves with no flag — the person's choice, else a
    // host's declared model id, else the route default (selectAgentModel, the drive's own order) — never null for "default".
    agentMode: { ...agentMode, ...(agent.available ? { model: selectAgentModel({ settingsModel: agentMode.model,
      declaredModel: declaredModelValue(env.APC_AGENT_MODEL) ?? null, routeKind: agent.source?.routeKind }) } : {}), state: agent.available ? 'landed' : 'coming',
      ...(agent.overridden && agentMode.enabled ? { source: 'override' } : {}) }, handbackModelIgnored: saved?.handbackModelIgnored }),
// AGENTEFFORT36 BEGIN
    ...agentEffortFacts(),
// AGENTEFFORT36 END
    writerFallback: writerFallback(writer), writerServedModel: recordedModel(routeProvenanceOf(writer)?.state?.servedModel ?? writer?.model ?? null) };
}

export async function fastProbe(config, { clock = () => Date.now(), chooser = true, writer = true } = {}) {
  if (config == null) return { error: 'no_configuration' };
  if (config.off || config.error) return closedConfigError(config);
  let stage = chooser ? 'chooser' : 'writer', route = chooser ? config?.chooser : compactWriterOf(config);
  if (!route) return { error: 'no_configuration' };
  const rejected = error => {
    const token = /^(http [0-9]{3}|timeout|network|bad_reply|bad_prompt)$/.test(error) ? error : 'bad_reply';
    return { error: `${stage} route ${routeKindOf(route)} rejected the key (${token})` };
  };
  // KEYCHECK36: the route that serves the compact hand-back is probed with the compact purpose, as gear 2 calls it (that purpose
  // turns an OpenRouter model's default reasoning off; with reasoning on, a reasoning-default writer spends the 8 tokens thinking
  // and answers empty, so a valid key read as bad_reply).
  const compactWriter = compactWriterOf(config);
  const probeOptions = probed => ({ maxTokens: 8, ...(probed === compactWriter ? { purpose: 'compact_handback' } : {}) });
  try {
    const started = clock();
    // Sol (r1 review): never trust warm()'s memo — a route that already exchanged (even one answered 401) remembers a success.
    // The probe sends the fixed warm-up question ITSELF through systemOne (the same bytes warm() sends) and accepts only an
    // answer to that question; a 200 without one is bad_reply.
    const first = route.kind === 'typesafe' ? await route.systemOne({ state: WARM_STATE, questions: WARM_QUESTIONS })
      : await route.ask(WARM_PROMPT, probeOptions(route));
    if (first.error) return rejected(first.error);
    // (Sol, r2: an OFFERED choice only — the question's own criteria keys; any other string is no answer.)
    if (route.kind === 'typesafe' && !Object.keys(WARM_QUESTIONS.ready.criteria).includes(first.answers?.ready?.choice)) return rejected('bad_reply');
    // (Sol, r5: a chat stage confirms only on a NON-EMPTY text answer — an empty completion answered nothing.)
    if (route.kind !== 'typesafe' && !(typeof first.text === 'string' && first.text.trim())) return rejected('bad_reply');
    const chooserMs = first.ms ?? Math.max(0, clock() - started);
    let writerMs = null;
    if (writer && compactWriter && compactWriter !== route) {
      stage = 'writer'; route = compactWriter;
      const started = clock();
      const next = await route.ask(WARM_PROMPT, probeOptions(route));
      if (next.error) return rejected(next.error);
      if (!(typeof next.text === 'string' && next.text.trim())) return rejected('bad_reply');
      writerMs = next.ms ?? Math.max(0, clock() - started);
    }
    return { ok: true, chooserMs, writerMs, ...gearFacts(config) };
  } catch { return rejected('network'); }
}
