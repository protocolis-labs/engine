// Model rules (MODELRULES32): one table of what testing has taught APC about how a declared model reads its replies,
// and the small path that applies a row to a session. Models fail differently on the same reply, and the table grows
// as we see how. A rule is a condition the product evaluates (the declared model), never a harness switch.
//
// TO ADD A RULE: one row in MODEL_RULES below, plus one line in EXPECTED_RULES in tests/modelrules32-table.test.mjs.
//   id           Stable and unique: APC_MODEL_RULES names it, and the journal reports it.
//   match        A model/family/class condition, optionally with complexity; or complexity alone. Model form: { model: 'canonical-id' or /regex/ }, { family: 'gpt' }, { class: 'light' } (declared).
//   evidence     Where the rule came from. provisional: true until an A/B is recorded.
//   at least one kind from the closed list:
//   sessionNote     One short line, given once, on the session's first page reply, outside the page's words.
//   afterRefusals   { count, next }: at `count` page misses in a row (PAGE_MISSES below, a closed list), a miss with no
//                   `next` of its own carries these words as its `next`, once, then not again until an act succeeds. Any
//                   eval or typed address that fails spends this advice for the session, whatever the count does.
//   levers          { lever: true|false } for levers already in LEVER_POLICY_TABLE; it takes the class cell's place.
//   replyClass      The class whose existing adaptive reply bar this model reads at (src/pure/adaptive-reply.mjs).
//   driveMode       Existing standard|fast|ultrafast orchestration; optional complexity in match may accompany model.
//   gearPolicy      Closed Auto thresholds and hysteresis; never integrity, and never applied to a pinned mode.
//
// WHY THE LIST IS CLOSED (R-D, tests/apc-capability-integrity-r5.test.mjs): integrity modules never reach capability,
// lever or hostfacts files, so what a model says it is can never change what is verified. A rule therefore changes
// presentation or an existing orchestration mode. It sets no settle, gate, wall, refusal or permission, and never decides
// whether anything is pressed. This file is named under apc-capability-* so that R-D's import guard covers it as it
// stands. Rule words go on the delivered copy of a reply: the owner's answer, its journal entry, the failure log and the
// task proof never see them.
//
// A rule applies only to a model really declared, by the admission the lever table uses (declarationAdmitted) and only
// when that admitted declaration is the one naming the model. Anyone else gets today's bytes. Rules live on the
// in-memory session and write nothing. A request option, the coping breaker and the person's own settings stand above
// them: replyClass picks a bar only where the person chose adaptive replies, and an explicit limit still wins.
//
// APC_MODEL_RULES in the owner's environment selects rules for an A/B:
//   unset or blank       every rule
//   off                  no rule
//   off:<id>[,<id>]      every rule but these
//   only:<id>[,<id>]     these rules alone
// Any other value applies no rule. An unknown id, or a value that cannot be read, is reported on every journal
// `capability` row (modelRuleSwitch.invalid), so a mistyped A/B cannot pass for a clean run.
import { CAPABILITY_CLASSES, LEVER_FOLLOWUP_ROOTS, LEVER_OPERATION_TABLE, LEVER_POLICY_TABLE, declarationAdmitted } from './apc-lever-policy.mjs';
import { adaptiveReply } from './pure/adaptive-reply.mjs';
import { validGearPolicy } from './pure/gearbox.mjs';

export const MODEL_RULES = Object.freeze([
  { id: 'luna-next-step-after-refusals',
    match: { model: /^gpt-6(?:\.\d+)*-luna(?:[.-][a-z0-9]+)*$/u },
    // A page's own refusal is words on a layer, which no reply shape can tell from a stuck panel, so these words hold in both cases.
    afterRefusals: { count: 2, next: 'If the page itself refused you (access denied, not authorized, sign-in required, a block), stop and report it. Otherwise take the task\'s next step, by eval or a typed address if no control offers it.' },
    provisional: true,
    evidence: 'R1 in the model playbook evidence: L5 (2 Luna runs spent closing a reported panel, never the next step or eval); N1 (Sonnet, same page) is evidence, not proof. Pending A/B after FC-0282 lands.' },
  // Owner base for EVERY declared model. Evidence is Grok 4.6 only; measured model rows override these base rows.
  ...['short', 'medium', 'long'].map(complexity => ({ id: `complexity-${complexity}-mode`, match: { complexity },
    driveMode: complexity === 'long' ? 'standard' : 'fast', provisional: true,
    evidence: 'Grok 4.6 only: cr1103-fast, Set C, 3 Nov 2026 (26.7 vs 28.8 s, -22% tokens); Set C 25 Oct 2026 (-26% time / -29% tokens); Window U 26 Oct 2026 (Fast 435 s / 23 completed; Standard 424 s / 24). Owner 4 Nov: all-model base pending measured overrides.' })),
  // 4 Nov 2026 set C: doubt WAIT timed out 19/19 and 29/31; every present retry budget is off.
  ...['strong', 'light', 'unknown'].map(cls => ({ id: `class-${cls}-gear`, match: { class: cls },
    gearPolicy: { actionBar: 0.5, doneBar: 0.9, doubtRetries: 0, doneToAgent: false, upshiftAfter: cls === 'strong' ? 2 : 3 },
    provisional: true, evidence: 'GEARBOX34 section 2: fullrace 1515 rows; Fast low-confidence handover 91 right / 4 page / 3 failed; Window U Fast 23 / Standard 24. Provisional eagerness; no measured long-task upshift gain.' })),
  { id: 'complexity-long-gear', match: { complexity: 'long' },
    gearPolicy: { actionBar: 0.5, doneBar: 0.9, doubtRetries: 0, doneToAgent: false, upshiftAfter: 3 }, provisional: true,
    evidence: 'GEARBOX34 section 2: Window U Fast 23 / Standard 24, every Fast run handed over; three clean same-document acts arm re-entry. Provisional; no measured long-task upshift gain.' },
].map(row => Object.freeze(Object.fromEntries(Object.entries(row).map(([key, value]) =>
  [key, value !== null && typeof value === 'object' ? Object.freeze(value) : value])))));

export const MODEL_RULE_KINDS = Object.freeze(['sessionNote', 'afterRefusals', 'levers', 'replyClass', 'driveMode', 'gearPolicy']);
export const DRIVE_RULE_REASONS = Object.freeze(Object.fromEntries(
  ['short', 'medium', 'long'].map(complexity => [complexity, `declared complexity: ${complexity}`])));
export const MODEL_RULE_FIELDS = Object.freeze(['id', 'match', 'provisional', 'evidence', ...MODEL_RULE_KINDS]);
export const MODEL_RULE_MATCHES = Object.freeze(['model', 'family', 'class', 'complexity']);
export const MODEL_RULE_LEVERS = Object.freeze([...new Set(Object.values(LEVER_POLICY_TABLE).flatMap(Object.keys))]);
export const MODEL_RULE_WORDS_MAX = 200;
const RULE_ID = /^[a-z0-9]+(?:-[a-z0-9]+)*$/u;
const words = value => typeof value === 'string' && value.trim() !== '' && value.length <= MODEL_RULE_WORDS_MAX
  && !/[\x00-\x1f\x7f]/u.test(value);
const record = value => value !== null && typeof value === 'object' && !Array.isArray(value);

// Every way a row leaves the closed list; none for a good row.
export function modelRuleProblems(row) {
  if (!record(row)) return ['a rule is a record'];
  const problems = Object.keys(row).filter(key => !MODEL_RULE_FIELDS.includes(key)).map(key => `${key} is not a field a rule may have`);
  if (typeof row.id !== 'string' || !RULE_ID.test(row.id) || row.id.length > 64) problems.push('id must be a stable lowercase-hyphen name');
  if (typeof row.evidence !== 'string' || !row.evidence.trim()) problems.push('evidence must name where the rule came from');
  if (row.provisional !== undefined && typeof row.provisional !== 'boolean') problems.push('provisional must be true or false');
  const keys = record(row.match) ? Object.keys(row.match) : [];
  const by = keys.filter(key => key !== 'complexity');
  if (!keys.length || keys.some(key => !MODEL_RULE_MATCHES.includes(key)) || by.length > 1) problems.push('match must be one model, family or class, optionally with complexity; or complexity alone');
  else if (by.length && (by[0] === 'model' ? !(row.match.model instanceof RegExp || typeof row.match.model === 'string' && row.match.model)
    : by[0] === 'class' ? !CAPABILITY_CLASSES.includes(row.match.class) : typeof row.match.family !== 'string' || !row.match.family)) problems.push('match has no usable value');
  if (!MODEL_RULE_KINDS.some(kind => row[kind] !== undefined)) problems.push('a rule must set at least one kind');
  if (row.sessionNote !== undefined && !words(row.sessionNote)) problems.push(`sessionNote must be one line of at most ${MODEL_RULE_WORDS_MAX} characters`);
  if (row.afterRefusals !== undefined) {
    const after = row.afterRefusals;
    if (!record(after) || Object.keys(after).some(key => !['count', 'next'].includes(key))
      || !Number.isSafeInteger(after.count) || after.count < 1 || !words(after.next)) problems.push('afterRefusals must be { count, next }, a positive count and one line');
  }
  if (row.levers !== undefined && (!record(row.levers) || !Object.keys(row.levers).length
    || Object.entries(row.levers).some(([lever, on]) => !MODEL_RULE_LEVERS.includes(lever) || typeof on !== 'boolean'))) problems.push('levers must choose true or false for levers in LEVER_POLICY_TABLE');
  if (row.replyClass !== undefined && !CAPABILITY_CLASSES.includes(row.replyClass)) problems.push('replyClass must be a capability class');
  if (keys.includes('complexity') && !['short', 'medium', 'long'].includes(row.match.complexity)) problems.push('complexity must be short, medium or long');
  if (row.driveMode !== undefined && !['standard', 'fast', 'ultrafast', 'auto'].includes(row.driveMode)) problems.push('driveMode must select an existing mode');
  if (row.driveMode !== undefined && !keys.includes('complexity')) problems.push('driveMode requires declared complexity in match');
  if (row.gearPolicy !== undefined) {
    if (!validGearPolicy(row.gearPolicy))
      problems.push('gearPolicy must contain bounded actionBar, doneBar, doubtRetries and upshiftAfter');
  }
  if (!by.length && row.driveMode === undefined && row.gearPolicy === undefined) problems.push('complexity-only rows must select a mode or gear policy');
  return problems;
}

const shown = value => value.replace(/[\x00-\x1f\x7f]/gu, ' ').slice(0, 200);
// What APC_MODEL_RULES selects: { keep(id), journal }. `journal` (null when the variable is unset or blank) rides on
// every capability row, so a benchmark can see the arm it really ran and an invalid switch is never silent.
export function parseModelRulesSwitch(value, table = MODEL_RULES) {
  const text = typeof value === 'string' ? value.trim() : '';
  if (!text) return Object.freeze({ keep: () => true, journal: null });
  const journal = fields => Object.freeze({ value: shown(text), ...fields });
  if (text === 'off') return Object.freeze({ keep: () => false, journal: journal({}) });
  const form = /^(off|only):(.*)$/su.exec(text);
  const named = form ? [...new Set(form[2].split(',').map(id => id.trim()).filter(Boolean))] : [];
  if (!named.length) return Object.freeze({ keep: () => false, journal: journal({ invalid: 'malformed' }) });
  const unknown = named.filter(id => !table.some(row => row.id === id));
  const keep = form[1] === 'off' ? id => !named.includes(id) : id => named.includes(id);
  return Object.freeze({ keep, journal: journal(unknown.length
    ? { invalid: 'unknown-rule', unknown: Object.freeze(unknown.slice(0, 16).map(shown)) } : {}) });
}

// The lever table's admission, and the admitted declaration must be the one that names this model. Two declarations
// that disagree, or a response from a lower model, leave boundBy on something else: no rule.
export const modelRulesAdmitted = profile => declarationAdmitted(profile)
  && typeof profile?.model === 'string' && profile.boundBy === profile.provenance;

const matched = ({ match }, profile) => (match.complexity === undefined || match.complexity === profile.complexity) && (match.model !== undefined
  ? match.model instanceof RegExp ? match.model.test(profile.model) : match.model === profile.model
  : match.family !== undefined ? match.family === profile.family : match.class !== undefined ? match.class === profile.declaredClass : true);

const NO_RULES = Object.freeze({ ids: Object.freeze([]), notes: Object.freeze([]), refusals: Object.freeze([]), levers: null, replyClass: null, replyRule: null });
// The rules on one request's profile. Table order decides when two rows set the same lever or reply class.
export function resolveModelRules(profile, { table = MODEL_RULES, ruleSwitch = parseModelRulesSwitch(undefined, table) } = {}) {
  const admitted = modelRulesAdmitted(profile);
  const gearProfile = { ...profile, declaredClass: admitted ? profile.declaredClass : 'unknown' };
  // Undeclared callers use only the unknown-class base; measured identity rows retain normal admission.
  const gearRows = profile?.ambiguous ? [] : table.filter(row => row.gearPolicy && ruleSwitch.keep(row.id)
    && modelRuleProblems(row).length === 0 && matched(row, gearProfile)
    && (admitted || Object.keys(row.match).every(key => ['class', 'complexity'].includes(key))));
  const specificity = row => (row.match.complexity ? 1 : 0) + (row.match.model ? 8 : row.match.family ? 4 : row.match.class ? 2 : 0);
  const gear = gearRows.reduce((best, row) => !best || specificity(row) > specificity(best) ? row : best, null);
  const gearFields = gear ? { gearPolicy: Object.freeze({ ...gear.gearPolicy }), gearPolicySource: `rule:${gear.id}` } : {};
  if (!admitted && (!profile?.complexity || profile.ambiguous)) return gear ? Object.freeze({ ...NO_RULES, ...gearFields }) : NO_RULES;
  const rows = table.filter(row => MODEL_RULE_KINDS.some(kind => kind !== 'gearPolicy' && row[kind] !== undefined)
    && ruleSwitch.keep(row.id) && matched(row, profile)
    && (row.driveMode === undefined || profile.complexity)
    && (admitted || Object.keys(row.match).every(key => key === 'complexity')));
  if (!rows.length) return gear ? Object.freeze({ ...NO_RULES, ...gearFields }) : NO_RULES;
  const levers = {}, bar = rows.find(row => row.replyClass);
  // Identity-specific measured rows beat the complexity-only base regardless of table order.
  const mode = rows.find(row => row.driveMode && Object.keys(row.match).some(key => key !== 'complexity'))
    ?? rows.find(row => row.driveMode);
  for (const row of rows) for (const [lever, on] of Object.entries(row.levers ?? {})) levers[lever] ??= Object.freeze({ on, rule: row.id });
  return Object.freeze({ ...gearFields, ids: Object.freeze(rows.map(row => row.id)),
    notes: Object.freeze(rows.filter(row => row.sessionNote).map(row => Object.freeze({ id: row.id, words: row.sessionNote }))),
    refusals: Object.freeze(rows.filter(row => row.afterRefusals).map(row => Object.freeze({ id: row.id, count: row.afterRefusals.count, words: row.afterRefusals.next }))),
    levers: Object.keys(levers).length ? Object.freeze(levers) : null,
    replyClass: bar?.replyClass ?? null, replyRule: bar?.id ?? null,
    ...(mode && profile.complexity ? { driveMode: Object.freeze({ mode: mode.driveMode, complexity: profile.complexity,
      source: `rule:${mode.id}`, reason: DRIVE_RULE_REASONS[profile.complexity], evidence: Object.freeze([mode.id]) }) } : {}) });
}

// The raw routes the words point to: a refusal of one counts for nothing, and their success ends a stuck run.
const RAW_ROUTES = Object.freeze(['navigate', 'back', 'forward', 'eval']);
// Smart ops: the public acts that work from the page's words. Account and broker commands are never among them.
export const MODEL_RULE_SMART_OPS = Object.freeze(LEVER_FOLLOWUP_ROOTS.filter(op => !RAW_ROUTES.includes(op)));
// The roots a rule may speak on: the public roots the levers already admit. Integrity, account and broker roots stay out.
const PUBLIC_ROOTS = new Set([...Object.values(LEVER_OPERATION_TABLE).flat(), ...LEVER_FOLLOWUP_ROOTS]);
const isPublic = command => command?.identityId === undefined && command?.replay === undefined;
export const modelRuleSpeaks = command => isPublic(command) && PUBLIC_ROOTS.has(command?.op);

// What counts toward afterRefusals: the page simply did not offer the thing. A closed list of reply shapes, not a list
// of what is left out, and each shape names every field it may carry. So a refusal of any other kind (a secret guard, a
// consent, a credential, a wall, or one not yet written) cannot count by default, whether it arrives as a new value or
// a new field. Allowed fields still carry the page's own words, so this list only arms the advice: the advice itself must
// hold on a page that refused the caller. It grows with evidence, as the rule table does.
const REPLY_FRAME = Object.freeze(['ok', 'id', 'action', 'candidateOnly', 'kernelEpoch', 'next', 'schema', 'session', 'timing', 'warnings', '_landed', '_landedSite']);
export const PAGE_MISSES = Object.freeze([
  // L5, N1: nothing on the page says those words, and the whole page was looked at.
  Object.freeze({ when: reply => reply.matched === 0 && reply.truncated !== true,
    fields: Object.freeze(['activated', 'available', 'blocking', 'candidates', 'filled', 'hovered', 'matched', 'nearest', 'scanned', 'sent', 'truncated']) }),
  // L5: the control was there, and pressing it did nothing.
  Object.freeze({ ops: Object.freeze(['clickPhrase']), when: reply => reply.reason === 'activation_unconfirmed' && reply.activated === false,
    fields: Object.freeze(['activated', 'blocking', 'context', 'effect', 'forced', 'matched', 'reason', 'scanned', 'truncated', 'via']) }),
  // L5: nothing on the layer closes it.
  Object.freeze({ ops: Object.freeze(['dismiss']), when: reply => Array.isArray(reply.closed) && reply.closed.length === 0 && reply.unconfirmed === true,
    fields: Object.freeze(['blocking', 'closed', 'error', 'stillCovering', 'unconfirmed']) }),
]);
// A page's own panel only. A consent, advertising-block or newsletter layer, or one that agrees to something on closing, is no miss.
const PAGE_LAYER_FIELDS = Object.freeze(['box', 'close', 'controls', 'kind', 'modal', 'name', 'says']);
const pageLayer = layer => layer === undefined
  || record(layer) && layer.kind === 'dialog' && Object.keys(layer).every(key => PAGE_LAYER_FIELDS.includes(key));
const pageMiss = (op, reply) => PAGE_MISSES.some(({ ops, when, fields }) => (!ops || ops.includes(op)) && when(reply)
  && Object.keys(reply).every(key => REPLY_FRAME.includes(key) || fields.includes(key)))
  && pageLayer(reply.blocking) && pageLayer(reply.stillCovering);

// 'refused' (a smart op the page did not offer), 'other' (any other smart op ok:false: it does not count, and it restarts
// the run, so the words never follow a guard's refusal), 'succeeded' (any public act answered ok), or null for all
// else: reads, help, finish and verify neither count nor reset, because a stuck model reads help between its attempts.
export function refusalOutcome(command, reply, { malformed = false } = {}) {
  if (malformed || !isPublic(command)) return null;
  const smart = MODEL_RULE_SMART_OPS.includes(command?.op);
  if (reply?.ok === true) return smart || RAW_ROUTES.includes(command?.op) ? 'succeeded' : null;
  if (!smart || reply?.ok !== false) return null;
  return pageMiss(command.op, reply) ? 'refused' : 'other';
}
// A failed eval or typed address, for any reason: the advice points at those routes, so it is spent for the session.
export const rawRouteFailed = (command, reply) => ['eval', 'navigate'].includes(command?.op) && reply?.ok === false;
export const replyHasNext = reply => reply?.next !== undefined && reply.next !== null && reply.next !== '';
// Whether a rule's bar changed this delivered cut: the plan at both classes, on the weight the cut reports. Only a cut
// shows the person's setting was adaptive, so a looser bar that spared a reply goes uncredited: under-reporting drops
// a pair, and false credit would keep a bad one.
export function replyBarChanged(command, reply, ruleClass, otherClass) {
  const cut = ['read', 'extract'].includes(command?.op) && reply?.more !== undefined ? [command.op, reply, command]
    : ['read', 'extract'].includes(reply?.view?.op) && reply.view.more !== undefined
      ? [reply.view.op, reply.view, record(command?.then?.[reply.view.op]) ? command.then[reply.view.op] : command?.then] : null;
  if (cut === null) return false;
  const [op, answer, ask] = cut;
  // The caller's own amount or place wins at every class, as it does in the reply itself.
  const asked = Object.fromEntries(['limit', 'from', 'offset', 'pages', 'positions', 'keys'].filter(key => record(ask) && ask[key] !== undefined).map(key => [key, ask[key]]));
  const weight = op === 'read' ? { textChars: answer.of ?? (answer.more.from ?? 0) + (answer.more.characters ?? 0) } : { rows: (answer.shown ?? 0) + (answer.more.rows ?? 0) };
  const plan = cls => JSON.stringify(adaptiveReply({ op, asked, weight, class: cls, setting: 'adaptive' }));
  return plan(ruleClass) !== plan(otherClass);
}

// help's index and hello say the rules in force for this caller: one line after the topics. Nothing without a rule.
export function modelRulesLine(ids, { table = MODEL_RULES, ruleSwitch = null } = {}) {
  const named = ids.map(id => `${id}${table.find(row => row.id === id)?.provisional === true ? ' (provisional)' : ''}`);
  return named.length ? `model rules in force: ${named.join(', ')}${ruleSwitch?.invalid ? ` · APC_MODEL_RULES ${ruleSwitch.invalid}: ${ruleSwitch.value}` : ''}` : '';
}
export function helpWithModelRules(help, ids, { base, ...options } = {}) {
  const line = modelRulesLine(ids, options);
  if (!line || help?.ok !== true || !Array.isArray(help.topics)) return help;
  return { ...help, text: `${help.text ?? base ?? help.topics.join('\n')}\n\n${line}`, modelRules: ids };
}
