// fc1.0: only ff1 facts participate. Addresses and asked words are not inputs.
import { FAILURE_OPS, FAILURE_READ_OPS, FAILURE_ERROR_TEMPLATES } from './failure-facts.mjs';
import codes from './failure-codes.json' with { type: 'json' };

// fc1.1 (INTEG30, 27 Oct 2026): an ok reply whose unreadable reading has a landing (new_document landing, pending, same or
// other site) or whose click removed its own control is no longer classed unconfirmed (CLICKCONF23, FC-0099); records of
// both versions stay valid.
// fc1.2 (PAIR29, 29 Oct 2026): an act the agent's own named read confirmed (`confirmed: true`) is never classed
// unconfirmed or no_effect, whatever its derived reading; one whose named read did not hold within its time is
// `unconfirmed.confirmation_not_observed`. Additive: fc1.0 and fc1.1 records stay valid.
export const FAILURE_CLASSIFIER = Object.freeze({ version:['fc1','2'].join('.'), facts:'ff1', registry:'r1' });
const reads = op => FAILURE_READ_OPS.includes(op);
const acts = ['navigate','back','forward','clickPhrase','press','fill','check','submit','upload','drag','search','refine','advance',
  'dismiss','dismissConsent','scroll','hover','eval','dispatch','runFlow','identityNavigate','identityLogin','identityConnect','click'];
const opName = value => FAILURE_OPS.includes(value) ? value : 'unknown';
const own = (object,key) => Object.prototype.hasOwnProperty.call(object,key);
const count = value => Number.isSafeInteger(value) && value >= 0 ? value : 0;
const list = value => Array.isArray(value) ? value : [];

function incomplete(facts) {
  if (facts.cut === 'frames' || facts.look?.cut === 'frames') return 'frames';
  if (facts.cut === 'time' || facts.look?.cut === 'time') return 'time';
  if (facts.refused === 'look_bounded' || facts.look?.truncated === true) return typeof facts.look?.scanned === 'number' ? 'regions' : 'incomplete';
  return null;
}
function notActivated(facts) {
  return ['activation_unconfirmed','activation_deadline','control_replaced','target_replaced','focus_elsewhere','focus_unconfirmed','key_unconfirmed','disabled'].includes(facts.reason)
    ? facts.reason : facts.disabled ? 'disabled' : 'activation_unconfirmed';
}
function unconfirmed(facts) {
  if (facts.reason === 'confirmation_not_observed') return 'confirmation_not_observed';
  if (facts.errorTpl === ['rx:clickPhrase','unconfirmed','pager'].join('.')) return 'pager';
  if (facts.effect?.reading === 'unreadable' || facts.reason === 'effect_unreadable') return 'effect_unreadable';
  if (['widget_state_unconfirmed','widget_state_unchanged','widget_state','control_state_unconfirmed','reverted'].includes(facts.reason)) return 'widget_state';
  if (['pager_unconfirmed','pager','pager_state_unconfirmed','pager_did_not_change'].includes(facts.reason)) return 'pager';
  if (['other_member','other_member_unconfirmed','other_member_changed','other_member_chosen'].includes(facts.reason)) return 'other_member';
  if (['image_effect_unconfirmed','image_effect'].includes(facts.reason)) return 'image_effect';
  if (['value_readback_unconfirmed','value_changed_after_key','key_delivery_unconfirmed','value_readback'].includes(facts.reason)) return 'value_readback';
  return 'outcome_uncertain';
}
function noMatch(facts) {
  if (facts.hidden) return 'hidden';
  if (facts.asText) return 'as_text';
  if (facts.relations?.openedWindow) return 'opened_window';
  if (facts.relations?.currentPage) return 'current_page';
  if (facts.disabled) return 'disabled_only';
  if (facts.phraseShape === 'instruction') return 'instruction_phrase';
  if (facts.args?.within !== undefined && facts.args.within !== 'absent' && facts.args.within !== 'str0') return 'scoped';
  if (facts.nearest > 0) return 'nearest';
  if (facts.candidates?.n > 0) return 'candidates';
  return 'no_candidates';
}
function ambiguous(facts) {
  if (facts.sameDestination > 1) return 'same_destination';
  const regions = facts.candidates?.regions ?? {};
  if (facts.exactLabels > 1 && Object.values(regions).filter(value => value > 0).length > 1) return 'same_label_sections';
  if (facts.contextOnly > 1) return 'context_only';
  if (facts.relations?.partialWords) return 'partial_words';
  if (typeof facts.shown === 'number' && facts.matched > facts.shown) return 'over_shown';
  if (Object.values(regions).filter(value => value > 0).length === 1) return 'same_region';
  return 'mixed_region';
}
function covered(facts) {
  if (facts.cover?.consent === true || facts.cover?.layer === 'consent') return 'consent';
  if (facts.cover?.inFrame === true || facts.cover?.layer === 'frame') return 'frame';
  return ['adblock','newsletter','dialog','content'].includes(facts.cover?.layer) ? facts.cover.layer : facts.cover?.modal ? 'dialog' : 'content';
}
function templateDetail(facts,op) {
  if (typeof facts.errorTpl !== 'string' || !facts.errorTpl.startsWith('rx:')) return null;
  const id = facts.errorTpl.slice(3);
  if (id === ['deadline','page_action'].join('.')) return {family:'deadline',detail:'page_action'};
  if (id === ['deadline','watchdog'].join('.')) return {family:'deadline',detail:'watchdog'};
  const parts = id.split('.');
  if (parts[0] !== op) return null;
  if (FAILURE_ERROR_TEMPLATES.some(row => row.id === id) || (op === 'eval' && ['syntax','reference','type','other'].includes(parts[2]))) return {family:parts[1],detail:parts.slice(2).join('.')};
  return null;
}
function argsDetail(facts,op) {
  const tpl = templateDetail(facts,op);
  if (tpl?.family === 'args') return tpl.detail;
  if (op === 'unknown' || facts.code === 'invalid_command') return 'unknown_op';
  if (facts.argsUnknown?.keys?.length || facts.argsUnknown?.other > 0) return facts.ok === false ? 'unsupported_key' : 'ignored_key';
  if (facts.args?.then !== undefined && !['describe','read','extract','find','waitFor','scan','absent'].includes(facts.args.then)) return 'then';
  if (op === 'finish') {
    if (!facts.args?.text && !facts.args?.what && !facts.args?.ref && !facts.args?.refs || facts.args?.text === 'str0') return 'empty_answer';
    for (const key of ['text','what','from','close','ref','refs']) if (facts.args?.[key] !== undefined) {
      const shape = facts.args[key];
      if (key === 'from' && shape !== 'int' || key === 'close' && shape !== 'bool' || ['text','what','ref'].includes(key) && !['str','strL'].includes(shape) && !shape.startsWith('arr:')) return `shape.${key}`;
    }
  }
  if (op === 'eval' && !facts.args?.source && !facts.args?.expression) return 'no_source';
  if (op === 'press' && facts.args?.key === 'other') return ['shape','key'].join('.');
  const required = {clickPhrase:'phrase',fill:'label',check:'phrase',search:'text',find:'text',hover:'phrase',drag:'phrase',press:'key',readData:'url',download:'url'}[op];
  if (required && (!facts.args?.[required] || ['absent','str0'].includes(facts.args[required]))) return 'missing_required';
  // FRONTDOOR23 FC-0094: only closed shape facts, never the dialog's words.
  if (facts.args?.dialog !== undefined && !['accept','dismiss','absent'].includes(facts.args.dialog)
    && !/^obj:[0-9]+$/u.test(facts.args.dialog)) return 'shape.dialog';
  return ['shape','other'].join('.');
}

export function failureClass(input) {
  let facts = input && typeof input === 'object' ? input : {};
  if (facts.textDerived === false) facts = { ...facts, errorTpl: undefined, tpl: undefined };
  const op = opName(facts.op), tags = [];
  const cut = incomplete(facts), recovered = facts.recovered;
  if (recovered?.kind) tags.push('recovered');
  if (cut && !reads(op)) tags.push(`look_incomplete.${cut}`);
  const result = (family,detail) => ({id:`${op}.${family}${detail ? `.${detail}` : ''}`,op,family,...(detail ? {detail} : {}),
    quiet:facts.ok !== false && facts.delivered === true, reported:facts.ok === false && facts.delivered === true,
    tags, v:FAILURE_CLASSIFIER.version});
  if (facts.delivered === false) return result('delivery','failed');
  if (facts.code === 'page_busy') return result('busy', `page.${facts.acted === true ? 'acted' : facts.acted === false ? 'not_acted' : 'unconfirmed'}`);
  const session = {session_leased:'leased',session_deadline:'deadline',session_deadline_close:'deadline',client_gone:'client_gone',
    rate_limited:'rate_limited',session_rate_limited:'rate_limited',session_changed:'changed'}[facts.code];
  if (session) return result('session',session === 'client_gone' ? `client_gone.${['queue','gesture','search','click','settle','view','navigate','load','act','not_begun'].includes(facts.phase) ? facts.phase : 'act'}` : session);
  const kernel = {kernel_lost:'lost',kernel_failed:'failed',browser_kernel_failed:'failed',page_restore_failed:'restore_failed',
    page_restore_limit:'restore_limit',page_keeps_crashing:'keeps_crashing',page_lost:'page_lost'}[facts.code];
  if (kernel) return result('kernel',kernel);
  // An op the account lane does not carry, sent with identityId (ACCTEVAL): a
  // gap of the lane, classed before and apart from a mistake in the arguments.
  if (facts.ok === false && facts.code === 'unsupported_on_lane') return result('lane','not_on_account_lane');
  // The person's switch for eval on the account lane (engine.accountLane.eval): a
  // refused state of the lane, never an eval's page error.
  if (facts.ok === false && facts.code === 'identity_page_eval_off') return result('refused_state','identity_page_eval_off');
  // Structured ingress errors take priority over incidental words in help text
  // (for example, timeoutMs in an invalid waitFor argument).
  if (facts.ok === false && ['invalid_command','invalid_parameters','page_action_input_invalid','unsupported_parameter','unsupported_key'].includes(facts.code))
    return result('args',argsDetail(facts,op));
  if (facts.code === 'op_deadline') return result('deadline',`op_deadline.${['queue','gesture','search','click','settle','view','navigate','load','act'].includes(facts.phase) ? facts.phase : 'act'}`);
  if (['op_watchdog','watchdog','operation_watchdog'].includes(facts.code)
    || facts.ok === false && facts.errorTpl === ['rx:deadline','watchdog'].join('.')) return result('deadline','watchdog');
  if (['page_action_deadline','browser_kernel_renderer_unresponsive','renderer_unresponsive','page_evaluation_deadline','page_action_timeout'].includes(facts.code)
    || facts.ok === false && facts.errorTpl === ['rx:deadline','page_action'].join('.')) return result('deadline','page_action');
  if (op === 'unknown') return result('args','unknown_op');
  if (['retry_after_ok','look_loop'].includes(facts.seq?.kind)) return result('sequence',facts.seq.kind);
  // A wall is deliberately a boundary class. It never consults protected codes.
  if (facts.blocked || facts.walled || facts.status === 'blocked') return result(op === 'search' ? 'absent' : 'navigation',op === 'search' ? ['search_field','walled'].join('.') : 'walled');
  const tpl = facts.ok === false ? templateDetail(facts,op) : null;
  // fillByLabel confirms delivery through matched/filled/unconfirmed, without
  // the activated flag used by press/click receipts.
  const actConfirmed = facts.activated === true || op === 'fill' && facts.activated === undefined && facts.matched === 1;
  if (facts.ok !== false) {
    if (recovered?.kind && ['page_rotated','browser_relaunched','owner_restarted'].includes(recovered.kind)
      && ['crash','oom','target_closed','deadline'].includes(recovered.cause)) return result('recovered',`${recovered.kind}.${recovered.cause}`);
    if (op === 'finish' && facts.bounded) return result('bounded_accept','words_not_shown');
    if (facts.viewFailed) return result('view_failed',codes.includes(facts.viewCode) ? facts.viewCode : 'unknown');
    if (facts.lane !== 'account' && acts.includes(op) && facts.activated === true
      && (['nothing','none','unchanged','no_effect'].includes(facts.effect?.reading) || facts.effect?.changed === false)
      && facts.landed === 'none' && !facts.appeared && !facts.opened && !facts.dialogs && facts.confirmed !== true) return result('no_effect','nothing');
    const unreadableWithoutLanding = facts.confirmed !== true && facts.effect?.reading === 'unreadable'
      && (facts.landed === 'none' || facts.landed === undefined)
      && !String(facts.effect?.why ?? '').split(', ').some(why => ['new_document','target_gone'].includes(why));
    if (actConfirmed && facts.confirmed !== true && (facts.unconfirmed || unreadableWithoutLanding)) return result('unconfirmed',unconfirmed(facts));
    if (op === 'search' && facts.noResults) return result('search_quiet','no_results');
    if (op === 'search' && ['link','navigation','visible_link','search_link'].includes(facts.via)) return result('search_quiet','via_link');
    if (facts.argsUnknown?.keys?.length || facts.argsUnknown?.other > 0) return result('args','ignored_key');
    if (cut && reads(op)) return result('look_incomplete',cut);
    // This quiet observation must not mask any action or reading failure.
    // Text nobody saw produces no failure row and no turns-lost inflation.
    if (facts.rate?.warned === true) {
      if (['s429','s503'].includes(facts.rate.status)) return result('rate_warning','http');
      if (['shown','gone'].includes(facts.rate.seen)) return result('rate_warning',facts.rate.seen);
    }
    return null;
  }
  if (tpl?.family === 'args') return result('args',argsDetail(facts,op));
  if (op === 'fill' && ['shown_amount_differs','no_shown_amount'].includes(facts.reason)) return result('unconfirmed',facts.reason);
  if (op === 'upload' && facts.reason === 'drop_geometry_unverified') return result('refused_state','drop_geometry_unverified');
  // only_agree is English-only. It is not accepted as a refused value.
  if (facts.refused && facts.refused !== 'look_bounded' && facts.refused !== 'only_agree' && codes.includes(facts.refused)) return result('refused_state',facts.refused);
  if (/^broker[A-Z]/u.test(op) && typeof facts.code === 'string' && codes.includes(facts.code)) return result('refused_state',facts.code);
  if (cut && reads(op) && !['finish','waitFor','refine'].includes(op)) return result('look_incomplete',cut);
  if (facts.reason === 'control_covered' || facts.cover && (facts.activated === false && facts.matched === 1 || op === 'finish')) return result('covered',covered(facts));
  if (facts.matched > 1) return result('ambiguous',ambiguous(facts));
  if (facts.matched === 0 && !['finish','waitFor','refine','search','scroll'].includes(op)) return result('no_match',noMatch(facts));
  if (op === 'drag') {
    if (facts.matched === 1 && facts.toMatched === 0) return result('no_match',noMatch(facts));
    if (facts.toMatched > 1) return result('ambiguous',ambiguous({ ...facts, matched:facts.toMatched }));
  }
  if (op === 'finish') {
    if (facts.bounded) return result('bounded_accept','words_not_shown');
    if (facts.missingWords === 'list') return result('not_met',['words_missing','list'].join('.'));
    if (facts.missingWords === 'text') return result('not_met',['words_missing','text'].join('.'));
    if (tpl?.family === 'not_met') return result(tpl.family,tpl.detail);
    return result('not_met',facts.unconfirmed ? 'unmet_condition' : facts.args?.what ? 'list_not_ok' : 'unmet_condition');
  }
  if (op === 'waitFor') return result('not_met',facts.settled ? 'settled' : facts.cut === 'frames' ? 'frames_unread' : facts.met === false ? 'timeout' : 'unknown');
  if (op === 'refine') return result('not_met','partial_hold');
  if (facts.matched > 0 && facts.activated === false) return result('not_activated',notActivated(facts));
  if (actConfirmed && facts.confirmed !== true && (facts.unconfirmed || facts.acted === 'unconfirmed')) return result('unconfirmed',unconfirmed(facts));
  if (op === 'search' && (tpl?.family === 'absent' || facts.matched === 0)) return result('absent','search_field');
  if (op === 'dismiss') {
    if (tpl?.detail === 'only_agree') return result('refused_state','only_agree');
    if (tpl?.family === 'absent') return result('absent','close_control');
    if (facts.cover?.stillCovering) return result('layer_remains',facts.cover.layer ?? 'content');
    if (tpl?.family === 'layer_remains') return result(tpl.family,tpl.detail);
  }
  if (op === 'scroll') return result('absent',facts.cut === 'frames' || facts.args?.frame ? 'frame' : 'scroll_target');
  if (tpl) return result(tpl.family,tpl.detail);
  if (op === 'eval') return result('page_error','other');
  if (facts.failedCalls?.['5xx'] > 0 && ['navigate','back','forward'].includes(op)) return result('navigation',['http','5xx'].join('.'));
  if (facts.failedCalls?.['4xx'] > 0 && ['navigate','back','forward'].includes(op)) return result('navigation',['http','4xx'].join('.'));
  if (op === 'drag' && facts.matched === 1 && facts.activated === true && facts.effect?.reading === 'nothing'
    && facts.lane !== 'account' && facts.landed === 'none' && !facts.appeared && !facts.opened && !facts.dialogs) return result('no_effect','nothing');
  return result('unmapped',facts.textDerived === false ? null : `t${typeof facts.tpl === 'string' && /^[0-9a-f]{16}$/u.test(facts.tpl) ? facts.tpl.slice(0,8) : '00000000'}`);
}

// Rows enumerate named representative leaves and their applicable operations.
// Digest- and code-parameterized leaves use the same finite family/detail grammar.
const registry = [];
function add(op,family,detail,requirements = [],since = ['fc1','0'].join('.')) {
  if (family === 'args' && (op === 'unknown' && detail !== 'unknown_op'
    || detail === 'missing_required' && ['eval','finish','extract'].includes(op))) return;
  const id = `${op}.${family}.${detail}`;
  if (registry.some(row => row.id === id)) return;
  const row = { id,family,since,facts:requirements,parent:`${op}.${family}` };
  const template = FAILURE_ERROR_TEMPLATES.find(item => item.id === id);
  if (template) { row.anchor = template.anchor; row.rx = template.rx; }
  registry.push(row);
}
for (const op of ['clickPhrase','fill','submit','hover','check','press','drag','upload','click']) {
  for (const detail of ['no_candidates','candidates','as_text','hidden','nearest','opened_window','current_page','instruction_phrase','disabled_only','scoped']) add(op,'no_match',detail,['matched']);
  for (const detail of ['same_destination','same_label_sections','context_only','partial_words','over_shown','same_region','mixed_region']) add(op,'ambiguous',detail,['matched']);
  for (const detail of ['consent','dialog','newsletter','adblock','frame','content']) add(op,'covered',detail,['cover']);
  for (const detail of ['activation_unconfirmed','activation_deadline','control_replaced','target_replaced','focus_elsewhere','focus_unconfirmed','key_unconfirmed','disabled']) add(op,'not_activated',detail,['activated']);
  // The internal account alias has no public task-recorder act vocabulary and
  // never has Chrome effect evidence. Its representative rows cover matching.
  if (op !== 'click') {
    for (const detail of ['widget_state','pager','other_member','image_effect','value_readback','effect_unreadable','outcome_uncertain']) add(op,'unconfirmed',detail,['activated','unconfirmed']);
    add(op,'unconfirmed','confirmation_not_observed',['activated','unconfirmed','reason'],'fc1.2');
    add(op,'no_effect','nothing',['effect','landed']);
  }
}
for (const op of ['read','describe','find','scan','extract','text']) for (const detail of ['time','regions','frames','incomplete']) add(op,'look_incomplete',detail,['look']);
for (const detail of ['settled','timeout','frames_unread','unknown']) add('waitFor','not_met',detail);
for (const detail of [['words_missing','list'].join('.'),['words_missing','text'].join('.'),'list_short','unmet_condition','list_not_ok']) add('finish','not_met',detail);
add('finish','bounded_accept','words_not_shown'); add('refine','not_met','partial_hold');
add('upload','refused_state','drop_geometry_unverified',['reason']);
for (const detail of ['consent','dialog','newsletter','adblock','frame','content']) add('finish','covered',detail);
for (const detail of ['search_field',['search_field','walled'].join('.')]) add('search','absent',detail);
for (const detail of ['consent','dialog','newsletter','adblock','frame','content']) add('search','covered',detail);
for (const detail of ['no_results','via_link']) add('search','search_quiet',detail);
for (const detail of ['syntax','reference','type','other','no_value']) add('eval','page_error',detail);
for (const detail of ['scroll_target','frame']) add('scroll','absent',detail);
for (const detail of ['adblock','consent','newsletter','dialog','frame','content']) add('dismiss','layer_remains',detail);
for (const op of ['clickPhrase','describe','eval','navigate']) {
  add(op,'delivery','failed');
  for (const detail of ['lost','failed','restore_failed','restore_limit','keeps_crashing','page_lost']) add(op,'kernel',detail);
  for (const detail of ['leased','deadline',['client_gone','act'].join('.'),'rate_limited','changed']) add(op,'session',detail);
  for (const detail of [['op_deadline','act'].join('.'),['op_deadline','view'].join('.'),'watchdog','page_action']) add(op,'deadline',detail);
  for (const kind of ['page_rotated','browser_relaunched','owner_restarted']) for (const cause of ['crash','oom','target_closed','deadline']) add(op,'recovered',`${kind}.${cause}`);
}
for (const op of ['clickPhrase','search','fill']) for (const detail of ['acted','not_acted','unconfirmed']) add(op,'busy',`page.${detail}`,['code','acted']);
for (const op of ['clickPhrase','click','fill','check','press','submit','upload','dispatch','drag','hover','scroll',
  'dismiss','dismissConsent','refine','search','advance']) for (const detail of ['shown','gone','http']) add(op,'rate_warning',detail,['rate']);
for (const op of ['clickPhrase','describe','extract']) for (const detail of ['retry_after_ok','look_loop']) add(op,'sequence',detail,[['seq','kind'].join('.')]);
for (const op of ['navigate','back','forward']) for (const detail of [['http','4xx'].join('.'),['http','5xx'].join('.'),'walled']) add(op,'navigation',detail);
for (const op of ['clickPhrase','fill','eval','press','finish','extract','unknown']) {
  for (const detail of ['unknown_op','unsupported_key','ignored_key','missing_required','then',['shape','other'].join('.')]) add(op,'args',detail);
}
// The ops an agent most often sends to an account with identityId that the lane
// does not carry (representative rows; every other op classes the same way).
for (const op of ['search','waitFor','dismiss','back','settle','localStorage','readData','frameworkState']) add(op,'lane','not_on_account_lane',['code']);
add('eval','refused_state','identity_page_eval_off',['code']);
add('brokerFill','refused_state','broker_reference_ambiguous',['code']);
add('brokerPrivateCopy','refused_state','broker_private_capture_invalid',['code']);
add('brokerPrivateCopy','refused_state','apc_broker_browser_port_target_not_unique',['code']);
for (const row of FAILURE_ERROR_TEMPLATES) { const [op,family,...detail] = row.id.split('.'); if (FAILURE_OPS.includes(op)) add(op,family,detail.join('.')); }
add('clickPhrase','args','shape.dialog',['code','args.dialog']);
add('clickPhrase','view_failed','invalid_parameters'); add('clickPhrase','unmapped','t01234567');
for (const detail of ['pick_out_of_range','list_identity_mismatch','several_windows','option_disabled','no_such_option','not_on_screen',
  'within_region_absent','too_many_to_tell_apart','date_format','not_a_number','too_long','activation_changed']) add('clickPhrase','refused_state',detail);
export const FAILURE_CLASSES = Object.freeze(registry.map(row => Object.freeze(row)));
