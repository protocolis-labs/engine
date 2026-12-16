import { NEEDLE_SOURCES, ROUTE_WORDS, HOST_WORDS } from './failure-address.mjs';
import vocabulary from './failure-vocabulary.json' with { type:'json' };
import codes from './failure-codes.json' with { type:'json' };
import { FAILURE_ERROR_TEMPLATES } from './failure-facts.mjs';
import { ACT_PROBE_FORMS, ACT_PROBE_WHY, ACT_PROBE_BUCKETS, actProbeError } from './act-probe.mjs'; // COLLECT32
import { ACT_ROLES, ACT_WIDGETS, ACT_STATE_SOURCES, ACT_VIAS, ACT_CONTEXTS, ACT_SHAPE_SOURCES, ACT_LEARNED, ACT_LISTED, ACT_REGIONS, ACT_NEAR, ACT_FORM_CLASSES, ACT_ROUTES, ACT_ROUTE_OPS, ACT_ROUTE_PREFERABLE, ACT_ROUTE_BY } from './act-record.mjs';
import { REQUEST_PAIRING_SOURCES, REQUEST_PAIRING_SETTLEMENTS, REQUEST_PAIRING_RELATIONS, REQUEST_PAIRING_FORMS, REQUEST_PAIRING_VERDICTS } from './request-pairing-record.mjs'; // BUNDLE31
// Call after validation. Ordinary account records are hints for masking, not
// independent proof intents: they must remain subject to normal retention.
export const failureRecordCarriesAccountProof = record => record?.cls?.id === 'log.disabled.failure_log_account_proof'
  || !!(record?.kind === 'event' && record.lane === 'account' && record.where?.site)
  || !!(record?.op?.lane === 'account' && record.where?.site)
  || !!record?.rows?.some(row => row.lane === 'account' && row.site);
// Only these records can be the sole durable membership/refusal evidence.
export const failureRecordIsMembershipProof = record => record?.cls?.id === 'log.disabled.failure_log_account_proof'
  || !!(record?.kind === 'tally' && record.calls === 0 && record.turns === 0 && record.rows?.length > 0
    && record.rows.every(row => row.lane === 'account' && row.site && row.n === 0));
const object = x => x !== null && typeof x === 'object' && !Array.isArray(x);
const int = x => Number.isSafeInteger(x) && x >= 0;
const num = x => typeof x === 'number' && Number.isFinite(x) && x >= 0;
const bool = x => typeof x === 'boolean';
const choice = values => x => values.includes(x);
const rx = pattern => x => typeof x === 'string' && pattern.test(x);
const nullable = schema => ({nullable:schema});
const op = x => x === 'unknown' || Object.hasOwn(NEEDLE_SOURCES, x) || vocabulary.opAliases.includes(x);
const engineKeys = [...new Set([...Object.values(NEEDLE_SOURCES).flatMap(x => Object.keys(x)),...vocabulary.aliases,
  ...'op id lease expect presentation consumerId clientAgentId invocationId agentModel environmentModel settingsModel agentEffort hostfacts batchIndex batchSize outputPrefix hostCtx metaDropped metadataReasons replay'.split(' ')])];
const key = x => engineKeys.includes(x);
const code = x => codes.includes(x);
const reasonCodes = x => typeof x === 'string' && x.split(', ').every(code);
const tier = choice(['light','standard','strong','unknown']);
const lane = choice(['chrome','account']);
const family = choice('args lane no_match ambiguous covered not_activated unconfirmed no_effect refused_state rate_warning look_incomplete not_met absent layer_remains view_failed deadline busy kernel recovered navigation session page_error bounded_accept search_quiet sequence delivery client unmapped log'.split(' '));
const hex4 = rx(/^[0-9a-f]{4}$/u), hex8 = rx(/^[0-9a-f]{8}$/u), hex16 = rx(/^[0-9a-f]{16}$/u);
const id = rx(/^f1-[0-9a-f]{8}-[0-9a-z]{7,20}-[0-9a-z]{1,16}$/u);
const at = rx(/^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z$/u);
const identifier = rx(/^[A-Za-z0-9._-]{1,64}$/u);
const details = {
  args:'unknown_op unsupported_key ignored_key missing_required then empty_answer no_source',
  lane:'not_on_account_lane',
  no_match:'no_candidates candidates as_text hidden nearest opened_window current_page instruction_phrase disabled_only scoped error_page',
  ambiguous:'same_destination same_label_sections context_only partial_words over_shown same_region mixed_region',
  covered:'consent dialog newsletter adblock frame content own_panel closed_panel hover_panel reopen_failed reopen_refused unshown',
  not_activated:'activation_unconfirmed activation_deadline control_replaced target_replaced focus_elsewhere focus_unconfirmed key_unconfirmed disabled',
  unconfirmed:'widget_state pager other_member image_effect value_readback effect_unreadable outcome_uncertain shown_amount_differs no_shown_amount confirmation_not_observed',
  no_effect:'nothing text',look_incomplete:'time regions frames frames_unread incomplete',
  rate_warning:'shown gone http',
  not_met:'settled timeout frames_unread unknown words_missing.list words_missing.text list_short unmet_condition list_not_ok partial_hold',
  absent:'search_field search_field.walled close_control scroll_target frame',
  layer_remains:'adblock consent newsletter dialog frame content chrome contradicted',
  deadline:'watchdog page_action',busy:'page.acted page.not_acted page.unconfirmed',kernel:'lost failed restore_failed restore_limit keeps_crashing page_lost',
  navigation:'walled http.4xx http.5xx pending',session:'leased deadline rate_limited page_busy changed',
  page_error:'syntax reference type other no_value',bounded_accept:'words_not_shown',search_quiet:'no_results via_link',
  sequence:'retry_after_ok look_loop',delivery:'failed',client:'no_session unreachable no_answer.first no_answer.resent restart_timeout not_json not_object',
};
const disabledCodes = 'construct_failed failure_log_disk_floor failure_log_key_corrupt failure_log_account_proof failure_log_root_in_repo failure_log_root_symlink failure_log_root_synced failure_log_run_token failure_log_segment_collision failure_log_write write_error enospc eacces'.split(' ');
const detailAllowed = (family,detail) => (details[family]?.split(' ') ?? []).includes(detail)
  || family==='args' && detail.startsWith('shape.') && (detail==='shape.other'||engineKeys.includes(detail.slice(6)))
  || family==='refused_state' && (detail==='only_agree'||codes.includes(detail))
  || family==='view_failed' && (detail==='unknown'||codes.includes(detail))
  || family==='deadline' && /^op_deadline\.(?:queue|gesture|search|click|settle|view|navigate|load|act)$/u.test(detail)
  || family==='session' && /^client_gone\.(?:queue|gesture|search|click|settle|view|navigate|load|act|not_begun)$/u.test(detail)
  || family==='recovered' && /^(?:page_rotated|browser_relaunched|owner_restarted)\.(?:crash|oom|target_closed|deadline)$/u.test(detail)
  || family==='navigation' && /^net\.(?:aborted|access_denied|address_invalid|address_unreachable|blocked_by_client|blocked_by_response|cert_authority_invalid|cert_common_name_invalid|cert_date_invalid|connection_aborted|connection_closed|connection_failed|connection_refused|connection_reset|connection_timed_out|empty_response|failed|http_response_code_failure|internet_disconnected|invalid_response|name_not_resolved|network_changed|proxy_connection_failed|ssl_protocol_error|timed_out|too_many_redirects|tunnel_connection_failed|unknown)$/u.test(detail)
  || family==='unmapped' && /^t[0-9a-f]{8}$/u.test(detail);
const classId = value => {
  if (typeof value !== 'string') return false;
  const parts = value.split('.');
  if (parts[0] === 'event') return /^(?:event\.kernel\.(?:loss(?:\.(?:crash|oom|target_closed|deadline))?|recovered(?:\.(?:page_rotated|browser_relaunched)\.(?:crash|oom|target_closed|deadline))?|failed)|event\.owner\.restarted\.(?:hung|signal|exited|other)|event\.session\.client_gone\.not_begun|event\.drain|event\.restart\.reopen)$/u.test(value);
  if (parts[0] === 'log') return value==='log.dropped'||value==='log.suppressed'||value.startsWith('log.disabled.')&&disabledCodes.includes(value.slice(13));
  // SHAPE29: a shape-level form promoted into the derived reads, or demoted (a `log` row carrying the shape key and its counts).
  if (parts[0] === 'shape') return value==='shape.promoted'||value==='shape.demoted';
  // ACTUATE30: a route of the click/check ladder promoted into the shape-level ranking, or demoted (a `log` row carrying the key and its counts).
  if (parts[0] === 'route') return value==='route.promoted'||value==='route.demoted';
  if (parts[0] === 'corpus') return value==='corpus.prior'; // CORPUS33: count-only cloud-prior adoption.
  if (parts.length === 2 && op(parts[0]) && parts[1] === 'unmapped') return true;
  return parts.length >= 3 && parts.length <= 6 && op(parts[0]) && family(parts[1]) && detailAllowed(parts[1],parts.slice(2).join('.'));
};
const tag = value => typeof value === 'string' && (/^(?:recovered|restarted|look_incomplete\.(?:frames|time|regions|frames_unread|incomplete)|derived)$/u.test(value));
const role = choice('control searchbox file password email number date time range submit reset button link textbox checkbox radio option switch menuitem menuitemradio menuitemcheckbox combobox listbox gridcell cell row columnheader rowheader slider spinbutton tab treeitem img image heading paragraph text select input textarea form dialog navigation main region generic document custom unknown none'.split(' '));
const htmlTag = value => typeof value === 'string' && ('a abbr address area article aside audio b base bdi bdo blockquote body br button canvas caption cite code col colgroup data datalist dd del details dfn dialog div dl dt em embed fieldset figcaption figure footer form h1 h2 h3 h4 h5 h6 head header hgroup hr html i iframe img input ins kbd label legend li link main map mark menu meta meter nav noscript object ol optgroup option output p picture pre progress q rp rt ruby s samp script search section select slot small source span strong style sub summary sup table tbody td template textarea tfoot th thead time title tr track u ul var video wbr custom'.split(' ').includes(value));
const site = value => value === null || typeof value === 'string' && (['loopback','ip','private-ip','private-host'].includes(value) || /^(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z0-9-]{2,63}$/u.test(value));
const path = value => value === null || typeof value === 'string' && value.length <= 256 && (value === '/' || value.split('/').slice(1).every(p => p === '…' || /^:(?:email|uuid|n|hash|token|id|typed|w|x|slug)$/u.test(p) || /^[a-z0-9_-]{1,24}$/u.test(p)));
const sub = value => typeof value === 'string' && (value === '' || value.split('.').every(p => p === ':x' || HOST_WORDS.includes(p)));
const shape = value => typeof value === 'string' && (/^(?:absent|str0|str|strL|numstr|jsonstr|int|num|bool|arr:(?:str|num|bool|obj|arr|mixed|empty|null|other|unknown):\d{1,6}|obj:\d{1,6}|other)$/u.test(value)
  || ['Enter','Escape','Tab','Shift+Tab','Space','Backspace','Delete','ArrowUp','ArrowDown','ArrowLeft','ArrowRight','PageUp','PageDown','Home','End'].some(key => value === `alias:${key}`)
  || ['describe','read','extract','find','waitFor','scan','top','bottom','up','down','left','right','accept','dismiss','compact','full','verbose','text','json','auto','Enter','Tab','Escape','Backspace','Delete','ArrowDown','ArrowUp','ArrowLeft','ArrowRight','PageUp','PageDown','Home','End','Space','Shift+Tab'].includes(value));
const errorTpl = value => FAILURE_ERROR_TEMPLATES.some(row => value === `rx:${row.id}`)
  || [['eval','page_error','syntax'],['eval','page_error','reference'],['eval','page_error','type'],['eval','page_error','other'],['deadline','page_action']].some(parts => value === `rx:${parts.join('.')}`);
const phraseShape = choice(['word','label','long','ordinal','instruction','selector','url','numeric','icon']);
const array = fn => ({array:fn});
const map = (keys, values) => ({mapKeys:keys,mapValues:values});
const fields = (optional, required = []) => ({fields:optional,required});
const delta = fields({keys:array(key),other:int},['keys','other']);
const recovery = fields({kind:choice(['page_rotated','browser_relaunched','owner_restarted']),cause:choice(['crash','oom','target_closed','deadline'])});
const area = fields({region:choice(['nav','dialog','main','page','unknown']),layer:choice(['adblock','consent','newsletter','dialog','frame','content','none']),frame:choice(['top','frame']),role,candidates:int},['region','layer','frame','role','candidates']);
const address = fields({scheme:choice(['http','https','file','data','blob','about','chrome','chrome-extension','moz-extension','extension']),site,sub,path,depth:int,query:int,hash:bool,port:bool,area},['site','path']);
const facts = fields({op,lane,delivered:bool,ok:bool,code,refused:code,reason:code,status:code,phase:code,codeDropped:bool,matched:int,toMatched:int,shown:x=>int(x)||bool(x),
  candidates:fields({n:int,regions:map(choice(['nav','dialog','main','page']),int),types:map(role,int),inFrames:int}),
  activated:bool,forced:bool,disabled:bool,unconfirmed:bool,confirmed:bool,acted:x=>bool(x)||code(x),settled:bool,
  effect:fields({reading:choice(['target_state','region_state','new_node','nothing','unreadable','none','unchanged','no_effect']),changed:bool,why:reasonCodes}),
  rate:fields({basis:choice(['notice.shown','notice.gone','http','http.document','repeat','backoff']),warned:bool,
    seen:choice(['shown','gone','unrendered']),fresh:bool,doc:choice(['own','frame','next']),status:choice(['s429','s503'])}),
  progress:choice(['document','path','target','state','value']),
  landed:choice(['none','pending','same_site','other_site']),appeared:bool,opened:int,dialogs:int,
  look:fields({scanned:x=>int(x)||bool(x),truncated:bool,cut:choice(['frames','time'])}),cut:choice(['frames','time']),
  cover:fields({layer:choice(['adblock','consent','newsletter','dialog','frame','content','none']),modal:bool,consent:bool,stillCovering:bool,tag:htmlTag,inFrame:bool}),
  asText:bool,hidden:bool,nearest:int,recovered:recovery,restored:fields({status:code}),restarted:bool,bounded:bool,met:x=>bool(x)||code(x),
  missingWords:choice(['list','text']),noResults:bool,via:code,blocked:bool,walled:bool,viewFailed:bool,viewCode:code,
  failedCalls:map(choice(['1xx','2xx','3xx','4xx','5xx','network','other','ok','failed','pending']),int),
  timing:fields({durationMs:num,queueMs:num}),args:map(key,shape),argsUnknown:delta,phraseShape,
  errorTpl,tpl:hex16,textDerived:x=>x===false,
  exactLabels:int,sameDestination:int,contextOnly:int,
  relations:fields({openedWindow:bool,currentPage:bool,partialWords:bool}),
  seq:fields({kind:choice(['retry_after_ok','look_loop']),prevOp:op,prevOk:bool,sameDoc:bool,readsSinceAct:int})},['op','lane','delivered']);
const cls = fields({id:classId,family,detail:rx(/^[a-z0-9_]+(?:\.[a-z0-9_]+){0,3}$/u),quiet:bool,reported:bool,tags:array(tag),v:choice(['fc1.0','fc1.1','fc1.2']),facts:rx(/^ff1\+r[1-9][0-9]*$/u)},['id']);
const common = {
  schema:choice(['apc-failure.v1']),kind:choice(['fail','event','client','close','tally','log','act','request']),id,at,
  build:fields({commit:rx(/^[0-9a-f]{7,40}$/u),source:choice(['env','stamp','git','package']),version:rx(/^[0-9]+\.[0-9]+\.[0-9]+(?:[-+][A-Za-z0-9.-]{1,40})?$/u)},['source','version']),
  run:fields({token:hex16,class:choice(['field','dev','diagnostic','heldout','unclassified']),tag:identifier,system:identifier,task:identifier,pass:x=>int(x)&&x<=99,kit:identifier}),
  host:fields({os:choice(['darwin','linux','win32','freebsd','openbsd','sunos','aix','android','unknown']),agent:choice(['claude-code','codex','opencode','hermes','goose','gemini-cli','cursor','apc-harness','unknown']),model:x=>vocabulary.models.includes(x),family:choice(['grok','claude','gpt','glm','gemini','deepseek','mistral','qwen','llama','local','unknown']),tier,tierSource:choice(['declared','self-reported','none'])},['family','tier','tierSource']),
  session:fields({id8:hex8,key:hex4,consumer8:hex8,epoch:int,opSerial:int,journalSeq:nullable(int)},['id8','key']),
  cls,trunc:bool,
};
// PAIR29 cut 2: one content-free record per settled write act (src/pure/act-record.mjs): the exact control's keyed digest, its
// site-free shape, how the act was verified and how it settled. Closed tokens and booleans only; no words, values or addresses
// beyond the log's own address template. Every token field is an enumeration (the vocabularies live with the projection).
const actReading = choice(['target_state','region_state','new_node','nothing','unreadable','none','unchanged','no_effect']);
const actRecord = fields({...common,op:fields({name:op,lane,call:int,turn:int,step:int},['name','lane','call','turn','step']),where:nullable(address),
  // ACCOUNT33: `secret`, the act was on a secret field: the row carries no described key (no hint); the learners take it as main.
  control:fields({key:hex16,described:hex16,role:choice(ACT_ROLES),secret:x=>x===true},['key','role']),
  // SHAPE29: the shape half the shape-level learner keys on — the listed kind, the region, the text class near the control
  // (every one a closed list; absent only on a row written before the lane).
  shape:fields({role:choice(ACT_ROLES),widget:nullable(choice(ACT_WIDGETS)),stateFrom:nullable(choice(ACT_STATE_SOURCES)),field:bool,pager:bool,via:nullable(choice(ACT_VIAS)),effect:nullable(actReading),appeared:bool,navigated:bool,
    listed:choice(ACT_LISTED),region:choice(ACT_REGIONS),near:choice(ACT_NEAR)},['role','field','pager','appeared']),
  // MEM29: `source` gains learned (the exact-control memory's read, bound by the owner); `learned` is the memory's own closed
  // detail on the act (bound | mismatch | held | dormant | unread | contrary), absent when it had nothing for the control;
  // learned ⇔ bound, and each source's own invariant is checked below the schema. SHAPE29: `source` gains learned_shape (the
  // shape-level learner's promoted form, bound by the owner) and `formClass` says the predicate's form relative to the target.
  pairing:fields({form:choice(['named','none']),conditions:array(choice(['shows','gone','change'])),source:choice(ACT_SHAPE_SOURCES),settlement:choice(['confirmed','not_observed','unknown','derived_only']),
    heldBefore:nullable(bool),met:nullable(bool),waitedMs:int,derived:nullable(actReading),verdict:choice(['ok','unconfirmed','refused','failed']),context:choice(ACT_CONTEXTS),learned:choice(ACT_LEARNED),formClass:choice(ACT_FORM_CLASSES),
    // COLLECT32: the collect-only probe (src/pure/act-probe.mjs), one entry per bindable form; its invariant is checked below the schema.
    probe:array(fields({form:choice(ACT_PROBE_FORMS),room:bool,held:nullable(bool),placebo:nullable(bool),bucket:choice(ACT_PROBE_BUCKETS),why:choice(ACT_PROBE_WHY)},['form','room','held','placebo','bucket']))},['form','conditions','source','settlement','waitedMs','verdict']),
  cost:fields({engineMs:int,queueMs:int},['engineMs','queueMs']),
  // ACTUATE30: present only when the ladder was handed a route preference — the route that delivered as the receipt says it
  // (null: none of the ladder's routes), the route preferred, and who preferred it; closed tokens only.
  recipe:fields({used:nullable(choice(ACT_ROUTES)),preferred:choice(ACT_ROUTE_PREFERABLE),by:choice(ACT_ROUTE_BY)},['used','preferred','by'])},['schema','kind','id','at','op','control','shape','pairing','cost']);
// SHAPE29: a promotion or demotion row carries the shape key, the form, the new state and the counts that decided it; no words.
// Fix round 1: this installation's own distinct sites and confirmations beside the totals (the gate is met by own evidence only).
const shapeRule = fields({op,listed:choice(ACT_LISTED),region:choice(ACT_REGIONS),near:choice([...ACT_NEAR,'any']),formClass:choice(ACT_FORM_CLASSES),state:choice(['promoted','demoted']),
  confirmed:int,notObserved:int,unknown:int,n:int,sites:int,ownSites:int,ownConfirmed:int,ownNotObserved:int,rate:nullable(x=>num(x)&&x>=0&&x<=1)},['op','listed','region','near','formClass','state','confirmed','notObserved','unknown','n','sites']);
// ACTUATE30: a route's promotion or demotion row — the shape key, the ladder route, the new state and the counts that decided it; no words.
const routeRule = fields({op:choice(ACT_ROUTE_OPS),listed:choice(ACT_LISTED),region:choice(ACT_REGIONS),near:choice([...ACT_NEAR,'any']),route:choice(ACT_ROUTES),state:choice(['promoted','demoted']),
  confirmed:int,notObserved:int,unknown:int,n:int,sites:int,ownSites:int,ownConfirmed:int,ownNotObserved:int,rate:nullable(x=>num(x)&&x>=0&&x<=1)},['op','listed','region','near','route','state','confirmed','notObserved','unknown','n','sites']);
const closeNext = fields({op,sameOp:bool,sameArgs:bool,sameTarget:bool,argsDelta:delta},['op','sameOp','sameArgs','sameTarget','argsDelta']);
// BUNDLE31 (PAIR29 cut 5, part B): one content-free record per settled write/readback pair of the request lane
// (src/pure/request-pairing-record.mjs): the exact pair's keyed digest (site, the write's address template, both operation
// tokens — under the log's key; never a token or an argument value in the row), its pairing in closed vocabularies.
// Fix round 1 (decision 4): the row's address is the catalog's own address template, verbatim (`/v1/items/{id}`): segments of
// plain address characters or `{placeholder}`s, never the log's heuristic classes and never an interpolated value.
const requestPath = value => typeof value === 'string' && value.length <= 512 && value.startsWith('/') && /^(?:[A-Za-z0-9._~\-\/?&=:@%+,;!$'()*]|\{[A-Za-z0-9_.-]{1,64}\})*$/u.test(value) && !/[{}]/u.test(value.replace(/\{[A-Za-z0-9_.-]{1,64}\}/gu, ''));
const requestAddress = fields({site,path:requestPath},['site','path']);
const requestRecord = fields({...common,op:fields({name:choice(['request']),lane,call:int,turn:int,step:int},['name','lane','call','turn','step']),where:requestAddress,
  control:fields({key:hex16,role:choice(['request'])},['key','role']),
  pairing:fields({form:choice(REQUEST_PAIRING_FORMS),conditions:array(choice(['readback'])),source:choice(REQUEST_PAIRING_SOURCES),settlement:choice(REQUEST_PAIRING_SETTLEMENTS),
    heldBefore:nullable(bool),waitedMs:int,relation:choice(REQUEST_PAIRING_RELATIONS),verdict:choice(REQUEST_PAIRING_VERDICTS)},['form','conditions','source','settlement','waitedMs','relation','verdict']),
  cost:fields({engineMs:int,queueMs:int},['engineMs','queueMs'])},['schema','kind','id','at','op','control','pairing','cost']);
const schemas = {
  act:actRecord,
  request:requestRecord,
  fail:fields({...common,op:fields({name:op,lane,call:int,turn:int,step:int},['name','lane','call','turn','step']),facts,where:nullable(address),phrase:fields({d:rx(/^p:[0-9a-f]{16}$/u),k:hex4,words:int,digits:int,shape:phraseShape,sidecar:x=>x===true},['words','digits','shape']),
    cost:fields({engineMs:num,queueMs:num,bytes:int,delivered:bool},['engineMs','queueMs','bytes','delivered']),derived:bool},['schema','kind','id','at','op','cls','facts','where','cost']),
  event:fields({...common,lane,inOp:nullable(op),op,recovery:choice(['page_rotated','browser_relaunched']),restoreAttempt:int,
    terminationStatus:choice(['normal','abnormal','killed','crashed','oom','oom killed','oom protected','failed to launch','integrity failure','evicted for memory','unknown']),code,phase:choice(['queue','gesture','search','click','settle','view','op','drain','dispatch','prepare','execute','recovery','first','resent']),durationMs:num,signal:choice(['SIGTERM','SIGINT','SIGHUP','SIGKILL','SIGQUIT','SIGABRT','SIGSEGV','SIGBUS','SIGILL','SIGFPE','SIGPIPE','SIGUSR1','SIGUSR2','other']),exitCode:x=>Number.isSafeInteger(x),where:nullable(address),cause:choice(['crash','oom','target_closed','deadline'])},['schema','kind','id','at','cls','where']),
  client:fields({...common,ms:num},['schema','kind','id','at','cls','ms']),
  close:fields({...common,of:array(id),how:choice(['resolved','moved_on','finished','abandoned','capped']),next:closeNext,path:array(x=>typeof x==='string'&&/^[A-Za-z][A-Za-z0-9]*[+-]$/u.test(x)&&op(x.slice(0,-1))),cost:fields({calls:int,turns:int,ops:int,engineMs:num,wallMs:num,replyBytes:int,help:int,eval:int,retries:int},['calls','turns','ops','engineMs','wallMs','replyBytes','help','eval','retries']),recoveryNext:nullable(closeNext)},['schema','kind','id','at','of','how','next','path','cost','recoveryNext']),
  tally:fields({...common,window:array(at),part:x=>int(x)&&x>=1,parts:x=>int(x)&&x>=1,rows:array(fields({op,lane,tier,tierSource:choice(['declared','self-reported','none']),site,n:int,fail:int,quiet:int},['op','lane','tier','site','n','fail','quiet'])),calls:int,turns:int,control:int,dropped:int,suppressed:int,v:choice(['fc1.0','ff1','t1'])},['schema','kind','id','at','window','part','parts','rows','v']),
  log:fields({...common,n:int,shape:shapeRule,route:routeRule,corpus:fields({shape:int,route:int,sites:int,at:int},['shape','route','sites','at'])},['schema','kind','id','at','cls']),
};
function check(value, schema, path) {
  if (typeof schema === 'function') return schema(value) ? null : path;
  if (schema.nullable) return value === null ? null : check(value,schema.nullable,path);
  if (schema.array) {
    if (!Array.isArray(value)) return path;
    for (let i=0;i<value.length;i++) { const error=check(value[i],schema.array,`${path}[${i}]`); if(error)return error; }
    return null;
  }
  if (!object(value)) return path;
  if (schema.mapKeys) {
    for (const [k,v] of Object.entries(value)) {
      if (!schema.mapKeys(k)) return `${path}.*`;
      const error=check(v,schema.mapValues,`${path}.${k}`); if(error)return error;
    }
    return null;
  }
  for (const k of Object.keys(value)) if (!Object.hasOwn(schema.fields,k)) return `${path}.${/^[A-Za-z][A-Za-z0-9_]{0,39}$/u.test(k) && engineKeys.includes(k) ? k : '[unknown]'}`;
  for (const k of schema.required) if (!Object.hasOwn(value,k)) return `${path}.${k}`;
  for (const [k,v] of Object.entries(value)) { const error=check(v,schema.fields[k],`${path}.${k}`); if(error)return error; }
  return null;
}
export function validateFailureRecord(record) {
  try {
    if (!object(record)) return {ok:false,path:'$'};
    const schema=schemas[record.kind]; if(!schema)return {ok:false,path:'$.kind'};
    const error=check(record,schema,'$'); if(error)return {ok:false,path:error};
    if(record.cls && Object.hasOwn(record.cls,'family') && record.cls.id.split('.')[1] !== record.cls.family)return {ok:false,path:['$','cls','family'].join('.')};
    if(record.cls && Object.hasOwn(record.cls,'detail') && record.cls.id.split('.').slice(2).join('.') !== record.cls.detail)return {ok:false,path:'$.cls.detail'};
    // ENUM29 fix 1: an enumerated pairing is a named read with conditions and a settlement of its own (never derived only).
    if(record.kind==='act'&&record.pairing.source==='enumerated'&&(record.pairing.form!=='named'||record.pairing.conditions.length===0||record.pairing.settlement==='derived_only'))return {ok:false,path:'$.pairing.source'};
    if(record.kind==='act') {
      // MEM29 (fix round 3): each source carries its own invariant. learned ⇔ the memory bound a read; a named source is a
      // predicate the agent named (named form, at least one condition, no memory detail: a named confirm always wins); a
      // learned source is the memory's predicate (named form, at least one condition, never a change, a settlement of its
      // own); a derived source named nothing (form none, no condition, derived_only).
      const p=record.pairing;
      // SHAPE29: learned_shape is the other bound source (a change condition allowed: the form is the engine's own); its form
      // relative to the target is one the engine can instantiate (fix round 1: a change at the target's words or the target's
      // words gone; any change is never bound); a derived row names no form.
      if((p.source==='learned'||p.source==='learned_shape')!==(p.learned==='bound'))return {ok:false,path:'$.pairing.learned'};
      if(p.source==='named'){
        if(p.form!=='named')return {ok:false,path:'$.pairing.form'};
        if(p.conditions.length===0)return {ok:false,path:'$.pairing.conditions'};
        if(p.learned!==undefined)return {ok:false,path:'$.pairing.learned'};
      }
      if(p.source==='learned'){
        if(p.form!=='named')return {ok:false,path:'$.pairing.form'};
        if(p.conditions.length===0||p.conditions.includes('change'))return {ok:false,path:'$.pairing.conditions'};
        if(p.settlement==='derived_only')return {ok:false,path:'$.pairing.settlement'};
      }
      // ENUM29 + MEM29 (INTEG40 composition): an enumerated read is the agent's named predicate too, so no memory detail rides with it.
      if(p.source==='enumerated'&&p.learned!==undefined)return {ok:false,path:'$.pairing.learned'};
      if(p.source==='learned_shape'){
        if(p.form!=='named')return {ok:false,path:'$.pairing.form'};
        if(p.conditions.length===0)return {ok:false,path:'$.pairing.conditions'};
        if(p.settlement==='derived_only')return {ok:false,path:'$.pairing.settlement'};
        if(!['aroundTarget','goneTarget'].includes(p.formClass))return {ok:false,path:'$.pairing.formClass'};
      }
      if(p.source==='derived'){
        if(p.form!=='none')return {ok:false,path:'$.pairing.form'};
        if(p.conditions.length!==0)return {ok:false,path:'$.pairing.conditions'};
        if(p.settlement!=='derived_only')return {ok:false,path:'$.pairing.settlement'};
        if(p.formClass!==undefined&&p.formClass!=='none')return {ok:false,path:'$.pairing.formClass'};
      }
      // COLLECT32: a probe rides only on a derived row of an agent's own click or press (no learner reads it there).
      const probeError=actProbeError(record);if(probeError)return {ok:false,path:probeError};
      if(record.control.secret===true&&record.control.described!==undefined)return {ok:false,path:'$.control.described'};
    }
    if(record.kind==='log'&&(record.cls?.id==='shape.promoted'||record.cls?.id==='shape.demoted')){
      if(!record.shape||record.shape.state!==record.cls.id.slice(6))return {ok:false,path:'$.shape'};
      if(record.shape.confirmed+record.shape.notObserved+record.shape.unknown!==record.shape.n)return {ok:false,path:'$.shape.n'};
    }
    // ACTUATE30: a route transition row carries its route rule (and no shape rule); a route rule rides on no other row.
    if(record.kind==='log'&&(record.cls?.id==='route.promoted'||record.cls?.id==='route.demoted')){
      if(!record.route||record.shape!==undefined||record.route.state!==record.cls.id.slice(6))return {ok:false,path:'$.route'};
      if(record.route.confirmed+record.route.notObserved+record.route.unknown!==record.route.n)return {ok:false,path:'$.route.n'};
    } else if(record.kind==='log'&&record.route!==undefined)return {ok:false,path:'$.route'};
    // CORPUS33: an adoption carries counts only, on its own log class, and never an empty application.
    if(record.cls?.id==='corpus.prior') {
      if(record.kind!=='log'||!record.corpus||!(record.corpus.shape||record.corpus.route)
        ||record.shape!==undefined||record.route!==undefined||record.n!==undefined)return {ok:false,path:'$.corpus'};
    } else if(record.corpus!==undefined)return {ok:false,path:'$.corpus'};
    // ACTUATE30: a recipe rides only on a row of an op whose ladder takes a route preference.
    if(record.kind==='act'&&record.recipe!==undefined&&!ACT_ROUTE_OPS.includes(record.op.name))return {ok:false,path:'$.recipe'};
    if(record.kind==='fail') {
      if(record.op.name !== record.facts.op)return {ok:false,path:['$','facts','op'].join('.')};
      if(record.op.lane !== record.facts.lane)return {ok:false,path:['$','facts','lane'].join('.')};
      if(record.cls.id.split('.')[0] !== record.op.name)return {ok:false,path:['$','cls','id'].join('.')};
    }
    if((record.kind==='event'||record.op?.lane==='account') && record.where?.path)for(const segment of record.where.path.split('/').filter(Boolean))if(!segment.startsWith(':')&&segment!=='…'&&!ROUTE_WORDS.includes(segment))return {ok:false,path:'$.where.path'};
    if(record.kind==='tally') {
      if(record.part>record.parts)return {ok:false,path:'$.part'};
      if(record.window.length!==2)return {ok:false,path:'$.window'};
      for(let i=0;i<record.rows.length;i++)if(record.rows[i].fail>record.rows[i].n||record.rows[i].quiet>record.rows[i].n)return {ok:false,path:`$.rows[${i}]`};
      if(record.part===1)for(const k of ['calls','turns','control','dropped','suppressed'])if(!int(record[k]))return {ok:false,path:`$.${k}`};
      if(record.part!==1)for(const k of ['calls','turns','control','dropped','suppressed'])if(Object.hasOwn(record,k))return {ok:false,path:`$.${k}`};
    }
    if(record.kind==='fail'&&record.phrase&&((record.phrase.d!==undefined)!==(record.phrase.sidecar===true)||record.phrase.d!==undefined&&record.phrase.k===undefined))return {ok:false,path:'$.phrase'};
    return {ok:true};
  } catch { return {ok:false,path:'$'}; }
}
