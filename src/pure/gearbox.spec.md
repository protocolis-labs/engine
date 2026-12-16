# GEARBOX34 pure controller, rounds 1, 2a and 2b

The five public operations take and return JSON. `gearbox({fn,input})` dispatches exactly to the named operation. No operation performs I/O, reads a clock, retains state, mutates input, interprets page words, or changes the drive. Invalid input returns exactly `{error:"invalid_input"}`. Unknown top-level keys, operation names, gear names, signal keys, and shift reasons are invalid; no spelling repair or inferred token is allowed. Unknown receipt fields are ignored because `reply` is the existing APC receipt.

## Executable tables and golden coverage (round 2a fix 1)

`gearbox.mjs` exports deeply frozen, JSON-serializable `tables`. This is the implementation's decision source; the Markdown below is its readable description. `tables.policy` is ordered by declaration precedence (15 rows, with explicit/measured modeChoice split by each gear), `tables.classes` has four rows (strong, light, unknown, undeclared), and `tables.parameters` contains the three gear parameter sets. Their product is **60 policy cells**, each identified by `policy-id/class-id`; `policyOutput` assembles the declared flags and parameters. A valid `gearStart` vector maps to the same policy cell as its declaration.

`tables.reasons` lists the seven hard-priority rules below, then the round-2a choice-only agent fallback, then no hard reason: **9 priority cells**. Order is semantic: the first matching predicate wins. `tables.events` similarly selects one of sixteen gear/signal events. `tables.steps` explicitly enumerates all **46 gear/event cells** (45 original plus fast/inferred_short), including the invalid no-agent Fast and Standard cells. Its output expressions determine decide, next gear, shift reason and counter effects. `tables.context` holds the shared downshift, retry, default-decider and upshift conditions (including phase and pin suppression); `tables.result` assembles the public output, including optional shift and phased reason. Validation and counter preparation do not select a decision outside these tables.

Expression grammar: JSON scalars are literals; objects are recursively evaluated output records; arrays are `[operator, ...arguments]`. `get` reads a dotted context path; `eq`, `ne`, `lt`, `ge`, `and`, `or`, `not`, `add` have their ordinary meanings; `if` selects one expression; `coalesce` takes the first non-null/non-absent value (null if none); `optional` omits an object field when its predicate is false. There is no executable code, page-word matching or I/O in the tables. Missing declaration fields remain absent during evaluation. Tables and evaluator use only closed tokens and JSON facts.

`tests/pure-gearbox-coverage.test.mjs` independently evaluates input predicates and requires all **128 obligations** (46 decision + 60 policy + 9 priority + 13 terminal). Each valid decision/policy vector maps to exactly one effective cell; signal/summary and rejected inputs map to their function's valid/invalid contract cell. Priority coverage is a separate dimension of a step vector. Expected outputs must agree with both the named export and `gearbox` dispatch, including counters and optional reason. The original vectors include the ruled 4 Nov `doneToAgent` default and m34c-fix3 doubt-budget changes. An exact asserted allowlist restores only those hand-derived edits before checking the original hash; unrelated original content remains pinned. The gate reports all uncovered IDs, tests removing each cell's witnesses, checks fixed spec axes, and mutates decision, policy and priority table values in isolated module copies to prove that the public exports consult the tables. A source guard rejects procedural decision/shift assignments outside the tables. The appended vectors also cover both phases, declaration precedence, priority conflicts, threshold values, manual pins, two-step pins and missing choosers. These remain unit proof, not live performance qualification.

## Closed values

| Field | Values |
|---|---|
| gear | `ultrafast`, `fast`, `standard` |
| op | `DONE`, `BLOCKED`, `WAIT`, `FIND`, `CLICK`, `FILL`, `SEARCH`, `SELECT`, `CHECK`, `DISMISS`, `INVALID` |
| decide | `chooser`, `agent`, `confirm`, `retry` |
| phase (optional) | `choice`, `result`, `resume`, `startup` |
| decider (optional accounting field) | `chooser`, `agent`, `opening` |
| downshift reason | `low_confidence`, `ambiguous`, `refused`, `repeat`, `stalled`, `chooser_error`, `done_confirm`, `blocked`, `chooser_invalid`, `max_steps`, `no_value`, `no_page`, `look_unavailable`, `navigate_failed`, `listed_short`, `error`, `document_changed` |
| upshift reason | `clean_streak`, `familiar`, `inferred_short`, `agent_returned` |

`agent_returned` is reserved and accepted in accounting; round 1 has no agent re-entry signal and never manufactures that shift. A no-agent `decide:agent` is a stop, not a call to another model. `chooser` on confident no-agent DONE means finish. `confirm` asks the existing caller to confirm. No added `finish` decide token exists.

## Policy and start

`gearPolicy(declared={})` accepts optional `mode`, `modeChoice`, `complexity`, `class`, `agentPresent`, `chooserPresent`, `gearPolicy`. `agentPresent` and `chooserPresent` default true. `modeChoice` accepts `mode`, `complexity`, `source`, `reason`, `evidence`, and an optional matched `gearPolicy`; only its `mode` and `source` control round 1. `mode` wins over `modeChoice.mode`; explicit `mode` or `modeChoice.source` equal to `"explicit"` or `"caller"` pins gear changes. A measured choice does not pin. No-agent selection overrides all modes and is restricted to ultrafast. A missing class is distinct from explicitly declared `unknown`.

| First applicable declaration | startGear | pinned |
|---|---|---|
| agentPresent=false | ultrafast | false |
| fixed mode | that mode | true |
| modeChoice.mode | that mode | explicit source |
| complexity=short, chooser present | ultrafast | false |
| complexity=short, chooser absent | fast | false |
| complexity=medium | fast | false |
| complexity=long | fast | false |
| class strong/light/unknown, or no declaration | fast | false |

STARTALONE0104 (R9, 0.10.4): the `long` row starts in `fast` (it started in `standard` until 15 Nov 2026), so a long task makes first contact in the first gear, as 0.10.1 started such a task, and the agent takes over at the first hand-up. Everything else the declaration gives is unchanged (the agent's long effort start, the plan-up, the known-complex gate, the long rules). The drive declares `doneToAgent: true` for a task declared long unless the caller declared it: a DONE of the first gear or an ANSWER of the second goes up for the agent's confirmation (the receipt's `gears.policy.doneToAgent.source` is `long_guard`; the kit calls keep `request`). On the way back (WAYBACK0104) the first gear's answer of such a task is told to the agent, which confirms it with its own finish, instead of the engine's finish turn. A fixed mode is untouched. With no mode declared (main, 15 Nov): the own agent follows the person's Engine settings Drive, so where it resolves to the fast drive the drive replaces the long rule's Standard (`complexity-long-mode`) with the first-gear start (`modeChoice.source: settings`), while a chosen Standard and a Standard for want of a key stay; the owner's own default mode (`APC_DRIVE_MODE` in its environment) is that mode for a caller declaring a long task and no mode; tool mode the same (the person's fixed fast drive, whose first gear never ends a task alone).

| Parameter | ultrafast | fast | standard |
|---|---|---|---|
| actionBar | 0.5 | 0.5 | 0.5 (shadow) |
| doneBar | 0.9 | 0.9 | 0.9 (shadow) |
| doubtRetries | 0 | 0 | 0 |
| pinned doneToAgent | false | true | true |
| Auto doneToAgent default | false | false | false |
| default decision | chooser | chooser | agent |

Policy output is `{startGear,actionBar,doneBar,doubtRetries,doneToAgent,upshiftAfter,agentPresent,chooserPresent,pinned}`. `doneToAgent` defaults false in Auto; the optional matched boolean overrides it, and a boolean `declared.doneToAgent` request stands above the matched row. A pinned Fast/Standard policy keeps true and pinned Ultrafast keeps false. With no agent it is always false. `upshiftAfter` is 3 for explicit class light/unknown, 2 otherwise. Doubt retry is off by default: every present gear parameter set and MODEL_RULES gearPolicy row has `doubtRetries:0`, and the drive fallback is 0 for every gear. Both phased and unphased `gearStep` use `policy.doubtRetries`; there is no implicit ultrafast retry. The schema retains the bounded integer range 0..1. A future evidence-backed matched row may explicitly set 1 to allow one chooser re-ask; it never authorizes the controller to synthesize WAIT. No chooser means default decision agent and no upshift. The matched four required numeric fields and optional `doneToAgent` boolean override these defaults in Auto only. Explicit pins ignore it. Eagerness is validated on every step; it contains no integrity settings.

The `short_chooser` row is supported by 4 Nov 2026 set C fixed-gear reads: cr1104-auto-gate and cr1104-uf-pwm2/pwm3; window U never exercises it: its tasks are long. It applies to declared short tasks with a chooser regardless of model class (including reasoning models). set C Auto arms declared no complexity; the row requires a declared short task. Pure Auto declarations omit a fixed `mode`; `runFastDrive` carries `mode:auto` outside that declaration. Existing explicit/measured modeChoice precedence and every other starting row are unchanged. Golden ids `set-c-auto-short-chooser`, `set-c-auto-short-no-chooser`, and `set-c-auto-undeclared-complexity` prove the short/chooser, short/no-chooser, and undeclared cases.

D5 declared wins: `gearStart` runs before navigation and remains unchanged. The gate runs Auto with complexity undeclared; inference picks the start gear; a declared complexity wins. After the startup LOOK supplies admitted `nav.task`, Auto reuses the exported pure `inferredComplexity` piece-count function. No extra page operation or await is added. Absent, empty, malformed, ignored or unadmitted conditions give null; medium/long/null leave the existing start unchanged. Fixed modes and shadow never consult the startup phase; shadow continues observing the same inference.

D3/D4 step-zero row: `gearStep` accepts `phase:"startup"`, a nonnegative `step`, and the validated `declared` facts. The table context derives `d.complexityDeclared = declared.complexity !== undefined`. `s.inferredComplexity` uses its existing closed short/medium/long/null contract. The single `fast/inferred_short` cell requires startup, step 0, current fast, no declared complexity, short inference, a chooser and no manual or hysteresis pin. It shifts to ultrafast with `inferred_short`, preserves counters, and remains unpinned. No successful act or pin decay is fabricated by startup. Every supplied complexity blocks this cell; declared short already uses `short_chooser`.

The `inferred_short` event is after hard/DONE events and before `familiar`: if both hold at startup, only the stronger inferred_short cell fires. The startup shift is carried into step 0 accounting, never a second row. Later familiar cannot upshift ultrafast. If a hard signal arrives in the same step, the existing terminal convention records one net shift from the step's original gear with the hard reason; later steps may downshift normally. Restored runs do not consult startup. This keeps D4's one recorded shift per step.

Eighteen hand-derived vectors (`inferred-start-*`) append to the 376 prior vectors, giving 394 total. Coverage independently classifies the single new cell and its reason priority, checks every vector through both exports, removes its witnesses and mutates its output. The 128 obligations retain the original 127; no phantom standard/ultrafast inference cells are introduced.

`gearStart({declared={}})` returns `{gear:policy.startGear,reason:null,policy}`. No starting reason token was specified in D3, so `null` avoids inventing one.

## Facts to signal

`gearSignal(step={})` emits these required keys (and only supplied round-2c observation keys below): `{confidence,op,ok,ambiguous,unconfirmed,waitedUnchanged,repeat,pageChanged,familiar,taskIgnored,listedShort,chooserError}`. Confidence is a finite number in [0,1]; booleans are actual booleans. Missing confidence defaults 0 and missing op defaults INVALID. Other missing boolean facts default false. Null digests and element are accepted as absent; null confidence/op are invalid.

| Output | Input and exact derivation |
|---|---|
| confidence | rawConfidence, unchanged |
| op | op, unchanged |
| ok | reply.ok === true |
| ambiguous | nonempty candidates (explicit array, else reply.candidates), unless pick.pick is a nonnegative integer and pick.confidence >=0.5 |
| unconfirmed | reply.ok === false, reply.reason === `confirmation_not_observed`, and at least one of activated/pressed/toggled/filled/dragged === true |
| waitedUnchanged, repeat | same-named boolean |
| pageChanged | modelDigestBefore and modelDigestAfter are both strings and differ |
| familiar | historyAdmitted, opening, or an admittedHistory candidate for the chosen element |
| taskIgnored, listedShort, chooserError | same-named boolean |

`pick` is exactly `{pick:null|nonnegative integer,confidence:[0,1]}`. `admittedHistory` is the already-admitted BUNDLE31 candidate array, not unvalidated page markers. Candidate `source` must be history and `args` must match the chosen element's identity: CLICK/DISMISS → clickPhrase for button/link, CHECK → check for checkbox/radio/switch, FILL/SEARCH/SELECT → fill for field/option. Match `args.control` exactly against the rendered element.label (element.field for options), because admission preserves the chooser-visible clipped name. Match type/group against `element.source ?? element`; absent type/group compare as null. Match candidate index `i` to `element.i`, except options may share their field identity. No page words leave the signal. The drive clears admittedHistory after ambiguity retargeting because the original control is no longer proven. `historyAdmitted:true` is the caller's already-proven chosen-control fact.

## Counters and priority

`gearStep({gear,counters={},signal,policy,phase?,end?})` returns `{gear,counters,decide,shift?}` without phase, or `{gear,counters,decide,shift?,reason}` with phase. `resume` consults the same decision table without incrementing counters or spending a pin: the session already counted the actual agent acts. `reason` is a D3 token or null; it reports a hard decision even when no gear shift is possible. Counters are `{clean,unchangedWaits,doubt,pin}`; missing counters default zero. They are nonnegative integers bounded respectively by 3, 2, 1, 2. `clean` saturates at policy.upshiftAfter; unchangedWaits saturates at 2. A shift is exactly `{from,to,reason}` and is emitted once only when gear changes.

At entry remember whether pin >0, then decrement pin toward zero. Increment unchangedWaits on WAIT && waitedUnchanged; reset it otherwise. A clean step is ok, confidence >=0.9, op neither WAIT/DONE/BLOCKED/INVALID, and none of unconfirmed/ambiguous/repeat/chooserError/taskIgnored/listedShort. Increment clean on clean steps, reset otherwise. Standard with pageChanged resets the streak to 0: the step spans documents and cannot count as same-document progress. Thus its upshift needs the required consecutive clean agent facts from the same document. After any successful upshift reset clean to zero. After any downshift reset clean and doubt to zero.

Resolve one hard reason by this ordered table (first match wins):

| Priority | Condition | Reason |
|---|---|---|
| 1 | chooserError or INVALID | chooser_error |
| 2 | unchangedWaits >=2 | stalled |
| 3 | repeat | repeat |
| 4 | ambiguous | ambiguous |
| 5 | BLOCKED or taskIgnored or listedShort | refused |
| 6 | !ok, not waitedUnchanged, not unconfirmed, not DONE, confidence >=0.5 | refused |
| 7 | confidence <0.5 | low_confidence |

This gives the second repeated unchanged WAIT `stalled`, while a non-WAIT repeat remains `repeat`. Absent pre-action receipt plus low confidence is chooser doubt, not an APC refusal. The signal does not retain receipt presence, so confidence below 0.5 also wins over a generic failed receipt; the existing drive never acts below that bar. taskIgnored/listedShort conservatively use the existing closed refused token. A delivered unconfirmed action alone is neither refusal nor clean progress.

## Gear × signal decision and shift table

These rows describe the present zero-retry defaults and are evaluated after the reason priority above. `down` means standard when an agent exists and the manual policy is not pinned; otherwise retain the current gear. `up` is suppressed by a manual pin, the remembered two-step pin, or no chooser. Hard decisions still apply during a pin; a pin prevents opportunistic upshifts. Familiar never overrides a hard reason. There is no two-shift row.

| Signal/event | ultrafast decide; shift | fast decide; shift | standard decide; shift |
|---|---|---|---|
| low_confidence, doubt=0 | agent; down(low_confidence) | agent; down(low_confidence) | agent; none |
| low_confidence, doubt=1 | agent; down(low_confidence) | agent; down(low_confidence) | agent; none |
| ambiguous | agent; down(ambiguous) | agent; down(ambiguous) | agent; none |
| refused | agent; down(refused) | agent; down(refused) | agent; none |
| chooser_error | agent; down(chooser_error) | agent; down(chooser_error) | agent; none |
| repeat | agent; down(repeat), pin=2 | agent; down(repeat), pin=2 | agent; none, pin=2 |
| stalled | agent; down(stalled), pin=2 | agent; down(stalled), pin=2 | agent; none, pin=2 |
| DONE, 0.5<=confidence<0.9, doubt=0 | agent; down(low_confidence) | agent; down(low_confidence) | agent; none |
| DONE, 0.5<=confidence<0.9, doubt=1 | agent; down(low_confidence) | agent; down(low_confidence) | agent; none |
| DONE >=0.9, doneToAgent=true | confirm; down(done_confirm) | confirm; down(done_confirm) | confirm; none |
| DONE >=0.9, agent exists, doneToAgent=false | chooser/finish; none | chooser/finish; none | chooser/finish; none |
| DONE >=0.9, no agent | chooser/finish; none | invalid (no-agent gear) | invalid (no-agent gear) |
| startup step 0, undeclared short inference, chooser, no pins | unreachable | chooser; up to ultrafast(inferred_short) | unreachable |
| no hard reason, familiar | chooser; none | chooser; up to ultrafast(familiar) | chooser; up to fast(familiar) |
| no hard reason, clean reaches threshold | chooser; none | chooser; up to ultrafast(clean_streak) | chooser; up to fast(clean_streak) |
| otherwise | chooser; none | chooser; none | agent; none |

For suppressed upshifts retain the current gear's default decision. No chooser changes the otherwise/default decision to agent. Any non-doubt progress resets doubt. A manual policy pins gear changes in this pure simulation. Pinned drive modes bypass acting on the controller and retain the original drive bytes, including no doubt retry. The controller never inserts WAIT. A low-confidence choice after pageChanged follows the same low_confidence_0 cell as an unchanged page. The chooser's own WAIT offer after step 0 is unchanged in all modes. A future explicit retry budget of 1 may select retry and re-ask with the refusal reason; shadow records that decision without acting.

## Auto proposal and receipt phases

The optional phase separates an unexecuted proposal from its completed receipt without adding a signal or reason token. Omitted phase retains the shadow output shape and uses the same declared retry budget. A choice and its result must not count one act twice.

| Phase/event | Counter and decision rule |
|---|---|
| choice, accepted proposal | No clean/unchangedWaits/pin increment, reset or decrement; no upshift; reason null. No receipt is expected, so ok=false alone is not refused. |
| choice, hard D3 signal | Apply the same priority table; clear clean on handover; repeat/stalled pin two completed steps. |
| choice in standard or with no chooser | Agent; no clean/familiar upshift; refused when no earlier hard reason exists. Without a chooser, no doubt retry is consumed. |
| choice, low confidence or doubtful DONE in ultrafast/fast | Present budget 0: agent immediately. A future explicit budget 1 may retry only while counters.doubt < policy.doubtRetries and a chooser exists; set doubt=1. |
| choice, confident DONE | Confirm with done_confirm only when doneToAgent=true; chooser with reason null otherwise. |
| result, actual completed receipt | Count progress and consume pin once using the original counter rules; a failed receipt is eligible for refused. |
| result, chooser-selected WAIT | Preserve consumed doubt; a WAIT cannot replenish a future explicit retry budget. |
| result, ordinary non-WAIT progress | Reset doubt; permit one familiar/clean-streak upshift. |

The drive retains any future explicit consumed retry across re-asks for the same logical step and supplies the current gear's policy budget at each phase. No phase or gear retries with a zero budget; the controller never turns pageChanged into a synthetic WAIT. Signals remain complete closed records; omitted receipt data is represented by the same false ok bit, interpreted in its explicit phase. A standard result may count agent progress; a standard choice never does. Actual agent re-entry remains round 2b.

## Accounting

`gearSummary(rows)` accepts the exact drive rows `{step,gear,decide,signal,shift?,decider?}`. An explicit decider records the actual actor separately from the decision about the next step; it overrides inferred decider counting. Shadow rows omit decider and retain the round-1 shape. It also accepts `{start,rows,openings?}`: explicit start preserves the initial gear on zero-row runs; openings is a distinct list of nonnegative row step indices, all present in rows. This preserves the closed signal and row shapes while distinguishing free opening steps from history familiarity.

| Output | Rule |
|---|---|
| start | explicit start, else first row.shift.from, else first row.gear, else null |
| shifts | each shift in order with the row's step prepended |
| stepsBy | count each row's resulting gear; initialize all three to zero |
| deciders.opening | explicit decider opening; otherwise rows whose step is in openings |
| deciders.agent | explicit decider agent; otherwise other rows with decide agent or confirm |
| deciders.chooser | explicit decider chooser; otherwise other rows with decide chooser or retry |

Summary validates every signal, gear, decide, and shift reason; shift.to must equal row.gear and differ from shift.from. It never counts history familiarity alone as a free opening. `tests/vectors/gearbox.vectors.json` carries the language-independent `{cases:[{note,fn,input,output}]}` contract; controller tests exercise multi-step drive-shaped facts and hysteresis.


## Round 2b matched policy and re-entry

`MODEL_RULES` is the only source of matched eagerness. The closed `gearPolicy` record requires `actionBar`, `doneBar`, `doubtRetries`, `upshiftAfter`, and optionally accepts boolean `doneToAgent`: finite probabilities satisfy `0 <= actionBar <= doneBar <= 1`, doubt retries is an integer 0 or 1, and upshiftAfter is an integer 1 through 3 (the clean-counter bound). Partial policies, unknown keys and non-finite values are refused. The pure module consumes the admitted record; it does not read the rule table or any store.

`tables.policyOutput` expresses override order: a pinned selection keeps the gear defaults; otherwise direct `declared.gearPolicy` fields override nested `modeChoice.gearPolicy` fields, then the existing parameter/class defaults. The 15 declaration rows and four class rows remain the executable 60-cell policy grid; the explicit modeChoice predicates also accept MODEROUTE34's `caller` source. A missing matched policy uses the parameter defaults, including the revised Auto doneToAgent=false default.

Phased Auto doubt retries use the matched allowance in either chooser gear (Fast or Ultrafast); Standard never performs a doubt move. Unphased shadow also reads policy.doubtRetries (0 by default), with its existing ultrafast-only retry eligibility. The shared budget is the `retry` expression in `tables.context`, not a second decision branch. All rows still use the same `decide`, shift and reason expressions.

`phase:"resume"` receives counters for already-observed same-document agent acts. It skips both counter preparation blocks, including pin decay; a below-threshold counter remains below threshold, a pin is not consumed twice, and an armed Standard counter can select the existing `clean_streak` row. The controller itself selects the upshift; re-entry never manufactures an extra successful act. No chooser and explicit pins continue to suppress upshifts. This phase introduces no signal or reason token.

Eighteen new matched-policy and observed-agent-accounting golden vectors append to the original 312 in `tests/vectors/gearbox.vectors.json` (330 total), preserving every prior object. Ten additional golden resume cases live in the new `tests/gearbox34-rules.test.mjs`, because the landed round-2a independent coverage classifier intentionally models only choice/result counter preparation and cannot classify a new no-preparation phase. That landed classifier and its 111 table obligations remain unchanged and green. The new rules suite checks default rows, admission, specificity, malformed policies, the existing rule switch, quiet negotiation, explicit pin precedence, live pure decisions and resume counter preservation.

Observed owner agent acts may be summarized as `{step,gear:"standard",decider:"agent",decide:"agent"}` without a signal. Only that exact agent attribution may omit signal; chooser rows still require all closed signal facts. This counts actual agent acts without inventing their chooser confidence or operation. Resume uses a neutral successful control signal solely to consult an already-armed counter; it is not a new counted step.


## Round 2b fix 2: terminal hand-back and optional DONE confirmation

Core's 4 Nov ruling distinguishes a proposal from an actual run end. `gearStep` accepts optional `end`, one of `low_confidence`, `repeat`, `chooser_invalid`, `chooser_error`, `refused`, `blocked`, `max_steps`, `no_value`, `no_page`, `look_unavailable`, `navigate_failed`, `listed_short`, `error`, `document_changed`. The drive maps each non-DONE terminal condition to its exact token; unknown error ends normalize to `error` at the drive boundary. No page or provider words enter the pure table. CLICKCAP36: the drive's `repeat_click_same_address` hand-back (the same click landing a third time on the same full address, nothing but a WAIT or a FIND between) consults the `repeat` end; the drive's record names its own word. The record also names the click (`cappedClick`; for an ambiguity retry, also the control its pick named), and the stepper-gears stage after it neither asks the plan writer for its first turn nor lets gear 1 press that click on that address (the breakdown spec, goal pieces carried by gear 1).

`tables.ends` has one executable decision/reason cell per end token; `tables.endResult` applies it in each gear. Every cell decides `agent` with the same closed reason, downshifts when an agent exists and the policy is not pinned, resets clean/doubt, preserves unchanged-wait count, and pins repeat for two subsequent steps. This terminal path runs before ordinary proposal/result counter changes, cannot retry or upshift, and never counts an unexecuted step. Ordinary signal priority stays unchanged for shadow compatibility; the terminal end supplies the precise reason once a run actually stops. Thirty-six appended vectors cover every end in every gear. The coverage gate requires each terminal cell and tests witness removal and table mutations.

DONE is deliberately absent from the terminal hand-back table. A confident DONE with `doneToAgent=false` uses the three new `done_complete` cells and finishes with chooser attribution, no shift and no agent confirmation. Auto defaults false for every starting gear, regardless of agent presence; `doneToAgent:true` remains a measurable policy variant. Pinned Fast keeps true, pinned Ultrafast false. The three completion vectors, thirteen terminal rows and optional-boolean validation tests enforce this distinction. At that round: 376 golden vectors and 127 coverage obligations; fix 4 totals are 394 and 128.


## Compose M34 DONE request policy

`declared.doneToAgent` is an optional boolean request, resolved above the matched policy and Auto default false. Pinned Fast/Standard keep true and pinned Ultrafast keeps false. The pure output retains its existing closed shape. The drive records `{value,source}` at `gears.policy.doneToAgent`, with source `request`, `rule:<id>`, or `default`; its `gear-summary` sidecar carries the same summary and keeps the existing boolean in `policy.doneToAgent` with additive `policy.doneToAgentSource`. Owner-supplied `gearPolicySource` carries the winning rule id separately from the closed numeric policy. A resumed run re-resolves this per-run option instead of retaining the previous request.


## Round 2c observations: observed, not yet acted on

`gearObservations(facts)` is a pure projection of already-received drive facts. It returns all nine observation fields below; unavailable or invalid source evidence becomes `null`. `gearSignal` accepts each observation optionally, validates it, and preserves it only when supplied. Old calls therefore retain their exact output shape. `gearStep` and `gearSummary` accept these validated additions, but the original observation round left decision tables unchanged. Compose-m34c fix 4 admits only inferredComplexity to the Auto startup cell above.

| Observation | Closed contract and derivation |
|---|---|
| `conditionsHeldDelta` | Integer 0–10,000 or null. Count transitions from `open`/`set` to `held` only when `conditionsBefore` and `conditionsAfter` are complete status arrays with unique identical ID sets. Missing status is null, never zero. |
| `inferredComplexity` | `short`, `medium`, `long`, or null. R7 (0.10.4): count every recognized compiled condition kind except the advisory subject/word/words, one per place: conditions whose spans overlap (a superlative's sort and pick, a radius and its centre) count once; a condition without a valid span counts alone. Count ≤2 is short, 3–5 medium, ≥6 long. Absent, empty, malformed or unknown-kind lists are null. No condition words, wants or task text are inspected. |
| `pageWeight` | `light`, `medium`, `heavy`, or null. Use `describe.model` (or direct describe) linksTotal/cap flags and read size. True activationsCapped or fieldsCapped means heavy; otherwise text >textHeavy or linksTotal >rowsHeavy means heavy, text >readLimit or linksTotal >rowsShown means medium, else light. Missing all numeric/cap evidence is null. The bars exactly match adaptive-reply's class bars; invalid/missing class uses unknown. |
| `familiarSite` | Boolean or null from the drive's already-received origin familiarity facts; never a store read. Distinct from the existing admitted-control `familiar` decision field. |
| `readinessWaitMs` | Finite milliseconds 0–86,400,000 or null, accumulated by the drive for the current document. |
| `busyRefusals` | Integer 0–10,000 or null, counted by the drive for the current document. |
| `declaredEffort` | Closed host-qualified token or null. A validated `{host,scale,value}` envelope triple becomes `host:scale:value`, preserving host scales rather than comparing their ordinal meanings. |
| `lookUnchanged` | Boolean only when both before/after LOOK digests are nonempty strings; otherwise null. |
| `lookMs` | Finite milliseconds 0–86,400,000 or null from the already-measured invocation. |

Read size follows the existing adaptive instrument: nonnegative integer `read.of`, otherwise `more.from + more.characters` (missing from is zero), otherwise the uncut `read.text.length`. The read's text is measured only, never retained. The links comparison applies the existing list-row bars as a structural count; the cap flags are explicit lower-bound evidence, not estimated counts. Medium uses the same class's compact-view limits as the lower bars. Strong bars are 6000/4000 characters and 15/10 rows; standard 9000/6000 and 20/15; light/unknown 12000/8000 and 30/20 (heavy/lower respectively). `GEAR_PAGE_THRESHOLDS` mirrors these constants so the standalone executable-table mutation loader keeps working; a new exact-equality test checks them against `ADAPTIVE_THRESHOLDS` on every focused run.

Effort tokens use the current envelope vocabulary: `codex:openai-reasoning:` followed by none/minimal/low/medium/high/xhigh; `claude-code:claude-effort:` followed by low/medium/high/xhigh/max; `hermes:hermes-wire:` followed by none/minimal/low/medium/high/xhigh/max. Unsupported hosts, mismatched scales and unknown values produce null. There is no inference from model, page content or elapsed time.

Derivation saturates valid nonnegative count/time values at their stated caps; strict signal validation rejects out-of-bound values, fractions for counts, non-finite numbers, unexpected tokens and unknown keys. `gearObservations` is also exposed through the JSON `gearbox({fn,input})` dispatcher. The 29 new derivation vectors and five contract tests in `tests/gearbox34-signal-vectors.test.mjs` preserve old vectors and test boundary bars, actual compiler kind aliases, unavailable status, effort scale identity, no mutation, JSON round trips, validation and unchanged decisions.

Compose M34b fix 3 adds `look_unavailable` as the thirteenth terminal cell, with one golden witness per gear. Auto uses it only after an unavailable or disagreeing full LOOK retry; it clears continuation and never chooses or completes from unproven controls.

The 0.10.4 gear-end fix adds `document_changed` as the fourteenth terminal cell: Auto ends there when the page's document changed under the run (a stale decision scan, or a DONE whose document gate fails). The step goes to the agent like every other non-DONE end, the receipt names the gear it handed back from, and continuation is cleared (`resume: false`). `owner_revoked` is not a cell: the drive never consults the table on an owner revocation.

## Handshake projection (compose round C)

`src/pure/gearbox-handshake.mjs` exports `projectGearboxHandshake(reply)`: the one place the gearbox reads an owner's hello or status reply. JSON in and out, no I/O, clock or state; the input is never mutated and the output shares nothing with it. It is a separate module because `gearbox.mjs` must stay import-free (the coverage test evaluates it as an isolated copy); it imports only the closed checks `validGearPolicy` and `validDriveState` from `gearbox.mjs` and `documentIdentityOf` from `look-skip.mjs`.

A non-object input (null, a number, a string, an array) returns `{}`. Otherwise the result holds only these keys, each only when its own value passes its closed check; every other value, type or extra key is dropped, and nothing throws:

| Key | Kept when |
|---|---|
| `gearbox` | exactly `shadow` or `off` |
| `gearboxDoneToAgent` | exactly `on` or `off` |
| `gearPolicy` | `validGearPolicy`: closed keys `actionBar`, `doneBar`, `doubtRetries`, `upshiftAfter`, optional boolean `doneToAgent`; bars in [0,1] with `doneBar >= actionBar`; `doubtRetries` 0 or 1; `upshiftAfter` 1 to 3. The model-rules table validator calls this same function. |
| `gearPolicySource` | a string of at most 69 characters matching `^rule:[a-z0-9][a-z0-9-]*$` |
| `driveState` | `validDriveState` (null, meaning the owner holds none, is valid and is kept as null) |
| `driveDocument` | an object whose keys are within `kernelEpoch`, `documentGeneration`, `since` and which `documentIdentityOf` accepts |
| `requested`, `served`, `reason` | one atomic unrouted cell: all three own keys present, `requested` exactly `auto`, `served` exactly `fast`, `ultrafast` or `off`, and `reason` exactly `unrouted`; otherwise all three are absent |

An invalid `gearPolicy` is therefore absent and the drive starts from defaults: `gearStart`'s `invalid gear declaration` throw stays a programmer-error guard for in-process callers and cannot be reached from the wire. The 69-character source cap is the model-rules schema's maximum 64-character id plus the five-character `rule:` prefix. The caller decides whether a projected set applies (Auto transport or shadow only) and how it merges: a reply that states `driveDocument` without `driveState` says the owner holds no continuation and drops a held one; a reply that states neither leaves the held pair alone. 93 golden vectors in `tests/vectors/gearbox-handshake.vectors.json`, each with its derivation in the note, run through `tests/gearbox34-handshake-projection.test.mjs`.

For an Auto request the owner does not route, the CLI runs the same fixed configuration path as an unset request and projects its resulting receipt cell into `routing.gear`. The cell reports the actual fixed `fast`/`ultrafast` mode, or `off` when no chooser is configured or an underlying explicit Standard preference runs no chooser; it never selects a mode or activates Auto. The text receipt adds exactly `gearbox: requested auto, served <mode> (owner did not route)`. An owner-routed Auto request keeps its controller and never carries this unrouted cell. This initial-request rule does not change mid-drive revocation.

## AUTOCONFIRM35: Auto decides per DONE whether the agent confirms it

Owner's direction (4 Nov 2026): there is no settings toggle; Auto decides per DONE. The request's boolean `doneToAgent` stays only as the benchmark switch.

**Signal facts.** `gearSignal` accepts two optional DONE facts and preserves them only when supplied: `answerPick`, a probability (the confidence of the picked answer line), and `pickedLineIncomplete`, a boolean (that line ends at the clip mark `…`). Any other value is invalid. `validSignal` accepts them optionally, so older rows, sidecars and drive states keep their exact shape. `tables` never reads them: every `gearStep` output is unchanged.

**The row.** `tables` is byte-frozen by landed tests (`tests/gearbox34-signals.test.mjs`, `tests/pure-gearbox-coverage.test.mjs`), so the row is the sibling frozen table `doneConfirmTable`, evaluated by the same expression evaluator through `gearDoneConfirm({policy, signal, request?})`. It returns `{doneConfirm, event, decide}`.

`doneConfirm` is one of `always | never | thin_pick`, resolved in this order:
1. A pinned selection: `always` if its `doneToAgent` is true, else `never`. Fixed modes are unchanged.
2. A boolean `request`: true → `always`, false → `never`.
3. A policy `doneToAgent` of true → `always`.
4. Otherwise `parameters.doneConfirm` = `thin_pick`.

| row | when | event | decide |
|---|---|---|---|
| `done_agent` | DONE, `always`, agent present | `done_agent` | `confirm` |
| `done_thin_pick` | DONE, `thin_pick`, agent present, `confidence >= p.doneBar`, and (`answerPick < p.actionBar + parameters.pickMargin` or `pickedLineIncomplete`) | `done_thin_pick` | `confirm` |
| `none` | otherwise | null | `chooser` |

`pickMargin` is 0.05. The bar is the policy's own `actionBar`, so 0.5 + 0.05 = 0.55 exactly in IEEE double: 0.549 confirms, while 0.55 and 0.551 do not. An absent pick never satisfies the margin. A DONE below `doneBar` stays with the `done_doubt_*` cells.

A confirming row has exactly `done_agent`'s output. The Auto drive re-decides that chooser DONE with `doneToAgent:true`, so the existing `*/done_agent` cell, its downshift and the `done_confirm` hand-back run unchanged.

The 37 hand-derived vectors are in `tests/vectors/gearbox-autoconfirm35.vectors.json` (`tests/autoconfirm35-gearbox-vectors.test.mjs`).

## STRONGDONE36: no agent confirm turn after a strong, shown DONE under a rule-sourced confirm

**Authorship.** With `doneToAgent` true the agent writes the answer the judge grades. When this row skips, the drive writes it: `done()` emits `answer` (the finish text) exactly as fixed Ultrafast does. The A/B therefore gates on completions as the judge grades them and on WRONG-DONE.

**Facts.** `gearSignal` accepts a third optional DONE fact, `shown` (a boolean: the finish's own verdict, `reply.ok === true` and `reply.shown` true or a non-empty list). The drive supplies it only at the hand-back consultation. `gearDoneConfirm` accepts an optional `source`: `request`, `default` or `rule:<id>` (id 1 to 64 of `[a-z0-9-]`, first not `-`); anything else is invalid. The evaluator gains `prefix` (a string that starts with the given string).

**The row.** `doneConfirmTable`'s rows and parameters are pinned by landed tests, so the row is the sibling frozen table `strongDoneTable`, evaluated after `doneConfirmTable` by the same entry. `strongDone` is the expression `p.doneBar` (0.9 by `tables.parameters`), not a second literal. `parameters.strongDoneSkip` is the switch; `false` returns `doneConfirmTable`'s result unchanged.

| row | when | event | decide |
|---|---|---|---|
| `done_strong_shown` | base row `done_agent`, DONE, `doneConfirm` `always`, not pinned, `source` starts with `rule:`, `confidence >= strongDone`, `shown` true, `strongDoneSkip` true | `done_strong_shown` | `skip` |
| `none` | otherwise | the base result | the base result |

**Consultation points.** The choice-time call (fast-drive, the AUTOCONFIRM35 call) carries neither `source` nor `shown`, so it never skips. `done()` consults once more for a completed Auto drive whose policy `doneToAgent` is true: the signal is the DONE choice's (`decision.signal`, built by `factsOf` from the pick's `rawConfidence`) plus `shown` when a finish ran; the policy's `doneToAgent` is the declared one (`start.policy`), never AUTOCONFIRM35's per-DONE raise, so a thin pick that raised the confirm keeps it. On `skip`: `handBack` is false (`handoff: done_shown`, `reason: null`, `resume: false`, `answer` present, the completed words), `gears.doneConfirmSkipped: "strong_shown"`, and one trace row `{what: "done-confirm", row: "done_strong_shown", decide: "skip"}`. Nothing else in the receipt changes.

Hand-derived vectors: `tests/vectors/gearbox-strongdone36.vectors.json` (`tests/strongdone36-gearbox-vectors.test.mjs`).

## ADAPTIVEPARTS01422: a one-line DONE on a task that states two or more things goes to the agent

**The miss.** On Adaptive, a chooser DONE (or gear 2's verbatim arrival line) finished a task that asks two things with one line (Cambridge_Dictionary--9, Apple--19, BBC_News--12 on 370476bef). `want` (`listCountOf`) counts values, not asks, so nothing saw it.

**The cue.** `statedReportParts(task)` (pure, exported): `1 +` the joints where the task coordinates a second report ask: `and` or `;`, then a wh-word, or a report verb (`find`, `look up`, `get`, `give`, `tell`, `list`, `say`, `name`) taking an object (a determiner, pronoun, `whether`/`if`/`what`/`how` or a digit), with a report ask (a wh-word or a report verb) earlier in the text. `0` for a non-string. A bare comma is no joint. It answers "two or more", never an exact count: an over-count costs one agent confirm, never an answer. Known misses (recall, not regressions): a noun-phrase list of asks ("the course name and the instructor's name"), `show` after `and`, a second question in its own sentence.

**The row.** `doneConfirmTable`'s rows and bytes are pinned, so the row is the sibling frozen table `partsShortTable`, evaluated on the base row's context after `doneConfirmTable` and before `strongDoneTable` (which only acts on `done_agent`, so the two never meet). Optional top-level inputs `statedParts` and `answerLines` (non-negative integers); without them the result is the base's byte for byte.

| Row | When | Event | Decide |
|---|---|---|---|
| `done_parts_short` | DONE, `doneConfirm` `thin_pick` (no request boolean, not pinned, no declared doneToAgent), agent present, `confidence >= doneBar`, `statedParts >= partsMin` (2), `1 <= answerLines <= linesMax` (1) | `done_parts_short` | `confirm` |
| `none` | otherwise | the base result | the base result |

It wins over `done_thin_pick`: a two-part task's thin pick is a parts confirm, so the drive never sets `thinWithheld` for it (CONFIRMWHOLE0105 cannot withhold it).

**Drive.** At the AUTOCONFIRM35 call the drive gives both facts only when it knows the DONE's line count: `d.text`'s non-empty lines, else 1 for a pick the finish would send (over `minConfidence`, not the task's words); a DONE whose answer the writer would compose gives neither (today's result). Two more Adaptive-only reads of the same cue: the ARRIVEANSWER36 row is still consulted and recorded, but its finish is refused when `statedParts >= 2` (recorded as row `none`; the compact row's own `compact_answer_needs_agent` stands), and R11's probe fact `wantSingle` is false there (the probe passes as `list_answer`). Standard returns `refused` before any chooser step; fixed modes are pinned. One-part tasks: unchanged bytes and calls.

Rows: `tests/adaptive-parts-01422-{cue,drive,replay}.test.mjs` (non-author, red first on 4e1f92a12).

## ADAPTIVECOND01427: on a task the chooser marked conditioned, gear 2 does not finish alone

**The miss.** On Adaptive, gear 2 finished a task that states conditions with its one verbatim line: a name alone where the task asked for one meeting a rating and a count (the line went out unchecked, `answerVerified` null), or a line the owner's own finish check then refused, spending the task's one correction before the agent started. Over 63 runs of the kit on v0.10.14.25-sealed that is 3 arrival lines sent; the same 5 lines held back over 63 runs of the prototype all gave answers the two answer readers passed.

**The fact.** The chooser's own reading of the task (`taskConditionsQuestion`, asked once per invocation on the structured route when the drive is given `askConditions`): `conditionedMarked(read)` (`src/pure/fast-choice.mjs`) is true when the mark is `conditioned` at `PLAIN_MARK_BAR` (0.9) to 1. No new model call; `plainMarked` is its mirror.

**The drive (no table changed).** In gear 2's reply stage, when the task is so marked, states fewer than two things to report (two or more is ADAPTIVEPARTS01422's), the run is not after a refused finish, the request gave no `doneToAgent` and an agent is present, each finish gear 2 would send is held back at its own decision point. "Would send" is read as `sendFinish` reads it: the finish check is on, and where the typed finish check is on it does not refuse the finish's own lines. A line it refuses is not held: TYPEDFINISH36's refusal and its line for the agent stand, and the record is the base's.

| Finish | How it is held back | What decides instead |
|---|---|---|
| `compact_answer` (the chooser read one fact) | the reply is read with `taskShape` `unknown` | `compactHandbackTable` itself (`compact_answer_needs_agent`), then the arrival row below |
| `compact_arrival_answer` | refused as ADAPTIVEPARTS01422 refuses it: recorded row `none` | `gearCompactHandback` for the same input |
| `agree_accept` (R11) | the agreement is consulted and noted as before; its finish is not taken | the compact row stands (`compact_answer_needs_agent`) |

Steps are untouched. The record gains one word, present only then: `gears.handback.conditioned`, the finish the sealed drive would have sent (the first, when two are held in one reply). The handback keeps the chooser's reading (`taskShape`, `shapeSource`) as read.

**Not built: gear 1.** A confident chooser DONE on such a task still finishes as before. Sending it to the agent was tried on a real page twice (the prototype): the agent listed the page the small models had reached and the answer's reading did not change.

Rows: `tests/adaptive-cond-01427-{predicate,pure,drive,replay}.test.mjs` (non-author, red first on v0.10.14.26-sealed).

## ULTRAGAP36 (a3): route consolidation in the chooser's reader, behind one declared switch

**The row.** `routeMergeTable` is a sibling frozen table (like `doneConfirmTable`; `tables` stays byte-frozen), evaluated by the same evaluator through `gearRouteMerge({policy})` → `{routeMerge}`. Input closed to `policy`, which must pass `validPolicy` (the policy shape is not widened); else `invalid_input`.

| `parameters.routeMerge` | `p.pinned` | `routeMerge` |
|---|---|---|
| any | true (a fixed mode) | false |
| false (a flipped copy; the pre-landing default) | false | false |
| true (LANDED default: what the A/B ran) | false | true |

**The consumer.** The Auto drive passes its active policy to `readTypeSafeAction` (`src/pure/fast-choice.mjs`) as `policy`; fixed modes pass none. The reader reads this row (an explicit boolean `routeMerge` option wins, for tests and callers that state it). Off: every key, decision and receipt is main's.

**What the switch turns on (fast-choice.mjs).** F1 `routeWords`: lower-case; whitespace runs → one space; trim; apostrophes ’ ‘ ´ ` → '; quotes “ ” „ → " (FOLDQUOTE36, FC-0336); nothing else. F2 `actionKey({..., routeMerge: true})`: listed CLICK, FILL, SELECT and CHECK keys are main's `low()` of the label byte for byte (the map never re-keys a listed control); a SEARCH (site, or a field + Enter), a CLICK by words or a FIND whose words meet exactly one listed link's label under F1 keys to that link's OWN key. F3: no fold when more than one listed row meets the words (apostrophe-different labels), when the one matching row is not a link with a non-empty href, when rankElements flagged it `duplicate: true` (the page listed the label more than once), or when no listed label meets the words (exact after F1: a one-word difference never folds). KNOWN LIMIT (round 2): the duplicate flag is counted after the listing's cuts (150 rows, then 60), so a twin removed by the cut is not seen. Keys main already shares (a FIND of a clickable's words; the CLICK of those words) stay shared; a3 splits nothing. F5: the reader groups the answer both ways; a group that joined two or more plain groups runs its listed CLICK (its own probability ≥ `FOLD_CLICK_FLOOR`; a joined group with no such click, or one under the floor, folds nothing on that answer); only when the WINNER is a folded group does the decision carry `fold: {target, with, without, clickP, winnerChanged}` (`target` = the executed listed click's ELEMENT INDEX — never an actionKey or label: receipts carry indices and closed tokens only (Sol, r1g); masses rounded to 6 places; whether the option that runs belongs to another plain group than main's winner); the drive copies it onto the `choose` trace row and counts `gears.routeFolds: {changed, unchanged}` (absent when no fold). r1d: a fold needs the listed click's OWN probability ≥ `FOLD_CLICK_FLOOR` 0.05 (a safety floor, not fitted: an offered-and-rejected click must not run on mass borrowed from its routes); `clickP` is that probability, in the receipt. F4 (number-bearing phrases whole) is not in this round (removed as an unwired rule; round 2). Vectors: `tests/vectors/fast-choice-ultragap36.vectors.json` (`tests/ultragap36-fold-vectors.test.mjs`).

## MIDDLEGEAR36 round 1b: bounded compact continuation

`compactHandbackTable` is the frozen JSON authority for compact admission, destination vetoes,
action admission and action-result handling. Its parameters are `compactHandback:false`,
`compactChars:8000`, `compactStepsMax:2`, `compactConfirmPolicy:'active'`, and
`agentBudget:{turns:48,noProgressTurns:4}`. The ordinary `tables`, done-confirm and strong-DONE
policies are unchanged. There is no caller switch. The agent budget remains a declaration,
with no enforcement in this round.

Two compact actions permit an index-to-destination move and a read. Stage 1 did not establish
an optimum chain length; two is a conservative bound, not a benchmark fit or a performance claim.
The next probe at two dispatched actions refuses before another writer call. Ordinary chooser
completion remains possible after action two. A failed dispatched action consumes one; preparation
reads, finish and rejection before dispatch consume none. Existing global steps, repeat detection,
document/owner guards and normal action confirmation remain effective.

### Closed consultation

`gearCompactHandback(input)` is also available as `gearbox({fn:'gearCompactHandback',input})`.
Every phase requires own `gear,policy,signal,reason,writerPresent,menuCurrent,phase,compactSteps,
actionSlotAvailable,taskShape` properties. Optional counters retain the existing bounded clean/wait/doubt/pin
shape. Existing gear/policy/signal and agentless-ultrafast validation is unchanged.
`phase` is `probe|reply|retarget|result`; `compactSteps` is a safe integer in 0..2 and
`actionSlotAvailable` is the drive's boolean observation of the existing action-slot budget.
`taskShape` is `single|unknown`: only this drive invocation's declared complexity `short` earns `single`.
The CLI passes closed `complexitySource:request|none` and `invocationComplexity:short|medium|long|null`
separately from saved/default gear routing. Missing/invalid source or complexity means undeclared.
A current medium/long declaration stays unknown even when the chooser says yes. For an undeclared
invocation only, a first chooser `task_shape:yes` with numeric confidence in 0.9..1 earns `single`.
Anything else yields `unknown`, treated as multi-part. No compiled fact or inferred complexity earns
`single`. With compact handback ON, that closed yes/no question accompanies the first existing chooser
request only (TypeSafe Choice or flat chat JSON with its own confidence); no extra call is made.
Declared short wins over every chooser response; otherwise a qualifying yes has source `chooser`,
and every unknown has source `none`. Shape parsing does not affect other chooser answers.
The compact module does not add fields to generic gear policy or signal contracts.

A probe carries no verdict, destination, selected-action or result facts. Optional existing
finish/confirmation booleans may accompany it; when present they must be booleans.
The ON probe admits extraction only after ordinary eligibility is established, preserving the
OFF static graph and synchronous scheduling. `writerPresent` and `menuCurrent` are booleans.

A reply adds every field below, as own properties:

| Field | Closed value |
|---|---|
| verdict | `{kind,verbatim,stepListed,stepClass}` only |
| verdict.kind | `answer|step|not_here|invalid|empty|error` |
| verdict.verbatim, verdict.stepListed | booleans |
| verdict.stepClass | `read|navigate|other` |
| answerIsTaskWords | boolean; the same case-insensitive trimmed task-phrase equality used by ordinary DONE |
| finishAllowed, wantSingle | booleans; existing finish permission and null-or-one count |
| doneToAgentDeclared, doneToAgentActive, agreesWithCandidate | booleans; existing confirmation observations |
| destinationPathMet | true, false or null; null means no scanner path span |
| destinationCount | nonnegative safe integer |
| destinationMet | boolean; all destinations satisfied in order; true for an empty list |
| destinationSource | `destinations|phrases|none` |
| namedLinkCount | nonnegative safe integer |
| namedLink | original action index iff count is one; otherwise null |
| selectedStep | null or own `{op,target,textPresent}` |
| selectedStep.op | `CLICK|SEARCH|FIND|FILL|SCROLL` |
| the selected step's target | nonnegative safe element index or null |
| selectedStep.textPresent | boolean; no payload enters the kit |
| selectedStepClass | `read|navigate|other` |
| stepExecutable, replyFailed | booleans |
| menuIndex | selected original action index or null for a free FIND/SEARCH production |

`menuIndex` completes the design's original-index output binding: an element target is not an
action index. A singleton ANSWER projection requires `menuIndex === namedLink`, a nonnull action
and class navigate. A writer STEP requires a nonnull action and selected class equal to its verdict
class. A null action requires other/false/null for class/executable/menuIndex. Source destinations
is equivalent to count greater than zero. A met nonempty destination list has no pending named
links. Source none has zero named links. An error verdict requires `replyFailed:true`; empty is
a separate ordinary fall-through kind, never automatically error. The provider's reasoning-token
measurement belongs to the drive receipt, not the kit input.

A result carries the same admitted action/reply binding and adds own `dispatched` (boolean) and
`stepOutcome` (`ok|acted_unconfirmed|navigate_failed|ambiguous|refused|repeat|stalled|unavailable|error`).
Its action must be executable, read/navigate, admitted as either a listed STEP or a verbatim singleton
ANSWER with finish gates true, with an available slot and no reply failure. A current binding failure
reports unavailable while retaining that admitted projection; it never rebinds another action.
Success with dispatched false and dispatched results at count two are invalid. Failure can be
pre-dispatch or post-dispatch. The drive retains the private outstanding binding; the kit does not
accept page strings, command objects, hrefs, answers, URLs or digests. Unknown/missing/inherited
required properties, unsafe integers and inconsistent combinations return `{error:'invalid_input'}`.
Inputs and policy are not mutated; nested output actions and budget objects are copied.

Part 9 adds a `retarget` phase with the same admitted action binding and result facts, requiring
`dispatched:true`, `stepOutcome:ambiguous`, and an own closed `retargetClass:same|changed|unresolved`.
The fact is forbidden in every other phase. The drive resolves the picked ambiguity candidate
against its underlying listed element (not the ranked menu's coalesced label or candidate index),
then uses the shared `stepClassOf` to compare with the admitted class. Missing or nonunique
resolution supplies unresolved. The kit alone decides whether to retry. An admitted retry does
not count a second logical compact step; a rejected retry retains the original dispatched attempt
and the ordinary result bookkeeping, with no destination progress. Ordinary and OFF ambiguity
handling stay unchanged. After an allowed retry, progress uses the picked element's own action
words, including its href path, and the observed post-action URL; no original-target words carry over.

### Ordered rows

Base means ON, unpinned, writer present, gear not standard, and one of
`low_confidence|refused|done_confirm|no_value|chooser_invalid|ambiguous|repeat|stalled`.
Current means base plus current menu. A means a verbatim answer. S means a listed read/navigate
STEP with equal selected class. Unmet means `destinationPathMet === false` OR
`destinationCount > 0 && destinationMet === false`. All predicates are frozen JSON expressions;
the drive extracts facts and enacts the selected result.

| Ordered row | Condition after preceding rows | Result |
|---|---|---|
| none | Not ON, including pinned | none, ineligible, no compact count |
| compact_retarget_class | Retarget phase, changed or unresolved | none, retarget_class, refused; count the original dispatched attempt once |
| compact_retarget_same | Retarget phase, same | retry, confirm none; defer count to the action result |
| compact_step_failed | Result phase, failure outcome | none; precise step reason and terminal handoff; count increments iff dispatched |
| compact_step_continued | Result phase, ok or acted_unconfirmed | continue; count increments once |
| none | Not base | none, ineligible |
| none | Menu stale | none, menu_stale |
| compact_steps_exhausted | Count at max | none, ineligible, compact_steps_exhausted |
| compact_eligible | Probe | eligible, none; one writer consultation permitted |
| compact_reply_failed | Reply failed | none, compact_error |
| none | A, finish disabled | none, finish_disabled |
| none | A, not wantSingle | none, list_want |
| compact_destination_ambiguous | A, namedLinkCount greater than one | none, destination_ambiguous |
| compact_destination_unmet | A, unmet, zero named entries | none, destination_unmet |
| compact_step_unavailable | Singleton A or S, unexecutable | none, step_unavailable |
| compact_action_exhausted | Singleton A or S, executable but no global slot | none, compact_action_exhausted |
| compact_destination_step | Singleton A | step; original named index, closed action, confirm none |
| compact_answer_task_words | A, answer equals a task phrase | none, answer_task_words |
| compact_answer_needs_agent | A, taskShape unknown | none, answer_needs_agent |
| compact_answer | A, taskShape single, no unmet fact, zero named entries | finish; existing completion transition, confirm none until shown is known |
| compact_step | S | step; original selected index, closed action, confirm none |
| none | Remaining reply | none |

Core Q3 extends step_unavailable to a listed invalid SEARCH or SCROLL projection whose command
is not executable. This is a refusal only, not authority for an other-class action. Non-search
SEARCH never executes; SCROLL is absent from the compact menu and never executes this round.
Other invalid or unlisted controls remain the ordinary none fallback.

Unknown-shape ANSWERs hand back after all preceding vetoes and the singleton destination STEP;
read/navigate STEPs remain eligible for either shape.

Result policy is independent of the original hand-back reason and never falls into reply rows.
Failure reason is `step_` plus its closed outcome. Terminal handoff is refused for navigate_failed,
ambiguous, refused and unavailable; repeat for repeat/stalled; error for error. No raw error prose
is inspected. Every result receipt uses confirm none. Owner/document recovery outranks compact
policy and cannot substitute a stale target.

The full fallback path/count matrix remains: with zero named links, false vetoes while true/null
may finish only for taskShape single; unknown hands back answer_needs_agent; with one link every path state proposes that step; with several every path state is
ambiguous. The primary ordered destination fact adds its own veto: an unmet destination with no
link cannot finish even when the path fact is null. When all destinations are satisfied, link counts
refer to no pending destination and are zero. Phrases-only executes only when destination extraction
returns an empty list; source records which extraction was used.

All results retain `{on,eligible,row,decide,confirmPolicy,agentBudget}`. Active eligible events and
result events carry `compactSteps`; OFF and otherwise ineligible responses gain no count.
STEP adds `{action,menuIndex,step,confirm:'none'}`. `step` is the ordinary controller transition,
separate from the closed action projection. It evaluates the selected gear's otherwise cell through
the unchanged `tables.context` and `tables.result`; it never raises confidence to obtain admission.
ANSWER evaluates done_complete/done_no_agent through the same evaluator. Its outer decide is finish,
while the transition's decide is chooser. Confirmation is deferred until shown is known; active policy
requires shown, active confirm and no explicit true request, and agreement also requires candidate
agreement. The declared start-policy fact remains available for analysis. The skip belongs only to that exact compact finish; prior compact events cannot authorize
a later ordinary DONE. The 48/4 budget and active/agreement measurement contingency remain unchanged.

`validDriveState` accepts optional `compactSteps` as a safe integer in 0..2. Absence retains the
old continuation schema; old state is accepted and the drive initializes zero. ON same-task valid
restore retains count; OFF writes no count. `agentBudget` stays optional, positive safe integers
with exactly turns/noProgressTurns. No agent-step enforcement is added.

### Part 10 completion boundary

`gearCompactConfirm({shown,doneToAgentRequested,doneToAgentActive,agreesWithCandidate})`
accepts exactly those four own boolean facts. It is also available through `gearbox`.
After a successful compact finish, the frozen compact table allows skip only when shown is true,
no explicit doneToAgent:true request exists, and doneToAgentActive is true; agreement policy
additionally requires agreesWithCandidate. The pre-finish reply always carries confirm none.
The drive enacts the post-finish decision and copies it to the final compact receipt.

Completed compact finishes do not inherit no_answer or answer_may_be_on_page terminal labels.
An interrupted ambiguous act adopts its observed post-act LOOK before rebuilding the compact
menu. Receipt model values pass through recordedModel: exact engine vocabulary ids, fixed named
capability-table families, or configured; arbitrary served strings never enter the receipt.

### Reader, destination and receipt boundaries

One `stepClassOf` classifies both offered menu entries and reader selections, preserving original
indices. Only typed href-link CLICK, site/typed-search SEARCH, FIND and typed-search FILL are offered.
Duplicate/missing element indices and unsupported controls do not acquire authority. The compact
reply normalizer removes trailing ECMAScript whitespace, then at most one whole-reply pair of single
quotes, double quotes, one backtick or triple backticks (triple first), then trailing whitespace newly
exposed. It never trims leading whitespace, recursively unwraps, repairs payload quoting, case-folds,
normalizes punctuation, joins lines or unescapes JSON. Remaining CR/LF is invalid. Exact ANSWER must
match a displayed trimmed handed line and returns the original handed line. The page cap remains 8000;
cutLines is counted on the same whole-line prefix handed to the writer.

The new pure taskDestinations leaf is separate from compileTask and task-finish-check. It returns
ordered firm navigation phrases from generic instruction forms. The drive tracks only enacted
navigate-class matches in order, with whitespace/case normalization and literal substring matching
in either direction, requiring at least three letter/digit code points. URL path satisfaction applies
only to words already recognized as scanner path spans. Named matches count href-link CLICK entries
only, never SEARCH. No benchmark destination URL or site-specific rule enters extraction or policy.

The ON receipt is the last compact event, including a budget/stale refusal, not a cumulative writer
receipt. Earlier events remain closed traces. OFF and base-ineligible runs gain no shape key or receipt. It records taskShape (`single|unknown`), shapeSource (`declared|chooser|none`), stage, kind, row, decide, confirm/confirmPolicy,
verbatim/stepListed/stepClass, selectedStepClass, op/target/textPresent/menuIndex, destinationFactsPresent,
and (only when extracted) destinationPathMet/destinationCount/destinationMet/destinationSource/
namedLinkCount/namedLink, compactSteps/compactStepsMax, dispatched/stepOutcome, chars/cutLines,
tokensIn/tokensOut/reasoningTokens/ms, declared model, chooser/other route and unchanged agentBudget.
`bareLine: true` (WRITERLINE0105) is written, on this receipt and on the compact-handback trace row, only when
the writer's reply was a bare handed page line (no ANSWER:/STEP:/NOT_HERE token) read as its ANSWER form; that
happens unless the drive knows the task is not one value (a declared medium or long complexity, from the request or
the gear declaration, the declared-long guard, the chooser's confident multi, taskShapeMulti, or a count of asked values
above one, want, as list_want reads it). Otherwise the key is absent.
Reasons are the table's closed tokens. Empty content has kind empty and is counted separately from
transport/read error. The compact-purpose OpenRouter chat request disables reasoning; other provider
requests are unchanged. No generated text, page words, hrefs or digests enter the new receipt/facts.

Coverage lives in tests/middlegear36-kit.test.mjs and tests/middlegear36-kit-r1b.test.mjs: frozen JSON,
all eligible/excluded reasons, modes, confirmation cross-products, all ordered row families and overlaps,
0/1/2 budgets, 3-by-3 path/link matrix plus ordered destination veto, every result outcome/dispatched/count
combination, class/op/index/payload projection, unchanged otherwise transitions, missing/inherited/unknown
facts, strict value validation, JSON portability, copy/no-mutation and production continuation validation.

### Round 1b destination leaf and private extraction

`taskDestinations(text)` in `pure/task-destinations.mjs` is a pure instruction
reader, with no I/O, clock, compiler mutation, site rules or benchmark data.
It returns ordered `{words,strength:'firm'}` entries for imperative `open`,
`go to`, `follow the link to`, `navigate to`, `visit`, and `click`. A `then`
continuation inherits navigation syntax; a preceding pronoun navigation may
establish syntax without producing a destination. Other clauses break the chain.
Bare pronouns never produce destinations. The closed nonnavigation-leading
verb list excludes reporting, reading, writing, searching, calculation,
extraction, measurement and other nonnavigation instructions from elliptical
`then` clauses; it is a bounded grammar, not an unrestricted language parser.

ASCII single/double quotes, backticks and curly quote pairs are atoms. Their
marks are removed; internal apostrophes remain. Quoted commas, conjunctions and
trailing noun words are retained. Decimal/version dots remain; only sentence
periods divide clauses. Balanced parentheses are retained as part of the
name, including their contents; they are not a license to delete qualifiers.

The exact closed leading article/possessive list is `the|a|an|its|their`.
Prefix wrappers are `(product|project|manual) page (for|of)` and `page (for|of)`.
Trailing wrappers are `reference manual|project page|product page|manual page|
fact sheet|sub-category|category|resource|entry|page|link|command`, longest first.
The `link` wrapper covers the charter's quoted-link form. A quoted atom's own
last word is not a wrapper. Descriptors outside those lists stay in the words;
there is no longest-name, proper-name, entity-resolution or benchmark repair.

The ON-only `pure/task-destination-facts.mjs` imports the unchanged path scanner
and the same `stepClassOf` used by the compact menu/reader. Only CLICK entries
classified navigate can count as named links; SEARCH never contributes. Match
keys collapse whitespace, trim and Unicode-lowercase; both sides require at
least three Unicode letter/digit code points. Matching is literal substring in
either direction, without accent/punctuation folding. Original action indices
stay distinct; multiple terms matching one index count once.

`destinationCount:0` has vacuously true `destinationMet`; normalized phrases are
then the only fallback and select `destinationSource:'phrases'`, or `'none'` if
none survive the threshold. Nonempty destination lists select `'destinations'`.
Only the first unmet destination contributes named links; all-met lists contribute
zero. One enacted navigation consumes at most one named hop, even for identical
consecutive names. The handed pathname may consume consecutive path hops only
when each complete extracted name is itself an exact scanner span and its
serialized path passes the conservative f1 containment. Ordinary prose slugs
cannot establish arrival. The helper's completed index and namedLinks array are
private drive data, not kit fields or receipt payloads.

Coverage vectors are in `tests/middlegear36-destinations.test.mjs`: every verb and
strip; quote/apostrophe/version/parenthesis/multi-hop forms; pronoun and
non-navigation witnesses; path absent/met/unmet/invalid/scheme/host/query/fragment,
case, encoded separator, Unicode, dot segment, trailing/interior slash, root,
segment boundary, multi-span and filesystem negatives; href-only classification,
phrase fallback, duplicate action indices, and ordered progression. Expected word
checks compare source slices and assert booleans, never emit word-valued expected
assertions. Offline coverage reads only the 22 task texts at the design's cited
log lines; it does not read the benchmark grader file or URL expressions.

## ARRIVEANSWER36: a verbatim compact answer on arrival (the rule wherever Auto's compact hand-back is on)

`gearArrivalAnswer({arrival,compact})` (also through `gearbox`) reads the sibling frozen `arrivalAnswerTable`;
`compactHandbackTable` and `gearCompactHandback` are unchanged. `arrival` is a boolean, `compact` the compact reply
input; anything else is invalid input. It evaluates `gearCompactHandback(compact)` first and returns
`{arrival,row,decision}`, where `decision` is that compact decision unless the row below is selected. The drive consults
it at every compact reply wherever Auto's compact hand-back is on and the finish check runs on its answer (never in
Lean, `finishCheck:false`, where the drive is main's); there is no switch.

Row `compact_arrival_answer`: `arrival` true; the compact row is `compact_destination_unmet`,
`compact_answer_needs_agent`, or `compact_destination_ambiguous` with `destinationCount` 0; a verbatim ANSWER with
`finishAllowed`, `wantSingle`, not `answerIsTaskWords`, `destinationPathMet` not false and `destinationCount` under 2.
Every other compact row keeps its decision. When the row is selected the decision is the refusal's head without its
reason, with this row's name, `decide:'finish'`, `confirm:'none'` and the `step` `compact_answer` evaluates; the drive
enacts it through the existing compact finish (a refused finish hands back).

The drive passes `arrival` true only when the click below was an arrival AND the hand-back read is bound to it
(`arrivalBinding`, a closed word): `bound` when the read was taken at the arrival look's address, compared whole (origin,
path, query and fragment), and the drive's own document and address are still that look's; `moved` when any differs;
`unknown` when the read carries no address. The owner stamps only the drive's own hand-back read (Auto, a drive gear,
decider `chooser`, `read` at limit 16000) with `readAddress`: the page's address (and document generation) captured
before the read and again when its reply is built, given only when both are equal, else null. The address comes from the
runtime's own record (`page.url()`), not from the page. Residue: a route change that leaves the address identical, or
that leaves and returns within the read, is not seen.

The click fact, never page text: the step enacted immediately before this hand-back, in this invocation,
was a CLICK on a listed link (navigate class), not retargeted through APC's candidates, whose own reply was ok, read a
new document and carries the identity of the document the following look is of; that document is not the one the click
was chosen on and is at another address; nothing but looks (describe, read, scan) was sent since; and that look's
document and address are still the hand-back's. It is not saved. A redirect that completed before the click's reply is
an arrival on the page it reached; only a document that changes again between the reply and its look is refused.

ARRIVALFIND0105: a FIND step counts among the looks. A batch whose only act is one `find` suspends the click fact; that
step keeps it when the find ran (ok), its own reply is of the document it was sent on, and the step's look (a fresh one
whenever the find's receipt shows a page or document change) is still the arrival's document at the arrival's address.
Anything else ends it as before (a find that moved the page or the document, a click, fill, search, press, wait, navigate,
or a refused or failed act). Nothing but the click above makes the fact. When the fact the row reads was kept across a
find, the record adds `arrivalKeptFind: true` (absent otherwise). Coverage: arrivalfind0105-drive.test.mjs.

When the row is consulted the hand-back record gains `arrivalAnswer: {arrival,binding,row,answerSha256,
agreesWithCandidate,noAnswer}`: the click fact, the read's binding word (null without an arrival; never an address), the
row it names, the hash of the handed page line (null when the reply is not a verbatim
ANSWER; the line itself is never recorded) and whether it is the chooser's candidate. `noAnswer` is null for a usable
verbatim ANSWER, else one closed token from the reply reader (`compactReplyReason`): `empty|not_here|step|step_other|
step_extra_text|step_unlisted|multi_line|no_answer_prefix|differs_in_spacing|part_of_one_line|part_of_several_lines|
spans_lines|matches_no_line`, or `error` when the read or the writer failed. A hand-back whose last compact event did
not consult the row carries no such key. Coverage: the test files prefixed arriveanswer36.

## SETTLEAUTO36: model-class settle policy

Finish verification (`finish` checking `shown`) is NEVER removed or weakened for speed. The owner's measured finish cost is about 0.23 s per task; the gap is waiting. The speed toggle is **Settle waits: Auto | On | Off**; **Off is the race position with finish verification still running**. If capture 2 shows the search and navigation waits can be shortened safely, they join this same Auto/Off setting; there is no separate verification toggle. Every benchmark claim names its settle-waits setting.

Auto resolves **once per request** from that request's declared model class and never changes during a task. The class rule rests on the harness's measured evidence, so the owner ruled that the three existing wait sites need no new per-class A/B (6 Nov 2026). Strong class → off: Grok 4.6 completed 40/40 with the waits on and 40/40 with them off on set C, 0 WRONG-DONE in either arm (`delivery-2026-10-02/buultra-setd-2026-11-05/stdsw-fullrace.jsonl`; APCSW1105 engine-operation subset n=28/arm in the ACTSPEED36 design in cut7). Light or unknown class → on: GLM lost completions with lean ON (the 30 Oct browser-harness race report; that arm also lowered reasoning, so it supports the conservative default rather than isolating settle). The navigate quiet wait is not one of these sites; it is NAVLOAD36's, held until its own safety check.

`settleTable` is a sibling frozen table evaluated by `gearSettle({class, mode})`; it leaves the existing `tables` untouched. Both keys are required and closed: class is `strong`, `light`, or `unknown`; mode is `ultrafast`, `fast`, or `standard`. Invalid values and extra keys return `{error: "invalid_input"}`. `gearbox` dispatches `gearSettle` too.

| Class | Row | Default settle | Reason |
|---|---|---|---|
| strong | strong | off | class_strong |
| light | light | on | class_light |
| unknown | unknown | on | class_unknown |

The result is `{settle, row, reason}`, with only these closed tokens. Each class has its own `on`/`off` parameter so an unqualified class can retain `on`; changing the `settleAuto` parameter to false selects `{settle: "on", row: "auto_disabled", reason: "auto_disabled"}` for every class and mode. Mode is validated but does not alter the decision. This is a policy row only; the separate settings layer resolves explicit overrides and supplies the request's declared class. The lane default is subject to the design's A/B shipping gates.

A receipt carries `settleWaits` only as `auto_off`: the policy in force for that request — Auto resolved the settle waits off for a declared strong class. It records the resolution at the settings read, not a measured skip: an operation that had no wait budget left would not have waited under main either, and the owner's read sites are protected and are not reordered to tell those apart. Its absence means main's behaviour for the stored setting.

## NAVLOAD36: the navigate quiet wait under settle waits

`settleSiteTable` is a sibling frozen table (it leaves `settleTable` untouched) evaluated by `gearSettleSite({site, settle, loadState})`:
site is `navigate`, settle is the base resolution `on|off`, loadState is the runtime's `complete|pending|unknown`. Its parameter
`navigateFollows` is `false`, so every switch position and model class resolves the navigate wait to `on` (no navigation receipt token) until a
measurement commit flips that one cell after the safety check (one strong-model on/off comparison on set C; completions and WRONG-DONE
never worse). With the cell flipped: base `on` → `on`; base `off` with `complete` → skip the quiet window (`off`); with `pending` → await
the load event for at most the window On would use, 300 ms, never past the op budget (`off_bounded`); with `unknown` → the window runs
exactly as On and the reply is On's (no navigation receipt token).

Scope of `loaded` under Off (Core, 6 Nov 2026): it reports the committed document's own load event, recorded by the runtime's passive
lifecycle listeners. A page that later rewrites itself by calling `open()` on its own document is not observed — the driver forwards no lifecycle event for it
and a page-side probe is forbidden — so under Off the reply can say the page loaded while the replacement is still parsing. Under On
nothing changes. The real-browser row "R10 documented limit" pins this behaviour, so a driver that ever exposes the replacement fails it
and the limit can be lifted; a task in the safety check that hits this pattern is named in its handoff.

The settings module keeps its existing imports and synchronous injected settle resolver. The capability session resolves the tagged
navigation question through that same seam; without registration navigation stays On, even for stored Off. Untagged reads retain
main's explicit overrides and receipt rules. Tagged reads do not create or overwrite an ordinary settle receipt.

Navigation receipt changes on rebasing onto landed SETTLEAUTO36: `held` → omitted; `on` → omitted; `held_unknown` → omitted;
`off` → `off`; `off_bounded` → `off_bounded`. The pure helper uses null for the three unchanged-behaviour rows; reply and terminal
objects omit the property entirely. Only a consulted off policy produces a navigation token; previews do not record one. Completion
captures the request's decision before clearing its facts and never rereads settings to invent a token.

As with the landed settle receipt, these tokens record policy resolution, not measured elapsed saving: the protected owner reads the
policy before obtaining its remaining budget. A null or expired budget can mean no wait in either arm. The bounded-off timer starts
after navigation returns; On uses the navigation anchor and retained activity, so no universal shorter-than-On claim follows from
the 300 ms bound. Measurement must retain budget and wait traces. Absence of a token cannot distinguish held, On, unknown, or no
consultation; those counts require test/measurement facts, not new production receipt fields.

## AGENTEFFORT36 — declared caller effort (OFF by default)

`agentEffortTable` is one deeply frozen sibling kit table. Its `parameters.enabled`
cell is `0`; only the coordinator may change the one byte to `1` after the window U
and rollout gates. Existing `tables`, gear selection, confidence, finish, settle,
model calls and scheduling do not consume this recommendation. The caller's harness
owns the agent model call and may apply the declaration; APC cannot set that effort.

| row / shape | recommended effort |
| --- | --- |
| short | low |
| medium | low |
| long | default |
| unknown | default |

`gearAgentEffort({shape})` accepts exactly one own key and a shape from that table,
returns `{effort,row}`, and is included in `gearbox({fn,input})` dispatch. Invalid
input returns `{error:"invalid_input"}`. Like the other pure kit functions it can be
evaluated while OFF; only the output projections consult the enable cell.

When ON, `agentEffortFacts()` reads the rows as data and exposes
`{agentEffort:{recommended:{short:"low",medium:"low",long:"default",unknown:"default"},source:"kit"}}`
in fastStatus / gearFacts (including unconfigured status), passive `apc status --json`
and the owner's status. Help's index and status topic name this fact in an
engine-authored line. No guide/reference wording is changed.

`agentEffortReceipt(shape,declared)` adds `recommendedAgentEffort` only in task
context: navigate with explicit complexity or a nonempty declared task, or a drive
handback. No task context means absent fields, not an invented unknown task. A drive
uses this invocation's explicit short/medium/long complexity first; its existing
single taskShape maps to short, and a declared task of otherwise unknown shape maps
to unknown. Saved routing preferences are not a fresh task declaration.

Every recommendation carries `agentEffortMatch`: `match | differs | unknown` (Core's ruling,
6 Nov 2026: providers' defaults differ, so `default` is never mapped onto a named level).
No effort sent: `default` → match, a named recommendation → unknown. An effort that
envelope validation dropped, or one outside its own normalized scale → unknown. A valid
declared value: against `default` → differs; against a named recommendation → match only
when the caller's value is that name on its own scale, else differs. Host, scale and raw
value are never copied into these new outputs. Envelope admission and normalization stay
unchanged.

OFF returns empty projections and no help line: existing status, receipt and help
bytes, object identity on session reply pass-through, and scheduling remain unchanged.
The new suite pins the table, closed outputs, baseline bytes, import/read boundaries,
and OFF/ON decision and scheduling parity. PWM headline comparisons still require
identical effort across arms; declaration-using BU arms must state the setting.

## HANDUP0104: why gear 1 handed up (R3, 15 Nov 2026)

Gear 1 is the chooser (`ultrafast` and `fast` are the same chooser), gear 2 the compact writer, gear 3 the own agent or the
outside agent. When gear 1 ends its part of the drive without a completed DONE, the drive's end token says what ended it but
not why: `refused` and `low_confidence` are each several causes. `gearHandUp(facts)` (also through `gearbox`) reads the sibling
frozen `handUpTable` with the shared evaluator (`tables` and `compactHandbackTable` stay byte-pinned) and returns
`{reason, row}`: `reason` one of seven closed tokens (`HAND_UP_REASONS`; six of HANDUP0104 and CONDITIONUP's `task_condition`,
below), or null when the end is not a hand-up; `row` the table
row that matched. No model is asked; the facts are those the drive already holds at the end of the step.

| reason | means |
|---|---|
| `not_ok` | the command came back not ok |
| `choose` | the step needs a choice among results |
| `compare_count` | the step needs a comparison or a count |
| `unknown_shape` | the page is of no known shape |
| `loop` | gear 1 repeats itself on this page |
| `unsure` | doubt with no evidence of its kind |
| `task_condition` | the page offers, as a filter not shown as applied, a firm range the task asks for (CONDITIONUP, below): no chooser was asked |

Input, every key required and own: `handoff` (the drive's end token: `low_confidence`, `refused`, `blocked`, `chooser_invalid`,
`chooser_error`, `no_value`, `repeat`, `repeat_click_same_address`, `listed_short`, `max_steps`, `no_page`, `look_unavailable`,
`navigate_failed`, `error`, `document_changed`, `owner_revoked`, `done`, `done_shown`); `op` (the step's chooser op, or null);
the booleans `replied` (the act has a reply), `replyOk`, `candidates` (the reply listed candidates), `picked` (the pick cleared
the bar), `taskIgnored`, `finishSent` (a finish op answered), `typedVeto` (TYPEDFINISH36 kept the finish unsent), `targetLink`
(the target, or every listed candidate, is a link), `ranking` (the task ranks its values); `cause`, the drive's own site where
facts alone cannot tell it (`none`, `no_answer`: DONE with no answer words; `answer_on_page`: the temporal guard's stop;
`field_form`: a date, month or number field the phrase cannot fill; `task_condition`: CONDITIONUP's hand-up, below);
`want` (`single` or `several` values). Anything else is
`invalid_input`; the input is not mutated.

Rows, first match wins: `completed` (done, done_shown: null); `stop` (owner_revoked, document_changed, look_unavailable,
no_page, navigate_failed, max_steps, error, chooser_error: null); `task_ignored` (refused with the session holding another task:
null); `condition_pending` (refused at the drive's site `task_condition`: task_condition); `click_cap` and `loop` (loop); `listed_short` (compare_count); `blocked`, `invalid_choice` (INVALID), `no_command`,
`field_form` (unknown_shape); `no_words` (unsure); then for refused: `typed_veto`, `finish_refused` (not_ok), `ambiguous_link`
(candidates, no pick, a link: choose), `ambiguous_control` (not_ok), `act_refused` (not_ok), `refused_other` (unsure); then for
low_confidence at an answer step (DONE, no answer words, or the answer may be on the page): `answer_compare` when the task ranks
or wants several values (compare_count), else `answer_choose` (choose); any other low_confidence: `doubt` (unsure).

The stage's gear-1 carrier keeps its own closed back tokens; `gearBackHandUp(token)` (`src/pure/breakdown.mjs`,
`GEAR_BACK_HAND_UP`) names each under the six HANDUP0104 reasons, null for a stop or a carrying rule (`step_class`), `not_ok` for any
other closed reply code, null for free text. Vectors: `tests/handup0104.test.mjs`.

**The record (commit A2).** The Auto drive derives the reason at each end of gear 1 (never at gear 2's compact step, retarget or
finish, which end through the same path) and records the last one of the invocation as `gears.handUp: {reason, row, step,
count}` (`count`: gear-1 hand-ups in this invocation; several when gear 2's compact step handed the page back to gear 1). It is
recorded when a later gear-2 finish completed the run too, and absent when gear 1 itself finished. It reaches neither the trace,
the words, the agent's primer nor the saved continuation. Fixed modes record nothing. The stage writes `handUp`
(`gearBackHandUp`) beside `back` on a gear-1 piece row. Both modes run the same drive, so an outside agent's receipt carries the
same record. Tests: `tests/handup0104-record.test.mjs`; byte-parity files keep their base comparison through
`tests/helpers/handup0104-strip.mjs` (lander lines).

## CONDITIONUP (0.10.4, 17 Nov 2026): a lower gear does not choose a step past a filter the task asks for

Measured: on "find a course ... which has a duration of less than 5 weeks ...", Adaptive's lower gears searched (the no-model
opening), then the chooser clicked the first result past a results page whose closed Duration filter was never applied. The
agent, who applies that filter when it drives every step, never saw the page (an outside agent's transcript began on the
course page). The owner's notice for that page already named the filter and the call.

The owner now says it to the drive in a structured field beside the notice, with the drive's own describe:
`taskConditionPending: { forTask, conditions: [{ kind, facet, words }] }` (`src/task-ready-call.mjs` `taskConditionPendingField`;
rows from `src/pure/task-page-conditions.mjs` `taskPageConditionsPending`). `kind` is `range` or `closed-range` only: the
two match kinds that demand a FIRM compiled range condition the sentence asks for where it stands. A match of kind `option`
(a task word equal to an option label: "Remove the green filter"), a sort or a chip is never a row. `facet` is the filter's
title; `forTask` names the bound task. The rows come from the facts the describe already read (no page read is added),
ride with every describe of the drive's while the match stands, and exist only where the notice's line can be said. A reply
with no such match, and every reply to a caller that is not the drive, is byte for byte what it was.

The Auto drive (never a fixed mode) weighs the rows of its look at the top of a step, after the ready calls and before the
opening and the chooser. Where a row stands for the drive's own task, for a facet no ready call of this task ran for and
a condition not yet handed up, the gear asks its chooser for NO step: it ends `refused` at its own site `task_condition`
(`handUpTable` row `condition_pending`, reason `task_condition`), routed by `condition_agent` to gear 3: the engine's own
agent, or the caller in tool mode. Gear 2's compact writer is never consulted for it: the step ends at its top, before
any choice, and gear 2's stage is entered only on a step's own choice (so the drive holds no gate of its own for this
route). The engine applies nothing: a
condition known only from the compiled reading never runs a call (`src/apc-drive-ready-call.mjs`); the agent, reading the
whole task, decides. The hand-up's line in the drive's lines is the engine's (`gear <gear> decider engine: ...`); it names the
facets and, for the engine's own agent only, carries the page's notice when the look was told it, because that look used the
notice up for the drive's reader (the engine's own agent is the same reader; an outside agent's own describe is told it,
once per reader, and is not told it by the line as well). The way back's first gear handing such a page straight back
tells the agent with that line (`src/apc-way-back.mjs`).

Once per task and CONDITION (the row's `words`, the task's own words for it, never the page's): whichever facet offers it,
a condition handed up is kept in the invocation's shared record (`createReadyCalls().conditionUp`: the way back and a later
stage read the same record) and, as a sha256 mark (`conditionUpKey(task, words)`), in the saved drive state's task-scoped
`conditionUps` (at most 64; present only once a condition went up), never in the page-scoped `seen`: neither the drive's own
move to a new document nor the owner's carry of the continuation across the outside agent's clean act (R8, which empties
`seen`) clears it. An agent that decided to go on without the filter is not handed it again while the continuation stands;
a drive started with no continuation (a new `--url`, or one the owner dropped) is a new run. The engine's line quotes the
facet titles and folds the page's words to one line; it carries the page's notice only when gear 3 is the engine's own agent
(declared `agentPresent`), whose reader the look used it up for: an outside caller's own describe tells it, once per reader. The record: `gears.handUp` `{reason: 'task_condition', row: 'condition_pending',
gear: 'gear3', chose: 'gear3', routes: [['task_condition', 'gear3', n]]}`; `stats.conditionHandUps`; a trace row
`condition_up`. The run's `handoff` and `reason` are `refused`. Tests: `tests/conditionup0104-pure.test.mjs`,
`tests/conditionup0104-owner.test.mjs`, `tests/conditionup0104-drive.test.mjs`, `tests/conditionup0104-real.test.mjs`.

**Named limits (main's rulings, 17 Nov; not fixed in 0.10.4, listed for 0.10.5).**

(a) The hand-up is as accurate as the owner's own notice. A range the page already shows applied by a chip, by the
address, or by one ticked option where two lie inside it, and a comparison sentence the compiler reads as a firm
range ("which course is shorter than X, which lasts 5 weeks"), still hand up, once. Each is the notice's or the compiler's
own reading of the page or the sentence, older than this item: where the notice is said, the rows are.

(b) Once per continuation. Once per task holds for a drive that restores its continuation. A drive started with NO
continuation (a new `--url`, or a continuation the owner dropped) hands the page up once more. The owner holds no record
of its own for this.

## R11 (0.10.4): two lower gears agree

Owner's yes (15 Nov 23:40Z, via main; the 0.10.4 design note's item C13), corrected after the independent review (main's
rulings, 16 Nov): a gear-1 DONE that falls JUST UNDER the done bar is accepted WITHOUT the full agent when the task is
not complex (not declared long; not read as multi-part by the chooser itself; a declared `medium` only when the chooser
read it as single), gear 2 is a different model asked INDEPENDENTLY and gives the same answer, the task's pieces show
nothing not applied BEFORE any finish is sent, and the ordinary finish (which the owner's final finish weighs) turns
nothing back. Otherwise the hand-up runs exactly as without the rule. `tables`, `compactHandbackTable` and
`arrivalAnswerTable` are pinned by landed tests, so the rule is the sibling frozen table `agreeTable`, read by the shared
evaluator through `gearAgree({phase, gear, policy, signal, facts, counters?})` (also through `gearbox`). It returns
`{row, decide, end}`; `decide` is `none` (not the rule's case), `ask` (gear 2 is asked without gear 1's answer),
`finish` (send gear 1's answer through the ordinary finish), `pass` (the rule declines) or `complete`; `end` is
`accepted` for complete; for pass `declined_step` when the compact rows carry the run on with a gear-2 step,
`declined_finish` when they finish it (an arrival answer), else `sent_up` (the agent takes over); null otherwise. Each
phase evaluates every earlier phase's rows first on the same facts.

`parameters.margin` is 0.05: the window is `confidence < p.doneBar` and `confidence + margin >= p.doneBar` (0.85 in,
0.849 out at the default bar; an `add`, as AUTOCONFIRM35's pickMargin). Kept by main until the benchmark count exists.

Facts (closed, own, required by phase). probe: `turnedBack` (this task's agreed answer was turned back before: kept in
the saved drive state as `agreeTurnedBack: true`), `long` (declared long: the declaration's or the invocation's
complexity, or R9's guard), `medium` (declared medium), `shape` (the chooser's own task_shape answer on its first
request, read in every Auto run for this rule alone: `multi` for ANY "no" at any confidence, `none` for no answer,
`single` for a yes at the confident bar 0.9, `unsure_single` for a yes below it), `doneToAgentDeclared` (any boolean request,
R9's guard included), `taskShape` (`single|unknown`, the compact kit's), `separate` (gear 2 is another model than gear 1:
not the same route object and not the same model name), `answer` (`single|several|none`: gear 1's answer as the ordinary
DONE finish would send it without a writer call; `none` when the drive sends no checked finish: `fastFinish` false or
Lean), `wantSingle`, `gear2` (this hand-up's gear-2 consultation runs), `pieces` (`not` when a piece of the task's
pieces list, `src/pure/task-pieces.mjs`, is `backed: 'not'`; else `clear`). reply adds `verdict` (`{kind, verbatim}`),
`replyFailed`, `answerIsTaskWords`, `compact` (`needs_agent` when the compact row is `compact_answer_needs_agent`;
`finishes` when the compact or arrival row finishes; `step` when it takes a gear-2 step; else `other`), `same`
(`sameAnswer`, below). finish adds `finishOk` (the finish reply's `ok === true`).

| phase | row (first match wins) | decide |
|---|---|---|
| probe | `outside`: not a DONE inside the window | none |
| probe | `fixed_mode`: pinned policy or no agent | none |
| probe | `turned_back`, `declared_long`, `read_multi` (shape multi), `shape_unanswered` (shape none), `medium_unread` (medium and shape not single), `done_to_agent_declared`, `policy_done_to_agent` | pass |
| probe | `shape_single`: the compact kit already finishes a single-fact task's verbatim answer, as today | pass |
| probe | `same_model`, `thin_pick` (`answerPick < actionBar + pickMargin` or `pickedLineIncomplete`), `no_answer`, `list_answer`, `no_gear2`, `piece_not` | pass |
| probe | `ask_gear2` | ask |
| reply | `not_asked`, `gear2_error`, `gear2_no_answer`, `gear2_task_words`, `compact_finishes`, `compact_veto`, `differ` | pass |
| reply | `agree` | finish (+ `step`) |
| finish | `not_agreed`, `finish_turned_back` | pass |
| finish | `accepted` | complete |

`step` (the `agree` row only) is the `done_complete` transition of the gear the DONE was decided in, evaluated exactly as
`gearArrivalAnswer` evaluates `compact_answer`'s.

So with no declared length the rule fires only on an unsure yes (a confident yes is `shape_single`'s); a declared
medium only on a confident yes.

**The comparison** (`src/pure/agree-answer.mjs`, `sameAnswer`; the table reads only its boolean) is STRICT: same only if
equal after NFC, trimming and collapsing white space, removing one pair of surrounding quotes and one final full stop,
and lower-casing the first character of the whole answer when it begins a capitalised word (a lower-case letter next,
no capital after it). Otherwise case-sensitive (MB/Mb, pH/PH, Size M/Size m, ID: abc/ID: ABC differ). Every digit,
sign, operator, bracket, currency or unit symbol, superscript, a trailing `+` or `…` must match; numbers compare as
their digit strings (1,200 is not 1200). A false disagreement costs only today's path.

**The drive** (`src/apc-fast-drive.mjs`, Auto only). The chooser loop keeps gear 1's under-bar DONE answer (`d.text`, else
the answer pick over `minConfidence` that is not the task's words); the first chooser reply's task_shape answer sets the
private shape. `done('low_confidence')`, that DONE's own hand-up, consumes the kept DONE and, when the compact probe is
eligible, hands the probe facts to the compact stage, which consults the probe before it reads or asks anything: when the
other rows would ask, it reads the task's pieces from the drive's last describe of the current document (one fresh
describe when it holds none of this document) and stands aside on any `not`. Only then may it fire: it passes
`candidate: null` to the hand-up's one compact writer question (an empty CANDIDATE line). The compact rows read the reply
exactly as before; then the reply phase runs; `agree` replaces the compact decision by
`{row: 'agree_accept', decide: 'finish', confirm: 'none', step}` and the existing compact finish sends gear 1's answer by
`sendFinish`. A reply with `ok !== true` is `finish_turned_back`: `done('refused')`, the ordinary refused-finish
hand-up, whose line carries the owner's WHOLE correction (FINISHNOTE, below); the saved state then holds
`agreeTurnedBack: true` and the rule stands aside on every re-entry of the task. An accepted finish ends the run
(`done_shown`/`done`, `answer` = gear 1's answer, no hand-back). Where the rule does not fire, nothing the drive sends,
asks or records changes (the one exception: the fresh describe, only when the drive holds no describe of the current
document). When it fires, the receipt carries `gears.agree: {row, end, step, stepsAfter?}` (`stepsAfter`, on
`declined_step` only: the drive steps taken after the rule declined), the `gear-summary` sidecar the same, and a trace row
`{what: 'agree', row, end, step}` per phase; `end` null means the run stopped before gear 2's reply was read. `sameAnswer`
and the pieces reader are loaded only when needed, so the drive's static import closure is unchanged. Fixed modes never
consult it.

**FINISHNOTE** (every drive finish, R11 or not): the finish's line carries the owner's whole correction, on ONE line
(every run of white space in it, line breaks, tabs and U+2028 included, becomes one space): an error the 120-character
verdict would cut is printed whole, once, in the verdict's place, and ` — final finish: <finalFinishObservation>`
follows on a refused or accepted finish. Nothing is added when the owner said no more than the line shows.

Tests: `tests/r11-agree-kit.test.mjs`, `tests/r11-agree-coverage.test.mjs` (with `tests/vectors/gearbox-agree-r11.vectors.json`),
`tests/r11-agree-drive.test.mjs`, `tests/r11-agree-cli.test.mjs`, `tests/finishnote0104.test.mjs`, and the real-browser
`tests/r11-agree-real.test.mjs`.

**The route (commit B, on: first contact every time, and its reason routes to the second or the third gear).** `gearHandUpRoute({reason, row, stepClass})` (also through `gearbox`) reads the
sibling frozen `handUpRouteTable` and returns `{gear, row}`: `gear2` (the compact writer), `gear3` (the agent), or null for a stop.
`row` must be a `handUpTable` row whose reason is `reason`; `stepClass` is `navigate`, `read` or `other` (`stepClassOf` of the
step's op and element), or `unknown` when `stepClassOf` says `other` and the step has no element (a click by its words: not
known to be a control, so `act_refused` there keeps the ladder). Rows, first match: `no_hand_up` (null); `act_on_control` (`act_refused` on an `other` step: gear3);
`known_hard` (`click_cap`, `listed_short`, `blocked`, `invalid_choice`, `no_command`, `field_form`, `typed_veto`,
`finish_refused`, `ambiguous_control`, `answer_compare`: gear3); `ladder` (everything else: gear2). It narrows only: gear2 is named
only where the drive's end token is already in `compactHandbackTable.baseEligible`. The drive records the gear in
`gears.handUp.gear` and does not consult gear 2 when it is gear3 (no hand-back read, no writer call). Everything else is as
before.

**The route (commit B, on: first contact every time, and its reason routes to the second or the third gear).**
`gearHandUpRoute({reason, row, stepClass})` (also through `gearbox`) reads the sibling frozen `handUpRouteTable` and returns
`{gear, row}`: `gear2` (the compact writer), `gear3` (the agent), or null for a stop. `row` must be a `handUpTable` row whose
reason is `reason`; `stepClass` is `navigate`, `read` or `other` (`stepClassOf` of the step's op and element), or `unknown` when
`stepClassOf` says `other` and the step has no element (a click by its words: not known to be a control).

No row skips gear 2 (main, 16 Nov, after review). Short and medium tasks make the same model calls by the same gears as the
released build: gear 2 reads the page and can quote an answer already there whatever step failed, so a skip chosen by the reason
alone loses finishes the base makes. The route by reason is decided on the per-reason record the drive now writes
(`gears.handUp.routes`): no row skips gear 2 until that record shows, for a reason, that gear 2 never finishes. Rows, first
match: `no_hand_up` (null); `refused_finish` (REFUSEDUP0104, below); `condition_agent` (`condition_pending`: gear3;
CONDITIONUP, above); `already_gear3` (`click_cap`, `listed_short`, `blocked`: gear3, which the compact table never admitted,
so nothing changes there); `ladder` (every other row: gear2). Apart from `refused_finish` the drive records the route and
does not apply it: gear 2's consultation is decided by `compactHandbackTable` exactly as on the base. `condition_agent`
needs no applying: its hand-up ends the step before any choice, and gear 2's stage is entered only on a step's own choice.

The record, `gears.handUp`: `{reason, row, step, count, gear, chose, routes}`. `chose` is the router's gear (null when the
reason is null). `gear` is the gear that RAN for that hand-up: `gear2` whenever gear 2 was consulted (a reason-null record such
as `task_ignored` included); otherwise `gear3` when there is a reason (no gear 2 configured, menu not current, or the compact
table declined), and null for a reason-null record gear 2 did not take (a stop). `routes` counts every hand-up with a reason in
the invocation, by reason and outcome, as `[reason, outcome, count]` rows (plain JSON, no nested object, so the printed-record
strip `textWithoutHandUp` still removes the whole record): `gear3` (gear 3 without gear 2), `gear2_finished` (the run ended on
gear 2's answer), `gear2_answer_sent_up` (gear 2's answer was sent and the long guard or the policy sent the run up to be
confirmed), `gear2_stepped` (gear 2 took a listed step and gave the page back to gear 1; a later hand-up from that step is not
counted again), `gear2_handed_on` (gear 2 declined, its finish was refused, or it failed: gear 3 took the page),
`gear2_interrupted` (the document changed under gear 2 or the owner revoked the route).

Tests: `tests/handup0104-route.test.mjs`.

**REFUSEDUP0104 (0.10.4, main 16 Nov): a finish the engine turned back goes up, and no gear finishes that task again.** The
task's finish is turned back at most once, so the next finish stands whoever sends it; the engine's correction is the agent's
to read. This is not a skip chosen by a reason's difficulty: it applies only after the engine itself refused a low gear's
answer, so a run with no refused finish makes the same calls by the same gears as before.
- The route table gains `refused_finish` (`finish_refused`: gear3) before `already_gear3`; it is the one route the drive
  applies. Gear 1's refused finish hands up to the agent (in tool mode, back to the caller with its lines, the refused finish's
  line carrying the owner's whole correction); gear 2 is not consulted. Recorded `chose: gear3`, `gear: gear3`, routes
  `[not_ok, gear3]`. Gear 2's refused finish also goes up (as before) and is counted `[not_ok, gear3]` beside its
  `gear2_handed_on`.
- Only a refusal that SPENDS the task's one correction counts: `finishRefusalCheck` (`src/pure/finish-push.mjs`) names a
  check (the owner's correction, the answer's words, …). A refusal that could not run (`invalid_parameters`, a changed
  consumer, an expired continuation, a pop-up as the working page) spends nothing: the hand-up takes the ladder and gear 2 is
  consulted, as on the base.
- From then on (`refusedFinish` in the drive) no gear sends a finish, Auto or fixed: gear 1's answer and gear 2's answer
  (R11's agreed answer included) go up as `proposal: [...]` with reason `done_confirm`, a line "finish ... not sent", and
  `gears.handUp.routes` counting gear 2's as `gear2_answer_sent_up`. Gear 1 and gear 2 may still take steps.
- THE OWNER IS THE SOURCE. It holds the task's one correction (ONETURNBACK: `finishPushSpent`, the spent mark saved with
  the task's ledger) and states it on every hello and status reply while it is spent: `finishSpentTask`, the SHA-256 of its
  bound task's words (`finishTaskWords`). The drive CLI compares it with its own task's digest and tells every drive of that
  task (`finishTurnedBack`): the Auto drive, a fixed-mode drive, the drive's own fixed fallbacks and the CLI's, and the way
  back. A different task never matches; an older owner states nothing (the base's behaviour, a stated limit). The drive also
  acts at once on a spending refusal it saw itself, before the next handshake, and its record says so
  (`gears.finishTurnedBack`, or `finishTurnedBack` on a fixed drive's record). No saved-state key carries it
  (`DRIVE_STATE_READS` is empty; the owner declares `driveStateReads` only while it is not). The way back
  (`src/apc-way-back.mjs`) takes it from the drive before the stage, the owner's statement, or a finish batch of the stage
  refused by a spending check; then the first gear's answer goes to the agent to confirm, never as the engine's finish turn.
  Tests: `tests/refusedup0104-*.test.mjs`.
- Mixed-version owners: an owner on an older build refuses a saved state carrying a key it does not know, so optional
  drive-state keys are ONE list, `DRIVE_STATE_READS` (`src/pure/gearbox.mjs`), declared by this owner on drive handshakes
  (`driveStateReads`, only while the list is not empty) and saved by the drive CLI only to an owner that declared them. The
  list is empty after REFUSEDUP0104's correction round (the owner's statement replaced its key); the next optional key joins it.

**WALLSTOP0104 (0.10.4, main 16 Nov; after the review, BIAS TO MISS): in Auto, the low gears stop at a wall that
stands.** The engine's own read marks a page (the owner's `walled` or `blocked` on a describe, a read or an act's view, read
through `replyWall`, `src/pure/drive-time-limit.mjs`; how a wall is judged is unchanged). A single mark stops nothing: the low
gears take no step and ask no model, and the drive reads once more (its ordinary look: no act, no reload, nothing at the
check). The mark STANDS only if that second read is marked too AND the drive's own description of the page shows no fillable
field (text input, textarea, select: the wall vocabulary's own form guard, which the owner's read cannot apply); a page with a
fillable field is never stopped and never read twice for it. On a standing mark the drive ends `blocked` (handUpTable row
`blocked`, route `already_gear3`) before the chooser, before the writer, and before or after a ready call (checked at the
step's top, after the ready calls' own look, and after gear 2's compact read). The engine says, once, in a line of its own
(`decider engine`): for an interactive challenge or a block, the wall line `WALL_CORRECTION`; for a site's AUTOMATIC check
(walled, asking nothing: `demandsAction: false` or `lifts: "waiting"`), the standing-check words `CHECK_HOLD_WORDS`
(CHECKHOLD0101's own), never the wall line. Both texts live in `src/pure/finish-push.mjs` (the agent loop imports them,
unchanged). A check gone by the second read runs as on the base, one read later. The way back never offers the first gear a
page the stage's latest read marks; the mark clears on a clean read, when the page's address changes, and when any act's own
view shows a clean page. Fixed modes are untouched. Nothing tries to pass a check. Record: `gears.wallStop: true`. Tests:
`tests/wallstop0104-*.test.mjs`.

**WAYBACKLEFT0104 (0.10.4, 17 Nov 2026): the way back's first gear never follows a link to an address the run already
left.** Recorded (one run of the cut): the engine's own agent moved from a comparison page to the page of the model the task
names; the way back gave the next step to the first gear, whose drive starts fresh on the whole task (no history, no
landings), and it pressed the link back to the comparison page; the agent had to open the model's page a second time. The
drive's own landing guard (`closesCycle`, `src/pure/landing-cycle.mjs`) could not see that return: its first leg was the
agent's. No table changes: the step ends through the existing `repeat` end (handUpTable row `loop`, the same route and the
same gear 2 consultation as a step already run on the page).
- The way back (`src/apc-way-back.mjs`) keeps every address a reply shows it (the drive before the stage, told as `been`
  by the drive CLI; the stage's own batches and looks; the first gear's own sends) and tells the first gear's drive
  `leftPages`: those addresses without the one the run stands on. With none, it tells nothing (the base's argument).
- The drive (`src/apc-fast-drive.mjs`, Auto only, only with that list) tests a chosen CLICK before it is sent, beside the
  repeat test: the listed link the chooser named (that row's own address, whether or not a twin shares its name), or the one
  listed link a click by its words names. If that address is on the list and is not the page's own, nothing is sent and the
  step ends as `repeat`. Gear 2's step passes the same test, and so does the pick among the owner's candidates when a click
  matched several (a pick that leads back is not sent; the step stands as the owner answered it). The drive's own legs stay
  its landing guard's (`closesCycle`, M3: one return is allowed); only the addresses the way back told are tested.
- 'The same address' is the landing guard's: the address whole, as the URL parser writes it, fragment included. A link to
  that page under another query, another fragment or another spelling is another address and is followed as before (a
  named limit: such a link back is not caught). A search, a form or a button whose landing is not known before the act is
  not tested either.
- It says why (correction round, 17 Nov). The first stop of a drive puts one line of the engine's on the drive's line route
  (`gear <gear> decider engine: ...`, as CONDITIONUP's line travels): fixed words and that address, cut at 300 characters
  (`leftAddressLine`, `src/pure/landing-cycle.mjs`): "APC did not send a lower gear's next step: it would have returned to
  <address>, an address this run was on and left. If the task needs that page again, go there yourself." The address is one
  the run stood on, so the agent is shown nothing new. The way back hands the line to the agent once per episode, however
  many steps were withheld in it: alone ("APC's first gear read the page. ...") when the first gear sent nothing; as the
  report's ending ("Then it handed the page back to you. ...") after a first-gear step, in place of the hand-up's reason, so
  the agent never reads `repeat` for a step that was not sent, and never among the numbered steps; beside an answer the first
  gear found. With no step taken the page is held, as before. Every other way-back end says exactly what it said before.
- **NAMED LIMIT: a true need to go back.** The rule cannot tell a return the task wants from one it does not. When the agent
  went from a list to item one and the task's next step is the list again for item two, the first gear's step back to the
  list is withheld once, and the agent, told why, takes that step itself: the agent turn that takes it and gear 2's
  consultation in place of one first-gear step, and a second agent turn when the list is the page the first gear handed up
  on at first contact (held, R9), as the first gear is not offered there again. Measured by the non-author reader on that
  task: 4 agent calls against the base's 2, one more writer call, two more owner calls; pinned in
  `tests/waybackleft0104-cli.test.mjs`. The first gear's OWN list, item, list return is not withheld (the bullet above).
- The list is bounded: the drive CLI keeps the first 256 addresses the drive before the stage saw, and the way back at most
  256 in all, first seen first kept; an address past the bound is not told and a link to it is followed as before.
- Record: `stats.leftAddressStops` on the first gear's drive and a trace row `left_address` (no address in it);
  `gears.agent.wayBack.leftAddressStops` on the run record. Each is present only when above zero, so a run where it never
  fires has the base's record. Standard mode, fixed modes, tool mode and a stage with no way back never have the list.
  Tests: `tests/waybackleft0104-drive.test.mjs`, `tests/waybackleft0104-cli.test.mjs`.
