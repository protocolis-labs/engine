// GEARBOX34: JSON-only automatic-gear policy. See gearbox.spec.md for the portable contract.
const GEARS = ['ultrafast', 'fast', 'standard'];
const OPS = ['DONE', 'BLOCKED', 'WAIT', 'FIND', 'CLICK', 'FILL', 'SEARCH', 'SELECT', 'CHECK', 'DISMISS', 'INVALID'];
const REASONS = ['low_confidence', 'ambiguous', 'refused', 'repeat', 'stalled', 'chooser_error', 'done_confirm', 'clean_streak', 'familiar', 'inferred_short', 'agent_returned', 'blocked', 'chooser_invalid', 'max_steps', 'no_value', 'no_page', 'look_unavailable', 'navigate_failed', 'listed_short', 'error'];
// A page that changed under the run is a terminal end's shift reason only; other closed reason inputs keep REASONS.
const SHIFT_REASONS = [...REASONS, 'document_changed'];
const SIGNALS = ['confidence', 'op', 'ok', 'ambiguous', 'unconfirmed', 'waitedUnchanged', 'repeat', 'pageChanged', 'familiar', 'taskIgnored', 'listedShort', 'chooserError'];
// AUTOCONFIRM35: optional DONE facts, present only when supplied (older rows and states keep their shape).
// STRONGDONE36: `shown`, the finish's own verdict, is an input of gearDoneConfirm alone (peeled off there); it is not a
// signal fact, so gearStep and gearSummary keep main's shape exactly.
const DONE_SIGNALS = ['answerPick', 'pickedLineIncomplete'];
const DONE_CONFIRM = ['always', 'never', 'thin_pick'];
const DECIDERS = ['chooser', 'agent', 'confirm', 'retry'];
const object = x => x !== null && typeof x === 'object' && !Array.isArray(x);
const closed = (x, keys) => object(x) && Object.keys(x).every(k => keys.includes(k));
const number = x => typeof x === 'number' && Number.isFinite(x);
const probability = x => number(x) && x >= 0 && x <= 1;
const boolean = x => typeof x === 'boolean';
const error = () => ({ error: 'invalid_input' });
const integer = x => Number.isSafeInteger(x) && x >= 0;
const record = object;
const only = (value, keys) => Object.keys(value).every(key => keys.includes(key));

const freezeTable = x => { if (x && typeof x === 'object') { Object.values(x).forEach(freezeTable); Object.freeze(x); } return x; };
// Executable specification. Expressions are JSON: get, comparisons, boolean, if, add, coalesce, optional.
export const tables = freezeTable({
  "policy": [
    {"id": "no_agent", "when": ["eq", ["get", "d.agentPresent"], false], "startGear": "ultrafast", "pinned": false},
    {"id": "mode_ultrafast", "when": ["eq", ["get", "d.mode"], "ultrafast"], "startGear": "ultrafast", "pinned": true},
    {"id": "mode_fast", "when": ["eq", ["get", "d.mode"], "fast"], "startGear": "fast", "pinned": true},
    {"id": "mode_standard", "when": ["eq", ["get", "d.mode"], "standard"], "startGear": "standard", "pinned": true},
    {"id": "choice_ultrafast_explicit", "when": ["and", ["eq", ["get", "d.modeChoice.mode"], "ultrafast"], ["or", ["eq", ["get", "d.modeChoice.source"], "explicit"], ["eq", ["get", "d.modeChoice.source"], "caller"]]], "startGear": "ultrafast", "pinned": true},
    {"id": "choice_ultrafast_measured", "when": ["and", ["eq", ["get", "d.modeChoice.mode"], "ultrafast"], ["not", ["or", ["eq", ["get", "d.modeChoice.source"], "explicit"], ["eq", ["get", "d.modeChoice.source"], "caller"]]]], "startGear": "ultrafast", "pinned": false},
    {"id": "choice_fast_explicit", "when": ["and", ["eq", ["get", "d.modeChoice.mode"], "fast"], ["or", ["eq", ["get", "d.modeChoice.source"], "explicit"], ["eq", ["get", "d.modeChoice.source"], "caller"]]], "startGear": "fast", "pinned": true},
    {"id": "choice_fast_measured", "when": ["and", ["eq", ["get", "d.modeChoice.mode"], "fast"], ["not", ["or", ["eq", ["get", "d.modeChoice.source"], "explicit"], ["eq", ["get", "d.modeChoice.source"], "caller"]]]], "startGear": "fast", "pinned": false},
    {"id": "choice_standard_explicit", "when": ["and", ["eq", ["get", "d.modeChoice.mode"], "standard"], ["or", ["eq", ["get", "d.modeChoice.source"], "explicit"], ["eq", ["get", "d.modeChoice.source"], "caller"]]], "startGear": "standard", "pinned": true},
    {"id": "choice_standard_measured", "when": ["and", ["eq", ["get", "d.modeChoice.mode"], "standard"], ["not", ["or", ["eq", ["get", "d.modeChoice.source"], "explicit"], ["eq", ["get", "d.modeChoice.source"], "caller"]]]], "startGear": "standard", "pinned": false},
    // 4 Nov 2026: set C fixed-gear reads cr1104-auto-gate, cr1104-uf-pwm2/pwm3 support short + chooser.
    // No model-class restriction; window U never exercises it: its tasks are long.
    {"id": "short_chooser", "when": ["and", ["eq", ["get", "d.complexity"], "short"], ["ne", ["get", "d.chooserPresent"], false]], "startGear": "ultrafast", "pinned": false},
    {"id": "short_no_chooser", "when": ["eq", ["get", "d.complexity"], "short"], "startGear": "fast", "pinned": false},
    {"id": "medium", "when": ["eq", ["get", "d.complexity"], "medium"], "startGear": "fast", "pinned": false},
    // STARTALONE0104 (R9): a long task makes first contact in the first gear (was standard); the agent takes over at the first hand-up.
    {"id": "long", "when": ["eq", ["get", "d.complexity"], "long"], "startGear": "fast", "pinned": false},
    {"id": "fallback", "when": true, "startGear": "fast", "pinned": false},
  ],
  "classes": [
    {"id": "strong", "when": ["eq", ["get", "d.class"], "strong"], "upshiftAfter": 2},
    {"id": "light", "when": ["eq", ["get", "d.class"], "light"], "upshiftAfter": 3},
    {"id": "unknown", "when": ["eq", ["get", "d.class"], "unknown"], "upshiftAfter": 3},
    {"id": "undeclared", "when": true, "upshiftAfter": 2},
  ],
  "parameters": {"ultrafast": {"actionBar": 0.5, "doneBar": 0.9, "doubtRetries": 0, "doneToAgent": false}, "fast": {"actionBar": 0.5, "doneBar": 0.9, "doubtRetries": 0, "doneToAgent": true}, "standard": {"actionBar": 0.5, "doneBar": 0.9, "doubtRetries": 0, "doneToAgent": true}},
  "policyOutput": {"startGear": ["get", "selection.startGear"], "actionBar": ["if", ["get", "selection.pinned"], ["get", "parameters.actionBar"], ["coalesce", ["get", "d.gearPolicy.actionBar"], ["get", "d.modeChoice.gearPolicy.actionBar"], ["get", "parameters.actionBar"]]], "doneBar": ["if", ["get", "selection.pinned"], ["get", "parameters.doneBar"], ["coalesce", ["get", "d.gearPolicy.doneBar"], ["get", "d.modeChoice.gearPolicy.doneBar"], ["get", "parameters.doneBar"]]], "doubtRetries": ["if", ["get", "selection.pinned"], ["get", "parameters.doubtRetries"], ["coalesce", ["get", "d.gearPolicy.doubtRetries"], ["get", "d.modeChoice.gearPolicy.doubtRetries"], ["get", "parameters.doubtRetries"]]], "doneToAgent": ["and", ["ne", ["get", "d.agentPresent"], false], ["if", ["get", "selection.pinned"], ["get", "parameters.doneToAgent"], ["coalesce", ["get", "d.doneToAgent"], ["get", "d.gearPolicy.doneToAgent"], ["get", "d.modeChoice.gearPolicy.doneToAgent"], false]]], "upshiftAfter": ["if", ["get", "selection.pinned"], ["get", "classRow.upshiftAfter"], ["coalesce", ["get", "d.gearPolicy.upshiftAfter"], ["get", "d.modeChoice.gearPolicy.upshiftAfter"], ["get", "classRow.upshiftAfter"]]], "agentPresent": ["ne", ["get", "d.agentPresent"], false], "chooserPresent": ["ne", ["get", "d.chooserPresent"], false], "pinned": ["get", "selection.pinned"]},
  "reasons": [
    {"id": "chooser_error", "when": ["or", ["get", "s.chooserError"], ["eq", ["get", "s.op"], "INVALID"]], "reason": "chooser_error"},
    {"id": "stalled", "when": ["ge", ["get", "c.unchangedWaits"], 2], "reason": "stalled"},
    {"id": "repeat", "when": ["get", "s.repeat"], "reason": "repeat"},
    {"id": "ambiguous", "when": ["get", "s.ambiguous"], "reason": "ambiguous"},
    {"id": "explicit_refused", "when": ["or", ["eq", ["get", "s.op"], "BLOCKED"], ["get", "s.taskIgnored"], ["get", "s.listedShort"]], "reason": "refused"},
    {"id": "receipt_refused", "when": ["and", ["not", ["get", "choice"]], ["not", ["get", "s.ok"]], ["not", ["get", "s.waitedUnchanged"]], ["not", ["get", "s.unconfirmed"]], ["ne", ["get", "s.op"], "DONE"], ["ge", ["get", "s.confidence"], ["get", "p.actionBar"]]], "reason": "refused"},
    {"id": "low_confidence", "when": ["lt", ["get", "s.confidence"], ["get", "p.actionBar"]], "reason": "low_confidence"},
    {"id": "choice_agent", "when": ["and", ["get", "choice"], ["or", ["eq", ["get", "gear"], "standard"], ["not", ["get", "p.chooserPresent"]]]], "reason": "refused"},
    {"id": "none", "when": true, "reason": null},
  ],
  "events": [
    {"id": "low_confidence_0", "when": ["and", ["eq", ["get", "reason"], "low_confidence"], ["eq", ["get", "c.doubt"], 0]]},
    {"id": "low_confidence_1", "when": ["and", ["eq", ["get", "reason"], "low_confidence"], ["eq", ["get", "c.doubt"], 1]]},
    {"id": "ambiguous", "when": ["eq", ["get", "reason"], "ambiguous"]},
    {"id": "refused", "when": ["eq", ["get", "reason"], "refused"]},
    {"id": "chooser_error", "when": ["eq", ["get", "reason"], "chooser_error"]},
    {"id": "repeat", "when": ["eq", ["get", "reason"], "repeat"]},
    {"id": "stalled", "when": ["eq", ["get", "reason"], "stalled"]},
    {"id": "done_doubt_0", "when": ["and", ["eq", ["get", "s.op"], "DONE"], ["lt", ["get", "s.confidence"], ["get", "p.doneBar"]], ["eq", ["get", "c.doubt"], 0]]},
    {"id": "done_doubt_1", "when": ["and", ["eq", ["get", "s.op"], "DONE"], ["lt", ["get", "s.confidence"], ["get", "p.doneBar"]], ["eq", ["get", "c.doubt"], 1]]},
    {"id": "done_agent", "when": ["and", ["eq", ["get", "s.op"], "DONE"], ["get", "p.doneToAgent"]]},
    {"id": "done_complete", "when": ["and", ["eq", ["get", "s.op"], "DONE"], ["get", "p.agentPresent"]]},
    {"id": "done_no_agent", "when": ["eq", ["get", "s.op"], "DONE"]},
    {"id": "inferred_short", "when": ["and", ["eq", ["get", "phase"], "startup"], ["eq", ["get", "step"], 0], ["eq", ["get", "gear"], "fast"], ["eq", ["get", "d.complexityDeclared"], false], ["eq", ["get", "s.inferredComplexity"], "short"], ["get", "up"]]},
    {"id": "familiar", "when": ["get", "s.familiar"]},
    {"id": "clean_streak", "when": ["ge", ["get", "c.clean"], ["get", "p.upshiftAfter"]]},
    {"id": "otherwise", "when": true},
  ],
  "context": [
    {"key": "down", "value": ["and", ["get", "p.agentPresent"], ["ne", ["get", "gear"], "standard"], ["not", ["get", "p.pinned"]]]},
    {"key": "retry", "value": ["and", ["if", ["get", "phased"], ["ne", ["get", "gear"], "standard"], ["eq", ["get", "gear"], "ultrafast"]], ["or", ["not", ["get", "phased"]], ["get", "p.chooserPresent"]], ["lt", ["get", "c.doubt"], ["get", "p.doubtRetries"]]]},
    {"key": "defaultDecide", "value": ["if", ["or", ["eq", ["get", "gear"], "standard"], ["not", ["get", "p.chooserPresent"]]], "agent", "chooser"]},
    {"key": "up", "value": ["and", ["not", ["get", "choice"]], ["not", ["get", "p.pinned"]], ["not", ["get", "pinned"]], ["get", "p.chooserPresent"], ["ne", ["get", "gear"], "ultrafast"]]},
  ],
  "steps": [
    {"id": "ultrafast/low_confidence_0", "gear": "ultrafast", "event": "low_confidence_0", "output": {"next": ["if", ["and", ["not", ["get", "retry"]], ["get", "down"]], "standard", ["get", "gear"]], "decide": ["if", ["get", "retry"], "retry", "agent"], "shiftReason": ["if", ["and", ["not", ["get", "retry"]], ["get", "down"]], ["get", "reason"], null], "eventReason": null, "clean": ["if", ["get", "retry"], ["get", "c.clean"], 0], "doubt": ["if", ["get", "retry"], ["add", ["get", "c.doubt"], 1], ["get", "c.doubt"]], "pin": ["get", "c.pin"]}},
    {"id": "fast/low_confidence_0", "gear": "fast", "event": "low_confidence_0", "output": {"next": ["if", ["and", ["not", ["get", "retry"]], ["get", "down"]], "standard", ["get", "gear"]], "decide": ["if", ["get", "retry"], "retry", "agent"], "shiftReason": ["if", ["and", ["not", ["get", "retry"]], ["get", "down"]], ["get", "reason"], null], "eventReason": null, "clean": ["if", ["get", "retry"], ["get", "c.clean"], 0], "doubt": ["if", ["get", "retry"], ["add", ["get", "c.doubt"], 1], ["get", "c.doubt"]], "pin": ["get", "c.pin"]}},
    {"id": "standard/low_confidence_0", "gear": "standard", "event": "low_confidence_0", "output": {"next": ["if", ["and", ["not", ["get", "retry"]], ["get", "down"]], "standard", ["get", "gear"]], "decide": ["if", ["get", "retry"], "retry", "agent"], "shiftReason": ["if", ["and", ["not", ["get", "retry"]], ["get", "down"]], ["get", "reason"], null], "eventReason": null, "clean": ["if", ["get", "retry"], ["get", "c.clean"], 0], "doubt": ["if", ["get", "retry"], ["add", ["get", "c.doubt"], 1], ["get", "c.doubt"]], "pin": ["get", "c.pin"]}},
    {"id": "ultrafast/low_confidence_1", "gear": "ultrafast", "event": "low_confidence_1", "output": {"next": ["if", ["and", ["not", ["get", "retry"]], ["get", "down"]], "standard", ["get", "gear"]], "decide": ["if", ["get", "retry"], "retry", "agent"], "shiftReason": ["if", ["and", ["not", ["get", "retry"]], ["get", "down"]], ["get", "reason"], null], "eventReason": null, "clean": ["if", ["get", "retry"], ["get", "c.clean"], 0], "doubt": ["if", ["get", "retry"], ["add", ["get", "c.doubt"], 1], ["get", "c.doubt"]], "pin": ["get", "c.pin"]}},
    {"id": "fast/low_confidence_1", "gear": "fast", "event": "low_confidence_1", "output": {"next": ["if", ["and", ["not", ["get", "retry"]], ["get", "down"]], "standard", ["get", "gear"]], "decide": ["if", ["get", "retry"], "retry", "agent"], "shiftReason": ["if", ["and", ["not", ["get", "retry"]], ["get", "down"]], ["get", "reason"], null], "eventReason": null, "clean": ["if", ["get", "retry"], ["get", "c.clean"], 0], "doubt": ["if", ["get", "retry"], ["add", ["get", "c.doubt"], 1], ["get", "c.doubt"]], "pin": ["get", "c.pin"]}},
    {"id": "standard/low_confidence_1", "gear": "standard", "event": "low_confidence_1", "output": {"next": ["if", ["and", ["not", ["get", "retry"]], ["get", "down"]], "standard", ["get", "gear"]], "decide": ["if", ["get", "retry"], "retry", "agent"], "shiftReason": ["if", ["and", ["not", ["get", "retry"]], ["get", "down"]], ["get", "reason"], null], "eventReason": null, "clean": ["if", ["get", "retry"], ["get", "c.clean"], 0], "doubt": ["if", ["get", "retry"], ["add", ["get", "c.doubt"], 1], ["get", "c.doubt"]], "pin": ["get", "c.pin"]}},
    {"id": "ultrafast/ambiguous", "gear": "ultrafast", "event": "ambiguous", "output": {"next": ["if", ["and", ["not", false], ["get", "down"]], "standard", ["get", "gear"]], "decide": ["if", false, "retry", "agent"], "shiftReason": ["if", ["and", ["not", false], ["get", "down"]], ["get", "reason"], null], "eventReason": null, "clean": ["if", false, ["get", "c.clean"], 0], "doubt": ["if", false, ["add", ["get", "c.doubt"], 1], ["get", "c.doubt"]], "pin": ["get", "c.pin"]}},
    {"id": "fast/ambiguous", "gear": "fast", "event": "ambiguous", "output": {"next": ["if", ["and", ["not", false], ["get", "down"]], "standard", ["get", "gear"]], "decide": ["if", false, "retry", "agent"], "shiftReason": ["if", ["and", ["not", false], ["get", "down"]], ["get", "reason"], null], "eventReason": null, "clean": ["if", false, ["get", "c.clean"], 0], "doubt": ["if", false, ["add", ["get", "c.doubt"], 1], ["get", "c.doubt"]], "pin": ["get", "c.pin"]}},
    {"id": "standard/ambiguous", "gear": "standard", "event": "ambiguous", "output": {"next": ["if", ["and", ["not", false], ["get", "down"]], "standard", ["get", "gear"]], "decide": ["if", false, "retry", "agent"], "shiftReason": ["if", ["and", ["not", false], ["get", "down"]], ["get", "reason"], null], "eventReason": null, "clean": ["if", false, ["get", "c.clean"], 0], "doubt": ["if", false, ["add", ["get", "c.doubt"], 1], ["get", "c.doubt"]], "pin": ["get", "c.pin"]}},
    {"id": "ultrafast/refused", "gear": "ultrafast", "event": "refused", "output": {"next": ["if", ["and", ["not", false], ["get", "down"]], "standard", ["get", "gear"]], "decide": ["if", false, "retry", "agent"], "shiftReason": ["if", ["and", ["not", false], ["get", "down"]], ["get", "reason"], null], "eventReason": null, "clean": ["if", false, ["get", "c.clean"], 0], "doubt": ["if", false, ["add", ["get", "c.doubt"], 1], ["get", "c.doubt"]], "pin": ["get", "c.pin"]}},
    {"id": "fast/refused", "gear": "fast", "event": "refused", "output": {"next": ["if", ["and", ["not", false], ["get", "down"]], "standard", ["get", "gear"]], "decide": ["if", false, "retry", "agent"], "shiftReason": ["if", ["and", ["not", false], ["get", "down"]], ["get", "reason"], null], "eventReason": null, "clean": ["if", false, ["get", "c.clean"], 0], "doubt": ["if", false, ["add", ["get", "c.doubt"], 1], ["get", "c.doubt"]], "pin": ["get", "c.pin"]}},
    {"id": "standard/refused", "gear": "standard", "event": "refused", "output": {"next": ["if", ["and", ["not", false], ["get", "down"]], "standard", ["get", "gear"]], "decide": ["if", false, "retry", "agent"], "shiftReason": ["if", ["and", ["not", false], ["get", "down"]], ["get", "reason"], null], "eventReason": null, "clean": ["if", false, ["get", "c.clean"], 0], "doubt": ["if", false, ["add", ["get", "c.doubt"], 1], ["get", "c.doubt"]], "pin": ["get", "c.pin"]}},
    {"id": "ultrafast/chooser_error", "gear": "ultrafast", "event": "chooser_error", "output": {"next": ["if", ["and", ["not", false], ["get", "down"]], "standard", ["get", "gear"]], "decide": ["if", false, "retry", "agent"], "shiftReason": ["if", ["and", ["not", false], ["get", "down"]], ["get", "reason"], null], "eventReason": null, "clean": ["if", false, ["get", "c.clean"], 0], "doubt": ["if", false, ["add", ["get", "c.doubt"], 1], ["get", "c.doubt"]], "pin": ["get", "c.pin"]}},
    {"id": "fast/chooser_error", "gear": "fast", "event": "chooser_error", "output": {"next": ["if", ["and", ["not", false], ["get", "down"]], "standard", ["get", "gear"]], "decide": ["if", false, "retry", "agent"], "shiftReason": ["if", ["and", ["not", false], ["get", "down"]], ["get", "reason"], null], "eventReason": null, "clean": ["if", false, ["get", "c.clean"], 0], "doubt": ["if", false, ["add", ["get", "c.doubt"], 1], ["get", "c.doubt"]], "pin": ["get", "c.pin"]}},
    {"id": "standard/chooser_error", "gear": "standard", "event": "chooser_error", "output": {"next": ["if", ["and", ["not", false], ["get", "down"]], "standard", ["get", "gear"]], "decide": ["if", false, "retry", "agent"], "shiftReason": ["if", ["and", ["not", false], ["get", "down"]], ["get", "reason"], null], "eventReason": null, "clean": ["if", false, ["get", "c.clean"], 0], "doubt": ["if", false, ["add", ["get", "c.doubt"], 1], ["get", "c.doubt"]], "pin": ["get", "c.pin"]}},
    {"id": "ultrafast/repeat", "gear": "ultrafast", "event": "repeat", "output": {"next": ["if", ["and", ["not", false], ["get", "down"]], "standard", ["get", "gear"]], "decide": ["if", false, "retry", "agent"], "shiftReason": ["if", ["and", ["not", false], ["get", "down"]], ["get", "reason"], null], "eventReason": null, "clean": ["if", false, ["get", "c.clean"], 0], "doubt": ["if", false, ["add", ["get", "c.doubt"], 1], ["get", "c.doubt"]], "pin": 2}},
    {"id": "fast/repeat", "gear": "fast", "event": "repeat", "output": {"next": ["if", ["and", ["not", false], ["get", "down"]], "standard", ["get", "gear"]], "decide": ["if", false, "retry", "agent"], "shiftReason": ["if", ["and", ["not", false], ["get", "down"]], ["get", "reason"], null], "eventReason": null, "clean": ["if", false, ["get", "c.clean"], 0], "doubt": ["if", false, ["add", ["get", "c.doubt"], 1], ["get", "c.doubt"]], "pin": 2}},
    {"id": "standard/repeat", "gear": "standard", "event": "repeat", "output": {"next": ["if", ["and", ["not", false], ["get", "down"]], "standard", ["get", "gear"]], "decide": ["if", false, "retry", "agent"], "shiftReason": ["if", ["and", ["not", false], ["get", "down"]], ["get", "reason"], null], "eventReason": null, "clean": ["if", false, ["get", "c.clean"], 0], "doubt": ["if", false, ["add", ["get", "c.doubt"], 1], ["get", "c.doubt"]], "pin": 2}},
    {"id": "ultrafast/stalled", "gear": "ultrafast", "event": "stalled", "output": {"next": ["if", ["and", ["not", false], ["get", "down"]], "standard", ["get", "gear"]], "decide": ["if", false, "retry", "agent"], "shiftReason": ["if", ["and", ["not", false], ["get", "down"]], ["get", "reason"], null], "eventReason": null, "clean": ["if", false, ["get", "c.clean"], 0], "doubt": ["if", false, ["add", ["get", "c.doubt"], 1], ["get", "c.doubt"]], "pin": 2}},
    {"id": "fast/stalled", "gear": "fast", "event": "stalled", "output": {"next": ["if", ["and", ["not", false], ["get", "down"]], "standard", ["get", "gear"]], "decide": ["if", false, "retry", "agent"], "shiftReason": ["if", ["and", ["not", false], ["get", "down"]], ["get", "reason"], null], "eventReason": null, "clean": ["if", false, ["get", "c.clean"], 0], "doubt": ["if", false, ["add", ["get", "c.doubt"], 1], ["get", "c.doubt"]], "pin": 2}},
    {"id": "standard/stalled", "gear": "standard", "event": "stalled", "output": {"next": ["if", ["and", ["not", false], ["get", "down"]], "standard", ["get", "gear"]], "decide": ["if", false, "retry", "agent"], "shiftReason": ["if", ["and", ["not", false], ["get", "down"]], ["get", "reason"], null], "eventReason": null, "clean": ["if", false, ["get", "c.clean"], 0], "doubt": ["if", false, ["add", ["get", "c.doubt"], 1], ["get", "c.doubt"]], "pin": 2}},
    {"id": "ultrafast/done_doubt_0", "gear": "ultrafast", "event": "done_doubt_0", "output": {"next": ["if", ["and", ["not", ["get", "retry"]], ["get", "down"]], "standard", ["get", "gear"]], "decide": ["if", ["get", "retry"], "retry", "agent"], "shiftReason": ["if", ["and", ["not", ["get", "retry"]], ["get", "down"]], "low_confidence", null], "eventReason": ["if", ["get", "phased"], "low_confidence", null], "clean": 0, "doubt": ["if", ["get", "retry"], 1, 0], "pin": ["get", "c.pin"]}},
    {"id": "fast/done_doubt_0", "gear": "fast", "event": "done_doubt_0", "output": {"next": ["if", ["and", ["not", ["get", "retry"]], ["get", "down"]], "standard", ["get", "gear"]], "decide": ["if", ["get", "retry"], "retry", "agent"], "shiftReason": ["if", ["and", ["not", ["get", "retry"]], ["get", "down"]], "low_confidence", null], "eventReason": ["if", ["get", "phased"], "low_confidence", null], "clean": 0, "doubt": ["if", ["get", "retry"], 1, 0], "pin": ["get", "c.pin"]}},
    {"id": "standard/done_doubt_0", "gear": "standard", "event": "done_doubt_0", "output": {"next": ["if", ["and", ["not", ["get", "retry"]], ["get", "down"]], "standard", ["get", "gear"]], "decide": ["if", ["get", "retry"], "retry", "agent"], "shiftReason": ["if", ["and", ["not", ["get", "retry"]], ["get", "down"]], "low_confidence", null], "eventReason": ["if", ["get", "phased"], "low_confidence", null], "clean": 0, "doubt": ["if", ["get", "retry"], 1, 0], "pin": ["get", "c.pin"]}},
    {"id": "ultrafast/done_doubt_1", "gear": "ultrafast", "event": "done_doubt_1", "output": {"next": ["if", ["and", ["not", ["get", "retry"]], ["get", "down"]], "standard", ["get", "gear"]], "decide": ["if", ["get", "retry"], "retry", "agent"], "shiftReason": ["if", ["and", ["not", ["get", "retry"]], ["get", "down"]], "low_confidence", null], "eventReason": ["if", ["get", "phased"], "low_confidence", null], "clean": 0, "doubt": ["if", ["get", "retry"], 1, 0], "pin": ["get", "c.pin"]}},
    {"id": "fast/done_doubt_1", "gear": "fast", "event": "done_doubt_1", "output": {"next": ["if", ["and", ["not", ["get", "retry"]], ["get", "down"]], "standard", ["get", "gear"]], "decide": ["if", ["get", "retry"], "retry", "agent"], "shiftReason": ["if", ["and", ["not", ["get", "retry"]], ["get", "down"]], "low_confidence", null], "eventReason": ["if", ["get", "phased"], "low_confidence", null], "clean": 0, "doubt": ["if", ["get", "retry"], 1, 0], "pin": ["get", "c.pin"]}},
    {"id": "standard/done_doubt_1", "gear": "standard", "event": "done_doubt_1", "output": {"next": ["if", ["and", ["not", ["get", "retry"]], ["get", "down"]], "standard", ["get", "gear"]], "decide": ["if", ["get", "retry"], "retry", "agent"], "shiftReason": ["if", ["and", ["not", ["get", "retry"]], ["get", "down"]], "low_confidence", null], "eventReason": ["if", ["get", "phased"], "low_confidence", null], "clean": 0, "doubt": ["if", ["get", "retry"], 1, 0], "pin": ["get", "c.pin"]}},
    {"id": "ultrafast/done_agent", "gear": "ultrafast", "event": "done_agent", "output": {"next": ["if", ["get", "down"], "standard", ["get", "gear"]], "decide": "confirm", "shiftReason": ["if", ["get", "down"], "done_confirm", null], "eventReason": null, "clean": 0, "doubt": 0, "pin": ["get", "c.pin"]}},
    {"id": "fast/done_agent", "gear": "fast", "event": "done_agent", "output": {"next": ["if", ["get", "down"], "standard", ["get", "gear"]], "decide": "confirm", "shiftReason": ["if", ["get", "down"], "done_confirm", null], "eventReason": null, "clean": 0, "doubt": 0, "pin": ["get", "c.pin"]}},
    {"id": "standard/done_agent", "gear": "standard", "event": "done_agent", "output": {"next": ["if", ["get", "down"], "standard", ["get", "gear"]], "decide": "confirm", "shiftReason": ["if", ["get", "down"], "done_confirm", null], "eventReason": null, "clean": 0, "doubt": 0, "pin": ["get", "c.pin"]}},
    {"id": "ultrafast/done_no_agent", "gear": "ultrafast", "event": "done_no_agent", "output": {"next": ["if", ["get", "down"], "standard", ["get", "gear"]], "decide": "chooser", "shiftReason": ["if", ["get", "down"], "done_confirm", null], "eventReason": null, "clean": 0, "doubt": 0, "pin": ["get", "c.pin"]}},
    {"id": "fast/done_no_agent", "gear": "fast", "event": "done_no_agent", "output": {"error": "invalid_input"}},
    {"id": "standard/done_no_agent", "gear": "standard", "event": "done_no_agent", "output": {"error": "invalid_input"}},
    {"id": "fast/inferred_short", "gear": "fast", "event": "inferred_short", "output": {"next": "ultrafast", "decide": "chooser", "shiftReason": "inferred_short", "eventReason": null, "clean": ["get", "c.clean"], "doubt": ["get", "c.doubt"], "pin": ["get", "c.pin"]}},
    {"id": "ultrafast/familiar", "gear": "ultrafast", "event": "familiar", "output": {"next": ["if", ["get", "up"], "ultrafast", ["get", "gear"]], "decide": ["if", ["get", "up"], "chooser", ["get", "defaultDecide"]], "shiftReason": ["if", ["get", "up"], "familiar", null], "eventReason": null, "clean": ["if", ["get", "up"], 0, ["get", "c.clean"]], "doubt": ["if", ["and", ["not", ["get", "choice"]], ["or", ["not", ["get", "phased"]], ["ne", ["get", "s.op"], "WAIT"]]], 0, ["get", "c.doubt"]], "pin": ["get", "c.pin"]}},
    {"id": "fast/familiar", "gear": "fast", "event": "familiar", "output": {"next": ["if", ["get", "up"], "ultrafast", ["get", "gear"]], "decide": ["if", ["get", "up"], "chooser", ["get", "defaultDecide"]], "shiftReason": ["if", ["get", "up"], "familiar", null], "eventReason": null, "clean": ["if", ["get", "up"], 0, ["get", "c.clean"]], "doubt": ["if", ["and", ["not", ["get", "choice"]], ["or", ["not", ["get", "phased"]], ["ne", ["get", "s.op"], "WAIT"]]], 0, ["get", "c.doubt"]], "pin": ["get", "c.pin"]}},
    {"id": "standard/familiar", "gear": "standard", "event": "familiar", "output": {"next": ["if", ["get", "up"], "fast", ["get", "gear"]], "decide": ["if", ["get", "up"], "chooser", ["get", "defaultDecide"]], "shiftReason": ["if", ["get", "up"], "familiar", null], "eventReason": null, "clean": ["if", ["get", "up"], 0, ["get", "c.clean"]], "doubt": ["if", ["and", ["not", ["get", "choice"]], ["or", ["not", ["get", "phased"]], ["ne", ["get", "s.op"], "WAIT"]]], 0, ["get", "c.doubt"]], "pin": ["get", "c.pin"]}},
    {"id": "ultrafast/clean_streak", "gear": "ultrafast", "event": "clean_streak", "output": {"next": ["if", ["get", "up"], "ultrafast", ["get", "gear"]], "decide": ["if", ["get", "up"], "chooser", ["get", "defaultDecide"]], "shiftReason": ["if", ["get", "up"], "clean_streak", null], "eventReason": null, "clean": ["if", ["get", "up"], 0, ["get", "c.clean"]], "doubt": ["if", ["and", ["not", ["get", "choice"]], ["or", ["not", ["get", "phased"]], ["ne", ["get", "s.op"], "WAIT"]]], 0, ["get", "c.doubt"]], "pin": ["get", "c.pin"]}},
    {"id": "fast/clean_streak", "gear": "fast", "event": "clean_streak", "output": {"next": ["if", ["get", "up"], "ultrafast", ["get", "gear"]], "decide": ["if", ["get", "up"], "chooser", ["get", "defaultDecide"]], "shiftReason": ["if", ["get", "up"], "clean_streak", null], "eventReason": null, "clean": ["if", ["get", "up"], 0, ["get", "c.clean"]], "doubt": ["if", ["and", ["not", ["get", "choice"]], ["or", ["not", ["get", "phased"]], ["ne", ["get", "s.op"], "WAIT"]]], 0, ["get", "c.doubt"]], "pin": ["get", "c.pin"]}},
    {"id": "standard/clean_streak", "gear": "standard", "event": "clean_streak", "output": {"next": ["if", ["get", "up"], "fast", ["get", "gear"]], "decide": ["if", ["get", "up"], "chooser", ["get", "defaultDecide"]], "shiftReason": ["if", ["get", "up"], "clean_streak", null], "eventReason": null, "clean": ["if", ["get", "up"], 0, ["get", "c.clean"]], "doubt": ["if", ["and", ["not", ["get", "choice"]], ["or", ["not", ["get", "phased"]], ["ne", ["get", "s.op"], "WAIT"]]], 0, ["get", "c.doubt"]], "pin": ["get", "c.pin"]}},
    {"id": "ultrafast/otherwise", "gear": "ultrafast", "event": "otherwise", "output": {"next": ["if", false, "ultrafast", ["get", "gear"]], "decide": ["if", false, "chooser", ["get", "defaultDecide"]], "shiftReason": ["if", false, "otherwise", null], "eventReason": null, "clean": ["if", false, 0, ["get", "c.clean"]], "doubt": ["if", ["and", ["not", ["get", "choice"]], ["or", ["not", ["get", "phased"]], ["ne", ["get", "s.op"], "WAIT"]]], 0, ["get", "c.doubt"]], "pin": ["get", "c.pin"]}},
    {"id": "fast/otherwise", "gear": "fast", "event": "otherwise", "output": {"next": ["if", false, "ultrafast", ["get", "gear"]], "decide": ["if", false, "chooser", ["get", "defaultDecide"]], "shiftReason": ["if", false, "otherwise", null], "eventReason": null, "clean": ["if", false, 0, ["get", "c.clean"]], "doubt": ["if", ["and", ["not", ["get", "choice"]], ["or", ["not", ["get", "phased"]], ["ne", ["get", "s.op"], "WAIT"]]], 0, ["get", "c.doubt"]], "pin": ["get", "c.pin"]}},
    {"id": "standard/otherwise", "gear": "standard", "event": "otherwise", "output": {"next": ["if", false, "fast", ["get", "gear"]], "decide": ["if", false, "chooser", ["get", "defaultDecide"]], "shiftReason": ["if", false, "otherwise", null], "eventReason": null, "clean": ["if", false, 0, ["get", "c.clean"]], "doubt": ["if", ["and", ["not", ["get", "choice"]], ["or", ["not", ["get", "phased"]], ["ne", ["get", "s.op"], "WAIT"]]], 0, ["get", "c.doubt"]], "pin": ["get", "c.pin"]}},
    {"id": "ultrafast/done_complete", "gear": "ultrafast", "event": "done_complete", "output": {"next": ["get", "gear"], "decide": "chooser", "shiftReason": null, "eventReason": null, "clean": 0, "doubt": 0, "pin": ["get", "c.pin"]}},
    {"id": "fast/done_complete", "gear": "fast", "event": "done_complete", "output": {"next": ["get", "gear"], "decide": "chooser", "shiftReason": null, "eventReason": null, "clean": 0, "doubt": 0, "pin": ["get", "c.pin"]}},
    {"id": "standard/done_complete", "gear": "standard", "event": "done_complete", "output": {"next": ["get", "gear"], "decide": "chooser", "shiftReason": null, "eventReason": null, "clean": 0, "doubt": 0, "pin": ["get", "c.pin"]}},
  ],
  "result": {"gear": ["get", "next"], "counters": {"clean": ["get", "clean"], "unchangedWaits": ["get", "c.unchangedWaits"], "doubt": ["if", ["ne", ["get", "next"], ["get", "gear"]], 0, ["get", "doubt"]], "pin": ["get", "pin"]}, "decide": ["get", "decide"], "shift": ["optional", ["ne", ["get", "shiftReason"], null], {"from": ["get", "gear"], "to": ["get", "next"], "reason": ["get", "shiftReason"]}], "reason": ["optional", ["get", "phased"], ["coalesce", ["get", "shiftReason"], ["get", "reason"], ["get", "eventReason"], ["if", ["eq", ["get", "decide"], "confirm"], "done_confirm", ["if", ["eq", ["get", "decide"], "agent"], "refused", null]]]]},
  "ends": [
    {"id": "low_confidence", "decide": "agent", "reason": "low_confidence"},
    {"id": "repeat", "decide": "agent", "reason": "repeat"},
    {"id": "chooser_invalid", "decide": "agent", "reason": "chooser_invalid"},
    {"id": "chooser_error", "decide": "agent", "reason": "chooser_error"},
    {"id": "refused", "decide": "agent", "reason": "refused"},
    {"id": "blocked", "decide": "agent", "reason": "blocked"},
    {"id": "max_steps", "decide": "agent", "reason": "max_steps"},
    {"id": "no_value", "decide": "agent", "reason": "no_value"},
    {"id": "no_page", "decide": "agent", "reason": "no_page"},
    {"id": "look_unavailable", "decide": "agent", "reason": "look_unavailable"},
    {"id": "navigate_failed", "decide": "agent", "reason": "navigate_failed"},
    {"id": "listed_short", "decide": "agent", "reason": "listed_short"},
    {"id": "error", "decide": "agent", "reason": "error"},
    {"id": "document_changed", "decide": "agent", "reason": "document_changed"},
  ],
  "endResult": {"gear": ["if", ["get", "down"], "standard", ["get", "gear"]], "counters": {"clean": 0, "unchangedWaits": ["get", "c.unchangedWaits"], "doubt": 0, "pin": ["if", ["eq", ["get", "terminal.id"], "repeat"], 2, ["get", "c.pin"]]}, "decide": ["get", "terminal.decide"], "reason": ["get", "terminal.reason"], "shift": ["optional", ["get", "down"], {"from": ["get", "gear"], "to": "standard", "reason": ["get", "terminal.reason"]}]},
});

function evaluate(expression, context) {
  if (Array.isArray(expression)) {
    const [op, ...args] = expression;
    if (op === 'get') return args[0].split('.').reduce((value, key) => value?.[key], context);
    if (op === 'if') return evaluate(args[evaluate(args[0], context) ? 1 : 2], context);
    if (op === 'optional') return evaluate(args[0], context) ? evaluate(args[1], context) : undefined;
    const values = args.map(arg => evaluate(arg, context));
    const operators = {
      eq: () => values[0] === values[1], ne: () => values[0] !== values[1],
      lt: () => values[0] < values[1], ge: () => values[0] >= values[1],
      and: () => values.every(Boolean), or: () => values.some(Boolean), not: () => !values[0],
      add: () => values[0] + values[1], coalesce: () => values.find(value => value !== null && value !== undefined) ?? null,
      prefix: () => typeof values[0] === 'string' && values[0].startsWith(values[1]),
    };
    return operators[op]();
  }
  if (expression && typeof expression === 'object') return Object.fromEntries(Object.entries(expression)
    .map(([key, value]) => [key, evaluate(value, context)]).filter(([, value]) => value !== undefined));
  return expression;
}
const select = (rows, context) => rows.find(row => evaluate(row.when, context));

export function gearPolicy(declared = {}) {
  if (!closed(declared, ['mode', 'modeChoice', 'complexity', 'class', 'agentPresent', 'chooserPresent', 'gearPolicy', 'doneToAgent'])) return error();
  if (declared.mode !== undefined && !GEARS.includes(declared.mode)) return error();
  if (declared.complexity !== undefined && !['short', 'medium', 'long'].includes(declared.complexity)) return error();
  if (declared.class !== undefined && !['strong', 'light', 'unknown'].includes(declared.class)) return error();
  if (['agentPresent', 'chooserPresent', 'doneToAgent'].some(k => declared[k] !== undefined && !boolean(declared[k]))) return error();
  const choice = declared.modeChoice;
  if (choice !== undefined && (!closed(choice, ['mode', 'complexity', 'source', 'reason', 'evidence', 'gearPolicy']) || !GEARS.includes(choice.mode))) return error();
  if ([declared.gearPolicy, choice?.gearPolicy].some(p => p !== undefined && !validGearPolicy(p))) return error();
  const selection = select(tables.policy, { d: declared });
  const classRow = select(tables.classes, { d: declared });
  return evaluate(tables.policyOutput, { d: declared, selection, classRow, parameters: tables.parameters[selection.startGear] });
}

export function gearStart(input = {}) {
  if (!closed(input, ['declared'])) return error();
  const policy = gearPolicy(input.declared);
  return policy.error ? policy : { gear: policy.startGear, reason: null, policy };
}

// Observations remain passive except inferredComplexity in the Auto step-zero cell.
export const OBSERVED_SIGNAL_FIELDS = Object.freeze(['conditionsHeldDelta', 'inferredComplexity', 'pageWeight',
  'familiarSite', 'readinessWaitMs', 'busyRefusals', 'declaredEffort', 'lookUnchanged', 'lookMs']);
// Keep this module standalone for the portable table evaluator. A vector test pins these to adaptive-reply.
export const GEAR_PAGE_THRESHOLDS = Object.freeze({
  strong: Object.freeze({ textHeavy: 6000, readLimit: 4000, rowsHeavy: 15, rowsShown: 10 }),
  standard: Object.freeze({ textHeavy: 9000, readLimit: 6000, rowsHeavy: 20, rowsShown: 15 }),
  light: Object.freeze({ textHeavy: 12000, readLimit: 8000, rowsHeavy: 30, rowsShown: 20 }),
  unknown: Object.freeze({ textHeavy: 12000, readLimit: 8000, rowsHeavy: 30, rowsShown: 20 }),
});
const EFFORT_VALUES = Object.freeze({
  'claude-code:claude-effort': ['low', 'medium', 'high', 'xhigh', 'max'],
  'codex:openai-reasoning': ['none', 'minimal', 'low', 'medium', 'high', 'xhigh'],
  'hermes:hermes-wire': ['none', 'minimal', 'low', 'medium', 'high', 'xhigh', 'max'],
});
const effortTokens = Object.entries(EFFORT_VALUES).flatMap(([prefix, values]) => values.map(value => `${prefix}:${value}`));
const validObservation = (key, value) => value === null || (
  ['conditionsHeldDelta', 'busyRefusals'].includes(key) ? integer(value) && value <= 10000
    : ['readinessWaitMs', 'lookMs'].includes(key) ? number(value) && value >= 0 && value <= 86400000
      : ['familiarSite', 'lookUnchanged'].includes(key) ? boolean(value)
        : key === 'inferredComplexity' ? ['short', 'medium', 'long'].includes(value)
          : key === 'pageWeight' ? ['light', 'medium', 'heavy'].includes(value)
            : key === 'declaredEffort' && effortTokens.includes(value));
const boundedObservation = (value, max, whole = false) => number(value) && value >= 0 && (!whole || integer(value)) ? Math.min(max, value) : null;
const conditionActs = Object.freeze(['navigate', 'search', 'open', 'click', 'refine', 'filter', 'count', 'read', 'read-value']);
const conditionKinds = Object.freeze([...conditionActs, 'subject', 'word', 'words', 'show', 'pick', 'range', 'location', 'sort', 'date',
  'facet', 'toggle', 'act', 'answer-count', 'listCount', 'exhaustion', 'scope']);
const advisoryKinds = Object.freeze(['subject', 'word', 'words']);
const spanOf = c => object(c.span) && integer(c.span.start) && integer(c.span.end) && c.span.end > c.span.start ? c.span : null;
export function inferredComplexity(conditions) {
  if (!Array.isArray(conditions) || !conditions.length || conditions.some(c => !object(c) || !conditionKinds.includes(c.kind))) return null;
  // R7 (0.10.4): every compiled condition kind counts, one per place in the sentence: conditions on overlapping words
  // (a superlative's sort and pick, a radius and its centre) are one. Subjects and words are advisory: they add nothing.
  const counted = conditions.filter(c => !advisoryKinds.includes(c.kind));
  const places = [];
  for (const span of counted.map(spanOf).filter(Boolean).sort((a, b) => a.start - b.start || a.end - b.end)) {
    if (!places.some(p => p.start < span.end && span.start < p.end)) places.push(span);
  }
  const score = places.length + counted.filter(c => !spanOf(c)).length;
  return score <= 2 ? 'short' : score <= 5 ? 'medium' : 'long';
}
function conditionsHeldDelta(before, after) {
  const valid = list => Array.isArray(list) && list.every(c => object(c) && typeof c.id === 'string'
    && ['held', 'open', 'set'].includes(c.status)) && new Set(list.map(c => c.id)).size === list.length;
  if (!valid(before) || !valid(after) || before.length !== after.length) return null;
  const previous = new Map(before.map(c => [c.id, c.status]));
  if (after.some(c => !previous.has(c.id))) return null;
  return Math.min(10000, after.filter(c => c.status === 'held' && previous.get(c.id) !== 'held').length);
}
function pageWeight(facts) {
  const describe = object(facts.describe?.model) ? facts.describe.model : facts.describe;
  const read = facts.read;
  const count = value => integer(value) ? value : null;
  const links = count(describe?.linksTotal);
  const from = count(read?.more?.from), remaining = count(read?.more?.characters);
  const text = count(read?.of) ?? (remaining !== null ? (from ?? 0) + remaining
    : typeof read?.text === 'string' ? read.text.length : null);
  const capped = describe?.activationsCapped === true || describe?.fieldsCapped === true;
  if (links === null && text === null && !capped) return null;
  const bar = GEAR_PAGE_THRESHOLDS[Object.hasOwn(GEAR_PAGE_THRESHOLDS, facts.class) ? facts.class : 'unknown'];
  if (capped || (text !== null && text > bar.textHeavy) || (links !== null && links > bar.rowsHeavy)) return 'heavy';
  if ((text !== null && text > bar.readLimit) || (links !== null && links > bar.rowsShown)) return 'medium';
  return 'light';
}

// Drive-shaped facts in, only closed tokens/bounded numbers out; missing evidence stays null.
export function gearObservations(facts = {}) {
  if (!object(facts)) return error();
  const effort = facts.declaredEffort;
  const token = closed(effort, ['host', 'scale', 'value']) ? `${effort.host}:${effort.scale}:${effort.value}` : effort;
  const before = facts.modelDigestBefore, after = facts.modelDigestAfter;
  return {
    conditionsHeldDelta: conditionsHeldDelta(facts.conditionsBefore, facts.conditionsAfter),
    inferredComplexity: inferredComplexity(facts.conditions),
    pageWeight: pageWeight(facts),
    familiarSite: boolean(facts.familiarSite) ? facts.familiarSite : null,
    readinessWaitMs: boundedObservation(facts.readinessWaitMs, 86400000),
    busyRefusals: boundedObservation(facts.busyRefusals, 10000, true),
    declaredEffort: effortTokens.includes(token) ? token : null,
    lookUnchanged: typeof before === 'string' && before.length > 0 && typeof after === 'string' && after.length > 0 ? before === after : null,
    lookMs: boundedObservation(facts.lookMs, 86400000),
  };
}

export function gearSignal(step = {}) {
  if (!closed(step, ['rawConfidence', 'op', 'reply', 'candidates', 'pick', 'waitedUnchanged', 'repeat', 'modelDigestBefore', 'modelDigestAfter',
    'historyAdmitted', 'admittedHistory', 'element', 'opening', 'taskIgnored', 'listedShort', 'chooserError', ...OBSERVED_SIGNAL_FIELDS, ...DONE_SIGNALS])) return error();
  if (!validDoneFacts(step)) return error();
  if (!probability(step.rawConfidence === undefined ? 0 : step.rawConfidence) || !OPS.includes(step.op === undefined ? 'INVALID' : step.op)) return error();
  if (['waitedUnchanged', 'repeat', 'historyAdmitted', 'opening', 'taskIgnored', 'listedShort', 'chooserError'].some(k => step[k] !== undefined && !boolean(step[k]))) return error();
  if (['modelDigestBefore', 'modelDigestAfter'].some(k => step[k] !== undefined && step[k] !== null && typeof step[k] !== 'string')) return error();
  if (step.reply !== undefined && (!object(step.reply) || (step.reply.ok !== undefined && !boolean(step.reply.ok)))) return error();
  if (step.candidates !== undefined && !Array.isArray(step.candidates)) return error();
  if (step.pick !== undefined && (!closed(step.pick, ['pick', 'confidence']) || !probability(step.pick.confidence)
    || (step.pick.pick !== null && !integer(step.pick.pick)))) return error();
  if (step.admittedHistory !== undefined && (!Array.isArray(step.admittedHistory) || !step.admittedHistory.every(object))) return error();
  if (step.element !== undefined && step.element !== null && !object(step.element)) return error();
  if (OBSERVED_SIGNAL_FIELDS.some(key => Object.hasOwn(step, key) && !validObservation(key, step[key]))) return error();
  const element = step.element?.source ?? step.element;
  const markerOp = { CLICK: 'clickPhrase', DISMISS: 'clickPhrase', CHECK: 'check', FILL: 'fill', SEARCH: 'fill', SELECT: 'fill' }[step.op];
  const familiar = element && (step.admittedHistory ?? []).some(m => {
    const identity = m.args;
    const kind = step.element.kind;
    const kindMatches = markerOp === 'clickPhrase' ? ['button', 'link'].includes(kind)
      : markerOp === 'check' ? ['checkbox', 'radio', 'switch'].includes(kind) : ['field', 'option'].includes(kind);
    return m.source === 'history' && object(identity) && kindMatches && identity.op === markerOp
      && identity.control === (kind === 'option' ? step.element.field : step.element.label) && (identity.type ?? null) === (element.type ?? null)
      && (identity.group ?? null) === (element.group ?? null)
      && (kind === 'option' || m.i === step.element.i);
  });
  const candidates = step.candidates ?? step.reply?.candidates ?? [];
  if (!Array.isArray(candidates)) return error();
  const picked = step.pick !== undefined && step.pick.pick !== null && step.pick.confidence >= 0.5;
  return { confidence: step.rawConfidence ?? 0, op: step.op ?? 'INVALID', ok: step.reply?.ok === true,
    ambiguous: candidates.length > 0 && !picked, unconfirmed: step.reply?.ok === false && step.reply?.reason === 'confirmation_not_observed'
      && ['activated', 'pressed', 'toggled', 'filled', 'dragged'].some(k => step.reply[k] === true),
    waitedUnchanged: step.waitedUnchanged === true, repeat: step.repeat === true,
    pageChanged: typeof step.modelDigestBefore === 'string' && typeof step.modelDigestAfter === 'string' && step.modelDigestBefore !== step.modelDigestAfter,
    familiar: step.historyAdmitted === true || step.opening === true || familiar === true, taskIgnored: step.taskIgnored === true,
    listedShort: step.listedShort === true, chooserError: step.chooserError === true,
    ...Object.fromEntries(OBSERVED_SIGNAL_FIELDS.filter(key => Object.hasOwn(step, key)).map(key => [key, step[key]])),
    ...Object.fromEntries(DONE_SIGNALS.filter(key => Object.hasOwn(step, key)).map(key => [key, step[key]])) };
}

// answerPick is the confidence of the picked answer line; pickedLineIncomplete says that line ends at a clip mark.
const validDoneFacts = x => (!Object.hasOwn(x, 'answerPick') || probability(x.answerPick))
  && (!Object.hasOwn(x, 'pickedLineIncomplete') || boolean(x.pickedLineIncomplete));
function validSignal(s) {
  return closed(s, [...SIGNALS, ...OBSERVED_SIGNAL_FIELDS, ...DONE_SIGNALS]) && validDoneFacts(s) && OBSERVED_SIGNAL_FIELDS.every(key => !Object.hasOwn(s, key) || validObservation(key, s[key]))
    && SIGNALS.every(k => Object.hasOwn(s, k)) && probability(s.confidence) && OPS.includes(s.op)
    && SIGNALS.filter(k => k !== 'confidence' && k !== 'op').every(k => boolean(s[k]));
}
export function validGearPolicy(p) {
  return closed(p, ['actionBar', 'doneBar', 'doubtRetries', 'upshiftAfter', 'doneToAgent'])
    && (p.doneToAgent === undefined || boolean(p.doneToAgent))
    && probability(p.actionBar) && probability(p.doneBar) && p.doneBar >= p.actionBar
    && integer(p.doubtRetries) && p.doubtRetries <= 1 && integer(p.upshiftAfter) && p.upshiftAfter >= 1 && p.upshiftAfter <= 3;
}
function validPolicy(p) {
  return closed(p, ['startGear', 'actionBar', 'doneBar', 'doubtRetries', 'doneToAgent', 'upshiftAfter', 'agentPresent', 'chooserPresent', 'pinned'])
    && GEARS.includes(p.startGear) && validGearPolicy({ actionBar: p.actionBar, doneBar: p.doneBar, doubtRetries: p.doubtRetries, upshiftAfter: p.upshiftAfter }) && ['doneToAgent', 'agentPresent', 'chooserPresent', 'pinned'].every(k => boolean(p[k]))
    && (!p.doneToAgent || p.agentPresent) && (p.agentPresent || (p.startGear === 'ultrafast' && !p.pinned));
}

export function gearStep(input) {
  if (!closed(input, ['gear', 'counters', 'signal', 'policy', 'phase', 'end', 'step', 'declared']) || !GEARS.includes(input.gear) || !validPolicy(input.policy) || !validSignal(input.signal)
    || (input.phase !== undefined && !['choice', 'result', 'resume', 'startup'].includes(input.phase))
    || (input.step !== undefined && !integer(input.step))
    || (input.declared !== undefined && gearPolicy(input.declared).error)
    || (input.end !== undefined && !tables.ends.some(row => row.id === input.end))) return error();
  const { gear, signal: s, policy: p } = input;
  if (!p.agentPresent && gear !== 'ultrafast') return evaluate(tables.steps.find(row => row.gear === gear && row.event === 'done_no_agent').output, {});
  const before = input.counters ?? {};
  if (!closed(before, ['clean', 'unchangedWaits', 'doubt', 'pin']) || !Object.values(before).every(integer)
    || (before.clean ?? 0) > 3 || (before.unchangedWaits ?? 0) > 2 || (before.doubt ?? 0) > 1 || (before.pin ?? 0) > 2) return error();
  const c = { clean: 0, unchangedWaits: 0, doubt: 0, pin: 0, ...before };
  const choice = input.phase === 'choice';
  const phased = input.phase !== undefined;

  const pinned = c.pin > 0;
  if (input.end !== undefined) {
    const context = { gear, s, p, c, choice, phased, pinned, terminal: tables.ends.find(row => row.id === input.end) };
    for (const { key, value } of tables.context) context[key] = evaluate(value, context);
    return evaluate(tables.endResult, context);
  }
  if (!choice && !['resume', 'startup'].includes(input.phase)) {
    c.pin = Math.max(0, c.pin - 1);
    c.unchangedWaits = s.op === 'WAIT' && s.waitedUnchanged ? Math.min(2, c.unchangedWaits + 1) : 0;
  }
  const clean = s.ok && s.confidence >= p.doneBar && s.op !== 'WAIT' && s.op !== 'DONE' && s.op !== 'BLOCKED' && s.op !== 'INVALID'
    && !s.unconfirmed && !s.ambiguous && !s.repeat && !s.chooserError && !s.taskIgnored && !s.listedShort;
  if (!choice && !['resume', 'startup'].includes(input.phase)) c.clean = clean ? (gear === 'standard' && s.pageChanged ? 0 : Math.min(p.upshiftAfter, c.clean + 1)) : 0;
  const context = { gear, s, p, c, choice, phased, pinned, phase: input.phase, step: input.step,
    d: { ...input.declared, complexityDeclared: input.declared?.complexity !== undefined } };
  context.reason = select(tables.reasons, context).reason;
  for (const { key, value } of tables.context) context[key] = evaluate(value, context);
  const event = select(tables.events, context).id;
  const cell = tables.steps.find(row => row.gear === gear && row.event === event);
  return evaluate(tables.result, { ...context, ...evaluate(cell.output, context) });
}

export function gearSummary(input) {
  const rows = Array.isArray(input) ? input : input?.rows;
  const start = Array.isArray(input) ? null : input?.start ?? null;
  const openings = Array.isArray(input) ? [] : input?.openings ?? [];
  if (!Array.isArray(rows) || (start !== null && !GEARS.includes(start))
    || (!Array.isArray(input) && !closed(input, ['start', 'rows', 'openings'])) || !Array.isArray(openings) || !openings.every(integer)
    || new Set(openings).size !== openings.length || openings.some(step => !rows.some(row => row?.step === step))) return error();
  const out = { start, shifts: [], stepsBy: { ultrafast: 0, fast: 0, standard: 0 }, deciders: { chooser: 0, agent: 0, opening: 0 } };
  for (const row of rows) {
    if (!closed(row, ['step', 'gear', 'decide', 'signal', 'shift', 'decider']) || !integer(row.step) || !GEARS.includes(row.gear)
      || !DECIDERS.includes(row.decide) || (row.signal === undefined ? row.decider !== 'agent' || row.decide !== 'agent' : !validSignal(row.signal))
      || (row.decider !== undefined && !['chooser', 'agent', 'opening'].includes(row.decider))) return error();
    if (row.shift !== undefined && (!closed(row.shift, ['from', 'to', 'reason']) || !GEARS.includes(row.shift.from)
      || row.shift.to !== row.gear || row.shift.from === row.shift.to || !SHIFT_REASONS.includes(row.shift.reason))) return error();
    if (out.start === null) out.start = row.shift?.from ?? row.gear;
    if (row.shift) out.shifts.push({ step: row.step, ...row.shift });
    out.stepsBy[row.gear] += 1;
    out.deciders[row.decider ?? (openings.includes(row.step) ? 'opening' : ['agent', 'confirm'].includes(row.decide) ? 'agent' : 'chooser')] += 1;
  }
  return out;
}

// The optional drive-state keys this build reads (REFUSEDUP0104, 16 Nov). An owner on an older build refuses a saved state
// with a key it does not know ("invalid driveState") and the hand-back is lost, so an owner declares the keys it reads on its
// drive handshake (`driveStateReads`, src/apc-capability-session.mjs, only while this list is not empty) and a drive saves
// an optional key only to an owner that declares it (src/apc-drive-cli.mjs). ONE list: every later optional key (e.g.
// HANDBACKFRONT's taskDigest) joins it here. REFUSEDUP0104's fact comes from the owner (finishSpentTask), not from a saved
// state. R11's agreeTurnedBack (the agreed answer was turned back; the rule stands aside on re-entry) joins it too.
// HANDBACKFRONT0104: taskDigest, the task a continuation handed to an outside agent belongs to (its sha256).
export const DRIVE_STATE_READS = Object.freeze(['taskDigest', 'agreeTurnedBack', 'modelSteps']);
// GEARBOX34: the only page-bearing continuation is bounded, caller-local memory.
// This envelope is stripped before any operation, journal or learned-store seam.
export function validDriveState(value) {
  if (value === null) return true;
  const keys = ['version', 'chooserPresent', 'documentSince', 'documentIdentity', 'gear', 'counters', 'steps', 'nextStep', 'seen',
    'phrases', 'want', 'lines', 'history', 'gearRows', 'policy', 'startGear', 'lastSignal', 'enumeratedWaitMs',
    'addressTimeouts', 'agentSteps', 'upshiftArmed', 'policyMatched', 'agentBudget', 'compactSteps', 'agreeTurnedBack', 'taskDigest', 'modelSteps', 'conditionUps'];
  if (!record(value) || !only(value, keys) || value.version !== 1 || typeof value.chooserPresent !== 'boolean'
    || !['standard', 'fast', 'ultrafast'].includes(value.gear)
    || !(value.documentSince === null || Number.isFinite(value.documentSince))
    || (!record(value.documentIdentity)
      || !only(value.documentIdentity, ['kernelEpoch', 'documentGeneration', 'since'])
      || value.documentIdentity.since != null && !Number.isFinite(value.documentIdentity.since)
      || !Number.isSafeInteger(value.documentIdentity.kernelEpoch) || !Number.isSafeInteger(value.documentIdentity.documentGeneration))
    || !record(value.counters) || !only(value.counters, ['clean', 'unchangedWaits', 'doubt', 'pin'])
    || Object.values(value.counters).some(n => !Number.isSafeInteger(n) || n < 0 || n > 100)
    || !record(value.policy) || !['standard', 'fast', 'ultrafast'].includes(value.startGear)
    || !['steps', 'nextStep', 'agentSteps'].every(k => Number.isSafeInteger(value[k]) && value[k] >= 0 && value[k] <= 1000000)
    || !['seen', 'phrases', 'lines', 'history', 'gearRows', 'addressTimeouts'].every(k => Array.isArray(value[k]) && value[k].length <= 10000)
    || !value.seen.every(v => typeof v === 'string' && /^[a-f0-9]{64}$/u.test(v))
    || !value.lines.every(v => typeof v === 'string') || !value.phrases.every(v => typeof v === 'string')
    || !(value.want === null || Number.isSafeInteger(value.want) && value.want >= 0)
    || !Number.isFinite(value.enumeratedWaitMs) || value.enumeratedWaitMs < 0
    || !value.addressTimeouts.every(row => Array.isArray(row) && row.length === 2 && (row[0] === null || Number.isFinite(row[0]))
      && Array.isArray(row[1]) && row[1].every(key => typeof key === 'string' && key.length <= 256))
    || value.upshiftArmed !== undefined && typeof value.upshiftArmed !== 'boolean'
    || value.policyMatched !== undefined && typeof value.policyMatched !== 'boolean'
    || value.agreeTurnedBack !== undefined && value.agreeTurnedBack !== true
    // HANDBACKFRONT0104: the task a continuation handed to an outside agent belongs to (sha256 of the task as given).
    || Object.hasOwn(value, 'taskDigest') && (typeof value.taskDigest !== 'string' || !/^[a-f0-9]{64}$/u.test(value.taskDigest))
    // HANDBACKFRONT0104 (F4): the steps a gear's model chose, at most the state's steps.
    || Object.hasOwn(value, 'modelSteps') && (!Number.isSafeInteger(value.modelSteps) || value.modelSteps < 0 || value.modelSteps > value.steps)
    || Object.hasOwn(value, 'compactSteps') && (!integer(value.compactSteps) || value.compactSteps > compactHandbackTable.parameters.compactStepsMax)
    // CONDITIONUP (0.10.4): the task's conditions handed up (sha256 marks, at most 64), kept across document changes.
    || Object.hasOwn(value, 'conditionUps') && (!Array.isArray(value.conditionUps) || value.conditionUps.length > 64
      || !value.conditionUps.every(v => typeof v === 'string' && /^[a-f0-9]{64}$/u.test(v)))
    || Object.hasOwn(value, 'agentBudget') && (!closed(value.agentBudget, ['turns', 'noProgressTurns'])
      || !['turns', 'noProgressTurns'].every(key => Number.isSafeInteger(value.agentBudget[key]) && value.agentBudget[key] > 0))) return false;
  const signal = value.lastSignal ?? gearSignal({ op: 'CLICK', rawConfidence: 1, reply: { ok: true } });
  if (gearStep({ gear: value.gear, counters: value.counters, policy: value.policy, signal, phase: 'choice' }).error
    || gearSummary({ start: value.startGear, rows: value.gearRows }).error) return false;
  try { return JSON.stringify(value).length <= 262144; } catch { return false; }
}

// AUTOCONFIRM35: Auto's per-DONE confirmation row. `tables` is byte-frozen by landed tests, so the row sits beside it in
// the same declared-facts module and evaluator. Pinned selections keep their gear's doneToAgent; then a request boolean
// overrides the row (true always, false never). thin_pick confirms a confident DONE whose answer pick is under
// actionBar + pickMargin, or whose picked line ends at a clip mark. A confirming row is done_agent's cell.
export const doneConfirmTable = freezeTable({
  "parameters": {"doneConfirm": "thin_pick", "pickMargin": 0.05},
  "doneConfirm": ["if", ["get", "p.pinned"], ["if", ["get", "p.doneToAgent"], "always", "never"],
    ["if", ["eq", ["get", "request"], true], "always", ["if", ["eq", ["get", "request"], false], "never",
      ["if", ["get", "p.doneToAgent"], "always", ["get", "parameters.doneConfirm"]]]]],
  "rows": [
    {"id": "done_agent", "when": ["and", ["eq", ["get", "s.op"], "DONE"], ["eq", ["get", "doneConfirm"], "always"], ["get", "p.agentPresent"]]},
    {"id": "done_thin_pick", "when": ["and", ["eq", ["get", "s.op"], "DONE"], ["eq", ["get", "doneConfirm"], "thin_pick"], ["get", "p.agentPresent"],
      ["ge", ["get", "s.confidence"], ["get", "p.doneBar"]],
      ["or", ["lt", ["get", "s.answerPick"], ["add", ["get", "p.actionBar"], ["get", "parameters.pickMargin"]]], ["eq", ["get", "s.pickedLineIncomplete"], true]]]},
    {"id": "none", "when": true},
  ],
  "result": {"doneConfirm": ["get", "doneConfirm"], "event": ["if", ["eq", ["get", "row"], "none"], null, ["get", "row"]],
    "decide": ["if", ["eq", ["get", "row"], "none"], "chooser", "confirm"]},
});

// STRONGDONE36: no agent confirm turn after a strong, shown DONE whose confirm comes from a RULE. `doneConfirmTable`'s
// rows and parameters are pinned by landed tests, so the row is this sibling table, same evaluator, same entry.
// AUTHORSHIP: with doneToAgent true the AGENT writes the graded answer; when this row skips, the DRIVE writes it (`answer`
// = the finish text), exactly as fixed Ultrafast does. A completion drop is the failure this row could cause: its A/B gates
// on completions as the judge grades them and on WRONG-DONE.
// Consulted at the hand-back (done(), after the finish, with `shown` and `source` supplied); the choice-time call carries
// neither, so it can never skip there. A request boolean never skips — the row requires BOTH a `rule:` source and no
// request in the input (the drive names the source `request` whenever a boolean exists; a caller we do not have yet may
// not); a pinned gear never skips.
// strongDone is the policy's own doneBar (0.9 by tables.parameters), not a second literal. strongDoneSkip false = main.
export const strongDoneTable = freezeTable({
  "parameters": {"strongDoneSkip": false},
  "strongDone": ["get", "p.doneBar"],
  "rows": [
    {"id": "done_strong_shown", "when": ["and", ["eq", ["get", "row"], "done_agent"], ["eq", ["get", "s.op"], "DONE"],
      ["eq", ["get", "doneConfirm"], "always"], ["not", ["get", "p.pinned"]], ["prefix", ["get", "source"], "rule:"],
      ["eq", ["coalesce", ["get", "request"], "absent"], "absent"],
      ["ge", ["get", "s.confidence"], ["get", "strongDone"]], ["eq", ["get", "s.shown"], true],
      ["eq", ["get", "parameters.strongDoneSkip"], true]]},
    {"id": "none", "when": true},
  ],
  "result": ["if", ["eq", ["get", "strongRow"], "none"], ["get", "base"],
    {"doneConfirm": ["get", "doneConfirm"], "event": ["get", "strongRow"], "decide": "skip"}],
});
const SOURCE = /^(?:request|default|rule:[a-z0-9][a-z0-9-]{0,63})$/u;

// ADAPTIVEPARTS01422: a chooser DONE whose answer is ONE line, on a task that itself states two or more things to report,
// is confirmed by the agent (done_agent's cell, as done_thin_pick is). `doneConfirmTable`'s rows and bytes are pinned by
// landed tests, so the row is this sibling table, evaluated on the base row's context and winning over done_thin_pick (a
// two-part task's thin pick is a parts confirm: never CONFIRMWHOLE0105's withheld thin pick). It fires only where the base
// confirm mode is the row's own (thin_pick: no request boolean, no pinned gear, no declared doneToAgent) and an agent is
// present; the two facts are optional top-level inputs (`statedParts`: statedReportParts(task); `answerLines`: the DONE's
// own line count, absent when the drive does not know it yet), and without them the result is today's byte for byte.
export const partsShortTable = freezeTable({
  "parameters": {"partsMin": 2, "linesMax": 1},
  "rows": [
    {"id": "done_parts_short", "when": ["and", ["eq", ["get", "s.op"], "DONE"], ["eq", ["get", "doneConfirm"], "thin_pick"], ["get", "p.agentPresent"],
      ["ge", ["get", "s.confidence"], ["get", "p.doneBar"]],
      ["ge", ["coalesce", ["get", "statedParts"], 0], ["get", "parameters.partsMin"]],
      ["ge", ["coalesce", ["get", "answerLines"], 0], 1], ["ge", ["get", "parameters.linesMax"], ["coalesce", ["get", "answerLines"], 0]]]},
    {"id": "none", "when": true},
  ],
  "result": ["if", ["eq", ["get", "partsRow"], "none"], ["get", "base"],
    {"doneConfirm": ["get", "doneConfirm"], "event": ["get", "partsRow"], "decide": "confirm"}],
});

// ADAPTIVEPARTS01422: how many separate things a task's own sentence asks to be reported, counted only where the task
// coordinates them explicitly: a wh-clause, or a report verb taking an object, after "and" or ";", where a report ask
// (a wh-word or a report verb) comes earlier in the text. "Two or more", never an exact count: an over-count costs one
// agent confirm, never an answer. Not counted: an "and" inside a noun phrase or between conditions ("salt and pepper",
// "over 300 reviews and an average rating"), an action after "and" ("and sort"), a report verb after an action that is no
// report ask ("open the menu and find"), a value count ("the 3 cheapest": listCountOf's). A bare comma is no joint (", which"
// is mostly a relative clause). 0 for a non-string; at least 1 otherwise. Pure.
const PARTS_ASK = /\b(?:what|which|where|who|whom|whose|when|why|how|find|look\s+up|get|give|tell|list|say|name|show|provide|identify)\b/iu;
const PARTS_JOINT = new RegExp(String.raw`(?:\band\b|;)\s+(?:(?:then|also)\s+)?(?:(?:what|which|where|who|whom|whose|when|why|how)\b`
  + String.raw`|(?:find|look\s+up|get|give|tell|list|say|name)\s+(?:the|a|an|me|us|its|their|his|her|it|them|out|all|any|some|this|that|these|those|one|each|every|whether|if|what|how|\d))`, 'giu');
export function statedReportParts(task) {
  if (typeof task !== 'string') return 0;
  const text = task.slice(0, 4000);
  let parts = 1;
  for (const joint of text.matchAll(PARTS_JOINT)) if (PARTS_ASK.test(text.slice(0, joint.index))) parts += 1;
  return parts;
}

export function gearDoneConfirm(input) {
  // `shown` (the finish's verdict) belongs to this consultation only: peeled off before the shared signal validation.
  // Own key only, as `closed` reads keys: an own `shown` must be boolean; an inherited one is no fact (as on main).
  const hasShown = object(input?.signal) && Object.hasOwn(input.signal, 'shown');
  const shown = hasShown ? input.signal.shown : undefined;
  const signal = hasShown ? Object.fromEntries(Object.entries(input.signal).filter(([key]) => key !== 'shown')) : input?.signal;
  if (!closed(input, ['policy', 'signal', 'request', 'source', 'statedParts', 'answerLines']) || !validPolicy(input.policy) || !object(input.signal) || !validSignal(signal)
    || (hasShown && !boolean(shown))
    || (input.statedParts !== undefined && !integer(input.statedParts)) || (input.answerLines !== undefined && !integer(input.answerLines))
    || (input.request !== undefined && !boolean(input.request))
    || (input.source !== undefined && (typeof input.source !== 'string' || !SOURCE.test(input.source)))) return error();
  const context = { p: input.policy, s: input.signal, request: input.request, parameters: doneConfirmTable.parameters };
  context.doneConfirm = evaluate(doneConfirmTable.doneConfirm, context);
  if (!DONE_CONFIRM.includes(context.doneConfirm)) return error();
  context.row = select(doneConfirmTable.rows, context).id;
  const parts = { ...context, statedParts: input.statedParts, answerLines: input.answerLines, base: evaluate(doneConfirmTable.result, context),
    parameters: partsShortTable.parameters };
  parts.partsRow = select(partsShortTable.rows, parts).id;
  const strong = { ...context, source: input.source, base: evaluate(partsShortTable.result, parts), parameters: strongDoneTable.parameters };
  strong.strongDone = evaluate(strongDoneTable.strongDone, strong);
  strong.strongRow = select(strongDoneTable.rows, strong).id;
  return evaluate(strongDoneTable.result, strong);
}

// ULTRAGAP36 (a3): the route-consolidation switch, a sibling frozen table like doneConfirmTable (`tables` stays byte-frozen).
// A pinned selection (a fixed mode) is always off; otherwise parameters.routeMerge, false on this branch (off = main bytes).
// The drive passes its policy to readTypeSafeAction (src/pure/fast-choice.mjs), which reads this row.
export const routeMergeTable = freezeTable({
  "parameters": {"routeMerge": true},
  "routeMerge": ["if", ["get", "p.pinned"], false, ["eq", ["get", "parameters.routeMerge"], true]],
});

export function gearRouteMerge(input) {
  if (!closed(input, ['policy']) || !validPolicy(input.policy)) return error();
  return { routeMerge: evaluate(routeMergeTable.routeMerge, { p: input.policy, parameters: routeMergeTable.parameters }) };
}

// MIDDLEGEAR36 round 1b: closed compact continuation policy. Ordinary gear tables stay unchanged.
export const compactHandbackTable = freezeTable({
  "parameters": {"compactHandback": true, "compactChars": 8000, "compactStepsMax": 2, "compactConfirmPolicy": "active", "agentBudget": {"turns": 48, "noProgressTurns": 4}},
  "on": ["and", ["not", ["get", "p.pinned"]], ["eq", ["get", "parameters.compactHandback"], true]],
  "confirm": ["if", ["and", ["get", "shown"], ["not", ["get", "doneToAgentRequested"]], ["get", "doneToAgentActive"], ["or", ["eq", ["get", "parameters.compactConfirmPolicy"], "active"], ["get", "agreesWithCandidate"]]], "skip", "none"],
  "baseEligible": ["and", ["get", "on"], ["eq", ["get", "writerPresent"], true], ["ne", ["get", "gear"], "standard"], ["or", ["eq", ["get", "reason"], "low_confidence"], ["eq", ["get", "reason"], "refused"], ["eq", ["get", "reason"], "done_confirm"], ["eq", ["get", "reason"], "no_value"], ["eq", ["get", "reason"], "chooser_invalid"], ["eq", ["get", "reason"], "ambiguous"], ["eq", ["get", "reason"], "repeat"], ["eq", ["get", "reason"], "stalled"]]],
  "eligible": ["and", ["get", "baseEligible"], ["get", "menuCurrent"]],
  "cell": ["if", ["eq", ["get", "selection.decide"], "step"], "otherwise", ["if", ["get", "p.agentPresent"], "done_complete", "done_no_agent"]],
  "rows": [
    {"id": "none", "decide": "none", "when": ["not", ["get", "on"]]},
    {"id": "compact_retarget_class", "decide": "none", "when": ["and", ["eq", ["get", "phase"], "retarget"], ["or", ["eq", ["get", "retargetClass"], "changed"], ["eq", ["get", "retargetClass"], "unresolved"]]], "reason": "retarget_class", "handoff": "refused"},
    {"id": "compact_retarget_same", "decide": "retry", "when": ["and", ["eq", ["get", "phase"], "retarget"], ["eq", ["get", "retargetClass"], "same"]]},
    {"id": "compact_step_failed", "decide": "none", "when": ["and", ["eq", ["get", "phase"], "result"], ["or", ["eq", ["get", "stepOutcome"], "navigate_failed"], ["eq", ["get", "stepOutcome"], "ambiguous"], ["eq", ["get", "stepOutcome"], "refused"], ["eq", ["get", "stepOutcome"], "repeat"], ["eq", ["get", "stepOutcome"], "stalled"], ["eq", ["get", "stepOutcome"], "unavailable"], ["eq", ["get", "stepOutcome"], "error"]]], "reason": ["if", ["eq", ["get", "stepOutcome"], "navigate_failed"], "step_navigate_failed", ["if", ["eq", ["get", "stepOutcome"], "ambiguous"], "step_ambiguous", ["if", ["eq", ["get", "stepOutcome"], "refused"], "step_refused", ["if", ["eq", ["get", "stepOutcome"], "repeat"], "step_repeat", ["if", ["eq", ["get", "stepOutcome"], "stalled"], "step_stalled", ["if", ["eq", ["get", "stepOutcome"], "unavailable"], "step_unavailable", "step_error"]]]]]], "handoff": ["if", ["or", ["eq", ["get", "stepOutcome"], "repeat"], ["eq", ["get", "stepOutcome"], "stalled"]], "repeat", ["if", ["eq", ["get", "stepOutcome"], "error"], "error", "refused"]]},
    {"id": "compact_step_continued", "decide": "continue", "when": ["and", ["eq", ["get", "phase"], "result"], ["or", ["eq", ["get", "stepOutcome"], "ok"], ["eq", ["get", "stepOutcome"], "acted_unconfirmed"]]]},
    {"id": "none", "decide": "none", "when": ["not", ["get", "baseEligible"]]},
    {"id": "none", "decide": "none", "when": ["not", ["get", "menuCurrent"]], "reason": "menu_stale"},
    {"id": "compact_steps_exhausted", "decide": "none", "when": ["ge", ["get", "compactSteps"], ["get", "parameters.compactStepsMax"]], "reason": "compact_steps_exhausted", "eligible": false},
    {"id": "compact_eligible", "decide": "none", "when": ["eq", ["get", "phase"], "probe"]},
    {"id": "compact_reply_failed", "decide": "none", "when": ["get", "replyFailed"], "reason": "compact_error"},
    {"id": "none", "decide": "none", "when": ["and", ["and", ["eq", ["get", "verdict.kind"], "answer"], ["eq", ["get", "verdict.verbatim"], true]], ["not", ["get", "finishAllowed"]]], "reason": "finish_disabled"},
    {"id": "none", "decide": "none", "when": ["and", ["and", ["eq", ["get", "verdict.kind"], "answer"], ["eq", ["get", "verdict.verbatim"], true]], ["not", ["get", "wantSingle"]]], "reason": "list_want"},
    {"id": "compact_destination_ambiguous", "decide": "none", "when": ["and", ["and", ["eq", ["get", "verdict.kind"], "answer"], ["eq", ["get", "verdict.verbatim"], true]], ["ge", ["get", "namedLinkCount"], 2]], "reason": "destination_ambiguous"},
    {"id": "compact_destination_unmet", "decide": "none", "when": ["and", ["and", ["eq", ["get", "verdict.kind"], "answer"], ["eq", ["get", "verdict.verbatim"], true]], ["or", ["eq", ["get", "destinationPathMet"], false], ["and", ["ge", ["get", "destinationCount"], 1], ["eq", ["get", "destinationMet"], false]]], ["eq", ["get", "namedLinkCount"], 0]], "reason": "destination_unmet"},
    {"id": "compact_step_unavailable", "decide": "none", "when": ["and", ["or", ["or", ["and", ["and", ["eq", ["get", "verdict.kind"], "answer"], ["eq", ["get", "verdict.verbatim"], true]], ["eq", ["get", "namedLinkCount"], 1]], ["and", ["eq", ["get", "verdict.kind"], "step"], ["eq", ["get", "verdict.stepListed"], true], ["or", ["eq", ["get", "verdict.stepClass"], "read"], ["eq", ["get", "verdict.stepClass"], "navigate"]], ["eq", ["get", "selectedStepClass"], ["get", "verdict.stepClass"]]]], ["and", ["eq", ["get", "verdict.kind"], "invalid"], ["eq", ["get", "verdict.stepListed"], true], ["or", ["eq", ["get", "selectedStep.op"], "SEARCH"], ["eq", ["get", "selectedStep.op"], "SCROLL"]]]], ["not", ["get", "stepExecutable"]]], "reason": "step_unavailable"},
    {"id": "compact_action_exhausted", "decide": "none", "when": ["and", ["or", ["and", ["and", ["eq", ["get", "verdict.kind"], "answer"], ["eq", ["get", "verdict.verbatim"], true]], ["eq", ["get", "namedLinkCount"], 1]], ["and", ["eq", ["get", "verdict.kind"], "step"], ["eq", ["get", "verdict.stepListed"], true], ["or", ["eq", ["get", "verdict.stepClass"], "read"], ["eq", ["get", "verdict.stepClass"], "navigate"]], ["eq", ["get", "selectedStepClass"], ["get", "verdict.stepClass"]]]], ["not", ["get", "actionSlotAvailable"]]], "reason": "compact_action_exhausted"},
    {"id": "compact_destination_step", "decide": "step", "when": ["and", ["and", ["eq", ["get", "verdict.kind"], "answer"], ["eq", ["get", "verdict.verbatim"], true]], ["eq", ["get", "namedLinkCount"], 1]], "confirm": "none"},
    {"id": "compact_answer_task_words", "decide": "none", "when": ["and", ["eq", ["get", "verdict.kind"], "answer"], ["get", "answerIsTaskWords"]], "reason": "answer_task_words"},
    {"id": "compact_answer_needs_agent", "decide": "none", "when": ["and", ["eq", ["get", "verdict.kind"], "answer"], ["eq", ["get", "verdict.verbatim"], true], ["ne", ["get", "taskShape"], "single"]], "reason": "answer_needs_agent"},
    {"id": "compact_answer", "decide": "finish", "when": ["and", ["eq", ["get", "taskShape"], "single"], ["and", ["eq", ["get", "verdict.kind"], "answer"], ["eq", ["get", "verdict.verbatim"], true]], ["not", ["or", ["eq", ["get", "destinationPathMet"], false], ["and", ["ge", ["get", "destinationCount"], 1], ["eq", ["get", "destinationMet"], false]]]], ["eq", ["get", "namedLinkCount"], 0]], "confirm": "none"},
    {"id": "compact_step", "decide": "step", "when": ["and", ["eq", ["get", "verdict.kind"], "step"], ["eq", ["get", "verdict.stepListed"], true], ["or", ["eq", ["get", "verdict.stepClass"], "read"], ["eq", ["get", "verdict.stepClass"], "navigate"]], ["eq", ["get", "selectedStepClass"], ["get", "verdict.stepClass"]]], "confirm": "none"},
    {"id": "none", "decide": "none", "when": true},
  ],
});
const compactCounters = c => closed(c, ['clean', 'unchangedWaits', 'doubt', 'pin']) && Object.values(c).every(integer)
  && (c.clean ?? 0) <= 3 && (c.unchangedWaits ?? 0) <= 2 && (c.doubt ?? 0) <= 1 && (c.pin ?? 0) <= 2;
const compactFinishFacts = ['finishAllowed', 'wantSingle', 'answerIsTaskWords'];
const compactConfirmFacts = ['doneToAgentDeclared', 'doneToAgentActive', 'agreesWithCandidate'];
const compactBaseFacts = ['gear', 'policy', 'signal', 'reason', 'writerPresent', 'menuCurrent', 'phase', 'compactSteps', 'actionSlotAvailable', 'taskShape'];
const compactReplyFacts = ['verdict', ...compactFinishFacts, ...compactConfirmFacts, 'destinationPathMet',
  'destinationCount', 'destinationMet', 'destinationSource', 'namedLinkCount', 'namedLink', 'selectedStep',
  'selectedStepClass', 'stepExecutable', 'replyFailed', 'menuIndex'];
const compactResultFacts = ['dispatched', 'stepOutcome'];
const own = (value, keys) => object(value) && keys.every(key => Object.hasOwn(value, key));
const compactVerdict = v => closed(v, ['kind', 'verbatim', 'stepListed', 'stepClass'])
  && own(v, ['kind', 'verbatim', 'stepListed', 'stepClass'])
  && ['answer', 'step', 'not_here', 'invalid', 'empty', 'error'].includes(v.kind) && boolean(v.verbatim)
  && boolean(v.stepListed) && ['read', 'navigate', 'other'].includes(v.stepClass);
const compactAction = a => closed(a, ['op', 'target', 'textPresent']) && own(a, ['op', 'target', 'textPresent'])
  && ['CLICK', 'SEARCH', 'FIND', 'FILL', 'SCROLL'].includes(a.op)
  && (a.target === null || integer(a.target)) && boolean(a.textPresent);
const compactIndex = value => value === null || integer(value);
function validCompact(input) {
  if (!closed(input, [...compactBaseFacts, 'counters', ...compactReplyFacts, ...compactResultFacts, 'retargetClass'])
    || !own(input, compactBaseFacts) || !GEARS.includes(input.gear) || !validPolicy(input.policy) || !validSignal(input.signal)
    || !REASONS.includes(input.reason) || !boolean(input.writerPresent) || !boolean(input.menuCurrent)
    || !['single', 'unknown'].includes(input.taskShape)
    || !['probe', 'reply', 'retarget', 'result'].includes(input.phase) || !integer(input.compactSteps)
    || (input.phase === 'retarget' ? !Object.hasOwn(input, 'retargetClass') || !['same', 'changed', 'unresolved'].includes(input.retargetClass)
      || input.dispatched !== true || input.stepOutcome !== 'ambiguous' : Object.hasOwn(input, 'retargetClass'))
    || input.compactSteps > compactHandbackTable.parameters.compactStepsMax || !boolean(input.actionSlotAvailable)
    || (input.counters !== undefined && !compactCounters(input.counters))
    || [...compactConfirmFacts, ...compactFinishFacts].some(key => Object.hasOwn(input, key) && !boolean(input[key]))
    || (!input.policy.agentPresent && input.gear !== 'ultrafast')) return false;
  // Probe admits the ON extraction stage; it has no invented destination or selected action facts.
  if (input.phase === 'probe') return ![...compactReplyFacts.filter(key => ![...compactConfirmFacts, ...compactFinishFacts].includes(key)),
    ...compactResultFacts].some(key => Object.hasOwn(input, key));
  if (!own(input, compactReplyFacts) || !compactVerdict(input.verdict)
    || !(input.destinationPathMet === null || boolean(input.destinationPathMet))
    || !integer(input.destinationCount) || !boolean(input.destinationMet)
    || !['destinations', 'phrases', 'none'].includes(input.destinationSource)
    || (input.destinationCount > 0) !== (input.destinationSource === 'destinations')
    || (input.destinationCount === 0 && input.destinationMet !== true)
    || !integer(input.namedLinkCount) || !compactIndex(input.namedLink) || !compactIndex(input.menuIndex)
    || (input.namedLinkCount === 1) !== (input.namedLink !== null)
    || (input.destinationSource === 'none' && input.namedLinkCount !== 0)
    || (input.destinationCount > 0 && input.destinationMet && input.namedLinkCount !== 0)
    || !(input.selectedStep === null || compactAction(input.selectedStep))
    || !['read', 'navigate', 'other'].includes(input.selectedStepClass)
    || !boolean(input.stepExecutable) || !boolean(input.replyFailed)
    || (input.selectedStep?.op === 'SCROLL' && input.stepExecutable)
    || (input.selectedStep === null && (input.selectedStepClass !== 'other' || input.stepExecutable || input.menuIndex !== null))
    || (input.verdict.kind === 'error' && !input.replyFailed)) return false;
  if (input.verdict.kind === 'answer' && input.namedLinkCount === 1
    && (input.selectedStep === null || input.selectedStepClass !== 'navigate' || input.menuIndex !== input.namedLink)) return false;
  if (input.verdict.kind === 'step' && (input.selectedStep === null || input.selectedStepClass !== input.verdict.stepClass)) return false;
  if (input.phase === 'reply') return !compactResultFacts.some(key => Object.hasOwn(input, key));
  return own(input, compactResultFacts) && input.selectedStep !== null && input.actionSlotAvailable && !input.replyFailed
    && ((input.verdict.kind === 'step' && input.verdict.stepListed)
      || (input.verdict.kind === 'answer' && input.verdict.verbatim && input.namedLinkCount === 1 && input.finishAllowed && input.wantSingle))
    && ['read', 'navigate'].includes(input.selectedStepClass) && input.stepExecutable
    && boolean(input.dispatched)
    && ['ok', 'acted_unconfirmed', 'navigate_failed', 'ambiguous', 'refused', 'repeat', 'stalled', 'unavailable', 'error'].includes(input.stepOutcome)
    && (!['ok', 'acted_unconfirmed'].includes(input.stepOutcome) || input.dispatched)
    && (!input.dispatched || input.compactSteps < compactHandbackTable.parameters.compactStepsMax);
}

// Confirmation is decided only after the finish supplies its own shown fact.
export function gearCompactConfirm(input) {
  const keys = ['shown', 'doneToAgentRequested', 'doneToAgentActive', 'agreesWithCandidate'];
  if (!closed(input, keys) || !own(input, keys) || !keys.every(key => boolean(input[key]))) return error();
  return { decide: evaluate(compactHandbackTable.confirm, { ...input, parameters: compactHandbackTable.parameters }) };
}

export function gearCompactHandback(input) {
  if (!validCompact(input)) return error();
  const c = { clean: 0, unchangedWaits: 0, doubt: 0, pin: 0, ...(input.counters ?? {}) };
  const context = { ...input, p: input.policy, s: input.signal, c, parameters: compactHandbackTable.parameters };
  context.on = evaluate(compactHandbackTable.on, context);
  context.baseEligible = evaluate(compactHandbackTable.baseEligible, context);
  context.eligible = evaluate(compactHandbackTable.eligible, context);
  const row = select(compactHandbackTable.rows, context);
  const head = { on: context.on, eligible: row.eligible ?? context.eligible, row: row.id, decide: row.decide,
    confirmPolicy: compactHandbackTable.parameters.compactConfirmPolicy, agentBudget: { ...compactHandbackTable.parameters.agentBudget } };
  if (context.on && (context.baseEligible || ['retarget', 'result'].includes(input.phase))) {
    head.compactSteps = input.compactSteps + ((input.phase === 'result' || input.phase === 'retarget' && row.decide === 'none') && input.dispatched ? 1 : 0);
  }
  if (context.on && ['retarget', 'result'].includes(input.phase)) head.confirm = 'none';
  if (row.reason) head.reason = evaluate(row.reason, context);
  if (row.handoff) head.handoff = evaluate(row.handoff, context);
  if (!['finish', 'step'].includes(row.decide)) return head;
  // The compact row owns admission. Evaluate otherwise directly, without forging chooser confidence.
  const cell = tables.steps.find(step => step.gear === input.gear
    && step.event === evaluate(compactHandbackTable.cell, { ...context, selection: row }));
  const choice = { gear: input.gear, s: input.signal, p: input.policy, c, choice: true, phased: true, pinned: c.pin > 0, reason: null };
  for (const { key, value } of tables.context) choice[key] = evaluate(value, choice);
  const step = evaluate(tables.result, { ...choice, ...evaluate(cell.output, choice) });
  const out = { ...head, confirm: evaluate(row.confirm, context), step };
  if (row.decide === 'step') {
    out.action = { ...input.selectedStep };
    out.menuIndex = input.menuIndex;
  }
  return out;
}

// ARRIVEANSWER36: a sibling frozen table (compactHandbackTable is pinned by landed tests), same evaluator, consulted by
// the drive at every compact reply wherever Auto's compact hand-back is on. `arrival` is the drive's fact; `compact` is
// the compact reply input, evaluated first and unchanged. The row lifts three refusals of a verbatim ANSWER and no other
// row: destination ambiguous with no parsed destination, destination unmet, unknown shape. It returns compact_answer's
// own completion transition under this row's name.
export const arrivalAnswerTable = freezeTable({
  "lifted": ["or", ["and", ["eq", ["get", "base"], "compact_destination_ambiguous"], ["eq", ["get", "destinationCount"], 0]], ["eq", ["get", "base"], "compact_destination_unmet"], ["eq", ["get", "base"], "compact_answer_needs_agent"]],
  "rows": [
    {"id": "compact_arrival_answer", "decide": "finish", "when": ["and", ["get", "lifted"], ["eq", ["get", "arrival"], true], ["eq", ["get", "verdict.kind"], "answer"], ["eq", ["get", "verdict.verbatim"], true], ["eq", ["get", "finishAllowed"], true], ["eq", ["get", "wantSingle"], true], ["eq", ["get", "answerIsTaskWords"], false], ["ne", ["get", "destinationPathMet"], false], ["lt", ["get", "destinationCount"], 2]], "confirm": "none"},
    {"id": "none", "decide": "none", "when": true},
  ],
});

export function gearArrivalAnswer(input) {
  const keys = ['arrival', 'compact'];
  if (!closed(input, keys) || !own(input, keys) || !boolean(input.arrival)) return error();
  // An invalid compact input stays the compact entry's own answer.
  const decision = gearCompactHandback(input.compact);
  const context = { ...(object(input.compact) ? input.compact : {}), arrival: input.arrival, base: decision.row };
  context.lifted = evaluate(arrivalAnswerTable.lifted, context);
  const row = select(arrivalAnswerTable.rows, context);
  const out = { arrival: input.arrival, row: row.id };
  if (evaluate(row.decide, context) !== 'finish') return { ...out, decision };
  // The refusal's head without its reason, then gearCompactHandback's finish branch as compact_answer evaluates it.
  const { reason, ...head } = decision;
  const { gear, policy: p, signal: s } = input.compact;
  const c = { clean: 0, unchangedWaits: 0, doubt: 0, pin: 0, ...(input.compact.counters ?? {}) };
  const cell = tables.steps.find(step => step.gear === gear
    && step.event === evaluate(compactHandbackTable.cell, { p, selection: { decide: 'finish' } }));
  const choice = { gear, s, p, c, choice: true, phased: true, pinned: c.pin > 0, reason: null };
  for (const { key, value } of tables.context) choice[key] = evaluate(value, choice);
  const step = evaluate(tables.result, { ...choice, ...evaluate(cell.output, choice) });
  return { ...out, decision: { ...head, row: row.id, decide: 'finish', confirm: evaluate(row.confirm, context), step } };
}

// SETTLEAUTO36: declared model class selects the same settle policy in every gear.
export const settleTable = freezeTable({
  "parameters": {"settleAuto": true, "strong": "off", "light": "off", "unknown": "off"},
  "rows": [
    {"id": "auto_disabled", "when": ["eq", ["get", "parameters.settleAuto"], false], "settle": "on", "reason": "auto_disabled"},
    {"id": "strong", "when": ["eq", ["get", "d.class"], "strong"], "settle": ["get", "parameters.strong"], "reason": "class_strong"},
    {"id": "light", "when": ["eq", ["get", "d.class"], "light"], "settle": ["get", "parameters.light"], "reason": "class_light"},
    {"id": "unknown", "when": true, "settle": ["get", "parameters.unknown"], "reason": "class_unknown"},
  ],
  "result": {"settle": ["get", "settle"], "row": ["get", "rowId"], "reason": ["get", "row.reason"]},
});

export function gearSettle(input) {
  if (!closed(input, ['class', 'mode']) || !['strong', 'light', 'unknown'].includes(input.class)
    || !GEARS.includes(input.mode)) return error();
  const context = { d: input, parameters: settleTable.parameters };
  context.row = select(settleTable.rows, context);
  context.rowId = context.row.id;
  context.settle = evaluate(context.row.settle, context);
  return evaluate(settleTable.result, context);
}

// NAVLOAD36: only the tagged navigation read consults this held-by-default cell.
export const settleSiteTable = freezeTable({
  "parameters": {"navigateFollows": true},
  "navigateRows": [
    {"id": "navigate_held", "when": ["ne", ["get", "parameters.navigateFollows"], true], "settle": "on", "navigateQuiet": null},
    {"id": "navigate_on", "when": ["eq", ["get", "d.settle"], "on"], "settle": "on", "navigateQuiet": null},
    {"id": "navigate_complete", "when": ["eq", ["get", "d.loadState"], "complete"], "settle": "off", "navigateQuiet": "off"},
    {"id": "navigate_unknown", "when": ["eq", ["get", "d.loadState"], "unknown"], "settle": "on", "navigateQuiet": null},
    {"id": "navigate_pending", "when": true, "settle": "off", "navigateQuiet": "off_bounded"},
  ],
  "result": {"settle": ["get", "row.settle"], "navigateQuiet": ["get", "row.navigateQuiet"]},
});

export function gearSettleSite(input) {
  if (!closed(input, ['site', 'settle', 'loadState']) || input.site !== 'navigate'
    || !['on', 'off'].includes(input.settle) || !['complete', 'pending', 'unknown'].includes(input.loadState)) return error();
  const context = { d: input, parameters: settleSiteTable.parameters };
  context.row = select(settleSiteTable.navigateRows, context);
  return evaluate(settleSiteTable.result, context);
}

// AGENTEFFORT36 BEGIN
// Declaration only: no engine policy consumes this sibling table. ON 7 Nov 2026 (coordinator): window U low vs default
// passed never-worse (23/40 = 23/40 done, 12 = 12 WD, paired 0.578), the gate the owner set ("Yes, declare + use").
export const agentEffortTable = freezeTable({
  "parameters": {"enabled": 1},
  "rows": [
    {"id": "short", "shape": "short", "effort": "low"},
    {"id": "medium", "shape": "medium", "effort": "low"},
    {"id": "long", "shape": "long", "effort": "default"},
    {"id": "unknown", "shape": "unknown", "effort": "default"},
  ],
});

export function gearAgentEffort(input) {
  if (!closed(input, ['shape']) || !Object.hasOwn(input, 'shape')) return error();
  const row = agentEffortTable.rows.find(row => row.shape === input.shape);
  return row ? { effort: row.effort, row: row.id } : error();
}

// Output projections only. An absent shape means no task context; explicit unknown is a task of unknown shape.
export function agentEffortFacts() {
  if (agentEffortTable.parameters.enabled !== 1) return {};
  return { agentEffort: { recommended: Object.fromEntries(agentEffortTable.rows.map(row => [row.shape, row.effort])), source: 'kit' } };
}

// Core's ruling (6 Nov 2026): providers' defaults differ (Grok's measured default reasons near medium-high), so "default" is never
// mapped onto a named level. Closed tokens: match | differs | unknown.
//   - the caller sent NO effort (declared null/undefined): "default" → match; a named recommendation → unknown;
//   - the caller sent one that validation dropped ({ dropped: true }) or one outside its own scale → unknown;
//   - a valid declared value: "default" → differs (an explicit value is not the provider's default); a named recommendation →
//     match only when the caller's value IS that name on its own scale, else differs.
export function agentEffortReceipt(shape, declared, { dropped = false } = {}) {
  if (agentEffortTable.parameters.enabled !== 1) return {};
  const recommendation = gearAgentEffort({ shape });
  if (recommendation.error) return {};
  const out = { recommendedAgentEffort: recommendation.effort };
  const isDefault = recommendation.effort === 'default';
  if (dropped === true) return { ...out, agentEffortMatch: 'unknown' };
  if (declared === null || declared === undefined) return { ...out, agentEffortMatch: isDefault ? 'match' : 'unknown' };
  // Use only an exact normalized envelope within its own scale; never record it.
  if (!closed(declared, ['host', 'scale', 'value']) || !own(declared, ['host', 'scale', 'value'])) return { ...out, agentEffortMatch: 'unknown' };
  const scale = EFFORT_VALUES[`${declared.host}:${declared.scale}`];
  if (!scale || !scale.includes(declared.value)) return { ...out, agentEffortMatch: 'unknown' };
  return { ...out, agentEffortMatch: !isDefault && declared.value === recommendation.effort ? 'match' : 'differs' };
}

export function agentEffortHelpLine() {
  return agentEffortTable.parameters.enabled === 1
    ? `agentEffort: recommended ${agentEffortTable.rows.map(row => `${row.shape}=${row.effort}`).join(' ')}; source=kit; caller harness applies effort.` : '';
}

// AGENTEFFORT36 END
// AGENTRAMP36 (agent-effort-v2): its thresholds, declared once, beside the effort table (whose rows stay as they are). Used
// by the agent loop in reasoning mode auto only. floorAfterCalls: once MORE than each of these many of the big model's OWN
// turns are completed (the 9th, the 17th), while no finish has been accepted, the reasoning floor rises one of the
// route's own levels, never back down; the raised level is first sent on the call after. The call limit is not in this
// table: it is the base's, always.
export const agentRampTable = freezeTable({
  "floorAfterCalls": [8, 16],
});
// CONVERGE36 (12 Nov 2026): THE ONE GATE. "Is this task complex?" is asked here and nowhere else. Three answers:
//   NEVER complex (known short, declared medium): the base, at any length and under every mode.
//   KNOWN complex (declared long or multi-step, the chooser's confident multi): reasoning at the long level from the first
//     call; the big model writes the plan; the plan's open pieces stay visible to it.
//   PROVEN complex (unknown shape under reasoning mode auto, nine of the big model's own turns with no accepted finish):
//     the reasoning floor only. The reader, the plan path and every message stay the base's.
// While the gate is closed a run sends and records what the base does.
//
// KNOWN before the first call is knownTaskShape(...): one fact, computed once by the drive (reasoning mode auto only) and
// handed to both the agent's reasoning router and the plan stage. First match wins:
//   1. the caller's declared complexity (short: never complex; medium: never complex; long or multi-step: complex);
//   2. the chooser's confident `single` (the hand-back's own task shape, or a Standard start's answer): never complex;
//   3. the chooser's confident `multi` (a Standard start's answer, or `taskShapeMulti: true` on an Adaptive hand-back).
// Nothing else is a known source: the task's own words never open the gate.
// PROVEN during the run is a fact the reasoning router holds, only for a task of unknown shape (nothing known): more than
// agentRampTable.floorAfterCalls[0] of the big model's own turns COMPLETED (its 9th) with no finish accepted. The count
// is the loop's count of the big model's own turns that happened and qualified: not gear 2's plan turn, not an engine
// turn, not a batch held by a busy page, not a refused call, and never the call being made. Nothing here counts calls, and the plan stage is never told: it asks the gate with `known`
// alone, once, when it is made.
// knownTaskShape -> {shape: 'short'} | {shape: 'medium'} | {shape: 'long', source: 'declared' | 'chooser'} | null
export function knownTaskShape({ complexity, handbackShape, handbackMulti, standardShape } = {}) {
  if (complexity !== undefined && complexity !== null) return complexity === 'short' ? { shape: 'short' } : complexity === 'long' ? { shape: 'long', source: 'declared' }
    : complexity === 'medium' ? { shape: 'medium' } : null;
  if (handbackShape === 'single' || standardShape === 'single') return { shape: 'short' };
  if (standardShape === 'multi' || handbackMulti === true) return { shape: 'long', source: 'chooser' };
  return null;
}
// The gate, and what opened it: 'declared' | 'chooser' (known: all of it) | 'proven' (the reasoning floor only), or null
// while it is closed.
const KNOWN_COMPLEX_SOURCES = Object.freeze(['declared', 'chooser']);
export const COMPLEX_SOURCES = Object.freeze([...KNOWN_COMPLEX_SOURCES, 'proven']);
export function complexSource({ known, proven } = {}) {
  if (known === undefined || known === null) return proven === true ? 'proven' : null;   // unknown shape: only the run can prove it
  return known.shape === 'long' && KNOWN_COMPLEX_SOURCES.includes(known.source) ? known.source : null;   // known long, or never
}
export const taskComplex = facts => complexSource(facts) !== null;
// WAYBACK0104 (0.10.4 speed, slice 2a): the way back with the engine's own agent. After a clean agent step the next step
// is offered to the first gear again (first contact); its hand-up returns to the agent's own conversation. Only on a task
// known to be complex (`shape`, knownTaskShape's: short, medium and unknown tasks keep today's run), only where a first
// gear routes (agent and chooser present, mode not pinned), and not again on a page where the first gear already handed
// up without a step (`held`). `step`: the agent's last step, clean (every command answered ok, one act at least, no
// finish), unclean, or none. A sibling frozen table (`tables` stays byte-frozen), same evaluator.
export const wayBackTable = freezeTable({
  "rows": [
    {"id": "no_first_gear", "when": ["or", ["not", ["get", "p.agentPresent"]], ["not", ["get", "p.chooserPresent"]], ["get", "p.pinned"]], "offer": false},
    {"id": "not_known_complex", "when": ["ne", ["get", "shape"], "long"], "offer": false},
    {"id": "step_not_clean", "when": ["ne", ["get", "step"], "clean"], "offer": false},
    {"id": "page_held", "when": ["get", "held"], "offer": false},
    {"id": "first_contact", "when": true, "offer": true},
  ],
});
export function gearWayBack(input) {
  const keys = ['policy', 'shape', 'step', 'held'];
  if (!closed(input, keys) || !own(input, keys) || !validPolicy(input.policy) || !['short', 'medium', 'long', null].includes(input.shape)
    || !['clean', 'unclean', 'none'].includes(input.step) || !boolean(input.held)) return error();
  const row = select(wayBackTable.rows, { p: input.policy, shape: input.shape, step: input.step, held: input.held });
  return { offer: row.offer, row: row.id };
}
// HANDUP0104 (R3, 15 Nov 2026): why gear 1 handed up, as one of six closed reasons, from facts the drive already holds at the
// end of its step (no model question). A sibling frozen table (`tables` and `compactHandbackTable` are pinned by landed
// tests), same evaluator. Commit A records the reason only; nothing here decides which gear takes the step.
// reason null: not a hand-up (a completed DONE, or a stop: the page, the session or the route ended the drive).
// CONDITIONUP (0.10.4, 17 Nov 2026): a seventh reason, `task_condition`. The page a lower gear is about to choose a step
// on offers, as a filter it does not show as applied, a FIRM range the task's sentence asks for (the owner's rows,
// taskConditionPending). The gear asks its chooser for no step there: the drive ends `refused` at its own site
// `task_condition` (row condition_pending) and the step goes to the agent, never to gear 2 (handUpRouteTable row
// condition_agent names gear 3; the drive ends that step at its top, before any choice, so gear 2's stage, which needs the
// step's own choice, is never entered). The engine applies nothing itself.
export const HAND_UP_REASONS = Object.freeze(['not_ok', 'choose', 'compare_count', 'unknown_shape', 'loop', 'unsure', 'task_condition']);
const HAND_UP_HANDOFFS = ['low_confidence', 'refused', 'blocked', 'chooser_invalid', 'chooser_error', 'no_value', 'repeat',
  'repeat_click_same_address', 'listed_short', 'max_steps', 'no_page', 'look_unavailable', 'navigate_failed', 'error',
  'document_changed', 'owner_revoked', 'done', 'done_shown'];
const HAND_UP_CAUSES = ['none', 'no_answer', 'answer_on_page', 'field_form', 'task_condition'];
const HAND_UP_FLAGS = ['replied', 'replyOk', 'candidates', 'picked', 'taskIgnored', 'finishSent', 'typedVeto', 'targetLink', 'ranking'];
const handoffIs = (...tokens) => ['or', ...tokens.map(t => ['eq', ['get', 'f.handoff'], t])];
const answerStep = ['or', ['eq', ['get', 'f.op'], 'DONE'], ['eq', ['get', 'f.cause'], 'no_answer'], ['eq', ['get', 'f.cause'], 'answer_on_page']];
export const handUpTable = freezeTable({
  "rows": [
    {"id": "completed", "when": handoffIs('done', 'done_shown'), "reason": null},
    {"id": "stop", "when": handoffIs('owner_revoked', 'document_changed', 'look_unavailable', 'no_page', 'navigate_failed', 'max_steps', 'error', 'chooser_error'), "reason": null},
    {"id": "task_ignored", "when": ["and", handoffIs('refused'), ["get", "f.taskIgnored"]], "reason": null},
    {"id": "condition_pending", "when": ["and", handoffIs('refused'), ["eq", ["get", "f.cause"], "task_condition"]], "reason": "task_condition"},
    {"id": "click_cap", "when": handoffIs('repeat_click_same_address'), "reason": "loop"},
    {"id": "loop", "when": handoffIs('repeat'), "reason": "loop"},
    {"id": "listed_short", "when": handoffIs('listed_short'), "reason": "compare_count"},
    {"id": "blocked", "when": handoffIs('blocked'), "reason": "unknown_shape"},
    {"id": "invalid_choice", "when": ["and", handoffIs('chooser_invalid'), ["eq", ["get", "f.op"], "INVALID"]], "reason": "unknown_shape"},
    {"id": "no_command", "when": handoffIs('chooser_invalid'), "reason": "unknown_shape"},
    {"id": "field_form", "when": ["and", handoffIs('no_value'), ["eq", ["get", "f.cause"], "field_form"]], "reason": "unknown_shape"},
    {"id": "no_words", "when": handoffIs('no_value'), "reason": "unsure"},
    {"id": "typed_veto", "when": ["and", handoffIs('refused'), ["get", "f.typedVeto"]], "reason": "not_ok"},
    {"id": "finish_refused", "when": ["and", handoffIs('refused'), ["get", "f.finishSent"]], "reason": "not_ok"},
    {"id": "ambiguous_link", "when": ["and", handoffIs('refused'), ["get", "f.candidates"], ["not", ["get", "f.picked"]], ["get", "f.targetLink"]], "reason": "choose"},
    {"id": "ambiguous_control", "when": ["and", handoffIs('refused'), ["get", "f.candidates"], ["not", ["get", "f.picked"]]], "reason": "not_ok"},
    {"id": "act_refused", "when": ["and", handoffIs('refused'), ["get", "f.replied"], ["not", ["get", "f.replyOk"]]], "reason": "not_ok"},
    {"id": "refused_other", "when": handoffIs('refused'), "reason": "unsure"},
    {"id": "answer_compare", "when": ["and", handoffIs('low_confidence'), answerStep, ["or", ["get", "f.ranking"], ["eq", ["get", "f.want"], "several"]]], "reason": "compare_count"},
    {"id": "answer_choose", "when": ["and", handoffIs('low_confidence'), answerStep], "reason": "choose"},
    {"id": "doubt", "when": handoffIs('low_confidence'), "reason": "unsure"},
  ],
});

// gearHandUp(facts) -> {reason, row}. Every key is required and closed: handoff (the drive's end token), op (the chooser's op
// of the step, or null), the nine booleans, cause (none | no_answer | answer_on_page | field_form | task_condition: the drive's own site),
// want (single | several).
export function gearHandUp(input) {
  const keys = ['handoff', 'op', 'cause', 'want', ...HAND_UP_FLAGS];
  if (!closed(input, keys) || !own(input, keys) || !HAND_UP_HANDOFFS.includes(input.handoff)
    || !(input.op === null || OPS.includes(input.op)) || !HAND_UP_CAUSES.includes(input.cause)
    || !['single', 'several'].includes(input.want) || !HAND_UP_FLAGS.every(key => boolean(input[key]))) return error();
  const row = select(handUpTable.rows, { f: input });
  return { reason: row.reason, row: row.id };
}

// R11 (0.10.4, "two lower gears agree", owner yes 15 Nov 23:40Z): a gear-1 DONE just under the done bar is accepted without
// the full agent when the task is not complex, gear 2 asked WITHOUT gear 1's answer gives the same answer, and the ordinary
// finish (with the owner's final finish) turns nothing back. A sibling frozen table (`tables`, `compactHandbackTable` and
// `arrivalAnswerTable` are pinned by landed tests), same evaluator, three phases; first matching row wins. `margin` is the
// one constant: 0.85 <= confidence < 0.9 at the default bar (an `add`, like AUTOCONFIRM35's pickMargin, so 0.85 is in).
// decide: none (not R11's case: no record) | ask (gear 2 is asked without the candidate) | finish (send gear 1's answer
// through the ordinary finish) | pass (R11 declines: the hand-up runs exactly as without it) | complete (accepted).
// The comparison of the two answers is the drive's (src/pure/agree-answer.mjs); this table reads only its boolean.
const AGREE_PHASES = ['probe', 'reply', 'finish'];
const agreeWindow = ['and', ['eq', ['get', 's.op'], 'DONE'], ['lt', ['get', 's.confidence'], ['get', 'p.doneBar']],
  ['ge', ['add', ['get', 's.confidence'], ['get', 'parameters.margin']], ['get', 'p.doneBar']]];
const agreeThin = ['or', ['lt', ['get', 's.answerPick'], ['add', ['get', 'p.actionBar'], ['get', 'parameters.pickMargin']]],
  ['eq', ['get', 's.pickedLineIncomplete'], true]];
export const agreeTable = freezeTable({
  "parameters": {"margin": 0.05, "pickMargin": 0.05},
  "probe": [
    {"id": "outside", "when": ["not", agreeWindow], "decide": "none"},
    {"id": "fixed_mode", "when": ["or", ["get", "p.pinned"], ["not", ["get", "p.agentPresent"]]], "decide": "none"},
    {"id": "turned_back", "when": ["get", "f.turnedBack"], "decide": "pass"},
    {"id": "declared_long", "when": ["get", "f.long"], "decide": "pass"},
    {"id": "read_multi", "when": ["eq", ["get", "f.shape"], "multi"], "decide": "pass"},
    {"id": "shape_unanswered", "when": ["eq", ["get", "f.shape"], "none"], "decide": "pass"},
    {"id": "medium_unread", "when": ["and", ["get", "f.medium"], ["ne", ["get", "f.shape"], "single"]], "decide": "pass"},
    {"id": "done_to_agent_declared", "when": ["get", "f.doneToAgentDeclared"], "decide": "pass"},
    {"id": "policy_done_to_agent", "when": ["get", "p.doneToAgent"], "decide": "pass"},
    {"id": "shape_single", "when": ["eq", ["get", "f.taskShape"], "single"], "decide": "pass"},
    {"id": "same_model", "when": ["not", ["get", "f.separate"]], "decide": "pass"},
    {"id": "thin_pick", "when": agreeThin, "decide": "pass"},
    {"id": "no_answer", "when": ["eq", ["get", "f.answer"], "none"], "decide": "pass"},
    {"id": "list_answer", "when": ["or", ["eq", ["get", "f.answer"], "several"], ["not", ["get", "f.wantSingle"]]], "decide": "pass"},
    {"id": "no_gear2", "when": ["not", ["get", "f.gear2"]], "decide": "pass"},
    {"id": "piece_not", "when": ["eq", ["get", "f.pieces"], "not"], "decide": "pass"},
    {"id": "ask_gear2", "when": true, "decide": "ask"},
  ],
  "reply": [
    {"id": "not_asked", "when": ["ne", ["get", "probe"], "ask"], "decide": "pass"},
    {"id": "gear2_error", "when": ["or", ["get", "f.replyFailed"], ["eq", ["get", "f.verdict.kind"], "error"], ["eq", ["get", "f.verdict.kind"], "empty"]], "decide": "pass"},
    {"id": "gear2_no_answer", "when": ["not", ["and", ["eq", ["get", "f.verdict.kind"], "answer"], ["eq", ["get", "f.verdict.verbatim"], true]]], "decide": "pass"},
    {"id": "gear2_task_words", "when": ["get", "f.answerIsTaskWords"], "decide": "pass"},
    {"id": "compact_finishes", "when": ["eq", ["get", "f.compact"], "finishes"], "decide": "pass"},
    {"id": "compact_veto", "when": ["ne", ["get", "f.compact"], "needs_agent"], "decide": "pass"},
    {"id": "differ", "when": ["not", ["get", "f.same"]], "decide": "pass"},
    {"id": "agree", "when": true, "decide": "finish"},
  ],
  "finish": [
    {"id": "not_agreed", "when": ["ne", ["get", "reply"], "finish"], "decide": "pass"},
    {"id": "finish_turned_back", "when": ["not", ["get", "f.finishOk"]], "decide": "pass"},
    {"id": "accepted", "when": true, "decide": "complete"},
  ],
  // A declined run is `sent_up` only when the agent takes over: one the compact rows carry on with a gear-2 step is
  // `declined_step`, one they finish (an arrival answer) `declined_finish`.
  "end": ["if", ["eq", ["get", "decide"], "complete"], "accepted", ["if", ["eq", ["get", "decide"], "pass"],
    ["if", ["eq", ["get", "f.compact"], "step"], "declined_step", ["if", ["eq", ["get", "f.compact"], "finishes"], "declined_finish", "sent_up"]], null]],
});
const AGREE_PROBE = ['turnedBack', 'long', 'medium', 'shape', 'doneToAgentDeclared', 'taskShape', 'separate', 'answer', 'wantSingle', 'gear2', 'pieces'];
const AGREE_REPLY = ['verdict', 'replyFailed', 'answerIsTaskWords', 'compact', 'same'];
const agreeFacts = (f, phase) => {
  const keys = [...AGREE_PROBE, ...(phase !== 'probe' ? AGREE_REPLY : []), ...(phase === 'finish' ? ['finishOk'] : [])];
  return closed(f, keys) && own(f, keys) && ['turnedBack', 'long', 'medium', 'doneToAgentDeclared', 'separate', 'wantSingle', 'gear2'].every(key => boolean(f[key]))
    && ['single', 'unsure_single', 'multi', 'none'].includes(f.shape) && ['clear', 'not'].includes(f.pieces)
    && ['single', 'unknown'].includes(f.taskShape) && ['single', 'several', 'none'].includes(f.answer)
    && (phase === 'probe' || (closed(f.verdict, ['kind', 'verbatim']) && own(f.verdict, ['kind', 'verbatim'])
      && ['answer', 'step', 'not_here', 'invalid', 'empty', 'error'].includes(f.verdict.kind) && boolean(f.verdict.verbatim)
      && ['replyFailed', 'answerIsTaskWords', 'same'].every(key => boolean(f[key]))
      && ['needs_agent', 'finishes', 'step', 'other'].includes(f.compact)))
    && (phase !== 'finish' || boolean(f.finishOk));
};

// gearAgree({phase, gear, policy, signal, facts, counters?}) -> {row, decide, end, step?}. Each phase evaluates the rows of
// every earlier phase first, on the same facts: a reply is R11's only when its probe asked gear 2 (else `not_asked`), a
// finish only when its reply agreed (else `not_agreed`). `step` (the `agree` row only) is the done_complete transition the
// drive enacts for the finish, evaluated as gearArrivalAnswer evaluates compact_answer's.
export function gearAgree(input) {
  const keys = ['phase', 'gear', 'policy', 'signal', 'facts'];
  if (!closed(input, [...keys, 'counters']) || !own(input, keys) || !AGREE_PHASES.includes(input.phase) || !GEARS.includes(input.gear)
    || !validPolicy(input.policy) || !validSignal(input.signal) || !agreeFacts(input.facts, input.phase)
    || (input.counters !== undefined && !compactCounters(input.counters))
    || (!input.policy.agentPresent && input.gear !== 'ultrafast')) return error();
  const context = { p: input.policy, s: input.signal, f: input.facts, parameters: agreeTable.parameters };
  let row = select(agreeTable.probe, context);
  for (const phase of AGREE_PHASES.slice(1, AGREE_PHASES.indexOf(input.phase) + 1)) {
    context[phase === 'reply' ? 'probe' : 'reply'] = row.decide;
    row = select(agreeTable[phase], context);
  }
  const out = { row: row.id, decide: row.decide, end: evaluate(agreeTable.end, { decide: row.decide, f: input.facts }) };
  if (input.phase !== 'reply' || row.decide !== 'finish') return out;
  const { gear, policy: p, signal: s } = input;
  const c = { clean: 0, unchangedWaits: 0, doubt: 0, pin: 0, ...(input.counters ?? {}) };
  const cell = tables.steps.find(step => step.gear === gear && step.event === 'done_complete');
  const choice = { gear, s, p, c, choice: true, phased: true, pinned: c.pin > 0, reason: null };
  for (const { key, value } of tables.context) choice[key] = evaluate(value, choice);
  return { ...out, step: evaluate(tables.result, { ...choice, ...evaluate(cell.output, choice) }) };
}

// HANDUP0104 route (R3 commit B, on by default): the gear the router names for each hand-up, recorded as gears.handUp.chose.
// gear2 is the compact writer, gear3 the own agent (or the outside agent); null for a stop. No row skips gear 2 (main, 16 Nov,
// after review): short and medium tasks make the same model calls by the same gears as the released build, because gear 2
// reads the page and can quote an answer already there whatever step failed. The route by reason is decided on the per-reason
// record the drive now writes (gears.handUp.routes); no row skips gear 2 until that record shows, for a reason, that gear 2
// never finishes. `already_gear3` names rows the compact table never admitted (gear 3 on the base too: no change).
// REFUSEDUP0104 (main, 16 Nov): `refused_finish` is not a skip chosen by a reason's difficulty. It applies only after the
// engine itself turned a low gear's finish back: that correction is the agent's to read (the task's finish is turned back
// once, so the next finish stands whoever sends it), and it is the one route the drive applies.
// CONDITIONUP (17 Nov): `condition_agent` is not a skip chosen by a reason's difficulty either. No chooser was asked on that
// page, so there is no step for gear 2 to repair and no answer of gear 1's to quote: whether the task's condition is applied
// before the run goes on is for a model that reads the whole task. Gear 2 is never consulted there: the drive ends the
// step before any choice, and its compact stage is entered only on the step's own choice (no gate of its own is needed).
const HAND_UP_STEP_CLASSES = ['navigate', 'read', 'other', 'unknown'];
const rowIs = (...ids) => ['or', ...ids.map(id => ['eq', ['get', 'h.row'], id])];
export const handUpRouteTable = freezeTable({
  "rows": [
    {"id": "no_hand_up", "when": ["eq", ["get", "h.reason"], null], "gear": null},
    {"id": "refused_finish", "when": rowIs('finish_refused'), "gear": "gear3"},
    {"id": "condition_agent", "when": rowIs('condition_pending'), "gear": "gear3"},
    {"id": "already_gear3", "when": rowIs('click_cap', 'listed_short', 'blocked'), "gear": "gear3"},
    {"id": "ladder", "when": true, "gear": "gear2"},
  ],
});

export function gearHandUpRoute(input) {
  const keys = ['reason', 'row', 'stepClass'];
  const row = closed(input, keys) && own(input, keys) ? handUpTable.rows.find(r => r.id === input.row) : null;
  if (!row || row.reason !== input.reason || !HAND_UP_STEP_CLASSES.includes(input.stepClass)) return error();
  const route = select(handUpRouteTable.rows, { h: input });
  return { gear: route.gear, row: route.id };
}

// A single JSON dispatch entry keeps the golden vectors portable across implementations.
export function gearbox(input) {
  if (!closed(input, ['fn', 'input'])) return error();
  const entries = { gearPolicy, gearStart, gearSignal, gearObservations, gearStep, gearSummary, gearDoneConfirm, gearRouteMerge, gearCompactHandback, gearCompactConfirm, gearSettle, gearSettleSite };
// AGENTEFFORT36 BEGIN
  entries.gearAgentEffort = gearAgentEffort;
// AGENTEFFORT36 END
  entries.gearArrivalAnswer = gearArrivalAnswer;
  entries.gearHandUp = gearHandUp;
  entries.gearAgree = gearAgree;
  entries.gearHandUpRoute = gearHandUpRoute;
  return Object.hasOwn(entries, input.fn) ? entries[input.fn](input.input) : error();
}
