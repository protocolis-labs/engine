// R0A r1 closed identifiers only; refresh with the spec delta in integration.
// D-320/D-322: admission descriptors only. The prospective PROOF-SPEC delta
// supplies S:false stubs; no entry here enables a proof rule or a family.
export const TASK_DONE_ADMISSION_ONLY = Object.freeze(Object.fromEntries([
  ['SEARCH_REQUIREMENT','searchRequirements'],
  ['PUBLIC_LISTING','publicListings'],
  ['CALENDAR_CONSTRAINT','calendarConstraints'],
  ['ENTITY_PREDICATE','entityPredicates'],
  ['ATTRIBUTE_QUALIFIER','attributeQualifiers'],
  ['SOURCE_PAGE','sourcePages'],
  ['SOURCE_AUTHORITY','sourceAuthorities'],
  ['SELECTION_SEMANTICS','selectionSemantics'],
  ['UPTO','selection'],
  ['EVENT_ORDER','order'],
].map(([kind,field])=>[kind,Object.freeze({field,proof:'none (r1)'})])));
export const TASK_DONE_NEED_IDS = new Set(["N-CONTRACT", "N-CONTRADICTION", "N-FILTER", "N-RANGE", "N-DATEFIELD", "N-COUNTFIELD", "N-LOCATION", "N-SORT", "N-PICK", "N-FIRST", "N-ATLEAST", "N-ANY", "N-ALL", "N-ATTR", "N-WINDOW", "N-QUERY", "N-SECTION", "N-TYPE", "N-ENTITY", "N-ORIGIN", "N-PHONE", "N-L1", "N-L2", "N-L3", "N-L4", "N-L5", "N-CLOSURE", "N-CURRENT", "N-BUDGET", "N-PREGATE", "N-ANCHOR", "N-FAMILY", "N-BINDING-CONFLICT", "N-OPEN", "N-EXCEPTION", "N-HOST", "N-VERIFY", "N-FIX-CONTROL", "N-FIX-FIELD", "N-FIX-QUERY", "N-FIX-WINDOW", "N-FIX-POSITION", "N-FIX-CELL", "N-DROP-VALUE", "N-STEP-GO", "N-STEP-TYPE", "N-STEP-FRAME", "N-STEP-SPLIT", "N-STEP-TEXT", "N-STEP-PREINPUT", "N-STEP-FRESH", "N-FRESHNESS", "N-ANSWER", "N-PRESENTATION"]);
export const TASK_DONE_CLAUSE_IDS = new Set(["C-CONTRACT", "O-FILTER", "O-RANGE", "O-DATEFIELD", "O-COUNTFIELD", "O-LOCATION", "O-SORT", "O-PICK", "O-FIRST", "O-ATLEAST", "O-ANY", "O-ALL", "O-ATTR", "O-WINDOW", "O-QUERY", "O-SECTION", "O-TYPE", "O-ENTITY", "O-ORIGIN", "O-PHONE", "F-INPUT", "F-FACTS", "F-KEYS", "F-ELIGIBLE", "F-RESPONSE-A", "F-RESPONSE-B", "F-RESPONSE-C", "F-RESPONSE-D", "F-RESPONSE", "F-DOC", "F-MEMBERS", "L1", "L2", "L3", "L4", "L5", "CLOSED", "C-SUBMISSION", "C-SHADOW", "ROW", "PRESENTATION", "CURRENT", "REVISION", "PRE-GATE", "BUDGET", "TERMINAL", "BINDING", "ANCHOR", "ST-CATALOGUE", "ST-RATION", "ST-REPEAT", "ST-RENDER", "ST-VERIFY", "ST-MODE", "REGISTRY", "C-TOKENS", "C-OPEN", "HELPERS", "WIRE", "PREREG", "MEASUREMENT", "COVERAGE", "CARD", "ST-FIXTURE-CATALOGUE"]);
for(const kind of Object.keys(TASK_DONE_ADMISSION_ONLY)) {
  TASK_DONE_NEED_IDS.add(`N-${kind}`);
  TASK_DONE_CLAUSE_IDS.add(`O-${kind}`);
}
