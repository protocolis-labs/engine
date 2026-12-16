// Classes are policy seeds, never measured capability claims. Round 1 supplies
// the named seeds; expanded families and local-size thresholds remain uncalibrated.
const source = 'APC policy assumption, uncalibrated, 2026-10-06; family coverage requested by round-2 brief';
const seeded = 'Owner seed: Project Support/spit-polish-2026-10-02/lanes/briefs/build-capability-v2.md:14; policy, not a benchmark claim';
export const MODEL_CAPABILITIES = Object.freeze([
  { pattern: /^grok-4(?:[.-]\d+)*(?:-(?:fast|reasoning|non-reasoning|latest))*$/u, family: 'grok', class: 'strong', source: seeded },
  { pattern: /^claude-(?:opus|sonnet)-[45](?:[.-]\d+)*(?:-\d{8})?$/u, family: 'claude', class: 'strong', source: seeded },
  { pattern: /^claude-fable(?:[.-][a-z0-9]+)*$/u, family: 'claude', class: 'strong', source: `${source}; round-8 Fable seed` },
  { pattern: /^claude-haiku-[345](?:[.-]\d+)*(?:-\d{8})?$/u, family: 'claude', class: 'light', source },
  { pattern: /^gpt-5(?:\.\d+)*(?:-(?:mini|nano))$/u, family: 'gpt', class: 'light', source },
  { pattern: /^gpt-5(?:\.\d+)*(?:-(?:astra|sol|codex|pro))?$/u, family: 'gpt', class: 'strong', source: seeded },
  { pattern: /^gpt-6(?:\.\d+)*-(?:astra|sol)$/u, family: 'gpt', class: 'strong', source: seeded },
  // LEANCLASS32 (2 Nov 2026), FC-0254: Luna is a light seed (it was "unknown"). Policy, not a benchmark claim. With lean
  // forced on, Luna won 3 of 4 simple and 2 of 4 multi-page tools-mode rounds and 3 of 4 David-and-Goliath rounds, every
  // answer correct, while the engine classed it unknown. Owner rule, 1 Nov 2026: a lever is kept wherever it is proven,
  // applied by conditions the product itself evaluates (model class, declared model, page weight). No lever cell and no
  // reply bar differs between light and unknown, so this row moves only the class a declared Luna reports. A class-keyed
  // lean default is not built: it needs the owner's decision on R-D (integrity code never reads capability inputs;
  // settleAfterAction is an owner integrity function) — see the LEANCLASS32 commit message.
  { pattern: /^gpt-6(?:\.\d+)*-luna(?:[.-][a-z0-9]+)*$/u, family: 'gpt', class: 'light', source: `${source}; LEANCLASS32 policy seed, FC-0254 and the owner rule of 1 Nov 2026` },
  { pattern: /^zai-coding-plan\/glm-5\.3$/u, family: 'glm', class: 'standard', source: `${seeded}; served alias: Research/head-to-head-2026-09-25/harness/opencode_agent.py:34,88` },
  { pattern: /^glm-5(?:\.\d+)*-flash$/u, family: 'glm', class: 'light', source: seeded },
  { pattern: /^glm-5(?:\.\d+)*$/u, family: 'glm', class: 'standard', source: seeded },
  { pattern: /^glm-[45](?:\.\d+)*(?:-(?:flash|air|airx))$/u, family: 'glm', class: 'light', source },
  { pattern: /^glm-[45](?:\.\d+)*$/u, family: 'glm', class: 'standard', source },
  { pattern: /^gemini-2(?:\.\d+)*-pro(?:-(?:\d+|preview))?$/u, family: 'gemini', class: 'strong', source: seeded },
  { pattern: /^gemini-2(?:\.\d+)*-flash(?:-(?:lite|\d+|preview))?$/u, family: 'gemini', class: 'light', source: seeded },
  { pattern: /^gemini-[23](?:\.\d+)*-pro(?:-(?:\d+|preview))?$/u, family: 'gemini', class: 'strong', source },
  { pattern: /^gemini-[23](?:\.\d+)*-flash(?:-(?:lite|\d+|preview))?$/u, family: 'gemini', class: 'light', source },
  { pattern: /^deepseek-(?:chat|v3)(?:[.-]\d+)*$/u, family: 'deepseek', class: 'standard', source },
  { pattern: /^mistral-(?:large|medium)(?:-latest)?$/u, family: 'mistral', class: 'standard', source },
  { pattern: /^mistral-small(?:-latest)?$/u, family: 'mistral', class: 'light', source },
  // Local serving aliases identify a family, never the serving host or a model
  // architecture not named by the id. Tags without explicit size stay unknown.
  { pattern: /^(?:(?:ollama|lmstudio|llama\.cpp)\/)?qwen[23](?:\.\d+)?(?::[A-Za-z0-9._-]+)?$/u, family: 'qwen', class: 'unknown', localSize: true, source },
  { pattern: /^(?:(?:ollama|lmstudio|llama\.cpp)\/)?llama[234](?:\.\d+)?(?::[A-Za-z0-9._-]+)?$/u, family: 'llama', class: 'unknown', localSize: true, source },
  { pattern: /^(?:(?:ollama|lmstudio|llama\.cpp)\/)?mistral(?::[A-Za-z0-9._-]+)?$/u, family: 'mistral', class: 'unknown', localSize: true, source },
  { pattern: /^(?:(?:ollama|lmstudio|llama\.cpp)\/)?deepseek-r1(?::[A-Za-z0-9._-]+)?$/u, family: 'deepseek', class: 'unknown', localSize: true, source },
  // Ollama name:tag, explicitly named local servers, LM Studio GGUF repository
  // ids and llama.cpp filenames. A serving form without a size still abstains.
  { pattern: /^(?:(?:ollama|lmstudio|lm-studio|llama\.cpp)\/[A-Za-z0-9._:/-]+|[A-Za-z0-9._/-]+:[A-Za-z0-9._-]+|(?:[A-Za-z0-9._-]+\/)*[A-Za-z0-9._-]+(?:\.gguf|-gguf))$/iu, family: 'local', class: 'unknown', localSize: true, source },
].map(Object.freeze));

// Explicit implementation policy, NOT an empirical finding of R1/R5/E-1A (which
// did not calibrate parameter-count thresholds). Keep these conservative seeds
// overridable by demonstrated struggle. Parameters alone do not measure ability;
// quantization suffixes do not identify parameter counts. Unknown serving forms,
// missing sizes and conflicting size tags abstain. Source: owner round-2 local-size-rule requirement;
// thresholds chosen by APC v2 policy, 2026-10-06: <=8B light, (8,70)B standard,
// >=70B strong. No vendor/model-quality claim is attached to these cutoffs.
export const LOCAL_SIZE_CLASSES = Object.freeze([
  Object.freeze({ maxBillions: 8, class: 'light', source: 'APC v2 local-size policy assumption, 2026-10-06; uncalibrated <=8B cutoff' }),
  Object.freeze({ minBillionsExclusive: 8, maxBillionsExclusive: 70, class: 'standard', source: 'APC v2 local-size policy assumption, 2026-10-06; uncalibrated (8,70)B interval' }),
  Object.freeze({ minBillions: 70, class: 'strong', source: 'APC v2 local-size policy assumption, 2026-10-06; uncalibrated >=70B cutoff' }),
]);

// One normalization boundary for anchors, collision comparisons and audit rows.
// Serving tags for local models retain their size information; cloud routing
// prefixes and context-window suffixes do not identify a different model.
export function canonicalModelId(value) {
  if (typeof value !== 'string' || !value.trim() || value.length > 256 || /[\x00-\x1f\x7f]/u.test(value)) return null;
  let model = value.trim().toLowerCase().replace(/(?:\s*\[[^\]\r\n]*\])+$/u, '');
  model = model.replace(/^(?:[a-z0-9._-]+\/)+(?=(?:gpt-|claude-|grok-|glm-|gemini-|deepseek-(?:chat|v3)|mistral-(?:large|medium|small)))/u, '');
  model = model.replace(/^(?:(?:us|eu|apac|global)\.)?anthropic\./u, '');
  model = model.replace(/@(\d{8})$/u, '-$1').replace(/-v\d+:\d+$/u, '');
  // The model table accepts both Anthropic numeric spellings. Canonicalize
  // them to its hyphen form while preserving a dated model's identity.
  model = model.replace(/^(claude-(?:opus|sonnet|haiku)-\d+)\.(\d+)(?=-|$)/u, '$1-$2');
  return model || null;
}

// Receipts have a closed vocabulary: exact engine model ids or a named table
// family. Never copy a provider's arbitrary model id or local serving tag.
// The engine's own compact-writer defaults (DECISIONS §12): defined ONCE here, beside the closed receipt vocabulary, so a receipt
// can say which default writer served a compact call. GEARS36 imports these at its merge of 1b instead of defining its own.
export const DEFAULT_COMPACT_MODEL = 'deepseek/deepseek-v4.1-flash-1017';
export const XAI_COMPACT_MODEL = 'grok-4.20-0309-non-reasoning';
const RECEIPT_MODELS = new Set(['claude-opus-5-5', 'glm-5.3', 'glm-5.3-flash', 'gpt-6.1-sol', 'grok-4.6', 'jev-latest',
  canonicalModelId(DEFAULT_COMPACT_MODEL), canonicalModelId(XAI_COMPACT_MODEL)]);
const RECEIPT_FAMILIES = new Set(['grok', 'claude', 'gpt', 'glm', 'gemini', 'deepseek', 'mistral', 'qwen', 'llama']);
export function recordedModel(value) {
  const model = canonicalModelId(value);
  if (!model) return 'configured';
  if (RECEIPT_MODELS.has(model) || RECEIPT_FAMILIES.has(model)) return model;
  const family = MODEL_CAPABILITIES.find(row => row.pattern.test(model))?.family;
  return RECEIPT_FAMILIES.has(family) ? family : 'configured';
}

// GEAR 3 (Sol r3 P1): ONE normalisation for a declared driving-model value, shared by the capability envelope (what the drive declares
// and selects with) and the fast provider's status facts (what the settings page shows), so the two never name different models for
// the same input. null when nothing is declared, undefined when declared but unusable, else the trimmed text.
export function declaredModelValue(value) {
  if (value === undefined || value === null) return null;
  if (typeof value !== 'string' || !value.trim() || value.length > 256 || /[\x00-\x1f\x7f]/u.test(value)) return undefined;
  return value.trim();
}

// Task facts share the capability declaration; no inference from task text.
export function normalizeComplexity(value) {
  return value === 'multi-step' ? 'long' : ['short', 'medium', 'long'].includes(value) ? value : null;
}
export function normalizeDriveMode(value) {
  return ['standard', 'fast', 'ultrafast', 'auto'].includes(value) ? value : null;
}

export function declaredCapability(value) {
  const model = canonicalModelId(value);
  if (!model) return null;
  const row = MODEL_CAPABILITIES.find(candidate => candidate.pattern.test(model));
  let strength = row?.class ?? 'unknown';
  if (row?.localSize) {
    const sizedId = model.split('/').at(-1);
    const sizes = [...sizedId.matchAll(/(?:^|[:/_-])(\d+(?:\.\d+)?)b(?=[._:-]|$)/giu)].map(match => Number(match[1]));
    const distinct = [...new Set(sizes)];
    const billions = distinct.length === 1 ? distinct[0] : 0;
    if (billions > 0) strength = LOCAL_SIZE_CLASSES.find(rule =>
      (rule.maxBillions === undefined || billions <= rule.maxBillions)
      && (rule.minBillionsExclusive === undefined || billions > rule.minBillionsExclusive)
      && (rule.maxBillionsExclusive === undefined || billions < rule.maxBillionsExclusive)
      && (rule.minBillions === undefined || billions >= rule.minBillions)).class;
  }
  const localFamily = row?.family === 'local' ? /(?:^|[/:_-])(qwen|llama|mistral|deepseek)/iu.exec(model)?.[1]?.toLowerCase() : null;
  return Object.freeze({ model, family: localFamily ?? row?.family ?? 'unknown', class: strength });
}
