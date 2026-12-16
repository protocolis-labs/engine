import { canonicalModelId, declaredCapability, MODEL_CAPABILITIES, LOCAL_SIZE_CLASSES } from './apc-capability-profile.mjs';

// E2 policy identity only. These are uncalibrated policy seeds from
// MODEL-TAXONOMY-2026-11-09.md section 2, not measured intelligence or wire
// capability. Never substitute this canonical id for the provider's model id.
// Legacy profile/receipt APIs remain untouched. The family-policy consumer
// selects this catalogue only behind its explicit nonempty configuration.
export const FAMILY_POLICY_FAMILIES = Object.freeze([...new Set([
  ...MODEL_CAPABILITIES.map(row => row.family), 'kimi', 'minimax', 'mimo', 'cursor',
])]);

// A vendor prefix is only recognized with its matching model stem. In
// particular, a local serving name/tag is not an OpenRouter suffix declaration.
const CLOUD_STEMS = Object.freeze({
  openai: /^gpt-/u, anthropic: /^claude-/u, 'x-ai': /^grok-/u, 'z-ai': /^glm-/u,
  google: /^gemini-/u, deepseek: /^deepseek-/u, qwen: /^qwen[23]/u,
  moonshotai: /^kimi-/u, minimax: /^minimax-/u, 'meta-llama': /^llama-/u,
  xiaomi: /^mimo-/u, cursor: /^composer-/u,
  mistralai: /^(?:mistral|ministral|magistral|devstral|codestral)-/u,
});
const CLOUD_SUFFIX = /:(?:batch|nitro|floor|free|exacto|online|thinking|extended|beta)$/u;
const rows = Object.freeze([
  [/^deepseek-(?:flash|v4(?:\.\d+)*-flash(?:-vision-exp)?(?:-\d{4})?)$/u, 'deepseek', 'light'],
  [/^deepseek-(?:reasoner|v4(?:\.\d+)*-pro(?:-\d{4})?)$/u, 'deepseek', 'standard'],
  // Bare/local R1 keeps its legacy unknown class; no conflicting R1 seed.
  [/^qwen3(?:\.\d+)*-max(?:-prime|-preview)?(?:-\d{4}(?:-\d{2}-\d{2})?)?$/u, 'qwen', 'strong'],
  [/^qwen3(?:\.\d+)*-plus(?:-preview)?(?:-\d{4}(?:-\d{2}-\d{2})?)?$/u, 'qwen', 'standard'],
  [/^qwen3(?:\.\d+)*-(?:flash|coder-flash)(?:-preview)?(?:-\d{4}(?:-\d{2}-\d{2})?)?$/u, 'qwen', 'light'],
  [/^kimi-k\d(?:\.\d+)*-pro(?:-\d{4})?$/u, 'kimi', 'strong'],
  [/^kimi-k\d(?:\.\d+)*(?:-code(?:-highspeed)?|-thinking)?(?:-\d{4})?$/u, 'kimi', 'standard'],
  [/^minimax-m\d(?:\.\d+)*(?:-flash)?$/u, 'minimax', 'standard'],
  [/^llama-4-maverick$/u, 'llama', 'standard'],
  [/^llama-4-scout$/u, 'llama', 'light'],
  [/^mimo-v\d(?:\.\d+)*-pro(?:-ultraspeed)?$/u, 'mimo', 'standard'],
  [/^mimo-v\d(?:\.\d+)*-flash$/u, 'mimo', 'light'],
  [/^gpt-[56](?:\.\d+)*-terra(?:-pro)?$/u, 'gpt', 'standard'],
  [/^gpt-[56](?:\.\d+)*-luna(?:-pro)?$/u, 'gpt', 'light'],
  [/^gpt-6(?:\.\d+)*-(?:astra|sol)(?:-pro)?$/u, 'gpt', 'strong'],
  [/^glm-5(?:\.\d+)*-prime$/u, 'glm', 'strong'],
  [/^glm-5(?:\.\d+)*v?-(?:turbo|flashx)$/u, 'glm', 'standard'],
  [/^glm-5(?:\.\d+)*-flash-\d{6}$/u, 'glm', 'light'],
  [/^mistral-large-(?:4(?:-\d+)*|\d{4})$/u, 'mistral', 'strong'],
  [/^mistral-medium-(?:3-5|\d{4})$/u, 'mistral', 'standard'],
  [/^mistral-small-\d{4}$/u, 'mistral', 'light'],
  [/^(?:devstral|codestral)-\d{4}$/u, 'mistral', 'standard'],
  [/^magistral-medium-\d{4}$/u, 'mistral', 'standard'],
  [/^magistral-small-\d{4}$/u, 'mistral', 'light'],
  [/^composer-2\.5(?:-fast)?$/u, 'cursor', 'standard'],
  [/^gemini-4-argon$/u, 'gemini', 'strong'],
  // Closed rolling aliases retain the alias, not a guessed served revision.
  // Sonnet and Gemini Flash retain their existing strong/light class policy.
  [/^gpt-(?:astra|sol)-latest$/u, 'gpt', 'strong'],
  [/^gpt-terra-latest$/u, 'gpt', 'standard'],
  [/^gpt-(?:luna|mini)-latest$/u, 'gpt', 'light'],
  [/^claude-(?:opus|sonnet|fable)-latest$/u, 'claude', 'strong'],
  [/^claude-haiku-latest$/u, 'claude', 'light'],
  [/^grok-latest$/u, 'grok', 'strong'],
  [/^glm-latest$/u, 'glm', 'standard'],
  [/^glm-flash-latest$/u, 'glm', 'light'],
  [/^deepseek-pro-latest$/u, 'deepseek', 'standard'],
  [/^deepseek-(?:flash|v4-flash)-latest$/u, 'deepseek', 'light'],
  [/^gemini-pro-latest$/u, 'gemini', 'strong'],
  [/^gemini-flash-latest$/u, 'gemini', 'light'],
  [/^kimi-latest$/u, 'kimi', 'standard'],
].map(Object.freeze));

function sizeClass(billions) {
  if (!Number.isFinite(billions) || billions <= 0) return null;
  return LOCAL_SIZE_CLASSES.find(rule =>
    (rule.maxBillions === undefined || billions <= rule.maxBillions)
    && (rule.minBillionsExclusive === undefined || billions > rule.minBillionsExclusive)
    && (rule.maxBillionsExclusive === undefined || billions < rule.maxBillionsExclusive)
    && (rule.minBillions === undefined || billions >= rule.minBillions))?.class ?? null;
}
function sizedRow(model) {
  const qwen = /^qwen3(?:\.\d+)*-(\d+(?:\.\d+)?)([bt])(?:-a(\d+(?:\.\d+)?)b)?$/u.exec(model);
  if (qwen) {
    const total = Number(qwen[1]) * (qwen[2] === 't' ? 1000 : 1);
    // Total parameters determine the existing size seed, never the active MoE
    // count. An impossible/zero active count does not acquire a new class.
    if (qwen[3] !== undefined && (!(Number(qwen[3]) > 0) || Number(qwen[3]) > total)) return null;
    const strength = sizeClass(total);
    return strength ? ['qwen', strength] : null;
  }
  const llama = /^llama-3(?:\.\d+)*-(\d+)b-instruct$/u.exec(model);
  const ministral = /^ministral-(\d+)b-\d{4}$/u.exec(model);
  const match = llama ?? ministral;
  const strength = match ? sizeClass(Number(match[1])) : null;
  return strength ? [llama ? 'llama' : 'mistral', strength] : null;
}

export function expandedAgentCapability(value) {
  const legacy = declaredCapability(value);
  if (!legacy) return null;
  // Every recognized legacy model/class, including local/R1 unknown-class
  // declarations, remains authoritative. Only generic local misclassification
  // of an explicitly qualified cloud routing variant may be corrected below.
  const genericLocal = MODEL_CAPABILITIES.find(row => row.pattern.test(legacy.model))?.family === 'local';
  if (legacy.family !== 'unknown' && legacy.family !== 'local' && !genericLocal) return legacy;
  const raw = value.trim().toLowerCase().replace(/(?:\s*\[[^\]\r\n]*\])+$/u, '');
  const cloud = /^~?([a-z0-9-]+)\/([^/]+)$/u.exec(raw);
  const vendor = cloud?.[1], body = cloud?.[2];
  const explicitCloud = vendor && Object.hasOwn(CLOUD_STEMS, vendor) && CLOUD_STEMS[vendor].test(body);
  let model;
  if (explicitCloud) {
    const stripped = body.replace(CLOUD_SUFFIX, '');
    if (stripped.includes(':') || genericLocal && stripped === body) return legacy;
    model = canonicalModelId(stripped);
  } else {
    // A missing/mismatched vendor, local path/tag or unrecognized rolling alias
    // cannot become a new cloud family. Preserve exactly the legacy result.
    if (legacy.family === 'local' || genericLocal || /[/:~]/u.test(raw)) return legacy;
    model = legacy.model;
  }
  if (!model) return legacy;
  const known = declaredCapability(model);
  if (known?.family !== 'unknown' && known?.family !== 'local') return known;
  const row = rows.find(([pattern]) => pattern.test(model));
  const selected = row ? [row[1], row[2]] : sizedRow(model);
  return selected ? Object.freeze({ model, family: selected[0], class: selected[1] }) : legacy;
}
