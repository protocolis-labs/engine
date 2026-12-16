// In-memory Chat Completions tool-loop passback only. Never put these fields in
// receipts/logs, truncate a signed block, or copy Responses-only encrypted fields.
// https://openrouter.ai/docs/guides/best-practices/reasoning-tokens
export const MAX_REASONING_PASSBACK_BYTES = 2 * 1024 * 1024;
const invalid = Symbol('invalid_json');
const overflow = () => Object.assign(new Error('agent_reasoning_overflow'), { code: 'agent_reasoning_overflow' });

function ownValue(object, key) {
  try {
    const descriptor = Object.getOwnPropertyDescriptor(object, key);
    return descriptor && Object.hasOwn(descriptor, 'value') ? descriptor.value : undefined;
  } catch { return undefined; }
}

// Validate before serializing: no getters/toJSON execute, no non-JSON values turn
// into null/disappear, and neither provider nor caller retains a nested reference.
function jsonArrayCopy(value) {
  const ancestors = new Set();
  const frame = source => {
    if (ancestors.has(source)) throw invalid;
    const array = Array.isArray(source);
    if (!array && ![Object.prototype, null].includes(Object.getPrototypeOf(source))) throw invalid;
    const descriptors = Object.getOwnPropertyDescriptors(source);
    const keys = Reflect.ownKeys(descriptors).filter(key => !(array && key === 'length'));
    if (keys.some(key => typeof key !== 'string' || !descriptors[key].enumerable
      || !Object.hasOwn(descriptors[key], 'value'))) throw invalid;
    if (array && (keys.length !== descriptors.length.value || keys.some((key, index) => key !== String(index)))) throw invalid;
    ancestors.add(source);
    return { source, target: array ? [] : {}, descriptors, keys, index: 0 };
  };
  try {
    if (!Array.isArray(value)) return undefined;
    const root = frame(value), stack = [root];
    while (stack.length) {
      const current = stack.at(-1);
      if (current.index === current.keys.length) { ancestors.delete(current.source); stack.pop(); continue; }
      const key = current.keys[current.index++], item = current.descriptors[key].value;
      let copied = item;
      if (item !== null && typeof item === 'object') {
        const child = frame(item); copied = child.target; stack.push(child);
      } else if (item !== null && !['string', 'boolean'].includes(typeof item)
        && !(typeof item === 'number' && Number.isFinite(item))) throw invalid;
      Object.defineProperty(current.target, key, { value: copied, enumerable: true, writable: true, configurable: true });
    }
    return root.target;
  } catch { return undefined; }
}

// Closed-field projection: malformed optional fields abstain independently.
// Oversize is different: stop the tool turn explicitly, never lose required
// signed reasoning and then issue an incomplete continuation.
export function reasoningPassback(message) {
  if (!message || typeof message !== 'object') return {};
  const result = {};
  const content = ownValue(message, 'reasoning_content');
  if (typeof content === 'string') result.reasoning_content = content;
  const details = jsonArrayCopy(ownValue(message, 'reasoning_details'));
  if (details !== undefined) result.reasoning_details = details;
  let encoded;
  try { encoded = JSON.stringify(result); }
  catch { throw overflow(); }
  if (Buffer.byteLength(encoded, 'utf8') > MAX_REASONING_PASSBACK_BYTES) throw overflow();
  return result;
}
