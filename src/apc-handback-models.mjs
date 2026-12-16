// Public model names only. This path never reads a key or receives credentials.
const MODELS_URL = 'https://openrouter.ai/api/v1/models';
const CACHE_MS = 10 * 60_000;
let models = [], fetchedAt = null, pending = null;
export function cachedHandbackModels() { return models.map(model => ({ ...model })); }
export async function listHandbackModels({ fetchImpl = fetch, clock = Date.now } = {}) {
  if (fetchedAt !== null && clock() - fetchedAt < CACHE_MS) return { models: cachedHandbackModels() };
  if (pending) return pending;
  pending = (async () => {
    const controller = new AbortController();
    let timer;
    try {
      const timeout = new Promise((_, reject) => {
        timer = setTimeout(() => { controller.abort(); reject(new Error('timeout')); }, 8000);
      });
      const result = await Promise.race([(async () => {
        const response = await fetchImpl(MODELS_URL, { headers: { accept: 'application/json' }, redirect: 'error', signal: controller.signal });
        if (!response.ok) throw new Error('models unavailable');
        const data = await response.json();
        if (!Array.isArray(data?.data)) throw new Error('invalid models');
        return data.data;
      })(), timeout]);
      models = [...new Map(result.filter(model => typeof model?.id === 'string' && model.id.length > 0
        && !model.id.includes(':batch') && (model.architecture?.output_modalities === undefined
          || (Array.isArray(model.architecture.output_modalities) && model.architecture.output_modalities.includes('text'))))
        .map(model => [model.id, { id: model.id, name: typeof model.name === 'string' ? model.name : model.id }])).values()]
        .sort((a, b) => a.id < b.id ? -1 : a.id > b.id ? 1 : 0);
      fetchedAt = clock();
      return { models: cachedHandbackModels() };
    } catch {
      return { models: cachedHandbackModels(), note: 'list unavailable' };
    } finally { clearTimeout(timer); }
  })();
  try { return await pending; } finally { pending = null; }
}
