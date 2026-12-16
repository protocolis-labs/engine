// Bundled Model2Vec scorer. At most 32 labels; task/labels are clipped
// to 256/160 Unicode code points. No remote runtime or model service.
// Assets and inference stay local; scores are advisory, never action authority.
import { readFile } from 'node:fs/promises';
import { performance } from 'node:perf_hooks';
import { createHash } from 'node:crypto';
import { Tokenizer } from '../vendor/navrank36/runtime/tokenizers.mjs';

const root = new URL('../vendor/navrank36/', import.meta.url);
const meta = {
  model2vec: { model: 'minishlab/potion-base-2M', revision: '389b9f64be5aa4ae7a6bc6fe95ef20ce485ae5da', dir: 'potion' },
};
// The bundled sentence embedding by name and revision: a head trained on any other embedding is refused.
export const TASK_EMBEDDING = `${meta.model2vec.model}@${meta.model2vec.revision}`;
const hashes = {
  'potion/model.safetensors':'f95ffde02ad06f63ae38eb9d400038cd5ccaf8411ec3cb650c6025113f96cbb8',
  'potion/tokenizer.json':'e67e803f624fb4d67dea1c730d06e1067e1b14d830e2c2202569e3ef0f70bb50',
  'potion/tokenizer_config.json':'6725995e3ab3039857ff5bd99178a7cdf42863abb04449e7bb31feb1f55fe567',
};
const pending = new Map();
async function asset(path) {
  const data = await readFile(new URL(path, root));
  if (createHash('sha256').update(data).digest('hex') !== hashes[path]) throw Error(`Invalid navrank asset: ${path}`);
  return data;
}
const json = async path => JSON.parse((await asset(path)).toString());
async function load(mode) {
  const started = performance.now(), {dir} = meta[mode];
  const tokenizer = new Tokenizer(await json(`${dir}/tokenizer.json`), await json(`${dir}/tokenizer_config.json`));
  if (mode === 'model2vec') {
    const bytes = await asset(`${dir}/model.safetensors`);
    const n = Number(bytes.readBigUInt64LE(0));
    const header = JSON.parse(bytes.subarray(8, 8+n).toString());
    const e = header.embeddings;
    if (e.dtype !== 'F32' || e.shape[1] !== 64 || e.data_offsets[1] !== e.shape[0]*64*4) throw Error('Invalid embedding asset');
    return {tokenizer, bytes, offset: 8+n+e.data_offsets[0], rows: e.shape[0], loadMs: performance.now()-started};
  }
  throw new TypeError('Unknown navrank mode');
}

function embedding(state, input) {
  const ids = state.tokenizer.encode(input,{add_special_tokens:false}).ids.slice(0,128).filter(x => x !== 1 && x >= 0 && x < state.rows);
  const vec = new Float64Array(64);
  for (const id of ids) for (let d=0;d<64;d++) vec[d] += state.bytes.readFloatLE(state.offset+(id*64+d)*4);
  const norm = Math.hypot(...vec); if (norm) for (let d=0;d<64;d++) vec[d] /= norm;
  return vec;
}
// The bundled static embedding of a task sentence (64 numbers, unit length). Local, no model service.
export async function embedTaskText(taskText) {
  if (typeof taskText !== 'string') throw new TypeError('Expected task text');
  if (!pending.has('model2vec')) { const p = load('model2vec'); pending.set('model2vec', p); p.catch(() => { if (pending.get('model2vec') === p) pending.delete('model2vec'); }); }
  const state = await pending.get('model2vec');
  return Array.from(embedding(state, Array.from(taskText).slice(0, 256).join('')));
}
export async function scoreNavigationLinks(mode, taskText, labels, options={}) {
  if (!Object.hasOwn(meta, mode)) throw new TypeError('Unknown navrank mode');
  if (typeof taskText !== 'string' || !Array.isArray(labels) || labels.length > 32 || labels.some(x=>typeof x !== 'string')) throw new TypeError('Expected task and at most 32 string labels');
  if (!options || typeof options !== 'object') throw new TypeError('Invalid options');
  const start = performance.now();
  const cold = !pending.has(mode);
  if (cold) { const p=load(mode); pending.set(mode,p); p.catch(()=>{ if(pending.get(mode)===p) pending.delete(mode); }); }
  const state = await pending.get(mode);
  const task = Array.from(taskText).slice(0,256).join('');
  const bounded = labels.map(x=>Array.from(x).slice(0,160).join(''));
  let scores = [];
  if (bounded.length) {
    if (mode === 'model2vec') { const query=embedding(state,task); scores=bounded.map(x=>{const v=embedding(state,x); return v.reduce((a,b,i)=>a+b*query[i],0);}); }
  }
  if (scores.length !== labels.length || scores.some(x=>!Number.isFinite(x))) throw Error('Invalid navrank result');
  return {scores, ...meta[mode], elapsedMs:performance.now()-start, loadMs:cold?state.loadMs:0, cold, candidateCount:labels.length};
}
