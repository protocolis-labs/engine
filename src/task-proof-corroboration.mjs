// DSL absence/predicate_coherence: one positive-witness mechanism for every
// obligation and guard. A source inherits the enclosing current projection's
// document/read binding; any explicit source stamp must corroborate it.
import { proofFact } from './task-proof-facts.mjs';
import { factView, factPath, factContext, corroborateFacts } from './task-proof-access.mjs';
const present = value => value !== undefined && value !== null;
const canonical = value => JSON.stringify(value, (_, v) => v && typeof v === 'object' && !Array.isArray(v)
  ? Object.fromEntries(Object.keys(v).sort().map(k => [k, v[k]])) : v);
const equal = (a, b) => present(a) && present(b) && canonical(a) === canonical(b);

export function corroborateWitness({channels = [], sources = [], current = {}, failures = []} = {}) {
  const failed = [...failures];
  for (const {path, observed, expected, compare = equal, required = true, reason} of channels) {
    if (!required && observed === undefined) continue;
    if (!present(observed) || !compare(observed, expected)) {
      failed.push(proofFact(path, observed, expected, reason ?? 'required corroborating channel is absent or inconsistent'));
    }
  }
  for (const {path, value, requireComplete = false} of sources) {
    if (!value || typeof value !== 'object') {
      failed.push(proofFact(path, value, 'positively present source', 'witness source is absent'));
      continue;
    }
    if (requireComplete || Object.hasOwn(value, 'complete')) {
      if (value.complete !== true) failed.push(proofFact(`${path}.complete`, value.complete, true, 'incomplete source cannot witness a fact'));
    }
    if (typeof value.text === 'string' && typeof value.rawText === 'string' && !equal(value.text,value.rawText)) failed.push(proofFact(`${path}.rawText`,value.rawText,value.text,'semantic and displayed source text disagree'));
    if (value.truncated === true) failed.push(proofFact(`${path}.truncated`, true, false, 'truncated source cannot witness a fact'));
    for (const key of ['pageId', 'documentId', 'documentGeneration', 'inputGeneration']) {
      if (Object.hasOwn(value, key) && !equal(value[key], current[key])) {
        failed.push(proofFact(`${path}.${key}`, value[key], current[key], 'witness is not bound to the current document/read generation'));
      }
    }

  }
  return {proven: failed.length === 0, failures: failed};
}

export function corroborateProjection(P, sources = [], channels = []) {
  P=factView(P);
  const current = {pageId:P?.pageId, documentId:P?.documentId,
    documentGeneration:P?.read?.documentGeneration ?? P?.revisionAfter?.documentGeneration,
    inputGeneration:P?.inputGeneration, href:P?.address?.href ?? P?.location?.href};
  if (P?.address && P?.location) channels = [...channels,
    {path:'P.location.href', observed:P.location.href, expected:P.address.href}];
  corroborateFacts(P,channels);
  const checks=[corroborateWitness({channels,current}),...sources.map(source=>corroborateWitness({sources:[source],current:factContext(source.value)??current}))];
  return {proven:checks.every(check=>check.proven),failures:checks.flatMap(check=>check.failures)};
}

// The same paging evidence is consumed by logical start and CLOSED neutrality.
// The exact typed-address comparator is supplied by the reviewed value module.
export function corroboratePagingWitness(P, slice, path, addressMatches, addressParse) {
  P=factView(P);
  path=factPath(slice)??path;
  const w=slice?.conventionWitness;
  const convention=slice?.role==='offset'?'zero-based':slice?.role==='cursor'?'initial-cursor':slice?.convention;
  const initial=slice?.role==='cursor'?slice.initialValue:convention==='one-based'?1:0;
  const current={documentId:P?.documentId,documentGeneration:P?.read?.documentGeneration??P?.revisionAfter?.documentGeneration,inputGeneration:P?.inputGeneration,href:P?.address?.href??P?.location?.href};
  const channels=[
    {path:`${path}.conventionWitness.nodeId`,observed:w?.nodeId,expected:'nonempty source node',compare:v=>typeof v==='string'&&v.length>0},
    {path:`${path}.role`,observed:slice?.role,expected:['page','offset','cursor'],compare:(v,values)=>values.includes(v)},
    {path:`${path}.convention`,observed:convention,expected:['zero-based','one-based','initial-cursor'],compare:(v,values)=>values.includes(v)},
    ...Object.entries({...current,role:slice?.role,convention,initialValue:initial}).map(([key,expected])=>({path:`${path}.conventionWitness.${key}`,observed:w?.[key],expected})),
    {path:`${path}.value`,observed:slice?.value,expected:initial},
    {path:`${path}.path`,observed:slice?.path,expected:'exact initial typed address leaf',compare:()=>Array.isArray(slice?.path)&&addressMatches(current.href,[{path:slice.path,type:typeof initial==='number'?'number':'string',value:initial}])},
  ];
  const rejectEncoding=(value,sourcePath)=>{
    channels.push({path:sourcePath,observed:value,expected:'scalar initial paging value',compare:()=>false,reason:'paging values cannot carry a structured encoding'});
    if(value&&typeof value==='object')for(const [key,child] of Object.entries(value))rejectEncoding(child,`${sourcePath}${Array.isArray(value)?`[${key}]`:/^[A-Za-z_$][\w$]*$/u.test(key)?`.${key}`:`[${JSON.stringify(key)}]`}`);
  };
  if(slice?.value&&typeof slice.value==='object')rejectEncoding(slice.value,`${path}.value`);
  // Exact address comparison remains the gate; parsed paths provide only
  // independently observed candidates for precise component diagnostics.
  if(Array.isArray(slice?.path)&&typeof addressParse==='function'){
    const parsed=addressParse(current.href),type=typeof initial==='number'?'number':'string';
    const candidates=parsed?.complete===true&&Array.isArray(parsed.leaves)?parsed.leaves.filter(leaf=>addressMatches(current.href,[{path:leaf.path,type,value:initial}])).map(leaf=>leaf.path):[];
    const lengths=candidates.map(candidate=>candidate.length),count=Math.max(slice.path.length,...lengths,0);
    for(let index=0;index<count;index++){
      const part=slice.path[index],expected=candidates.map(candidate=>candidate[index]);
      const valid=typeof part==='string'&&part.length>0&&(!candidates.length||candidates.some(candidate=>candidate[index]===part));
      if(!valid)channels.push({path:`${path}.path[${index}]`,observed:part,expected,compare:()=>false,reason:'paging path component must belong to an independently observed initial typed address leaf'});
    }
  }
  if(slice?.convention!==undefined)channels.push({path:`${path}.convention`,observed:slice.convention,expected:convention});
  if(P?.address?.pagingConvention!==undefined&&slice?.role==='page')channels.push({path:'P.address.pagingConvention',observed:P.address.pagingConvention,expected:convention});
  return corroborateProjection(P,[{path:`${path}.conventionWitness`,value:w,requireComplete:true}],channels);
}
