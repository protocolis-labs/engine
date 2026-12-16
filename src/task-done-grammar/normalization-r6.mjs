// One lexical/semantic normalization. Opaque identities and queries remain raw.
const equivalent=s=>s.normalize('NFKC').replace(/[‘’]/gu, "'").replace(/[“”]/gu, '"');
const memo=new Map();
export function normalizeTDG(s){if(memo.has(s))return memo.get(s);const n=equivalent(s).toLowerCase().replace(/\s+/gu,' ').trim();if(memo.size>50000)memo.clear();memo.set(s,n);return n;}

const graphemes = new Intl.Segmenter('und', {granularity:'grapheme'});
// Map normalized UTF-16 ranges back to whole original grapheme spans. This
// covers width changes, ligature expansion, astral letters and combining marks.
export function normalizedView(raw) {
  if(contexts.length&&raw===normalizeTDG(raw))return {text:raw,rawSpan(a,b){if(a<0||b<=a||b>raw.length)throw Error('invalid_normalized_span');return[a,b];}};
  let expanded = ''; const spans = [], unstable=[],quoteOffsets=[];
  for (const {segment,index} of graphemes.segment(raw)) {
    const part = equivalent(segment);
    if(['\"',"'"].includes(part))quoteOffsets.push([index,({'“':'curly_open_double','”':'curly_close_double','‘':'curly_open_single','’':'curly_close_single'})[segment]??(part==='\"'?'ascii_double':'ascii_single')]);
    if(segment!==part)unstable.push([index,index+segment.length]);
    expanded += part;
    for (let i=0;i<part.length;i++) spans.push([index,index+segment.length]);
  }
  // Contextual lowercasing (for example final Greek sigma) is computed on the
  // complete string. Default Unicode case expansion lengths supply the map.
  const cased=expanded,lowerSpans=[];let rawOffset=0;
  for(const ch of expanded){
    const source=[spans[rawOffset][0],spans[rawOffset+ch.length-1][1]];
    for(let i=0;i<ch.toLowerCase().length;i++)lowerSpans.push(source);
    rawOffset+=ch.length;
  }
  expanded=expanded.toLowerCase();
  if(expanded.length!==lowerSpans.length)throw Error('normalization_case_alignment_mismatch');
  spans.splice(0,spans.length,...lowerSpans);
  let text=''; const map=[];
  for (let i=0;i<expanded.length;) {
    if (/\s/u.test(expanded[i])) {
      let j=i+1; while(j<expanded.length && /\s/u.test(expanded[j]))j++;
      if(text && j<expanded.length){text+=' ';map.push([spans[i][0],spans[j-1][1]]);}
      i=j;
    } else {text+=expanded[i];map.push(spans[i]);i++;}
  }
  // Fail closed if a future Unicode contextual mapping differs across clusters.
  if(text!==normalizeTDG(raw))throw Error('normalization_alignment_mismatch');
  const features=[];let offset=0;for(const m of cased.matchAll(/[\p{L}\p{M}]+(?:'[\p{L}\p{M}]+)*\.?/gu)){const prefix=normalizeTDG(cased.slice(0,m.index));let a=prefix.length;if(a&&/\s$/u.test(cased.slice(0,m.index)))a++;features.push({key:normalizeTDG(m[0]),mixed:![m[0].toLowerCase(),m[0].toUpperCase(),m[0][0].toUpperCase()+m[0].slice(1).toLowerCase()].includes(m[0])&&!/^(?:d|l)'[\p{Lu}\p{Lt}][\p{Ll}\p{M}]+(?:'s)?\.?$/u.test(m[0]),malformedPossessive:/'S(?:\.|$)/u.test(m[0]),upper:/^[\p{Lu}\p{Lt}]/u.test(m[0])||/^(?:d|l)'[\p{Lu}\p{Lt}]/u.test(m[0]),a,b:a+normalizeTDG(m[0]).length});}
  const first=cased.trim().match(/^[\p{L}\p{M}]+/u)?.[0];
  const presentation=!!first&&first===first[0].toUpperCase()+first.slice(1).toLowerCase();
  const quotes={};for(const [offset,kind]of quoteOffsets){const i=map.findIndex(span=>span[0]===offset);if(i>=0)quotes[i]=kind;}
  return {text,features,presentation,unstable,quotes,rawSpan(a,b){
    if(!Number.isInteger(a)||!Number.isInteger(b)||a<0||b<=a||b>map.length)throw Error('invalid_normalized_span');
    return [map[a][0],map[b-1][1]];
  }};
}

// r11: the parser receives ONLY this view's folded text. Raw bytes are an
// output-only channel. Orthographic flags are produced here, alongside folding,
// because proper names have a case-sensitive admissibility boundary.
const contexts=[];
export function assertNormalized(text,label='semantic text') {
  if(typeof text!=='string'||text!==normalizeTDG(text))throw Error('unnormalized_semantic_input:'+label);
  return text;
}
export function withSemanticSource(raw,fn){
 const view=normalizedView(raw);
 const ctx={raw,view,features:view.features};contexts.push(ctx);
 try{return fn(view);}finally{contexts.pop();}
}
// Name candidacy is lexical and deliberately independent of source casing.
// Existing readers still apply their closed blocked/unit/connector lexicons.
export function opaqueNameCandidate(text){
 assertNormalized(text,'opaque name candidate');
 return !!text && !/^(?:the|a|an|main|original|official|usual|own)(?: |$)/u.test(text) && !/(?:^| )near(?: |$)/u.test(text);
}
// Canonical spellings are an admission policy, never rewritten output bytes.
// No corpus/site/name lookup is permitted. Every normalized opaque slot has
// one allowed case spelling; unsupported acronyms and mixed case names reject.
const nameConnectors=new Set(['of','the','de','van','von','del','la','du','des','da','di','for']);
export function canonicalOpaqueCase(raw,kind='name'){
 const lower=raw.toLowerCase();
 if(kind==='query')return lower;
 return lower.replace(/[\p{L}\p{M}]+(?:['’][\p{L}\p{M}]+)*/gu,word=>{
  if(nameConnectors.has(word))return word;
  const suffix=/['’]s$/u.exec(word);let stem=suffix?word.slice(0,-2):word;
  stem=stem.replace(/(^|['’])([\p{L}\p{M}])/gu,(_,p,c)=>p+c.toUpperCase());
  if(/^[DL]['’]/u.test(stem))stem=stem[0].toLowerCase()+stem.slice(1);
  return stem+(suffix?suffix[0]:'');
 });
}
export function assertOpaqueCase(raw,kind='name',expected){
 const canonical=expected??canonicalOpaqueCase(raw,kind);
 if(raw!==canonical)throw Error('noncanonical_opaque_case');
 return raw;
}
// The caller supplies only the selected typed owners of this output field.
// Never search SITE, unrelated typed slots, or unclaimed sentence text.
export function literalFromSemantic(text,kind='name',expected,sourceSpans=[]){
 const ctx=contexts.at(-1);if(!ctx||!text)return text;
 const key=normalizeTDG(text),values=new Set();
 for(const [a,b] of sourceSpans){
  if(!Number.isInteger(a)||!Number.isInteger(b)||a<0||b<=a||b>ctx.view.text.length)throw Error('invalid_opaque_source_span');
  let i=a;
  while((i=ctx.view.text.indexOf(key,i))>=0&&i+key.length<=b){
   const end=i+key.length;
   if(!/[\p{L}\p{M}\p{N}]/u.test(ctx.view.text[i-1]??'')&&!/[\p{L}\p{M}\p{N}]/u.test(ctx.view.text[end]??'')){
    const span=ctx.view.rawSpan(i,end);
    if(ctx.view.unstable.some(([x,y])=>span[0]<y&&span[1]>x))throw Error('noncanonical_opaque_literal');
    values.add(ctx.raw.slice(...span));
   }
   i=end;
  }
 }
 if(values.size>1)throw Error('ambiguous_literal_spelling');
 if(!values.size)throw Error('missing_opaque_source_literal');
 return assertOpaqueCase([...values][0],kind,expected);
}
export function rawSourceSpan(a,b){
 const ctx=contexts.at(-1);if(!ctx)throw Error('missing_semantic_source');
 if(a===b){const p=a===0?0:a===ctx.view.text.length?ctx.raw.length:ctx.view.rawSpan(a,a+1)[0];return[a===0?0:p,p];}
 return ctx.view.rawSpan(a,b);
}
export function sourceLiteral(a,b){const ctx=contexts.at(-1);return ctx.raw.slice(...rawSourceSpan(a,b));}
export function sourceLength(){return contexts.at(-1).raw.length;}
export function sourceByteSpan(a,b){const ctx=contexts.at(-1),p=rawSourceSpan(a,b);return p.map(x=>Buffer.byteLength(ctx.raw.slice(0,x)));}
export function pushSemanticSpan(a,b){const ctx=contexts.at(-1);(ctx.scopes??=[]).push([a,b]);}
export function popSemanticSpan(){contexts.at(-1).scopes.pop();}


export function opaqueSourceLiteral(a,b){const ctx=contexts.at(-1),p=rawSourceSpan(a,b);if(ctx.view.unstable.some(([x,y])=>p[0]<y&&p[1]>x))throw Error('noncanonical_opaque_literal');return assertOpaqueCase(ctx.raw.slice(...p),'query');}
export function withSemanticText(text,fn){assertNormalized(text);const ctx=contexts.at(-1);if(!ctx)return fn();const [a,b]=ctx.scopes?.at(-1)??[0,ctx.view.text.length];let p=a;while((p=ctx.view.text.indexOf(text,p))>=0&&p+text.length<=b){if(!/[\p{L}\p{M}]/u.test(ctx.view.text[p-1]??'')&&!/[\p{L}\p{M}]/u.test(ctx.view.text[p+text.length]??''))break;p++;}if(p<0||p+text.length>b)return fn();pushSemanticSpan(p,p+text.length);try{return fn();}finally{popSemanticSpan();}}
export function quotePair(a,b){const q=contexts.at(-1).view.quotes;return ({ascii_double:'ascii_double',ascii_single:'ascii_single',curly_open_double:'curly_close_double',curly_open_single:'curly_close_single'})[q[a]]===q[b];}
// Runtime record guards inspect only canonical text fields. Enumerated contract
// symbols (FIRST, ENTITY, source citations, etc.) are not sentence text.
const semanticTypes=new Set();
export function registerSemanticTypes(types){for(const t of types)semanticTypes.add(t);}
const semanticTextKeys=new Set(['name','parent','entityName','entityCity','entityStreet','entityLocationR8','entityVenueR8','entityVenueR9','organization','city','state','street','locality','branch','location','section','query','raw','rawQuery','searchPublisherR6','calendarTeamR8','entityOfficeNameR4','entityType','purpose','scope','sourcePageKind']);
export function assertSemanticRecord(value,label='semantic record'){
 function visit(v,key,parent){if(typeof v==='string'){if(['type','targetType'].includes(key)&&!semanticTypes.has(v))assertNormalized(v,label+'.'+key);if(semanticTextKeys.has(key)||key==='value'&&['result_publisher','link_publisher','source_book','geography','named_location'].includes(parent?.kind))assertNormalized(v,label+'.'+key);return;}if(Array.isArray(v)){for(const x of v)visit(x,key,parent);return;}if(v&&typeof v==='object')for(const [k,x]of Object.entries(v))visit(x,k,v);}
 visit(value,'',null);return value;
}
