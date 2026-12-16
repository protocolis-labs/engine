// TDP2 r5 / DSL absence + predicate_coherence + TERMINAL.
// This is the sole projection ingress. The private snapshot never escapes.
// A read-only membrane is the accessor: property/descriptor/iteration reads all
// take the same path, including reads made by callbacks and nested helpers.
import { reviewedProjectionChannel, inertProjectionChannel, rangeValueTextEqual, numericValueEqual } from './task-proof-schema.mjs';
import { proofFact, proofDifferenceFacts } from './task-proof-facts.mjs';
import { normWhole, strictNumber } from './task-proof-values.mjs';

const views = new WeakMap();
const object = v => v !== null && typeof v === 'object';
const own = (v,k) => object(v) && Object.hasOwn(v,k);
const canonical = v => JSON.stringify(v, (_,x) => object(x) && !Array.isArray(x)
  ? Object.fromEntries(Object.keys(x).sort().map(k=>[k,x[k]])) : x);
const equal = (a,b) => canonical(a) === canonical(b);
const freeze = v => { if(object(v) && !Object.isFrozen(v)){Object.values(v).forEach(freeze);Object.freeze(v);}return v; };
// TDW2 r2 (latency): a segment's rendering is a pure function of the segment.
const segmentTexts = new Map();
const segmentText = k => {
  if(typeof k!=='string')return /^[A-Za-z_$][\w$]*$/u.test(k)?`.${k}`:`[${JSON.stringify(k)}]`;
  let text=segmentTexts.get(k);
  if(text===undefined){text=/^[A-Za-z_$][\w$]*$/u.test(k)?`.${k}`:`[${JSON.stringify(k)}]`;if(segmentTexts.size>=4096)segmentTexts.clear();segmentTexts.set(k,text);}
  return text;
};
const pathOf = parts => 'P' + parts.map(k=>typeof k==='number'?`[${k}]`:segmentText(k)).join('');
const pathKey = parts => JSON.stringify(parts);
const partsOf = path => {
  const parts=[],pattern=/\.([A-Za-z_$][\w$]*)|\[(\d+|"(?:[^"\\]|\\.)*")\]/gu;
  let end=1;
  for(const match of path.matchAll(pattern)){if(match.index!==end)throw new TypeError('Invalid fact path');parts.push(match[1]??JSON.parse(match[2]));end=match.index+match[0].length;}
  if(path[0]!=='P'||end!==path.length)throw new TypeError('Invalid fact path');
  return parts;
};
// TDW2 r2 (latency): a channel is built once from fresh copies and is never
// changed afterwards. It is frozen where it is made, and the sealed ledger
// shares it instead of copying it again for every entry that carries it.
const settledChannels = new WeakSet();
const stamps = ['pageId','documentId','documentGeneration','inputGeneration'];
const sourceFlags = {complete:true,truncated:false,available:true,readable:true,current:true,stale:false,trusted:true,unique:true,parseLoss:false};
const pollution = new Set(['__proto__','prototype','constructor']);

export function createFactAccess(projection) {
  if(views.has(projection))throw new TypeError('A proof requires a fresh projection ingress');
  const snapshot = freeze(structuredClone(projection));
  const ledger = new Map(), scopes = [], contextCache=new Map();
  const frameOperandPaths=new WeakMap();
  let sealed = false;
  // CERT8 (DR-131): the subtrees consumed by a reader's statement (`state` below), in declaration order.
  const stated = [];
  const lookup = parts => parts.reduce((v,k)=>object(v)?v[k]:undefined,snapshot);
  // TDW2 r2 (latency): one interned record per distinct path. A record caches
  // only pure functions of the frozen snapshot (key, value, membrane, inherited
  // source channels, frame context) and the scope stack already recorded for
  // the path. It never decides whether a read is consumed: every read still
  // reaches consumeNode, and ledger entries are created in the original order.
  const nodes = new Map(), nodeByParts = new WeakMap(), parsedPaths = new Map(), channelText = new WeakMap();
  const scopeRoot = {children:new Map()};
  let scopeState = scopeRoot, readComplete = null;
  const nodeOfKey = (key,parts,parent) => {
    let node=nodes.get(key);
    if(!node){
      node={key,parts:parts.slice(),path:null,entry:null,scope:null,resolved:false,value:undefined,proxy:null,parent,source:null,context:null,prefix:null,leaves:null,textKnown:false,text:undefined,statement:undefined};
      // The record's own private path array resolves to it by identity.
      nodes.set(key,node);nodeByParts.set(node.parts,node);
    }
    return node;
  };
  // Identity cache for this module's own path arrays, which are never mutated
  // after construction. Caller-supplied arrays always resolve by content.
  const nodeOf = parts => {
    let node=nodeByParts.get(parts);
    if(!node){node=nodeOfKey(pathKey(parts),parts);nodeByParts.set(parts,node);}
    return node;
  };
  const valueOf = node => {if(!node.resolved){node.value=lookup(node.parts);node.resolved=true;}return node.value;};
  const parentOf = node => {
    if(node.parent===undefined){const parts=node.parts.slice(0,-1);node.parent=node.parts.length?nodeOfKey(pathKey(parts),parts):null;}
    return node.parent;
  };
  const canonicalChannel = c => {let text=channelText.get(c);if(text===undefined){text=canonical(c);channelText.set(c,text);}return text;};
  const parsedParts = path => {let parts=parsedPaths.get(path);if(!parts){parts=partsOf(path);parsedPaths.set(path,parts);}return parts;};
  // The observed/expected payloads are fresh plain copies owned by the channel.
  // A value structuredClone would refuse, or a reason/verdict object this
  // module does not own, keeps the original structuredClone route at the seal.
  let plainChannels = true;
  const settlePayload = value => {
    if(object(value)){for(const child of Object.values(value))settlePayload(child);Object.freeze(value);}
    else if(typeof value==='function'||typeof value==='symbol')plainChannels=false;
  };
  const foreign = value => object(value)||typeof value==='function'||typeof value==='symbol';
  const settle = c => {
    settlePayload(c.observed);settlePayload(c.expected);
    if(foreign(c.reason)||foreign(c.corroborated))plainChannels=false;
    Object.freeze(c.parts);settledChannels.add(Object.freeze(c));
    return c;
  };
  const channel = (parts, observed, expected, valid, reason) => {
    const path=pathOf(parts);
    return settle({path, parts:[...parts], ...proofFact(path,observed,expected,reason), corroborated:valid});
  };
  // A top-document fact inherits the final agreeing read. An explicit frame
  // reference must resolve; matching invented source/receipt labels are not a
  // frame witness. No fallback is permitted after an explicit reference fails.
  function context(node,dependencies=[],channels=[]) {
    const cached=contextRecord(node);
    dependencies.push(...cached.dependencies);channels.push(...cached.channels);return cached.value;
  }
  function contextRecord(node) {
    if(node.context)return node.context;
    const parts=node.parts;
    let reference,framePath;
    // Inventory records are observed from the enclosing document, while an
    // actual source with frameId consumes the referenced child document.
    if(parts[0]!=='frames'&&!parts.includes('strictRevision'))for(let at=node;at.parts.length>0;at=parentOf(at)){
      if(own(valueOf(at),'frameId')){reference=[...at.parts,'frameId'];break;}
    }
    const cacheKey=reference?pathKey(reference):'top';
    const cached=contextCache.get(cacheKey);
    if(cached)return node.context=cached;
    const localDependencies=[],localChannels=[];
    const ref=path=>{localDependencies.push(path);return lookup(path);};
    const demand=(path,expected,valid,reason)=>{
      const observed=ref(path);
      localChannels.push(channel(path,observed,expected,valid(observed),'provenance: '+reason));
      return observed;
    };
    const id=v=>typeof v==='string'&&v.length>0;
    const generation=v=>Number.isSafeInteger(v)&&v>=0;
    const pageId=demand(['pageId'],'available fact or optional absence',id,'trusted page identity is required');
    const documentId=demand(['documentId'],'available fact or optional absence',id,'trusted document identity is required');
    const inputGeneration=demand(['inputGeneration'],'available fact or optional absence',generation,'input generation is required');
    const revision=ref(['revisionAfter']);
    const documentGeneration=demand(['revisionAfter','documentGeneration'],'available fact or optional absence',generation,'document generation is required')??ref(['read','documentGeneration']);
    demand(['read','pageId'],pageId,v=>id(pageId)&&v===pageId,'read must belong to the trusted page');
    demand(['read','documentGeneration'],documentGeneration,v=>generation(documentGeneration)&&v===documentGeneration,'read must belong to the current document generation');
    demand(['read','complete'],true,v=>v===true,'fact must come from a complete readable document');
    demand(['coverage','documentComplete'],true,v=>v===true,'document readability must be positively observed');
    for(const name of ['revisionBefore','revisionAtProof']){
      const observed=ref([name]),valid=object(revision)&&equal(observed,revision);
      const reason='provenance: fact must belong to the current agreeing revision';
      if(valid)localChannels.push(channel([name],observed,revision,true,reason));
      else{
        const differences=proofDifferenceFacts(`P.${name}`,observed,'P.revisionAfter',revision,equal,reason);
        if(differences.length)for(const fact of differences){
          const parts=partsOf(fact.path);localDependencies.push(parts);localChannels.push(settle({...fact,parts,corroborated:false}));
        }
        else{
          // Matching absent/nonobject values cannot establish a revision.
          localChannels.push(channel([name],observed,'current agreeing revision object',false,reason),
            channel(['revisionAfter'],revision,'current agreeing revision object',false,reason));
        }
      }
    }
    const topId=ref(['frameId'])??ref(['read','frameId']);
    if(topId!==undefined){
      demand(['frameId'],topId,v=>id(topId)&&v===topId,'explicit top frame must have a trusted projection identity');
      demand(['read','frameId'],topId,v=>id(topId)&&v===topId,'explicit top frame must match the current read identity');
      demand(['frameId'],snapshot?.read?.frameId,v=>id(v)&&v===snapshot?.read?.frameId,'explicit top frame must corroborate the independently observed read frame identity');
      demand(['read','frameId'],snapshot?.frameId,v=>id(v)&&v===snapshot?.frameId,'explicit read frame must corroborate the independently observed top frame identity');
    }
    let bound={pageId,frameId:topId??null,frameKind:'top',documentId,documentGeneration,inputGeneration,revision};
    if(reference){
      const frameId=ref(reference),frames=ref(['frames']);
      const entries=Array.isArray(frames)?frames:[];
      const matches=entries.flatMap((f,i)=>[ref(['frames',i,'id']),ref(['frames',i,'frameId'])].some(id=>id!==undefined&&id===frameId)?[i]:[]);
      const isTop=id(topId)&&frameId===topId;
      demand(reference,'exactly one trusted current frame',v=>id(v)&&(isTop?matches.length===0:matches.length===1),'frame reference must resolve uniquely; absent or ambiguous frame is untrusted');
      demand(['frames'],'unique frame identity inventory',v=>Array.isArray(v)&&(isTop?matches.length===0:matches.length===1),'frame identity must be unique in the observed inventory');
      if(isTop?matches.length!==0:matches.length!==1)for(const [i,frame] of entries.entries())for(const alias of ['id','frameId'])if(own(frame,alias)||alias==='id'&&!own(frame,'frameId'))
        demand(['frames',i,alias],{reference:frameId,uniqueMatch:true},()=>false,'unresolved frame reference; exact observed inventory identity cannot establish the required unique binding');
      bound={...bound,frameId,frameKind:isTop?'top':'child'};
      if(!isTop&&matches.length===1){
        framePath=['frames',matches[0]];
        for(const alias of ['id','frameId'])if(own(lookup(framePath),alias))demand([...framePath,alias],frameId,v=>v===frameId,'all supplied frame identity aliases must agree');
        const childId=demand([...framePath,'documentId'],'available fact or optional absence',id,'resolved frame must name its current document');
        const childGeneration=demand([...framePath,'documentGeneration'],'available fact or optional absence',generation,'resolved frame must name its current document generation');
        demand([...framePath,'readable'],true,v=>v===true,'consumed frame must be readable even when labelled unrelated');
        demand([...framePath,'complete'],true,v=>v===true,'consumed frame must be completely read');
        const aliases=entries.filter(f=>f?.documentId===childId).length+(childId===documentId?1:0);
        demand(['frames'],'unique child document identity',()=>id(childId)&&aliases===1,'document identity must be unique to the resolved frame');
        for(const [key,expected] of Object.entries({current:true,stale:false,trusted:true,unique:true,available:true,truncated:false,parseLoss:false,pageId,inputGeneration}))
          if(own(lookup(framePath),key))demand([...framePath,key],expected,v=>equal(v,expected),'resolved frame must be trusted, current, unique and available');
        bound={...bound,documentId:childId,documentGeneration:childGeneration};
      }
    }
    const valid=localChannels.every(c=>c.corroborated);
    const value={...bound,trusted:valid,unique:valid,current:valid,readable:valid};
    if(framePath)frameOperandPaths.set(value,{documentId:[...framePath,'documentId'],documentGeneration:[...framePath,'documentGeneration']});
    // The top document has the same local comparison ownership as a child:
    // retain its actual ID operand without failing the shared root ledger.
    else if(bound.frameKind==='top')frameOperandPaths.set(value,{documentId:['documentId']});
    const record={value,dependencies:localDependencies,channels:localChannels,nodes:localDependencies.map(nodeOf)};
    contextCache.set(cacheKey,record);
    return node.context=record;
  }
  function sourceChannels(node) {
    if(node.source)return node.source;
    const prefix=node.parts,source=valueOf(node),key=pathOf(prefix);
    const channels=[],dependencies=[],bound=context(node,dependencies,channels);
    const ref=parts=>{dependencies.push(parts);return lookup(parts);};
    const add=(parts,observed,expected,compare=equal,reason='independent channels of the consumed fact must agree')=>{
      // Canonical equality reads every supplied descendant. Record that actual
      // comparison, but do not confer this privilege on lossy/custom parsers.
      if(compare===equal&&object(observed)){
        const compared=(value,where)=>{dependencies.push(where);if(object(value))for(const [key,child] of Object.entries(value))compared(child,[...where,Array.isArray(value)&&/^(?:0|[1-9]\d*)$/u.test(key)?Number(key):key]);};
        compared(observed,parts);
      }
      if(compare===equal&&(object(observed)||object(expected))&&!equal(observed,expected)){
        const unequalLeaves=(actual,wanted,where)=>{
          if(equal(actual,wanted))return;
          dependencies.push(where);
          if(object(actual)||object(wanted)){
            const keys=new Set([...Object.keys(object(actual)?actual:{}),...Object.keys(object(wanted)?wanted:{})]);
            // A missing/extra empty container has no leaf to report. Its
            // exact root is itself a failed operand of canonical equality.
            if(!object(actual)||!object(wanted)||Array.isArray(actual)!==Array.isArray(wanted)||keys.size===0)
              channels.push(channel(where,actual,wanted,false,reason));
            for(const key of keys){
              const indexed=Array.isArray(actual)||!object(actual)&&Array.isArray(wanted);
              const part=indexed&&/^(?:0|[1-9]\d*)$/u.test(key)?Number(key):key;
              unequalLeaves(own(actual,key)?actual[key]:undefined,own(wanted,key)?wanted[key]:undefined,[...where,part]);
            }
          }else channels.push(channel(where,actual,wanted,false,reason));
        };
        unequalLeaves(observed,expected,parts);
      }
      channels.push(channel(parts,observed,expected,observed!==undefined&&observed!==null&&compare(observed,expected),reason));
    };
    const addBoundStamp=(parts,observed,name,current,compare,reason)=>{
      add(parts,observed,current[name],compare,reason);
      const counterpart=frameOperandPaths.get(current)?.[name];
      // Both operands explain this failed comparison. Keep the frame-side
      // channel on this source, not on the shared frame ledger entry: an
      // inconsistent query stamp cannot invalidate agreeing title sources.
      if(counterpart&&!compare(observed,current[name])){
        dependencies.push(counterpart);
        channels.push(channel(counterpart,current[name],observed,false,`provenance: resolved frame operand disagrees with ${pathOf(parts)}`));
      }
      if(['documentId','documentGeneration'].includes(name)&&current.frameKind==='top'&&!compare(observed,current[name])&&!own(lookup(prefix),'frameId')){
        const missing=[...prefix,'frameId'];dependencies.push(missing);
        channels.push(channel(missing,undefined,'explicit trusted frame binding for a non-top document source',false,'provenance: an absent frame reference cannot bind a source carrying a different document identity'));
      }
    };
    const whole=(a,b)=>typeof a==='string'&&typeof b==='string'&&normWhole(a)===normWhole(b);
    const scalar=(a,b)=>typeof b==='string'?whole(a,b):typeof b==='number'?numericValueEqual(a,b):equal(a,b);
    const frameInventory=prefix[0]==='frames'&&prefix.length===2;
    const shadowInventory=prefix[0]==='shadowHosts'&&prefix.length===2&&typeof prefix[1]==='number';
    // Shadow readability is a typed, scope-dependent claim. CLOSED compares
    // it with the independently observed root inventory; generic provenance
    // must not impose readable=true on a corroborated unrelated root. Every
    // other shadow provenance flag retains its ordinary independent check.
    for(const [k,expected] of Object.entries(sourceFlags))if(!frameInventory&&own(source,k)&&!(shadowInventory&&k==='readable')&&!(k==='current'&&(prefix.length===0||prefix.at(-1)==='aria'||(prefix[0]==='currentNav'&&(prefix.length===2||prefix.at(-1)==='native')))))add([...prefix,k],source[k],expected,equal,'provenance: consumed source must be trusted, unique, current, readable, available, complete and untruncated');
    if(!frameInventory)for(const k of stamps)if((prefix.length||k==='documentGeneration')&&own(source,k))addBoundStamp([...prefix,k],source[k],k,bound,(a,b)=>b!==undefined&&equal(a,b),'provenance: consumed source must match its current frame/document/read');
    // These are owned subrecords, not document boundary declarations. They
    // cannot silently override the source's frame with another readable frame.
    if(['native','aria','addressBinding','box','virtualisation','positionFacts','provenance','roleEvidence','identityTuple','memberIdentityTuple','titleOwnership','conventionWitness'].includes(prefix.at(-1))){
      const owner=context(parentOf(node),dependencies,channels);
      for(const k of ['frameId',...stamps])if(own(source,k))addBoundStamp([...prefix,k],source[k],k,owner,equal,'provenance: owned metadata must remain in its source frame and document');
    }
    for(const key of ['revision','strictRevision'])if(own(source,key))add([...prefix,key],source[key],bound.revision,equal,'provenance: source revision must match the current enclosing proof bracket');
    if(own(source,'capsHit'))add([...prefix,'capsHit'],source.capsHit,[],equal,'provenance: consumed source coverage must not be capped');
    if(own(source,'provenance')){
      if(!object(source.provenance)||Array.isArray(source.provenance))add([...prefix,'provenance'],source.provenance,'provenance object',v=>object(v)&&!Array.isArray(v),'provenance: source metadata must be a readable object');
      else {
        for(const k of ['frameId',...stamps])if(own(source.provenance,k))addBoundStamp([...prefix,'provenance',k],source.provenance[k],k,bound,equal,'provenance: embedded identity must match the resolved source identity');
        const embedded=sourceChannels(nodeOf([...prefix,'provenance']));
        channels.push(...embedded.channels);dependencies.push([...prefix,'provenance'],...embedded.dependencies);
      }
    }
    if(prefix.length===2&&['controls','fields','chips','scopes','records'].includes(prefix[0])&&own(source,'id')&&own(source,'nodeId')){
      add([...prefix,'id'],source.id,ref([...prefix,'nodeId']),equal,'supplied source identity aliases must agree');
      add([...prefix,'nodeId'],source.nodeId,ref([...prefix,'id']),equal,'supplied source identity aliases must agree');
    }
    if(own(source,'text')&&own(source,'rawText')){add([...prefix,'rawText'],source.rawText,ref([...prefix,'text']));add([...prefix,'text'],source.text,ref([...prefix,'rawText']));}
    for(const [primary,alias] of [['w','width'],['h','height']])if(own(source,primary)&&own(source,alias)){
      add([...prefix,alias],source[alias],ref([...prefix,primary]));
      add([...prefix,primary],source[primary],ref([...prefix,alias]));
    }
    if(source.identityTuple?.title!==undefined&&own(source,'title'))add([...prefix,'title'],source.title,ref([...prefix,'identityTuple','title']),whole);
    if(['title','name'].includes(source.role)&&source.memberIdentityTuple?.title!==undefined&&own(source,'rawText'))add([...prefix,'rawText'],source.rawText,ref([...prefix,'memberIdentityTuple','title']),whole);
    if(own(source,'typedValue')){
      // The numeric amount is independent of optional dimensional aliases.
      // A contradictory mark is diagnosed by its semantic consumer, without
      // relabelling an agreeing typed amount as the failed source fact.
      add([...prefix,'typedValue'],source.typedValue,strictNumber(ref([...prefix,'rawText'])));
      for(const key of ['localeWitness','localeWitnesses'])if(own(source,key))add([...prefix,key],source[key],'reviewed numeric locale witness encoding',()=>false,'supplied numeric locale channel has no reviewed comparator');
    }
    if(prefix[0]==='entity'&&['addressPairs','itempropAddress'].includes(prefix[1])&&prefix.length===3){
      for(const k of ['rawText','text'])if(own(source,k))add([...prefix,k],source[k],ref([...prefix,'value']),whole);
    }
    if(key==='P.entity.titleOwnership'){
      const entityWhole=(a,b)=>typeof a==='string'&&typeof b==='string'&&normWhole(a,{entity:true})===normWhole(b,{entity:true});
      for(const k of ['rawText','text'])if(own(source,k))add([...prefix,k],source[k],ref(['entity','titleSegment']),entityWhole);
      if(own(source,'nodeId'))add([...prefix,'nodeId'],source.nodeId,ref([...prefix,'targetId']));
      if(own(source,'ownerId'))add([...prefix,'ownerId'],source.ownerId,ref([...prefix,'entitySectionId']));
    }
    if(key==='P.sort'&&own(source,'value'))add([...prefix,'value'],source.value,ref([...prefix,'label']),whole,'projected sort value must agree with the observed committed sort label');
    if(key==='P.search')for(const k of ['rawText','text'])if(k==='rawText'||own(source,k))add([...prefix,k],source[k],ref([...prefix,'value']),whole);
    if(key==='P.search.addressBinding')for(const k of ['value','rawText','text'])if(own(source,k))add([...prefix,k],source[k],ref(['search','value']),whole);
    if(prefix.at(-1)==='addressBinding'&&own(source,'committed'))add([...prefix,'committed'],source.committed,true);
    if(['native','aria'].includes(prefix.at(-1))){
      const parent=lookup(prefix.slice(0,-1)),predicate=parent?.predicate;
      const parentPath=prefix.slice(0,-1);
      const scalarForm=parentPath.length===1&&['search','sort'].includes(parentPath[0]);
      // QUERY and SORT have canonical observed scalars independent of an
      // optional predicate alias. A bad alias cannot redefine a good value.
      const value=parentPath.length===1&&parentPath[0]==='search'?ref([...parentPath,'value']):
        parentPath.length===1&&parentPath[0]==='sort'?ref([...parentPath,'label']):
        predicate?.kind==='scalar'?ref([...parentPath,'predicate','value']):!predicate?ref([...parentPath,'value']):undefined;
      if(value!==undefined&&!object(value))for(const k of ['value','valueText','valueNow'])if(own(source,k))add([...prefix,k],source[k],value,scalar);
      if(!scalarForm&&['range','date_range'].includes(predicate?.kind))for(const k of ['value','valueNow','valueText'])if(own(source,k))add([...prefix,k],source[k],predicate,(value,want)=>k==='valueText'&&rangeValueTextEqual(value,want),'supplied range value aliases require a reviewed lossless comparator');
      if(!scalarForm&&['range','date_range'].includes(predicate?.kind))for(const k of ['min','max','includeMin','includeMax','unit','currency','basis','operator'])if(own(source,k))add([...prefix,k],source[k],ref([...parentPath,'predicate',k]),scalar);
      if(!scalarForm&&predicate?.kind==='boolean'&&own(source,'checked'))add([...prefix,'checked'],source.checked,ref([...parentPath,'polarity'])==='negative'?!ref([...parentPath,'predicate','value']):ref([...parentPath,'predicate','value']));
      for(const k of ['checked','selected'])if(typeof parent?.[k]==='boolean'&&own(source,k))add([...prefix,k],source[k],ref([...parentPath,k]));
    }
    const result={channels,dependencies,nodes:dependencies.map(nodeOf)};node.source=result;return result;
  }
  // Source channels of every object prefix, root first, through this path.
  function prefixChannels(node) {
    if(node.prefix)return node.prefix;
    const parent=parentOf(node),base=parent?prefixChannels(parent):null;
    let channels=base?base.channels:[],dependencies=base?base.dependencies:[];
    if(object(valueOf(node))){const inherited=sourceChannels(node);channels=[...channels,...inherited.channels];dependencies=[...dependencies,...inherited.nodes];}
    return node.prefix={channels,dependencies};
  }
  function metadata(node) {
    // Non-container facts below one parent inherit identical source channels;
    // only their frame context can differ. Reuse that immutable result.
    const parent=parentOf(node),record=contextRecord(node);
    const shared=parent&&!object(valueOf(node))?(parent.leaves??=new Map()):null;
    const hit=shared?.get(record);
    if(hit)return hit;
    const inheritedPrefix=prefixChannels(node);
    const channels=[...inheritedPrefix.channels];
    if(object(snapshot?.read))channels.push(readComplete??=channel(['read','complete'],snapshot.read.complete,true,snapshot.read.complete===true,'all consumed facts demand a complete read'));
    const provenance=record.value;
    channels.push(...record.channels);
    // Ancestors share the same document channels; retain each comparison once.
    const distinct=[...new Set(channels)];
    const corroborated=distinct.filter(c=>c.reason?.startsWith('provenance:')).every(c=>c.corroborated);
    // Every metadata channel, then every distinct reference, in the original
    // consumption order (references are path records, one per distinct path).
    const result={channels:distinct,provenance:{...provenance,...(!corroborated?{trusted:false,unique:false,current:false,readable:false}:{})},
      nodes:[...distinct.map(c=>nodeOf(c.parts)),...new Set([...inheritedPrefix.dependencies,...record.nodes])],scope:null};
    shared?.set(record,result);
    return result;
  }
  function consume(parts) { return consumeNode(nodeOf(parts)); }
  function consumeNode(node) {
    let entry=node.entry;
    if(!entry){
      const parts=node.parts, path=node.path??=pathOf(parts), key=node.key, value=valueOf(node);
      if(sealed)throw new TypeError(`Fact read after terminal ledger seal: ${path}`);
      // Undefined is an availability probe, never a positive witness. Explicit
      // null/nonfinite values are unavailable facts, even behind ??/optional paths.
      const parentValue=parts.length?valueOf(parentOf(node)):undefined;
      const suppliedUndefined=value===undefined&&(parts.length?own(parentValue,parts.at(-1)):snapshot===undefined);
      const valid=!suppliedUndefined&&value!==null && !(typeof value==='number'&&!Number.isFinite(value));
      const container=object(value)?parts:parts.at(-1)==='length'&&Array.isArray(parentValue)?parts.slice(0,-1):null;
      const source=container?(container===parts?value:parentValue):null;
      const hasOwnComplete=own(source,'complete')&&!(container?.[0]==='frames'&&container.length===2);
      const self=container?settle({
        ...channel(container[0]==='frames'&&container.length===2?['read','complete']:[...container,'complete'],container[0]==='frames'&&container.length===2?snapshot?.read?.complete:source.complete,true,hasOwnComplete?source.complete===true:snapshot?.read?.complete===true,'container and derived length demand complete source coverage'),
        ...(!hasOwnComplete?{inheritedFrom:'P.read.complete'}:{}),
      }):channel(parts,value,'available fact or optional absence',valid,'explicit unavailable consumed value');
      entry={path,parts:[...parts],usage:suppliedUndefined?'unavailable':value===undefined?'absence-probe':'value',channels:[self],consumers:new Set()};
      ledger.set(key,entry);node.entry=entry;
      const inherited=metadata(node);entry.channels.push(...inherited.channels);entry.provenance=inherited.provenance;
      // Publish the entry before following reference edges, so cycles share the
      // same ledger record. Every metadata channel/reference is a consumed path.
      // The entry's own channel comes first, then the inherited ones in order.
      consumeNode(container?nodeOf(self.parts):node);
      // Skipped only when this same inherited set was already consumed under
      // the identical scope stack: consumer sets only ever grow.
      if(inherited.scope!==scopeState){for(const dependency of inherited.nodes)consumeNode(dependency);inherited.scope=scopeState;}
    }
    if(node.scope!==scopeState){for(const scope of scopes)entry.consumers.add(scope);node.scope=scopeState;}
    return entry;
  }
  function get(node,includeChannels=true) {
    const entry=consumeNode(node), value=valueOf(node);
    return {value:node.statement!==undefined?node.statement:object(value)?view(node):value,provenance:includeChannels?freeze(structuredClone(entry.provenance)):undefined,corroborated:includeChannels?entry.channels.every(c=>c.corroborated):undefined,channels:includeChannels?freeze(structuredClone(entry.channels)):undefined};
  }
  // The membrane's read: the same consumption as get, without the unused record.
  function read(node) {
    if(node.entry===null||node.scope!==scopeState)consumeNode(node);
    // CERT8 (DR-131): a subtree consumed by a statement reads as that statement, never as its own facts.
    if(node.statement!==undefined)return node.statement;
    const value=valueOf(node);
    return object(value)?(node.proxy??view(node)):value;
  }
  function view(node) {
    if(node.proxy)return node.proxy;
    const parts=node.parts, source=valueOf(node), target=Array.isArray(source)?[]:{};
    const keyParts=key=>[...parts,Array.isArray(source)&&/^(?:0|[1-9]\d*)$/u.test(String(key))&&Number.isSafeInteger(Number(key))?Number(key):String(key)];
    const children=new Map(),readable=new Map(),isArray=Array.isArray(source);
    // pathKey of the child path, extended from this path's own key.
    const child=key=>{
      let next=children.get(key);
      if(!next){const path=keyParts(key),last=JSON.stringify(path.at(-1));next=nodeOfKey(parts.length?`${node.key.slice(0,-1)},${last}]`:`[${last}]`,path,node);children.set(key,next);}
      return next;
    };
    const proxy=new Proxy(target,{
      get(_target,key){
        // Retained only for keys whose answer below cannot change: a string
        // key that is not a pollution name and, on an array, is an own field.
        const known=readable.get(key);
        if(known!==undefined)return read(known);
        if(key===Symbol.iterator&&Array.isArray(source))return Array.prototype[Symbol.iterator];
        if(typeof key==='symbol')return undefined;
        if(pollution.has(key))return undefined;
        if(Array.isArray(source)&&!own(source,key)&&typeof Array.prototype[key]==='function')return Array.prototype[key];
        if(key==='toJSON'&&!own(source,key))return undefined;
        const next=child(key);
        if(!isArray||own(source,key))readable.set(key,next);
        return read(next);
      },
      has(_target,key){consumeNode(child(key));return own(source,key);},
      ownKeys(){consumeNode(node);return Reflect.ownKeys(source);},
      getOwnPropertyDescriptor(_target,key){
        if(Array.isArray(source)&&key==='length')return {value:read(child('length')),writable:true,enumerable:false,configurable:false};
        const next=child(key);consumeNode(next);
        if(!own(source,key))return undefined;
        return {value:read(next),writable:false,enumerable:true,configurable:true};
      },
      getPrototypeOf(){return Array.isArray(source)?Array.prototype:null;},
      set(){throw new TypeError('Projection facts are read-only');},
      deleteProperty(){throw new TypeError('Projection facts are read-only');},
      defineProperty(){throw new TypeError('Projection facts are read-only');},
      setPrototypeOf(){throw new TypeError('Projection facts are read-only');},
      preventExtensions(){throw new TypeError('Projection facts are read-only');},
    });
    node.proxy=proxy;views.set(proxy,{access,parts,path:null});return proxy;
  }
  function inventory() {
    return [...ledger.values()].map(({consumers,...e})=>({...e,consumers:[...consumers].sort(),corroborated:e.channels.every(c=>c.corroborated)}));
  }
  function diagnostic(value) {
    const entry=views.get(value);
    if(entry){
      if(entry.access!==access)throw new TypeError('Diagnostic sources require the same proof ingress');
      return lookup(entry.parts);
    }
    if(Array.isArray(value))return value.map(diagnostic);
    return object(value)?Object.fromEntries(Object.entries(value).map(([key,child])=>[key,diagnostic(child)])):value;
  }
  const access=Object.freeze({
    sourceEqual(left,right){
      if(sealed)throw new TypeError('Source comparison after terminal ledger seal');
      // Duplicate inventory equality is structural bookkeeping. It cannot
      // approve every duplicated supplied field as a semantic witness.
      // The canonical text of a frozen snapshot subtree never changes.
      const text=parts=>{const node=nodeByParts.get(parts)??nodeOfKey(pathKey(parts),parts);if(!node.textKnown){node.text=canonical(valueOf(node));node.textKnown=true;}return node.text;};
      return text(left)===text(right);
    },
    sourceMismatchPaths(left,right){
      if(sealed)throw new TypeError('Source comparison after terminal ledger seal');
      return sourceMismatchPaths(lookup(left),lookup(right));
    },
    context(parts){const dependencies=[],value=context(nodeByParts.get(parts)??nodeOfKey(pathKey(parts),parts),dependencies);for(const dependency of dependencies)consume(dependency);return freeze(structuredClone(value));},
    read(parts=[]){if(!Array.isArray(parts)||parts.some(k=>!['string','number'].includes(typeof k)||(typeof k==='number'&&(!Number.isSafeInteger(k)||k<0))||pollution.has(String(k))))throw new TypeError('Fact path must be explicit segments');return get(nodeOfKey(pathKey(parts),parts));},
    check(checks){
      if(sealed)throw new TypeError('Fact check after terminal ledger seal');
      for(const check of checks){
        if(!/^P(?:\.|\[|$)/u.test(check.path??''))continue;
        const parts=parsedParts(String(check.path)),node=nodeOf(parts);
        const expectedDiagnostic=diagnostic(check.expected);
        const e=consumeNode(node),observed=read(node);
        const valid=check.compare?check.compare(observed,check.expected):equal(observed,check.expected)&&observed!==undefined;
        if(check.required===false&&observed===undefined)continue;
        // The comparator alone determines which descendants were consumed.
        // Diagnostic serialization must not turn a length/container check
        // into approval of every semantic field in the returned snapshot.
        const c=channel(parts,valueOf(node),expectedDiagnostic,valid,check.reason??'clause-defined corroborating channel');
        // Channels are immutable once built; compare retained canonical text.
        // A different path, or a different string reason or boolean verdict,
        // cannot be canonically equal; only such candidates are serialized.
        let text;
        if(!e.channels.some(x=>x.path===c.path
          &&(typeof x.reason!=='string'||typeof c.reason!=='string'||x.reason===c.reason)
          &&(typeof x.corroborated!=='boolean'||typeof c.corroborated!=='boolean'||x.corroborated===c.corroborated)
          &&canonicalChannel(x)===(text??=canonicalChannel(c))))e.channels.push(c);
      }
    },
    scope(id,fn){
      const ids=Array.isArray(id)?id:[id],outer=scopeState;scopes.push(...ids);
      // The same scope stack always maps to the same state record.
      for(const scope of ids){let next=scopeState.children.get(scope);if(!next){next={children:new Map()};scopeState.children.set(scope,next);}scopeState=next;}
      try{return fn();}finally{scopes.splice(scopes.length-ids.length,ids.length);scopeState=outer;}
    },
    // CERT9 lane d (latency): a derivation that only reads facts of the snapshot below `parts` through this membrane
    // (a pure function of the frozen snapshot, such as a member's normalized identity) is computed once per path and
    // scope stack. Consumption is idempotent per (path, scope stack): every read the derivation makes was already
    // consumed under this same stack by its first run, and repeating it adds no ledger entry and no consumer. So the
    // ledger, its order and every consumer set are exactly those of recomputing it; under another stack it is
    // recomputed (its consumers differ). After the seal it is recomputed too, so a late read still throws.
    memo(parts,slot,fn){
      if(sealed)return fn();
      const node=nodeByParts.get(parts)??nodeOfKey(pathKey(parts),parts),memos=node.memos??=new Map(),hit=memos.get(slot);
      if(hit!==undefined&&hit.scope===scopeState)return hit.value;
      const at=scopeState,value=fn();
      memos.set(slot,{scope:at,value});
      return value;
    },
    ledger(){return freeze(structuredClone(inventory()));},
    // CORE-4: whether any element of the list at `parts` states `key`, read from the snapshot's shape alone: the
    // dialect question of the population witness creates no ledger entry and no consumer (as frame facts are told).
    statesKey(parts,key){
      if(!Array.isArray(parts))throw new TypeError('Fact path must be explicit segments');
      const value=lookup(parts);
      return Array.isArray(value)&&value.some(item=>own(item,key));
    },
    // CORE-4: whether any rule read a fact strictly below `parts` (a member of a list, or deeper).
    readBelow(parts){
      if(!Array.isArray(parts))throw new TypeError('Fact path must be explicit segments');
      for(const entry of ledger.values())if(entry.parts.length>parts.length&&parts.every((part,i)=>entry.parts[i]===part))return true;
      return false;
    },
    // CERT8 (the director's ruling DR-131): a list rule R excludes is consumed by its reader's statement (its member
    // count and whether any member is titled): ONE consumption of its member inventory, by a channel comparing the
    // stated count with that inventory's size, and no fact below it is read. Declared before any rule reads below it;
    // a read of the inventory through the membrane then yields the statement, never the members, so no rule and no
    // diagnostic that serializes the lists reads a member's own fact. The seal accounts the unread leaves below it.
    state(parts,statement){
      if(sealed)throw new TypeError('Statement after terminal ledger seal');
      if(!Array.isArray(parts)||!parts.length||parts.some(k=>!['string','number'].includes(typeof k)||(typeof k==='number'&&(!Number.isSafeInteger(k)||k<0))||pollution.has(String(k))))throw new TypeError('Fact path must be explicit segments');
      for(const entry of ledger.values())if(entry.parts.length>=parts.length&&parts.every((part,i)=>entry.parts[i]===part))throw new TypeError('A statement must precede every read of its subtree');
      const node=nodeOfKey(pathKey(parts),parts),inventory=lookup(parts),count=statement?.count;
      node.statement=freeze(structuredClone(statement));
      const entry=consumeNode(node);
      entry.channels.push(channel(parts,node.statement,{count:Array.isArray(inventory)?inventory.length:null},Array.isArray(inventory)&&Number.isSafeInteger(count)&&count===inventory.length,
        'a list the population witness excludes is consumed by its reader\'s statement: the stated member count must equal its member inventory'));
      stated.push([...parts]);
    },
    seal({requirements=[],unrelated=[],beyond=[]}={}){
      // Inspect the supplied tree without reading it through the membrane: an
      // inventory walk must never manufacture a semantic consumption witness.
      // The inventory lists the ledger in order, so its keys are the ledger's.
      const entries=inventory(),byKey=new Map(),consumed=new Set(ledger.keys());
      {let index=0;for(const key of ledger.keys())byKey.set(key,entries[index++]);}
      // CORE-4 (the unrelated-list rule): the subtrees the proof core derived unrelated (a list that is not the
      // selected population and below whose members no rule read a fact). Their unread leaves are the inventory
      // of an unrelated list, accounted for once by the closure guard; every fact of them a rule did read keeps
      // its own channels.
      // CORE-4 (the director's FRESHNESS ruling): a member of the population past the requested FIRST prefix (and its
      // cells) is no part of the answer; its unread leaves are accounted for the same way, under their own label.
      const kinds=[[unrelated,'unrelated list','not the selected population; no rule read a fact below its members','unrelated list inventory: derived by the closure guard from the population witness and the consumption ledger'],
        [beyond,'member past the requested prefix','a population member after the FIRST prefix the read covers; no rule needs its unread facts','beyond-prefix inventory: derived by the closure guard from the population witness, the prefix read and the consumption ledger'],
        // CERT8 (DR-131): the member inventory of a list the population witness excludes, consumed once by the reader's
        // statement (`state`); none of its members' facts was read.
        [stated,'list members consumed by the reader\'s statement','not the selected population; its member count and whether any member is titled, as the reader states them','stated list inventory: derived by the closure guard from the population witness and the list\'s own statement; no member fact read']];
      const excusedKinds=kinds.flatMap(([prefixes,...text])=>(Array.isArray(prefixes)?prefixes:[]).filter(prefix=>Array.isArray(prefix)&&prefix.length>0).map(prefix=>[prefix,...text]));
      const excused=excusedKinds.map(([prefix])=>prefix);
      // CERT8 (DR-131, latency): whether a path lies at or below an excused prefix is carried down the walk (an
      // excused ancestor or the path itself), the same relation the prefix comparison computed per path.
      const excusedKeys=new Set(excused.map(pathKey));
      for(const [prefix,label,expected,reason] of excusedKinds){
        const c=channel(prefix,label,expected,true,reason);
        const existing=byKey.get(pathKey(prefix));
        if(existing){existing.usage='unrelated';existing.channels.push(c);existing.consumers=[...new Set([...existing.consumers,'guard:CLOSED'])].sort();existing.corroborated=existing.channels.every(x=>x.corroborated);}
        else entries.push({path:pathOf(prefix),parts:[...prefix],usage:'unrelated',consumers:['guard:CLOSED'],channels:[c],corroborated:true});
      }
      // CERT9 lane d (latency): the schema pattern of a path (indices as []) is carried down the walk, extended from
      // its parent's exactly as the schema forms it, instead of being rebuilt from every path's parts.
      const patternSegment=k=>typeof k==='number'?'[]':/^[A-Za-z_$][\w$]*$/u.test(k)?`.${k}`:`[${JSON.stringify(k)}]`;
      function visit(value,parts,key,inside=false,field='P'){
        const unrelatedHere=inside||excusedKeys.has(key);
        const children=object(value)?Object.entries(value):[];
        const known=reviewedProjectionChannel(parts,field);
        const consumedHere=consumed.has(key);
        const inert=known&&!consumedHere&&!children.length?inertProjectionChannel(parts,value,{},field):null;
        // Containers are accounted for by every child. Empty containers need
        // an explicit read or a reviewed, value-qualified inert entry.
        if(parts.length&&(!known||!consumedHere&&!inert&&!children.length)&&!(!consumedHere&&unrelatedHere)){
          const path=pathOf(parts),reason=`unconsumed channel ${path}: ${known?'no rule consumed this supplied field':'no reviewed schema consumer for this supplied field'}`;
          const owners=new Set(requirements);
          for(let depth=0;depth<=parts.length;depth++)for(const id of byKey.get(pathKey(parts.slice(0,depth)))?.consumers??[])owners.add(id);
          const c=channel(parts,value,'a reviewed consuming rule or inert schema entry',false,reason);
          const existing=byKey.get(pathKey(parts));
          if(existing){existing.usage='unconsumed';existing.channels.push(c);existing.consumers=[...new Set([...existing.consumers,...owners])].sort();existing.corroborated=false;}
          else entries.push({path,parts:[...parts],usage:'unconsumed',consumers:[...owners].sort(),channels:[c],corroborated:false});
        }
        for(const [name,child] of children){
          const part=Array.isArray(value)&&/^(?:0|[1-9]\d*)$/u.test(name)?Number(name):name;
          // pathKey of the child path, extended from this path's key.
          visit(child,[...parts,part],parts.length?`${key.slice(0,-1)},${JSON.stringify(part)}]`:`[${JSON.stringify(part)}]`,unrelatedHere,field+patternSegment(part));
        }
      }
      visit(snapshot,[],pathKey([]));sealed=true;
      const result={corroborated:entries.every(e=>e.corroborated),entries,failures:entries.filter(e=>!e.corroborated).map(e=>({path:e.path,consumers:e.consumers,channels:e.channels.filter(c=>!c.corroborated)}))};
      return plainChannels?sealedCopy(result):freeze(structuredClone(result));
    },
  });
  return access;
}

// TDW2 r2 (latency): the sealed ledger is plain data whose channels are shared
// by many entries. Copy and freeze its entries in one pass, keeping shared
// references shared exactly as structuredClone does for such data, and share
// the already frozen channels. Anything else (holes, extra array fields, other
// prototypes, a membrane, a function or symbol) takes the original
// structuredClone route, including its refusals.
const UNPLAIN = Symbol('unplain');
function sealedCopy(root) {
  const copies = new Map();
  // Every channel list here was built by this module from settled channels:
  // a fresh frozen list of the same frozen channels is its exact copy.
  const record = source => {
    const out={};
    for(const key of Object.keys(source))out[key]=key==='channels'?Object.freeze(source.channels.slice()):copy(source[key]);
    return Object.freeze(out);
  };
  const copy = value => {
    if(!object(value)){if(typeof value==='function'||typeof value==='symbol')throw UNPLAIN;return value;}
    if(settledChannels.has(value))return value;
    const done=copies.get(value);
    if(done!==undefined)return done;
    if(views.has(value))throw UNPLAIN;
    let out;
    if(Array.isArray(value)){
      const size=value.length,keys=Object.keys(value);
      // Dense and without named fields: integer keys come first, ascending.
      if(keys.length!==size||(size>0&&keys[size-1]!==String(size-1)))throw UNPLAIN;
      out=new Array(size);copies.set(value,out);
      for(let i=0;i<size;i++)out[i]=copy(value[i]);
    }else{
      const prototype=Object.getPrototypeOf(value);
      if(prototype!==Object.prototype&&prototype!==null)throw UNPLAIN;
      out={};copies.set(value,out);
      for(const key of Object.keys(value)){if(key==='__proto__')throw UNPLAIN;out[key]=copy(value[key]);}
    }
    return Object.freeze(out);
  };
  try{return Object.freeze({corroborated:root.corroborated,entries:Object.freeze(root.entries.map(record)),failures:Object.freeze(root.failures.map(record))});}
  catch(error){if(error!==UNPLAIN)throw error;return freeze(structuredClone(root));}
}

export function factView(value) { return views.has(value)?value:createFactAccess(value).read().value; }
export function factScope(value,id,fn) { const entry=views.get(value);return entry?entry.access.scope(id,fn):fn(); }
export function factLedger(value) { return views.get(value)?.access.ledger()??[]; }
// CERT9 lane d: `fn` (a pure derivation reading only through the membrane) once per fact path and scope stack; a value
// that is no membrane view is derived each time, as before.
export function factMemo(value,slot,fn) { const entry=views.get(value);return entry?entry.access.memo(entry.parts,slot,fn):fn(); }

export function corroborateFacts(value,checks) { views.get(value)?.access.check(checks); }

export function factPath(value) { const entry=views.get(value);return entry?(entry.path??=pathOf(entry.parts)):null; }

export function factContext(value) { const entry=views.get(value);return entry?entry.access.context(entry.parts):null; }

export function factSourceEqual(left,right) {
  const a=views.get(left),b=views.get(right);
  if(a||b)return !!a&&!!b&&a.access===b.access&&a.access.sourceEqual(a.parts,b.parts);
  return equal(left,right);
}

// Structural diagnostics disclose path segments, never the source snapshot.
// An equal sibling is not read or approved by this bookkeeping comparison.
function sourceMismatchPaths(left,right) {
  const paths=[];
  const visit=(actual,expected,parts)=>{
    if(equal(actual,expected))return;
    const a=object(actual),b=object(expected);
    if(!a&&!b){paths.push(parts);return;}
    if(!a||!b||Array.isArray(actual)!==Array.isArray(expected))paths.push(parts);
    const keys=new Set([...Object.keys(a?actual:{}),...Object.keys(b?expected:{})]);
    for(const key of keys){
      const indexed=Array.isArray(actual)||!a&&Array.isArray(expected);
      const part=indexed&&/^(?:0|[1-9]\d*)$/u.test(key)?Number(key):key;
      visit(own(actual,key)?actual[key]:undefined,own(expected,key)?expected[key]:undefined,[...parts,part]);
    }
  };
  visit(left,right,[]);
  return freeze(paths);
}

// CORE-4: whether any element of the list `value[field]` states `key`, from the snapshot's shape (no ledger read, not
// even of the list itself).
export function factStatesKey(value,field,key) {
  const entry=views.get(value);
  if(entry)return entry.access.statesKey([...entry.parts,field],key);
  const list=own(value,field)?value[field]:undefined;
  return Array.isArray(list)&&list.some(item=>own(item,key));
}

export function factSourceMismatchPaths(left,right) {
  const a=views.get(left),b=views.get(right);
  if(a||b){
    if(!a||!b||a.access!==b.access)throw new TypeError('Source diagnostics require the same proof ingress');
    return a.access.sourceMismatchPaths(a.parts,b.parts);
  }
  return sourceMismatchPaths(left,right);
}
