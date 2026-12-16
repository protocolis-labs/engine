// Worker-only bounded frame/DOM graph classification; no host or page I/O.
import { rootPresenceFromGraph } from './browser-root-presence.mjs';
import { frameBindingsFromGraph } from './task-proof-frame-bindings.mjs';
import { rootClosureNow, freeze } from './browser-root-closure-data.mjs';
import { effectiveRole, isRootClosureSemanticRegion, isRootClosureLandmark } from './browser-effective-role.mjs';
const text = value => typeof value === 'string' && value.length > 0;
const effectiveOrigin=value=>{try{const u=new URL(value);return ['http:','https:'].includes(u.protocol)?u.origin:null;}catch{return null;}};
const pathKey = p => Array.isArray(p) && p.length<=400 && p.every(part=>typeof part==='string'
  && /^(?:c(?:0|[1-9][0-9]{0,5})|s0)$/u.test(part)) ? p.join('/') : null;
const below = (node, ancestor) => node===ancestor || node.startsWith(`${ancestor}/`);
const attrs = n => {
  const a = n?.attributes ?? [];
  if (!Array.isArray(a) || a.length % 2 || a.length>2048) throw new Error('malformed attributes');
  const out={};
  for(let i=0;i<a.length;i+=2)if(['id','role','aria-controls','aria-owns'].includes(a[i])) {
    if(typeof a[i+1]!=='string'||a[i+1].length>4096)throw new Error('metadata cap');
    out[a[i]]=a[i+1];
  }
  return out;
};

// Join the DOM reader's element-only structural paths to protocol node IDs.
// No describe/resolve/evaluate is permitted to repair a failed join. CDP can
// omit whitespace text nodes; indexing ELEMENT children avoids that mismatch.
export function neighbourhoodFromGraph(root, neighbourhood, presence, expired) {
  if(neighbourhood?.schema!=='apc-root-heuristic.v1'||neighbourhood.available!==true||neighbourhood.complete!==true) return null;
  const targetKey=pathKey(neighbourhood.target?.path),regionKey=pathKey(neighbourhood.region?.path);
  if(!targetKey||!regionKey||!below(targetKey,regionKey))return null;
  const nodes=new Map(),wanted=new Set(presence.hosts.map(h=>h.nodeId)),hosts=new Map();
  const stack=[{node:root,path:[],headerFooter:false,linkedIds:[]}];
  let visited=0;const seen=new Set();
  while(stack.length){
    if(expired()||++visited>60_000)return null;
    const {node,path,headerFooter,linkedIds}=stack.pop(); const key=path.join('/');
    if(!node||seen.has(node.backendNodeId)||path.length>400)return null;
    seen.add(node.backendNodeId);
    const a=attrs(node),tag=String(node.nodeName).toUpperCase();
    const chrome=headerFooter||isRootClosureLandmark(tag,effectiveRole(a.role));
    const links=[...linkedIds,...[a['aria-controls'],a['aria-owns']].filter(text).flatMap(x=>x.split(/\s+/u))];
    if(key===targetKey||key===regionKey)nodes.set(key,{node,a});
    if(wanted.has(node.backendNodeId))hosts.set(node.backendNodeId,{key,node,a,chrome,links});
    const elements=(node.children??[]).filter(n=>n.nodeType===1);
    for(let i=elements.length-1;i>=0;i--)stack.push({node:elements[i],path:[...path,`c${i}`],headerFooter:chrome,linkedIds:links});
    // DOM exposes only one open shadow root. Closed/UA descendants are
    // relevant whenever their outer host is; their paths aren't DOM locators.
    for(const [i,shadow] of (node.shadowRoots??[]).entries())
      stack.push({node:shadow,path:[...path,shadow.shadowRootType==='open'?'s0':`opaque${i}`],headerFooter:chrome,linkedIds:links});
    // Frames are always separate document namespaces. Cross-origin/missing
    // frames already fail availability; child roots are conservatively near.
    if(node.contentDocument)stack.push({node:node.contentDocument,path:[...path,'frame'],headerFooter:chrome,linkedIds:links});
  }
  const target=nodes.get(targetKey),region=nodes.get(regionKey);
  if(!target||!region||target.node.nodeName.toUpperCase()!==neighbourhood.target.nodeName?.toUpperCase()
    ||region.node.nodeName.toUpperCase()!==neighbourhood.region.nodeName?.toUpperCase())return null;
  const semantic=n=>isRootClosureSemanticRegion(n.nodeName,effectiveRole(attrs(n).role));
  if(!semantic(region.node))return null;
  return presence.hosts.map(host=>{
    const n=hosts.get(host.nodeId);
    if(!n)throw new Error('unmapped host');
    // All of the enclosing region is included; target ancestors and region
    // siblings are retained too. Header/footer is conservatively unresolved.
    const nearAnswer=below(n.key,regionKey)||below(targetKey,n.key)
      ||below(n.key,targetKey.split('/').slice(0,-1).join('/'))
      ||(text(target.a.id)&&n.links.includes(target.a.id))||n.chrome;
    return {...host,nearAnswer};
  });
}


// The in-page projection's element-tree fence, recomputed from the pierced
// graph in the same canonical order: element children of the document and of
// open shadow roots only; closed and user-agent roots, frame documents,
// template contents and pseudo-elements are not part of the DOM reader's walk.
export function elementTreeFromGraph(root,expired){
  let a=0x811c9dc5,b=0x9747b28c,elements=0;
  const token=t=>{for(let i=0;i<t.length;i++){const c=t.charCodeAt(i);
    a=Math.imul(a^c,16777619)>>>0;b=Math.imul(b^c,0x5bd1e995)>>>0;b=(b^(b>>>15))>>>0;}};
  const stack=[{walk:root}];
  while(stack.length){
    if(expired()||elements>60_000)return null;
    const item=stack.pop();
    if(typeof item.token==='string'){token(item.token);continue;}
    const kids=(Array.isArray(item.walk?.children)?item.walk.children:[]).filter(n=>n?.nodeType===1);
    for(let i=kids.length-1;i>=0;i--){
      const child=kids[i],open=(Array.isArray(child.shadowRoots)?child.shadowRoots:[]).find(r=>r?.shadowRootType==='open');
      stack.push({token:'>|'},{walk:child});
      if(open)stack.push({token:'/s|'},{walk:open},{token:'#s|'});
      stack.push({token:`<${String(child.localName??'')}|`},{count:true});
    }
    if(item.count)elements++;
  }
  return {elements,a,b};
}

// The identity of every frame's document in a Page.getFrameTree reply: frame id,
// loader id, address and parent, in tree order, as one 32-bit digest. The host
// states it before the read (binding.frameTreeEpoch); the worker recomputes it
// from its own two replies that bracket the document read. No event hook.
export function frameTreeDigest(frameReply,expired=()=>false){
  let a=0x811c9dc5,count=0;
  const token=t=>{for(let i=0;i<t.length;i++)a=Math.imul(a^t.charCodeAt(i),16777619)>>>0;};
  const todo=[{tree:frameReply?.frameTree,parentId:''}];
  while(todo.length){
    if(expired()||++count>200)return null;
    const {tree,parentId}=todo.pop(),frame=tree?.frame;
    if(!text(frame?.id)||!text(frame.loaderId)||typeof frame.url!=='string')return null;
    if(tree.childFrames!==undefined&&!Array.isArray(tree.childFrames))return null;
    token(JSON.stringify([frame.id,frame.loaderId,frame.url,frame.urlFragment??'',parentId]));
    const kids=tree.childFrames??[];
    for(let i=kids.length-1;i>=0;i--)todo.push({tree:kids[i],parentId:frame.id});
  }
  return a;
}

// The address of a frame's document as Page.getFrameTree states it: `url` carries no fragment and
// `urlFragment` (with its '#') is stated beside it. The document's whole address is the two together.
export const frameAddress=frame=>typeof frame?.url==='string'
  ?frame.url+(typeof frame.urlFragment==='string'?frame.urlFragment:''):null;
export function inspectFrameTree(frameReply,m,expired){
      const tree=frameReply?.frameTree;
      // CERT r3: the engine's own address for the page includes the fragment; a path or query difference still refuses.
      if(tree?.frame?.id!==m.binding.frameId||frameAddress(tree.frame)!==m.binding.url
        ||frameTreeDigest(frameReply,expired)!==m.binding.frameTreeEpoch)
        throw Object.assign(new Error(),{code:'root_frame_tree_mismatch'});
      const frameOrigins=Object.create(null),frameIds=new Set(),frameParents=new Map(),todo=[{tree,parentId:null}];
      while(todo.length){
        if(expired()||frameIds.size>=200)throw Object.assign(new Error(),{code:'root_frame_tree_budget'});
        const {tree:t,parentId}=todo.pop();
        if(!text(t?.frame?.id)||frameIds.has(t.frame.id))throw Object.assign(new Error(),{code:'root_frame_tree_incomplete'});
        frameIds.add(t.frame.id);frameOrigins[t.frame.id]=t.frame.securityOrigin;
        frameParents.set(t.frame.id,parentId);
        if(t.childFrames!==undefined&&!Array.isArray(t.childFrames))throw Object.assign(new Error(),{code:'root_frame_tree_incomplete'});
        if ((t.childFrames?.length??0)>200) throw Object.assign(new Error(),{code:'root_frame_tree_budget'});
        todo.push(...(t.childFrames??[]).map(child=>({tree:child,parentId:t.frame.id})));
      }

return {frameOrigins,frameIds,frameParents};
}

// What rootPresenceFromGraph says of a child document it could not read (never of the bound document).
const FRAME_DOCUMENT_REASONS=Object.freeze(['unknown_frame_origin','missing_frame_document']);
export function classifyRootClosure(frameReply,docReply,m,start,expired,unavailable){
const {frameOrigins,frameIds,frameParents}=inspectFrameTree(frameReply,m,expired);
      let facts=rootPresenceFromGraph({root:docReply?.root,before:m.binding,after:m.binding,current:m.binding,
        sequence:m.sequence,sessionId:`root-closure:${m.binding.pageId}:${m.sequence}`,
        request:{method:'DOM.getDocument',params:{depth:-1,pierce:true}},frameOrigins,
        clock:'host-monotonic-ms',startedAtMs:start,endedAtMs:rootClosureNow(),expired});
      const counts={closed:facts.hosts.filter(h=>h.rootType==='closed').length,
        open:facts.hosts.filter(h=>h.rootType==='open').length,
        // CERT r4: the browser's own control internals, counted beside the author roots (never listed, never capped).
        userAgent:Number.isSafeInteger(facts.userAgentRoots)?facts.userAgentRoots:0,relevantClosed:0,
        crossOriginFrames:facts.frames.filter(f=>f.classification==='cross-origin').length,
        unavailableFrames:facts.frames.filter(f=>!f.readable).length};
      const represented=new Set(facts.frames.map(f=>f.frameId));
      const missingFrames=[];
      for(const id of frameIds)if(id!==m.binding.frameId&&!represented.has(id)){
        counts.unavailableFrames++;
        const parentId=frameParents.get(id),parentOrigin=effectiveOrigin(frameOrigins[parentId]),origin=effectiveOrigin(frameOrigins[id]);
        const classification=parentOrigin&&origin?(parentOrigin===origin?'same-origin':'cross-origin'):'unreadable';
        if(classification==='cross-origin')counts.crossOriginFrames++;
        missingFrames.push({nodeId:null,frameId:id,parentFrameId:parentId,documentNodeId:null,
          classification,readable:false,available:false,source:'frame-tree-missing-document'});
      }
      for(const f of facts.frames)if(!frameIds.has(f.frameId))counts.unavailableFrames++;
      const hosts=facts.error||facts.capped ? null : neighbourhoodFromGraph(docReply?.root,m.neighbourhood,facts,expired);
      if(hosts)counts.relevantClosed=hosts.filter(h=>h.rootType==='closed'&&h.nearAnswer).length;
      const countsComplete=facts.complete&&[...frameIds].every(id=>id===m.binding.frameId||represented.has(id))
        &&facts.frames.every(f=>frameIds.has(f.frameId));
      // CERT r3. The inventory is of the bound document's own roots (and of every child document this graph
      // holds). A child document that is in another process, of an unknown origin or not readable is a FRAME
      // fact, not a hole in this document's root list: the proof core derives from the in-page reader's frame
      // facts whether that frame element is related to what the proof read, and refuses a related one. Such a
      // frame stays listed (readable:false) with its reason under frameReasons; it no longer makes the bound
      // document's inventory unavailable. A frame element without a native frame id is still a malformed graph.
      const frameReasons=[...facts.reasons.filter(reason=>FRAME_DOCUMENT_REASONS.includes(reason)),
        ...(counts.unavailableFrames?['unavailable_frame']:[])];
      const documentReasons=facts.reasons.filter(reason=>!FRAME_DOCUMENT_REASONS.includes(reason));
      // Same-transaction fence: when the projection supplies its element tree,
      // the pierced graph's must equal it (a mismatch is a changed document).
      // Without one, TCL's facts are unchanged; the R3 measurement join then
      // refuses them as unfenced, so only a fenced snapshot can certify.
      const fence=m.neighbourhood?.structure;
      const tree=fence&&!facts.error&&!facts.capped?elementTreeFromGraph(docReply?.root,expired):null;
      const fenced=!!fence&&!!tree&&tree.elements===fence.elements&&tree.a===fence.a&&tree.b===fence.b;
      const failures=[...documentReasons,...(!hosts?['answer_neighbourhood_unbound']:[]),
        ...(fence&&!fenced?[tree?'closure_structure_changed':'closure_structure_unavailable']:[])];
      const available=documentReasons.length===0&&hosts!==null&&(!fence||fenced);
      facts={...facts,hosts:hosts??facts.hosts,frames:[...facts.frames.map(f=>({...f,available:f.readable})),...missingFrames],
        source:'gated-finish-pierced-graph',revision:m.binding.revision,frameReasons,
        ...(fenced&&facts.frames.length?{frameBindings:frameBindingsFromGraph(docReply?.root,frameIds,expired)}:{}),
        ...(fence?{structureFence:fenced?'element-tree-equal':null,currentComplete:available}:{}),
        available,complete:available,unavailable:!available,certificationEligible:available,reasons:failures};
      if(!available){
        const refusal=unavailable(failures[0]??'root_presence_incomplete',counts);
        return freeze({...refusal,rootPresence:freeze({...facts,certificationEligible:false}),
          reasons:[...new Set([...refusal.reasons,...failures])],countsComplete,relevanceAvailable:hosts!==null});
      }
      return freeze({schema:'apc-root-closure.v1',method:'pierce',rootPresence:freeze(facts),counts,countsComplete,relevanceAvailable:true,

        reasons:[...(counts.relevantClosed?['relevant_closed_root']:[]),
          // User-agent roots are browser-built control internals, not author
          // content; their state is the host element's own IDL state.
          ...(hosts.some(h=>h.nearAnswer&&h.classification==='unreadable'&&h.rootType!=='user-agent')?['relevant_unreadable_root']:[])]});

}
