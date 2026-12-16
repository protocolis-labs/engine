import { callSiteIntegrity } from './application-call-site-integrity.mjs';
import { liveCallSite } from './application-call-site-reachability.mjs';
// Closed request syntax. Unknown syntax has no interpretation in this lane.
const functions = new Set(['FunctionDeclaration', 'FunctionExpression', 'ArrowFunctionExpression']);
const verbs = new Set(['get', 'post', 'put', 'patch', 'delete', 'del']);
const authority = /^(?:authorization|cookie|proxy-authorization|x-api-key|.*(?:csrf|xsrf|token|auth|session|secret).*)$/iu;
const publicHeader = /^(?:accept|content-type|x-requested-with)$/iu;
const keyOf = p => !p.computed && p.type === 'ObjectProperty' ? p.key.type === 'Identifier' ? p.key.name : p.key.type === 'StringLiteral' ? p.key.value : null : null;
const string = n => n?.type === 'StringLiteral' ? n.value : null;
const failure = reason => ({ reason });
const parentFunction = p => p.getFunctionParent();

export function closedCallSiteGrammar(entries) {
  const summaries = new Map();
  const integrity = callSiteIntegrity(entries);
  const checks = new Map();
  const invoked = new Set();
  const forwardingCalls = new Set();
  const callSites = new Map();
  const unsupportedReferences = new Set();
  const byUrl = new Map(entries.map(e => [e.url, e]));
  function functionCheck(fn) {
    if (!fn) return null;
    if (checks.has(fn.node)) return checks.get(fn.node);
    let reason = fn.node.generator ? 'control_unsupported' : fn.node.params.some(p => p.type !== 'Identifier') ? 'formal_unsupported' : null;
    const bindings = new Set(fn.node.params.map(p=>fn.scope.getBinding(p.name)).filter(Boolean));
    if ([...bindings].some(b=>b.constantViolations.length)) reason='formal_assigned';
    fn.traverse({
      Identifier(p) { if (p.node.name === 'arguments' && p.isReferencedIdentifier()) reason = 'formal_unsupported'; },
      ObjectPattern() { reason = 'formal_unsupported'; }, ArrayPattern() { reason = 'formal_unsupported'; },
      AssignmentExpression(p) {
        let target=p.get('left'); while(target.isMemberExpression())target=target.get('object');
        if(target.isIdentifier() && bindings.has(target.scope.getBinding(target.node.name)))reason='formal_assigned';
      },
      UpdateExpression(p) {
        let target=p.get('argument'); while(target.isMemberExpression())target=target.get('object');
        if(target.isIdentifier() && bindings.has(target.scope.getBinding(target.node.name)))reason='formal_assigned';
      },
    });
    checks.set(fn.node, reason);
    return reason;
  }
  function literalMember(node, path, seen=new Set()) {
    if (['StringLiteral','NumericLiteral','BooleanLiteral','NullLiteral','BigIntLiteral'].includes(node?.type)) return true;
    if (node?.type==='Identifier') {
      const b=path.scope.getBinding(node.name);
      if (!b || b.constantViolations.length || seen.has(b)) return false;
      if (b.kind==='param') return !functionCheck(b.scope.path);
      if (b.kind!=='const' || !b.path.isVariableDeclarator()) return false;
      seen.add(b); return literalMember(b.path.node.init,b.path,seen);
    }
    if (node?.type==='ObjectExpression') return node.properties.every(p=>keyOf(p)!==null && literalMember(p.value,path,new Set(seen)));
    return node?.type==='ArrayExpression' && node.elements.every(n=>n && n.type!=='SpreadElement' && literalMember(n,path,new Set(seen)));
  }
  function inert(node, path, seen=new Set()) {
    if (['StringLiteral','NumericLiteral','BooleanLiteral','NullLiteral','BigIntLiteral'].includes(node?.type)) return true;
    if (node?.type==='Identifier') {
      const b=path.scope.getBinding(node.name);
      if (!b || b.constantViolations.length || seen.has(b)) return false;
      if (b.kind==='param') return !functionCheck(b.scope.path);
      if (b.kind!=='const' || !b.path.isVariableDeclarator()) return false;
      seen.add(b); return inert(b.path.node.init,b.path,seen);
    }
    if (['ObjectExpression','ArrayExpression'].includes(node?.type)) return literalMember(node,path,seen);
    if (node?.type==='BinaryExpression' && node.operator==='+' && argumentFormals(node,path).length===0) return inert(node.left,path,new Set(seen)) && inert(node.right,path,new Set(seen));
    return node?.type==='TemplateLiteral' && node.quasis.every(q=>typeof q.value.cooked==='string')
      && node.expressions.every(n=>inert(n,path,new Set(seen)));
  }
  function inertDeclaration(statement,path,program=false) {
    if (program && ['FunctionDeclaration','ImportDeclaration'].includes(statement.type)) return true;
    if (program && statement.type==='ExportNamedDeclaration') return !statement.declaration || inertDeclaration(statement.declaration,path,true);
    return statement.type==='VariableDeclaration' && statement.kind==='const' && statement.declarations.every(d=>d.id.type==='Identifier'
      && (inert(d.init,path) || (program && functions.has(d.init?.type))));
  }
  function straightCall(path) {
    let p=path;
    while(p.parentPath?.isMemberExpression() && !p.parentPath.node.computed && p.parentPath.node.object===p.node
      && ['then','catch','finally'].includes(p.parentPath.node.property.name) && p.parentPath.parentPath?.isCallExpression()
      && p.parentPath.parentPath.node.callee===p.parentPath.node)p=p.parentPath.parentPath;
    if(p.parentPath?.isAwaitExpression())p=p.parentPath;
    if(p.parentPath?.isArrowFunctionExpression() && p.parentPath.node.body===p.node)return true;
    if(p.parentPath?.isReturnStatement() || p.parentPath?.isExpressionStatement())p=p.parentPath;
    else if(p.parentPath?.isVariableDeclarator() && p.parentPath.node.init===p.node && p.parentPath.node.id.type==='Identifier') {
      const declaration=p.parentPath, group=declaration.parentPath;
      if(group.node.kind!=='const' || group.node.declarations.slice(0,group.node.declarations.indexOf(declaration.node)).some(d=>!inert(d.init,path)))return false;
      p=group;
    } else return false;
    const fn=parentFunction(path), block=p.parentPath;
    if (!(block?.isBlockStatement() || block?.isProgram()) || (fn ? block.node!==fn.node.body : !block.isProgram())) return false;
    return block.node.body.slice(0,block.node.body.indexOf(p.node)).every(previous=>inertDeclaration(previous,path,block.isProgram()));
  }
  function closedReferences(binding) {
    let firstSink=Infinity;
    for(const ref of binding.referencePaths) {
      const call=ref.findParent(p=>p.isCallExpression() && ((p.node.callee.type==='Identifier' && p.node.callee.name==='fetch') || ['open','send'].includes(p.node.callee.property?.name)));
      if(call)firstSink=Math.min(firstSink,call.node.end);
    }
    return binding.referencePaths.every(ref=>{
      if(ref.node.start>firstSink)return true;
      let p=ref;
      const declaration=ref.findParent(q=>q.isVariableDeclarator());
      if(declaration && declaration.parentPath.node.kind==='const' && inert(declaration.node.init,declaration))return true;
      while(p.parentPath?.isBinaryExpression({operator:'+'}) || p.parentPath?.isTemplateLiteral()
        || p.parentPath?.isArrayExpression() || p.parentPath?.isObjectProperty() && keyOf(p.parentPath.node)!==null && p.parentPath.node.value===p.node
        || p.parentPath?.isObjectExpression())p=p.parentPath;
      let call=p.parentPath;
      if(call?.isCallExpression() && call.node.callee.type==='MemberExpression' && !call.node.callee.computed
        && call.node.callee.object.name==='JSON' && call.node.callee.property.name==='stringify' && call.node.arguments.length===1) {
        p=call; call=p.parentPath;
      }
      if(call?.isObjectProperty() && keyOf(call.node)==='body') {p=call.parentPath;call=p.parentPath;}
      if(!call?.isCallExpression() || !call.node.arguments.includes(p.node))return false;
      const c=call.node.callee;
      if(c.type==='Identifier' && c.name==='fetch' && !call.scope.getBinding('fetch'))return straightCall(call);
      if(c.type==='MemberExpression' && !c.computed && ['open','send'].includes(c.property.name)) {
        const b=call.scope.getBinding(c.object.name);
        return b?.path.node.init?.type==='NewExpression' && b.path.node.init.callee.name==='XMLHttpRequest' && call.parentPath.isExpressionStatement();
      }
      const entry=entries.find(e=>e.program.node===call.scope.getProgramParent().path.node);
      const target=resolve(entry,call,c), summary=target && (target.reason?failure(target.reason):summarize(target.entry,target.fn));
      return !!summary?.network && !summary.reason && straightCall(call);
    });
  }
  function formal(node, path) {
    if (node?.type !== 'Identifier') return null;
    const binding = path.scope.getBinding(node.name);
    const fn = parentFunction(path);
    if (!fn || binding?.kind !== 'param' || binding.scope.path.node !== fn.node || binding.constantViolations.length || functionCheck(fn)) return null;
    return { binding, param: fn.node.params.indexOf(binding.identifier) };
  }
  function address(node, path, seen=new Set()) {
    if (node?.type === 'StringLiteral') return [{lit:node.value}];
    const f = formal(node, path);
    if (f) return [{param:f.param, binding:f.binding}];
    if(node?.type==='Identifier') {
      const b=path.scope.getBinding(node.name);
      if(b?.kind==='const' && b.path.isVariableDeclarator() && !b.constantViolations.length && !seen.has(b) && inert(b.path.node.init,b.path)) {
        seen.add(b); return address(b.path.node.init,b.path,seen)?.map(part=>({...part,sourceValue:true}));
      }
    }
    if (node?.type === 'TemplateLiteral') {
      const parts = [];
      for (let i=0;i<node.quasis.length;i++) {
        if (typeof node.quasis[i].value.cooked !== 'string') return null;
        parts.push({lit:node.quasis[i].value.cooked});
        if (i < node.expressions.length) {
          const expression = node.expressions[i];
          const inner = address(expression,path); if (!inner) return null; parts.push(...inner.map(part=>({...part,sourceValue:true})));
        }
      }
      return parts;
    }
    if (node?.type === 'BinaryExpression' && node.operator === '+') {
      const left = address(node.left,path), right = address(node.right,path);
      // Require a literal before any formal: no arithmetic or coercion inference.
      if (!left || !right || typeof left[0]?.lit !== 'string') return null;
      return [...left,...right.map(part=>({...part,sourceValue:true}))];
    }
    return null;
  }
  function body(node,path) {
    if (!node) return null;
    const raw = formal(node,path);
    if (raw) return failure('body_encoding_unknown');
    if(node.type==='NullLiteral')return null;
    if(['StringLiteral','NumericLiteral','BooleanLiteral','BigIntLiteral'].includes(node.type))return {encoding:'raw',literal:String(node.value)};
    if (node.type === 'CallExpression' && node.callee.type === 'MemberExpression' && !node.callee.computed
      && node.callee.object.type === 'Identifier' && node.callee.object.name === 'JSON' && !path.scope.getBinding('JSON')
      && node.callee.property.name === 'stringify' && node.arguments.length === 1) {
      const json = formal(node.arguments[0],path);
      if (json) return {index:json.param,binding:json.binding,encoding:'json'};
      const shape = jsonContainer(node.arguments[0],path);
      if (shape) return {encoding:'json',fields:shape.type==='ObjectExpression'?shape.properties.map(keyOf):[],bindings:argumentFormals(shape,path)};
    }
    return failure('body_encoding_unknown');
  }
  function headers(node) {
    if (!node) return {headers:[]};
    if (node.type !== 'ObjectExpression') return failure('header_unsupported');
    const result = [], seen = new Set();
    for (const p of node.properties) {
      const key = keyOf(p)?.toLowerCase();
      if (!key) return failure('header_unsupported');
      if (authority.test(key)) return failure('authority_header');
      if (!publicHeader.test(key) || seen.has(key) || string(p.value) === null || /[\r\n\0]/u.test(p.value.value)) return failure('header_unsupported');
      seen.add(key); result.push({name:key,value:p.value.value});
    }
    return {headers:result};
  }
  function fetchSink(path) {
    const reason = functionCheck(parentFunction(path)); if (reason) return failure(reason);
    if (!straightCall(path)) return failure('control_unsupported');
    if (path.node.arguments.length > 2 || path.node.arguments.some(a=>a.type === 'SpreadElement')) return failure('init_unresolved');
    const url = address(path.node.arguments[0],path); if (!url) return failure('url_unresolved');
    const init = path.node.arguments[1];
    let method = 'GET', data = null, h = {headers:[]};
    if (init) {
      if (init.type !== 'ObjectExpression') return failure('init_unresolved');
      const seen = new Set();
      for (const p of init.properties) {
        const key = keyOf(p);
        if (!['method','headers','body'].includes(key) || seen.has(key)) return failure('init_unresolved');
        seen.add(key);
        if (key === 'method') { if (string(p.value) === null) return failure('method_unresolved'); method = string(p.value); }
        if (key === 'headers') { h=headers(p.value); if(h.reason)return h; }
        if (key === 'body') { data=body(p.value,path); if(data?.reason)return data; }
      }
    }
    if (!/^(GET|POST|PUT|PATCH|DELETE)$/u.test(method)) return failure('method_unresolved');
    if (method === 'GET' && data) return failure('body_on_read');
    return {sink:'fetch',url,method:{lit:method},body:data,headers:h.headers,headerNames:h.headers.map(h=>h.name),
      credentials:'same-origin',authorityValuesPresent:h.headers.some(h=>authority.test(h.name)),dependencies:[]};
  }
  function xhrSink(binding, fn) {
    if (!fn) return failure('xhr_binding_unsupported');
    const declaration = binding.path;
    if (binding.constantViolations.length || declaration.node.type !== 'VariableDeclarator' || declaration.node.id.type !== 'Identifier'
      || declaration.node.init?.type !== 'NewExpression' || declaration.node.init.callee?.name !== 'XMLHttpRequest'
      || declaration.scope.getBinding('XMLHttpRequest') || declaration.node.init.arguments.length || parentFunction(declaration)?.node !== fn?.node) return failure('xhr_binding_unsupported');
    const reason = functionCheck(fn); if (reason) return failure(reason);
    const calls=[];
    for (const ref of binding.referencePaths) {
      const member=ref.parentPath, call=member.parentPath;
      if (parentFunction(ref)?.node !== fn.node || !member.isMemberExpression() || member.node.computed || member.node.object !== ref.node
        || !call.isCallExpression() || call.node.callee !== member.node || call.node.arguments.some(a=>a.type==='SpreadElement')
        || !['open','send','setRequestHeader'].includes(member.node.property.name)) return failure('xhr_binding_unsupported');
      // The three operations must be unconditional statements in this function body.
      if (!call.parentPath.isExpressionStatement() || call.parentPath.parentPath.node !== fn.node.body) return failure('control_unsupported');
      calls.push({name:member.node.property.name,path:call});
    }
    calls.sort((a,b)=>a.path.node.start-b.path.node.start);
    const opens=calls.filter(c=>c.name==='open'), sends=calls.filter(c=>c.name==='send');
    if (!sends.length) return failure('xhr_send_missing');
    if (opens.length!==1 || sends.length!==1 || calls[0]!==opens[0] || calls.at(-1)!==sends[0]) return failure('xhr_binding_unsupported');
    const open=opens[0].path, send=sends[0].path, args=open.node.arguments;
    const statements=fn.node.body.body.slice(0,fn.node.body.body.indexOf(send.parentPath.node));
    if(declaration.parentPath.node.kind!=='const' || declaration.parentPath.node.declarations.length!==1
      || statements.some(s=>s!==declaration.parentPath.node && !calls.some(c=>c.path.parentPath.node===s) && !inertDeclaration(s,send)))return failure('control_unsupported');
    if (args.length<2 || args.length>3 || (args.length===3 && !(args[2].type==='BooleanLiteral' && args[2].value))) return failure('xhr_binding_unsupported');
    const method=string(args[0]); if(!/^(GET|POST|PUT|PATCH|DELETE)$/u.test(method??''))return failure('method_unresolved');
    const url=address(args[1],open); if(!url)return failure('url_unresolved');
    const hh=[], seen=new Set();
    for(const c of calls.filter(c=>c.name==='setRequestHeader')) {
      const [n,v]=c.path.node.arguments, name=string(n)?.toLowerCase();
      if(name && authority.test(name))return failure('authority_header');
      if(c.path.node.arguments.length!==2 || !name || !publicHeader.test(name) || seen.has(name) || string(v)===null || /[\r\n\0]/u.test(v.value))return failure('header_unsupported');
      seen.add(name); hh.push({name,value:v.value});
    }
    if(send.node.arguments.length>1)return failure('body_encoding_unknown');
    const data=body(send.node.arguments[0],send); if(data?.reason)return data;
    if(method==='GET' && data)return failure('body_on_read');
    return {sink:'xhr',url,method:{lit:method},body:data,headers:hh,headerNames:hh.map(h=>h.name),credentials:'same-origin',
      authorityValuesPresent:hh.some(h=>authority.test(h.name)),dependencies:[],path:send};
  }
  function resolve(entry,path,callee,seen=new Set()) {
    if(callee?.type==='MemberExpression' && (!callee.computed || callee.property.type==='StringLiteral')) {
      const name=callee.computed?callee.property.value:callee.property.name;
      const object=resolveObject(entry,path,callee.object,new Set(seen));
      if(!object)return null;
      const property=object.get('properties').find(p=>!p.node.computed && (p.node.key.name??p.node.key.value)===name);
      if(property?.isObjectMethod() && property.node.kind==='method')return {entry,fn:property};
      if(property?.isObjectProperty() && functions.has(property.node.value.type))return {entry,fn:property.get('value')};
      return null;
    }
    if(callee?.type!=='Identifier')return null;
    const b=path.scope.getBinding(callee.name); if(!b || seen.has(b))return null;
    if(!integrity.wrapperFixed(entry,b))return {entry,fn:b.path,reason:'wrapper_identity_unproved'};
    if(b.constantViolations.length)return null;
    seen.add(b);
    if(functions.has(b.path.node.type))return {entry,fn:b.path};
    if(b.path.isVariableDeclarator() && functions.has(b.path.node.init?.type))return {entry,fn:b.path.get('init')};
    if(b.path.isImportSpecifier()) {
      const source=b.path.parentPath.node.source.value;
      let other; try{other=byUrl.get(new URL(source,entry.url).href);}catch{return null;}
      const imported=b.path.node.imported.name;
      const local=other?.exports.get(imported), next=local && other.program.scope.getBinding(local);
      if(next)return resolve(other,next.path,{type:'Identifier',name:local},seen);
    }
    return null;
  }
  function resolveObject(entry,path,node,seen) {
    if(node?.type==='Identifier') {
      const b=path.scope.getBinding(node.name);
      if(!b || seen.has(b) || b.kind!=='const' || !b.path.isVariableDeclarator()
        || b.constantViolations.length || !integrity.wrapperFixed(entry,b))return null;
      seen.add(b);const init=b.path.get('init');
      return init.isObjectExpression() && fixedMethodContainer(init.node)?init:null;
    }
    if(node?.type==='MemberExpression' && (!node.computed || node.property.type==='StringLiteral')) {
      const object=resolveObject(entry,path,node.object,seen), name=node.computed?node.property.value:node.property.name;
      const property=object?.get('properties').find(p=>!p.node.computed && (p.node.key.name??p.node.key.value)===name);
      return property?.isObjectProperty() && property.get('value').isObjectExpression()?property.get('value'):null;
    }
    return null;
  }
  // The sink owns serialization. At a caller, only a literal JSON container or
  // its single immutable binding has a known container type; never infer one
  // from a constructor, a call, spread or conditional expression.
  function jsonShape(n) {
    if(['StringLiteral','NumericLiteral','BooleanLiteral','NullLiteral'].includes(n?.type))return true;
    if(n?.type==='ArrayExpression')return n.elements.every(jsonShape);
    if(n?.type==='ObjectExpression')return n.properties.every(p=>keyOf(p)!==null && jsonShape(p.value));
    return false;
  }
  function jsonContainer(node,path,seen=new Set()) {
    if (['ObjectExpression','ArrayExpression'].includes(node?.type)) return inert(node,path)?node:null;
    if (node?.type!=='Identifier') return null;
    const b=path.scope.getBinding(node.name);
    if (b?.kind!=='const' || !b.path.isVariableDeclarator() || b.constantViolations.length || seen.has(b)) return null;
    seen.add(b); return jsonContainer(b.path.node.init,b.path,seen);
  }
  function argumentFormals(node,path,seen=new Set()) {
    const found=new Set();
    function visit(n,scopePath) {
      if(!n || typeof n!=='object')return;
      if(n.type==='Identifier') {
        const binding=scopePath.scope.getBinding(n.name);
        if(binding?.kind==='param' && binding.scope.path.node===parentFunction(path)?.node)found.add(binding);
        else if(binding?.kind==='const' && binding.path.isVariableDeclarator() && !seen.has(binding)) {
          seen.add(binding);visit(binding.path.node.init,binding.path);
        }
        return;
      }
      for(const [key,value] of Object.entries(n)) {
        if(['loc','start','end','extra'].includes(key) || functions.has(n.type) && ['params','id'].includes(key)
          || key==='key' && !n.computed || key==='property' && !n.computed)continue;
        if(Array.isArray(value))value.forEach(child=>visit(child,scopePath));else if(value && typeof value==='object')visit(value,scopePath);
      }
    }
    visit(node,path);return [...found];
  }
  function inputs(summary) {
    return new Set([...(summary.url??[]).filter(p=>p.param!==undefined).map(p=>p.param),
      ...(summary.body?.index!==undefined?[summary.body.index]:[]),
      ...(summary.body?.bindings??[]).map(b=>b.scope.path.node.params.indexOf(b.identifier))]);
  }
  function forwards(summary,path) {
    return [...inputs(summary)].some(index=>argumentFormals(path.node.arguments[index],path).length>0);
  }
  function bodyActual(node,path,encoding) {
    if(encoding==='raw')return node?.type==='StringLiteral'?node:null;
    if(['StringLiteral','NumericLiteral','BooleanLiteral','NullLiteral','ObjectExpression','ArrayExpression'].includes(node?.type))return jsonShape(node)?node:null;
    if(node?.type!=='Identifier')return null;
    const b=path.scope.getBinding(node.name);
    if(b?.kind!=='const' || !b.path.isVariableDeclarator() || b.constantViolations.length || b.referencePaths.length!==1
      || b.referencePaths[0].parentPath.node!==path.node || !['ObjectExpression','ArrayExpression'].includes(b.path.node.init?.type))return null;
    return jsonShape(b.path.node.init)?b.path.node.init:null;
  }
  function apply(summary,path) {
    if(summary.reason)return summary;
    if(summary.body?.binding && summary.url.some(p=>p.binding===summary.body.binding))return failure('body_argument_unsupported');
    if(!straightCall(path))return failure('control_unsupported');
    if(path.node.arguments.some(a=>a.type==='SpreadElement'))return failure('init_unresolved');
    if(path.node.arguments.some(a=>!inert(a,path) && !jsonShape(a)))return failure('body_argument_unsupported');
    const reason=functionCheck(parentFunction(path)); if(reason)return failure(reason);
    const url=[], actualTokens=new Map();
    for(const part of summary.url) {
      if(part.param===undefined){url.push(part);continue;}
      if(!summary.url.some((p,i)=>i<summary.url.indexOf(part) && typeof p.lit==='string' && p.lit.length))return failure('url_dynamic_root');
      const actual=address(path.node.arguments[part.param],path); if(!actual)return failure('url_unresolved');
      if(actual.some(p=>typeof p.lit==='string' && /[\/\\;?#%\s]/u.test(p.lit)))return failure('url_unresolved');
      if(!actualTokens.has(part.param))actualTokens.set(part.param,{referencePaths:[]});
      const token=actualTokens.get(part.param);
      url.push(...actual.map(p=>typeof p.lit==='string' && p.lit!=='' ? {binding:token,sourceValue:true} : p));
    }
    let data=summary.body;
    if(data?.index!==undefined) {
      const actual=path.node.arguments[data.index], f=formal(actual,path);
      if(f)data={...data,index:f.param,binding:f.binding};
      else {
        const typed=jsonContainer(actual,path) ?? bodyActual(actual,path,data.encoding);
        if(!typed)return failure('body_argument_unsupported');
        data={encoding:data.encoding,fields:typed.type==='ObjectExpression'?typed.properties.map(keyOf):[],bindings:argumentFormals(typed,path)};
      }
    } else if(data?.bindings?.length) {
      data={...data,bindings:[...new Set(data.bindings.flatMap(b=>argumentFormals(path.node.arguments[b.scope.path.node.params.indexOf(b.identifier)],path)))]};
    }
    return {...summary,url,body:data};
  }
  function summarize(entry,fn,depth=0) {
    if(summaries.has(fn.node))return summaries.get(fn.node);
    summaries.set(fn.node,failure('sink_unresolved'));
    if(depth>12)return failure('sink_unresolved');
    const sinks=[], xhrs=new Set();
    fn.traverse({
      Function(p){p.skip();},
      CallExpression(p){
        const c=p.node.callee;
        if(c.type==='Identifier' && c.name==='fetch') {sinks.push(p.scope.getBinding('fetch')?failure('sink_unresolved'):fetchSink(p));return;}
        if(c.type==='MemberExpression' && c.object.type==='Identifier') {
          const b=p.scope.getBinding(c.object.name);
          if(b?.path.node.init?.type==='NewExpression' && b.path.node.init.callee?.name==='XMLHttpRequest') {
            if(!xhrs.has(b)){xhrs.add(b);sinks.push(xhrSink(b,fn));}return;
          }
        }
        const callee=resolve(entry,p,c);
        if(callee && callee.fn.node!==fn.node) {
          const inner=callee.reason?{...failure(callee.reason),network:true}:summarize(callee.entry,callee.fn,depth+1);
          if(inner.network)sinks.push(apply(inner,p));
        }
      },
    });
    const s=sinks.length===1?sinks[0]:failure('sink_unresolved');
    if (!s.reason && [...s.url.filter(p=>p.binding).map(p=>p.binding), ...(s.body?.binding?[s.body.binding]:[])].some(b=>!closedReferences(b))) s.reason='formal_unsupported';
    const result={...s,network:sinks.length>0,dependencies:[...(s.dependencies??[]),{url:entry.url,bodySha256:entry.bodySha256}]};
    summaries.set(fn.node,result);return result;
  }
  for (const entry of entries) entry.program.traverse({
    CallExpression(path) {
      const c=path.node.callee;
      const target=resolve(entry,path,c);
      if(target) {
        const sites=callSites.get(target.fn.node)??[];sites.push(path);callSites.set(target.fn.node,sites);
        const summary=target.reason?null:summarize(target.entry,target.fn);
        if(summary && liveCallSite(path) && forwards(summary,path)) {
          invoked.add(target.fn.node);forwardingCalls.add(path.node);
        }
      }
      if(c.type==='MemberExpression' && ['call','apply','bind'].includes(c.property?.name)) {
        const target=resolve(entry,path,c.object);if(target){invoked.add(target.fn.node);unsupportedReferences.add(target.fn.node);}
      }
    },
    ReferencedIdentifier(path) {
      const target=resolve(entry,path,path.node);if(!target)return;
      if(!(path.parentPath.isCallExpression() && path.parentPath.node.callee===path.node) && !path.parentPath.isExportSpecifier())unsupportedReferences.add(target.fn.node);
    },
  });
  // Nested callbacks have no closed invocation path in this grammar.
  function fixedMethodContainer(node) {
    const keys=new Set();
    return node.properties.every(p=>{
      const key=!p.computed && (p.key?.type==='Identifier'?p.key.name:p.key?.type==='StringLiteral'?p.key.value:null);
      if(key===false || key===null || keys.has(key))return false;keys.add(key);
      if(p.type==='ObjectMethod')return p.kind==='method';
      return p.type==='ObjectProperty' && (functions.has(p.value.type) || ['StringLiteral','NumericLiteral','BooleanLiteral','NullLiteral','BigIntLiteral'].includes(p.value.type)
        || p.value.type==='ObjectExpression' && fixedMethodContainer(p.value));
    });
  }
  function enclosingPrefix(fn) {
    if(!fn)return true;
    let p=fn;
    while(p.parentPath) {
      const parent=p.parentPath;
      if(parent.isProgram())return true;
      if(parent.isObjectExpression() && !fixedMethodContainer(parent.node))return false;
      if(!['ExportNamedDeclaration','ExportDefaultDeclaration','VariableDeclaration','VariableDeclarator','ObjectExpression','ObjectProperty'].includes(parent.node.type))return false;
      p=parent;
    }
    return false;
  }
  const candidates=[];
  for(const entry of entries) entry.program.traverse({
    OptionalCallExpression(path) { candidates.push({entry,path,lowered:failure('control_unsupported'),closure:'native_fetch'}); },
    CallExpression(path) {
      const c=path.node.callee, fn=parentFunction(path);
      let result=null, closure='native_fetch';
      if(c.type==='Identifier' && c.name==='fetch') {
        result=path.scope.getBinding('fetch')?failure('sink_unresolved'):fetchSink(path);
      } else if(c.type==='MemberExpression' && c.object.type==='Identifier') {
        const b=path.scope.getBinding(c.object.name);
        if(b?.path.node.init?.type==='NewExpression' && b.path.node.init.callee?.name==='XMLHttpRequest') {
          const s=xhrSink(b,fn);
          result=c.property.name==='send'?s:failure(s.reason??'sink_configuration');
        }
      }
      if(!result) {
        const resolved=resolve(entry,path,c), summary=resolved?(resolved.reason?{...failure(resolved.reason),network:true}:summarize(resolved.entry,resolved.fn)):null;
        if(summary?.network) {
          // Concrete callers supply values; only a forwarding formal extends the entry-to-sink grammar.
          if(!summary.reason && !forwards(summary,path))return;
          result=apply(summary,path);closure='wrapper';
        }
        else if(c.type==='MemberExpression' && verbs.has(c.property?.name?.toLowerCase()))result=failure('sink_unresolved');
      }
      if(!result)return;
      if(!result.reason && fn && (!enclosingPrefix(fn) || unsupportedReferences.has(fn.node)))result=failure('control_unsupported');
      if(!result.reason && result.body?.binding && result.url.some(p=>p.binding===result.body.binding))result=failure('body_argument_unsupported');
      if(integrity.reason)result=failure(integrity.reason);
      const owner=fn?.findParent(p=>p.isVariableDeclarator());
      const classOwner=fn?.findParent(p=>p.isClassDeclaration());
      const ownName=fn?.node.id?.name ?? owner?.node.id?.name ?? classOwner?.node.id?.name;
      const own=ownName && (classOwner?.parentPath.scope ?? fn.scope).getBinding(ownName);
      if(!result.reason && !integrity.reason && own && !integrity.wrapperFixed(entry,own))result=failure('wrapper_identity_unproved');
      if (!result.reason && result.sink!=='xhr' && !straightCall(path)) result=failure('control_unsupported');
      if (!result.reason && [...result.url.filter(p=>p.binding).map(p=>p.binding), ...(result.body?.binding?[result.body.binding]:[])].some(b=>!closedReferences(b))) result=failure('formal_unsupported');
      if (!result.reason && fn && invoked.has(fn.node)
        && !(callSites.get(fn.node)??[]).some(site=>liveCallSite(site)&&!forwardingCalls.has(site.node))) result=failure('wrapper_call_required');
      if (!result.reason && fn && callSites.has(fn.node) && !callSites.get(fn.node).some(liveCallSite)) result=failure('control_unsupported');
      // A destination rooted in a formal needs a source call with a fixed root.
      if(!result.reason && typeof result.url.filter(p=>p.lit!=='')[0]?.lit!=='string')result=failure('url_dynamic_root');
      candidates.push({entry,path,lowered:result,closure});
    },
  });
  candidates.setRefusal=integrity.reason;
  return candidates;
}
