// Whole-set facts required before interpreting any native request sink.
const natives = new Set(['fetch', 'XMLHttpRequest', 'JSON']);
const protectedProperties = new Set(['fetch','XMLHttpRequest','JSON','open','send','setRequestHeader','stringify','toJSON']);
const globals = new Set(['window', 'globalThis', 'self']);
const mutators = new Set(['Object.defineProperty', 'Object.defineProperties', 'Object.assign', 'Reflect.set', 'Reflect.deleteProperty', 'Reflect.defineProperty', 'Object.setPrototypeOf', 'Reflect.setPrototypeOf']);
const nameOf = node => node?.type === 'Identifier' ? node.name : node?.type === 'StringLiteral' ? node.value : null;
export function callSiteIntegrity(entries) {
  let reason = null, currentEntry = null;
  const globalWrites = new Set(), declarations = new Map(), bindingWrites = new Set();
  const urls=new Set(entries.map(entry=>entry.url));
  function imported(source,entry) {
    if(source?.type!=='StringLiteral') {reason='dynamic_code';return;}
    try {if(!/^(?:[./]|https?:\/\/)/u.test(source.value) || !urls.has(new URL(source.value,entry.url).href))reason ??= 'artifact_set_unclosed';}
    catch {reason ??= 'artifact_set_unclosed';}
  }
  function reference(node, scope, seen = new Set()) {
    if (node?.type === 'Identifier') {
      const b = scope.getBinding(node.name);
      if (b?.path.isVariableDeclarator() && !seen.has(b)) {
        seen.add(b);
        const alias = reference(b.path.node.init, b.path.scope, seen);
        if(b.path.node.id.type==='ObjectPattern') {
          const item=b.path.node.id.properties.find(p=>p.value?.type==='Identifier' && p.value.name===node.name);
          const key=item && (!item.computed?nameOf(item.key):item.key.type==='StringLiteral'?item.key.value:null);
          if(alias && key)return alias==='global'?key:`${alias}.${key}`;
        } else if (alias) return alias;
      }
      return globals.has(node.name) ? 'global' : natives.has(node.name) || ['Object','Reflect','eval','Function','setTimeout','setInterval'].includes(node.name) ? node.name : null;
    }
    if(node?.type === 'NewExpression' && reference(node.callee,scope,seen)==='XMLHttpRequest')return 'XMLHttpRequest.instance';
    if (node?.type === 'MemberExpression' || node?.type === 'OptionalMemberExpression') {
      const parent = reference(node.object, scope, seen);
      const key = node.computed ? node.property.type === 'StringLiteral' ? node.property.value : null : nameOf(node.property);
      if (parent === 'global') return key === null ? 'global.*' : globals.has(key) ? 'global' : key;
      return parent ? `${parent}.${key ?? '*'}` : null;
    }
    return null;
  }
  const sensitive = ref => ref && (ref === 'global.*' || natives.has(ref.split('.')[0]) || /^Object\.prototype(?:\.|$)/u.test(ref));
  function markBinding(node,scope,seen=new Set()) {
    while(node?.type==='MemberExpression')node=node.object;
    if(node?.type!=='Identifier')return;
    const b=scope.getBinding(node.name);if(!b || seen.has(b))return;seen.add(b);bindingWrites.add(b);
    if(b.path.isVariableDeclarator() && b.path.node.init?.type==='Identifier')markBinding(b.path.node.init,b.path.scope,seen);
  }
  function write(node, scope) {
    markBinding(node,scope);
    const ref = reference(node, scope);
    if(node?.type==='MemberExpression') {
      const key=node.computed?(node.property.type==='StringLiteral'?node.property.value:null):nameOf(node.property);
      if(key===null || protectedProperties.has(key) && (reference(node.object,scope)!=='global' || !['open','send','setRequestHeader'].includes(key)))reason ??= 'native_sink_unproved';
    }
    if (sensitive(ref)) reason ??= 'native_sink_unproved';
    if (node?.type === 'Identifier' && !scope.getBinding(node.name)) globalWrites.add(node.name);
    if (node?.type === 'Identifier' && currentEntry?.scriptKind==='classic' && scope.getBinding(node.name)?.scope.path.isProgram()) globalWrites.add(node.name);
    if(node?.type==='MemberExpression') {
      let root=node.object;while(root?.type==='MemberExpression')root=root.object;
      if(root?.type==='Identifier' && currentEntry?.scriptKind==='classic' && scope.getBinding(root.name)?.scope.path.isProgram())globalWrites.add(root.name);
    }
    if (node?.type === 'MemberExpression' && reference(node.object,scope) === 'global') {
      const key = node.computed ? node.property.type === 'StringLiteral' ? node.property.value : null : nameOf(node.property);
      globalWrites.add(key ?? '*');
    }
    if (node?.type === 'ObjectPattern') for (const p of node.properties) write(p.value ?? p.argument,scope);
    if (node?.type === 'ArrayPattern') for (const p of node.elements) write(p,scope);
    if (node?.type === 'AssignmentPattern' || node?.type === 'RestElement') write(node.left ?? node.argument,scope);
  }
  function namedMutation(target, key, scope) {
    markBinding(target,scope);
    const ref = reference(target,scope);
    if(key===null || protectedProperties.has(key) && (ref!=='global' || !['open','send','setRequestHeader'].includes(key)))reason ??= 'native_sink_unproved';
    if (ref === 'global') {
      globalWrites.add(key ?? '*');
      if (key === null || natives.has(key) || globals.has(key)) reason ??= 'native_sink_unproved';
    } else if (sensitive(ref)) reason ??= 'native_sink_unproved';
  }
  function constantKey(node,scope,seen=new Set()) {
    if(node?.type==='StringLiteral')return node.value;
    if(node?.type==='BinaryExpression' && node.operator==='+') {const a=constantKey(node.left,scope,seen),b=constantKey(node.right,scope,seen);return a!==null && b!==null?a+b:null;}
    if(node?.type==='Identifier') {const b=scope.getBinding(node.name);if(b?.kind==='const' && !b.constantViolations.length && b.path.isVariableDeclarator() && !seen.has(b)){seen.add(b);return constantKey(b.path.node.init,b.path.scope,seen);}}
    return null;
  }
  function escaped(p,ref) {
    if(!ref)return;
    const parent=p.parentPath;
    if(['setTimeout','setInterval'].includes(ref) && !(parent?.isCallExpression() && parent.node.callee===p.node))reason='dynamic_code';
    if(ref==='global' || natives.has(ref)) {
      const member=parent?.isMemberExpression() && parent.node.object===p.node;
      const call=(parent?.isCallExpression() || parent?.isNewExpression()) && parent.node.callee===p.node;
      const mutationTarget=parent?.isCallExpression() && parent.node.arguments[0]===p.node && mutators.has(reference(parent.node.callee,p.scope));
      if(!member && !call && !mutationTarget)reason ??= 'native_sink_unproved';
    }
    if(mutators.has(ref) && !(parent?.isCallExpression() && parent.node.callee===p.node))reason ??= 'native_sink_unproved';
  }
  for (const entry of entries) {
    currentEntry=entry;
    entry.scriptKind = entry.scriptKind ?? (entry.ast.program.sourceType === 'module' ? 'module' : 'classic');
    if (entry.scriptKind === 'classic') for (const name of Object.keys(entry.program.scope.bindings)) {
      const owners = declarations.get(name) ?? new Set(); owners.add(entry); declarations.set(name,owners);
    }
    entry.program.traverse({
      ImportDeclaration(p) {imported(p.node.source,entry);},
      ExportNamedDeclaration(p) {if(p.node.source)imported(p.node.source,entry);},
      ExportAllDeclaration(p) {imported(p.node.source,entry);},
      Scopable(p) { for (const name of Object.keys(p.scope.bindings)) if (natives.has(name)) reason ??= 'native_sink_unproved'; },
      AssignmentExpression(p) { write(p.node.left,p.scope); },
      UpdateExpression(p) { write(p.node.argument,p.scope); },
      UnaryExpression(p) { if(p.node.operator === 'delete') write(p.node.argument,p.scope); },
      WithStatement() { reason = 'dynamic_code'; },
      ReferencedIdentifier(p) { const ref=reference(p.node,p.scope);escaped(p,ref);if(['__defineGetter__','__defineSetter__'].includes(p.node.name))reason ??= 'native_sink_unproved';if (['eval','Function'].includes(ref)) reason = 'dynamic_code'; },
      'MemberExpression|OptionalMemberExpression'(p) {
        const ref=reference(p.node,p.scope);escaped(p,ref);
        const key=p.node.computed?constantKey(p.node.property,p.scope):nameOf(p.node.property);
        if(['setTimeout','setInterval'].includes(key))escaped(p,key);
        if(['__defineGetter__','__defineSetter__'].includes(key))reason ??= 'native_sink_unproved';
        if (['eval','Function'].includes(ref) || ['eval','Function','constructor'].includes(key) || p.node.computed && ['FunctionExpression','ArrowFunctionExpression'].includes(p.node.object.type)) reason = 'dynamic_code';
        if(p.node.computed && p.node.property.type!=='StringLiteral' && ['global','Object','Reflect'].includes(reference(p.node.object,p.scope)))reason ??= 'native_sink_unproved';
      },
      CallExpression(p) {
        let ref = reference(p.node.callee,p.scope), args = p.node.arguments;
        if(!ref && p.node.callee.type==='MemberExpression') {
          const key=p.node.callee.computed?constantKey(p.node.callee.property,p.scope):nameOf(p.node.callee.property);
          if(['eval','Function','setTimeout','setInterval'].includes(key))ref=key;
        }
        if(p.node.callee.type==='Import')imported(args[0],entry);
        if(ref?.endsWith('.bind') && mutators.has(ref.slice(0,-5))) {namedMutation(args[1],args[2]?.type==='StringLiteral'?args[2].value:null,p.scope);return;}
        if(ref?.endsWith('.call') && mutators.has(ref.slice(0,-5))) {ref=ref.slice(0,-5);args=args.slice(1);}
        else if(ref?.endsWith('.apply') && mutators.has(ref.slice(0,-6))) {
          ref=ref.slice(0,-6);
          if(args[1]?.type!=='ArrayExpression'){reason ??= 'native_sink_unproved';return;}
          args=args[1].elements;
        }
        if(ref==='Reflect.apply' && mutators.has(reference(args[0],p.scope))) {
          ref=reference(args[0],p.scope);
          if(args[2]?.type!=='ArrayExpression'){reason ??= 'native_sink_unproved';return;}
          args=args[2].elements;
        }
        if (['eval','Function'].includes(ref) || (p.node.callee.type === 'Import' && args[0]?.type !== 'StringLiteral')) reason = 'dynamic_code';
        if (['setTimeout','setInterval'].includes(ref)) {
          let callback=args[0];
          if(callback?.type==='Identifier') {const b=p.scope.getBinding(callback.name);callback=b?.constantViolations.length?null:b?.path.isVariableDeclarator()?b.path.node.init:b?.path.node;}
          if(!['FunctionDeclaration','FunctionExpression','ArrowFunctionExpression'].includes(callback?.type))reason='dynamic_code';
        }
        if (!mutators.has(ref)) return;
        if (['Object.assign','Object.defineProperties'].includes(ref)) {
          for (const properties of args.slice(1)) {
            if (properties.type !== 'ObjectExpression') namedMutation(args[0],null,p.scope);
            else for (const property of properties.properties) namedMutation(args[0],property.computed ? property.key?.type === 'StringLiteral' ? property.key.value : null : nameOf(property.key),p.scope);
          }
        } else namedMutation(args[0],args[1]?.type === 'StringLiteral' ? args[1].value : null,p.scope);
      },
    });
    for (const name of Object.keys(entry.program.scope.bindings)) if (natives.has(name)) reason ??= 'native_sink_unproved';
  }
  return { reason, wrapperFixed(entry,binding) {
    if(binding.constantViolations.length || bindingWrites.has(binding))return false;
    if(binding.referencePaths.some(p=>!p.isExportNamedDeclaration() && !p.isExportDefaultDeclaration() && !(p.parentPath.isMemberExpression() && p.parentPath.node.object===p.node)
      && !(p.parentPath.isCallExpression() && p.parentPath.node.callee===p.node) && !p.parentPath.isExportSpecifier()))return false;
    if (entry.scriptKind === 'module' || !binding.scope.path.isProgram()) return true;
    return !globalWrites.has('*') && !globalWrites.has(binding.identifier.name) && (declarations.get(binding.identifier.name)?.size ?? 0) === 1;
  } };
}
