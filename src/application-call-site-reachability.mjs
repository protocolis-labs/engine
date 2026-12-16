// Syntactic liveness only; conditional guards do not certify execution.
const unknown = Symbol('unknown');
function constant(node) {
  if (['BooleanLiteral', 'StringLiteral', 'NumericLiteral'].includes(node?.type)) return node.value;
  if (node?.type === 'NullLiteral') return null;
  if (node?.type === 'Identifier' && node.name === 'undefined') return undefined;
  if (node?.type === 'UnaryExpression' && node.operator === 'void') return undefined;
  if (node?.type === 'UnaryExpression' && node.operator === '!') {
    const value = constant(node.argument); return value === unknown ? unknown : !value;
  }
  if (node?.type === 'BinaryExpression') {
    const left = constant(node.left), right = constant(node.right);
    if (left === unknown || right === unknown) return unknown;
    if (node.operator === '===') return left === right;
    if (node.operator === '!==') return left !== right;
    if (node.operator === '<') return left < right;
    if (node.operator === '<=') return left <= right;
    if (node.operator === '>') return left > right;
    if (node.operator === '>=') return left >= right;
  }
  if (node?.type === 'LogicalExpression') {
    const left = constant(node.left);
    if (left === unknown) return unknown;
    if (node.operator === '&&') return left ? constant(node.right) : left;
    if (node.operator === '||') return left ? left : constant(node.right);
  }
  return unknown;
}
const truth = node => { const value = constant(node); return value === unknown ? null : Boolean(value); };

// Track switch-local breaks separately: they resume after the switch.
function sequence(nodes) {
  let outcomes = new Set(['normal']);
  for (const node of nodes) {
    if (!outcomes.has('normal')) break;
    outcomes.delete('normal');
    for (const result of completion(node)) outcomes.add(result);
  }
  return outcomes;
}
function switchStart(node) {
  const value = constant(node.discriminant);
  if (value === unknown) return null;
  let fallback = -1;
  for (let i = 0; i < node.cases.length; i++) {
    const test = node.cases[i].test;
    if (!test) { fallback = i; continue; }
    const candidate = constant(test);
    if (candidate === unknown) return null;
    if (candidate === value) return i;
  }
  return fallback;
}
function completion(node) {
  if (!node) return new Set(['normal']);
  if (['ReturnStatement', 'ThrowStatement'].includes(node.type)) return new Set(['exit']);
  if (node.type === 'BreakStatement') return new Set([node.label ? `break:${node.label.name}` : 'break']);
  if (node.type === 'ContinueStatement') return new Set([node.label ? `continue:${node.label.name}` : 'continue']);
  if (node.type === 'BlockStatement') return sequence(node.body);
  if (node.type === 'LabeledStatement') {
    const result = completion(node.body);
    if (result.delete(`break:${node.label.name}`)) result.add('normal');
    if (result.delete(`continue:${node.label.name}`)) result.add('normal');
    return result;
  }
  if (node.type === 'IfStatement') {
    const condition = truth(node.test);
    if (condition === true) return completion(node.consequent);
    if (condition === false) return completion(node.alternate);
    return new Set([...completion(node.consequent), ...completion(node.alternate)]);
  }
  if (node.type === 'SwitchStatement') {
    const start = switchStart(node);
    if (start === null || start === -1) return new Set(['normal']);
    const result = sequence(node.cases.slice(start).flatMap(item => item.consequent));
    if (result.delete('break')) result.add('normal');
    return result;
  }
  if (node.type === 'TryStatement' && !node.handler && node.finalizer) {
    const final = completion(node.finalizer);
    if (!final.delete('normal')) return final;
    return new Set([...final, ...completion(node.block)]);
  }
  return new Set(['normal']);
}
const abrupt = node => !completion(node).has('normal');

export function liveCallSite(path) {
  for (let child = path; child.parentPath && !child.parentPath.isFunction(); child = child.parentPath) {
    const parent = child.parentPath, node = parent.node;
    if (parent.isBlockStatement() || parent.isProgram()) {
      if (node.body.slice(0, node.body.indexOf(child.node)).some(abrupt)) return false;
    }
    if (['IfStatement', 'ConditionalExpression'].includes(node.type)) {
      const condition = truth(node.test);
      if (child.node === node.consequent && condition === false || child.node === node.alternate && condition === true) return false;
    }
    if (['WhileStatement', 'ForStatement'].includes(node.type) && child.node === node.body && truth(node.test) === false) return false;
    if (parent.isSwitchCase() && parent.parentPath?.isSwitchStatement()) {
      const statement = parent.parentPath.node, start = switchStart(statement), index = statement.cases.indexOf(parent.node);
      if (start !== null && (start < 0 || index < start || !sequence(statement.cases.slice(start, index).flatMap(item => item.consequent)).has('normal'))) return false;
      if (parent.node.consequent.slice(0, parent.node.consequent.indexOf(child.node)).some(abrupt)) return false;
    }
    if (node.type === 'LogicalExpression' && child.node === node.right) {
      if (node.operator === '&&' && truth(node.left) === false || node.operator === '||' && truth(node.left) === true) return false;
    }
  }
  return true;
}
