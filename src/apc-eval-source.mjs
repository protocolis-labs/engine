// Preparation only: parse and compile caller text; never execute it. Module load
// performs no imports or calls. The parser promise is shared by opted-in calls.
let parserPromise;

function parseBody(parse, source) {
  const prefix = 'async function f(){\n';
  const text = prefix + source + '\n}';
  const { program } = parse(text, {
    sourceType: 'script', strictMode: true,
    createParenthesizedExpressions: true, plugins: [], errorRecovery: false,
  });
  if (program.body.length !== 1 || program.directives.length) return null;
  const fn = program.body[0];
  if (fn.type !== 'FunctionDeclaration' || fn.start !== 0 || fn.end !== text.length
    || !fn.async || fn.generator || fn.id?.name !== 'f' || fn.params.length
    || fn.body.type !== 'BlockStatement' || fn.body.start !== prefix.length - 2
    || fn.body.end !== text.length) return null;
  return { statements: fn.body.body.filter(node => node.type !== 'EmptyStatement'), offset: prefix.length };
}

// Recursive structural equality via an explicit stack: long, left-associated
// expressions must not exhaust the JavaScript call stack. Only metadata is ignored.
function sameExpression(left, right) {
  const pending = [[left, right, false]];
  const ignored = new Set(['start', 'end', 'loc', 'range',
    'leadingComments', 'trailingComments', 'innerComments']);
  while (pending.length) {
    const [a, b, extra] = pending.pop();
    if (a === b) continue;
    if (!a || !b || typeof a !== 'object' || typeof b !== 'object') return false;
    if (Array.isArray(a) !== Array.isArray(b)) return false;
    const keys = obj => Object.keys(obj).filter(key => !ignored.has(key) && !(extra && key === 'parenStart'));
    const ak = keys(a), bk = keys(b);
    if (ak.length !== bk.length) return false;
    for (const key of ak) {
      if (!Object.hasOwn(b, key)) return false;
      pending.push([a[key], b[key], key === 'extra']);
    }
  }
  return true;
}

/** Prepare a strict async eval body. maxLength is supplied by the caller's runtime. */
export async function prepareEvalSource(given, { maxLength } = {}) {
  const body = { source: given, form: 'body' };
  const AsyncFunction = (async () => {}).constructor;
  const compiles = source => {
    try { new AsyncFunction('"use strict";\n' + source); return true; }
    catch { return false; }
  };
  // Preserve today's expression rule and exact output, including its newline.
  const expression = `return (${given}\n);`;
  if (compiles(expression)) return { source: expression, form: 'expression' };
  // A body is rewritten only against a limit the caller states (E5).
  if (!Number.isSafeInteger(maxLength) || maxLength < 0) return body;
  try {
    const { parse } = await (parserPromise ??= import('@babel/parser'));
    const before = parseBody(parse, given);
    if (!before || before.statements.some(node => node.type === 'ReturnStatement')) return body;
    const last = before.statements.at(-1);
    if (last?.type !== 'ExpressionStatement') return body;
    const start = last.start - before.offset;
    const end = last.expression.end - before.offset;
    // Exactly two insertions, ten characters total; all original text stays put.
    const source = given.slice(0, start) + 'return (' + given.slice(start, end)
      + '\n)' + given.slice(end);
    if (source.length > maxLength || !compiles(source)) return body;
    const after = parseBody(parse, source);
    if (!after || after.statements.length !== before.statements.length) return body;
    for (let i = 0; i < before.statements.length - 1; i++) {
      const a = before.statements[i], b = after.statements[i];
      if (a.type !== b.type || given.slice(a.start - before.offset, a.end - before.offset)
        !== source.slice(b.start - after.offset, b.end - after.offset)) return body;
    }
    const returned = after.statements.at(-1);
    if (returned.type !== 'ReturnStatement' || returned.argument?.type !== 'ParenthesizedExpression'
      || !sameExpression(last.expression, returned.argument.expression)) return body;
    return { source, form: 'body+auto-return', autoReturnOffset: start };
  } catch {
    // Parser/shape/compilation failures retain the runtime's original body path.
    return body;
  }
}
