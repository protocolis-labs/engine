// COLDSTART (0.10.3): a page function whose text is composed when it is first read.
//
// Page functions composed from several sources (composeSecretPageFunction) were each built and compiled with
// `new Function` when their module loaded: 59 of them at every owner start, about 10 MB of text, 0.12 s of compiling
// alone on a fast Mac, before any page existed. Their only production use is their text, which the driver sends to
// the page (String(fn)). So the text is composed on its first read, and compiled in this process only if the
// function is called here (as a test does on a document built without a page).
//
// What anyone reads is unchanged: String(fn), `${fn}` and fn.toString() give exactly the text the compiled function
// printed, and pageFunctionText(fn) gives it where a caller would use Function.prototype.toString.call (which would
// print this stand-in's own source). name and length are the compiled function's.
const composedText = new WeakMap();
const compiledCompositions = new WeakSet();

export function lazyPageFunction(composeText) {
  let text = null;
  let compiled = null;
  const read = () => (text ??= composeText());
  const real = () => (compiled ??= new Function(`return (${read()});`)());
  const pageFunction = function (...args) { return Reflect.apply(real(), this, args); };
  Object.defineProperties(pageFunction, {
    toString: { value: function toString() { return read(); }, writable: true, configurable: true },
    name: { get: () => real().name, configurable: true },
    length: { get: () => real().length, configurable: true },
  });
  composedText.set(pageFunction, read);
  return pageFunction;
}

/**
 * `new Function(\`return (${text});\`)()` without its compile: for a module's own page function source (a function
 * expression, as text), made when the module loads and sent to the page as text. Never for text that arrives at run
 * time: compiling that here is what proves it is one function expression.
 */
export function pageFunctionOfText(text) {
  return lazyPageFunction(() => text);
}

/**
 * A compiled function with exactly `fn`'s text and no own toString: for a page function that something reads with
 * Function.prototype.toString, whose text must be the same however it is read (actfast36's readers).
 */
export function compiledPageFunction(fn) {
  const text = String(fn);
  const compiled = new Function(`return (${text});`)();
  if (composedText.has(fn)) compiledCompositions.add(compiled);
  return compiled;
}

/** A page function's text: a lazily composed one's composed text; any other function's own source. */
export function pageFunctionText(fn) {
  const read = composedText.get(fn);
  return read === undefined ? Function.prototype.toString.call(fn) : read();
}

export function isComposedPageFunction(fn) {
  return composedText.has(fn) || compiledCompositions.has(fn);
}
