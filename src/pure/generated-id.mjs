// Generated identifiers carry framework bookkeeping, not a name a person reads.
// Self-contained rules and data are serialized into the shared page reader.
export function generatedId(value) {
  const id = `${value ?? ''}`.normalize('NFKC').trim();
  const roots = ['__next', 'root', 'app'];
  const frameworkCounters = [
    /^react-select-\d+(?:-[\w-]+)?$/iu,
    /^tomselect-\d+(?:-[\w-]+)?$/iu,
    /^mui-\d+(?:-[\w-]+)?$/iu,
    /^headlessui-[\w-]*?(?:\d+|:r[\da-z]+:)[\w:-]*$/iu,
  ];
  const generatedShapes = [/^_/u, /^:r[\da-z]+:$/iu, /^«r[\da-z]+»$/iu, /\d{6,}/u, /[a-f\d]{12,}/iu];
  return id.length > 0 && (roots.includes(id.toLowerCase()) || frameworkCounters.some(rule => rule.test(id))
    || generatedShapes.some(rule => rule.test(id)));
}
