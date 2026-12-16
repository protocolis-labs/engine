// A private pass may requalify a key repeatedly while acts keep arriving. Only its last judgment is publishable.
export function learnerTransitions() {
  const rows = [], revisions = new Map();
  const idOf = (family, key) => `${family}|${key.op}|${key.listed}|${key.region}|${key.near}`;
  const values = function* () { for (const entry of rows) if ((revisions.get(entry.id) ?? 0) === entry.revision) yield entry.row; };
  return {
    push(row) {
      const family = row.shape ? 'shape' : 'route', id = idOf(family, row[family]);
      rows.push({ id, revision: revisions.get(id) ?? 0, row });
    },
    drop(family, id) { const key = `${family}|${id}`; revisions.set(key, (revisions.get(key) ?? 0) + 1); },
    [Symbol.iterator]: values,
    some(predicate) { for (const row of values()) if (predicate(row)) return true; return false; },
  };
}
