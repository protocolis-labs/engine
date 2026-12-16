// Route identity is private and does not add fields to the public route shape.
const routeProvenance = new WeakMap();

export function setRouteProvenance(route, provenance) {
  routeProvenance.set(route, Object.freeze(provenance));
}

// GEARS36: the record, read-only, for the provider's own facts (key prefix token, fallback state); never exported to a host.
export function routeProvenanceOf(route) {
  return routeProvenance.get(route);
}

export function sameRoute(a, b) {
  const left = routeProvenance.get(a), right = routeProvenance.get(b);
  // An invalid host cannot establish identity, even for the same route object.
  if (left?.host === null || right?.host === null) return false;
  if (a === b) return true;
  return !!left && !!right && left.host === right.host && left.keyFile === right.keyFile;
}

export function inheritRoute(wrapper, original) {
  const provenance = routeProvenance.get(original);
  if (provenance) routeProvenance.set(wrapper, provenance);
  else routeProvenance.delete(wrapper);   // a reused wrapper never keeps a previous original's provenance (Sol, fix 8 P2)
  return wrapper;
}
