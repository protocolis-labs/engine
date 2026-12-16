// Embedded into the isolated-world grid reader. Its inputs are the observed
// place elements, the page's visible label runs, and the reader's bounded
// box cache. No DOM node or name is retained between reads.
export function nameGuidedPlaces({ places, labels, container, boxOf, kernel }) {
  const none = handled => ({ handled, names: new Map(), byNode: new Map(), columns: [], rows: [] });
  if (!container || !places.length || places.length > kernel.LIMITS.maxCells || labels.length > kernel.LIMITS.maxRuns) return none(false);
  const centre = b => ({ x: b.x + b.width / 2, y: b.y + b.height / 2 });
  const inside = (p, b, slack = 0) => p.x >= b.x - slack && p.x <= b.x + b.width + slack
    && p.y >= b.y - slack && p.y <= b.y + b.height + slack;
  const key = word => kernel.tidy(word).toLowerCase();
  const box = record => record.box ?? boxOf(record.element);
  const anchors = places.map(place => ({ node: place.node, point: place.anchor ?? centre(place.box) }));
  const cross = (a,b) => a.dx*b.dy - a.dy*b.dx;
  function orderedPair(a,b) {
    if (a.role && a.role === b.role) return null;
    if (a.role || b.role) return a.role === 'columnheader' || b.role === 'rowheader' ? [a,b] : [b,a];
    // Where inward rays define the page's rightwards and downwards basis,
    // its handedness survives shear/rotation. Otherwise require a clearly
    // horizontal and vertical direction. DOM order contributes no evidence.
    const acrossDown = (row,col) => row.dx > 0.1 && col.dy > 0.1 && cross(row,col) > 0.15;
    if (acrossDown(b,a)) return [a,b];
    if (acrossDown(a,b)) return [b,a];
    if (Math.abs(Math.abs(a.dy)-Math.abs(b.dy)) < 0.2) return null;
    return Math.abs(a.dy) > Math.abs(b.dy) ? [a,b] : [b,a];
  }

  // Only a single place gets a repeated pair. This is a collision on the
  // resulting name, even if the two places occur on different physical tracks.
  function finish(columns, rows, assignments) {
    const result = none(true);
    if (!assignments.length) return result;
    function index(words) {
      const positions = new Map(), labels = [];
      for (const word of words) {
        if (positions.has(key(word))) continue;
        positions.set(key(word), labels.length);
        labels.push(word);
      }
      return { positions, labels };
    }
    const c = index(columns), r = index(rows);
    const lattice = { columnLabels: c.labels, rowLabels: r.labels };
    const owners = new Map(), candidates = [];
    for (const [node, col, row] of assignments) {
      const at = [c.positions.get(key(col)), r.positions.get(key(row))];
      const name = kernel.address(lattice, ...at);
      const id = key(name);
      owners.set(id, (owners.get(id) ?? 0) + 1);
      candidates.push({ node, at, name, id });
    }
    for (const { node, at, name, id } of candidates) if (owners.get(id) === 1) {
      result.names.set(node, name);
      result.byNode.set(node, at);
    }
    result.columns = c.labels;
    result.rows = r.labels;
    return result;
  }

  const local = node => (node?.localName ?? '').toLowerCase();
  const visible = new Map();
  function displayed(node) {
    if (!node) return true;
    if (visible.has(node)) return visible.get(node);
    const style = getComputedStyle(node);
    const yes = style.display !== 'none' && style.visibility !== 'hidden' && style.visibility !== 'collapse'
      && style.contentVisibility !== 'hidden' && Number.parseFloat(style.opacity) !== 0
      && !['defs','symbol','pattern','mask','clippath'].includes(local(node)) && displayed(node.parentElement);
    visible.set(node,yes);
    return yes;
  }
  const clear = color => color === 'transparent' || /^(?:rgba|hsla)\(.*,\s*0(?:\.0+)?\s*\)$/u.test(color ?? '')
    || /\/\s*0(?:\.0+)?%?\s*\)$/u.test(color ?? '');
  const visibleInk = node => {
    if (!displayed(node)) return false;
    const style = getComputedStyle(node);
    if (!node.ownerSVGElement) return !clear(style.webkitTextFillColor || style.color);
    const fill = style.fill || node.getAttribute('fill') || 'black';
    const stroke = style.stroke || node.getAttribute('stroke');
    return fill !== 'none' && !clear(fill) && Number.parseFloat(style.fillOpacity) !== 0
      || !!stroke && stroke !== 'none' && !clear(stroke) && Number.parseFloat(style.strokeOpacity) !== 0;
  };
  labels = labels.filter(label => visibleInk(label.element));
  const svgLayers = new Map();
  let field;
  for (const label of labels) {
    const text = local(label.element) === 'tspan' ? label.element.parentElement : label.element;
    if (local(text) !== 'text' || local(text.parentElement) !== 'g') continue;
    const group = text.parentElement, svg = text.ownerSVGElement;
    if (!svg || !(svg === container || container.contains(svg) || svg.contains(container) || svg.parentElement === container.parentElement)) continue;
    field ??= boxOf(container);
    const viewport = boxOf(svg);
    if (!inside(centre(field), viewport)) continue;
    const children = Array.from(group.children);
    const lines = children.filter(node => local(node) === 'line');
    if (!lines.length) continue;
    if (!svgLayers.has(svg)) svgLayers.set(svg, []);
    if (lines.length !== 1 || children.filter(node => local(node) === 'text').length !== 1) return none(true);
    const line = lines[0];
    const style = getComputedStyle(line), stroke = style.stroke || line.getAttribute('stroke');
    if (!displayed(line) || !stroke || stroke === 'none' || clear(stroke) || Number.parseFloat(style.strokeWidth) === 0
      || Number.parseFloat(style.strokeOpacity) === 0) continue;

    // The live SVG matrix includes the viewBox and every ancestor transform.
    // A plain translation/scaling-only SVG also exposes an exact segment via
    // the painted geometry's bounding rectangle and its endpoint order.
    const coords = ['x1','y1','x2','y2'].map(k => {
      const length = line[k]?.animVal?.value;
      if (Number.isFinite(length)) return length;
      return Number(line.getAttribute(k) ?? 0);
    });
    if (!coords.every(Number.isFinite)) continue;
    const [x1,y1,x2,y2] = coords;
    let start, end;
    if (typeof line.getScreenCTM === 'function') {
      const m = line.getScreenCTM();
      if (!m || m.is2D === false) continue;
      const screen = (x,y) => ({x:m.a*x+m.c*y+m.e, y:m.b*x+m.d*y+m.f});
      start = screen(x1,y1); end = screen(x2,y2);
    } else {
      let simple = true;
      for (let node = line; node; node = node.parentElement) {
        const attr = node.getAttribute('transform');
        const css = getComputedStyle(node).transform;
        if ((attr && !/^translate\([^()]+\)$/u.test(attr)) || (css && css !== 'none')) { simple = false; break; }
      }
      if (!simple) continue;
      const b = boxOf(line);
      start = {x:b.x + (x1 > x2 ? b.width : 0), y:b.y + (y1 > y2 ? b.height : 0)};
      end = {x:b.x + (x1 < x2 ? b.width : 0), y:b.y + (y1 < y2 ? b.height : 0)};
    }
    const caption = box(label);
    if (!caption || caption.width <= 0 || caption.height <= 0) continue;
    // The text and stroke must form one visible caption, not just two siblings.
    const atStart = inside(start, caption, 2), atEnd = inside(end, caption, 2);
    if (atStart === atEnd) continue;
    if (!atStart) [start,end] = [end,start];
    const length = Math.hypot(end.x-start.x, end.y-start.y);
    if (!(length > 1)) continue;
    svgLayers.get(svg).push({ word:label.text, start, length, dx:(end.x-start.x)/length, dy:(end.y-start.y)/length });
  }

  if (svgLayers.size) {
    if (svgLayers.size !== 1) return none(true);
    const tracks = [...svgLayers.values()][0], families = [];
    for (const track of tracks) {
      // Compare departure over the visible stroke in CSS pixels; two almost
      // parallel lines that diverge by a place width are different directions.
      const matches = families.filter(f => Math.abs(track.dx*f.dy-track.dy*f.dx) * Math.min(f.length,track.length) <= 1);
      if (matches.length > 1) return none(true);
      if (matches.length === 1) matches[0].tracks.push(track);
      else families.push({ ...track, tracks:[track] });
    }
    if (families.length !== 2 || families.some(f => new Set(f.tracks.map(g => key(g.word))).size < kernel.LIMITS.minLabels)) return none(true);
    // Reaching lines must be independent through an observed place. Parallel
    // or almost-parallel guides cannot locate one intersection at this precision.
    const [a,b] = families;
    if (Math.abs(a.dx*b.dy-a.dy*b.dx)*Math.min(a.length,b.length) <= 2) return none(true);
    const ordered = orderedPair(a,b);
    if (!ordered) return none(true);
    const [columns,rows] = ordered;
    function reaches(track, point) {
      const x = point.x - track.start.x, y = point.y - track.start.y;
      const along = x*track.dx+y*track.dy;
      return along >= -0.5 && along <= track.length+0.5 && Math.abs(x*track.dy-y*track.dx) <= 0.5;
    }
    const assignments = [];
    for (const {node,point} of anchors) {
      const col = columns.tracks.filter(t => reaches(t,point)), row = rows.tracks.filter(t => reaches(t,point));
      if (col.length === 1 && row.length === 1) assignments.push([node,col[0].word,row[0].word]);
    }
    return finish(columns.tracks.map(t=>t.word), rows.tracks.map(t=>t.word), assignments);
  }

  // Two strips on a field edge can identify the observed places when those
  // centres support both complete runs repeatedly. No projected intersection
  // creates a new place. A label between two tracks has no nearest-cell rule.
  field ??= boxOf(container);
  const runs = [];
  for (const label of labels) {
    const b = box(label);
    if (!b || b.width <= 0 || b.height <= 0) continue;
    runs.push({ ...label, id:runs.length, box:b, readings:label.readings ?? kernel.token(label.text) });
  }
  if (runs.length < kernel.LIMITS.minLabels*2) return none(false);
  const axes = kernel.axes(runs), pairs = kernel.pairs(axes), candidates = [];
  const fitsEdge = (axis, lo, hi) => axis.across.every(v => Math.min(Math.abs(v-lo),Math.abs(v-hi)) <= 0.65*axis.step);
  function onTrack(axis,value) {
    const tolerance = Math.min(1.5,axis.step*0.05);
    const index = axis.centres.findIndex(p => Math.abs(p-value) <= tolerance);
    return index < 0 ? null : axis.labels[index];
  }
  for (const {h,v} of pairs) {
    if (!fitsEdge(h,field.y,field.y+field.height) || !fitsEdge(v,field.x,field.x+field.width)) continue;
    const assignments = [];
    for (const {node,point} of anchors) {
      const col = onTrack(h,point.x), row = onTrack(v,point.y);
      if (col !== null && row !== null) assignments.push([node,col,row]);
    }
    if (assignments.length !== anchors.length) continue;
    const counts = k => {
      const result = new Map();
      for (const entry of assignments) result.set(entry[k],(result.get(entry[k]) ?? 0)+1);
      return result;
    };
    const cols = counts(1), rows = counts(2);
    if (h.labels.some(word => (cols.get(word) ?? 0)<2) || v.labels.some(word => (rows.get(word) ?? 0)<2)) continue;
    candidates.push(finish(h.labels,v.labels,assignments));
  }
  // A heading explicitly naming a track binds its observed members. For an
  // unheaded strip the direction must instead be reproduced on every track:
  // each label starts a ray through two or more observed anchors, the rays
  // account for all places once, and each begins at that field's edge.
  const windows = kernel.gate(runs.map(r => r.readings)) ?? [];
  const alternatives = [];
  const subtract = (a,b) => ({dx:a.x-b.x,dy:a.y-b.y});
  const dot = (a,b) => a.dx*b.dx + a.dy*b.dy;
  const length = v => Math.hypot(v.dx,v.dy);
  const unit = v => { const d = length(v); return d > 1 ? {dx:v.dx/d,dy:v.dy/d} : null; };
  function trackFor(header) {
    const el = header.element, role = el.getAttribute('role');
    const heading = /^h[1-6]$/u.test(local(el)) || ['heading','rowheader','columnheader'].includes(role);
    let track = el.parentElement;
    for (let depth = 0; track && track !== container && depth < 3; depth++,track=track.parentElement) {
      if (!container.contains(track)) break;
      const ids = (track.getAttribute('aria-labelledby') ?? '').trim();
      const labelled = !!el.id && ids === el.id;
      if (ids && !labelled) return null;
      if (!labelled && !(depth === 0 && heading)) continue;
      if (!labelled && [...track.children].some(child=>child!==el && (/^h[1-6]$/u.test(local(child))
        || ['heading','rowheader','columnheader'].includes(child.getAttribute('role'))))) return null;
      const members = anchors.filter(a => track.contains(a.node) && !a.node.contains(el));
      if (members.length < 2 || members.length === anchors.length) return null;
      const headingPoint = centre(header.box);
      const ordered = members.map(a=>({...a,d:length(subtract(a.point,headingPoint))})).sort((a,b)=>a.d-b.d);
      const first = ordered[0].point, last = ordered.at(-1).point;
      const direction = unit(subtract(last,first));
      if (!direction || ordered.some(a => Math.abs(cross(direction,subtract(a.point,first)))>1)) return null;
      return {members, direction, role:['rowheader','columnheader'].includes(role)?role:null};
    }
    return null;
  }

  for (const window of windows) {
    if (window.kind === 'time') continue;
    const strip = window.runs.map(i=>runs[i]), words = strip.map(r=>r.text);
    const headed = strip.map(trackFor);
    const members = headed.filter(Boolean);
    if (members.length) {
      if (members.length !== strip.length) continue;
      const {direction,role} = members[0], locations = new Map();
      if (members.some(m => m.role !== role || dot(direction,m.direction) < 0.995)) continue;
      let ambiguous = false;
      members.forEach((m,i) => m.members.forEach(({node})=>{
        if (locations.has(node)) ambiguous = true;
        locations.set(node,words[i]);
      }));
      if (!ambiguous && locations.size === anchors.length) alternatives.push({...direction, role, strip, words, locations});
      continue;
    }

    const points = strip.map(r=>centre(r.box)), start = points[0];
    const end = points.at(-1), span = subtract(end,start), axis = unit(span);
    if (!axis) continue;
    const pitch = length(span)/(points.length-1);
    if (pitch <= 2 || points.some((p,i) => Math.abs(cross(subtract(p,start),axis)) > Math.min(2,pitch*0.05)
      || Math.abs(dot(subtract(p,start),axis) - i*pitch) > pitch*kernel.LIMITS.gapTolerance)) continue;
    // An arbitrary interior annotation cannot seed this inference. A heading
    // may lie inside the field's bounding rectangle on a rotated board, so
    // check it against the observed places along each proposed ray instead.
    if (strip.some(r => places.some(s => s.node.contains(r.element)))
        || points.some(p => anchors.some(a=>length(subtract(p,a.point))<1))) continue;
    const options = [];
    for (const a of anchors) {
      const diff = subtract(a.point,start), d = length(diff);
      if (d <= 1 || d > 2.5*pitch) continue;
      const direction = unit(diff);
      if (Math.abs(cross(direction,axis)) < 0.15) continue;
      if (!options.some(other=>dot(other,direction)>0 && Math.abs(cross(other,direction))*d < 0.5)) options.push(direction);
    }
    // A crowded heading has no unique direction of reach. Bound the work
    // before testing all tracks, rather than picking one of many candidates.
    if (options.length > 16) continue;
    for (const direction of options) {
      const locations = new Map();
      let complete = true;
      for (const [i,p] of points.entries()) {
        const distances = [];
        for (const a of anchors) {
          const delta = subtract(a.point,p);
          if (Math.abs(cross(delta,direction)) > 0.75) continue;
          const ahead = dot(delta,direction);
          if (ahead <= 0 || locations.has(a.node)) { complete = false; break; }
          locations.set(a.node,words[i]);
          distances.push(ahead);
        }
        if (distances.length < 2 || Math.min(...distances) > 2.5*pitch) complete = false;
        if (!complete) break;
        distances.sort((x,y)=>x-y);
        const steps = distances.slice(1).map((n,j)=>n-distances[j]).sort((x,y)=>x-y);
        const step = steps[Math.floor((steps.length-1)/2)];
        // At most one absent edge place may lie between caption and its track.
        // Internal holes are accounted for by the other observed places.
        if (step <= 2 || distances[0] > 2*step) { complete=false; break; }
      }
      if (complete && locations.size === anchors.length) alternatives.push({...direction,strip,words,locations});
    }
  }
  for (let i=0;i<alternatives.length;i++) for (let j=i+1;j<alternatives.length;j++) {
    const a = alternatives[i], b = alternatives[j];
    if (a.strip.some(r=>b.strip.includes(r)) || Math.abs(cross(a,b)) < 0.15) continue;
    const order = orderedPair(a,b);
    if (!order) continue;
    const [columns,rows] = order;
    const assignments = anchors.map(({node})=>[node,columns.locations.get(node),rows.locations.get(node)]);
    candidates.push(finish(columns.words,rows.words,assignments));
  }
  if (!candidates.length) return none(false);
  const [first,...others] = candidates;
  for (const next of others) if (anchors.some(({node}) => first.names.get(node)!==next.names.get(node))) return none(true);
  return first;
}
