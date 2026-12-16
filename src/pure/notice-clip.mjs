// A bounded, serializable clip-geometry reader for action-notice paint checks.
// No DOM, imports, clock or platform state is required.
export function noticeClipBox(css, box) {
  const empty = () => ({ left: 0, top: 0, right: 0, bottom: 0, containsRect: () => false });
  if (!box || !Number.isFinite(box.left) || !Number.isFinite(box.top)
    || !Number.isFinite(box.width) || !Number.isFinite(box.height)) return empty();
  const right = Number.isFinite(box.right) ? box.right : box.left + box.width;
  const bottom = Number.isFinite(box.bottom) ? box.bottom : box.top + box.height;
  const hasRect = (left, top, rightEdge, bottomEdge) => {
    const valid = [left, top, rightEdge, bottomEdge].every(Number.isFinite) && left <= rightEdge && top <= bottomEdge;
    const bounds = valid ? { left, top, right: rightEdge, bottom: bottomEdge } : { left: 0, top: 0, right: 0, bottom: 0 };
    return { ...bounds, containsRect(rect) {
      return valid && rect && [rect.left, rect.top, rect.right, rect.bottom].every(Number.isFinite)
        && rect.left >= left && rect.top >= top && rect.right <= rightEdge && rect.bottom <= bottomEdge;
    } };
  };
  const number = value => /^(?:-?\d*\.?\d+(?:px|%)?|auto)$/u.test(value);
  const length = (value, size) => value === 'auto' ? null : parseFloat(value) * (value.endsWith('%') ? size / 100 : 1);
  const expand = values => {
    const [first, second = first, third = first, fourth = second] = values;
    return [first, second, third, fourth];
  };
  const rounded = (bounds, source, corners = []) => {
    const width = bounds.right - bounds.left, height = bounds.bottom - bounds.top;
    if (width < 0 || height < 0) return empty();
    const radiusValue = (value, size) => {
      if (!number(value) || value === 'auto') return null;
      const resolved = length(value, size);
      return Number.isFinite(resolved) && resolved >= 0 ? resolved : null;
    };
    const axes = `${source ?? '0'}`.trim().split(/\s*\/\s*/u);
    const xValues = axes[0].split(/\s+/u), yValues = (axes[1] ?? axes[0]).split(/\s+/u);
    if (axes.length > 2 || !xValues.length || xValues.length > 4 || !yValues.length || yValues.length > 4) return empty();
    const xs = expand(xValues).map(value => radiusValue(value, width));
    const ys = expand(yValues).map(value => radiusValue(value, height));
    for (let i = 0; i < 4; i++) {
      if (!corners[i]) continue;
      const pair = `${corners[i]}`.trim().split(/\s+/u);
      if (!pair.length || pair.length > 2) return empty();
      xs[i] = radiusValue(pair[0], width); ys[i] = radiusValue(pair[1] ?? pair[0], height);
    }
    if ([...xs, ...ys].some(value => value === null)) return empty();
    // CSS scales all radii together when adjacent corners would overlap.
    const factor = Math.min(1, ...[[width, xs[0] + xs[1]], [width, xs[3] + xs[2]],
      [height, ys[0] + ys[3]], [height, ys[1] + ys[2]]].filter(([, sum]) => sum > 0).map(([size, sum]) => size / sum));
    const radii = xs.map((x, i) => [x * factor, ys[i] * factor]);
    const rectangle = hasRect(bounds.left, bounds.top, bounds.right, bounds.bottom);
    return { ...rectangle, containsRect(rect) {
      if (!rectangle.containsRect(rect)) return false;
      // A rounded rectangle is convex. For each curved corner, the matching
      // rect corner is its farthest point; all four must be inside. Fixed four
      // ellipse checks preserve the caller's single geometry budget.
      return radii.every(([rx, ry], i) => {
        if (!rx || !ry) return true;
        const dx = (i === 0 || i === 3 ? bounds.left + rx - rect.left : rect.right - (bounds.right - rx)) / rx;
        const dy = (i < 2 ? bounds.top + ry - rect.top : rect.bottom - (bounds.bottom - ry)) / ry;
        return dx <= 0 || dy <= 0 || dx * dx + dy * dy <= 1;
      });
    } };
  };

  const clip = `${css?.clip ?? ''}`.trim();
  const rectMatch = /^rect\((.*)\)$/u.exec(clip);
  if (rectMatch) {
    const parts = rectMatch[1].split(/[\s,]+/u).filter(Boolean);
    if (parts.length !== 4 || !parts.every(number)) return empty();
    return hasRect(box.left + (length(parts[3], box.width) ?? 0), box.top + (length(parts[0], box.height) ?? 0),
      box.left + (length(parts[1], box.width) ?? box.width), box.top + (length(parts[2], box.height) ?? box.height));
  }
  if (clip && clip !== 'auto') return empty();

  const path = `${css?.clipPath ?? ''}`.trim();
  if (!path || path === 'none') {
    // The caller already intersects overflow bounds separately per axis.
    // A rounded rectangle applies only when both axes clip; otherwise it
    // would also cut off painted text overflowing the visible axis.
    const clipsBothAxes = [css?.overflowX ?? css?.overflow, css?.overflowY ?? css?.overflow]
      .every(value => ['hidden', 'clip', 'auto', 'scroll'].includes(value));
    const corners = [css?.borderTopLeftRadius, css?.borderTopRightRadius, css?.borderBottomRightRadius, css?.borderBottomLeftRadius];
    if (!clipsBothAxes || !css?.borderRadius && !corners.some(Boolean)) return null;
    return rounded({ left: box.left, top: box.top, right, bottom }, css?.borderRadius ?? '0', corners);
  }
  const inset = /^inset\((.*?)\)$/u.exec(path);
  if (inset) {
    const sections = inset[1].trim().split(/\s+round\s+/u);
    if (sections.length > 2) return empty();
    const parts = sections[0].split(/\s+/u);
    if (!parts.length || parts.length > 4 || !parts.every(number)) return empty();
    const [topValue, rightValue = topValue, bottomValue = topValue, leftValue = rightValue] = parts;
    const top = length(topValue, box.height), r = length(rightValue, box.width);
    const b = length(bottomValue, box.height), l = length(leftValue, box.width);
    if ([top, r, b, l].some(value => value === null)) return empty();
    const bounds = { left: box.left + l, top: box.top + top, right: right - r, bottom: bottom - b };
    return sections.length === 2 ? rounded(bounds, sections[1]) : hasRect(bounds.left, bounds.top, bounds.right, bounds.bottom);
  }

  const position = (value, start, size, axis) => {
    if (value === undefined || value === 'center') return start + size / 2;
    if (axis === 'x' && value === 'left' || axis === 'y' && value === 'top') return start;
    if (axis === 'x' && value === 'right' || axis === 'y' && value === 'bottom') return start + size;
    if (number(value) && value !== 'auto') return start + length(value, size);
    return null;
  };
  const shapeBody = name => {
    const match = new RegExp(`^${name}\\((.*)\\)$`, 'u').exec(path);
    return match?.[1] ?? null;
  };
  const centerAt = source => {
    const at = /\s+at\s+/u.exec(source);
    const dimensions = (at ? source.slice(0, at.index) : source).trim().split(/\s+/u).filter(Boolean);
    const pos = at ? source.slice(at.index + at[0].length).trim().split(/\s+/u) : [];
    if (pos.length > 2) return null;
    const cx = position(pos[0], box.left, box.width, 'x'), cy = position(pos[1], box.top, box.height, 'y');
    if (cx === null || cy === null) return null;
    return { dimensions, cx, cy };
  };
  const radius = (value, axisSize, distances) => {
    if (value === 'closest-side') return Math.min(...distances);
    if (value === 'farthest-side') return Math.max(...distances);
    if (number(value) && value !== 'auto') return length(value, axisSize);
    return null;
  };

  const circle = shapeBody('circle', path);
  if (circle !== null) {
    const parsed = centerAt(circle);
    if (!parsed || parsed.dimensions.length > 1) return empty();
    const [value = 'closest-side'] = parsed.dimensions;
    const r = radius(value, Math.hypot(box.width, box.height) / Math.SQRT2,
      [parsed.cx - box.left, right - parsed.cx, parsed.cy - box.top, bottom - parsed.cy].map(Math.abs));
    if (r === null || r <= 0) return empty();
    return { left: parsed.cx - r, top: parsed.cy - r, right: parsed.cx + r, bottom: parsed.cy + r,
      containsRect(rect) {
        if (!rect || ![rect.left, rect.top, rect.right, rect.bottom].every(Number.isFinite)) return false;
        const dx = Math.max(Math.abs(rect.left - parsed.cx), Math.abs(rect.right - parsed.cx));
        const dy = Math.max(Math.abs(rect.top - parsed.cy), Math.abs(rect.bottom - parsed.cy));
        return dx * dx + dy * dy <= r * r;
      } };
  }

  const ellipse = shapeBody('ellipse', path);
  if (ellipse !== null) {
    const parsed = centerAt(ellipse);
    if (!parsed || parsed.dimensions.length > 2) return empty();
    const [xValue = 'closest-side', yValue = xValue] = parsed.dimensions;
    const rx = radius(xValue, box.width, [parsed.cx - box.left, right - parsed.cx].map(Math.abs));
    const ry = radius(yValue, box.height, [parsed.cy - box.top, bottom - parsed.cy].map(Math.abs));
    if (rx === null || ry === null || rx <= 0 || ry <= 0) return empty();
    return { left: parsed.cx - rx, top: parsed.cy - ry, right: parsed.cx + rx, bottom: parsed.cy + ry,
      containsRect(rect) {
        if (!rect || ![rect.left, rect.top, rect.right, rect.bottom].every(Number.isFinite) || rx === 0 || ry === 0) return false;
        const dx = Math.max(Math.abs(rect.left - parsed.cx), Math.abs(rect.right - parsed.cx)) / rx;
        const dy = Math.max(Math.abs(rect.top - parsed.cy), Math.abs(rect.bottom - parsed.cy)) / ry;
        return dx * dx + dy * dy <= 1;
      } };
  }

  const polygon = /^polygon\((.*?)\)$/u.exec(path);
  if (polygon) {
    const source = polygon[1].trim().replace(/^(?:evenodd|nonzero)\s*,\s*/u, '');
    const pairs = source.split(',').map(pair => pair.trim().split(/\s+/u));
    if (pairs.length < 3 || pairs.length > 64 || pairs.some(pair => pair.length !== 2 || !pair.every(value => number(value) && value !== 'auto'))) return empty();
    const points = pairs.map(([x, y]) => [box.left + length(x, box.width), box.top + length(y, box.height)]);
    if (points.length > 3 && points[0][0] === points.at(-1)[0] && points[0][1] === points.at(-1)[1]) points.pop();
    if (points.length < 3) return empty();
    const xs = points.map(point => point[0]), ys = points.map(point => point[1]);
    const bounds = { left: Math.min(...xs), top: Math.min(...ys), right: Math.max(...xs), bottom: Math.max(...ys) };
    const area = Math.abs(points.reduce((sum, [x, y], at) => {
      const [nextX, nextY] = points[(at + 1) % points.length]; return sum + x * nextY - y * nextX;
    }, 0)) / 2;
    if (area <= 0) return empty();
    const orient = (a, b, c) => (b[0] - a[0]) * (c[1] - a[1]) - (b[1] - a[1]) * (c[0] - a[0]);
    const onSegment = (a, b, p) => Math.abs(orient(a, b, p)) <= 1e-7
      && p[0] >= Math.min(a[0], b[0]) && p[0] <= Math.max(a[0], b[0])
      && p[1] >= Math.min(a[1], b[1]) && p[1] <= Math.max(a[1], b[1]);
    const intersects = (a, b, c, d) => {
      const abC = orient(a, b, c), abD = orient(a, b, d), cdA = orient(c, d, a), cdB = orient(c, d, b);
      return abC * abD < 0 && cdA * cdB < 0 || onSegment(a, b, c) || onSegment(a, b, d)
        || onSegment(c, d, a) || onSegment(c, d, b);
    };
    for (let i = 0; i < points.length; i++) for (let j = i + 1; j < points.length; j++) {
      if (j === i + 1 || i === 0 && j === points.length - 1) continue;
      if (intersects(points[i], points[(i + 1) % points.length], points[j], points[(j + 1) % points.length])) return empty();
    }
    const inside = (x, y) => {
      let hit = false;
      for (let i = 0, j = points.length - 1; i < points.length; j = i++) {
        const [xi, yi] = points[i], [xj, yj] = points[j];
        const cross = (x - xi) * (yj - yi) - (y - yi) * (xj - xi);
        if (Math.abs(cross) <= 1e-7 && x >= Math.min(xi, xj) && x <= Math.max(xi, xj)
          && y >= Math.min(yi, yj) && y <= Math.max(yi, yj)) return true;
        if ((yi > y) !== (yj > y) && x < (xj - xi) * (y - yi) / (yj - yi) + xi) hit = !hit;
      }
      return hit;
    };
    const crossesRectInterior = (a, b, rect) => {
      // A boundary segment touching the rectangle interior means full
      // containment is not proven. This intentionally rejects boundary ties.
      const minX = rect.left + 1e-7, maxX = rect.right - 1e-7;
      const minY = rect.top + 1e-7, maxY = rect.bottom - 1e-7;
      const dx = b[0] - a[0], dy = b[1] - a[1];
      let low = 0, high = 1;
      for (const [p, q] of [[-dx, a[0] - minX], [dx, maxX - a[0]], [-dy, a[1] - minY], [dy, maxY - a[1]]]) {
        if (Math.abs(p) < 1e-12) { if (q < 0) return false; continue; }
        const t = q / p;
        if (p < 0) low = Math.max(low, t); else high = Math.min(high, t);
        if (low > high) return false;
      }
      return high >= 0 && low <= 1 && low <= high;
    };
    return { ...bounds, containsRect(rect) {
      if (!rect || ![rect.left, rect.top, rect.right, rect.bottom].every(Number.isFinite)
        || rect.right <= rect.left || rect.bottom <= rect.top
        || rect.left < bounds.left || rect.top < bounds.top || rect.right > bounds.right || rect.bottom > bounds.bottom) return false;
      const corners = [[rect.left, rect.top], [rect.right, rect.top], [rect.right, rect.bottom], [rect.left, rect.bottom]];
      if (!corners.every(([x, y]) => inside(x, y))) return false;
      for (let i = 0; i < points.length; i++) if (crossesRectInterior(points[i], points[(i + 1) % points.length], rect)) return false;
      return true;
    } };
  }
  return empty();
}
