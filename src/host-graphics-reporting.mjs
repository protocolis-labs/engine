// Thin graphics reporting layer (2026-11-12, the host-graphics-fallback spike's
// leanest hypothetical version). SCOPE, explicitly: the two report strings a
// page reads through the WEBGL_debug_renderer_info extension —
// UNMASKED_VENDOR_WEBGL (37445) and UNMASKED_RENDERER_WEBGL (37446). Nothing
// else is in scope: not context creation, not capability numbers, not readback
// pixels, not timing, not worker realms, not any other reported value. The
// rendering backend is never touched — the host GPU when the launch applies
// --enable-gpu, Chrome's own software WebGL when the Linux fallback keeps it —
// so reported strings and rendering results can DISAGREE by design. That
// disagreement is the hypothesis this layer exists to measure, not a proven
// protection; see the kernel's #identityGaps, which states the wrapper tell.
//
// Delivery rides the kernel's existing per-target identity rail (the paused
// auto-attach, one native Page.addScriptToEvaluateOnNewDocument per document
// target), never Playwright's addInitScript — under that driver any init
// script installs a request route that disables the HTTP cache. DEFAULT IS
// OFF: with no reporting configured the kernel sends exactly zero additional
// commands, and every page keeps the backend's own reports.
//
// Budgets (measured, asserted in tests/host-graphics-fallback.test.mjs):
//   bytes    — the script source is ≤ HOST_GRAPHICS_REPORTING_SCRIPT_BUDGET;
//   commands — 0 per target when off, at most 1 per document target when on,
//              fire-and-forget in the already-paused batch (never awaited on
//              the identity's critical path);
//   state    — none: one frozen value in the runtime, no stores, no I/O, no
//              startup work, no launch-argument change.
const UNMASKED_VENDOR_WEBGL = 37445;
const UNMASKED_RENDERER_WEBGL = 37446;

// One report per OS the identity already presents. No chip, no driver build:
// those differ on the next machine, and reading them is the GPU launch this
// layer does not do. macOS implies Apple. Windows implies D3D11. Linux does
// not imply Intel or NVIDIA, so the string names Mesa only. A host the
// profile already calls linux (including an unrecognized platform) gets the
// linux report, matching the User-Agent that profile already sends.
export const PRESENTED_HOST_GRAPHICS_REPORTS = Object.freeze({
  macos: Object.freeze({
    vendor: 'Google Inc. (Apple)',
    renderer: 'ANGLE (Apple, ANGLE Metal Renderer: Apple GPU, Unspecified Version)',
  }),
  windows: Object.freeze({
    vendor: 'Google Inc. (Microsoft)',
    renderer: 'ANGLE (Microsoft, D3D11 vs_5_0 ps_5_0, D3D11)',
  }),
  linux: Object.freeze({
    vendor: 'Google Inc. (Mesa)',
    renderer: 'ANGLE (Mesa, OpenGL 4.6, OpenGL)',
  }),
});

export function presentedHostGraphicsReport(profile) {
  const report = PRESENTED_HOST_GRAPHICS_REPORTS[profile?.os];
  if (!report) {
    const error = new Error('graphics presentation needs the host profile os');
    error.code = 'host_graphics_reporting_invalid';
    throw error;
  }
  return report;
}

export const HOST_GRAPHICS_REPORT_FIELDS = Object.freeze(['unmaskedVendor', 'unmaskedRenderer']);
// Fixed part is measured in the test. 128 characters each side still fits.
export const HOST_GRAPHICS_REPORTING_SCRIPT_BUDGET = 1280;

const CONTROL = /[\u0000-\u001f\u007f]/u;

// The owner supplies the reported values; the layer never invents any. A
// config is null (report natively) or exactly { vendor, renderer }.
export function validateHostGraphicsReporting(value) {
  if (value === null || value === undefined) return null;
  if (!value || typeof value !== 'object' || Array.isArray(value)
    || Object.keys(value).sort().join() !== 'renderer,vendor') {
    const error = new Error('graphicsReporting must be null or exactly { vendor, renderer }');
    error.code = 'host_graphics_reporting_invalid';
    throw error;
  }
  for (const field of ['vendor', 'renderer']) {
    const text = value[field];
    if (typeof text !== 'string' || text.length < 1 || text.length > 128 || CONTROL.test(text)) {
      const error = new Error(`graphicsReporting ${field} must be bounded printable text`);
      error.code = 'host_graphics_reporting_invalid';
      throw error;
    }
  }
  return Object.freeze({ vendor: value.vendor, renderer: value.renderer });
}

// Two report strings, on both WebGL prototypes. Every other getParameter
// call goes to the native method on its own receiver. Function.prototype.toString
// is replaced only so those wrappers print native code; every other function
// still prints its own source. The hide set lives on the replacement, so a
// later document in the same realm does not install a second one.
export function hostGraphicsReportingScript(reporting) {
  if (reporting === null) return null;
  if (typeof reporting !== 'object' || Array.isArray(reporting)
    || typeof reporting.vendor !== 'string' || typeof reporting.renderer !== 'string') {
    const error = new Error('the graphics reporting script composes only a validated config');
    error.code = 'host_graphics_reporting_invalid';
    throw error;
  }
  const source = `(() => {
  const V = ${JSON.stringify(reporting.vendor)}, R = ${JSON.stringify(reporting.renderer)};
  const ts = Function.prototype.toString, hide = ts.h || new WeakSet();
  if (!ts.h) {
    function toString() {
      if (this === toString) return 'function toString() { [native code] }';
      if (this && hide.has(this)) return 'function getParameter() { [native code] }';
      return ts.call(this);
    }
    Object.defineProperty(toString, 'h', { value: hide });
    hide.add(toString);
    Function.prototype.toString = toString;
  }
  for (const C of [self.WebGLRenderingContext, self.WebGL2RenderingContext]) {
    if (typeof C !== 'function') continue;
    const P = C.prototype, get = P.getParameter;
    if (typeof get !== 'function') continue;
    try { if (get(${UNMASKED_RENDERER_WEBGL}) === R) continue; } catch {}
    function getParameter(p) {
      return p === ${UNMASKED_RENDERER_WEBGL} ? R : p === ${UNMASKED_VENDOR_WEBGL} ? V : get.call(this, p);
    }
    hide.add(getParameter);
    P.getParameter = getParameter;
  }
})()`;
  if (Buffer.byteLength(source) > HOST_GRAPHICS_REPORTING_SCRIPT_BUDGET) {
    const error = new Error('the graphics reporting script exceeds its byte budget');
    error.code = 'host_graphics_reporting_budget_exceeded';
    throw error;
  }
  return Object.freeze({ schema: 'apc-host-graphics-reporting-script.v1',
    source, bytes: Buffer.byteLength(source), fields: HOST_GRAPHICS_REPORT_FIELDS });
}
