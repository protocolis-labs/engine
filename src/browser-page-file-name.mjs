import { openShadowQuery } from './browser-page-open-roots.mjs';
// A hidden file input is named by its own labels, an explicit controlling
// button, its unique local button, description, or accepted file kind.
// Never borrow an entire form's words: that gives every input the same name.
export function fileInputName(element, options = {}) {
  const finish = (name, dropzone = false) => options?.details === true ? { name, ...(dropzone ? { dropzone: true } : {}) } : name;
  const clean = value => `${value ?? ''}`.normalize('NFKC').replace(/\s+/gu, ' ').trim();
  const root = element.getRootNode();
  const byIds = attribute => `${element.getAttribute(attribute) ?? ''}`.split(/\s+/u).filter(Boolean)
    .map(id => root.getElementById?.(id)?.textContent ?? element.ownerDocument.getElementById(id)?.textContent ?? '').join(' ');
  const own = clean(byIds('aria-labelledby')) || clean(element.getAttribute('aria-label'))
    || clean([...(element.labels ?? [])].map(label => label.textContent).join(' '));
  if (own) return finish(own.slice(0, 128));
  const words = control => clean(control.getAttribute('aria-label') || control.getAttribute('title')
    || control.textContent || control.querySelector?.('svg title')?.textContent);
  let controlName = '', dropzoneName = '';
  if (element.id) {
    const controls = [...root.querySelectorAll('button[aria-controls], [role~="button"][aria-controls]')]
      .filter(control => `${control.getAttribute('aria-controls') ?? ''}`.split(/\s+/u).includes(element.id));
    if (controls.length === 1) controlName = words(controls[0]);
  }
  for (let at = element.parentElement, depth = 0; !controlName && at && depth < 6; at = at.parentElement, depth += 1) {
    if (at.matches('body, html, form') || at.querySelectorAll('input[type="file"]').length > 1) break;
    const buttons = [...at.querySelectorAll('button, [role~="button"]')];
    if (buttons.length === 1) controlName = words(buttons[0]);
    // K12: a focusable presentation zone is the file's visible door. Only
    // this shape reads its surrounding words; explicit/control names win.
    if (!controlName && !dropzoneName && `${at.getAttribute('role') ?? ''}`.split(/\s+/u).includes('presentation')
      && at.hasAttribute('tabindex') && Number(at.getAttribute('tabindex')) >= 0
      && at.checkVisibility?.({ visibilityProperty: true }) !== false) {
      const said = clean(at.innerText ?? at.textContent);
      if (/\bdrag\b.*\bdrop\b.*\bor\b.*\bclick\b.*\bselect\b/iu.test(said)) dropzoneName = said;
    }
  }
  const description = clean(byIds('aria-describedby'));
  const accept = clean(element.getAttribute('accept'));
  const name = controlName || description;
  if (name) return finish(clean(`${name}${accept ? ` (${accept})` : ''}`).slice(0, 128));
  if (dropzoneName) return finish(dropzoneName.slice(0, 128), true);
  if (accept) return finish(`File (${accept})`.slice(0, 128));
  return finish(clean(element.getAttribute('name') || element.id || '').slice(0, 128));
}

// A kernel lacking chooser events must say so before pressing the opener.
// Both browser drivers expose waitForEvent; callers still report a timeout
// separately from an unavailable event API.
export function watchFileChooser(page, timeout) {
  if (typeof page.waitForEvent !== 'function') return null;
  try {
    const pending = Promise.resolve(page.waitForEvent('filechooser', { timeout }));
    pending.catch(() => {});
    return pending;
  } catch (error) {
    if (/unsupported|not implemented|unknown event/iu.test(String(error?.message ?? error))) return null;
    throw error;
  }
}

// The Chrome upload port binds nodes from the same open-root query as
// describe/fill and phrase discovery, instead of enumerating a second list.
export const fileInputsInDocument = new Function(`return () => (${openShadowQuery})(document)
  .all('input[type="file"]:not([disabled])', 16);`)();

// Host-only memory, used only after the named chooser found no control.
const describedFileDropzones = new WeakMap();
const dropzoneWords = value => `${value ?? ''}`.normalize('NFKC').toLowerCase().replace(/[^\p{L}\p{N}]+/gu, ' ').trim();
export function rememberFileDropzones(page, fields = [], model = null) {
  const labels = fields.filter(field => field.type === 'file' && field.dropzone === true)
    .slice(0, 16).map(field => dropzoneWords(field.label));
  if (labels.length) {
    const controls = [...(model?.fields ?? fields).filter(field => field.dropzone !== true), ...(model?.activations ?? [])]
      .map(control => dropzoneWords(control.label ?? control.phrase));
    describedFileDropzones.set(page, { url: page.url?.() ?? '', labels, controls });
  }
  else describedFileDropzones.delete(page);
}
export function knownFileDropzone(page, phrase) {
  const wanted = dropzoneWords(phrase);
  if (!wanted) return false;
  const known = describedFileDropzones.get(page);
  if (known?.url !== (page.url?.() ?? '')) return false;
  const exact = known.labels.filter(label => label === wanted);
  if (exact.length) return exact.length === 1;
  const words = wanted.split(' ');
  const contains = label => words.every(word => label.split(' ').includes(word));
  return known.labels.filter(contains).length === 1 && known.controls.every(label => !contains(label));
}

// Host metadata collected during the existing field projection, with no
// second field scan on descriptions that contain no dropzone.
const projectedDropzones = new WeakMap();
export function projectedFileDropzones(fields, zones = undefined) {
  if (zones !== undefined) projectedDropzones.set(fields, zones);
  return projectedDropzones.get(fields) ?? [];
}
