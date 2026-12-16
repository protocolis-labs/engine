// The protocol handle points to a function in the engine's private document
// world. Neither the document nor either world's global gets a property.
import { PAGE_GRIDS_BODY_TEXT } from './browser-page-grid-reader.mjs';

const installed = new WeakMap();
const declarations = new Map();
const install = `function () { return ${PAGE_GRIDS_BODY_TEXT}; }`;

function byHandle(declaration) {
  if (declaration.length < PAGE_GRIDS_BODY_TEXT.length) return null;
  if (declarations.has(declaration)) return declarations.get(declaration);
  const parameter = '__apcHeldGridReader';
  const code = !declaration.includes(parameter) && declaration.includes(PAGE_GRIDS_BODY_TEXT)
    ? `function (argument, ${parameter}) { return (${declaration.replaceAll(PAGE_GRIDS_BODY_TEXT, parameter)}).call(this, argument); }`
    : null;
  if (declarations.size >= 64) declarations.clear();
  declarations.set(declaration, code);
  return code;
}

// Only an engine-owned composed function on the positively identified private
// world can reach this routine. On an install miss the caller sends the inline
// declaration. Installing just returns a function; it never runs the operation.
export async function gridReaderWire(world, declaration, argument, within) {
  const short = byHandle(declaration);
  if (!short) return null;
  let id = installed.get(world);
  if (id === false) return null; // A concurrent cold call can proceed inline.
  if (!id) {
    installed.set(world, false);
    let pending;
    try {
      const reply = await within(() => {
        pending = world.session.send('Runtime.callFunctionOn', { functionDeclaration: install, objectId: world.objectId,
          arguments: [], returnByValue: false, awaitPromise: false, silent: true, userGesture: false, generatePreview: false });
        return pending;
      });
      id = reply?.result?.objectId;
      if (reply?.exceptionDetails || typeof id !== 'string' || reply.result.type !== 'function') {
        release(reply);
        return null;
      }
      installed.set(world, id);
    } catch (error) {
      pending?.then(release, () => {});
      throw error;
    } finally {
      if (installed.get(world) === false) installed.delete(world);
    }
  }
  return { functionDeclaration: short, arguments: [{ value: argument }, { objectId: id }] };

  function release(reply) {
    const objectId = reply?.result?.objectId;
    if (objectId) Promise.resolve(world.session.send('Runtime.releaseObject', { objectId })).catch(() => {});
  }
}
