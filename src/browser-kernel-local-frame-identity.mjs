// Local driver metadata only. No browser/page evaluation or protocol calls.
// null means the in-process bridge is unavailable; an invalid available
// bridge must never authorize a URL/order-based identity fallback.
export function localFrameIdentity(frame, page) {
  try {
    const connection = frame?._connection;
    const available = typeof connection?.toImpl === 'function' || typeof page?._connection?.toImpl === 'function';
    if (!available) return null;
    const invalid = { valid: false };
    if (!connection || connection !== page?._connection || typeof connection.toImpl !== 'function') return invalid;
    if (typeof page.mainFrame !== 'function') return invalid;
    const main = page.mainFrame();
    const clientOkay = client => client && client._connection === connection
      && typeof client.page === 'function' && client.page() === page
      && typeof client.parentFrame === 'function'
      && typeof client.isDetached === 'function' && client.isDetached() === false;
    if (!clientOkay(frame) || !clientOkay(main) || main.parentFrame() !== null) return invalid;
    const serverPage = connection.toImpl(page);
    const serverFrame = connection.toImpl(frame);
    const serverMain = connection.toImpl(main);
    if (!serverPage || typeof serverPage.mainFrame !== 'function' || typeof serverPage.frameManager?.frame !== 'function') return invalid;
    const serverOkay = server => server && typeof server._id === 'string' && server._id.length > 0
      && server._page === serverPage && typeof server.parentFrame === 'function'
      && typeof server._isDetached === 'function' && server._isDetached() === false
      && serverPage.frameManager.frame(server._id) === server;
    if (!serverOkay(serverFrame) || !serverOkay(serverMain)
      || serverPage.mainFrame() !== serverMain || serverMain.parentFrame() !== null) return invalid;
    const parent = frame.parentFrame();
    if (frame === main) {
      if (serverFrame !== serverMain || parent !== null || serverFrame.parentFrame() !== null) return invalid;
      return { valid: true, frameId: serverFrame._id, parentId: null, frame: serverFrame, parent: null, page: serverPage };
    }
    if (!clientOkay(parent)) return invalid;
    const serverParent = connection.toImpl(parent);
    if (!serverOkay(serverParent) || serverFrame === serverMain || serverFrame === serverParent
      || serverFrame.parentFrame() !== serverParent) return invalid;
    return { valid: true, frameId: serverFrame._id, parentId: serverParent._id,
      frame: serverFrame, parent: serverParent, page: serverPage };
  } catch {
    return { valid: false };
  }
}
