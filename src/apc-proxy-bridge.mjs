// Private loopback TCP bridge for subprocess transports. It forwards bytes only;
// the caller still owns site TLS, HTTP, DNS pins, and its transport fingerprint.
import { createServer } from 'node:net';
import { connectProxySocket } from './apc-proxy.mjs';

export async function startProxyByteBridge(config, destination) {
  const sockets = new Set();
  const pending = new Set();
  const track = socket => {
    sockets.add(socket);
    socket.once('close', () => sockets.delete(socket));
    socket.on('error', () => {});
    return socket;
  };
  const server = createServer(client => {
    track(client);
    const abort = new AbortController();
    pending.add(abort);
    client.once('close', () => abort.abort());
    connectProxySocket(config, { ...destination, signal: abort.signal }).then(upstream => {
      pending.delete(abort);
      track(upstream);
      if (client.destroyed) { upstream.destroy(); return; }
      client.setNoDelay(true); upstream.setNoDelay(true);
      client.once('close', () => upstream.destroy());
      upstream.once('close', () => client.destroy());
      client.pipe(upstream); upstream.pipe(client);
    }, () => { pending.delete(abort); client.destroy(); });
  });
  await new Promise((resolve, reject) => {
    server.once('error', reject);
    server.listen(0, '127.0.0.1', resolve);
  });
  server.on('error', () => {});
  return {
    port: server.address().port,
    async close() {
      for (const abort of pending) abort.abort();
      for (const socket of sockets) socket.destroy();
      await new Promise(resolve => server.close(resolve));
    },
  };
}
