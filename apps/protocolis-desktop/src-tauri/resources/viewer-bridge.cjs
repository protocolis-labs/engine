'use strict';
// Child-scoped Node preload. No shared engine or web UI files are changed.
// The handshake is required before Rust will navigate to the viewer.
if (process.env.PROTOCOLIS_DESKTOP_CHILD === '1' && process.argv.includes('viewer')) {
  const http = require('node:http');
  const original = http.createServer;
  const policy = "default-src 'self'; script-src 'self' 'unsafe-eval'; style-src 'self' 'unsafe-inline' blob:; connect-src 'self'; img-src 'self' data: blob:; font-src 'self' data:; worker-src 'self' blob:; child-src 'none'; frame-src 'none'; object-src 'none'; base-uri 'none'; form-action 'none'";
  http.createServer = function (...args) {
    const server = Reflect.apply(original, this, args);
    server.prependListener('request', (req, res) => {
      res.setHeader('Content-Security-Policy', policy);
      res.setHeader('Referrer-Policy', 'no-referrer');
    });
    return server;
  };
  require('node:module').syncBuiltinESMExports();
  process.stdout.write('protocolis-desktop-bridge 1\n');
  // EOF is portable, including apc.cmd -> node.exe on Windows. It also covers
  // an abrupt desktop-process death. The viewer's own handler removes its record.
  let stopping = false;
  const stop = () => {
    if (stopping) return;
    stopping = true;
    process.stdin.destroy();
    const deadline = Date.now() + 5000;
    const attempt = () => {
      if (process.listenerCount('SIGINT')) process.emit('SIGINT');
      else if (Date.now() < deadline) setTimeout(attempt, 25);
      else process.exit(1);
    };
    attempt();
  };
  process.stdin.once('end', stop);
  process.stdin.once('error', stop);
  process.stdin.resume();
}
