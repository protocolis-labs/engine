#!/usr/bin/env node
import { startExtensionHost } from './apc-extension-host.mjs';
// Chromium passes its invoking extension origin as argv[2]. No debug/raw output on either stream.
let host;
try {
  host = await startExtensionHost({ origin: process.argv[2] });
  const stop = () => { void host.close(); };
  process.once('SIGTERM', stop); process.once('SIGINT', stop);
  await host.done;
  process.removeListener('SIGTERM', stop); process.removeListener('SIGINT', stop);
} catch { process.exitCode = 1; }
