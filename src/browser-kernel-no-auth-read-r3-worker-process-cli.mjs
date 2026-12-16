#!/usr/bin/env node

import { chromium, selectors } from 'playwright-core';

import { createBrowserKernelProcessDuplex } from './browser-kernel-process-duplex.mjs';
import { startBrowserKernelNoAuthReadR3WorkerProcess } from './browser-kernel-worker-process.mjs';

const stream = createBrowserKernelProcessDuplex({
  readable: process.stdin,
  writable: process.stdout,
});

startBrowserKernelNoAuthReadR3WorkerProcess({ stream, playwright: { chromium, selectors } }).catch(error => {
  process.stderr.write(`${error?.code ?? 'browser_kernel_r3_worker_process_failed'}\n`);
  process.exitCode = 1;
  stream.destroy();
});
