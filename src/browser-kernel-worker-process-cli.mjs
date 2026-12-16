#!/usr/bin/env node
import * as playwright from 'playwright-core';

import { createBrowserKernelProcessDuplex } from './browser-kernel-process-duplex.mjs';
import { startBrowserKernelWorkerProcess } from './browser-kernel-worker-process.mjs';

const stream = createBrowserKernelProcessDuplex({ readable: process.stdin, writable: process.stdout });

startBrowserKernelWorkerProcess({ stream, playwright }).catch(error => {
  const code = typeof error?.code === 'string' && /^[a-z][a-z0-9_]{0,95}$/u.test(error.code)
    ? error.code : 'browser_kernel_worker_process_failed';
  process.stderr.write(`${code}\n`);
  process.exitCode = 1;
  stream.destroy();
});
