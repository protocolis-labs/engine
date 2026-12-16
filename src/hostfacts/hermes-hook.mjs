#!/usr/bin/env node
import { runHook, writeFacts } from './common.mjs';
await runHook(event => event.host === 'hermes' ? writeFacts(event) && undefined : undefined);
