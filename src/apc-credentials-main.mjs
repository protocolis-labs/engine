#!/usr/bin/env node
// TERMDELIV28: the lean entry point for `apc credentials` (the same verbs and receipts), for callers that run it on
// a schedule, such as mailctl's IMAP backend once a minute per account. It loads only the credentials module and the
// vault, not the full apc CLI's start-up (about 0.6 s warm, measured at 17 s from a cold cache).
import { runCredentials } from './apc-credentials-cli.mjs';

try {
  process.exitCode = await runCredentials(process.argv.slice(2));
} catch {
  process.stdout.write(`${JSON.stringify({ ok: false, error: 'internal_error', message: 'Credential action failed safely' })}\n`);
  process.exitCode = 1;
}
