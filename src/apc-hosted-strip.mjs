// HOSTEDSWITCH (HOSTED-SWITCH-BUILD-BRIEF.md §1.4, 10.1, 10.10, C4): the FIRST import of src/apc.mjs, the one entry a
// person's install has. A person's install never becomes hosted by a stray variable: APC_HOSTED (and the record path that
// goes with it) leave this process's environment before any other module is evaluated, so the holder
// (src/apc-hosted.mjs), evaluated later, answers local, and nothing this process starts is handed them. Said once, on
// standard error (agents parse standard output). With the variable unset, this module does nothing.
// Never imported by the shared start (src/apc-browser-cli.mjs): the hosted service starts its sessions through it (10.1).
if (Object.hasOwn(process.env, 'APC_HOSTED')) {
  delete process.env.APC_HOSTED;
  delete process.env.APC_HOSTED_RECORD;
  process.stderr.write('[apc] APC_HOSTED is for the hosted service only; it was set in this shell and has been removed, so this is an ordinary local session.\n');
}
