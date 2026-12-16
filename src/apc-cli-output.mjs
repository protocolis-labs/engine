// CLI entry points exit explicitly because an otherwise idle client can still
// own a live socket. Queue a callback behind any bytes waiting for the reader.
export async function flushCliOutput() {
  const pending = [process.stdout, process.stderr].filter(stream => !stream.destroyed && stream.writableLength > 0);
  if (pending.length) {
    await Promise.all(pending.map(stream => new Promise(resolve => stream.write('', resolve))));
  }
}
