// COPYSTAGE01015 (0.10.15 item 4 part 2, the clipboard stage of brokerPrivateCopy's copy-button mode; PRIVATE-COPY-DESIGN.md
// sections 10 and 10a, the routing seat's rulings of 7 Dec 2026 on the fact rows F4 and F5). THE ENGINE'S OWN PAGE.
//
// A button that writes the clipboard directly raises no copy event the engine can read. In a browser with no window, where
// the pinned page is the only page open, what is on that browser's clipboard after the one click can only be what that
// page wrote: so it is read there, once, by a page the ENGINE serves on a local address of its own, with the clipboard
// permission granted to that address only. The pinned page is granted nothing and sees no permission, focus or
// visibility change (fact rows of 1 Dec and F4).
//
// This module is that address: a server on the loopback interface with one empty document, alive for one copy. It holds
// no value and logs nothing; the reading itself is the kernel's (src/browser-kernel-playwright-runtime.mjs).
import http from 'node:http';

const DOCUMENT = '<!doctype html><meta charset="utf-8"><title>APC</title>';

// Starts the server on an address of its own ([::1], else 127.0.0.1; the port is the system's choice). Answers its origin
// and how to stop it. Every request gets the same empty document, never stored by the browser.
export async function startClipboardReader() {
  const listen = host => new Promise((resolve, reject) => {
    const server = http.createServer((request, response) => {
      response.writeHead(200, { 'content-type': 'text/html; charset=utf-8', 'cache-control': 'no-store', 'referrer-policy': 'no-referrer',
        'x-content-type-options': 'nosniff', 'content-security-policy': "default-src 'none'" });
      response.end(DOCUMENT);
    });
    server.once('error', reject);
    server.listen(0, host, () => { server.off('error', reject); resolve(server); });
  });
  let server, host = '[::1]';
  try { server = await listen('::1'); } catch { server = await listen('127.0.0.1'); host = '127.0.0.1'; }
  server.unref?.();
  const origin = `http://${host}:${server.address().port}`;
  return Object.freeze({ origin, close: () => new Promise(resolve => { try { server.closeAllConnections?.(); } catch { /* closing */ } server.close(() => resolve()); }) });
}

// HOW ANOTHER PAGE IS NAMED in a refusal (the routing seat's rulings of 7 Dec 2026, 14:28Z and round 3 of the verify): by
// its origin and its title; where it has no title yet, by its origin only; NEVER a path, a query or a fragment, on any
// driver. The origin is read from the address the page HAS: a page that is still loading has none yet, and one driver
// then gives "Loading <the whole address>" for its title (measured: a pop-up whose server answers late was named with its
// query, where sign-in codes and reset tokens travel). So a page with no web address of its own gets no title at all,
// and a title that holds an address (a scheme with "://", this page's host with a path, or this page's own path or
// query) is dropped.
export function pageName(address, title) {
  let url = null;
  try { url = new URL(`${address ?? ''}`); } catch { url = null; }
  if (url === null || !/^https?:$/u.test(url.protocol)) return { origin: '', title: '' };
  const said = typeof title === 'string' ? title : '';
  const tail = `${url.pathname}${url.search}${url.hash}`;
  const holdsAddress = /[a-z][a-z0-9+.-]*:\/\//iu.test(said) || said.includes(`${url.host}/`)
    || (tail.length > 1 && said.includes(tail)) || (url.search.length > 1 && said.includes(url.search.slice(1)))
    || (url.hash.length > 1 && said.includes(url.hash.slice(1)));
  return { origin: url.origin, title: holdsAddress ? '' : said.slice(0, 200) };
}
