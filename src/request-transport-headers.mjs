// The public headers APC adds at the HTTP boundary; ambient credentials stay in their owner.
export function requestTransportHeaders(headers = {}, kind = 'rendererless') {
  const defaults = kind === 'rendererless' ? {
    accept: 'text/html, application/xhtml+xml, application/json;q=0.4, */*;q=0.1',
    'accept-encoding': 'gzip, deflate, br',
    'user-agent': 'UWC-Rendererless/0.3',
  } : {
    accept: 'application/json, text/html;q=0.8, application/javascript;q=0.8, */*;q=0.1',
    'user-agent': kind === 'public' ? 'APC-Pinned-Public-Omit/0.1' : 'UWC-Mediated/0.4',
  };
  return { ...defaults, ...Object.fromEntries(Object.entries(headers).map(([name, value]) => [name.toLowerCase(), value])) };
}
