// Original APC code, written from camoufox-js's call sites and captured outputs.
// Contains no ua-parser-js code. Named and versioned only to satisfy
// camoufox-js's ^2.0.10 dependency.
// Compatibility surface for exactly pinned camoufox-js. This is deliberately
// not a general UA parser. The original-v2 fixtures define the supported input
// boundary; unknown names remain undefined so Camoufox keeps its own rejection.
export class UAParser {
  #ua;
  constructor(ua) { this.#ua = typeof ua === 'string' ? ua.slice(0, 500) : ''; }

  getOS() {
    const ua = this.#ua;
    let name;
    if (/\bWindows\b/i.test(ua)) name = 'Windows';
    else if (/\b(?:iPhone|iPad|iPod)\b/i.test(ua)) name = 'iOS';
    else if (/\b(?:Macintosh|Mac OS X)\b/i.test(ua) && !/\b(?:Haiku|MorphOS)\b/i.test(ua)) name = 'macOS';
    else if (/\bAndroid\b/i.test(ua)) name = 'Android';
    else if (/\bCrOS\b/.test(ua)) name = 'Chrome OS';
    else if (/\bFreeBSD\b/i.test(ua)) name = 'FreeBSD';
    else if (/\bOpenBSD\b/i.test(ua)) name = 'OpenBSD';
    else if (/\bNetBSD\b/i.test(ua)) name = 'NetBSD';
    else if (/\bUbuntu\b/i.test(ua)) name = 'Ubuntu';
    else if (/\bLinux\b/i.test(ua)) name = 'Linux';
    return { name };
  }

  getBrowser() {
    const ua = this.#ua;
    let name;
    if (/\b(?:Edg|EdgA|EdgiOS|Edge)\/\d/.test(ua)) name = 'Edge';
    else if (/\bFxiOS\/\d/.test(ua)) name = 'Mobile Firefox';
    else if (/\bFirefox\/\d/.test(ua)) name = /\b(?:Mobile|Tablet)\b/.test(ua) ? 'Mobile Firefox' : 'Firefox';
    else if (/\bCriOS\/\d/.test(ua)) name = 'Mobile Chrome';
    else if (/\bChrome\/\d/.test(ua)) name = /\bMobile\b/.test(ua) ? 'Mobile Chrome' : 'Chrome';
    else if (/\bSafari\/\d/.test(ua)) name = /\bMobile\b/.test(ua) ? 'Mobile Safari' : 'Safari';
    return { name };
  }
}
