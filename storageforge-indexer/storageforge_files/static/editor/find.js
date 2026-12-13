// Find and replace off the page's thread (the security review of phase 2, L3): a person's regular expression can take exponential
// time ('(a+)+$' on a long run of a's), so it runs in a Worker, which is ended after TIMEOUT milliseconds, and finds at most LIMIT
// matches. search() is the work itself, the same in the Worker and in the tests; WorkerFinder is the page's side.

export const TIMEOUT = 2000, LIMIT = 10000;

export function pattern(query, { regex = false, caseSensitive = false, wholeWord = false } = {}) {
  let src = regex ? query : query.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
  if (wholeWord) src = `(?<![\\p{L}\\p{N}_])(?:${src})(?![\\p{L}\\p{N}_])`;
  return new RegExp(src, 'gu' + (caseSensitive ? '' : 'i'));
}

export function search(text, query, opts = {}, limit = LIMIT) {
  // {matches: [{from, to, match: {0..n, index, groups}}], capped}
  const out = [];
  if (!query) return { matches: out, capped: false };
  const re = pattern(query, opts);
  let m;
  while ((m = re.exec(text))) {
    if (m[0] === '') { re.lastIndex++; continue; }
    if (out.length >= limit) return { matches: out, capped: true };
    // a plain object: what crosses from a Worker (structured clone keeps an array's items, not its index or groups)
    out.push({ from: m.index, to: m.index + m[0].length, match: { parts: Array.from(m), index: m.index, groups: m.groups ? { ...m.groups } : null } });
  }
  return { matches: out, capped: false };
}

export class WorkerFinder {
  // makeWorker() → an object with postMessage(data), terminate() and an onmessage it calls back: a Worker on the page
  constructor(makeWorker, timeout = TIMEOUT, limit = LIMIT) { this.makeWorker = makeWorker; this.timeout = timeout; this.limit = limit; }

  find(text, query, opts) {
    return new Promise((resolve, reject) => {
      const w = this.makeWorker();
      const timer = setTimeout(() => { w.terminate(); reject(new Error(`the search took longer than ${this.timeout / 1000} s, and was stopped`)); }, this.timeout);
      w.onmessage = e => {
        clearTimeout(timer); w.terminate();
        if (e.data && e.data.error) reject(new Error(e.data.error));
        else resolve(e.data);
      };
      w.postMessage({ text, query, opts, limit: this.limit });
    });
  }
}

// in a Worker: answer one search
if (typeof self !== 'undefined' && typeof self.postMessage === 'function' && typeof window === 'undefined') {
  self.onmessage = e => {
    const { text, query, opts, limit } = e.data;
    try { self.postMessage(search(text, query, opts, limit)); } catch (err) { self.postMessage({ error: String(err.message || err) }); }
  };
}
