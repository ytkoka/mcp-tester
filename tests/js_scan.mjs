// Runs the browser scan code from static/index.html under Node, so tests/test_scanner_parity.py
// can check that scanner.py finds exactly what the UI finds. Reads JSON cases on stdin
// ([{tools, resources, prompts, conn}]) and writes [{findings, overall, grade, verdict}] to stdout.
import { readFileSync } from 'node:fs';
import vm from 'node:vm';

const html = readFileSync(new URL('../static/index.html', import.meta.url), 'utf8');
const scripts = [...html.matchAll(/<script(?![^>]*\bsrc=)[^>]*>([\s\S]*?)<\/script>/g)].map(m => m[1]);

// Anything the page touches at load time (document, window, storage) answers with a stub.
const stub = new Proxy(function () {}, {
  get: (t, k) => (k === Symbol.toPrimitive ? () => '' : k === 'length' ? 0 : stub),
  apply: () => stub,
  construct: () => stub,
});
const mem = () => { const m = new Map(); return { getItem: k => m.get(k) ?? null, setItem: (k, v) => m.set(k, String(v)), removeItem: k => m.delete(k) }; };
const ctx = {
  console, URL, TextEncoder, crypto: globalThis.crypto, atob, btoa, setTimeout: () => 0, clearTimeout() {},
  setInterval: () => 0, clearInterval() {}, document: stub, navigator: stub, location: stub, fetch: stub,
  matchMedia: () => ({ matches: false, addEventListener() {} }), addEventListener() {},
  localStorage: mem(), sessionStorage: mem(),
};
ctx.window = ctx;
vm.createContext(ctx);
for (const src of scripts) vm.runInContext(src, ctx);

const cases = JSON.parse(readFileSync(0, 'utf8'));
const out = vm.runInContext(`(cases => cases.map(c => {
  const s = scanWithoutPinning(c.tools || [], c.conn || null, { resources: c.resources || [], prompts: c.prompts || [] });
  return {
    findings: s.findings.map(f => ({ ...f, evidence: f.snippet ? visibleTextPlain(f.snippet) : null,
      recommendation: findingGuide(f) ? findingGuide(f).action : null })),
    overall: s.overall, grade: poisonGrade(s.overall).grade,
    verdict: (({ n, tone, title, sub }) => ({ n, tone, title, sub }))(verdictFor(s)),
  };
}))`, ctx)(cases);
process.stdout.write(JSON.stringify(out));
