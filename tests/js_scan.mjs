// Runs the browser scan code from static/index.html under Node, so tests/test_scanner_parity.py
// can check that scanner.py finds exactly what the UI finds. Reads JSON cases on stdin
// ([{tools, resources, prompts, conn, baseline?}]) and writes [{findings, overall, grade, verdict, ...}] to stdout.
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
// A case with a `baseline` key ({ tools, scopes }, or null for a first scan) runs the full scan
// with pinning: the baseline is written into the page's localStorage pins first.
const run = vm.runInContext(`(async (c, freshStorage) => {
  const extras = { resources: c.resources || [], prompts: c.prompts || [] };
  const summarize = s => ({
    findings: s.findings.map(f => {
      const { rugPull, approve, ...rest } = f;   // UI-only payloads for the review buttons
      return { ...rest, evidence: f.snippet ? visibleTextPlain(f.snippet) : null,
        recommendation: findingGuide(f) ? findingGuide(f).action : null };
    }),
    overall: s.overall, grade: poisonGrade(s.overall).grade,
    verdict: (({ n, tone, title, sub }) => ({ n, tone, title, sub }))(verdictFor(s)),
  });
  if (!('baseline' in c)) return summarize(scanWithoutPinning(c.tools || [], c.conn || null, extras));
  freshStorage();
  const url = (c.conn && c.conn.url) || c.url;
  if (c.baseline) {
    localStorage.setItem(TOOL_SNAPSHOT_STORAGE_KEY, JSON.stringify({ [url]: c.baseline.tools }));
    const t = c.conn && tokenScopeContext(c.conn);
    if (t && c.baseline.scopes) localStorage.setItem(SCOPE_PIN_STORAGE_KEY, JSON.stringify({ [t.key]: { scopes: c.baseline.scopes, at: 0 } }));
  }
  const s = await scanToolPoisoning(c.tools || [], url, c.conn || null, extras);
  const sigs = await Promise.all((c.tools || []).map(t => _sha256Hex(_canonicalJson({ d: t.description || '', s: t.inputSchema || {} }))));
  return { ...summarize(s), pinnedBefore: s.pinnedBefore, pinningSummary: pinningSummary(s), sigs };
})`, ctx);
const out = [];
for (const c of cases) out.push(await run(c, () => { ctx.localStorage = mem(); }));
process.stdout.write(JSON.stringify(out));
