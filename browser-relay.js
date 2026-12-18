#!/usr/bin/env node
// browser-relay.js — 把本机 HTTP 请求经 Chrome 标签页的 fetch 转发出去。
// 用法: node browser-relay.js <upstream-origin> <listen-port> [page-path]
// 例:   node browser-relay.js https://api.openai.com 8787 /v1/models
//       PAGE_URL=about:blank node browser-relay.js https://api.anthropic.com 8788 /v1/models
//       (Anthropic 跨源直连需要 anthropic-dangerous-direct-browser-access 头，脚本已自动加)
// 前提: Chrome 以 --remote-debugging-port=9222 运行 (CDP_URL 可覆盖)。

const http = require('http');

const UPSTREAM = (process.argv[2] || 'https://api.openai.com').replace(/\/+$/, '');
const PORT = Number(process.argv[3] || 8787);
const PAGE_PATH = process.argv[4] || '/v1/models';
const PAGE_URL = process.env.PAGE_URL || (UPSTREAM + PAGE_PATH);
const CDP_URL = process.env.CDP_URL || 'http://127.0.0.1:9222';
const ORIGIN = new URL(PAGE_URL).origin;
const TARGET = (u) => UPSTREAM + (u.startsWith('/') ? u : '/' + u);
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));

class CDP {
  constructor(wsUrl) {
    this.ws = new WebSocket(wsUrl);
    this.id = 0;
    this.pending = new Map();
    this.ws.addEventListener('message', (ev) => {
      const m = JSON.parse(ev.data);
      if (!m.id && process.env.DEBUG && /loadingFailed|exceptionThrown|consoleAPICalled|entryAdded/.test(m.method)) console.error('[cdp-event]', m.method, JSON.stringify(m.params).slice(0, 1200));
      if (m.id && this.pending.has(m.id)) {
        const { resolve, reject } = this.pending.get(m.id);
        this.pending.delete(m.id);
        if (m.error) reject(new Error(JSON.stringify(m.error)));
        else resolve(m.result);
      }
    });
  }
  open() {
    return new Promise((resolve, reject) => {
      this.ws.addEventListener('open', () => resolve());
      this.ws.addEventListener('error', (e) => reject(new Error('CDP websocket error')));
    });
  }
  send(method, params = {}) {
    return new Promise((resolve, reject) => {
      const id = ++this.id;
      this.pending.set(id, { resolve, reject });
      this.ws.send(JSON.stringify({ id, method, params }));
    });
  }
}

async function main() {
  // 1. 新建标签页
  const t = await (await fetch(`${CDP_URL}/json/new?about:blank`, { method: 'PUT' })).json();
  if (!t.webSocketDebuggerUrl) throw new Error('无法创建标签页: ' + JSON.stringify(t));
  const cdp = new CDP(t.webSocketDebuggerUrl);
  await cdp.open();
  await cdp.send('Page.enable');
  await cdp.send('Runtime.enable');
  await cdp.send('Network.enable');
  await cdp.send('Page.navigate', { url: PAGE_URL });

  // 2. 等到标签页处于上游同源
  for (let i = 0; i < 200; i++) {
    const r = await cdp.send('Runtime.evaluate', { expression: 'location.origin', returnByValue: true });
    if (r.result && r.result.value === ORIGIN) break;
    await sleep(100);
    if (i === 199) throw new Error('标签页未能到达 ' + ORIGIN + '，当前: ' + JSON.stringify(r.result && r.result.value));
  }
  console.log(`[relay] tab ready at ${ORIGIN}; http://127.0.0.1:${PORT} -> ${UPSTREAM}`);

  const strip = new Set([
    'host', 'connection', 'keep-alive', 'content-length', 'transfer-encoding',
    'accept-encoding', 'origin', 'referer', 'user-agent', 'upgrade',
    'proxy-authorization', 'proxy-connection', 'te', 'trailer', 'sec-fetch-mode',
  ]);
  function forwardHeaders(req) {
    const h = {};
    for (const [k, v] of Object.entries(req.headers)) {
      const lk = k.toLowerCase();
      if (strip.has(lk) || lk.startsWith('sec-') || lk.startsWith('proxy-')) continue;
      h[k] = Array.isArray(v) ? v.join(', ') : v;
    }
    if (UPSTREAM.includes('anthropic.com') && !h['anthropic-dangerous-direct-browser-access']) {
      h['anthropic-dangerous-direct-browser-access'] = 'true';
    }
    return h;
  }

  async function handle(req, res, body) {
    const headers = forwardHeaders(req);
    const isGet = req.method === 'GET' || req.method === 'HEAD';
    const bodyExpr = isGet || body === undefined ? 'undefined' : JSON.stringify(body);

    const startExpr = `(() => {
      const R = window.__relay = { q: [], done: false, status: 0, ct: '', err: null };
      fetch(${JSON.stringify(TARGET(req.url))}, {
        method: ${JSON.stringify(req.method)},
        headers: ${JSON.stringify(headers)},
        body: ${bodyExpr},
        credentials: 'omit',
        cache: 'no-store'
      }).then(async (r) => {
        R.status = r.status;
        R.ct = r.headers.get('content-type') || '';
        if (!r.body) { R.q.push(await r.text()); R.done = true; return; }
        const reader = r.body.getReader();
        const dec = new TextDecoder();
        for (;;) {
          const { done, value } = await reader.read();
          if (done) break;
          R.q.push(dec.decode(value, { stream: true }));
        }
        const tail = dec.decode();
        if (tail) R.q.push(tail);
        R.done = true;
      }).catch((e) => { R.err = String(e); R.done = true; });
      return 'started';
    })()`;
    const started = await cdp.send('Runtime.evaluate', { expression: startExpr, awaitPromise: false, returnByValue: true });
    if (started.exceptionDetails) {
      res.writeHead(500, { 'content-type': 'application/json' });
      res.end(JSON.stringify({ error: 'page evaluate failed', detail: started.exceptionDetails.text }));
      return;
    }

    let headSent = false;
    for (;;) {
      const poll = await cdp.send('Runtime.evaluate', {
        expression: `(() => { const R = window.__relay; if (!R) return null; const q = R.q.splice(0); return { q, done: R.done, status: R.status, ct: R.ct, err: R.err }; })()`,
        returnByValue: true,
      });
      const v = poll.result && poll.result.value;
      if (!v) { await sleep(10); continue; }
      if (!headSent && v.status) {
        headSent = true;
        res.writeHead(v.status, { 'content-type': v.ct || 'application/json', 'cache-control': 'no-store' });
      }
      if (headSent) for (const chunk of v.q) res.write(chunk);
      if (v.done) {
        if (!headSent) {
          res.writeHead(502, { 'content-type': 'application/json' });
          res.end(JSON.stringify({ error: 'browser fetch failed', detail: v.err }));
        } else {
          res.end();
        }
        return;
      }
      await sleep(8);
    }
  }

  let chain = Promise.resolve();
  const server = http.createServer((req, res) => {
    const chunks = [];
    req.on('data', (c) => chunks.push(c));
    req.on('end', () => {
      const body = Buffer.concat(chunks).toString('utf8');
      chain = chain
        .then(() => handle(req, res, body))
        .catch((err) => {
          if (!res.headersSent) res.writeHead(502, { 'content-type': 'application/json' });
          try { res.end(JSON.stringify({ error: String(err) })); } catch (_) {}
        });
    });
  });
  server.listen(PORT, '127.0.0.1', () => console.log(`[relay] listening on http://127.0.0.1:${PORT}`));
}

main().catch((e) => { console.error('[relay] fatal:', e); process.exit(1); });
