#!/usr/bin/env node
// browser-http-proxy.js — 本机 HTTP/HTTPS 正向代理：所有 HTTP(S) 请求经 Chrome 标签页的 fetch 发出。
// 用法: node browser-http-proxy.js            (默认监听 127.0.0.1:8899，CDP 端口 9223)
// 环境变量: PROXY_PORT, CDP_URL, RELAY_HOME(默认 ~/.ai-relay)
// 需要 Chrome 以 --remote-debugging-port=9223 --disable-web-security 运行，见 ai-relay.sh。

const http = require('http');
const https = require('https');
const tls = require('tls');
const net = require('net');
const fs = require('fs');
const path = require('path');
const os = require('os');
const { execFileSync } = require('child_process');

const PROXY_PORT = Number(process.env.PROXY_PORT || 8899);
const CDP_URL = process.env.CDP_URL || 'http://127.0.0.1:9223';
const RELAY_HOME = process.env.RELAY_HOME || path.join(os.homedir(), '.ai-relay');
const CA_DIR = path.join(RELAY_HOME, 'ca');
const CERT_DIR = path.join(RELAY_HOME, 'certs');
const OPENSSL = fs.existsSync('/opt/homebrew/bin/openssl') ? '/opt/homebrew/bin/openssl' : '/usr/bin/openssl';
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));

fs.mkdirSync(CA_DIR, { recursive: true });
fs.mkdirSync(CERT_DIR, { recursive: true });

function ossl(args) {
  try {
    return execFileSync(OPENSSL, args, { stdio: ['ignore', 'pipe', 'pipe'] });
  } catch (e) {
    const stderr = e.stderr ? e.stderr.toString() : '';
    throw new Error(`openssl ${args[0]} failed: ${stderr || e.message}`);
  }
}

// ---------- 本地 CA 与按域名签发的证书 ----------
const CA_KEY = path.join(CA_DIR, 'ca.key');
const CA_CRT = path.join(CA_DIR, 'ca.crt');
function ensureCA() {
  if (fs.existsSync(CA_KEY) && fs.existsSync(CA_CRT)) return;
  const cnf = path.join(CA_DIR, 'openssl.cnf');
  fs.writeFileSync(cnf, [
    '[req]', 'distinguished_name=dn', 'x509_extensions=v3_ca', 'prompt=no',
    '[dn]', 'CN=Local Browser Relay CA', 'O=Local Relay',
    '[v3_ca]', 'basicConstraints=critical,CA:TRUE', 'keyUsage=critical,keyCertSign,cRLSign',
    'subjectKeyIdentifier=hash', ''
  ].join('\n'));
  ossl(['req', '-x509', '-newkey', 'rsa:2048', '-nodes', '-keyout', CA_KEY, '-out', CA_CRT,
    '-days', '3650', '-sha256', '-config', cnf]);
  fs.chmodSync(CA_KEY, 0o600);
  console.log('[proxy] 已生成本地 CA:', CA_CRT);
}

const LEAF_KEY = path.join(CERT_DIR, 'leaf.key');
const ctxCache = new Map();
function getSecureContext(host) {
  if (ctxCache.has(host)) return ctxCache.get(host);
  ensureCA();
  if (!fs.existsSync(LEAF_KEY)) ossl(['genrsa', '-out', LEAF_KEY, '2048']);
  const safe = host.replace(/[^a-zA-Z0-9.-]/g, '_');
  const crt = path.join(CERT_DIR, `${safe}.crt`);
  const csr = path.join(CERT_DIR, `${safe}.csr`);
  if (!fs.existsSync(crt)) {
    const ext = path.join(CERT_DIR, `${safe}.ext`);
    const san = net.isIP(host) ? `IP:${host}` : `DNS:${host}`;
    fs.writeFileSync(ext, [
      'basicConstraints=CA:FALSE',
      'keyUsage=digitalSignature,keyEncipherment',
      'extendedKeyUsage=serverAuth',
      `subjectAltName=${san}`, ''
    ].join('\n'));
    ossl(['req', '-new', '-key', LEAF_KEY, '-out', csr, '-subj', `/CN=${host}`]);
    ossl(['x509', '-req', '-in', csr, '-CA', CA_CRT, '-CAkey', CA_KEY, '-CAcreateserial',
      '-out', crt, '-days', '800', '-sha256', '-extfile', ext]);
  }
  const ctx = tls.createSecureContext({ key: fs.readFileSync(LEAF_KEY), cert: fs.readFileSync(crt) });
  ctxCache.set(host, ctx);
  return ctx;
}

// ---------- CDP ----------
class CDP {
  constructor(wsUrl) {
    this.ws = new WebSocket(wsUrl);
    this.id = 0;
    this.pending = new Map();
    this.handlers = new Map();
    this.ws.addEventListener('message', (ev) => {
      const m = JSON.parse(ev.data);
      if (m.id && this.pending.has(m.id)) {
        const { resolve, reject } = this.pending.get(m.id);
        this.pending.delete(m.id);
        if (m.error) reject(new Error(JSON.stringify(m.error)));
        else resolve(m.result);
      } else if (m.method) {
        for (const cb of this.handlers.get(m.method) || []) {
          try { cb(m.params); } catch (_) {}
        }
      }
    });
  }
  on(method, cb) {
    if (!this.handlers.has(method)) this.handlers.set(method, []);
    this.handlers.get(method).push(cb);
  }
  open() {
    return new Promise((resolve, reject) => {
      this.ws.addEventListener('open', () => resolve());
      this.ws.addEventListener('error', () => reject(new Error('CDP websocket error')));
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

// ---------- 每个 origin 一个标签页（用 CDP 拦截伪造一个同源空白页，避开目标站 CSP/重定向/脚本） ----------
const tabPromises = new Map();
const BLANK_PATH = '/__browser_relay_blank__';

class Tab {
  constructor(cdp, origin) { this.cdp = cdp; this.origin = origin; this.chain = Promise.resolve(); }

  static async create(origin) {
    const resp = await fetch(`${CDP_URL}/json/new?about:blank`, { method: 'PUT' });
    const target = await resp.json();
    if (!target.webSocketDebuggerUrl) throw new Error('无法新建标签页: ' + JSON.stringify(target));
    const cdp = new CDP(target.webSocketDebuggerUrl);
    await cdp.open();
    await cdp.send('Page.enable');
    await cdp.send('Runtime.enable');
    const blankUrl = origin + BLANK_PATH;
    cdp.on('Fetch.requestPaused', (p) => {
      if (p.request && p.request.url === blankUrl) {
        cdp.send('Fetch.fulfillRequest', {
          requestId: p.requestId,
          responseCode: 200,
          responseHeaders: [{ name: 'Content-Type', value: 'text/html' }],
          body: Buffer.from('<!doctype html><html><body></body></html>').toString('base64'),
        }).catch(() => {});
      } else {
        cdp.send('Fetch.continueRequest', { requestId: p.requestId }).catch(() => {});
      }
    });
    await cdp.send('Fetch.enable', { patterns: [{ urlPattern: blankUrl, requestStage: 'Request' }] });
    await cdp.send('Page.navigate', { url: blankUrl });
    let actual = '';
    let stable = 0;
    for (let i = 0; i < 200; i++) {
      const r = await cdp.send('Runtime.evaluate', { expression: '({o: location.origin, rs: document.readyState, h: location.href})', returnByValue: true });
      const v = r.result && r.result.value;
      if (v && v.rs === 'complete' && v.o && v.o !== 'null' && v.h !== 'about:blank') {
        if (v.o === actual) stable++; else { actual = v.o; stable = 0; }
        if (v.o === origin || stable >= 4) break;
      }
      await sleep(50);
    }
    if (!actual) throw new Error(`标签页未能到达 origin ${origin}`);
    if (actual !== origin) console.log(`[proxy] tab for ${origin} landed on ${actual} (scheme upgrade/redirect)`);
    else console.log(`[proxy] tab ready: ${origin}`);
    return new Tab(cdp, actual);
  }

  exclusive(fn) {
    const run = this.chain.then(fn, fn);
    this.chain = run.catch(() => {});
    return run;
  }
}

function getTab(origin) {
  if (!tabPromises.has(origin)) {
    const p = Tab.create(origin);
    tabPromises.set(origin, p);
    p.catch(() => tabPromises.delete(origin));
  }
  return tabPromises.get(origin);
}

// ---------- 经标签页执行一次 fetch ----------
const STRIP_REQ = new Set([
  'host', 'connection', 'keep-alive', 'content-length', 'transfer-encoding', 'accept-encoding',
  'origin', 'referer', 'user-agent', 'upgrade', 'expect', 'te', 'trailer', 'cookie',
  'proxy-authorization', 'proxy-connection', 'sec-fetch-mode', 'sec-fetch-site', 'sec-fetch-dest',
]);
const STRIP_RES = new Set(['content-encoding', 'content-length', 'transfer-encoding', 'connection', 'keep-alive', 'set-cookie']);

function filterRequestHeaders(headers) {
  const out = {};
  for (const [k, v] of Object.entries(headers)) {
    const lk = k.toLowerCase();
    if (STRIP_REQ.has(lk) || lk.startsWith('sec-') || lk.startsWith('proxy-')) continue;
    out[lk] = Array.isArray(v) ? v.join(', ') : String(v);
  }
  return out;
}

async function browserFetch(targetUrl, method, headers, bodyBuf, onHead, onData) {
  const u = new URL(targetUrl);
  const origin = u.origin;
  const tab = await getTab(origin);
  // 浏览器会把 HSTS 域名的 http:// 自动升级为 https://，tab 落在 https 版本上时同步升级目标 URL
  if (u.protocol === 'http:' && tab.origin === origin.replace(/^http:/, 'https:')) {
    targetUrl = targetUrl.replace(/^http:/, 'https:');
  }
  await tab.exclusive(async () => {
    const b64 = bodyBuf && bodyBuf.length ? bodyBuf.toString('base64') : '';
    const expr = `(() => {
      const R = window.__relay = { q: [], done: false, status: 0, headers: [], err: null };
      const enc = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/';
      const toB64 = (u8) => {
        let s = '';
        for (let i = 0; i < u8.length; i += 3) {
          const a = u8[i], b = i + 1 < u8.length ? u8[i + 1] : 0, c = i + 2 < u8.length ? u8[i + 2] : 0;
          s += enc[a >> 2] + enc[((a & 3) << 4) | (b >> 4)];
          s += i + 1 < u8.length ? enc[((b & 15) << 2) | (c >> 6)] : '=';
          s += i + 2 < u8.length ? enc[c & 63] : '=';
        }
        return s;
      };
      const b64 = ${JSON.stringify(b64)};
      let body;
      if (b64) {
        const bin = atob(b64);
        const u8 = new Uint8Array(bin.length);
        for (let i = 0; i < bin.length; i++) u8[i] = bin.charCodeAt(i);
        body = u8;
      }
      fetch(${JSON.stringify(targetUrl)}, {
        method: ${JSON.stringify(method)},
        headers: ${JSON.stringify(headers)},
        body: body,
        credentials: 'omit',
        cache: 'no-store',
        redirect: 'follow'
      }).then(async (r) => {
        R.status = r.status;
        R.headers = Array.from(r.headers.entries());
        if (!r.body) { R.done = true; return; }
        const reader = r.body.getReader();
        for (;;) {
          const { done, value } = await reader.read();
          if (done) break;
          if (value && value.length) R.q.push(toB64(value));
        }
        R.done = true;
      }).catch((e) => { R.err = String(e); R.done = true; });
      return 'started';
    })()`;
    const started = await tab.cdp.send('Runtime.evaluate', { expression: expr, awaitPromise: false, returnByValue: true });
    if (started.exceptionDetails) throw new Error('page evaluate failed: ' + started.exceptionDetails.text);

    let headSent = false;
    for (;;) {
      const poll = await tab.cdp.send('Runtime.evaluate', {
        expression: `(() => { const R = window.__relay; if (!R) return null; const q = R.q.splice(0); return { q, done: R.done, status: R.status, headers: R.headers, err: R.err }; })()`,
        returnByValue: true,
      });
      const v = poll.result && poll.result.value;
      if (!v) { await sleep(8); continue; }
      if (!headSent && v.status) {
        headSent = true;
        const hs = (v.headers || []).filter(([k]) => !STRIP_RES.has(k.toLowerCase()));
        onHead(v.status, hs);
      }
      if (v.q && v.q.length) for (const s of v.q) onData(Buffer.from(s, 'base64'));
      if (v.done) {
        if (!headSent) throw new Error(v.err || 'browser fetch failed');
        if (v.err) console.error('[proxy] upstream error after headers:', v.err);
        return;
      }
      await sleep(8);
    }
  });
}

// ---------- 普通 HTTP 正向代理 ----------
function nodeHeaders(hs) {
  const out = {};
  for (const [k, v] of hs) out[k] = v;
  return out;
}

const server = http.createServer((req, res) => {
  const chunks = [];
  req.on('data', (c) => chunks.push(c));
  req.on('end', async () => {
    let headSent = false;
    try {
      let target = req.url;
      if (!/^https?:\/\//i.test(target)) target = `http://${req.headers.host || ''}${target}`;
      const headers = filterRequestHeaders(req.headers);
      await browserFetch(target, req.method, headers, Buffer.concat(chunks),
        (status, hs) => { headSent = true; res.writeHead(status, nodeHeaders(hs)); },
        (buf) => { if (buf.length && !res.destroyed) res.write(buf); });
      res.end();
    } catch (e) {
      if (!headSent) {
        res.writeHead(502, { 'content-type': 'application/json' });
        res.end(JSON.stringify({ error: 'browser relay failed', detail: String(e && e.message || e), proxy: 'browser-http-proxy' }));
      } else {
        res.destroy();
      }
    }
  });
});

// ---------- CONNECT: 本地终止 TLS，再以 HTTP/1.1 解析并转发 ----------
function splitAuthority(a) {
  // host:port，IPv6 形如 [::1]:443
  const m = /^\[([^\]]+)\]:(\d+)$/.exec(a) || /^([^:]+):(\d+)$/.exec(a);
  if (m) return { host: m[1], port: Number(m[2]) };
  return { host: a, port: 443 };
}

server.on('connect', (req, clientSocket, head) => {
  clientSocket.on('error', () => {});
  const authority = req.url;
  const { host } = splitAuthority(authority);
  let ctx;
  try {
    ctx = getSecureContext(host);
  } catch (e) {
    clientSocket.end('HTTP/1.1 502 Bad Gateway\r\n\r\n');
    return;
  }
  clientSocket.write('HTTP/1.1 200 Connection Established\r\nProxy-agent: browser-http-proxy\r\n\r\n');
  if (head && head.length) clientSocket.unshift(head);
  const tlsSock = new tls.TLSSocket(clientSocket, {
    isServer: true,
    secureContext: ctx,
    ALPNProtocols: ['http/1.1'],
    requestCert: false,
  });
  tlsSock.on('error', () => {});
  handleTlsConnection(tlsSock, authority);
});

function parseChunked(buf) {
  let pos = 0;
  const parts = [];
  for (;;) {
    const lineEnd = buf.indexOf('\r\n', pos);
    if (lineEnd < 0) return null;
    const size = parseInt(buf.subarray(pos, lineEnd).toString('latin1').split(';')[0].trim(), 16);
    if (!Number.isFinite(size)) throw new Error('bad chunk size');
    pos = lineEnd + 2;
    if (size === 0) {
      if (buf.length < pos + 2) return null;
      if (buf[pos] === 13 && buf[pos + 1] === 10) return { body: Buffer.concat(parts), consumed: pos + 2 };
      const end = buf.indexOf('\r\n\r\n', pos);
      if (end < 0) return null;
      return { body: Buffer.concat(parts), consumed: end + 4 };
    }
    if (buf.length < pos + size + 2) return null;
    parts.push(buf.subarray(pos, pos + size));
    pos += size + 2;
  }
}

function handleTlsConnection(tlsSock, authority) {
  let buf = Buffer.alloc(0);
  let sentContinue = false;
  let busy = false;

  const fail = (status, msg) => {
    try {
      const body = JSON.stringify({ error: 'browser relay failed', detail: msg, proxy: 'browser-http-proxy' });
      tlsSock.end(`HTTP/1.1 ${status} Bad Gateway\r\nContent-Type: application/json\r\nContent-Length: ${Buffer.byteLength(body)}\r\nConnection: close\r\n\r\n${body}`);
    } catch (_) { try { tlsSock.destroy(); } catch (_) {} }
  };

  tlsSock.on('data', (chunk) => {
    if (busy) return;
    buf = Buffer.concat([buf, chunk]);
    const he = buf.indexOf('\r\n\r\n');
    if (he < 0) return;
    let headStr;
    try { headStr = buf.subarray(0, he).toString('latin1'); } catch (_) { return; }
    if (headStr.startsWith('PRI * HTTP/2')) { tlsSock.destroy(); return; }
    const lines = headStr.split('\r\n');
    const rl = lines.shift().split(' ');
    const method = rl[0], targetPath = rl[1];
    const headers = {};
    for (const line of lines) {
      const i = line.indexOf(':');
      if (i < 0) continue;
      const k = line.slice(0, i).trim().toLowerCase();
      const v = line.slice(i + 1).trim();
      headers[k] = headers[k] ? headers[k] + ', ' + v : v;
    }
    const bodyStart = he + 4;
    let body = null, consumed = 0;
    try {
      if ((headers['transfer-encoding'] || '').toLowerCase().includes('chunked')) {
        const r = parseChunked(buf.subarray(bodyStart));
        if (!r) { if (!sentContinue && /100-continue/i.test(headers.expect || '')) { sentContinue = true; tlsSock.write('HTTP/1.1 100 Continue\r\n\r\n'); } return; }
        body = r.body; consumed = bodyStart + r.consumed;
      } else {
        const len = Number(headers['content-length'] || 0);
        if (buf.length < bodyStart + len) { if (!sentContinue && /100-continue/i.test(headers.expect || '')) { sentContinue = true; tlsSock.write('HTTP/1.1 100 Continue\r\n\r\n'); } return; }
        body = buf.subarray(bodyStart, bodyStart + len); consumed = bodyStart + len;
      }
    } catch (e) { fail(502, String(e)); return; }

    busy = true;
    let target;
    if (/^https?:\/\//i.test(targetPath)) target = targetPath;
    else target = `https://${authority}${targetPath}`;
    const fwd = filterRequestHeaders(headers);
    let headSent = false;
    const statusText = (s) => http.STATUS_CODES[s] || 'OK';
    browserFetch(target, method, fwd, Buffer.from(body),
      (status, hs) => {
        headSent = true;
        let out = `HTTP/1.1 ${status} ${statusText(status)}\r\n`;
        for (const [k, v] of hs) if (!STRIP_RES.has(k.toLowerCase())) out += `${k}: ${v}\r\n`;
        const noBody = method === 'HEAD' || status === 204 || status === 304 || (status >= 100 && status < 200);
        out += noBody ? 'Connection: close\r\n\r\n' : 'Transfer-Encoding: chunked\r\nConnection: close\r\n\r\n';
        tlsSock.write(out);
        tlsSock.__noBody = noBody;
      },
      (data) => {
        if (!data.length || tlsSock.__noBody) return;
        tlsSock.write(data.length.toString(16) + '\r\n');
        tlsSock.write(data);
        tlsSock.write('\r\n');
      }
    ).then(() => {
      if (!headSent) return fail(502, 'no response headers');
      if (!tlsSock.__noBody) tlsSock.write('0\r\n\r\n');
      tlsSock.end();
    }).catch((e) => {
      if (!headSent) fail(502, String(e && e.message || e));
      else tlsSock.destroy();
    });
  });
}

process.on('uncaughtException', (e) => console.error('[proxy] uncaught:', e));
ensureCA();
server.listen(PROXY_PORT, '127.0.0.1', () => {
  console.log(`[proxy] HTTP(S) proxy on http://127.0.0.1:${PROXY_PORT}, CDP=${CDP_URL}`);
  console.log(`[proxy] CA cert: ${CA_CRT}`);
});
