#!/usr/bin/env node
// browser-http-proxy.js — 本机 HTTP/HTTPS 正向代理：所有 HTTP(S) 请求经 Chrome 标签页的 fetch 发出。
// 用法: node browser-http-proxy.js            (默认监听 127.0.0.1:8899，CDP 端口 9223)
// 环境变量: PROXY_PORT, CDP_URL, RELAY_HOME(默认 ~/.ai-relay)
// 需要 Chrome 以 --remote-debugging-port=9223 --disable-web-security 运行，见 ai-relay.sh。

const http = require('http');
const https = require('https');
const tls = require('tls');
const net = require('net');
const crypto = require('crypto');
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
const CA_SRL = path.join(CA_DIR, 'ca.srl');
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
function validCert(crt, host) {
  if (!fs.existsSync(crt) || fs.statSync(crt).size === 0) return false;
  try {
    const out = execFileSync(OPENSSL, ['x509', '-in', crt, '-noout', '-text', '-checkend', '86400'], { stdio: ['ignore', 'pipe', 'pipe'] });
    const san = net.isIP(host) ? `IP Address:${host}` : `DNS:${host}`;
    return out.toString().includes(san);
  } catch (_) { return false; }
}
function getSecureContext(host) {
  if (ctxCache.has(host)) return ctxCache.get(host);
  ensureCA();
  if (!fs.existsSync(LEAF_KEY)) ossl(['genrsa', '-out', LEAF_KEY, '2048']);
  const safe = host.replace(/[^a-zA-Z0-9.-]/g, '_');
  const crt = path.join(CERT_DIR, `${safe}.crt`);
  const csr = path.join(CERT_DIR, `${safe}.csr`);
  if (!validCert(crt, host)) {
    const ext = path.join(CERT_DIR, `${safe}.ext`);
    const san = net.isIP(host) ? `IP:${host}` : `DNS:${host}`;
    fs.writeFileSync(ext, [
      'basicConstraints=CA:FALSE',
      'keyUsage=digitalSignature,keyEncipherment',
      'extendedKeyUsage=serverAuth',
      `subjectAltName=${san}`, ''
    ].join('\n'));
    ossl(['req', '-new', '-key', LEAF_KEY, '-out', csr, '-subj', `/CN=${host}`]);
    // 显式指定 -CAserial：macOS 自带 LibreSSL 在没有 -CAserial 时会把序列号文件写到 $HOME/<name>.srl 并因未设 -CAcreateserial 直接报错
    const out = crt + '.tmp';
    ossl(['x509', '-req', '-in', csr, '-CA', CA_CRT, '-CAkey', CA_KEY, '-CAserial', CA_SRL, '-CAcreateserial',
      '-out', out, '-days', '800', '-sha256', '-extfile', ext]);
    if (!validCert(out, host)) throw new Error(`openssl 签发的证书无效: ${host}`);
    fs.renameSync(out, crt);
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
const TAB_IDLE_MS = Number(process.env.TAB_IDLE_MS || 60000);

class Tab {
  constructor(cdp, origin, targetId) {
    this.cdp = cdp; this.origin = origin; this.targetId = targetId;
    this.busy = 0;
    this.lastUsed = Date.now();
  }

  static async create(origin) {
    const resp = await fetch(`${CDP_URL}/json/new?about:blank`, { method: 'PUT' });
    const target = await resp.json();
    if (!target.webSocketDebuggerUrl) throw new Error('无法新建标签页: ' + JSON.stringify(target));
    const cdp = new CDP(target.webSocketDebuggerUrl);
    await cdp.open();
    await cdp.send('Page.enable');
    await cdp.send('Runtime.enable');
    // 上游使用自签/内部 CA 证书时，Chrome 默认会报 ERR_CERT_AUTHORITY_INVALID；
    // 该中继专用 profile 本身已 --disable-web-security，这里让标签页同样忽略证书错误（仅影响本中继标签页）。
    await cdp.send('Security.setIgnoreCertificateErrors', { ignore: true }).catch(() => {});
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
    return new Tab(cdp, actual, target.id);
  }

  async close() {
    try { await fetch(`${CDP_URL}/json/close/${this.targetId}`); } catch (_) {}
    try { this.cdp.ws.close(); } catch (_) {}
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

// 空闲回收：origin 标签页空闲超过 TAB_IDLE_MS 就关掉，避免长期运行后堆积大量标签页
setInterval(() => {
  for (const [origin, p] of tabPromises) {
    p.then((tab) => {
      if (tab.busy > 0 || Date.now() - tab.lastUsed < TAB_IDLE_MS) return;
      tabPromises.delete(origin);
      console.log(`[proxy] tab idle, closing: ${origin}`);
      tab.close();
    }).catch(() => {});
  }
}, 5000).unref?.();

// ---------- 经标签页执行一次 fetch（同一 origin 并发执行，每个请求有独立 slot/AbortController） ----------
let fetchSeq = 0;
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

async function browserFetch(targetUrl, method, headers, bodyBuf, onHead, onData, onAbort) {
  const u = new URL(targetUrl);
  const origin = u.origin;
  const tab = await getTab(origin);
  tab.busy++;
  tab.lastUsed = Date.now();
  const rid = 'r' + (++fetchSeq);
  let stopPolling = false;
  let clientGone = false;
  try {
    // 浏览器会把 HSTS 域名的 http:// 自动升级为 https://，tab 落在 https 版本上时同步升级目标 URL
    if (u.protocol === 'http:' && tab.origin === origin.replace(/^http:/, 'https:')) {
      targetUrl = targetUrl.replace(/^http:/, 'https:');
    }
    const b64 = bodyBuf && bodyBuf.length ? bodyBuf.toString('base64') : '';
    const expr = `(() => {
      const R = window.__relaySlots = window.__relaySlots || {};
      const S = R[${JSON.stringify(rid)}] = { q: [], done: false, status: 0, headers: [], err: null, abort: null };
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
      const ac = new AbortController();
      S.abort = () => { try { ac.abort(); } catch (_) {} };
      fetch(${JSON.stringify(targetUrl)}, {
        method: ${JSON.stringify(method)},
        headers: ${JSON.stringify(headers)},
        body: body,
        credentials: 'omit',
        cache: 'no-store',
        redirect: 'follow',
        signal: ac.signal
      }).then(async (r) => {
        S.status = r.status;
        S.headers = Array.from(r.headers.entries());
        if (!r.body) { S.done = true; return; }
        const reader = r.body.getReader();
        for (;;) {
          const { done, value } = await reader.read();
          if (done) break;
          if (value && value.length) S.q.push(toB64(value));
        }
        S.done = true;
      }).catch((e) => { S.err = String(e); S.done = true; });
      return 'started';
    })()`;
    const started = await tab.cdp.send('Runtime.evaluate', { expression: expr, returnByValue: true });
    if (started.exceptionDetails) throw new Error('page evaluate failed: ' + started.exceptionDetails.text);

    if (onAbort) {
      onAbort(() => {
        clientGone = true;
        tab.cdp.send('Runtime.evaluate', {
          expression: `(() => { const S = window.__relaySlots && window.__relaySlots[${JSON.stringify(rid)}]; if (S) { S.abort && S.abort(); delete window.__relaySlots[${JSON.stringify(rid)}]; } })()`,
          returnByValue: true,
        }).catch(() => {});
      });
    }

    let headSent = false;
    while (!stopPolling && !clientGone) {
      const poll = await tab.cdp.send('Runtime.evaluate', {
        expression: `(() => { const S = window.__relaySlots && window.__relaySlots[${JSON.stringify(rid)}]; if (!S) return null; const q = S.q.splice(0); return { q, done: S.done, status: S.status, headers: S.headers, err: S.err }; })()`,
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
        tab.cdp.send('Runtime.evaluate', { expression: `(() => { const R = window.__relaySlots; if (R) delete R[${JSON.stringify(rid)}]; })()`, returnByValue: true }).catch(() => {});
        if (!headSent) throw new Error(v.err || 'browser fetch failed');
        if (v.err && !clientGone) console.error('[proxy] upstream error after headers:', v.err);
        return;
      }
      await sleep(8);
    }
  } finally {
    tab.busy--;
    tab.lastUsed = Date.now();
  }
}

// ---------- WebSocket：在专用标签页里用浏览器 WebSocket API 建连，经 CDP 转发帧 ----------
const WS_ACCEPT_GUID = '258EAFA5-E914-47DA-95CA-C5AB0DC85B11';
const WS_STRIP_REQ = new Set([
  'host', 'connection', 'keep-alive', 'content-length', 'transfer-encoding', 'accept-encoding',
  'origin', 'referer', 'user-agent', 'upgrade', 'expect', 'te', 'trailer', 'cookie',
  'proxy-authorization', 'proxy-connection', 'sec-websocket-key', 'sec-websocket-version',
  'sec-websocket-extensions', 'sec-websocket-protocol', 'sec-websocket-accept',
]);

// 构造一个未掩码（服务端→客户端）的 WebSocket 帧
function wsFrame(opcode, payload) {
  const len = payload.length;
  let hdr;
  if (len < 126) hdr = Buffer.from([0x80 | opcode, len]);
  else if (len < 65536) { hdr = Buffer.alloc(4); hdr[0] = 0x80 | opcode; hdr[1] = 126; hdr.writeUInt16BE(len, 2); }
  else { hdr = Buffer.alloc(10); hdr[0] = 0x80 | opcode; hdr[1] = 127; hdr.writeBigUInt64BE(BigInt(len), 2); }
  return Buffer.concat([hdr, payload]);
}

// 从客户端字节流中解析 WS 帧（客户端帧是掩码的；处理分片与 7/16/64 位长度）
function wsParseFrames(state, chunk) {
  state.buf = state.buf.length ? Buffer.concat([state.buf, chunk]) : chunk;
  const out = [];
  for (;;) {
    const b = state.buf;
    if (b.length < 2) break;
    const fin = (b[0] & 0x80) !== 0;
    const opcode = b[0] & 0x0f;
    const masked = (b[1] & 0x80) !== 0;
    let len = b[1] & 0x7f;
    let off = 2;
    if (len === 126) { if (b.length < 4) break; len = b.readUInt16BE(2); off = 4; }
    else if (len === 127) { if (b.length < 10) break; len = Number(b.readBigUInt64BE(2)); off = 10; }
    const need = off + (masked ? 4 : 0) + len;
    if (b.length < need) break;
    let maskKey = null;
    if (masked) { maskKey = b.subarray(off, off + 4); off += 4; }
    const payload = Buffer.from(b.subarray(off, off + len));
    if (masked) for (let i = 0; i < payload.length; i++) payload[i] ^= maskKey[i & 3];
    state.buf = b.subarray(need);
    if (opcode >= 8) { out.push({ control: true, opcode, payload }); continue; }
    if (opcode !== 0) { state.fragOpcode = opcode; state.frags = [payload]; }
    else state.frags.push(payload);
    if (fin) {
      out.push({ control: false, opcode: state.fragOpcode || 2, payload: Buffer.concat(state.frags) });
      state.frags = []; state.fragOpcode = 0;
    }
  }
  return out;
}

function wsOrigin(urlStr) {
  const u = new URL(urlStr);
  if (u.protocol === 'wss:') u.protocol = 'https:';
  else if (u.protocol === 'ws:') u.protocol = 'http:';
  return u.origin;
}

async function bridgeWebSocket(clientSock, targetUrl, reqHeaders, headBuf, earlyChunks) {
  clientSock.on('error', () => {});
  const key = reqHeaders['sec-websocket-key'];
  if (!key) {
    clientSock.end('HTTP/1.1 400 Bad Request\r\nContent-Length: 0\r\nConnection: close\r\n\r\n');
    return;
  }
  let origin = wsOrigin(targetUrl);
  const fwd = {};
  for (const [k, v] of Object.entries(reqHeaders)) {
    const lk = k.toLowerCase();
    if (WS_STRIP_REQ.has(lk) || lk.startsWith('sec-') || lk.startsWith('proxy-')) continue;
    fwd[lk] = Array.isArray(v) ? v.join(', ') : String(v);
  }
  const protocols = (reqHeaders['sec-websocket-protocol'] || '')
    .split(',').map((s) => s.trim()).filter(Boolean);
  const accept = crypto.createHash('sha1').update(key + WS_ACCEPT_GUID).digest('base64');

  let tab = null;
  let closed = false;
  let upstreamOpen = false;
  let sent101 = false;
  let wsError = '';
  let cleaned = false;
  let tabBusy = false;
  const upstreamFrames = [];   // 101 发出前暂存上游帧
  const pendingClientFrames = [];

  const cleanup = () => {
    if (cleaned) return;
    cleaned = true;
    if (tab) {
      if (tabBusy) { tabBusy = false; tab.busy = Math.max(0, tab.busy - 1); tab.lastUsed = Date.now(); }
      try { tab.close(); } catch (_) {}
    }
  };
  const failClient = (status, msg) => {
    try {
      const body = JSON.stringify({ error: 'browser relay failed', detail: msg, proxy: 'browser-http-proxy' });
      const st = status === 401 ? '401 Unauthorized' : status === 504 ? '504 Gateway Timeout' : '502 Bad Gateway';
      clientSock.end(`HTTP/1.1 ${st}\r\nContent-Type: application/json\r\nContent-Length: ${Buffer.byteLength(body)}\r\nConnection: close\r\n\r\n${body}`);
    } catch (_) { try { clientSock.destroy(); } catch (_) {} }
    cleanup();
  };

  try {
    tab = await Tab.create(origin);
    // 标记 tab 为占用：WS 连接存续期间不能被空闲回收器关掉
    tab.busy++; tabBusy = true; tab.lastUsed = Date.now();
    // 若 http->https 被浏览器升级（HSTS），ws:// 目标同步升级为 wss://（https 页面不允许连 ws://）
    if (targetUrl.startsWith('ws://') && tab.origin === origin.replace(/^http:/, 'https:')) {
      targetUrl = targetUrl.replace(/^ws:/, 'wss:');
      origin = tab.origin;
    }
    await tab.cdp.send('Network.enable');
    if (Object.keys(fwd).length) await tab.cdp.send('Network.setExtraHTTPHeaders', { headers: fwd });
    await tab.cdp.send('Runtime.addBinding', { name: '__relayWsEvent' });
  } catch (e) {
    failClient(502, 'ws tab setup failed: ' + (e && e.message || e));
    return;
  }

  const openPromise = new Promise((resolve, reject) => {
    tab.cdp.on('Runtime.bindingCalled', (p) => {
      if (p.name !== '__relayWsEvent') return;
      let ev; try { ev = JSON.parse(p.payload); } catch (_) { return; }
      if (ev.t === 'open') {
        upstreamOpen = true;
        resolve(ev);
      } else if (ev.t === 'close') {
        if (!upstreamOpen) {
          reject(new Error(wsError || 'WebSocket handshake failed'));
        } else if (!closed) {
          closed = true;
          console.log(`[proxy] ws closed: ${targetUrl} code=${ev.code}`);
          let payload = Buffer.alloc(0);
          if (ev.code >= 1000 && ev.code !== 1005 && ev.code !== 1006) {
            const reason = Buffer.from(ev.reason || '', 'utf8');
            payload = Buffer.concat([Buffer.from([ev.code >> 8, ev.code & 0xff]), reason]);
          }
          try { clientSock.write(wsFrame(8, payload)); clientSock.end(); } catch (_) {}
          cleanup();
        }
      }
    });
    tab.cdp.on('Network.webSocketFrameError', (p) => {
      wsError = p.errorMessage || wsError;
    });
    tab.cdp.on('Network.webSocketFrameReceived', (p) => {
      if (closed) return;
      const r = p.response || {};
      let frame = null;
      if (r.opcode === 1) frame = wsFrame(1, Buffer.from(r.payloadData || '', 'utf8'));
      else if (r.opcode === 2) frame = wsFrame(2, Buffer.from(r.payloadData || '', 'base64'));
      if (!frame) return;
      if (!sent101) { upstreamFrames.push(frame); return; }
      try { clientSock.write(frame); } catch (_) {}
    });
  });

  // 在页面里建立 WebSocket 连接（页面 origin 已伪造为目标 origin）
  const createExpr = `(() => {
    const state = window.__relayWs = { open: false, ws: null };
    window.__relayWsSend = (data, isBinary) => {
      const ws = state.ws;
      if (!ws || ws.readyState !== 1) return false;
      if (isBinary) {
        const bin = atob(data), u8 = new Uint8Array(bin.length);
        for (let i = 0; i < bin.length; i++) u8[i] = bin.charCodeAt(i);
        ws.send(u8);
      } else {
        ws.send(data);
      }
      return true;
    };
    window.__relayWsClose = (code, reason) => {
      try { state.ws && state.ws.close(code || 1000, reason || ''); }
      catch (_) { try { state.ws && state.ws.close(); } catch (_) {} }
    };
    const proto = ${JSON.stringify(protocols)};
    let ws;
    try {
      ws = state.ws = proto.length ? new WebSocket(${JSON.stringify(targetUrl)}, proto) : new WebSocket(${JSON.stringify(targetUrl)});
    } catch (e) {
      __relayWsEvent(JSON.stringify({ t: 'close', code: 1006, reason: String(e), wasClean: false }));
      return 'err';
    }
    ws.binaryType = 'arraybuffer';
    ws.onopen = () => { state.open = true; __relayWsEvent(JSON.stringify({ t: 'open', protocol: ws.protocol })); };
    ws.onerror = () => { __relayWsEvent(JSON.stringify({ t: 'error' })); };
    ws.onclose = (e) => { __relayWsEvent(JSON.stringify({ t: 'close', code: e.code, reason: e.reason, wasClean: e.wasClean })); };
    return 'started';
  })()`;
  try {
    const started = await tab.cdp.send('Runtime.evaluate', { expression: createExpr, returnByValue: true });
    if (started.exceptionDetails) throw new Error('page evaluate failed: ' + started.exceptionDetails.text);
  } catch (e) {
    failClient(502, 'ws create failed: ' + (e && e.message || e));
    return;
  }

  const handshakeTimeout = setTimeout(() => {
    if (!upstreamOpen && !closed) {
      closed = true;
      failClient(504, 'WebSocket handshake timed out');
    }
  }, 20000);

  let openEv;
  try {
    openEv = await Promise.race([
      openPromise,
      new Promise((_, rej) => setTimeout(() => rej(new Error('timeout')), 21000)),
    ]);
  } catch (e) {
    clearTimeout(handshakeTimeout);
    if (!closed) {
      closed = true;
      const msg = String(e && e.message || e);
      if (/auth/i.test(msg)) failClient(401, msg);
      else failClient(msg === 'timeout' ? 504 : 502, msg);
    }
    return;
  }
  clearTimeout(handshakeTimeout);
  if (closed) return;

  sent101 = true;
  console.log(`[proxy] ws open: ${targetUrl}`);
  let resp = `HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: ${accept}\r\n`;
  if (openEv && openEv.protocol) resp += `Sec-WebSocket-Protocol: ${openEv.protocol}\r\n`;
  resp += '\r\n';
  try { clientSock.write(resp); } catch (_) { cleanup(); return; }
  for (const f of upstreamFrames) { try { clientSock.write(f); } catch (_) {} }
  upstreamFrames.length = 0;

  // 客户端 → 页面
  const parseState = { buf: Buffer.alloc(0), frags: [], fragOpcode: 0 };
  let sendChain = Promise.resolve();
  const sendToPage = (text, isBinary) => {
    const arg = isBinary ? text : text;
    sendChain = sendChain.then(() => tab.cdp.send('Runtime.evaluate', {
      expression: `window.__relayWsSend(${JSON.stringify(arg)}, ${isBinary ? 'true' : 'false'})`,
      returnByValue: true,
    })).catch(() => {});
  };
  const handleClientFrames = (frames) => {
    for (const f of frames) {
      if (closed) return;
      if (f.control) {
        if (f.opcode === 9) { // ping → 直接回 pong
          try { clientSock.write(wsFrame(10, f.payload)); } catch (_) {}
        } else if (f.opcode === 8) { // close
          let code = 1000;
          if (f.payload.length >= 2) code = f.payload.readUInt16BE(0);
          const reason = f.payload.length > 2 ? f.payload.subarray(2).toString('utf8') : '';
          closed = true;
          try { clientSock.write(wsFrame(8, f.payload.length >= 2 ? f.payload.subarray(0, 2) : Buffer.alloc(0))); clientSock.end(); } catch (_) {}
          tab.cdp.send('Runtime.evaluate', {
            expression: `window.__relayWsClose(${JSON.stringify(code)}, ${JSON.stringify(reason)})`,
            returnByValue: true,
          }).catch(() => {});
          cleanup();
          return;
        }
        continue; // pong
      }
      if (!upstreamOpen) { pendingClientFrames.push(f); continue; }
      if (f.opcode === 1) sendToPage(f.payload.toString('utf8'), false);
      else sendToPage(f.payload.toString('base64'), true);
    }
  };

  clientSock.on('data', (chunk) => {
    if (closed) return;
    const frames = wsParseFrames(parseState, chunk);
    handleClientFrames(frames);
  });
  const onClientGone = () => {
    if (!closed) {
      closed = true;
      console.log(`[proxy] ws closed: ${targetUrl} (client gone)`);
      tab.cdp.send('Runtime.evaluate', { expression: 'window.__relayWsClose(1000, "")', returnByValue: true }).catch(() => {});
    }
    cleanup();
  };
  clientSock.on('close', onClientGone);
  clientSock.on('end', onClientGone);
  if (headBuf && headBuf.length) handleClientFrames(wsParseFrames(parseState, headBuf));
  if (earlyChunks && earlyChunks.length) handleClientFrames(wsParseFrames(parseState, Buffer.concat(earlyChunks)));
  if (pendingClientFrames.length) {
    const rest = pendingClientFrames.splice(0);
    handleClientFrames(rest);
  }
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
    let abort = () => {};
    res.on('close', () => { if (!res.writableEnded) abort(); });
    try {
      let target = req.url;
      if (!/^https?:\/\//i.test(target)) target = `http://${req.headers.host || ''}${target}`;
      const headers = filterRequestHeaders(req.headers);
      await browserFetch(target, req.method, headers, Buffer.concat(chunks),
        (status, hs) => { headSent = true; res.writeHead(status, nodeHeaders(hs)); },
        (buf) => { if (buf.length && !res.destroyed) res.write(buf); },
        (fn) => { abort = fn; });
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

// 明文 ws:// 经 HTTP 代理（不走 CONNECT）：直接是带 Upgrade 的绝对 URL 请求
server.on('upgrade', (req, clientSocket, head) => {
  clientSocket.on('error', () => {});
  let target = req.url;
  if (!/^wss?:\/\//i.test(target)) {
    const host = req.headers.host || '';
    target = `ws://${host}${target}`;
  }
  const headers = {};
  for (const [k, v] of Object.entries(req.headers)) headers[k.toLowerCase()] = Array.isArray(v) ? v.join(', ') : String(v);
  bridgeWebSocket(clientSocket, target, headers, head, null).catch((e) => {
    console.error('[proxy] ws bridge error:', e);
    try { clientSocket.destroy(); } catch (_) {}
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
  let wsEarly = null;

  const fail = (status, msg) => {
    try {
      const body = JSON.stringify({ error: 'browser relay failed', detail: msg, proxy: 'browser-http-proxy' });
      tlsSock.end(`HTTP/1.1 ${status} Bad Gateway\r\nContent-Type: application/json\r\nContent-Length: ${Buffer.byteLength(body)}\r\nConnection: close\r\n\r\n${body}`);
    } catch (_) { try { tlsSock.destroy(); } catch (_) {} }
  };

  tlsSock.on('data', (chunk) => {
    if (busy) { if (wsEarly) wsEarly.push(chunk); return; }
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
    // WebSocket 升级：转入浏览器 WebSocket 桥接（不再走 fetch）
    const isWsUpgrade = /websocket/i.test(headers.upgrade || '') &&
      /\bupgrade\b/i.test(headers.connection || '') && headers['sec-websocket-key'];
    if (isWsUpgrade) {
      busy = true;
      wsEarly = [];
      let target;
      if (/^wss?:\/\//i.test(targetPath)) target = targetPath;
      else target = `wss://${authority}${targetPath}`;
      bridgeWebSocket(tlsSock, target, headers, buf.subarray(bodyStart), wsEarly).catch((e) => {
        console.error('[proxy] ws bridge error:', e);
        try { tlsSock.destroy(); } catch (_) {}
      });
      return;
    }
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
    let abort = () => {};
    tlsSock.on('close', () => { if (!tlsSock.writableEnded) abort(); });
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
      },
      (fn) => { abort = fn; }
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
