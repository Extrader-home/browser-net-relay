#!/usr/bin/env node
// browser-http-proxy.js — 本机正向代理。直连白名单以外的请求经 Chrome 发出。
// 用法: node browser-http-proxy.js            (默认监听 127.0.0.1:8899，CDP 端口 9223)
// 每个实例只使用启动时选定的浏览器。默认使用专用实例，显式传 CDP_WS 选择已有浏览器。

const http = require('http');
const tls = require('tls');
const net = require('net');
const crypto = require('crypto');
const fs = require('fs');
const path = require('path');
const { execFileSync } = require('child_process');
const { settings, publish } = require('./relay-instance');
const { forwardDirect } = require('./direct');
const config = settings();
const { port: PROXY_PORT, home: RELAY_HOME } = config;
const CDP_URL = config.mode === 'dedicated' ? config.endpoint : null;
const CA_DIR = path.join(RELAY_HOME, 'ca');
const CERT_DIR = path.join(RELAY_HOME, 'certs', String(PROXY_PORT));
const OPENSSL = fs.existsSync('/opt/homebrew/bin/openssl') ? '/opt/homebrew/bin/openssl' : '/usr/bin/openssl';
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));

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
  // 两个实例可能同时首次启动。先在各自临时目录创建完整的一对，再原子发布。
  const tmp = fs.mkdtempSync(path.join(RELAY_HOME, '.ca-'));
  try {
    const key = path.join(tmp, 'ca.key'), cert = path.join(tmp, 'ca.crt');
    const cnf = path.join(tmp, 'openssl.cnf');
    fs.writeFileSync(cnf, [
      '[req]', 'distinguished_name=dn', 'x509_extensions=v3_ca', 'prompt=no',
      '[dn]', 'CN=Local Browser Relay CA', 'O=Local Relay',
      '[v3_ca]', 'basicConstraints=critical,CA:TRUE', 'keyUsage=critical,keyCertSign,cRLSign',
      'subjectKeyIdentifier=hash', ''
    ].join('\n'));
    ossl(['req', '-x509', '-newkey', 'rsa:2048', '-nodes', '-keyout', key, '-out', cert,
      '-days', '3650', '-sha256', '-config', cnf]);
    fs.chmodSync(key, 0o600);
    fs.renameSync(tmp, CA_DIR);
  } catch (error) {
    if (!fs.existsSync(CA_KEY) || !fs.existsSync(CA_CRT)) throw error;
  } finally {
    fs.rmSync(tmp, { recursive: true, force: true });
  }
}

// curl 等客户端指定 CA 文件后可能不再读取公共根证书，直连 TLS 仍需验证真实上游。
function ensureClientBundle() {
  const roots = new Set([...tls.rootCertificates, ...tls.getCACertificates('system')]);
  const file = path.join(CA_DIR, 'client-bundle.crt');
  const tmp = file + '.' + process.pid;
  fs.writeFileSync(tmp, [fs.readFileSync(CA_CRT, 'utf8'), ...roots, ''].join('\n'), { mode: 0o600 });
  fs.renameSync(tmp, file);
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
    // 独立序列号，避免两个实例竞争同一个 CA 序列文件。
    const out = crt + '.tmp';
    ossl(['x509', '-req', '-in', csr, '-CA', CA_CRT, '-CAkey', CA_KEY, '-set_serial', '0x' + crypto.randomBytes(16).toString('hex'),
      '-out', out, '-days', '800', '-sha256', '-extfile', ext]);
    if (!validCert(out, host)) throw new Error(`openssl 签发的证书无效: ${host}`);
    fs.renameSync(out, crt);
  }
  const ctx = tls.createSecureContext({ key: fs.readFileSync(LEAF_KEY), cert: fs.readFileSync(crt) });
  ctxCache.set(host, ctx);
  return ctx;
}

// ---------- CDP ----------
class Conn {
  static connect(url) {
    if (config.mode !== 'browser') return new WebSocket(url);
    // 共享连接的大响应需要能处理背压且可强制关闭的传输。调试端口仅在本机，不压缩。
    const BrowserSocket = require('ws');
    return new BrowserSocket(url, { perMessageDeflate: false, handshakeTimeout: 90000 });
  }
  constructor(wsUrl) {
    this.ws = Conn.connect(wsUrl);
    this.dead = false;
    this.id = 0;
    this.pending = new Map();
    this.evListeners = new Set();
    this.ws.addEventListener('close', () => this.disconnect());
    this.ws.addEventListener('error', () => this.disconnect());
    this.ws.addEventListener('message', (ev) => {
      if (this.dead) return;
      let m;
      try { m = JSON.parse(ev.data); } catch { this.disconnect(); return; }
      if (m.id && this.pending.has(m.id)) {
        const { resolve, reject, timer } = this.pending.get(m.id);
        clearTimeout(timer);
        this.lastReply = Date.now();
        this.pending.delete(m.id);
        if (m.error) reject(new Error(JSON.stringify(m.error)));
        else resolve(m.result);
      } else if (m.method) {
        for (const cb of this.evListeners) {
          try { cb(m.method, m.params, m.sessionId || null); } catch (_) {}
        }
      }
    });
  }
  open() {
    return new Promise((resolve, reject) => {
      this.ws.addEventListener('open', () => resolve());
      this.ws.addEventListener('error', () => reject(new Error('CDP websocket error')));
      this.ws.addEventListener('close', () => reject(new Error('CDP disconnected')));
    });
  }
  disconnect() {
    if (this.dead) return;
    this.dead = true;
    for (const request of this.pending.values()) {
      clearTimeout(request.timer);
      request.reject(new Error('CDP disconnected'));
    }
    this.pending.clear();
    this.evListeners.clear();
    if (browserConn === this) {
      browserConn = null;
      tabPromises.clear();
      console.warn('[proxy]', new Date().toISOString(), '浏览器连接失效，已释放挂起请求。下次请求重新连接');
    }
    if (this.ws.readyState < 2) {
      if (this.ws.terminate) this.ws.terminate();
      else this.ws.close();
    }
  }
  send(method, params = {}, sessionId = null) {
    return new Promise((resolve, reject) => {
      if (this.dead || this.ws.readyState !== 1) throw new Error('CDP disconnected');
      const id = ++this.id;
      // 只监测浏览器控制命令，业务请求可继续长时间等待或流式传输。
      const started = Date.now();
      const timer = config.mode === 'browser' ? setTimeout(() => {
        if (!this.pending.has(id)) return;
        if (!this.lastReply || this.lastReply <= started) {
          console.warn('[proxy]', new Date().toISOString(), 'CDP 无应答，断开卡住的连接', this.pending.size);
          this.disconnect();
        } else {
          this.pending.delete(id);
          reject(new Error('CDP command timeout'));
        }
      }, 20000).unref() : null;
      this.pending.set(id, { resolve, reject, timer });
      const msg = { id, method, params };
      if (sessionId) msg.sessionId = sessionId;
      try { this.ws.send(JSON.stringify(msg)); }
      catch (error) { clearTimeout(timer); this.pending.delete(id); reject(error); }
    });
  }
  onEvent(cb) { this.evListeners.add(cb); return () => this.evListeners.delete(cb); }
  close() { try { this.ws.close(); } catch (_) {} }
}

// 一个 CDP 会话：sessionId 为 null 时对应按 target 直连的旧模式（事件不带 sessionId）
class Session {
  constructor(conn, sessionId = null) {
    this.conn = conn; this.sessionId = sessionId;
    this.handlers = new Map();
    this.unsubscribe = conn.onEvent((method, params, sid) => {
      if (this.sessionId !== null && sid !== this.sessionId) return;
      for (const cb of this.handlers.get(method) || []) { try { cb(params); } catch (_) {} }
    });
  }
  on(method, cb) { if (!this.handlers.has(method)) this.handlers.set(method, []); this.handlers.get(method).push(cb); }
  send(method, params = {}) { return this.conn.send(method, params, this.sessionId); }
  close() {
    this.unsubscribe();
    this.handlers.clear();
    if (this.sessionId === null) this.conn.close();
  }
}

// 模式在进程启动时确定。端点不可用时向调用方报错，绝不自动改用另一份浏览器配置。
let browserConn = null, browserConnPromise = null;
async function getBrowserConn() {
  if (browserConn && browserConn.ws.readyState === 1) return browserConn;
  if (browserConnPromise) return browserConnPromise;
  browserConnPromise = (async () => {
    const c = new Conn(config.endpoint);
    await c.open();
    browserConn = c;
    console.log('[proxy] 已连接指定浏览器');
    return c;
  })();
  try { return await browserConnPromise; } finally { browserConnPromise = null; }
}

// ---------- 每个 origin 一个标签页（用 CDP 拦截伪造一个同源空白页，避开目标站 CSP/重定向/脚本） ----------
const tabPromises = new Map();
const BLANK_PATH = '/__browser_relay_blank__';
const TAB_IDLE_MS = Number(process.env.TAB_IDLE_MS || 30 * 60 * 1000);   // 默认 30 分钟才回收，避免频繁开关标签页（0 = 不回收）
// WebSocket 会改整页的请求头，不能借用 HTTP 的页面。只留一个已清空、已分离的空闲页给同站点下一条连接。
const idleSockets = new Map();
const SOCKET_IDLE_URL = 'about:blank#browser-relay-idle';

async function takeSocketTarget(origin) {
  const idle = idleSockets.get(origin);
  if (!idle) return null;
  idleSockets.delete(origin);
  clearTimeout(idle.timer);
  return idle.ready;
}

class Tab {
  constructor(cdp, origin, targetId, mode) {
    this.cdp = cdp; this.origin = origin; this.targetId = targetId; this.mode = mode;
    this.dead = false;
    this.busy = 0;
    this.lastUsed = Date.now();
    this.pendingRids = new Map();   // rid → 仅在本次请求存活期间保存的转发信息
    this.ridToNet = new Map();
    this.netToRid = new Map();
    this.resp = new Map();          // networkId → { status, headers, setCookies }
  }

  // 包一层 cdp.send：Chrome 侧会话被销毁（标签页被关、重载等）时把 tab 标记为 dead，由调用方重建
  async send(method, params = {}) {
    try {
      return await this.cdp.send(method, params);
    } catch (e) {
      if (/Session with given id not found/i.test(String(e && e.message || e))) this.dead = true;
      throw e;
    }
  }

  static async create(origin, { socket = false } = {}) {
    const mode = config.mode;
    const blankUrl = origin + BLANK_PATH + (socket && mode === 'browser' ? '?ws' : '');
    let cdp, targetId;
    if (mode === 'browser') {
      const conn = await getBrowserConn();
      const idleId = socket ? await takeSocketTarget(origin) : null;
      let existing = null;
      if (!socket || idleId) {
        const tg = await conn.send('Target.getTargets');
        existing = (tg.targetInfos || []).find((x) => x.type === 'page' && !x.attached &&
          (socket ? x.targetId === idleId && x.url === SOCKET_IDLE_URL : x.url === blankUrl));
      }
      if (existing) {
        targetId = existing.targetId;
        console.log('[proxy] 复用已有标签页:', origin);
      } else {
        const t = await conn.send('Target.createTarget', { url: 'about:blank', background: true });
        targetId = t.targetId;
      }
      const a = await conn.send('Target.attachToTarget', { targetId, flatten: true });
      cdp = new Session(conn, a.sessionId);
    } else {
      const resp = await fetch(`${CDP_URL}/json/new?about:blank`, { method: 'PUT' });
      if (!resp.ok) throw new Error('专用浏览器建页失败 HTTP ' + resp.status);
      const target = await resp.json();
      if (!target.webSocketDebuggerUrl) throw new Error('专用浏览器未返回页面调试地址');
      const conn = new Conn(target.webSocketDebuggerUrl);
      await conn.open();
      cdp = new Session(conn, null);
      targetId = target.id;
    }
    await cdp.send('Page.enable');
    await cdp.send('Runtime.enable');
    await cdp.send('Network.enable');
    // 保留专用配置原有的证书处理，已有浏览器使用它自己的校验设置。
    if (mode === 'dedicated') await cdp.send('Security.setIgnoreCertificateErrors', { ignore: true }).catch(() => {});
    const tab = new Tab(cdp, origin, targetId, mode);
    tab.blankUrl = blankUrl;
    tab.socket = socket;
    // 响应捕获：状态/头/Set-Cookie（JS fetch 读不到 Set-Cookie；redirect:'manual' 时状态为 0，靠 CDP 事件给出）
    cdp.on('Network.responseReceived', (p) => {
      if (!tab.netToRid.has(p.requestId)) return;
      const rec = tab.resp.get(p.requestId) || { setCookies: [] };
      rec.status = p.response.status;
      rec.headers = p.response.headers;
      rec.timing = p.response.timing;
      tab.resp.set(p.requestId, rec);
    });
    cdp.on('Network.loadingFailed', (p) => {
      const entry = tab.pendingRids.get(tab.netToRid.get(p.requestId));
      if (entry && /^net::ERR_[A-Z0-9_]+$/.test(p.errorText)) entry.error = p.errorText;
    });
    cdp.on('Network.responseReceivedExtraInfo', (p) => {
      if (!tab.netToRid.has(p.requestId)) return;
      const rec = tab.resp.get(p.requestId) || { setCookies: [] };
      const sc = [];
      for (const [k, v] of Object.entries(p.headers || {})) if (k.toLowerCase() === 'set-cookie') sc.push(...String(v).split('\n'));
      if (sc.length) rec.setCookies = sc;
      if (p.statusCode) { rec.extraStatus = p.statusCode; rec.extraHeaders = p.headers; }
      tab.resp.set(p.requestId, rec);
    });
    // 请求拦截：空白页伪造返回；代理发出的 fetch 请求注入 Cookie 头（浏览器 fetch 禁止设置 Cookie）
    cdp.on('Fetch.requestPaused', (p) => {
      if (p.request && p.request.url === blankUrl) {
        cdp.send('Fetch.fulfillRequest', {
          requestId: p.requestId,
          responseCode: 200,
          responseHeaders: [{ name: 'Content-Type', value: 'text/html' }],
          body: Buffer.from('<!doctype html><html><body></body></html>').toString('base64'),
        }).catch(() => {});
        return;
      }
      const hdrs = (p.request && p.request.headers) || {};
      let rid = null;
      for (const [k, v] of Object.entries(hdrs)) if (k.toLowerCase() === 'x-relay-rid') rid = v;
      const entry = rid ? tab.pendingRids.get(rid) : null;
      // 取消后的拦截事件可能晚到。不能把已释放的请求当成普通页面请求再发出。
      if (!entry) {
        if (rid) cdp.send('Fetch.failRequest', { requestId: p.requestId, errorReason: 'Aborted' }).catch(() => {});
        else cdp.send('Fetch.continueRequest', { requestId: p.requestId }).catch(() => {});
        return;
      }
      if (p.networkId) { tab.netToRid.set(p.networkId, rid); tab.ridToNet.set(rid, p.networkId); }
      entry.intercepted = Date.now();
      const skip = new Set(['x-relay-rid', 'host', 'content-length', 'connection', 'keep-alive', 'accept-encoding', 'cookie']);
      const arr = [];
      for (const [k, v] of Object.entries(hdrs)) if (!skip.has(k.toLowerCase())) arr.push({ name: k, value: String(v) });
      if (entry.cookie) arr.push({ name: 'Cookie', value: entry.cookie });
      cdp.send('Fetch.continueRequest', { requestId: p.requestId, headers: arr }).then(() => {
        entry.continued = Date.now();
      }).catch(() => { entry.error = 'continue_failed'; });
    });
    await cdp.send('Fetch.enable', { patterns: [{ urlPattern: blankUrl, requestStage: 'Request' }, { urlPattern: '*', requestStage: 'Request' }] });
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
    return tab;
  }

  takeResp(rid) {
    const netId = this.ridToNet.get(rid);
    if (!netId) return null;
    return this.resp.get(netId) || null;
  }

  releaseRid(rid) {
    this.pendingRids.delete(rid);
    const netId = this.ridToNet.get(rid);
    if (netId) { this.ridToNet.delete(rid); this.netToRid.delete(netId); this.resp.delete(netId); }
  }

  async clearBrowserPage(park) {
    const { conn, sessionId } = this.cdp;
    const targetId = this.targetId;
    try {
      const { targetInfo } = await conn.send('Target.getTargetInfo', { targetId });
      if (targetInfo.url !== this.blankUrl) return null; // 用户已把这个标签页用于别处
      if (!park) {
        await conn.send('Target.closeTarget', { targetId });
        return null;
      }
      await this.cdp.send('Network.setExtraHTTPHeaders', { headers: {} });
      const result = await this.cdp.send('Page.navigate', { url: SOCKET_IDLE_URL });
      if (result.errorText) return null;
      // navigate 返回时地址可能仍为空。等浏览器确认页面切换后再允许后续连接复用。
      for (let i = 0; i < 80; i++) {
        const { targetInfo: current } = await conn.send('Target.getTargetInfo', { targetId });
        if (current.url === SOCKET_IDLE_URL) return targetId;
        if (current.url && current.url !== this.blankUrl && current.url !== 'about:blank') return null;
        await sleep(25);
      }
      return null;
    } finally {
      this.cdp.close();
      await conn.send('Target.detachFromTarget', { sessionId }).catch(() => {});
    }
  }

  async close() {
    try {
      if (this.mode === 'browser') {
        const origin = this.origin;
        if (!this.socket || idleSockets.has(origin)) return await this.clearBrowserPage(false);
        const entry = { ready: this.clearBrowserPage(true).catch(() => null) };
        idleSockets.set(origin, entry);
        const targetId = await entry.ready;
        if (idleSockets.get(origin) !== entry) return;
        if (!targetId) { idleSockets.delete(origin); return; }
        if (TAB_IDLE_MS > 0) entry.timer = setTimeout(async () => {
          if (idleSockets.get(origin) !== entry) return;
          idleSockets.delete(origin);
          try {
            const { conn } = this.cdp;
            const { targetInfo } = await conn.send('Target.getTargetInfo', { targetId });
            if (!targetInfo.attached && targetInfo.url === SOCKET_IDLE_URL) await conn.send('Target.closeTarget', { targetId });
          } catch { /* 页面已关或浏览器已断开 */ }
        }, TAB_IDLE_MS).unref();
      } else {
        await fetch(`${CDP_URL}/json/close/${this.targetId}`);
        this.cdp.close();
      }
    } catch (_) {}
  }
}

function getTab(origin) {
  if (!tabPromises.has(origin)) {
    const p = Tab.create(origin);
    tabPromises.set(origin, p);
    p.catch(() => { if (tabPromises.get(origin) === p) tabPromises.delete(origin); });
  }
  return tabPromises.get(origin);
}

// 空闲回收：origin 标签页空闲超过 TAB_IDLE_MS 就关掉，避免长期运行后堆积大量标签页
setInterval(() => {
  if (!(TAB_IDLE_MS > 0)) return;
  for (const [origin, p] of tabPromises) {
    p.then((tab) => {
      if (tabPromises.get(origin) !== p || tab.busy > 0 || Date.now() - tab.lastUsed < TAB_IDLE_MS) return;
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
  'origin', 'referer', 'user-agent', 'upgrade', 'expect', 'te', 'trailer',
  'proxy-authorization', 'proxy-connection', 'sec-fetch-mode', 'sec-fetch-site', 'sec-fetch-dest',
]);
const STRIP_RES = new Set(['content-encoding', 'content-length', 'transfer-encoding', 'connection', 'keep-alive']);

function filterRequestHeaders(headers) {
  const out = {};
  for (const [k, v] of Object.entries(headers)) {
    const lk = k.toLowerCase();
    if (STRIP_REQ.has(lk) || lk.startsWith('sec-') || lk.startsWith('proxy-')) continue;
    out[lk] = Array.isArray(v) ? v.join(', ') : String(v);
  }
  return out;
}

// 从响应头里取出 Set-Cookie 列表（CDP 给的是字符串数组，Node 端小写键）
function setCookiesOf(rec) {
  if (!rec) return [];
  if (Array.isArray(rec.setCookies) && rec.setCookies.length) return rec.setCookies;
  const out = [];
  for (const [k, v] of Object.entries(rec.headers || rec.extraHeaders || {})) {
    if (k.toLowerCase() === 'set-cookie') out.push(...String(v).split('\n'));
  }
  return out;
}

// 只停止当前请求的等待。建页可能由其他请求共享，不能随客户端一起撤销。
async function waitForClient(pending, signal) {
  if (!signal) return pending;
  const { promise, reject } = Promise.withResolvers();
  const cancel = () => reject(signal.reason);
  signal.addEventListener('abort', cancel, { once: true });
  try {
    if (signal.aborted) cancel();
    return await Promise.race([pending, promise]);
  } finally {
    signal.removeEventListener('abort', cancel);
  }
}

async function browserFetch(targetUrl, method, headers, bodyBuf, onHead, onData, signal) {
  const origin = new URL(targetUrl).origin;
  for (let attempt = 0; ; attempt++) {
    signal?.throwIfAborted();
    // 多个请求可能同时丢失同一个页面。只清理本次借到的页面，后到的失败复用第一条重试创建的新页面。
    const lease = getTab(origin);
    try {
      const tab = await waitForClient(lease, signal);
      signal?.throwIfAborted();
      return await browserFetchOnce(tab, targetUrl, method, headers, bodyBuf, onHead, onData, signal);
    } catch (e) {
      const msg = String(e && e.message || e);
      const lostSession = /Session with given id not found/i.test(msg);
      if (!lostSession && msg !== 'CDP disconnected') throw e;
      if (tabPromises.get(origin) === lease) {
        tabPromises.delete(origin);
        lease.then((tab) => tab.cdp.close()).catch(() => {});
        console.error('[proxy] 中继页连接失效:', origin);
      }
      if (!lostSession || attempt >= 2) throw e;
    }
  }
}

async function browserFetchOnce(tab, targetUrl, method, headers, bodyBuf, onHead, onData, signal) {
  const u = new URL(targetUrl);
  const origin = u.origin;
  tab.busy++;
  tab.lastUsed = Date.now();
  const rid = 'r' + (++fetchSeq);
  let completed = false;
  const entry = { cookie: headers.cookie || '', start: Date.now() };
  try {
    // 浏览器会把 HSTS 域名的 http:// 自动升级为 https://，tab 落在 https 版本上时同步升级目标 URL
    if (u.protocol === 'http:' && tab.origin === origin.replace(/^http:/, 'https:')) {
      targetUrl = targetUrl.replace(/^http:/, 'https:');
    }
    tab.pendingRids.set(rid, entry);
    const pageHeaders = { ...headers, 'x-relay-rid': rid };
    delete pageHeaders.cookie;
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
        headers: ${JSON.stringify(pageHeaders)},
        body: body,
        credentials: 'omit',
        cache: 'no-store',
        redirect: 'manual',
        signal: ac.signal
      }).then(async (r) => {
        // redirect: 'manual' 时 3xx 响应的 status 为 0（opaque-redirect），真实状态与 Location 由 CDP 响应事件补
        S.status = r.status;
        S.headers = Array.from(r.headers.entries());
        S.type = r.type;
        if (r.type === 'opaqueredirect') {
          S.status = 302;
          S.done = true;
          return;
        }
        if (!r.body) { S.done = true; return; }
        const reader = r.body.getReader();
        for (;;) {
          const { done, value } = await reader.read();
          if (done) break;
          // 限制单条控制消息的体积，避免单个大响应长期占住共享连接。
          for (let pos = 0; value && pos < value.length; pos += 65536) {
            S.q.push(toB64(value.subarray(pos, pos + 65536)));
          }
        }
        S.done = true;
      }).catch((e) => { S.err = String(e); S.done = true; });
      return 'started';
    })()`;
    const started = await waitForClient(tab.send('Runtime.evaluate', { expression: expr, returnByValue: true }), signal);
    if (started.exceptionDetails) throw new Error('page evaluate failed: ' + started.exceptionDetails.text);

    let headSent = false;
    const waitResp = async (rid2) => {
      for (let i = 0; i < 40; i++) {
        signal?.throwIfAborted();
        const rec = tab.takeResp(rid2);
        if (rec && (rec.status || rec.extraStatus)) return rec;
        await sleep(8);
      }
      return tab.takeResp(rid2);
    };
    for (;;) {
      signal?.throwIfAborted();
      const poll = await waitForClient(tab.send('Runtime.evaluate', {
        expression: `(() => { const S = window.__relaySlots && window.__relaySlots[${JSON.stringify(rid)}]; if (!S) return null; let n = 0, bytes = 0; while (n < S.q.length && bytes < 350000) bytes += S.q[n++].length; const q = S.q.splice(0, n); return { q, done: S.done && !S.q.length, status: S.status, headers: S.headers, err: S.err, type: S.type }; })()`,
        returnByValue: true,
      }), signal);
      signal?.throwIfAborted();
      const v = poll.result && poll.result.value;
      if (!v) throw new Error('browser request state lost');
      if (!headSent && v.status) {
        headSent = true;
        const rec = await waitResp(rid);
        signal?.throwIfAborted();
        const merged = new Map();
        for (const [k, val] of (v.headers || [])) merged.set(k.toLowerCase(), val);
        if (rec && rec.headers) for (const [k, val] of Object.entries(rec.headers)) merged.set(k.toLowerCase(), String(val));
        if (rec && rec.extraHeaders) for (const [k, val] of Object.entries(rec.extraHeaders)) merged.set(k.toLowerCase(), String(val));
        const hs = [...merged.entries()].filter(([k]) => !STRIP_RES.has(k) && k !== 'set-cookie');
        // Set-Cookie 不经 JS fetch 暴露，从 CDP 响应事件补回（客户端要做 cookie 轮换）
        const sc = setCookiesOf(rec);
        if (sc.length) hs.push(['set-cookie', sc]);
        const realStatus = (rec && (rec.status || rec.extraStatus)) || v.status;
        onHead(realStatus, hs);
      }
      if (v.q && v.q.length) for (const s of v.q) onData(Buffer.from(s, 'base64'));
      if (v.done) {
        completed = true;
        if (!headSent) throw new Error(v.err || 'browser fetch failed');
        if (v.err) console.error('[proxy] upstream error after headers:', v.err);
        return;
      }
      await sleep(8);
    }
  } finally {
    tab.busy--;
    tab.lastUsed = Date.now();
    // 仅记录阶段、耗时和浏览器错误码，不记录地址、请求头或请求体。
    const timing = tab.takeResp(rid)?.timing;
    if (signal?.aborted || entry.error || timing?.sendStart >= 5000) {
      const elapsed = t => t == null ? '-' : t - entry.start;
      const phase = entry.error || (signal?.aborted ? 'client_cancel' : 'slow_send');
      console.warn('[proxy]', new Date().toISOString(), rid, phase,
        'ms', elapsed(tab.lastUsed), 'intercept', elapsed(entry.intercepted), 'continue', elapsed(entry.continued),
        'dnsStart', timing?.dnsStart ?? '-', 'sendStart', timing?.sendStart ?? '-');
    }
    tab.releaseRid(rid);
    // 开始请求的脚本和清理脚本经同一 CDP 会话依次发送，即使开始脚本还没应答也要清理。
    tab.send('Runtime.evaluate', {
      expression: `(() => {
        const R = window.__relaySlots, id = ${JSON.stringify(rid)};
        if (!R || !R[id]) return;
        if (!${completed}) R[id].abort();
        delete R[id];
      })()`,
      returnByValue: true,
    }).catch(() => {});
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
    tab = await Tab.create(origin, { socket: true });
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
  for (const [k, v] of hs) {
    if (k.toLowerCase() === 'set-cookie' && Array.isArray(v)) { out[k] = v; continue; }
    out[k] = v;
  }
  return out;
}

const server = http.createServer((req, res) => {
  if (forwardDirect(req, res, config.directHosts)) return;
  const chunks = [];
  req.on('data', (c) => chunks.push(c));
  req.on('end', async () => {
    if (res.destroyed) return;
    let headSent = false;
    const client = new AbortController();
    res.once('close', () => { if (!res.writableEnded) client.abort(); });
    try {
      let target = req.url;
      if (!/^https?:\/\//i.test(target)) target = `http://${req.headers.host || ''}${target}`;
      const headers = filterRequestHeaders(req.headers);
      await browserFetch(target, req.method, headers, Buffer.concat(chunks),
        (status, hs) => { headSent = true; res.writeHead(status, nodeHeaders(hs)); },
        (buf) => { if (buf.length && !res.destroyed) res.write(buf); },
        client.signal);
      if (!client.signal.aborted) res.end();
    } catch (e) {
      if (client.signal.aborted) return;
      console.error(`[proxy] http fail ${req.headers.host || ''}: ${e && e.message || e}`);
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
  if (forwardDirect(req, clientSocket, config.directHosts, head)) return;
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
  if (forwardDirect(req, clientSocket, config.directHosts, head)) return;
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
  // 握手后客户端可能直接离开，或只发送了部分请求体。
  tlsSock.once('end', () => { if (!busy && !tlsSock.writableEnded) tlsSock.destroy(); });

  const fail = (status, msg) => {
    console.error(`[proxy] fail ${status} ${authority}: ${msg}`);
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
    const client = new AbortController();
    // CONNECT 对端超时后可能只触发 end，等待 close 会让浏览器请求一直占用连接。
    let finished = false;
    const disconnected = () => {
      if (client.signal.aborted || finished) return;
      client.abort();
      tlsSock.destroy();
    };
    tlsSock.once('end', disconnected);
    tlsSock.once('error', disconnected);
    tlsSock.once('close', disconnected);
    const statusText = (s) => http.STATUS_CODES[s] || 'OK';
    browserFetch(target, method, fwd, Buffer.from(body),
      (status, hs) => {
        headSent = true;
        let out = `HTTP/1.1 ${status} ${statusText(status)}\r\n`;
        for (const [k, v] of hs) {
          if (STRIP_RES.has(k.toLowerCase())) continue;
          const vals = Array.isArray(v) ? v : [v];
          for (let one of vals) {
            one = String(one).replace(/[\r\n]+/g, ' ').trim();
            out += `${k}: ${one}\r\n`;
          }
        }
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
      client.signal
    ).then(() => {
      finished = true;
      if (client.signal.aborted) return;
      if (!headSent) return fail(502, 'no response headers');
      if (!tlsSock.__noBody) tlsSock.write('0\r\n\r\n');
      tlsSock.end();
    }).catch((e) => {
      finished = true;
      if (client.signal.aborted) return;
      if (headSent) console.error('[proxy] 响应中途出错:', target.slice(0, 100), String(e && e.message || e));
      if (!headSent) fail(502, String(e && e.message || e));
      else tlsSock.destroy();
    });
  });
}

if (require.main === module) {
  process.umask(0o077);
  server.on('error', (error) => {
    console.error('[proxy] 监听失败', error.code);
    process.exitCode = 1;
  });
  server.listen(PROXY_PORT, '127.0.0.1', () => {
    try {
      fs.mkdirSync(CERT_DIR, { recursive: true });
      ensureCA();
      if (config.directHosts.length) ensureClientBundle();
      publish(config);
    } catch (error) {
      console.error('[proxy] 初始化失败', error.message);
      process.exit(1);
    }
    console.log('[proxy] 就绪', config.mode, '端口', PROXY_PORT, '浏览器端口', config.cdpPort);
    process.once('SIGTERM', () => {
      server.close(() => process.exit(0));
    });
  });
}

module.exports = { Conn, Tab, browserFetch, server };
