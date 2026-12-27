'use strict';

const http = require('node:http');
const https = require('node:https');
const net = require('node:net');
const tls = require('node:tls');
const { matchesGlob } = require('node:path');
const { domainToASCII } = require('node:url');

function normalizeHost(host) {
  return host.toLowerCase().replace(/\.$/, '').replace(/^\[([0-9a-f:.]+:[0-9a-f:.]*)\]$/, '$1');
}

function parseDirectHosts(value = '') {
  const rules = new Set();
  for (const token of value.split(/[,\s]+/)) {
    if (!token) continue;
    const host = normalizeHost(token);
    if (!host.includes('%') && net.isIPv6(host)) {
      rules.add(normalizeHost(new URL('http://[' + host + ']').hostname));
      continue;
    }
    // 只允许 *，不接受 URL、端口或 glob 的其他元字符。
    // URL 的 IPv4 规范化会拒绝 127.0.*.1，只对国际化域名做 IDNA 转换。
    let pattern = host;
    if (/[^\x00-\x7f]/.test(token)) {
      pattern = /^[\p{L}\p{N}._*-]+$/u.test(token) ? domainToASCII(host) : '';
    }
    if (!pattern || pattern.length > 253 || pattern.split('.').some(label => !/^[a-z0-9_*-]{1,63}$/.test(label))) {
      throw Error('RELAY_DIRECT_HOSTS 只接受域名、IP 或带 * 的主机名，不含协议、端口或路径');
    }
    rules.add(pattern.replace(/\*+/g, '*'));
  }
  return [...rules].sort();
}

function matchesDirectHost(hostname, rules) {
  const host = normalizeHost(hostname);
  return rules.some(rule => rule.includes('*') ? matchesGlob(host, rule) : host === rule);
}

// 不把客户端与本机代理之间的逐跳头、代理凭据带到上游。
function endToEndHeaders(headers) {
  const out = { ...headers };
  for (const field of (headers.connection || '').split(',')) delete out[field.trim().toLowerCase()];
  for (const field of ['connection', 'keep-alive', 'proxy-authorization', 'proxy-authenticate',
    'proxy-connection', 'transfer-encoding', 'te', 'trailer', 'upgrade']) delete out[field];
  return out;
}

function forwardHttp(req, res, url) {
  const transport = url.protocol === 'https:' ? https : http;
  const headers = endToEndHeaders(req.headers);
  headers.host = url.host;
  delete headers.expect;
  const upstream = transport.request(url, { method: req.method, headers, agent: false, rejectUnauthorized: true });
  res.once('close', () => upstream.destroy());
  upstream.on('error', () => {
    if (res.headersSent || res.destroyed) return res.destroy();
    res.writeHead(502, { connection: 'close' });
    res.end();
  });
  upstream.on('response', incoming => {
    incoming.on('error', () => res.destroy());
    res.writeHead(incoming.statusCode, endToEndHeaders(incoming.headers));
    incoming.pipe(res);
  });
  req.pipe(upstream);
}

// CONNECT 原样转发客户端 TLS。明文 Upgrade 只把请求行改成上游需要的路径格式。
function tunnel(req, client, head, url, port) {
  const connect = req.method === 'CONNECT';
  const secure = url.protocol === 'https:' || url.protocol === 'wss:';
  const host = normalizeHost(url.hostname);
  let established = false;
  const ready = () => {
    established = true;
    if (connect) {
      client.write('HTTP/1.1 200 Connection Established\r\n\r\n');
    } else {
      const headers = endToEndHeaders(req.headers);
      headers.host = url.host;
      headers.connection = 'Upgrade';
      headers.upgrade = req.headers.upgrade;
      const lines = [req.method + ' ' + url.pathname + url.search + ' HTTP/1.1'];
      for (const [key, value] of Object.entries(headers)) lines.push(key + ': ' + value);
      remote.write(lines.join('\r\n') + '\r\n\r\n', 'latin1');
    }
    if (head.length) remote.write(head);
    client.pipe(remote).pipe(client);
  };
  const remote = !connect && secure
    ? tls.connect({ host, port, servername: net.isIP(host) ? undefined : host, rejectUnauthorized: true }, ready)
    : net.connect({ host, port }, ready);
  client.once('close', () => remote.destroy());
  client.once('end', () => { if (!established) client.destroy(); });
  remote.on('error', () => {
    if (established) client.destroy();
    else client.end('HTTP/1.1 502 Bad Gateway\r\nContent-Length: 0\r\nConnection: close\r\n\r\n');
  });
}

// 按请求的实际目标做一次决策，命中后即使连接失败也不再交给浏览器。
function forwardDirect(req, client, rules, head) {
  if (!rules.length) return false;
  const isTunnel = head !== undefined;
  try {
    if (req.url.startsWith('/') && !req.headers.host) throw Error('缺少目标主机');
    const target = req.method === 'CONNECT' ? 'https://' + req.url
      : req.url.startsWith('/') ? 'http://' + req.headers.host + req.url : req.url;
    const url = new URL(target);
    if (!matchesDirectHost(url.hostname, rules)) return false;
    const protocols = isTunnel ? ['http:', 'https:', 'ws:', 'wss:'] : ['http:', 'https:'];
    if (!protocols.includes(url.protocol) || url.username || url.password || url.port === '0') {
      throw Error('无效的直连地址');
    }
    const port = Number(url.port || (url.protocol === 'https:' || url.protocol === 'wss:' ? 443 : 80));
    if (port === req.socket.localPort && ['localhost', '127.0.0.1', '::1'].includes(normalizeHost(url.hostname))) {
      throw Error('不能直连代理自身');
    }
    if (isTunnel) tunnel(req, client, head, url, port);
    else forwardHttp(req, client, url);
  } catch {
    if (isTunnel) client.end('HTTP/1.1 400 Bad Request\r\nContent-Length: 0\r\nConnection: close\r\n\r\n');
    else { client.writeHead(400, { connection: 'close' }); client.end(); }
  }
  return true;
}

module.exports = { parseDirectHosts, matchesDirectHost, forwardDirect };
