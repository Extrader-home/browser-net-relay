'use strict';

// 只在回环地址上运行。一个监听端口固定对应一种模式和一个浏览器端点。
const fs = require('node:fs');
const path = require('node:path');
const os = require('node:os');
const { createHash } = require('node:crypto');
const { execFileSync, spawn } = require('node:child_process');
const { parseDirectHosts } = require('./direct');

function portNumber(value) {
  if (!/^[1-9]\d{0,4}$/.test(String(value)) || Number(value) > 65535) throw Error('端口须为 1 到 65535 的整数');
  return Number(value);
}

function settings(env = process.env, { inspect = false } = {}) {
  const mode = env.RELAY_MODE || (env.CDP_WS ? 'browser' : 'dedicated');
  if (!['dedicated', 'browser'].includes(mode)) throw Error('未知浏览器模式');
  const browser = mode === 'browser';
  const port = portNumber(env.PROXY_PORT || (browser ? 8898 : 8899));
  const home = path.resolve(env.RELAY_HOME || path.join(os.homedir(), '.ai-relay'));
  const dir = path.join(home, 'run');
  const instance = { mode, port, home, dir, record: path.join(dir, port + '.json') };
  // 管理已有实例时无需重新提供启动时的直连名单。
  if (!inspect) {
    instance.directHosts = parseDirectHosts(env.RELAY_DIRECT_HOSTS);
    if (instance.directHosts.length) {
      instance.directId = createHash('sha256').update(instance.directHosts.join(',')).digest('hex');
    }
  }
  const raw = browser ? env.CDP_WS : (env.CDP_URL || 'http://127.0.0.1:' + portNumber(env.CDP_PORT || 9223));
  if (!raw && inspect) return instance;
  if (!raw) throw Error('需要显式指定浏览器调试端口或 CDP_WS');
  let url;
  try { url = new URL(raw); } catch { throw Error('无效的浏览器端点'); }
  if (url.protocol !== (browser ? 'ws:' : 'http:') ||
      !['127.0.0.1', 'localhost', '[::1]'].includes(url.hostname) ||
      url.username || url.password || url.hash || url.search ||
      (browser ? !/^\/devtools\/browser(?:\/[\w-]+)?$/.test(url.pathname) : url.pathname !== '/')) {
    throw Error('浏览器端点必须是本机调试地址');
  }
  const cdpPort = portNumber(url.port || 80);
  if (port === cdpPort) throw Error('代理端口和调试端口不能相同');
  const endpoint = browser ? url.href : url.origin;
  const endpointId = createHash('sha256').update(endpoint).digest('hex');
  return { ...instance, endpoint, cdpPort, endpointId };
}

function started(pid) {
  return execFileSync('ps', ['-p', String(pid), '-o', 'lstart='], {
    encoding: 'utf8', env: { ...process.env, LC_ALL: 'C' }, stdio: ['ignore', 'pipe', 'ignore'],
  }).trim();
}

function listener(port) {
  try {
    const text = execFileSync('lsof', ['-nP', '-t', '-iTCP:' + port, '-sTCP:LISTEN'], {
      encoding: 'utf8', stdio: ['ignore', 'pipe', 'pipe'],
    });
    const ids = [...new Set(text.trim().split(/\s+/))];
    if (ids.length !== 1 || !/^\d+$/.test(ids[0])) throw Error('监听者不唯一');
    return Number(ids[0]);
  } catch (e) {
    if (e.status === 1 && !e.stdout && !e.stderr) return null;
    throw Error('无法确认端口 ' + port + ' 的监听进程');
  }
}

// 仅在 listen 成功后发布，另一个进程启动失败时不会覆盖当前所有者。
function publish(config) {
  const { port, mode, cdpPort, endpointId, record, dir } = config;
  fs.mkdirSync(dir, { recursive: true, mode: 0o700 });
  const state = { pid: process.pid, started: started(process.pid), port, mode, cdpPort, endpointId, directId: config.directId };
  const tmp = record + '.' + process.pid;
  fs.writeFileSync(tmp, JSON.stringify(state) + '\n', { mode: 0o600 });
  fs.renameSync(tmp, record);
  process.once('exit', () => {
    try {
      if (JSON.parse(fs.readFileSync(record, 'utf8')).pid === process.pid) fs.unlinkSync(record);
    } catch { /* 下次启动重新核对监听者 */ }
  });
}

function inspectInstance(config) {
  const { mode, port, record, endpointId } = config;
  const pid = listener(port);
  if (pid === null) return null;
  let state;
  try { state = JSON.parse(fs.readFileSync(record, 'utf8')); } catch { /* 旧版本或其他服务 */ }
  if (state?.pid !== pid || state.port !== port || !state.started || started(pid) !== state.started) {
    throw Error('端口 ' + port + ' 已有未核实的监听进程，未复用或停止它');
  }
  if (mode !== state.mode || (endpointId && state.endpointId !== endpointId)) {
    throw Error('端口 ' + port + ' 的浏览器模式或端点不匹配，请选择其他代理端口');
  }
  if (config.directHosts && config.directId !== state.directId) {
    throw Error('端口 ' + port + ' 的 RELAY_DIRECT_HOSTS 不同，请用 --port 选择空闲端口，或先用 --stop 停止旧实例');
  }
  return state;
}

function launch(config) {
  fs.mkdirSync(config.home, { recursive: true, mode: 0o700 });
  const output = fs.openSync(path.join(config.home, 'proxy-' + config.port + '.log'), 'a', 0o600);
  try {
    const child = spawn(process.execPath, [path.join(__dirname, 'browser-http-proxy.js')], {
      detached: true, stdio: ['ignore', output, output],
    });
    child.unref();
    return child.pid;
  } finally {
    fs.closeSync(output);
  }
}

module.exports = { settings, inspectInstance, publish, portNumber, listener };

if (require.main === module) {
  try {
    const action = process.argv[2];
    const config = settings(process.env, { inspect: ['status', 'stop'].includes(action) });
    if (action === 'browser-ready') {
      if (!listener(config.cdpPort)) throw Error('指定的浏览器调试端口未监听');
      process.exit(0);
    }
    const state = inspectInstance(config);
    if (action === 'launch') {
      console.log(state ? state.pid : launch(config));
    } else if (!state) {
      if (action !== 'check') console.log('[ai-relay] 端口 ' + config.port + ' 未运行');
      process.exitCode = action === 'stop' ? 0 : 3;
    } else if (action === 'stop') {
      process.kill(state.pid, 'SIGTERM');
      console.log('[ai-relay] 已通知端口 ' + config.port + ' 的代理停止接收新连接');
    } else if (action === 'status') {
      console.log('[ai-relay] ' + state.mode + ' 端口 ' + state.port + '，浏览器端口 ' + state.cdpPort + '，PID ' + state.pid +
        (state.directId ? '，已启用直连白名单' : ''));
    }
  } catch (error) {
    console.error('[ai-relay] ' + error.message);
    process.exitCode = 1;
  }
}
