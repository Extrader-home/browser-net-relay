# browser-net-relay

让「当前终端里启动的程序」发出的 HTTP(S) 请求，全部借道 Google Chrome 进程发出；本机终端、文件、工具链不变。

## 文件

- `ai-relay.sh` — 入口脚本：启动专用 Chrome 调试实例 + 本地正向代理，并进入配置好代理/证书的本机 shell。
- `browser-http-proxy.js` — 本地 HTTP/HTTPS 正向代理（MITM）。为每个域名即时签本地证书，把请求交给 CDP 驱动的 Chrome 标签页 `fetch()` 发出，支持流式响应。
- `browser-relay.js` — 旧版单上游中继（仅 AI API，端口 8787/8788），保留备用。

## 用法

```bash
cd ~/Documents/SRC/browser-net-relay
./ai-relay.sh            # 进入中继 shell；退出 exit，中继留在后台复用
./ai-relay.sh --stop     # 停止中继与专用 Chrome
```

进入后直接正常使用本机工具，例如 `curl`、`git clone https://...`、`npm`、`pip`、`brew`、`gh`、Claude Code / Codex CLI 等，它们会读取 `HTTP_PROXY`/`HTTPS_PROXY` 并信任本地 CA。

## 原理

```
终端里的程序 ──HTTP/HTTPS(+本地CA)──▶ 127.0.0.1:8899 (browser-http-proxy.js)
                                             │ CDP
                                             ▼
                                  专用 Chrome 实例的标签页 fetch
                                             │
                                             ▼
                                     外部网站 / AI API
```

所有外部连接均由 Chrome 进程发起，并复用 Chrome 自身的网络配置与浏览器身份。

## 限制

- 仅覆盖 HTTP(S)。SSH、数据库裸 TCP、ping/UDP/ICMP、WebSocket 升级、QUIC 不走这套。
- 只对「读取代理环境变量」的程序生效；Node 内置 fetch 依赖 `NODE_USE_ENV_PROXY=1`（脚本已设，需 Node 24+）。
- 请求头/响应头受浏览器 fetch 限制：`Cookie`/`User-Agent`/`Referer` 等由 Chrome 自己决定，`Set-Cookie` 不透传；依赖 Cookie 会话的终端工具可能需要 token/API key 方式。
- 未做系统级信任；只影响该 shell 内设置 `SSL_CERT_FILE`、`NODE_EXTRA_CA_CERTS` 等的程序。个别自带 CA 包且不认这些变量的程序需单独配置信任 `~/.ai-relay/ca/ca.crt`。
- 专用 Chrome 以 `--disable-web-security --test-type` 运行，仅用于这个独立 profile，不要用它登录日常网站；`--test-type` 只是为了隐藏 Chrome 的黄色警告条。
