# browser-net-relay

本机正向代理。每个代理实例只连接一个浏览器，按调用方选择实例。默认通过浏览器转发，也可以为指定主机配置直连白名单。

| 模式 | 默认监听地址 | 上游 | 可见页面 |
| --- | --- | --- | --- |
| 默认 | `127.0.0.1:8899` | 独立的无头 Chrome，默认调试端口 9223 | 不占用日常浏览器的标签栏 |
| `--browser` | `127.0.0.1:8898` | 调用方明确指定并授权的本机浏览器 | 可能创建可见的中继页 |

两种模式都按需使用页面。普通客户端使用默认端口。仅在需要特定浏览器上下文且已获授权时，才为单个命令或单独的终端选择已有浏览器。

## 实现原理

[`ai-relay.sh`](ai-relay.sh) 通过 [`relay-instance.js`](relay-instance.js) 启动或复用本机的 Node.js 代理，把 `HTTP_PROXY`、`HTTPS_PROXY` 和证书路径传给新命令或 shell。启动模式决定代理使用哪个浏览器，目标主机名决定这次请求是否经过浏览器。

[`browser-http-proxy.js`](browser-http-proxy.js) 收到普通 HTTP 请求、`CONNECT` 或 `Upgrade` 时，先调用 [`direct.js`](direct.js) 检查目标主机名是否命中[直连白名单](#直连白名单)（`RELAY_DIRECT_HOSTS`）。未命中时，代理通过 Chrome DevTools 协议（CDP）控制中继页，由 Chrome 访问目标服务。命中时，代理直接转发 HTTP 和明文 WebSocket，为 HTTPS 和 WSS 建立 TCP 隧道。

客户端访问 `https://api.example.com/v1/models` 时，会先向本机代理发送 `CONNECT api.example.com:443`。

```text
浏览器转发    客户端 ←─ TLS ─→ 本机代理 ←─ CDP ─→ Chrome ←─ TLS ─→ 目标服务
白名单直连    客户端 ←───── TLS（经本机代理的 CONNECT 隧道）─────→ 目标服务
```

如果 `api.example.com` 命中白名单，客户端通过隧道直接验证目标服务的证书。未命中时，客户端和 Chrome 分别建立图中的两段 TLS 连接。

1. 代理向客户端出示本机 CA 为 `api.example.com` 签发的证书。完成 TLS 握手后，代理按 HTTP/1.1 解析请求，收齐请求体，滤掉 `Host`、`Content-Length` 等由浏览器生成的请求头。明文 HTTP 从解析请求开始。
2. 代理按源（协议、主机名和端口）创建或复用中继页。Chrome 首次打开 `https://api.example.com/__browser_relay_blank__` 时，代理通过 CDP 拦截这次导航，在本机返回空白 HTML。这样中继页与 API 同源，目标服务无需提供这个页面。
3. 代理通过 CDP 在中继页中执行 `fetch`。Chrome 的网络栈负责与目标服务建立 TLS 连接并请求 `/v1/models`。这次 `fetch` 不会自动携带浏览器保存的 Cookie，是否跟随重定向由客户端决定。
4. 代理用请求编号关联 `fetch` 结果和 CDP 网络事件，补齐状态码和 `Location`、`Set-Cookie` 等响应头。中继页逐块读取响应体，代理分批取回并写给客户端。客户端提前断开时，代理只取消对应的请求。

浏览器转发 WebSocket 时，握手用的额外请求头对整个页面生效，因此每条连接独占一个中继页。页面用原生 `WebSocket` 连接目标服务。握手成功后，代理向客户端返回 `101 Switching Protocols`，再通过 CDP 双向转发文本和二进制消息。

> 浏览器转发 HTTPS 时，客户端只验证本机代理出示的证书。当前实现会要求独立 Chrome 忽略上游证书错误，`--browser` 模式沿用已有浏览器的证书校验设置。

## 使用

在 macOS 上使用 zsh、Node.js 24、Chrome、OpenSSL、lsof 和 curl。首次使用已有浏览器模式或运行测试前，在本目录运行 `npm ci --ignore-scripts` 安装锁定版本的 `ws`。独立浏览器仍使用 Node.js 自带的 WebSocket。

直接运行以下命令进入默认代理环境。

```sh
./ai-relay.sh
```

只运行一条命令时，在 `--` 后面传入命令和参数。以下示例只打印该命令看到的代理地址。

```sh
./ai-relay.sh -- printenv HTTPS_PROXY
./ai-relay.sh --browser "$BROWSER_PORT" -- printenv HTTPS_PROXY
```

`BROWSER_PORT` 是已授权浏览器当前的本机调试端口。也可通过 `CDP_WS` 提供完整的浏览器调试地址，再使用 `./ai-relay.sh --browser`。默认启动命令忽略继承来的 `CDP_WS`。首次使用已有浏览器时，请在浏览器里确认调试授权。

```sh
./ai-relay.sh --no-shell
./ai-relay.sh --status
./ai-relay.sh --browser "$BROWSER_PORT" --no-shell
./ai-relay.sh --browser --status
./ai-relay.sh --browser --stop
./ai-relay.sh --stop
```

- 可以在 `RELAY_HOME` 下用 `dedicated.port` 和 `browser.port` 分别指定本机默认端口，每个文件只写一个端口号。启动器依次优先采用 `--port`、`PROXY_PORT`、当前模式的端口文件、表格中的默认值。管理自定义实例时使用相同的端口和模式。
- `CDP_PORT` 设置独立浏览器的调试端口。已有浏览器的调试端口与代理监听端口必须不同。
- 启动和停止都会核对监听进程、启动时间和浏览器配置。遇到旧版本、端口占用或模式不匹配时，脚本报错退出。任一上游不可用时，不会切换到另一个浏览器。
- `--stop` 只让所选代理停止接收新连接。现有长连接结束后进程退出。浏览器和另一个代理保持运行。
- 代理环境只传给新命令或新 shell。已运行的常驻进程会继续使用启动时的配置。脚本不自动重启其他应用。

## 直连白名单

在启动前设置 `RELAY_DIRECT_HOSTS`，两种模式都支持。下面的命令在单独的代理端口上运行一条命令。请按需替换示例域名，选择空闲端口。

```sh
RELAY_DIRECT_HOSTS='model-gateway.example.com,*.internal.example.com' \
  ./ai-relay.sh --port 8900 -- codex --no-daemon
```

要让当前终端后续启动的代理都使用同一份名单，可以先 `export`。给通配符加引号，避免 shell 展开。

```sh
export RELAY_DIRECT_HOSTS='model-gateway.example.com,*.internal.example.com'
./ai-relay.sh --port 8900
```

- 规则用逗号或空白分隔，仅匹配目标主机，忽略大小写和末尾的点。不要写协议、端口或路径。精确域名仅匹配自身，所有端口都生效。
- `*` 匹配零个或多个字符，包括点。`*.example.com` 匹配 `a.example.com` 和 `a.b.example.com`，不含 `example.com` 本身。也支持 `model-*.example.com`。单独的 `*` 匹配所有主机。未设置或留空时沿用原来的浏览器转发。
- 本机代理自行匹配规则，不依赖客户端对 `NO_PROXY` 通配符的支持。命中时由代理直连目标，HTTP 和 WebSocket 跳过浏览器，HTTPS 和 WSS 的 CONNECT 隧道透传 TLS，由客户端验证上游证书。直连失败不会改走浏览器。客户端自己按 `NO_PROXY` 绕过代理的流量不受影响。
- 规则在代理进程启动时加载，按端口隔离。相同名单可复用已有实例。改变或清空名单时，请改用空闲端口，或先执行 `./ai-relay.sh --port 8900 --stop` 再启动。已有浏览器模式的管理命令还应加 `--browser`。运行记录只保存规则摘要。

## 从共享代理迁移

先确认哪些进程还使用原端口。在原端口仍然占用时，可以用 `--port` 在空闲端口验证新实例。需要已有浏览器的程序应在选定的独立代理环境内启动，其他程序用默认环境。确认旧连接可以断开后再停止旧版进程，释放原端口。新版脚本不会接管或结束无法核实的旧进程。

## 隔离与限制

- `RELAY_HOME` 默认是 `~/.ai-relay`。同一目录内共享本机 CA，按端口隔离签发缓存、日志 `proxy-<port>.log` 和运行记录 `run/<port>.json`。运行记录不保存完整调试地址。需要独立信任范围时，请使用不同的目录。
- 只支持使用 HTTP 代理的客户端。浏览器转发路径在本机终止 HTTPS 的 TLS，能够处理请求内容。启用白名单时，启动器为子进程提供包含本机代理 CA、Node.js 内置根证书和系统根证书的证书包。脚本不修改系统信任设置。请仅在授权环境使用，妥善保管 CA 私钥和本机日志。
- HTTP 请求按来源复用中继页。多个请求同时失去同一个页面时，共用一个替代页。每条活动的 WebSocket 连接独占一页。已有浏览器模式下，同一来源最多保留一个已清空的 WebSocket 空闲页。
- 客户端断开 HTTP 或 HTTPS 连接后，代理取消对应的浏览器请求并释放状态。同页的其他请求继续运行。等待建页时断开的请求不会在页面就绪后补发。取消不能撤回上游已经处理的操作。
- 已有浏览器共用一条调试连接。若有控制命令连续等待 20 秒且期间没有任何命令应答，代理断开该连接并让挂起的请求失败。下一次请求会重新连接，Chrome 可能再次提示授权。若同期有其他命令成功，仅使超时的命令失败。此时限只适用于调试命令，业务请求可以继续等待或接收流式响应。
- 代理分批读取页面响应，避免单个大响应占住调试连接。连接超时后不会自动重放已提交的业务请求。涉及写入的操作应先核对服务端结果。
- 取消、浏览器网络错误或浏览器发送前耗时达到 5 秒时，代理记录 UTC 时间、请求编号和阶段耗时。日志中的 `intercept` 和 `continue` 分别表示从代理开始处理到收到浏览器拦截、确认放行的毫秒数。`dnsStart` 和 `sendStart` 来自浏览器响应计时，单位也是毫秒。缺少数据时显示 `-`。5 秒只用于记录慢请求，不会中断长查询。
- `TAB_IDLE_MS` 默认 1800000 毫秒，设为 0 可关闭空闲回收。已有浏览器中的 `/__browser_relay_blank__` 是中继工作页，关闭后下一次请求可能重新建页。
- 直接运行 `node browser-http-proxy.js` 时，`CDP_URL` 指定独立浏览器的本机 HTTP 调试端点，`CDP_WS` 显式选择已有浏览器。启动器会按模式设置这两项。旧的 `browser-relay.js` 为单上游工具，启动器不调用它。

## 验证

```sh
node --test test/*.test.*
python3 test/isolated-smoke.py
```

第一项覆盖白名单匹配、HTTP、TLS、页面创建和流式响应期间的断开及并发隔离。第二项在临时目录内启动两个无头浏览器和本地回显服务，验证请求落点、TLS 握手、端口冲突、复用与单独停止。直连测试还会核对上游原始证书、WebSocket 回显、浏览器页面数量和断开后的连接释放。若浏览器的本地网络策略阻止 WebSocket 回显，测试会标记该项为 `SKIP`，并检查后续 HTTP 请求和重连页面数量。可用 `CHROME_BIN` 指定 Chrome 可执行文件。测试不读取日常浏览器配置。
