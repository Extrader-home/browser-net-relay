#!/bin/zsh
# ai-relay.sh — 让「这个终端里启动的程序的 HTTP(S) 请求」全部借道 Chrome 发出。
# 终端本身、本机文件、本机工具链都不变；变的是网络出口进程。
#
# 用法:
#   ./ai-relay.sh           启动/复用浏览器中继，进入已配好代理与证书的本机 shell
#   ./ai-relay.sh --no-shell  只启动中继，不进入新 shell
#   ./ai-relay.sh --stop    停掉中继和专用 Chrome

set -u
DIR="${0:A:h}"
LOG_DIR="$HOME/.ai-relay"
PROFILE_DIR="$HOME/.chrome-ai-relay-univ"
CDP_PORT="${CDP_PORT:-9223}"
PROXY_PORT="${PROXY_PORT:-8899}"
CDP_URL="http://127.0.0.1:${CDP_PORT}"
CA_CRT="$LOG_DIR/ca/ca.crt"

port_up() { nc -z 127.0.0.1 "$1" >/dev/null 2>&1; }
cdp_up()  { curl -sf -m 2 "$CDP_URL/json/version" >/dev/null 2>&1; }

if [[ "${1:-}" == "--stop" ]]; then
  pkill -f "$DIR/browser-http-proxy.js" 2>/dev/null
  pkill -f "user-data-dir=$PROFILE_DIR" 2>/dev/null
  echo "[ai-relay] 已停止中继与专用 Chrome"
  exit 0
fi

mkdir -p "$LOG_DIR"

# 1. 专用 Chrome：独立 profile，开 CDP 和 --disable-web-security（仅这个调试实例生效）
#    --test-type 只用于让 Chrome 不再显示那条黄色警告条，同样仅作用于这个调试实例
if ! cdp_up; then
  echo "[ai-relay] 启动专用 Chrome 调试实例 (CDP :${CDP_PORT})..."
  # --headless=new：只做网络栈，不弹窗口/标签页；仍保留独立 profile 与 CDP
  # --test-type 只用于让 Chrome 不再显示那条黄色警告条，同样仅作用于这个调试实例
  open -na "Google Chrome" --args \
    --headless=new \
    --remote-debugging-port="$CDP_PORT" \
    --user-data-dir="$PROFILE_DIR" \
    --disable-web-security \
    --test-type \
    --no-first-run --no-default-browser-check about:blank
  for i in {1..80}; do cdp_up && break; sleep 0.25; done
  if ! cdp_up; then
    echo "[ai-relay] Chrome 调试端口 ${CDP_PORT} 未就绪（被策略禁用或端口占用）" >&2
    exit 1
  fi
fi

# 2. 本地 HTTP(S) 正向代理（MITM 后经浏览器标签页 fetch 转发）
if ! port_up "$PROXY_PORT"; then
  echo "[ai-relay] 启动浏览器正向代理 127.0.0.1:${PROXY_PORT} ..."
  CDP_URL="$CDP_URL" PROXY_PORT="$PROXY_PORT" nohup node "$DIR/browser-http-proxy.js" >"$LOG_DIR/proxy.log" 2>&1 &
  disown
fi
for i in {1..120}; do
  if port_up "$PROXY_PORT" && [[ -f "$CA_CRT" ]]; then break; fi
  sleep 0.25
done
if ! port_up "$PROXY_PORT"; then
  echo "[ai-relay] 代理启动失败，日志：" >&2
  tail -n 30 "$LOG_DIR/proxy.log" >&2 2>/dev/null
  exit 1
fi
echo "[ai-relay] 就绪：终端 HTTP(S) 流量 → http://127.0.0.1:${PROXY_PORT} → Chrome"

# 3. 让本 shell 启动的所有程序都走这个代理（大小写都设，兼容不同 CLI）
export HTTP_PROXY="http://127.0.0.1:${PROXY_PORT}"
export HTTPS_PROXY="$HTTP_PROXY"
export ALL_PROXY="$HTTP_PROXY"
export http_proxy="$HTTP_PROXY"
export https_proxy="$HTTP_PROXY"
export all_proxy="$HTTP_PROXY"
export NO_PROXY="localhost,127.0.0.1,::1${NO_PROXY:+,$NO_PROXY}"
export no_proxy="$NO_PROXY"

# Node 内置 fetch/undici 只有开了这个才认代理环境变量
export NODE_USE_ENV_PROXY=1

# 信任本地 CA：代理会为每个域名即时签发证书；只影响这个 shell 启动的程序
export SSL_CERT_FILE="$CA_CRT"
export NODE_EXTRA_CA_CERTS="$CA_CRT"
export CURL_CA_BUNDLE="$CA_CRT"
export REQUESTS_CA_BUNDLE="$CA_CRT"
export PIP_CERT="$CA_CRT"
export GIT_SSL_CAINFO="$CA_CRT"
export NPM_CONFIG_CAFILE="$CA_CRT"
export AWS_CA_BUNDLE="$CA_CRT"
export DENO_CERT="$CA_CRT"
export CODEX_CA_CERTIFICATE="$CA_CRT"

# Homebrew 启动时会清空环境变量（只保留白名单里的 proxy/HOMEBREW_* 等），上面的 CA 变量会被丢掉，
# 导致 brew 下载 bottle 时用系统 CA 校验本地代理签发的证书而失败。通过 HOMEBREW_CURLRC 让 brew 自己的
# curl 带上本地 CA；仅当用户没有自定义 curlrc 时设置，避免覆盖个人配置。
if [[ -z "${HOMEBREW_CURLRC:-}" && ! -f "$HOME/.curlrc" ]]; then
  export HOMEBREW_CURLRC="$LOG_DIR/curlrc"
  printf 'cacert = "%s"\n' "$CA_CRT" > "$HOMEBREW_CURLRC"
fi

# 旧方案（只代理 AI API、把 BASE_URL 指向 127.0.0.1:8787/8788）的变量去掉，避免绕开通用代理
unset OPENAI_BASE_URL OPENAI_API_BASE ANTHROPIC_BASE_URL

# 4. codex 的 app-server daemon 是常驻进程：如果它在本 shell 之前启动，就不会继承上面的代理/CA 环境，
#    导致 codex TUI 的请求直连失败。检测到 daemon 环境里没有中继代理时重启它，让它继承当前环境。
if command -v codex >/dev/null 2>&1; then
  DAEMON_PID=""
  if [[ -f "$HOME/.codex/app-server-daemon/daemon.pid" ]]; then
    DAEMON_PID=$(python3 -c 'import json,sys
try: print(json.load(open(sys.argv[1])).get("pid",""))
except Exception: pass' "$HOME/.codex/app-server-daemon/daemon.pid" 2>/dev/null)
  fi
  daemon_needs_proxy() {
    local p="$1" envs
    envs=$(ps eww -p "$p" 2>/dev/null) || return 1
    [[ "$envs" == *"HTTPS_PROXY=${HTTP_PROXY}"* ]] || return 0
    [[ "$envs" == *"SSL_CERT_FILE=${CA_CRT}"* ]] || return 0
    [[ "$envs" == *"CODEX_CA_CERTIFICATE=${CA_CRT}"* ]] || return 0
    return 1
  }
  if [[ -n "$DAEMON_PID" ]] && ps -p "$DAEMON_PID" >/dev/null 2>&1; then
    if daemon_needs_proxy "$DAEMON_PID"; then
      echo "[ai-relay] codex app-server daemon 未继承中继代理/CA，正在重启 ..."
      codex app-server daemon restart >/dev/null 2>&1 || true
      sleep 1
      NEW_PID=$(python3 -c 'import json,sys
try: print(json.load(open(sys.argv[1])).get("pid",""))
except Exception: pass' "$HOME/.codex/app-server-daemon/daemon.pid" 2>/dev/null)
      if [[ -n "$NEW_PID" ]] && ps -p "$NEW_PID" >/dev/null 2>&1; then
        if daemon_needs_proxy "$NEW_PID"; then
          echo "[ai-relay] 警告：新 codex daemon (pid $NEW_PID) 仍未继承代理环境" >&2
        else
          echo "[ai-relay] codex daemon 已重启 (pid $NEW_PID)，代理环境已生效"
        fi
      else
        echo "[ai-relay] 警告：codex daemon 重启失败（codex 仍可用，但可能直连失败）" >&2
      fi
    fi
  elif command -v codex >/dev/null 2>&1; then
    # daemon 未运行：如果之后 codex 从当前 shell 首次拉起，会自动继承环境，无需处理
    :
  fi
fi

if [[ "${1:-}" == "--no-shell" ]]; then
  exit 0
fi

cat <<'EOF'
[ai-relay] 已进入中继 shell：本机环境不变，HTTP(S) 请求统一由 Chrome 进程发出。
  试试:  curl -sS https://api.openai.com/v1/models -H "Authorization: Bearer sk-test"
  退出这一层: exit   （中继会留在后台复用；彻底停止运行 ai-relay.sh --stop）
EOF
exec "${SHELL:-/bin/zsh}" -i
