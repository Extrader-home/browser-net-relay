#!/bin/zsh
# 只给新启动的命令或 shell 配置代理。实例隔离不依赖目标站点或客户端名称。
set -eu
DIR="${0:A:h}"
RELAY_HOME="${RELAY_HOME:-$HOME/.ai-relay}"
RELAY_HOME="${RELAY_HOME:A}"
mode=dedicated
action=start
use_shell=1
browser_ws=""
proxy_port="${PROXY_PORT:-}"

relay_usage() {
  cat <<'HELP'
ai-relay.sh [--browser [调试端口]] [--port 代理端口] [--no-shell | --status | --stop | -- 命令 参数...]
  默认使用独立无头浏览器，代理端口 8899。--browser 使用已授权的浏览器，代理端口默认 8898。
  已有浏览器的调试端口可用参数提供，也可在显式选择 --browser 时通过 CDP_WS 提供完整地址。
  --no-shell 仅启动代理。--status 查看实例。--stop 只停止选中的代理，保留浏览器。
  RELAY_DIRECT_HOSTS 指定直连主机，用逗号分隔，支持 * 通配，例如 'api.example.com,*.internal.example.com'。
HELP
}

while (( $# )); do
  case "$1" in
    --browser)
      mode=browser
      browser_ws="${CDP_WS:-}"
      if [[ "${2:-}" == <-> ]]; then
        browser_ws="ws://127.0.0.1:${2}/devtools/browser"
        shift
      fi ;;
    --port)
      [[ "${2:-}" == <-> ]] || { echo '缺少代理端口' >&2; exit 2; }
      proxy_port="$2"
      shift ;;
    --no-shell) use_shell=0 ;;
    --stop|--status) action="${1#--}" ;;
    --)
      shift
      (( $# )) || { echo '缺少要执行的命令' >&2; exit 2; }
      break ;;
    --help|-h) relay_usage; exit 0 ;;
    *) relay_usage >&2; exit 2 ;;
  esac
  shift
done

# 本机可分别指定两个默认端口。配置只包含十进制数字，不作为 shell 脚本执行。
port_file="$RELAY_HOME/$mode.port"
if [[ -z "$proxy_port" && -f "$port_file" ]]; then
  proxy_port=$(<"$port_file")
  [[ "$proxy_port" == <-> ]] || { echo "[ai-relay] 无效的端口配置 $port_file" >&2; exit 2; }
fi
if [[ "$mode" == browser ]]; then
  proxy_port="${proxy_port:-8898}"
else
  proxy_port="${proxy_port:-8899}"
fi
cdp_port="${CDP_PORT:-9223}"
profile_dir="$HOME/.chrome-ai-relay-univ"
if [[ "$cdp_port" != 9223 ]]; then profile_dir="$profile_dir-$cdp_port"; fi
cdp_url="http://127.0.0.1:$cdp_port"
log_file="$RELAY_HOME/proxy-$proxy_port.log"
ca_crt="$RELAY_HOME/ca/ca.crt"

# 代理自己的本地控制连接不能继承调用方的代理设置。
relay_env=(env -u HTTP_PROXY -u HTTPS_PROXY -u ALL_PROXY -u http_proxy -u https_proxy -u all_proxy
  NODE_USE_ENV_PROXY=0 "RELAY_HOME=$RELAY_HOME" "RELAY_MODE=$mode" "PROXY_PORT=$proxy_port"
  "CDP_PORT=$cdp_port" "CDP_URL=$cdp_url" "CDP_WS=$browser_ws")
relay_control() { "${relay_env[@]}" node "$DIR/relay-instance.js" "$1"; }
relay_cdp_ready() {
  curl -q --noproxy '*' -fsS --max-time 2 "$cdp_url/json/version" 2>/dev/null | grep -q '"webSocketDebuggerUrl"'
}

if [[ "$action" != start ]]; then
  relay_control "$action"
  exit $?
fi

if relay_control check; then
  if [[ "$mode" == dedicated ]] && ! relay_cdp_ready; then
    # 专用浏览器已退出（被关闭或崩溃）时旧代理会一直返回 502，停掉它并重启浏览器与代理。
    echo "[ai-relay] 专用浏览器未响应，重启 $mode 代理与浏览器" >&2
    relay_control stop >/dev/null 2>&1 || true
    for i in {1..50}; do relay_control check 2>/dev/null || break; sleep 0.1; done
    if relay_control check 2>/dev/null; then
      echo "[ai-relay] 旧代理未能停止，请检查 $log_file" >&2
      exit 1
    fi
    rc=3
  else
    echo "[ai-relay] 复用 $mode 代理，端口 $proxy_port" >&2
    rc=0
  fi
else
  rc=$?
fi
if (( rc == 3 )); then
  if [[ "$mode" == dedicated ]] && ! relay_cdp_ready; then
    if nc -z 127.0.0.1 "$cdp_port" 2>/dev/null; then
      echo "[ai-relay] 调试端口已被占用，未切换浏览器" >&2
      exit 1
    fi
    open -na "Google Chrome" --args --headless=new --remote-debugging-port="$cdp_port" \
      --user-data-dir="$profile_dir" --no-first-run --no-default-browser-check about:blank
    for i in {1..80}; do relay_cdp_ready && break; sleep 0.25; done
    relay_cdp_ready || { echo '[ai-relay] 专用浏览器未就绪' >&2; exit 1; }
  elif [[ "$mode" == browser ]]; then
    # 只检查监听状态，避免连接两次导致额外授权提示。
    "${relay_env[@]}" node "$DIR/relay-instance.js" browser-ready
  fi
  child_pid=$(relay_control launch)
  ready=0
  for i in {1..100}; do
    if relay_control check 2>/dev/null; then ready=1; break; fi
    kill -0 "$child_pid" 2>/dev/null || break
    sleep 0.1
  done
  if (( ! ready )); then
    echo "[ai-relay] 代理未就绪，检查 $log_file" >&2
    exit 1
  fi
  echo "[ai-relay] $mode 代理已就绪，端口 $proxy_port" >&2
elif (( rc != 0 )); then
  exit "$rc"
fi
(( use_shell )) || exit 0
direct_hosts="${RELAY_DIRECT_HOSTS:-}"
if [[ -n "${direct_hosts//[,[:space:]]/}" ]]; then ca_crt="$RELAY_HOME/ca/client-bundle.crt"; fi
[[ -r "$ca_crt" ]] || { echo '[ai-relay] 未找到代理 CA' >&2; exit 1; }

# 不把父级实例的选择传递给下次调用。现有应用、系统代理和全局信任设置保持原样。
unset PROXY_PORT CDP_WS CDP_URL CDP_PORT RELAY_MODE
export HTTP_PROXY="http://127.0.0.1:$proxy_port"
export HTTPS_PROXY="$HTTP_PROXY" ALL_PROXY="$HTTP_PROXY"
export http_proxy="$HTTP_PROXY" https_proxy="$HTTP_PROXY" all_proxy="$HTTP_PROXY"
export NO_PROXY="localhost,127.0.0.1,::1${NO_PROXY:+,$NO_PROXY}"
export no_proxy="$NO_PROXY" NODE_USE_ENV_PROXY=1
export SSL_CERT_FILE="$ca_crt" NODE_EXTRA_CA_CERTS="$ca_crt" CURL_CA_BUNDLE="$ca_crt"
export REQUESTS_CA_BUNDLE="$ca_crt" PIP_CERT="$ca_crt" GIT_SSL_CAINFO="$ca_crt"
export NPM_CONFIG_CAFILE="$ca_crt" AWS_CA_BUNDLE="$ca_crt" DENO_CERT="$ca_crt" CODEX_CA_CERTIFICATE="$ca_crt"
if [[ -z "${HOMEBREW_CURLRC:-}" && ! -f "$HOME/.curlrc" ]]; then
  export HOMEBREW_CURLRC="$RELAY_HOME/curlrc"
  printf 'cacert = "%s"\n' "$ca_crt" > "$HOMEBREW_CURLRC"
fi

if (( $# )); then exec "$@"; fi
exec "${SHELL:-/bin/zsh}" -i
