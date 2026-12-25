#!/usr/bin/env bash
# CI 集成测试引导脚本：隔离数据目录 + 假登录网关 + headless 起服务。
# 不触碰任何生产数据；vault 在临时目录里现初始化。
#
# 两阶段启动（重要-1 fixture）：一次性导入通道（CREDENTIAL_VAULT_IMPORT_FILE）
# 只在 vault 已初始化时生效，所以先起服务、经 Web API 初始化 vault、重启后再导入
# 存量超宽卡（导入路径不走 MCP 注册的宽度校验，用于模拟校验上线前的存量数据）。
set -euo pipefail
cd "$(dirname "$0")/.."

DATA=/tmp/ci-data
PORT=7600
BASE="http://127.0.0.1:${PORT}"
export MP=ci-master-password
rm -rf "$DATA"; mkdir -p "$DATA"

# Web API 的身份校验中间件要求外部登录网关；CI 里起一个假的并指过去。
echo ci-secret > /tmp/auth-secret
export CREDENTIAL_VAULT_GATEWAY_AUTH_FILE=/tmp/auth-secret
grep -q 'container-login-gateway' /etc/hosts || echo '127.0.0.1 container-login-gateway' >> /etc/hosts
python3 - <<'PY' > /tmp/fake-gateway.log 2>&1 &
import http.server
class H(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        body = b'{"ok":true}'
        self.send_response(200)
        self.send_header('Content-Type', 'application/json')
        self.send_header('Content-Length', str(len(body)))
        self.end_headers()
        self.wfile.write(body)
    def log_message(self, *a): pass
http.server.HTTPServer(('127.0.0.1', 8080), H).serve_forever()
PY
FAKE_PID=$!
DAEMON_PID=""
trap 'kill $FAKE_PID ${DAEMON_PID:-} 2>/dev/null || true' EXIT

start_daemon() {
    ./target/release/ssh-connector --data-dir "$DATA" --master-password-env MP > /tmp/daemon.log 2>&1 &
    DAEMON_PID=$!
    for i in $(seq 1 60); do
        if python3 -c "import urllib.request;urllib.request.urlopen('${BASE}/api/status', timeout=2)" 2>/dev/null; then
            return 0
        fi
        if [ "$i" = 60 ]; then
            echo "daemon did not come up; log tail:"; tail -40 /tmp/daemon.log; exit 1
        fi
        sleep 1
    done
}

# 第一阶段：起服务并把 vault 初始化（与生产 Web UI 首次初始化同一条 API）。
start_daemon
python3 - "$BASE" <<'PY'
import json, sys, urllib.request
base = sys.argv[1]
req = urllib.request.Request(base + "/api/vault/init",
    data=json.dumps({"master_password": "ci-master-password"}).encode(),
    headers={"Content-Type": "application/json", "Origin": base}, method="POST")
body = json.loads(urllib.request.urlopen(req, timeout=30).read())
assert body.get("ok") is True, body
print("vault initialized")
PY
kill "$DAEMON_PID"; wait "$DAEMON_PID" 2>/dev/null || true
DAEMON_PID=""

# 第二阶段：写入存量超宽卡导入文件（导入通道不做宽度校验），带 env 重启服务。
python3 - > /tmp/ci-legacy-import.json <<'PY'
import json
print(json.dumps([{
    "id": "ci-legacy-wide",
    "name": "超长存量卡名字需要超过四十列的阈值呀" + "X" * 30,
    "addresses": ["example.invalid"],
    "credentials": {},
    "auth": "none",
    "header_name": "",
    "endpoints": [],
    "notes": "CI legacy overwide import"
}], ensure_ascii=False))
PY
export CREDENTIAL_VAULT_IMPORT_FILE=/tmp/ci-legacy-import.json
start_daemon

# 阻断-1 防再生自检：baseline JSON 必须与 guides.rs 常量机械再生结果逐条一致。
python3 scripts/gen_ssh_descriptions_baseline.py --check

python3 tests/ci_integration.py "$BASE"
