#!/usr/bin/env bash
# CI 集成测试引导脚本：隔离数据目录 + 假登录网关 + headless 起服务。
# 不触碰任何生产数据；vault 在临时目录里现初始化。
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
trap 'kill $FAKE_PID $DAEMON_PID 2>/dev/null || true' EXIT

export SSH_CONNECTOR_BIND_ADDRESS=127.0.0.1
./target/release/ssh-connector --data-dir "$DATA" --master-password-env MP > /tmp/daemon.log 2>&1 &
DAEMON_PID=$!

for i in $(seq 1 60); do
    if python3 -c "import urllib.request;urllib.request.urlopen('${BASE}/api/status', timeout=2)" 2>/dev/null; then
        break
    fi
    if [ "$i" = 60 ]; then
        echo "daemon did not come up; log tail:"; tail -40 /tmp/daemon.log; exit 1
    fi
    sleep 1
done

python3 tests/ci_integration.py "$BASE"
