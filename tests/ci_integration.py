#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""CI 集成用例：对隔离实例的 MCP 门面跑行为断言（三级渐进披露整改）。

形态沿用 tests/deliver_test.py 的 MCP-over-HTTP 用例；全部走隔离 fixture 库。
红→绿纪律：每组行为先在此加失败断言推分支，CI 看到红后再实现。
"""
import json
import sys
import urllib.error
import urllib.request

BASE = sys.argv[1] if len(sys.argv) > 1 else "http://127.0.0.1:7600"
MP = "ci-master-password"

passed = []
failed = []


def ok(name):
    passed.append(name)
    print(f"  ✅ {name}")


def bad(name, detail):
    failed.append(name)
    print(f"  ❌ {name}: {detail}")


def check(name, fn):
    try:
        fn()
        ok(name)
    except AssertionError as e:
        bad(name, f"assert: {e}")
    except Exception as e:
        bad(name, f"{type(e).__name__}: {e}")


def http(path, obj=None, method=None, headers=None):
    data = json.dumps(obj).encode() if obj is not None else None
    # 网页 API 的写请求要过 Origin/Host 同源校验：带上与 Host 一致的 Origin。
    req = urllib.request.Request(
        BASE + path,
        data=data,
        headers={"Content-Type": "application/json", "Origin": BASE, **(headers or {})},
        method=method or ("POST" if data else "GET"),
    )
    try:
        return json.loads(urllib.request.urlopen(req, timeout=30).read())
    except urllib.error.HTTPError as e:
        body = e.read().decode()
        try:
            return json.loads(body)
        except json.JSONDecodeError:
            return {"_status": e.code, "_body": body}


def sse_data(text):
    lines = [line[6:] for line in text.splitlines() if line.startswith("data: ") and line[6:].strip()]
    if not lines:
        raise AssertionError(f"missing SSE data line: {text[:200]}")
    return json.loads(lines[-1])


class Mcp:
    """一条 MCP 会话：initialize → initialized → tools/call。"""

    def __init__(self):
        r = urllib.request.urlopen(urllib.request.Request(
            BASE + "/mcp",
            data=json.dumps({"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {
                "protocolVersion": "2025-03-26", "capabilities": {},
                "clientInfo": {"name": "ci", "version": "1"}}}).encode(),
            headers={"Content-Type": "application/json",
                     "Accept": "application/json, text/event-stream"}), timeout=30)
        self.sid = r.headers.get("mcp-session-id")
        assert self.sid, "missing mcp-session-id header"
        r.read()
        urllib.request.urlopen(urllib.request.Request(
            BASE + "/mcp",
            data=json.dumps({"jsonrpc": "2.0", "method": "notifications/initialized"}).encode(),
            headers={"Content-Type": "application/json",
                     "Accept": "application/json, text/event-stream",
                     "mcp-session-id": self.sid}), timeout=30).read()
        self._id = 1

    def raw(self, method, params):
        self._id += 1
        body = urllib.request.urlopen(urllib.request.Request(
            BASE + "/mcp",
            data=json.dumps({"jsonrpc": "2.0", "id": self._id,
                             "method": method, "params": params}).encode(),
            headers={"Content-Type": "application/json",
                     "Accept": "application/json, text/event-stream",
                     "mcp-session-id": self.sid}), timeout=60).read().decode()
        return sse_data(body)

    def list_tools(self):
        env = self.raw("tools/list", {})
        return env["result"]["tools"]

    def call(self, name, args):
        env = self.raw("tools/call", {"name": name, "arguments": args})
        if "error" in env:
            return {"_error": env["error"]}
        try:
            data = json.loads(env["result"]["content"][0]["text"])
        except Exception:
            return env.get("result", env)
        # CredentialResponse 序列化后是 {"result": <载荷>}，解掉这一层包装。
        if isinstance(data, dict) and list(data.keys()) == ["result"]:
            return data["result"]
        return data


def fixture_card(cid="ci-fixture", name="CI Fixture Card", **extra):
    card = {
        "id": cid,
        "name": name,
        "addresses": ["example.invalid"],
        "credentials": {},
        "auth": "none",
        "header_name": "",
        "endpoints": [],
        "notes": "CI fixture card notes",
    }
    card.update(extra)
    return card


# --- 用例 ---


def t_vault_and_grant():
    status = http("/api/status")
    if not status.get("vault_initialized"):
        r = http("/api/vault/init", {"master_password": MP})
        assert r.get("ok") is True, f"vault init failed: {r}"
        status = http("/api/status")
    assert status["vault_initialized"] is True, status
    assert status["vault_unlocked"] is True, status
    grant = http("/api/management/grant", {"enabled": True}, method="PUT")
    assert grant.get("enabled") is True, grant


def t_tools_list_shape():
    tools = MCP.list_tools()
    names = {t["name"] for t in tools}
    for expected in ["gateway_list_cards", "gateway_request", "gateway_run",
                     "gateway_register_card", "gateway_remove_card", "host_list", "exec"]:
        assert expected in names, f"missing tool {expected}"


def t_host_list_empty():
    r = MCP.call("host_list", {})
    assert r == {"hosts": []}, r


def t_register_and_list_cards():
    r = MCP.call("gateway_register_card", fixture_card())
    assert r.get("ok") is True, r
    cards = MCP.call("gateway_list_cards", {})
    print("  [debug] list_cards raw:", json.dumps(cards, ensure_ascii=False)[:400])
    ids = {c["id"] for c in cards.get("cards", [])}
    assert "ci-fixture" in ids, ids


def t_card_summary_field():
    """item 1：ServiceCard 新增可选 summary，注册后可见（先红后绿）。"""
    r = MCP.call("gateway_register_card",
                 fixture_card("ci-summary", "CI Summary Card", summary="一行用途说明"))
    assert r.get("ok") is True, r
    cards = MCP.call("gateway_list_cards", {})
    by_id = {c["id"]: c for c in cards.get("cards", [])}
    card = by_id.get("ci-summary")
    assert card is not None, "ci-summary card missing"
    assert card.get("summary") == "一行用途说明", \
        f"summary round-trip failed: {card.get('summary')!r}"


def t_card_guide_hit():
    """item 2：card_guide 按卡名精确命中，返回库内完整原文。"""
    r = MCP.call("card_guide", {"card": "ci-fixture"})
    assert r.get("id") == "ci-fixture", r
    assert r.get("name") == "CI Fixture Card", r
    assert r.get("addresses") == ["example.invalid"], r
    assert r.get("notes") == "CI fixture card notes", r
    assert "credential_fields" in r, r
    assert "proxy_configured" in r, r


def t_card_guide_builtin_ssh_sftp_session():
    """item 2：内置三份工具族手册。"""
    for key, marker in [("ssh", "host_add"), ("sftp", "sftp_download_file"),
                        ("session", "session_open")]:
        r = MCP.call("card_guide", {"card": key})
        guide = r.get("guide", "") if isinstance(r, dict) else ""
        assert marker in guide, f"{key} manual missing {marker}: {str(r)[:200]}"


def t_card_guide_miss_lists_roster():
    """item 2：查无此卡，报错文案含名单。"""
    r = MCP.call("card_guide", {"card": "不存在的卡"})
    msg = r.get("_error", {}).get("message", "") if isinstance(r, dict) else ""
    assert "卡片不存在：'不存在的卡'" in msg, msg
    assert "当前名单：" in msg, msg
    assert "ci-fixture" in msg, msg
    assert "重试" in msg, msg


def main():
    global MCP
    MCP = Mcp()
    for name, fn in [
        ("vault 初始化与管理授权", t_vault_and_grant),
        ("tools/list 工具面齐全", t_tools_list_shape),
        ("host_list 空库返回", t_host_list_empty),
        ("注册卡片并列出", t_register_and_list_cards),
        ("item1 卡片 summary 字段", t_card_summary_field),
        ("item2 card_guide 精确命中", t_card_guide_hit),
        ("item2 内置工具族手册", t_card_guide_builtin_ssh_sftp_session),
        ("item2 查无此卡附名单", t_card_guide_miss_lists_roster),
    ]:
        check(name, fn)

    print(f"passed={len(passed)} failed={len(failed)}")
    if failed:
        sys.exit(1)


if __name__ == "__main__":
    main()
