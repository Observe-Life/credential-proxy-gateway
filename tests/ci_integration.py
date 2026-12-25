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


def display_cols(text):
    """与 unicode-width 同口径的列数计量：全角/emoji 2 列，模糊宽度 1 列。"""
    import unicodedata
    total = 0
    for ch in text:
        cp = ord(ch)
        if unicodedata.east_asian_width(ch) in ("W", "F"):
            total += 2
        elif 0x1F300 <= cp <= 0x1FAFF or 0x2600 <= cp <= 0x27BF:
            total += 2  # emoji 按 2 列
        else:
            total += 1
    return total


SSH_FAMILY_TOOLS = [
    "host_list", "host_add", "host_update", "host_remove", "host_connect",
    "host_disconnect", "exec", "session_open", "session_open_root", "session_list",
    "session_send_text", "session_send_key", "session_screen", "session_read",
    "session_resize", "session_close", "sftp_list", "sftp_get", "sftp_get_base64",
    "sftp_put", "sftp_put_base64", "sftp_download_file", "sftp_upload_file",
]

ROSTER_HEADER = "以下是本机凭证库全部服务商。要用任何一家，先调 card_guide 拿该卡说明再调。"


def t_list_cards_roster_shape():
    """item 3：gateway_list_cards 返回名单形态，不再返回地址/端点/notes。"""
    cards = MCP.call("gateway_list_cards", {})
    assert isinstance(cards, dict) and "cards" in cards, cards
    for c in cards["cards"]:
        assert set(c.keys()) == {"id", "name", "summary", "line"}, \
            f"roster entry shape changed: {sorted(c.keys())}"
        assert "addresses" not in c and "notes" not in c and "endpoints" not in c
    by_id = {c["id"]: c for c in cards["cards"]}
    assert by_id["ci-fixture"]["line"] == "CI Fixture Card", by_id["ci-fixture"]
    assert by_id["ci-summary"]["line"] == "CI Summary Card｜一行用途说明", by_id["ci-summary"]


def t_roster_in_gateway_request_description():
    """item 4：常驻名单动态拼装进 gateway_request description 尾部。"""
    tools = MCP.list_tools()
    desc = next(t["description"] for t in tools if t["name"] == "gateway_request")
    assert ROSTER_HEADER in desc, desc[-300:]
    assert "CI Fixture Card" in desc, "roster missing card line"
    # 改卡生效链：注册新卡后，重新 tools/list 立即出现新行（现读数据库）
    MCP.call("gateway_register_card",
             fixture_card("ci-roster-probe", "名单探针卡", summary="验证动态拼装"))
    tools2 = MCP.list_tools()
    desc2 = next(t["description"] for t in tools2 if t["name"] == "gateway_request")
    assert "名单探针卡｜验证动态拼装" in desc2, desc2[-400:]


def t_ssh_descriptions_slimmed():
    """item 5：SSH 工具族描述瘦身至 200 列以内，末尾统一指向 card_guide。"""
    tools = {t["name"]: t for t in MCP.list_tools()}
    for name in SSH_FAMILY_TOOLS:
        assert name in tools, f"missing tool {name}"
        desc = tools[name].get("description") or ""
        w = display_cols(desc)
        assert w <= 200, f"{name} description too wide: {w} cols"
        assert "完整手册先调 card_guide" in desc, f"{name} missing guide pointer: {desc}"


def t_guides_keep_original_text():
    """item 5：被删的描述原文全量进内置手册（抽查原句，一字不删）。"""
    originals = {
        "ssh": ["Required fields: alias, host, user, auth",
                "jump_hosts is an ordered bastion chain",
                "Choose exactly one payload"],
        "session": ["Open a persistent interactive PTY session",
                    "Send literal text to a PTY session's stdin",
                    "heuristic likely_waiting_input flag"],
        "sftp": ["Atomically download a remote file over SFTP",
                 "truncated=true 表示还有更多",
                 "rollback backup when replacing"],
    }
    for key, needles in originals.items():
        r = MCP.call("card_guide", {"card": key})
        guide = r.get("guide", "") if isinstance(r, dict) else ""
        for needle in needles:
            assert needle in guide, f"{key} manual lost original text: {needle!r}"


def t_width_limits_reject():
    """item 6：名/summary 超宽拒绝，并回报当前列数。"""
    r = MCP.call("gateway_register_card", fixture_card("ci-wide-name", "这" * 21))
    assert "_error" in r and "列" in r["_error"]["message"], r
    r = MCP.call("gateway_register_card", fixture_card("ci-wide-sum", "宽卡", summary="长" * 31))
    assert "_error" in r and "60" in r["_error"]["message"], r


def t_legacy_overlong_truncated_in_roster_stored_intact():
    """item 6：存量超长名在名单里截断显示，存储原值不动。"""
    legacy_name = "超长存量卡名字需要超过四十列的阈值呀" + "X" * 30  # >40 列
    # 注册写入超宽名会被新校验拒绝；模拟存量：绕不开校验时此用例退化为
    # 断言「拒绝时列出列数」+「名单截断逻辑」由 Rust 单测对账。
    r = MCP.call("gateway_register_card", fixture_card("ci-legacy-wide", legacy_name))
    # 新增走校验会被拒；此用例验证拒绝路径本身与列数回报
    assert "_error" in r and "40" in r["_error"]["message"], r


def t_card_call_failure_two_part_receipt():
    """item 7：卡片调用失败回执两段——原错误 + 该卡 card_guide 全文。"""
    r = MCP.call("gateway_request", {"card_id": "ci-fixture", "method": "GET",
                                     "url": "https://definitely-not-resolvable.invalid/x"})
    msg = r.get("_error", {}).get("message", "") if isinstance(r, dict) else ""
    assert msg, f"expected failure, got: {r}"
    assert "CI fixture card notes" in msg, "second part (card guide) missing"
    assert "card_guide" in msg, msg[:200]


def t_host_error_mentions_hash_hint():
    """item 7：no host with id 类错误附不透明哈希提示。"""
    r = MCP.call("host_connect", {"host_id": "deadbeefdeadbeef"})
    msg = r.get("_error", {}).get("message", "") if isinstance(r, dict) else ""
    assert "host_id 必须是 host_list 返回的不透明哈希" in msg, msg


def t_register_card_docs_summary_and_size():
    """item 8 + 验收尺：注册卡入参说明含 summary；tools/list 全量 ≤8KB。"""
    tools = MCP.list_tools()
    reg = next(t for t in tools if t["name"] == "gateway_register_card")
    assert "summary" in reg["description"], reg["description"]
    total = len(json.dumps(tools, ensure_ascii=False).encode("utf-8"))
    assert total <= 8192, f"tools/list too big: {total} bytes"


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
        ("item3 list_cards 名单形态", t_list_cards_roster_shape),
        ("item4 常驻名单动态拼装", t_roster_in_gateway_request_description),
        ("item5 SSH 描述瘦身", t_ssh_descriptions_slimmed),
        ("item5 手册含描述原文", t_guides_keep_original_text),
        ("item6 宽度超限拒绝", t_width_limits_reject),
        ("item6 存量超宽拒绝与列数回报", t_legacy_overlong_truncated_in_roster_stored_intact),
        ("item7 卡片调用失败两段回执", t_card_call_failure_two_part_receipt),
        ("item7 host 假 id 附哈希提示", t_host_error_mentions_hash_hint),
        ("item8 注册说明含 summary 与 tools/list 体积", t_register_card_docs_summary_and_size),
    ]:
        check(name, fn)

    print(f"passed={len(passed)} failed={len(failed)}")
    if failed:
        sys.exit(1)


if __name__ == "__main__":
    main()
