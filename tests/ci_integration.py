#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""CI 集成用例：对隔离实例的 MCP 门面跑行为断言（三级渐进披露整改）。

形态沿用 tests/deliver_test.py 的 MCP-over-HTTP 用例；全部走隔离 fixture 库。
红→绿纪律：每组行为先在此加失败断言推分支，CI 看到红后再实现。

评审整改约定（2026-12-25 首轮评审）：
- 每例自带建数步骤（注册自己要用的卡，唯一 id），不依赖其他用例的残留数据；
  仅「管理授权」「host_list 空库」依赖 fixture 初始状态，固定在最前。
- 宽度对账样本统一放 tests/width_samples.json（Rust 单测 + node tests/width_check.mjs
  共用），Python 侧不再自写近似宽度函数。
"""
import json
import os
import sys
import threading
import unicodedata
import urllib.error
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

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


def err_msg(r):
    return r.get("_error", {}).get("message", "") if isinstance(r, dict) else ""


def eaw_width(text):
    """精确列宽计量：本仓库限制字符串只含 CJK/ASCII/常见全角，无歧义类，
    unicodedata 的 East Asian Width 足以精确判定（W/F=2，其余=1）。"""
    return sum(2 if unicodedata.east_asian_width(ch) in ("W", "F") else 1 for ch in text)


def load_baseline():
    path = os.path.join(os.path.dirname(os.path.abspath(__file__)), "ssh_descriptions_baseline.json")
    with open(path, encoding="utf-8") as f:
        return json.load(f)


SSH_FAMILY_TOOLS = [
    "host_list", "host_add", "host_update", "host_remove", "host_connect",
    "host_disconnect", "exec", "session_open", "session_open_root", "session_list",
    "session_send_text", "session_send_key", "session_screen", "session_read",
    "session_resize", "session_close", "sftp_list", "sftp_get", "sftp_get_base64",
    "sftp_put", "sftp_put_base64", "sftp_download_file", "sftp_upload_file",
]

GUIDE_FAMILIES = {
    "ssh": ["host_list", "host_add", "host_update", "host_remove", "host_connect",
            "host_disconnect", "exec"],
    "session": ["session_open", "session_open_root", "session_list", "session_send_text",
                "session_send_key", "session_screen", "session_read", "session_resize",
                "session_close"],
    "sftp": ["sftp_list", "sftp_get", "sftp_get_base64", "sftp_put", "sftp_put_base64",
             "sftp_download_file", "sftp_upload_file"],
}

ROSTER_HEADER = "以下是本机凭证库全部服务商。要用任何一家，先调 card_guide 拿该卡说明再调。"

LEGACY_ID = "ci-legacy-wide"
LEGACY_NAME = "超长存量卡名字需要超过四十列的阈值呀" + "X" * 30  # 66 列 > 40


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
                     "gateway_register_card", "gateway_remove_card", "host_list", "exec",
                     "card_guide"]:
        assert expected in names, f"missing tool {expected}"


def t_host_list_empty():
    r = MCP.call("host_list", {})
    assert r == {"hosts": []}, r


def t_register_and_list_cards():
    r = MCP.call("gateway_register_card", fixture_card())
    assert r.get("ok") is True, r
    cards = MCP.call("gateway_list_cards", {})
    ids = {c["id"] for c in cards.get("cards", [])}
    assert "ci-fixture" in ids, ids


def t_card_summary_field():
    """item 1：ServiceCard 新增可选 summary，注册后可见。"""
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
    """item 2 + 阻断-1：card_guide 按「卡名」精确命中（按 id 查必须失败）。"""
    r = MCP.call("gateway_register_card",
                 fixture_card("ci-guide", "CI Guide Card", notes="guide-hit notes"))
    assert r.get("ok") is True, r
    hit = MCP.call("card_guide", {"card": "CI Guide Card"})
    assert hit.get("id") == "ci-guide", hit
    assert hit.get("name") == "CI Guide Card", hit
    assert hit.get("addresses") == ["example.invalid"], hit
    assert hit.get("notes") == "guide-hit notes", hit
    assert "credential_fields" in hit, hit
    assert "proxy_configured" in hit, hit
    # 用 id 当钥匙必须查不到：名单/描述给的是卡名，钥匙必须一致
    miss = MCP.call("card_guide", {"card": "ci-guide"})
    assert "卡片不存在：'ci-guide'" in err_msg(miss), miss


def t_card_guide_builtin_ssh_sftp_session():
    """item 2：内置三份工具族手册存在且含对应族条目。"""
    for key, marker in [("ssh", "## host_add"), ("sftp", "## sftp_download_file"),
                        ("session", "## session_open")]:
        r = MCP.call("card_guide", {"card": key})
        guide = r.get("guide", "") if isinstance(r, dict) else ""
        assert marker in guide, f"{key} manual missing {marker}: {str(r)[:200]}"


def t_card_guide_miss_lists_roster():
    """item 2 + 阻断-1：查无此卡报错附「卡名」名单（join 的是 name 不是 id）。"""
    r = MCP.call("gateway_register_card", fixture_card("ci-miss-probe", "Miss Probe Card"))
    assert r.get("ok") is True, r
    r = MCP.call("card_guide", {"card": "不存在的卡"})
    msg = err_msg(r)
    assert "卡片不存在：'不存在的卡'" in msg, msg
    assert "当前名单：" in msg, msg
    assert "Miss Probe Card" in msg, f"roster in error must list card names: {msg}"
    assert "重试" in msg, msg


def t_list_cards_roster_shape():
    """item 3：gateway_list_cards 返回名单形态，不再返回地址/端点/notes。"""
    r = MCP.call("gateway_register_card", fixture_card("ci-shape", "Shape Card"))
    assert r.get("ok") is True, r
    r = MCP.call("gateway_register_card",
                 fixture_card("ci-shape-sum", "Shape Sum Card", summary="形态校验"))
    assert r.get("ok") is True, r
    cards = MCP.call("gateway_list_cards", {})
    assert isinstance(cards, dict) and "cards" in cards, cards
    for c in cards["cards"]:
        assert set(c.keys()) == {"id", "name", "summary", "line"}, \
            f"roster entry shape changed: {sorted(c.keys())}"
        assert "addresses" not in c and "notes" not in c and "endpoints" not in c
    by_id = {c["id"]: c for c in cards["cards"]}
    assert by_id["ci-shape"]["line"] == "Shape Card", by_id["ci-shape"]
    assert by_id["ci-shape-sum"]["line"] == "Shape Sum Card｜形态校验", by_id["ci-shape-sum"]


def t_roster_in_gateway_request_description():
    """item 4：常驻名单动态拼装进 gateway_request description 尾部（自建卡验证）。"""
    tools = MCP.list_tools()
    desc = next(t["description"] for t in tools if t["name"] == "gateway_request")
    assert ROSTER_HEADER in desc, desc[-300:]
    # 改卡生效链：注册新卡后，重新 tools/list 立即出现新行（现读数据库）
    r = MCP.call("gateway_register_card",
                 fixture_card("ci-roster-probe", "名单探针卡", summary="验证动态拼装"))
    assert r.get("ok") is True, r
    tools2 = MCP.list_tools()
    desc2 = next(t["description"] for t in tools2 if t["name"] == "gateway_request")
    assert "名单探针卡｜验证动态拼装" in desc2, desc2[-400:]


def t_ssh_descriptions_slimmed():
    """item 5：SSH 族描述瘦身（比瘦身前原文短）且末尾统一指向 card_guide。
    ≤200 列的精确口径由 Rust 单测 ssh_family_descriptions_within_200_cols 用
    unicode-width 断言，Python 不再做近似计量。"""
    baseline = load_baseline()
    tools = {t["name"]: t for t in MCP.list_tools()}
    for name in SSH_FAMILY_TOOLS:
        assert name in tools, f"missing tool {name}"
        desc = tools[name].get("description") or ""
        assert "完整手册先调 card_guide" in desc, f"{name} missing guide pointer: {desc}"
        assert len(desc) < len(baseline[name]), \
            f"{name} description not slimmed: {len(desc)} >= {len(baseline[name])}"


def t_guides_keep_full_original_text():
    """item 5：23 条瘦身前描述原文全量进内置手册（golden 基线逐条对照，防漂移）。"""
    baseline = load_baseline()
    for key, tools in GUIDE_FAMILIES.items():
        r = MCP.call("card_guide", {"card": key})
        guide = r.get("guide", "") if isinstance(r, dict) else ""
        for tool in tools:
            assert f"## {tool}\n\n{baseline[tool]}" in guide, \
                f"{key} manual lost original text of {tool}"


def t_width_limits_reject():
    """item 6：名/summary 超宽拒绝并回报列数；边界值（恰好 40/60 列）放行。"""
    r = MCP.call("gateway_register_card", fixture_card("ci-wide-name", "这" * 21))
    msg = err_msg(r)
    assert msg, r
    assert "40" in msg and "42" in msg, f"reject message must state limit and actual: {msg}"
    r = MCP.call("gateway_register_card", fixture_card("ci-wide-sum", "宽卡", summary="长" * 31))
    msg = err_msg(r)
    assert msg, r
    assert "60" in msg and "62" in msg, f"reject message must state limit and actual: {msg}"
    # 边界放行：恰好 40 列名 / 60 列 summary
    r = MCP.call("gateway_register_card", fixture_card("ci-edge-name", "这" * 20))
    assert r.get("ok") is True, r
    r = MCP.call("gateway_register_card",
                 fixture_card("ci-edge-sum", "Edge Card", summary="边" * 30))
    assert r.get("ok") is True, r


def t_legacy_overlong_truncated_in_roster_stored_intact():
    """item 6 + 重要-1：存量超宽卡（经导入通道写入、绕过注册校验）：
    名单截断显示（带省略号 ≤40 列），存储原值不动（card_guide 按原名命中全文）。"""
    cards = MCP.call("gateway_list_cards", {})
    by_id = {c["id"]: c for c in cards.get("cards", [])}
    card = by_id.get(LEGACY_ID)
    assert card is not None, f"legacy import card missing: {sorted(by_id)}"
    line = card["line"]
    assert line.endswith("…"), f"truncated roster line must end with ellipsis: {line!r}"
    assert line[:-1] != LEGACY_NAME and LEGACY_NAME.startswith(line[:-1]), \
        "shown part must be a prefix of the stored original"
    assert eaw_width(line) <= 40, f"shown line exceeds 40 cols: {eaw_width(line)} ({line!r})"
    # 存储原值不动：按原卡名（名单截断前的原文）查 guide，命中且 name 为原长原文
    guide = MCP.call("card_guide", {"card": LEGACY_NAME})
    assert guide.get("id") == LEGACY_ID, guide
    assert guide.get("name") == LEGACY_NAME, guide
    # 常驻名单：gateway_request description 出现截断行、不出现完整原名
    tools = MCP.list_tools()
    desc = next(t["description"] for t in tools if t["name"] == "gateway_request")
    assert line in desc, "truncated roster line missing from gateway_request description"
    assert LEGACY_NAME not in desc, "full legacy name must not leak into roster"


def t_card_call_failure_two_part_receipt():
    """item 7：卡片调用失败回执两段——第一段原错误保留、分隔线、第二段该卡 guide 全文。
    覆盖两条主路径：地址白名单拒绝、上游非 2xx（gateway_call_mcp）。"""
    r = MCP.call("gateway_register_card",
                 fixture_card("ci-2part", "Two Part Card", notes="CI two-part notes marker"))
    assert r.get("ok") is True, r
    r = MCP.call("gateway_request", {"card_id": "ci-2part", "method": "GET",
                                     "url": "https://blocked.invalid/x"})
    msg = err_msg(r)
    assert msg, f"expected failure, got: {r}"
    assert "目标主机 blocked.invalid 不在这张卡片的允许地址里" in msg, \
        f"first part must keep original error: {msg[:300]}"
    sep = "—— 该卡片的完整说明（card_guide 查询参数 card=\"ci-2part\"）——"
    assert sep in msg, msg[:300]
    assert msg.index("不在这张卡片的允许地址里") < msg.index(sep), "first part must precede separator"
    assert "CI two-part notes marker" in msg, "second part (card guide) missing"
    assert msg.index(sep) < msg.index("CI two-part notes marker")

    # 上游非 2xx：本地假上游回 500，gateway_call_mcp 报错同样两段
    class H(BaseHTTPRequestHandler):
        def do_POST(self):
            body = b'{"err":"boom"}'
            self.send_response(500)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def log_message(self, *a):
            pass

    srv = ThreadingHTTPServer(("127.0.0.1", 0), H)
    port = srv.server_address[1]
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    try:
        r = MCP.call("gateway_register_card",
                     fixture_card("ci-mcp-500", "Mcp Fail Card",
                                  addresses=[f"http://127.0.0.1:{port}"],
                                  notes="CI mcp-500 notes marker"))
        assert r.get("ok") is True, r
        r = MCP.call("gateway_call_mcp", {"card_id": "ci-mcp-500", "tool_name": "ping",
                                          "arguments": {}})
        msg = err_msg(r)
        assert msg, f"expected failure, got: {r}"
        assert "上游 MCP HTTP 500" in msg, f"first part must keep upstream error: {msg[:300]}"
        assert 'card_guide 查询参数 card="ci-mcp-500"' in msg, msg[:300]
        assert "CI mcp-500 notes marker" in msg, msg[:300]
    finally:
        srv.shutdown()


    # 阻断-4 路径A：漏 url（卡片没填服务方网址、调用也不带）→ 两段回执 + 审计留痕
    r = MCP.call("gateway_register_card",
                 fixture_card("ci-nourl", "No Url Card", notes="CI no-url notes marker"))
    assert r.get("ok") is True, r
    r = MCP.call("gateway_request", {"card_id": "ci-nourl", "method": "GET"})  # url 缺省为空
    msg = err_msg(r)
    assert "这张卡片没有填服务方网址" in msg, \
        f"first part must keep resolve_url original error: {msg[:300]}"
    assert 'card_guide 查询参数 card="ci-nourl"' in msg, msg[:300]
    assert "CI no-url notes marker" in msg, "second part (card guide) missing on no-url path"
    audit = http("/api/audit?limit=100")
    entries = audit.get("entries", []) if isinstance(audit, dict) else []
    assert any(e.get("action") == "gateway_request_failed"
               and json.dumps(e, ensure_ascii=False).find("ci-nourl") >= 0
               for e in entries), \
        f"gateway_request_failed audit entry missing: {[e.get('action') for e in entries][:20]}"

    # 阻断-4 路径B：缺必填字段（缺 method）→ 框架层参数解析失败也被拦下，两段回执
    r = MCP.call("gateway_request", {"card_id": "ci-2part"})
    msg = err_msg(r)
    assert msg, f"expected failure, got: {r}"
    assert "该卡片的完整说明" in msg, f"framework param error must carry guide: {msg[:300]}"
    assert "CI two-part notes marker" in msg, msg[:300]


def t_host_error_mentions_hash_hint():
    """item 7：no host with id 类错误附不透明哈希提示。"""
    r = MCP.call("host_connect", {"host_id": "deadbeefdeadbeef"})
    msg = err_msg(r)
    assert "host_id 必须是 host_list 返回的不透明哈希" in msg, msg


def t_register_card_docs_summary_and_size():
    """item8 + 阻断-3 新验收尺（用户 2026-12-26 拍板，≤8KB 旧尺作废）：
    ① 工具数 ≤40；② tools/list 全量序列化 ≤30KB；③ 全部工具 description 文本合计
    ≤6500 字节（只抽 description 字段拼接算字节）；④ 名单行 name ≤40 列、
    summary ≤60 列封顶。实测字节数打印进 CI 输出供报告引用。"""
    tools = MCP.list_tools()
    reg = next(t for t in tools if t["name"] == "gateway_register_card")
    assert "summary" in reg["description"], reg["description"]
    # ① 工具数上限
    assert len(tools) <= 40, f"too many tools: {len(tools)} > 40"
    # ② 全量序列化 ≤30KB；③ description 合计 ≤6500B
    total = len(json.dumps(tools, ensure_ascii=False).encode("utf-8"))
    desc_total = sum(len((t.get("description") or "").encode("utf-8")) for t in tools)
    print(f"  [size] tools={len(tools)} tools/list={total}B descriptions={desc_total}B")
    assert total <= 30 * 1024, f"tools/list too big: {total} bytes (limit 30KB)"
    assert desc_total <= 6500, f"descriptions total {desc_total}B > 6500B"
    # ④ 名单行封顶：name 截 40 列、summary 截 60 列（含存量超宽卡的截断显示行）
    cards = MCP.call("gateway_list_cards", {})
    for c in cards.get("cards", []):
        name_part, _, sum_part = c["line"].partition("｜")
        assert eaw_width(name_part) <= 40, f"name part too wide: {c['line']!r}"
        if sum_part:
            assert eaw_width(sum_part) <= 60, f"summary part too wide: {c['line']!r}"


def main():
    global MCP
    MCP = Mcp()
    for name, fn in [
        ("vault 初始化与管理授权", t_vault_and_grant),
        ("tools/list 工具面齐全", t_tools_list_shape),
        ("host_list 空库返回", t_host_list_empty),
        ("注册卡片并列出", t_register_and_list_cards),
        ("item1 卡片 summary 字段", t_card_summary_field),
        ("item2 card_guide 卡名精确命中", t_card_guide_hit),
        ("item2 内置工具族手册", t_card_guide_builtin_ssh_sftp_session),
        ("item2 查无此卡附卡名名单", t_card_guide_miss_lists_roster),
        ("item3 list_cards 名单形态", t_list_cards_roster_shape),
        ("item4 常驻名单动态拼装", t_roster_in_gateway_request_description),
        ("item5 SSH 描述瘦身", t_ssh_descriptions_slimmed),
        ("item5 手册含全量描述原文（golden）", t_guides_keep_full_original_text),
        ("item6 宽度超限拒绝与边界放行", t_width_limits_reject),
        ("item6 存量超宽截断显示与存储不动", t_legacy_overlong_truncated_in_roster_stored_intact),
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
