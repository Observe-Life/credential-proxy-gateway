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
        # initialize 结果存档：instructions 新形态用例直接读这里（rmcp 放在 result 顶层）。
        self.init_result = sse_data(r.read().decode())["result"]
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

RESIDENT_TOOLS = {
    "card_guide", "gateway_invoke", "gateway_list_cards", "gateway_register_card",
    "gateway_remove_card", "gateway_request", "gateway_run", "gateway_call_mcp",
}

# M1 形状尺的反向断言标记（设计 §五.1，主代理 4048622 措辞：常驻各项的参数形状
# 不得含远程族的嵌套结构，以退场字段名为标记；卡片管理类入口按自身卡片字段形态为准）。
# 全部取自 23 项远程操作族的入参 schema 字段，且均不出现在 8 项薄入口自身 schema 里。
RETIRED_SCHEMA_FIELD_MARKERS = [
    "jump_hosts", "credential_fields", "key_pem", "become_root", "prompt_timeout_ms",
    "answers", "host_id", "session_id", "max_entries", "content_base64",
    "chunk_size_bytes", "verify_sha256", "create_parent_dirs", "local_path", "remote_path",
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

# 设计 3.2 文案（任务书改动 2）：头部含"能力"字样 + 尾部三行固定能力项
ROSTER_HEADER = "以下是本机凭证库全部服务商与能力。要用任何一家/任何能力，先调 card_guide 查其说明，再按说明调用。"
CAPABILITY_LINES = [
    "远程服务器·连接与命令｜连上服务器跑一次性命令，先查手册 card_guide(\"ssh\")",
    "远程服务器·交互会话｜开持久终端/自动成 root，先查手册 card_guide(\"session\")",
    "远程服务器·文件传输｜上传下载远端文件，先查手册 card_guide(\"sftp\")",
]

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


def t_tools_list_whitelist():
    """M1（任务书改动 2/5）：tools/list 只含白名单 8 项薄入口；
    23 项远程操作名任何一项出现在清单即判不过；常驻各项 schema 不得含
    远程族退场字段名（M1 形状尺，第二轮评审重要-2）；gateway_invoke 的
    params 必须是自由对象（第三轮评审重要-2，整改清单第 3 条收尾；第四轮
    评审重要-1 指出黑名单对 $ref/标量渲染无牙，改为正向白名单死锁）。"""
    tools = MCP.list_tools()
    names = {t["name"] for t in tools}
    assert names == RESIDENT_TOOLS, \
        f"resident set must be exactly the 8-item whitelist: diff={names ^ RESIDENT_TOOLS}"
    for name in SSH_FAMILY_TOOLS:
        assert name not in names, f"retired tool {name} must not be listed"
    for t in tools:
        schema_text = json.dumps(t.get("inputSchema", {}), ensure_ascii=False)
        for marker in RETIRED_SCHEMA_FIELD_MARKERS:
            assert marker not in schema_text, \
                f"resident tool {t['name']} schema carries retired field marker {marker}"
    # gateway_invoke 参数形状尺：顶层 properties 恰为 {tool, params}，tool 为 string，
    # params 白名单死锁（第四轮评审重要-1 收口）：schema 只允许 true / {} /
    # {"type":"object"} 三种形态、无其他任何键（description/default 等元数据键也算他键，
    # 均判红）。若将来有人把 params 换成带 alias/host/path/argv 字段的嵌套结构
    # （schemars 1.x 渲染成 $ref）、标量（type:string 等）、元组（prefixItems），或给
    # 字段重新加文档注释/#[serde(default)]（渲染出 description/default），本断言即红。
    gi_schema = next(t for t in tools if t["name"] == "gateway_invoke").get("inputSchema", {})
    gi_props = gi_schema.get("properties", {})
    assert set(gi_props) == {"tool", "params"}, \
        f"gateway_invoke top-level properties must be exactly {{tool, params}}: {sorted(gi_props)}"
    assert isinstance(gi_props.get("tool"), dict) and gi_props["tool"].get("type") == "string", \
        f"gateway_invoke.tool must be a string: {gi_props.get('tool')!r}"
    params_schema = gi_props.get("params")
    assert params_schema is True or params_schema == {} or params_schema == {"type": "object"}, \
        (f"gateway_invoke.params must be exactly true, {{}} or {{'type': 'object'}} "
         f"(free-object whitelist, any other key or constraint is red): {params_schema!r}")


def t_invoke_host_list_empty():
    """改动 1：gateway_invoke 分发 host_list 正常返回（fixture 空库）。"""
    r = MCP.call("gateway_invoke", {"tool": "host_list", "params": {}})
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
    """item 2 + 改动 4：内置三份工具族手册存在、含对应族条目、首部带 gateway_invoke 导流句。"""
    for key, marker in [("ssh", "## host_add"), ("sftp", "## sftp_download_file"),
                        ("session", "## session_open")]:
        r = MCP.call("card_guide", {"card": key})
        guide = r.get("guide", "") if isinstance(r, dict) else ""
        assert marker in guide, f"{key} manual missing {marker}: {str(r)[:200]}"
        # 导流句必须在正文首部（首个条目之前），且不挤掉任何条目原文
        note = "本族工具不在清单中，一律经 gateway_invoke{tool, params} 执行。"
        assert note in guide, f"{key} manual missing redirect note: {str(guide)[:200]}"
        assert guide.index(note) < guide.index("\n## "), f"{key} redirect note must sit in the head"


def t_card_guide_miss_lists_roster():
    """item 2 + 阻断-1 + v2 收尾：查无此卡报错附「卡名+能力键」名单（join 的是 name
    不是 id；能力键 ssh/sftp/session 使「按名单原文重试」对内置手册也能命中，设计 3.3）。"""
    r = MCP.call("gateway_register_card", fixture_card("ci-miss-probe", "Miss Probe Card"))
    assert r.get("ok") is True, r
    r = MCP.call("card_guide", {"card": "不存在的卡"})
    msg = err_msg(r)
    assert "卡片不存在：'不存在的卡'" in msg, msg
    assert "当前名单：" in msg, msg
    assert "Miss Probe Card" in msg, f"roster in error must list card names: {msg}"
    assert "能力键：" in msg, f"roster in error must carry capability keys (设计 3.3): {msg}"
    for key in ("ssh", "sftp", "session"):
        assert key in msg, f"capability key {key} missing from miss error: {msg}"
    assert "重试" in msg, msg


def t_get_info_instructions_new_form():
    """v2 收尾：initialize instructions 改新形态——只讲 8 项薄入口定位、名单载体
    （gateway_request description 尾部）与 card_guide→gateway_invoke 用法；
    不再出现旧 23 项直调口径，也不得承载名单本体（设计 3.2 禁令）。"""
    instructions = MCP.init_result.get("instructions", "")
    assert instructions, "initialize result must carry instructions"
    assert "card_guide" in instructions, instructions
    assert "gateway_invoke" in instructions, instructions
    assert "gateway_request" in instructions, instructions
    for retired in ("host_list", "host_connect", "session_open", "sftp_get", "`exec`"):
        assert retired not in instructions, f"stale v1 tool reference in instructions: {retired}"
    assert ROSTER_HEADER not in instructions, "instructions must not carry the roster body"
    assert "SSH maintenance connector" not in instructions, "stale v1 copy in instructions"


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
    """item 4 + 改动 2：常驻名单动态拼装进 gateway_request description 尾部——
    头部含"能力"字样、自建卡验证动态拼装、尾部固定三行能力项。"""
    tools = MCP.list_tools()
    desc = next(t["description"] for t in tools if t["name"] == "gateway_request")
    assert ROSTER_HEADER in desc, desc[-300:]
    for line in CAPABILITY_LINES:
        assert line in desc, f"capability line missing from roster tail: {line}"
    # 改卡生效链：注册新卡后，重新 tools/list 立即出现新行（现读数据库）
    r = MCP.call("gateway_register_card",
                 fixture_card("ci-roster-probe", "名单探针卡", summary="验证动态拼装"))
    assert r.get("ok") is True, r
    tools2 = MCP.list_tools()
    desc2 = next(t["description"] for t in tools2 if t["name"] == "gateway_request")
    assert "名单探针卡｜验证动态拼装" in desc2, desc2[-400:]
    # 新卡行插在能力三行之前（能力行固定在名单尾部）
    assert desc2.index("名单探针卡") < desc2.index(CAPABILITY_LINES[0]), desc2[-500:]


def t_old_name_direct_call_rejected():
    """改动 3：23 项旧名直调一律被拒，回执含指路文案与对应族手册全文（复用两段机制）。"""
    for name, family in [("exec", "ssh"), ("host_list", "ssh"),
                         ("session_open", "session"), ("sftp_get", "sftp")]:
        r = MCP.call(name, {})
        msg = err_msg(r)
        assert msg, f"{name} must be rejected, got: {r}"
        assert "该工具已收进 gateway_invoke" in msg, f"{name}: {msg[:300]}"
        assert 'card_guide("ssh"/"sftp"/"session")' in msg, f"{name}: {msg[:300]}"
        assert f"## {name}" in msg, f"{name} receipt must attach family manual: {msg[:300]}"
        for tool in GUIDE_FAMILIES[family]:
            assert f"## {tool}" in msg, f"{name} receipt must carry the full {family} manual"


def t_invoke_unknown_tool():
    """改动 1 + 第二轮评审重要-1：gateway_invoke 未知 tool 名报错附三族目录、
    当前名单（卡行+能力行）并提示先查 card_guide。"""
    r = MCP.call("gateway_invoke", {"tool": "exec2", "params": {}})
    msg = err_msg(r)
    assert msg, f"expected failure, got: {r}"
    assert "不认识工具名：'exec2'" in msg, msg[:300]
    for marker in ["host_list", "session_open", "sftp_list", "card_guide"]:
        assert marker in msg, f"directory missing {marker}: {msg[:300]}"
    # 当前名单段：此前注册过的卡名与尾部能力行都要出现（评审重要-1）
    assert "CI Fixture Card" in msg, f"roster must be attached: {msg[:300]}"
    assert CAPABILITY_LINES[0] in msg, f"capability lines must be attached: {msg[:300]}"
    assert ROSTER_HEADER in msg, f"roster header must be attached: {msg[:300]}"
    # 两段结构：三族目录在前、当前名单在后
    assert msg.index("host_list") < msg.index(ROSTER_HEADER), \
        "directory must precede the roster"
    # 第三轮评审重要-1：unknown_tool_error 回执自带目录+名单各一份，兜底不得再包一层
    assert msg.count("可执行范围只有远程操作族 23 项") == 1, \
        f"directory duplicated: {msg[:300]}"
    assert msg.count(ROSTER_HEADER) == 1, f"roster duplicated: {msg[:300]}"
    assert "—— gateway_invoke 用法 ——" not in msg, \
        f"fallback must not wrap handler-returned errors: {msg[:300]}"


def t_invoke_missing_tool_field_two_part():
    """第二轮评审重要-1：gateway_invoke 漏传 tool 字段（rmcp 进 handler 前反序列化
    失败，handler 拿不到 tool 名）同样两段兜底——第一段框架原错误，第二段
    三族目录+当前名单（设计 3.4）。"""
    r = MCP.call("gateway_invoke", {"params": {}})
    msg = err_msg(r)
    assert msg, f"expected failure, got: {r}"
    # 第二段：三族目录 + 当前名单
    for marker in ["host_list", "session_open", "sftp_list", "card_guide"]:
        assert marker in msg, f"directory missing {marker}: {msg[:300]}"
    assert "CI Fixture Card" in msg, f"roster must be attached: {msg[:300]}"
    assert CAPABILITY_LINES[0] in msg, f"capability lines must be attached: {msg[:300]}"
    # 必须走框架拒参路径，不是未知 tool 名路径
    assert "不认识工具名" not in msg, f"wrong path: {msg[:300]}"
    # 两段结构：框架原错误为第一段（分隔符之前非空），目录名单为第二段
    sep = msg.find("—— gateway_invoke 用法 ——")
    assert sep > 0, f"framework error must be kept as the first part: {msg[:300]}"
    # 第三轮评审重要-1：兜底段恰好一份，目录与名单各只出现一次（不重复追加）
    assert msg.count("—— gateway_invoke 用法 ——") == 1, msg[:300]
    assert msg.count("可执行范围只有远程操作族 23 项") == 1, \
        f"directory duplicated: {msg[:300]}"
    assert msg.count(ROSTER_HEADER) == 1, f"roster duplicated: {msg[:300]}"


def t_invoke_missing_params_two_part():
    """改动 1 + 设计 3.4：gateway_invoke 参数不合法回执两段化——
    第一段原错误可定位，第二段附该工具所在族手册相关部分。"""
    r = MCP.call("gateway_invoke", {"tool": "exec", "params": {}})
    msg = err_msg(r)
    assert msg, f"expected failure, got: {r}"
    assert "gateway_invoke 参数不合法（tool=exec）" in msg, msg[:300]
    assert "## exec" in msg, f"second part must attach manual section: {msg[:300]}"
    assert msg.index("gateway_invoke 参数不合法") < msg.index("## exec"), \
        "first part must precede the manual section"
    # 第三轮评审重要-1：handler 自身返回的 invalid_params（dispatch 参数形状错）不被
    # 兜底再包一层——回执保持「原错误+族手册」两段，无用法目录、无名单。
    assert "—— gateway_invoke 用法 ——" not in msg, \
        f"fallback must not wrap handler-returned errors: {msg[:300]}"
    assert "可执行范围只有远程操作族 23 项" not in msg, \
        f"directory must not be appended to handler errors: {msg[:300]}"
    assert ROSTER_HEADER not in msg, f"roster must not be appended to handler errors: {msg[:300]}"


def t_guides_keep_full_original_text():
    """item 5：23 条瘦身前描述原文全量进内置手册（golden 基线逐条对照，防漂移）。
    导流句在手册首部、条目段之外，天然不参与本比对（任务书改动 4）。"""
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
    """item7 既有条款 + 改动 1：经 gateway_invoke 触发的 no host with id 报错仍附
    不透明哈希提示，且回执两段（第二段附 ssh 族手册相关部分）。"""
    r = MCP.call("gateway_invoke",
                 {"tool": "host_connect", "params": {"host_id": "deadbeefdeadbeef"}})
    msg = err_msg(r)
    assert "host_id 必须是 host_list 返回的不透明哈希" in msg, msg[:300]
    assert "## host_connect" in msg, f"second part must attach manual section: {msg[:300]}"


def _base_desc(desc):
    """gateway_request 描述截到名单头部（ROSTER_HEADER）之前的基础描述段。

    M2 解耦不变性用例的「基础描述逐字不变」以此为准（第三轮评审阻断-1 修法）：
    roster_text 把能力三行固定追加在所有卡行之后，list_tools 又把整份名单追加到
    基础描述尾部，注册新卡后新卡行必然插在旧名单与能力行之间——整份旧描述做
    前缀比较恒为假，语义正确的截断点是 ROSTER_HEADER 之前。"""
    i = desc.find(ROSTER_HEADER)
    assert i >= 0, f"description missing roster header: {desc[:200]!r}"
    return desc[:i]


def t_decoupling_invariance_200_cards():
    """M2（用户 2026-12-26 拍板机制尺，v1 字节尺全部作废）：批量建 200 张卡
    （名与 summary 用满限额、中英两批）后，tools/list 工具集合与各项形状一字不变，
    只有 gateway_request 说明尾部的名单行增长。满载名单字节/估算 token 只实测记录
    打进 CI 输出，不设门槛。"""
    before = MCP.list_tools()
    # 中英两批各 100 张：名/summary 按限额写满（名 ≤40 列、summary 恰 60 列），id 唯一
    for i in range(100):
        r = MCP.call("gateway_register_card",
                     fixture_card(f"ci-load-zh-{i:03d}", f"满载卡{i:03d}", summary="长" * 30))
        assert r.get("ok") is True, (i, r)
    for i in range(100):
        r = MCP.call("gateway_register_card",
                     fixture_card(f"ci-load-en-{i:03d}", f"Load Card {i:03d}", summary="x" * 60))
        assert r.get("ok") is True, (i, r)
    after = MCP.list_tools()
    # ① 工具集合一字不变
    assert {t["name"] for t in before} == {t["name"] for t in after}, \
        f"tool set changed: {[t['name'] for t in after]}"
    for b in before:
        a = next(t for t in after if t["name"] == b["name"])
        if b["name"] == "gateway_request":
            # ② 只有名单行增长：a 的基础描述（截到名单头部 ROSTER_HEADER 之前）必须
            # 与 b 逐字相同，且键集合不变、a 不得多出新字段——第二轮评审重要-3 补
            # 前缀不变断言；第三轮评审阻断-1 修法：截断点收窄到名单头部之前
            # （整份旧描述含旧名单+尾部能力三行，新卡行必插在中间，整份前缀恒假）。
            a_desc = a.get("description", "")
            b_desc = b.get("description", "")
            assert a_desc != b_desc, "roster must grow"
            assert _base_desc(a_desc) == _base_desc(b_desc), \
                "gateway_request base description must be unchanged (only the roster tail may grow)"
            assert set(a.keys()) == set(b.keys()), \
                f"gateway_request key set changed: {set(a.keys()) ^ set(b.keys())}"
            for field in b:
                if field != "description":
                    assert a.get(field) == b.get(field), f"gateway_request field {field} changed"
        else:
            assert a == b, f"tool {b['name']} shape changed after 200-card load"
    desc = next(t["description"] for t in after if t["name"] == "gateway_request")
    assert "满载卡000｜" + "长" * 30 in desc, "CJK load card line missing from roster"
    assert "Load Card 001｜" + "x" * 60 in desc, "ASCII load card line missing from roster"
    for line in CAPABILITY_LINES:
        assert line in desc, "capability lines must survive the 200-card load"
    # ③ 名单行封顶复核（name ≤40 列、summary ≤60 列，含截断显示）
    cards = MCP.call("gateway_list_cards", {})
    for c in cards.get("cards", []):
        name_part, _, sum_part = c["line"].partition("｜")
        assert eaw_width(name_part) <= 40, f"name part too wide: {c['line']!r}"
        if sum_part:
            assert eaw_width(sum_part) <= 60, f"summary part too wide: {c['line']!r}"
    # ④ 记录性实测（不设门槛）：满载名单字节与估算 token
    roster = desc[desc.index(ROSTER_HEADER):]
    roster_bytes = len(roster.encode("utf-8"))
    total_bytes = len(json.dumps(after, ensure_ascii=False).encode("utf-8"))
    print(f"  [size][M2] tools={len(after)} full-roster={roster_bytes}B"
          f"(~{len(roster) // 2}tokens 粗估) tools/list-total={total_bytes}B")


def main():
    global MCP
    MCP = Mcp()
    for name, fn in [
        ("vault 初始化与管理授权", t_vault_and_grant),
        ("M1 tools/list 白名单 8 项", t_tools_list_whitelist),
        ("改动1 gateway_invoke host_list 空库", t_invoke_host_list_empty),
        ("注册卡片并列出", t_register_and_list_cards),
        ("item1 卡片 summary 字段", t_card_summary_field),
        ("item2 card_guide 卡名精确命中", t_card_guide_hit),
        ("item2+改动4 内置工具族手册带导流句", t_card_guide_builtin_ssh_sftp_session),
        ("item2 查无此卡附卡名+能力键名单", t_card_guide_miss_lists_roster),
        ("v2 收尾 initialize instructions 新形态", t_get_info_instructions_new_form),
        ("item3 list_cards 名单形态", t_list_cards_roster_shape),
        ("item4+改动2 常驻名单动态拼装与能力三行", t_roster_in_gateway_request_description),
        ("改动3 旧名直调被拒附族手册", t_old_name_direct_call_rejected),
        ("改动1 invoke 未知 tool 附三族目录", t_invoke_unknown_tool),
        ("改动1 invoke 缺参两段回执", t_invoke_missing_params_two_part),
        ("重要1 invoke 缺 tool 字段两段兜底", t_invoke_missing_tool_field_two_part),
        ("item5 手册含全量描述原文（golden）", t_guides_keep_full_original_text),
        ("item6 宽度超限拒绝与边界放行", t_width_limits_reject),
        ("item6 存量超宽截断显示与存储不动", t_legacy_overlong_truncated_in_roster_stored_intact),
        ("item7 卡片调用失败两段回执", t_card_call_failure_two_part_receipt),
        ("item7+改动1 invoke 假 id 附哈希提示", t_host_error_mentions_hash_hint),
        ("M2 200 卡解耦不变性与满载名单实测", t_decoupling_invariance_200_cards),
    ]:
        check(name, fn)

    print(f"passed={len(passed)} failed={len(failed)}")
    if failed:
        sys.exit(1)


if __name__ == "__main__":
    main()
