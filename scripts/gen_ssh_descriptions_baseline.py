#!/usr/bin/env python3
"""从 src/mcp/guides.rs 的 23 条 *_DESC 常量机械再生 tests/ssh_descriptions_baseline.json。

背景（第二轮评审阻断-1）：此前 baseline 是「Rust 字面量 → 手工/半自动转 JSON」，
host_add/host_update/session_send_text 三条在生成时多转义了一层（Rust 里的
`\\n` 字面量被写成 JSON 的 `\\`+真换行，解码后是 0x5c 0x0a 而非 0x5c 0x6e）。
本脚本把「Rust 源码 → JSON」这一步固化成机械转换，杜绝再生错误：

  python3 scripts/gen_ssh_descriptions_baseline.py          # 直接重写 JSON
  python3 scripts/gen_ssh_descriptions_baseline.py --check  # 只校验不一致即退出码 1

只依赖标准库；顺序与 guides.rs TOOL_FAMILY_DESC 总表一致。
"""

import json
import re
import sys
from pathlib import Path

REPO = Path(__file__).resolve().parent.parent
GUIDES = REPO / "src" / "mcp" / "guides.rs"
BASELINE = REPO / "tests" / "ssh_descriptions_baseline.json"

CONST_RE = re.compile(r'pub const ([A-Z0-9_]+_DESC): &str = "((?:[^"\\]|\\.)*)";')
ENTRY_RE = re.compile(r'\("([a-z_0-9]+)", "([a-z_0-9]+)", ([A-Z0-9_]+_DESC)\)')


def decode_rust_literal(raw: str) -> str:
    """按 Rust 字符串字面量语义解码（本项目常量只用到 \\\\ \\" \\n \\t \\r \\u{...}）。"""
    out = []
    i = 0
    while i < len(raw):
        ch = raw[i]
        if ch != "\\":
            out.append(ch)
            i += 1
            continue
        nxt = raw[i + 1]
        simple = {"n": "\n", "t": "\t", "r": "\r", "\\": "\\", '"': '"', "'": "'", "0": "\0"}
        if nxt in simple:
            out.append(simple[nxt])
            i += 2
        elif nxt == "u":
            end = raw.index("}", i)
            out.append(chr(int(raw[i + 2:end], 16)))
            i = end + 1
        else:
            raise ValueError(f"未支持的 Rust 转义序列: \\{nxt}")
    return "".join(out)


def build() -> dict:
    text = GUIDES.read_text(encoding="utf-8")
    consts = {name: decode_rust_literal(lit) for name, lit in CONST_RE.findall(text)}
    entries = ENTRY_RE.findall(text)
    if len(consts) != 23 or len(entries) != 23:
        raise SystemExit(
            f"guides.rs 解析异常：期待 23 条常量/总表条目，实得 {len(consts)} 常量 / {len(entries)} 条目"
        )
    missing = [name for name, _, cn in entries if cn not in consts]
    if missing:
        raise SystemExit(f"总表引用了未定义的常量: {missing}")
    return {name: consts[cn] for name, _, cn in entries}


def render(data: dict) -> str:
    return json.dumps(data, ensure_ascii=False, indent=1) + "\n"


def main() -> int:
    data = build()
    rendered = render(data)
    if "--check" in sys.argv[1:]:
        current = BASELINE.read_text(encoding="utf-8")
        if current != rendered:
            print("ssh_descriptions_baseline.json 与 guides.rs 常量不一致（阻断-1 防再生自检失败）")
            for tool in data:
                if json.loads(current).get(tool) != data[tool]:
                    print(f"  不一致条目: {tool}")
            return 1
        print(f"baseline 自检通过：{len(data)} 条与 guides.rs 常量逐字一致")
        return 0
    BASELINE.write_text(rendered, encoding="utf-8")
    print(f"已再生 {BASELINE.relative_to(REPO)}（{len(data)} 条，与 guides.rs 常量逐字一致）")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
