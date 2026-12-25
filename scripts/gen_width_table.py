#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""生成 static/width.js：前端显示宽度表 + dispWidth 算法，与 Rust unicode-width 0.2 对齐。

数据源（Unicode 17.0.0，与 unicode-width 0.2.2 的 UNICODE_VERSION 一致）：
  - EastAsianWidth.txt            https://www.unicode.org/Public/17.0.0/ucd/EastAsianWidth.txt
  - DerivedCoreProperties.txt     https://www.unicode.org/Public/17.0.0/ucd/DerivedCoreProperties.txt
  - emoji-data.txt                https://www.unicode.org/Public/17.0.0/ucd/emoji/emoji-data.txt

用法：
  python3 scripts/gen_width_table.py --ucd-dir /path/to/ucd-files

算法口径（对齐 UnicodeWidthStr::width 的非 CJK 上下文语义，见 crate 规则文档）：
  - \\r\\n 合计 1 列；其余控制字符按 1 列；
  - Grapheme_Extend / Default_Ignorable_Code_Point / Hangul V/T jamo / Prepend（去 PCM）→ 0 列；
  - Emoji_Presentation 字符 → 2 列；
  - Emoji（非 Emoji_Presentation）+ VS16（emoji presentation 序列）→ 该对合计 2 列；
  - Emoji_Modifier_Base + 肤色修饰符 → 修饰符 0 列（序列合计 2 列）；
  - ZWJ 连接的 emoji → ZWJ 后的 emoji 计 0（全限定 ZWJ 序列合计 2 列）；
  - Emoji_Presentation + VS15（text presentation 序列）→ 该对合计 1 列；
  - 2018/2019/201C/201D + VS1..VS3 → 该对合计 2 列；
  - East_Asian_Width W/F → 2 列；其余（含歧义宽）→ 1 列。
对账样本：tests/width_samples.json（Rust 单测与 node tests/width_check.mjs 共用）。
"""
import argparse
import re
from pathlib import Path


def parse_ranges(text, predicate):
    """把 UCD 数据文件里的 code point 行解析成满足 predicate 的 [start, end] 列表。"""
    ranges = []
    for line in text.splitlines():
        line = line.split("#")[0].strip()
        if not line:
            continue
        fields = [f.strip() for f in line.split(";")]
        cps = fields[0]
        if ".." in cps:
            start, end = (int(x, 16) for x in cps.split(".."))
        else:
            start = end = int(cps, 16)
        if predicate(fields):
            ranges.append([start, end])
    return ranges


def merge(ranges):
    ranges = sorted(ranges)
    out = []
    for start, end in ranges:
        if out and start <= out[-1][1] + 1:
            out[-1][1] = max(out[-1][1], end)
        else:
            out.append([start, end])
    return out


def subtract(ranges, cuts):
    out = []
    for start, end in ranges:
        cur = [[start, end]]
        for cs, ce in cuts:
            nxt = []
            for s, e in cur:
                if ce < s or cs > e:
                    nxt.append([s, e])
                else:
                    if s < cs:
                        nxt.append([s, cs - 1])
                    if e > ce:
                        nxt.append([ce + 1, e])
            cur = nxt
        out.extend(cur)
    return merge(out)


def ranges_to_js(ranges):
    parts = [f"[0x{start:X},0x{end:X}]" for start, end in ranges]
    return "[" + ",".join(parts) + "]"


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--ucd-dir", required=True, help="存放三个 UCD 数据文件的目录")
    args = ap.parse_args()
    ucd = Path(args.ucd_dir)

    eaw = (ucd / "EastAsianWidth.txt").read_text(encoding="utf-8")
    dcp = (ucd / "DerivedCoreProperties.txt").read_text(encoding="utf-8")
    emoji = (ucd / "emoji-data.txt").read_text(encoding="utf-8")

    # 2 列：East_Asian_Width = W / F
    wide = parse_ranges(eaw, lambda f: len(f) >= 2 and f[1] in ("W", "F"))
    # 0 列：Grapheme_Extend、Default_Ignorable_Code_Point、Hangul V/T jamo、Prepend-去PCM、U+A8FA
    grapheme_extend = parse_ranges(dcp, lambda f: len(f) >= 2 and f[1] == "Grapheme_Extend")
    default_ignorable = parse_ranges(dcp, lambda f: len(f) >= 2 and f[1] == "Default_Ignorable_Code_Point")
    hangul_vt = [[0x1160, 0x11FF]]
    prepend_minus_pcm = [[0x0D4E, 0x0D4E], [0x111C2, 0x111C3], [0x1193F, 0x1193F],
                         [0x11941, 0x11941], [0x11A3A, 0x11A3A], [0x11A84, 0x11A89],
                         [0x11D46, 0x11D46], [0x11F02, 0x11F02]]
    zero = merge(grapheme_extend + default_ignorable + hangul_vt + prepend_minus_pcm + [[0xA8FA, 0xA8FA]])
    # 变体选择符 U+FE00-FE0F 虽是 Default_Ignorable，但参与 presentation 序列计宽，
    # 由 dispWidth 的专用分支处理，不能进 0 列直通表。
    zero = subtract(zero, [[0xFE00, 0xFE0F]])
    wide = subtract(wide, zero)
    # Emoji 属性（用于 VS16 / 肤色修饰符 / ZWJ 判定）
    emoji_ = parse_ranges(emoji, lambda f: len(f) >= 2 and "Emoji" in f[1].split(","))
    emoji_pres = parse_ranges(emoji, lambda f: len(f) >= 2 and "Emoji_Presentation" in f[1].split(","))
    emoji_modifier_base = parse_ranges(emoji, lambda f: len(f) >= 2 and "Emoji_Modifier_Base" in f[1].split(","))
    emoji_modifier = [[0x1F3FB, 0x1F3FF]]  # Emoji_Modifier 属性，Unicode 17 固定四段

    js = f"""// 本文件由 scripts/gen_width_table.py 从 Unicode 17.0.0 数据生成，勿手改。
// 与 Rust unicode-width 0.2.2 的 UnicodeWidthStr::width（非 CJK 上下文）同口径；
// 对账样本见 tests/width_samples.json，node tests/width_check.mjs 与 Rust 单测共用。
// 重新生成：python3 scripts/gen_width_table.py --ucd-dir <UCD文件目录>

const ZERO = {ranges_to_js(zero)};
const WIDE = {ranges_to_js(wide)};
const EMOJI = {ranges_to_js(merge(emoji_))};
const EMOJI_PRES = {ranges_to_js(emoji_pres)};
const EMOJI_MODIFIER_BASE = {ranges_to_js(merge(emoji_modifier_base))};
const EMOJI_MODIFIER = {ranges_to_js(emoji_modifier)};

function inRanges(ranges, cp) {{
  let lo = 0, hi = ranges.length - 1;
  while (lo <= hi) {{
    const mid = (lo + hi) >> 1;
    const r = ranges[mid];
    if (cp < r[0]) hi = mid - 1;
    else if (cp > r[1]) lo = mid + 1;
    else return true;
  }}
  return false;
}}

// 显示宽度：全角 2 列、半角 1 列、组合/格式字符 0 列、emoji presentation 2 列、
// ZWJ 全限定 emoji 序列合计 2 列。对账样本与 Rust/CI 侧共用同一份 JSON。
function dispWidth(s) {{
  const cps = Array.from(String(s), ch => ch.codePointAt(0));
  let total = 0;
  // emoji 链状态（对应 crate 的 rfold 状态机）：
  // - emojiChain：刚计完宽的字形是 Emoji_Presentation emoji（或 +VS16 的 presentation 对）时为 true；
  //   ZWJ 只有在链内才让下一个 emoji 计 0（全限定 ZWJ 序列合计 2）。
  // - joinedSeq：当前字形是链中被置 0 的成员；其后跟 VS16 不再按 presentation 对加分。
  let emojiChain = false;
  let joinedSeq = false;
  let pendingPresPair = false; // 刚给「Emoji基 + VS16」加了 1 列，下一个字形若同为该对收尾则链激活
  for (let i = 0; i < cps.length; i++) {{
    const cp = cps[i];
    const prev = i > 0 ? cps[i - 1] : 0;
    if (cp === 0x0D && i + 1 < cps.length && cps[i + 1] === 0x0A) continue; // \\r\\n 合计 1
    if (cp < 0x20 || (cp >= 0x7F && cp <= 0x9F)) {{ total += 1; emojiChain = false; joinedSeq = false; pendingPresPair = false; continue; }}
    if (inRanges(ZERO, cp)) {{ // 组合/格式字符 0 列，不改链状态（ZWJ 属此类）
      if (cp === 0x200D && pendingPresPair) emojiChain = true; // presentation 对被 ZWJ 接续成链
      continue;
    }}
    const isEmoji = inRanges(EMOJI, cp);
    const isPres = inRanges(EMOJI_PRES, cp);
    if (cp >= 0x1F1E6 && cp <= 0x1F1FF) {{ // 区域指示符每个 1 列（旗 = 1+1 = 2）
      total += 1; emojiChain = false; joinedSeq = false; pendingPresPair = false; continue;
    }}
    if (cp === 0xFE0F) {{
      // emoji presentation 序列：Emoji（非 Emoji_Presentation）基字符 + VS16 合计 2；
      // 链内成员或 ZWJ 之后的 VS16 不构成 presentation 对（对应 crate VS16_ZWJ 状态）。
      if (inRanges(EMOJI, prev) && !inRanges(EMOJI_PRES, prev) && prev !== 0x200D && !joinedSeq) {{
        total += 1; pendingPresPair = true;
      }} else if (prev === 0xFE0E && i >= 2 && inRanges(EMOJI_PRES, cps[i - 2])) {{
        // VS16 覆盖 VS15（右者胜）：撤销 text presentation 的降 1 列
        total += 1;
      }}
      continue;
    }}
    if (cp === 0xFE0E) {{
      // text presentation 序列：Emoji_Presentation + VS15 合计 1
      if (inRanges(EMOJI_PRES, prev) && prev !== 0x200D) total -= 1;
      continue;
    }}
    if (cp >= 0xFE00 && cp <= 0xFE02) {{
      // 引号 + VS1..VS3 合计 2
      if (prev === 0x2018 || prev === 0x2019 || prev === 0x201C || prev === 0x201D) total += 1;
      continue;
    }}
    if (isEmoji && prev === 0x200D && emojiChain) {{ joinedSeq = true; continue; }} // 链内成员计 0
    if (inRanges(EMOJI_MODIFIER, cp) && inRanges(EMOJI_MODIFIER_BASE, prev)) continue; // 肤色修饰符并入基字符
    if (isPres || inRanges(WIDE, cp)) {{ total += 2; }} else {{ total += 1; }}
    emojiChain = isPres || pendingPresPair;
    joinedSeq = false;
    pendingPresPair = false;
  }}
  return total;
}}

globalThis.dispWidth = dispWidth;
globalThis.__widthTableVersion = "unicode-17.0.0/unicode-width-0.2.2";
"""
    out = Path(__file__).resolve().parent.parent / "static" / "width.js"
    out.write_text(js, encoding="utf-8")
    print(f"wrote {out} ({out.stat().st_size} bytes)")
    print(f"zero ranges: {len(zero)}, wide ranges: {len(wide)}, emoji_pres ranges: {len(emoji_pres)}")


if __name__ == "__main__":
    main()
