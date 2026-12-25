#!/usr/bin/env node
// 前端宽度对账：static/width.js 的 dispWidth 与 Rust unicode-width 同口径验证。
// 样本 tests/width_samples.json 与 Rust 单测（src/gateway.rs）共用同一份数据。
// 在 CI 的 integration job 里由 `node tests/width_check.mjs` 调用；本地也可直接跑。
import { readFileSync } from "node:fs";
import vm from "node:vm";

const here = new URL(".", import.meta.url);
const src = readFileSync(new URL("../static/width.js", here), "utf8");
const sandbox = { console, globalThis: {} };
vm.createContext(sandbox);
vm.runInContext(src, sandbox);
const dispWidth = sandbox.globalThis.dispWidth ?? vm.runInContext("globalThis.dispWidth", sandbox);
if (typeof dispWidth !== "function") {
  console.error("✗ static/width.js 未导出 dispWidth");
  process.exit(1);
}

const samples = JSON.parse(readFileSync(new URL("width_samples.json", here), "utf8"));
let failures = 0;
for (const { text, cols } of samples) {
  const got = dispWidth(text);
  if (got !== cols) {
    failures++;
    console.error(`✗ ${JSON.stringify(text)}: got ${got}, want ${cols}`);
  } else {
    console.log(`✓ ${JSON.stringify(text)} = ${cols}`);
  }
}
if (failures) {
  console.error(`宽度对账失败 ${failures}/${samples.length}`);
  process.exit(1);
}
console.log(`宽度对账通过 ${samples.length}/${samples.length}`);
