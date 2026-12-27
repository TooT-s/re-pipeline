/**
 * 探针：marvis 桥的插件 lib 解析（判官 F4）是否真的不再依赖单机路径。
 *
 * 判据（每条都要能红，否则不算判据）：
 *   1. 默认环境下能解析到 lib，且解析结果以 cloud-credentials.js 存在为证。
 *   2. `MARVIS_PLUGIN_LIB` 能覆盖 —— 显式指定优先。
 *   3. `MARVIS_PLUGIN_LIB` 指向**不存在**目录时，桥要**抛错并列出试过的路径**，
 *      不能静默回落到别的 profile（静默回落会让「我指定了却没用」无法察觉）。
 *   4. 源码里不得再出现任何 `C:/Users/<具体用户名>` 形式的硬编码路径
 *      —— 这条是 F4 的原症状，用静态扫描守住，防止下次又被写回去。
 *
 * 做法：不启动服务器，只 import 模块拿它的解析结果。解析在 import 期发生，
 * 所以每个 case 都要用**子进程**跑，避免同一进程内模块缓存把后面的 case
 * 伪装成「也通过了」。
 */
import { execFileSync } from "node:child_process";
import { readFileSync } from "node:fs";
import { dirname } from "node:path";
import { fileURLToPath } from "node:url";

const ROOT = dirname(dirname(fileURLToPath(import.meta.url)));
const BRIDGE = `${ROOT}/scripts/marvis-openai-bridge.mjs`;

let pass = 0;
let fail = 0;
const fails = [];

function check(name, cond, detail = "") {
  if (cond) {
    pass += 1;
    console.log(`  [PASS] ${name}`);
  } else {
    fail += 1;
    fails.push(`${name}: ${detail}`);
    console.log(`  [FAIL] ${name}  ${detail}`);
  }
}

/** 在子进程里 import 桥，把成功或抛错文本带回来。 */
function runBridge(envOverride = {}) {
  // 必须走 pathToFileURL：Windows 绝对路径直接给 import() 会被当成
  // "c:" 协议并报 ERR_UNSUPPORTED_ESM_URL_SCHEME。桥自己用的是
  // pathToFileURL，这里保持一致 —— 探针不能比被测代码更容易出错。
  const script = `
    import { pathToFileURL } from "node:url";
    try {
      await import(pathToFileURL(${JSON.stringify(BRIDGE)}).href);
      console.log(JSON.stringify({ ok: true }));
    } catch (e) {
      console.log(JSON.stringify({ ok: false, err: String((e && e.message) || e) }));
    }
  `;
  const env = { ...process.env, MARVIS_BRIDGE_PORT: "1" };
  for (const [k, v] of Object.entries(envOverride)) {
    if (v === null) delete env[k];
    else env[k] = v;
  }
  const out = execFileSync(
    process.execPath,
    ["--input-type=module", "-e", script],
    { cwd: ROOT, env, encoding: "utf-8", timeout: 60000 },
  );
  const last = out.trim().split("\n").filter(Boolean).pop() ?? "{}";
  return JSON.parse(last);
}

console.log("F4 桥插件 lib 解析探针");

// ── 1. 默认环境 ────────────────────────────────────────────────────────
console.log("\n[1] 默认环境能解析到 lib");
const r1 = runBridge({ MARVIS_PLUGIN_LIB: null });
check("bridge import 成功（解析到 lib）", r1.ok, r1.err ?? "");

// ── 2. 显式覆盖优先，且坏目录不静默回落 ────────────────────────────────
console.log("\n[2] MARVIS_PLUGIN_LIB 覆盖生效");
// 用一个真实存在但**不是** marvis lib 的目录：必须以「缺 cloud-credentials.js」
// 的形式抛错，而不是静默回落到 profiles 里的真 lib。
const r2 = runBridge({ MARVIS_PLUGIN_LIB: `${ROOT}/scripts` });
check("指定坏目录时抛错（不静默回落）", !r2.ok, r2.ok ? "竟然成功了" : "");
check(
  "错误信息点名 MARVIS_PLUGIN_LIB",
  !r2.ok && /MARVIS_PLUGIN_LIB/.test(r2.err ?? ""),
  (r2.err ?? "").slice(0, 120),
);
// 显式指定这条分支只试了**一个**候选，所以它不该说「试过（复数路径）」——
// 那会误导人去翻候选列表。它要说的是「不回落到其他位置」。
// 我最初照抄了回落分支的措辞来断言，红的是断言本身，不是代码。
check(
  "错误信息声明不会回落",
  !r2.ok && /不[^。]*回落到/.test(r2.err ?? ""),
  (r2.err ?? "").slice(0, 160),
);

// ── 3. 不依赖 ~/.dsh（模拟干净机器）────────────────────────────────────
console.log("\n[3] 不依赖 ~/.dsh");
// 把 DSH_HOME 指到不存在的目录：此时只应靠「项目内 .marvis-test/xxpnline」命中。
const r3 = runBridge({
  DSH_HOME: `${ROOT}/.tmp-nonexistent-dsh-home`,
  MARVIS_PLUGIN_LIB: null,
});
check("DSH_HOME 无效时仍能解析（靠项目内真源）", r3.ok, r3.err ?? "");

// ── 4. 静态扫描：不得再有硬编码个人路径 ────────────────────────────────
console.log("\n[4] 源码无硬编码个人路径");
// 读不到被测源（干净 clone 缺文件 / 路径错）必须走判据变红，**不能**抛异常：
// 未捕获的 readFileSync(ENOENT) 直接终止探针，连「合计 N 项」都不打印 ——
// 2026-12-26 CI 的 ocr review（high，tmp/probe_bridge_lib.mjs）指出这条。
// src=null 时不做静态扫描（更不能空过：上面那条 check 已经记了一次 FAIL）。
let src = null;
try {
  src = readFileSync(BRIDGE, "utf-8");
} catch (e) {
  check(
    "能读到被测源 scripts/marvis-openai-bridge.mjs",
    false,
    String((e && e.message) || e).slice(0, 160),
  );
}
if (src !== null) {
// 只扫**代码行**，注释里为了说明历史可以出现旧路径。
const codeLines = src.split("\n").filter((l) => {
  const t = l.trim();
  return !t.startsWith("*") && !t.startsWith("//") && !t.startsWith("/*");
});
const offenders = codeLines.filter((l) =>
  /[A-Za-z]:[\\/]{1,2}Users[\\/]{1,2}[^\\/\s"']+/.test(l),
);
check(
  "代码行里没有 C:/Users/<name> 形式路径",
  offenders.length === 0,
  offenders.map((l) => l.trim().slice(0, 80)).join(" | "),
);
}

console.log(`\n合计 ${pass + fail} 项：PASS ${pass} / FAIL ${fail}`);
if (fails.length) {
  console.log("\n失败明细：");
  for (const f of fails) console.log(`  - ${f}`);
}
process.exit(fail === 0 ? 0 : 1);
