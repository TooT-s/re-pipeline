#!/usr/bin/env node
/**
 * gate_bili_objective_ttl.mjs — 判据：billion-context 注入的压缩提示词里，
 * "旧目标永远 binding" 的语义是否真的被换掉了。
 *
 * 阳性对照（必须同时成立，否则判据本身是坏的）：
 *   P1  builtin "default" pack 必须仍含 "remain binding until" 且不含 SUPERSEDED 语义
 *       —— 若默认包也变干净了，说明测的不是那个病灶；
 *   P2  builtin "lean" pack 必须仍带 binding 措辞 —— 证明"换 lean 也行"是错的。
 *
 * 结论断言：
 *   N1  active pack 不含 "remain binding until"
 *   N2  active pack 含 TOPIC SHIFT 失效语义
 *   N3  active pack 仍保留默认包关键规则（KEEP VERBATIM / WHEN NOT TO COMPRESS /
 *       MEDIA REFS / ACP TAGS / summariesInContext 主体）—— 防"修好锁定却把压缩规则删光"
 *   N4  config.prompts 的 tier2/tier3 补丁能到达蒸馏用 system prompt
 *   N5  config 里 acknowledgePromptsRisk === true（否则 resolveCompressPrompts 静默回退默认）
 *
 * 用法：
 *   node tmp/gate_bili_objective_ttl.mjs            正常判定
 *   node tmp/gate_bili_objective_ttl.mjs --mutate   变异自检：删掉 LEAD/TOPIC SHIFT 段落后必须变红
 *
 * 退出码：0 = PASS（--mutate 时为 MUTANT KILLED），1 = FAIL（--mutate 时为 SURVIVED），2 = 环境错误。
 */
import { readFileSync, existsSync } from 'node:fs';
import { homedir } from 'node:os';
import { join } from 'node:path';
import { pathToFileURL } from 'node:url';

const DIST = join(homedir(), '.dsh/profiles/desktop/node_modules/billion-context/dist/chunks');
const CONFIG = join(homedir(), '.config/billion-context/billion-context.json');
const PACK = join(homedir(), '.config/billion-context/packs/objective-ttl.json');

let modG, modZ;
try {
  modG = await import(pathToFileURL(join(DIST, 'bili-GMQIBOHH.js')).href);
  modZ = await import(pathToFileURL(join(DIST, 'bili-Z22UTLRN.js')).href);
} catch (e) {
  console.log(`ENV broken: cannot import billion-context chunks (${e.message})`);
  process.exit(2);
}
const { buildCompressSystemPrompt } = modG;
const { resolveCompressSurfaceDetailed, resolveCompressPrompts } = modZ;
for (const [n, v] of [['buildCompressSystemPrompt', buildCompressSystemPrompt],
                       ['resolveCompressSurfaceDetailed', resolveCompressSurfaceDetailed],
                       ['resolveCompressPrompts', resolveCompressPrompts]]) {
  if (typeof v !== 'function') {
    console.log(`ENV broken: ${n} is not exported (upstream refactor?) — rewrite this gate, do not skip it`);
    process.exit(2);
  }
}

let pass = 0;
const fails = [];
const ok = (id, cond, msg) => {
  if (cond) { pass += 1; console.log(`  PASS ${id} ${msg}`); }
  else { fails.push(`${id} ${msg}`); console.log(`  FAIL ${id} ${msg}`); }
};

function promptFor(packName, cfg = {}) {
  const prompts = resolveCompressPrompts(cfg);
  const surface = resolveCompressSurfaceDetailed({ promptPack: packName }).surface;
  return { text: buildCompressSystemPrompt(prompts, surface.promptSections ?? {}), prompts, surface };
}

const mutate = process.argv.includes('--mutate');

console.log('[positive controls]');
const def = promptFor('default');
const lean = promptFor('lean');
ok('P1a', /remain binding until/.test(def.text), 'default 仍含 "remain binding until"（病灶仍在默认包里）');
ok('P1b', !/SUPERSEDED BY TOPIC SHIFT/.test(def.text), 'default 不含 TOPIC SHIFT 失效语义');
ok('P2', /binding until/.test(lean.text), 'lean 仍带 binding 措辞（换 lean 无效）');

console.log('[active config]');
let cfg;
try { cfg = JSON.parse(readFileSync(CONFIG, 'utf8')); }
catch (e) { console.log(`ENV broken: cannot read ${CONFIG} (${e.message})`); process.exit(2); }
const compress = cfg.compress ?? {};
ok('N5', compress.acknowledgePromptsRisk === true, 'acknowledgePromptsRisk === true（否则 prompts 覆盖被静默忽略）');

console.log('[active pack]');
if (!existsSync(PACK)) { console.log(`  FAIL N0  pack 文件不存在: ${PACK}`); process.exit(1); }
const packJson = JSON.parse(readFileSync(PACK, 'utf8'));

const active = promptFor(compress.promptPack, compress);
let text = active.text;
if (mutate) {
  const s = packJson.promptSections.summariesInContext;
  const stripped = s.replace(
    /- An "Open objectives:" line is a LEAD[\s\S]*?acting on it is not\./,
    '- An "Open objectives:" line names work the user once asked for.',
  );
  if (stripped === s) {
    console.log('  ENV broken: mutation anchor not found — pack text changed, update this gate');
    process.exit(2);
  }
  const mutatedSections = { ...(active.surface.promptSections ?? {}), summariesInContext: stripped };
  text = buildCompressSystemPrompt(active.prompts, mutatedSections);
  console.log('  [mutate] 内存副本删除 LEAD / TOPIC SHIFT 段落（不写盘）');
}

ok('N1', !/remain binding until/.test(text), 'active pack 不再含 "remain binding until"');
ok('N2', /SUPERSEDED BY TOPIC SHIFT/.test(text), 'active pack 含 TOPIC SHIFT 失效语义');
ok('N3a', /KEEP VERBATIM/.test(text), 'active pack 保留 KEEP VERBATIM 规则');
ok('N3b', /WHEN NOT TO COMPRESS/.test(text), 'active pack 保留 WHEN NOT TO COMPRESS');
ok('N3c', /MEDIA REFS/.test(text), 'active pack 保留 MEDIA REFS 规则');
ok('N3d', /ACP TAGS/.test(text), 'active pack 保留 ACP TAGS');
ok('N3e', /past compress tool calls/.test(text), 'active pack 保留 summariesInContext 主体');
ok('N4a', /Topic shift counts as supersession/.test(active.prompts.tier2DistillRules), 'tier2 蒸馏规则含 topic-shift 失效');
ok('N4b', /not open work/.test(active.prompts.tier3CondenseRules), 'tier3 凝缩规则含 topic-shift 失效');
ok('N4c', /Topic shift counts as supersession/.test(`${text}  ${active.prompts.tier2DistillRules}`), 'tier2 补丁真的进了蒸馏 system prompt');

console.log('');
if (mutate) {
  const killed = fails.length > 0;
  console.log(killed ? `MUTANT KILLED (${fails.length} assertion(s) went red)` : 'MUTANT SURVIVED — 判据无效');
  process.exit(killed ? 0 : 1);
}
console.log(fails.length === 0 ? `GREEN ${pass} / FAIL 0` : `GREEN ${pass} / FAIL ${fails.length}`);
for (const f of fails) console.log('   -', f);
process.exit(fails.length === 0 ? 0 : 1);
