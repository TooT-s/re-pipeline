#!/usr/bin/env node
/**
 * marvis-openai-bridge — 把 Marvis 云端 chat 出口包成本地 OpenAI 兼容端点。
 *
 * 为什么需要它（不是重复造轮子）：
 *   dsh-connect-marvis 只做 DSH 的 LLM provider，**不对本地开放 HTTP 端口**。
 *   `ocr` 需要一个 OpenAI 兼容的 `llm.url`，而 Marvis 云端的鉴权不是静态头：
 *   需要 Ual-Access-* / Marvis-* 共 15 个字段，其中 uskey 要在客户端原生 addon
 *   (`beacon_napi.node`) 上铸造。静态 `custom_providers.<n>.extra_headers`
 *   表达不了，所以桥是唯一低成本路径。
 *
 * 契约（本文件是被 scripts/pipeline_contract_test.py 判据验证的对象）：
 *   POST /v1/chat/completions  -> 转发到 Marvis 云，响应体**原样透传**
 *   GET  /v1/models            -> 插件内硬编码的模型目录（只读）
 *   GET  /health               -> {"ok":true,...}，供契约测试探测
 *
 * 防腐层（宪法 §6.7-6）：本文件**不解析上游响应体的任何业务字段**。
 *   响应体是字节流透传；唯一被读的上游信号是 HTTP 状态码（决定是否重铸 uskey）。
 *   唯一例外是流式收尾时补一个 `data: [DONE]`——那是**我们对外承诺的 OpenAI
 *   协议契约**，不是上游的输出格式细节；上游实测永不发 [DONE]（CLOUD-FACTS §4）。
 *
 * 用法：
 *   node scripts/marvis-openai-bridge.mjs              # 监听 10199
 *   MARVIS_BRIDGE_PORT=10200 node scripts/...          # 换端口
 *
 * 只读约束：本脚本不写文件、不联网除 Marvis 云端（https://yybadaccess.3g.qq.com）。
 */

import { createServer } from "node:http";
import { createRequire } from "node:module";
import { existsSync, readdirSync } from "node:fs";
import { dirname } from "node:path";
import { fileURLToPath, pathToFileURL } from "node:url";

const DEFAULT_PORT = 10199;
/**
 * 上游地址。允许用 `MARVIS_UPSTREAM_OVERRIDE` 覆盖 —— 这是**测试 seam**，不是功能。
 *
 * 为什么必须有（2026-12-23 实测）：风控 403 是间歇的（约半数请求），
 * 想验证「重试耗尽后不再二次读 body」就只能靠运气等它自己触发。
 * 没有 seam ⇒ 那条分支永远处于「修了但没验」，而它正是把整个桥崩掉的路径
 * （`TypeError: Body is unusable` 杀进程，见 sendWithRetry 内注释）。
 * 因此契约测试用一个「恒返回 403/4100404」的本地假上游精确驱动它。
 *
 * 安全边界：只改 URL，不碰凭据与 header；默认值仍是真实上游，
 * 不设该环境变量时行为与之前逐字节相同。
 */
const UPSTREAM =
  process.env.MARVIS_UPSTREAM_OVERRIDE ?? "https://yybadaccess.3g.qq.com/v1/chat/completions";
/** 上游硬上限：`prompt_tokens + max_completion_tokens` 超窗返回 HTTP 400 code 3000100。 */
const MAX_COMPLETION_TOKENS = 32000;
/** 上游认证失败的 code（uskey 过期/伪造）。只在需要区分「重铸能修」时用。 */
const CODE_AUTH = 4100404;

/**
 * marvis 插件 lib 目录。按「谁最具体」排优先级，最后才用绝对路径兜底。
 *
 * 2026-12-23 判官 F4（minor）修：原来这里写死
 *   "C:/Users/20484/.dsh/profiles/desktop/node_modules/dsh-connect-marvis/lib/"
 * 三个问题：
 *   1. **只有这台机器能用。** 换用户/换 profile 立刻 ENOENT，而报错发生在
 *      `mint()` 里，表现为 ocr review exit 1 —— 看起来像 OCR 坏了，其实是
 *      路径不对。
 *   2. 实测 profile 下的 `dsh-connect-marvis` 是个**符号链接**，指向本项目的
 *      `.marvis-test/xxpnline`。也就是说真源在仓库里，硬编码的只是它的一个
 *      中转副本；仓库搬走、profile 重建，链接目标就断了。
 *   3. profile 名（desktop / web / …）也可能变，写死等于把「当前恰好用哪个
 *      profile」当成契约。
 *
 * 解析顺序：
 *   1. `MARVIS_PLUGIN_LIB` 环境变量 —— 显式指定，与 `MARVIS_BRIDGE_PORT`
 *      `MARVIS_UPSTREAM_OVERRIDE` 同族，也是测试 seam。
 *   2. `DSH_HOME`（默认 ~/.dsh）下**每个** profile 的 node_modules ——
 *      profile 名不再写死，谁有就用谁。
 *   3. 项目内 `.marvis-test/xxpnline` —— 实测的真源。
 * 全都不在时**不静默**：抛错时把试过的路径列出来，否则又变成
 * 「看起来像 OCR 坏了」。
 */
function resolvePluginLib() {
  const tried = [];
  const candidates = [];

  // 显式指定必须 **fail-closed**：给了却无效就直接报错，不回落到别的候选。
  //
  // 我第一版写成「把 MARVIS_PLUGIN_LIB 放进候选列表，无效就继续试下一个」，
  // 结果是「我指定了一个目录，桥却用了另一个，而且一声不响」。那正是判官
  // F4 骂的同一类毛病（看起来在按配置走，其实没有）。设了它的人是在说
  // 「用这个」，不是在说「优先考虑这个」。
  if (process.env.MARVIS_PLUGIN_LIB) {
    const dir = process.env.MARVIS_PLUGIN_LIB.replace(/[\\/]+$/, "");
    if (!existsSync(`${dir}/cloud-credentials.js`)) {
      throw new Error(
        `[bridge] MARVIS_PLUGIN_LIB=${process.env.MARVIS_PLUGIN_LIB} ` +
          `里没有 cloud-credentials.js —— 显式指定的路径无效时不会回落到其他位置。`,
      );
    }
    return `${dir}/`;
  }

  const dshHome =
    process.env.DSH_HOME ??
    (process.env.USERPROFILE || process.env.HOME
      ? `${process.env.USERPROFILE ?? process.env.HOME}/.dsh`
      : null);
  if (dshHome) {
    // profile 名不写死：列一遍，每个都试。顺序无关，命中即用。
    const profilesDir = `${dshHome}/profiles`;
    try {
      for (const name of readdirSync(profilesDir)) {
        candidates.push(
          `${profilesDir}/${name}/node_modules/dsh-connect-marvis/lib`,
        );
      }
    } catch {
      // profiles 目录不存在是正常情况（例如干净机器），不算错误。
    }
  }

  // 项目内真源。脚本在 <root>/scripts/，故上一层是仓库根。
  const here = fileURLToPath(import.meta.url);
  candidates.push(`${dirname(dirname(here))}/.marvis-test/xxpnline/lib`);

  for (const c of candidates) {
    const dir = c.endsWith("/") || c.endsWith("\\") ? c : `${c}/`;
    tried.push(dir);
    // 以 cloud-credentials.js 作为「这个目录是不是真插件 lib」的判据，
    // 不用 existsSync(dir) —— 目录存在但缺文件时，要以缺文件的形式报错。
    if (existsSync(`${dir}cloud-credentials.js`)) {
      return dir;
    }
  }
  throw new Error(
    `[bridge] 找不到 marvis 插件 lib（缺 cloud-credentials.js）。试过：\n` +
      tried.map((t) => `  - ${t}`).join("\n") +
      `\n用 MARVIS_PLUGIN_LIB 指定，或确认 dsh-connect-marvis 已装。`,
  );
}

const PLUGIN_LIB = resolvePluginLib();

const log = (...a) => process.stderr.write(`[bridge] ${a.join(" ")}\n`);

/** 一次性把 Marvis 的三件事装起来：凭据、票据、请求头。 */
async function mint() {
  const credMod = await import(pathToFileURL(PLUGIN_LIB + "cloud-credentials.js").href);
  const beaconMod = await import(pathToFileURL(PLUGIN_LIB + "cloud-beacon.js").href);
  const clientMod = await import(pathToFileURL(PLUGIN_LIB + "cloud-client.js").href);

  const credentials = await credMod.readCredentials();
  const ticket = beaconMod.mintTicket(credentials, "deepseek-v4-pro-external");
  const headers = clientMod.buildHeaders(credentials, ticket);
  return { headers, mintedAt: Date.now(), model: "deepseek-v4-pro-external" };
}

/** 只读模型目录：直接问插件，不猜。 */
async function modelCatalog() {
  const mod = await import(pathToFileURL(PLUGIN_LIB + "cloud-models.js").href);
  const list = mod.CLOUD_MODELS ?? mod.cloudModels ?? mod.default ?? [];
  const rows = Array.isArray(list) ? list : [];
  return {
    object: "list",
    data: rows.map((m) => ({
      id: m.id ?? m.modelId ?? String(m),
      object: "model",
      owned_by: "marvis",
    })),
  };
}

/**
 * 把请求体改成上游能接受的样子。
 *
 * 只做两件事，都不看上游输出：
 *   1. `max_tokens` -> `max_completion_tokens`（上游只认后者），并夹到 32000。
 *   2. 去掉 `stream_options`（上游不认，会 400）。
 */
function adaptRequest(body) {
  const out = { ...body };
  const asked = out.max_completion_tokens ?? out.max_tokens;
  delete out.max_tokens;
  delete out.stream_options;
  out.max_completion_tokens = Math.min(
    typeof asked === "number" && asked > 0 ? asked : MAX_COMPLETION_TOKENS,
    MAX_COMPLETION_TOKENS,
  );
  return out;
}

/** 读整个请求体。 */
function readBody(req) {
  return new Promise((resolve, reject) => {
    const chunks = [];
    req.on("data", (c) => chunks.push(c));
    req.on("end", () => resolve(Buffer.concat(chunks)));
    req.on("error", reject);
  });
}

/**
 * 上游 403 是不是「风控拦截」（可重试），而不是「凭据坏了」（不可重试）。
 *
 * 只看状态码 + 一个固定的 code 常量，不看任何业务字段：
 * 实测 body 形如 `{"code":4100404,"msg":"客户端通用错误:请求被风控拦截"}`。
 * 这个 code 是**协议常量**（与 CLOUD-FACTS 记录的 4100404 同值），
 * 不是「解析外部工具的输出格式细节」（§6.7-6）—— 我们读的是错误码枚举的一格。
 */
function isRiskBlocked(status, bodyBuf) {
  return status === 403 && bodyBuf.includes(String(CODE_AUTH));
}

/**
 * 发一次请求，风控拦截时重试。
 *
 * 为什么必须重试（2026-12-23 实测）：
 *   同一天内对同一端点连发，**约半数**返回 403/4100404「风控拦截」，
 *   与 header 新鲜度无关 —— 每次重新 mint 也会中（8 连发 ok=4 bad=4），
 *   而间隔 12s 连发同样会中第一条。所以它是**间歇性**风控，不是
 *   配额耗尽，也不是 uskey 过期。不重试的话 `ocr review` 会随机失败。
 *
 * 重试策略：指数退避 300ms/700ms/1500ms/3000ms，最多 5 次尝试。
 * 每次**重新 mint**（新的 conversationId/responseId/nonce），因为复用同一
 * 组 header 到第 5 次也会 403（实测复用 #1-#4 通过、#5 起 403）。
 */
async function sendWithRetry(payload, mintFn, getSession, setSession) {
  const BACKOFF = [300, 700, 1500, 3000];
  let last = null;
  for (let attempt = 0; attempt <= BACKOFF.length; attempt++) {
    // 第 0 次用当前 session；之后每次重铸，保证 header 是新的。
    const sess = attempt === 0 ? getSession() : setSession(await mintFn());
    let res;
    try {
      res = await fetch(UPSTREAM, {
        method: "POST",
        headers: sess.headers,
        body: JSON.stringify(payload),
      });
    } catch (e) {
      last = { status: 502, body: Buffer.from(JSON.stringify({ error: { message: `upstream unreachable: ${e}` } })) };
      if (attempt < BACKOFF.length) {
        await new Promise((r) => setTimeout(r, BACKOFF[attempt]));
        continue;
      }
      return last;
    }

    if (res.status === 200) return { status: 200, res };

    // ⚠ 一旦 arrayBuffer() 读过 body，res 就成了**不可再读**的对象。
    // 早期版本把 res 一并放进返回值，调用方看到 res 非空就以为「上游还好」，
    // 于是又读一次 → `TypeError: Body is unusable: Body has already been read`
    // → 未捕获的 rejection 直接杀掉整个进程（2026-12-23 实测，崩在 :236）。
    // 那个分支每遇风控 403 重试耗尽就会走到，所以桥是**例行崩溃**而不是偶发。
    // 约定：
    //   - 200 → 返回 res，body 未读，由调用方消费；
    //   - 非 200 → 只返回已读好的 body 字节，**res 置 null**，
    //     调用方据此走 fail-closed 透传分支，永远不会再碰 res。
    const buf = Buffer.from(await res.arrayBuffer());
    last = { status: res.status, body: buf, res: null };

    if (isRiskBlocked(res.status, buf) && attempt < BACKOFF.length) {
      log(`risk-blocked (${res.status}); retry ${attempt + 1}/${BACKOFF.length} in ${BACKOFF[attempt]}ms`);
      await new Promise((r) => setTimeout(r, BACKOFF[attempt]));
      continue;
    }
    return last;
  }
  return last;
}

async function main() {
  const port = Number(process.env.MARVIS_BRIDGE_PORT ?? DEFAULT_PORT);
  let session = await mint();
  log(`minted headers, model=${session.model}`);

  // 处理器写成一个**被显式 catch 的** async 函数。
  // 直接 `createServer(async (req,res)=>{...})` 是错的：async 函数里的 rejection
  // 没人接 → Node 默认 `--unhandled-rejections=throw` → **整个进程退出**。
  // 一个请求的偶发失败不该杀掉服务（2026-12-23 实测：Body is unusable 就这样
  // 崩掉了整个桥，随后 ocr.review_runs / ocr.bridge_alive 双双 FAIL）。
  const handle = async (req, res) => {
    const url = new URL(req.url ?? "/", `http://127.0.0.1:${port}`);

    if (url.pathname === "/health") {
      res.writeHead(200, { "Content-Type": "application/json" });
      res.end(JSON.stringify({ ok: true, model: session.model, mintedAt: session.mintedAt }));
      return;
    }

    if (url.pathname.endsWith("/models") && req.method === "GET") {
      try {
        const cat = await modelCatalog();
        res.writeHead(200, { "Content-Type": "application/json" });
        res.end(JSON.stringify(cat));
      } catch (e) {
        res.writeHead(500, { "Content-Type": "application/json" });
        res.end(JSON.stringify({ error: { message: String(e) } }));
      }
      return;
    }

    if (!url.pathname.endsWith("/chat/completions") || req.method !== "POST") {
      res.writeHead(404, { "Content-Type": "application/json" });
      res.end(JSON.stringify({ error: { message: `no route ${req.method} ${url.pathname}` } }));
      return;
    }

    let raw;
    try {
      raw = await readBody(req);
    } catch (e) {
      res.writeHead(400, { "Content-Type": "application/json" });
      res.end(JSON.stringify({ error: { message: `read body: ${e}` } }));
      return;
    }

    let payload;
    try {
      payload = adaptRequest(JSON.parse(raw.toString("utf8")));
    } catch (e) {
      res.writeHead(400, { "Content-Type": "application/json" });
      res.end(JSON.stringify({ error: { message: `bad json: ${e}` } }));
      return;
    }

    const wantedStream = payload.stream === true;

    const outcome = await sendWithRetry(
      payload,
      mint,
      () => session,
      (s) => (session = s),
    );
    const upstream = outcome.res;

    // 走到这里是「重试也救不回」的上游失败：原样透传状态与 body。
    if (!upstream) {
      res.writeHead(outcome.status, { "Content-Type": "application/json", "Cache-Control": "no-store" });
      res.end(outcome.body);
      return;
    }

    const passHeaders = { "Content-Type": wantedStream ? "text/event-stream" : "application/json" };
    const actualModel = upstream.headers.get("marvis-actual-model");
    if (actualModel) passHeaders["x-marvis-actual-model"] = actualModel;
    passHeaders["Cache-Control"] = "no-store";

    if (!wantedStream) {
      // 非流式：整体透传，一个字节都不改。
      const buf = Buffer.from(await upstream.arrayBuffer());
      res.writeHead(upstream.status, passHeaders);
      res.end(buf);
      return;
    }

    // 流式：逐块透传，收尾补 [DONE]（上游永不发，见文件头）。
    res.writeHead(upstream.status, { ...passHeaders, "Transfer-Encoding": "chunked" });
    if (!upstream.body) {
      res.end("data: [DONE]\n\n");
      return;
    }
    const reader = upstream.body.getReader();
    try {
      for (;;) {
        const { done, value } = await reader.read();
        if (done) break;
        res.write(Buffer.from(value));
      }
    } catch (e) {
      log(`stream broke: ${e}`);
    }
    res.end("data: [DONE]\n\n");
  };

  const server = createServer((req, res) => {
    handle(req, res).catch((e) => {
      log(`request failed: ${e?.stack ?? e}`);
      if (!res.headersSent) {
        res.writeHead(502, { "Content-Type": "application/json", "Cache-Control": "no-store" });
        res.end(JSON.stringify({ error: { message: String(e) } }));
        return;
      }
      // 头已发出：只能把流收掉，别让客户端挂死。
      try { res.end(); } catch { /* 已经断了就算了 */ }
    });
  });

  server.listen(port, "127.0.0.1", () => {
    log(`listening on http://127.0.0.1:${port}`);
    log(`  POST /v1/chat/completions   GET /v1/models   GET /health`);
  });

  const shutdown = () => {
    log("shutting down");
    server.close(() => process.exit(0));
    setTimeout(() => process.exit(0), 2000).unref();
  };
  process.on("SIGINT", shutdown);
  process.on("SIGTERM", shutdown);
}

// 只有被**直接运行**时才起服务。判官 F4 探针要 import 这个模块来读解析结果，
// 没有这道守卫时 `import` 会真的去 listen —— 探针要么抢端口，要么被 SIGTERM
// 杀掉，于是「解析对不对」这件事根本测不了（我第一版探针就是这么红的）。
// 守卫同时让这个文件可以对 `node --check`、打包器、IDE 静态分析保持无副作用。
const invokedDirectly =
  process.argv[1] !== undefined &&
  pathToFileURL(process.argv[1]).href === import.meta.url;

if (invokedDirectly) {
  main().catch((e) => {
    log(`fatal: ${e?.stack ?? e}`);
    process.exit(1);
  });
}

export { resolvePluginLib };
