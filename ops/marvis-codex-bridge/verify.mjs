// End-to-end self-check for the Marvis bridge.
//
// Everything here was a real failure at some point, so each step is an assertion rather than
// a smoke test:
//   1. the merged catalog keeps every native model AND adds all 7 Marvis ones
//   2. the two catalog knobs that silently disable tools are set correctly
//   3. the bridge answers /health and lists the models
//   4. one streaming text turn returns what it was asked to return
//   5. one tool round-trip actually calls a tool (the failure mode this guards: the model
//      inventing DSML pseudo-calls because Codex withheld the tool definitions)
//
// Run:  node verify.mjs [--codex-home <dir>] [--port 8865] [--skip-catalog]
import { existsSync, readFileSync } from "node:fs";
import { deflateSync } from "node:zlib";
import { dirname, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { homedir } from "node:os";
import { spawnSync } from "node:child_process";

const HERE = dirname(fileURLToPath(import.meta.url));
const argOf = (flag, dflt) => {
  const i = process.argv.indexOf(flag);
  return i > 0 && process.argv[i + 1] ? process.argv[i + 1] : dflt;
};
const CODEX_HOME = resolve(argOf("--codex-home", process.env.CODEX_HOME || join(homedir(), ".codex")));
const PORT = Number(argOf("--port", process.env.MARVIS_BRIDGE_PORT || 8865));
const SKIP_CATALOG = process.argv.includes("--skip-catalog");

let failures = 0;
const ok = (label, cond, detail = "") => {
  if (cond) console.log(`  PASS  ${label}`);
  else { failures += 1; console.log(`  FAIL  ${label}${detail ? `\n        ${detail}` : ""}`); }
};

// 1+2. catalog ---------------------------------------------------------------------------
if (!SKIP_CATALOG) {
  const path = join(CODEX_HOME, "model-catalog.json");
  console.log(`catalog: ${path}`);
  ok("catalog exists", existsSync(path));
  if (existsSync(path)) {
    const cat = JSON.parse(readFileSync(path, "utf8"));
    const slugs = new Set(cat.models.map((m) => m.slug));
    for (const native of ["gpt-6.1-sol", "gpt-5.5"]) ok(`native model kept: ${native}`, slugs.has(native));
    const marvis = ["main-auto", "deepseek-v4-pro-external", "hy3", "hy3-preview-agent",
                    "HY-Vision-2.0-instruct", "hunyuan-turbos-vision", "venus-vision-llm"];
    for (const id of marvis) ok(`marvis model present: ${id}`, slugs.has(id));

    for (const id of marvis) {
      const m = cat.models.find((x) => x.slug === id);
      if (!m) continue;
      ok(`${id}: tool_mode=direct`, m.tool_mode === "direct", `got ${JSON.stringify(m.tool_mode)} — Codex withholds every tool otherwise`);
      ok(`${id}: use_responses_lite=false`, m.use_responses_lite === false, `got ${JSON.stringify(m.use_responses_lite)} — same failure`);
      ok(`${id}: has base_instructions`, typeof m.base_instructions === "string" && m.base_instructions.length > 0);
      ok(`${id}: context_window>0`, Number(m.context_window) > 0);
    }
  }
}

// 3. health ------------------------------------------------------------------------------
async function health(timeoutMs = 2000) {
  try {
    const r = await fetch(`http://127.0.0.1:${PORT}/health`, { signal: AbortSignal.timeout(timeoutMs) });
    return r.ok ? await r.json() : null;
  } catch { return null; }
}
console.log(`bridge: http://127.0.0.1:${PORT}`);
let h = await health();
if (!h) {
  console.log("  (starting it)");
  spawnSync(process.execPath, [join(HERE, "ensure-bridge.mjs"), "--port", String(PORT)], { stdio: "ignore" });
  h = await health(5000);
}
ok("bridge is up", !!h);
ok("bridge reports >=7 models", !!h && h.models >= 7, h ? `got ${h.models}` : "");

// 4. one streaming text turn --------------------------------------------------------------
async function responses(body) {
  const r = await fetch(`http://127.0.0.1:${PORT}/v1/responses`, {
    method: "POST",
    headers: { "content-type": "application/json" },
    body: JSON.stringify(body),
    signal: AbortSignal.timeout(180000),
  });
  const text = await r.text();
  const events = text.split("\n\n").filter(Boolean).map((block) => {
    const line = block.split("\n").find((l) => l.startsWith("data: "));
    try { return line ? JSON.parse(line.slice(6)) : null; } catch { return null; }
  }).filter(Boolean);
  return { status: r.status, events };
}

const marker = `MARKER-${Math.random().toString(36).slice(2, 8).toUpperCase()}`;
const t1 = await responses({
  model: "deepseek-v4-pro-external",
  stream: true,
  store: false,
  input: [{ type: "message", role: "user", content: [{ type: "input_text", text: `Reply with exactly: ${marker}` }] }],
});
const joined = t1.events.filter((e) => e.type === "response.output_text.delta").map((e) => e.delta).join("");
ok("text turn: HTTP 200", t1.status === 200, `got ${t1.status}`);
ok("text turn: streamed the marker", joined.includes(marker), `got ${JSON.stringify(joined.slice(0, 120))}`);
ok("text turn: response.completed", t1.events.some((e) => e.type === "response.completed"));
const completed = t1.events.find((e) => e.type === "response.completed");
ok("text turn: carries usage", !!completed?.response?.usage, JSON.stringify(completed?.response?.usage ?? null));

// 5. one tool round-trip -----------------------------------------------------------------
// The tool exists only to be called; the model must answer with a function_call, not prose
// that imitates one.
const t2 = await responses({
  model: "deepseek-v4-pro-external",
  stream: true,
  store: false,
  input: [{ type: "message", role: "user", content: [{ type: "input_text", text: "Use the lookup_word tool to look up the word marvis, then report what it returned." }] }],
  tools: [{
    type: "function",
    name: "lookup_word",
    description: "Look up a word in the local dictionary. Always use this tool when asked about a word.",
    strict: false,
    parameters: {
      type: "object",
      properties: { word: { type: "string", description: "the word to look up" } },
      required: ["word"],
    },
  }],
  tool_choice: "auto",
});
const callDone = t2.events.find((e) => e.type === "response.output_item.done" && e.item?.type === "function_call");
ok("tool turn: HTTP 200", t2.status === 200, `got ${t2.status}`);
ok("tool turn: model emitted a function_call", !!callDone,
  t2.events.filter((e) => e.type === "response.output_text.delta").map((e) => e.delta).join("").slice(0, 200) || "no text either");
if (callDone) {
  ok("tool turn: called lookup_word", callDone.item.name === "lookup_word", `got ${callDone.item.name}`);
  ok("tool turn: arguments are JSON with a word", (() => {
    try { return typeof JSON.parse(callDone.item.arguments).word === "string"; } catch { return false; }
  })(), callDone.item.arguments);
}

// 6. vision -------------------------------------------------------------------------------
// Two independent things must hold, and both were broken at once before this check existed:
//   (a) the catalog must advertise `image` for the slots that really read images, and omit it
//       for the ones that do not — Codex uses this to decide whether to attach an image at all;
//   (b) the GATEWAY must forward the image instead of flattening it to the text "[image]".
// (b) is the subtle one: with the wrong vision flag the model still answers, in prose, about
// a picture it cannot see. So the test is a picture whose contents cannot be guessed — random
// digits — and the assertion is that those exact digits come back through the bridge.
{
  const catPath = join(CODEX_HOME, "model-catalog.json");
  if (existsSync(catPath)) {
    const cat = JSON.parse(readFileSync(catPath, "utf8"));
    const mod = (slug) => cat.models.find((m) => m.slug === slug);
    const reads = ["main-auto", "deepseek-v4-pro-external", "HY-Vision-2.0-instruct", "hunyuan-turbos-vision"];
    const blind = ["hy3", "hy3-preview-agent", "venus-vision-llm"];
    for (const id of reads) {
      const m = mod(id);
      ok(`catalog: ${id} advertises image`, !!m && (m.input_modalities || []).includes("image"),
        `got ${JSON.stringify(m?.input_modalities)} — Codex will not attach images to a text-only model`);
    }
    for (const id of blind) {
      const m = mod(id);
      ok(`catalog: ${id} does NOT advertise image`, !!m && !(m.input_modalities || []).includes("image"),
        `got ${JSON.stringify(m?.input_modalities)} — this upstream answered a hallucinated number`);
    }
  }

  // Minimal PNG writer: 5x7 bitmap font, black on white. No dependencies, no font file.
  const FONT = {
    0: ["01110", "10001", "10011", "10101", "11001", "10001", "01110"],
    1: ["00100", "01100", "00100", "00100", "00100", "00100", "01110"],
    2: ["01110", "10001", "00001", "00010", "00100", "01000", "11111"],
    3: ["11111", "00010", "00100", "00010", "00001", "10001", "01110"],
    4: ["00010", "00110", "01010", "10010", "11111", "00010", "00010"],
    5: ["11111", "10000", "11110", "00001", "00001", "10001", "01110"],
    6: ["00110", "01000", "10000", "11110", "10001", "10001", "01110"],
    7: ["11111", "00001", "00010", "00100", "01000", "01000", "01000"],
    8: ["01110", "10001", "10001", "01110", "10001", "10001", "01110"],
    9: ["01110", "10001", "10001", "01111", "00001", "00010", "01100"],
  };
  const crcTable = (() => {
    const t = [];
    for (let n = 0; n < 256; n++) { let c = n; for (let k = 0; k < 8; k++) c = c & 1 ? 0xedb88320 ^ (c >>> 1) : c >>> 1; t[n] = c >>> 0; }
    return t;
  })();
  const pngChunk = (type, data) => {
    const len = Buffer.alloc(4); len.writeUInt32BE(data.length);
    const td = Buffer.concat([Buffer.from(type, "ascii"), data]);
    let crc = 0xffffffff;
    for (const b of td) crc = crcTable[(crc ^ b) & 0xff] ^ (crc >>> 8);
    const cb = Buffer.alloc(4); cb.writeUInt32BE((crc ^ 0xffffffff) >>> 0);
    return Buffer.concat([len, td, cb]);
  };
  const digitsPng = (s, scale) => {
    const CW = 5, GAP = 2;
    const W = (s.length * (CW + GAP) - GAP) * scale, H = 7 * scale;
    const raw = Buffer.alloc((W * 3 + 1) * H);
    let o = 0;
    for (let y = 0; y < H; y++) {
      raw[o++] = 0;
      for (let x = 0; x < W; x++) {
        const gx = Math.floor(x / scale), gy = Math.floor(y / scale);
        const idx = Math.floor(gx / (CW + GAP)), col = gx % (CW + GAP);
        const glyph = idx < s.length && col < CW ? FONT[s[idx]] : null;
        const on = !!(glyph && glyph[gy] && glyph[gy][col] === "1");
        raw[o++] = on ? 0 : 255; raw[o++] = on ? 0 : 255; raw[o++] = on ? 0 : 255;
      }
    }
    const ihdr = Buffer.alloc(13);
    ihdr.writeUInt32BE(W, 0); ihdr.writeUInt32BE(H, 4); ihdr[8] = 8; ihdr[9] = 2;
    return Buffer.concat([
      Buffer.from([0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a]),
      pngChunk("IHDR", ihdr), pngChunk("IDAT", deflateSync(raw)), pngChunk("IEND", Buffer.alloc(0)),
    ]);
  };

  const secret = String(Math.floor(1000 + Math.random() * 9000));
  const dataUrl = `data:image/png;base64,${digitsPng(secret, 16).toString("base64")}`;
  const askAboutImage = (model) => responses({
    model,
    stream: true,
    store: false,
    input: [{
      type: "message", role: "user",
      content: [
        { type: "input_text", text: "What 4-digit number is printed in this image? Reply with the digits only." },
        { type: "input_image", image_url: dataUrl },
      ],
    }],
  });

  const v = await askAboutImage("deepseek-v4-pro-external");
  const seen = v.events
    .filter((e) => e.type === "response.output_text.delta" || e.type === "response.reasoning_summary_text.delta")
    .map((e) => e.delta).join("");
  ok("vision: HTTP 200", v.status === 200, `got ${v.status}`);
  ok(`vision: bridge forwarded the image (read back ${secret})`, seen.includes(secret),
    `model never mentioned ${secret}; if it says it only sees "[image]" the gateway flattened the picture — check that resolveModel() returns the MEASURED overlay entry, not the vendored one`);

  // Negative control: a slot whose upstream does not read images must not be advertised, and
  // asking it anyway must NOT produce the digits by luck.
  const blindRes = await askAboutImage("hy3");
  const blindText = blindRes.events
    .filter((e) => e.type === "response.output_text.delta" || e.type === "response.reasoning_summary_text.delta")
    .map((e) => e.delta).join("");
  ok("vision: negative control (hy3) does not read the image", !blindText.includes(secret),
    `hy3 returned ${secret} anyway — if this fires, re-measure every slot before trusting the flags`);
}

console.log(failures ? `\n${failures} check(s) FAILED` : "\nall checks passed");
process.exit(failures ? 1 : 0);
