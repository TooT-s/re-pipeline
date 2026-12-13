// The one place that knows how to turn a config.toml into "Codex talking to the Marvis bridge".
//
// Shared by install-desktop.mjs (write it directly) and register-cc-switch.mjs (store it as a
// cc-switch provider). Keeping it in one module matters: cc-switch REPLACES config.toml with a
// provider's stored config on every switch, so a provider that was registered from a slightly
// different transform would silently drop keys the direct install preserved.
export const MARVIS_MODEL_DEFAULT = "deepseek-v4-pro-external";

// Keys this transform owns. Only unqualified (pre-table) occurrences are removed: a `model =`
// inside [mcp_servers.x.env] belongs to that server and must survive.
const OWNED_HEAD_KEYS = new Set(["model", "model_provider", "model_catalog_json", "model_reasoning_effort"]);

// Context-window keys are STRIPPED, not rewritten, and that is deliberate.
//
// `model_context_window` is a single global number, while the catalog already carries the real
// window per model (`context_window`, `max_context_window`, `effective_context_window_percent`).
// A global override therefore beats the catalog and misreports every other slot: measured
// 2026-12-07, `model_context_window = 500000` in config.toml made Codex report 475000
// (= 500000 x the catalog's 95%) for a 1M model, and would have reported the same 475000 after
// switching to hy3, whose real window is 192000.
//
// Left in place, these keys survive every `install-desktop.mjs` run and every cc-switch switch,
// because they are not owned here and are treated as the user's own settings. Removing them lets
// each model fall back to its catalog entry: measured afterwards, deepseek-v4-pro-external
// reports 950000 and hy3 reports 182400 (= 192000 x 95%).
//
// `model_auto_compact_token_limit` goes too. Every OpenAI-native entry in the shipped catalog
// carries `null` for it, so nothing needs it to be set globally, and leaving 450000 behind would
// cut compaction short of a 1M model's window.
const STRIPPED_HEAD_KEYS = new Set(["model_context_window", "model_auto_compact_token_limit"]);

/**
 * Rewrite a config.toml so the global provider is the local Marvis bridge.
 *
 * @param {string} original  current config.toml text
 * @param {{catalogPath: string, port: string|number, marvisModelIds: Set<string>}} opts
 * @returns {{text: string, defaultModel: string, keptTables: number, droppedTables: string[]}}
 */
export function buildDesktopConfig(original, { catalogPath, port, marvisModelIds }) {
  const eol = original.includes("\r\n") ? "\r\n" : "\n";
  const lines = original.split(/\r?\n/);

  // The head runs until the first table header; everything after is preserved, except a stale
  // [model_providers.marvis] table, which is replaced rather than duplicated (a duplicate TOML
  // table is a parse error and Codex would refuse to start).
  const firstTable = lines.findIndex((l) => /^\s*\[/.test(l));
  const headEnd = firstTable < 0 ? lines.length : firstTable;
  const head = lines.slice(0, headEnd);
  const tail = lines.slice(headEnd);

  const droppedContextKeys = [];
  const keptHead = head.filter((l) => {
    const m = l.match(/^\s*([A-Za-z0-9_]+)\s*=/);
    if (!m) return true;
    if (STRIPPED_HEAD_KEYS.has(m[1])) {
      droppedContextKeys.push(m[1]);
      return false;
    }
    return !OWNED_HEAD_KEYS.has(m[1]);
  });

  const out = [];
  const droppedTables = [];
  let skipping = false;
  for (const l of tail) {
    const hdr = l.match(/^\s*\[([^\]]+)\]/);
    if (hdr) {
      skipping = /^model_providers\.marvis$/.test(hdr[1].trim());
      if (skipping) droppedTables.push(hdr[1].trim());
    }
    if (!skipping) out.push(l);
  }
  const keptTables = out.filter((l) => /^\s*\[/.test(l)).length;

  // Keep the user's current default when it is already a Marvis model; otherwise fall back to
  // the strongest slot that actually reads images (measured 2026-12-07).
  const curModel = (original.match(/^\s*model\s*=\s*"([^"]+)"/m) || [])[1] || "";
  const defaultModel = marvisModelIds.has(curModel) ? curModel : MARVIS_MODEL_DEFAULT;

  // Same rule for effort: `model_reasoning_effort` is an owned key, so this transform always
  // writes it, but it must not quietly downgrade the level the user already chose. Measured
  // 2026-12-07: the live config asked for "max" and a dry run rewrote it to "medium", which
  // would have cost reasoning depth on every later run with nothing in the output saying so.
  const curEffort = (original.match(/^\s*model_reasoning_effort\s*=\s*"([^"]+)"/m) || [])[1] || "";
  const defaultEffort = curEffort || "medium";

  const newHead = [
    'model_provider = "marvis"',
    `model = "${defaultModel}"`,
    `model_reasoning_effort = "${defaultEffort}"`,
    `model_catalog_json = "${String(catalogPath).replace(/\\/g, "/")}"`,
    ...keptHead.filter((l) => l.trim().length > 0),
  ];

  const marvisTable = [
    "",
    "# Local Marvis bridge (ops/marvis-codex-bridge). Serves the 7 Marvis slots AND passes every",
    "# other model through to the upstream in upstream.json, so pointing the global provider here",
    "# does not take the other models away.",
    "[model_providers.marvis]",
    'name = "Marvis (local bridge)"',
    `base_url = "http://127.0.0.1:${port}/v1"`,
    'wire_api = "responses"',
    "requires_openai_auth = false",
    'experimental_bearer_token = "sk-marvis-bridge"',
    "request_max_retries = 1",
    "stream_max_retries = 0",
    "stream_idle_timeout_ms = 240000",
    "",
  ];

  const text = [...newHead, ...marvisTable, ...out].join(eol);
  return { text, defaultModel, keptTables, droppedTables, droppedContextKeys };
}
