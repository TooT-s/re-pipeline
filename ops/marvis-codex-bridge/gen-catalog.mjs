// Regenerate model-catalog.json: Codex's OWN shipped models + the Marvis ones.
//
// Why merge instead of replace: `model_catalog_json` REPLACES the built-in catalog for the
// whole Codex home, so a Marvis-only file silently deletes every OpenAI model from the
// picker. Merging keeps `codex --model gpt-6.1-sol` working while adding the Marvis entries.
//
// Run:  node gen-catalog.mjs [--from <codex debug models dump>] [--out model-catalog.json]
//       (default input is ./original-catalog.json, a `codex debug models` dump)
import { readFileSync, writeFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import { CLOUD_MODELS } from "./marvis.mjs";

const HERE = dirname(fileURLToPath(import.meta.url));
const argOf = (flag, dflt) => {
  const i = process.argv.indexOf(flag);
  return i > 0 && process.argv[i + 1] ? process.argv[i + 1] : dflt;
};
const IN = argOf("--from", join(HERE, "original-catalog.json"));
const OUT = argOf("--out", join(HERE, "model-catalog.json"));

const shipped = JSON.parse(readFileSync(IN, "utf8"));
if (!Array.isArray(shipped.models) || !shipped.models.length) {
  throw new Error(`${IN}: no models[] — dump it with: codex debug models > original-catalog.json`);
}

// Clone a Codex-native entry for the fields we do not set ourselves. gpt-6.1-sol is the
// richest template (reasoning summaries, verbosity, unified exec), so its shape carries over.
const tmpl = shipped.models.find((m) => m.slug === "gpt-6.1-sol") || shipped.models[0];

const marvis = CLOUD_MODELS.map((m, i) => {
  const e = structuredClone(tmpl);
  e.slug = m.id;
  e.display_name = m.name;
  e.description = m.description;
  e.priority = 100 + i; // after every native model, so `codex` without -m still defaults native
  e.context_window = m.contextWindow;
  e.max_context_window = m.contextWindow;
  e.input_modalities = m.vision ? ["text", "image"] : ["text"];
  e.supports_search_tool = false;

  // tool_mode "code_mode_only" hands the model a single JavaScript `exec` tool. Marvis
  // models answer that with DSML pseudo-calls rendered as plain text, so the catalog must
  // advertise plain function-call tools.
  e.tool_mode = "direct";
  // use_responses_lite withholds the tool definitions entirely (measured: tools:0 in the
  // outgoing request, and the model then invents tool syntax). Must stay false.
  e.use_responses_lite = false;

  // Codex's parser rejects a wrong TYPE, and `null` is not a valid string/map: drop the
  // capability keys instead of nulling them.
  for (const k of ["web_search_tool_type", "service_tiers", "additional_speed_tiers",
                   "availability_nux", "upgrade", "comp_hash"]) delete e[k];

  // base_instructions (or model_messages.instructions_template) is REQUIRED. Keep Codex's
  // own agent prompt so the Marvis-hosted model still behaves like a Codex agent; only the
  // persona line is rewritten.
  e.base_instructions = String(tmpl.base_instructions || "").replace(
    /^You are Codex, an agent based on [^\n]*\./,
    "You are Codex, an agent running on a Marvis-hosted model.",
  );

  // hy3 emits no reasoning output at all, so do not advertise a ladder it cannot honour.
  if (m.id === "hy3") {
    e.supported_reasoning_levels = [
      { effort: "low", description: "Hy3 emits no reasoning output" },
      { effort: "medium", description: "Accepted, ignored upstream" },
    ];
    e.default_reasoning_level = "low";
  }
  return e;
});

const have = new Set(shipped.models.map((m) => m.slug));
const models = [...shipped.models, ...marvis.filter((m) => !have.has(m.slug))];
writeFileSync(OUT, JSON.stringify({ ...shipped, models }, null, 1));
console.log(`wrote ${OUT}: ${models.length} models (${shipped.models.length} native + ${models.length - shipped.models.length} marvis)`);
console.log(models.map((m) => `${m.slug}@${m.context_window}`).join(", "));
