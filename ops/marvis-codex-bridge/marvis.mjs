// Marvis cloud transport for the Codex bridge.
//
// The credential / ticket / header dance is not re-derived here: it is the same code path
// the dsh-connect-marvis plugin uses, vendored into ./vendor so the bridge keeps working
// if that plugin is moved, updated, or uninstalled. Vendor files are byte copies of
// dsh-connect-marvis v1.24.32 lib/{errors,cloud-credentials,cloud-beacon,cloud-client,cloud-models}.js
// and depend on nothing but node builtins.
import { existsSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath, pathToFileURL } from "node:url";

const HERE = dirname(fileURLToPath(import.meta.url));
const VENDOR = join(HERE, "vendor");

if (!existsSync(join(VENDOR, "cloud-client.js"))) {
  throw new Error(`marvis bridge: vendored modules missing under ${VENDOR}`);
}

const mod = (f) => import(pathToFileURL(join(VENDOR, f)).href);
const creds = await mod("cloud-credentials.js");
const client = await mod("cloud-client.js");
const models = await mod("cloud-models.js");
const errs = await mod("errors.js");

// The vendored catalogue's vision flags describe an OLDER build (v1.20.2). Measured against
// the live cloud on 2026-12-07, the upstream routing had moved on and two flags were simply
// wrong in both directions. vendor/ stays a byte copy of upstream, so the correction lives
// here as an explicit overlay rather than an edit that the next vendoring would overwrite.
//
// Method: render a PNG containing the four digits "4286" in a 5x7 bitmap font, send it as an
// OpenAI image part, and require those exact digits back. The negative control is the same
// question with no image at all — a model that does not read images answers with a
// hallucinated number (venus said "1286") or states it cannot see one.
//
//   slot                      upstream (live)               reads images?
//   main-auto                 deepseek-v4-1-flash-261017    YES  -> "4286"
//   deepseek-v4-pro-external  deepseek-v4-1-flash-261017    YES  -> "4286" (via reasoning_content)
//   hy3                       hy4-flash                    NO   -> "4333", says it cannot see
//   hy3-preview-agent         deepseek-v4-flash-ga-260731  NO   -> "Unable to determine"
//   HY-Vision-2.0-instruct    HY-Vision-2.0-instruct       YES  -> "4286"
//   hunyuan-turbos-vision     HY-Vision-2.0-instruct       YES  -> "4286"
//   venus-vision-llm          default                      NO   -> "1286" (hallucination)
//
// Two consequences beyond the flag itself: the name "pro-external" is a client label for a
// flash model, and "venus-vision-llm" is not a vision model despite the name.
const MEASURED = {
  "main-auto": { vision: true, routedTo: "deepseek-v4-1-flash-261017" },
  "deepseek-v4-pro-external": { vision: true, routedTo: "deepseek-v4-1-flash-261017" },
  hy3: { vision: false, routedTo: "hy4-flash" },
  "hy3-preview-agent": { vision: false, routedTo: "deepseek-v4-flash-ga-260731" },
  "HY-Vision-2.0-instruct": { vision: true, routedTo: "HY-Vision-2.0-instruct" },
  "hunyuan-turbos-vision": { vision: true, routedTo: "HY-Vision-2.0-instruct" },
  "venus-vision-llm": { vision: false, routedTo: "default" },
};

export const CLOUD_MODELS = Object.freeze(
  models.CLOUD_MODELS.map((m) => {
    const seen = MEASURED[m.id];
    if (!seen) throw new Error(`marvis bridge: ${m.id} has no measured row; add one to MEASURED`);
    // Keep upstream's prose but correct the two facts it can get wrong: capacity and routing.
    const note = seen.vision
      ? `可看图（2026-12-07 实测：随机四位数字图片可正确读回）。上游 ${seen.routedTo}。`
      : `不读图（2026-12-07 实测：图片请求返回幻觉或拒答）。上游 ${seen.routedTo}。`;
    return { ...m, vision: seen.vision, routedTo: seen.routedTo, description: `${m.name} — ${note}` };
  }),
);
export const CLOUD_DEFAULT_MODEL_ID = models.CLOUD_DEFAULT_MODEL_ID;
export const CLOUD_MODEL_MAX_TOKENS = models.CLOUD_MODEL_MAX_TOKENS;
export const CLOUD_BASE_URL = client.CLOUD_BASE_URL;
export const CLOUD_CHAT_PATH = client.CLOUD_CHAT_PATH;
export const readSse = client.readSse;
export const toCloudUsage = client.toCloudUsage;
export const MarvisError = errs.MarvisError;
export const CODES = errs.CODES;

// Deliberately NOT delegating to models.findCloudModel: that reads the vendored table, which
// is what the MEASURED overlay above exists to correct. Measured failure when it did: the
// gateway decided `vision === false` for deepseek-v4-pro-external and rewrote every image
// part to the literal text "[image]", so the model reasoned "no explicit image displayed in
// prompt? It says [image]" and answered blind — while the same model read the same image
// correctly when the image was sent straight to the cloud.
export function resolveModel(id) {
  const want = typeof id === "string" && id.length > 0 ? id : CLOUD_DEFAULT_MODEL_ID;
  return CLOUD_MODELS.find((m) => m.id === want)
    || CLOUD_MODELS.find((m) => m.id === CLOUD_DEFAULT_MODEL_ID);
}

/** The Marvis slot for `id`, or undefined — no default substitution. */
export function findCloudModel(id) {
  return typeof id === "string" ? CLOUD_MODELS.find((m) => m.id === id) : undefined;
}

/** Build a CloudClient bound to the on-disk Marvis login. */
export function makeClient({ baseUrl } = {}) {
  let cached = null;
  let cachedAt = 0;
  const TTL = 60_000; // a refreshed cookie should be picked up without restarting the bridge
  const credentials = () => {
    if (!cached || Date.now() - cachedAt > TTL) {
      cached = creds.readCredentials();
      cachedAt = Date.now();
    }
    return cached;
  };
  const c = new client.CloudClient({
    credentials,
    baseUrl: baseUrl || CLOUD_BASE_URL,
  });
  return { client: c, credentials, reset: () => { cached = null; cachedAt = 0; } };
}
