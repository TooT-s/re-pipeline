// Local Responses-API gateway in front of the Marvis cloud chat endpoint.
//
// Codex 0.167 only speaks wire_api="responses" — a provider with wire_api="chat" is refused
// outright ("wire_api = \"chat\" is no longer supported"). Marvis speaks
// chat/completions. This process is the seam: it accepts POST /v1/responses, drives one
// Marvis stream, and re-emits text / reasoning / tool calls as Responses SSE events.
//
// Config:  MARVIS_BRIDGE_PORT (8865)  MARVIS_BRIDGE_HOST (127.0.0.1)  MARVIS_BRIDGE_VERBOSE (0|1)
import { createServer } from "node:http";
import { randomUUID } from "node:crypto";
import { Readable } from "node:stream";
import { readFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import {
  CLOUD_MODELS, CLOUD_DEFAULT_MODEL_ID, CLOUD_MODEL_MAX_TOKENS,
  readSse, toCloudUsage, makeClient, resolveModel, findCloudModel,
} from "./marvis.mjs";
import { inputToMessages, toolsToChat, reasoningEffort, toolNameResolver, EVENT, sse } from "./translate.mjs";

const PORT = Number(process.env.MARVIS_BRIDGE_PORT || 8865);
const HOST = process.env.MARVIS_BRIDGE_HOST || "127.0.0.1";
const VERBOSE = process.env.MARVIS_BRIDGE_VERBOSE === "1";
const HERE = dirname(fileURLToPath(import.meta.url));

// Passthrough: any model this bridge does not own is forwarded verbatim to an upstream
// Responses-API provider. This is what lets ONE Codex provider entry serve both Marvis and
// every model the user already had: `model_provider` is a global config key (the desktop app
// never sends a per-thread override), so without this the two sets could never coexist —
// switching to Marvis would silently take every other model away.
//
// Source order: env vars first (launchers set them), then upstream.json next to this file.
// The file matters because the ChatGPT desktop app starts `codex.exe` itself — nobody gets a
// chance to inject env vars into that launch — so the bridge needs a durable copy.
const upstreamConfig = () => {
  if (process.env.MARVIS_UPSTREAM_BASE_URL) {
    return {
      baseUrl: process.env.MARVIS_UPSTREAM_BASE_URL,
      token: process.env.MARVIS_UPSTREAM_TOKEN || "",
      label: "env",
    };
  }
  try {
    const j = JSON.parse(readFileSync(join(HERE, "upstream.json"), "utf8"));
    if (j?.baseUrl) return { baseUrl: j.baseUrl, token: j.token || "", label: "upstream.json" };
  } catch { /* absent is normal: Marvis-only install */ }
  return { baseUrl: "", token: "", label: "none" };
};
const upstream = upstreamConfig();
const UPSTREAM_BASE = (upstream.baseUrl || "").replace(/\/+$/, "");
const UPSTREAM_TOKEN = upstream.token || "";

const log = (...a) => { if (VERBOSE) console.error("[gw]", ...a); };

function json(res, code, obj) {
  const body = JSON.stringify(obj);
  res.writeHead(code, { "content-type": "application/json; charset=utf-8", "content-length": Buffer.byteLength(body) });
  res.end(body);
}

/** A Marvis failure -> the Responses error taxonomy Codex understands. */
function failStatus(code) {
  switch (code) {
    case "AUTH": return 401;
    case "QUOTA": return 402;
    case "RATE_LIMITED": return 429;
    case "CONTEXT_WINDOW_EXCEEDED": return 400;
    case "CONFIG": return 400;
    default: return 502;
  }
}

/** Marvis models this bridge owns. Upstream models come from the Codex catalog, not here. */
function modelList() {
  return {
    object: "list",
    data: CLOUD_MODELS.map((m) => ({
      id: m.id,
      object: "model",
      created: 0,
      owned_by: "marvis",
      // Codex reads this for its context meter. Marvis advertises 1M windows but the
      // endpoint enforces prompt + max_completion together, so the plugin's number is honest.
      context_window: m.contextWindow,
      max_output_tokens: m.maxTokens ?? CLOUD_MODEL_MAX_TOKENS,
      input_modalities: m.vision ? ["text", "image"] : ["text"],
    })),
  };
}

/**
 * Forward a Responses-API request to the configured upstream, byte for byte.
 *
 * Streaming is piped, not buffered: Codex renders incrementally, so a buffered reply would
 * look like a hang until the whole answer had finished.
 */
async function handlePassthrough(req, res, raw, body) {
  const target = `${UPSTREAM_BASE}/responses`;
  const headers = {
    "content-type": "application/json",
    accept: req.headers.accept || "text/event-stream",
  };
  if (UPSTREAM_TOKEN) headers.authorization = `Bearer ${UPSTREAM_TOKEN}`;
  // Pass the caller's non-authority headers along (some gateways key on them), but never
  // forward OUR authorization: the upstream token is the authority on that side.
  for (const [k, v] of Object.entries(req.headers)) {
    if (!v) continue;
    const key = k.toLowerCase();
    if (key === "host" || key === "content-length" || key === "authorization") continue;
    if (key.startsWith("x-") || key === "openai-beta" || key === "user-agent") headers[key] = v;
  }
  log("passthrough", target, raw.length, "bytes");

  let upstream;
  try {
    upstream = await fetch(target, {
      method: "POST",
      headers,
      body: raw,
      signal: AbortSignal.timeout(300000),
    });
  } catch (err) {
    // Name the host: "fetch failed" alone reads as a bridge bug when the truth is that the
    // upstream is unreachable, and the two need very different fixes.
    const why = err?.cause?.code || err?.cause?.message || err?.message || String(err);
    log("passthrough failed", target, why);
    return json(res, 502, {
      error: {
        message: `upstream ${UPSTREAM_BASE} is unreachable for model ${body.model}: ${why}. `
          + `This model is not served by the Marvis bridge; check the upstream is up and MARVIS_UPSTREAM_TOKEN is valid.`,
        type: "upstream_unreachable",
      },
    });
  }

  const outHeaders = { "content-type": upstream.headers.get("content-type") || "text/event-stream; charset=utf-8" };
  const cacheControl = upstream.headers.get("cache-control");
  if (cacheControl) outHeaders["cache-control"] = cacheControl;
  res.writeHead(upstream.status, outHeaders);
  if (!upstream.body) { res.end(); return; }
  await new Promise((resolve, reject) => {
    Readable.fromWeb(upstream.body).on("error", reject).pipe(res).on("finish", resolve).on("error", reject);
  });
}

async function handleResponses(req, res) {
  let raw = "";
  for await (const chunk of req) raw += chunk;
  let body;
  try { body = JSON.parse(raw); } catch { return json(res, 400, { error: { message: "body is not JSON", type: "invalid_request_error" } }); }

  const requested = typeof body.model === "string" ? body.model : CLOUD_DEFAULT_MODEL_ID;

  // A model this bridge does not own belongs to the upstream, not to Marvis. Checked BEFORE
  // resolveModel(), whose fallback would otherwise claim every unrecognised name.
  const cloud = findCloudModel(requested);
  if (!cloud) {
    if (!UPSTREAM_BASE) {
      return json(res, 404, {
        error: {
          message: `model ${requested} is not a Marvis model and MARVIS_UPSTREAM_BASE_URL is unset`,
          type: "invalid_request_error",
        },
      });
    }
    return handlePassthrough(req, res, raw, body);
  }

  const model = resolveModel(requested);
  if (!model) return json(res, 404, { error: { message: `unknown model ${requested}`, type: "invalid_request_error" } });

  const responseId = `resp_${randomUUID().replace(/-/g, "")}`;
  const messages = inputToMessages(body, { vision: model.vision === true });
  const tools = toolsToChat(body.tools);
  const unflatten = toolNameResolver(body.tools);

  if (VERBOSE) log("turn", {
    model: model.id, routedTo: model.routedTo, msgs: messages.length,
    tools: tools.length, names: tools.map((t) => t.function.name).join("|"), bytes: raw.length,
  });

  res.writeHead(200, {
    "content-type": "text/event-stream; charset=utf-8",
    "cache-control": "no-cache, no-transform",
    connection: "keep-alive",
    "x-accel-buffering": "no",
  });

  const send = (evt) => res.write(sse(evt));
  send(EVENT.created(responseId, model.id));
  send(EVENT.inProgress(responseId, model.id));

  const output = [];
  let nextIndex = 0;
  const allocIndex = () => nextIndex++;
  const textItemId = `msg_${randomUUID().replace(/-/g, "")}`;
  let textIndex = -1;
  let textBuf = "";
  let reasoningIndex = -1;
  let reasoningBuf = "";
  const reasoningItemId = `rs_${randomUUID().replace(/-/g, "")}`;
  const calls = new Map(); // chat tool_call index -> entry
  let usage = null;
  let finishReason = null;

  const abort = new AbortController();
  req.on("aborted", () => abort.abort());

  const openText = () => {
    if (textIndex >= 0) return;
    textIndex = allocIndex();
    send(EVENT.outputAdded(textIndex, { type: "message", id: textItemId, role: "assistant", status: "in_progress", content: [] }));
    send(EVENT.partAdded(textIndex, textItemId));
  };
  const openReasoning = () => {
    if (reasoningIndex >= 0) return;
    reasoningIndex = allocIndex();
    send(EVENT.reasoningAdded(reasoningIndex, reasoningItemId));
  };
  const openCall = (index, info) => {
    if (calls.has(index)) return calls.get(index);
    const entry = {
      itemId: `fc_${randomUUID().replace(/-/g, "")}`,
      callId: info.callId || `call_${randomUUID().replace(/-/g, "")}`,
      name: info.name ? unflatten(info.name) : "",
      args: "",
      outputIndex: allocIndex(),
      started: false,
    };
    calls.set(index, entry);
    return entry;
  };
  /** Announce a function_call item. Codex keys a tool by NAME: a nameless item is dropped. */
  const announceCall = (entry) => {
    if (entry.started || !entry.name) return;
    entry.started = true;
    send(EVENT.outputAdded(entry.outputIndex, {
      type: "function_call", id: entry.itemId, call_id: entry.callId,
      name: entry.name, arguments: "",
    }));
  };

  try {
    const { client, credentials } = makeClient();
    credentials(); // surface AUTH before the stream opens, not as a half-written response
    const prepared = client.prepare(model.id);
    const effort = reasoningEffort(body);
    const response = await client.post({
      model: model.id,
      messages,
      ...(tools.length ? { tools } : {}),
      maxTokens: CLOUD_MODEL_MAX_TOKENS,
      ...(effort ? { reasoningEffort: effort } : {}),
      stream: true,
      signal: abort.signal,
    }, prepared.headers);

    for await (const delta of readSse(response, abort.signal, 180000)) {
      if (delta.reasoning) {
        openReasoning();
        reasoningBuf += delta.reasoning;
        send(EVENT.reasoningDelta(reasoningIndex, reasoningItemId, delta.reasoning));
      }
      if (delta.content) {
        openText();
        textBuf += delta.content;
        send(EVENT.textDelta(textIndex, textItemId, delta.content));
      }
      if (Array.isArray(delta.toolCalls)) {
        for (const tc of delta.toolCalls) {
          const entry = openCall(tc.index ?? 0, { callId: tc.id, name: tc.name });
          if (tc.name && !entry.name) entry.name = unflatten(tc.name);
          if (tc.id && !entry.started) entry.callId = tc.id;
          if (tc.argumentsDelta) {
            announceCall(entry);
            entry.args += tc.argumentsDelta;
            send({
              type: "response.function_call_arguments.delta",
              item_id: entry.itemId, output_index: entry.outputIndex,
              delta: tc.argumentsDelta,
            });
          }
        }
      }
      if (typeof delta.finishReason === "string") finishReason = delta.finishReason;
      if (delta.usage) usage = delta.usage;
      if (delta.done) break;
    }
  } catch (err) {
    const code = err?.code || (err?.constructor?.name === "MarvisError" ? err.code : null);
    const detail = err?.detail || err?.message || String(err);
    log("error", code, detail);
    try { res.write(sse(EVENT.failed(responseId, model.id, `${code ? `[${code}] ` : ""}${detail}`))); } catch {}
    res.end();
    return;
  }

  // Close every open item, in output order.
  const closed = [];
  if (reasoningIndex >= 0) {
    for (const e of EVENT.reasoningDone(reasoningIndex, reasoningItemId, reasoningBuf)) send(e);
    closed.push({ idx: reasoningIndex, item: { type: "reasoning", id: reasoningItemId, summary: [{ type: "summary_text", text: reasoningBuf }] } });
  }
  if (textIndex >= 0) {
    send(EVENT.textDone(textIndex, textItemId, textBuf));
    send(EVENT.partDone(textIndex, textItemId, textBuf));
    const textItem = {
      type: "message", id: textItemId, role: "assistant", status: "completed",
      content: [{ type: "output_text", text: textBuf, annotations: [] }],
    };
    send(EVENT.itemDone(textIndex, textItem));
    closed.push({ idx: textIndex, item: textItem });
  }
  for (const entry of [...calls.values()].sort((a, b) => a.outputIndex - b.outputIndex)) {
    announceCall(entry);
    send({ type: "response.function_call_arguments.done", item_id: entry.itemId, output_index: entry.outputIndex, arguments: entry.args });
    const callItem = {
      type: "function_call", id: entry.itemId, call_id: entry.callId,
      name: entry.name, arguments: entry.args, status: "completed",
    };
    send(EVENT.itemDone(entry.outputIndex, callItem));
    closed.push({ idx: entry.outputIndex, item: callItem });
  }

  const out = closed.sort((a, b) => a.idx - b.idx).map((c) => c.item);

  const u = usage ? toCloudUsage(usage) : null;
  const responsesUsage = u ? {
    input_tokens: u.inputTokens,
    input_tokens_details: { cached_tokens: u.cacheReadTokens || 0 },
    output_tokens: u.outputTokens,
    output_tokens_details: { reasoning_tokens: u.reasoningTokens || 0 },
    total_tokens: (u.inputTokens || 0) + (u.outputTokens || 0),
  } : null;

  // `length` means the model hit max_completion_tokens mid-answer: report it honestly as
  // incomplete so Codex does not treat a truncated answer as finished work.
  const truncated = finishReason === "length";
  send(EVENT.completed(responseId, model.id, out, responsesUsage, truncated ? "incomplete" : "completed",
    truncated ? { reason: "max_output_tokens" } : null));
  res.end();
}

const server = createServer(async (req, res) => {
  const url = new URL(req.url, `http://${req.headers.host || "localhost"}`);
  try {
    if (req.method === "GET" && (url.pathname === "/health" || url.pathname === "/")) {
      // `upstream` tells you whether models this bridge does not own can actually be served.
      // Without it a Marvis-only bridge and a unified one look identical until a turn fails.
      return json(res, 200, {
        ok: true,
        models: CLOUD_MODELS.length,
        port: PORT,
        upstream: UPSTREAM_BASE ? { baseUrl: UPSTREAM_BASE, source: upstream.label } : null,
      });
    }
    if (req.method === "GET" && /^\/(v1\/)?models$/.test(url.pathname)) return json(res, 200, modelList());
    if (req.method === "POST" && /\/(v1\/)?responses$/.test(url.pathname)) return await handleResponses(req, res);
    if (req.method === "POST" && /\/(v1\/)?chat\/completions$/.test(url.pathname)) {
      return json(res, 400, { error: { message: "this bridge only serves the Responses API; Codex requires wire_api=responses", type: "invalid_request_error" } });
    }
    return json(res, 404, { error: { message: `no route ${req.method} ${url.pathname}`, type: "invalid_request_error" } });
  } catch (err) {
    log("unhandled", err);
    if (!res.headersSent) json(res, 500, { error: { message: String(err?.message || err), type: "server_error" } });
    else res.end();
  }
});

server.listen(PORT, HOST, () => {
  console.error(`[marvis-bridge] listening http://${HOST}:${PORT}  models=${CLOUD_MODELS.map((m) => m.id).join(",")}`);
});

for (const sig of ["SIGINT", "SIGTERM"]) {
  process.on(sig, () => { server.close(() => process.exit(0)); });
}
