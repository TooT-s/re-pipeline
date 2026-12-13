// Prove the gateway's passthrough path WITHOUT the real upstream.
//
// Why this file exists: the real passthrough upstream (upstream.json -> xinhaoapi.top) is
// currently unreachable (ECONNRESET), so "a non-Marvis model still works through the bridge"
// could otherwise only be shown via its error message. An error message proves the routing
// decision, not the forwarding: it says nothing about whether the body, the auth token and the
// SSE stream actually survive the hop. This stands up a stub upstream and checks exactly those.
//
// What it asserts:
//   1. a model the bridge does not own is routed to the upstream, not to Marvis and not to 404
//   2. the outgoing request carries the UPSTREAM token, never the caller's own Authorization
//   3. the body is forwarded intact (model name, input text preserved)
//   4. the upstream's SSE stream reaches the caller unmodified (same events, same text)
//   5. upstream 5xx is relayed as 5xx, not swallowed into a 200
//
// It starts its own gateway on a scratch port, so the live bridge on 8865 is untouched.
import { createServer } from "node:http";
import { spawn } from "node:child_process";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";

const HERE = dirname(fileURLToPath(import.meta.url));
const GW_PORT = 18865;
const UP_PORT = 18866;
const UPSTREAM_TOKEN = "sk-stub-upstream-token";
const CALLER_TOKEN = "sk-caller-should-not-leak";

let failures = 0;
const check = (ok, label, detail = "") => {
  console.log(`  ${ok ? "PASS" : "FAIL"}  ${label}${detail ? `  — ${detail}` : ""}`);
  if (!ok) failures++;
};

// The stub speaks just enough Responses SSE for the gateway to pipe it through.
let seen = null;
const stub = createServer((req, res) => {
  const chunks = [];
  req.on("data", (c) => chunks.push(c));
  req.on("end", () => {
    seen = {
      method: req.method,
      url: req.url,
      authorization: req.headers.authorization ?? null,
      contentType: req.headers["content-type"] ?? null,
      body: Buffer.concat(chunks).toString("utf8"),
    };
    const wantFail = seen.body.includes("FAIL-ME");
    if (wantFail) {
      res.writeHead(503, { "content-type": "application/json" });
      res.end(JSON.stringify({ error: { message: "stub upstream says no", type: "stub_error" } }));
      return;
    }
    res.writeHead(200, { "content-type": "text/event-stream", "cache-control": "no-cache" });
    const send = (event, data) => res.write(`event: ${event}\ndata: ${JSON.stringify(data)}\n\n`);
    send("response.created", { type: "response.created", response: { id: "resp_stub", status: "in_progress" } });
    send("response.output_item.added", {
      type: "response.output_item.added",
      output_index: 0,
      item: { id: "msg_stub", type: "message", role: "assistant", content: [] },
    });
    send("response.output_text.delta", { type: "response.output_text.delta", item_id: "msg_stub", output_index: 0, content_index: 0, delta: "STUB-OK" });
    send("response.output_text.done", { type: "response.output_text.done", item_id: "msg_stub", output_index: 0, content_index: 0, text: "STUB-OK" });
    send("response.completed", { type: "response.completed", response: { id: "resp_stub", status: "completed", output: [], usage: { input_tokens: 3, output_tokens: 2, total_tokens: 5 } } });
    res.end();
  });
});

const listen = (srv, port) =>
  new Promise((resolve, reject) => {
    srv.once("error", reject);
    srv.listen(port, "127.0.0.1", () => resolve());
  });

const post = async (gwPort, body, token = CALLER_TOKEN) => {
  const r = await fetch(`http://127.0.0.1:${gwPort}/v1/responses`, {
    method: "POST",
    headers: { "content-type": "application/json", ...(token ? { authorization: `Bearer ${token}` } : {}) },
    body: JSON.stringify(body),
  });
  return { status: r.status, contentType: r.headers.get("content-type") ?? "", text: await r.text() };
};

const turn = (model, text = "hello from the passthrough test") => ({
  model,
  stream: true,
  store: false,
  input: [{ role: "user", content: [{ type: "input_text", text }] }],
});

async function main() {
  await listen(stub, UP_PORT);
  console.log(`stub upstream on 127.0.0.1:${UP_PORT}`);

  // Its own gateway, pointed at the stub through the env-var route (the documented override).
  const gw = spawn(process.execPath, [join(HERE, "gateway.mjs")], {
    env: {
      ...process.env,
      MARVIS_BRIDGE_PORT: String(GW_PORT),
      MARVIS_UPSTREAM_BASE_URL: `http://127.0.0.1:${UP_PORT}/v1`,
      MARVIS_UPSTREAM_TOKEN: UPSTREAM_TOKEN,
    },
    stdio: ["ignore", "pipe", "pipe"],
  });
  const gwLog = [];
  gw.stdout.on("data", (c) => gwLog.push(String(c)));
  gw.stderr.on("data", (c) => gwLog.push(String(c)));

  const ready = await (async () => {
    for (let i = 0; i < 100; i++) {
      try {
        const h = await fetch(`http://127.0.0.1:${GW_PORT}/health`);
        if (h.ok) return await h.json();
      } catch {}
      await new Promise((r) => setTimeout(r, 100));
    }
    return null;
  })();
  if (!ready) {
    console.log(gwLog.join("").slice(0, 2000));
    throw new Error("scratch gateway never became ready");
  }

  try {
    console.log("\n[1] health reports the env-var upstream");
    check(ready.upstream?.source === "env", "upstream.source === 'env'", JSON.stringify(ready.upstream));

    console.log("\n[2] an unknown model is forwarded, not rejected");
    seen = null;
    const r1 = await post(GW_PORT, turn("gpt-6.1-sol"));
    check(r1.status === 200, "status 200", String(r1.status));
    check(seen !== null, "upstream was actually called");
    check(seen?.url === "/v1/responses", "path is /v1/responses", seen?.url);

    console.log("\n[3] token direction: upstream token out, caller token never forwarded");
    check(seen?.authorization === `Bearer ${UPSTREAM_TOKEN}`, "outgoing auth is the upstream token", String(seen?.authorization));
    check(r1.text.includes(CALLER_TOKEN) === false, "caller token absent from the response");
    const rawJson = JSON.stringify(seen ?? {});
    check(rawJson.includes(CALLER_TOKEN) === false, "caller token absent from the forwarded request");

    console.log("\n[4] body forwarded intact");
    const sent = JSON.parse(seen?.body ?? "{}");
    check(sent.model === "gpt-6.1-sol", "model preserved", sent.model);
    check(sent.stream === true, "stream flag preserved");
    check(JSON.stringify(sent).includes("hello from the passthrough test"), "input text preserved");

    console.log("\n[5] SSE stream reaches the caller unmodified");
    check(r1.contentType.includes("text/event-stream"), "caller sees text/event-stream", r1.contentType);
    check(r1.text.includes("response.output_text.delta"), "delta event present");
    check(r1.text.includes("STUB-OK"), "upstream text present");
    check(r1.text.includes("response.completed"), "completed event present");

    console.log("\n[6] upstream failure is relayed as a failure");
    const r2 = await post(GW_PORT, turn("gpt-6.1-sol", "FAIL-ME"));
    check(r2.status === 503, "503 relayed as 503", String(r2.status));
    check(r2.text.includes("stub_error"), "upstream error body preserved");

    console.log("\n[7] a Marvis model still goes to Marvis, not the upstream");
    seen = null;
    const r3 = await post(GW_PORT, turn("deepseek-v4-pro-external", "say MARVIS-STILL-WORKS"));
    check(seen === null, "upstream NOT called for a Marvis model");
    check(r3.status === 200 && /MARVIS/i.test(r3.text), "Marvis answered directly", `status=${r3.status}`);
  } finally {
    gw.kill();
    stub.close();
  }

  console.log(failures === 0 ? "\nRESULT: all passthrough checks passed" : `\nRESULT: ${failures} check(s) FAILED`);
  process.exit(failures === 0 ? 0 : 1);
}

main().catch((e) => {
  console.log("FATAL:", e.message);
  stub.close();
  process.exit(1);
});
