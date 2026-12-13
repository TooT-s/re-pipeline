// Responses API  <->  Marvis chat/completions
//
// Codex only speaks wire_api="responses" (0.167 dropped "chat"), so this bridge
// accepts the Responses request shape and rewrites it into a single OpenAI chat
// completion, then re-emits the answer as Responses SSE events.

const TEXT_PARTS = new Set(["input_text", "output_text", "text", "summary_text", "reasoning_text"]);

function flattenContent(content) {
  if (typeof content === "string") return content;
  if (!Array.isArray(content)) return "";
  const out = [];
  for (const part of content) {
    if (!part || typeof part !== "object") continue;
    if (TEXT_PARTS.has(part.type)) {
      const t = typeof part.text === "string" ? part.text : "";
      if (t) out.push(t);
    } else if (part.type === "input_image") {
      out.push(imagePlaceholder(part));
    } else if (part.type === "refusal") {
      if (typeof part.refusal === "string" && part.refusal) out.push(part.refusal);
    }
  }
  return out.join("\n");
}

// Marvis vision models take OpenAI image parts; everything else must degrade to a
// marker rather than silently shipping an unread image (drops ~388k tokens if base64
// leaked into text).
function imagePlaceholder(part) {
  return part.image_url ? "[image]" : "[image omitted]";
}

function toChatImageParts(content) {
  if (!Array.isArray(content)) return null;
  const parts = [];
  let sawImage = false;
  for (const part of content) {
    if (!part || typeof part !== "object") continue;
    if (part.type === "input_image") {
      const url = typeof part.image_url === "string" ? part.image_url : "";
      if (url) {
        parts.push({ type: "image_url", image_url: { url } });
        sawImage = true;
        continue;
      }
      if (part.file_id) {
        parts.push({ type: "text", text: `[image file_id=${part.file_id}]` });
        continue;
      }
    }
    if (TEXT_PARTS.has(part.type) && typeof part.text === "string") {
      parts.push({ type: "text", text: part.text });
    }
  }
  return sawImage ? parts : null;
}

/** Responses `input` (string | item[]) -> chat `messages`. */
export function inputToMessages(body, { vision = false } = {}) {
  const items = body.input;
  const messages = [];

  if (typeof body.instructions === "string" && body.instructions.trim()) {
    messages.push({ role: "system", content: body.instructions });
  }

  if (typeof items === "string") {
    messages.push({ role: "user", content: items });
    return messages;
  }
  if (!Array.isArray(items)) return messages;

  // Reasoning items cannot be forwarded: Marvis has no encrypted_content, and a
  // chat endpoint rejects role:"reasoning". Drop them, but keep the assistant text.
  for (const item of items) {
    if (!item || typeof item !== "object") continue;
    const type = item.type || (item.role ? "message" : "");

    if (type === "message") {
      const role = item.role === "assistant" ? "assistant" : item.role === "system" || item.role === "developer" ? "system" : "user";
      const text = flattenContent(item.content);
      if (role === "system") {
        // Fold system/developer turns into the leading system message: Marvis refuses
        // multiple system turns (code 3000101) and objects to persona-shaped system text.
        const last = messages.findLastIndex?.((m) => m.role === "system") ?? findLastSystem(messages);
        if (last >= 0) messages[last] = { role: "system", content: `${messages[last].content}\n\n${text}` };
        else messages.unshift({ role: "system", content: text });
        continue;
      }
      if (role === "user" && vision) {
        const parts = toChatImageParts(item.content);
        if (parts) { messages.push({ role: "user", content: parts }); continue; }
      }
      if (!text) continue;
      messages.push({ role, content: text });
      continue;
    }

    if (type === "function_call" || type === "custom_tool_call") {
      const name = item.name || item.tool_name || "";
      const args = typeof item.arguments === "string" ? item.arguments : JSON.stringify(item.arguments ?? {});
      const id = item.call_id || item.id;
      const msg = messages[findLastAssistant(messages)];
      if (msg && msg.role === "assistant") {
        msg.tool_calls = msg.tool_calls || [];
        msg.tool_calls.push({ id, type: "function", function: { name, arguments: args } });
        if (msg.content === undefined) msg.content = null;
      } else {
        messages.push({ role: "assistant", content: null, tool_calls: [{ id, type: "function", function: { name, arguments: args } }] });
      }
      continue;
    }

    if (type === "function_call_output" || type === "custom_tool_call_output") {
      const text = typeof item.output === "string" ? item.output : flattenContent(item.output) || JSON.stringify(item.output ?? "");
      messages.push({ role: "tool", tool_call_id: item.call_id || item.id, content: text });
      continue;
    }

    // reasoning / web_search_call / item_reference / local_shell_call etc. have no
    // chat equivalent; skipping them keeps the transcript valid.
  }

  return messages;
}

function findLastSystem(messages) {
  for (let i = messages.length - 1; i >= 0; i -= 1) if (messages[i].role === "system") return i;
  return -1;
}
function findLastAssistant(messages) {
  for (let i = messages.length - 1; i >= 0; i -= 1) if (messages[i].role === "assistant") return i;
  return messages.length - 1 >= 0 ? messages.length - 1 : 0;
}

/** Responses `tools` -> chat `tools`. Namespaced/remote tools have no chat form. */
export function toolsToChat(tools) {
  if (!Array.isArray(tools)) return [];
  const out = [];
  for (const tool of tools) {
    if (!tool || typeof tool !== "object") continue;
    if (tool.type === "function" && typeof tool.name === "string") {
      out.push({
        type: "function",
        function: {
          name: tool.name,
          ...(tool.description ? { description: tool.description } : {}),
          parameters: tool.parameters && typeof tool.parameters === "object" ? tool.parameters : { type: "object", properties: {} },
        },
      });
      continue;
    }
    if (tool.type === "namespace" && Array.isArray(tool.tools)) {
      for (const inner of tool.tools) {
        if (inner?.type !== "function" || typeof inner.name !== "string") continue;
        out.push({
          type: "function",
          function: {
            name: `${tool.name}__${inner.name}`,
            description: `${inner.description || ""}`.trim() || `${tool.name}.${inner.name}`,
            parameters: inner.parameters && typeof inner.parameters === "object" ? inner.parameters : { type: "object", properties: {} },
          },
        });
      }
    }
    // web_search / image_generation / computer_use_preview: no chat equivalent, skip.
  }
  return out;
}

/**
 * Codex `reasoning.effort` -> the `reasoning_effort` string Marvis accepts.
 *
 * Codex's ladder (low/medium/high/xhigh/max/ultra) is wider than the endpoint's, so the
 * two extremes collapse: everything above `high` is sent as `high`, and an unknown or
 * absent effort omits the field entirely rather than guessing.
 */
export function reasoningEffort(body) {
  const raw = body?.reasoning?.effort;
  if (typeof raw !== "string") return undefined;
  const v = raw.trim().toLowerCase();
  if (["low", "medium", "high"].includes(v)) return v;
  if (["xhigh", "max", "ultra", "minimal"].includes(v)) return "high";
  return undefined;
}

/** Marvis tool name -> the original name Codex offered (handles namespace flattening). */
export function toolNameResolver(tools) {
  const nested = new Map();
  if (Array.isArray(tools)) {
    for (const tool of tools) {
      if (tool?.type === "namespace" && Array.isArray(tool.tools)) {
        for (const inner of tool.tools) if (inner?.name && tool.name) nested.set(`${tool.name}__${inner.name}`, inner.name);
      }
    }
  }
  return (name) => nested.get(name) || name;
}

export const EVENT = {
  created: (id, model) => ({ type: "response.created", response: baseResponse(id, model, "in_progress") }),
  inProgress: (id, model) => ({ type: "response.in_progress", response: baseResponse(id, model, "in_progress") }),
  outputAdded: (seq, item) => ({ type: "response.output_item.added", output_index: seq, item }),
  partAdded: (index, itemId, seq) => ({ type: "response.content_part.added", item_id: itemId, output_index: index, content_index: 0, part: { type: "output_text", text: "", annotations: [] } }),
  textDelta: (index, itemId, delta) => ({ type: "response.output_text.delta", item_id: itemId, output_index: index, content_index: 0, delta }),
  textDone: (index, itemId, text) => ({ type: "response.output_text.done", item_id: itemId, output_index: index, content_index: 0, text }),
  partDone: (index, itemId, text) => ({ type: "response.content_part.done", item_id: itemId, output_index: index, content_index: 0, part: { type: "output_text", text, annotations: [] } }),
  itemDone: (seq, item) => ({ type: "response.output_item.done", output_index: seq, item }),
  reasoningAdded: (seq, itemId) => ({ type: "response.output_item.added", output_index: seq, item: { type: "reasoning", id: itemId, summary: [] } }),
  reasoningDelta: (seq, itemId, delta) => ({ type: "response.reasoning_summary_text.delta", item_id: itemId, output_index: seq, summary_index: 0, delta }),
  reasoningDone: (seq, itemId, text) => [
    { type: "response.reasoning_summary_text.done", item_id: itemId, output_index: seq, summary_index: 0, text },
    { type: "response.output_item.done", output_index: seq, item: { type: "reasoning", id: itemId, summary: [{ type: "summary_text", text }] } },
  ],
  completed: (id, model, output, usage, status = "completed", incompleteDetails = null) => ({
    type: "response.completed",
    response: {
      ...baseResponse(id, model, status),
      output, usage,
      incomplete_details: incompleteDetails,
      completed_at: Math.floor(Date.now() / 1000),
    },
  }),
  failed: (id, model, message) => ({
    type: "response.failed",
    response: { ...baseResponse(id, model, "failed"), error: { code: "server_error", message }, output: [] },
  }),
};

function baseResponse(id, model, status) {
  return {
    id,
    object: "response",
    created_at: Math.floor(Date.now() / 1000),
    status,
    model,
    output: [],
    parallel_tool_calls: true,
    tool_choice: "auto",
    tools: [],
    error: null,
    incomplete_details: null,
    instructions: null,
    metadata: null,
    temperature: 1,
    top_p: 1,
    max_output_tokens: null,
    previous_response_id: null,
    reasoning: null,
    store: false,
    text: { format: { type: "text" } },
    truncation: "disabled",
    usage: null,
    user: null,
  };
}

export function sse(event) {
  return `event: ${event.type}\ndata: ${JSON.stringify(event)}\n\n`;
}
