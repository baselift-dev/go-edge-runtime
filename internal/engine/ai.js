// External inference protocol implemented against ext/ai/js/ai.js at c662d97.
// Go owns the independent ONNX CPU backend and gte-small tokenizer.
async function* messages(body, signal, sse) {
  const reader = body.getReader();
  const decoder = new TextDecoder();
  let buffer = "";
  try {
    while (true) {
      signal.throwIfAborted();
      const { value, done } = await reader.read();
      buffer += decoder.decode(value, { stream: !done });
      const parts = buffer.split(sse ? /\r?\n\r?\n/ : /\r?\n/);
      buffer = parts.pop() ?? "";
      if (done && buffer) {
        parts.push(buffer);
        buffer = "";
      }
      for (let part of parts) {
        if (sse) {
          part = part.split(/\r?\n/).filter((line) => line.startsWith("data:"))
            .map((line) => line.slice(5).trimStart()).join("\n");
        }
        if (!part.trim() || part === "[DONE]") continue;
        yield JSON.parse(part);
      }
      if (done) break;
    }
  } finally {
    await reader.cancel().catch(() => {});
    reader.releaseLock();
  }
}

let installed = false;
export function installAI(call) {
  if (installed) throw new Error("AI is already initialized");
  installed = true;
  class Session {
    constructor(model) {
      this.model = model;
      if (model === "gte-small") this.init = call("/ai/init", { model });
      this.inferenceAPIHost = model === "gte-small"
        ? undefined
        : Deno.env.get("AI_INFERENCE_API_HOST");
      this.is_ext_inference_api = !!this.inferenceAPIHost;
    }
    async run(prompt, opts = {}) {
      if (!this.is_ext_inference_api) {
        if (this.init) await this.init;
        return await call("/ai/run", {
          model: this.model,
          prompt,
          mean_pool: opts.mean_pool ?? true,
          normalize: opts.normalize ?? true,
        });
      }
      const mode = opts.mode ?? "ollama";
      if (mode !== "ollama" && mode !== "openaicompatible") {
        throw new TypeError(`invalid mode: ${mode}`);
      }
      const stream = opts.stream ?? false;
      const timeout = typeof opts.timeout === "number" ? opts.timeout : 60;
      const signal = AbortSignal.any(
        [opts.signal, AbortSignal.timeout(timeout * 1000)].filter((item) =>
          item instanceof AbortSignal
        ),
      );
      const response = await fetch(
        new URL(
          mode === "ollama" ? "/api/generate" : "/v1/chat/completions",
          this.inferenceAPIHost,
        ),
        {
          method: "POST",
          headers: { "content-type": "application/json" },
          body: JSON.stringify({
            model: this.model,
            stream,
            ...(mode === "ollama" ? { prompt } : prompt),
          }),
          signal,
        },
      );
      if (!response.ok) {
        throw new Error(
          `Failed to fetch inference API host. Status ${response.status}: ${response.statusText}`,
        );
      }
      if (!response.body) throw new Error("Missing body");
      const iterator = messages(
        response.body,
        signal,
        mode === "openaicompatible" && stream,
      );
      const completed = (message) =>
        mode === "ollama"
          ? message.done === true
          : message.choices?.[0]?.finish_reason === "stop";
      const checked = (message) => {
        if (message.error) {
          throw message.error instanceof Error
            ? message.error
            : new Error(message.error);
        }
        return message;
      };
      if (!stream) {
        try {
          const { value } = await iterator.next();
          checked(value);
          if (!completed(value)) {
            throw new Error("Expected a completed response.");
          }
          return value;
        } finally {
          await iterator.return();
        }
      }
      return (async function* () {
        for await (const value of iterator) {
          checked(value);
          yield value;
          if (completed(value)) return;
          if (
            mode === "openaicompatible" && value.choices?.[0]?.finish_reason
          ) throw new Error("Expected a completed response.");
        }
        throw new Error("Did not receive done or success response in stream.");
      })();
    }
  }
  globalThis.Supabase = { ai: { Session } };
}
