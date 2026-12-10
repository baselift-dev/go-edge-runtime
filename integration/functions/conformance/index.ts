import { createHash } from "node:crypto";
let counter = 0;
let background = "pending";
let loaded = false;
addEventListener("load", () => { loaded = true; });

Deno.serve(async (req: Request) => {
  const url = new URL(req.url);
  const op = url.pathname.split("/")[2] ?? "echo";
  switch (op) {
    case "echo": return Response.json({ method: req.method, path: url.pathname, query: url.search, body: await req.text(), testHeader: req.headers.get("x-test") });
    case "binary": return new Response(await req.arrayBuffer(), { headers: { "content-type": "application/octet-stream" } });
    case "body-digest": { const body = new Uint8Array(await req.arrayBuffer()); return Response.json({ size: body.byteLength, sha256: createHash("sha256").update(body).digest("hex") }); }
    case "upload-stream": return new Response(await req.text());
    case "headers": { const headers = new Headers({ "x-custom": "value" }); headers.append("set-cookie", "a=1; Path=/"); headers.append("set-cookie", "b=2; HttpOnly"); return new Response("cookies", { headers }); }
    case "null": return new Response(null, { status: Number(url.searchParams.get("status") ?? 204) });
    case "redirect": return new Response("redirect-body", { status: 302, headers: { location: "/hello" } });
    case "env": return Response.json({ allowed: Deno.env.get("ALLOWED_VALUE"), secret: Deno.env.get("MAIN_ONLY_SECRET") ?? null, engine: Deno.env.get("DENO_DIR") ?? null });
    case "crypto": { const digest = await crypto.subtle.digest("SHA-256", new TextEncoder().encode("supabase")); return Response.json({ web: Array.from(new Uint8Array(digest), (b) => b.toString(16).padStart(2, "0")).join(""), node: createHash("sha256").update("supabase").digest("hex") }); }
    case "wasm": { const code = new Uint8Array([0,97,115,109,1,0,0,0,1,7,1,96,2,127,127,1,127,3,2,1,0,7,7,1,3,97,100,100,0,0,10,9,1,7,0,32,0,32,1,106,11]); const { instance } = await WebAssembly.instantiate(code); return Response.json({ sum: (instance.exports.add as Function)(20,22) }); }
    case "multipart": { const form = await req.formData(); const file = form.get("file") as File; return Response.json({ field: form.get("field"), name: file?.name, type: file?.type, content: file ? await file.text() : null }); }
    case "stream": { let i = 0; return new Response(new ReadableStream({ async pull(controller) { await new Promise((r) => setTimeout(r, 40)); controller.enqueue(new TextEncoder().encode(`chunk-${i}\n`)); if (++i === 4) controller.close(); } }), { headers: { "content-type": "text/event-stream" } }); }
    case "backpressure": {
      const chunks = Math.min(256, Math.max(1, Number(url.searchParams.get("chunks") ?? 128)));
      const chunkSize = 64 * 1024;
      let index = 0;
      return new Response(new ReadableStream({
        pull(controller) {
          if (index === chunks) {
            controller.close();
            return;
          }
          controller.enqueue(Uint8Array.from({ length: chunkSize }, (_, offset) => (index + offset) % 251));
          index++;
        },
      }), { headers: { "content-type": "application/octet-stream", "x-chunks": String(chunks) } });
    }
    case "ws-headers": { const {socket,response}=Deno.upgradeWebSocket(req); socket.onopen=()=>socket.send(JSON.stringify({cookie:req.headers.get("cookie"),auth:req.headers.get("authorization"),custom:req.headers.get("x-test")})); return response; }
    case "forwarded": return Response.json({forwarded:req.headers.get("forwarded"),xff:req.headers.get("x-forwarded-for"),xfh:req.headers.get("x-forwarded-host"),xfp:req.headers.get("x-forwarded-proto")});
    case "ws": { const { socket, response } = Deno.upgradeWebSocket(req); socket.onmessage = (event) => socket.send(event.data); return response; }
    case "state": return Response.json({ counter: ++counter, loaded });
    case "background": { if (url.searchParams.has("start")) { background = "pending"; EdgeRuntime.waitUntil(new Promise((r) => setTimeout(r, 200)).then(() => { background = "done"; })); } return new Response(background); }
    case "tmp": { await Deno.writeTextFile("/tmp/parity-test.txt", "temporary"); const text = await Deno.readTextFile("/tmp/parity-test.txt"); await Deno.remove("/tmp/parity-test.txt"); return new Response(text); }
    case "command": { try { await new Deno.Command("echo", { args: ["bad"] }).output(); return new Response("allowed"); } catch (error) { return new Response(error.message); } }
    case "sleep": await new Promise((r) => setTimeout(r, Number(url.searchParams.get("ms") ?? 100))); return new Response("awake");
    case "spin": while (true) { Math.sqrt(Math.random()); }
    case "error": throw new Error("intentional-request-error");
    default: return new Response("Not Found", { status: 404 });
  }
});
