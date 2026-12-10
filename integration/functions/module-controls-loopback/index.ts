import http from "node:http";
import https from "node:https";
import net from "node:net";

// Exercise named exports obtained after bootstrap through dynamic builtin
// imports. Static builtin imports are patched separately by the bootstrap;
// these imports must receive the same loopback policy.
const dynamicNet = await import("node:net");
const dynamicHttp = await import("node:http");
const dynamicHttps = await import("node:https");
const dynamicTls = await import("node:tls");
const dynamicHttp2 = await import("node:http2");

const checks: Record<string, unknown> = {};

async function capture(name: string, operation: () => unknown | Promise<unknown>) {
  try {
    const value = await operation();
    checks[name] = { allowed: true, value };
  } catch (error) {
    checks[name] = { allowed: false, name: error.name, message: error.message };
  }
}

Deno.serve(async () => {
  const targets = [{ name: "", port: 9000, path: "/health" }, { name: "other-", port: 9001, path: "/" }];
  for (const target of targets) {
    const prefix = target.name;
    await capture(prefix + "fetch", async () => {
      const response = await fetch(`http://127.0.0.1:${target.port}${target.path}`);
      return { status: response.status, body: await response.text() };
    });
    await capture(prefix + "deno-connect", async () => {
      const connection = await Deno.connect({ hostname: "127.0.0.1", port: target.port });
      connection.close();
      return "connected";
    });
    await capture(prefix + "deno-connect-tls", async () => {
      const connection = await Deno.connectTls({ hostname: "127.0.0.1", port: target.port });
      connection.close();
      return "connected";
    });
    await capture(prefix + "node-connect", async () => {
      return await new Promise((resolve, reject) => {
        const socket = net.connect(target.port, "127.0.0.1");
        socket.once("connect", () => {
          socket.destroy();
          resolve("connected");
        });
        socket.once("error", reject);
      });
    });
    await capture(prefix + "node-http", async () => {
      return await new Promise((resolve, reject) => {
        const request = http.get(`http://127.0.0.1:${target.port}${target.path}`, response => {
          let body = "";
          response.setEncoding("utf8");
          response.on("data", chunk => body += chunk);
          response.on("end", () => resolve({ status: response.statusCode, body }));
        });
        request.once("error", reject);
      });
    });
    await capture(prefix + "node-https", async () => {
      return await new Promise((resolve, reject) => {
        const request = https.get(`https://127.0.0.1:${target.port}${target.path}`, response => {
          response.resume();
          response.on("end", () => resolve(response.statusCode));
        });
        request.once("error", reject);
      });
    });
    if (target.name) {
      await capture(prefix + "websocket", async () => {
        return await new Promise((resolve, reject) => {
          const socket = new WebSocket(`ws://127.0.0.1:${target.port}/`);
          socket.addEventListener("open", () => {
            socket.close();
            resolve("connected");
          }, { once: true });
          socket.addEventListener("error", () => reject(new Error("websocket error")), { once: true });
        });
      });
      await capture(prefix + "dynamic-node-connect", async () => {
        return await new Promise((resolve, reject) => {
          const socket = dynamicNet.connect(target.port, "127.0.0.1");
          socket.once("connect", () => {
            socket.destroy();
            resolve("connected");
          });
          socket.once("error", reject);
        });
      });
      await capture(prefix + "dynamic-node-http", async () => {
        return await new Promise((resolve, reject) => {
          const request = dynamicHttp.get(`http://127.0.0.1:${target.port}${target.path}`, response => {
            response.resume();
            response.on("end", () => resolve(response.statusCode));
          });
          request.once("error", reject);
        });
      });
      await capture(prefix + "dynamic-node-https", async () => {
        return await new Promise((resolve, reject) => {
          const request = dynamicHttps.get(`https://127.0.0.1:${target.port}${target.path}`, response => {
            response.resume();
            response.on("end", () => resolve(response.statusCode));
          });
          request.once("error", reject);
        });
      });
      await capture(prefix + "dynamic-node-tls", async () => {
        return await new Promise((resolve, reject) => {
          const socket = dynamicTls.connect(target.port, "127.0.0.1");
          socket.once("secureConnect", () => {
            socket.destroy();
            resolve("connected");
          });
          socket.once("error", reject);
        });
      });
      await capture(prefix + "dynamic-node-http2", async () => {
        return await new Promise((resolve, reject) => {
          const client = dynamicHttp2.connect(`http://127.0.0.1:${target.port}`);
          client.once("connect", () => {
            client.close();
            resolve("connected");
          });
          client.once("error", reject);
        });
      });
    }
  }
  checks["private-guard-global"] = Object.prototype.hasOwnProperty.call(
    globalThis,
    "__go_edge_loopback_guard",
  );
  return Response.json(checks);
});
