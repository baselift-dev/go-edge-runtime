import { dependencyValues } from "./dependency.ts";

const read = () => {
  try {
    return Deno.readTextFileSync("asset.txt").trim();
  } catch (error) {
    return error.name;
  }
};
const mode = Deno.env.get("MODE");
const trialNonce = Deno.env.get("TRIAL_NONCE") ?? "";
const instanceId = crypto.randomUUID();
const values = [
  ...dependencyValues,
  ["initial", read()],
  ["private-begin", typeof globalThis.__go_edge_begin_runtime_init],
  ["private-query", typeof globalThis.__go_edge_is_runtime_init],
  ["edge-main-module", EdgeRuntime.mainModule],
  ["deno-main-module-matches", Deno.mainModule === import.meta.url],
];

if (mode === "microtasks") {
  queueMicrotask(() => values.push(["queue-microtask", read()]));
  await Promise.resolve();
  values.push(["resolved-await", read()]);
  await new Promise((resolve) => queueMicrotask(resolve));
  values.push(["queued-await", read()]);
} else if (mode === "io") {
  await Deno.readTextFile("asset.txt");
  values.push(["io-await", read()]);
} else if (mode === "crypto") {
  const pending = crypto.subtle.digest("SHA-256", new Uint8Array([1, 2, 3]));
  values.push(["crypto-call", read()]);
  await pending;
  values.push(["crypto-await", read()]);
  if (trialNonce) {
    values.push(["trial-nonce", trialNonce]);
    values.push(["instance-id", instanceId]);
  }
} else if (mode === "crypto-reject") {
  const pending = crypto.subtle.digest("INVALID", new Uint8Array());
  values.push(["crypto-reject-call", read()]);
  try {
    await pending;
    values.push(["crypto-reject-error", "fulfilled"]);
  } catch (error) {
    values.push(["crypto-reject-error", error.name]);
  }
  values.push(["crypto-reject-await", read()]);
} else if (mode === "crypto-order") {
  const order: string[] = [];
  const pending = crypto.subtle.digest("INVALID", new Uint8Array());
  pending.catch(() => order.push("rejection"));
  queueMicrotask(() => order.push("queued"));
  await new Promise((resolve) => setTimeout(resolve, 0));
  values.push(["crypto-order", order]);
  values.push(["crypto-order-await", read()]);
} else if (mode === "crypto-surface") {
  const names = [
    "decrypt",
    "deriveBits",
    "deriveKey",
    "digest",
    "encrypt",
    "exportKey",
    "generateKey",
    "importKey",
    "sign",
    "unwrapKey",
    "verify",
    "wrapKey",
  ];
  const prototype = Object.getPrototypeOf(crypto.subtle);
  values.push(["crypto-surface", names.map((name) => {
    const descriptor = Object.getOwnPropertyDescriptor(prototype, name);
    return [
      name,
      descriptor?.value?.name,
      descriptor?.value?.length,
      descriptor?.writable,
      descriptor?.enumerable,
      descriptor?.configurable,
    ];
  })]);
  const receiverChecks = names.map((name) =>
    Reflect.apply(crypto.subtle[name], {}, [])
  );
  values.push(["crypto-brand-call", read()]);
  values.push(["crypto-brand-errors", await Promise.all(receiverChecks.map(
    async (pending) => {
      try {
        await pending;
        return "fulfilled";
      } catch (error) {
        return error.name;
      }
    },
  ))]);
  values.push(["crypto-brand-await", read()]);
} else if (mode === "crypto-unhandled") {
  const unhandled = [];
  const observe = (event) => {
    unhandled.push(event.reason?.name ?? String(event.reason));
    event.preventDefault();
  };
  addEventListener("unhandledrejection", observe);
  crypto.subtle.digest("INVALID", new Uint8Array());
  values.push(["crypto-unhandled-call", read()]);
  await new Promise((resolve) => setTimeout(resolve, 0));
  removeEventListener("unhandledrejection", observe);
  values.push(["crypto-unhandled-events", unhandled]);
  values.push(["crypto-unhandled-await", read()]);
} else if (mode === "crypto-request") {
  values.push(["crypto-request-init", read()]);
} else if (mode === "data-fetch") {
  await fetch("data:text/plain,ready");
  values.push(["data-fetch-await", read()]);
} else if (mode === "network-fast") {
  await fetch("http://127.0.0.1:9000/health");
  values.push(["network-fast-await", read()]);
} else if (mode === "network-delay") {
  await fetch("http://127.0.0.1:9000/delay");
  values.push(["network-delay-await", read()]);
} else if (mode === "timer-scheduled") {
  const pending = new Promise((resolve) => setTimeout(resolve, 0));
  values.push(["after-timer-scheduled", read()]);
  await pending;
  values.push(["timer-await", read()]);
} else if (mode === "timer" || mode === "timer-warn") {
  await new Promise((resolve) => setTimeout(resolve, 0));
  values.push(["timer-await", read()]);
} else {
  throw new Error(`unknown mode ${mode}`);
}

Deno.serve(async () => {
  if (mode === "crypto-request") {
    values.push(["crypto-request-before", read()]);
    const pending = crypto.subtle.digest("SHA-256", new Uint8Array([1, 2, 3]));
    values.push(["crypto-request-promise", pending instanceof Promise]);
    const digest = Array.from(new Uint8Array(await pending), (value) =>
      value.toString(16).padStart(2, "0")
    ).join("");
    values.push(["crypto-request-digest", digest]);
    values.push(["crypto-request-after", read()]);
  }
  return Response.json(values);
});
