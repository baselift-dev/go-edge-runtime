const MAGIC = new TextEncoder().encode("GEF1");
const VERSION = 2;
const HANDSHAKE = 0;
const RESPONSE = 1;
const BODY = 2;
const END = 3;
const REQUEST_BODY = 4;
const REQUEST_END = 5;
const REQUEST_HAS_BODY = 1;
const REQUEST_INLINE_BODY = 2;
const INLINE_BODY_LIMIT = 64 << 10;
const REQUEST_HEADER = 12;
const MAX_FRAME = 1 << 20;
const MAX_BUFFERED_RESPONSE = 256 << 10;

const encoder = new TextEncoder();
const decoder = new TextDecoder();

function readU16(bytes, offset) {
  return (bytes[offset] << 8) | bytes[offset + 1];
}
function readU32(bytes, offset) {
  return (((bytes[offset] << 24) >>> 0) |
    (bytes[offset + 1] << 16) |
    (bytes[offset + 2] << 8) |
    bytes[offset + 3]) >>> 0;
}
function putU16(bytes, offset, value) {
  bytes[offset] = (value >>> 8) & 255;
  bytes[offset + 1] = value & 255;
}
function putU32(bytes, offset, value) {
  bytes[offset] = (value >>> 24) & 255;
  bytes[offset + 1] = (value >>> 16) & 255;
  bytes[offset + 2] = (value >>> 8) & 255;
  bytes[offset + 3] = value & 255;
}
async function writeAll(conn, bytes) {
  let offset = 0;
  while (offset < bytes.length) {
    const n = await conn.write(bytes.subarray(offset));
    if (!n) throw new Error("framed transport write failed");
    offset += n;
  }
}
async function readExactInto(conn, target) {
  let offset = 0;
  while (offset < target.length) {
    const n = await conn.read(target.subarray(offset));
    if (n === null) throw new Error("framed transport closed");
    if (!n) continue;
    offset += n;
  }
  return target;
}
async function readFrame(conn, slot) {
  await readExactInto(conn, slot.frameHeader);
  const size = readU32(slot.frameHeader, 1);
  if (size > MAX_FRAME) throw new Error("framed response is too large");
  const payload = new Uint8Array(size);
  await readExactInto(conn, payload);
  return { type: slot.frameHeader[0], payload };
}
function grow(buffer) {
  return new Uint8Array(Math.min(MAX_FRAME + 4, Math.max(buffer.length * 2, 4096)));
}
function putStringAt(buffer, offset, field, value, fieldBytes) {
  const result = encoder.encodeInto(value, buffer.subarray(offset));
  if (result.read !== value.length) return -1;
  if (fieldBytes === 2) {
    if (result.written > 0xffff) return -1;
    putU16(buffer, field, result.written);
  } else {
    putU32(buffer, field, result.written);
  }
  return offset + result.written;
}
function tryEncodeRequest(buffer, worker, method, url, headers, hasBody, inlineBody) {
  let offset = 4 + REQUEST_HEADER; // The request payload length is filled after encoding.
  let next = putStringAt(buffer, offset, 4, worker, 2);
  if (next < 0) return -1;
  offset = next;
  next = putStringAt(buffer, offset, 6, method, 2);
  if (next < 0) return -1;
  offset = next;
  next = putStringAt(buffer, offset, 8, url, 4);
  if (next < 0) return -1;
  offset = next;
  const countOffset = 12;
  let count = 0;
  for (const [name, value] of headers) {
    if (++count > 0xffff) return -1;
    const headerOffset = offset;
    next = putStringAt(buffer, headerOffset + 6, headerOffset, name, 2);
    if (next < 0) return -1;
    offset = next;
    next = putStringAt(buffer, offset, headerOffset + 2, value, 4);
    if (next < 0) return -1;
    offset = next;
  }
  if (offset - 4 > MAX_FRAME || count > 0xffff) return -1;
  putU16(buffer, countOffset, count);
  let flags = hasBody ? REQUEST_HAS_BODY : 0;
  if (inlineBody) flags |= REQUEST_INLINE_BODY;
  putU16(buffer, countOffset + 2, flags);
  if (inlineBody) {
    if (offset + inlineBody.byteLength > buffer.length) return -1;
    buffer.set(inlineBody, offset);
    offset += inlineBody.byteLength;
  }
  putU32(buffer, 0, offset - 4);
  return offset;
}
function encodeRequest(slot, worker, method, url, headers, hasBody, inlineBody) {
  let buffer = slot.requestBuffer;
  for (;;) {
    const size = tryEncodeRequest(buffer, worker, method, url, headers, hasBody, inlineBody);
    if (size >= 0) {
      slot.requestBuffer = buffer;
      return buffer.subarray(0, size);
    }
    if (buffer.length >= MAX_FRAME + 4) throw new Error("framed request is too large");
    buffer = grow(buffer);
  }
}
function requestFrame(kind, bytes = new Uint8Array()) {
  const frame = new Uint8Array(5 + bytes.byteLength);
  putU32(frame, 0, 1 + bytes.byteLength);
  frame[4] = kind;
  frame.set(bytes, 5);
  return frame;
}

async function writeRequestBody(conn, body, signal) {
  if (!body) {
    await writeAll(conn, requestFrame(REQUEST_END));
    return;
  }
  const reader = body.getReader();
  let abortListener;
  let aborted;
  try {
    if (signal) {
      aborted = new Promise((_, reject) => {
        abortListener = () => reject(signal.reason);
        signal.addEventListener("abort", abortListener, { once: true });
      });
    }
    for (;;) {
      const result = aborted ? await Promise.race([reader.read(), aborted]) : await reader.read();
      if (result.done) break;
      const value = result.value instanceof Uint8Array ? result.value : new Uint8Array(result.value);
      for (let offset = 0; offset < value.byteLength;) {
        const length = Math.min(MAX_FRAME - 1, value.byteLength - offset);
        await writeAll(conn, requestFrame(REQUEST_BODY, value.subarray(offset, offset + length)));
        offset += length;
      }
    }
    await writeAll(conn, requestFrame(REQUEST_END));
  } finally {
    if (abortListener) signal.removeEventListener("abort", abortListener);
    try { reader.releaseLock(); } catch { /* the stream may already be closed */ }
  }
}

async function handshake(conn, slot, token) {
  const tokenBytes = encoder.encode(token);
  if (tokenBytes.length > 65535) throw new Error("framed token is too large");
  const hello = new Uint8Array(7 + tokenBytes.length);
  hello.set(MAGIC, 0);
  hello[4] = VERSION;
  putU16(hello, 5, tokenBytes.length);
  hello.set(tokenBytes, 7);
  await writeAll(conn, hello);
  const frame = await readFrame(conn, slot);
  if (frame.type !== HANDSHAKE || decoder.decode(frame.payload) !== "ok") {
    throw new Error("framed handshake rejected");
  }
}
// With asList, headers is a header list of [name, value] pairs for
// makeResponse rather than a Headers object.
function decodeResponseHeader(payload, asList = false) {
  if (payload.length < 4) throw new Error("short framed response metadata");
  const status = readU16(payload, 0);
  const encodedCount = readU16(payload, 2);
  const buffered = (encodedCount & 0x8000) !== 0;
  const count = encodedCount & 0x7fff;
  const headers = asList ? [] : new Headers();
  let contentLength = -1;
  let offset = 4;
  for (let i = 0; i < count; i++) {
    if (offset + 6 > payload.length) throw new Error("truncated framed response header");
    const nameLength = readU16(payload, offset);
    offset += 2;
    const valueLength = readU32(payload, offset);
    offset += 4;
    if (offset + nameLength + valueLength > payload.length) {
      throw new Error("truncated framed response metadata");
    }
    const name = decoder.decode(payload.subarray(offset, offset + nameLength));
    offset += nameLength;
    const value = decoder.decode(payload.subarray(offset, offset + valueLength));
    offset += valueLength;
    if (asList) {
      headers[headers.length] = [name, value];
      if (nameLength === 14 && name.toLowerCase() === "content-length") contentLength = Number(value);
    } else {
      headers.append(name, value);
    }
  }
  if (offset !== payload.length) throw new Error("trailing framed response metadata");
  if (!asList) {
    const lengthHeader = headers.get("content-length");
    if (lengthHeader !== null) contentLength = Number(lengthHeader);
  }
  return { status, headers, buffered, contentLength };
}
// The status, buffered flag and Content-Length of a response, without building
// a Headers object.
function decodeResponseSummary(payload) {
  if (payload.length < 4) throw new Error("short framed response metadata");
  const encodedCount = readU16(payload, 2);
  const count = encodedCount & 0x7fff;
  let contentLength = -1;
  let offset = 4;
  for (let i = 0; i < count; i++) {
    if (offset + 6 > payload.length) throw new Error("truncated framed response header");
    const nameLength = readU16(payload, offset);
    const valueLength = readU32(payload, offset + 2);
    offset += 6;
    if (offset + nameLength + valueLength > payload.length) {
      throw new Error("truncated framed response metadata");
    }
    if (nameLength === 14 &&
        decoder.decode(payload.subarray(offset, offset + 14)).toLowerCase() === "content-length") {
      const value = Number(decoder.decode(payload.subarray(offset + 14, offset + 14 + valueLength)));
      if (Number.isSafeInteger(value) && value >= 0) contentLength = value;
    }
    offset += nameLength + valueLength;
  }
  if (offset !== payload.length) throw new Error("trailing framed response metadata");
  return { status: readU16(payload, 0), buffered: (encodedCount & 0x8000) !== 0, contentLength };
}
function decodeNativeFrame(payload) {
  if (payload.length < 5) throw new Error("short native framed response");
  const type = payload[0];
  const size = readU32(payload, 1);
  if (size > MAX_FRAME || size + 5 !== payload.length) {
    throw new Error("invalid native framed response length");
  }
  return { type, payload: payload.subarray(5) };
}
class Slot {
  constructor() {
    this.busy = false;
    this.conn = null;
    this.nativeRid = null;
    this.frameHeader = new Uint8Array(5);
    this.requestBuffer = new Uint8Array(8192);
  }
  close(nativeOps) {
    try { this.conn?.close(); } catch { /* already closed */ }
    this.conn = null;
    if (this.nativeRid !== null) {
      try { nativeOps?.close(this.nativeRid); } catch { /* already closed */ }
      this.nativeRid = null;
    }
  }
}

// makeResponse(status, headerList, body), when given, builds request()'s
// responses from header lists instead of Headers objects.
export function createFramedTransport(rawURL, native, token, size = 16, nativeOps = null, makeResponse = null) {
  const parsed = new URL(rawURL);
  // unix:///path names the host's private Unix socket; tcp://host:port the
  // loopback fallback.
  const unixPath = parsed.protocol === "unix:" ? parsed.pathname : null;
  const slots = Array.from({ length: size }, () => new Slot());
  const waiters = [];

  const acquire = async () => {
    for (;;) {
      const slot = slots.find((candidate) => !candidate.busy);
      if (slot) {
        slot.busy = true;
        return slot;
      }
      await new Promise((resolve) => waiters.push(resolve));
    }
  };
  const tryAcquire = () => {
    const slot = slots.find((candidate) => !candidate.busy);
    if (slot) slot.busy = true;
    return slot ?? null;
  };
  const release = (slot) => {
    if (!slot.busy) return;
    slot.busy = false;
    waiters.shift()?.();
  };
  const connect = async (slot, useNativeOps) => {
    if (useNativeOps) {
      if (slot.nativeRid === null) {
        slot.nativeRid = unixPath === null
          ? await nativeOps.connect(parsed.hostname, Number(parsed.port), token)
          : await nativeOps.connectUnix(unixPath, token);
      }
      return null;
    }
    if (!slot.conn) {
      if (unixPath !== null) {
        slot.conn = await native.connect({ transport: "unix", path: unixPath });
      } else {
        slot.conn = await native.connect({
          hostname: parsed.hostname,
          port: Number(parsed.port),
        });
        // Deno.connect leaves Nagle enabled. A streamed body ends with a small
        // tail chunk or REQUEST_END frame that would otherwise wait for the
        // host's 40 ms delayed ACK. The native op sets the same option.
        slot.conn.setNoDelay(true);
      }
      await handshake(slot.conn, slot, token);
    }
    return slot.conn;
  };

  return {
    // A control RPC needs only the reply's status and bytes. call() sends an
    // encoded body inline and returns { status, body } without the Headers,
    // Request body copy and Response objects that request() builds. It needs
    // the native ops. With noWait, a call that finds every slot busy returns
    // null rather than queueing; the caller takes its HTTP path. Busy is an
    // expected outcome under load, so it is not an Error with a stack trace.
    async call({ worker, method, url, body, signal, noWait = false }) {
      const slot = noWait ? tryAcquire() : await acquire();
      if (!slot) return null;
      let sent = false;
      let abort;
      try {
        await connect(slot, true);
        if (signal?.aborted) throw signal.reason;
        abort = () => slot.close(nativeOps);
        signal?.addEventListener("abort", abort, { once: true });
        const headers = body === null ? [] : [
          ["content-type", "application/json"],
          ["content-length", `${body.byteLength}`],
        ];
        const encoded = encodeRequest(slot, worker, method, url, headers, body !== null, body);
        sent = true;
        const first = decodeNativeFrame(await nativeOps.start(slot.nativeRid, encoded.subarray(4)));
        if (first.type !== RESPONSE) throw new Error("invalid native response header");
        const { status, buffered, contentLength } = decodeResponseSummary(first.payload);
        let reply;
        if (nativeOps.readAll && (buffered || (contentLength >= 0 && contentLength <= MAX_BUFFERED_RESPONSE))) {
          reply = await nativeOps.readAll(slot.nativeRid);
        } else {
          const chunks = [];
          let size = 0;
          for (;;) {
            const frame = decodeNativeFrame(await nativeOps.read(slot.nativeRid));
            if (frame.type === END) break;
            if (frame.type !== BODY) throw new Error("invalid native response body");
            chunks.push(frame.payload);
            size += frame.payload.length;
          }
          reply = new Uint8Array(size);
          let offset = 0;
          for (const chunk of chunks) {
            reply.set(chunk, offset);
            offset += chunk.length;
          }
        }
        signal?.removeEventListener("abort", abort);
        release(slot);
        return { status, body: reply };
      } catch (error) {
        slot.close(nativeOps);
        signal?.removeEventListener("abort", abort);
        release(slot);
        error.beforeSend = !sent;
        throw error;
      }
    },
    // noWait: reject with beforeSend instead of queueing when every slot is
    // busy, so the caller can take its HTTP path rather than wait.
    async request({ worker, method, url, headers, body, signal, noWait = false }) {
      const slot = noWait ? tryAcquire() : await acquire();
      if (!slot) {
        const error = new Error("framed transport is busy");
        error.beforeSend = true;
        throw error;
      }
      let sent = false;
      let released = false;
      let abort;
      const releaseOnce = () => {
        if (!released) {
          released = true;
          release(slot);
        }
      };
      let header;
      const respond = (responseBody) => makeResponse !== null
        ? makeResponse(header.status, header.headers, responseBody)
        : new Response(responseBody, { status: header.status, headers: header.headers });
      try {
        const hasBody = body !== null;
        let inlineBody = null;
        if (hasBody) {
          const rawLength = headers.get("content-length");
          const contentLength = rawLength === null ? -1 : Number(rawLength);
          if (Number.isSafeInteger(contentLength) && contentLength >= 0 && contentLength <= INLINE_BODY_LIMIT) {
            inlineBody = new Uint8Array(await new Response(body).arrayBuffer());
            // The source stream is consumed; do not fall back to the HTTP path
            // after a framed connection error and attempt to replay it.
            sent = true;
          }
        }
        // An inline body travels inside the request frame, which the native
        // start op writes whole; only a streamed body needs the JS socket.
        const useNativeOps = nativeOps && (!hasBody || inlineBody !== null);
        const conn = await connect(slot, useNativeOps);
        if (signal?.aborted) throw signal.reason;
        abort = () => slot.close(nativeOps);
        signal?.addEventListener("abort", abort, { once: true });
        const encoded = encodeRequest(slot, worker, method, url, headers, hasBody, inlineBody);
        if (useNativeOps) {
          sent = true;
          // encodeRequest includes the four-byte request-frame length for the
          // JS socket writer; the native op writes that envelope itself.
          const first = decodeNativeFrame(
            await nativeOps.start(slot.nativeRid, encoded.subarray(4)),
          );
          if (first.type !== RESPONSE) throw new Error("invalid native response header");
          header = decodeResponseHeader(first.payload, makeResponse !== null);
          if (header.status === 204 || header.status === 205 || header.status === 304) {
            for (;;) {
              const frame = decodeNativeFrame(await nativeOps.read(slot.nativeRid));
              if (frame.type === END) break;
              if (frame.type !== BODY) throw new Error("invalid native no-body response");
            }
            signal?.removeEventListener("abort", abort);
            releaseOnce();
            return respond(null);
          }
          const contentLength = header.contentLength;
          if (nativeOps.readAll && (header.buffered ||
              (Number.isSafeInteger(contentLength) && contentLength >= 0 &&
                contentLength <= MAX_BUFFERED_RESPONSE))) {
            // The host sends a finite small body together with its metadata,
            // so it is already in flight. A byte-backed Response lets Deno.serve
            // send it without pumping a JS stream; a read failure keeps the
            // streaming contract (fetch resolves, body errors).
            let body;
            try {
              body = await nativeOps.readAll(slot.nativeRid);
            } catch (error) {
              slot.close(nativeOps);
              signal?.removeEventListener("abort", abort);
              releaseOnce();
              const failed = new ReadableStream({ start(controller) { controller.error(error); } });
              return respond(failed);
            }
            signal?.removeEventListener("abort", abort);
            releaseOnce();
            return respond(body);
          }
          const stream = new ReadableStream({
            async pull(controller) {
              try {
                const frame = decodeNativeFrame(await nativeOps.read(slot.nativeRid));
                if (frame.type === BODY) {
                  controller.enqueue(frame.payload);
                  return;
                }
                if (frame.type !== END) throw new Error("invalid native response body");
                controller.close();
                signal?.removeEventListener("abort", abort);
                releaseOnce();
              } catch (error) {
                slot.close(nativeOps);
                signal?.removeEventListener("abort", abort);
                releaseOnce();
                controller.error(error);
              }
            },
            cancel() {
              slot.close(nativeOps);
              signal?.removeEventListener("abort", abort);
              releaseOnce();
            },
          });
          return respond(stream);
        }
        await writeAll(conn, encoded);
        sent = true;
        if (hasBody && !inlineBody) await writeRequestBody(conn, body, signal);
        const first = await readFrame(conn, slot);
        if (first.type !== RESPONSE) throw new Error("invalid framed response header");
        header = decodeResponseHeader(first.payload, makeResponse !== null);
        if (header.status === 204 || header.status === 205 || header.status === 304) {
          for (;;) {
            const frame = await readFrame(conn, slot);
            if (frame.type === END) break;
            if (frame.type !== BODY) throw new Error("invalid framed no-body response");
          }
          signal?.removeEventListener("abort", abort);
          releaseOnce();
          return respond(null);
        }
        const stream = new ReadableStream({
          async pull(controller) {
            try {
              const frame = await readFrame(conn, slot);
              if (frame.type === BODY) {
                controller.enqueue(frame.payload);
                return;
              }
              if (frame.type !== END) throw new Error("invalid framed response body");
              controller.close();
              signal?.removeEventListener("abort", abort);
              releaseOnce();
            } catch (error) {
              slot.close(nativeOps);
              signal?.removeEventListener("abort", abort);
              releaseOnce();
              controller.error(error);
            }
          },
          cancel() {
            slot.close(nativeOps);
            signal?.removeEventListener("abort", abort);
            releaseOnce();
          },
        });
        return respond(stream);
      } catch (error) {
        slot.close(nativeOps);
        signal?.removeEventListener("abort", abort);
        releaseOnce();
        error.beforeSend = !sent;
        throw error;
      }
    },
  };
}
