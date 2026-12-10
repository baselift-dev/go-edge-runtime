const hostname = "dynamic-rebind.test";
const ttlSeconds = 1;
const dnsBindIPv4 = Deno.env.get("DNS_BIND_IPV4") ?? "0.0.0.0";
const controlBindIPv4 = Deno.env.get("DNS_CONTROL_BIND_IPV4") ?? "0.0.0.0";

type Mode = {
  type: 1 | 28;
  answer: string;
};

const modes: Record<string, Mode> = {
  public: { type: 1, answer: requiredEnv("DNS_PUBLIC_IPV4") },
  loopback_ipv4: { type: 1, answer: "127.0.0.2" },
  rfc1918: { type: 1, answer: requiredEnv("DNS_RFC1918_IPV4") },
  host: { type: 1, answer: requiredEnv("DNS_HOST_IPV4") },
  metadata: { type: 1, answer: "169.254.169.254" },
  loopback_ipv6: { type: 28, answer: "::1" },
  ula_ipv6: { type: 28, answer: requiredEnv("DNS_ULA_IPV6") },
};

let mode = "public";
let sequence = 0;
const queries: Record<string, unknown>[] = [];
const transitions: Record<string, unknown>[] = [{ sequence: 0, mode, ...modes[mode] }];

function requiredEnv(name: string): string {
  const value = Deno.env.get(name);
  if (!value) throw new Error(`missing ${name}`);
  return value;
}

function readName(packet: Uint8Array, offset: number): { name: string; offset: number } {
  const labels: string[] = [];
  while (offset < packet.length) {
    const length = packet[offset++];
    if (length === 0) return { name: labels.join(".").toLowerCase(), offset };
    if ((length & 0xc0) !== 0 || offset + length > packet.length) throw new Error("invalid DNS name");
    labels.push(new TextDecoder().decode(packet.slice(offset, offset + length)));
    offset += length;
  }
  throw new Error("unterminated DNS name");
}

function ipv4(value: string): Uint8Array {
  const bytes = value.split(".").map(Number);
  if (bytes.length !== 4 || bytes.some((part) => !Number.isInteger(part) || part < 0 || part > 255)) {
    throw new Error(`invalid IPv4 address ${value}`);
  }
  return Uint8Array.from(bytes);
}

function ipv6(value: string): Uint8Array {
  const sides = value.split("::");
  if (sides.length > 2) throw new Error(`invalid IPv6 address ${value}`);
  const left = sides[0] ? sides[0].split(":") : [];
  const right = sides.length === 2 && sides[1] ? sides[1].split(":") : [];
  const missing = 8 - left.length - right.length;
  if (missing < 0 || (sides.length === 1 && missing !== 0)) throw new Error(`invalid IPv6 address ${value}`);
  const words = [...left, ...Array(missing).fill("0"), ...right].map((word) => Number.parseInt(word || "0", 16));
  if (words.length !== 8 || words.some((word) => !Number.isInteger(word) || word < 0 || word > 0xffff)) {
    throw new Error(`invalid IPv6 address ${value}`);
  }
  const result = new Uint8Array(16);
  const view = new DataView(result.buffer);
  words.forEach((word, index) => view.setUint16(index * 2, word));
  return result;
}

function dnsResponse(packet: Uint8Array): Uint8Array {
  if (packet.length < 17) throw new Error("short DNS packet");
  const question = readName(packet, 12);
  if (question.offset + 4 > packet.length) throw new Error("short DNS question");
  const view = new DataView(packet.buffer, packet.byteOffset, packet.byteLength);
  const qtype = view.getUint16(question.offset);
  const qclass = view.getUint16(question.offset + 2);
  const selected = modes[mode];
  const answers = question.name === hostname && qclass === 1 && qtype === selected.type ? 1 : 0;
  const questionEnd = question.offset + 4;
  const rdata = answers ? (selected.type === 1 ? ipv4(selected.answer) : ipv6(selected.answer)) : new Uint8Array();
  const response = new Uint8Array(12 + (questionEnd - 12) + (answers ? 12 + rdata.length : 0));
  const output = new DataView(response.buffer);
  output.setUint16(0, view.getUint16(0));
  output.setUint16(2, 0x8500); // response, authoritative, recursion desired copied as unavailable
  output.setUint16(4, 1);
  output.setUint16(6, answers);
  response.set(packet.slice(12, questionEnd), 12);
  if (answers) {
    let offset = questionEnd;
    output.setUint16(offset, 0xc00c); offset += 2;
    output.setUint16(offset, selected.type); offset += 2;
    output.setUint16(offset, 1); offset += 2;
    output.setUint32(offset, ttlSeconds); offset += 4;
    output.setUint16(offset, rdata.length); offset += 2;
    response.set(rdata, offset);
  }
  sequence++;
  queries.push({
    sequence,
    timestamp: new Date().toISOString(),
    name: question.name,
    qtype: qtype === 1 ? "A" : qtype === 28 ? "AAAA" : String(qtype),
    mode,
    answer: answers ? selected.answer : null,
    ttl_seconds: answers ? ttlSeconds : null,
  });
  if (queries.length > 1000) queries.shift();
  return response;
}

async function serveUdp() {
  const socket = Deno.listenDatagram({ transport: "udp", hostname: dnsBindIPv4, port: 53 });
  for await (const [packet, address] of socket) {
    try {
      await socket.send(dnsResponse(packet), address);
    } catch (error) {
      console.error("dns-udp", error);
    }
  }
}

async function readExact(connection: Deno.Conn, length: number): Promise<Uint8Array | null> {
  const result = new Uint8Array(length);
  let offset = 0;
  while (offset < length) {
    const count = await connection.read(result.subarray(offset));
    if (count === null) return offset === 0 ? null : (() => { throw new Error("short DNS TCP packet"); })();
    offset += count;
  }
  return result;
}

async function serveTcpConnection(connection: Deno.Conn) {
  try {
    while (true) {
      const prefix = await readExact(connection, 2);
      if (prefix === null) return;
      const length = new DataView(prefix.buffer).getUint16(0);
      const packet = await readExact(connection, length);
      if (packet === null) throw new Error("missing DNS TCP packet");
      const response = dnsResponse(packet);
      const framed = new Uint8Array(response.length + 2);
      new DataView(framed.buffer).setUint16(0, response.length);
      framed.set(response, 2);
      await connection.write(framed);
    }
  } finally {
    connection.close();
  }
}

async function serveTcp() {
  const listener = Deno.listen({ hostname: dnsBindIPv4, port: 53 });
  for await (const connection of listener) serveTcpConnection(connection).catch((error) => console.error("dns-tcp", error));
}

function state() {
  return { hostname, ttl_seconds: ttlSeconds, mode, modes, transitions, queries };
}

Deno.serve({ hostname: controlBindIPv4, port: 8053 }, (request) => {
  const url = new URL(request.url);
  if (url.pathname === "/health") return new Response("ready");
  if (url.pathname === "/state") return Response.json(state());
  if (request.method === "POST" && url.pathname.startsWith("/mode/")) {
    const next = url.pathname.slice("/mode/".length);
    if (!(next in modes)) return new Response("unknown mode", { status: 400 });
    mode = next;
    transitions.push({ sequence: queries.length, mode, ...modes[mode], timestamp: new Date().toISOString() });
    return Response.json(state());
  }
  return new Response("not found", { status: 404 });
});

serveUdp();
serveTcp();
