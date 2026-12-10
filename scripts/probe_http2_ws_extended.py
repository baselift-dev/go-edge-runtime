#!/usr/bin/env python3
"""Additional HTTP/2 and WebSocket closure/subprotocol/slow-client cases."""

try:
    from scripts.release_images import image as release_image
except ModuleNotFoundError:
    from release_images import image as release_image

import argparse
import base64
import json
import os
import socket
import subprocess
import tempfile
import time
import urllib.request
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
NATIVE = release_image("native")
parser = argparse.ArgumentParser()
parser.add_argument("--go-image", default=release_image("go"))
parser.add_argument("--output", default="reports/http2-ws-extended.json")
args = parser.parse_args()


def docker(*argv, check=True, capture=False, timeout=60):
    return subprocess.run(["docker", *argv], check=check, capture_output=capture, text=True, timeout=timeout)


def image_id(ref):
    return docker("image", "inspect", ref, "--format", "{{.Id}}", capture=True).stdout.strip()


def port():
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        return sock.getsockname()[1]


def write_fixture(root):
    root.mkdir()
    (root / "index.ts").write_text(
        """Deno.serve(request => {
  const url = new URL(request.url);
  if (url.pathname === '/health') return new Response('ready');
  if (url.pathname === '/stream') {
    const chunks = Number(url.searchParams.get('chunks') ?? '8');
    return new Response(new ReadableStream({
      pull(controller) {
        if (this.i === undefined) this.i = 0;
        if (this.i++ >= chunks) return controller.close();
        controller.enqueue(new Uint8Array(8192).fill(65 + (this.i % 26)));
      },
    }));
  }
  if (url.pathname === '/slow') return new Promise(resolve => setTimeout(() => resolve(new Response('slow')), 5000));
  if (url.pathname === '/ws-protocol') {
    const {socket, response} = Deno.upgradeWebSocket(request, {protocol: 'chat'});
    socket.onopen = () => socket.send(socket.protocol);
    return response;
  }
  if (url.pathname === '/ws-close') {
    const {socket, response} = Deno.upgradeWebSocket(request);
    socket.onopen = () => socket.close(1008, 'policy');
    return response;
  }
  if (url.pathname === '/ws-echo') {
    const {socket, response} = Deno.upgradeWebSocket(request);
    socket.onmessage = event => socket.send(event.data);
    return response;
  }
  return new Response('unknown', {status: 404});
});
"""
    )


def websocket_handshake(sock, path, protocol=None):
    key = base64.b64encode(os.urandom(16)).decode()
    headers = (
        f"GET {path} HTTP/1.1\r\nHost: probe\r\nConnection: Upgrade\r\n"
        "Upgrade: websocket\r\nSec-WebSocket-Version: 13\r\n"
        f"Sec-WebSocket-Key: {key}\r\n"
    )
    if protocol:
        headers += f"Sec-WebSocket-Protocol: {protocol}\r\n"
    sock.sendall((headers + "\r\n").encode())
    raw = b""
    while b"\r\n\r\n" not in raw:
        raw += sock.recv(4096)
    head, rest = raw.split(b"\r\n\r\n", 1)
    return head.decode(errors="replace"), rest


def recv_frame(sock, initial=b""):
    data = bytearray(initial)
    while len(data) < 2:
        data.extend(sock.recv(4096))
    first, second = data[0], data[1]
    length = second & 0x7F
    need = 2
    if length == 126:
        need += 2
    elif length == 127:
        need += 8
    if second & 0x80:
        need += 4
    while len(data) < need:
        data.extend(sock.recv(4096))
    cursor = 2
    if length == 126:
        length = int.from_bytes(data[cursor:cursor + 2], "big")
        cursor += 2
    elif length == 127:
        length = int.from_bytes(data[cursor:cursor + 8], "big")
        cursor += 8
    mask = data[cursor:cursor + 4] if second & 0x80 else b""
    cursor += 4 if second & 0x80 else 0
    while len(data) < cursor + length:
        data.extend(sock.recv(4096))
    payload = bytes(data[cursor:cursor + length])
    if mask:
        payload = bytes(value ^ mask[i % 4] for i, value in enumerate(payload))
    return first & 0x0F, payload


def masked_frame(opcode, payload):
    mask = os.urandom(4)
    payload = bytes(payload)
    length = len(payload)
    if length < 126:
        prefix = bytes([0x80 | opcode, 0x80 | length])
    elif length < 65536:
        prefix = bytes([0x80 | opcode, 0xFE]) + length.to_bytes(2, "big")
    else:
        prefix = bytes([0x80 | opcode, 0xFF]) + length.to_bytes(8, "big")
    return prefix + mask + bytes(value ^ mask[i % 4] for i, value in enumerate(payload))


def curl(port_number, path):
    result = subprocess.run(
        ["curl", "-ksS", "--http2-prior-knowledge", "--max-time", "20",
         "-w", "\n_META_%{http_code} %{http_version}", f"http://127.0.0.1:{port_number}{path}"],
        capture_output=True, text=True,
    )
    body, meta = result.stdout.rsplit("\n_META_", 1)
    status, version = meta.split(" ", 1)
    return {"exit": result.returncode, "status": int(status), "version": version, "body": body, "stderr": result.stderr}


def request(port_number, path):
    with urllib.request.urlopen(f"http://127.0.0.1:{port_number}{path}", timeout=10) as response:
        return response.status, response.read()


def wait_health(port_number):
    deadline = time.monotonic() + 20
    while True:
        try:
            if request(port_number, "/health") == (200, b"ready"):
                return
        except Exception:
            pass
        if time.monotonic() > deadline:
            raise TimeoutError("health timeout")
        time.sleep(0.1)


def run_runtime(runtime, image, fixture):
    name = f"go-edge-http2-ws-extended-{runtime}-{os.getpid()}"
    public = port()
    rows = []
    docker(
        "run", "-d", "--init", "--name", name, "--network", "host", "--cpus", "2",
        "--memory", "1g", "--pids-limit", "256", "-v", f"{fixture}:/app/probe:ro", image,
        "start", "--ip", "127.0.0.1", "--port", str(public), "--main-service", "/app/probe",
        "--request-read-timeout", "1000", "--main-worker-request-idle-timeout", "1000",
    )
    try:
        wait_health(public)

        def case(name_, result, check):
            row = {"runtime": runtime, "image": image, "case": name_, "result": result, "pass": False}
            try:
                check(result)
                row["pass"] = True
            except Exception as error:
                row["error"] = str(error) or repr(error)
            rows.append(row)
            print("PASS" if row["pass"] else "FAIL", runtime, name_, row.get("error", ""), flush=True)

        with socket.create_connection(("127.0.0.1", public), timeout=5) as sock:
            head, rest = websocket_handshake(sock, "/ws-protocol", "chat")
            opcode, payload = recv_frame(sock, rest)
            case("ws-subprotocol", {"head": head, "opcode": opcode, "payload": payload.decode(errors="replace")},
                 lambda r: (assertion("101 Switching Protocols" in r["head"], r), assertion("sec-websocket-protocol: chat" in r["head"].lower(), r), assertion(r["payload"] == "chat", r)))

        with socket.create_connection(("127.0.0.1", public), timeout=5) as sock:
            head, rest = websocket_handshake(sock, "/ws-close")
            opcode, payload = recv_frame(sock, rest)
            code = int.from_bytes(payload[:2], "big") if len(payload) >= 2 else None
            case("ws-close-code", {"head": head, "opcode": opcode, "code": code, "reason": payload[2:].decode(errors="replace")},
                 lambda r: (assertion("101 Switching Protocols" in r["head"], r), assertion(r["opcode"] == 8 and r["code"] == 1008, r)))

        with socket.create_connection(("127.0.0.1", public), timeout=5) as sock:
            head, rest = websocket_handshake(sock, "/ws-echo")
            sock.sendall(masked_frame(2, b"\x00\x01\xfe\xff"))
            opcode, payload = recv_frame(sock, rest)
            sock.sendall(masked_frame(8, (1000).to_bytes(2, "big")))
            case("ws-binary-and-cancel", {"head": head, "opcode": opcode, "payload": list(payload)},
                 lambda r: (assertion("101 Switching Protocols" in r["head"], r), assertion(r["opcode"] == 2 and r["payload"] == [0, 1, 254, 255], r)))

        large = curl(public, "/stream?chunks=64")
        case("h2-large-flow", {**large, "body_bytes": len(large["body"])},
             lambda r: (assertion(r["exit"] == 0 and r["status"] == 200 and r["version"] == "2", r), assertion(r["body_bytes"] == 64 * 8192, r)))

        slow = subprocess.Popen(["curl", "-ksS", "--http2-prior-knowledge", "--max-time", "20", f"http://127.0.0.1:{public}/slow?cancel=1"], stdout=subprocess.PIPE, stderr=subprocess.PIPE)
        time.sleep(0.25)
        slow.terminate()
        slow.wait(timeout=5)
        health = request(public, "/health")
        case("h2-client-cancel", {"curl_exit": slow.returncode, "health": health[0], "body": health[1].decode()},
             lambda r: assertion(r["health"] == 200 and r["body"] == "ready", r))

        with socket.create_connection(("127.0.0.1", public), timeout=5) as sock:
            sock.sendall(b"G")
            time.sleep(1.4)
            try:
                sock.sendall(b"ET /health HTTP/1.1\r\nHost: probe\r\nConnection: close\r\n\r\n")
                value = sock.recv(4096)
                state = "open" if value else "closed"
            except (ConnectionError, OSError, socket.timeout):
                value = b""
                state = "closed"
        case("slowloris-head", {"state": state, "response": value.decode(errors="replace")},
             lambda r: assertion(r["state"] == "closed" or not r["response"].startswith("HTTP/1.1 200"), r))
    finally:
        try:
            logs = docker("logs", name, check=False, capture=True)
            for row in rows:
                row["logs_tail"] = (logs.stdout + logs.stderr)[-4000:]
        except Exception:
            pass
        docker("rm", "-f", name, check=False, capture=True)
    return rows


def assertion(condition, value):
    if not condition:
        raise AssertionError(value)


def main():
    output = Path(args.output)
    output.parent.mkdir(parents=True, exist_ok=True)
    images = {"native": NATIVE, "go": args.go_image}
    report = {
        "status": "running",
        "images": {runtime: image_id(ref) for runtime, ref in images.items()},
        "cases": [],
    }
    with tempfile.TemporaryDirectory(prefix="http2-ws-extended-", dir=ROOT / ".cache") as directory:
        fixture = Path(directory) / "main"
        write_fixture(fixture)
        for runtime, image in images.items():
            report["cases"].extend(run_runtime(runtime, image, fixture))
            output.write_text(json.dumps(report, indent=2) + "\n")
    report["status"] = "passed" if len(report["cases"]) == 12 and all(row["pass"] for row in report["cases"]) else "failed"
    output.write_text(json.dumps(report, indent=2) + "\n")
    return 0 if report["status"] == "passed" else 1


if __name__ == "__main__":
    raise SystemExit(main())
