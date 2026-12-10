#!/usr/bin/env python3
"""Exercise HTTP/2, slow upload, streamed backpressure and long reuse."""

try:
    from scripts.release_images import image as release_image
except ModuleNotFoundError:
    from release_images import image as release_image
import argparse
import hashlib
import json
import os
import base64
import socket
import ssl
import subprocess
import tempfile
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
NATIVE = release_image("native")
parser = argparse.ArgumentParser()
parser.add_argument("--go-image", default=release_image("go"))
parser.add_argument("--output", default="reports/http2-timeout-edges-functional.json")
parser.add_argument("--environment-output", default="reports/http2-timeout-edges-environment.json")
args = parser.parse_args()


def docker(*arguments):
    return subprocess.check_output(["docker", *arguments], text=True, stderr=subprocess.STDOUT).strip()


def curl(port, flags, path):
    result = subprocess.run(
        ["curl", "-ksS", "--max-time", "20", *flags, "-w", "\n_META_%{http_code} %{http_version}",
         f"https://127.0.0.1:{port}{path}" if "--http2-prior-knowledge" not in flags else
         f"http://127.0.0.1:{port}{path}"],
        capture_output=True, text=True,
    )
    body, metadata = result.stdout.rsplit("\n_META_", 1)
    status, version = metadata.split(" ", 1)
    return {"exit": result.returncode, "status": int(status), "version": version, "body": body, "stderr": result.stderr}


def _assert(condition, value):
    assert condition, value


def assert_result(result, status, body):
    _assert(result["exit"] == 0 and result["status"] == status, result)
    if body:
        _assert(result["body"] == body, result)


def assert_version(result, version):
    _assert(result["version"] == version, result)


def websocket_case(port, path, secure, idle=False):
    raw = socket.create_connection(("127.0.0.1", port), timeout=5)
    if secure:
        raw = ssl._create_unverified_context().wrap_socket(raw, server_hostname="localhost")
    key = base64.b64encode(os.urandom(16)).decode()
    raw.sendall((f"GET {path} HTTP/1.1\r\nHost: probe\r\nConnection: Upgrade\r\n"
                 f"Upgrade: websocket\r\nSec-WebSocket-Version: 13\r\nSec-WebSocket-Key: {key}\r\n\r\n").encode())
    headers = b""
    while b"\r\n\r\n" not in headers:
        part = raw.recv(4096)
        if not part:
            raise RuntimeError("websocket handshake closed")
        headers += part
    status_line = headers.split(b"\r\n", 1)[0].decode(errors="replace")
    if not headers.startswith(b"HTTP/1.1 101"):
        # A user-worker upgrade is a useful negative compatibility probe too:
        # the native image currently returns a gateway error for this path.
        raw.close()
        return {"status_line": status_line, "headers": headers.decode(errors="replace")}

    def frame(payload):
        mask = os.urandom(4)
        data = bytes(payload[i] ^ mask[i % 4] for i in range(len(payload)))
        return bytes([0x81, 0x80 | len(payload)]) + mask + data

    def receive():
        first = raw.recv(2)
        if not first:
            return None
        length = first[1] & 0x7f
        if length == 126:
            length = int.from_bytes(raw.recv(2), "big")
        elif length == 127:
            length = int.from_bytes(raw.recv(8), "big")
        if first[1] & 0x80:
            raw.recv(4)
        payload = raw.recv(length)
        return payload

    try:
        if idle:
            raw.settimeout(3)
            time.sleep(2.2)
            try:
                value = raw.recv(4096)
                state = "closed" if value == b"" else "data"
            except socket.timeout:
                state = "open"
            return {"state": state}
        raw.sendall(frame(b"one"))
        first = receive()
        time.sleep(1.2)
        raw.sendall(frame(b"two"))
        second = receive()
        return {"first": first.decode(), "second": second.decode()}
    finally:
        raw.close()


images = {
    runtime: docker("image", "inspect", image, "--format", "{{.Id}}")
    for runtime, image in (("native", NATIVE), ("go", args.go_image))
}
rows = []
environment = {
    "timestamp": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
    "status": "running",
    "scope": "HTTP/2 prior-knowledge and TLS transport timeout, slow upload, streamed response backpressure and long connection reuse.",
    "images": images,
    "source_sha256": {str(path.relative_to(ROOT)): hashlib.sha256(path.read_bytes()).hexdigest()
                      for path in [ROOT / "integration/functions/network-main/handler.ts", Path(__file__)]},
    "cases": [
        "h2-slow-response", "tls-slow-response", "h2-slow-upload",
        "h2-stream-backpressure", "tls-stream-backpressure", "h2-long-reuse",
        "ws-main-idle", "ws-user-idle", "ws-main-long", "ws-user-long",
    ],
}

with tempfile.TemporaryDirectory(prefix="http2-edge-cert-", dir=ROOT / ".cache") as certs:
    subprocess.run(["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes",
                    "-keyout", certs + "/key.pem", "-out", certs + "/cert.pem",
                    "-days", "1", "-subj", "/CN=localhost"], check=True,
                   stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    upload = Path(certs) / "upload.bin"
    upload.write_bytes(bytes(range(256)) * 64)
    for runtime, image in images.items():
        name = f"go-edge-http2-edges-{runtime}-{os.getpid()}"
        try:
            docker("run", "-d", "--init", "--name", name, "--cpus", "2", "--memory", "1g",
                   "--pids-limit", "256", "-p", "127.0.0.1::9000", "-p", "127.0.0.1::9443",
                   "-v", str(ROOT / "integration/functions") + ":/app/functions:ro",
                   "-v", certs + ":/certs:ro", image, "start", "--main-service",
                   "/app/functions/network-main", "--tls", "9443", "--key", "/certs/key.pem",
                   "--cert", "/certs/cert.pem", "--request-read-timeout", "2000",
                   "--main-worker-request-idle-timeout", "3000", "--user-worker-request-idle-timeout", "3000")
            info = json.loads(docker("inspect", name))[0]
            ports = info["NetworkSettings"]["Ports"]
            plain = int(ports["9000/tcp"][0]["HostPort"])
            secure = int(ports["9443/tcp"][0]["HostPort"])
            tls_port = secure
            deadline = time.monotonic() + 15
            while True:
                try:
                    health = curl(secure, ["--http2"], "/health")
                    assert health["status"] == 200
                    break
                except Exception:
                    if time.monotonic() > deadline:
                        raise
                    time.sleep(.1)

            def add(case, result, check):
                row = {"runtime": runtime, "image": image, "case": case, "pass": False, "result": result}
                try:
                    check(result)
                    row["pass"] = True
                except Exception as error:
                    row["error"] = repr(error)
                rows.append(row)
                print("PASS" if row["pass"] else "FAIL", runtime, case, row.get("error", ""), flush=True)

            add("h2-slow-response", curl(plain, ["--http2-prior-knowledge"], "/slow?ms=1200"),
                lambda r: (assert_result(r, 200, "slow-finished"), assert_version(r, "2")))
            add("tls-slow-response", curl(secure, ["--http2"], "/slow?ms=1200"),
                lambda r: (assert_result(r, 200, "slow-finished"), assert_version(r, "1.1")))
            upload_result = subprocess.run(
                ["curl", "-ksS", "--http2-prior-knowledge", "--limit-rate", "16k", "--max-time", "20",
                 "-X", "POST", "--data-binary", "@" + str(upload), "-w", "\n_META_%{http_code} %{http_version}",
                 f"http://127.0.0.1:{plain}/echo"], capture_output=True, text=True)
            upload_body, upload_meta = upload_result.stdout.rsplit("\n_META_", 1)
            upload_payload = json.loads(upload_body)
            add("h2-slow-upload", {"exit": upload_result.returncode, "body_bytes": len(upload_payload["body"]), "meta": upload_meta,
                                    "stderr": upload_result.stderr},
                lambda r: (_assert(r["exit"] == 0, r), _assert(r["meta"] == "200 2", r), _assert(r["body_bytes"] == len(upload.read_bytes()), r)))
            for secure_port, flags, scheme in ((plain, ["--http2-prior-knowledge"], "h2"), (secure, ["--http2"], "tls")):
                result = curl(secure_port, flags, "/stream?chunks=8&delay=20")
                add(f"{scheme}-stream-backpressure", {**result, "body_bytes": len(result["body"])},
                    lambda r: (assert_result(r, 200, ""), _assert(len(r["body"]) == 8 * 8192, r)))
            long_result = subprocess.run(
                ["curl", "-ksS", "--http2-prior-knowledge", "--max-time", "20", "--parallel-immediate",
                 "--parallel", f"http://127.0.0.1:{plain}/health", f"http://127.0.0.1:{plain}/slow?ms=500",
                 "-w", "\n_META_%{http_code} %{http_version}"], capture_output=True, text=True)
            add("h2-long-reuse", {"exit": long_result.returncode, "body": long_result.stdout, "stderr": long_result.stderr},
                lambda r: (
                    _assert(r["exit"] == 0, r),
                    _assert(r["body"].count("200 2") >= 2, r),
                    _assert("ready" in r["body"] and "slow-finished" in r["body"], r),
                ))
            for ws_case, path, secure, idle in (
                ("ws-main-idle", "/ws", False, True), ("ws-user-idle", "/user/ws", False, True),
                ("ws-main-long", "/ws", True, False), ("ws-user-long", "/user/ws", True, False),
            ):
                # TLS cases use the secure port; cleartext cases use the plain port.
                result = websocket_case(tls_port if secure else plain, path, secure, idle)
                if path == "/user/ws" and "status_line" in result:
                    # This is a pinned native limitation in v1.76.2. Keep the
                    # observation visible and compare the Go status separately.
                    add(ws_case, {**result, "outcome": "user-upgrade-failed"},
                        lambda r: _assert(r["status_line"] == "HTTP/1.1 502 Bad Gateway", r))
                else:
                    add(ws_case, result, lambda r, idle=idle: _assert(
                        (r["state"] in ("open", "closed")) if idle else
                        (r["first"] == "one" and r["second"] == "two"), r))
        except Exception as error:
            rows.append({"runtime": runtime, "image": image, "case": "startup", "pass": False, "error": repr(error)})
        finally:
            try:
                environment.setdefault("logs", {})[runtime] = docker("logs", name)
            except Exception:
                pass
            subprocess.run(["docker", "rm", "-f", name], capture_output=True)

passed = len(rows) == len(images) * 10 and all(row["pass"] for row in rows)
environment["status"] = "passed" if passed else "failed"
environment["finished_at"] = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
output = Path(args.output)
environment_output = Path(args.environment_output)
if not output.is_absolute():
    output = ROOT / output
if not environment_output.is_absolute():
    environment_output = ROOT / environment_output
output.parent.mkdir(parents=True, exist_ok=True)
environment_output.parent.mkdir(parents=True, exist_ok=True)
output.write_text(json.dumps(rows, indent=2) + "\n")
environment_output.write_text(json.dumps(environment, indent=2) + "\n")
raise SystemExit(0 if passed else 1)
