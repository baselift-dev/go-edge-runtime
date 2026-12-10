#!/usr/bin/env python3
"""Cross-runtime S3 provider faults for read, ranged resume and close upload."""

try:
    from scripts.release_images import image as release_image
except ModuleNotFoundError:
    from release_images import image as release_image

import argparse
import json
import os
import socket
import subprocess
import tempfile
import threading
import time
import urllib.error
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
NATIVE = release_image("native")

parser = argparse.ArgumentParser()
parser.add_argument("--go-image", default=release_image("go"))
parser.add_argument("--output", default="reports/s3-provider-faults.json")
args = parser.parse_args()


def docker(*argv, check=True, capture=False, timeout=60):
    return subprocess.run(
        ["docker", *argv],
        check=check,
        capture_output=capture,
        text=True,
        timeout=timeout,
    )


def image_id(ref):
    return docker("image", "inspect", ref, "--format", "{{.Id}}", capture=True).stdout.strip()


def reserve_port():
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        return sock.getsockname()[1]


def write_fixture(root):
    (root / "main").mkdir()
    (root / "user").mkdir()
    (root / "main" / "index.ts").write_text(
        """Deno.serve(async request => {
  if (new URL(request.url).pathname === '/health') return new Response('ready');
  const worker = await EdgeRuntime.userWorkers.create({
    servicePath: '/app/probe/user', envVars: [], memoryLimitMb: 128,
    workerTimeoutMs: 5000, cpuTimeSoftLimitMs: 0, cpuTimeHardLimitMs: 0,
    s3FsConfig: {
      endpointUrl: Deno.env.get('S3_FAULT_TEST_URL'), region: 'us-east-1',
      forcePathStyle: true,
      credentials: {accessKeyId: 'synthetic-key', secretAccessKey: 'synthetic-secret'},
      retryConfig: {mode: 'standard', maxAttempts: 1, initialBackoffSec: 0,
        maxBackoffSec: 0, useStaticExponentialBase: true},
    },
  });
  return await worker.fetch(request);
});
"""
    )
    (root / "user" / "index.ts").write_text(
        """Deno.serve(async request => {
  const mode = new URL(request.url).searchParams.get('mode') ?? 'initial-get';
  try {
    if (mode === 'close-put') {
      const file = await Deno.open('/s3/bucket/key', {write: true, create: true, truncate: true});
      await file.write(new TextEncoder().encode('payload'));
      file.close();
      await new Promise(resolve => setTimeout(resolve, 200));
      return Response.json({closed: true});
    }
    const text = await Deno.readTextFile('/s3/bucket/key');
    return Response.json({text});
  } catch (error) {
    return Response.json({name: error.name, message: error.message}, {status: 500});
  }
});
"""
    )


class FaultServer(ThreadingHTTPServer):
    daemon_threads = True


def start_fault_server(mode):
    requests = []

    class Handler(BaseHTTPRequestHandler):
        def log_message(self, *_):
            return

        def record(self, status):
            requests.append(
                {
                    "method": self.command,
                    "path": self.path,
                    "range": self.headers.get("range"),
                    "status": status,
                }
            )

        def error(self, status=500, code="InternalError", message="provider failed"):
            body = (
                '<Error><Code>' + code + '</Code><Message>' + message + '</Message></Error>'
            ).encode()
            self.record(status)
            self.send_response(status)
            self.send_header("Content-Type", "application/xml")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def do_HEAD(self):  # noqa: N802 - stdlib handler API
            if mode in ("initial-get", "transient-body"):
                self.record(200)
                self.send_response(200)
                self.send_header("Content-Length", "6")
                self.end_headers()
            else:
                self.error(404, "NoSuchKey", "missing")

        def do_GET(self):  # noqa: N802 - stdlib handler API
            if mode == "initial-get":
                self.error(503, "ServiceUnavailable", "read failed")
                return
            if mode == "transient-body":
                if self.headers.get("range") != "bytes=3-":
                    self.record(200)
                    self.send_response(200)
                    self.send_header("Content-Length", "6")
                    self.send_header("Connection", "close")
                    self.end_headers()
                    self.wfile.write(b"abc")
                    self.wfile.flush()
                    self.close_connection = True
                    self.connection.shutdown(socket.SHUT_RDWR)
                    self.connection.close()
                    return
                self.record(206)
                self.send_response(206)
                self.send_header("Content-Length", "3")
                self.send_header("Content-Range", "bytes 3-5/6")
                self.end_headers()
                self.wfile.write(b"def")
                return
            self.error(404, "NoSuchKey", "missing")

        def do_PUT(self):  # noqa: N802 - stdlib handler API
            if mode == "close-put":
                self.error(500, "InternalError", "put failed")
                return
            self.error(404, "NoSuchKey", "missing")

    server = FaultServer(("127.0.0.1", 0), Handler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    return server, requests


def request(base, path):
    try:
        with urllib.request.urlopen(base + path, timeout=20) as response:
            return response.status, response.read()
    except urllib.error.HTTPError as error:
        return error.code, error.read()


def wait_health(base):
    deadline = time.monotonic() + 20
    while True:
        try:
            status, body = request(base, "/health")
            if status == 200 and body == b"ready":
                return
        except Exception:
            pass
        if time.monotonic() > deadline:
            raise TimeoutError("runtime health did not become ready")
        time.sleep(0.1)


def check_case(mode, runtime, image, fixture):
    server, requests = start_fault_server(mode)
    name = f"go-edge-s3-fault-{mode}-{runtime}-{os.getpid()}"
    port = reserve_port()
    row = {
        "mode": mode,
        "runtime": runtime,
        "image": image,
        "pass": False,
        "network": "host",
    }
    try:
        docker(
            "run", "-d", "--init", "--name", name, "--network", "host",
            "--cpus", "2", "--memory", "1g", "--pids-limit", "256",
            "-v", f"{fixture}:/app/probe:ro",
            "-e", f"S3_FAULT_TEST_URL=http://127.0.0.1:{server.server_port}",
            image, "start", "--ip", "127.0.0.1", "--port", str(port),
            "--main-service", "/app/probe/main",
        )
        base = f"http://127.0.0.1:{port}"
        wait_health(base)
        status, body = request(base, f"/run?mode={mode}")
        row["response"] = {"status": status, "body": body.decode(errors="replace")}
        time.sleep(0.35)
        row["requests"] = list(requests)
        logs = docker("logs", name, check=False, capture=True)
        row["logs"] = (logs.stdout + logs.stderr)[-12000:]
        value = json.loads(body)
        if mode == "initial-get":
            assert status == 500 and value.get("name") == "Error", (status, value)
            assert [item["status"] for item in requests] == [200, 503], requests
        elif mode == "transient-body":
            # Native readFile uses the provider's read-all path: a truncated
            # body is surfaced as an error and is not ranged-resumed. Go uses
            # the same path for whole-file reads; ranged resume is reserved for
            # an already-open streaming handle.
            assert status == 500 and value.get("name") == "Error", (status, value)
            assert len(requests) == 2 and all(item.get("range") is None for item in requests), requests
        else:
            assert status == 200 and value == {"closed": True}, (status, value)
            assert any(item["method"] == "PUT" and item["status"] == 500 for item in requests), requests
            assert "panic:" not in row["logs"].lower(), row["logs"]
        row["pass"] = True
    except Exception as error:
        row["error"] = str(error) or repr(error)
        try:
            logs = docker("logs", name, check=False, capture=True)
            row["logs"] = (logs.stdout + logs.stderr)[-12000:]
        except Exception:
            pass
    finally:
        docker("rm", "-f", name, check=False, capture=True)
        server.shutdown()
        server.server_close()
    print("PASS" if row["pass"] else "FAIL", runtime, mode, row.get("error", ""), flush=True)
    return row


def main():
    args.output = str(Path(args.output))
    Path(args.output).parent.mkdir(parents=True, exist_ok=True)
    images = {"native": (NATIVE, image_id(NATIVE)), "go": (args.go_image, image_id(args.go_image))}
    report = {
        "status": "running",
        "images": {runtime: digest for runtime, (_, digest) in images.items()},
        "modes": ["initial-get", "transient-body", "close-put"],
        "cases": [],
    }
    with tempfile.TemporaryDirectory(prefix="s3-provider-faults-", dir=ROOT / ".cache") as directory:
        fixture = Path(directory)
        write_fixture(fixture)
        for mode in report["modes"]:
            for runtime, (ref, digest) in images.items():
                report["cases"].append(check_case(mode, runtime, ref, fixture))
                Path(args.output).write_text(json.dumps(report, indent=2) + "\n")
    report["status"] = "passed" if len(report["cases"]) == 6 and all(row["pass"] for row in report["cases"]) else "failed"
    Path(args.output).write_text(json.dumps(report, indent=2) + "\n")
    return 0 if report["status"] == "passed" else 1


if __name__ == "__main__":
    raise SystemExit(main())
