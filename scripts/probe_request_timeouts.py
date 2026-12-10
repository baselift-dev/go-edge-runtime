#!/usr/bin/env python3
"""Compare native and Go request-read timeout boundaries over cleartext and TLS."""

try:
    from scripts.release_images import image as release_image
except ModuleNotFoundError:
    from release_images import image as release_image
import argparse
import hashlib
import http.client
import json
import os
import socket
import ssl
import subprocess
import tempfile
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
FIXTURE = ROOT / "integration/functions/request-timeout"
NATIVE = release_image("native")
parser = argparse.ArgumentParser()
parser.add_argument("--runtime", choices=("native", "go"))
parser.add_argument("--go-image", default=release_image("go"))
parser.add_argument("--output", default="reports/request-timeouts-functional.json")
parser.add_argument("--environment-output", default="reports/request-timeouts-environment.json")
args = parser.parse_args()
refs = {"native": NATIVE, "go": args.go_image}


def docker(*arguments):
    return subprocess.check_output(["docker", *arguments], text=True, stderr=subprocess.STDOUT).strip()


def receive_to_close(conn, timeout=2):
    conn.settimeout(timeout)
    output = b""
    while True:
        part = conn.recv(65536)
        if not part:
            return output
        output += part


def connect(port, secure):
    raw = socket.create_connection(("127.0.0.1", port), timeout=3)
    if not secure:
        return raw
    return ssl._create_unverified_context().wrap_socket(raw, server_hostname="localhost")


def request(port, secure, path="/"):
    conn = connect(port, secure)
    try:
        conn.sendall(f"GET {path} HTTP/1.1\r\nHost: probe\r\nConnection: close\r\n\r\n".encode())
        response = http.client.HTTPResponse(conn)
        response.begin()
        body = response.read()
        return response.status, body
    finally:
        conn.close()


images = {
    runtime: docker("image", "inspect", ref, "--format", "{{.Id}}")
    for runtime, ref in refs.items()
    if not args.runtime or runtime == args.runtime
}
rows = []
environment = {
    "scope": "Request read and main/user response-idle timeout phase behavior over HTTP and TLS; functional comparison, not a benchmark.",
    "request_read_timeout_ms": 200,
    "request_idle_timeout_ms": 200,
    "difference_policy": "Go reapplies the header deadline to idle keep-alive connections; the pinned native image permits another request after the configured deadline.",
    "images": images,
    "source_sha256": {
        str(path.relative_to(ROOT)): hashlib.sha256(path.read_bytes()).hexdigest()
        for path in [FIXTURE / "index.ts", ROOT / "integration/functions/request-timeout-user/index.ts", Path(__file__)]
    },
}

with tempfile.TemporaryDirectory(prefix="request-timeout-cert-", dir=ROOT / ".cache") as certificates:
    subprocess.run(
        ["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-keyout", certificates + "/key.pem", "-out", certificates + "/cert.pem", "-days", "1", "-subj", "/CN=localhost"],
        check=True,
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
    )
    for runtime, image in images.items():
        name = f"go-edge-request-timeout-{runtime}-{os.getpid()}"
        try:
            docker(
                "run", "-d", "--init", "--name", name,
                "--cpus", "2", "--memory", "1g", "--pids-limit", "256",
                "-p", "127.0.0.1::9000", "-p", "127.0.0.1::9443",
                "-v", str(FIXTURE) + ":/app/function:ro",
                "-v", certificates + ":/cert:ro",
                image, "start", "--main-service", "/app/function",
                "--request-read-timeout", "200", "--tls", "9443",
                "--key", "/cert/key.pem", "--cert", "/cert/cert.pem",
                "--graceful-exit-timeout", "1",
            )
            info = json.loads(docker("inspect", name))[0]
            assert info["Image"] == image
            mapped = info["NetworkSettings"]["Ports"]
            ports = {False: int(mapped["9000/tcp"][0]["HostPort"]), True: int(mapped["9443/tcp"][0]["HostPort"])}
            deadline = time.monotonic() + 15
            while True:
                try:
                    assert request(ports[False], False) == (200, b"ready")
                    break
                except Exception:
                    if time.monotonic() > deadline:
                        raise
                    time.sleep(.1)

            for secure in (False, True):
                transport = "tls" if secure else "clear"
                port = ports[secure]
                for case in ("complete-request", "slow-body", "no-prompt", "slow-header", "keepalive-idle"):
                    outcome = "verified_difference" if case == "keepalive-idle" else "pass"
                    row = {"runtime": runtime, "image": image, "transport": transport, "case": case, outcome: False}
                    conn = None
                    try:
                        if case == "complete-request":
                            started = time.monotonic()
                            status, body = request(port, secure, "/delay")
                            row.update(status=status, body=body.decode(), elapsed_ms=round((time.monotonic() - started) * 1000, 3))
                            assert status == 200 and body == b"delayed" and row["elapsed_ms"] >= 400
                        elif case == "slow-body":
                            conn = connect(port, secure)
                            conn.sendall(b"POST /echo HTTP/1.1\r\nHost: probe\r\nContent-Length: 3\r\nConnection: close\r\n\r\na")
                            time.sleep(.35)
                            conn.sendall(b"b")
                            time.sleep(.35)
                            conn.sendall(b"c")
                            response = http.client.HTTPResponse(conn)
                            response.begin()
                            body = response.read()
                            row.update(status=response.status, body=body.decode())
                            assert response.status == 200 and body == b"abc"
                        elif case in ("no-prompt", "slow-header"):
                            conn = connect(port, secure)
                            if case == "slow-header":
                                conn.sendall(b"GET / HTTP/1.1\r\nHost:")
                            time.sleep(.4)
                            try:
                                conn.sendall(b"GET / HTTP/1.1\r\nHost: probe\r\nConnection: close\r\n\r\n" if case == "no-prompt" else b" probe\r\nConnection: close\r\n\r\n")
                            except OSError:
                                pass
                            row["response"] = receive_to_close(conn).decode(errors="replace")
                            assert row["response"] == ""
                        else:
                            observations = []
                            for _ in range(3):
                                conn = connect(port, secure)
                                conn.sendall(b"GET / HTTP/1.1\r\nHost: probe\r\nConnection: keep-alive\r\n\r\n")
                                response = http.client.HTTPResponse(conn)
                                response.begin()
                                body = response.read()
                                assert response.status == 200 and body == b"ready"
                                time.sleep(.4)
                                try:
                                    conn.sendall(b"GET / HTTP/1.1\r\nHost: probe\r\nConnection: close\r\n\r\n")
                                except OSError:
                                    pass
                                observed = receive_to_close(conn).decode(errors="replace")
                                observations.append(observed)
                                conn.close()
                                conn = None
                            row["responses"] = observations
                            if runtime == "native":
                                assert all("HTTP/1.1 200 OK" in value and value.endswith("ready") for value in observations)
                            else:
                                assert observations == ["", "", ""]
                        row[outcome] = True
                    except Exception as error:
                        row["error"] = repr(error)
                    finally:
                        if conn is not None:
                            conn.close()
                    rows.append(row)
                    print("PASS" if row[outcome] else "FAIL", runtime, transport, case, row.get("error", ""), flush=True)
        except Exception as error:
            rows.append({"runtime": runtime, "image": image, "case": "startup", "pass": False, "error": repr(error)})
        finally:
            try:
                environment.setdefault("logs", {})[runtime] = docker("logs", name)
            except Exception:
                pass
            subprocess.run(["docker", "rm", "-f", name], capture_output=True)
            (ROOT / args.output).write_text(json.dumps(rows, indent=2) + "\n")
            (ROOT / args.environment_output).write_text(json.dumps(environment, indent=2) + "\n")

    for runtime, image in images.items():
        for worker_kind in ("main", "user"):
            name = f"go-edge-response-timeout-{runtime}-{worker_kind}-{os.getpid()}"
            flag = "--main-worker-request-idle-timeout" if worker_kind == "main" else "--user-worker-request-idle-timeout"
            try:
                docker(
                    "run", "-d", "--init", "--name", name,
                    "--cpus", "2", "--memory", "1g", "--pids-limit", "256",
                    "-p", "127.0.0.1::9000", "-p", "127.0.0.1::9443",
                    "-v", str(ROOT / "integration/functions") + ":/app/functions:ro",
                    "-v", certificates + ":/cert:ro",
                    image, "start", "--main-service", "/app/functions/request-timeout",
                    flag, "200", "--tls", "9443", "--key", "/cert/key.pem", "--cert", "/cert/cert.pem",
                    "--graceful-exit-timeout", "1",
                )
                info = json.loads(docker("inspect", name))[0]
                assert info["Image"] == image
                mapped = info["NetworkSettings"]["Ports"]
                ports = {False: int(mapped["9000/tcp"][0]["HostPort"]), True: int(mapped["9443/tcp"][0]["HostPort"])}
                deadline = time.monotonic() + 15
                while True:
                    try:
                        assert request(ports[False], False) == (200, b"ready")
                        break
                    except Exception:
                        if time.monotonic() > deadline:
                            raise
                        time.sleep(.1)

                prefix = "/" if worker_kind == "main" else "/user/"
                for secure in (False, True):
                    transport = "tls" if secure else "clear"
                    for case in ("header", "stream", "first-stream"):
                        row = {"runtime": runtime, "image": image, "worker_kind": worker_kind, "transport": transport, "case": "idle-" + case, "pass": False}
                        conn = None
                        try:
                            conn = connect(ports[secure], secure)
                            conn.sendall(f"GET {prefix}{'delay' if case == 'header' else case} HTTP/1.1\r\nHost: probe\r\nConnection: close\r\n\r\n".encode())
                            response = http.client.HTTPResponse(conn)
                            response.begin()
                            incomplete = False
                            try:
                                body = response.read()
                            except http.client.IncompleteRead as error:
                                body = error.partial
                                incomplete = True
                            row.update(status=response.status, body=body.decode(errors="replace"), incomplete=incomplete)
                            if case == "header":
                                assert response.status == 504
                                if worker_kind == "main":
                                    assert body == b""
                                else:
                                    assert b"WorkerRequestIdleTimeout" in body
                            elif case == "stream":
                                assert response.status == 200 and body == b"first" and not incomplete
                            else:
                                assert response.status == 200 and body == b"" and not incomplete
                            row["pass"] = True
                        except Exception as error:
                            row["error"] = repr(error)
                        finally:
                            if conn is not None:
                                conn.close()
                        rows.append(row)
                        print("PASS" if row["pass"] else "FAIL", runtime, worker_kind, transport, "idle-" + case, row.get("error", ""), flush=True)
            except Exception as error:
                rows.append({"runtime": runtime, "image": image, "worker_kind": worker_kind, "case": "idle-startup", "pass": False, "error": repr(error)})
            finally:
                try:
                    environment.setdefault("idle_logs", {}).setdefault(runtime, {})[worker_kind] = docker("logs", name)
                except Exception:
                    pass
                subprocess.run(["docker", "rm", "-f", name], capture_output=True)
                (ROOT / args.output).write_text(json.dumps(rows, indent=2) + "\n")
                (ROOT / args.environment_output).write_text(json.dumps(environment, indent=2) + "\n")

raise SystemExit(0 if len(rows) == len(images) * 22 and all(row.get("pass") or row.get("verified_difference") for row in rows) else 1)
