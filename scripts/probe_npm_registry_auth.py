#!/usr/bin/env python3
"""Docker probe for scoped npm registry authentication and credential hygiene."""

try:
    from scripts.release_images import image as release_image
except ModuleNotFoundError:
    from release_images import image as release_image

import argparse
import base64
import hashlib
import http.server
import io
import json
import os
import shutil
import socket
import subprocess
import tarfile
import tempfile
import threading
import urllib.parse
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
NATIVE = release_image("native")
TOKEN = "MeowMeowToken"
PACKAGE = "@private/foobar"
VERSION = "1.0.0"

parser = argparse.ArgumentParser()
parser.add_argument("--go-image", default=release_image("go"))
parser.add_argument("--native-image", default=NATIVE)
parser.add_argument("--output", type=Path, default=ROOT / "reports/npm-registry-auth.json")
args = parser.parse_args()


def docker(*argv, check=True, capture=False, timeout=180):
    return subprocess.run(
        ["docker", *argv],
        check=check,
        text=True,
        capture_output=capture,
        timeout=timeout,
    )


def image_id(ref):
    return docker("image", "inspect", ref, "--format", "{{.Id}}", capture=True).stdout.strip()


class Registry(http.server.ThreadingHTTPServer):
    daemon_threads = True


def make_package(root):
    manifest = {
        "name": PACKAGE,
        "version": VERSION,
        "type": "module",
        "main": "index.js",
    }
    archive = io.BytesIO()
    with tarfile.open(fileobj=archive, mode="w:gz") as tar:
        for name, content in {
            "package/package.json": json.dumps(manifest, sort_keys=True),
            "package/index.js": 'export default "private-ok";\n',
        }.items():
            data = content.encode()
            info = tarfile.TarInfo(name)
            info.mode = 0o644
            info.size = len(data)
            tar.addfile(info, io.BytesIO(data))
    data = archive.getvalue()
    (root / "foobar-1.0.0.tgz").write_bytes(data)
    return manifest, data


def start_registry(root, manifest, archive):
    sock = socket.socket()
    sock.bind(("127.0.0.1", 0))
    port = sock.getsockname()[1]
    sock.close()
    requests = []

    class Handler(http.server.BaseHTTPRequestHandler):
        def do_GET(self):  # noqa: N802 - stdlib handler API
            path = urllib.parse.unquote(self.path.split("?", 1)[0])
            authorization = self.headers.get("authorization")
            requests.append({"path": path, "authorization": authorization})
            if authorization != f"Bearer {TOKEN}":
                self.send_response(401)
                self.send_header("Content-Type", "application/json")
                self.end_headers()
                return
            if path.endswith(".tgz"):
                body = archive
                self.send_response(200)
                self.send_header("Content-Type", "application/octet-stream")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)
                return
            if path.rstrip("/") == "/@private/foobar":
                body = json.dumps(
                    {
                        "name": PACKAGE,
                        "dist-tags": {"latest": VERSION},
                        "versions": {
                            VERSION: {
                                **manifest,
                                "dist": {
                                    "tarball": (
                                        f"http://127.0.0.1:{port}/@private/foobar/-/"
                                        "foobar-1.0.0.tgz"
                                    ),
                                    "shasum": hashlib.sha1(archive).hexdigest(),
                                    "integrity": "sha512-"
                                    + base64.b64encode(hashlib.sha512(archive).digest()).decode(),
                                },
                            }
                        },
                    }
                ).encode()
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)
                return
            self.send_response(404)
            self.end_headers()

        def log_message(self, *_):
            return

    server = Registry(("127.0.0.1", port), Handler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    return server, port, requests


def write_source(path, port):
    path.mkdir(parents=True, exist_ok=True)
    (path / "index.ts").write_text(
        'import value from "npm:@private/foobar@1";\n'
        'Deno.serve(() => new Response(JSON.stringify({value}), '
        '{headers: {"content-type": "application/json"}}));\n'
    )
    (path / "deno.json").write_text('{"nodeModulesDir":"auto"}\n')
    (path / ".npmrc").write_text(
        f"registry=http://127.0.0.1:{port}/\n"
        f"@private:registry=http://127.0.0.1:{port}/\n"
        f"//127.0.0.1:{port}/:_authToken={TOKEN}\n"
    )


def chown_tree(path, image):
    try:
        docker(
            "run",
            "--rm",
            "-v",
            f"{path}:/work",
            "--entrypoint",
            "/bin/chown",
            image,
            "-R",
            f"{os.getuid()}:{os.getgid()}",
            "/work",
            capture=True,
        )
    except Exception:
        pass


def main():
    args.output.parent.mkdir(parents=True, exist_ok=True)
    images = {
        "native": {"ref": args.native_image, "id": image_id(args.native_image)},
        "go": {"ref": args.go_image, "id": image_id(args.go_image)},
    }
    expected = {"value": "private-ok"}
    report = {
        "status": "running",
        "images": images,
        "fixture": {
            "package": f"{PACKAGE}@{VERSION}",
            "auth": "Bearer token from .npmrc",
            "expected": expected,
        },
        "registry": {"requests": [], "allAuthorized": False},
        "bundle": [],
        "execution": [],
    }
    temp = Path(tempfile.mkdtemp(prefix="npm-registry-auth-", dir=ROOT / ".cache"))
    registry_root = temp / "registry"
    source_root = temp / "sources"
    output_root = temp / "archives"
    registry_root.mkdir()
    output_root.mkdir()
    manifest, archive_data = make_package(registry_root)
    server, port, requests = start_registry(registry_root, manifest, archive_data)
    try:
        for producer, image in images.items():
            source = source_root / producer
            write_source(source, port)
            archive = output_root / f"{producer}.eszip"
            row = {
                "producer": producer,
                "image": image,
                "archive": archive.name,
                "network": "host",
                "pass": False,
            }
            try:
                result = docker(
                    "run",
                    "--rm",
                    "--network",
                    "host",
                    "-v",
                    f"{source}:/input",
                    "-v",
                    f"{output_root}:/out",
                    image["ref"],
                    "bundle",
                    "--entrypoint",
                    "/input/index.ts",
                    "--output",
                    f"/out/{archive.name}",
                    "--checksum",
                    "no-checksum",
                    capture=True,
                    timeout=240,
                )
                data = archive.read_bytes()
                leaked = TOKEN.encode() in data
                row.update(
                    exit=result.returncode,
                    stdout=result.stdout,
                    stderr=result.stderr,
                    sha256=hashlib.sha256(data).hexdigest(),
                    size=len(data),
                    credentialLeaked=leaked,
                )
                row["pass"] = result.returncode == 0 and not leaked
            except Exception as error:
                row["error"] = str(error)
            report["bundle"].append(row)
            args.output.write_text(json.dumps(report, indent=2) + "\n")
            print("PASS" if row["pass"] else "FAIL", "bundle", producer, row.get("error", ""), flush=True)

        if all(row["pass"] for row in report["bundle"]):
            probe = ROOT / ".cache" / "bin" / "edge-probe"
            for producer in images:
                archive = output_root / f"{producer}.eszip"
                for consumer, image in images.items():
                    name = f"go-edge-npm-auth-{os.getpid()}-{producer}-{consumer}"
                    row = {
                        "producer": producer,
                        "consumer": consumer,
                        "image": images[consumer],
                        "archive": archive.name,
                        "network": "none",
                        "sourceMounted": False,
                        "pass": False,
                    }
                    try:
                        docker(
                            "run",
                            "-d",
                            "--name",
                            name,
                            "--network",
                            "none",
                            "-v",
                            f"{archive}:/input.eszip:ro",
                            "-v",
                            f"{probe}:/probe:ro",
                            images[consumer]["ref"],
                            "start",
                            "--main-service",
                            "/input.eszip",
                            "--port",
                            "9000",
                            capture=True,
                            timeout=30,
                        )
                        response = docker(
                            "exec",
                            name,
                            "/probe",
                            "--fail-response",
                            "--timeout",
                            "30s",
                            "--request-timeout",
                            "15s",
                            "--json",
                            json.dumps(expected),
                            capture=True,
                            timeout=45,
                        ).stdout.strip()
                        row["response"] = json.loads(response)
                        row["pass"] = row["response"] == expected
                    except Exception as error:
                        row["error"] = str(error)
                        try:
                            logs = docker("logs", name, capture=True, check=False)
                            row["logs"] = (logs.stdout + logs.stderr)[-8000:]
                        except Exception:
                            pass
                    finally:
                        docker("rm", "-f", name, check=False, capture=True)
                    report["execution"].append(row)
                    args.output.write_text(json.dumps(report, indent=2) + "\n")
                    print(
                        "PASS" if row["pass"] else "FAIL",
                        "execution",
                        producer,
                        consumer,
                        row.get("error", ""),
                        flush=True,
                    )

        report["registry"] = {
            "requests": requests,
            "allAuthorized": bool(requests) and all(
                item["authorization"] == f"Bearer {TOKEN}" for item in requests
            ),
            "requestCount": len(requests),
        }
        report["status"] = (
            "passed"
            if all(row["pass"] for row in report["bundle"])
            and len(report["execution"]) == 4
            and all(row["pass"] for row in report["execution"])
            and report["registry"]["allAuthorized"]
            else "failed"
        )
    finally:
        server.shutdown()
        for image in images.values():
            chown_tree(temp, image["ref"])
        args.output.write_text(json.dumps(report, indent=2) + "\n")
        shutil.rmtree(temp, ignore_errors=True)
    return 0 if report["status"] == "passed" else 1


if __name__ == "__main__":
    raise SystemExit(main())
