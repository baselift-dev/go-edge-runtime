#!/usr/bin/env python3
"""Cross-producer/consumer Docker probe for colliding managed npm peer copies.

The fixture deliberately resolves the same package@version twice with two
different peer contexts. Native Deno materializes those contexts as
node_modules/.deno/package-dep@3.0.0 and package-dep@3.0.0_1. The probe
verifies that Go preserves both copies in ESZIP and that either runtime can
consume either producer's archive without the source tree or network.
"""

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
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
NATIVE = release_image("native")

parser = argparse.ArgumentParser()
parser.add_argument("--go-image", default=release_image("go"))
parser.add_argument("--native-image", default=NATIVE)
parser.add_argument("--output", type=Path, default=ROOT / "reports/npm-peer-collision.json")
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


def package_fixture(root):
    """Create a tiny registry containing two peer contexts for one package."""
    packages = {
        ("package-peer", "4.0.0"): {
            "files": {"index.js": 'export default "peer4";\n'},
            "manifest": {"name": "package-peer", "version": "4.0.0", "main": "index.js"},
        },
        ("package-peer", "5.0.0"): {
            "files": {"index.js": 'export default "peer5";\n'},
            "manifest": {"name": "package-peer", "version": "5.0.0", "main": "index.js"},
        },
        ("package-dep", "3.0.0"): {
            "files": {
                "index.js": (
                    'import peer from "package-peer"; '
                    'export default "dep-" + peer;\n'
                )
            },
            "manifest": {
                "name": "package-dep",
                "version": "3.0.0",
                "main": "index.js",
                "peerDependencies": {"package-peer": "*"},
            },
        },
        ("package-a", "1.0.0"): {
            "files": {
                "index.js": (
                    'import dep from "package-dep"; '
                    'import peer from "package-peer"; '
                    'export default "a:" + dep + ":" + peer;\n'
                )
            },
            "manifest": {
                "name": "package-a",
                "version": "1.0.0",
                "main": "index.js",
                "dependencies": {"package-dep": "3.0.0", "package-peer": "4.0.0"},
            },
        },
        ("package-b", "2.0.0"): {
            "files": {
                "index.js": (
                    'import dep from "package-dep"; '
                    'import peer from "package-peer"; '
                    'export default "b:" + dep + ":" + peer;\n'
                )
            },
            "manifest": {
                "name": "package-b",
                "version": "2.0.0",
                "main": "index.js",
                "dependencies": {"package-dep": "3.0.0", "package-peer": "5.0.0"},
            },
        },
    }
    for (name, version), item in packages.items():
        archive = io.BytesIO()
        with tarfile.open(fileobj=archive, mode="w:gz") as tar:
            files = {"package/package.json": json.dumps(item["manifest"], sort_keys=True)}
            files.update({f"package/{path}": content for path, content in item["files"].items()})
            for path, content in files.items():
                data = content.encode()
                info = tarfile.TarInfo(path)
                info.mode = 0o644
                info.size = len(data)
                tar.addfile(info, io.BytesIO(data))
        data = archive.getvalue()
        item["tarball"] = data
        path = root / name / "-" / f"{name}-{version}.tgz"
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(data)

    return packages


class Registry(http.server.ThreadingHTTPServer):
    daemon_threads = True


def start_registry(root, packages):
    sock = socket.socket()
    sock.bind(("127.0.0.1", 0))
    port = sock.getsockname()[1]
    sock.close()

    versions = {}
    for name, version in packages:
        versions.setdefault(name, []).append(version)

    class Handler(http.server.BaseHTTPRequestHandler):
        def do_GET(self):  # noqa: N802 - stdlib handler API
            request_path = self.path.split("?", 1)[0]
            if request_path.endswith(".tgz"):
                path = root / request_path.lstrip("/")
                body = path.read_bytes() if path.exists() else b""
                self.send_response(200 if body else 404)
                self.send_header("Content-Type", "application/octet-stream")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)
                return

            name = request_path.strip("/")
            if name not in versions:
                self.send_response(404)
                self.end_headers()
                return
            metadata = {
                "name": name,
                "dist-tags": {"latest": versions[name][-1]},
                "versions": {},
            }
            for version in versions[name]:
                item = packages[(name, version)]
                manifest = dict(item["manifest"])
                data = item["tarball"]
                manifest["dist"] = {
                    "tarball": f"http://127.0.0.1:{port}/{name}/-/{name}-{version}.tgz",
                    "shasum": hashlib.sha1(data).hexdigest(),
                    "integrity": "sha512-" + base64.b64encode(hashlib.sha512(data).digest()).decode(),
                }
                metadata["versions"][version] = manifest
            body = json.dumps(metadata).encode()
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def log_message(self, *_):
            return

    server = Registry(("127.0.0.1", port), Handler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    return server, port


def write_source(path, port):
    path.mkdir(parents=True, exist_ok=True)
    (path / "index.ts").write_text(
        'import a from "npm:package-a@1";\n'
        'import b from "npm:package-b@2";\n'
        "Deno.serve(() => new Response(JSON.stringify({value: a + \"|\" + b}), "
        '{headers: {"content-type": "application/json"}}));\n'
    )
    (path / "deno.json").write_text('{"nodeModulesDir":"auto"}\n')
    (path / ".npmrc").write_text(f"registry=http://127.0.0.1:{port}/\n")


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


def archive_paths(root, producer):
    return root / "archives" / f"{producer}.eszip"


def main():
    args.output.parent.mkdir(parents=True, exist_ok=True)
    images = {
        "native": {"ref": args.native_image, "id": image_id(args.native_image)},
        "go": {"ref": args.go_image, "id": image_id(args.go_image)},
    }
    expected = {"value": "a:dep-peer4:peer4|b:dep-peer5:peer5"}
    report = {
        "status": "running",
        "images": images,
        "fixture": {
            "packages": [
                "package-a@1.0.0",
                "package-b@2.0.0",
                "package-dep@3.0.0 (two peer contexts)",
                "package-peer@4.0.0",
                "package-peer@5.0.0",
            ],
            "expected": expected,
            "nativeManagedCopyPaths": [
                "package-dep@3.0.0",
                "package-dep@3.0.0_1",
            ],
        },
        "bundle": [],
        "execution": [],
    }

    temp = Path(tempfile.mkdtemp(prefix="npm-peer-collision-", dir=ROOT / ".cache"))
    registry_root = temp / "registry"
    source_root = temp / "sources"
    output_root = temp / "archives"
    output_root.mkdir()
    packages = package_fixture(registry_root)
    server, port = start_registry(registry_root, packages)
    try:
        for producer, image in images.items():
            source = source_root / producer
            source.mkdir(parents=True)
            write_source(source, port)
            archive = archive_paths(temp, producer)
            row = {
                "producer": producer,
                "image": image,
                "archive": archive.name,
                "registry": f"127.0.0.1:{port}",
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
                row.update(
                    exit=result.returncode,
                    stdout=result.stdout,
                    stderr=result.stderr,
                    sha256=hashlib.sha256(archive.read_bytes()).hexdigest(),
                    size=archive.stat().st_size,
                    materializedCopyPaths=sorted(
                        p.name
                        for p in (source / "node_modules" / ".deno").glob("package-dep@3.0.0*")
                    ),
                )
                # The native CLI keeps its resolver workspace private, so its
                # producer does not expose node_modules/.deno in the bind
                # mount. Go's resolver is intentionally inspected here because
                # its packager must discover both physical copy directories.
                row["pass"] = producer == "native" or row["materializedCopyPaths"] == [
                    "package-dep@3.0.0",
                    "package-dep@3.0.0_1",
                ]
            except Exception as error:
                row["error"] = str(error)
            report["bundle"].append(row)
            args.output.write_text(json.dumps(report, indent=2) + "\n")
            print("PASS" if row["pass"] else "FAIL", "bundle", producer, row.get("error", ""), flush=True)

        if all(row["pass"] for row in report["bundle"]):
            probe = ROOT / ".cache" / "bin" / "edge-probe"
            for producer, consumer in ((p, c) for p in images for c in images):
                archive = archive_paths(temp, producer)
                name = f"go-edge-npm-collision-{os.getpid()}-{producer}-{consumer}"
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
                    state = docker(
                        "inspect",
                        name,
                        "--format",
                        "{{.State.Status}} exit={{.State.ExitCode}} oom={{.State.OOMKilled}}",
                        capture=True,
                        check=False,
                    )
                    row["containerAfterStart"] = state.stdout.strip()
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
                        state = docker(
                            "inspect",
                            name,
                            "--format",
                            "{{.State.Status}} exit={{.State.ExitCode}} oom={{.State.OOMKilled}}",
                            capture=True,
                            check=False,
                        )
                        row["containerAfterFailure"] = state.stdout.strip()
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
        report["status"] = (
            "passed"
            if all(row["pass"] for row in report["bundle"])
            and len(report["execution"]) == 4
            and all(row["pass"] for row in report["execution"])
            else "failed"
        )
    finally:
        server.shutdown()
        for image in images.values():
            chown_tree(temp, image["ref"])
        args.output.write_text(json.dumps(report, indent=2) + "\n")
        if os.environ.get("KEEP_NPM_PEER_COLLISION") != "1":
            shutil.rmtree(temp, ignore_errors=True)
        else:
            print("kept probe workspace", temp, flush=True)

    return 0 if report["status"] == "passed" else 1


if __name__ == "__main__":
    raise SystemExit(main())
