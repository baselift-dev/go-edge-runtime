#!/usr/bin/env python3
"""Execute noNpm, remote-module and outbound-network worker controls."""

try:
    from scripts.release_images import image as release_image
except ModuleNotFoundError:
    from release_images import image as release_image
import argparse
import hashlib
import json
import os
import subprocess
import time
import urllib.error
import urllib.request
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
FUNCTIONS = ROOT / "integration/functions"
NATIVE = release_image("native")
ECHO = "denoland/deno:2.1.4@sha256:3bf75873714baa410dcf7fabaf76d806d20f0ac8a7579df11577b4ed97416e34"
parser = argparse.ArgumentParser()
parser.add_argument("--runtime", choices=("native", "go"))
parser.add_argument("--go-image", default=release_image("go"))
parser.add_argument("--output", default="reports/module-controls-functional.json")
parser.add_argument("--environment-output", default="reports/module-controls-environment.json")
args = parser.parse_args()
refs = {"native": NATIVE, "go": args.go_image}


def docker(*arguments):
    return subprocess.check_output(["docker", *arguments], text=True, stderr=subprocess.STDOUT).strip()


def request(base, path, timeout=90):
    try:
        with urllib.request.urlopen(base + path, timeout=timeout) as response:
            return response.status, response.read().decode()
    except urllib.error.HTTPError as error:
        return error.code, error.read().decode()


images = {
    runtime: docker("image", "inspect", ref, "--format", "{{.Id}}")
    for runtime, ref in refs.items()
    if not args.runtime or runtime == args.runtime
}
echo_image = docker("image", "inspect", ECHO, "--format", "{{.Id}}")
network = f"go-edge-module-controls-{os.getpid()}"
echo = f"go-edge-module-controls-echo-{os.getpid()}"
rows = []
sources = [
    FUNCTIONS / "module-controls-main/index.ts",
    FUNCTIONS / "module-controls-npm/index.ts",
    FUNCTIONS / "module-controls-npm/package.json",
    FUNCTIONS / "module-controls-remote/index.ts",
    FUNCTIONS / "module-controls-net/index.ts",
    FUNCTIONS / "module-controls-command/index.ts",
    FUNCTIONS / "module-controls-loopback/index.ts",
    Path(__file__),
]
environment = {
    "scope": "Worker noNpm, allowRemoteModules and outbound allow_net controls; functional comparison, not a benchmark.",
    "images": {**images, "echo": echo_image},
    "source_sha256": {str(path.relative_to(ROOT)): hashlib.sha256(path.read_bytes()).hexdigest() for path in sources},
}

try:
    docker("network", "create", network)
    docker(
        "run", "-d", "--init", "--name", echo, "--network", network, "--network-alias", "module-controls-echo",
        "--cpus", "1", "--memory", "256m", "--pids-limit", "64",
        "-p", "127.0.0.1::8080", "--entrypoint", "deno", echo_image,
        "eval", 'Deno.serve({hostname:"0.0.0.0",port:8080},()=>new Response("echo-value"))',
    )
    echo_info = json.loads(docker("inspect", echo))[0]
    echo_port = echo_info["NetworkSettings"]["Ports"]["8080/tcp"][0]["HostPort"]
    deadline = time.monotonic() + 10
    while True:
        try:
            assert request("http://127.0.0.1:" + echo_port, "/") == (200, "echo-value")
            break
        except Exception:
            if time.monotonic() > deadline:
                raise
            time.sleep(.1)

    cases = ("no-npm", "discover-package", "remote-allowed", "remote-blocked", "net-all", "net-allowed", "net-blocked", "net-none", "run-allowed", "run-blocked", "allow-all", "loopback")
    for runtime, image in images.items():
        name = f"go-edge-module-controls-{runtime}-{os.getpid()}"
        try:
            docker(
                "run", "-d", "--init", "--name", name, "--network", network,
                "--cpus", "2", "--memory", "1g", "--pids-limit", "256",
                "-p", "127.0.0.1::9000", "-v", str(FUNCTIONS) + ":/app/functions:ro",
                image, "start", "--main-service", "/app/functions/module-controls-main",
                "--request-wait-timeout", "90000", "--graceful-exit-timeout", "1",
            )
            # The runtime-owned public listener is the explicitly allowed
            # loopback target. A second loopback listener proves that user
            # code cannot reach unrelated services through the shared process
            # namespace.
            if runtime == "go":
                docker(
                    "exec", "-d", name, "deno", "eval",
                    'Deno.serve({hostname:"127.0.0.1",port:9001},()=>new Response("other-loopback"))',
                )
            info = json.loads(docker("inspect", name))[0]
            assert info["Image"] == image
            port = info["NetworkSettings"]["Ports"]["9000/tcp"][0]["HostPort"]
            base = "http://127.0.0.1:" + port
            deadline = time.monotonic() + 15
            while True:
                try:
                    assert request(base, "/health", 2) == (200, "ready")
                    break
                except Exception:
                    if time.monotonic() > deadline:
                        raise
                    time.sleep(.1)
            for case in cases:
                row = {"runtime": runtime, "image": image, "case": case, "pass": False}
                try:
                    status, body = request(base, "/" + case)
                    row.update(status=status, body=body)
                    if case == "no-npm":
                        assert status == 200 and json.loads(body) == {"even": True, "odd": False}
                    elif case == "discover-package":
                        payload = json.loads(body)
                        assert status == 500 and payload["name"] == "InvalidWorkerCreation" and "Could not find a matching package" in payload["message"]
                    elif case == "remote-allowed":
                        assert status == 200 and body == "remote-module"
                    elif case == "remote-blocked":
                        payload = json.loads(body)
                        assert status == 500 and payload["name"] == "InvalidWorkerCreation" and "remote" in payload["message"].lower()
                    elif case in ("net-all", "net-allowed"):
                        assert status == 200 and json.loads(body) == {"status": 200, "body": "echo-value"}
                    elif case == "allow-all":
                        payload = json.loads(body)
                        assert status == 200 and payload["env"]["name"] == "NotCapable" and payload["sys"] is False
                        assert payload["read"]["name"] == "NotFound"
                    elif case == "loopback":
                        payload = json.loads(body)
                        assert status == 200
                        assert payload.get("private-guard-global") is False, payload
                        payload.pop("private-guard-global", None)
                        if runtime == "native":
                            # The pinned native container shares its public
                            # listener namespace with user workers. Preserve
                            # this raw baseline instead of treating it as a
                            # Go security failure.
                            public = {name: value for name, value in payload.items() if not name.startswith("other-")}
                            other = {name: value for name, value in payload.items() if name.startswith("other-")}
                            assert all(value["allowed"] is True or (name == "node-https" and value.get("name") == "TypeError") for name, value in public.items()), payload
                            # The pinned native image has no standalone Deno
                            # binary with which to add the second listener;
                            # its unavailable port is still a useful baseline.
                            assert all(value["allowed"] is False for value in other.values()), payload
                            assert all(name in other for name in ("other-dynamic-node-connect", "other-dynamic-node-http", "other-dynamic-node-https", "other-dynamic-node-tls", "other-dynamic-node-http2")), payload
                            row["outcome"] = "native-loopback-baseline"
                        else:
                            public = {name: value for name, value in payload.items() if not name.startswith("other-")}
                            other = {name: value for name, value in payload.items() if name.startswith("other-")}
                            assert all(value["allowed"] is True or (name == "node-https" and value.get("name") == "TypeError") for name, value in public.items()), payload
                            assert all(value["allowed"] is False and value.get("name") in ("NotCapable", "PermissionDenied", "TypeError", "Error") for value in other.values()), payload
                            assert other["other-websocket"]["name"] in ("NotCapable", "PermissionDenied"), payload
                            assert all(name in other for name in ("other-dynamic-node-connect", "other-dynamic-node-http", "other-dynamic-node-https", "other-dynamic-node-tls", "other-dynamic-node-http2")), payload
                            row["outcome"] = "go-public-loopback-allowlist"
                    elif case in ("run-allowed", "run-blocked"):
                        assert status == 500 and json.loads(body) == {
                            "name": "Error",
                            "message": "Spawning subprocesses is not allowed on Supabase Edge Runtime.",
                        }
                    else:
                        payload = json.loads(body)
                        if case == "run-blocked":
                            assert status == 500 and payload["name"] == "NotCapable" and "/bin/echo" in payload["message"]
                        else:
                            assert status == 500 and payload["name"] == "NotCapable" and "module-controls-echo:8080" in payload["message"]
                    row["pass"] = True
                except Exception as error:
                    row["error"] = repr(error)
                rows.append(row)
                print("PASS" if row["pass"] else "FAIL", runtime, case, row.get("error", ""), flush=True)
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
finally:
    try:
        environment["echo_logs"] = docker("logs", echo)
    except Exception:
        pass
    subprocess.run(["docker", "rm", "-f", echo], capture_output=True)
    subprocess.run(["docker", "network", "rm", network], capture_output=True)
    (ROOT / args.environment_output).write_text(json.dumps(environment, indent=2) + "\n")

raise SystemExit(0 if len(rows) == len(images) * 12 and all(row["pass"] for row in rows) else 1)
