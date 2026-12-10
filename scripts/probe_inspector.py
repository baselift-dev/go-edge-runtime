#!/usr/bin/env python3
"""Real inspector discovery, startup, source breakpoints and reconnect in Docker."""

try:
    from scripts.release_images import image as release_image
except ModuleNotFoundError:
    from release_images import image as release_image
import argparse
import concurrent.futures
import json
import subprocess
import time
import urllib.error
import urllib.request
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


def docker(*args):
    return subprocess.check_output(["docker", *args], text=True, stderr=subprocess.STDOUT).strip()


def request_detail(url, method="GET"):
    try:
        with urllib.request.urlopen(urllib.request.Request(url, method=method), timeout=12) as response:
            return response.status, response.read().decode(), {
                key.lower(): value for key, value in response.headers.items()
            }
    except urllib.error.HTTPError as error:
        return error.code, error.read().decode(), {
            key.lower(): value for key, value in error.headers.items()
        }


def request(url, method="GET"):
    status, body, _ = request_detail(url, method)
    return status, body


def get(url):
    status, body = request(url)
    assert status == 200, (url, status, body)
    return body


def eventually(function, seconds=10):
    deadline = time.monotonic() + seconds
    while True:
        try:
            value = function()
            if value:
                return value
        except Exception:
            if time.monotonic() >= deadline:
                raise
        if time.monotonic() >= deadline:
            raise TimeoutError("inspector condition did not become true")
        time.sleep(.05)


def find_boot_failure(logs, service_path, message):
    for line in logs.splitlines():
        marker = "INSPECTOR_EVENT "
        offset = line.find(marker)
        if offset < 0:
            continue
        try:
            event = json.loads(line[offset + len(marker):])
        except json.JSONDecodeError:
            continue
        if not isinstance(event, dict):
            continue
        metadata = event.get("metadata")
        detail = event.get("event")
        if not isinstance(metadata, dict) or not isinstance(detail, dict):
            continue
        if (
            event.get("event_type") == "BootFailure"
            and metadata.get("service_path") == service_path
            and detail.get("msg") == message
        ):
            return {
                "eventType": "BootFailure",
                "servicePath": service_path,
                "message": message,
            }
    return None


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--runtime", choices=("native", "go"))
    parser.add_argument("--native-image")
    parser.add_argument("--go-image")
    parser.add_argument("--output", default="reports/inspector-functional.json")
    args = parser.parse_args()
    images = {
        "native": args.native_image or release_image("native"),
        "go": args.go_image or release_image("go"),
    }
    rows = []
    for mode in ("inspect", "inspect-wait", "inspect-brk"):
        for main in (False, True):
            for runtime, image in images.items():
                if args.runtime and args.runtime != runtime:
                    continue
                name = f"go-edge-inspector-gate-{runtime}"
                row = {
                    "runtime": runtime,
                    "mode": mode,
                    "inspectMain": main,
                    "image_ref": image,
                    "workerIsolation": "loopback-policy-required" if runtime == "go" else "native-runtime",
                    "pass": False,
                }
                try:
                    flags = ["--inspect-main"] if main else []
                    isolation = ["--cap-add", "NET_ADMIN", "-e", "EDGE_RUNTIME_LOOPBACK_POLICY=required"] if runtime == "go" else []
                    docker("run", "-d", "--name", name, "--cpus", "2", "--memory", "1g", "--pids-limit", "256", *isolation, "-p", "127.0.0.1:0:9000", "-p", "127.0.0.1:0:9229", "-v", f"{ROOT}/integration/functions:/app/functions:ro", image, "start", "--main-service", "/app/functions/inspector-main", "--event-worker", "/app/functions/inspector-events", "--" + mode + "=0.0.0.0:9229", "--graceful-exit-timeout", "1", *flags)
                    info = json.loads(docker("inspect", name))[0]
                    row["image"] = info["Image"]
                    ports = info["NetworkSettings"]["Ports"]
                    http = "http://127.0.0.1:" + ports["9000/tcp"][0]["HostPort"]
                    debug = "http://127.0.0.1:" + ports["9229/tcp"][0]["HostPort"]
                    ws = "ws://127.0.0.1:" + ports["9229/tcp"][0]["HostPort"]
                    eventually(lambda: get(http + "/health") == "ready")
                    version = json.loads(get(debug + "/json/version"))
                    assert version["Protocol-Version"] == "1.3" and version["V8-Version"]
                    row["version"] = version
                    initial = json.loads(get(debug + "/json/list"))
                    assert len(initial) == int(main), initial
                    row["initialTargets"] = initial
                    assert request(debug + "/unknown") == (404, "Not Found")
                    assert request(debug + "/json", "POST") == (404, "Not Found")
                    for malformed in ("bad", "gggggggg-gggg-gggg-gggg-gggggggggggg", "0000000-00000-0000-0000-000000000000"):
                        assert request(debug + "/ws/" + malformed) == (400, "Malformed inspector UUID")
                    for missing in ("00000000-0000-0000-0000-000000000000", "0" * 32, "urn:uuid:00000000-0000-0000-0000-000000000000"):
                        assert request(debug + "/ws/" + missing) == (404, "Invalid inspector UUID")
                    if main:
                        raw = subprocess.check_output([str(ROOT / ".cache/bin/inspector-probe"), "-url", ws + "/ws/" + initial[0]["id"], "-wake-url", http + "/health"], text=True, stderr=subprocess.STDOUT, timeout=12)
                        row["mainSession"] = json.loads(raw)
                        row["mainSessionHTTPActivity"] = True
                    with concurrent.futures.ThreadPoolExecutor(max_workers=1) as executor:
                        created = executor.submit(get, http + "/create")
                        targets = eventually(lambda: [t for t in json.loads(get(debug + "/json/list")) if t["url"].endswith("/inspector-user/index.ts")])
                        # Native create acknowledges a worker even when it awaits a debugger.
                        row["createdBeforeSession"] = created.result(timeout=4) == "created"
                        assert row["createdBeforeSession"]
                        assert len(json.loads(get(debug + "/json"))) == 1 + int(main)
                        target = targets[0]
                        assert request(debug + "/ws/" + target["id"]) == (400, "Not a valid Websocket Request")
                        raw = subprocess.check_output([str(ROOT / ".cache/bin/inspector-probe"), "-url", ws + "/ws/" + target["id"], "-mode", mode, "-fetch", http + "/fetch"], text=True, stderr=subprocess.STDOUT, timeout=25)
                        row["userSession"] = json.loads(raw)
                        assert get(http + "/fetch") == "inspector-value:response"
                    with concurrent.futures.ThreadPoolExecutor(max_workers=1) as executor:
                        created = executor.submit(get, http + "/create-commonjs")
                        targets = eventually(lambda: [t for t in json.loads(get(debug + "/json/list")) if t["url"].endswith("/inspector-commonjs/index.js")])
                        row["commonJSCreatedBeforeSession"] = created.result(timeout=4) == "created"
                        assert row["commonJSCreatedBeforeSession"] and len(targets) == 1
                        target = targets[0]
                        raw = subprocess.check_output([
                            str(ROOT / ".cache/bin/inspector-probe"),
                            "-url", ws + "/ws/" + target["id"],
                            "-mode", mode,
                            "-initial-suffix", "/inspector-commonjs/index.js",
                            "-initial-source-contains", "",
                        ], text=True, stderr=subprocess.STDOUT, timeout=25)
                        row["commonJSSession"] = json.loads(raw)
                        row["commonJSResponse"] = get(http + "/fetch")
                        assert row["commonJSResponse"] == "commonjs-inspector-ready"
                    if runtime == "native":
                        status, body, headers = request_detail(http + "/create-cjs-entry")
                        marker = "unsupported media type Cjs for file:///app/functions/inspector-cjs-entry/index.cjs"
                        boot_message = "worker boot error: failed to bootstrap runtime: " + marker
                        boot_failure = eventually(lambda: find_boot_failure(
                            docker("logs", name),
                            "/app/functions/inspector-cjs-entry",
                            boot_message,
                        ))
                        targets = [
                            target for target in json.loads(get(debug + "/json/list"))
                            if target["url"].endswith("/inspector-cjs-entry/index.cjs")
                        ]
                        difference = {
                            "verified_difference": True,
                            "classification": "native-inspector-package-main-cjs-unsupported",
                            "httpStatus": status,
                            "contentType": headers.get("content-type"),
                            "contentLength": headers.get("content-length"),
                            "body": body,
                            "targetPresentAfterFailure": bool(targets),
                            "logMarker": marker,
                            "bootFailure": boot_failure,
                        }
                        assert difference == {
                            "verified_difference": True,
                            "classification": "native-inspector-package-main-cjs-unsupported",
                            "httpStatus": 500,
                            "contentType": "text/plain;charset=UTF-8",
                            "contentLength": "21",
                            "body": "Internal Server Error",
                            "targetPresentAfterFailure": False,
                            "logMarker": marker,
                            "bootFailure": {
                                "eventType": "BootFailure",
                                "servicePath": "/app/functions/inspector-cjs-entry",
                                "message": boot_message,
                            },
                        }
                        row["cjsEntryKnownDifference"] = difference
                    else:
                        with concurrent.futures.ThreadPoolExecutor(max_workers=1) as executor:
                            created = executor.submit(get, http + "/create-cjs-entry")
                            targets = eventually(lambda: [t for t in json.loads(get(debug + "/json/list")) if t["url"].endswith("/inspector-cjs-entry/index.cjs")])
                            row["cjsEntryCreatedBeforeSession"] = created.result(timeout=4) == "created"
                            assert row["cjsEntryCreatedBeforeSession"] and len(targets) == 1
                            target = targets[0]
                            raw = subprocess.check_output([
                                str(ROOT / ".cache/bin/inspector-probe"),
                                "-url", ws + "/ws/" + target["id"],
                                "-mode", mode,
                                "-initial-suffix", "/inspector-cjs-entry/index.cjs",
                                "-initial-source-contains", "",
                            ], text=True, stderr=subprocess.STDOUT, timeout=25)
                            row["cjsEntrySession"] = json.loads(raw)
                            row["cjsEntryResponse"] = get(http + "/fetch")
                            assert row["cjsEntryResponse"] == "cjs-entry-inspector-ready"
                    row["pass"] = True
                except Exception as error:
                    row["error"] = str(error)
                    if isinstance(error, subprocess.CalledProcessError):
                        row["commandOutput"] = error.output
                finally:
                    try:
                        row["logs"] = docker("logs", name)
                    except Exception:
                        pass
                    subprocess.run(["docker", "rm", "-f", name], capture_output=True)
                rows.append(row)
                (ROOT / args.output).write_text(json.dumps(rows, indent=2) + "\n")
                print("PASS" if row["pass"] else "FAIL", runtime, mode, "main=" + str(main), row.get("error", ""), flush=True)
                if row["pass"] and "cjsEntryKnownDifference" in row:
                    print("KNOWN DIFFERENCE native-inspector-package-main-cjs-unsupported", mode, "main=" + str(main), flush=True)
    return 0 if all(row["pass"] for row in rows) else 1


if __name__ == "__main__":
    raise SystemExit(main())
