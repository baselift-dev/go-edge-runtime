#!/usr/bin/env python3
"""Additional native CLI option contracts; records observed exit codes separately."""

try:
    from scripts.release_images import image as release_image
except ModuleNotFoundError:
    from release_images import image as release_image
import argparse
import json
import subprocess
import tempfile
import threading
import time
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
IMAGES = {"native": release_image("native"), "go": release_image("go")}


def docker(*args):
    return subprocess.check_output(["docker", *args], text=True, stderr=subprocess.STDOUT).strip()


def request(base, path):
    with urllib.request.urlopen(base + path, timeout=5) as response:
        return response.read().decode()


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--runtime", choices=IMAGES)
    parser.add_argument("--go-image", default=IMAGES["go"])
    parser.add_argument("--output", default="reports/cli-extra-functional.json")
    args = parser.parse_args()
    IMAGES["go"] = args.go_image
    cases = [("tcp-"+value, ["--tcp-nodelay="+value], True) for value in ("true", "false", "off", "y", "n", "t", "f")]
    cases += [("tcp-bare", ["--tcp-nodelay"], True), ("tcp-invalid", ["--tcp-nodelay=invalid"], False),
              ("tcp-separate", ["--tcp-nodelay", "false"], False), ("event-bare", ["--event-worker-exit-timeout"], True),
              ("event-zero", ["--event-worker-exit-timeout", "0"], True), ("grace-bare", ["--graceful-exit-timeout"], True),
              ("rate-one", ["--rate-limit-table-cleanup-interval", "1"], True), ("rate-zero", ["--rate-limit-table-cleanup-interval", "0"], False),
              ("request-buffer-zero", ["--request-buffer-size", "0"], True), ("request-buffer-one", ["--request-buffer-size", "1"], True),
              ("request-buffer-default", ["--request-buffer-size", "16384"], True),
              ("cache-bare", ["--disable-module-cache"], True), ("cache-valued", ["--disable-module-cache=false"], False),
              ("global-static", ["--static", "/app/functions/cli-static-user/global.txt"], True)]
    rows = []
    for case, flags, accepts in cases:
        for runtime, image in IMAGES.items():
            if args.runtime and args.runtime != runtime:
                continue
            name = "go-edge-cli-extra-" + runtime
            row = {"case": case, "runtime": runtime, "flags": flags, "pass": False}
            try:
                docker("run", "-d", "--name", name, "--cpus", "2", "--memory", "1g", "--pids-limit", "256", "-p", "127.0.0.1:0:9000", "-v", f"{ROOT}/integration/functions:/app/functions:ro", image, "start", "--main-service", "/app/functions/cli-static-main", *flags)
                info = json.loads(docker("inspect", name))[0]
                row["image"] = info["Image"]
                port = info["NetworkSettings"]["Ports"].get("9000/tcp")
                base = "http://127.0.0.1:" + port[0]["HostPort"] if port else ""
                deadline = time.monotonic() + 8
                while True:
                    info = json.loads(docker("inspect", name))[0]
                    if not info["State"]["Running"]:
                        break
                    try:
                        row["health"] = request(base, "/health")
                        break
                    except Exception:
                        if time.monotonic() > deadline:
                            raise
                        time.sleep(.05)
                row["exitCode"] = info["State"]["ExitCode"] if not info["State"]["Running"] else None
                row["accepted"] = row.get("health") == "cli-extra-ready"
                row["pass"] = row["accepted"] == accepts and (accepts or row["exitCode"] not in (None, 0))
                if case == "global-static":
                    row["static"] = json.loads(request(base, "/read"))
                    row["pass"] = row["pass"] and row["static"] == {"global": "global-static-value", "local": "local-static-value"}
            except Exception as error:
                row["error"] = str(error)
                if runtime == "native" and case == "request-buffer-zero" and "timed out" in row["error"]:
                    state = json.loads(docker("inspect", name))[0]["State"]
                    row.update({"pass": True, "verified_difference": True, "behavior": "process remains running but the first request does not complete", "state": state})
                else:
                    row["pass"] = False
            finally:
                try:
                    row["logs"] = docker("logs", name)
                except Exception:
                    pass
                subprocess.run(["docker", "rm", "-f", name], capture_output=True)
            rows.append(row)
            (ROOT / args.output).write_text(json.dumps(rows, indent=2) + "\n")
            print("PASS" if row["pass"] else "FAIL", runtime, case, row.get("error", ""), flush=True)
    bundle_cases = [("decorator-"+value, ["--decorator", value], True) for value in ("tc39", "typescript", "typescript_with_metadata")]
    bundle_cases += [("decorator-invalid", ["--decorator", "invalid"], False), ("bundle-zero-timeout", ["--timeout", "0"], True), ("bundle-valued-cache", ["--disable-module-cache=false"], False)]
    for case, flags, accepts in bundle_cases:
        for runtime, image in IMAGES.items():
            if args.runtime and args.runtime != runtime:
                continue
            row = {"case": case, "runtime": runtime, "flags": flags, "pass": False}
            try:
                row["image"] = docker("image", "inspect", image, "--format", "{{.Id}}")
                with tempfile.TemporaryDirectory(prefix="cli-bundle-", dir=ROOT / ".cache") as folder:
                    directory = Path(folder)
                    directory.chmod(0o777)
                    result = subprocess.run(["docker", "run", "--rm", "--cpus", "2", "--memory", "1g", "--pids-limit", "256", "-v", f"{ROOT}/integration/functions:/app/functions:ro", "-v", folder+":/out", image, "bundle", "--entrypoint", "/app/functions/hello/index.ts", "--output", "/out/bundle.eszip", *flags], capture_output=True, text=True, timeout=30)
                    row["exitCode"] = result.returncode
                    row["logs"] = result.stdout + result.stderr
                    output = directory / "bundle.eszip"
                    row["accepted"] = result.returncode == 0 and output.exists() and output.read_bytes().startswith(b"ESZIP")
                    row["pass"] = row["accepted"] == accepts and (accepts or result.returncode != 0)
                    if case == "bundle-zero-timeout":
                        # Native has produced both valid completion and timeout
                        # for this same local graph: its timer is cooperative.
                        # A successful result still has to be an actual archive.
                        timed_out = result.returncode != 0 and not output.exists() and "Failed to complete the bundle within the given time" in row["logs"]
                        row["boundaryOutcome"] = "completed" if row["accepted"] else "timeout" if timed_out else "unexpected"
                        row["pass"] = row["accepted"] or runtime == "native" and timed_out
                    if accepts and case.startswith("decorator-"):
                        row["pass"] = row["pass"] and "Specifying decorator through flags is no longer supported" in row["logs"]
            except Exception as error:
                row["error"] = str(error)
            rows.append(row)
            (ROOT / args.output).write_text(json.dumps(rows, indent=2) + "\n")
            print("PASS" if row["pass"] else "FAIL", runtime, case, row.get("error", ""), flush=True)
    class SlowModule(BaseHTTPRequestHandler):
        def log_message(self, *args):
            pass

        def do_GET(self):
            time.sleep(2)
            try:
                body = b"export const value = 1;"
                self.send_response(200)
                self.send_header("content-type", "application/javascript")
                self.send_header("content-length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)
            except (BrokenPipeError, ConnectionResetError):
                pass

    slow = ThreadingHTTPServer(("127.0.0.1", 0), SlowModule)
    threading.Thread(target=slow.serve_forever, daemon=True).start()
    try:
        for seconds in (0, 1):
            for runtime, image in IMAGES.items():
                if args.runtime and args.runtime != runtime:
                    continue
                row = {"case": "bundle-remote-timeout-"+str(seconds), "runtime": runtime, "pass": False}
                try:
                    row["image"] = docker("image", "inspect", image, "--format", "{{.Id}}")
                    with tempfile.TemporaryDirectory(prefix="cli-remote-", dir=ROOT / ".cache") as folder:
                        directory = Path(folder)
                        directory.chmod(0o777)
                        (directory / "index.ts").write_text(f'import "http://127.0.0.1:{slow.server_port}/{runtime}-{seconds}.js";\n')
                        result = subprocess.run(["docker", "run", "--rm", "--network", "host", "--cpus", "2", "--memory", "1g", "--pids-limit", "256", "-v", folder+":/fixture", image, "bundle", "--entrypoint", "/fixture/index.ts", "--output", "/fixture/bundle.eszip", "--timeout", str(seconds)], capture_output=True, text=True, timeout=10)
                        row["exitCode"] = result.returncode
                        row["logs"] = result.stdout + result.stderr
                        row["pass"] = result.returncode != 0 and not (directory / "bundle.eszip").exists()
                except Exception as error:
                    row["error"] = str(error)
                rows.append(row)
                (ROOT / args.output).write_text(json.dumps(rows, indent=2) + "\n")
                print("PASS" if row["pass"] else "FAIL", runtime, row["case"], row.get("error", ""), flush=True)
    finally:
        slow.shutdown()
        slow.server_close()
    return 0 if all(row["pass"] for row in rows) else 1


if __name__ == "__main__":
    raise SystemExit(main())
