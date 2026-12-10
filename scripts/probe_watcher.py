#!/usr/bin/env python3
"""Verify the intentionally absent Deno filesystem watcher namespace."""

try:
    from scripts.release_images import image as release_image
except ModuleNotFoundError:
    from release_images import image as release_image

import argparse
import json
import os
import pathlib
import socket
import subprocess
import tempfile
import time
import urllib.error
import urllib.request

ROOT = pathlib.Path(__file__).resolve().parents[1]
NATIVE = release_image("native")
parser = argparse.ArgumentParser()
parser.add_argument("--go-image", default=release_image("go"))
parser.add_argument("--output", default="reports/watcher-current.json")
args = parser.parse_args()

def port():
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        return sock.getsockname()[1]

def run(runtime, image):
    with tempfile.TemporaryDirectory(prefix="watcher-", dir=ROOT / ".cache") as d:
        fixture = pathlib.Path(d)
        fixture.joinpath("index.ts").write_text(r'''Deno.serve(async (request) => {
  const url = new URL(request.url);
  const target = url.searchParams.get('target') || 'tmp';
  if (target === 'node') { const fs = await import('node:fs'); let result; try { const w = fs.watch('/tmp', () => {}); w.close(); result = {ok:true}; } catch (e) { result = {error:{name:e.name,message:e.message}}; } return Response.json({target, deno: typeof Deno.watchFs, watcher: typeof Deno.FsWatcher, result}); }
  const path = target === 'tmp' ? '/tmp/watch-' + crypto.randomUUID() : '/app/probe/watch-' + crypto.randomUUID();
  const watchPath = target === 'tmp' ? '/tmp' : '/app/probe';
  let watcher;
  try { watcher = Deno.watchFs(watchPath, { recursive: false }); }
  catch (e) { return Response.json({target, stage:'watch', error:{name:e.name,message:e.message}}); }
  try { await Deno.writeTextFile(path, 'watch'); }
  catch (e) { watcher.close(); return Response.json({target, stage:'write', error:{name:e.name,message:e.message}}); }
  let event;
  try {
    const result = await Promise.race([
      watcher.next(),
      new Promise(resolve => setTimeout(() => resolve({timeout:true}), 1000)),
    ]);
    event = result && result.timeout ? result : {done:result.done, value:result.value};
  } catch (e) { event = {error:{name:e.name,message:e.message}}; }
  watcher.close();
  try { await Deno.remove(path); } catch {}
  return Response.json({target, event});
});
''')
        p = port()
        name = f"go-edge-watcher-{runtime}-{os.getpid()}"
        subprocess.run(["docker", "rm", "-f", name], capture_output=True)
        subprocess.run(
            ["docker", "run", "-d", "--init", "--name", name, "--network", "host", "--cpus", "2", "--memory", "1g", "--pids-limit", "256", "-v", f"{fixture}:/app/probe:rw", image, "start", "--ip", "127.0.0.1", "--port", str(p), "--main-service", "/app/probe"],
            check=True,
            stdout=subprocess.DEVNULL,
        )
        try:
            deadline=time.monotonic()+20
            while True:
                try:
                    with urllib.request.urlopen(f"http://127.0.0.1:{p}/_internal/health", timeout=1) as r:
                        if r.status==200: break
                except Exception:
                    if time.monotonic()>deadline: raise
                    time.sleep(.1)
            out=[]
            for target in ("tmp", "physical", "node"):
                try:
                    with urllib.request.urlopen(f"http://127.0.0.1:{p}/?target={target}", timeout=5) as r:
                        out.append(json.loads(r.read()))
                except urllib.error.HTTPError as error:
                    out.append({"target": target, "status": error.code, "body": error.read().decode()})
            logs = subprocess.run(["docker", "logs", name], capture_output=True, text=True).stdout[-4000:]
            return {
                "runtime": runtime,
                "image": subprocess.check_output(["docker", "image", "inspect", image, "--format", "{{.Id}}"], text=True).strip(),
                "cases": out,
                "logs": logs,
            }
        finally:
            subprocess.run(['docker','rm','-f',name],capture_output=True)

report = {"timestamp": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()), "cases": [run("native", NATIVE), run("go", args.go_image)]}
report["status"] = "passed" if all(
    case["cases"] == [
        {"target": "tmp", "stage": "watch", "error": {"name": "TypeError", "message": "Deno.watchFs is not a function"}},
        {"target": "physical", "stage": "watch", "error": {"name": "TypeError", "message": "Deno.watchFs is not a function"}},
        {"target": "node", "deno": "undefined", "watcher": "undefined", "result": {"ok": True}},
    ]
    for case in report["cases"]
) else "failed"
output = ROOT / args.output
output.parent.mkdir(parents=True, exist_ok=True)
output.write_text(json.dumps(report, indent=2) + "\n")
print(json.dumps(report,indent=2))
raise SystemExit(0 if report["status"] == "passed" else 1)
