#!/usr/bin/env python3
"""Prove the Linux owner firewall used by the Go worker bridge.

The probe intentionally uses a fresh TCP client under UID 65532 instead of
the JavaScript loopback guard. A root Deno listener on 127.0.0.1:9001 is the
adversarial target; a connection to the configured public port is the
runtime-owned exception. The report records the exact container and rules.
"""

from __future__ import annotations

import argparse
import json
import os
import pathlib
import subprocess
import time
import urllib.request
import uuid

try:
    from scripts.release_images import image as release_image
except ModuleNotFoundError:
    from release_images import image as release_image


def run(command: list[str], *, check: bool = True) -> subprocess.CompletedProcess[str]:
    return subprocess.run(command, text=True, stdout=subprocess.PIPE, stderr=subprocess.PIPE, check=check)


def docker(container: str, *args: str, check: bool = True) -> subprocess.CompletedProcess[str]:
    return run(["docker", "exec", container, *args], check=check)


def wait_http(url: str, timeout: float = 20) -> None:
    deadline = time.time() + timeout
    while time.time() < deadline:
        try:
            with urllib.request.urlopen(url, timeout=1) as response:
                if response.status == 200:
                    return
        except Exception:
            time.sleep(0.2)
    raise RuntimeError(f"runtime did not become ready: {url}")


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--image", default=release_image("go"))
    parser.add_argument("--output", default="reports/loopback-policy-docker.json")
    args = parser.parse_args()

    root = pathlib.Path(__file__).resolve().parents[1]
    container = "go-edge-loopback-probe-" + uuid.uuid4().hex[:10]
    record: dict[str, object] = {
        "image": args.image,
        "container": container,
        "policy": "required",
        "worker_uid": 65532,
        "capability": "NET_ADMIN",
        "checks": {},
    }
    host_port = ""
    try:
        started = run(
            [
                "docker",
                "run",
                "-d",
                "--name",
                container,
                "--cap-add=NET_ADMIN",
                # Docker images in the default bridge namespace may inherit
                # IPv6 disabled. Enable it explicitly so the active ::1 and
                # IPv4-mapped IPv6 checks exercise the installed ip6tables
                # owner policy rather than being silently skipped.
                "--sysctl",
                "net.ipv6.conf.all.disable_ipv6=0",
                "--sysctl",
                "net.ipv6.conf.default.disable_ipv6=0",
                "-p",
                "127.0.0.1::9000",
                "-e",
                "EDGE_RUNTIME_LOOPBACK_POLICY=required",
                "-v",
                f"{root / 'integration/functions'}:/app/functions:ro",
                "-w",
                "/app",
                args.image,
                "start",
                "--main-service",
                "/app/functions/main",
                "--port",
                "9000",
                "--max-parallelism",
                "4",
            ]
        )
        record["container_id"] = started.stdout.strip()
        port = run(["docker", "port", container, "9000/tcp"]).stdout.strip()
        host_port = port.rsplit(":", 1)[-1]
        base = f"http://127.0.0.1:{host_port}"
        wait_http(base + "/_internal/health")

        rules = docker(container, "iptables", "-S").stdout
        chain = next((line.rsplit(" ", 1)[-1] for line in rules.splitlines() if line.startswith("-A OUTPUT") and "GOE_" in line), "")
        if not chain:
            raise RuntimeError(f"owner jump chain missing: {rules}")
        chain_rules = docker(container, "iptables", "-S", chain).stdout
        ip6_rules = docker(container, "ip6tables", "-S").stdout
        ip6_chain_rules = docker(container, "ip6tables", "-S", chain).stdout
        record["iptables_rules"] = rules
        record["ip6tables_rules"] = ip6_rules
        record["chain"] = chain
        record["chain_rules"] = chain_rules
        record["ip6_chain_rules"] = ip6_chain_rules
        record["checks"]["required_policy_installed"] = (
            "--uid-owner 65532" in rules
            and "REJECT" in chain_rules
            and "--uid-owner 65532" in ip6_rules
            and "REJECT" in ip6_chain_rules
            and "::ffff:127.0.0.0/104" in ip6_chain_rules
        )

        # Create a user worker and observe its kernel identity while it remains
        # pooled after a delayed request.
        with urllib.request.urlopen(base + "/request-timeout-user/delay", timeout=5) as response:
            user_body = response.read().decode()
        record["user_request_body"] = user_body
        record["checks"]["user_request_completed"] = user_body == "delayed"
        processes = docker(container, "sh", "-c", "for d in /proc/[0-9]*; do if grep -q '^Uid:[[:space:]]*65532' \"$d/status\" 2>/dev/null; then echo \"$d\"; fi; done", check=False).stdout
        record["worker_processes"] = processes.split()
        record["checks"]["worker_uid_observed"] = bool(processes.split())

        # Root owns this listener; the failed connection is therefore a
        # kernel-level result rather than the JavaScript application guard.
        docker(container, "-d", "deno", "eval", 'Deno.serve({hostname:"127.0.0.1",port:9001},()=>new Response("other"))', check=False)
        time.sleep(0.4)
        denied = docker(
            container,
            "setpriv",
            "--reuid=65532",
            "--regid=65532",
            "--clear-groups",
            "bash",
            "-c",
            "exec 3<>/dev/tcp/127.0.0.1/9001",
            check=False,
        )
        allowed = docker(
            container,
            "setpriv",
            "--reuid=65532",
            "--regid=65532",
            "--clear-groups",
            "bash",
            "-c",
            "exec 3<>/dev/tcp/127.0.0.1/9000",
            check=False,
        )
        record["checks"]["other_loopback_blocked"] = denied.returncode != 0
        record["checks"]["public_loopback_allowed"] = allowed.returncode == 0
        record["denied_stderr"] = denied.stderr.strip()
        # procfs reports a zero stat size even when /proc/net/if_inet6 has
        # active entries, so test its contents instead of using `test -s`.
        ipv6_available = docker(
            container,
            "sh",
            "-c",
            "test -r /proc/net/if_inet6 && grep -q . /proc/net/if_inet6",
            check=False,
        ).returncode == 0
        if ipv6_available:
            docker(container, "-d", "deno", "eval", 'Deno.serve({hostname:"::1",port:9002},()=>new Response("other-v6"))', check=False)
            time.sleep(0.4)
            denied_v6 = docker(
                container,
                "setpriv",
                "--reuid=65532",
                "--regid=65532",
                "--clear-groups",
                "deno",
                "eval",
                'const c=await Deno.connect({hostname:"::1",port:9002}); c.close();',
                check=False,
            )
            record["checks"]["other_ipv6_loopback_blocked"] = denied_v6.returncode != 0
            record["denied_ipv6_stderr"] = denied_v6.stderr.strip()
            denied_mapped = docker(
                container,
                "setpriv",
                "--reuid=65532",
                "--regid=65532",
                "--clear-groups",
                "deno",
                "eval",
                'const c=await Deno.connect({hostname:"::ffff:127.0.0.1",port:9001}); c.close();',
                check=False,
            )
            record["checks"]["mapped_ipv4_loopback_blocked"] = denied_mapped.returncode != 0
            record["denied_mapped_stderr"] = denied_mapped.stderr.strip()
        else:
            record["ipv6_probe"] = "skipped: container kernel has no IPv6 loopback interface"
        record["status"] = "passed" if all(record["checks"].values()) else "failed"
    except Exception as error:
        record["status"] = "failed"
        record["error"] = str(error)
    finally:
        run(["docker", "rm", "-f", container], check=False)

    output = root / args.output
    output.parent.mkdir(parents=True, exist_ok=True)
    output.write_text(json.dumps(record, indent=2, sort_keys=True) + "\n")
    print(json.dumps(record, indent=2, sort_keys=True))
    return 0 if record.get("status") == "passed" else 1


if __name__ == "__main__":
    raise SystemExit(main())
