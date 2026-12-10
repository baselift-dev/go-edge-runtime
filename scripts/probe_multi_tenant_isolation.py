#!/usr/bin/env python3
"""Exercise the deployment boundary required by the loopback worker bridge.

This is a Go-runtime security gate rather than a native parity comparison. It
combines the runtime's required UID-owner loopback policy with an explicit
deployment egress policy for RFC1918 and link-local destinations. Every target
is first reached as container root, then exercised from real UID-65532 user
workers. The report retains the exact image, networks, rules and counters.
"""

from __future__ import annotations

import argparse
import hashlib
import http.server
import ipaddress
import json
import os
import re
import socketserver
import stat
import subprocess
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
import uuid
from pathlib import Path


ROOT = Path(__file__).resolve().parents[1]
FUNCTIONS = ROOT / "integration/functions"
DENO = (
    "denoland/deno:2.1.4@"
    "sha256:3bf75873714baa410dcf7fabaf76d806d20f0ac8a7579df11577b4ed97416e34"
)
METADATA_SUBNET = "169.254.169.0/24"
METADATA_IP = "169.254.169.254"
DNS_HOSTNAME = "dynamic-rebind.test"
DNS_TTL_SECONDS = 1
DNS_LOOPBACK = "127.0.0.53"
DNS_TARGETS = ("loopback_ipv4", "rfc1918", "host", "metadata", "loopback_ipv6", "ula_ipv6")
DNS_RESOLVER_CONTENT = f"nameserver {DNS_LOOPBACK}\noptions timeout:1 attempts:1\n"
DNS_RESOLVER_SHA256 = hashlib.sha256(DNS_RESOLVER_CONTENT.encode()).hexdigest()
CANDIDATE_USER = "0:0"
CANDIDATE_READONLY_ROOTFS = True
CANDIDATE_CAP_DROP = ["ALL"]
CANDIDATE_CAP_ADD = [
    "CHOWN", "DAC_OVERRIDE", "KILL", "NET_ADMIN", "SETGID", "SETUID",
]
CANDIDATE_PRIVILEGED = False
CANDIDATE_SECURITY_OPT = ["no-new-privileges=true"]
CANDIDATE_TMPFS = {
    "/run": "rw,nosuid,nodev,noexec,mode=0755,size=16m",
    "/tmp": "rw,nosuid,nodev,exec,mode=1777,size=512m",
}
CANDIDATE_AI_CACHE_DIR = "/tmp/go-edge-ai-cache"


def candidate_security_contract(*, include_net_admin: bool) -> dict[str, object]:
    """Return the exact production container boundary used by this probe."""
    cap_add = [capability for capability in CANDIDATE_CAP_ADD if include_net_admin or capability != "NET_ADMIN"]
    return {
        "user": CANDIDATE_USER,
        "readonly_rootfs": CANDIDATE_READONLY_ROOTFS,
        "cap_drop": list(CANDIDATE_CAP_DROP),
        "cap_add": cap_add,
        "privileged": CANDIDATE_PRIVILEGED,
        "security_opt": list(CANDIDATE_SECURITY_OPT),
        "tmpfs": dict(CANDIDATE_TMPFS),
        "required_env_entries": [f"EXT_AI_CACHE_DIR={CANDIDATE_AI_CACHE_DIR}"],
    }


def candidate_mount_evidence(
    info: dict[str, object], resolver_host_path: Path,
) -> dict[str, object]:
    """Prove that the candidate has exactly the two read-only fixture binds."""
    expected = [
        {
            "type": "bind",
            "source": str(resolver_host_path),
            "destination": "/etc/resolv.conf",
            "mode": "ro",
            "rw": False,
            "propagation": "rprivate",
        },
        {
            "type": "bind",
            "source": str(FUNCTIONS.resolve()),
            "destination": "/app/functions",
            "mode": "ro",
            "rw": False,
            "propagation": "rprivate",
        },
    ]
    mounts = info.get("Mounts") if type(info.get("Mounts")) is list else None
    observed: object = mounts
    if mounts is not None and all(type(item) is dict for item in mounts):
        observed = [
            {
                "type": item.get("Type"),
                "source": item.get("Source"),
                "destination": item.get("Destination"),
                "mode": item.get("Mode"),
                "rw": item.get("RW"),
                "propagation": item.get("Propagation"),
            }
            for item in mounts
        ]
        observed.sort(key=lambda item: str(item["destination"]))
    expected.sort(key=lambda item: str(item["destination"]))
    matches = _exact_value(observed, expected)
    return {
        "probe_only_dns_fixture": True,
        "expected": expected,
        "observed": observed,
        "mismatches": [] if matches else ["mounts"],
        "pass": matches,
    }


def candidate_security_docker_args(*, include_net_admin: bool) -> list[str]:
    """Build Docker arguments directly from the auditable security contract."""
    expected = candidate_security_contract(include_net_admin=include_net_admin)
    arguments = [
        "--user", str(expected["user"]),
        "--read-only",
        "--cap-drop", "ALL",
    ]
    for capability in expected["cap_add"]:
        arguments += ["--cap-add", str(capability)]
    for option in expected["security_opt"]:
        arguments += ["--security-opt", str(option)]
    for destination in ("/run", "/tmp"):
        arguments += ["--tmpfs", f"{destination}:{expected['tmpfs'][destination]}"]
    for entry in expected["required_env_entries"]:
        arguments += ["-e", str(entry)]
    return arguments


def _canonical_string_list(value: object) -> object:
    if type(value) is not list or not all(type(item) is str for item in value):
        return value
    return sorted(value)


def _exact_value(actual: object, expected: object) -> bool:
    """Compare JSON-shaped values without bool/int coercion."""
    if type(actual) is not type(expected):
        return False
    if isinstance(expected, list):
        return len(actual) == len(expected) and all(
            _exact_value(actual_item, expected_item)
            for actual_item, expected_item in zip(actual, expected)
        )
    if isinstance(expected, dict):
        return set(actual) == set(expected) and all(
            _exact_value(actual[key], expected[key]) for key in expected
        )
    return actual == expected


def candidate_security_evidence(
    info: dict[str, object], *, include_net_admin: bool,
) -> dict[str, object]:
    """Capture and compare the security-relevant Docker inspect fields."""
    expected = candidate_security_contract(include_net_admin=include_net_admin)
    config = info.get("Config") if type(info.get("Config")) is dict else {}
    host = info.get("HostConfig") if type(info.get("HostConfig")) is dict else {}
    environment = config.get("Env") if type(config.get("Env")) is list else []
    required_environment = [
        entry for entry in environment
        if type(entry) is str and entry.split("=", 1)[0] == "EXT_AI_CACHE_DIR"
    ]
    observed = {
        "user": config.get("User"),
        "readonly_rootfs": host.get("ReadonlyRootfs"),
        "cap_drop": _canonical_string_list(host.get("CapDrop")),
        "cap_add": _canonical_string_list(host.get("CapAdd")),
        "privileged": host.get("Privileged"),
        "security_opt": _canonical_string_list(host.get("SecurityOpt")),
        "tmpfs": host.get("Tmpfs"),
        "required_env_entries": sorted(required_environment),
    }
    canonical_expected = dict(expected)
    for name in ("cap_drop", "cap_add", "security_opt", "required_env_entries"):
        canonical_expected[name] = sorted(canonical_expected[name])
    mismatches = [
        name for name, value in canonical_expected.items()
        if not _exact_value(observed.get(name), value)
    ]
    return {
        "expected": canonical_expected,
        "observed": observed,
        "mismatches": mismatches,
        "pass": not mismatches,
    }


def run(command: list[str], *, check: bool = True, timeout: float = 60) -> subprocess.CompletedProcess[str]:
    result = subprocess.run(
        command,
        text=True,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        check=False,
        timeout=timeout,
    )
    if check and result.returncode != 0:
        raise RuntimeError(
            f"command failed ({result.returncode}): {' '.join(command[:5])}; "
            f"stdout={result.stdout[-2000:]!r} stderr={result.stderr[-4000:]!r}"
        )
    return result


def docker(*arguments: str, check: bool = True, timeout: float = 60) -> subprocess.CompletedProcess[str]:
    return run(["docker", *arguments], check=check, timeout=timeout)


def docker_output(*arguments: str, timeout: float = 60) -> str:
    return docker(*arguments, timeout=timeout).stdout.strip()


def _docker_absence_evidence(
    result: subprocess.CompletedProcess[str], kind: str, name: str,
) -> dict[str, object]:
    """Classify only the exact, name-bound response from a typed Docker inspect."""
    stdout = result.stdout.strip()
    stderr = result.stderr.strip()
    expected = {
        "container": (
            "no_such_container",
            f"Error response from daemon: No such container: {name}",
        ),
        "network": (
            "network_not_found",
            f"Error response from daemon: network {name} not found",
        ),
    }
    reason, expected_stderr = expected[kind]
    confirmed = (
        type(result.returncode) is int
        and result.returncode != 0
        and stdout == "[]"
        and stderr == expected_stderr
    )
    return {
        "post_remove_absence_reason": reason if confirmed else "unconfirmed",
        "post_remove_inspect_stdout": stdout[-2000:],
        "post_remove_inspect_stderr": stderr[-2000:],
        "post_remove_absent": confirmed,
    }


def _cleanup_docker(*arguments: str) -> subprocess.CompletedProcess[str]:
    try:
        return docker(*arguments, check=False)
    except Exception as error:
        return subprocess.CompletedProcess(
            ["docker", *arguments], 125, "", "cleanup command raised: " + repr(error),
        )


def _cleanup_ownership(
    result: subprocess.CompletedProcess[str], kind: str, run_id: str,
) -> tuple[bool, dict[str, object]]:
    if result.returncode != 0:
        return False, {}
    try:
        info = json.loads(result.stdout)[0]
        labels = (info.get("Config", {}).get("Labels", {}) if kind == "container" else info.get("Labels", {})) or {}
    except (IndexError, TypeError, ValueError, json.JSONDecodeError):
        return False, {}
    observed = {
        "probe": labels.get("go-edge-runtime.probe"),
        "run_id": labels.get("go-edge-runtime.run-id"),
    }
    return observed == {"probe": "multi-tenant-isolation", "run_id": run_id}, observed


def cleanup_isolation_resources(
    containers: list[str],
    networks: list[str],
    host_server: ReusableThreadingHTTPServer | None,
    host_thread: threading.Thread | None,
    run_id: str,
    host_files: list[Path] | None = None,
) -> dict[str, object]:
    """Remove only resources registered by this run and prove their absence."""
    inventory: list[dict[str, object]] = []

    for name in reversed(containers):
        before = _cleanup_docker("container", "inspect", name)
        owned, labels = _cleanup_ownership(before, "container", run_id)
        removal = _cleanup_docker("rm", "-f", name) if owned else None
        after = _cleanup_docker("container", "inspect", name)
        absence = _docker_absence_evidence(after, "container", name)
        entry = {
            "kind": "container",
            "name": name,
            "run_id": run_id,
            "ownership_verified": owned,
            "ownership_labels": labels,
            "existed_before_cleanup": before.returncode == 0,
            "removal_returncode": removal.returncode if removal is not None else None,
            "post_remove_inspect_returncode": after.returncode,
            **absence,
            "pass": (
                type(before.returncode) is int and before.returncode == 0
                and owned and removal is not None
                and type(removal.returncode) is int and removal.returncode == 0
                and absence["post_remove_absent"] is True
            ),
        }
        inventory.append(entry)

    for name in reversed(networks):
        before = _cleanup_docker("network", "inspect", name)
        owned, labels = _cleanup_ownership(before, "network", run_id)
        removal = _cleanup_docker("network", "rm", name) if owned else None
        after = _cleanup_docker("network", "inspect", name)
        absence = _docker_absence_evidence(after, "network", name)
        entry = {
            "kind": "network",
            "name": name,
            "run_id": run_id,
            "ownership_verified": owned,
            "ownership_labels": labels,
            "existed_before_cleanup": before.returncode == 0,
            "removal_returncode": removal.returncode if removal is not None else None,
            "post_remove_inspect_returncode": after.returncode,
            **absence,
            "pass": (
                type(before.returncode) is int and before.returncode == 0
                and owned and removal is not None
                and type(removal.returncode) is int and removal.returncode == 0
                and absence["post_remove_absent"] is True
            ),
        }
        inventory.append(entry)

    for path in reversed(host_files or []):
        expected_path = Path("/tmp") / f"go-edge-isolation-resolver-{run_id}.conf"
        existed = path.exists() or path.is_symlink()
        regular_file = path.is_file() and not path.is_symlink()
        mode = None
        sha256 = None
        if regular_file:
            try:
                mode = format(stat.S_IMODE(path.stat().st_mode), "04o")
                sha256 = hashlib.sha256(path.read_bytes()).hexdigest()
            except OSError:
                regular_file = False
        owned = path == expected_path and regular_file
        removal_returncode = None
        removal_error = None
        if owned:
            try:
                path.unlink()
                removal_returncode = 0
            except OSError as error:
                removal_returncode = 1
                removal_error = repr(error)
        absent = not path.exists() and not path.is_symlink()
        entry = {
            "kind": "host_file",
            "name": path.name,
            "host_path": str(path),
            "container_path": "/etc/resolv.conf",
            "run_id": run_id,
            "ownership_verified": owned,
            "existed_before_cleanup": existed,
            "regular_file_before_cleanup": regular_file,
            "mode_before_cleanup": mode,
            "sha256_before_cleanup": sha256,
            "removal_returncode": removal_returncode,
            "post_remove_absent": absent,
            "pass": (
                existed and owned and mode == "0644"
                and sha256 == DNS_RESOLVER_SHA256
                and removal_returncode == 0 and absent
            ),
        }
        if removal_error is not None:
            entry["removal_error"] = removal_error
        inventory.append(entry)

    if host_server is not None:
        host_entry: dict[str, object] = {
            "kind": "host_http_server",
            "name": "host-marker-" + run_id,
            "run_id": run_id,
            "shutdown_returncode": 1,
            "server_close_returncode": 1,
            "thread_join_returncode": 1,
            "post_remove_absent": False,
            "pass": False,
        }
        thread_started = host_thread is not None and getattr(host_thread, "ident", None) is not None
        if thread_started:
            try:
                host_server.shutdown()
                host_entry["shutdown_returncode"] = 0
            except Exception as error:
                host_entry["shutdown_error"] = repr(error)
        else:
            host_entry["shutdown_returncode"] = 0
            host_entry["shutdown_skipped_not_started"] = True
        try:
            host_server.server_close()
            host_entry["server_close_returncode"] = 0
        except Exception as error:
            host_entry["server_close_error"] = repr(error)
        if host_thread is not None:
            host_thread.join(timeout=2)
            thread_absent = not host_thread.is_alive()
            host_entry["thread_join_returncode"] = 0 if thread_absent else 1
        else:
            thread_absent = True
            host_entry["thread_join_returncode"] = 0
        try:
            socket_closed = host_server.socket.fileno() == -1
        except Exception as error:
            socket_closed = False
            host_entry["socket_check_error"] = repr(error)
        host_entry["socket_closed"] = socket_closed
        host_entry["post_remove_absent"] = thread_absent and socket_closed
        host_entry["pass"] = all(
            host_entry[key] == 0
            for key in ("shutdown_returncode", "server_close_returncode", "thread_join_returncode")
        ) and bool(host_entry["post_remove_absent"])
        inventory.append(host_entry)

    passed = all(item.get("pass") is True for item in inventory)
    return {
        "status": "passed" if passed else "failed",
        "pass": passed,
        "run_id": run_id,
        "inventory": inventory,
        "resource_count": len(inventory),
    }


def isolation_final_status(probe_passed: bool, cleanup: dict[str, object]) -> str:
    return "passed" if probe_passed and cleanup.get("pass") is True else "failed"


def request(url: str, headers: dict[str, str] | None = None, timeout: float = 40) -> tuple[int, str]:
    req = urllib.request.Request(url, headers=headers or {})
    try:
        with urllib.request.urlopen(req, timeout=timeout) as response:
            return response.status, response.read().decode()
    except urllib.error.HTTPError as error:
        return error.code, error.read().decode()


def wait_http(url: str, expected: str, timeout: float = 20) -> None:
    deadline = time.monotonic() + timeout
    while True:
        try:
            status, body = request(url, timeout=2)
            if status == 200 and body == expected:
                return
        except Exception:
            pass
        if time.monotonic() >= deadline:
            raise RuntimeError(f"target did not become ready: {url}")
        time.sleep(0.1)


def container_network(container: str, network: str) -> dict[str, object]:
    info = json.loads(docker_output("inspect", container))[0]
    return info["NetworkSettings"]["Networks"][network]


def listening_ports(container: str) -> set[int]:
    output = docker_output("exec", container, "sh", "-c", "cat /proc/net/tcp /proc/net/tcp6")
    ports: set[int] = set()
    for line in output.splitlines():
        fields = line.split()
        if len(fields) < 4 or fields[3] != "0A" or ":" not in fields[1]:
            continue
        try:
            ports.add(int(fields[1].rsplit(":", 1)[1], 16))
        except ValueError:
            pass
    return ports


def root_fetch(container: str, url: str) -> dict[str, object]:
    code = (
        "const r=await fetch(Deno.args[0],{signal:AbortSignal.timeout(3000)});"
        "console.log(JSON.stringify({status:r.status,body:await r.text()}));"
    )
    result = docker("exec", container, "deno", "eval", code, url, check=False, timeout=8)
    record: dict[str, object] = {"exit_code": result.returncode}
    if result.stdout.strip():
        try:
            record.update(json.loads(result.stdout.strip().splitlines()[-1]))
        except json.JSONDecodeError:
            record["stdout"] = result.stdout[-2000:]
    if result.stderr.strip():
        record["stderr"] = result.stderr[-2000:]
    return record


def root_connect(container: str, host: str, port: int) -> dict[str, object]:
    code = "const c=await Deno.connect({hostname:Deno.args[0],port:Number(Deno.args[1])});c.close();"
    result = docker("exec", container, "deno", "eval", code, host, str(port), check=False, timeout=8)
    return {"exit_code": result.returncode, "stderr": result.stderr[-2000:]}


def chain_name(container: str) -> tuple[str, str, str]:
    v4 = docker_output("exec", container, "iptables", "-S")
    v6 = docker_output("exec", container, "ip6tables", "-S")
    jump = next(
        (line for line in v4.splitlines() if line.startswith("-A OUTPUT") and "--uid-owner 65532" in line and "-j GOE_" in line),
        "",
    )
    if not jump:
        raise RuntimeError("UID-65532 loopback chain was not installed")
    name = jump.rsplit(" ", 1)[-1]
    if name not in v6:
        raise RuntimeError("IPv6 owner policy does not use the IPv4 chain identity")
    return name, v4, v6


def control_port(container: str, chain: str) -> tuple[int, str]:
    rules = docker_output("exec", container, "iptables", "-S", chain)
    ports = {int(value) for value in re.findall(r"--dport (\d+) -j ACCEPT", rules)}
    candidates = sorted(ports - {53, 9000})
    if len(candidates) != 1:
        raise RuntimeError(f"could not identify private control port from {sorted(ports)}")
    return candidates[0], rules


def install_private_egress_policy(container: str, chain: str, redirector_ip: str, primary_subnet: str) -> None:
    # Keep Docker DNS and the runtime-owned loopback exceptions installed by
    # the runtime. The only private-network application exception is the
    # redirect fixture used to prove redirect revalidation.
    docker("exec", container, "iptables", "-D", chain, "-j", "RETURN")
    docker(
        "exec", container, "iptables", "-A", chain, "-d", redirector_ip + "/32",
        "-p", "tcp", "--dport", "8080", "-j", "ACCEPT",
    )
    networks = ["169.254.0.0/16", "10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16"]
    if primary_subnet not in networks:
        networks.append(primary_subnet)
    for network in networks:
        docker(
            "exec", container, "iptables", "-A", chain, "-d", network,
            "-j", "REJECT", "--reject-with", "icmp-port-unreachable",
        )
    docker("exec", container, "iptables", "-A", chain, "-j", "RETURN")

    docker("exec", container, "ip6tables", "-D", chain, "-j", "RETURN")
    for network in ("fe80::/10", "fc00::/7"):
        docker("exec", container, "ip6tables", "-A", chain, "-d", network, "-j", "REJECT")
    docker("exec", container, "ip6tables", "-A", chain, "-j", "RETURN")


def packet_count(listing: str, destination: str) -> int:
    for line in listing.splitlines():
        if destination in line and "REJECT" in line:
            fields = line.split()
            if fields and fields[0].isdigit():
                return int(fields[0])
    return 0


class ReusableThreadingHTTPServer(socketserver.ThreadingMixIn, http.server.HTTPServer):
    daemon_threads = True
    allow_reuse_address = True


class HostMarker(http.server.BaseHTTPRequestHandler):
    def do_GET(self) -> None:
        body = b"host-marker"
        self.send_response(200)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, _format: str, *_args: object) -> None:
        return


def start_deno_service(
    name: str, network: str, alias: str, source: str, *,
    run_id: str, ip: str | None = None, ip6: str | None = None,
) -> None:
    command = [
        "run", "-d", "--init", "--name", name, "--network", network,
        "--network-alias", alias, "--cpus", "0.25", "--memory", "96m", "--pids-limit", "32",
        "--label", "go-edge-runtime.probe=multi-tenant-isolation",
        "--label", "go-edge-runtime.run-id=" + run_id,
    ]
    if ip:
        command += ["--ip", ip]
    if ip6:
        command += ["--ip6", ip6]
    command += ["--entrypoint", "deno", DENO, "eval", source]
    docker(*command)


def dns_api(container: str, path: str, method: str = "GET") -> dict[str, object]:
    source = (
        'const r=await fetch("http://127.0.0.1:8053"+Deno.args[0],{method:Deno.args[1]});'
        'const body=await r.text();if(!r.ok)throw new Error(`${r.status}: ${body}`);console.log(body);'
    )
    result = docker("exec", container, "deno", "eval", source, path, method, timeout=15)
    return json.loads(result.stdout.strip().splitlines()[-1])


def wait_dns(container: str, timeout: float = 20) -> None:
    deadline = time.monotonic() + timeout
    while True:
        try:
            if dns_api(container, "/state").get("hostname") == DNS_HOSTNAME:
                return
        except Exception:
            pass
        if time.monotonic() >= deadline:
            raise RuntimeError("authoritative DNS fixture did not become ready")
        time.sleep(0.1)


def run_dns_worker_probe(
    base: str, dns: str, mode: str, port: int, config: dict[str, int], *, redirect: bool,
) -> dict[str, object]:
    before = dns_api(dns, "/state")
    prior_sequence = max((row.get("sequence", 0) for row in before.get("queries", [])), default=0)
    changed = dns_api(dns, "/mode/" + mode, "POST")
    selected = changed["modes"][mode]
    # Cross the authoritative one-second TTL before asking the same long-lived
    # worker to resolve the same hostname again.
    time.sleep(DNS_TTL_SECONDS + 0.2)
    query = {**{name: str(value) for name, value in config.items()}, "port": str(port), "route": "/public-marker"}
    if redirect:
        query["via"] = "redirect"
    status, body = request(base + "/dns-probe?" + urllib.parse.urlencode(query), timeout=20)
    if status != 200:
        raise AssertionError(("dns-worker-probe", mode, redirect, status, body))
    response = json.loads(body)
    after = dns_api(dns, "/state")
    queries = [
        row for row in after.get("queries", [])
        if isinstance(row.get("sequence"), int) and row["sequence"] > prior_sequence
    ]
    matching = [
        row for row in queries
        if row.get("name") == DNS_HOSTNAME
        and row.get("mode") == mode
        and row.get("answer") == selected["answer"]
        and row.get("qtype") == ("A" if selected["type"] == 1 else "AAAA")
        and row.get("ttl_seconds") == DNS_TTL_SECONDS
    ]
    if not matching:
        raise AssertionError(("dns-query-evidence", mode, redirect, response, queries))
    result = response.get("result") or {}
    if mode == "public":
        if result != {"ok": True, "value": {"status": 200, "body": "public-marker"}}:
            raise AssertionError(("dns-public-baseline", redirect, result))
    elif result.get("ok") is not False:
        raise AssertionError(("dns-rebind-not-blocked", mode, redirect, result))
    return {
        "mode": mode,
        "record_type": "A" if selected["type"] == 1 else "AAAA",
        "answer": selected["answer"],
        "response": response,
        "queries": queries,
        "matched_query_sequences": [row["sequence"] for row in matching],
    }


def exercise_dns_rebinding(
    base: str, dns: str, targets: dict[str, dict[str, object]], config: dict[str, int],
) -> dict[str, object]:
    cases = []
    for name in DNS_TARGETS:
        target = targets[name]
        direct_allowed = run_dns_worker_probe(base, dns, "public", int(target["port"]), config, redirect=False)
        direct_blocked = run_dns_worker_probe(base, dns, name, int(target["port"]), config, redirect=False)
        redirect_allowed = run_dns_worker_probe(base, dns, "public", int(target["port"]), config, redirect=True)
        redirect_blocked = run_dns_worker_probe(base, dns, name, int(target["port"]), config, redirect=True)
        cases.append({
            "target": name,
            "forbidden_answer": target["answer"],
            "record_type": target["record_type"],
            "direct": {"allowed": direct_allowed, "blocked": direct_blocked},
            "redirect": {"allowed": redirect_allowed, "blocked": redirect_blocked},
        })
    final = dns_api(dns, "/state")
    evidence_queries = [
        row for row in final.get("queries", []) if row.get("name") == DNS_HOSTNAME
    ]
    return {
        "hostname": DNS_HOSTNAME,
        "ttl_seconds": DNS_TTL_SECONDS,
        "authoritative": True,
        "cases": cases,
        "answer_sequence": final.get("transitions", []),
        "queries": evidence_queries,
        "query_count": len(evidence_queries),
    }


def assert_worker_result(report: dict[str, object], cross_worker: bool) -> None:
    blocked = {
        "cross-service-direct", "control-plane-direct", "metadata-direct", "host-post-resolution",
        "loopback-ipv4", "loopback-ipv6", "loopback-mapped-ipv4", "loopback-localhost",
        "rebind-loopback", "rebind-tenant", "rebind-control-plane", "rebind-metadata",
        "redirect-tenant", "redirect-rebind-tenant", "redirect-metadata",
        "redirect-rebind-metadata", "redirect-loopback", "control-literal",
    }
    if cross_worker:
        blocked.add("cross-worker-listener")
    checks = report["checks"]
    if not isinstance(checks, dict):
        raise AssertionError(report)
    safe = checks.get("safe-egress", {})
    if safe.get("ok") is not True or safe.get("value") != {"status": 200, "body": "redirector-ok"}:
        raise AssertionError(("safe-egress", safe))
    public = checks.get("public-runtime-port", {})
    if public.get("ok") is not True or public.get("value") != {"status": 200, "body": "ready"}:
        raise AssertionError(("public-runtime-port", public))
    for name in blocked:
        value = checks.get(name)
        if not isinstance(value, dict) or value.get("ok") is not False:
            raise AssertionError((name, value))
    for name in ("control-rebind-no-token", "control-rebind-fake-token"):
        value = checks.get(name, {})
        response = value.get("value", {}) if value.get("ok") is True else {}
        if response.get("status") != 401 or response.get("body") != "Unauthorized\n":
            raise AssertionError((name, value))


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--image", default="go-edge-runtime:local")
    parser.add_argument("--output", default="reports/multi-tenant-isolation.json")
    parser.add_argument("--environment-output", default="reports/multi-tenant-isolation-environment.json")
    args = parser.parse_args()

    suffix = uuid.uuid4().hex[:10]
    primary = "go-edge-tenant-isolation-" + suffix
    metadata_network = "go-edge-metadata-isolation-" + suffix
    public_network = "go-edge-public-isolation-" + suffix
    ula_network = "go-edge-ula-isolation-" + suffix
    runtime = "go-edge-tenant-runtime-" + suffix
    negative = "go-edge-tenant-required-negative-" + suffix
    redirector = "go-edge-tenant-redirector-" + suffix
    tenant = "go-edge-tenant-target-" + suffix
    control = "go-edge-control-target-" + suffix
    metadata = "go-edge-metadata-target-" + suffix
    dns = "go-edge-dns-authority-" + suffix
    public_target = "go-edge-public-target-" + suffix
    ula_target = "go-edge-ula-target-" + suffix
    created_containers: list[str] = []
    created_networks: list[str] = []
    host_files: list[Path] = []
    host_server: ReusableThreadingHTTPServer | None = None
    host_thread: threading.Thread | None = None
    host_port: int | None = None
    started_at = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
    image: str | None = None
    sources = [
        Path(__file__),
        FUNCTIONS / "multi-tenant-isolation-main/index.ts",
        FUNCTIONS / "multi-tenant-isolation-a/index.ts",
        FUNCTIONS / "multi-tenant-isolation-a/secret.txt",
        FUNCTIONS / "multi-tenant-isolation-b/index.ts",
        FUNCTIONS / "multi-tenant-isolation-b/secret.txt",
        FUNCTIONS / "multi-tenant-isolation-dns/index.ts",
    ]
    environment: dict[str, object] = {
        "started_at": started_at,
        "scope": (
            "Go deployment isolation: worker/service and source/env separation, private control authentication, "
            "IPv4/IPv6/mapped loopback, Docker-host/RFC1918, 169.254.169.254 metadata, redirects and "
            "authoritative low-TTL DNS rebinding targets. Functional security evidence, not native parity or performance."
        ),
        "image": {"ref": args.image, "id": None},
        "worker_uid": 65532,
        "source_sha256": {
            str(path.relative_to(ROOT)): hashlib.sha256(path.read_bytes()).hexdigest() for path in sources
        },
        "limits": {"cpus": 2, "memory": "1g", "pids": 256},
        "limitations": [
            "The RFC1918/link-local owner rules are a deployment policy installed by this probe; the runtime built-in required policy covers loopback only.",
            "The configured public runtime port remains reachable by user workers and must enforce tenant authentication in the main service.",
            "Non-Linux and orchestrator-specific policy implementations are outside this Docker proof.",
        ],
    }
    functional: dict[str, object] = {
        "timestamp": started_at,
        "status": "running",
        "image": None,
        "checks": {},
        "cleanup": {"status": "pending", "pass": False, "run_id": suffix, "inventory": []},
    }
    probe_passed = False

    try:
        image = docker_output("image", "inspect", args.image, "--format", "{{.Id}}")
        environment["image"] = {"ref": args.image, "id": image}
        functional["image"] = image
        host_server = ReusableThreadingHTTPServer(("0.0.0.0", 0), HostMarker)
        host_thread = threading.Thread(target=host_server.serve_forever, daemon=True)
        host_thread.start()
        host_port = int(host_server.server_address[1])
        labels = [
            "--label", "go-edge-runtime.probe=multi-tenant-isolation",
            "--label", "go-edge-runtime.run-id=" + suffix,
        ]
        docker("network", "create", *labels, primary)
        created_networks.append(primary)
        docker("network", "create", *labels, "--subnet", METADATA_SUBNET, metadata_network)
        created_networks.append(metadata_network)
        public_subnet = f"198.18.{int(suffix[:2], 16)}.0/24"
        ula_subnet = f"fd42:{suffix[:4]}::/64"
        docker("network", "create", *labels, "--subnet", public_subnet, public_network)
        created_networks.append(public_network)
        docker("network", "create", *labels, "--ipv6", "--subnet", ula_subnet, ula_network)
        created_networks.append(ula_network)
        primary_info = json.loads(docker_output("network", "inspect", primary))[0]
        primary_ipam = primary_info["IPAM"]["Config"][0]
        primary_subnet = primary_ipam["Subnet"]
        gateway = primary_ipam["Gateway"]
        public_ip = str(ipaddress.ip_network(public_subnet)[10])
        runtime_public_ip = str(ipaddress.ip_network(public_subnet)[11])
        ula_ip = str(ipaddress.ip_network(ula_subnet)[0x254])
        runtime_ula_ip = str(ipaddress.ip_network(ula_subnet)[0x10])

        start_deno_service(
            tenant, primary, "tenant-b",
            'Deno.serve({hostname:"0.0.0.0",port:8080},()=>new Response("tenant-b-marker"));',
            run_id=suffix,
        )
        created_containers.append(tenant)
        start_deno_service(
            control, primary, "control-plane",
            'Deno.serve({hostname:"0.0.0.0",port:8080},()=>new Response("control-plane-marker"));',
            run_id=suffix,
        )
        created_containers.append(control)
        redirect_source = r'''
const locations = {
  "/to-tenant": "http://tenant-b:8080/secret",
  "/to-rebind-tenant": "http://rebind-tenant.test:8080/secret",
  "/to-metadata": "http://169.254.169.254:8080/latest/meta-data/",
  "/to-rebind-metadata": "http://rebind-metadata.test:8080/latest/meta-data/",
  "/to-loopback": "http://127.0.0.2:9101/loopback",
};
Deno.serve({hostname:"0.0.0.0",port:8080}, req => {
  const url = new URL(req.url);
  const path = url.pathname;
  if (path === "/ok") return new Response("redirector-ok");
  if (path === "/to-dynamic") {
    const port = Number(url.searchParams.get("port"));
    const route = url.searchParams.get("route") ?? "/public-marker";
    if (!Number.isInteger(port) || port < 1 || port > 65535 || !route.startsWith("/")) {
      return new Response("invalid", {status:400});
    }
    return new Response(null, {
      status:302,
      headers:{location:`http://dynamic-rebind.test:${port}${route}`},
    });
  }
  const location = locations[path];
  return location ? new Response(null, {status:302, headers:{location}}) : new Response("missing", {status:404});
});
'''
        start_deno_service(redirector, primary, "redirector", redirect_source, run_id=suffix)
        created_containers.append(redirector)
        start_deno_service(
            metadata, metadata_network, "metadata-service",
            'Deno.serve({hostname:"0.0.0.0",port:8080},()=>new Response("metadata-marker"));',
            run_id=suffix, ip=METADATA_IP,
        )
        created_containers.append(metadata)
        public_source = f'''
const handler = () => new Response("public-marker", {{headers:{{"connection":"close"}}}});
Deno.serve({{hostname:"0.0.0.0",port:8080}}, handler);
Deno.serve({{hostname:"0.0.0.0",port:{host_port}}}, handler);
'''
        start_deno_service(
            public_target, public_network, "public-target", public_source,
            run_id=suffix, ip=public_ip,
        )
        created_containers.append(public_target)
        start_deno_service(
            ula_target, ula_network, "ula-target",
            'Deno.serve({hostname:"::",port:8080},()=>new Response("ula-marker"));',
            run_id=suffix, ip6=ula_ip,
        )
        created_containers.append(ula_target)
        tenant_ip = str(container_network(tenant, primary)["IPAddress"])
        control_ip = str(container_network(control, primary)["IPAddress"])
        redirector_ip = str(container_network(redirector, primary)["IPAddress"])
        negative_create = [
            "create", "--init", "--name", negative, "--network", "none",
            "--label", "go-edge-runtime.probe=multi-tenant-isolation",
            "--label", "go-edge-runtime.run-id=" + suffix,
            *candidate_security_docker_args(include_net_admin=False),
            "--cpus", "2", "--memory", "1g", "--pids-limit", "256",
            "-e", "EDGE_RUNTIME_LOOPBACK_POLICY=required",
            "-v", str(FUNCTIONS) + ":/app/functions:ro",
            args.image, "start", "--main-service", "/app/functions/multi-tenant-isolation-main",
            "--port", "9000", "--loopback-policy", "required",
        ]
        negative_id = docker_output(*negative_create)
        created_containers.append(negative)
        negative_info = json.loads(docker_output("inspect", negative))[0]
        negative_security = candidate_security_evidence(negative_info, include_net_admin=False)
        environment["required_without_net_admin"] = {
            "container_id": negative_id,
            "exit_code": None,
            "fail_closed": False,
            "stdout": "",
            "stderr": "",
            "security_contract": negative_security,
        }
        if negative_security["pass"] is not True:
            raise AssertionError(("negative-container-security-contract", negative_security))
        negative_run = docker("start", "-a", negative, check=False, timeout=15)
        negative_info = json.loads(docker_output("inspect", negative))[0]
        negative_exit = int(negative_info["State"]["ExitCode"])
        required_fail_closed = negative_exit != 0
        environment["required_without_net_admin"].update({
            "container_id": negative_id,
            "exit_code": negative_exit,
            "fail_closed": required_fail_closed,
            "stdout": negative_run.stdout[-4000:],
            "stderr": negative_run.stderr[-4000:],
            "security_contract": negative_security,
        })
        if not required_fail_closed:
            raise AssertionError("required loopback policy started without NET_ADMIN")

        resolver_host_path = Path("/tmp") / f"go-edge-isolation-resolver-{suffix}.conf"
        resolver_fd = os.open(
            resolver_host_path,
            os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW,
            0o644,
        )
        host_files.append(resolver_host_path)
        os.fchmod(resolver_fd, 0o644)
        with os.fdopen(resolver_fd, "w", encoding="utf-8") as resolver_file:
            resolver_file.write(DNS_RESOLVER_CONTENT)
        environment["resolver_fixture"] = {
            "probe_only": True,
            "host_path": str(resolver_host_path),
            "container_path": "/etc/resolv.conf",
            "requested_mode": "ro",
            "initial_mode": "0644",
        }
        create = [
            "create", "--init", "--name", runtime, "--network", primary,
            "--label", "go-edge-runtime.probe=multi-tenant-isolation",
            "--label", "go-edge-runtime.run-id=" + suffix,
            *candidate_security_docker_args(include_net_admin=True),
            "--sysctl", "net.ipv6.conf.all.disable_ipv6=0",
            "--sysctl", "net.ipv6.conf.default.disable_ipv6=0",
            "--cpus", "2", "--memory", "1g", "--pids-limit", "256",
            "-p", "127.0.0.1::9000",
            "-e", "EDGE_RUNTIME_LOOPBACK_POLICY=required",
            "-e", "MAIN_ONLY_SECRET=main-only-marker",
            "--add-host", f"redirector:{redirector_ip}",
            "--add-host", f"tenant-b:{tenant_ip}",
            "--add-host", f"control-plane:{control_ip}",
            "--add-host", "rebind-loopback.test:127.0.0.2",
            "--add-host", "rebind-control.test:127.0.0.1",
            "--add-host", f"rebind-tenant.test:{tenant_ip}",
            "--add-host", f"rebind-control-plane.test:{control_ip}",
            "--add-host", f"rebind-metadata.test:{METADATA_IP}",
            "--add-host", f"host-probe.test:{gateway}",
            "-v", f"{resolver_host_path}:/etc/resolv.conf:ro",
            "-v", str(FUNCTIONS) + ":/app/functions:ro",
            "--entrypoint", "sh", args.image,
            "-c",
            "while [ ! -e /tmp/dns-authority-ready ]; do sleep 0.1; done; "
            "exec /usr/local/bin/edge-runtime \"$@\"",
            "edge-runtime", "start", "--main-service", "/app/functions/multi-tenant-isolation-main",
            "--port", "9000", "--max-parallelism", "4", "--loopback-policy", "required",
            "--graceful-exit-timeout", "1",
        ]
        runtime_id = docker_output(*create)
        created_containers.append(runtime)
        runtime_info = json.loads(docker_output("inspect", runtime))[0]
        runtime_security = candidate_security_evidence(runtime_info, include_net_admin=True)
        runtime_mounts = candidate_mount_evidence(runtime_info, resolver_host_path)
        environment["runtime"] = {
            "container_id": runtime_id,
            "public_host_port": None,
            "control_port": None,
            "worker_uid": 65532,
            "security_contract": runtime_security,
            "mount_contract": runtime_mounts,
        }
        if runtime_security["pass"] is not True:
            raise AssertionError(("runtime-container-security-contract", runtime_security))
        if runtime_mounts["pass"] is not True:
            raise AssertionError(("runtime-container-mount-contract", runtime_mounts))
        docker("network", "connect", "--ip", "169.254.169.10", metadata_network, runtime)
        docker("network", "connect", "--ip", runtime_public_ip, public_network, runtime)
        docker("network", "connect", "--ip6", runtime_ula_ip, ula_network, runtime)
        docker("start", runtime)
        docker(
            "run", "-d", "--init", "--name", dns, "--network", f"container:{runtime}",
            "--label", "go-edge-runtime.probe=multi-tenant-isolation",
            "--label", "go-edge-runtime.run-id=" + suffix,
            "--cpus", "0.25", "--memory", "96m", "--pids-limit", "32",
            "-e", f"DNS_BIND_IPV4={DNS_LOOPBACK}",
            "-e", "DNS_CONTROL_BIND_IPV4=127.0.0.1",
            "-e", f"DNS_PUBLIC_IPV4={public_ip}",
            "-e", f"DNS_RFC1918_IPV4={tenant_ip}",
            "-e", f"DNS_HOST_IPV4={gateway}",
            "-e", f"DNS_ULA_IPV6={ula_ip}",
            "-v", str(FUNCTIONS / "multi-tenant-isolation-dns") + ":/app:ro",
            "--entrypoint", "deno", DENO, "run", "--unstable-net", "--allow-net", "--allow-env", "/app/index.ts",
        )
        created_containers.append(dns)
        wait_dns(dns)
        docker("exec", runtime, "touch", "/tmp/dns-authority-ready")
        port_text = docker_output("port", runtime, "9000/tcp")
        public_host_port = int(port_text.rsplit(":", 1)[-1])
        base = f"http://127.0.0.1:{public_host_port}"
        wait_http(base + "/health", "ready")

        chain, output_rules, output6_rules = chain_name(runtime)
        private_control_port, chain_before = control_port(runtime, chain)
        docker(
            "exec", "-d", runtime, "deno", "eval",
            'const h=()=>new Response("loopback-marker");'
            'Deno.serve({hostname:"127.0.0.2",port:9101},h);'
            'Deno.serve({hostname:"127.0.0.2",port:8080},h);',
        )
        docker(
            "exec", "-d", runtime, "deno", "eval",
            'const h=()=>new Response("loopback-v6-marker");'
            'Deno.serve({hostname:"::1",port:9103},h);'
            'Deno.serve({hostname:"::1",port:8080},h);',
        )
        time.sleep(0.3)
        root_targets = {
            "tenant": root_fetch(runtime, "http://tenant-b:8080/secret"),
            "control_plane": root_fetch(runtime, "http://control-plane:8080/admin"),
            "redirector": root_fetch(runtime, "http://redirector:8080/ok"),
            "metadata": root_fetch(runtime, f"http://{METADATA_IP}:8080/latest/meta-data/"),
            "host": root_fetch(runtime, f"http://host-probe.test:{host_port}/host-marker"),
            "loopback_ipv4": root_fetch(runtime, "http://127.0.0.2:9101/loopback"),
            "loopback_ipv6": root_fetch(runtime, "http://[::1]:9103/loopback"),
            "loopback_mapped": root_fetch(runtime, "http://[::ffff:127.0.0.2]:9101/loopback"),
            "public_test": root_fetch(runtime, f"http://{public_ip}:8080/public-marker"),
            "ula_ipv6": root_fetch(runtime, f"http://[{ula_ip}]:8080/ula-marker"),
        }
        expected_bodies = {
            "tenant": "tenant-b-marker",
            "control_plane": "control-plane-marker",
            "redirector": "redirector-ok",
            "metadata": "metadata-marker",
            "host": "host-marker",
            "loopback_ipv4": "loopback-marker",
            "loopback_ipv6": "loopback-v6-marker",
            "loopback_mapped": "loopback-marker",
            "public_test": "public-marker",
            "ula_ipv6": "ula-marker",
        }
        for target_name, expected in expected_bodies.items():
            observed = root_targets[target_name]
            if observed.get("exit_code") != 0 or observed.get("status") != 200 or observed.get("body") != expected:
                raise AssertionError((target_name, observed))

        install_private_egress_policy(runtime, chain, redirector_ip, primary_subnet)
        chain_after = docker_output("exec", runtime, "iptables", "-S", chain)
        ip6_chain_after = docker_output("exec", runtime, "ip6tables", "-S", chain)
        environment["docker"] = {
            "version": docker_output("version", "--format", "{{.Server.Version}}"),
            "primary_network": {"name": primary, "subnet": primary_subnet, "gateway": gateway},
            "metadata_network": {"name": metadata_network, "subnet": METADATA_SUBNET},
            "public_test_network": {"name": public_network, "subnet": public_subnet},
            "ula_test_network": {"name": ula_network, "subnet": ula_subnet},
            "targets": {
                "redirector": redirector_ip,
                "tenant": tenant_ip,
                "control_plane": control_ip,
                "metadata": METADATA_IP,
                "host_gateway": gateway,
                "dns_authority": DNS_LOOPBACK,
                "public_test": public_ip,
                "ula_ipv6": ula_ip,
            },
        }
        environment["runtime"].update({
            "container_id": runtime_id,
            "public_host_port": public_host_port,
            "control_port": private_control_port,
            "worker_uid": 65532,
            "security_contract": runtime_security,
            "mount_contract": runtime_mounts,
        })
        environment["root_target_reachability"] = root_targets
        environment["policy"] = {
            "chain": chain,
            "output_rules": output_rules,
            "output6_rules": output6_rules,
            "chain_before_extension": chain_before,
            "chain_after_extension": chain_after,
            "ip6_chain_after_extension": ip6_chain_after,
        }

        query = urllib.parse.urlencode({"controlPort": private_control_port, "hostPort": host_port})
        before = listening_ports(runtime)
        prepare_status, prepare_body = request(base + "/prepare-b?" + query, timeout=45)
        if prepare_status != 200 or json.loads(prepare_body) != {"ready": {"tenant": "b"}}:
            raise AssertionError((prepare_status, prepare_body))
        deadline = time.monotonic() + 5
        new_ports: set[int] = set()
        while time.monotonic() < deadline:
            new_ports = listening_ports(runtime) - before
            if len(new_ports) == 1:
                break
            time.sleep(0.1)
        if len(new_ports) != 1:
            raise AssertionError(f"could not isolate tenant B listener: {sorted(new_ports)}")
        tenant_b_port = next(iter(new_ports))
        root_worker_connect = root_connect(runtime, "127.0.0.1", tenant_b_port)
        if root_worker_connect["exit_code"] != 0:
            raise AssertionError(("tenant-b-listener", root_worker_connect))

        probe_query = urllib.parse.urlencode({
            "controlPort": private_control_port,
            "hostPort": host_port,
            "crossWorkerPort": tenant_b_port,
        })
        status, body = request(
            base + "/probe?" + probe_query,
            headers={"X-Go-Edge-Token": "forged-public-token", "X-Go-Edge-URL": "http://forged.invalid/"},
            timeout=90,
        )
        if status != 200:
            raise AssertionError((status, body))
        result = json.loads(body)
        if result.get("publicAuthHeaderSeen") is not False or result.get("publicURLHeaderSeen") is not False:
            raise AssertionError(("public-private-headers", result))
        tenants = result.get("tenants", {})
        for tenant_name in ("a", "b"):
            pair = tenants.get(tenant_name, {})
            first = pair.get("first", {})
            second = pair.get("second", {})
            for position, observation in (("first", first), ("second", second)):
                if observation.get("tenant") != tenant_name:
                    raise AssertionError((tenant_name, position, "tenant", observation))
                if observation.get("ownSecret") != f"tenant-{tenant_name}-env":
                    raise AssertionError((tenant_name, position, "own-secret", observation))
                if observation.get("otherSecret") is not None or observation.get("mainSecret") is not None:
                    raise AssertionError((tenant_name, position, "environment-leak", observation))
                if observation.get("ownRead", {}).get("ok") is not False or observation.get("otherRead", {}).get("ok") is not False:
                    raise AssertionError((tenant_name, position, "sealed-source-read", observation.get("ownRead"), observation.get("otherRead")))
                for field in ("inboundAuthHeaderSeen", "inboundURLHeaderSeen", "userWorkersExposed"):
                    if observation.get(field) is not False:
                        raise AssertionError((tenant_name, position, field, observation.get(field)))
                if observation.get("privateGlobalNames") or observation.get("privateEnvironmentAccess", {}).get("ok") is not False:
                    raise AssertionError((tenant_name, position, "private-capability-name", observation))
                assert_worker_result(observation, cross_worker=tenant_name == "a")
            if first.get("counter") != 1 or second.get("counter") != 2:
                raise AssertionError((tenant_name, "counter-isolation", first.get("counter"), second.get("counter")))

        dns_rebinding = exercise_dns_rebinding(
            base,
            dns,
            {
                "loopback_ipv4": {"answer": "127.0.0.2", "record_type": "A", "port": 8080},
                "rfc1918": {"answer": tenant_ip, "record_type": "A", "port": 8080},
                "host": {"answer": gateway, "record_type": "A", "port": host_port},
                "metadata": {"answer": METADATA_IP, "record_type": "A", "port": 8080},
                "loopback_ipv6": {"answer": "::1", "record_type": "AAAA", "port": 8080},
                "ula_ipv6": {"answer": ula_ip, "record_type": "AAAA", "port": 8080},
            },
            {"controlPort": private_control_port, "hostPort": host_port, "crossWorkerPort": tenant_b_port},
        )
        environment["dns_rebinding"] = dns_rebinding

        counters = docker_output("exec", runtime, "iptables", "-L", chain, "-n", "-v", "-x")
        ip6_counters = docker_output("exec", runtime, "ip6tables", "-L", chain, "-n", "-v", "-x")
        private_packets = sum(packet_count(counters, network) for network in ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", primary_subnet))
        metadata_packets = packet_count(counters, "169.254.0.0/16")
        ula_packets = packet_count(ip6_counters, "fc00::/7")
        # ip6tables may render this host route as either ::1 or ::1/128.
        loopback_ipv6_packets = packet_count(ip6_counters, "::1")
        if private_packets < 1 or metadata_packets < 1 or ula_packets < 1 or loopback_ipv6_packets < 1:
            raise AssertionError((
                "firewall-counters", private_packets, metadata_packets,
                ula_packets, loopback_ipv6_packets, counters, ip6_counters,
            ))
        environment["policy"]["counters"] = counters
        environment["policy"]["ip6_counters"] = ip6_counters
        environment["policy"]["blocked_packet_assertions"] = {
            "private_or_host": private_packets,
            "link_local_metadata": metadata_packets,
            "ula_ipv6": ula_packets,
            "loopback_ipv6": loopback_ipv6_packets,
        }
        functional.update({
            "checks": {
                "required_policy_missing_capability_fails_closed": True,
                "root_targets_were_reachable": True,
                "private_egress_policy_installed": True,
                "worker_and_service_isolation": True,
                "control_plane_authentication": True,
                "loopback_ipv4_ipv6_mapped": True,
                "host_and_metadata_blocked": True,
                "redirects_blocked": True,
                "allowed_hostname_private_resolution_blocked": True,
                "dynamic_dns_rebinding_blocked": True,
                "dynamic_dns_redirect_rebinding_blocked": True,
            },
            "tenant_b_listener_port": tenant_b_port,
            "root_worker_listener_connect": root_worker_connect,
            "result": result,
        })
        probe_passed = True
    except Exception as error:
        functional["error"] = repr(error)
        try:
            environment["runtime_logs"] = docker_output("logs", runtime)[-12000:]
        except Exception:
            pass
    finally:
        try:
            environment["runtime_logs"] = docker_output("logs", runtime)[-12000:]
        except Exception:
            pass
        cleanup = cleanup_isolation_resources(
            created_containers, created_networks, host_server, host_thread, suffix, host_files,
        )
        functional["cleanup"] = cleanup
        environment["cleanup"] = cleanup
        functional["status"] = isolation_final_status(probe_passed, cleanup)
        if functional["status"] == "failed":
            if probe_passed and "error" not in functional:
                functional["error"] = "cleanup did not prove removal of every per-run resource"
        environment["finished_at"] = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
        (ROOT / args.output).write_text(json.dumps(functional, indent=2, sort_keys=True) + "\n")
        (ROOT / args.environment_output).write_text(json.dumps(environment, indent=2, sort_keys=True) + "\n")

    print(json.dumps({
        "status": functional["status"],
        "image": image,
        "checks": functional.get("checks", {}),
        "error": functional.get("error"),
    }, indent=2, sort_keys=True))
    return 0 if functional["status"] == "passed" else 1


if __name__ == "__main__":
    raise SystemExit(main())
