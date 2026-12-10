# Multi-tenant worker isolation gate

The Go runtime uses an authenticated TCP control listener on loopback. User
workers therefore share more of the host network namespace than native
Supabase workers, whose control transport is in-process. Production deployment
must enforce both runtime and network boundaries; application JavaScript alone
is not a security boundary.

## Required layers

1. Start the runtime with `--loopback-policy=required` (or
   `EDGE_RUNTIME_LOOPBACK_POLICY=required`) and Linux `NET_ADMIN`. The runtime
   runs user workers as UID/GID 65532, allows established replies plus the
   private control and configured public ports, and rejects other
   `127.0.0.0/8`, `::1/128`, and IPv4-mapped loopback destinations. Required
   mode exits when these rules cannot be installed.
2. Apply an owner-, cgroup-, or pod-based egress policy after DNS resolution.
   It must deny RFC1918, link-local and cloud metadata ranges unless a narrowly
   identified service is required. In particular, deny
   `169.254.169.254/32`; hostname allowlists alone do not stop DNS rebinding to
   a private address.
3. Give each user worker explicit `permissions.allow_net`, env and filesystem
   capabilities. The main service remains the tenant-authentication boundary.
   The configured public runtime port is intentionally reachable from user
   workers for native-compatible internal requests, so every route on that
   service must authenticate and authorize the tenant.
4. Keep the control token private. Requests reaching the loopback control
   listener without the main/event/worker token must return 401. Public ingress
   strips `X-Go-Edge-Token` and `X-Go-Edge-URL`; user requests cannot supply
   transport credentials. Every proxied hop also drops a caller-supplied
   `X-Go-Edge-Connection`: the host alone uses it to carry the client's
   `Connection` header across pooled worker connections, and workers see that
   value as `connection` again. The framed listener and the main worker's HTTP
   listener are Unix sockets in directories only the supervisor's UID can
   enter (mode 0700), so UID 65532 cannot open them, and both still require
   the control or main token. When the state directory is too long for a
   socket address (107 bytes), they fall back to loopback ports, which the
   required policy also keeps out of reach.
5. Assign a distinct canonical `servicePath` to each tenant/configuration
   identity. Native-compatible worker pools are keyed by service path, so the
   main service must not submit different env, permission, tmpfs or S3 credential
   sets for the same path unless it requests a forced fresh worker. The release
   gate proves separate tenant paths; it does not turn one path into a dynamic
   credential boundary.

`best-effort` loopback policy is unsuitable for a multi-tenant production
deployment because it continues after kernel-rule installation fails.

The production container contract runs the supervisor as `0:0` so it can
install owner firewall rules and create UID/GID 65532 worker processes. Docker
drops every capability and adds back exactly `CHOWN`, `DAC_OVERRIDE`, `KILL`,
`NET_ADMIN`, `SETGID`, and `SETUID`; the container is unprivileged, uses
`no-new-privileges=true`, and has a read-only root filesystem. The only
container-local writable filesystems are these exact tmpfs mounts:

```text
/run  rw,nosuid,nodev,noexec,mode=0755,size=16m
/tmp  rw,nosuid,nodev,exec,mode=1777,size=512m
```

`/tmp` remains executable because the supervisor places generated worker
executables there. `EXT_AI_CACHE_DIR=/tmp/go-edge-ai-cache` keeps the ONNX cache
inside that bounded tmpfs. `/run` holds the xtables lock and is non-executable.
The supervisor's elevated boundary does not extend to user functions: their
Deno processes still run as UID/GID 65532 with no effective, permitted, or
ambient capabilities.

## Executable Docker proof

Run the gate independently:

```bash
python3 scripts/probe_multi_tenant_isolation.py \
  --image go-edge-runtime:local \
  --output reports/multi-tenant-isolation.json \
  --environment-output reports/multi-tenant-isolation-environment.json
```

The script uses unique disposable containers and networks and does not alter
`scripts/verify.sh`. A future canonical-gate integration can run the command
after the image build and add both JSON files to the verification manifest.

The authoritative DNS case writes one fixed, run-scoped host resolver file at
`/tmp/go-edge-isolation-resolver-<run-id>.conf` and binds it read-only at
`/etc/resolv.conf`. The candidate cannot alter resolver configuration. This is
a probe-only DNS fixture and is excluded from the production candidate mount
contract. Docker inspect evidence must show exactly this read-only bind plus
the read-only function-source bind; any writable, missing, changed, or extra
bind or volume fails the probe. The host file uses mode `0644` so UID 65532
workers can read it. Cleanup verifies its fixed-content SHA-256 and proves
exact removal.

The gate first proves every adversarial endpoint is reachable by container
root. It then installs the same type of UID-65532 private-egress rules required
from a production network policy and invokes real user workers. A passing run
requires all of the following:

- the candidate's Docker inspect data exactly matches the production user,
  read-only-rootfs, capability, privilege, security-option, tmpfs, and AI-cache
  environment contract;
- required loopback policy refuses to start when an otherwise identical
  hardened container omits only `NET_ADMIN`;
- tenant A and B retain separate module globals and env values, while physical
  source paths from both the current and sibling service remain hidden;
- tenant A cannot connect directly to tenant B's user-worker listener;
- a user worker cannot recover main-only env values, private bootstrap globals,
  transport headers, or `EdgeRuntime.userWorkers`;
- direct and allowed-hostname attempts to a sibling service, a simulated
  control-plane service, the Docker host gateway and `169.254.169.254` fail;
- IPv4, IPv6, IPv4-mapped IPv6, `localhost`, and hostname-to-loopback attempts
  fail outside the configured public/control exceptions;
- redirects to literal or allowed-hostname private targets fail, while the
  explicitly permitted redirect fixture remains reachable;
- the private control port returns 401 with no token and with a forged token;
- public ingress removes forged private transport headers; and
- firewall packet counters show both RFC1918/host and link-local metadata
  packets were rejected.

The environment report records the exact image ID, Docker version, network
subnets and target addresses, source hashes, runtime chain before and after the
deployment extension, packet counters, root reachability and container logs.
Its `runtime.security_contract` records expected and observed Docker inspect
values for the production candidate. `required_without_net_admin.security_contract`
records the negative control, whose capability set differs only by the absence
of `NET_ADMIN`. Any missing, changed, duplicate, or extra controlled value
fails the probe; the report's boolean result is evidence rather than a value a
later release gate may trust without recomputing the comparison.
The functional report contains only fixed test markers, error classes and
boolean outcomes; it never records a real control token.

Both reports also contain the same top-level `cleanup` proof. Every container
and network is registered only after this run creates it, carries the unique
run ID in its name and Docker label, and is removed in reverse dependency
order. Each inventory row records the removal return code plus a second Docker
inspect. Absence is accepted only when the typed inspect returns code 1, stdout
is the empty JSON array, and stderr exactly names that run-scoped container or
network using Docker's corresponding not-found message. Generic errors that
merely contain `not found` are rejected and retained as unconfirmed evidence.
The release gate derives the exact nine container and four network names from
the run ID, requires exact cleanup schemas, and independently queries both
Docker label inventories plus the resolver path; every residual inventory must
be empty. The in-process host fixture separately records shutdown, close,
thread-join, and closed-socket results. The resolver bind source has its own
`host_file` row binding its host and container paths, regular-file identity,
mode, final SHA-256, unlink result, and post-unlink absence. The functional
`status` remains `running` until all cleanup finishes; any nonzero removal
result, ambiguous Docker error, live thread, open socket, or retained resolver
file forces `status: failed` and exit code 1, including when the functional
probe raised earlier.

## Scope boundaries

The DNS case uses a run-scoped authoritative server with one-second TTL answers
and records every public-to-forbidden answer transition. This exercises the
post-resolution property needed to stop rebinding and the resolver transition;
it is not a general resolver cache benchmark.
The proof is Linux/Docker-specific. Kubernetes NetworkPolicy, Cilium, service
mesh, VM firewall and non-Linux deployments need an equivalent test against
their real enforcement point.

The probe blocks RFC1918 and link-local traffic for worker UID 65532 while
allowing one explicit redirect fixture. It does not prescribe which private
services a deployment may intentionally expose. Any exception should bind a
destination identity and port, must not include metadata or the whole tenant
network, and needs its own cross-tenant authorization test.

The public runtime port remains an architectural exception. This gate proves
that its fixture exposes only the expected health response; it cannot prove
the authorization of an application-specific router. Production approval must
test real tenant identities against every main-service route.
