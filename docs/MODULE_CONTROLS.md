# Module and outbound-network controls

Supabase `WorkerOptions` contains two module-loader switches and an optional
permission object that materially affect worker creation. The Go host translates
those values into the independent Deno/V8 compiler and worker process instead of
passing them to Supabase's Rust runtime.

## `noNpm`

In the pinned native implementation, `noNpm: true` disables automatic discovery
of a nearby `package.json`. It does not prohibit an explicit `npm:` specifier.
Mapping this option to Deno CLI `--no-npm` was therefore incorrect: that flag
rejects all npm resolution.

Go now sets `DENO_NO_PACKAGE_JSON=1` only for the standalone compile step. A
worker whose source imports `npm:is-even` still starts with `noNpm: true`. With
the option absent, an ancestor `package.json` is discovered and Deno enters
manual/BYONM resolution, matching the native failure when its declared package
is absent from `node_modules`. `noNpm` graphs currently bypass compiled-template
reuse so an artifact produced under one discovery policy cannot be reused under
the other.

## `allowRemoteModules`

`allowRemoteModules: true` permits declared HTTP(S) dependencies during graph
capture. `false` passes Deno's no-remote control to the compiler. The immutable
graph boundary still applies after capture: a worker can load only the recorded
remote modules, and its runtime does not fall back to the original URL.

## `permissions.allow_net` and `deny_net`

The worker process applies Deno network permissions:

| Worker option | Tested behavior |
| --- | --- |
| `allow_net: []` | All outbound hosts are allowed. |
| `allow_net: ["module-controls-echo:8080"]` | The named host and port are allowed. |
| `allow_net: ["blocked.invalid"]` | Access to the echo service fails with `NotCapable`. |
| `allow_net: null, deny_net: []` | All application access outside loopback fails with `NotCapable`. |
| `allow_all: true` | Worker starts with net/read/write/import/sys capability expansion, while env remains `envVars`-scoped and subprocess/FFI stay denied. Virtual host paths remain unavailable. |

The Go architecture uses a private authenticated TCP listener between the
worker process and its host. Consequently, the deny-all form retains access to
`127.0.0.1` for that bridge. Native workers use an in-process transport and do
not need this exception. Go captures the private engine calls before user code
loads and rejects user `fetch`, `Deno.connect`, `Deno.connectTls`, Node `net`,
`node:http`, `node:https`, `node:tls` and `node:http2` loopback targets across
the full IPv4 `127/8` range, IPv4-mapped IPv6, `localhost`, `::1` and
`0.0.0.0`. Dynamic named/default imports of those Node network builtins use the
same immutable guard, so importing a fresh `connect` or `request` binding cannot
bypass the static facade.

The runtime's own configured public HTTP/TLS ports are an explicit exception:
native main/user workers use that listener for internal requests such as shared
outbound trace accounting. Those ports are passed to each user worker as an
allowlist; every other loopback port remains rejected. Private control RPCs use
captured engine references and are unaffected. The comparison container records
the native public-listener behavior and the Go public-port allowlist as an
intentional, bounded architectural difference.

### Kernel loopback policy

The application guard is paired with an optional Linux owner firewall. Set
`EDGE_RUNTIME_LOOPBACK_POLICY=required` (or pass
`--loopback-policy=required`) in a container with `NET_ADMIN`. The image ships
`iptables`/`ip6tables`; Go installs a unique `OUTPUT` chain for worker UID
65532, permits established replies, the authenticated control port and the
configured public HTTP/TLS ports, then rejects other `127.0.0.0/8`, `::1`, and
IPv4-mapped IPv6 (`::ffff:127.0.0.0/104`) destinations. User workers are
started with UID/GID 65532 and their private working tree is transferred to
that identity. `best-effort` logs and retains
the application guard when the host cannot install the rules; `disabled` keeps
the previous host-test behavior.

`scripts/probe_loopback_policy.py` starts the Go image with `NET_ADMIN`,
observes a UID-65532 worker, starts a separate root-owned listener on port
9001, and attempts a fresh shell TCP connection under UID 65532. The
configured public port connects, while port 9001 is rejected by the kernel;
the report also captures the IPv4 and IPv6 rule chains in
`reports/loopback-policy-docker.json`, including the mapped-IPv4 reject rule.
The current Docker host has no IPv6 loopback interface, so the IPv6 rule
installation is verified but active IPv6 and mapped-IPv4 connection attempts
are recorded as skipped. This proves the owner-policy
deployment mode in the tested container; separate network namespaces, DNS
rebinding and non-Linux firewall implementations remain deployment work.

Supabase's public runtime adapter rejects subprocess and FFI APIs regardless of
the supplied permission object. The probe exercises `allow_run` while both
runtimes still return the same explicit subprocess rejection. For
`permissions.allow_all: true`, Go expands the Deno net/read/write/import/sys
categories while preserving the public envVars, subprocess and FFI boundaries;
the virtual host filesystem remains unavailable. Native and Go agree on those
capability classes in the bounded probe, while backend-specific diagnostic text
is retained in the raw results. Complete env/read/write/import/sys, conflicting
allow/deny, IPv6, redirect and DNS-rebinding combinations remain in the
full-parity scope.

## Executed Docker evidence

`scripts/probe_module_controls.py` creates one isolated Docker network and a
pinned Deno echo service. It starts the native and Go images separately and runs
twelve route cases against each:

- explicit npm with `noNpm`, and `package.json` discovery without it;
- permitted and rejected remote modules;
- unrestricted, host-allowed, host-blocked and deny-all outbound requests.
- explicit `allow_run` requests, which remain rejected by the public adapter;
- `allow_all`, including the virtual-host-path, env and sys boundaries;
- loopback fetch, Deno connect, direct and dynamically imported Node net,
  HTTP/HTTPS/TLS/HTTP2 and WebSocket attempts on the runtime public port, plus
  the same static and dynamic Node APIs against a separate loopback listener to
  verify the Go allowlist.

The current bounded matrix passes 24/24 observations. Exact image IDs, fixture
hashes and container logs are stored in
`reports/module-controls-current-environment.json`; individual status, body and
error results are in `reports/module-controls-current.json` (the full-gate
aliases are `reports/module-controls-environment.json` and
`reports/module-controls-functional.json`; the final post-gate rerun is retained
as `reports/module-controls-final.json` and
`reports/module-controls-final-environment.json`).
These observations cover the listed cases only and do not establish complete
module or permission parity.
