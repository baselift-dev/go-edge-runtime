#!/usr/bin/env python3
import hashlib
import json
import os
import time
from pathlib import Path

try:
 from scripts.verification_manifest import snapshot_digest, sources as canonical_sources
except ImportError:  # Direct execution with scripts/ as sys.path[0].
 from verification_manifest import snapshot_digest, sources as canonical_sources

root=Path(__file__).resolve().parents[1]
reports=root/'reports'
read=lambda name:json.loads((reports/name).read_text())


def digest(path):
 data=b'symlink\0'+os.readlink(path).encode() if path.is_symlink() else path.read_bytes()
 return hashlib.sha256(data).hexdigest()


manifest=read('verification.json')
assert manifest.get('schema_version')==2,'verification manifest predates the release-gate schema'
assert manifest.get('status')=='passed' and manifest.get('stage')=='complete','latest verification gate did not complete'
current_sources=canonical_sources(root)
assert manifest.get('source_sha256')==current_sources,'current source does not match the completed verification gate'
assert manifest.get('source_snapshot_sha256')==snapshot_digest(current_sources),'verification source snapshot digest is invalid'
assert manifest.get('started_at') and manifest.get('finished_at'),'verification gate timestamps are incomplete'
required_stages=manifest.get('required_stages',[])
assert required_stages and len(required_stages)==len(set(required_stages)),'verification release contract is missing or invalid'
assert set(required_stages)==set(manifest.get('completed',{})),'completed stages do not exactly match the release contract'
for stage,result in manifest.get('completed',{}).items():
 for name,expected in result.get('artifacts',{}).items():
  path=reports/name
  assert path.exists() and digest(path)==expected,f'{name} from stage {stage} no longer matches the completed gate'


def gate_read(stage,name):
 completed=manifest.get('completed',{})
 assert stage in completed,f'{stage} is not part of the completed verification gate'
 expected=completed[stage].get('artifacts',{}).get(name)
 assert expected,f'{name} is not recorded under verification stage {stage}'
 path=reports/name
 assert path.exists() and digest(path)==expected,f'{name} no longer matches the completed gate'
 return json.loads(path.read_text())


# Only artifacts hashed into this exact gate may appear in the generated report.
f=gate_read('core','functional.json');o=gate_read('operations','operations.json')
p=gate_read('benchmark','performance.json');env=gate_read('environment','environment.json')
s3=gate_read('s3','s3-functional.json')
s3_large_delete=gate_read('s3-large-delete','s3-large-delete.json')
watcher=gate_read('watcher','watcher-current.json')
differences=gate_read('differences','known-differences.json')
lifecycle=gate_read('lifecycle','lifecycle-functional.json');cli=gate_read('cli','cli-functional.json')
pool=gate_read('pool','pool-functional.json');cleanup=gate_read('cleanup','cleanup-functional.json')
logging=gate_read('logging','logging-functional.json');main_exit=gate_read('main-exit','main-exit-functional.json')
cpu_zero=gate_read('cpu-zero','cpu-zero-functional.json');inspector=gate_read('inspector','inspector-functional.json')
cli_extra=gate_read('cli-extra','cli-extra-functional.json');telemetry=gate_read('telemetry','telemetry-functional.json')
wait_until=gate_read('wait-until','wait-until-functional.json');worker_options=gate_read('worker-options','worker-options-functional.json')
byonm=gate_read('byonm','byonm-functional.json');unbundle=gate_read('unbundle','unbundle-functional.json')
bundle_stdio=gate_read('bundle-stdio','bundle-stdio-functional.json');network=gate_read('network','network-functional.json')
http2_ws_extended=gate_read('http2-ws-extended','http2-ws-extended.json')
request_timeouts=gate_read('request-timeouts','request-timeouts-functional.json')
soft_retirement=gate_read('soft-retirement','soft-retirement-functional.json')
prelistener=gate_read('prelistener','prelistener-functional.json')
nested_options=gate_read('nested-options','nested-options-functional.json')
namespace_accessors=gate_read('namespace-accessors','namespace-accessors-functional.json')
core_isolation=gate_read('core-isolation','core-isolation-functional.json')
runtime_init=gate_read('runtime-init','runtime-init-functional.json')
runtime_init_crypto_stress=gate_read('runtime-init','runtime-init-crypto-stress.json')
module_controls=gate_read('module-controls','module-controls-functional.json')
loopback_policy=gate_read('loopback-policy','loopback-policy-docker.json')
resources=gate_read('resources','resource-functional.json');s3_memory=gate_read('s3-memory','s3-memory-functional.json')
s3_provider_faults=gate_read('s3-provider-faults','s3-provider-faults.json')
s3_options=gate_read('s3-options','s3-options-functional.json');s3_retry=gate_read('s3-retry','s3-retry-functional.json')
post_http2_name='http2-timeout-edges-functional.json'
post_http2=gate_read('http2-timeout-edges',post_http2_name)
post_http2_environment=gate_read('http2-timeout-edges','http2-timeout-edges-environment.json')
post_s3_longrun_name='s3-longrun-functional.json'
post_s3_longrun=gate_read('s3-longrun',post_s3_longrun_name)
npm_peer=gate_read('npm-peer-context','npm-peer-context.json')
npm_peer_collision=gate_read('npm-peer-collision','npm-peer-collision.json')
npm_registry_auth=gate_read('npm-registry-auth','npm-registry-auth.json')
context_options=gate_read('context-options','context-options-functional.json')
rate_window=gate_read('rate-window','rate-window-functional.json')
tmp_quota=gate_read('tmp-quota','tmp-quota-functional.json')
private_transport=gate_read('private-transport','private-transport-functional.json')
legacy_network=gate_read('legacy-network','legacy-network-functional.json')
cold=gate_read('startup','cold-start.json')
assert 'summary' in p,'benchmark has not completed'

gate_images=manifest.get('images',{})
assert {'go','native','engine','tests','s3'} <= set(gate_images),'verification image identities are incomplete'
expected_images={name:gate_images[name]['id'] for name in ('native','go')}
assert all(value.startswith('sha256:') for value in expected_images.values()),'verification image IDs are not content addressed'
assert p['containers']['go']['image']==expected_images['go'] and p['containers']['native']['image']==expected_images['native'],'benchmark images do not match this gate'
assert env['images']['go-edge-runtime:local']['id']==expected_images['go'],'environment Go image does not match this gate'
assert env['images']['supabase/edge-runtime:v1.76.2']['id']==expected_images['native'],'environment native image does not match this gate'
assert http2_ws_extended.get('status')=='passed' and http2_ws_extended.get('images')==expected_images and len(http2_ws_extended.get('cases',[]))==12 and all(row.get('pass') for row in http2_ws_extended['cases']),'extended HTTP/2/WebSocket evidence is incomplete or uses different images'
assert watcher.get('status')=='passed' and {row['runtime']:row['image'] for row in watcher.get('cases',[])}==expected_images,'watcher evidence is incomplete or uses different images'
assert len(post_http2)==20 and all(row.get('pass') and row.get('image')==expected_images.get(row.get('runtime')) for row in post_http2),'HTTP/2 timeout-edge evidence is incomplete or uses different images'
assert post_http2_environment.get('status')=='passed' and post_http2_environment.get('images')==expected_images,'HTTP/2 boundary evidence uses different images'
assert post_s3_longrun.get('status')=='passed' and post_s3_longrun.get('iterations')==120 and len(post_s3_longrun.get('cases',[]))==2 and all(row.get('pass') for row in post_s3_longrun['cases']) and {name:value['id'] for name,value in post_s3_longrun['images'].items()}==expected_images,'S3 longrun evidence is incomplete or uses different images'
assert s3_large_delete.get('status')=='passed' and s3_large_delete.get('images')==expected_images and len(s3_large_delete.get('cases',[]))==2 and all(row.get('pass') for row in s3_large_delete['cases']),'S3 large-delete evidence is incomplete or uses different images'
assert all(row.get('pass') and row.get('image')==expected_images.get(row.get('runtime')) for row in cold.get('samples',[])) and {row.get('runtime') for row in cold.get('samples',[])}==set(expected_images),'cold-start evidence is incomplete or uses different images'
for name,report in (('npm peer',npm_peer),('npm peer collision',npm_peer_collision),('npm registry auth',npm_registry_auth)):
 assert report.get('status')=='passed' and {runtime:value['id'] for runtime,value in report['images'].items()}==expected_images,f'{name} evidence uses different images'
labels={'hello':'Hello','json':'JSON POST','crypto':'WebCrypto + Node SHA-256','binary':'64 KiB binary POST','cold':'Cold invocation + cleanup','embedding':'gte-small embedding','s3':'S3 8 KiB read'}
generated_at=time.strftime('%Y-%m-%dT%H:%M:%SZ',time.gmtime())
lines=['# Docker comparison report','',
f"Report generated: {generated_at}; gate: {manifest['started_at']}–{manifest['finished_at']}",
f"Source snapshot SHA-256: `{manifest['source_snapshot_sha256']}`; function suite: {f['timestamp']}; benchmark: {p['timestamp']}",'',
'**Full native parity is not achieved; the requested rewrite objective remains unfinished.**',
'Implementation: Go server, worker management and supervision; independent Deno/V8 2.1.4 processes execute functions. No native Supabase runtime runs behind the Go server.','',
(f"Bounded negative probes still show **{differences['different']} known differences** (npm file offsets/EOF and bare require error classes); see [known-differences.json](known-differences.json). These are excluded from the positive pass count. The list is not exhaustive." if differences else 'The positive pass count covers the listed cases only; outstanding compatibility gaps remain.'),'',
'The user explicitly chose to fix confirmed native defects and record compatibility differences; those differences remain separate from equivalent pass counts.','',
'## Executed evidence','',f"- Function/protocol cases: **{f['passed']}/{f['total']} equivalent**.",
(f"- Internal engine namespace checks: **{sum(x['pass'] for x in core_isolation)}/{len(core_isolation)} passed** (main, user and event workers at boot and request/event time; no Deno.internal or symbol path to raw core). [Raw results](core-isolation-functional.json)." if core_isolation else '- Internal engine namespace checks are not part of this snapshot.'),
(f"- Nested WorkerOptions checks: **{sum(x['pass'] for x in nested_options)}/{len(nested_options)} passed** (temporary filesystem, permissions, telemetry and trace rules; known fields, enums, integer conversions, getters and no toJSON calls). Temporary quota cases execute actual writes, including null and max-u64 admission. [Raw results](nested-options-functional.json). Additional nested cases remain open; S3 and context evidence are listed separately." if nested_options else '- Additional nested WorkerOptions checks are not part of this snapshot.'),
(f"- Public namespace accessor checks: **{sum(x['pass'] for x in namespace_accessors)}/{len(namespace_accessors)} passed** (Deno, EdgeRuntime and Supabase descriptors and assignment, plus event telemetry flags). [Raw results](namespace-accessors-functional.json)." if namespace_accessors else '- Public namespace descriptor checks are not part of this snapshot.'),
(f"- Runtime initialization checks: **{sum(x['pass'] for x in runtime_init)}/{len(runtime_init)} passed** (static dependencies, top-level await, microtasks, virtual-file I/O, WebCrypto, data URLs, network and timers; private engine hooks remain hidden). [Raw results](runtime-init-functional.json)." if runtime_init else '- Exact runtime initialization boundary checks are not part of this snapshot.'),
(f"- WebCrypto initialization stress: **{runtime_init_crypto_stress['summary']['passed']}/{runtime_init_crypto_stress['summary']['scheduled']} passed** in **{len(runtime_init_crypto_stress['batches'])} fresh containers**, with {runtime_init_crypto_stress['summary']['asset_after_await']} post-await capability leaks and verified zero container residue. [Raw results](runtime-init-crypto-stress.json)." if runtime_init_crypto_stress else '- WebCrypto initialization stress is not part of this snapshot.'),
(f"- Module and network-control checks: **{sum(x['pass'] for x in module_controls)}/{len(module_controls)} passed** (`noNpm` package discovery, explicit npm imports, remote-module loading, and outbound `allow_net` all/host/deny/none cases). [Scope](../docs/MODULE_CONTROLS.md)." if module_controls else '- Module and outbound-network control checks are not part of this snapshot.'),
(f"- Linux loopback owner-policy Docker check: **passed** (required `NET_ADMIN`, UID 65532 worker, configured public port allowed and root-owned second listener blocked; IPv4/IPv6 chains captured, active `::1` and IPv4-mapped IPv6 connections rejected). [Raw results](loopback-policy-docker.json)." if loopback_policy and loopback_policy.get('status') == 'passed' and loopback_policy.get('checks', {}).get('other_ipv6_loopback_blocked') and loopback_policy.get('checks', {}).get('mapped_ipv4_loopback_blocked') else (f"- Linux loopback owner-policy Docker check: **passed** (required `NET_ADMIN`, UID 65532 worker, configured public port allowed and root-owned second listener blocked; IPv6 socket probe was unavailable in this container). [Raw results](loopback-policy-docker.json)." if loopback_policy and loopback_policy.get('status') == 'passed' else '- Linux loopback owner-policy Docker check is not part of this snapshot.')),
f"- Operational Docker checks: **{sum(x['pass'] for x in o)}/{len(o)} passed** (event workers, TLS, and ESZIP cross-execution).",
(f"- Event lifecycle Docker checks: **{sum(x.get('pass',False) for x in lifecycle)}/{len(lifecycle)} passed** (supervisor cancellation, delayed event drain, waitUntil log ordering, and SIGTERM exit code 15)." if lifecycle else '- Additional event lifecycle Docker checks are not recorded for this run.'),
(f"- CLI Docker checks: **{sum(x.get('pass',False) for x in cli)}/{len(cli)} passed** (wall/CPU/memory beforeunload ratios, source/ESZIP event entrypoint priority, default TLS port, and immediate SIGINT exit code 0)." if cli else '- Additional CLI Docker checks are not recorded for this run.'),
(f"- Logging Docker checks: **{sum(x.get('pass',False) for x in logging)}/{len(logging)} passed** (global/subcommand flags, host verbosity and source, main/event console output, and user event routing)." if logging else '- Additional logging Docker checks are not recorded for this run.'),
(f"- Additional CLI Docker checks: **{sum(x.get('pass',False) for x in cli_extra)}/{len(cli_extra)} passed** (public socket options, global static patterns, periodic rate cleanup configuration, deprecated decorators and bounded bundle timeouts). Native zero-timeout completion is nondeterministic; Go allows local-only compilation. Parser rejection exit codes remain different." if cli_extra else '- Additional CLI flag and bundle boundary checks are not recorded for this run.'),
(f"- Main exit Docker checks: **{sum(x.get('pass',False) for x in main_exit)}/{len(main_exit)} passed** (missing public Deno.exit, scheduled termination, exceptions, and rejected promises)." if main_exit else '- Additional main exit Docker checks are not recorded for this run.'),
(f"- Mixed zero CPU limit Docker checks: **{sum(x.get('pass',False) for x in cpu_zero)}/{len(cpu_zero)} passed** (soft/hard zero thresholds across all three policies)." if cpu_zero else '- Additional mixed zero CPU limit checks are not recorded for this run.'),
(f"- Pre-listener Docker checks: **{sum(x.get('pass',False) for x in prelistener)}/{len(prelistener)} passed** (completed modules, stalled top-level await, timers, waitUntil and busy boot; cleanup acknowledgement is separate from actual exit). See [prelistener-functional.json](prelistener-functional.json)." if prelistener else '- Pre-listener cleanup and exit checks are not recorded for this run.'),
(f"- Resource Docker contracts: **{sum(x.get('pass',False) for x in resources)}/{len(resources)} passed** (V8 allocation limits, isolate CPU, module boot supervision, three scheduling policies, per-entry timers, full memory-capture fields, asynchronous exception CPU and private capability isolation). Native interruption-event and zero-soft-alarm defects, plus any observed empty-503 cancellation response pairs, are separate in [resource-differences.json](resource-differences.json); see [resource boundaries](../docs/RESOURCES.md)." if resources else '- Isolate-resource contracts are not recorded for this run.'),
(f"- Inspector Docker checks: **{sum(x.get('pass',False) for x in inspector)}/{len(inspector)} passed** (discovery, create-before-session, dependency and handler breakpoints, source/lexical evaluation, reconnect, main with HTTP activity, event exclusion, package-boundary CommonJS parity, and the separately verified native inspected package-main `.cjs` rejection/Go-fix observation)." if inspector else '- Additional inspector Docker checks are not recorded for this run.'),
(f"- Application telemetry Docker checks: **{sum(x.get('pass',False) for x in telemetry)}/{len(telemetry)} passed** (OTLP JSON/Protobuf, providers, W3C parents, custom spans, counters/histograms, Replace console and main/event flags). Native engine-internal spans, SDK identities and the native Capture defect are outside this equivalent-case count; see [telemetry boundaries](../docs/TELEMETRY.md)." if telemetry else '- Application telemetry Docker checks are not recorded for this run.'),
(f"- Worker pool Docker checks: **{sum(x.get('pass',False) for x in pool)}/{len(pool)} passed** (per-service permits, force overflow, rotation, reservations, concurrent preparation, and oneshot fencing)." if pool else '- Additional worker pool Docker checks are not recorded for this run.'),
(f"- Cleanup Docker checks: **{sum(x.get('pass',False) for x in cleanup)}/{len(cleanup)} passed** (ACK deadline, zero-deadline dispatch, waitUntil protection, and per-request reservations)." if cleanup else '- Additional cleanup Docker checks are not recorded for this run.'),
(f"- waitUntil Docker checks: **{sum(x.get('pass',False) for x in wait_until)}/{len(wait_until)} passed** (argument identity, no thenable/species observation, rejection handling, pending task retention and cleanup). Native settled/duplicate/proxy retention bugs are recorded separately in [waitUntil differences](wait-until-differences.json), outside the equivalent-case count." if wait_until else '- Additional waitUntil Docker checks are not recorded for this run.'),
f"- Gate completed **{len(manifest['completed'])} stages** from {manifest['started_at']} to {manifest['finished_at']}; exact source, image and artifact hashes: [verification.json](verification.json).",
(f"- WorkerOptions Docker checks: **{sum(x.get('pass',False) for x in worker_options)}/{len(worker_options)} passed** (known-field projection, boxed strings, true-only booleans, u64 conversions, env tuples and large wall budgets). The native max-u64 CPU overflow defect is recorded separately in [WorkerOptions differences](worker-options-differences.json). Additional nested structured-option evidence is listed separately; remaining coercion cases stay open." if worker_options else '- Additional WorkerOptions checks are not recorded for this run.'),
(f"- BYONM Docker checks: **{sum(x['pass'] for x in byonm['bundle'])}/{len(byonm['bundle'])} packaging**, **{sum(x['pass'] for x in byonm['execution'])}/{len(byonm['execution'])} offline execution** and **{sum(x['pass'] for x in byonm['unbundle'])}/{len(byonm['unbundle'])} public extraction**. Both producers/consumers, main/user roles, scoped maps, packages, long symlinks, static resources and Go-produced remote modules have bounded evidence. [Scope](../docs/BYONM.md)." if byonm else '- BYONM runtime/producer checks are not recorded for this run.'),
(f"- Public unbundle Docker checks: **{sum(x.get('pass',False) for x in unbundle)}/{len(unbundle)} passed** (output layout, raw source/static bytes, overwrite, umask, BYONM export and legacy archives). [Scope and remaining differences](../docs/UNBUNDLE.md)." if unbundle else '- Public unbundle output checks are not recorded for this run.'),
(f"- Binary bundle stdout checks: **{sum(x.get('pass',False) for x in bundle_stdio)}/{len(bundle_stdio)} passed** (both flag forms; native consumes the output)." if bundle_stdio else '- Bundle stdout checks are not recorded for this run.'),
(f"- Public networking Docker checks: **{sum(x.get('pass',False) for x in network)}/{len(network)} passed** (HTTP/1 and prior-knowledge HTTP/2 through main/user functions, TLS ALPN and handshake behavior, keepalive and connection drain). This is bounded transport coverage; see [networking contract](../docs/NETWORKING.md)." if network else '- Additional public networking checks are not recorded for this run.'),
(f"- Extended HTTP/2/WebSocket Docker checks: **{sum(x.get('pass',False) for x in http2_ws_extended['cases'])}/{len(http2_ws_extended['cases'])} passed** across native and Go for subprotocol visibility, close code 1008, binary echo/client cancellation, large HTTP/2 flow, HTTP/2 cancellation followed by health, and slowloris headers. [Raw results](http2-ws-extended.json)." if http2_ws_extended else '- Extended HTTP/2/WebSocket combination checks are not recorded for this run.'),
(f"- Request timeout Docker checks: **{sum(x.get('pass',False) for x in request_timeouts)}/{len(request_timeouts)} equivalent observations** and **{sum(x.get('verified_difference',False) for x in request_timeouts)} recorded native-defect/Go-fix observations** (slow headers and uploads, main/user response headers and streams, cleartext and TLS). [Scope](../docs/REQUEST_TIMEOUTS.md)." if request_timeouts else '- Detailed request timeout checks are not recorded for this run.'),
(f"- Soft retirement Docker checks: **{sum(x.get('pass',False) for x in soft_retirement)}/{len(soft_retirement)} passed** (pending-task completion before early_drop, hard wall cancellation and lifecycle event sequence)." if soft_retirement else '- Additional soft retirement checks are not recorded for this run.'),
(f"- S3 filesystem contracts: **{s3['passed']}/{s3['total']} equivalent**, using dedicated local MinIO buckets; suite timestamp {s3['timestamp']}." if s3 else '- S3 filesystem suite not recorded for this run.'),
(f"- Large recursive S3 deletion defect/fix: **passed**; native returned an error and retained {s3_large_delete['cases'][0]['body'].get('remaining')} of 1001 objects, while Go returned success and retained {s3_large_delete['cases'][1]['body'].get('remaining')} (1000+1 DeleteObjects batches). [Raw results](s3-large-delete.json)." if s3_large_delete and s3_large_delete.get('status') == 'passed' else '- Large recursive S3 deletion probe is not recorded for this run.'),
(f"- Deno watcher namespace: **passed**; both runtimes report `Deno.watchFs` and `Deno.FsWatcher` as undefined while the Node watcher module remains loadable. [Raw results](watcher-current.json)." if watcher and watcher.get('status') == 'passed' else '- Deno watcher namespace probe is not recorded for this run.'),
(f"- S3 memory regression: **{sum(x.get('pass',False) for x in s3_memory)}/{len(s3_memory)} runtime runs passed**, each with two 50 MiB transfers and a post-request worker-retention check under the same 150 MiB budget." if s3_memory else '- Additional large S3 worker-retention checks are not recorded for this run.'),
(f"- Cross-runtime S3 provider-fault probe: **{sum(x.get('pass',False) for x in s3_provider_faults['cases'])}/{len(s3_provider_faults['cases'])}** native/Go cases passed for initial GET failure, truncated readFile bodies and close-time PutObject failure. Whole-file errors match the native error class; streaming ranged-resume remains a separate handle path. [Raw results](s3-provider-faults.json)." if s3_provider_faults else '- Cross-runtime S3 provider-fault cases are not recorded for this run.'),
(f"- S3 option conversion: **{sum(x['pass'] for x in s3_options)}/{len(s3_options)} passed**, with no provider requests; credentials, retry enums, getters and u64 admission. [Raw results](s3-options-functional.json)." if s3_options else '- S3 option conversion is not recorded for this run.'),
(f"- S3 retry timing: **{sum(x['pass'] for x in s3_retry)}/{len(s3_retry)} passed**, using a local HTTP 503 collector. Long configured backoffs do not wrap into immediate retries; zero backoff retains three attempts. [Raw results](s3-retry-functional.json). This bounded check does not establish exact multi-century scheduling." if s3_retry else '- S3 retry timing is not recorded for this run.'),
f"- Release-gate boundary probes: **{sum(x.get('pass',False) for x in post_http2)}/{len(post_http2)}** HTTP/2/TLS/backpressure/WebSocket cases and **{sum(x.get('pass',False) for x in post_s3_longrun['cases'])}/{len(post_s3_longrun['cases'])}** S3 stream close/reuse runtime runs at {post_s3_longrun['iterations']} iterations. Their source hashes, timestamps and exact image IDs are part of this manifest. [HTTP/2]({post_http2_name}) [S3 longrun]({post_s3_longrun_name}).",
(f"- Managed npm peer-context probe: **{sum(x.get('pass',False) for x in npm_peer['bundle'])}/{len(npm_peer['bundle'])}** producer bundles and **{sum(x.get('pass',False) for x in npm_peer['execution'])}/{len(npm_peer['execution'])}** native/Go source-absent consumers passed with network disabled. [Raw results](npm-peer-context.json)." if npm_peer else '- Managed npm peer-context probe is not recorded for this snapshot.'),
(f"- Managed npm colliding-peer-context probe: **{sum(x.get('pass',False) for x in npm_peer_collision['bundle'])}/{len(npm_peer_collision['bundle'])}** producer bundles and **{sum(x.get('pass',False) for x in npm_peer_collision['execution'])}/{len(npm_peer_collision['execution'])}** native/Go cross-consumers passed with source and network absent; Go materialized both `package-dep@3.0.0` and `package-dep@3.0.0_1`. [Raw results](npm-peer-collision.json)." if npm_peer_collision else '- Managed npm colliding-peer-context probe is not recorded for this snapshot.'),
(f"- Private scoped npm registry probe: **{sum(x.get('pass',False) for x in npm_registry_auth['bundle'])}/{len(npm_registry_auth['bundle'])}** producer bundles and **{sum(x.get('pass',False) for x in npm_registry_auth['execution'])}/{len(npm_registry_auth['execution'])}** source-absent native/Go consumers passed; **{npm_registry_auth['registry'].get('requestCount', 0)}** registry requests carried the expected bearer token and neither archive contained it. [Raw results](npm-registry-auth.json)." if npm_registry_auth else '- Private scoped npm registry authentication and archive-hygiene probe is not recorded for this snapshot.'),
f"- Extended S3 stream soak: **{sum(x.get('pass',False) for x in post_s3_longrun['cases'])}/{len(post_s3_longrun['cases'])}** runtime runs passed at {post_s3_longrun['iterations']} iterations with no uncaught events. [Raw results]({post_s3_longrun_name}).",
(f"- Context conversion: **{sum(x['pass'] for x in context_options)}/{len(context_options)} passed**, including genuine Map entries, own enumerable fields, no toJSON invocation, byte/BigInt errors and actual worker trace/mock behavior. [Raw results](context-options-functional.json). This is not exhaustive serde_v8 equivalence." if context_options else '- Context conversion is not recorded for this run.'),
(f"- Rate-window checks: **{sum(x['pass'] for x in rate_window)}/{len(rate_window)} passed**, including actual outbound request counts for long, normal, zero and expired budgets and the public retryAfterMs cap. [Raw results](rate-window-functional.json)." if rate_window else '- Additional rate-window checks are not recorded for this run.'),
(f"- Legacy HTTP checks: **{sum(x['pass'] for x in legacy_network['equivalent'])}/{len(legacy_network['equivalent'])} equivalent observations**; **{sum(x['pass'] for x in legacy_network['hardening'])}/{len(legacy_network['hardening'])} separate Go hardening observations**. Socket metadata, zero reads, socket-option errors, streaming, upload completion and WebSockets are compared. Raw I/O is rejected; native panic behavior is not reproduced. [Raw results](legacy-network-functional.json)." if legacy_network else '- Legacy socket capability checks are not recorded for this run.'),
(f"- Private transport checks: **{sum(x['pass'] for x in private_transport)}/{len(private_transport)} passed** (Request hooks, opaque Worker notifications, constructor symbol hooks, concurrent fetch, cancellation, rate limits, binary model errors and large ONNX replies). [Raw results](private-transport-functional.json); [boundary](../docs/PRIVATE_TRANSPORT.md)." if private_transport else '- Private transport checks are not recorded for this run.'),
(f"- Temporary quota checks: **{sum(x['pass'] for x in tmp_quota['equivalent'])}/{len(tmp_quota['equivalent'])} equivalent controls** and **{sum(x['pass'] for x in tmp_quota['differences'])}/{len(tmp_quota['differences'])} separate defect/fix observations**. Go stream writes reject overflow; file and recursive copies retain quota charges. [Raw results](tmp-quota-functional.json); [details](../docs/TMP_QUOTA.md)." if tmp_quota else '- Temporary quota defect/fix checks are not recorded for this run.'),
f"- Performance: **{len(p['samples'])} samples**, {p['rounds']} rounds per runtime/workload, {p['duration']} per sample; **{sum(s['errors'] for s in p['samples'])} response errors**.",
f"- Native source: `{env['native_source']['describe']}`, `{env['native_source']['head']}`; checkout dirty: `{env['native_source']['dirty']}`.",
f"- gte-small numeric cases: {sum('numeric_comparison' in row for row in f['cases'])}; maximum observed absolute error {max((row['numeric_comparison']['max_abs_error'] for row in f['cases'] if 'numeric_comparison' in row),default=0):.3g}; tolerance 1e-6.",
'- Native executable: pinned `supabase/edge-runtime:v1.76.2`; source HEAD is a later toolchain commit, so the two revisions are recorded separately.','',
'## Performance','',
f"Response errors by runtime: Go **{sum(x['errors'] for x in p['samples'] if x['runtime']=='go')}**, native **{sum(x['errors'] for x in p['samples'] if x['runtime']=='native')}**. The benchmark retains failed requests; throughput counts successful requests.",'',
'Benchmark, functional probes and environment metadata match this gate\'s recorded Go and native image IDs.','',
f"Values below are medians of {p['rounds']} samples. Latencies are milliseconds. RPS is successful validated requests per second.",'',
'| Workload | Concurrency | Native RPS | Go RPS | Go / native | Native p95 | Go p95 |',
'| --- | ---: | ---: | ---: | ---: | ---: | ---: |']
for row in p['summary']:
 n,g=row['native'],row['go']
 lines.append(f"| {labels[row['scenario']]} | {row['concurrency']} | {n['requests_per_second']:.1f} | {g['requests_per_second']:.1f} | {row['go_native_rps_ratio']:.2f}x | {n['P95']:.2f} | {g['P95']:.2f} |")
lines+=['','The Go implementation is slower in these workloads. Its main/user process boundaries add HTTP/RPC work. The measurements do not establish a throughput advantage from rewriting the host in Go.','',
'| Workload | Concurrency | Native working set MiB | Go working set MiB | Native CPU us/request | Go CPU us/request |',
'| --- | ---: | ---: | ---: | ---: | ---: |']
for row in p['summary']:
 n,g=row['native'],row['go']
 lines.append(f"| {labels[row['scenario']]} | {row['concurrency']} | {n['working_set_mib']:.1f} | {g['working_set_mib']:.1f} | {n['cpu_us_per_request']:.0f} | {g['cpu_us_per_request']:.0f} |")
if cold and 'summary' in cold and all(row.get('pass') and row['image']==p['containers'][row['runtime']]['image'] for row in cold['samples']):
 lines+=['','## First source invocation','',cold['method'],'Requests in this separate probe use fresh client connections. These small samples are not tail-latency estimates.','',
 '| Runtime | First user request median (3 fresh containers), ms | New worker with warm caches median (15 requests), ms |',
 '| --- | ---: | ---: |']
 for runtime in ('native','go'):
  row=cold['summary'][runtime]
  lines.append(f"| {runtime} | {row['first_user_request_median_ms']:.2f} | {row['warm_cache_new_worker_median_ms']:.2f} |")
 lines+=['','Raw startup evidence: [cold-start.json](cold-start.json). The Go first request includes independent standalone compilation; subsequent eligible local graph boots can reuse the resulting template.']
lines+=['','## Method and limits','',
'- Identical function source files, loopback host requests, equal 2 CPU / 1 GiB / 256 PID Docker limits. Each sample clears idle workers first, then performs 20 validated warm-up requests.',
'- '+p.get('initial_state','This historical run did not reset whole-container state before sampling.'),
'- gte-small benchmarks (when present) validate all 384 output dimensions, normalization and a reference value. Model downloads and session initialization occur during warm-up; the workload is a warm single-prompt embedding, not model download latency.',
'- S3 benchmarks (when present) read and validate a pre-created 8 KiB object. Both runtimes use the same dedicated MinIO service (1 CPU / 512 MiB) with separate buckets. Runtime CPU excludes this external storage process; its CPU and working-set samples are recorded separately in performance.json.',
'- Native/Go order alternates by round. Worker CPU and wall-clock limits are disabled equally for steady-state measurement; the 150 MiB worker memory limit remains set. Container CPU/memory limits remain enabled.',
'- Cold invocation forces creation and includes idle-worker cleanup in each request. Both runtimes retain module caches; eligible Go local graphs reuse compiled templates after warm-up. Each invocation still creates a new worker and JS state. It measures worker boot with warm module/template caches, not first compilation, registry download, full container boot, or production deployment.',
'- CPU figures cover the entire container between resource snapshots and include warm-up and snapshot overhead; they are approximate. Memory is the post-sample working set, not peak RSS or an isolated per-worker measurement.',
f"- The host has {env['host']['cpu_count']} logical CPUs and {env['host']['other_running_containers']} unrelated running containers. Results are local samples, not production capacity, tail-latency SLO, or cloud-provider evidence.",
'- An initial, invalid-for-final-comparison run reused functional-test workers. It is retained separately as `performance-initial-uncontrolled.json` and is not included in the tables.',
('- One Go binary sample returned a response-stream error and caused the original harness to exit. Its exact JSON output was recovered, including the failed request; the remaining cold samples resumed with the same images and limits. The failed sample has no valid resource snapshots, so its Go binary CPU/memory medians use two samples. See `verification-initial-eof.log` and the interruption metadata in `performance.json`. The EOF cause is unresolved; no reliability guarantee follows from the functional suite.' if p.get('interruption_note') else '- All completed samples have container resource snapshots.' ),
'- The earlier pre-duplex result is retained in `performance-before-duplex.json`: one Go response error. Diagnostic stress also reproduced truncation. The proxy verified by this gate enables HTTP/1 full duplex internally, and Worker.fetch waits for streamed upload completion; a regression requires response progress while an internal upload remains open.',
'- A confirmed delayed-ACK/Nagle stall on Deno header/body writes was fixed in the Go upstream transport with TCP_QUICKACK. Streaming correctness was rerun after that change.','',
'## Remaining full-parity scope','',
'The detailed acceptance list is [COMPATIBILITY.md](../docs/COMPATIBILITY.md). Outstanding work includes complete native filesystem/static/tmp/S3 isolation, exact CPU/memory and lifecycle semantics, ESZIP npm/VFS/workspace metadata, complete AI resource and tensor/GPU semantics, complete networking attribution and OpenTelemetry, and broader HTTP/2/WebSocket/timeout/inspector coverage. Some exposed options have partial behavior and are not evidence of full support.','',
'## Reproduce','',
'```bash','RUN_BENCHMARK=1 scripts/verify.sh','python3 scripts/render_report.py','```','',
'Raw evidence: [functional.json](functional.json), [operations.json](operations.json), [performance.json](performance.json), [environment.json](environment.json).','',
'S3 evidence: [s3-functional.json](s3-functional.json). The pinned local MinIO service is a disposable test dependency; these tests do not establish AWS provider parity.','',
'CLI and lifecycle evidence: [cli-functional.json](cli-functional.json), [lifecycle-functional.json](lifecycle-functional.json). Configured resource alerts passing does not establish identical CPU or memory accounting.','',
'Exact images recorded by this gate:','']
for name in ('go','native','engine','s3','tests'):
 data=gate_images[name]
 repo=', '.join(f'`{value}`' for value in data.get('repo_digests',[])) or 'no repository digest (local build)'
 lines.append(f"- {name}: `{data['ref']}` / `{data['id']}` / {repo}")
(root/'reports/COMPARISON.md').write_text('\n'.join(lines)+'\n')
