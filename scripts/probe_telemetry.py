#!/usr/bin/env python3
"""Paired OTLP HTTP contracts. Internal host spans and SDK identity are reported
separately: the Go host does not execute native Rust's V8 poll instrumentation.
Known native Capture crashes are retained in otel-native-flush-baseline.json.
"""

try:
    from scripts.release_images import image as release_image
except ModuleNotFoundError:
    from release_images import image as release_image
import base64
import gzip
import json
import os
import socket
import subprocess
import threading
import time
import urllib.error
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
NATIVE = release_image('native')
GO = release_image('go', os.environ.get('GO_OTEL_IMAGE'))
OUTPUT = ROOT / 'reports/telemetry-functional.json'
received, rows = [], []
lock = threading.Lock()


class Collector(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def do_POST(self):
        size = int(self.headers.get('content-length', '0'))
        if size > 16 * 1024 * 1024:
            self.send_error(413)
            return
        raw = self.rfile.read(size)
        if self.headers.get('content-encoding') == 'gzip':
            raw = gzip.decompress(raw)
        item = {'path': self.path, 'contentType': self.headers.get('content-type'),
                'testHeader': self.headers.get('x-parity')}
        if item['contentType'] == 'application/json':
            item['body'] = json.loads(raw)
        else:
            item['bodyHex'] = raw.hex()
        with lock:
            received.append(item)
        self.send_response(200)
        self.send_header('content-type', 'application/json')
        self.send_header('content-length', '2')
        self.end_headers()
        self.wfile.write(b'{}')


def docker(*args):
    return subprocess.check_output(['docker', *args], text=True, stderr=subprocess.STDOUT).strip()


def get(url):
    request = urllib.request.Request(url, headers={'traceparent': '00-' + '1' * 32 + '-' + '2' * 16 + '-01',
                                                 'baggage': 'parity.baggage=synthetic'})
    try:
        with urllib.request.urlopen(request, timeout=12) as response:
            return response.status, response.read().decode()
    except urllib.error.HTTPError as error:
        return error.code, error.read().decode()


def fix_protobuf_ids(value):
    if isinstance(value, list):
        for child in value:
            fix_protobuf_ids(child)
    if isinstance(value, dict):
        for key, child in value.items():
            if key in ('traceId', 'spanId', 'parentSpanId') and child:
                value[key] = base64.b64decode(child).hex()
            else:
                fix_protobuf_ids(child)


def records(exports, signal):
    resource_key, scope_key, record_key = {
        'traces': ('resourceSpans', 'scopeSpans', 'spans'),
        'metrics': ('resourceMetrics', 'scopeMetrics', 'metrics'),
        'logs': ('resourceLogs', 'scopeLogs', 'logRecords'),
    }[signal]
    result = []
    for export in exports:
        for resource in export['body'].get(resource_key, []):
            for scope in resource.get(scope_key, []):
                for record in scope.get(record_key, []):
                    result.append((resource['resource'], scope['scope'], record))
    return result


def attributes(record):
    return {a['key']: a['value'] for a in record.get('attributes', [])}


def validate(row):
    config = row['options'].get('otelConfig', {})
    body = json.loads(row['response'][1])
    if row['case'] == 'invalid-console':
        assert row['response'][0] == 500 and body == {
            'phase': 'create-or-fetch', 'name': 'TypeError',
            'message': 'unknown variant `capture`, expected one of `Ignore`, `Capture`, `Replace`'}, body
        return
    tracing, metrics = config.get('tracing_enabled', False), config.get('metrics_enabled', False)
    assert row['response'][0] == 200, row['response']
    assert body['global'] == (tracing or metrics), body
    assert body['trace'] == ('function' if tracing else 'undefined'), body
    assert body['metrics'] == ('function' if metrics else 'undefined'), body
    assert body['context'] == ('function' if tracing else 'undefined'), body
    if tracing or metrics:
        assert body['version'] == '1.999.999', body
    spans = records(row['exports'], 'traces')
    js_spans = [r for _, scope, r in spans if scope['name'] != 'edge-runtime']
    custom = [r for r in js_spans if r['name'] == 'parity.custom']
    row['nativeHostSpanCount'] = sum(scope['name'] == 'edge-runtime' for _, scope, _ in spans)
    row['applicationSpanCount'] = len(js_spans)
    if tracing:
        assert body['contextPreserved'] and len(custom) == 1, (body, custom)
        span = custom[0]
        assert span['traceId'] == body['spanContext']['traceId'], span
        assert span['spanId'] == body['spanContext']['spanId'], span
        assert span.get('kind', 0) == 1 and span.get('flags', 0) & 1, span
        assert span.get('droppedEventsCount') == 1 and not span.get('events'), span
        assert int(span['endTimeUnixNano']) >= int(span['startTimeUnixNano']) > 0, span
        assert attributes(span)['parity.case'] == {'stringValue': '/' + row['case']}, span
        parents = [r for r in js_spans if r['spanId'] == span.get('parentSpanId')]
        assert len(parents) == 1 and parents[0]['kind'] == 2, (span, parents)
        if 'TraceContext' in config.get('propagators', []):
            assert span['traceId'] == '1' * 32, span
        else:
            assert span['traceId'] != '1' * 32, span
        assert attributes(parents[0])['http.response.status_code'] == {'stringValue': '200'}
    else:
        assert not custom, custom
    metric_rows = records(row['exports'], 'metrics')
    if metrics:
        counters = [r for _, scope, r in metric_rows if scope['name'] == 'parity-fixture' and r['name'] == 'parity.requests']
        histograms = [r for _, scope, r in metric_rows if scope['name'] == 'parity-fixture' and r['name'] == 'parity.duration']
        assert counters and histograms, metric_rows
        for counter in counters:
            assert counter['sum']['isMonotonic'] and counter['sum']['aggregationTemporality'] == 2, counter
            assert len(counter['sum']['dataPoints']) == 1, counter
            point = counter['sum']['dataPoints'][0]
            assert point['asDouble'] == 1 and attributes(point) == {'kind': {'stringValue': 'synthetic'}}, point
        for histogram in histograms:
            point = histogram['histogram']['dataPoints'][0]
            assert int(point['count']) == 1 and point['sum'] == point['min'] == point['max'] == 5, point
            assert [int(v) for v in point['bucketCounts']] == [0, 1] + [0] * 14, point
            assert point['explicitBounds'] == [0, 5, 10, 25, 50, 75, 100, 250, 500, 750, 1000, 2500, 5000, 7500, 10000], point
    else:
        assert not metric_rows, metric_rows
    logs = records(row['exports'], 'logs')
    function_logs = [r for _, _, r in logs if r.get('body', {}).get('stringValue') == 'OTEL_FIXTURE_LOG\n']
    if config.get('console') == 'Replace':
        assert len(function_logs) == 1 and function_logs[0]['severityNumber'] == 9, function_logs
        if tracing:
            assert function_logs[0]['spanId'] == custom[0]['spanId'], function_logs
    else:
        assert not function_logs, function_logs
    main_tracing = '--enable-otel' in row['flags'] or '--enable-otel=main' in row['flags']
    creates = [r for r in js_spans if r['name'] == 'edge_runtime.user_worker.create']
    assert bool(creates) == main_tracing, creates
    if main_tracing:
        assert len(creates) == 1 and attributes(creates[0])['worker.reused'] == {'boolValue': False}, creates
    for signal in ('traces', 'metrics', 'logs'):
        for resource, scope, _ in records(row['exports'], signal):
            if scope['name'] == 'edge-runtime':
                continue
            values = attributes(resource)
            assert values['service.name'] == {'stringValue': 'edge-otel-parity'}, values
            assert values['parity.run'] == {'stringValue': 'synthetic'}, values
    for export in row['exports']:
        assert export['testHeader'] == 'synthetic', export
        expected = 'application/json' if row['protocol'] == 'http/json' else 'application/x-protobuf'
        # The pinned native host has a separate exporter. Its V8-internal spans
        # still use JSON when the Deno application exporter selects Protobuf.
        scopes = [scope for resource in export['body'].get('resourceSpans', [])
                  for scope in resource.get('scopeSpans', [])]
        if scopes and all(scope['scope']['name'] == 'edge-runtime' for scope in scopes):
            assert row['runtime'] == 'native', export
            expected = 'application/json'
        assert export['contentType'] == expected, export['contentType']


def run():
    collector = ThreadingHTTPServer(('127.0.0.1', 0), Collector)
    threading.Thread(target=collector.serve_forever, daemon=True).start()
    trace = {'tracing_enabled': True, 'propagators': ['TraceContext', 'Baggage']}
    cases = [
        ('disabled', {}, []), ('tracing', trace, []), ('metrics', {'metrics_enabled': True}, []),
        ('both-ignore', {**trace, 'metrics_enabled': True}, []),
        ('replace', {'console': 'Replace'}, []), ('trace-replace', {**trace, 'console': 'Replace'}, []),
        ('no-propagators', {'tracing_enabled': True}, []),
        ('none-propagator', {'tracing_enabled': True, 'propagators': ['None']}, []),
        ('main-event-ignore', trace, ['--enable-otel']),
        ('main-event-replace', trace, ['--enable-otel', '--otel-console', 'replace']),
        ('main-only', trace, ['--enable-otel=main']), ('event-only', trace, ['--enable-otel=event']),
        ('camel-options', {'tracingEnabled': True}, []),
        ('invalid-console', {'console': 'capture'}, []),
    ]
    try:
        for protocol in ('http/json', 'http/protobuf'):
            selected = cases if protocol == 'http/json' else [c for c in cases if c[0] in ('tracing', 'metrics', 'trace-replace')]
            for case, config, flags in selected:
                for runtime, image in (('native', NATIVE), ('go', GO)):
                    name = 'go-edge-otel-contract-' + runtime
                    row = {'case': case, 'runtime': runtime, 'protocol': protocol,
                           'options': {'otelConfig': config}, 'flags': flags, 'pass': False}
                    with socket.socket() as sock:
                        sock.bind(('127.0.0.1', 0))
                        port = sock.getsockname()[1]
                    with lock:
                        received.clear()
                    try:
                        environment = {'OTEL_EXPORTER_OTLP_ENDPOINT': 'http://127.0.0.1:' + str(collector.server_port),
                                       'OTEL_EXPORTER_OTLP_PROTOCOL': protocol, 'OTEL_EXPORTER_OTLP_HEADERS': 'x-parity=synthetic',
                                       'OTEL_SERVICE_NAME': 'edge-otel-parity', 'OTEL_RESOURCE_ATTRIBUTES': 'parity.run=synthetic',
                                       'OTEL_BSP_SCHEDULE_DELAY': '200', 'OTEL_BLRP_SCHEDULE_DELAY': '200',
                                       'OTEL_METRIC_EXPORT_INTERVAL': '200', 'OTEL_FIXTURE_OPTIONS': json.dumps(row['options'])}
                        env_args = [part for key, value in environment.items() for part in ('-e', key + '=' + value)]
                        docker('run', '-d', '--name', name, '--network', 'host', '--cpus', '2', '--memory', '1g', '--pids-limit', '256',
                               '-v', str(ROOT / 'integration/functions') + ':/app/functions:ro', *env_args, image,
                               'start', '--ip', '127.0.0.1', '--port', str(port), '--main-service', '/app/functions/otel-main',
                               '--event-worker', '/app/functions/otel-event', '--graceful-exit-timeout', '2', *flags)
                        row['image'] = json.loads(docker('inspect', name))[0]['Image']
                        base, deadline = 'http://127.0.0.1:' + str(port), time.monotonic() + 8
                        while True:
                            try:
                                if get(base + '/health') == (200, 'otel-fixture-ready'):
                                    break
                            except Exception:
                                pass
                            if time.monotonic() > deadline:
                                raise TimeoutError('worker startup')
                            time.sleep(.1)
                        row['response'] = get(base + '/' + case)
                        time.sleep(1)
                        docker('stop', '--time', '4', name)
                        row['logs'] = docker('logs', name)
                        with lock:
                            row['exports'] = list(received)
                        binary = [r for r in row['exports'] if 'bodyHex' in r]
                        if binary:
                            decoded = json.loads(subprocess.check_output([str(ROOT / '.cache/bin/otel-decode')],
                                                 input=json.dumps(binary), text=True))
                            for export, body in zip(binary, decoded):
                                fix_protobuf_ids(body)
                                export['body'] = body
                        validate(row)
                        row['pass'] = True
                    except Exception as error:
                        row['error'] = repr(error)
                        try:
                            row.setdefault('logs', docker('logs', name))
                        except Exception:
                            pass
                    finally:
                        subprocess.run(['docker', 'rm', '-f', name], capture_output=True)
                    rows.append(row)
                    OUTPUT.write_text(json.dumps(rows, indent=2) + '\n')
                    print('PASS' if row['pass'] else 'FAIL', protocol, runtime, case, row.get('error', '')[:250], flush=True)
    finally:
        collector.shutdown()
        collector.server_close()
    return 0 if all(r['pass'] for r in rows) else 1


if __name__ == '__main__':
    raise SystemExit(run())
