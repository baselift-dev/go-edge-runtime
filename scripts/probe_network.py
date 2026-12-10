#!/usr/bin/env python3
"""Bounded native/Go public transport contracts in disposable Docker containers."""

try:
    from scripts.release_images import image as release_image
except ModuleNotFoundError:
    from release_images import image as release_image
import argparse
import base64
import http.client
import json
import os
import socket
import ssl
import subprocess
import tempfile
import time
import urllib.request
from pathlib import Path

ROOT = Path(os.environ.get('GO_EDGE_PROBE_ROOT', Path(__file__).resolve().parents[1]))
parser = argparse.ArgumentParser()
parser.add_argument('--runtime', choices=['native', 'go'])
parser.add_argument('--case', action='append', help='Run only the named scenario; repeatable')
parser.add_argument('--go-image', default=release_image('go'))
parser.add_argument('--functions-root', type=Path, default=ROOT / 'integration/functions')
parser.add_argument('--output', type=Path, default=ROOT / 'reports/network-functional.json')
args = parser.parse_args()
refs = {'native': release_image('native'), 'go': args.go_image}
rows = []

def docker(*arguments):
    return subprocess.check_output(['docker', *arguments], text=True, stderr=subprocess.STDOUT).strip()

# Resolve mutable tags once, before any case starts.
images = {runtime: docker('image', 'inspect', ref, '--format', '{{.Id}}') for runtime, ref in refs.items() if not args.runtime or runtime == args.runtime}

class Runtime:
    def __init__(self, runtime, case, certificates, grace=4, ratio=0):
        self.runtime, self.case = runtime, case
        self.name = f'go-edge-network-{os.getpid()}-{runtime}-{case}'
        self.grace, self.ratio, self.certificates = grace, ratio, certificates
        self.row = {'runtime': runtime, 'case': case, 'image': images[runtime], 'pass': False}
        self.sockets = []
    def start(self):
        docker('run', '-d', '--init', '--name', self.name, '--cpus', '2', '--memory', '1g', '--pids-limit', '256',
               '-p', '127.0.0.1::9000', '-p', '127.0.0.1::9443', '-v', str(args.functions_root.resolve()) + ':/app/functions:ro',
               '-v', self.certificates + ':/certs:ro', images[self.runtime], 'start', '--main-service', '/app/functions/network-main',
               '--tls', '9443', '--key', '/certs/key.pem', '--cert', '/certs/cert.pem', '--graceful-exit-timeout', str(self.grace),
               '--experimental-graceful-exit-keepalive-deadline-ratio', str(self.ratio))
        ports = json.loads(docker('inspect', self.name))[0]['NetworkSettings']['Ports']
        self.plain, self.secure = (int(ports[p][0]['HostPort']) for p in ['9000/tcp', '9443/tcp'])
        deadline = time.monotonic() + 12
        while True:
            try:
                with urllib.request.urlopen(f'http://127.0.0.1:{self.plain}/health', timeout=1) as response:
                    assert response.read() == b'network-ready'
                break
            except Exception:
                if time.monotonic() > deadline:
                    raise
                time.sleep(.1)
    def connect(self, secure=False, handshake=True):
        conn = socket.create_connection(('127.0.0.1', self.secure if secure else self.plain), timeout=12)
        if secure and handshake:
            conn = ssl._create_unverified_context().wrap_socket(conn, server_hostname='localhost')
        self.sockets.append(conn)
        return conn
    def signal(self):
        self.began = time.monotonic()
        docker('kill', '--signal', 'TERM', self.name)
    def stopped(self):
        deadline = self.began + self.grace + 3
        while True:
            state = json.loads(docker('inspect', self.name))[0]['State']
            if not state['Running']:
                break
            assert time.monotonic() < deadline, 'shutdown exceeded total deadline'
            time.sleep(.05)
        self.row.update(exit_code=state['ExitCode'], oom=state['OOMKilled'], shutdown_seconds=time.monotonic() - self.began)
        assert state['ExitCode'] == 15 and not state['OOMKilled'], state
    def close(self):
        for conn in self.sockets:
            conn.close()
        try:
            self.row['logs'] = docker('logs', self.name)
        except subprocess.CalledProcessError:
            pass
        subprocess.run(['docker', 'rm', '-f', self.name], capture_output=True)

def response(conn, path='/health'):
    conn.sendall(f'GET {path} HTTP/1.1\r\nHost: fixture\r\n\r\n'.encode())
    reply = http.client.HTTPResponse(conn)
    reply.begin()
    body = reply.read()
    assert reply.status == 200, (reply.status, body)
    return body

def protocol(s):
    observations = []
    s.row['responses'] = observations
    for secure in (False, True):
        scheme, port = ('https', s.secure) if secure else ('http', s.plain)
        for option in ('--http1.1', '--http2-prior-knowledge', '--http2'):
            expected_status = 502 if option == '--http2' and not secure else 200
            version = '2' if option == '--http2-prior-knowledge' else '1.1'
            for path in ('/echo?q=a%20b', '/user/echo?q=a%20b'):
                p = subprocess.run(['curl', '-ksS', '--max-time', '12', option, '-H', 'x-test: sample', '--data-raw', 'payload',
                                    '-w', '\n_META_%{http_code} %{http_version}', f'{scheme}://127.0.0.1:{port}{path}'], capture_output=True, text=True)
                body, metadata = p.stdout.rsplit('\n_META_', 1)
                item = {'secure': secure, 'option': option, 'path': path, 'exit': p.returncode, 'metadata': metadata, 'body': body, 'stderr': p.stderr}
                observations.append(item)
                assert p.returncode == 0 and metadata == f'{expected_status} {version}', item
                if expected_status == 502:
                    assert body == '', item
                else:
                    assert json.loads(body) == {'url': f'http://127.0.0.1:{port}{path}', 'method': 'POST', 'body': 'payload', 'header': 'sample'}, item
    ctx = ssl._create_unverified_context()
    ctx.set_alpn_protocols(['h2', 'http/1.1'])
    with socket.create_connection(('127.0.0.1', s.secure), timeout=3) as raw:
        with ctx.wrap_socket(raw, server_hostname='localhost') as conn:
            s.row['alpn'] = conn.selected_alpn_protocol()
            assert s.row['alpn'] is None
    s.row['responses'] = observations

def keepalive(s):
    conn = s.connect()
    assert response(conn) == b'network-ready'
    s.signal()
    completed = []
    for _ in range(9):
        time.sleep(.3)
        try:
            body = response(conn)
            assert body == b'network-ready'
            completed.append(time.monotonic() - s.began)
        except (OSError, http.client.HTTPException):
            break
    s.row['requests_after_signal'] = completed
    if s.ratio:
        assert len(completed) >= 3 and completed[-1] < 2.2, completed
    else:
        assert not completed, completed
    s.stopped()

def slow(s):
    conn = s.connect()
    assert response(conn) == b'network-ready'
    conn.sendall(b'GET /slow?ms=2500 HTTP/1.1\r\nHost: fixture\r\n\r\n')
    time.sleep(.15)
    s.signal()
    reply = http.client.HTTPResponse(conn)
    reply.begin()
    assert reply.status == 200 and reply.read() == b'slow-finished'
    s.row['response_seconds'] = time.monotonic() - s.began
    assert 1.8 < s.row['response_seconds'] < 4
    conn.close()
    s.stopped()

def websocket(s):
    conn = s.connect()
    key = base64.b64encode(os.urandom(16)).decode()
    conn.sendall(f'GET /ws HTTP/1.1\r\nHost: fixture\r\nConnection: Upgrade\r\nUpgrade: websocket\r\nSec-WebSocket-Version: 13\r\nSec-WebSocket-Key: {key}\r\n\r\n'.encode())
    data = b''
    while b'\r\n\r\n' not in data:
        chunk = conn.recv(4096)
        assert chunk, 'incomplete upgrade'
        data += chunk
    assert data.startswith(b'HTTP/1.1 101'), data
    s.signal()
    assert conn.recv(4096) == b''
    s.row['socket_seconds'] = time.monotonic() - s.began
    assert 3.4 < s.row['socket_seconds'] < 5, s.row
    s.stopped()

def idle(s):
    secure = 'tls' in s.case
    handshake = s.case != 'tls-unhandshaken'
    conn = s.connect(secure=secure, handshake=handshake)
    time.sleep(.15)
    s.signal()
    if 'first' in s.case:
        time.sleep(5.6)
        assert response(conn) == b'network-ready'
        conn.close()
    else:
        assert conn.recv(4096) == b''
    s.row['socket_seconds'] = time.monotonic() - s.began
    if not handshake:
        assert s.row['socket_seconds'] < 1.5, s.row
    elif 'first' in s.case:
        assert 5.5 < s.row['socket_seconds'] < 7, s.row
    else:
        assert 5.5 < s.row['socket_seconds'] < 7, s.row
    s.stopped()

def empty(s):
    s.signal()
    s.stopped()
    assert s.row['shutdown_seconds'] < 2, s.row

def tls_errors(s):
    conn = s.connect(secure=True, handshake=False)
    conn.sendall(b'GET / HTTP/1.1\r\nHost: fixture\r\n\r\n')
    payload = b''
    while True:
        chunk = conn.recv(4096)
        if not chunk:
            break
        payload += chunk
    s.row['plaintext_alert'] = payload.hex()
    assert payload == bytes([21, 3, 3, 0, 2, 2, 50]), payload
    conn = s.connect(secure=True, handshake=False)
    began = time.monotonic()
    assert conn.recv(4096) == b''
    s.row['handshake_timeout_seconds'] = time.monotonic() - began
    assert 9 < s.row['handshake_timeout_seconds'] < 12, s.row

cases = [('no-connections-95', empty, 4, 95), ('protocol', protocol, 4, 0), ('tls-errors', tls_errors, 4, 0), ('keepalive-zero', keepalive, 4, 0),
         ('keepalive-half', keepalive, 4, 50), ('slow-half', slow, 4, 50), ('websocket-zero', websocket, 4, 0),
         ('websocket-half', websocket, 4, 50), ('tls-unhandshaken', idle, 4, 0),
         ('tls-idle', idle, 6, 0), ('plain-idle', idle, 6, 0), ('tls-first', idle, 8, 0), ('plain-first', idle, 8, 0)]
if args.case:
    assert set(args.case) <= {case[0] for case in cases}, 'unknown network scenario'
    cases = [case for case in cases if case[0] in args.case]
with tempfile.TemporaryDirectory(prefix='network-cert-', dir=ROOT / '.cache') as certificates:
    subprocess.run(['openssl', 'req', '-x509', '-newkey', 'rsa:2048', '-nodes', '-keyout', certificates + '/key.pem',
                    '-out', certificates + '/cert.pem', '-days', '1', '-subj', '/CN=localhost'], check=True,
                   stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    for case, check, grace, ratio in cases:
        for runtime in images:
            s = Runtime(runtime, case, certificates, grace, ratio)
            try:
                s.start()
                check(s)
                s.row['pass'] = True
            except Exception as error:
                s.row['error'] = str(error) or repr(error)
            finally:
                s.close()
            rows.append(s.row)
            args.output.write_text(json.dumps(rows, indent=2) + '\n')
            print('PASS' if s.row['pass'] else 'FAIL', runtime, case, s.row.get('error', ''), flush=True)
raise SystemExit(0 if rows and all(row['pass'] for row in rows) else 1)
