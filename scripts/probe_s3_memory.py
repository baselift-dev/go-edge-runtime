#!/usr/bin/env python3
"""Large S3 reads must succeed and retain workers within the native 150MiB budget."""

try:
    from scripts.release_images import image as release_image
except ModuleNotFoundError:
    from release_images import image as release_image
import json
import os
import subprocess
import time
import urllib.request
import argparse
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
parser = argparse.ArgumentParser()
parser.add_argument('--go-image', default=release_image('go'))
parser.add_argument('--output', default='reports/s3-memory-functional.json')
parser.add_argument('--network', default='go-edge-parity_default')
args = parser.parse_args()
REFS = {'native': release_image('native'), 'go': args.go_image}
def docker(*args):
    return subprocess.check_output(['docker', *args], text=True, stderr=subprocess.STDOUT).strip()
images = {name: docker('image', 'inspect', ref, '--format', '{{.Id}}') for name, ref in REFS.items()}
rows = []
for runtime, image in images.items():
    name = f'go-edge-s3-memory-{runtime}-{os.getpid()}'
    row = {'runtime': runtime, 'image': image, 'memory_limit_mb': 150, 'size': 52428807, 'pass': False}
    try:
        docker('run', '-d', '--name', name, '--cpus', '2', '--memory', '1g', '--pids-limit', '256',
               '--network', args.network, '-p', '127.0.0.1::9000',
               '-v', str(ROOT / 'integration/functions') + ':/app/functions:ro',
               '-e', 'S3FS_TEST_BUCKET=edge-parity-' + runtime, image, 'start',
               '--main-service', '/app/functions/main', '--event-worker', '/app/functions/events',
               '--graceful-exit-timeout', '1')
        info = json.loads(docker('inspect', name))[0]
        assert info['Image'] == image
        base = 'http://127.0.0.1:' + info['NetworkSettings']['Ports']['9000/tcp'][0]['HostPort']
        def request(path):
            with urllib.request.urlopen(base + path, timeout=60) as response:
                assert response.status == 200
                return json.loads(response.read())
        deadline = time.monotonic() + 10
        while True:
            try:
                assert request('/_internal/health') == {'message': 'ok'}
                break
            except Exception:
                if time.monotonic() > deadline:
                    raise
                time.sleep(.1)
        row['attempts'] = []
        for _ in range(2):
            result = request('/s3fs?force=1&case=multipart&bytes=52428807')
            row['attempts'].append(result)
            assert result == {'size': 52428807, 'valid': True}, result
        time.sleep(1.2)  # Include periodic stats/idle checks after HTTP completion.
        row['logs'] = docker('logs', name)
        records = []
        for line in row['logs'].splitlines():
            if line.startswith('{'):
                records.append(json.loads(line))
        row['events'] = records
        assert [event['type'] for event in records] == ['Boot', 'Boot'], records
        assert 'Uncaught' not in row['logs']
        row['pass'] = True
    except Exception as error:
        row['error'] = str(error) or repr(error)
        try:
            row['logs'] = docker('logs', name)
        except Exception:
            pass
    finally:
        subprocess.run(['docker', 'rm', '-f', name], capture_output=True)
    rows.append(row)
    (ROOT / args.output).write_text(json.dumps(rows, indent=2) + '\n')
    print('PASS' if row['pass'] else 'FAIL', runtime, row.get('error', ''), flush=True)
raise SystemExit(0 if all(row['pass'] for row in rows) else 1)
