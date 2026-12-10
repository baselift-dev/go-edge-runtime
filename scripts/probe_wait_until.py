#!/usr/bin/env python3
"""Observe waitUntil identity, side effects, retention, rejection and cleanup."""

try:
    from scripts.release_images import image as release_image
except ModuleNotFoundError:
    from release_images import image as release_image
import argparse
import json
import subprocess
import time
import urllib.error
import urllib.request
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
IMAGES = {
    'native': release_image('native'),
    'go': release_image('go'),
}
CASES = ('undefined', 'null', 'number', 'plain', 'thenable', 'throwing-then',
         'species', 'resolved', 'duplicate', 'pending', 'subclass', 'proxy',
         'rejected', 'rejecting', 'handled', 'adopted', 'long-pending')
DIFFERENCES = {'resolved', 'duplicate', 'rejected', 'proxy'}
parser = argparse.ArgumentParser()
parser.add_argument('--runtime', choices=IMAGES)
parser.add_argument('--output', default='reports/wait-until-functional.json')
parser.add_argument('--differences', default='reports/wait-until-differences.json')
args = parser.parse_args()
rows, differences = [], []


def docker(*arguments):
    return subprocess.check_output(['docker', *arguments], text=True, stderr=subprocess.STDOUT).strip()


def request(base, path):
    with urllib.request.urlopen(base + path, timeout=8) as response:
        body = response.read().decode()
        return body if path == '/health' else json.loads(body)


# Freeze image IDs before the first case so a concurrent tag update cannot
# change a later case silently. Each row retains the actual container image.
images = {name: docker('image', 'inspect', image, '--format', '{{.Id}}')
          for name, image in IMAGES.items() if not args.runtime or name == args.runtime}
for case in CASES:
    for runtime, image in images.items():
        name = f'go-edge-wait-until-{runtime}'
        row = {'runtime': runtime, 'case': case, 'image_ref': IMAGES[runtime], 'image': image}
        equivalent = case not in DIFFERENCES
        outcome = 'pass' if equivalent else 'verified_difference'
        row[outcome] = False
        try:
            docker('run', '-d', '--name', name, '--cpus', '2', '--memory', '1g', '--pids-limit', '256',
                   '-p', '127.0.0.1::9000', '-v', f'{ROOT}/integration/functions:/app/functions:ro', image,
                   'start', '--main-service', '/app/functions/wait-until-main', '--graceful-exit-timeout', '1')
            info = json.loads(docker('inspect', name))[0]
            assert info['Image'] == image
            base = 'http://127.0.0.1:' + info['NetworkSettings']['Ports']['9000/tcp'][0]['HostPort']
            deadline = time.monotonic() + 10
            while True:
                try:
                    assert request(base, '/health') == 'wait-until-ready'
                    break
                except Exception:
                    if time.monotonic() > deadline:
                        raise
                    time.sleep(.1)
            result = request(base, '/' + case)
            row['response'] = result
            assert result['same'] is True and result['getters'] == 0 and result['calls'] == 0 and 'error' not in result
            time.sleep(.08)
            row['cleanup'] = cleanup = request(base, '/cleanup')
            row['identity_after'] = identity = request(base, '/identity')
            expected_retention = case in ('adopted', 'long-pending') or (not equivalent and runtime == 'native')
            assert (identity['instance'] == result['instance']) == expected_retention
            assert cleanup == {'count': 0 if expected_retention or case == 'rejecting' else 1}
            if case in ('adopted', 'long-pending'):
                deadline = time.monotonic() + 4
                while not request(base, '/state')['completed']:
                    assert time.monotonic() < deadline, 'pending work did not complete'
                    time.sleep(.05)
                row['cleanup_after_completion'] = request(base, '/cleanup')
                assert row['cleanup_after_completion'] == {'count': 1}
            row['logs'] = docker('logs', name)
            if case == 'rejecting':
                assert 'unhandled background' in row['logs']
            row[outcome] = True
        except Exception as error:
            row['error'] = str(error) or repr(error)
            try:
                row['logs'] = docker('logs', name)
            except Exception:
                pass
        finally:
            subprocess.run(['docker', 'rm', '-f', name], capture_output=True)
        (rows if equivalent else differences).append(row)
        (ROOT / args.output).write_text(json.dumps(rows, indent=2) + '\n')
        (ROOT / args.differences).write_text(json.dumps(differences, indent=2) + '\n')
        print('PASS' if row[outcome] else 'FAIL', runtime, case, outcome, row.get('error', ''), flush=True)
raise SystemExit(0 if all(row['pass'] for row in rows) and all(row['verified_difference'] for row in differences) else 1)
