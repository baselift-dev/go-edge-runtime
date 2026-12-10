#!/usr/bin/env python3
"""Soft retirement preserves pending tasks while hard budgets still expire."""

try:
    from scripts.release_images import image as release_image
except ModuleNotFoundError:
    from release_images import image as release_image
import argparse
import json
import os
import re
import subprocess
import time
import urllib.request
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
IMAGES = {'native': release_image('native'), 'go': release_image('go')}
parser = argparse.ArgumentParser()
parser.add_argument('--output', default='reports/soft-retirement-functional.json')
parser.add_argument('--observe', action='store_true')
parser.add_argument('--mode', choices=('soft', 'hard', 'hard-tail', 'early-block'))
args = parser.parse_args()

def docker(*arguments):
    return subprocess.check_output(['docker', *arguments], text=True, stderr=subprocess.STDOUT).strip()

def events(logs, prefix):
    result = []
    for line in logs.splitlines():
        message = re.search(r'message=("(?:[^"\\]|\\.)*")', line)
        if message:
            line = json.loads(message.group(1))
        if line.startswith(prefix):
            result.append(json.loads(line[len(prefix):]))
    return result

images = {name: docker('image', 'inspect', ref, '--format', '{{.Id}}') for name, ref in IMAGES.items()}
rows = []
for mode in ((args.mode,) if args.mode else ('soft', 'hard', 'hard-tail', 'early-block')):
    for runtime, image in images.items():
        name = f'go-edge-soft-retirement-{runtime}-{mode}-{os.getpid()}'
        row = {'runtime': runtime, 'mode': mode, 'image': image, 'pass': False}
        try:
            docker('run', '-d', '--name', name, '--cpus', '2', '--memory', '1g', '--pids-limit', '256',
                   '-p', '127.0.0.1::9000', '-v', str(ROOT / 'integration/functions') + ':/app/functions:ro', image,
                   'start', '--main-service', '/app/functions/soft-retirement-main',
                   '--event-worker', '/app/functions/soft-retirement-events', '--graceful-exit-timeout', '4')
            info = json.loads(docker('inspect', name))[0]
            assert info['Image'] == image
            base = 'http://127.0.0.1:' + info['NetworkSettings']['Ports']['9000/tcp'][0]['HostPort']
            deadline = time.monotonic() + 10
            while True:
                try:
                    with urllib.request.urlopen(base + '/health', timeout=1) as response:
                        assert response.read() == b'soft-retirement-ready'
                    break
                except Exception:
                    if time.monotonic() > deadline:
                        raise
                    time.sleep(.1)
            with urllib.request.urlopen(base + '/' + mode, timeout=10) as response:
                assert response.status == 200 and response.read() == b'started'
            time.sleep(5.7 if mode == 'hard' else 3.4)
            row['logs'] = docker('logs', name)
            # Native may log "Uncaught null" while interrupting an intentionally
            # blocked callback. The Go early-drop path must exit normally.
            if runtime == 'go':
                assert 'Uncaught' not in row['logs'], row['logs']
            row['events'] = observed = events(row['logs'], 'SOFT_EVENT ')
            row['lifecycle'] = lifecycle = events(row['logs'], 'LIFECYCLE_EVENT ')
            shutdown = [event['reason'] for event in lifecycle if event['type'] == 'Shutdown']
            if mode == 'soft':
                completed = next(event['elapsed'] for event in observed if event['event'] == 'completed')
                early = next(event['elapsed'] for event in observed if event.get('reason') == 'early_drop')
                assert early >= completed, 'early_drop was dispatched before the pending task completed'
                assert shutdown == ['EarlyDrop'], shutdown
                assert [(event['event'], event.get('reason')) for event in observed] == [('completed', None), ('beforeunload', 'early_drop')], observed
            elif mode == 'early-block':
                row['contract'] = 'Hard wall termination of a blocked beforeunload callback; queued warning-event parity is not asserted'
                assert shutdown == ['WallClockTime'], shutdown
                assert [(event['event'], event.get('reason')) for event in observed[:2]] == [('completed', None), ('beforeunload', 'early_drop')], observed
            else:
                assert not any(event['event'] == 'completed' for event in observed), 'pending work escaped hard wall budget'
                assert shutdown == ['WallClockTime'], shutdown
                assert [(event['event'], event.get('reason')) for event in observed] == [('beforeunload', 'wall_clock')], observed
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
        print('PASS' if row['pass'] else 'FAIL', runtime, mode, row.get('error', ''), flush=True)
raise SystemExit(0 if args.observe or all(row['pass'] for row in rows) else 1)
