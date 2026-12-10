#!/usr/bin/env python3
"""Offline BYONM producer/consumer matrix; only synthetic test data is mounted."""

try:
    from scripts.release_images import image as release_image
except ModuleNotFoundError:
    from release_images import image as release_image
import argparse
import hashlib
import json
import os
from pathlib import Path
import subprocess
import tempfile

ROOT = Path(os.environ.get('GO_EDGE_PROBE_ROOT', Path(__file__).resolve().parents[1]))
parser = argparse.ArgumentParser()
parser.add_argument('--go-image', default=release_image('go'))
parser.add_argument('--fixtures-root', type=Path, default=ROOT / 'integration/functions/byonm')
parser.add_argument('--probe', type=Path, default=ROOT / '.cache/bin/edge-probe')
parser.add_argument('--output', type=Path, default=ROOT / 'reports/byonm-functional.json')
parser.add_argument('--remote-archive', type=Path, default=ROOT / 'reports/byonm-go-remote.eszip')
parser.add_argument('--archive-prefix', default='byonm')
args = parser.parse_args()
if not args.archive_prefix.replace('-', '').isalnum():
    parser.error('archive-prefix must contain only letters, numbers and hyphens')

def docker(*arguments, timeout=60):
    return subprocess.check_output(['docker', *arguments], text=True, stderr=subprocess.STDOUT, timeout=timeout).strip()

def digest(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()

def source_digest(path):
    return hashlib.sha256(b'symlink\0' + os.readlink(path).encode()).hexdigest() if path.is_symlink() else digest(path)

images = {runtime: docker('image', 'inspect', name, '--format', '{{.Id}}') for runtime, name in {
    'native': release_image('native'),
    'go': args.go_image,
}.items()}
fixtures = args.fixtures_root.resolve()
expected = json.loads((fixtures / 'expected.json').read_text())
assert set(expected) == {'simple', 'mapped', 'packages', 'workspace', 'symlink', 'visibility', 'static'}, 'fixture matrix changed'
report = {'images': images, 'status': 'running', 'sources': {str(p.relative_to(fixtures)): source_digest(p) for p in sorted(fixtures.rglob('*')) if p.is_file() or p.is_symlink()},
          'bundle': [], 'execution': [], 'unbundle': [], 'archive_sha256': {}, 'unbundle_exclusions': [{'fixture': 'symlink', 'reason': 'Native public unbundle rejects links and may leave partial output; Go validates before writing.'}]}
args.output.parent.mkdir(parents=True, exist_ok=True)

def save(row, section):
    report[section].append(row)
    args.output.write_text(json.dumps(report, indent=2) + '\n')
    print('PASS' if row['pass'] else 'FAIL', section, row['fixture'], row.get('producer', ''), row.get('runtime', ''), row.get('kind', ''), row.get('error', ''), flush=True)

for fixture in expected:
    for producer, image in images.items():
        archive = ROOT / 'reports' / f'{args.archive_prefix}-{producer}-{fixture}.eszip'
        row = {'fixture': fixture, 'producer': producer, 'image': image, 'network': 'none', 'pass': False}
        try:
            flags = ['--static', '/app/functions/static/*.txt', '--static', '/app/functions/static/*.bin'] if fixture == 'static' else []
            result = subprocess.run(['docker', 'run', '--rm', '--network', 'none', '--user', f'{os.getuid()}:{os.getgid()}', '--cpus', '1', '--memory', '1g',
                                     '-v', f'{fixtures}:/app/functions:ro', '-v', f'{ROOT}/reports:/out', image, 'bundle', '--entrypoint', f'/app/functions/{fixture}/index.ts', '--output', '/out/' + archive.name, *flags],
                                    capture_output=True, text=True, timeout=45)
            row.update(exit=result.returncode, stdout=result.stdout, stderr=result.stderr)
            assert result.returncode == 0, result.stderr
            report['archive_sha256'][archive.name] = digest(archive)
            row['pass'] = True
        except Exception as error:
            row['error'] = str(error)
        save(row, 'bundle')

# Fail before executing stale archives left by a failed producer.
if len(report['bundle']) != len(expected) * 2 or not all(row['pass'] for row in report['bundle']):
    report['status'] = 'failed'
    args.output.write_text(json.dumps(report, indent=2) + '\n')
    raise SystemExit(1)

cases = [(fixture, expectation, producer, ROOT / 'reports' / f'{args.archive_prefix}-{producer}-{fixture}.eszip')
         for fixture, expectation in expected.items() for producer in images]
remote = args.remote_archive.resolve()
assert remote.is_file(), 'run the ESZIP race-test fixture with TEST_BYONM_REMOTE_ARCHIVE before this probe'
report['archive_sha256'][remote.name] = digest(remote)
report['remote_source'] = 'TestBYONMRemoteModulesSurviveOfflineExtraction; loopback download server closed before consumers run'
cases.append(('remote', {'number': 42}, 'go', remote))
for fixture, expectation, producer, archive in cases:
    for runtime, image in images.items():
        for kind in ['main', 'user']:
            name = f'go-edge-byonm-{os.getpid()}-{producer}-{runtime}-{kind}'
            row = {'fixture': fixture, 'producer': producer, 'runtime': runtime, 'kind': kind, 'image': image, 'archive': archive.name, 'archive_sha256': digest(archive), 'network': 'none', 'sourceMounted': False, 'pass': False}
            try:
                docker('run', '-d', '--name', name, '--network', 'none', '--cpus', '2', '--memory', '1g', '--pids-limit', '256',
                       '-v', f'{archive}:/input.eszip:ro', '-v', f'{ROOT}/reports/eszip-runner.eszip:/runner.eszip:ro', '-v', f'{args.probe.resolve()}:/probe:ro',
                       '-e', 'USER_ESZIP=/input.eszip', image, 'start', '--main-service', '/input.eszip' if kind == 'main' else '/runner.eszip')
                want = expectation['byKind'][kind] if 'byKind' in expectation else expectation
                response = docker('exec', name, '/probe', '--fail-response', '--timeout', '25s', '--request-timeout', '15s', '--json', json.dumps(want), timeout=30)
                row.update(response=json.loads(response), expected=want, passedResponse=True, **{'pass': True})
            except Exception as error:
                row['error'] = str(error)
                row['output'] = getattr(error, 'output', None)
            finally:
                try:
                    row['logs'] = docker('logs', name)
                except Exception as error:
                    row['logs_error'] = str(error)
                subprocess.run(['docker', 'rm', '-f', name], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=15)
            save(row, 'execution')

    if fixture == 'symlink':
        continue
    trees = {}
    for runtime, image in images.items():
        row = {'fixture': fixture, 'producer': producer, 'runtime': runtime, 'image': image, 'archive': archive.name, 'pass': False}
        try:
            with tempfile.TemporaryDirectory(prefix='byonm-unbundle-', dir=ROOT / '.cache') as directory:
                row['stdout'] = docker('run', '--rm', '--network', 'none', '--user', f'{os.getuid()}:{os.getgid()}', '--cpus', '1', '--memory', '512m',
                                       '-v', f'{archive}:/input.eszip:ro', '-v', f'{directory}:/out', image, 'unbundle', '--eszip', '/input.eszip', '--output', '/out/extracted')
                output = Path(directory) / 'extracted'
                assert output.is_dir(), 'unbundle did not create output'
                def read_error(error):
                    raise error
                tree = {}
                for folder, directories, files in os.walk(output, onerror=read_error):
                    for name in directories + files:
                        path = Path(folder) / name
                        assert not path.is_symlink(), 'unexpected link in non-link export'
                        relative = str(path.relative_to(output))
                        stat = path.stat()
                        tree[relative] = {'mode': stat.st_mode & 0o777, 'type': 'directory' if path.is_dir() else 'file'}
                        if path.is_file():
                            tree[relative].update(size=stat.st_size, sha256=digest(path))
                trees[runtime] = tree
                row['tree'] = tree
                assert tree, 'empty export'
                if runtime == 'go':
                    assert tree == trees['native'], 'output tree differs from native'
                row['pass'] = True
        except Exception as error:
            row['error'] = str(error)
            row['output'] = getattr(error, 'output', None)
        save(row, 'unbundle')

report['status'] = 'passed' if all(row['pass'] for section in ['bundle', 'execution', 'unbundle'] for row in report[section]) else 'failed'
args.output.write_text(json.dumps(report, indent=2) + '\n')
raise SystemExit(0 if report['status'] == 'passed' else 1)
