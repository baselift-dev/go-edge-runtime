#!/usr/bin/env python3
"""Compare public extraction output, permissions and failures using identical archives."""

try:
    from scripts.release_images import image as release_image
except ModuleNotFoundError:
    from release_images import image as release_image
import argparse
import hashlib
import json
import os
import stat
import subprocess
import tempfile
from pathlib import Path

ROOT = Path(os.environ.get('GO_EDGE_PROBE_ROOT', Path(__file__).resolve().parents[1]))
parser = argparse.ArgumentParser()
parser.add_argument('--go-image', default=release_image('go'))
parser.add_argument('--output', type=Path, default=ROOT / 'reports/unbundle-functional.json')
parser.add_argument('--byonm-fixture', type=Path, default=ROOT / 'integration/functions/unbundle-byonm')
parser.add_argument('--legacy-root', type=Path, default=ROOT.parent / 'edge-runtime/crates/base/test_cases/eszip-migration/npm-supabase-js')
args = parser.parse_args()
references = {'native': release_image('native'), 'go': args.go_image}
images = {kind: subprocess.check_output(['docker', 'image', 'inspect', ref, '--format', '{{.Id}}'], text=True).strip() for kind, ref in references.items()}
rows = []
uid = f'{os.getuid()}:{os.getgid()}'
cases = [('hello-default', ROOT / 'reports/hello.eszip', 'default'),
         ('hello-existing', ROOT / 'reports/hello.eszip', 'existing'),
         ('hello-overwrite', ROOT / 'reports/hello.eszip', 'overwrite'),
         ('hello-mask002', ROOT / 'reports/hello.eszip', 'mask002'),
         ('hello-mask027', ROOT / 'reports/hello.eszip', 'mask027')]
cases += [(name, ROOT / 'reports' / (name + '.eszip'), 'new') for name in
          ['go-hello', 'decorators', 'go-decorators', 'native-static', 'go-static', 'native-npm', 'go-npm', 'native-static-npm', 'go-static-npm']]
cases += [(name, args.legacy_root / (name + '.eszip'), 'corrupt' if 'corrupted' in name else 'new') for name in
          ['v0', 'v1', 'v1_1_no_checksum', 'v1_1_xx_hash3', 'v0_corrupted', 'v1_corrupted']]

def manifest(directory):
    files, directories = {}, {}
    # WalkDir errors must be fatal: globbing can silently omit unreadable dirs.
    for parent, dirs, names in os.walk(directory, onerror=lambda error: (_ for _ in ()).throw(error)):
        for name in sorted(dirs + names):
            path = Path(parent) / name
            relative = str(path.relative_to(directory))
            mode = stat.S_IMODE(path.stat().st_mode)
            if path.is_dir():
                directories[relative] = mode
            elif path.is_file():
                data = path.read_bytes()
                files[relative] = {'sha256': hashlib.sha256(data).hexdigest(), 'length': len(data), 'mode': mode}
            else:
                raise AssertionError('unexpected extracted entry: ' + relative)
    return files, directories

with tempfile.TemporaryDirectory(prefix='unbundle-parity-', dir=ROOT / '.cache') as temporary:
    base = Path(temporary)
    inputs = base / 'input'
    inputs.mkdir()
    # The checked-in fixture is entirely local. Native performs no network access.
    subprocess.run(['docker', 'run', '--rm', '--network', 'none', '--user', uid, '--cpus', '1', '--memory', '512m', '--pids-limit', '128',
                    '-v', str(args.byonm_fixture.resolve()) + ':/app/functions/byonm:ro', '-v', str(inputs) + ':/out', images['native'],
                    'bundle', '--entrypoint', '/app/functions/byonm/index.ts', '--output', '/out/byonm.eszip'], check=True, capture_output=True, timeout=30)
    cases.append(('byonm', inputs / 'byonm.eszip', 'new'))
    for case, archive, mode in cases:
        # A single copy freezes both runtimes' exact input bytes, including legacy fixtures.
        content = archive.read_bytes()
        (inputs / 'input.eszip').write_bytes(content)
        reference = None
        for runtime, image in images.items():
            work = base / (case + '-' + runtime)
            work.mkdir()
            destination = work if mode == 'default' else work / 'extracted'
            if mode in ('existing', 'overwrite'):
                destination.mkdir()
                (destination / 'unrelated.txt').write_text('keep this')
            if mode == 'overwrite':
                (destination / 'index.ts').write_text('preexisting-sentinel')
            row = {'runtime': runtime, 'image': image, 'case': case, 'archive_sha256': hashlib.sha256(content).hexdigest(), 'pass': False}
            try:
                command = ['docker', 'run', '--rm', '--network', 'none', '--user', uid, '--cpus', '1', '--memory', '1g', '--pids-limit', '128',
                           '-v', str(inputs) + ':/archives:ro', '-v', str(work) + ':/out', '-w', '/out']
                if mode.startswith('mask'):
                    command += ['--entrypoint', '/bin/sh', image, '-c', 'umask ' + mode[4:] + '\nexec edge-runtime "$@"', 'edge-unbundle-test']
                else:
                    command.append(image)
                command += ['unbundle', '--eszip', '/archives/input.eszip']
                if mode != 'default':
                    command += ['--output', '/out/extracted']
                result = subprocess.run(command, text=True, capture_output=True, timeout=30)
                files, directories = manifest(work)
                row.update(exit=result.returncode, stdout=result.stdout, stderr=result.stderr, files=files, directories=directories)
                if mode == 'corrupt':
                    assert result.returncode != 0 and not files, row
                else:
                    assert result.returncode == 0 and files, row
                if runtime == 'go':
                    assert reference['pass'], 'native reference failed'
                    assert all(row[key] == reference[key] for key in ['exit', 'files', 'directories', 'stdout']), 'extracted output differs from native'
                row['pass'] = True
            except Exception as error:
                row['error'] = str(error) or repr(error)
            if runtime == 'native':
                reference = row
            rows.append(row)
            args.output.write_text(json.dumps(rows, indent=2) + '\n')
            print('PASS' if row['pass'] else 'FAIL', runtime, case, row.get('error', ''), flush=True)
raise SystemExit(0 if rows and all(row['pass'] for row in rows) else 1)
