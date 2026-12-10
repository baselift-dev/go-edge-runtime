#!/usr/bin/env python3
"""Fresh-container WorkerOptions coercion and large-budget admission probes."""

try:
    from scripts.release_images import image as release_image
except ModuleNotFoundError:
    from release_images import image as release_image
import argparse
import json
import subprocess
import time
import urllib.request
from pathlib import Path

ROOT=Path(__file__).resolve().parents[1]
IMAGES={'native':release_image('native'),'go':release_image('go')}
CASES=('unknown','toJSON','missing-path','null-path','boxed-path','wall-large','wall-bigint','wall-negative','wall-nan','wall-string','wall-fraction','boolean-null','boolean-string','env-null','env-short','env-long','env-object','env-boxed','cpu-bigint','wall-infinity','wall-wrap-bigint','no-module-undefined','env-undefined','force-undefined','remote-undefined','env-number','env-toJSON','env-prototype-toJSON','wall-large-per-request')
ERRORS={
 'missing-path':'service path must be defined', 'null-path':'service path must be defined',
 'wall-string':'serde_v8 error: invalid type; expected: integer, got: string',
 'env-null':'serde_v8 error: invalid type; expected: array, got: null',
 'env-short':'serde_v8 error: length mismatch, got: 1, expected: 2',
 'env-long':'serde_v8 error: length mismatch, got: 3, expected: 2',
 'no-module-undefined':'missing field `noModuleCache`', 'env-undefined':'missing field `envVars`',
 'force-undefined':'missing field `forceCreate`', 'remote-undefined':'missing field `allowRemoteModules`',
 'env-number':'serde_v8 error: invalid type; expected: string, got: Number',
}
parser=argparse.ArgumentParser();parser.add_argument('--runtime',choices=IMAGES);parser.add_argument('--output',default='reports/worker-options-functional.json');parser.add_argument('--differences',default='reports/worker-options-differences.json');args=parser.parse_args()
rows=[];differences=[]
def docker(*arguments):return subprocess.check_output(['docker',*arguments],text=True,stderr=subprocess.STDOUT).strip()
def request(base,path):
 with urllib.request.urlopen(base+path,timeout=10) as response:
  body=response.read().decode();return body if path=='/health' else json.loads(body)
images={name:docker('image','inspect',image,'--format','{{.Id}}') for name,image in IMAGES.items() if not args.runtime or name==args.runtime}
for case in CASES:
 for runtime,image in images.items():
  name='go-edge-worker-options-'+runtime
  outcome='verified_difference' if case=='cpu-bigint' else 'pass'
  policy='per_request' if case=='wall-large-per-request' else 'per_worker'
  row={'runtime':runtime,'case':case,'image':image,'image_ref':IMAGES[runtime],'policy':policy,outcome:False}
  try:
   docker('run','-d','--name',name,'--cpus','2','--memory','1g','--pids-limit','256','-p','127.0.0.1::9000','-v',str(ROOT/'integration/functions')+':/app/functions:ro',image,'start','--main-service','/app/functions/worker-options-main','--policy',policy,'--graceful-exit-timeout','1')
   info=json.loads(docker('inspect',name))[0];assert info['Image']==image
   base='http://127.0.0.1:'+info['NetworkSettings']['Ports']['9000/tcp'][0]['HostPort'];deadline=time.monotonic()+10
   while True:
    try:
     assert request(base,'/health')=='options-ready';break
    except Exception:
     if time.monotonic()>deadline:raise
     time.sleep(.1)
   result=request(base,'/'+case);row['response']=result
   expected={'mode':case,'observations':0}
   if case in ERRORS:expected['error']={'name':'TypeError','message':ERRORS[case]}
   elif case=='cpu-bigint' and runtime=='native':expected.update(created=True,error={'name':'InvalidWorkerResponse','message':'user worker not available'})
   else:
    value='v' if case in ('env-object','env-boxed','env-toJSON','env-prototype-toJSON') else None
    expected.update(created=True,status=200,body=json.dumps({'env':value},separators=(',',':')))
   row['expected']=expected;assert result==expected,repr(result)
   row['logs']=docker('logs',name)
   if case=='cpu-bigint' and runtime=='native':assert 'CPU time hard limit reached' in row['logs']
   row[outcome]=True
  except Exception as error:
   row['error']=str(error) or repr(error)
   try:row['logs']=docker('logs',name)
   except Exception:pass
  finally:subprocess.run(['docker','rm','-f',name],capture_output=True)
  (differences if case=='cpu-bigint' else rows).append(row)
  (ROOT/args.output).write_text(json.dumps(rows,indent=2)+'\n');(ROOT/args.differences).write_text(json.dumps(differences,indent=2)+'\n')
  print('PASS' if row[outcome] else 'FAIL',runtime,case,row.get('error',''),flush=True)
raise SystemExit(0 if all(r['pass'] for r in rows) and all(r['verified_difference'] for r in differences) else 1)
