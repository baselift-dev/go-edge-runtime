try:
    from scripts.release_images import image as release_image
except ModuleNotFoundError:
    from release_images import image as release_image
from pathlib import Path
import argparse,hashlib,json,os,subprocess,time,urllib.request
root=Path(__file__).resolve().parents[1];fixture=root/'integration/functions/nested-options'
p=argparse.ArgumentParser();p.add_argument('--go-image',default=release_image('go'));p.add_argument('--output',default='reports/nested-options-functional.json');p.add_argument('--environment-output',default='reports/nested-options-environment.json');args=p.parse_args()
cases=['tmp-unknown','tmp-toJSON','tmp-boxed-prefix','tmp-quota-bigint','tmp-quota-negative','tmp-quota-fraction','tmp-quota-string','permissions-unknown','permissions-toJSON','permissions-boxed-env','permissions-all-string','permissions-env-null','otel-toJSON','otel-metrics-string','rate-toJSON','rate-boxed-key']
cases+=['tmp-quota-max','tmp-known-getter','tmp-array','tmp-number','permissions-unknown-getter','permissions-array','otel-known-getter','otel-unknown-getter','otel-console-object','otel-console-null','otel-array','otel-propagator-boxed','otel-propagator-null','rate-budget-numbers','rate-rule-missing']
cases+=['tmp-quota-null']
def docker(*a):return subprocess.check_output(['docker',*a],text=True,stderr=subprocess.STDOUT).strip()
errors={
 'tmp-quota-string':'serde_v8 error: invalid type; expected: integer, got: string',
 'tmp-number':'serde_v8 error: invalid type; expected: object, got: Number',
 'otel-console-null':'serde_v8 error: invalid type; expected: enum, got: null',
 'otel-propagator-null':'serde_v8 error: invalid type; expected: array, got: null',
 'rate-rule-missing':'missing field `matches`',
}
rows=[];images={}
env={'scope':'Nested WorkerOptions coercion, getter/toJSON effects and actual temporary quota writes; functional checks, not a benchmark.','cpus':2,'memory_bytes':1073741824,'pids_limit':256,'source_sha256':{str(p.relative_to(root)):hashlib.sha256(p.read_bytes()).hexdigest() for p in [*fixture.rglob('*.ts'),Path(__file__)]},'images':images}
for runtime,ref in [('native',release_image('native')),('go',args.go_image)]:
 name=f'go-edge-nested-options-{runtime}-{os.getpid()}';image=docker('image','inspect',ref,'--format','{{.Id}}');images[runtime]=image
 try:
  docker('run','-d','--name',name,'--cpus','2','--memory','1g','--pids-limit','256','-p','127.0.0.1::9000','-v',str(fixture)+':/app/probe:ro',ref,'start','--main-service','/app/probe/main')
  info=json.loads(docker('inspect',name))[0];base='http://127.0.0.1:'+info['NetworkSettings']['Ports']['9000/tcp'][0]['HostPort'];deadline=time.monotonic()+15
  while True:
   try:
    with urllib.request.urlopen(base+'/health',timeout=1) as r:assert r.read()==b'ready'
    break
   except Exception:
    if time.monotonic()>deadline:raise
    time.sleep(.1)
  for case in cases:
   row={'runtime':runtime,'image':image,'case':case,'pass':False}
   try:
    with urllib.request.urlopen(base+'/'+case,timeout=15) as r:row['status']=r.status;row['body']=json.loads(r.read())
    expected={'mode':case,'observations':1 if case in ('tmp-known-getter','otel-known-getter') else 0}
    if case in errors:expected['error']={'name':'TypeError','message':errors[case]}
    else:expected.update(created=True,status=200,body='ok')
    row['expected']=expected;assert row['status']==200 and row['body']==expected,row['body'];row['pass']=True
   except Exception as e:row['error']=repr(e)
   rows.append(row);print('PASS' if row['pass'] else 'FAIL',runtime,case,row.get('error',''),flush=True)
 finally:docker('rm','-f',name)
 for name,data in [(args.output,rows),(args.environment_output,env)]:
  dest=root/name;dest.parent.mkdir(parents=True,exist_ok=True);dest.write_text(json.dumps(data,indent=2)+'\n')
raise SystemExit(0 if len(rows)==len(cases)*2 and all(row['pass'] for row in rows) else 1)
