try:
    from scripts.release_images import image as release_image
except ModuleNotFoundError:
    from release_images import image as release_image
from pathlib import Path
import argparse,hashlib,json,os,subprocess,time,urllib.request
root=Path(__file__).resolve().parents[1];fixture=root/'integration/functions/context-options'
p=argparse.ArgumentParser();p.add_argument('--go-image',default=release_image('go'));p.add_argument('--output',default='reports/context-options-functional.json');p.add_argument('--environment-output',default='reports/context-options-environment.json');args=p.parse_args()
cases=['plain','map','map-undefined','map-number-key','map-boxed-key','map-method','toJSON','nested-toJSON','getter','unknown-getter','nonenum','inherited','null','number','string','boxed','undefined','bigint','nan','bytes','array','symbol-key']
def docker(*a):return subprocess.check_output(['docker',*a],text=True,stderr=subprocess.STDOUT).strip()
rows=[];images={}
env={'scope':'Context conversion and actual trace/mock API behavior; bounded native comparison, no performance measurement.','cpus':2,'memory_bytes':1073741824,'pids_limit':256,'images':images,'source_sha256':{str(p.relative_to(root)):hashlib.sha256(p.read_bytes()).hexdigest() for p in [*fixture.rglob('*.ts'),Path(__file__)]}}
for runtime,ref in [('native',release_image('native')),('go',args.go_image)]:
 name=f'go-edge-context-{runtime}-{os.getpid()}';image=docker('image','inspect',ref,'--format','{{.Id}}');images[runtime]=image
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
    errors={
     'map-number-key':'serde_v8 error: invalid type; expected: string, got: Number',
     'number':'serde_v8 error: invalid type; expected: object, got: Number',
     'string':'serde_v8 error: invalid type; expected: object, got: string',
     'bigint':'serde_v8 error: unsupported type',
     'bytes':'invalid type: byte array, expected any valid JSON value',
    }
    expected={'mode':case,'observations':1 if case in ('getter','unknown-getter') else 0}
    if case in errors:expected['error']={'name':'TypeError','message':errors[case]}
    else:
     plain=case in ('nonenum','inherited','null','boxed')
     expected.update(created=True,status=200,body={'trace':'undefined' if plain or case=='map-undefined' else 'function','mock':'returned' if plain or case=='map-boxed-key' else 'TypeError: called MOCK_FN'})
    row['expected']=expected;assert row['status']==200 and row['body']==expected,row['body'];row['pass']=True
   except Exception as e:row['error']=repr(e)
   rows.append(row);print('PASS' if row['pass'] else 'FAIL',runtime,case,row.get('error',''),flush=True)
 finally:docker('rm','-f',name)
 for name,data in [(args.output,rows),(args.environment_output,env)]:
  dest=root/name;dest.parent.mkdir(parents=True,exist_ok=True);dest.write_text(json.dumps(data,indent=2)+'\n')
raise SystemExit(0 if len(rows)==len(cases)*2 and all(row['pass'] for row in rows) else 1)
