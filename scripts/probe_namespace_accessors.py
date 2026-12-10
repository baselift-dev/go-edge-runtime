#!/usr/bin/env python3
"""The native Deno namespace does not expose the language engine's raw core."""

try:
    from scripts.release_images import image as release_image
except ModuleNotFoundError:
    from release_images import image as release_image
import argparse,hashlib,json,os,subprocess,time
from pathlib import Path
from probe_resources import docker,get,parse_events,NATIVE
ROOT=Path(__file__).resolve().parents[1]
p=argparse.ArgumentParser();p.add_argument('--go-image',default=release_image('go'));p.add_argument('--output',default='reports/namespace-accessors-functional.json');p.add_argument('--environment-output',default='reports/namespace-accessors-environment.json');args=p.parse_args()
fixtures=ROOT/'integration/functions/namespace-accessors'
images={runtime:docker('image','inspect',ref,'--format','{{.Id}}') for runtime,ref in [('native',NATIVE),('go',args.go_image)]}
files=[*fixtures.rglob('*.ts'),Path(__file__)]
env={'scope':'Public namespace descriptors and assignment behavior at boot and request/event time, with restoration after each observation. Not a benchmark.','images':images,'cpus':2,'memory_bytes':1073741824,'pids_limit':256,'source_sha256':{str(x.relative_to(ROOT)):hashlib.sha256(x.read_bytes()).hexdigest() for x in files}}
getter={'getter':'function','setter':'undefined','enumerable':False,'configurable':True,'writable':None,'stable':True,'assignment':'TypeError'}
expected={'Deno':{**getter,'getter':'undefined','enumerable':True,'writable':False},'EdgeRuntime':getter,'Supabase':getter}

rows=[]
for runtime,image in images.items():
 name=f'go-edge-namespace-accessors-{runtime}-{os.getpid()}'
 try:
  docker('run','-d','--name',name,'--cpus','2','--memory','1g','--pids-limit','256','-p','127.0.0.1::9000','-v',str(fixtures)+':/app/probe:ro',image,'start','--main-service','/app/probe/main','--event-worker','/app/probe/events')
  info=json.loads(docker('inspect',name))[0];base='http://127.0.0.1:'+info['NetworkSettings']['Ports']['9000/tcp'][0]['HostPort'];deadline=time.monotonic()+15
  while True:
   try:assert get(base+'/health',1)==(200,'ready');break
   except Exception:
    if time.monotonic()>deadline:raise
    time.sleep(.1)
  for kind in ['main','user','events']:
   row={'runtime':runtime,'kind':kind,'image':image,'pass':False}
   try:
    if kind!='events':
     row['status'],body=get(base+'/'+kind,20);assert row['status']==200,body;row['body']=json.loads(body)
    else:
     deadline=time.monotonic()+5
     while True:
      # Reuse the event parser, including Go's quoted structured-log envelope.
      entries=parse_events(docker('logs',name).replace('NAMESPACE_ACCESSOR_EVENT ','RESOURCE_EVENT '))
      if entries:row['body']=entries[0];break
      if time.monotonic()>deadline:raise AssertionError('missing event-worker observation')
      time.sleep(.05)
    wanted=dict(expected)
    if kind=='events':wanted.update({key:{'getter':'undefined','writable':True,'assignment':'accepted'} for key in ('TRACING_ENABLED','METRICS_ENABLED')})
    assert row['body']=={'boot':wanted,'request':wanted},row['body'];row['pass']=True
   except Exception as error:row['error']=str(error) or repr(error)
   rows.append(row);print('PASS' if row['pass'] else 'FAIL',runtime,kind,row.get('error',''),flush=True)
 except Exception as error:rows.append({'runtime':runtime,'kind':'startup','pass':False,'error':str(error) or repr(error)})
 finally:subprocess.run(['docker','rm','-f',name],capture_output=True)
 for name,data in [(args.output,rows),(args.environment_output,env)]:
  dest=ROOT/name;dest.parent.mkdir(parents=True,exist_ok=True);dest.write_text(json.dumps(data,indent=2)+'\n')
raise SystemExit(0 if len(rows)==6 and all(r['pass'] for r in rows) else 1)
