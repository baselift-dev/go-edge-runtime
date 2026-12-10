#!/usr/bin/env python3
try:
    from scripts.release_images import image as release_image
except ModuleNotFoundError:
    from release_images import image as release_image
from pathlib import Path
import argparse,hashlib,json,os,subprocess,sys,time
from probe_resources import docker,get,NATIVE
root=Path(__file__).resolve().parents[1];p=argparse.ArgumentParser();p.add_argument('--go-image',default=release_image('go'));p.add_argument('--output',default='reports/private-transport-functional.json');p.add_argument('--environment-output',default='reports/private-transport-environment.json');args=p.parse_args()
fixture=root/'integration/functions/private-transport';rows=[]
env={'started_at':time.strftime('%Y-%m-%dT%H:%M:%SZ',time.gmtime()),'purpose':'Paired prototype isolation, concurrency, cancellation, rate limits, binary model errors and large ONNX replies. Boolean capability observations only. No performance measurement.','source_sha256':{str(f.relative_to(root)):hashlib.sha256(f.read_bytes()).hexdigest() for f in [Path(__file__),*fixture.rglob('*.ts')]},'images':{},'cpus':2,'memory':'1g','pids_limit':256}
for mode in ['fetch','abort-before','abort-inflight','rate','binary','large']:
 for runtime,ref in [('native',NATIVE),('go',args.go_image)]:
  image=docker('image','inspect',ref,'--format','{{.Id}}');env['images'][runtime]=image
  name=f'go-edge-private-transport-{runtime}-{mode}-{os.getpid()}';row={'runtime':runtime,'mode':mode,'image':image,'pass':False}
  try:
   docker('run','-d','--name',name,'--cpus','2','--memory','1g','--pids-limit','256','-p','127.0.0.1::9000','-v',str(fixture)+':/app/probe:ro',image,'start','--main-service','/app/probe/main')
   info=json.loads(docker('inspect',name))[0];base='http://127.0.0.1:'+info['NetworkSettings']['Ports']['9000/tcp'][0]['HostPort'];deadline=time.monotonic()+15
   while True:
    try:assert get(base+'/health',1)==(200,'ready');break
    except Exception:
     if time.monotonic()>deadline:raise
     time.sleep(.1)
   status,body=get(base+'/'+mode,20);assert status==200,(status,body);row['result']=json.loads(body)
   expected={'result':({'replies':[[200,'ready']]*6} if mode=='fetch' else {'aborted':True,'recovered':True} if mode.startswith('abort-') else {'first':200,'second':'RateLimitError'} if mode=='rate' else {'rejected':True} if mode=='binary' else {'size':30000,'correct':True}),'privateRequestSeen':False,'privateWorkerSeen':False};assert row['result']==expected,row['result'];row['pass']=True
  except Exception as error:row['error']=str(error) or repr(error)
  finally:
   try:row['logs']=docker('logs',name)
   except Exception:pass
   subprocess.run(['docker','rm','-f',name],capture_output=True)
  rows.append(row);print('PASS' if row['pass'] else 'FAIL',runtime,mode,row.get('error',''),flush=True)
  (root/args.output).write_text(json.dumps(rows,indent=2)+'\n')
env['finished_at']=time.strftime('%Y-%m-%dT%H:%M:%SZ',time.gmtime());(root/args.environment_output).write_text(json.dumps(env,indent=2)+'\n')
raise SystemExit(0 if len(rows)==12 and all(r['pass'] for r in rows) else 1)
