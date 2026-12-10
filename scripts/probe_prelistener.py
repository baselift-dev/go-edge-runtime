#!/usr/bin/env python3
"""Creation, idle acknowledgement and exit before a user HTTP listener exists."""

try:
    from scripts.release_images import image as release_image
except ModuleNotFoundError:
    from release_images import image as release_image
import argparse,hashlib,json,os,re,subprocess,time,urllib.error,urllib.request
from pathlib import Path
from probe_resources import docker,get,parse_events,NATIVE
ROOT=Path(__file__).resolve().parents[1]
p=argparse.ArgumentParser();p.add_argument('--go-image',default=release_image('go'));p.add_argument('--output',default='reports/prelistener-functional.json');p.add_argument('--environment-output',default='reports/prelistener-environment.json');args=p.parse_args()
fixtures=ROOT/'integration/functions/prelistener'
images={runtime:docker('image','inspect',ref,'--format','{{.Id}}') for runtime,ref in [('native',NATIVE),('go',args.go_image)]}
env={'scope':'Functional creation, cleanup ACK and exit behavior. ACK does not imply immediate exit.', 'images':images,'cpus':2,'memory_bytes':1073741824,'worker_memory_mib':64,'pids_limit':256,'source_sha256':{str(x.relative_to(ROOT)):hashlib.sha256(x.read_bytes()).hexdigest() for x in fixtures.rglob('*') if x.is_file()}}
rows=[]
for mode in ['finished','pending','timer','background','busy']:
 for runtime,image in images.items():
  name=f'go-edge-prelistener-{runtime}-{mode}-{os.getpid()}';row={'mode':mode,'runtime':runtime,'image':image,'pass':False}
  try:
   docker('run','-d','--name',name,'--cpus','2','--memory','1g','--pids-limit','256','-p','127.0.0.1::9000','-v',str(fixtures)+':/app/probe:ro',image,'start','--main-service','/app/probe/main','--event-worker','/app/probe/events')
   info=json.loads(docker('inspect',name))[0];base='http://127.0.0.1:'+info['NetworkSettings']['Ports']['9000/tcp'][0]['HostPort']
   deadline=time.monotonic()+15
   while True:
    try:
     assert get(base+'/health',1)==(200,'ready');break
    except Exception:
     if time.monotonic()>deadline:raise
     time.sleep(.1)
   row['status'],row['body']=get(base+'/'+mode,15)
   count=0 if mode in ('pending','background') else 1
   assert row['status']==200 and json.loads(row['body'])=={'created':True,'count':count},row['body']
   deadline=time.monotonic()+(4 if mode=='busy' else .35 if mode=='background' else 2)
   while True:
    row['logs']=docker('logs',name);row['events']=parse_events(row['logs'])
    terminal=[e for e in row['events'] if e['type']!='Boot']
    if terminal or time.monotonic()>=deadline:break
    time.sleep(.05)
   assert sum(e['type']=='Boot' for e in row['events'])==1,row['events']
   if mode=='background':assert not terminal,terminal
   elif mode=='pending':
    assert len(terminal)==1 and terminal[0]['type']=='UncaughtException',terminal
    assert 'Top-level await promise never resolved' in terminal[0]['exception'],terminal
   else:
    assert len(terminal)==1 and (terminal[0]['type'],terminal[0].get('reason'))==('Shutdown','WallClockTime' if mode=='busy' else 'EarlyDrop'),terminal
    assert terminal[0]['cpu_time_used']>=0,terminal
   row['pass']=True
  except Exception as error:
   row['error']=str(error) or repr(error)
   try:row['logs']=docker('logs',name)
   except Exception:pass
  finally:subprocess.run(['docker','rm','-f',name],capture_output=True)
  rows.append(row)
  for name,data in [(args.output,rows),(args.environment_output,env)]:
   destination=ROOT/name;destination.parent.mkdir(parents=True,exist_ok=True);destination.write_text(json.dumps(data,indent=2)+'\n')
  print('PASS' if row['pass'] else 'FAIL',runtime,mode,row.get('error',''),flush=True)
raise SystemExit(0 if all(r['pass'] for r in rows) else 1)
