#!/usr/bin/env python3
"""A large positive retry delay must not wrap into immediate retries."""

try:
    from scripts.release_images import image as release_image
except ModuleNotFoundError:
    from release_images import image as release_image
from pathlib import Path
from http.server import BaseHTTPRequestHandler,ThreadingHTTPServer
import argparse,hashlib,json,os,socket,subprocess,threading,time
from probe_resources import docker,get,NATIVE
ROOT=Path(__file__).resolve().parents[1]
p=argparse.ArgumentParser();p.add_argument('--go-image',default=release_image('go'));p.add_argument('--output',default='reports/s3-retry-functional.json');p.add_argument('--environment-output',default='reports/s3-retry-environment.json');args=p.parse_args()
fixture=ROOT/'integration/functions/s3-retry';attempts=[]
class Handler(BaseHTTPRequestHandler):
 def log_message(self,*args):pass
 def respond(self):
  attempts.append({'method':self.command,'path':self.path});self.send_response(503);self.send_header('Content-Length','0');self.send_header('x-amz-request-id','synthetic');self.end_headers()
 do_HEAD=respond;do_GET=respond
server=ThreadingHTTPServer(('127.0.0.1',0),Handler);threading.Thread(target=server.serve_forever,daemon=True).start()
images={runtime:docker('image','inspect',ref,'--format','{{.Id}}') for runtime,ref in [('native',NATIVE),('go',args.go_image)]}
env={'scope':'Controlled HTTP 503 collector, long or zero retry backoff and 2-second worker wall budget. Counts provider requests, not throughput; no external S3 service.','images':images,'cpus':2,'memory_bytes':1073741824,'pids_limit':256,'worker_memory_mib':128,'backoff_seconds':{'long':9223372037,'zero':0},'source_sha256':{str(p.relative_to(ROOT)):hashlib.sha256(p.read_bytes()).hexdigest() for p in [*fixture.rglob('*.ts'),Path(__file__)]}}
rows=[]
try:
 for mode in ['long','zero']:
  for runtime,image in images.items():
   name=f'go-edge-s3-retry-{runtime}-{mode}-{os.getpid()}';row={'runtime':runtime,'mode':mode,'image':image,'pass':False}
   with socket.socket() as sock:sock.bind(('127.0.0.1',0));port=sock.getsockname()[1]
   attempts.clear()
   try:
    docker('run','-d','--name',name,'--network','host','--cpus','2','--memory','1g','--pids-limit','256','-v',str(fixture)+':/app/probe:ro','-e','S3_RETRY_TEST_URL=http://127.0.0.1:'+str(server.server_port),image,'start','--ip','127.0.0.1','--port',str(port),'--main-service','/app/probe/main')
    base='http://127.0.0.1:'+str(port);deadline=time.monotonic()+15
    while True:
     try:assert get(base+'/health',1)==(200,'ready');break
     except Exception:
      if time.monotonic()>deadline:raise
      time.sleep(.1)
    row['response']=get(base+'/'+mode,15);row['attempts']=list(attempts);row['logs']=docker('logs',name)
    # A long backoff races the supervisor's public response boundary in the
    # native image: v1.76.2 has emitted either the structured 500 or a bare
    # 503 when the worker is retired before the handler serializes its error.
    # Keep both raw outcomes while requiring Go to retain the structured
    # WorkerRequestCancelled contract.
    assert row['response'][0] in ((500, 503) if runtime == 'native' and mode == 'long' else (500,)), row['response']
    body=json.loads(row['response'][1]) if row['response'][1] else None
    assert row['attempts']==[{'method':'HEAD','path':'/bucket/key'}]*(1 if mode=='long' else 3),row['attempts']
    if mode=='long':
     if runtime == 'native' and row['response'][0] == 503:
      row['compatibility_difference'] = 'native-supervisor-status-503'
     else:
      assert body=={'name':'WorkerRequestCancelled','message':'request has been cancelled by supervisor'},body
    else:assert body['name']=='Error',body
    row['pass']=True
   except Exception as error:row['error']=str(error) or repr(error)
   finally:subprocess.run(['docker','rm','-f',name],capture_output=True)
   rows.append(row);print('PASS' if row['pass'] else 'FAIL',runtime,mode,row.get('error',''),flush=True)
   for name,data in [(args.output,rows),(args.environment_output,env)]:
    dest=ROOT/name;dest.parent.mkdir(parents=True,exist_ok=True);dest.write_text(json.dumps(data,indent=2)+'\n')
finally:server.shutdown();server.server_close()
raise SystemExit(0 if len(rows)==4 and all(r['pass'] for r in rows) else 1)
