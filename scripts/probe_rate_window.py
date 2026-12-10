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
p=argparse.ArgumentParser();p.add_argument('--go-image',default=release_image('go'));p.add_argument('--output',default='reports/rate-window-functional.json');p.add_argument('--environment-output',default='reports/rate-window-environment.json');args=p.parse_args()
fixture=ROOT/'integration/functions/rate-window';attempts=[]
class Handler(BaseHTTPRequestHandler):
 def log_message(self,*args):pass
 def respond(self):
  attempts.append({'method':self.command,'path':self.path});self.send_response(200);self.send_header('Content-Length','2');self.end_headers();self.wfile.write(b'ok')
 do_HEAD=respond;do_GET=respond
probe=socket.socket(socket.AF_INET,socket.SOCK_DGRAM)
try:
 probe.connect(('192.0.2.1',9));server_host=probe.getsockname()[0]
finally:probe.close()
server=ThreadingHTTPServer((server_host,0),Handler);threading.Thread(target=server.serve_forever,daemon=True).start()
images={runtime:docker('image','inspect',ref,'--format','{{.Id}}') for runtime,ref in [('native',NATIVE),('go',args.go_image)]}
env={'scope':'Controlled outbound requests verify long, normal, zero and expired rate windows, plus public retryAfterMs. Functional evidence, not throughput.','images':images,'cpus':2,'memory_bytes':1073741824,'pids_limit':256,'source_sha256':{str(p.relative_to(ROOT)):hashlib.sha256(p.read_bytes()).hexdigest() for p in [*fixture.rglob('*.ts'),Path(__file__)]}}
rows=[]
try:
 for mode in ['long','normal','zero','expiry']:
  for runtime,image in images.items():
   name=f'go-edge-rate-window-{runtime}-{mode}-{os.getpid()}';row={'runtime':runtime,'mode':mode,'image':image,'pass':False}
   with socket.socket() as sock:sock.bind(('127.0.0.1',0));port=sock.getsockname()[1]
   attempts.clear()
   try:
    docker('run','-d','--name',name,'--network','host','--cpus','2','--memory','1g','--pids-limit','256','-v',str(fixture)+':/app/probe:ro','-e','RATE_WINDOW_TEST_URL=http://'+server_host+':'+str(server.server_port),image,'start','--ip','127.0.0.1','--port',str(port),'--main-service','/app/probe/main')
    base='http://127.0.0.1:'+str(port);deadline=time.monotonic()+15
    while True:
     try:assert get(base+'/health',1)==(200,'ready');break
     except Exception:
      if time.monotonic()>deadline:raise
      time.sleep(.1)
    row['response']=get(base+'/'+mode,15);row['attempts']=list(attempts);row['logs']=docker('logs',name)
    assert row['response'][0]==200,row['response'];body=json.loads(row['response'][1]);success={'status':200,'body':'ok'}
    expected_calls=2 if mode in ('zero','expiry') else 1
    assert row['attempts']==[{'method':'GET','path':'/target'}]*expected_calls,row['attempts']
    assert len(body)==(3 if mode=='expiry' else 2) and body[0]==success,body
    if mode=='zero':assert body[1]==success,body
    else:
     error=body[1];assert error['name']=='RateLimitError',error;retry=error['retryAfterMs']
     assert error['message']==f'Rate limit exceeded for function. Retry after {retry}ms.',error
     if mode=='long':assert retry==4294967294,error
     elif mode=='normal':assert 40000<=retry<=60000,error
     else:assert 0<retry<=1000 and body[2]==success,body
    row['pass']=True
   except Exception as error:row['error']=str(error) or repr(error)
   finally:subprocess.run(['docker','rm','-f',name],capture_output=True)
   rows.append(row);print('PASS' if row['pass'] else 'FAIL',runtime,mode,row.get('error',''),flush=True)
   for name,data in [(args.output,rows),(args.environment_output,env)]:
    dest=ROOT/name;dest.parent.mkdir(parents=True,exist_ok=True);dest.write_text(json.dumps(data,indent=2)+'\n')
finally:server.shutdown();server.server_close()
raise SystemExit(0 if len(rows)==8 and all(r['pass'] for r in rows) else 1)
