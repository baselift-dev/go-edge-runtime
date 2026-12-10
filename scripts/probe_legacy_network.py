#!/usr/bin/env python3
"""Legacy HTTP contracts; raw native I/O crashes are separate hardening evidence."""

try:
    from scripts.release_images import image as release_image
except ModuleNotFoundError:
    from release_images import image as release_image
from pathlib import Path
from urllib.parse import urlsplit
import argparse,base64,hashlib,http.client,json,os,socket,struct,subprocess,time
from probe_resources import docker,get,NATIVE
ROOT=Path(__file__).resolve().parents[1]
p=argparse.ArgumentParser()
p.add_argument('--go-image',default=release_image('go'))
p.add_argument('--output',default='reports/legacy-network-functional.json')
p.add_argument('--environment-output',default='reports/legacy-network-environment.json')
args=p.parse_args();fixture=ROOT/'integration/functions/legacy-network'
images={runtime:docker('image','inspect',ref,'--format','{{.Id}}') for runtime,ref in [('native',NATIVE),('go',args.go_image)]}
env={'started_at':time.strftime('%Y-%m-%dT%H:%M:%SZ',time.gmtime()),'scope':'Paired legacy HTTP and socket facade contracts. Raw reads/writes, stream getters and constructor/prototype bypass prevention are separate Go hardening observations; native raw I/O panics are not reproduced. No performance measurement.','images':images,'cpus':2,'memory_bytes':1073741824,'pids_limit':256,'source_sha256':{str(p.relative_to(ROOT)):hashlib.sha256(p.read_bytes()).hexdigest() for p in [*fixture.rglob('*.ts'),Path(__file__)]}}

def recv_exact(sock,n):
 data=b''
 while len(data)<n:
  part=sock.recv(n-len(data));assert part,'unexpected websocket EOF';data+=part
 return data

def websocket(base):
 u=urlsplit(base)
 with socket.create_connection((u.hostname,u.port),timeout=10) as sock:
  key=base64.b64encode(os.urandom(16)).decode()
  sock.sendall(f'GET /websocket HTTP/1.1\r\nHost: {u.netloc}\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: {key}\r\nSec-WebSocket-Version: 13\r\n\r\n'.encode())
  header=b''
  while not header.endswith(b'\r\n\r\n'):header+=recv_exact(sock,1)
  assert b' 101 ' in header,header
  expected=base64.b64encode(hashlib.sha1((key+'258EAFA5-E914-47DA-95CA-C5AB0DC85B11').encode()).digest());assert expected.lower() in header.lower(),header
  def send(op,data):
   mask=os.urandom(4);n=len(data);size=bytes([0x80|n]) if n<126 else bytes([0x80|126])+struct.pack('!H',n)
   sock.sendall(bytes([0x80|op])+size+mask+bytes(b^mask[i%4] for i,b in enumerate(data)))
  for op,data in [(1,b'legacy websocket'),(2,bytes(range(256))*4)]:
   send(op,data);first,second=recv_exact(sock,2);n=second&127
   if n==126:n=struct.unpack('!H',recv_exact(sock,2))[0]
   elif n==127:n=struct.unpack('!Q',recv_exact(sock,8))[0]
   assert first&15==op and recv_exact(sock,n)==data
  send(8,struct.pack('!H',1000))
  first,second=recv_exact(sock,2);assert first&15==8;payload=recv_exact(sock,second&127);assert payload[:2]==struct.pack('!H',1000),payload
  sock.shutdown(socket.SHUT_WR)
  while sock.recv(4096):pass
 return {'handshake':True,'text':True,'binary':True}

def duplex(base):
 u=urlsplit(base)
 with socket.create_connection((u.hostname,u.port),timeout=10) as sock:
  sock.sendall(f'POST /upload HTTP/1.1\r\nHost: {u.netloc}\r\nTransfer-Encoding: chunked\r\n\r\n3\r\nabc\r\n'.encode())
  sock.settimeout(.15)
  try:
   early=sock.recv(1,socket.MSG_PEEK);raise AssertionError('response before upload completed: '+repr(early))
  except socket.timeout:pass
  sock.settimeout(10);sock.sendall(b'3\r\ndef\r\n0\r\n\r\n')
  response=http.client.HTTPResponse(sock);response.begin();assert response.status==200,response.status
  body=response.read();assert body==b'abcdef',body
 return {'status':200,'body':'abcdef','waitedForUpload':True}

def stream(base):
 u=urlsplit(base);connection=http.client.HTTPConnection(u.hostname,u.port,timeout=10)
 try:
  connection.request('GET','/stream');response=connection.getresponse();assert response.status==200
  first=response.read(8);first_at=time.monotonic();rest=response.read();interval=time.monotonic()-first_at
  assert first+rest==b'chunk-0\nchunk-1\nchunk-2\n',first+rest
  assert interval>.08,interval
  return {'status':200,'incremental':True,'remaining_seconds':interval}
 finally:connection.close()

def check_description(mode,base):
 status,text=get(base+'/'+mode,15);assert status==200,(status,text);body=json.loads(text)
 expected={'listenerAddr':{'hostname':'0.0.0.0','port':9999,'transport':'tcp'},'localAddr':{'hostname':'0.0.0.0','port':9999,'transport':'tcp'},'remoteAddr':{'hostname':'0.0.0.0','port':8888,'transport':'tcp'},'names':['Listener','TcpConn','HttpConn'],'ridType':'number','privateAuthenticationPresent':False,'privateURLPresent':False,'path':'/'+mode}
 if mode=='zero':expected['zero']=0
 if mode=='socket-options':expected['errors']=['BadResource','BadResource']
 if mode=='hardening':expected.update(blocked=[[name,'NotSupported'] for name in ['read','write','closeWrite','readable','writable','prototypeRead']],construct=['TypeError']*3,connectionSymbols=0)
 assert body==expected,body
 return body

rows={'equivalent':[],'hardening':[]}
for mode in ['inspect','zero','socket-options','stream','upload','websocket','hardening']:
 for runtime,image in images.items():
  if mode=='hardening' and runtime=='native':continue
  name=f'go-edge-legacy-network-{runtime}-{mode}-{os.getpid()}'
  row={'runtime':runtime,'mode':mode,'image':image,'pass':False}
  try:
   docker('run','-d','--name',name,'--cpus','2','--memory','1g','--pids-limit','256','-p','127.0.0.1::9000','-v',str(fixture)+':/app/probe:ro',image,'start','--main-service','/app/probe/main')
   info=json.loads(docker('inspect',name))[0];base='http://127.0.0.1:'+info['NetworkSettings']['Ports']['9000/tcp'][0]['HostPort'];deadline=time.monotonic()+15
   while True:
    try:assert get(base+'/health',1)==(200,'ready');break
    except Exception:
     if time.monotonic()>deadline:raise
     time.sleep(.1)
   row['result']=stream(base) if mode=='stream' else duplex(base) if mode=='upload' else websocket(base) if mode=='websocket' else check_description(mode,base)
   row['state']=json.loads(docker('inspect',name))[0]['State'];assert row['state']['Running'],row['state']
   row['pass']=True
  except Exception as error:row['error']=str(error) or repr(error)
  finally:
   try:row['logs']=docker('logs',name)
   except Exception:pass
   subprocess.run(['docker','rm','-f',name],capture_output=True)
  rows['hardening' if mode=='hardening' else 'equivalent'].append(row)
  print('PASS' if row['pass'] else 'FAIL',runtime,mode,row.get('error',''),flush=True)
  for name,data in [(args.output,rows),(args.environment_output,env)]:
   dest=ROOT/name;dest.parent.mkdir(parents=True,exist_ok=True);dest.write_text(json.dumps(data,indent=2)+'\n')
env['finished_at']=time.strftime('%Y-%m-%dT%H:%M:%SZ',time.gmtime());(ROOT/args.environment_output).write_text(json.dumps(env,indent=2)+'\n')
raise SystemExit(0 if len(rows['equivalent'])==12 and len(rows['hardening'])==1 and all(r['pass'] for group in rows.values() for r in group) else 1)
