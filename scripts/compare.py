#!/usr/bin/env python3
"""Black-box comparison; each case has an independent semantic assertion."""
import argparse, base64, concurrent.futures, hashlib, http.client, json, math, os, socket, struct, time
from pathlib import Path
from urllib.parse import urlsplit

from compare_polling import wait_for_aborted_upload_terminal, wait_for_terminal_observation

p = argparse.ArgumentParser()
p.add_argument('--go', default='http://127.0.0.1:19080')
p.add_argument('--native', default='http://127.0.0.1:19081')
p.add_argument('--output', default='reports/functional.json')
a = p.parse_args()
observations=[]

def record_http_observation(base,path,method,result):
    observations.append({'base':base,'path':path,'method':method,'response':result})

def request(base, path, method='GET', body=None, headers=None, timeout=15, record_observation=True):
    url = urlsplit(base)
    conn = http.client.HTTPConnection(url.hostname, url.port, timeout=timeout)
    start = time.perf_counter()
    conn.request(method, path, body=body, headers=headers or {})
    response = conn.getresponse()
    data = response.read()
    result = {'status': response.status, 'body': data.decode('utf-8', errors='replace'),
              'headers': response.getheaders(), 'elapsed_ms': (time.perf_counter()-start)*1000}
    conn.close()
    if record_observation:
        record_http_observation(base,path,method,result)
    return result

def semantic(r):
    return {'status': r['status'], 'body': r['body']}

def check_request(path, expected, method='GET', body=None, headers=None):
    def run(base):
        r = request(base, path, method, body, headers)
        expected(r)
        return semantic(r)
    return run

def eq(actual, expected):
    assert actual == expected, f'{actual!r} != {expected!r}'

def status_body(status, body):
    return lambda r: (eq(r['status'], status), eq(r['body'], body))

cases = []
comparators = {}
def add(name, run, compare=None):
    cases.append((name, run))
    if compare:comparators[name]=compare
add('health', check_request('/_internal/health', lambda r: (eq(r['status'],200),eq(json.loads(r['body']),{'message':'ok'}))))
add('hello', check_request('/hello', status_body(200,'Hello, World!')))
add('commonjs-entry-and-require-esm', check_request('/commonjs', status_body(200,'commonjs-require-esm')))
add('commonjs-node-http', check_request('/commonjs-simple', status_body(200,'commonjs-simple')))
def worker_error_name(row):
    native = json.loads(row['native']['result']['body'])
    go = json.loads(row['go']['result']['body'])
    return row['native']['result']['status'] == row['go']['result']['status'] == 500 and native.get('name') == go.get('name') == 'InvalidWorkerResponse'
add('commonjs-no-type-field', check_request('/commonjs-no-type?force=1', lambda r: eq(r['status'],500)), worker_error_name)
add('commonjs-package-main', check_request('/commonjs-custom-main', status_body(200,'commonjs-custom-main')))
add('commonjs-workspace-packages', check_request('/commonjs-workspace', lambda r: (eq(r['status'],200), eq(json.loads(r['body']), {'cat':'meow','dog':'bark'}))))
add('commonjs-npm-require', check_request('/commonjs-npm', lambda r: (eq(r['status'],200), eq(json.loads(r['body']), {'even':True,'odd':False}))))
add('function-env-cannot-configure-engine', check_request('/env-reserved?force=1', lambda r:(eq(r['status'],200),eq(json.loads(r['body']),{'temp':'/go-edge-environment-canary/nonexistent','nodeTemp':'/go-edge-environment-canary/nonexistent','v8':'--go-edge-invalid-v8-canary','preload':'/go-edge-environment-canary/nonexistent.so'}))))
add('sealed-module-graph', check_request('/module-boundary?force=1', lambda r:(eq(r['status'],200),eq(json.loads(r['body']),{'listed':'listed-canary','variable':'listed-canary','remote':'remote-module','dynamic':{'allowed':False,'name':'TypeError'},'original':'TypeError','temp':'TypeError','blob':'TypeError','data':42,'unknownRemote':'TypeError'}))))
add('private-bridge-builtin-isolation', check_request('/bridge-isolation', lambda r: (eq(r['status'],200),eq(json.loads(r['body']),dict.fromkeys(('stringify','toJSON','encode','headers','request','weakMap','arrayIterator'),False)))))
add('typescript-decorators-metadata-jsx', check_request('/decorators', lambda r: (eq(r['status'],200),eq(json.loads(r['body']),{'metadata':[['design:paramtypes',['String']],['design:returntype','Number'],['design:type','Function']],'tree':{'name':'section','children':['compiled']},'result':4}))))
add('npm-transitive-multiple-versions',check_request('/npm-graph',lambda r:(eq(r['status'],200),eq(json.loads(r['body']),{'duration':7200000,'oldDuration':7200000,'namespace':'edge-graph'}))))
ok=lambda value:{'ok':True,'value':value}
package_assets={'duration':7200000,'scheme':'file:','initialized':{'read':ok('ms'),'node':ok('ms'),'stat':ok(True)},'read':ok('ms'),'node':ok('ms'),'stat':ok({'file':True,'size':732,'mode':0,'mtime':None}),'fetch':ok({'status':200,'name':'ms'})}
add('npm-package-assets',check_request('/npm-assets?force=1',lambda r:(eq(r['status'],200),eq(json.loads(r['body']),package_assets))))
bad_resource={'ok':False,'name':'BadResource','message':'Bad resource ID'}
handle_errors={name:{'ok':False,'name':'NotSupported','message':'not supported' if name in ('write','writeSync') else 'The operation is not supported'} for name in ('stat','statSync','write','writeSync','sync','syncSync','syncData','syncDataSync','truncate','truncateSync','lock','lockSync','unlock','unlockSync','utime','utimeSync')}
package_handles={'closed':bad_resource,'open':ok({'read':10,'start':0,'sync':10,'head':'{\n  "name"','end':732,'errors':handle_errors}),'stream':ok({'name':'ms','closed':bad_resource}),'dispose':ok(bad_resource)}
add('npm-package-readonly-handles',check_request('/npm-assets?handles=1&common=1&force=1',lambda r:(eq(r['status'],200),eq(json.loads(r['body']),package_handles))))
file_fetch={}
for name,body in [('source',None),('static','static asset\n'),('tmp','temporary-data'),('missing',None),('package','ms')]:
    for method in ('GET','HEAD','POST'):
        file_fetch[name+method]=({'name':'TypeError','message':'Fetching files only supports the GET method: received '+method} if method!='GET' else {'name':'TypeError','message':'NetworkError when attempting to fetch resource'} if body is None else {'status':200,'statusText':'OK','url':True,'headers':[],'type':'basic','body':body})
file_fetch['metadata']={'url':True,'cloneURL':True,'immutable':'TypeError','text':'static asset\n','clone':'static asset\n','before':'before','after':'after','empty':True}
add('file-fetch-virtual-filesystem',check_request('/filesystem?fetchprobe=1&force=1',lambda r:(eq(r['status'],200),eq(json.loads(r['body']),file_fetch))))
add('missing-function', check_request('/', lambda r: eq(r['status'],400)))
for method in ('GET','POST','PUT','PATCH','DELETE','OPTIONS'):
    body = '' if method == 'GET' else 'héllo request'
    path='/conformance/echo?x=1&x=2'
    def expected(r,method=method,body=body,path=path):
        eq(r['status'],200)
        eq(json.loads(r['body']),{'method':method,'path':'/conformance/echo','query':'?x=1&x=2','body':body,'testHeader':'preserved'})
    add('http-'+method, check_request(path, expected, method, body.encode(), {'x-test':'preserved'}))
add('head',check_request('/hello',status_body(200,''),'HEAD'))
add('binary-upload',check_request('/conformance/binary',status_body(200,'\x00\x01\x02binary\x00'),'POST',b'\x00\x01\x02binary\x00'))
for status in (204,205,304):
    add('null-'+str(status),check_request('/conformance/null?status='+str(status),status_body(status,'')))
add('redirect-no-body',check_request('/conformance/redirect',lambda r:(eq(r['status'],302),eq(r['body'],''),eq({k.lower():v for k,v in r['headers']}.get('location'),'/hello'))))
add('env-isolation',check_request('/conformance/env',lambda r:(eq(r['status'],200),eq(json.loads(r['body']),{'allowed':'visible','secret':None,'engine':None}))))
digest=hashlib.sha256(b'supabase').hexdigest()
add('web-node-crypto',check_request('/conformance/crypto',lambda r:(eq(r['status'],200),eq(json.loads(r['body']),{'web':digest,'node':digest}))))
add('wasm',check_request('/conformance/wasm',lambda r:(eq(r['status'],200),eq(json.loads(r['body']),{'sum':42}))))
add('subprocess-denied',check_request('/conformance/command',status_body(200,'Spawning subprocesses is not allowed on Supabase Edge Runtime.')))
add('tmp-file',check_request('/conformance/tmp',status_body(200,'temporary')))
add('inline-import-map',check_request('/inline-import-map',status_body(200,'inline-map')))
add('inline-module',check_request('/inline',status_body(200,'inline-ok')))
add('handler-exception',check_request('/conformance/error',lambda r:eq(r['status'],500)))
add('recovery-after-exception',check_request('/conformance/crypto',lambda r:eq(r['status'],200)))

def cookies(base):
    r=request(base,'/conformance/headers')
    eq(r['status'],200)
    values=[v for k,v in r['headers'] if k.lower()=='set-cookie']
    eq(values,['a=1; Path=/','b=2; HttpOnly'])
    eq({k.lower():v for k,v in r['headers']}.get('x-custom'),'value')
    return {'status':r['status'],'cookies':values}
add('multiple-cookies',cookies)

boundary='edge-parity-2026'
body=(f'--{boundary}\r\nContent-Disposition: form-data; name="field"\r\n\r\nvalue\r\n'
      f'--{boundary}\r\nContent-Disposition: form-data; name="file"; filename="hello.txt"\r\nContent-Type: text/plain\r\n\r\nhello file\r\n--{boundary}--\r\n').encode()
add('multipart-upload',check_request('/conformance/multipart',lambda r:(eq(r['status'],200),eq(json.loads(r['body']),{'field':'value','name':'hello.txt','type':'text/plain','content':'hello file'})),'POST',body,{'content-type':'multipart/form-data; boundary='+boundary}))

def stream(base):
    u=urlsplit(base);c=http.client.HTTPConnection(u.hostname,u.port,timeout=10)
    start=time.perf_counter();c.request('GET','/conformance/stream');r=c.getresponse()
    first=r.read(8);first_ms=(time.perf_counter()-start)*1000;rest=r.read();total_ms=(time.perf_counter()-start)*1000;c.close()
    eq(r.status,200);eq(first+rest,b'chunk-0\nchunk-1\nchunk-2\nchunk-3\n')
    assert total_ms-first_ms>60,f'response was buffered: first={first_ms} total={total_ms}'
    return {'status':200,'body':(first+rest).decode(),'incremental':True}
add('response-streaming',stream)

def streamed_upload(base):
    u=urlsplit(base);s=socket.create_connection((u.hostname,u.port),timeout=5)
    try:
        s.sendall(f'POST /conformance/upload-stream?force=1 HTTP/1.1\r\nHost: {u.netloc}\r\nTransfer-Encoding: chunked\r\n\r\n3\r\nabc\r\n'.encode())
        s.settimeout(.15)
        try:
            early=s.recv(1,socket.MSG_PEEK)
            raise AssertionError('response exposed before upload completed: '+repr(early))
        except socket.timeout:pass
        s.settimeout(5)
        s.sendall(b'3\r\ndef\r\n0\r\n\r\n')
        response=http.client.HTTPResponse(s);response.begin();eq(response.status,200);eq(response.read(),b'abcdef')
        return {'waitedForUpload':True,'body':'abcdef'}
    finally:s.close()
add('streamed-upload-completion',streamed_upload)

def reuse(base):
    request(base,'/_internal/cleanup')
    one=json.loads(request(base,'/conformance/state')['body']);two=json.loads(request(base,'/conformance/state')['body'])
    eq(one['counter'],1);eq(two['counter'],2);eq(two['loaded'],True)
    three=json.loads(request(base,'/conformance/state?force=1')['body']);eq(three['counter'],1)
    return {'reuse':[one['counter'],two['counter']],'force':three['counter'],'load':two['loaded']}
add('worker-reuse-force-load',reuse)

def background(base):
    request(base,'/_internal/cleanup')
    r=request(base,'/conformance/background?start=1');eq(r['body'],'pending')
    time.sleep(.3);r=request(base,'/conformance/background');eq(r['body'],'done')
    return semantic(r)
add('wait-until',background)

def recv_exact(s,n):
    out=b''
    while len(out)<n:
        b=s.recv(n-len(out))
        if not b: raise RuntimeError('unexpected websocket EOF')
        out+=b
    return out

def websocket(base, check_headers=False):
    u=urlsplit(base);s=socket.create_connection((u.hostname,u.port),timeout=10)
    key=base64.b64encode(os.urandom(16)).decode()
    path='/conformance/ws-headers' if check_headers else '/conformance/ws'
    extra='Cookie: token=test-cookie\r\nAuthorization: Bearer test-bearer\r\nX-Test: retained\r\n' if check_headers else ''
    s.sendall((f'GET {path} HTTP/1.1\r\nHost: {u.netloc}\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: {key}\r\nSec-WebSocket-Version: 13\r\n{extra}\r\n').encode())
    header=b''
    while not header.endswith(b'\r\n\r\n'): header+=recv_exact(s,1)
    assert b' 101 ' in header,header
    expected=base64.b64encode(hashlib.sha1((key+'258EAFA5-E914-47DA-95CA-C5AB0DC85B11').encode()).digest())
    assert expected.lower() in header.lower(),header
    def send(op,data):
        mask=os.urandom(4);n=len(data)
        size=bytes([0x80|n]) if n<126 else bytes([0x80|126])+struct.pack('!H',n)
        s.sendall(bytes([0x80|op])+size+mask+bytes(b^mask[i%4] for i,b in enumerate(data)))
    def receive():
        first,second=recv_exact(s,2);size=second&127
        if size==126:size=struct.unpack('!H',recv_exact(s,2))[0]
        elif size==127:size=struct.unpack('!Q',recv_exact(s,8))[0]
        return first&15,recv_exact(s,size)
    if check_headers:
        op,data=receive();eq(op,1);value=json.loads(data);eq(value,{'cookie':'token=test-cookie','auth':'Bearer test-bearer','custom':'retained'});send(8,struct.pack('!H',1000));s.close();return value
    for op,data in [(1,b'hello websocket'),(2,bytes(range(256))*4)]:
        send(op,data);actual,payload=receive();eq(actual,op);eq(payload,data)
    send(8,struct.pack('!H',1000));s.close()
    return {'text':True,'binary':True,'handshake':True}
add('websocket-text-binary',websocket)

def wall(base):
    request(base,'/_internal/cleanup')
    start=time.perf_counter();r=request(base,'/conformance/sleep?force=1&wall=500&ms=5000')
    assert r['status']>=500,r
    assert time.perf_counter()-start<4,'wall-clock termination did not cancel request'
    eq(request(base,'/hello')['status'],200)
    return {'terminated':True,'healthy':True}
add('wall-clock-limit-recovery',wall)

def cpu(base):
    start=time.perf_counter();r=request(base,'/conformance/spin?force=1&cpu=300')
    assert r['status']>=500,r
    assert time.perf_counter()-start<4,'CPU termination did not cancel request'
    eq(request(base,'/hello')['status'],200)
    return {'terminated':True,'healthy':True}
add('cpu-limit-recovery',cpu)

add('declarative-fetch',check_request('/declarative',status_body(200,'declarative:GET')))
add('node-http',check_request('/node-http?q=1',lambda r:(eq(r['status'],200),eq(json.loads(r['body']),{'method':'POST','url':'/node-http?q=1','body':'node body'})),'POST',b'node body'))
add('json-static-dynamic-import',check_request('/module-imports',lambda r:(eq(r['status'],200),eq(json.loads(r['body']),{'data':{'hello':'world'},'result':42,'dynamic':'loaded'}))))
add('deno-json-import-map',check_request('/import-map',status_body(200,'mapped')))
add('legacy-serve-http',check_request('/legacy',status_body(200,'legacy:/legacy')))
add('env-set-delete-contract',check_request('/env-mutation',lambda r:(eq(r['status'],200),eq(json.loads(r['body']),{'setError':'NotSupported','allowed':'visible','newValue':None}))))
add('npm-commonjs-import',check_request('/npm',lambda r:(eq(r['status'],200),eq(json.loads(r['body']),{'duration':7200000}))))
add('jsr-import',check_request('/jsr',status_body(200,'hello/world')))

def rate_limit(base):
    request(base,'/_internal/cleanup')
    one=request(base,'/rate-limit?force=1&key=global-probe&n=2');eq(one['status'],200);eq(json.loads(one['body']),['ok','ok'])
    two=request(base,'/rate-limit?force=1&key=global-probe&n=1');eq(two['status'],200);eq(json.loads(two['body']),[{'name':'RateLimitError','retry':True}])
    header={'traceparent':'00-12345678901234567890123456789012-1234567890123456-01'}
    three=request(base,'/rate-limit?n=3',headers=header);eq(three['status'],200);eq(json.loads(three['body']),['ok','ok',{'name':'RateLimitError','retry':True}])
    header={'traceparent':'00-22345678901234567890123456789012-1234567890123456-01'}
    four=request(base,'/rate-limit?n=1',headers=header);eq(json.loads(four['body']),['ok'])
    time.sleep(2.1)
    five=request(base,'/rate-limit?n=1');eq(json.loads(five['body']),['ok'])
    return {'sharedGlobalBudget':True,'traceBudgets':True,'expiry':True}
add('shared-outbound-trace-rate-limit',rate_limit)

for mode in ('ollama','openaicompatible'):
    for streaming in (False,True):
        def ai_run(base,mode=mode,streaming=streaming):
            r=request(base,'/ai?mode='+mode+('&stream=1' if streaming else ''))
            eq(r['status'],200);data=json.loads(r['body']);last=data[-1] if streaming else data
            if mode=='ollama':eq(last,{'model':'test-model','response':'hello world','done':True})
            else:eq(last,{'model':'test-model','choices':[{'message':{'content':'hello world'},'finish_reason':'stop'}]})
            if streaming:eq(len(data),2)
            return data
        add('ai-'+mode+('-stream' if streaming else '-json'),ai_run)

add('forwarded-header-preservation',check_request('/conformance/forwarded',lambda r:(eq(r['status'],200),eq(json.loads(r['body']),{'forwarded':'for=192.0.2.1','xff':'192.0.2.1','xfh':'app.example','xfp':'https'})),headers={'forwarded':'for=192.0.2.1','x-forwarded-for':'192.0.2.1','x-forwarded-host':'app.example','x-forwarded-proto':'https'}))
add('websocket-application-headers',lambda base:websocket(base,True))
for project,ua,expected in [(None,None,'Deno/2.1.4 (variant; SupabaseEdgeRuntime/1.76.2)'),('project-123',None,'Deno/2.1.4 (variant; SupabaseEdgeRuntime/1.76.2; ref=project-123)'),('project-123','custom','custom (variant; SupabaseEdgeRuntime/1.76.2; ref=project-123)'),('invalid%20space','custom','custom')]:
    path='/outbound?force=1'+('&project='+project if project else '')+('&ua='+ua if ua else '')
    add('outbound-user-agent-'+str(project)+'-'+str(ua),check_request(path,lambda r,expected=expected:(eq(r['status'],200),eq(json.loads(r['body']),{'ok':True,'userAgent':expected}))))

def json_body(expected):
    return lambda r:(eq(r['status'],200),eq(json.loads(r['body']),expected))
identity={'args':[],'version':{'deno':'supabase-edge-runtime-1.76.2 (compatible with Deno v2.1.4)','v8':'11.6.189.12','typescript':'5.1.6'},'mainModuleMatches':True,'supabase':'1.76.2','deno':'2.1.4','pid':None,'execPath':'/bin/edge-runtime','worker':'undefined','hardwareConcurrency':1,'language':'en','languages':['en'],'userAgent':'Deno/2.1.4 (variant; SupabaseEdgeRuntime/1.76.2)'}
add('runtime-identity',check_request('/runtime-contract/identity?force=1',json_body(identity)))
os_values={'uid':1000,'gid':1000,'hostname':'localhost','loadavg':[0,0,0],'release':'0.0.0-00000000-generic','console':{'columns':80,'rows':24},'memory':{k:0 for k in ('total','free','available','buffers','cached','swapTotal','swapFree')},'network':[{'family':'IPv4','name':'lo','address':'127.0.0.1','netmask':'255.0.0.0','scopeid':None,'cidr':'127.0.0.1/8','mac':'00:00:00:00:00:00'},{'family':'IPv4','name':'eth0','address':'10.0.0.10','netmask':'255.255.255.0','scopeid':None,'cidr':'10.0.0.10/24','mac':'00:00:00:00:00:01'}],'rss':0}
add('runtime-os-isolation',check_request('/runtime-contract/os',json_body(os_values)))
def denied(name,init=False):
    return {'name':'PermissionDenied','message':f'Deno.{name} is blocklisted'+(' on the current context' if init else '')}
add('filesystem-initialization-sync',check_request('/runtime-contract/init',json_body({'writeTextFileSync':'ok','readTextFileSync':'init','openSync':denied('openSync')})))
sync_expected={name:denied(name,name in ('readTextFileSync','statSync')) for name in ('readTextFileSync','statSync','openSync','rename','chmod')}
sync_expected.update({name:'ok' for name in ('exit','kill','addSignalListener')})
add('filesystem-runtime-blocklist',check_request('/runtime-contract/sync',json_body(sync_expected)))
add('filesystem-sync-read-context',check_request('/runtime-contract/sync?readsync=1&force=1',json_body({**sync_expected,'readTextFileSync':'init'})))
add('process-mock-throw-context',check_request('/runtime-contract/sync?mockthrow=1&force=1',json_body({**sync_expected,**{name:{'name':'TypeError','message':'called MOCK_FN'} for name in ('exit','kill','addSignalListener')}})))
add('shared-memory-prohibited',check_request('/runtime-contract/shared',json_body({'sameBuffer':True,'error':{'name':'TypeError','message':'Creating a shared memory is not supported'},'ordinary':65536})))
add('beforeunload-wall-reason',check_request('/runtime-contract/beforeunload?wall=1000&force=1',json_body({'reason':'wall_clock','cancelable':True})))

def trace_context(base):
    from concurrent.futures import ThreadPoolExecutor
    request(base,'/_internal/cleanup')
    eq(request(base,'/runtime-contract/trace')['status'],200)
    traces=[format(i,'032x') for i in range(1,9)]
    def one(trace):
        r=request(base,'/runtime-contract/trace',headers={'traceparent':f'00-{trace}-1234567890123456-01'})
        eq(r['status'],200);eq(json.loads(r['body']),{'trace':trace})
    with ThreadPoolExecutor(max_workers=8) as pool:list(pool.map(one,traces))
    eq(json.loads(request(base,'/runtime-contract/trace')['body']),{'trace':None})
    return {'isolatedConcurrentTraces':8,'noTraceLeak':True}
add('request-trace-async-context',trace_context)

def static_files(base):
    r=request(base,'/filesystem/static?force=1');eq(r['status'],200);v=json.loads(r['body'])
    eq(v['cwd'],'');eq(v['relative'],'static asset\n');eq(v['url'],'static asset\n')
    for key,name in [('source','NotFound'),('stat','NotSupported'),('open','NotFound')]:eq(v[key]['name'],name)
    # Generated module URLs and nested OS error formatting vary by backend;
    # retain the complete responses separately while comparing API behavior.
    return {'cwd':v['cwd'],'relative':v['relative'],'url':v['url'],'errors':{key:v[key]['name'] for key in ('source','stat','open')}}
add('static-assets-and-source-isolation',static_files)
add('virtual-temp-paths',check_request('/filesystem/paths',json_body({'virtual':True,'realVirtual':False,'names':['file.txt']})))
def tmp_quota(base):
    r=request(base,'/filesystem/quota?force=1&quota=16');eq(r['status'],200);v=json.loads(r['body']);eq(len(v),4)
    eq(v[0:2],['ok','ok']);eq(v[2]['name'],'Error');assert 'filesystem quota exceeded' in v[2]['message'];eq(v[3],'ok')
    return {'writes':2,'quotaRejected':True,'reclaimedAfterRemove':True}
add('temporary-filesystem-quota',tmp_quota)
add('node-and-deno-shared-tmp',check_request('/filesystem/node-tmp?force=1',status_body(200,'node-tmp')))
add('temporary-stream-within-quota',check_request('/filesystem/stream-quota?force=1&quota=128',json_body({'limited':False,'size':16})))
add('temporary-file-handle-quota',check_request('/filesystem/handle-quota?force=1&quota=16',json_body({'limited':True,'size':16})))

permission_expected={name:{'state':'granted','same':True,'instance':True} for name in ('read','write','net','env','sys','run','ffi','hrtime')}
permission_expected.update({'events':2,'invalid':{'name':'TypeError','message':'The provided value "invalid" is not a valid permission name.'},'construct':{'name':'TypeError','message':'Illegal constructor.'},'permissions':{'name':'TypeError','message':'Illegal constructor.'},'path':'/tmp/a b','envValue':'visible'})
add('permissions-public-facade',check_request('/runtime-contract/permissions?force=1',json_body(permission_expected)))
add('permissions-underlying-env-denial',check_request('/runtime-contract/permissions?force=1&denyenv=1',json_body({**permission_expected,'envValue':'NotCapable'})))
node_blocklist={kind+'-'+op:denied(api,op!='write') for kind in ('default','named','cjs') for op,api in [('write','openSync'),('read','readFileSync'),('stat','statSync')]}
node_blocklist.update({op:denied(api) for op,api in [('rename','rename'),('link','link'),('symlink','symlink'),('chmod','chmod'),('chown','chown'),('utimes','utime'),('truncate','truncate')]})
node_path='/filesystem/node?nodeprobe=1&force=1&scenario='
add('node-fs-all-import-blocklists',check_request(node_path+'blocklist',json_body(node_blocklist)))
def node_fs_routes(base):
    r=request(base,node_path+'routes');eq(r['status'],200);v=json.loads(r['body'])
    for kind in ('default','named','cjs'):
        eq(v[kind],'node-'+kind);eq(v[kind+'-shared'],'node-'+kind)
        eq(v[kind+'-source']['name'],'NotFound');eq(v[kind+'-source']['code'],'ENOENT')
        v[kind+'-source']={k:v[kind+'-source'][k] for k in ('name','code')}
    eq(v['static'],'static asset\n')
    return v
add('node-fs-all-import-routes-and-static',node_fs_routes)
quota_error={'name':'Error','message':'filesystem quota exceeded'}
add('node-fs-numeric-open-handle-quota',check_request(node_path+'handles&quota=16',json_body({'first':5,'read':[5,'hello'],'limit':quota_error,'size':5,'recovered':16})))
add('node-fs-stream-quota-and-recovery',check_request(node_path+'stream&quota=16',json_body({'roundtrip':'12345678','limit':quota_error,'recovered':8})))
add('node-fs-copy-within-quota',check_request(node_path+'copy&quota=128',json_body({'cp':'ok','copyFile':'ok','after-copy':'ok','content':'12345678','lutimes':'ok','time':0,'lchown':{'name':'NotSupported','message':'not supported'}})))

for kind in ('float32','float64','int64','string-cast'):
    expected={'sameSession':True,'inputs':['x'] if kind=='string-cast' else ['x','y'],'outputs':['output'],'type':'float32' if kind=='string-cast' else kind,'dims':[3],'size':3,'data':['5','7','9'] if kind=='int64' else [1.25,2.5,-3] if kind=='string-cast' else [5,7,9],'inputDataType':'string' if kind=='string-cast' else kind,'inputSize':3}
    add('onnx-'+kind,check_request('/onnx?force=1&type='+kind,json_body(expected)))
    if kind=='float32':add('onnx-model-url',check_request('/onnx?force=1&type=float32&remote=1',json_body(expected)))
add('onnx-invalid-shape',check_request('/onnx?force=1&shape=1',json_body({'name':'Error','message':"invalid tensor length! got '3' expect '4'"})))
add('onnx-invalid-model-and-type',check_request('/onnx?force=1&invalid=1',json_body({'unsupported':{'name':'Error','message':'Unsupported type: missing'},'model':{'name':'Error','message':'Failed to load model because protobuf parsing failed.'}})))

def compare_vectors(row):
    n,g=row['native']['result'],row['go']['result']
    delta=max(abs(a-b) for a,b in zip(n,g))
    cosine=sum(a*b for a,b in zip(n,g))/(sum(a*a for a in n)*sum(a*a for a in g))**.5
    row['numeric_comparison']={'max_abs_error':delta,'cosine':cosine,'absolute_tolerance':1e-6}
    for label in ('native','go'):
        vector=row[label]['result']
        row[label]['result']={'dimensions':len(vector),'l2_norm':sum(v*v for v in vector)**.5,'first':vector[:5],'sha256':hashlib.sha256(json.dumps(vector,separators=(',',':')).encode()).hexdigest()}
    return len(n)==len(g) and delta<=1e-6
for name,prompt,pool,normalize in [
    ('hello','Hello world!',True,True),('unicode','Café naïve 中文测试！ Καλημέρα κόσμε 🌍',True,True),
    ('special','A [MASK] word [CLS] and [SEP].',True,True),('empty','',True,True),
    ('controls','hello\u0000world\u0085next\tline\u200btext',True,True),('unpooled','hello',False,False),
    ('unpooled-normalized','hello',False,True),('long','hello world '*300,True,True),('unnormalized','hello world',True,False)]:
    def gte(base,prompt=prompt,pool=pool,normalize=normalize):
        body=json.dumps({'prompt':prompt,'mean_pool':pool,'normalize':normalize}).encode()
        r=request(base,'/gte',method='POST',body=body,headers={'content-type':'application/json'},timeout=60)
        eq(r['status'],200);v=json.loads(r['body']);eq(len(v),384 if pool else 128*384)
        assert all(isinstance(n,(int,float)) and math.isfinite(n) for n in v)
        norm=sum(n*n for n in v)**.5
        assert norm>0
        if normalize:assert abs(norm-1)<1e-5
        return v
    add('gte-small-'+name,gte,compare_vectors)

def inference_cpu(base):
    request(base,'/_internal/cleanup')
    # First load and execute outside the timed budget probe. Downloads/session
    # initialization have their own semantics and are not inference CPU time.
    body=b'{"prompt":"Hello world!"}'
    headers={'content-type':'application/json'}
    eq(request(base,'/gte',method='POST',body=body,headers=headers,timeout=60)['status'],200)
    request(base,'/_internal/cleanup');time.sleep(.2)
    start=time.perf_counter()
    r=request(base,'/gte?force=1&spin=1&cpu=300',method='POST',body=body,headers=headers,timeout=10)
    eq(r['status'],500)
    eq(json.loads(r['body'])['name'],'WorkerRequestCancelled')
    assert time.perf_counter()-start<5,'inference CPU did not terminate the worker'
    # The session is shared by the host, so another worker must still be usable.
    eq(request(base,'/gte?force=1',method='POST',body=body,headers=headers,timeout=10)['status'],200)
    eq(request(base,'/hello')['status'],200)
    return {'terminated':True,'healthy':True,'replacementInference':True}
add('gte-inference-cpu-limit-recovery',inference_cpu)

add('onnx-byte-session-id',check_request('/onnx?force=1&ids=1',json_body({'id':'aafc14ca5cb93512','again':'aafc14ca5cb93512'})))
add('onnx-url-session-id',check_request('/onnx?force=1&ids=1&remote=1',json_body({'id':'768511216365987692','again':'768511216365987692'})))

def retry_metric(base,record_observation=True):
    response=request(base,'/_internal/worker-retries',record_observation=record_observation);eq(response['status'],200)
    value=json.loads(response['body'])
    eq(set(value),{'attempted','recovered','failed'})
    assert all(type(value[key]) is int and value[key]>=0 for key in value),value
    assert value['recovered']+value['failed']<=value['attempted'],value
    return value

def retry_delta(before,after):
    return {key:after[key]-before[key] for key in ('attempted','recovered','failed')}

REPLAY_STATE_KEYS={
    'reservedBytes','activeReplayBodies','peakReservedBytes','recordedBytesTotal',
    'prefixLimitRejects','aggregateLimitRejects','perRequestLimitBytes','aggregateLimitBytes',
}
def replay_state(base,record_observation=True):
    response=request(base,'/_internal/replay-state',record_observation=record_observation);eq(response['status'],200)
    value=json.loads(response['body']);eq(set(value),REPLAY_STATE_KEYS)
    assert all(type(value[key]) is int and value[key]>=0 for key in value),value
    eq(value['perRequestLimitBytes'],8*1024*1024);eq(value['aggregateLimitBytes'],16*1024*1024)
    assert value['reservedBytes']<=value['aggregateLimitBytes'],value
    return value

def replay_clean(value):
    eq(value['reservedBytes'],0);eq(value['activeReplayBodies'],0)

def replay_counter_delta(before,after):
    return {key:after[key]-before[key] for key in (
        'recordedBytesTotal','prefixLimitRejects','aggregateLimitRejects',
    )}

def retired_retry_get(base):
    before=retry_metric(base);response=request(base,'/onnx?retire=once',timeout=30);after=retry_metric(base)
    eq(response['status'],200);value=json.loads(response['body'])
    eq(value['data'],[5,7,9]);eq(value['sameSession'],True)
    delta=retry_delta(before,after);eq(delta,{'attempted':1,'recovered':1,'failed':0})
    return {'status':response['status'],'data':value['data'],'sameSession':value['sameSession'],'retryDelta':delta}
add('worker-retired-retry-get',retired_retry_get)

def retired_retry_post(base):
    before=retry_metric(base);state_before=replay_state(base);replay_clean(state_before)
    response=request(base,'/conformance/echo?retire=once','POST',b'replay-body',{'content-type':'application/octet-stream','x-test':'retry'},30)
    after=retry_metric(base);state_after=replay_state(base);replay_clean(state_after);eq(response['status'],200);value=json.loads(response['body'])
    eq(value['method'],'POST');eq(value['body'],'replay-body');eq(value['testHeader'],'retry')
    delta=retry_delta(before,after);eq(delta,{'attempted':1,'recovered':1,'failed':0})
    return {'status':response['status'],'body':value['body'],'retryDelta':delta}
add('worker-retired-retry-post',retired_retry_post)

def retired_retry_chunked_post(base):
    before=retry_metric(base);state_before=replay_state(base);replay_clean(state_before);target=urlsplit(base);sock=socket.create_connection((target.hostname,target.port),timeout=10)
    try:
        sock.sendall((
            f'POST /conformance/echo?retire=once HTTP/1.1\r\nHost: {target.netloc}\r\n'
            'Transfer-Encoding: chunked\r\nContent-Type: application/octet-stream\r\n'
            'X-Test: retry-chunked\r\nConnection: close\r\n\r\n3\r\nabc\r\n'
        ).encode())
        time.sleep(.1)
        sock.sendall(b'3\r\ndef\r\n0\r\n\r\n');sock.settimeout(30)
        response=http.client.HTTPResponse(sock);response.begin();body=response.read().decode()
    finally:sock.close()
    after=retry_metric(base);state_after=replay_state(base);replay_clean(state_after);eq(response.status,200);value=json.loads(body)
    eq(value['method'],'POST');eq(value['body'],'abcdef');eq(value['testHeader'],'retry-chunked')
    delta=retry_delta(before,after);eq(delta,{'attempted':1,'recovered':1,'failed':0})
    return {'status':response.status,'body':value['body'],'retryDelta':delta}
add('worker-retired-retry-chunked-post',retired_retry_chunked_post)

def retired_retry_large_post(base):
    body=(bytes(range(251))*((2*1024*1024)//251+1))[:2*1024*1024]
    before=retry_metric(base);state_before=replay_state(base);replay_clean(state_before)
    response=request(base,'/conformance/body-digest?retire=once&preconsume=262144','POST',body,{'content-type':'application/octet-stream'},60)
    after=retry_metric(base);state_after=replay_state(base);replay_clean(state_after);value=json.loads(response['body'])
    counters=replay_counter_delta(state_before,state_after)
    assert counters['recordedBytesTotal']>=262144,counters
    eq(counters['prefixLimitRejects'],0);eq(counters['aggregateLimitRejects'],0)
    eq(response['status'],200)
    eq(value,{'size':len(body),'sha256':hashlib.sha256(body).hexdigest()})
    delta=retry_delta(before,after);eq(delta,{'attempted':1,'recovered':1,'failed':0})
    return {'status':response['status'],**value,'retryDelta':delta,'nonzeroPrefixReplayed':True,'replayStateClean':True}
add('worker-retired-retry-large-post',retired_retry_large_post)

def retired_retry_prefix_limit(base):
    limit=8*1024*1024;body=(bytes(range(251))*((limit+1)//251+1))[:limit+1]
    before=retry_metric(base);state_before=replay_state(base);replay_clean(state_before)
    response=request(base,f'/conformance/body-digest?retire=once&preconsume={limit+1}','POST',body,{'content-type':'application/octet-stream'},90)
    after=retry_metric(base);state_after=replay_state(base);replay_clean(state_after)
    eq(response['status'],500);value=json.loads(response['body']);eq(value['name'],'WorkerAlreadyRetired')
    delta=retry_delta(before,after);eq(delta,{'attempted':1,'recovered':0,'failed':1})
    counters=replay_counter_delta(state_before,state_after)
    eq(counters['prefixLimitRejects'],1);eq(counters['aggregateLimitRejects'],0)
    return {'controlledFailure':True,'name':value['name'],'retryDelta':delta,'replayStateClean':True}
add('worker-retired-retry-prefix-limit',retired_retry_prefix_limit)

def retired_retry_aborted_upload(base):
    before=retry_metric(base);state_before=replay_state(base);replay_clean(state_before)
    target=urlsplit(base);sock=socket.create_connection((target.hostname,target.port),timeout=10)
    closed=False
    try:
        total=4*1024*1024;initial=bytes(range(251))*(512*1024//251+1)
        sock.sendall((
            f'POST /conformance/body-digest?retire=once&preconsume=262144 HTTP/1.1\r\nHost: {target.netloc}\r\n'
            f'Content-Length: {total}\r\nContent-Type: application/octet-stream\r\nConnection: close\r\n\r\n'
        ).encode()+initial[:512*1024])
        deadline=time.time()+15
        current=before
        while time.time()<deadline:
            current=retry_metric(base,record_observation=False)
            if current['attempted']>=before['attempted']+1:break
            time.sleep(.05)
        eq(current['attempted'],before['attempted']+1)
        sock.setsockopt(socket.SOL_SOCKET,socket.SO_LINGER,struct.pack('ii',1,0))
        sock.close();closed=True
        current,state_after=wait_for_aborted_upload_terminal(
            before,
            lambda record:retry_metric(base,record_observation=record),
            lambda record:replay_state(base,record_observation=record),
            deadline=deadline,
        )
        delta=retry_delta(before,current);eq(delta,{'attempted':1,'recovered':0,'failed':1});replay_clean(state_after)
    finally:
        if not closed:sock.close()
    eq(request(base,'/hello')['status'],200)
    return {'clientResetObserved':True,'retryDelta':delta,'replayStateClean':True,'healthy':True}
add('worker-retired-retry-aborted-upload',retired_retry_aborted_upload)

def retired_retry_aggregate_limit(base):
    limit=8*1024*1024;body=(bytes(range(251))*(limit//251+1))[:limit]
    expected={'size':limit,'sha256':hashlib.sha256(body).hexdigest()}
    before=retry_metric(base);state_before=replay_state(base);replay_clean(state_before)
    path=f'/conformance/body-digest?retire=fixture-once&preconsume={limit}&retirehold=2000'
    with concurrent.futures.ThreadPoolExecutor(max_workers=3) as executor:
        pending=[executor.submit(request,base,path,'POST',body,{'content-type':'application/octet-stream'},120) for _ in range(3)]
        responses=[future.result() for future in pending]
    after=retry_metric(base);state_after=replay_state(base);replay_clean(state_after)
    statuses=sorted(response['status'] for response in responses);eq(statuses,[200,200,500])
    for response in responses:
        value=json.loads(response['body'])
        if response['status']==200:eq(value,expected)
        else:eq(value['name'],'WorkerAlreadyRetired')
    delta=retry_delta(before,after);eq(delta,{'attempted':3,'recovered':2,'failed':1})
    counters=replay_counter_delta(state_before,state_after)
    assert counters['aggregateLimitRejects']>=1,counters
    eq(counters['prefixLimitRejects'],0)
    assert state_after['peakReservedBytes']>=16*1024*1024,state_after
    return {'statuses':statuses,'retryDelta':delta,'aggregateLimitEnforced':True,'replayStateClean':True}
add('worker-retired-retry-aggregate-limit',retired_retry_aggregate_limit)

def retired_websocket_fail_closed(base):
    before=retry_metric(base);target=urlsplit(base);sock=socket.create_connection((target.hostname,target.port),timeout=10)
    try:
        key=base64.b64encode(os.urandom(16)).decode()
        sock.sendall((
            f'GET /conformance/ws?retire=once HTTP/1.1\r\nHost: {target.netloc}\r\nUpgrade: websocket\r\n'
            f'Connection: Upgrade\r\nSec-WebSocket-Key: {key}\r\nSec-WebSocket-Version: 13\r\n\r\n'
        ).encode())
        response=http.client.HTTPResponse(sock);response.begin();status=response.status;body=response.read()
    finally:sock.close()
    assert status in (500,502),status
    value=json.loads(body) if body else {}
    name=value.get('name')
    if status==500:eq(name,'WorkerRequestCancelled')
    else:eq(name,None)
    after=retry_metric(base);delta=retry_delta(before,after);eq(delta,{'attempted':0,'recovered':0,'failed':0})
    eq(websocket(base),{'text':True,'binary':True,'handshake':True})
    return {'status':status,'name':name,'retryDelta':delta,'nextWebSocketHealthy':True}
def retired_websocket_difference(row):
    native=row['native']['result'];go=row['go']['result']
    return (
        native=={'status':502,'name':None,'retryDelta':{'attempted':0,'recovered':0,'failed':0},'nextWebSocketHealthy':True}
        and go=={'status':500,'name':'WorkerRequestCancelled','retryDelta':{'attempted':0,'recovered':0,'failed':0},'nextWebSocketHealthy':True}
    )
add('worker-retired-websocket-fail-closed',retired_websocket_fail_closed,retired_websocket_difference)

def retired_retry_exhausted(base):
    before=retry_metric(base);response=request(base,'/onnx?retire=always',timeout=30);after=retry_metric(base)
    eq(response['status'],500);value=json.loads(response['body']);eq(value['name'],'WorkerAlreadyRetired')
    delta=retry_delta(before,after);eq(delta,{'attempted':1,'recovered':0,'failed':1})
    return {'status':response['status'],'name':value['name'],'retryDelta':delta}
add('worker-retired-retry-exhausted',retired_retry_exhausted)

def non_retired_not_retried(base):
    before=retry_metric(base);response=request(base,'/missing-service');after=retry_metric(base)
    eq(response['status'],500);value=json.loads(response['body']);eq(value['name'],'InvalidWorkerCreation')
    delta=retry_delta(before,after);eq(delta,{'attempted':0,'recovered':0,'failed':0})
    return {'status':response['status'],'name':value['name'],'retryDelta':delta}
add('worker-retired-nonretry-error',non_retired_not_retried)

def onnx_cleanup(base):
    def retire():
        request(base,'/_internal/cleanup');deadline=time.time()+5
        def probe():
            response=request(base,'/_internal/metric',record_observation=False);eq(response['status'],200)
            value=json.loads(response['body'])
            assert isinstance(value.get('activeUserWorkersCount'),int) and value['activeUserWorkersCount']>=0,value
            return value,response
        wait_for_terminal_observation(
            probe,
            lambda value:value['activeUserWorkersCount']==0,
            lambda response:record_http_observation(base,'/_internal/metric','GET',response),
            deadline=deadline,
            timeout_message='workers did not retire',
        )
    def collect(record_observation=True):
        r=request(base,'/_internal/ai-cleanup',record_observation=record_observation);eq(r['status'],200);v=json.loads(r['body']);eq(v['type'],'bigint');assert isinstance(v['value'],int) and v['value']>=0;return v['value'],r
    retire();time.sleep(.15);collect()
    eq(request(base,'/onnx?force=1&ids=1')['status'],200)
    eq(collect()[0],0)
    retire();deadline=time.time()+5
    removed=wait_for_terminal_observation(
        lambda:collect(record_observation=False),
        lambda value:value>0,
        lambda response:record_http_observation(base,'/_internal/ai-cleanup','GET',response),
        deadline=deadline,
        timeout_message='unused ONNX session was not collected',
        interval=.05,
    )
    eq(removed,1);eq(collect()[0],0)
    return {'keptActive':True,'collectedUnused':1,'returnType':'bigint'}
add('onnx-main-session-cleanup',onnx_cleanup)

# Compose reports a container as started before its main module is ready.
for base in (a.native,a.go):
    deadline=time.time()+15
    def readiness_probe():
        try:
            probe=request(base,'/_internal/health',record_observation=False)
            return probe['status']==200,probe
        except (OSError,http.client.HTTPException):
            return False,None
    wait_for_terminal_observation(
        readiness_probe,
        lambda ready:ready,
        lambda response:record_http_observation(base,'/_internal/health','GET',response),
        deadline=deadline,
        timeout_message='runtime did not become ready: '+base,
        interval=.1,
    )

results=[]
for name,run in cases:
    row={'name':name}
    for label,base in [('native',a.native),('go',a.go)]:
        try: row[label]={'pass':True,'result':run(base)}
        except Exception as error: row[label]={'pass':False,'error':str(error)}
    row['equal']=row['native']['pass'] and row['go']['pass']
    if row['equal']:
        if name in comparators:
            try:row['equal']=comparators[name](row)
            except Exception as error:row['equal']=False;row['comparison_error']=str(error)
        else:row['equal']=row['native']['result']==row['go']['result']
    results.append(row)
    print(('PASS' if row['equal'] else 'FAIL')+' '+name,flush=True)
    if not row['equal']: print(json.dumps(row,ensure_ascii=False),flush=True)
report={'timestamp':time.strftime('%Y-%m-%dT%H:%M:%SZ',time.gmtime()),'go':a.go,'native':a.native,'passed':sum(r['equal'] for r in results),'total':len(results),'cases':results,'http_observations':observations}
Path(a.output).parent.mkdir(parents=True,exist_ok=True)
Path(a.output).write_text(json.dumps(report,indent=2,ensure_ascii=False)+'\n')
print(f"{report['passed']}/{report['total']} equivalent")
raise SystemExit(0 if report['passed']==report['total'] else 1)
