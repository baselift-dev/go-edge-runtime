#!/usr/bin/env python3
"""Docker lifecycle/ESZIP/TLS checks using temporary, task-owned containers."""

try:
    from scripts.release_images import image as release_image
except ModuleNotFoundError:
    from release_images import image as release_image
import json, os, ssl, subprocess, time, urllib.request
from pathlib import Path

root=Path(__file__).resolve().parents[1]
images={'go':release_image('go'),'native':release_image('native')}
results=[]
def docker(*args):return subprocess.check_output(['docker',*args],text=True,stderr=subprocess.STDOUT).strip()
def request(port,path,secure=False):
    with urllib.request.urlopen(f'{"https" if secure else "http"}://127.0.0.1:{port}{path}',timeout=10,context=ssl._create_unverified_context() if secure else None) as r:return r.status,r.read().decode()
def run_container(runtime,flags,ports=('9000',)):
    name=f'go-edge-ops-{runtime}'
    cmd=['run','-d','--rm','--name',name,'--cpus','2','--memory','1g','--pids-limit','256','-v',f'{root}/integration/functions:/app/functions:ro','-v',f'{root}/reports:/out:ro']
    for p in ports:cmd+=['-p',f'127.0.0.1:0:{p}']
    cmd += ['-w','/app',images[runtime],'start',*flags]
    docker(*cmd)
    info=json.loads(docker('inspect',name))[0]
    mapping={p:int(info['NetworkSettings']['Ports'][p+'/tcp'][0]['HostPort']) for p in ports}
    deadline=time.time()+12
    while time.time()<deadline:
        try:
            request(mapping[ports[0]],'/_internal/health');return name,mapping
        except Exception:time.sleep(.1)
    raise RuntimeError('container not ready: '+docker('logs',name))
def finish(name):
    subprocess.run(['docker','stop','-t','3',name],stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL)

def record(name,runtime,fn):
    try:data=fn();row={'name':name,'runtime':runtime,'pass':True,'result':data}
    except Exception as e:row={'name':name,'runtime':runtime,'pass':False,'error':str(e)}
    results.append(row);print(('PASS' if row['pass'] else 'FAIL')+' '+name+' '+runtime,flush=True)
    if not row['pass']:print(row,flush=True)
    Path(root/'reports/operations.json').write_text(json.dumps(results,indent=2)+'\n')

for runtime in images:
    def events():
        name=f'go-edge-ops-{runtime}'
        try:
            name,ports=run_container(runtime,['--main-service','/app/functions/main','--event-worker','/app/functions/events'])
            request(ports['9000'],'/hello')
            request(ports['9000'],'/_internal/cleanup');time.sleep(.5)
            logs=docker('logs',name)
            assert '\\"Boot\\"' in logs or '"Boot"' in logs,logs
            assert '\\"Shutdown\\"' in logs or '"Shutdown"' in logs,logs
            return {'boot':True,'shutdown':True}
        finally:finish(name)
    record('event-worker',runtime,events)

cert_dir=root/'reports/tls';cert_dir.mkdir(exist_ok=True)
subprocess.run(['openssl','req','-x509','-newkey','rsa:2048','-nodes','-keyout',str(cert_dir/'key.pem'),'-out',str(cert_dir/'cert.pem'),'-days','1','-subj','/CN=localhost'],check=True,stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL)
for runtime in images:
    def tls():
        name=f'go-edge-ops-{runtime}'
        try:
            name,ports=run_container(runtime,['--main-service','/app/functions/main','--tls','9443','--cert','/out/tls/cert.pem','--key','/out/tls/key.pem'],('9000','9443'))
            status,body=request(ports['9443'],'/hello',True);assert status==200 and body=='Hello, World!'
            return {'https':True,'http':True}
        finally:finish(name)
    record('tls-http',runtime,tls)

for runtime in images:
    for archive in ['hello.eszip','go-hello.eszip','decorators.eszip','go-decorators.eszip']:
        def eszip():
            name=f'go-edge-ops-{runtime}'
            try:
                name,ports=run_container(runtime,['--main-service','/out/'+archive])
                status,body=request(ports['9000'],'/hello');assert status==200,body
                if 'decorators' in archive:
                    expected={'metadata':[['design:paramtypes',['String']],['design:returntype','Number'],['design:type','Function']],'tree':{'name':'section','children':['compiled']},'result':4}
                    assert json.loads(body)==expected,body
                else:assert body=='Hello, World!',body
                return {'response':body}
            finally:finish(name)
        record('eszip-'+archive,runtime,eszip)

# Generated one-day TLS key is test-only and removed after use.
(cert_dir/'key.pem').unlink(missing_ok=True)
(cert_dir/'cert.pem').unlink(missing_ok=True)

# No network interface or source mount: package files must come from the ESZIP.
# The static probe runs inside the isolated container over its own loopback.
for runtime in images:
    for archive in ['native-npm.eszip','go-npm.eszip','native-npm-graph.eszip','go-npm-graph.eszip']:
        def offline_npm():
            name=f'go-edge-ops-{runtime}'
            try:
                docker('run','-d','--name',name,'--network','none','--cpus','2','--memory','1g','--pids-limit','256','-v',f'{root}/reports:/out:ro','-v',f'{root}/.cache/bin/edge-probe:/probe:ro',images[runtime],'start','--main-service','/out/'+archive)
                expected={'duration':7200000}
                if 'graph' in archive:expected.update(oldDuration=7200000,namespace='edge-graph')
                try:body=docker('exec',name,'/probe','--json',json.dumps(expected))
                except Exception as e:raise RuntimeError(str(e)+' '+docker('logs',name))
                assert json.loads(body)==expected,body
                return {'network':'none','sourceMounted':False,'response':json.loads(body)}
            finally:subprocess.run(['docker','rm','-f',name],stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL)
        record('offline-eszip-'+archive,runtime,offline_npm)

# These archives execute inside a USER worker, so static resource access must
# go through the restricted virtual filesystem rather than the main host FS.
for runtime in images:
    for archive in ['native-static.eszip','go-static.eszip','native-static-npm.eszip','go-static-npm.eszip']:
        def offline_static():
            name=f'go-edge-ops-{runtime}'
            try:
                docker('run','-d','--name',name,'--network','none','--cpus','2','--memory','1g','--pids-limit','256','-v',f'{root}/reports:/out:ro','-v',f'{root}/.cache/bin/edge-probe:/probe:ro','-e','USER_ESZIP=/out/'+archive,images[runtime],'start','--main-service','/out/eszip-runner.eszip')
                expected={'relative':'Bundled static resource\n','absolute':'Bundled static resource\n','fetched':'Bundled static resource\n','binary':[0,1,2,127,128,255],'source':'NotFound'}
                if '-npm' in archive:expected={'duration':7200000,'asset':'Package and static resource\n'}
                try:body=docker('exec',name,'/probe','--json',json.dumps(expected))
                except Exception as e:raise RuntimeError(str(e)+' '+docker('logs',name))
                assert json.loads(body)==expected,body
                return {'network':'none','sourceMounted':False,'workerKind':'user','response':json.loads(body)}
            finally:subprocess.run(['docker','rm','-f',name],stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL)
        record('offline-user-'+archive,runtime,offline_static)
raise SystemExit(0 if all(r['pass'] for r in results) else 1)
