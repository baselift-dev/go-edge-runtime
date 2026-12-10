#!/usr/bin/env python3
"""Alternating same-host Docker benchmark with raw latency/resource evidence."""
import argparse, http.client, json, os, platform, socket, statistics, subprocess, time
from pathlib import Path
from urllib.request import urlopen

try:
    from scripts.environment import COMPOSE_COMMAND, reject_compose_environment
except ModuleNotFoundError:
    from environment import COMPOSE_COMMAND, reject_compose_environment

reject_compose_environment()

class DockerHTTP(http.client.HTTPConnection):
    def __init__(self): super().__init__('localhost', timeout=15)
    def connect(self):
        self.sock=socket.socket(socket.AF_UNIX,socket.SOCK_STREAM)
        self.sock.settimeout(self.timeout);self.sock.connect('/var/run/docker.sock')

def docker_get(path):
    conn=DockerHTTP();conn.request('GET','/v1.44'+path);r=conn.getresponse();data=json.loads(r.read());conn.close()
    if r.status!=200:raise RuntimeError(data)
    return data

def stats(container):
    data=docker_get('/containers/'+container+'/stats?stream=false&one-shot=true')
    memory=data['memory_stats'];cache=memory.get('stats',{}).get('inactive_file',memory.get('stats',{}).get('total_inactive_file',0))
    return {'cpu_ns':data['cpu_stats']['cpu_usage']['total_usage'],'memory_bytes':memory.get('usage',0),'working_set_bytes':max(0,memory.get('usage',0)-cache),'pids':data.get('pids_stats',{}).get('current')}

p=argparse.ArgumentParser();p.add_argument('--rounds',type=int,default=3);p.add_argument('--duration',default='10s');p.add_argument('--binary',default='.cache/bin/bench');p.add_argument('--output',default='reports/performance.json');p.add_argument('--resume',action='store_true')
p.add_argument('--scenario', action='append', choices=['hello','json','crypto','binary','cold','embedding','s3'], help='Select workloads for a focused run; repeat to include several. Default: all.')
a=p.parse_args()
workloads=[('hello',1),('hello',16),('json',16),('crypto',16),('binary',8),('cold',1),('embedding',1),('embedding',4),('s3',1),('s3',8)]
if a.scenario:workloads=[workload for workload in workloads if workload[0] in a.scenario]
targets={'go':('http://127.0.0.1:19080','go-edge-parity-go-1'),'native':('http://127.0.0.1:19081','go-edge-parity-native-1')}
if not a.resume:
    subprocess.run([*COMPOSE_COMMAND,'restart','go','native'],cwd=Path(__file__).resolve().parents[1],check=True)
    for url,container in targets.values():
        deadline=time.time()+30
        while True:
            try:
                with urlopen(url+'/_internal/health',timeout=2) as response:
                    if response.status==200:break
            except (OSError,http.client.HTTPException):pass
            if time.time()>deadline:raise RuntimeError('runtime not ready after benchmark restart: '+container)
            time.sleep(.1)

report={'timestamp':time.strftime('%Y-%m-%dT%H:%M:%SZ',time.gmtime()),'host':{'platform':platform.platform(),'cpu_count':os.cpu_count()},'duration':a.duration,'rounds':a.rounds,'workloads':workloads,'worker_limits':'CPU and wall clock disabled equally for steady-state benchmark; memory 150 MiB; cold includes idle cleanup','containers':{},'samples':[],'initial_state':'Both runtime containers restarted before the fresh run; on-disk module/model caches retained'}
for name,(url,container) in targets.items():
    info=docker_get('/containers/'+container+'/json')
    report['containers'][name]={'image':info['Image'],'image_ref':info['Config']['Image'],'limits':{k:info['HostConfig'].get(k) for k in ['NanoCpus','Memory','PidsLimit']}}

storage_container='go-edge-parity-s3-1'
info=docker_get('/containers/'+storage_container+'/json')
report['dependencies']={'s3':{'image':info['Image'],'image_ref':info['Config']['Image'],'limits':{k:info['HostConfig'].get(k) for k in ['NanoCpus','Memory','PidsLimit']}}}
if a.resume:
    previous=json.loads(Path(a.output).read_text())
    for key in ('containers','dependencies','duration','rounds'):
        if previous[key]!=report[key]:raise RuntimeError('cannot resume changed benchmark configuration: '+key)
    if previous.get('workloads')!=[list(workload) for workload in workloads]:raise RuntimeError('cannot resume changed or unspecified workload selection')
    previous.setdefault('resumed_at',[]).append(report['timestamp'])
    report=previous
completed={(s['scenario'],s['concurrency'],s['round'],s['runtime']) for s in report['samples']}

for scenario,concurrency in workloads:
    for round_no in range(a.rounds):
        order=['native','go'] if round_no%2==0 else ['go','native']
        for name in order:
            if (scenario,concurrency,round_no+1,name) in completed:continue
            url,container=targets[name]
            with urlopen(url+'/_internal/cleanup',timeout=10) as response: response.read()
            time.sleep(.1)
            before=stats(container)
            storage_before=stats(storage_container) if scenario=='s3' else None
            cmd=[a.binary,'--url',url,'--scenario',scenario,'--concurrency',str(concurrency),'--duration',a.duration]
            result=subprocess.run(cmd,capture_output=True,text=True)
            try:sample=json.loads(result.stdout)
            except ValueError:raise RuntimeError(f'{name} load generator did not produce a sample: {result.stdout} {result.stderr}')
            if result.returncode:raise RuntimeError(f'{name} load generator failed: {result.stdout} {result.stderr}')
            if sample.get('errors') != 0:raise RuntimeError(f'{name} load generator reported request errors: {result.stdout} {result.stderr}')
            if not isinstance(sample.get('requests'), int) or isinstance(sample.get('requests'), bool) or sample['requests'] <= 0:raise RuntimeError(f'{name} load generator reported an invalid request count: {result.stdout}')
            after=stats(container)
            sample.update({'runtime':name,'round':round_no+1,'before':before,'after':after,'cpu_us_per_request':(after['cpu_ns']-before['cpu_ns'])/1000/sample['requests'],'load_generator_exit_code':result.returncode})
            if storage_before:
                storage_after=stats(storage_container)
                sample.update({'storage_before':storage_before,'storage_after':storage_after,'storage_cpu_us_per_request':(storage_after['cpu_ns']-storage_before['cpu_ns'])/1000/sample['requests']})
            report['samples'].append(sample)
            print(f"{name} {scenario} c={concurrency} round={round_no+1}: {sample['requests_per_second']:.0f} req/s p95={sample['P95']:.2f}ms errors={sample['errors']}",flush=True)
            Path(a.output).write_text(json.dumps(report,indent=2)+'\n')
summary=[]
for scenario,concurrency in workloads:
    row={'scenario':scenario,'concurrency':concurrency}
    for name in targets:
        samples=[s for s in report['samples'] if s['runtime']==name and s['scenario']==scenario and s['concurrency']==concurrency]
        row[name]={key:statistics.median(s[key] for s in samples if s.get(key) is not None) for key in ['requests_per_second','P50','P95','P99','cpu_us_per_request']}
        row[name]['working_set_mib']=statistics.median(s['after']['working_set_bytes']/1024**2 for s in samples if s.get('after'))
        row[name]['resource_samples']=sum(s.get('after') is not None for s in samples)
        row[name]['errors']=sum(s['errors'] for s in samples)
        if scenario=='s3':
            row[name]['storage_cpu_us_per_request']=statistics.median(s['storage_cpu_us_per_request'] for s in samples)
            row[name]['storage_working_set_mib']=statistics.median(s['storage_after']['working_set_bytes']/1024**2 for s in samples)
    row['go_native_rps_ratio']=row['go']['requests_per_second']/row['native']['requests_per_second'];summary.append(row)
report['summary']=summary
Path(a.output).write_text(json.dumps(report,indent=2)+'\n')
