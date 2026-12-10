#!/usr/bin/env python3
import collections, datetime as dt, hashlib, json, math, os, re, statistics, subprocess, sys, tempfile
from pathlib import Path
try:
 from scripts import buildx_inspect, engine_image_attestation, runtime_init_contract
except ModuleNotFoundError:
 import buildx_inspect, engine_image_attestation, runtime_init_contract
ROOT=Path(__file__).resolve().parents[1]
EXECUTION_ORDER=(
 'setup','engine-tests','core','nested-options','core-isolation','namespace-accessors',
 'runtime-init','module-controls','loopback-policy','s3','s3-options','s3-retry',
 'context-options','rate-window','legacy-network','private-transport','tmp-quota',
 's3-memory','s3-provider-faults','operations','unbundle','bundle-stdio','byonm',
 'npm-peer-context','npm-peer-collision','npm-registry-auth','differences','lifecycle',
 'cli','cli-extra','network','http2-ws-extended','watcher','request-timeouts','logging',
 'main-exit','cpu-zero','resources','prelistener','inspector','telemetry','pool','cleanup',
 'wait-until','worker-options','soft-retirement','environment','startup','benchmark',
 'http2-timeout-edges','s3-longrun','s3-large-delete'
)
class ContractError(AssertionError): pass
def req(ok,msg):
 if not ok: raise ContractError(msg)
def json_pairs(items):
 out={}
 for key,value in items:
  if key in out:raise ValueError('duplicate JSON key '+repr(key))
  out[key]=value
 return out
def finite_float(x):
 v=float(x)
 if not math.isfinite(v):raise ValueError('non-finite '+x)
 return v
def loads_json(value):
 def bad(x):raise ValueError('non-finite '+x)
 return json.loads(value,parse_constant=bad,parse_float=finite_float,object_pairs_hook=json_pairs)
def load_json(path):
 return loads_json(path.read_text())
def load_jsonl(path):
 return [
  loads_json(line)
  for line in path.read_text().splitlines() if line.strip()
 ]
REGISTRY=loads_json((Path(__file__).with_name('core_artifact_contract.json')).read_text())
GO_TEST_ACTIONS={'start','run','pause','cont','pass','bench','fail','output','skip'}
GO_TEST_EVENT_KEYS={'Time','Action','Package','Test','Elapsed','Output','FailedBuild'}
GO_TEST_TERMINAL_ACTIONS={'pass','fail','skip','bench'}
RACE_MARKER=re.compile(r'\bdata race\b',re.IGNORECASE)
ENGINE_BUILD_FLAGS={
 'release_lto':False,
 'codegen_units':16,
 'incremental':False,
 'jobs':2,
}
ENVIRONMENT_IMAGE_REFS={
 'supabase/edge-runtime:v1.76.2',
 'denoland/deno:2.1.4',
 'go-edge-runtime:local',
 'go-edge-runtime-tests:local',
 'go-edge-deno-engine:2.1.4-resources-v5',
 'quay.io/minio/minio:RELEASE.2025-09-07T16-13-09Z',
}
DENO_REPO_DIGEST='denoland/deno@sha256:3bf75873714baa410dcf7fabaf76d806d20f0ac8a7579df11577b4ed97416e34'
TMP_QUOTA_ORDINARY_MODES=(
 'stream','stream-prototype','handle','copy','copy-sync','cp','cp-sync',
 'copy-failed','cp-directory',
)
TMP_QUOTA_EQUIVALENT_MODES={'handle','copy-failed'}
TMP_QUOTA_POLICY={
 'name':'tmp-quota-production-matrix-v2',
 'ordinary':{
  'modes':list(TMP_QUOTA_ORDINARY_MODES),
  'trials_per_runtime_mode':1,
  'scheduled_trials':18,
 },
 'copy_concurrent':{
  'mode':'copy-concurrent',
  'trials_per_runtime':30,
  'scheduled_trials':60,
  'order':'odd-attempt-native-first-even-attempt-go-first',
  'sampling':'fixed-before-execution',
  'request_retries':0,
  'accepted_timeouts':0,
  'required_exact_successes':60,
 },
 'limits':{
  'matrix_deadline_seconds':900,
  'readiness_deadline_seconds':15,
  'request_deadline_seconds':20,
  'cleanup_deadline_seconds':10,
  'cpus':2,
  'memory_bytes':1073741824,
  'pids_limit':256,
 },
 'cleanup':{
  'required_before_next_trial':True,
  'rm_required_returncode':0,
  'inspect_absence_required':True,
  'run_label_absence_required':True,
  'daemon_probe_required':True,
  'global_run_label_absence_required':True,
 },
}
TMP_QUOTA_CLASSIFICATIONS=(
 'exact_success','timeout','http_error','transport_error','invalid_response',
 'invalid_json','contract_mismatch','not_run',
)
TMP_QUOTA_PURPOSE='Fixed fail-closed native/Go tmp-quota compatibility and defect/fix observations; no performance measurement.'
RUNTIME_INIT_PURPOSE=(
 'Static dependency TLA, microtask, immediate IO, crypto, data fetch, '
 'network and timer initialization boundaries. No performance measurement.'
)
RUNTIME_INIT_GLOBAL_LABEL={'go-edge-runtime.probe':'runtime-init-paired-v2'}
RUNTIME_INIT_LOG_ERROR=re.compile(
 r'\bpanic(?:ked)?\b|\bfatal(?:\s+error)?\b|'
 r'\boom\b|\boom[- ]?kill(?:ed)?\b|out\s+of\s+memory|'
 r'segmentation\s+fault|\bsegfault\b|uncaught|\bruntime\s+failed\b|'
 r'worker\s+(?:boot|bootstrap)\s+(?:error|failed|failure)|'
 r'failed\s+to\s+(?:boot|bootstrap)|bootstrap\s+(?:error|failed|failure)',
 re.IGNORECASE,
)
def is_number(v):
 if type(v) not in (int,float):return False
 try:return math.isfinite(v)
 except (OverflowError,ValueError):return False
def is_nonnegative(v):return is_number(v) and v>=0
def is_positive_int(v):return type(v) is int and v>0
def parse_time(v):
 req(isinstance(v,str) and v,'missing timestamp')
 m=re.fullmatch(r'(\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d)(?:\.(\d{1,9}))?(Z|[+-]\d\d:\d\d)',v)
 req(m is not None,'bad timestamp '+repr(v))
 s=m.group(1)+(('.'+(m.group(2)+'000000')[:6]) if m.group(2) else '')+('+00:00' if m.group(3)=='Z' else m.group(3))
 try:return dt.datetime.fromisoformat(s).astimezone(dt.timezone.utc)
 except ValueError as error:raise ContractError('bad timestamp '+repr(v)) from error
def stable(v):return json.dumps(v,sort_keys=True,separators=(',',':'),ensure_ascii=False)
def strict_equal(got,want):
 if type(got) is not type(want):return False
 if isinstance(want,dict):return set(got)==set(want) and all(strict_equal(got[k],v) for k,v in want.items())
 if isinstance(want,list):return len(got)==len(want) and all(strict_equal(a,b) for a,b in zip(got,want))
 return got==want
def digest(path):return hashlib.sha256(path.read_bytes()).hexdigest()
def expected_id(images,runtime):return images[runtime]['id']
def expected_ref(images,runtime):return images[runtime]['ref']
def normalize_image(v):
 if isinstance(v,str):return (v,None) if v.startswith('sha256:') else (None,v)
 if isinstance(v,dict):return v.get('id'),v.get('ref')
 return None,None

def expected_engine_test_command(image_id,reports):
 return [
  'docker','run','--rm','--network','go-edge-parity_default',
  '--cpus','2','--memory','2g','--pids-limit','256',
  '-v','go-edge-parity-go-build:/root/.cache/go-build',
  '-e','TEST_S3_ENDPOINT=http://s3:9000',
  '-e','TEST_BYONM_REMOTE_ARCHIVE=/out/byonm-go-remote.eszip',
  '-v',f'{reports.resolve()}:/out','--entrypoint','/usr/local/go/bin/go',image_id,
  'test','-json','-race','-count=1','./...',
 ]

def validate_go_test_event(event,label):
 req(isinstance(event,dict),label+' is not an object')
 req(set(event)<=GO_TEST_EVENT_KEYS,label+' has unknown fields')
 action=event.get('Action')
 req(type(action) is str and action in GO_TEST_ACTIONS,label+' invalid Action')
 if 'Time' in event:
  req(type(event['Time']) is str,label+' Time is not a string')
  parse_time(event['Time'])
 for field in ('Package','Test','Output','FailedBuild'):
  if field in event:req(type(event[field]) is str,label+' '+field+' is not a string')
 req(type(event.get('Package')) is str and bool(event['Package']),label+' Package is missing or empty')
 if 'Test' in event:
  req(bool(event['Test']) and isinstance(event.get('Package'),str) and bool(event['Package']),label+' Test has no package')
 if 'Elapsed' in event:
  req(action in GO_TEST_TERMINAL_ACTIONS and is_nonnegative(event['Elapsed']),label+' invalid Elapsed')
 req(('Output' in event)==(action=='output'),label+' Output/action mismatch')
 if 'FailedBuild' in event:req(action=='fail' and bool(event['FailedBuild']),label+' FailedBuild/action mismatch')
 if action=='start':req('Test' not in event,label+' package start names a test')
 if action in {'run','pause','cont','bench'}:req('Test' in event,label+' '+action+' event has no test')
 return event

def summarize_go_test_events(events,label):
 tests={};packages={};failed_tests=set();failed_packages=set()
 for index,event in enumerate(events,1):
  validate_go_test_event(event,f'{label} event {index}')
  action=event['Action'];package=event.get('Package');test=event.get('Test')
  if action=='fail' and isinstance(package,str) and package:
   (failed_tests if isinstance(test,str) and test else failed_packages).add((package,test) if test else package)
  if action not in GO_TEST_TERMINAL_ACTIONS:continue
  req(isinstance(package,str) and package,label+' terminal event has no package')
  req(not (action=='bench' and test is None),label+' package terminal action is bench')
  row={'package':package,'action':action}
  if 'Elapsed' in event:row['elapsed_seconds']=event['Elapsed']
  if isinstance(test,str) and test:
   row['test']=test;key=(package,test)
   req(key not in tests,label+' duplicate terminal test event '+package+'/'+test)
   tests[key]=row
  else:
   req(package not in packages,label+' duplicate terminal package event '+package)
   packages[package]=row
 return (
  [tests[key] for key in sorted(tests)],
  [packages[key] for key in sorted(packages)],
  failed_tests,
  failed_packages,
 )

def validate_list(rows,spec,label):
 req(isinstance(rows,list),label+' is not list')
 req(len(rows)==spec['count'],f'{label} count {len(rows)} != {spec["count"]}')
 if 'exact_values' in spec:
  req(rows==spec['exact_values'],label+' primitive values differ')
  return
 req(all(isinstance(x,dict) for x in rows),label+' rows not objects')
 shapes=collections.Counter(stable(sorted(x)) for x in rows)
 req(sorted([[k,v] for k,v in shapes.items()])==spec['shape_counter'],label+' row shapes differ')
 fields=spec.get('identity_fields',[])
 if fields:
  c=collections.Counter(stable([x.get(k,{'__missing__':True}) for k in fields]) for x in rows)
  req(sorted([[k,v] for k,v in c.items()])==spec['identity_counter'],label+' exact case/identity multiset differs')

def validate_semantics(value,label,known_differences=False):
 if isinstance(value,dict):
  for key,item in value.items():
   path=f'{label}.{key}'
   if key=='pass': req(item is True,path+' is not true')
   elif key=='verified_difference': req(item is True,path+' is not true')
   elif key=='equal' and not known_differences: req(item is True,path+' is not true')
   validate_semantics(item,path,known_differences)
 elif isinstance(value,list):
  for i,item in enumerate(value):validate_semantics(item,f'{label}[{i}]',known_differences)
 elif isinstance(value,float):req(math.isfinite(value),label+' non-finite')

def validate_images(value,images,label):
 if isinstance(value,dict):
  runtime=value.get('runtime')
  if runtime in ('native','go') and 'image' in value:
   declared=value['image'];want=expected_id(images,runtime)
   req(type(want) is str and re.fullmatch(r'sha256:[0-9a-f]{64}',want) is not None,f'{label} manifest image ID invalid for {runtime}')
   if type(declared) is str:
    req(declared==want,f'{label} row image mismatch for {runtime}')
   elif type(declared) is dict:
    req(set(declared)=={'id','ref'},f'{label} row image object fields differ for {runtime}')
    req(type(declared.get('id')) is str and declared['id']==want,f'{label} row image mismatch for {runtime}')
    req(type(declared.get('ref')) is str and declared['ref']==want,f'{label} row image ref mismatch for {runtime}')
   else:
    req(False,f'{label} row image has unsupported type for {runtime}')
  if runtime in ('native','go') and 'image_ref' in value:
   req(value['image_ref']==expected_id(images,runtime),f'{label} image_ref mismatch for {runtime}')
  top=value.get('images')
  if isinstance(top,dict) and {'native','go'}<=set(top):
   for runtime in ('native','go'):
    got,ref=normalize_image(top[runtime])
    req(got==expected_id(images,runtime),f'{label} images.{runtime} mismatch')
    if ref is not None:req(ref==expected_id(images,runtime),f'{label} images.{runtime}.ref mismatch')
  for k,item in value.items():validate_images(item,images,f'{label}.{k}')
 elif isinstance(value,list):
  for i,item in enumerate(value):validate_images(item,images,f'{label}[{i}]')

def validate_source_map(value,spec,manifest,label):
 if spec.get('kind')=='environment-snapshot':
  reported=value.get('source_sha256')
  req(isinstance(reported,dict),label+' source_sha256 missing')
  req(reported==manifest.get('source_sha256'),label+' source snapshot differs from manifest')
  return
 if 'source_paths' not in spec:return
 reported=value.get('source_sha256')
 req(isinstance(reported,dict),label+' source_sha256 missing')
 req(sorted(reported)==spec['source_paths'],label+' source path set differs')
 for p,h in reported.items():req(manifest['source_sha256'].get(p)==h,label+' source mismatch '+p)

def validate_times(value,stage,manifest,label):
 core_start=parse_time(manifest['started_at']);stage_finish=parse_time(manifest['completed'][stage]['finished_at'])
 values={k:parse_time(value[k]) for k in ('timestamp','recorded_at','started_at','finished_at') if isinstance(value,dict) and k in value}
 for k,t in values.items():req(core_start<=t<=stage_finish+dt.timedelta(seconds=1),f'{label}.{k} outside stage window')
 if 'started_at' in values and 'finished_at' in values:req(values['started_at']<=values['finished_at'],label+' reversed times')
 if 'timestamp' in values and 'finished_at' in values:req(values['timestamp']<=values['finished_at'],label+' reversed timestamp/finish')

def validate_comparison(value,total,label):
 req(type(value.get('total')) is int and type(value.get('passed')) is int,label+' counts are not integers')
 req(value.get('total')==total and value.get('passed')==total,label+' exact count mismatch')
 cases=value.get('cases');req(isinstance(cases,list) and len(cases)==total,label+' cases mismatch')
 req(value['passed']==sum(x.get('equal') is True for x in cases),label+' passed is not recomputed equal count')
 for row in cases:
  req(row.get('equal') is True and row.get('native',{}).get('pass') is True and row.get('go',{}).get('pass') is True,label+' failed comparison row')

def validate_engine_build_types(value,label):
 req(type(value.get('schema')) is int and value['schema']==1,label+' schema type/value')
 flags=value.get('build_flags')
 req(type(flags) is dict and set(flags)==set(ENGINE_BUILD_FLAGS),label+' build flags fields')
 for key,want in ENGINE_BUILD_FLAGS.items():
  req(type(flags[key]) is type(want) and flags[key]==want,label+' build flag '+key)

def exact_object(value,keys,label):
 req(type(value) is dict and set(value)==set(keys),label+' fields differ')

def tmp_quota_expected_result(runtime,mode):
 req(runtime in ('native','go'),'tmp-quota runtime')
 if mode in ('stream','stream-prototype','handle'):
  return {'limited':runtime=='go' or mode=='handle','size':8,'recovered':16}
 if mode=='copy-failed':return {'failed':True,'recovered':True,'total':16}
 req(mode in ('copy','copy-sync','cp','cp-sync','copy-concurrent','cp-directory'),'tmp-quota mode')
 unit=4096 if mode=='cp-directory' else 8
 return {'copies':1 if runtime=='go' else 2,'total':(2 if runtime=='go' else 3)*unit,'extra':runtime=='native'}

def tmp_quota_copy_schedule():
 rows=[];execution_order=0
 for attempt in range(1,31):
  for runtime in (('native','go') if attempt%2 else ('go','native')):
   execution_order+=1
   rows.append({'execution_order':execution_order,'attempt':attempt,'runtime':runtime,'mode':'copy-concurrent'})
 return rows

def validate_tmp_quota_command(value,label,outcome,rc):
 exact_object(value,{'outcome','command_outcome','deadline_seconds','elapsed_seconds','rc','error_type'},label)
 req(value['outcome']==outcome and value['command_outcome']=='completed',label+' outcome')
 req(type(value['deadline_seconds']) is int and value['deadline_seconds']==10,label+' deadline')
 req(type(value['elapsed_seconds']) is float and 0<=value['elapsed_seconds']<=10,label+' elapsed')
 req(type(value['rc']) is int and rc(value['rc']),label+' return code')
 req(value['error_type'] is None,label+' error')

def validate_tmp_quota_global_cleanup(value,label):
 exact_object(value,{'label_absence','daemon','pass'},label)
 label_absence=value['label_absence'];daemon=value['daemon']
 exact_object(label_absence,{'outcome','command_outcome','deadline_seconds','elapsed_seconds','rc','error_type','container_ids'},label+'.label_absence')
 validate_tmp_quota_command(
  {k:label_absence[k] for k in ('outcome','command_outcome','deadline_seconds','elapsed_seconds','rc','error_type')},
  label+'.label_absence','absent',lambda rc:rc==0,
 )
 req(strict_equal(label_absence['container_ids'],[]),label+' labeled container residue')
 exact_object(daemon,{'outcome','command_outcome','deadline_seconds','elapsed_seconds','rc','error_type','server_version'},label+'.daemon')
 validate_tmp_quota_command(
  {k:daemon[k] for k in ('outcome','command_outcome','deadline_seconds','elapsed_seconds','rc','error_type')},
  label+'.daemon','reachable',lambda rc:rc==0,
 )
 req(type(daemon['server_version']) is str and bool(daemon['server_version']),label+' daemon version')
 req(value['pass'] is True,label+' pass')

def validate_tmp_quota_cleanup(value,label):
 exact_object(value,{'rm','inspect_absence','label_absence','daemon','pass'},label)
 validate_tmp_quota_command(value['rm'],label+'.rm','removed',lambda rc:rc==0)
 validate_tmp_quota_command(value['inspect_absence'],label+'.inspect_absence','absent',lambda rc:rc==1)
 for field,outcome in (('label_absence','absent'),('daemon','reachable')):
  row=value[field]
  extra='container_ids' if field=='label_absence' else 'server_version'
  exact_object(row,{'outcome','command_outcome','deadline_seconds','elapsed_seconds','rc','error_type',extra},label+'.'+field)
  validate_tmp_quota_command(
   {k:row[k] for k in ('outcome','command_outcome','deadline_seconds','elapsed_seconds','rc','error_type')},
   label+'.'+field,outcome,lambda rc:rc==0,
  )
 if value['label_absence']['container_ids']!=[]:raise ContractError(label+' labeled container residue')
 req(type(value['daemon']['server_version']) is str and bool(value['daemon']['server_version']),label+' daemon version')
 req(value['pass'] is True,label+' pass')

def validate_tmp_quota_functional(value,manifest,label,environment):
 images=manifest['images'];go_id=expected_id(images,'go');native_id=expected_id(images,'native')
 req(type(value.get('schema_version')) is int and value['schema_version']==2,label+' schema version')
 req(strict_equal(value.get('policy'),TMP_QUOTA_POLICY),label+' policy')
 run_id=environment.get('run_id') if type(environment) is dict else None
 req(type(run_id) is str and re.fullmatch(r'[a-z0-9][a-z0-9_.-]{0,39}',run_id) is not None,label+' run ID')
 ordinary=[]
 for mode in TMP_QUOTA_ORDINARY_MODES:
  for runtime in ('native','go'):ordinary.append((runtime,mode))
 expected_equivalent=[x for x in ordinary if x[1] in TMP_QUOTA_EQUIVALENT_MODES]
 expected_differences=[x for x in ordinary if x[1] not in TMP_QUOTA_EQUIVALENT_MODES]
 for field,expected in (('equivalent',expected_equivalent),('differences',expected_differences)):
  rows=value.get(field);req(type(rows) is list and len(rows)==len(expected),label+' '+field+' count')
  req([(row.get('runtime'),row.get('mode')) if type(row) is dict else None for row in rows]==expected,label+' '+field+' schedule')
  for index,row in enumerate(rows,1):
   row_label=f'{label}.{field}[{index}]';exact_object(row,{'runtime','mode','image','pass','result','logs'},row_label)
   runtime=row['runtime'];mode=row['mode'];want=go_id if runtime=='go' else native_id
   req(type(row['image']) is str and re.fullmatch(r'sha256:[0-9a-f]{64}',row['image']) is not None and row['image']==want,row_label+' image')
   req(row['pass'] is True,row_label+' pass')
   req(strict_equal(row['result'],tmp_quota_expected_result(runtime,mode)),row_label+' exact result')
   req(type(row['logs']) is str,row_label+' logs')
 copy=value.get('copy_concurrent');copy_label=label+'.copy_concurrent'
 exact_object(copy,{'pass','classification','summary','trials','global_cleanup','total_elapsed_seconds'},copy_label)
 trials=copy['trials'];schedule=tmp_quota_copy_schedule()
 req(type(trials) is list and len(trials)==60,copy_label+' trial count')
 names=set();ids=set();classification=collections.Counter();native_success=go_success=0
 elapsed_floor=0.0
 for index,(row,item) in enumerate(zip(trials,schedule),1):
  trial_label=f'{copy_label}.trials[{index}]'
  exact_object(row,{
   'execution_order','attempt','runtime','mode','image','pass','container_name','container_id','labels',
   'actual','readiness','request','post_state','logs_sha256','logs','cleanup',
  },trial_label)
  for key,want in item.items():req(type(row[key]) is type(want) and row[key]==want,trial_label+' schedule '+key)
  runtime=row['runtime'];want_image=go_id if runtime=='go' else native_id
  req(type(row['image']) is str and re.fullmatch(r'sha256:[0-9a-f]{64}',row['image']) is not None and row['image']==want_image,trial_label+' image')
  req(row['pass'] is True,trial_label+' pass')
  expected_name=f'go-edge-tmpq-{run_id}-copy-{index:03d}'
  req(type(row['container_name']) is str and row['container_name']==expected_name and row['container_name'] not in names,trial_label+' container name')
  names.add(row['container_name'])
  req(type(row['container_id']) is str and re.fullmatch(r'[0-9a-f]{64}',row['container_id']) is not None and row['container_id'] not in ids,trial_label+' container ID')
  ids.add(row['container_id'])
  expected_labels={
   'go-edge-runtime.probe':'tmp-quota','go-edge-runtime.run-id':run_id,
   'go-edge-runtime.runtime':runtime,'go-edge-runtime.attempt':str(row['attempt']),
   'go-edge-runtime.execution-order':str(row['execution_order']),
  }
  req(strict_equal(row['labels'],expected_labels),trial_label+' labels')
  actual=row['actual'];exact_object(actual,{'image','config_image','name','resources','labels','probe_labels','fixture_mount','restart_count','pass','mismatches'},trial_label+'.actual')
  req(actual['image']==want_image and actual['config_image']==want_image and actual['name']=='/'+expected_name,trial_label+' actual identity')
  req(strict_equal(actual['resources'],{'nano_cpus':2000000000,'memory_bytes':1073741824,'pids_limit':256}),trial_label+' actual resources')
  req(type(actual['labels']) is dict and all(actual['labels'].get(k)==v for k,v in expected_labels.items()),trial_label+' actual labels')
  req(strict_equal(actual['probe_labels'],expected_labels),trial_label+' actual probe labels')
  req(strict_equal(actual['fixture_mount'],{'type':'bind','source':str((ROOT/'integration/functions/tmp-quota').resolve()),'destination':'/app/probe','rw':False}),trial_label+' fixture mount')
  req(type(actual['restart_count']) is int and actual['restart_count']==0 and actual['pass'] is True and actual['mismatches']==[],trial_label+' actual state')
  readiness=row['readiness'];exact_object(readiness,{'phase','outcome','deadline_seconds','elapsed_seconds','status','result','error_type','attempts'},trial_label+'.readiness')
  req(readiness['phase']=='readiness' and readiness['outcome']=='ready',trial_label+' readiness outcome')
  req(type(readiness['deadline_seconds']) is int and readiness['deadline_seconds']==15,trial_label+' readiness deadline')
  req(type(readiness['elapsed_seconds']) is float and 0<=readiness['elapsed_seconds']<=15,trial_label+' readiness elapsed')
  req(type(readiness['status']) is int and readiness['status']==200 and readiness['result']=='ready' and readiness['error_type'] is None,trial_label+' readiness result')
  req(type(readiness['attempts']) is int and readiness['attempts']>0,trial_label+' readiness attempts')
  request=row['request'];exact_object(request,{'phase','outcome','deadline_seconds','elapsed_seconds','status','result','error_type'},trial_label+'.request')
  req(request['phase']=='request' and request['outcome']=='exact_success',trial_label+' request outcome')
  req(type(request['deadline_seconds']) is int and request['deadline_seconds']==20,trial_label+' request deadline')
  req(type(request['elapsed_seconds']) is float and 0<=request['elapsed_seconds']<=20,trial_label+' request elapsed')
  req(type(request['status']) is int and request['status']==200 and request['error_type'] is None,trial_label+' request status/error')
  req(strict_equal(request['result'],tmp_quota_expected_result(runtime,'copy-concurrent')),trial_label+' request result')
  classification[request['outcome']]+=1
  if runtime=='native':native_success+=1
  else:go_success+=1
  post=row['post_state'];exact_object(post,{'outcome','observed','pass','error_type'},trial_label+'.post_state')
  req(post['outcome']=='inspected' and post['pass'] is True and post['error_type'] is None,trial_label+' post-state verdict')
  req(strict_equal(post['observed'],{'status':'running','running':True,'exit_code':0,'oom_killed':False,'error':'','restart_count':0}),trial_label+' post-state')
  logs=row['logs'];exact_object(logs,{'outcome','bytes','content','error_type'},trial_label+'.logs')
  req(logs['outcome']=='captured' and type(logs['content']) is str and logs['error_type'] is None,trial_label+' logs outcome')
  encoded=logs['content'].encode('utf-8')
  req(type(logs['bytes']) is int and logs['bytes']==len(encoded),trial_label+' logs bytes')
  req(type(row['logs_sha256']) is str and row['logs_sha256']==hashlib.sha256(encoded).hexdigest(),trial_label+' logs hash')
  validate_tmp_quota_cleanup(row['cleanup'],trial_label+'.cleanup')
  elapsed_floor+=readiness['elapsed_seconds']+request['elapsed_seconds']+sum(row['cleanup'][part]['elapsed_seconds'] for part in ('rm','inspect_absence','label_absence','daemon'))
 expected_classification={key:classification[key] for key in TMP_QUOTA_CLASSIFICATIONS}
 req(strict_equal(expected_classification,{key:(60 if key=='exact_success' else 0) for key in TMP_QUOTA_CLASSIFICATIONS}),copy_label+' raw outcome classification')
 req(strict_equal(copy['classification'],expected_classification),copy_label+' classification recomputation')
 summary={
  'scheduled_trials':60,'executed_trials':len(ids),'native_trials':sum(x['runtime']=='native' for x in trials),
  'go_trials':sum(x['runtime']=='go' for x in trials),'native_exact_successes':native_success,
  'go_exact_successes':go_success,'request_retries':0,'accepted_timeouts':0,
 }
 req(strict_equal(copy['summary'],summary),copy_label+' summary recomputation')
 req(copy['pass'] is True,copy_label+' pass')
 req(type(copy['total_elapsed_seconds']) is float and 0<=copy['total_elapsed_seconds']<=900,copy_label+' total elapsed')
 validate_tmp_quota_global_cleanup(copy['global_cleanup'],copy_label+'.global_cleanup')
 elapsed_floor+=sum(copy['global_cleanup'][part]['elapsed_seconds'] for part in ('label_absence','daemon'))
 req(elapsed_floor<=copy['total_elapsed_seconds']+.01,copy_label+' total elapsed below recorded phase durations')

def validate_tmp_quota_environment(value,manifest,label,functional):
 exact_object(value,{
  'schema_version','run_id','started_at','finished_at','purpose','policy','source_sha256','images','image_refs',
  'cpus','memory','memory_bytes','pids_limit','matrix_deadline_seconds','pass','matrix','initial_cleanup','global_cleanup',
 },label)
 req(type(value['schema_version']) is int and value['schema_version']==2,label+' schema version')
 req(type(value['run_id']) is str and re.fullmatch(r'[a-z0-9][a-z0-9_.-]{0,39}',value['run_id']) is not None,label+' run ID')
 req(value['purpose']==TMP_QUOTA_PURPOSE,label+' purpose')
 req(strict_equal(value['policy'],TMP_QUOTA_POLICY),label+' policy')
 expected_images={runtime:expected_id(manifest['images'],runtime) for runtime in ('native','go')}
 req(strict_equal(value['images'],expected_images) and strict_equal(value['image_refs'],expected_images),label+' immutable images')
 req(type(value['cpus']) is int and value['cpus']==2 and value['memory']=='1g',label+' CPU/memory limits')
 req(type(value['memory_bytes']) is int and value['memory_bytes']==1073741824,label+' memory bytes')
 req(type(value['pids_limit']) is int and value['pids_limit']==256,label+' PID limit')
 req(type(value['matrix_deadline_seconds']) is int and value['matrix_deadline_seconds']==900,label+' matrix deadline')
 req(value['pass'] is True,label+' pass')
 expected_sources=REGISTRY['artifacts']['tmp-quota-environment.json']['source_paths']
 req(type(value['source_sha256']) is dict and sorted(value['source_sha256'])==expected_sources,label+' source path set')
 req(all(type(h) is str and re.fullmatch(r'[0-9a-f]{64}',h) is not None and manifest['source_sha256'].get(path)==h for path,h in value['source_sha256'].items()),label+' source hash')
 matrix=value['matrix'];exact_object(matrix,{'scheduled_trials','executed_trials','deadline_seconds','elapsed_seconds','deadline_exceeded','stop_reason'},label+'.matrix')
 expected_matrix={'scheduled_trials':78,'executed_trials':78,'deadline_seconds':900,'elapsed_seconds':functional['copy_concurrent']['total_elapsed_seconds'],'deadline_exceeded':False,'stop_reason':None}
 req(strict_equal(matrix,expected_matrix),label+' matrix recomputation')
 validate_tmp_quota_global_cleanup(value['initial_cleanup'],label+'.initial_cleanup')
 validate_tmp_quota_global_cleanup(value['global_cleanup'],label+'.global_cleanup')
 req(strict_equal(value['global_cleanup'],functional['copy_concurrent']['global_cleanup']),label+' global cleanup cross-binding')
 started=parse_time(value['started_at']);finished=parse_time(value['finished_at'])
 req(started<=finished,label+' reversed times')
 req(abs((finished-started).total_seconds()-matrix['elapsed_seconds'])<=2,label+' wall/monotonic duration mismatch')

def validate_runtime_init_functional(value,manifest,label):
 rows={(row.get('runtime'),row.get('mode')):row for row in value}
 expected_keys={(runtime,mode) for runtime in ('native','go') for mode in runtime_init_contract.MODES}
 req(set(rows)==expected_keys,label+' runtime/mode matrix')
 for (runtime,mode),row in rows.items():
  row_label=label+' '+runtime+'/'+mode
  wanted=runtime_init_contract.expected(mode,runtime)
  valid,variation=runtime_init_contract.evaluate(runtime,mode,row.get('result'))
  req(type(row.get('status')) is int and row['status']==200,row_label+' HTTP status')
  req(strict_equal(row.get('expected'),wanted),row_label+' canonical expected result')
  req(valid and strict_equal(row.get('native_variation'),variation),row_label+' observed result/variation')
  req(row.get('pass') is True,row_label+' pass')

def runtime_init_ns_time(text,nanos,label):
 req(type(text) is str and type(nanos) is int,label+' timestamp types')
 match=re.fullmatch(r'(\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d)\.(\d{9})Z',text)
 req(match is not None,label+' nanosecond timestamp')
 try:
  seconds=int(dt.datetime.strptime(match.group(1),'%Y-%m-%dT%H:%M:%S').replace(tzinfo=dt.timezone.utc).timestamp())
 except ValueError as error:raise ContractError(label+' bad timestamp '+repr(text)) from error
 req(nanos==seconds*1000000000+int(match.group(2)),label+' timestamp/ns mismatch')
 return nanos

def runtime_init_inventory_command(labels):
 return [
  'docker','ps','-aq','--no-trunc',
  *(part for key,value in sorted(labels.items())
    for part in ('--filter','label='+key+'='+value)),
 ]

def validate_runtime_init_inventory(value,wanted_labels,label):
 exact_object(value,{
  'labels','command','observed_at','observed_at_ns','returncode','stdout',
  'stderr','error','container_ids','pass',
 },label)
 req(strict_equal(value['labels'],wanted_labels),label+' labels')
 req(strict_equal(value['command'],runtime_init_inventory_command(wanted_labels)),label+' command')
 observed=runtime_init_ns_time(value['observed_at'],value['observed_at_ns'],label)
 req(type(value['returncode']) is int and value['returncode']==0,label+' return code')
 req(value['stdout']=='' and value['stderr']=='' and value['error'] is None,label+' command output')
 req(value['container_ids']==[],label+' labeled container residue')
 req(value['pass'] is True,label+' pass')
 return observed

def validate_runtime_init_stable_inventory(value,wanted_labels,label):
 exact_object(value,{
  'labels','max_observations','observations','initial_inventory','final_inventory',
  'residue_container_ids','residue_cleanups','residue_found','stable_empty',
  'cleanup_succeeded','observed_span_ns','pass',
 },label)
 req(strict_equal(value['labels'],wanted_labels),label+' labels')
 req(type(value['max_observations']) is int and value['max_observations']==21,label+' observation bound')
 observations=value['observations']
 req(type(observations) is list and len(observations)==21,label+' observation count')
 prior=None;times=[]
 for index,observation in enumerate(observations):
  observed=validate_runtime_init_inventory(
   observation,wanted_labels,label+'.observations.'+str(index),
  )
  if prior is not None:req(prior<observed,label+' observation order')
  prior=observed;times.append(observed)
 req(strict_equal(value['initial_inventory'],observations[0]),label+' initial inventory binding')
 req(strict_equal(value['final_inventory'],observations[-1]),label+' final inventory binding')
 observed_span_ns=times[-1]-times[0]
 minimum_span=REGISTRY['artifacts']['runtime-init-environment.json']['stable_inventory_min_span_ns']
 req(
  type(value['observed_span_ns']) is int
  and value['observed_span_ns']==observed_span_ns,
  label+' observed span binding',
 )
 req(observed_span_ns>=minimum_span,label+' stable observation window')
 req(value['residue_container_ids']==[] and value['residue_cleanups']==[],label+' residue')
 req(value['residue_found'] is False and value['stable_empty'] is True,label+' stable empty')
 req(value['cleanup_succeeded'] is True and value['pass'] is True,label+' verdict')
 return times[0],times[-1]

def runtime_init_raw_state(info):
 state=info.get('State') if type(info.get('State')) is dict else {}
 value={
  'status':state.get('Status'),'running':state.get('Running'),
  'restarting':state.get('Restarting'),'dead':state.get('Dead'),
  'oom_killed':state.get('OOMKilled'),'pid':state.get('Pid'),
  'exit_code':state.get('ExitCode'),'error':state.get('Error'),
  'restart_count':info.get('RestartCount'),
 }
 value['pass']=(
  value['status']=='running' and value['running'] is True
  and value['restarting'] is False and value['dead'] is False
  and value['oom_killed'] is False and type(value['pid']) is int
  and value['pid']>0 and type(value['exit_code']) is int
  and value['exit_code']==0 and value['error']==''
  and type(value['restart_count']) is int and value['restart_count']==0
 )
 return value

def validate_runtime_init_inspect_command(value,container_id,label):
 exact_object(value,{'command','returncode','stdout','stderr','error','sha256'},label)
 req(strict_equal(value['command'],['docker','container','inspect',container_id]),label+' command')
 req(type(value['returncode']) is int and value['returncode']==0,label+' return code')
 req(type(value['stdout']) is str and type(value['stderr']) is str,label+' command streams')
 req(value['stderr']=='' and value['error'] is None,label+' command result')
 wanted_hash=hashlib.sha256((value['stdout']+'\0'+value['stderr']).encode()).hexdigest()
 req(value['sha256']==wanted_hash,label+' command digest')
 try:items=loads_json(value['stdout'])
 except Exception as error:raise ContractError(label+' invalid JSON: '+str(error)) from error
 req(type(items) is list and len(items)==1 and type(items[0]) is dict,label+' result cardinality')
 return items[0]

def runtime_init_raw_inspect(info,label):
 req(type(info.get('Config')) is dict,label+' raw config object')
 req(type(info.get('HostConfig')) is dict,label+' raw host config object')
 req(type(info.get('State')) is dict,label+' raw state object')
 req(type(info.get('Mounts')) is list,label+' raw mounts list')
 req(type(info.get('NetworkSettings')) is dict,label+' raw network object')
 config=info['Config'];host=info['HostConfig']
 req(type(config.get('Labels')) is dict,label+' raw labels object')
 labels=config['Labels']
 probe_labels={
  key:value for key,value in labels.items()
  if type(key) is str and key.startswith('go-edge-runtime.')
 }
 environment_entries=[
  item for item in (config.get('Env') or [])
  if type(item) is str and item.startswith('EDGE_RUNTIME_LOOPBACK_POLICY=')
 ]
 environment={item.split('=',1)[0]:item.split('=',1)[1] for item in environment_entries}
 mounts=info['Mounts']
 selected=[
  item for item in mounts
  if type(item) is dict and item.get('Destination')=='/app/functions'
 ]
 mount=None
 if len(selected)==1:
  mount={
   'type':selected[0].get('Type'),'source':selected[0].get('Source'),
   'destination':selected[0].get('Destination'),'mode':selected[0].get('Mode'),
   'rw':selected[0].get('RW'),'propagation':selected[0].get('Propagation'),
  }
 network=info['NetworkSettings']
 req(type(network.get('Ports')) is dict,label+' raw ports object')
 bindings=network['Ports']
 published=bindings.get('9000/tcp')
 binding=published[0] if type(published) is list and len(published)==1 and type(published[0]) is dict else {}
 return {
  'identity':{
   'container_id':info.get('Id'),'name':info.get('Name'),'image':info.get('Image'),
   'config_image':config.get('Image'),
  },
  'command':config.get('Cmd'),'environment_entries':environment_entries,
  'environment':environment,'probe_labels':probe_labels,'init':host.get('Init'),
  'limits':{
   'nano_cpus':host.get('NanoCpus'),'memory_bytes':host.get('Memory'),
   'pids_limit':host.get('PidsLimit'),'cap_add':host.get('CapAdd') or [],
  },
  'mount':mount,
  'port':{
   'container_port':'9000/tcp','host_ip':binding.get('HostIp'),
   'host_port':binding.get('HostPort'),
  },
  'state':runtime_init_raw_state(info),
 }

def validate_runtime_init_state(value,label,observed=False,inspect_target=None):
 keys={
  'status','running','restarting','dead','oom_killed','pid','exit_code',
  'error','restart_count','pass',
 }
 if observed:keys|={'observed_at','observed_at_ns'}
 if inspect_target is not None:keys.add('inspect_command')
 exact_object(value,keys,label)
 when=None
 if observed:when=runtime_init_ns_time(value['observed_at'],value['observed_at_ns'],label)
 req(value['status']=='running' and value['running'] is True,label+' running state')
 req(value['restarting'] is False and value['dead'] is False,label+' terminal state')
 req(value['oom_killed'] is False,label+' OOM state')
 req(type(value['pid']) is int and value['pid']>0,label+' PID')
 req(type(value['exit_code']) is int and value['exit_code']==0,label+' exit code')
 req(value['error']=='' and type(value['restart_count']) is int and value['restart_count']==0,label+' error/restart')
 req(value['pass'] is True,label+' pass')
 if inspect_target is not None:
  info=validate_runtime_init_inspect_command(value['inspect_command'],inspect_target,label+'.inspect_command')
  req(info.get('Id')==inspect_target,label+' raw inspect identity')
  derived={key:value[key] for key in (
   'status','running','restarting','dead','oom_killed','pid','exit_code',
   'error','restart_count','pass',
  )}
  req(strict_equal(runtime_init_raw_state(info),derived),label+' raw state binding')
 return when

def validate_runtime_init_inspect(value,runtime,image,container_id,name,labels,label):
 exact_object(value,{
  'observed_at','observed_at_ns','inspect_command','identity','command','environment_entries',
  'environment','probe_labels','init','limits','mount','port','state',
  'mismatches','pass',
 },label)
 observed=runtime_init_ns_time(value['observed_at'],value['observed_at_ns'],label)
 raw=runtime_init_raw_inspect(
  validate_runtime_init_inspect_command(value['inspect_command'],container_id,label+'.inspect_command'),
  label,
 )
 exact_object(value['identity'],{'container_id','name','image','config_image'},label+'.identity')
 req(strict_equal(value['identity'],{
  'container_id':container_id,'name':'/'+name,'image':image,'config_image':image,
 }),label+' identity')
 req(strict_equal(value['command'],['start','--main-service','/app/functions/runtime-init/main']),label+' command')
 wanted_environment={'EDGE_RUNTIME_LOOPBACK_POLICY':'required'} if runtime=='go' else {}
 wanted_entries=['EDGE_RUNTIME_LOOPBACK_POLICY=required'] if runtime=='go' else []
 wanted_cap_add=['NET_ADMIN'] if runtime=='go' else []
 req(strict_equal(value['environment_entries'],wanted_entries),label+' selected environment entries')
 req(strict_equal(value['environment'],wanted_environment),label+' selected environment')
 req(strict_equal(value['probe_labels'],labels),label+' labels')
 req(value['init'] is True,label+' init')
 req(strict_equal(value['limits'],{
  'nano_cpus':2000000000,'memory_bytes':1073741824,'pids_limit':256,
  'cap_add':wanted_cap_add,
 }),label+' limits/capabilities')
 req(strict_equal(value['mount'],{
  'type':'bind','source':str((ROOT/'integration/functions').resolve()),
  'destination':'/app/functions','mode':'ro','rw':False,'propagation':'rprivate',
 }),label+' fixture mount')
 exact_object(value['port'],{'container_port','host_ip','host_port'},label+'.port')
 req(value['port']['container_port']=='9000/tcp' and value['port']['host_ip']=='127.0.0.1',label+' port binding')
 host_port=value['port']['host_port']
 req(type(host_port) is str and host_port.isdigit() and 1<=int(host_port)<=65535,label+' host port')
 validate_runtime_init_state(value['state'],label+'.state')
 for field in (
  'identity','command','environment_entries','environment','probe_labels','init',
  'limits','mount','port','state',
 ):
  req(strict_equal(value[field],raw[field]),label+' raw '+field+' binding')
 req(value['mismatches']==[] and value['pass'] is True,label+' inspect result')
 return observed

def runtime_init_absence_stderr(target):
 messages={
  'Error: No such object: '+target,
  'Error: No such container: '+target,
  'Error response from daemon: No such object: '+target,
  'Error response from daemon: No such container: '+target,
 }
 return messages|{message+'\n' for message in messages}

def validate_runtime_init_absence(value,kind,target,label):
 exact_object(value,{
  'target_kind','target','command','observed_at','observed_at_ns','returncode',
  'stdout','stderr','error','error_type','outcome','pass',
 },label)
 req(value['target_kind']==kind and value['target']==target,label+' target binding')
 req(strict_equal(value['command'],['docker','container','inspect',target]),label+' command')
 observed=runtime_init_ns_time(value['observed_at'],value['observed_at_ns'],label)
 req(type(value['returncode']) is int and value['returncode']==1,label+' return code')
 req(value['stdout'] in ('','[]\n'),label+' inspect stdout allowlist')
 req(type(value['stderr']) is str and value['stderr'] in runtime_init_absence_stderr(target),label+' typed Docker absence')
 req(value['error'] is None and value['error_type']=='NoSuchContainer',label+' error type')
 req(value['outcome']=='absent' and value['pass'] is True,label+' absence result')
 return observed

def validate_runtime_init_removal(removal,container_id,label):
 exact_object(removal,{
  'target_kind','target','command','observed_at','observed_at_ns','returncode',
  'stdout','stderr','error','pass',
 },label)
 req(removal['target_kind']=='container-id' and removal['target']==container_id,label+' remove target')
 req(strict_equal(removal['command'],['docker','rm','-f',container_id]),label+' command')
 observed=runtime_init_ns_time(removal['observed_at'],removal['observed_at_ns'],label)
 req(type(removal['returncode']) is int and removal['returncode']==0,label+' remove return code')
 req(removal['stdout']==container_id+'\n' and removal['stderr']=='' and removal['error'] is None,label+' remove output')
 req(removal['pass'] is True,label+' remove pass')
 return observed

def validate_runtime_init_cleanup(value,container_id,name,labels,label):
 exact_object(value,{
  'started_at','started_at_ns','finished_at','finished_at_ns','rm',
  'id_absence','name_absence','label_absence','pass',
 },label)
 started=runtime_init_ns_time(value['started_at'],value['started_at_ns'],label+'.started')
 removed=validate_runtime_init_removal(value['rm'],container_id,label+'.rm')
 id_absent=validate_runtime_init_absence(value['id_absence'],'container-id',container_id,label+'.id_absence')
 name_absent=validate_runtime_init_absence(value['name_absence'],'container-name',name,label+'.name_absence')
 labels_absent=validate_runtime_init_inventory(value['label_absence'],labels,label+'.label_absence')
 finished=runtime_init_ns_time(value['finished_at'],value['finished_at_ns'],label+'.finished')
 req(started<removed<id_absent<name_absent<labels_absent<finished,label+' evidence order')
 req(value['pass'] is True,label+' pass')
 return started,finished

def runtime_init_log_findings(stdout,stderr):
 findings=[]
 streams=(
  ('stdout',stdout),('stderr',stderr),
  ('stdout+stderr',stdout+stderr),('stderr+stdout',stderr+stdout),
 )
 for source,content in streams:
  findings.extend(
   source+':'+line for line in content.splitlines()
   if RUNTIME_INIT_LOG_ERROR.search(line)
  )
 return findings

def validate_runtime_init_logs(value,container_id,label):
 exact_object(value,{
  'command','observed_at','observed_at_ns','returncode','stdout','stderr',
  'error','sha256','unexpected_lines','pass',
 },label)
 req(strict_equal(value['command'],['docker','logs',container_id]),label+' command')
 observed=runtime_init_ns_time(value['observed_at'],value['observed_at_ns'],label)
 req(type(value['returncode']) is int and value['returncode']==0 and value['error'] is None,label+' command result')
 req(type(value['stdout']) is str and type(value['stderr']) is str,label+' output types')
 wanted_hash=hashlib.sha256((value['stdout']+'\0'+value['stderr']).encode()).hexdigest()
 req(value['sha256']==wanted_hash,label+' log digest')
 unexpected=runtime_init_log_findings(value['stdout'],value['stderr'])
 req(value['unexpected_lines']==unexpected and unexpected==[],label+' unexpected runtime log')
 req(value['pass'] is True,label+' pass')
 return observed

def runtime_init_launch_command(runtime,name,labels,image):
 hardening=[]
 if runtime=='go':
  hardening=['--cap-add','NET_ADMIN','-e','EDGE_RUNTIME_LOOPBACK_POLICY=required']
 return [
  'docker','run','-d','--init','--name',name,
  *(part for key,value in sorted(labels.items()) for part in ('--label',key+'='+value)),
  '--cpus','2','--memory','1g','--pids-limit','256',*hardening,
  '-p','127.0.0.1::9000',
  '-v',str((ROOT/'integration/functions').resolve())+':/app/functions:ro',
  image,'start','--main-service','/app/functions/runtime-init/main',
 ]

def validate_runtime_init_launch(value,runtime,name,labels,image,container_id,label):
 exact_object(value,{
  'command','observed_at','observed_at_ns','returncode','stdout','stderr',
  'error','container_id','pass',
 },label)
 req(strict_equal(value['command'],runtime_init_launch_command(runtime,name,labels,image)),label+' command')
 observed=runtime_init_ns_time(value['observed_at'],value['observed_at_ns'],label)
 req(type(value['returncode']) is int and value['returncode']==0,label+' return code')
 req(value['stdout']==container_id+'\n' and value['stderr']=='' and value['error'] is None,label+' output')
 req(value['container_id']==container_id and value['pass'] is True,label+' container binding')
 return observed

def validate_runtime_init_name_probe(value,runtime,image,name,labels,label):
 exact_object(value,{
  'target_kind','target','command','observed_at','observed_at_ns','returncode',
  'stdout','stderr','error','container_id','error_type','outcome','pass',
  'expected_runtime','expected_image','expected_labels','observed_identity',
  'observed_command','observed_environment_entries','observed_environment',
  'observed_probe_labels','ownership_mismatches','owned',
 },label)
 req(value['expected_runtime']==runtime and value['expected_image']==image,label+' expected runtime/image')
 req(strict_equal(value['expected_labels'],labels),label+' expected labels')
 req(value['target_kind']=='container-name' and value['target']==name,label+' target')
 req(strict_equal(value['command'],['docker','container','inspect',name]),label+' command')
 observed=runtime_init_ns_time(value['observed_at'],value['observed_at_ns'],label)
 req(type(value['returncode']) is int and value['returncode']==1,label+' return code')
 req(value['stdout'] in ('','[]\n') and value['stderr'] in runtime_init_absence_stderr(name),label+' typed absence')
 req(value['error'] is None and value['container_id'] is None,label+' result')
 req(
  value['observed_identity'] is None and value['observed_command'] is None
  and value['observed_environment_entries'] is None
  and value['observed_environment'] is None
  and value['observed_probe_labels'] is None,
  label+' absent observed ownership evidence',
 )
 req(value['ownership_mismatches']==[] and value['owned'] is False,label+' absent ownership verdict')
 req(value['error_type']=='NoSuchContainer' and value['outcome']=='absent' and value['pass'] is True,label+' verdict')
 return observed

def validate_runtime_init_recovery(value,runtime,image,name,labels,label):
 exact_object(value,{
  'started_at','started_at_ns','finished_at','finished_at_ns','name_probe',
  'name_cleanup','label_inventory','pass',
 },label)
 started=runtime_init_ns_time(value['started_at'],value['started_at_ns'],label+'.started')
 probed=validate_runtime_init_name_probe(
  value['name_probe'],runtime,image,name,labels,label+'.name_probe',
 )
 req(value['name_cleanup'] is None,label+' unexpected name recovery cleanup')
 inventory_started,inventory_finished=validate_runtime_init_stable_inventory(
  value['label_inventory'],labels,label+'.label_inventory',
 )
 finished=runtime_init_ns_time(value['finished_at'],value['finished_at_ns'],label+'.finished')
 req(started<probed<inventory_started<inventory_finished<finished,label+' evidence order')
 req(value['pass'] is True,label+' pass')
 return started,finished

def validate_runtime_init_environment(value,manifest,label):
 schema_version=REGISTRY['artifacts']['runtime-init-environment.json']['schema_version']
 req(type(value['schema_version']) is int and value['schema_version']==schema_version,label+' schema version')
 run_id=value['run_id']
 req(type(run_id) is str and re.fullmatch(r'\d{8}T\d{6}Z-[0-9a-f]{12}',run_id) is not None,label+' run ID')
 producer_pid=value['producer_pid']
 req(type(producer_pid) is int and producer_pid>0,label+' producer PID')
 req(value['purpose']==RUNTIME_INIT_PURPOSE,label+' purpose')
 req(strict_equal(value['probe_label'],RUNTIME_INIT_GLOBAL_LABEL),label+' global label')
 req(type(value['cpus']) is int and value['cpus']==2 and value['memory']=='1g',label+' CPU/memory')
 req(type(value['memory_bytes']) is int and value['memory_bytes']==1073741824,label+' memory bytes')
 req(type(value['pids_limit']) is int and value['pids_limit']==256,label+' PID limit')
 wanted_images={runtime:expected_id(manifest['images'],runtime) for runtime in ('native','go')}
 req(strict_equal(value['images'],wanted_images),label+' immutable images')
 started=runtime_init_ns_time(value['started_at'],value['started_at_ns'],label+'.started')
 initial_started,initial_finished=validate_runtime_init_stable_inventory(
  value['initial_inventory'],RUNTIME_INIT_GLOBAL_LABEL,label+'.initial_inventory',
 )
 req(started<initial_started<initial_finished,label+' initial inventory order')
 req(value['signals']==[] and value['error'] is None and value['pass'] is True,label+' verdict/signals')
 containers=value['containers']
 req(type(containers) is list and len(containers)==2,label+' container count')
 req([row.get('runtime') for row in containers]==['native','go'],label+' runtime order')
 token=run_id.rsplit('-',1)[-1]
 ids=[];names=[];prior=initial_finished
 for row in containers:
  runtime=row['runtime'];row_label=label+'.containers.'+runtime
  exact_object(row,{
   'runtime','producer_pid','name','labels','container_id','image',
   'started_at','started_at_ns','finished_at','finished_at_ns','launch',
   'inspect','readiness_attempts','final_state','logs','cleanup','recovery',
   'error','pass',
  },row_label)
  image=wanted_images[runtime];container_id=row['container_id'];name=row['name']
  req(row['producer_pid']==producer_pid and type(row['producer_pid']) is int,row_label+' producer PID binding')
  req(type(container_id) is str and re.fullmatch(r'[0-9a-f]{64}',container_id) is not None,row_label+' container ID')
  wanted_name='go-edge-runtime-init-'+runtime+'-'+str(producer_pid)+'-'+token
  req(name==wanted_name,row_label+' name/run/PID binding')
  wanted_labels={
   'go-edge-runtime.probe':'runtime-init-paired-v2',
   'go-edge-runtime.run':run_id,
   'go-edge-runtime.runtime':runtime,
  }
  req(strict_equal(row['labels'],wanted_labels),row_label+' labels')
  req(row['image']==image,row_label+' image')
  row_started=runtime_init_ns_time(row['started_at'],row['started_at_ns'],row_label+'.started')
  launch=validate_runtime_init_launch(row['launch'],runtime,name,wanted_labels,image,container_id,row_label+'.launch')
  inspected=validate_runtime_init_inspect(row['inspect'],runtime,image,container_id,name,wanted_labels,row_label+'.inspect')
  req(type(row['readiness_attempts']) is int and 1<=row['readiness_attempts']<=1000,row_label+' readiness attempts')
  final_state=validate_runtime_init_state(
   row['final_state'],row_label+'.final_state',observed=True,
   inspect_target=container_id,
  )
  req(row['final_state']['pid']==row['inspect']['state']['pid'],row_label+' PID stability')
  logged=validate_runtime_init_logs(row['logs'],container_id,row_label+'.logs')
  cleanup_started,cleanup_finished=validate_runtime_init_cleanup(
   row['cleanup'],container_id,name,wanted_labels,row_label+'.cleanup',
  )
  recovery_started,recovery_finished=validate_runtime_init_recovery(
   row['recovery'],runtime,image,name,wanted_labels,row_label+'.recovery',
  )
  row_finished=runtime_init_ns_time(row['finished_at'],row['finished_at_ns'],row_label+'.finished')
  req(prior<row_started<launch<inspected<final_state<logged<cleanup_started<cleanup_finished<recovery_started<recovery_finished<row_finished,row_label+' evidence order')
  req(row['error'] is None and row['pass'] is True,row_label+' verdict')
  prior=row_finished
  ids.append(container_id);names.append(name)
 req(len(set(ids))==2 and len(set(names))==2,label+' unique container identities')
 cleanup_started,cleanup_finished=validate_runtime_init_stable_inventory(
  value['cleanup'],RUNTIME_INIT_GLOBAL_LABEL,label+'.cleanup',
 )
 finished=runtime_init_ns_time(value['finished_at'],value['finished_at_ns'],label+'.finished')
 req(prior<cleanup_started<cleanup_finished<finished,label+' final cleanup order')

def validate_runtime_init_crypto_stress(value,manifest,label):
 image=expected_id(manifest['images'],'go')
 registry=REGISTRY['artifacts']['runtime-init-crypto-stress.json']
 policy={
  'trials':128,'batch_size':8,'batches':16,'pid_samples_per_batch':9,'cpus':2,
  'memory_bytes':1073741824,'pids_limit':256,
  'readiness_deadline_seconds':15,'request_timeout_seconds':30,
  'command_timeout_seconds':30,'recovery_attempts':20,
  'recovery_interval_milliseconds':100,'sweep_max_observations':40,
  'sweep_required_empty_observations':20,
  'sweep_minimum_span_ns':registry['stable_inventory_min_span_ns'],
  'process_count_source':'docker top -eo pid',
  'loopback_policy':'required','container_init':True,
  'probe_label':'go-edge-runtime.probe=runtime-init-crypto-v1',
 }
 command_fields={'returncode','stdout','stderr','error','timeout_seconds','stdout_sha256'}
 inspect_command_fields=command_fields|{'target'}
 log_pattern=re.compile(
  r'\bpanic(?:ked)?\b|panicked\s+at|\bfatal(?:\s+error)?\b|'
  r'\boom(?:killed)?\b|out\s+of\s+memory|segmentation\s+fault|'
  r'\bsegfault\b|uncaught|\bruntime\s+failed\b|'
  r'worker\s+boot(?:strap)?\s+(?:error|failed|failure)|'
  r'failed\s+to\s+(?:boot|bootstrap)|bootstrap\s+(?:error|failed|failure)',
  re.IGNORECASE,
 )
 def ns_time(text,nanos,item_label):
  req(type(text) is str and type(nanos) is int,item_label+' timestamp types')
  match=re.fullmatch(r'(\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d)\.(\d{9})Z',text)
  req(match is not None,item_label+' nanosecond timestamp')
  try:seconds=int(dt.datetime.strptime(match.group(1),'%Y-%m-%dT%H:%M:%S').replace(tzinfo=dt.timezone.utc).timestamp())
  except ValueError as error:raise ContractError(item_label+' bad timestamp '+repr(text)) from error
  req(nanos==seconds*1000000000+int(match.group(2)),item_label+' timestamp/ns mismatch')
  return nanos
 def completed_command(record,item_label,target=None):
  exact_object(record,inspect_command_fields if target is not None else command_fields,item_label)
  if target is not None:req(record['target']==target,item_label+' target binding')
  req(type(record['returncode']) is int and record['returncode']==0,item_label+' return code')
  req(type(record['stdout']) is str and type(record['stderr']) is str,item_label+' command streams')
  req(record['error'] is None,item_label+' command error')
  req(type(record['timeout_seconds']) is int and record['timeout_seconds']==policy['command_timeout_seconds'],item_label+' timeout policy')
  req(type(record['stdout_sha256']) is str and record['stdout_sha256']==hashlib.sha256(record['stdout'].encode()).hexdigest(),item_label+' stdout hash')
  return record['stdout']
 def parse_inspect_command(record,target,item_label):
  stdout=completed_command(record,item_label,target)
  req(record['stderr']=='',item_label+' stderr')
  try:items=loads_json(stdout)
  except Exception as error:raise ContractError(item_label+' invalid JSON: '+str(error)) from error
  req(type(items) is list and len(items)==1 and type(items[0]) is dict,item_label+' result cardinality')
  return items[0]
 def label_command(record,filters,ids,item_label):
  exact_object(record,{'filters','returncode','stdout','stderr','error','timeout_seconds','container_ids','pass'},item_label)
  req(strict_equal(record['filters'],filters),item_label+' filters')
  req(type(record['returncode']) is int and record['returncode']==0 and record['stderr']=='' and record['error'] is None,item_label+' command result')
  req(type(record['timeout_seconds']) is int and record['timeout_seconds']==policy['command_timeout_seconds'],item_label+' timeout policy')
  req(strict_equal(record['container_ids'],ids),item_label+' ID binding')
  stdout_ids=[item for item in record['stdout'].splitlines() if item]
  req(len(stdout_ids)==len(set(stdout_ids)) and sorted(stdout_ids)==ids,item_label+' stdout binding')
  req(record['pass'] is True,item_label+' pass')
 def inventory(record,item_label):
  exact_object(record,{'label','observed_at','observed_at_ns','command','container_ids'},item_label)
  req(record['label']==policy['probe_label'],item_label+' label')
  observed_ns=ns_time(record['observed_at'],record['observed_at_ns'],item_label)
  ids=record['container_ids']
  req(type(ids) is list and len(ids)==len(set(ids)),item_label+' duplicate/non-list IDs')
  req(all(type(item) is str and re.fullmatch(r'[0-9a-f]{64}',item) for item in ids),item_label+' malformed ID')
  label_command(record['command'],[policy['probe_label']],ids,item_label+'.command')
  return observed_ns
 def stable_sweep(record,scope,filters,item_label):
  exact_object(record,{
   'scope','filters','max_observations','required_empty_observations',
   'minimum_span_ns','observations','cleanup_verification',
   'residue_container_ids','residue_cleanups','residue_found','stable_empty',
   'cleanup_succeeded','pass',
  },item_label)
  req(record['scope']==scope and strict_equal(record['filters'],filters),item_label+' scope/filters')
  req(type(record['max_observations']) is int and record['max_observations']==policy['sweep_max_observations'],item_label+' observation bound')
  req(type(record['required_empty_observations']) is int and record['required_empty_observations']==policy['sweep_required_empty_observations'],item_label+' empty observation policy')
  req(type(record['minimum_span_ns']) is int and record['minimum_span_ns']==policy['sweep_minimum_span_ns'],item_label+' minimum span policy')
  observations=record['observations']
  req(type(observations) is list and len(observations)==policy['sweep_required_empty_observations'],item_label+' observation count')
  previous=None;times=[]
  for index,observation in enumerate(observations,1):
   observation_label=item_label+'.observation '+str(index)
   exact_object(observation,{'attempt','observed_at','observed_at_ns','inventory'},observation_label)
   req(type(observation['attempt']) is int and observation['attempt']==index,observation_label+' attempt')
   observed=ns_time(observation['observed_at'],observation['observed_at_ns'],observation_label)
   if previous is not None:req(previous<observed,observation_label+' order')
   previous=observed;times.append(observed)
   label_command(observation['inventory'],filters,[],observation_label+'.inventory')
  req(times[-1]-times[0]>=policy['sweep_minimum_span_ns'],item_label+' observation span')
  req(record['cleanup_verification'] is None,item_label+' unexpected cleanup verification')
  req(record['residue_container_ids']==[] and record['residue_cleanups']==[],item_label+' residue')
  req(record['residue_found'] is False and record['stable_empty'] is True,item_label+' stable empty')
  req(record['cleanup_succeeded'] is True and record['pass'] is True,item_label+' verdict')
  return times[0],times[-1]
 def absence(record,target_type,target,item_label):
  exact_object(record,{'target_type','target','returncode','stdout','stderr','error','timeout_seconds','error_kind','absent'},item_label)
  req(record['target_type']==target_type and record['target']==target,item_label+' target binding')
  req(type(record['returncode']) is int and record['returncode']==1,item_label+' return code')
  req(record['stdout'] in {'','[]\n'} and type(record['stderr']) is str,item_label+' command streams')
  req(record['error'] is None,item_label+' command error')
  req(type(record['timeout_seconds']) is int and record['timeout_seconds']==policy['command_timeout_seconds'],item_label+' timeout policy')
  error_lines={
   f'Error: No such object: {target}',f'Error: No such container: {target}',
   f'Error response from daemon: No such object: {target}',
   f'Error response from daemon: No such container: {target}',
  }
  errors=error_lines|{value+'\n' for value in error_lines}
  req(record['stderr'] in errors and record['error_kind']=='no-such-container' and record['absent'] is True,item_label+' typed absence')
 def healthy_state(record,item_label,with_time=False,with_inspect=False):
  fields={'running','oom_killed','restarting','pid','exit_code','error','restart_count'}
  if with_time:fields|={'observed_at','observed_at_ns'}
  if with_inspect:fields.add('inspect_command')
  exact_object(record,fields,item_label)
  if with_time:ns_time(record['observed_at'],record['observed_at_ns'],item_label)
  req(record['running'] is True and record['oom_killed'] is False and record['restarting'] is False,item_label+' running/OOM/restarting')
  req(type(record['pid']) is int and record['pid']>0,item_label+' PID')
  req(type(record['exit_code']) is int and record['exit_code']==0,item_label+' exit code')
  req(type(record['error']) is str and record['error']=='' and type(record['restart_count']) is int and record['restart_count']==0,item_label+' error/restart')
 def raw_state(info,item_label):
  state=info.get('State') or {}
  raw={
   'running':state.get('Running'),'oom_killed':state.get('OOMKilled'),
   'restarting':state.get('Restarting'),'pid':state.get('Pid'),
   'exit_code':state.get('ExitCode'),'error':state.get('Error'),
   'restart_count':info.get('RestartCount'),
  }
  healthy_state(raw,item_label)
  return raw
 def inspect_binding(info,evidence,item_label):
  config=info.get('Config') or {};host=info.get('HostConfig') or {};state=raw_state(info,item_label+'.raw_state')
  labels=config.get('Labels') or {}
  env={}
  for item in config.get('Env') or []:
   if type(item) is str and '=' in item:
    key,item_value=item.split('=',1)
    if key=='EDGE_RUNTIME_LOOPBACK_POLICY':env[key]=item_value
  mounts=[item for item in (info.get('Mounts') or []) if item.get('Destination')=='/app/functions']
  ports=((info.get('NetworkSettings') or {}).get('Ports') or {}).get('9000/tcp')
  req(info.get('Id')==evidence['container_id'] and info.get('Name')==evidence['name'] and info.get('Image')==evidence['image_id'],item_label+' raw identity binding')
  req(config.get('Image')==evidence['config_image'] and strict_equal(config.get('Cmd'),evidence['command']) and host.get('Init') is evidence['init'],item_label+' raw config binding')
  req(strict_equal({key:labels.get(key) for key in evidence['labels']},evidence['labels']),item_label+' raw labels binding')
  req(strict_equal(env,evidence['environment']),item_label+' raw environment binding')
  req(len(mounts)==1 and strict_equal({
   'type':mounts[0].get('Type'),'source':mounts[0].get('Source'),
   'destination':mounts[0].get('Destination'),'mode':mounts[0].get('Mode'),
   'rw':mounts[0].get('RW'),
  },evidence['mount']),item_label+' raw mount binding')
  req(type(ports) is list and len(ports)==1 and strict_equal({
   'container_port':'9000/tcp','host_ip':ports[0].get('HostIp'),
   'host_port':ports[0].get('HostPort'),
  },evidence['port']),item_label+' raw port binding')
  req(strict_equal({
   'nano_cpus':host.get('NanoCpus'),'memory_bytes':host.get('Memory'),
   'pids_limit':host.get('PidsLimit'),'cap_add':host.get('CapAdd') or [],
  },evidence['limits']),item_label+' raw limits binding')
  req(strict_equal(state,evidence['state']),item_label+' raw state binding')
 def uuid4(value_to_check):
  return type(value_to_check) is str and re.fullmatch(r'[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}',value_to_check) is not None
 def log_findings(stdout,stderr):
  findings=[]
  for source,content in (('stdout',stdout),('stderr',stderr),('stdout+stderr',stdout+stderr),('stderr+stdout',stderr+stdout)):
   findings.extend(source+':'+line for line in content.splitlines() if log_pattern.search(line))
  return findings
 exact_object(value,{
  'schema','status','run_id','producer_pid','interrupted_by','started_at','started_at_ns',
  'finished_at','finished_at_ns','image','image_inspect','policy','source_sha256',
  'initial_inventory','initial_residue_cleanup','batches','trials','summary',
  'final_sweep','final_inventory',
 },label)
 req(value['schema']=='go-edge-runtime-init-crypto-stress-v'+str(registry['schema_version']) and value['status']=='passed',label+' schema/status')
 run_id=value['run_id'];req(type(run_id) is str and re.fullmatch(r'\d{8}T\d{6}Z-[0-9a-f]{12}',run_id) is not None,label+' run ID')
 producer_pid=value['producer_pid'];req(type(producer_pid) is int and producer_pid>0,label+' producer PID')
 req(value['interrupted_by'] is None,label+' interrupted signal')
 req(value['image']==image,label+' immutable Go image')
 image_raw=completed_command(value['image_inspect'],label+'.image_inspect')
 req(value['image_inspect']['stderr']=='',label+'.image_inspect stderr')
 try:image_items=loads_json(image_raw)
 except Exception as error:raise ContractError(label+'.image_inspect invalid JSON: '+str(error)) from error
 req(type(image_items) is list and len(image_items)==1 and type(image_items[0]) is dict and image_items[0].get('Id')==image,label+' image inspect binding')
 req(strict_equal(value['policy'],policy),label+' policy')
 started_ns=ns_time(value['started_at'],value['started_at_ns'],label+'.started')
 finished_ns=ns_time(value['finished_at'],value['finished_at_ns'],label+'.finished')
 req(started_ns<finished_ns,label+' reversed times')
 compact=value['started_at'][:19].replace('-','').replace(':','')+'Z';req(run_id.startswith(compact+'-'),label+' run ID/start binding')
 initial=value['initial_inventory'];initial_ns=inventory(initial,label+'.initial_inventory')
 req(initial['container_ids']==[],label+' initial residue')
 req(value['initial_residue_cleanup']==[],label+' initial residue cleanup must be empty')
 req(started_ns<=initial_ns,label+' initial inventory predates run')
 batches=value['batches'];trials=value['trials']
 req(type(batches) is list and len(batches)==16,label+' batch count')
 req(type(trials) is list and len(trials)==128,label+' trial count')
 wanted=runtime_init_contract.expected('crypto')
 seen_containers=set();seen_instances=set();seen_nonces=set();all_samples=[];all_unexpected=[]
 previous_batch_finished=initial_ns
 trials_by_number={row.get('trial'):row for row in trials if type(row) is dict and type(row.get('trial')) is int}
 req(set(trials_by_number)==set(range(1,129)) and len(trials_by_number)==len(trials),label+' trial identity set')
 for index,batch in enumerate(batches,1):
  batch_label=f'{label} batch {index}'
  exact_object(batch,{
   'batch','run_id','producer_pid','name','first_trial','scheduled_trials',
   'started_at','started_at_ns','finished_at','finished_at_ns','container_id',
   'image','launch','launch_recovery','inspect','readiness_attempts','pid_samples',
   'final_state','logs','logs_stdout','logs_stderr','logs_returncode','logs_error',
   'logs_timeout_seconds','logs_sha256','unexpected_log_lines','cleanup','pass',
  },batch_label)
  req(type(batch['batch']) is int and batch['batch']==index and type(batch['first_trial']) is int and batch['first_trial']==((index-1)*8)+1 and type(batch['scheduled_trials']) is int and batch['scheduled_trials']==8,batch_label+' schedule')
  req(batch['run_id']==run_id and type(batch['producer_pid']) is int and batch['producer_pid']==producer_pid,batch_label+' run/PID binding')
  token=run_id.rsplit('-',1)[1];expected_name=f'go-edge-init-crypto-{producer_pid}-{token}-{index:02d}'
  req(batch['name']==expected_name,batch_label+' name binding')
  container=batch['container_id'];req(type(container) is str and re.fullmatch(r'[0-9a-f]{64}',container) is not None and container not in seen_containers,batch_label+' container ID');seen_containers.add(container)
  req(batch['image']==image,batch_label+' image')
  launch_stdout=completed_command(batch['launch'],batch_label+'.launch')
  req(batch['launch']['stderr']=='' and launch_stdout in {container,container+'\n'},batch_label+' launch identity')
  recovery=batch['launch_recovery'];exact_object(recovery,{'attempted','attempts','container_id','pass'},batch_label+'.launch_recovery')
  req(recovery['attempted'] is False and recovery['attempts']==[] and recovery['container_id'] is None and recovery['pass'] is True,batch_label+' unexpected launch recovery')
  batch_started=ns_time(batch['started_at'],batch['started_at_ns'],batch_label+'.started');batch_finished=ns_time(batch['finished_at'],batch['finished_at_ns'],batch_label+'.finished')
  req(previous_batch_finished<batch_started<batch_finished<=finished_ns,batch_label+' ordered time window');previous_batch_finished=batch_finished
  inspect=batch['inspect'];exact_object(inspect,{
   'observed_at','observed_at_ns','inspect_command','container_id','name','image_id','config_image',
   'command','init','labels','environment','mount','port','limits','state',
  },batch_label+'.inspect')
  inspect_ns=ns_time(inspect['observed_at'],inspect['observed_at_ns'],batch_label+'.inspect')
  req(batch_started<=inspect_ns<=batch_finished,batch_label+' inspect time')
  req(inspect['container_id']==container and inspect['name']=='/'+expected_name,batch_label+' inspect identity')
  req(inspect['image_id']==image and inspect['config_image']==image,batch_label+' inspect image')
  req(strict_equal(inspect['command'],['start','--main-service','/app/functions/runtime-init/main']) and inspect['init'] is True,batch_label+' command/init')
  req(strict_equal(inspect['labels'],{
   'go-edge-runtime.probe':'runtime-init-crypto-v1','go-edge-runtime.run':run_id,
   'go-edge-runtime.batch':str(index),
  }),batch_label+' labels')
  req(strict_equal(inspect['environment'],{'EDGE_RUNTIME_LOOPBACK_POLICY':'required'}),batch_label+' environment')
  req(strict_equal(inspect['mount'],{
   'type':'bind','source':str((ROOT/'integration/functions').resolve()),
   'destination':'/app/functions','mode':'ro','rw':False,
  }),batch_label+' mount')
  port=inspect['port'];exact_object(port,{'container_port','host_ip','host_port'},batch_label+'.port')
  req(port['container_port']=='9000/tcp' and port['host_ip']=='127.0.0.1' and type(port['host_port']) is str and re.fullmatch(r'[1-9][0-9]{0,4}',port['host_port']) is not None and int(port['host_port'])<=65535,batch_label+' port')
  req(strict_equal(inspect['limits'],{'nano_cpus':2000000000,'memory_bytes':1073741824,'pids_limit':256,'cap_add':['NET_ADMIN']}),batch_label+' limits')
  healthy_state(inspect['state'],batch_label+'.inspect.state')
  raw_inspect=parse_inspect_command(inspect['inspect_command'],container,batch_label+'.inspect.command_evidence')
  inspect_binding(raw_inspect,inspect,batch_label+'.inspect')
  req(type(batch['readiness_attempts']) is int and batch['readiness_attempts']>0,batch_label+' readiness attempts')
  req(type(batch['logs_returncode']) is int and batch['logs_returncode']==0 and batch['logs_error'] is None,batch_label+' logs command result')
  req(type(batch['logs_timeout_seconds']) is int and batch['logs_timeout_seconds']==policy['command_timeout_seconds'],batch_label+' logs timeout policy')
  req(type(batch['logs_stdout']) is str and type(batch['logs_stderr']) is str and batch['logs']==batch['logs_stdout']+'\0'+batch['logs_stderr'],batch_label+' logs stream binding')
  req(type(batch['logs']) is str and batch['logs_sha256']==hashlib.sha256(batch['logs'].encode()).hexdigest(),batch_label+' logs hash')
  unexpected=log_findings(batch['logs_stdout'],batch['logs_stderr'])
  req(strict_equal(batch['unexpected_log_lines'],unexpected) and unexpected==[],batch_label+' unexpected log lines');all_unexpected.extend(unexpected)
  samples=batch['pid_samples'];req(type(samples) is list and len(samples)==9,batch_label+' PID sample count')
  previous_sample=inspect_ns;batch_trials=list(range(batch['first_trial'],batch['first_trial']+8))
  for sample_index,sample in enumerate(samples):
   sample_label=f'{batch_label} PID sample {sample_index+1}'
   exact_object(sample,{
    'observed_at','observed_at_ns','phase','trial','host_pid','state_inspect',
    'process_count_source','process_count','top_returncode','top_stdout','top_stderr',
    'top_error','top_timeout_seconds','process_pids','running','oom_killed',
    'restarting','restart_count',
   },sample_label)
   sample_ns=ns_time(sample['observed_at'],sample['observed_at_ns'],sample_label)
   expected_phase='readiness' if sample_index==0 else 'trial';expected_trial=None if sample_index==0 else batch_trials[sample_index-1]
   req(sample['phase']==expected_phase and (sample['trial'] is None if expected_trial is None else type(sample['trial']) is int and sample['trial']==expected_trial),sample_label+' phase/trial')
   req(previous_sample<sample_ns<batch_finished,sample_label+' ordered time');previous_sample=sample_ns
   req(type(sample['host_pid']) is int and sample['host_pid']==inspect['state']['pid'],sample_label+' host PID drift')
   sample_raw=parse_inspect_command(sample['state_inspect'],container,sample_label+'.state_inspect')
   req(strict_equal(raw_state(sample_raw,sample_label+'.state_inspect'),inspect['state']),sample_label+' state inspect binding')
   req(type(sample['top_returncode']) is int and sample['top_returncode']==0 and sample['top_stderr']=='' and sample['top_error'] is None,sample_label+' docker top result')
   req(type(sample['top_timeout_seconds']) is int and sample['top_timeout_seconds']==policy['command_timeout_seconds'],sample_label+' docker top timeout policy')
   req(sample['process_count_source']==policy['process_count_source'],sample_label+' process count source')
   raw_pids=[]
   for line in sample['top_stdout'].splitlines():
    token=line.strip().split(maxsplit=1)[0] if line.strip() else ''
    if token.isdigit():raw_pids.append(int(token))
    else:req(token.upper()=='PID' or token=='',sample_label+' malformed docker top row')
   req(strict_equal(sample['process_pids'],raw_pids) and len(raw_pids)==len(set(raw_pids)) and all(type(pid) is int and pid>0 for pid in raw_pids),sample_label+' raw PID binding')
   req(sample['host_pid'] in raw_pids,sample_label+' host PID absent from docker top')
   req(type(sample['process_count']) is int and sample['process_count']==len(raw_pids) and 1<=sample['process_count']<=256,sample_label+' process count')
   req(sample['running'] is True and sample['oom_killed'] is False and sample['restarting'] is False and type(sample['restart_count']) is int and sample['restart_count']==0,sample_label+' health')
  all_samples.extend(samples)
  final_state=batch['final_state'];healthy_state(final_state,batch_label+'.final_state',True,True)
  final_raw=parse_inspect_command(final_state['inspect_command'],container,batch_label+'.final_state.inspect_command')
  req(strict_equal(raw_state(final_raw,batch_label+'.final_state.raw'),{key:final_state[key] for key in ('running','oom_killed','restarting','pid','exit_code','error','restart_count')}),batch_label+' final raw state binding')
  req(final_state['pid']==inspect['state']['pid'],batch_label+' final PID drift')
  req(samples[-1]['observed_at_ns']<final_state['observed_at_ns']<batch_finished,batch_label+' final state time')
  cleanup=batch['cleanup'];exact_object(cleanup,{
   'target_container_id','target_name','rm_returncode','rm_stdout','rm_stderr','rm_error','rm_timeout_seconds',
   'id_absence','name_absence','label_absence','finished_at','finished_at_ns','pass',
  },batch_label+'.cleanup')
  req(cleanup['target_container_id']==container and cleanup['target_name']==expected_name,batch_label+' cleanup target')
  req(type(cleanup['rm_returncode']) is int and cleanup['rm_returncode']==0 and cleanup['rm_stdout'] in {container,container+'\n'} and cleanup['rm_stderr']=='' and cleanup['rm_error'] is None,batch_label+' remove result')
  req(type(cleanup['rm_timeout_seconds']) is int and cleanup['rm_timeout_seconds']==policy['command_timeout_seconds'],batch_label+' remove timeout policy')
  absence(cleanup['id_absence'],'container-id',container,batch_label+'.cleanup.id_absence')
  absence(cleanup['name_absence'],'container-name',expected_name,batch_label+'.cleanup.name_absence')
  label_command(cleanup['label_absence'],[policy['probe_label'],'go-edge-runtime.run='+run_id,'go-edge-runtime.batch='+str(index)],[],batch_label+'.cleanup.label_absence')
  req(cleanup['pass'] is True and batch['pass'] is True,batch_label+' cleanup/pass')
  cleanup_ns=ns_time(cleanup['finished_at'],cleanup['finished_at_ns'],batch_label+'.cleanup')
  req(final_state['observed_at_ns']<cleanup_ns<=batch_finished,batch_label+' cleanup time')
  for offset,number in enumerate(batch_trials):
   row=trials_by_number[number];trial_label=f'{label} trial {number}'
   exact_object(row,{
    'trial','batch','nonce','instance_id','image','started_at','started_at_ns',
    'finished_at','finished_at_ns','request_url','status','body','body_sha256',
    'result','expected','pass',
   },trial_label)
   nonce=f'{run_id}-trial-{number:03d}'
   req(type(row['trial']) is int and row['trial']==number and type(row['batch']) is int and row['batch']==index and row['nonce']==nonce,trial_label+' identity/nonce')
   req(nonce not in seen_nonces,trial_label+' duplicate nonce');seen_nonces.add(nonce)
   instance=row['instance_id'];req(uuid4(instance) and instance not in seen_instances,trial_label+' duplicate/invalid instance UUID');seen_instances.add(instance)
   req(row['image']==image and type(row['status']) is int and row['status']==200,trial_label+' image/status')
   expected_url=f'http://127.0.0.1:{port["host_port"]}/crypto?trial={nonce}';req(row['request_url']==expected_url,trial_label+' request URL')
   req(type(row['body']) is str and row['body_sha256']==hashlib.sha256(row['body'].encode()).hexdigest(),trial_label+' response body hash')
   try:parsed_body=loads_json(row['body'])
   except Exception as error:raise ContractError(trial_label+' invalid response JSON: '+str(error)) from error
   req(strict_equal(parsed_body,row['result']),trial_label+' response body/result binding')
   req(strict_equal(row['expected'],wanted),trial_label+' canonical expected')
   req(strict_equal(row['result'],wanted+[['trial-nonce',nonce],['instance-id',instance]]) and row['pass'] is True,trial_label+' boundary result')
   trial_started=ns_time(row['started_at'],row['started_at_ns'],trial_label+'.started');trial_finished=ns_time(row['finished_at'],row['finished_at_ns'],trial_label+'.finished')
   lower=samples[offset]['observed_at_ns'];upper=samples[offset+1]['observed_at_ns'];req(lower<trial_started<trial_finished<upper,trial_label+' request/PID sample order')
 req(len(seen_nonces)==128 and len(seen_instances)==128,label+' fresh module evidence')
 summary=value['summary']
 req(strict_equal(summary,{
  'scheduled':128,'executed':len(trials),'passed':sum(row['pass'] is True for row in trials),
  'failed':sum(row['pass'] is not True for row in trials),
  'asset_after_await':sum(type(row.get('result')) is list and ['crypto-await','asset'] in row['result'] for row in trials),
  'unique_nonces':len({row.get('nonce') for row in trials}),'unique_instances':len({row.get('instance_id') for row in trials}),
  'pid_samples':len(all_samples),'pid_high_water':max(sample['process_count'] for sample in all_samples),
  'unexpected_log_lines':len(all_unexpected),
 }),label+' summary recomputation')
 req(summary['passed']==128 and summary['failed']==0 and summary['asset_after_await']==0 and summary['unique_nonces']==128 and summary['unique_instances']==128 and summary['pid_samples']==144 and 1<=summary['pid_high_water']<=256 and summary['unexpected_log_lines']==0,label+' stress outcome')
 run_label='go-edge-runtime.run='+run_id
 run_first,run_last=stable_sweep(value['final_sweep'],'run',[policy['probe_label'],run_label],label+'.final_sweep')
 global_first,global_last=stable_sweep(value['final_inventory'],'global',[policy['probe_label']],label+'.final_inventory')
 req(previous_batch_finished<run_first<=run_last,label+' final run sweep time')
 req(run_last<global_first<=global_last<finished_ns,label+' final global sweep time')
def validate_custom(name,value,manifest,reports):
 images=manifest['images'];kind=REGISTRY['artifacts'][name]['kind']
 if kind=='buildx-inspect':
  spec=REGISTRY['artifacts'][name]
  req(spec.get('schema')==buildx_inspect.SCHEMA,name+' registry schema')
  req(isinstance(value,dict) and value.get('schema')==spec['schema'],name+' schema')
  req(isinstance(value.get('plugin'),dict) and sorted(value['plugin'])==spec.get('plugin_keys'),name+' plugin keys')
  try:buildx_inspect.validate_record(value,root=reports.parent)
  except buildx_inspect.InspectError as error:raise ContractError(name+' '+str(error)) from error
 elif name=='runtime-init-functional.json':
  validate_runtime_init_functional(value,manifest,name)
 elif name=='runtime-init-environment.json':
  validate_runtime_init_environment(value,manifest,name)
 elif kind=='runtime-init-crypto-stress':
  validate_runtime_init_crypto_stress(value,manifest,name)
 elif kind=='tmp-quota':
  environment=load_json(reports/'tmp-quota-environment.json')
  validate_tmp_quota_functional(value,manifest,name,environment)
 elif kind=='tmp-quota-environment':
  functional=load_json(reports/'tmp-quota-functional.json')
  validate_tmp_quota_environment(value,manifest,name,functional)
 elif kind=='engine-tests':
  req(type(value.get('schema_version')) is int and value['schema_version']==1,name+' schema version')
  req(value.get('status')=='passed' and value.get('race') is True,name+' status/race')
  req(type(value.get('exit_code')) is int and value['exit_code']==0,name+' exit code')
  req('parse_error' in value and value['parse_error'] is None,name+' parse error')
  image=value.get('image');req(isinstance(image,dict) and image.get('id')==images['tests']['id'] and image.get('ref')==images['tests']['id'],name+' immutable test image')
  req(value.get('source_snapshot_sha256')==manifest.get('source_snapshot_sha256'),name+' source snapshot')
  command=value.get('command')
  req(strict_equal(command,expected_engine_test_command(images['tests']['id'],reports)),name+' exact command/resource limits')
  event_path=reports/'engine-tests.jsonl';req(event_path.is_file() and digest(event_path)==value.get('events_sha256'),name+' event stream hash')
  try:events=load_jsonl(event_path)
  except Exception as error:raise ContractError(name+' invalid event stream JSON: '+str(error)) from error
  req(isinstance(value.get('events'),list) and strict_equal(events,value['events']),name+' embedded/raw event stream mismatch')
  req(type(value.get('event_count')) is int and value['event_count']==len(events) and len(events)>0,name+' event count')
  req(not any(isinstance(event,dict) and event.get('Action')=='fail' for event in events),name+' failed Go test event')
  test_rows,package_rows,failed_tests,failed_packages=summarize_go_test_events(events,name)
  req(not failed_tests and not failed_packages,name+' failed Go test event')
  req(strict_equal(test_rows,value.get('tests')) and strict_equal(package_rows,value.get('packages')),name+' terminal event summary')
  req(all(row['action'] in {'pass','skip','bench'} for row in test_rows+package_rows),name+' failed test/package')
  expected={'packages':len(package_rows),'tests':len(test_rows),'failed_packages':len(failed_packages),'failed_tests':len(failed_tests)}
  req(strict_equal(value.get('summary'),expected) and expected['packages']>0 and expected['tests']>0,name+' summary')
  spec=REGISTRY['artifacts'][name]
  expected_tests=spec.get('terminal_tests');expected_packages=spec.get('terminal_packages')
  req(isinstance(expected_tests,list) and all(isinstance(row,dict) and set(row)=={'package','test','action'} for row in expected_tests),name+' terminal test identity registry')
  req(isinstance(expected_packages,list) and all(isinstance(row,dict) and set(row)=={'package','action'} for row in expected_packages),name+' terminal package identity registry')
  actual_tests=[{'package':row['package'],'test':row['test'],'action':row['action']} for row in test_rows]
  actual_packages=[{'package':row['package'],'action':row['action']} for row in package_rows]
  req(strict_equal(actual_tests,expected_tests) and strict_equal(actual_packages,expected_packages),name+' terminal identity/action mismatch')
  stderr=value.get('stderr');req(type(stderr) is str,name+' stderr is not a string')
  req(not RACE_MARKER.search(stderr) and all(not RACE_MARKER.search(event.get('Output','')) for event in events),name+' race output')
 elif kind=='environment':
  expected={
   'context-options-environment.json':{'cpus':2,'memory_bytes':1073741824,'pids_limit':256},
   'core-isolation-environment.json':{'cpus':2,'memory_bytes':1073741824,'pids_limit':256},
   'legacy-network-environment.json':{'cpus':2,'memory_bytes':1073741824,'pids_limit':256},
   'module-controls-environment.json':{},
   'namespace-accessors-environment.json':{'cpus':2,'memory_bytes':1073741824,'pids_limit':256},
   'nested-options-environment.json':{'cpus':2,'memory_bytes':1073741824,'pids_limit':256},
   'prelistener-environment.json':{'cpus':2,'memory_bytes':1073741824,'worker_memory_mib':64,'pids_limit':256},
   'private-transport-environment.json':{'cpus':2,'memory':'1g','pids_limit':256},
   'rate-window-environment.json':{'cpus':2,'memory_bytes':1073741824,'pids_limit':256},
   'request-timeouts-environment.json':{'request_read_timeout_ms':200,'request_idle_timeout_ms':200},
   'resource-environment.json':{'cpus':2,'memory_bytes':1073741824,'worker_memory_mib':64,'pids_limit':256},
   'runtime-init-environment.json':{'cpus':2,'memory':'1g','pids_limit':256},
   's3-options-environment.json':{'cpus':2,'memory_bytes':1073741824,'pids_limit':256},
   's3-retry-environment.json':{'cpus':2,'memory_bytes':1073741824,'worker_memory_mib':128,'pids_limit':256,'backoff_seconds':{'long':9223372037,'zero':0}},
  }[name]
  for key,want in expected.items():
   req(strict_equal(value.get(key),want),name+' environment constant '+key)
 elif kind=='engine-build':
  validate_engine_build_types(value,name)
  req(value.get('engine')=='deno' and value.get('version')=='2.1.4',name+' build identity')
  req(value.get('target')=='x86_64-unknown-linux-gnu',name+' target')
  req(value.get('capabilities')==['standalone-inspector-v5','main-inspector-ephemeral-v1','isolate-resources-v3','runtime-init-v1','native-frame-v1'],name+' capabilities')
  for k in ('archive_sha256','denort_sha256','deno_cli_sha256','source_tar_sha256','patch_sha256','native_frame_patch_sha256','toolchain_image'):
   req(isinstance(value.get(k),str) and re.fullmatch(r'(?:sha256:)?[0-9a-f]{64}',value[k]) is not None,name+' invalid '+k)
  expected_inputs={p:h for p,h in manifest['source_sha256'].items() if p.startswith('engine/') and p!='engine/README.md'}
  req(strict_equal(value.get('build_inputs_sha256'),expected_inputs),name+' exact build inputs')
  req(value.get('patch_sha256')==expected_inputs.get('engine/deno-inspector.patch'),name+' inspector patch hash')
  req(value.get('native_frame_patch_sha256')==expected_inputs.get('engine/deno-native-frame.patch'),name+' native frame patch hash')
 elif kind=='engine-image-attestation':
  try:evidence=engine_image_attestation.validate_collect_report(value)
  except engine_image_attestation.AttestationError as error:
   raise ContractError(name+' invalid attestation: '+str(error)) from error
  source=evidence['source']
  req(source['verification_path']=='reports/verification.json',name+' verification path')
  req(source['engine_build_manifest_path']=='reports/engine-build-manifest.json',name+' build manifest path')
  req(source['go_wrapper_source_path']=='scripts/go_with_engine_pins.sh',name+' wrapper path')
  req(source['verification_source_snapshot_sha256']==manifest.get('source_snapshot_sha256'),name+' source snapshot')
  selected={role:images[role] for role in engine_image_attestation.IMAGE_ROLES}
  req(source['verification_image_records_sha256']==engine_image_attestation.canonical_sha256(selected),name+' canonical verification image records')
  for role in engine_image_attestation.IMAGE_ROLES:
   req(evidence['images'][role]['id']==selected[role]['id'],name+' image ID '+role)
  build_path=reports/'engine-build-manifest.json'
  req(build_path.is_file() and digest(build_path)==source['engine_build_manifest_sha256'],name+' build manifest raw hash')
  try:build=load_json(build_path)
  except Exception as error:raise ContractError(name+' build manifest parse: '+str(error)) from error
  validate_engine_build_types(build,name+' embedded build manifest')
  req(strict_equal(evidence['manifest'],build),name+' embedded build manifest differs')
  req(source['go_wrapper_source_sha256']==manifest.get('source_sha256',{}).get('scripts/go_with_engine_pins.sh'),name+' wrapper source hash')
  # verification_sha256 intentionally describes the pre-setup journal read by
  # collect. Recording this attestation mutates the final journal, so its whole
  # file hash cannot be compared to reports/verification.json without a cycle.
 elif kind=='comparison-core':validate_comparison(value,118,name)
 elif kind=='comparison-s3':validate_comparison(value,17,name)
 elif kind=='loopback-policy':
  req(value.get('policy')=='required' and value.get('capability')=='NET_ADMIN' and value.get('worker_uid')==65532,name+' policy metadata')
  req(value.get('image')==images['go']['id'],name+' image ID')
  checks=value.get('checks');req(isinstance(checks,dict) and len(checks)==7 and all(v is True for v in checks.values()),name+' checks')
  workers=value.get('worker_processes')
  req(
   value.get('status')=='passed'
   and isinstance(workers,list) and bool(workers) and len(workers)==len(set(workers))
   and all(type(worker) is str and re.fullmatch(r'/proc/[1-9][0-9]*',worker) is not None for worker in workers),
   name+' status/process',
  )
 elif kind=='inspector':
  def session(row,field,suffix,handler=False):
   current=row[field];mode=row['mode'];label=name+' '+row['runtime']+'/'+mode+'/'+str(row['inspectMain'])+' '+field
   expected={'reconnected'}
   if handler:expected|={'handlerBreakpoint','response'}
   if mode=='inspect-brk':expected.add('initialPause')
   req(isinstance(current,dict) and set(current)==expected,label+' fields')
   req(current.get('reconnected') is True,label+' reconnect')
   if handler:
    req(current.get('handlerBreakpoint') is True and current.get('response')=='inspector-value:response',label+' handler session')
   pause=current.get('initialPause')
   if mode=='inspect-brk':
    req(isinstance(pause,dict) and set(pause)=={'url','reason','line','column'},label+' initial pause fields')
    req(type(pause.get('url')) is str and pause['url'].endswith(suffix) and pause.get('reason')=='debugCommand',label+' initial pause source')
    req(is_nonnegative(pause.get('line')) and is_nonnegative(pause.get('column')),label+' initial pause location')
  rows={(row.get('runtime'),row.get('mode'),row.get('inspectMain')):row for row in value}
  req(set(rows)=={(runtime,mode,main) for runtime in ('native','go') for mode in ('inspect','inspect-wait','inspect-brk') for main in (False,True)},name+' matrix')
  for (runtime,mode,main),row in rows.items():
   label=name+' '+runtime+'/'+mode+'/'+str(main)
   req(row.get('pass') is True and row.get('createdBeforeSession') is True and row.get('commonJSCreatedBeforeSession') is True,label+' startup')
   req(row.get('commonJSResponse')=='commonjs-inspector-ready',label+' CommonJS response')
   req(row.get('workerIsolation')==('loopback-policy-required' if runtime=='go' else 'native-runtime'),label+' worker isolation')
   req(isinstance(row.get('logs'),str),label+' logs')
   version=row.get('version');req(isinstance(version,dict) and version.get('Protocol-Version')=='1.3' and type(version.get('V8-Version')) is str and bool(version['V8-Version']),label+' version')
   targets=row.get('initialTargets');req(isinstance(targets,list) and len(targets)==int(main),label+' initial targets')
   session(row,'userSession','/inspector-user/dependency.ts',True)
   session(row,'commonJSSession','/inspector-commonjs/index.js')
   if runtime=='native':
    marker='unsupported media type Cjs for file:///app/functions/inspector-cjs-entry/index.cjs'
    boot_message='worker boot error: failed to bootstrap runtime: '+marker
    difference=row.get('cjsEntryKnownDifference')
    req(isinstance(difference,dict) and difference=={
     'verified_difference':True,
     'classification':'native-inspector-package-main-cjs-unsupported',
     'httpStatus':500,
     'contentType':'text/plain;charset=UTF-8',
     'contentLength':'21',
     'body':'Internal Server Error',
     'targetPresentAfterFailure':False,
     'logMarker':marker,
     'bootFailure':{
      'eventType':'BootFailure',
      'servicePath':'/app/functions/inspector-cjs-entry',
      'message':boot_message,
     },
    },label+' native CJS entry difference')
    req(marker in row['logs'],label+' native CJS entry log evidence')
    raw_boot_failures=[]
    for line in row['logs'].splitlines():
     prefix='INSPECTOR_EVENT ';offset=line.find(prefix)
     if offset<0:continue
     try:event=loads_json(line[offset+len(prefix):])
     except Exception:continue
     if not isinstance(event,dict) or event.get('event_type')!='BootFailure':continue
     metadata=event.get('metadata');detail=event.get('event')
     if not isinstance(metadata,dict) or not isinstance(detail,dict):continue
     if metadata.get('service_path')=='/app/functions/inspector-cjs-entry':
      raw_boot_failures.append(detail.get('msg'))
    req(raw_boot_failures==[boot_message],label+' structured BootFailure log evidence')
   else:
    req(row.get('cjsEntryCreatedBeforeSession') is True and row.get('cjsEntryResponse')=='cjs-entry-inspector-ready',label+' CJS entry startup/response')
    session(row,'cjsEntrySession','/inspector-cjs-entry/index.cjs')
   if main:
    req(row.get('mainSessionHTTPActivity') is True and isinstance(row.get('mainSession'),dict) and set(row['mainSession'])=={'reconnected'} and row['mainSession'].get('reconnected') is True,label+' main session')
 elif kind=='byonm':
  archives=value.get('archive_sha256'); req(isinstance(archives,dict) and len(archives)==15,name+' archive map')
  expected_archives={n for n,s in REGISTRY['artifacts'].items() if s['kind']=='eszip'}
  req(set(archives)==expected_archives,name+' archive name set')
  for archive,h in archives.items():req(digest(reports/archive)==h,name+' archive digest mismatch '+archive)
  sources=value.get('sources');req(isinstance(sources,dict) and set(sources)==set(REGISTRY['artifacts'][name]['byonm_source_paths']),name+' source path set')
  for p,h in sources.items():
   full='integration/functions/byonm/'+p;req(manifest['source_sha256'].get(full)==h,name+' source mismatch '+full)
  req(len(value.get('bundle',[]))==14 and len(value.get('execution',[]))==60 and len(value.get('unbundle',[]))==26,name+' matrix counts')
  req(all(type(x.get('exit')) is int and x.get('exit')==0 and x.get('network')=='none' for x in value['bundle']),name+' bundle semantics')
  req(all(x.get('network')=='none' and x.get('sourceMounted') is False and x.get('passedResponse') is True and strict_equal(x.get('response'),x.get('expected')) and archives.get(x.get('archive'))==x.get('archive_sha256') for x in value['execution']),name+' execution semantics')
 elif kind in ('npm','npm-auth'):
  req(len(value.get('bundle',[]))==2 and len(value.get('execution',[]))==4,name+' npm matrix counts')
  req(all(type(x.get('exit')) is int and x.get('exit')==0 and is_positive_int(x.get('size')) and re.fullmatch(r'[0-9a-f]{64}',x.get('sha256','')) for x in value['bundle']),name+' bundle result')
  expected=value.get('fixture',{}).get('expected')
  req(isinstance(expected,dict) and all(x.get('network')=='none' and x.get('sourceMounted') is False and strict_equal(x.get('response'),expected) for x in value['execution']),name+' execution result')
  if kind=='npm-auth':
   registry=value.get('registry',{});requests=registry.get('requests')
   req(registry.get('allAuthorized') is True and is_positive_int(registry.get('requestCount')) and isinstance(requests,list) and registry['requestCount']==len(requests),name+' registry auth evidence')
   req(all(x.get('credentialLeaked') is False for x in value['bundle']),name+' credential leaked')
 elif name=='cleanup-functional.json':
  rows={(x.get('runtime'),x.get('case')):x for x in value}
  difference='native zero-deadline cleanup may briefly reuse the worker before asynchronous retirement'
  marker='early termination has been triggered: isolate:'
  for runtime in ('native','go'):
   for case in ('ack-deadline','background','reserved','zero-deadline','top-level-await'):
    row=rows[(runtime,case)];response=row.get('response');logs=row.get('logs')
    req(row.get('pass') is True and isinstance(response,dict) and isinstance(logs,str),name+' '+runtime+'/'+case+' result')
    cleanup=response.get('cleanup')
    req(isinstance(cleanup,dict) and set(cleanup)=={'count','elapsedMs'},name+' '+runtime+'/'+case+' cleanup fields')
    req(type(cleanup.get('count')) is int and is_nonnegative(cleanup.get('elapsedMs')) and cleanup['elapsedMs']<2000,name+' '+runtime+'/'+case+' cleanup values')
    expected_difference=None
    if case=='reserved':
     valid=set(response)=={'cleanup','state'} and cleanup['count']==0 and strict_equal(response.get('state'),{'completed':False})
    else:
     identity=response.get('identity');valid=identity in ({'same':True},{'same':False})
     if case=='background':
      after=response.get('afterBackground')
      valid=valid and set(response)=={'cleanup','identity','state','afterBackground'} and cleanup['count']==0 and identity=={'same':True} and strict_equal(response.get('state'),{'completed':True}) and isinstance(after,dict) and set(after)=={'count','elapsedMs'} and after.get('count')==1 and is_nonnegative(after.get('elapsedMs')) and after['elapsedMs']<2000
     elif case in ('ack-deadline','top-level-await'):
      valid=valid and set(response)=={'cleanup','identity'} and cleanup['count']==1 and identity=={'same':False}
     else:
      retirement=response.get('retirement')
      valid=valid and set(response)=={'cleanup','identity','retirement'} and isinstance(retirement,dict) and set(retirement)=={'finalIdentity','observations','terminationLogObservedMs','finalIdentityObservedMs'}
      if valid:
       valid=cleanup['count'] in (0,1) and retirement.get('finalIdentity')=={'same':False} and type(retirement.get('observations')) is int and is_nonnegative(retirement.get('finalIdentityObservedMs')) and retirement['finalIdentityObservedMs']<=3000
      if valid and runtime=='go':valid=identity=={'same':False} and retirement['observations']==1 and retirement.get('terminationLogObservedMs') is None and retirement['finalIdentityObservedMs']==0.0
      if valid and runtime=='native':
       valid=retirement['observations']==2 and is_nonnegative(retirement.get('terminationLogObservedMs')) and retirement['terminationLogObservedMs']<=retirement['finalIdentityObservedMs'] and marker in logs and (cleanup['count']==0 or identity=={'same':False})
       if valid and cleanup['count']==0 and identity=={'same':True}:expected_difference=difference
    req(valid,name+' '+runtime+'/'+case+' contract')
    req(row.get('compatibility_difference')==expected_difference,name+' '+runtime+'/'+case+' difference classification')
 elif name=='lifecycle-functional.json':
  rows={(x.get('runtime'),x.get('mode')):x for x in value}
  cancelled={'name':'WorkerRequestCancelled','message':'request has been cancelled by supervisor'}
  for runtime in ('native','go'):
   row=rows[(runtime,'cpu')];response=row.get('response',{})
   req(set(response)=={'status','body','x_served_by'},name+' CPU response fields')
   try:body=loads_json(response.get('body'))
   except Exception:body=None
   structured=response.get('status')==500 and response.get('x_served_by') is None and strict_equal(body,cancelled)
   native_503=(runtime=='native' and response.get('status')==503 and response.get('body')=='' and response.get('x_served_by')=='base/server' and 'connection aborted (uri:' in row.get('logs',''))
   difference='native CPU-limit cancellation may race and return an empty server 503' if native_503 else None
   req(structured or native_503,name+' '+runtime+' CPU response contract')
   req(row.get('compatibility_difference')==difference,name+' '+runtime+' CPU difference classification')
  req(all(x.get('compatibility_difference') is None for x in value if x.get('mode')!='cpu'),name+' non-CPU difference classification')
 elif kind=='known-differences':
  cases=value.get('cases');req(value.get('total')==2 and isinstance(cases,list) and len(cases)==2,name+' count')
  req({x.get('name') for x in cases}=={'npm-file-offset-eof','npm-bare-require-error'},name+' case set')
  req(value.get('different')==sum(x.get('equal') is False for x in cases),name+' different count not recomputed')
 elif kind=='strict-environment':
  expected=set(value.get('cases',[])); req(len(expected)==10,name+' strict case set')
  rows=load_json(reports/'http2-timeout-edges-functional.json')
  req({(x.get('runtime'),x.get('case')) for x in rows}=={(r,c) for r in ('native','go') for c in expected},name+' functional/environment cases differ')
 elif kind=='watcher':
  expected=[
   {'target':'tmp','stage':'watch','error':{'name':'TypeError','message':'Deno.watchFs is not a function'}},
   {'target':'physical','stage':'watch','error':{'name':'TypeError','message':'Deno.watchFs is not a function'}},
   {'target':'node','deno':'undefined','watcher':'undefined','result':{'ok':True}},
  ]
  req(len(value.get('cases',[]))==2 and all(x.get('cases')==expected for x in value['cases']),name+' watcher semantics')
 elif kind=='environment-snapshot':
  req(value.get('native_source',{}).get('head')=='c662d97c2e57c42d1f6a94fb1951ff6c730d8010' and value['native_source'].get('dirty') is False,name+' native source pin')
  snapshot_images=value.get('images')
  req(type(snapshot_images) is dict and set(snapshot_images)==ENVIRONMENT_IMAGE_REFS,name+' exact image aliases')
  for ref,record in snapshot_images.items():
   req(type(record) is dict and set(record)=={'id','digests','size_bytes'},name+' image record '+ref)
   req(type(record['id']) is str and re.fullmatch(r'sha256:[0-9a-f]{64}',record['id']) is not None,name+' image ID '+ref)
   req(type(record['size_bytes']) is int and record['size_bytes']>0,name+' image size '+ref)
   req(type(record['digests']) is list and all(type(item) is str and re.fullmatch(r'[^@\s]+@sha256:[0-9a-f]{64}',item) is not None for item in record['digests']),name+' image digests '+ref)
  refs={
   'go-edge-runtime:local':images['go']['id'],
   'go-edge-runtime-tests:local':images['tests']['id'],
   'go-edge-deno-engine:2.1.4-resources-v5':images['engine']['id'],
   'supabase/edge-runtime:v1.76.2':images['native']['id'],
   'quay.io/minio/minio:RELEASE.2025-09-07T16-13-09Z':images['s3']['id'],
  }
  for ref,want in refs.items():req(snapshot_images[ref]['id']==want,name+' image mismatch '+ref)
  req(DENO_REPO_DIGEST in snapshot_images['denoland/deno:2.1.4']['digests'],name+' pinned Deno repo digest')
  compose=value.get('compose')
  req(type(compose) is dict and set(compose)=={'go','native','s3'},name+' exact compose roles')
  for role,record in compose.items():
   req(type(record) is dict and set(record)=={'container_id','image_id'},name+' compose record '+role)
   req(type(record['container_id']) is str and re.fullmatch(r'[0-9a-f]{64}',record['container_id']) is not None,name+' compose container ID '+role)
   req(type(record['image_id']) is str and record['image_id']==images[role]['id'],name+' compose image binding '+role)
 elif kind=='s3-longrun':
  req(type(value.get('iterations')) is int and value.get('iterations')==120 and len(value.get('cases',[]))==2,name+' count')
  req(all(type(x.get('iterations')) is int and x.get('iterations')==120 and is_positive_int(x.get('boot_events')) and x.get('uncaught') is False and is_nonnegative(x.get('seconds')) for x in value['cases']),name+' longrun semantics')
 elif kind=='s3-large-delete':
  rows={x['runtime']:x for x in value.get('cases',[])};req(set(rows)=={'native','go'},name+' runtimes')
  req(type(rows['native'].get('body',{}).get('remaining')) is int and rows['native'].get('body',{}).get('remaining')==1001 and type(rows['go'].get('body',{}).get('remaining')) is int and rows['go'].get('body',{}).get('remaining')==0,name+' delete semantics')
  req(all(type(x.get('status')) is int and x.get('status')==200 and is_nonnegative(x.get('elapsed_seconds')) for x in rows.values()),name+' case status/timing')
  req(all(type(x.get('returncode')) is int and x.get('returncode')==0 for x in value.get('cleanup',{}).values()),name+' cleanup')
  fixture=value.get('fixture','').split('?',1)[0];req(manifest['source_sha256'].get(fixture)==value.get('fixture_sha256'),name+' fixture hash')
 elif kind=='cold-start':
  rows=value.get('samples',[]);req({(x['runtime'],x['round']) for x in rows}=={(r,n) for r in ('native','go') for n in (1,2,3)},name+' sample set')
  req(all(type(x.get('round')) is int and is_nonnegative(x.get('docker_run_to_health_ms')) and is_nonnegative(x.get('first_user_request_ms')) and isinstance(x.get('warm_cache_new_worker_ms'),list) and len(x['warm_cache_new_worker_ms'])==5 and all(is_nonnegative(v) for v in x['warm_cache_new_worker_ms']) for x in rows),name+' sample numeric contract')
  for runtime in ('native','go'):
   samples=[x for x in rows if x['runtime']==runtime]
   expected={'first_user_request_median_ms':statistics.median(x['first_user_request_ms'] for x in samples),'warm_cache_new_worker_median_ms':statistics.median(v for x in samples for v in x['warm_cache_new_worker_ms'])}
   req(value.get('summary',{}).get(runtime)==expected,name+' summary mismatch '+runtime)
 elif kind=='performance':
  req(type(value.get('rounds')) is int and value.get('rounds')==3 and value.get('duration')=='10s',name+' config')
  raw_workloads=value.get('workloads',[]);req(all(isinstance(x,list) and len(x)==2 and isinstance(x[0],str) and is_positive_int(x[1]) for x in raw_workloads),name+' workload types')
  workloads=[tuple(x) for x in raw_workloads];req(len(workloads)==10 and len(set(workloads))==10,name+' workloads')
  rows=value.get('samples',[]);expected={(s,c,r,n) for s,c in workloads for r in (1,2,3) for n in ('native','go')}
  req({(x.get('scenario'),x.get('concurrency'),x.get('round'),x.get('runtime')) for x in rows}==expected,name+' sample matrix')
  req(all(type(x.get('errors')) is int and x.get('errors')==0 and type(x.get('load_generator_exit_code')) is int and x.get('load_generator_exit_code')==0 and is_positive_int(x.get('requests')) and type(x.get('round')) is int and is_positive_int(x.get('concurrency')) for x in rows),name+' failed samples')
  numeric=('duration_seconds','requests_per_second','P50','P95','P99','response_bytes','cpu_us_per_request')
  resource_keys={'cpu_ns','memory_bytes','working_set_bytes','pids'}
  req(all(all(is_nonnegative(x.get(k)) for k in numeric) and all(isinstance(x.get(side),dict) and set(x[side])==resource_keys and all(type(v) is int and v>=0 for v in x[side].values()) for side in ('before','after')) for x in rows),name+' sample numeric fields')
  summary=value.get('summary',[]);req({(x.get('scenario'),x.get('concurrency')) for x in summary}==set(workloads),name+' summary matrix')
  for row in summary:
   req(is_positive_int(row.get('concurrency')) and is_nonnegative(row.get('go_native_rps_ratio')),name+' summary numeric fields')
   for runtime in ('native','go'):
    samples=[x for x in rows if x['runtime']==runtime and x['scenario']==row['scenario'] and x['concurrency']==row['concurrency']]
    expected_errors=sum(x['errors'] for x in samples)
    metrics=row.get(runtime,{})
    req(type(metrics.get('errors')) is int and metrics.get('errors')==expected_errors and type(metrics.get('resource_samples')) is int and metrics.get('resource_samples')==3,name+' summary recomputation')
    req(all(is_nonnegative(metrics.get(k)) for k in ('requests_per_second','P50','P95','P99','cpu_us_per_request','working_set_mib')),name+' summary metrics')

def validate_artifact(name,value,path,manifest,reports,check_mtime=True,eszip_info=None):
 spec=REGISTRY['artifacts'][name];stage=spec['stage'];label=f'{stage}/{name}'
 req(path.stat().st_size>=spec['size_min'],label+' empty')
 if spec['kind']=='eszip':
  data=path.read_bytes();req(data.startswith(spec['magic'].encode()),label+' ESZIP magic')
  actual_digest=digest(path);digest_policy=spec.get('digest_policy','static')
  req(digest_policy in {'static','manifest'},label+' digest policy is invalid')
  if digest_policy=='static':
   req(type(spec.get('sha256')) is str and re.fullmatch(r'[0-9a-f]{64}',spec['sha256']) is not None,label+' static digest contract is invalid')
   req(actual_digest==spec['sha256'],label+' static digest differs')
  else:
   req('sha256' not in spec,label+' manifest-bound archive must not pin a static digest')
   stage_artifacts=manifest.get('completed',{}).get(stage,{}).get('artifacts',{})
   req(stage_artifacts.get(name)==actual_digest,label+' manifest digest differs')
  req(isinstance(eszip_info,dict) and eszip_info.get('modules')==spec['module_count'] and eszip_info.get('modules',0)>0,label+' parsed module graph differs')
  return
 req(('list' if isinstance(value,list) else 'object' if isinstance(value,dict) else 'other')==spec['top_type'],label+' top type')
 if isinstance(value,list):validate_list(value,spec['rows'],label)
 else:
  req(sorted(value)==spec['top_keys'],label+' top keys differ')
  if isinstance(value.get('status'),str):req(value['status']=='passed',label+'.status is not passed')
  for field,lspec in spec.get('lists',{}).items():validate_list(value[field],lspec,label+'.'+field)
  validate_source_map(value,spec,manifest,label);validate_times(value,stage,manifest,label)
 validate_semantics(value,label,spec['kind']=='known-differences')
 validate_images(value,manifest['images'],label)
 validate_custom(name,value,manifest,reports)
 if check_mtime:
  start_ns=manifest['started_at_ns'];finish=parse_time(manifest['completed'][stage]['finished_at']).timestamp()+1
  req(path.stat().st_mtime_ns>=start_ns,label+' mtime predates gate')
  req(path.stat().st_mtime<=finish,label+' mtime after stage finish')

def inspect_eszips(paths,root=ROOT):
 requested=[str(path) for path in paths]
 req(len(requested)==len(set(requested)),'ESZIP requested path set contains duplicates')
 req(len(requested)==len({Path(path).name for path in requested}),'ESZIP requested basenames are not unique')
 command=['go','run','./cmd/eszip-contract',*requested]
 # The formal launcher deliberately supplies a read-only HOME.  Go otherwise
 # derives GOCACHE from that HOME and fails before the parser starts.  Keep the
 # compiler cache in a private, short-lived directory so the parser remains
 # usable under the same ambient-independent environment without mutating the
 # workspace or the launcher policy.
 try:
  with tempfile.TemporaryDirectory(prefix='go-edge-eszip-cache-') as cache:
   cache_root=Path(cache)
   gopath=cache_root/'gopath';gomodcache=cache_root/'gomodcache'
   gopath.mkdir();gomodcache.mkdir()
   env=os.environ.copy();env.setdefault('GOTOOLCHAIN','auto');env['GOENV']='off'
   env['GOCACHE']=str(cache_root/'build');env['GOPATH']=str(gopath)
   env['GOMODCACHE']=str(gomodcache)
   result=subprocess.run(command,cwd=root,env=env,text=True,capture_output=True,timeout=120)
 except subprocess.TimeoutExpired as error:raise ContractError('ESZIP parser timed out after 120 seconds') from error
 except (OSError,subprocess.SubprocessError) as error:raise ContractError('ESZIP parser could not start: '+str(error)) from error
 detail=result.stderr or result.stdout or ''
 req(result.returncode==0,'ESZIP parser failed: '+str(detail).strip())
 try:value=loads_json(result.stdout)
 except Exception as error:raise ContractError('ESZIP parser returned invalid JSON: '+str(error)) from error
 req(isinstance(value,list) and len(value)==len(requested),'ESZIP parser result count differs')
 by_path={}
 for index,row in enumerate(value):
  label=f'ESZIP parser row {index}'
  req(isinstance(row,dict) and set(row)=={'path','modules','checksum','npm_roots'},label+' schema differs')
  path=row['path'];req(type(path) is str and path in requested,label+' path does not match a requested archive')
  req(path not in by_path,label+' duplicates path '+path)
  req(type(row['modules']) is int and row['modules']>0,label+' modules is not a positive integer')
  req(type(row['checksum']) is int and 0<=row['checksum']<=255,label+' checksum is not a byte')
  req(type(row['npm_roots']) is int and row['npm_roots']>=0,label+' npm_roots is not a nonnegative integer')
  by_path[path]=row
 req(set(by_path)==set(requested),'ESZIP parser path coverage differs')
 return {Path(path).name:by_path[path] for path in requested}

def _validate_all(root=ROOT,manifest=None,reports=None,check_mtime=True,eszip_inspector=None):
 reports=reports or root/'reports';manifest=manifest or load_json(reports/'verification.json')
 listed={(stage,name) for stage in manifest['required_stages'] for name in manifest['completed'][stage]['artifacts']}
 expected={(x['stage'],name) for name,x in REGISTRY['artifacts'].items()}
 req(listed==expected and len(listed)==REGISTRY['artifact_count'],'artifact registry/manifest coverage differs')
 req(tuple(EXECUTION_ORDER)==tuple(sorted(EXECUTION_ORDER,key=lambda s:parse_time(manifest['completed'][s]['finished_at']))),'stage timestamps differ from actual execution contract')
 eszip_paths=[reports/name for name,spec in REGISTRY['artifacts'].items() if spec['kind']=='eszip']
 inspector=eszip_inspector or (lambda values:inspect_eszips(values,root))
 eszip_results=inspector(eszip_paths)
 req(isinstance(eszip_results,dict) and set(eszip_results)=={path.name for path in eszip_paths},'ESZIP parser coverage differs')
 values={}
 for name,spec in REGISTRY['artifacts'].items():
  path=reports/name;value=None if spec['kind']=='eszip' else load_json(path);values[name]=value
  validate_artifact(name,value,path,manifest,reports,check_mtime,eszip_results.get(name))
 # Remote archive is semantically tied into BYONM execution report; every BYONM archive must parse as ESZIP separately in production.
 byonm=values['byonm-functional.json']['archive_sha256']
 for name,spec in REGISTRY['artifacts'].items():
  if spec['kind']=='eszip' and name in byonm:req(digest(reports/name)==byonm[name],'BYONM cross hash '+name)
 return {'status':'passed','stages':len(manifest['required_stages']),'artifacts':REGISTRY['artifact_count']}

def validate_all(root=ROOT,manifest=None,reports=None,check_mtime=True,eszip_inspector=None):
 try:return _validate_all(root,manifest,reports,check_mtime,eszip_inspector)
 except ContractError:raise
 except Exception as error:
  raise ContractError('artifact contract validation failed: '+type(error).__name__+': '+str(error)) from error
if __name__=='__main__':
 try:print(json.dumps(validate_all(),sort_keys=True))
 except Exception as e:print(type(e).__name__+': '+str(e),file=sys.stderr);raise
