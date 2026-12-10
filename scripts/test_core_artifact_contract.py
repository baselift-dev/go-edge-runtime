#!/usr/bin/env python3
import ast, copy, hashlib, json, shutil, subprocess, sys, tempfile, unittest
from pathlib import Path
from types import SimpleNamespace
from unittest import mock
ROOT=Path(__file__).resolve().parents[1];REPORTS=ROOT/'reports'
sys.path.insert(0,str(ROOT/'scripts'))
import core_artifact_contract as c
import environment as environment_probe
import probe_tmp_quota as tmp_quota_probe
import production_release_gate as production_gate
import run_engine_tests as engine_runner
import verification_manifest
M=c.load_json(REPORTS/'verification.json')

def fixture_manifest():
 environment=c.load_json(REPORTS/'environment.json')
 source=copy.deepcopy(environment['source_sha256'])
 completed={
  stage:{'finished_at':'2027-01-01T00:00:00Z','artifacts':{}}
  for stage in c.EXECUTION_ORDER
 }
 for name,spec in c.REGISTRY['artifacts'].items():
  path=REPORTS/name
  if path.is_file():completed[spec['stage']]['artifacts'][name]=c.digest(path)
 return {
  'schema_version':2,'status':'passed','stage':'complete',
  'started_at':'2020-01-01T00:00:00Z','started_at_ns':0,
  'finished_at':'2027-01-01T00:00:00Z',
  'required_stages':list(c.EXECUTION_ORDER),'completed':completed,
  'source_sha256':source,
  'source_snapshot_sha256':verification_manifest.snapshot_digest(source),
  'images':{
   role:{'id':environment['images'][alias]['id'],'ref':alias}
   for role,alias in environment_probe.ROLE_ALIASES.items()
  },
 }

TEST_M=fixture_manifest()

class RegistryClosureTests(unittest.TestCase):
 def test_registry_declares_89_artifacts_including_buildx_and_engine_attestation(self):
  self.assertEqual(c.REGISTRY['artifact_count'],89)
  self.assertEqual(len(c.REGISTRY['artifacts']),89)
  self.assertEqual(c.REGISTRY['artifacts']['buildx-inspect.json']['kind'],'buildx-inspect')
  self.assertEqual(
   c.REGISTRY['artifacts']['buildx-inspect.json']['schema'],
   'go-edge-buildx-inspect-v2',
  )
  self.assertEqual(c.REGISTRY['artifacts']['buildx-inspect.json']['plugin_keys'],[
   'commit','executable','executable_size_bytes','raw','raw_sha256','version',
   'version_stderr','version_stderr_sha256','version_stdout','version_stdout_sha256',
  ])
  self.assertEqual(c.REGISTRY['artifacts']['engine-image-attestation.json'],{
   'kind':'engine-image-attestation',
   'lists':{'errors':{'count':0,'exact_values':[]}},
   'size_min':1,
   'stage':'setup',
   'top_keys':['command','errors','evidence','expected','recorded_at','schema','status'],
   'top_type':'object',
  })
 def test_terminal_registry_contains_engine_pin_attestation_parent_and_subtests(self):
  rows=c.REGISTRY['artifacts']['engine-tests.json']['terminal_tests']
  package='github.com/zhangjunzhao/go-edge-runtime/internal/runtime'
  expected={
   'TestEngineBuildAttestationRejectsMissingOrMalformedPins',
   'TestEngineBuildAttestationRejectsMissingOrMalformedPins/malformed_archive',
   'TestEngineBuildAttestationRejectsMissingOrMalformedPins/malformed_CLI',
   'TestEngineBuildAttestationRejectsMissingOrMalformedPins/missing_archive',
   'TestEngineBuildAttestationRejectsMissingOrMalformedPins/missing_CLI',
   'TestEngineBuildAttestationUsesOnlyEmbeddedPins',
  }
  actual={row['test'] for row in rows if row['package']==package}
  self.assertEqual(len(rows),309)
  self.assertTrue(expected<=actual)

 def test_terminal_registry_contains_compiled_cache_concurrency_and_source_safety_tests(self):
  rows=c.REGISTRY['artifacts']['engine-tests.json']['terminal_tests']
  package='github.com/zhangjunzhao/go-edge-runtime/internal/runtime'
  expected={
   'TestCompileWorkerCacheHitDoesNotAcquireCompileSlot',
   'TestCompileWorkerDependencySetDriftDoesNotPublishCache',
   'TestCompileWorkerDependencySetDriftDoesNotPublishCache/after-initial-info',
   'TestCompileWorkerDependencySetDriftDoesNotPublishCache/during-compile',
   'TestCompileWorkerSerializesDifferentGraphsAndCancelsWaiter',
   'TestCompiledCacheByteCapAndInvalidationAccounting',
   'TestCompiledCacheFIFOInvalidationDoesNotBlock',
   'TestCompiledCacheMetricsSchemaAndValues',
   'TestCompiledCacheSingleflightPublishesOneBuild',
   'TestCompiledCacheSlowValidationDoesNotBlockMetricsOrOtherKeys',
   'TestCompiledCacheValidationCannotRemoveReplacementEntry',
   'TestCompiledSourceFinalSymlinkRaceDoesNotBlock',
   'TestCompiledSourceSafeOpenRejectsSpecialFilesAndAllowsSymlink',
   'TestCompiledSourceSafeOpenRejectsSpecialFilesAndAllowsSymlink/device',
   'TestCompiledSourceSafeOpenRejectsSpecialFilesAndAllowsSymlink/fifo',
   'TestCompiledSourceSafeOpenRejectsSpecialFilesAndAllowsSymlink/socket',
   'TestCompiledSourceSafeOpenRejectsSpecialFilesAndAllowsSymlink/symlink-to-fifo',
  }
  actual={row['test'] for row in rows if row['package']==package}
  self.assertTrue(expected<=actual)

class LoggingProbePolicy(unittest.TestCase):
 def test_functional_requests_are_single_attempts_with_runtime_later_timeout(self):
  tree=ast.parse((ROOT/'scripts/probe_logging.py').read_text())
  constants={}
  for node in tree.body:
   if isinstance(node,ast.Assign) and len(node.targets)==1 and isinstance(node.targets[0],ast.Name):
    try:constants[node.targets[0].id]=ast.literal_eval(node.value)
    except (ValueError,TypeError):pass
  self.assertEqual(constants.get('READINESS_REQUEST_TIMEOUT_SECONDS'),2)
  self.assertEqual(constants.get('READINESS_DEADLINE_SECONDS'),20)
  self.assertEqual(constants.get('FUNCTIONAL_REQUEST_TIMEOUT_SECONDS'),15)
  functional=[]
  for node in ast.walk(tree):
   if not isinstance(node,ast.Call) or not isinstance(node.func,ast.Name) or node.func.id!='observed_request':continue
   self.assertGreaterEqual(len(node.args),5)
   functional.append((ast.literal_eval(node.args[2]),ast.literal_eval(node.args[3]),node.args[4]))
  self.assertEqual([(phase,path) for phase,path,_ in functional],[('main-log','/log'),('user-log','/user')])
  self.assertTrue(all(isinstance(timeout,ast.Name) and timeout.id=='FUNCTIONAL_REQUEST_TIMEOUT_SECONDS' for _,_,timeout in functional))

def load(name):return c.load_json(REPORTS/name)
def check(name,value):return c.validate_artifact(name,value,REPORTS/name,TEST_M,REPORTS,check_mtime=False)
class MutationTests(unittest.TestCase):
 def rejected(self,name,value,needle=None):
  with self.assertRaises(c.ContractError) as got:check(name,value)
  if needle:self.assertIn(needle,str(got.exception))
 def runtime_init_environment(self):
  manifest=copy.deepcopy(TEST_M);manifest['source_sha256']=verification_manifest.sources()
  paths=c.REGISTRY['artifacts']['runtime-init-environment.json']['source_paths']
  run_id='20261010T040000Z-abcdef123456';producer_pid=1234
  global_labels={'go-edge-runtime.probe':'runtime-init-paired-v2'}
  clock=[int(c.dt.datetime(2026,10,10,4,tzinfo=c.dt.timezone.utc).timestamp())*1000000000]
  def stamp(delta_ns=1000000):
   clock[0]+=delta_ns;seconds,nanos=divmod(clock[0],1000000000)
   value=c.dt.datetime.fromtimestamp(seconds,c.dt.timezone.utc).strftime('%Y-%m-%dT%H:%M:%S')
   return value+'.'+str(nanos).zfill(9)+'Z',clock[0]
  def inventory(labels,delta_ns=1000000):
   observed_at,observed_at_ns=stamp(delta_ns)
   return {
    'labels':labels,'command':c.runtime_init_inventory_command(labels),
    'observed_at':observed_at,'observed_at_ns':observed_at_ns,
    'returncode':0,'stdout':'','stderr':'','error':None,
    'container_ids':[],'pass':True,
   }
  def stable_inventory(labels):
   observations=[inventory(labels,100000000) for _ in range(21)]
   return {
    'labels':labels,'max_observations':21,'observations':observations,
    'initial_inventory':observations[0],'final_inventory':observations[-1],
    'residue_container_ids':[],'residue_cleanups':[],
    'residue_found':False,'stable_empty':True,'cleanup_succeeded':True,
    'observed_span_ns':observations[-1]['observed_at_ns']-observations[0]['observed_at_ns'],
    'pass':True,
   }
  def state(pid,observed=False):
   value={'status':'running','running':True,'restarting':False,'dead':False,'oom_killed':False,'pid':pid,'exit_code':0,'error':'','restart_count':0,'pass':True}
   if observed:
    value['observed_at'],value['observed_at_ns']=stamp()
   return value
  def absence(kind,target):
   observed_at,observed_at_ns=stamp()
   return {
    'target_kind':kind,'target':target,
    'command':['docker','container','inspect',target],
    'observed_at':observed_at,'observed_at_ns':observed_at_ns,
    'returncode':1,'stdout':'[]\n',
    'stderr':'Error response from daemon: No such container: '+target+'\n',
    'error':None,'error_type':'NoSuchContainer','outcome':'absent','pass':True,
   }
  def inspect_command(container_id,info):
   stdout=json.dumps([info],sort_keys=True,separators=(',',':'))+'\n';stderr=''
   return {
    'command':['docker','container','inspect',container_id],
    'returncode':0,'stdout':stdout,'stderr':stderr,'error':None,
    'sha256':hashlib.sha256((stdout+'\0'+stderr).encode()).hexdigest(),
   }
  def container(runtime,digit,pid):
   image=manifest['images'][runtime]['id'];container_id=digit*64
   name=f'go-edge-runtime-init-{runtime}-{producer_pid}-abcdef123456'
   labels={**global_labels,'go-edge-runtime.run':run_id,'go-edge-runtime.runtime':runtime}
   started_at,started_at_ns=stamp()
   launch_at,launch_ns=stamp()
   inspect_at,inspect_ns=stamp()
   wanted_env={'EDGE_RUNTIME_LOOPBACK_POLICY':'required'} if runtime=='go' else {}
   wanted_entries=['EDGE_RUNTIME_LOOPBACK_POLICY=required'] if runtime=='go' else []
   cap_add=['NET_ADMIN'] if runtime=='go' else []
   raw_info={
    'Id':container_id,'Name':'/'+name,'Image':image,'RestartCount':0,
    'Config':{
     'Image':image,'Labels':labels,
     'Cmd':['start','--main-service','/app/functions/runtime-init/main'],
     'Env':(['PATH=/usr/bin','EDGE_RUNTIME_LOOPBACK_POLICY=required'] if runtime=='go' else ['PATH=/usr/bin']),
    },
    'HostConfig':{
     'Init':True,'NanoCpus':2000000000,'Memory':1073741824,
     'PidsLimit':256,'CapAdd':cap_add if cap_add else None,
    },
    'Mounts':[{
     'Type':'bind','Source':str((ROOT/'integration/functions').resolve()),
     'Destination':'/app/functions','Mode':'ro','RW':False,
     'Propagation':'rprivate',
    }],
    'NetworkSettings':{'Ports':{'9000/tcp':[{
     'HostIp':'127.0.0.1','HostPort':'49152',
    }]}},
    'State':{
     'Status':'running','Running':True,'Restarting':False,'Dead':False,
     'OOMKilled':False,'Pid':pid,'ExitCode':0,'Error':'',
    },
   }
   raw_command=inspect_command(container_id,raw_info)
   final=state(pid,observed=True)
   final['inspect_command']=copy.deepcopy(raw_command)
   logs_stdout='runtime-init ready\n';logs_stderr=''
   logs_hash=hashlib.sha256((logs_stdout+'\0'+logs_stderr).encode()).hexdigest()
   logs_at,logs_ns=stamp()
   cleanup_started,cleanup_started_ns=stamp()
   rm_at,rm_ns=stamp()
   removal={
    'target_kind':'container-id','target':container_id,
    'command':['docker','rm','-f',container_id],
    'observed_at':rm_at,'observed_at_ns':rm_ns,
    'returncode':0,'stdout':container_id+'\n','stderr':'','error':None,'pass':True,
   }
   id_absence=absence('container-id',container_id)
   name_absence=absence('container-name',name)
   label_absence=inventory(labels)
   cleanup_finished,cleanup_finished_ns=stamp()
   recovery_started,recovery_started_ns=stamp()
   name_absence_probe=absence('container-name',name)
   name_absence_probe.update({
    'container_id':None,'expected_runtime':runtime,'expected_image':image,
    'expected_labels':labels,'observed_identity':None,'observed_command':None,
    'observed_environment_entries':None,'observed_environment':None,
    'observed_probe_labels':None,'ownership_mismatches':[],'owned':False,
   })
   recovery_inventory=stable_inventory(labels)
   recovery_finished,recovery_finished_ns=stamp()
   finished_at,finished_at_ns=stamp()
   return {
    'runtime':runtime,'producer_pid':producer_pid,'name':name,'labels':labels,
    'container_id':container_id,'image':image,
    'started_at':started_at,'started_at_ns':started_at_ns,
    'finished_at':finished_at,'finished_at_ns':finished_at_ns,
    'launch':{
     'command':c.runtime_init_launch_command(runtime,name,labels,image),
     'observed_at':launch_at,'observed_at_ns':launch_ns,
     'returncode':0,'stdout':container_id+'\n','stderr':'','error':None,
     'container_id':container_id,'pass':True,
    },
    'inspect':{
     'observed_at':inspect_at,'observed_at_ns':inspect_ns,
     'inspect_command':copy.deepcopy(raw_command),
     'identity':{'container_id':container_id,'name':'/'+name,'image':image,'config_image':image},
     'command':['start','--main-service','/app/functions/runtime-init/main'],
     'environment_entries':wanted_entries,'environment':wanted_env,
     'probe_labels':labels,'init':True,
     'limits':{'nano_cpus':2000000000,'memory_bytes':1073741824,'pids_limit':256,'cap_add':cap_add},
     'mount':{'type':'bind','source':str((ROOT/'integration/functions').resolve()),'destination':'/app/functions','mode':'ro','rw':False,'propagation':'rprivate'},
     'port':{'container_port':'9000/tcp','host_ip':'127.0.0.1','host_port':'49152'},
     'state':state(pid),'mismatches':[],'pass':True,
    },
    'readiness_attempts':1,'final_state':final,
    'logs':{
     'command':['docker','logs',container_id],
     'observed_at':logs_at,'observed_at_ns':logs_ns,
     'returncode':0,'stdout':logs_stdout,'stderr':logs_stderr,'error':None,
     'sha256':logs_hash,'unexpected_lines':[],'pass':True,
    },
    'cleanup':{
     'started_at':cleanup_started,'started_at_ns':cleanup_started_ns,
     'finished_at':cleanup_finished,'finished_at_ns':cleanup_finished_ns,
     'rm':removal,'id_absence':id_absence,'name_absence':name_absence,
     'label_absence':label_absence,'pass':True,
    },
    'recovery':{
     'started_at':recovery_started,'started_at_ns':recovery_started_ns,
     'finished_at':recovery_finished,'finished_at_ns':recovery_finished_ns,
     'name_probe':name_absence_probe,'name_cleanup':None,
     'label_inventory':recovery_inventory,'pass':True,
    },
    'error':None,'pass':True,
   }
  started_at,started_at_ns=stamp()
  initial=stable_inventory(global_labels)
  native=container('native','a',123)
  go=container('go','b',124)
  cleanup=stable_inventory(global_labels)
  finished_at,finished_at_ns=stamp()
  value={
   'schema_version':4,'run_id':run_id,'producer_pid':producer_pid,
   'started_at':started_at,'started_at_ns':started_at_ns,
   'finished_at':finished_at,'finished_at_ns':finished_at_ns,
   'purpose':c.RUNTIME_INIT_PURPOSE,'probe_label':global_labels,
   'source_sha256':{path:manifest['source_sha256'][path] for path in paths},
   'images':{runtime:manifest['images'][runtime]['id'] for runtime in ('native','go')},
   'cpus':2,'memory':'1g','memory_bytes':1073741824,'pids_limit':256,
   'initial_inventory':initial,'containers':[native,go],'cleanup':cleanup,
   'signals':[],'error':None,'pass':True,
  }
  return value,manifest
 def rewrite_runtime_init_inspect(self,command,mutate):
  items=c.loads_json(command['stdout']);mutate(items[0])
  command['stdout']=json.dumps(items,sort_keys=True,separators=(',',':'))+'\n'
  command['sha256']=hashlib.sha256(
   (command['stdout']+'\0'+command['stderr']).encode()
  ).hexdigest()
 def test_current_registry_and_reports_match(self):
  if M.get('status')=='passed':
   self.assertEqual(c.validate_all()['artifacts'],c.REGISTRY['artifact_count'])
  else:
   with self.assertRaises(c.ContractError):c.validate_all()
 def test_dynamic_eszip_is_bound_to_the_fresh_manifest_digest(self):
  name='byonm-go-remote.eszip';spec=c.REGISTRY['artifacts'][name]
  self.assertEqual(spec.get('digest_policy'),'manifest');self.assertNotIn('sha256',spec)
  c.validate_artifact(name,None,REPORTS/name,copy.deepcopy(TEST_M),REPORTS,check_mtime=False,
                      eszip_info={'modules':spec['module_count']})
 def test_dynamic_eszip_manifest_digest_drift_is_rejected(self):
  name='byonm-go-remote.eszip';spec=c.REGISTRY['artifacts'][name];manifest=copy.deepcopy(TEST_M)
  manifest['completed'][spec['stage']]['artifacts'][name]='0'*64
  with self.assertRaisesRegex(c.ContractError,'manifest digest differs'):
   c.validate_artifact(name,None,REPORTS/name,manifest,REPORTS,check_mtime=False,
                       eszip_info={'modules':spec['module_count']})
 def test_unknown_eszip_digest_policy_is_rejected(self):
  name='byonm-go-remote.eszip';spec=c.REGISTRY['artifacts'][name]
  with mock.patch.dict(spec,{'digest_policy':'accept-anything'}):
   with self.assertRaisesRegex(c.ContractError,'digest policy'):
    c.validate_artifact(name,None,REPORTS/name,copy.deepcopy(TEST_M),REPORTS,check_mtime=False,
                        eszip_info={'modules':spec['module_count']})
 def test_core_count_failure_rejected_even_if_hash_were_synchronized(self):
  v=load('functional.json');v['passed']=107;self.rejected('functional.json',v,'count')
 def test_boolean_cannot_impersonate_comparison_count(self):
  v=load('functional.json');v['passed']=True;self.rejected('functional.json',v,'not integers')
 def test_production_gate_rejects_semantically_forged_artifacts(self):
  with tempfile.TemporaryDirectory() as td:
   out=Path(td);source={
    '.':{'kind':'directory','mode':0o755},
    'source.py':{'kind':'regular','mode':0o644,'sha256':'a'*64},
   };completed={}
   for stage in production_gate.CORE_STAGES:
    name=stage+'.json';path=out/name;path.write_text('{"pass":true}\n')
    completed[stage]={'finished_at':'2026-10-10T00:01:00Z','artifacts':{name:hashlib.sha256(path.read_bytes()).hexdigest()}}
   images={role:{'id':'sha256:'+digit*64,'ref':role+':fixed'} for role,digit in zip(production_gate.CORE_IMAGE_NAMES,'12345')}
   report={
    'schema_version':2,'status':'passed','stage':'complete',
    'started_at':'2026-10-10T00:00:00Z','finished_at':'2026-10-10T00:02:00Z',
    'required_stages':list(production_gate.CORE_STAGES),'completed':completed,
    'source_sha256':production_gate.source_content_hashes(source),
    'source_snapshot_sha256':production_gate.snapshot_digest(
     production_gate.source_content_hashes(source),
    ),
    'images':images,
   }
   def reject_semantics(**_):raise c.ContractError('forged functional verdict')
   by_ref={row['ref']:{'id':row['id']} for row in images.values()}
   with self.assertRaisesRegex(production_gate.GateFailure,'semantic contract failed'):
    production_gate.validate_core(report,source,out,lambda ref:by_ref[ref],reject_semantics)
 def test_core_case_semantic_failure_rejected(self):
  v=load('functional.json');v['cases'][0]['equal']=False;v['passed']=107
  self.rejected('functional.json',v)
 def test_functional_observation_omission_is_rejected(self):
  v=load('functional.json');v['http_observations'].pop()
  self.rejected('functional.json',v,'count')
 def test_functional_observation_addition_is_rejected(self):
  v=load('functional.json');v['http_observations'].append(copy.deepcopy(v['http_observations'][-1]))
  self.rejected('functional.json',v,'count')
 def test_s3_case_failure_rejected(self):
  v=load('s3-functional.json');v['cases'][0]['go']['pass']=False;v['cases'][0]['equal']=False;v['passed']=16
  self.rejected('s3-functional.json',v)
 def test_exact_case_set_rejects_replacement(self):
  v=load('network-functional.json');v[0]['case']='invented-green-case';self.rejected('network-functional.json',v,'identity')
 def test_row_image_cross_binding_rejected(self):
  v=load('network-functional.json');v[0]['image']='sha256:'+'f'*64;self.rejected('network-functional.json',v,'image mismatch')

 def test_top_status_failure_rejected(self):
  v=load('http2-ws-extended.json');v['status']='failed';self.rejected('http2-ws-extended.json',v,'not passed')
 def test_verified_difference_cannot_be_cleared(self):
  v=load('wait-until-differences.json');v[0]['verified_difference']=False;self.rejected('wait-until-differences.json',v,'not true')
 def test_source_binding_rejected(self):
  v,manifest=self.runtime_init_environment();k=next(iter(v['source_sha256']));v['source_sha256'][k]='0'*64
  with self.assertRaisesRegex(c.ContractError,'source mismatch'):
   c.validate_artifact('runtime-init-environment.json',v,REPORTS/'runtime-init-environment.json',manifest,REPORTS,check_mtime=False)
 def test_environment_snapshot_requires_exact_manifest_source_map(self):
  v=load('environment.json');v['source_sha256']=copy.deepcopy(TEST_M['source_sha256']);check('environment.json',v)
  v['source_sha256'].pop(next(iter(v['source_sha256'])))
  self.rejected('environment.json',v,'source snapshot differs from manifest')
 def test_environment_snapshot_rejects_extra_source_path(self):
  v=load('environment.json');v['source_sha256']=copy.deepcopy(TEST_M['source_sha256']);v['source_sha256']['invented']='0'*64
  self.rejected('environment.json',v,'source snapshot differs from manifest')
 def test_environment_producer_uses_canonical_source_inventory(self):
  canonical={'directory-link':hashlib.sha256(b'symlink\0target').hexdigest()}
  image_id='sha256:'+'1'*64
  def command(args):
   if args[:3]==['git','-C',str(environment_probe.ROOT.parent/'edge-runtime')]:
    return '' if args[3:] == ['status','--porcelain'] else 'native-pin'
   suffix=args[len(environment_probe.DOCKER_COMMAND):]
   if suffix[:2]==['run','--rm']:return 'go version go1.test'
   if suffix[:1]==['version']:return 'docker-version'
   if suffix[:1]==['ps']:return ''
   raise AssertionError(args)
  image_record={'id':image_id,'digests':[],'size_bytes':1}
  compose_record={'container_id':'a'*64,'image_id':image_id}
  with mock.patch.object(environment_probe,'sources',return_value=canonical),mock.patch.object(environment_probe,'command',side_effect=command),mock.patch.object(environment_probe,'image_record',return_value=image_record),mock.patch.object(environment_probe,'compose_binding',return_value=compose_record):
   self.assertEqual(environment_probe.build_environment()['source_sha256'],canonical)
 def test_environment_producer_rejects_external_compose_overrides(self):
  for variable in environment_probe.FORBIDDEN_COMPOSE_ENVIRONMENT:
   with self.subTest(variable=variable),self.assertRaisesRegex(RuntimeError,'Compose overrides'):
    environment_probe.reject_compose_environment({variable:'malicious'})
 def test_embedded_time_outside_stage_rejected(self):
  v=load('s3-longrun-functional.json');v['finished_at']='2030-01-01T00:00:00Z';self.rejected('s3-longrun-functional.json',v,'outside stage')
 def test_byonm_archive_cross_hash_rejected(self):
  v=load('byonm-functional.json');v['archive_sha256']['byonm-go-simple.eszip']='0'*64
  self.rejected('byonm-functional.json',v,'archive digest')
 def test_byonm_source_omission_rejected(self):
  v=load('byonm-functional.json')
  v['archive_sha256']={name:hashlib.sha256((REPORTS/name).read_bytes()).hexdigest() for name in v['archive_sha256']}
  v['sources'].pop(next(iter(v['sources'])))
  self.rejected('byonm-functional.json',v,'source path set')
 def test_npm_credential_leak_rejected(self):
  v=load('npm-registry-auth.json');v['bundle'][0]['credentialLeaked']=True
  self.rejected('npm-registry-auth.json',v,'credential leaked')
 def test_benchmark_error_rejected(self):
  v=load('performance.json');v['samples'][0]['errors']=1;self.rejected('performance.json',v,'failed samples')
 def test_boolean_cannot_impersonate_numeric_zero(self):
  v=load('performance.json');v['samples'][0]['errors']=False;self.rejected('performance.json',v,'failed samples')
 def test_benchmark_resource_field_omission_rejected(self):
  v=load('performance.json');v['samples'][0]['before'].pop('pids');self.rejected('performance.json',v,'numeric fields')
 def test_environment_limit_drift_rejected(self):
  v,manifest=self.runtime_init_environment();v['cpus']=4
  with self.assertRaisesRegex(c.ContractError,'CPU/memory'):
   c.validate_artifact('runtime-init-environment.json',v,REPORTS/'runtime-init-environment.json',manifest,REPORTS,check_mtime=False)
 def test_runtime_init_environment_hardened_evidence_passes(self):
  v,manifest=self.runtime_init_environment()
  self.assertEqual(v['schema_version'],4)
  self.assertEqual(
   c.REGISTRY['artifacts']['runtime-init-environment.json']['schema_version'],4,
  )
  c.validate_artifact('runtime-init-environment.json',v,REPORTS/'runtime-init-environment.json',manifest,REPORTS,check_mtime=False)
 def test_runtime_init_environment_requires_schema_v4(self):
  for bad in (3,True):
   with self.subTest(schema_version=bad):
    v,manifest=self.runtime_init_environment();v['schema_version']=bad
    with self.assertRaisesRegex(c.ContractError,'schema version'):
     c.validate_artifact('runtime-init-environment.json',v,REPORTS/'runtime-init-environment.json',manifest,REPORTS,check_mtime=False)
 def test_runtime_init_environment_rejects_short_inventory_window(self):
  v,manifest=self.runtime_init_environment();stable=v['initial_inventory']
  base=stable['observations'][0]['observed_at_ns']
  for index,observation in enumerate(stable['observations']):
   nanos=base+index*1000000;seconds,fraction=divmod(nanos,1000000000)
   prefix=c.dt.datetime.fromtimestamp(seconds,c.dt.timezone.utc).strftime('%Y-%m-%dT%H:%M:%S')
   observation['observed_at']=prefix+'.'+str(fraction).zfill(9)+'Z'
   observation['observed_at_ns']=nanos
  stable['observed_span_ns']=stable['observations'][-1]['observed_at_ns']-base
  with self.assertRaisesRegex(c.ContractError,'stable observation window'):
   c.validate_artifact('runtime-init-environment.json',v,REPORTS/'runtime-init-environment.json',manifest,REPORTS,check_mtime=False)
 def test_runtime_init_environment_rejects_inventory_span_forgery(self):
  v,manifest=self.runtime_init_environment();v['cleanup']['observed_span_ns']+=1
  with self.assertRaisesRegex(c.ContractError,'observed span binding'):
   c.validate_artifact('runtime-init-environment.json',v,REPORTS/'runtime-init-environment.json',manifest,REPORTS,check_mtime=False)
 def test_runtime_init_environment_requires_raw_inspect_evidence(self):
  v,manifest=self.runtime_init_environment();v['containers'][0]['inspect'].pop('inspect_command')
  with self.assertRaisesRegex(c.ContractError,'fields differ'):
   c.validate_artifact('runtime-init-environment.json',v,REPORTS/'runtime-init-environment.json',manifest,REPORTS,check_mtime=False)
 def test_runtime_init_environment_rejects_raw_inspect_digest_forgery(self):
  v,manifest=self.runtime_init_environment();v['containers'][0]['inspect']['inspect_command']['sha256']='0'*64
  with self.assertRaisesRegex(c.ContractError,'command digest'):
   c.validate_artifact('runtime-init-environment.json',v,REPORTS/'runtime-init-environment.json',manifest,REPORTS,check_mtime=False)
 def test_runtime_init_environment_rejects_raw_inspect_command_failures(self):
  for field,bad in (
   ('command',['docker','container','inspect','wrong']),
   ('returncode',True),('stderr','daemon warning\n'),('error','CommandTimeout'),
   ('stdout','{}\n'),
  ):
   with self.subTest(field=field):
    v,manifest=self.runtime_init_environment();command=v['containers'][0]['inspect']['inspect_command']
    command[field]=bad
    command['sha256']=hashlib.sha256(
     (command['stdout']+'\0'+command['stderr']).encode()
    ).hexdigest()
    with self.assertRaises(c.ContractError):
     c.validate_artifact('runtime-init-environment.json',v,REPORTS/'runtime-init-environment.json',manifest,REPORTS,check_mtime=False)
 def test_runtime_init_environment_recomputes_initial_inspect_from_raw_json(self):
  v,manifest=self.runtime_init_environment();command=v['containers'][1]['inspect']['inspect_command']
  self.rewrite_runtime_init_inspect(command,lambda info:info['Config'].__setitem__('Cmd',['start']))
  with self.assertRaisesRegex(c.ContractError,'raw command binding'):
   c.validate_artifact('runtime-init-environment.json',v,REPORTS/'runtime-init-environment.json',manifest,REPORTS,check_mtime=False)
 def test_runtime_init_environment_recomputes_all_derived_inspect_fields(self):
  mutations=(
   ('identity',lambda info:info.__setitem__('Id','c'*64)),
   ('environment',lambda info:info['Config'].__setitem__('Env',['PATH=/usr/bin'])),
   ('labels',lambda info:info['Config']['Labels'].__setitem__('go-edge-runtime.runtime','native')),
   ('init',lambda info:info['HostConfig'].__setitem__('Init',False)),
   ('limits',lambda info:info['HostConfig'].__setitem__('NanoCpus',1)),
   ('mount',lambda info:info['Mounts'][0].__setitem__('RW',True)),
   ('port',lambda info:info['NetworkSettings']['Ports']['9000/tcp'][0].__setitem__('HostIp','0.0.0.0')),
   ('state',lambda info:info['State'].__setitem__('Pid',999)),
  )
  for field,mutate in mutations:
   with self.subTest(field=field):
    v,manifest=self.runtime_init_environment();command=v['containers'][1]['inspect']['inspect_command']
    self.rewrite_runtime_init_inspect(command,mutate)
    with self.assertRaisesRegex(c.ContractError,'raw .* binding'):
     c.validate_artifact('runtime-init-environment.json',v,REPORTS/'runtime-init-environment.json',manifest,REPORTS,check_mtime=False)
 def test_runtime_init_environment_rejects_derived_state_not_bound_to_raw_json(self):
  v,manifest=self.runtime_init_environment();v['containers'][0]['inspect']['state']['pid']=999
  with self.assertRaisesRegex(c.ContractError,'raw state binding'):
   c.validate_artifact('runtime-init-environment.json',v,REPORTS/'runtime-init-environment.json',manifest,REPORTS,check_mtime=False)
 def test_runtime_init_environment_recomputes_final_state_from_second_raw_inspect(self):
  v,manifest=self.runtime_init_environment();command=v['containers'][1]['final_state']['inspect_command']
  self.rewrite_runtime_init_inspect(command,lambda info:info['State'].__setitem__('Pid',999))
  with self.assertRaisesRegex(c.ContractError,'raw state binding'):
   c.validate_artifact('runtime-init-environment.json',v,REPORTS/'runtime-init-environment.json',manifest,REPORTS,check_mtime=False)
 def test_runtime_init_environment_binds_final_raw_inspect_identity(self):
  v,manifest=self.runtime_init_environment();command=v['containers'][1]['final_state']['inspect_command']
  self.rewrite_runtime_init_inspect(command,lambda info:info.__setitem__('Id','c'*64))
  with self.assertRaisesRegex(c.ContractError,'raw inspect identity'):
   c.validate_artifact('runtime-init-environment.json',v,REPORTS/'runtime-init-environment.json',manifest,REPORTS,check_mtime=False)
 def test_runtime_init_environment_rejects_global_initial_residue(self):
  v,manifest=self.runtime_init_environment();container_id='c'*64
  observed=v['initial_inventory']['observations'][0]
  observed['stdout']=container_id+'\n';observed['container_ids']=[container_id];observed['pass']=False
  with self.assertRaisesRegex(c.ContractError,'inventory|command output|residue'):
   c.validate_artifact('runtime-init-environment.json',v,REPORTS/'runtime-init-environment.json',manifest,REPORTS,check_mtime=False)
 def test_runtime_init_environment_rejects_missing_init(self):
  v,manifest=self.runtime_init_environment();v['containers'][0]['inspect']['init']=False
  with self.assertRaisesRegex(c.ContractError,' init'):
   c.validate_artifact('runtime-init-environment.json',v,REPORTS/'runtime-init-environment.json',manifest,REPORTS,check_mtime=False)
 def test_runtime_init_environment_rejects_final_oom_restart_and_pid(self):
  for field,bad,needle in (('oom_killed',True,'OOM'),('restart_count',1,'restart'),('pid',0,'PID')):
   with self.subTest(field=field):
    v,manifest=self.runtime_init_environment();v['containers'][1]['final_state'][field]=bad
    with self.assertRaisesRegex(c.ContractError,needle):
     c.validate_artifact('runtime-init-environment.json',v,REPORTS/'runtime-init-environment.json',manifest,REPORTS,check_mtime=False)
 def test_runtime_init_environment_recomputes_unexpected_logs(self):
  v,manifest=self.runtime_init_environment();logs=v['containers'][1]['logs'];logs['stderr']='fatal error: forged green report\n'
  logs['sha256']=hashlib.sha256((logs['stdout']+'\0'+logs['stderr']).encode()).hexdigest()
  with self.assertRaisesRegex(c.ContractError,'unexpected runtime log'):
   c.validate_artifact('runtime-init-environment.json',v,REPORTS/'runtime-init-environment.json',manifest,REPORTS,check_mtime=False)
 def test_runtime_init_environment_rejects_untyped_or_retargeted_absence(self):
  for mutation,needle in (('untyped','typed Docker absence'),('retargeted','target binding')):
   with self.subTest(mutation=mutation):
    v,manifest=self.runtime_init_environment();absence=v['containers'][0]['cleanup']['name_absence']
    if mutation=='untyped':absence['stderr']='permission denied for '+absence['target']+'\n'
    else:absence['target']='some-other-container'
    with self.assertRaisesRegex(c.ContractError,needle):
     c.validate_artifact('runtime-init-environment.json',v,REPORTS/'runtime-init-environment.json',manifest,REPORTS,check_mtime=False)
 def test_runtime_init_environment_rejects_remove_by_name(self):
  v,manifest=self.runtime_init_environment();removal=v['containers'][0]['cleanup']['rm'];removal['target_kind']='container-name';removal['target']=v['containers'][0]['name']
  with self.assertRaisesRegex(c.ContractError,'remove target'):
   c.validate_artifact('runtime-init-environment.json',v,REPORTS/'runtime-init-environment.json',manifest,REPORTS,check_mtime=False)
 def test_runtime_init_environment_rejects_absence_output_rc_and_mixed_error(self):
  for field,bad,needle in (
   ('stdout','[]\nextra\n','stdout allowlist'),
   ('returncode',2,'return code'),
   ('stderr','Error response from daemon: No such container: mixed\npermission denied\n','typed Docker absence'),
  ):
   with self.subTest(field=field):
    v,manifest=self.runtime_init_environment();absence=v['containers'][0]['cleanup']['id_absence'];absence[field]=bad
    with self.assertRaisesRegex(c.ContractError,needle):
     c.validate_artifact('runtime-init-environment.json',v,REPORTS/'runtime-init-environment.json',manifest,REPORTS,check_mtime=False)
 def test_runtime_init_environment_rejects_remove_stdout_not_exact_full_id(self):
  v,manifest=self.runtime_init_environment();v['containers'][0]['cleanup']['rm']['stdout']='removed\n'
  with self.assertRaisesRegex(c.ContractError,'remove output'):
   c.validate_artifact('runtime-init-environment.json',v,REPORTS/'runtime-init-environment.json',manifest,REPORTS,check_mtime=False)
 def test_runtime_init_environment_binds_go_command_environment_and_capability(self):
  for field in ('command','environment','capability'):
   with self.subTest(field=field):
    v,manifest=self.runtime_init_environment();inspect=v['containers'][1]['inspect']
    if field=='command':inspect['command']=['start']
    elif field=='environment':inspect['environment']={}
    else:inspect['limits']['cap_add']=[]
    with self.assertRaises(c.ContractError):
     c.validate_artifact('runtime-init-environment.json',v,REPORTS/'runtime-init-environment.json',manifest,REPORTS,check_mtime=False)
 def test_runtime_init_environment_binds_producer_pid_to_both_names(self):
  v,manifest=self.runtime_init_environment();v['containers'][1]['producer_pid']=4321
  with self.assertRaisesRegex(c.ContractError,'producer PID binding'):
   c.validate_artifact('runtime-init-environment.json',v,REPORTS/'runtime-init-environment.json',manifest,REPORTS,check_mtime=False)
 def test_runtime_init_environment_rejects_pid_drift(self):
  v,manifest=self.runtime_init_environment();final=v['containers'][1]['final_state']
  final['pid']+=1
  self.rewrite_runtime_init_inspect(
   final['inspect_command'],lambda info:info['State'].__setitem__('Pid',final['pid']),
  )
  with self.assertRaisesRegex(c.ContractError,'PID stability'):
   c.validate_artifact('runtime-init-environment.json',v,REPORTS/'runtime-init-environment.json',manifest,REPORTS,check_mtime=False)
 def test_runtime_init_environment_rejects_non_strict_nanosecond_order(self):
  v,manifest=self.runtime_init_environment();row=v['containers'][0]
  row['final_state']['observed_at']=row['inspect']['observed_at']
  row['final_state']['observed_at_ns']=row['inspect']['observed_at_ns']
  with self.assertRaisesRegex(c.ContractError,'evidence order'):
   c.validate_artifact('runtime-init-environment.json',v,REPORTS/'runtime-init-environment.json',manifest,REPORTS,check_mtime=False)
 def test_runtime_init_environment_rejects_cross_stream_panic(self):
  for stdout,stderr in (
   ('runtime-init ready\npani','cked at worker.rs\n'),
   ('cked at worker.rs\n','pani'),
  ):
   with self.subTest(stdout=stdout,stderr=stderr):
    v,manifest=self.runtime_init_environment();logs=v['containers'][1]['logs']
    logs['stdout']=stdout;logs['stderr']=stderr
    logs['sha256']=hashlib.sha256((stdout+'\0'+stderr).encode()).hexdigest()
    with self.assertRaisesRegex(c.ContractError,'unexpected runtime log'):
     c.validate_artifact('runtime-init-environment.json',v,REPORTS/'runtime-init-environment.json',manifest,REPORTS,check_mtime=False)
 def test_runtime_init_environment_log_hash_binds_stream_partition(self):
  v,manifest=self.runtime_init_environment();logs=v['containers'][1]['logs']
  original=logs['sha256'];logs['stdout']='runtime-init ready';logs['stderr']='\n'
  self.assertEqual(logs['stdout']+logs['stderr'],'runtime-init ready\n')
  self.assertEqual(logs['sha256'],original)
  with self.assertRaisesRegex(c.ContractError,'log digest'):
   c.validate_artifact('runtime-init-environment.json',v,REPORTS/'runtime-init-environment.json',manifest,REPORTS,check_mtime=False)
 def test_runtime_init_environment_rejects_expanded_log_failure_modes(self):
  for marker in ('uncaughtException: rejected','worker bootstrap failure','segfault'):
   with self.subTest(marker=marker):
    v,manifest=self.runtime_init_environment();logs=v['containers'][1]['logs']
    logs['stderr']=marker+'\n'
    logs['sha256']=hashlib.sha256((logs['stdout']+'\0'+logs['stderr']).encode()).hexdigest()
    with self.assertRaisesRegex(c.ContractError,'unexpected runtime log'):
     c.validate_artifact('runtime-init-environment.json',v,REPORTS/'runtime-init-environment.json',manifest,REPORTS,check_mtime=False)
 def test_runtime_init_environment_rejects_any_uncaught_log(self):
  v,manifest=self.runtime_init_environment();logs=v['containers'][1]['logs'];logs['stderr']='Uncaught custom rejection\n'
  logs['sha256']=hashlib.sha256((logs['stdout']+'\0'+logs['stderr']).encode()).hexdigest()
  with self.assertRaisesRegex(c.ContractError,'unexpected runtime log'):
   c.validate_artifact('runtime-init-environment.json',v,REPORTS/'runtime-init-environment.json',manifest,REPORTS,check_mtime=False)
 def test_runtime_init_environment_binds_absent_recovery_ownership_expectations(self):
  for field,bad in (
   ('expected_runtime','other'),('expected_image','sha256:'+'0'*64),
   ('observed_identity',{}),('owned',True),
  ):
   with self.subTest(field=field):
    v,manifest=self.runtime_init_environment();probe=v['containers'][1]['recovery']['name_probe']
    probe[field]=bad
    with self.assertRaises(c.ContractError):
     c.validate_artifact('runtime-init-environment.json',v,REPORTS/'runtime-init-environment.json',manifest,REPORTS,check_mtime=False)
 def test_loopback_worker_pid_is_semantic_not_static(self):
  v=load('loopback-policy-docker.json');v['worker_processes']=['/proc/987654']
  check('loopback-policy-docker.json',v)
 def test_loopback_worker_process_evidence_is_strict(self):
  for workers in ([],['/proc/0'],['/proc/not-a-pid'],['/proc/123','/proc/123']):
   with self.subTest(workers=workers):
    v=load('loopback-policy-docker.json');v['worker_processes']=workers
    self.rejected('loopback-policy-docker.json',v,'status/process')
 def test_duplicate_json_key_rejected(self):
  with tempfile.TemporaryDirectory() as td:
   p=Path(td)/'duplicate.json';p.write_text('{"status":"passed","status":"blocked"}\n')
   with self.assertRaisesRegex(ValueError,'duplicate JSON key'):c.load_json(p)
 def test_known_negative_text_does_not_false_positive(self):
  # These contain expected 'runtime failed', 'Failed to load model', known equal=false,
  # and user-upgrade-failed values. Field-aware validation must accept all of them.
  for n in ('functional.json','unbundle-functional.json','known-differences.json','http2-timeout-edges-functional.json'):
   check(n,load(n))
 def test_nested_expected_failed_status_is_not_a_global_verdict(self):
  # A contract may deliberately record a negative outcome. Only declared root
  # gate status is globally constrained; nested payload status is scenario data.
  c.validate_semantics({'expected':{'status':'failed','pass':True}},'synthetic')
 def test_known_difference_counter_is_recomputed(self):
  v=load('known-differences.json');v['different']=1;self.rejected('known-differences.json',v,'not recomputed')
 def test_strict_environment_case_set_cross_checked(self):
  v=load('http2-timeout-edges-environment.json');v['cases'][0]='invented';self.rejected('http2-timeout-edges-environment.json',v)
 def test_watcher_nested_semantics_rejected(self):
  v=load('watcher-current.json');v['cases'][0]['cases'][0]['error']['name']='OtherError';self.rejected('watcher-current.json',v,'watcher semantics')


class ImmutableReportImageBindingTests(unittest.TestCase):
 def setUp(self):
  self.images={
   'go':{'id':'sha256:'+'1'*64,'ref':'go-edge-runtime:local'},
   'native':{'id':'sha256:'+'2'*64,'ref':'native:tag'},
  }
 def test_full_image_id_is_accepted_in_former_ref_fields(self):
  go=self.images['go']['id'];native=self.images['native']['id']
  c.validate_images({
   'rows':[
    {'runtime':'go','image_ref':go,'image':go},
    {'runtime':'native','image_ref':native,'image':{'id':native,'ref':native}},
   ],
   'images':{'go':{'id':go,'ref':go},'native':{'id':native,'ref':native}},
  },self.images,'immutable')
 def test_manifest_tag_cannot_impersonate_executed_image_ref(self):
  for value in (
   {'runtime':'go','image_ref':self.images['go']['ref']},
   {'runtime':'go','image':{'id':self.images['go']['id'],'ref':self.images['go']['ref']}},
   {'images':{
    'go':{'id':self.images['go']['id'],'ref':self.images['go']['ref']},
    'native':self.images['native']['id'],
   }},
  ):
   with self.subTest(value=value),self.assertRaisesRegex(c.ContractError,'mismatch'):
    c.validate_images(value,self.images,'mutable-tag')
 def test_declared_runtime_image_rejects_fail_open_types_and_partial_objects(self):
  for declared in ({},[],None,True,'go-edge-runtime:local','sha256:short',{'id':self.images['go']['id']},{'ref':self.images['go']['id']}):
   with self.subTest(declared=declared),self.assertRaisesRegex(c.ContractError,'image'):
    c.validate_images({'runtime':'go','image':declared},self.images,'strict-row')


class TmpQuotaContractMutations(unittest.TestCase):
 def setUp(self):
  self.run_id='contract-run'
  self.ids={'native':'sha256:'+'1'*64,'go':'sha256:'+'2'*64}
  paths=c.REGISTRY['artifacts']['tmp-quota-environment.json']['source_paths']
  self.manifest={
   'images':{runtime:{'id':image,'ref':runtime+':mutable'} for runtime,image in self.ids.items()},
   'source_sha256':{path:hashlib.sha256(path.encode()).hexdigest() for path in paths},
  }
  self.functional=self.make_functional()
  self.environment=self.make_environment()
 def command(self,outcome,rc,extra=None):
  value={
   'outcome':outcome,'command_outcome':'completed','deadline_seconds':10,
   'elapsed_seconds':.01,'rc':rc,'error_type':None,
  }
  if extra is not None:value.update(extra)
  return value
 def global_cleanup(self):
  return {
   'label_absence':self.command('absent',0,{'container_ids':[]}),
   'daemon':self.command('reachable',0,{'server_version':'27.1.0'}),
   'pass':True,
  }
 def cleanup(self):
  return {
   'rm':self.command('removed',0),
   'inspect_absence':self.command('absent',1),
   'label_absence':self.command('absent',0,{'container_ids':[]}),
   'daemon':self.command('reachable',0,{'server_version':'27.1.0'}),
   'pass':True,
  }
 def ordinary_row(self,runtime,mode):
  return {
   'runtime':runtime,'mode':mode,'image':self.ids[runtime],'pass':True,
   'result':c.tmp_quota_expected_result(runtime,mode),'logs':'',
  }
 def trial(self,item):
  runtime=item['runtime'];order=item['execution_order'];attempt=item['attempt']
  name=f'go-edge-tmpq-{self.run_id}-copy-{order:03d}'
  labels={
   'go-edge-runtime.probe':'tmp-quota','go-edge-runtime.run-id':self.run_id,
   'go-edge-runtime.runtime':runtime,'go-edge-runtime.attempt':str(attempt),
   'go-edge-runtime.execution-order':str(order),
  }
  content='worker log '+str(order)+'\n';encoded=content.encode()
  return {
   **item,'image':self.ids[runtime],'pass':True,'container_name':name,
   'container_id':f'{order:064x}','labels':labels,
   'actual':{
    'image':self.ids[runtime],'config_image':self.ids[runtime],'name':'/'+name,
    'resources':{'nano_cpus':2000000000,'memory_bytes':1073741824,'pids_limit':256},
    'labels':copy.deepcopy(labels),'probe_labels':copy.deepcopy(labels),
    'fixture_mount':{
     'type':'bind','source':str((ROOT/'integration/functions/tmp-quota').resolve()),
     'destination':'/app/probe','rw':False,
    },
    'restart_count':0,'pass':True,'mismatches':[],
   },
   'readiness':{
    'phase':'readiness','outcome':'ready','deadline_seconds':15,
    'elapsed_seconds':.1,'status':200,'result':'ready','error_type':None,'attempts':1,
   },
   'request':{
    'phase':'request','outcome':'exact_success','deadline_seconds':20,
    'elapsed_seconds':.1,'status':200,
    'result':c.tmp_quota_expected_result(runtime,'copy-concurrent'),'error_type':None,
   },
   'post_state':{
    'outcome':'inspected','observed':{
     'status':'running','running':True,'exit_code':0,'oom_killed':False,
     'error':'','restart_count':0,
    },'pass':True,'error_type':None,
   },
   'logs_sha256':hashlib.sha256(encoded).hexdigest(),
   'logs':{'outcome':'captured','bytes':len(encoded),'content':content,'error_type':None},
   'cleanup':self.cleanup(),
  }
 def make_functional(self):
  ordinary=[self.ordinary_row(runtime,mode) for mode in c.TMP_QUOTA_ORDINARY_MODES for runtime in ('native','go')]
  trials=[self.trial(item) for item in c.tmp_quota_copy_schedule()]
  return {
   'schema_version':2,'policy':copy.deepcopy(c.TMP_QUOTA_POLICY),
   'equivalent':[row for row in ordinary if row['mode'] in c.TMP_QUOTA_EQUIVALENT_MODES],
   'differences':[row for row in ordinary if row['mode'] not in c.TMP_QUOTA_EQUIVALENT_MODES],
   'copy_concurrent':{
    'pass':True,
    'classification':{key:(60 if key=='exact_success' else 0) for key in c.TMP_QUOTA_CLASSIFICATIONS},
    'summary':{
     'scheduled_trials':60,'executed_trials':60,'native_trials':30,'go_trials':30,
     'native_exact_successes':30,'go_exact_successes':30,
     'request_retries':0,'accepted_timeouts':0,
    },
    'trials':trials,'global_cleanup':self.global_cleanup(),'total_elapsed_seconds':60.0,
   },
  }
 def make_environment(self):
  return {
   'schema_version':2,'run_id':self.run_id,'started_at':'2026-10-09T00:00:00Z',
   'finished_at':'2026-10-09T00:01:00Z','purpose':c.TMP_QUOTA_PURPOSE,
   'policy':copy.deepcopy(c.TMP_QUOTA_POLICY),'source_sha256':copy.deepcopy(self.manifest['source_sha256']),
   'images':copy.deepcopy(self.ids),'image_refs':copy.deepcopy(self.ids),
   'cpus':2,'memory':'1g','memory_bytes':1073741824,'pids_limit':256,
   'matrix_deadline_seconds':900,'pass':True,
   'matrix':{
    'scheduled_trials':78,'executed_trials':78,'deadline_seconds':900,
    'elapsed_seconds':60.0,'deadline_exceeded':False,'stop_reason':None,
   },
   'initial_cleanup':self.global_cleanup(),
   'global_cleanup':copy.deepcopy(self.functional['copy_concurrent']['global_cleanup']),
  }
 def validate(self,functional=None,environment=None):
  functional=self.functional if functional is None else functional
  environment=self.environment if environment is None else environment
  c.validate_tmp_quota_functional(functional,self.manifest,'tmp-quota-functional.json',environment)
  c.validate_tmp_quota_environment(environment,self.manifest,'tmp-quota-environment.json',functional)
 def rejected_functional(self,mutate,needle=None):
  value=copy.deepcopy(self.functional);mutate(value)
  with self.assertRaises(c.ContractError) as caught:
   c.validate_tmp_quota_functional(value,self.manifest,'tmp-quota-functional.json',self.environment)
  if needle:self.assertIn(needle,str(caught.exception))
 def rejected_environment(self,mutate,needle=None):
  value=copy.deepcopy(self.environment);mutate(value)
  with self.assertRaises(c.ContractError) as caught:
   c.validate_tmp_quota_environment(value,self.manifest,'tmp-quota-environment.json',self.functional)
  if needle:self.assertIn(needle,str(caught.exception))
 def test_valid_synthetic_matrix(self):
  self.validate()
  self.assertTrue(c.strict_equal(c.TMP_QUOTA_POLICY,tmp_quota_probe.POLICY))
  self.assertEqual(c.tmp_quota_copy_schedule(),tmp_quota_probe.copy_schedule())
  self.assertEqual(c.tmp_quota_expected_result('native','copy-concurrent'),{'copies':2,'total':24,'extra':True})
  self.assertEqual(c.tmp_quota_expected_result('go','copy-concurrent'),{'copies':1,'total':16,'extra':False})
  with tempfile.TemporaryDirectory() as td:
   reports=Path(td);functional_path=reports/'tmp-quota-functional.json';environment_path=reports/'tmp-quota-environment.json'
   functional_path.write_text(json.dumps(self.functional)+'\n');environment_path.write_text(json.dumps(self.environment)+'\n')
   manifest=copy.deepcopy(self.manifest)
   manifest.update({
    'started_at':'2026-10-09T00:00:00Z','started_at_ns':0,
    'completed':{'tmp-quota':{'finished_at':'2026-10-09T00:01:01Z'}},
   })
   c.validate_artifact('tmp-quota-functional.json',self.functional,functional_path,manifest,reports,check_mtime=False)
   c.validate_artifact('tmp-quota-environment.json',self.environment,environment_path,manifest,reports,check_mtime=False)
 def test_ordinary_result_mutations_are_rejected(self):
  for field,value in (('copies',9),('total',9),('extra',True)):
   with self.subTest(field=field):
    def mutate(report,field=field,value=value):
     row=next(x for x in report['differences'] if x['runtime']=='go' and x['mode']=='copy')
     row['result'][field]=value
    self.rejected_functional(mutate,'exact result')
 def test_ordinary_error_field_is_rejected(self):
  self.rejected_functional(lambda v:v['equivalent'][0].update(error='hidden'),'fields differ')
 def test_timeout_or_error_is_rejected_even_with_recounted_classification(self):
  def mutate(value):
   row=value['copy_concurrent']['trials'][0];row['request'].update(outcome='timeout',status=None,result=None,error_type='TimeoutError')
   value['copy_concurrent']['classification']['exact_success']=59
   value['copy_concurrent']['classification']['timeout']=1
   value['copy_concurrent']['summary']['native_exact_successes']=29
  self.rejected_functional(mutate,'request outcome')
 def test_missing_extra_and_duplicate_trials_are_rejected(self):
  mutations=(
   lambda v:v['copy_concurrent']['trials'].pop(),
   lambda v:v['copy_concurrent']['trials'].append(copy.deepcopy(v['copy_concurrent']['trials'][-1])),
   lambda v:v['copy_concurrent']['trials'].__setitem__(1,copy.deepcopy(v['copy_concurrent']['trials'][0])),
  )
  for index,mutate in enumerate(mutations):
   with self.subTest(index=index):self.rejected_functional(mutate)
 def test_execution_order_and_attempt_pairing_are_rejected(self):
  for mutate in (
   lambda v:v['copy_concurrent']['trials'].__setitem__(slice(0,2),list(reversed(v['copy_concurrent']['trials'][0:2]))),
   lambda v:v['copy_concurrent']['trials'][2].__setitem__('attempt',99),
  ):
   with self.subTest(mutate=mutate):self.rejected_functional(mutate,'schedule')
 def test_boolean_cannot_impersonate_trial_count(self):
  self.rejected_functional(lambda v:v['copy_concurrent']['summary'].__setitem__('executed_trials',True),'summary')
 def test_duplicate_container_name_and_id_are_rejected(self):
  for field in ('container_name','container_id'):
   def mutate(value,field=field):value['copy_concurrent']['trials'][1][field]=value['copy_concurrent']['trials'][0][field]
   with self.subTest(field=field):self.rejected_functional(mutate,'container')
 def test_label_resource_and_image_drift_are_rejected(self):
  mutations=(
   lambda v:v['copy_concurrent']['trials'][0]['labels'].__setitem__('go-edge-runtime.attempt','2'),
   lambda v:v['copy_concurrent']['trials'][0]['actual']['resources'].__setitem__('pids_limit',512),
   lambda v:v['copy_concurrent']['trials'][0].__setitem__('image',self.ids['go']),
   lambda v:v['copy_concurrent']['trials'][0]['actual'].__setitem__('config_image',self.ids['go']),
  )
  for index,mutate in enumerate(mutations):
   with self.subTest(index=index):self.rejected_functional(mutate)
 def test_oom_restart_and_health_drift_are_rejected(self):
  mutations=(
   lambda v:v['copy_concurrent']['trials'][0]['post_state']['observed'].__setitem__('oom_killed',True),
   lambda v:v['copy_concurrent']['trials'][0]['actual'].__setitem__('restart_count',1),
   lambda v:v['copy_concurrent']['trials'][0]['readiness'].__setitem__('status',503),
  )
  for index,mutate in enumerate(mutations):
   with self.subTest(index=index):self.rejected_functional(mutate)
 def test_cleanup_rc_duration_absence_residue_and_daemon_are_rejected(self):
  mutations=(
   lambda v:v['copy_concurrent']['trials'][0]['cleanup']['rm'].__setitem__('rc',1),
   lambda v:v['copy_concurrent']['trials'][0]['cleanup']['rm'].__setitem__('elapsed_seconds',10.1),
   lambda v:v['copy_concurrent']['trials'][0]['cleanup']['inspect_absence'].__setitem__('rc',2),
   lambda v:v['copy_concurrent']['trials'][0]['cleanup']['inspect_absence'].__setitem__('outcome','present_or_unverified'),
   lambda v:v['copy_concurrent']['trials'][0]['cleanup']['label_absence'].__setitem__('container_ids',['a'*64]),
   lambda v:v['copy_concurrent']['trials'][0]['cleanup']['daemon'].__setitem__('outcome','unreachable'),
  )
  for index,mutate in enumerate(mutations):
   with self.subTest(index=index):self.rejected_functional(mutate)
 def test_log_hash_is_recomputed(self):
  self.rejected_functional(lambda v:v['copy_concurrent']['trials'][0].__setitem__('logs_sha256','0'*64),'logs hash')
 def test_summary_classification_and_total_deadline_are_recomputed(self):
  mutations=(
   lambda v:v['copy_concurrent']['summary'].__setitem__('native_trials',29),
   lambda v:v['copy_concurrent']['classification'].__setitem__('exact_success',59),
   lambda v:v['copy_concurrent'].__setitem__('total_elapsed_seconds',900.1),
  )
  for index,mutate in enumerate(mutations):
   with self.subTest(index=index):self.rejected_functional(mutate)
 def test_global_cleanup_residue_and_daemon_failure_are_rejected(self):
  for field in ('label_absence','daemon'):
   def mutate(value,field=field):
    row=value['copy_concurrent']['global_cleanup'][field]
    if field=='label_absence':row['container_ids']=['b'*64]
    else:row['server_version']=''
   with self.subTest(field=field):self.rejected_functional(mutate)
 def test_environment_run_policy_limits_images_and_source_are_pinned(self):
  mutations=(
   lambda v:v.__setitem__('run_id','INVALID RUN'),
   lambda v:v['policy']['limits'].__setitem__('cpus',3),
   lambda v:v.__setitem__('pids_limit',True),
   lambda v:v['images'].__setitem__('go',self.ids['native']),
   lambda v:v['source_sha256'].__setitem__(next(iter(v['source_sha256'])),'0'*64),
  )
  for index,mutate in enumerate(mutations):
   with self.subTest(index=index):self.rejected_environment(mutate)
 def test_environment_matrix_cleanup_and_duration_are_cross_bound(self):
  mutations=(
   lambda v:v['matrix'].__setitem__('executed_trials',77),
   lambda v:v['matrix'].__setitem__('elapsed_seconds',59.0),
   lambda v:v['initial_cleanup']['label_absence'].__setitem__('container_ids',['c'*64]),
   lambda v:v['global_cleanup']['daemon'].__setitem__('server_version','different'),
   lambda v:v.__setitem__('finished_at','2026-10-09T00:20:00Z'),
  )
  for index,mutate in enumerate(mutations):
   with self.subTest(index=index):self.rejected_environment(mutate)


class InspectorContractMutations(unittest.TestCase):
 def setUp(self):
  self.rows=[]
  for runtime in ('native','go'):
   for mode in ('inspect','inspect-wait','inspect-brk'):
    for main in (False,True):
     user={'handlerBreakpoint':True,'response':'inspector-value:response','reconnected':True}
     commonjs={'reconnected':True}
     cjs={'reconnected':True}
     if mode=='inspect-brk':
      user['initialPause']={'url':'file:///worker/inspector-user/dependency.ts','reason':'debugCommand','line':0,'column':1}
      commonjs['initialPause']={'url':'file:///worker/inspector-commonjs/index.js','reason':'debugCommand','line':0,'column':1}
      cjs['initialPause']={'url':'file:///worker/inspector-cjs-entry/index.cjs','reason':'debugCommand','line':0,'column':1}
     row={'runtime':runtime,'mode':mode,'inspectMain':main,'pass':True,
          'image':'sha256:'+'1'*64,'image_ref':runtime+'-image',
          'createdBeforeSession':True,'commonJSCreatedBeforeSession':True,
          'workerIsolation':'loopback-policy-required' if runtime=='go' else 'native-runtime',
          'logs':'worker log','version':{'Protocol-Version':'1.3','V8-Version':'13.0'},
          'initialTargets':[{'id':'main'}] if main else [],'userSession':user,
          'commonJSSession':commonjs,'commonJSResponse':'commonjs-inspector-ready'}
     if runtime=='native':
      marker='unsupported media type Cjs for file:///app/functions/inspector-cjs-entry/index.cjs'
      boot_message='worker boot error: failed to bootstrap runtime: '+marker
      event={'event_type':'BootFailure','event':{'msg':boot_message},
             'metadata':{'service_path':'/app/functions/inspector-cjs-entry'}}
      row['logs']+='\nINSPECTOR_EVENT '+json.dumps(event,separators=(',',':'))
      row['cjsEntryKnownDifference']={
       'verified_difference':True,'classification':'native-inspector-package-main-cjs-unsupported',
       'httpStatus':500,'contentType':'text/plain;charset=UTF-8','contentLength':'21',
       'body':'Internal Server Error','targetPresentAfterFailure':False,'logMarker':marker,
       'bootFailure':{'eventType':'BootFailure','servicePath':'/app/functions/inspector-cjs-entry',
                      'message':boot_message},
      }
     else:row.update({'cjsEntryCreatedBeforeSession':True,'cjsEntrySession':cjs,
                      'cjsEntryResponse':'cjs-entry-inspector-ready'})
     if main:row.update({'mainSessionHTTPActivity':True,'mainSession':{'reconnected':True}})
     self.rows.append(row)
 def validate(self):
  c.validate_list(self.rows,c.REGISTRY['artifacts']['inspector-functional.json']['rows'],'inspector-functional.json')
  c.validate_custom('inspector-functional.json',self.rows,{'images':{}},Path('/unused'))
 def test_exact_inspector_matrix_is_accepted(self):self.validate()
 def test_go_worker_isolation_is_required(self):
  next(x for x in self.rows if x['runtime']=='go')['workerIsolation']='native-runtime'
  with self.assertRaisesRegex(c.ContractError,'worker isolation'):self.validate()
 def test_commonjs_reconnect_is_required(self):
  self.rows[0]['commonJSSession']['reconnected']=False
  with self.assertRaisesRegex(c.ContractError,'reconnect'):self.validate()
 def test_commonjs_break_requires_initial_pause(self):
  next(x for x in self.rows if x['mode']=='inspect-brk')['commonJSSession'].pop('initialPause')
  with self.assertRaisesRegex(c.ContractError,'fields'):self.validate()
 def test_commonjs_non_break_rejects_fabricated_pause(self):
  next(x for x in self.rows if x['mode']=='inspect')['commonJSSession']['initialPause']={'url':'fake','reason':'debugCommand','line':0,'column':0}
  with self.assertRaisesRegex(c.ContractError,'fields'):self.validate()
 def test_native_cjs_entry_difference_is_exact(self):
  row=next(x for x in self.rows if x['runtime']=='native')
  row['cjsEntryKnownDifference']['httpStatus']=200
  with self.assertRaisesRegex(c.ContractError,'native CJS entry difference'):self.validate()
 def test_native_cjs_entry_difference_requires_log_evidence(self):
  row=next(x for x in self.rows if x['runtime']=='native')
  row['logs']='worker log'
  with self.assertRaisesRegex(c.ContractError,'native CJS entry log evidence'):self.validate()
 def test_native_cjs_entry_difference_requires_structured_raw_event(self):
  row=next(x for x in self.rows if x['runtime']=='native')
  row['logs']=row['cjsEntryKnownDifference']['logMarker']
  with self.assertRaisesRegex(c.ContractError,'structured BootFailure log evidence'):self.validate()
 def test_go_cjs_entry_reconnect_is_required(self):
  row=next(x for x in self.rows if x['runtime']=='go')
  row['cjsEntrySession']['reconnected']=False
  with self.assertRaisesRegex(c.ContractError,'reconnect'):self.validate()
 def test_go_cjs_entry_response_is_required(self):
  row=next(x for x in self.rows if x['runtime']=='go')
  row['cjsEntryResponse']='wrong'
  with self.assertRaisesRegex(c.ContractError,'startup/response'):self.validate()
 def test_commonjs_response_is_required(self):
  self.rows[0]['commonJSResponse']='wrong'
  with self.assertRaisesRegex(c.ContractError,'CommonJS response'):self.validate()
 def test_go_cjs_entry_break_requires_exact_source(self):
  row=next(x for x in self.rows if x['runtime']=='go' and x['mode']=='inspect-brk')
  row['cjsEntrySession']['initialPause']['url']='file:///wrong.cjs'
  with self.assertRaisesRegex(c.ContractError,'initial pause source'):self.validate()


class InspectorProbeEvidenceTests(unittest.TestCase):
 def test_structured_boot_failure_is_normalized(self):
  from scripts import probe_inspector
  service='/app/functions/inspector-cjs-entry'
  message='worker boot error: failed to bootstrap runtime: unsupported media type Cjs for file:///app/functions/inspector-cjs-entry/index.cjs'
  event={'timestamp':'2026-10-10T00:00:00Z','event_type':'BootFailure','event':{'msg':message},'metadata':{'service_path':service,'execution_id':'ignored'}}
  logs='prefix\nINSPECTOR_EVENT '+json.dumps(event)+'\nsuffix'
  self.assertEqual(probe_inspector.find_boot_failure(logs,service,message),{
   'eventType':'BootFailure','servicePath':service,'message':message,
  })
 def test_boot_failure_rejects_wrong_service_or_message(self):
  from scripts import probe_inspector
  event={'event_type':'BootFailure','event':{'msg':'wrong'},'metadata':{'service_path':'/wrong'}}
  logs='INSPECTOR_EVENT '+json.dumps(event)
  self.assertIsNone(probe_inspector.find_boot_failure(logs,'/expected','expected'))
 def test_boot_failure_ignores_malformed_event_lines(self):
  from scripts import probe_inspector
  self.assertIsNone(probe_inspector.find_boot_failure('INSPECTOR_EVENT {bad json','/expected','expected'))
 def test_boot_failure_ignores_non_object_json_and_fields(self):
  from scripts import probe_inspector
  lines=(
   'INSPECTOR_EVENT []',
   'INSPECTOR_EVENT null',
   'INSPECTOR_EVENT '+json.dumps({'event_type':'BootFailure','metadata':[],'event':{'msg':'expected'}}),
   'INSPECTOR_EVENT '+json.dumps({'event_type':'BootFailure','metadata':{'service_path':'/expected'},'event':[]}),
  )
  for line in lines:
   with self.subTest(line=line):
    self.assertIsNone(probe_inspector.find_boot_failure(line,'/expected','expected'))


class EngineBuildContractMutations(unittest.TestCase):
 def setUp(self):
  self.patch='1'*64;self.native_frame_patch='9'*64
  self.manifest={'images':{},'source_sha256':{
   'engine/Dockerfile.builder':'2'*64,
   'engine/README.md':'3'*64,
   'engine/deno-inspector.patch':self.patch,
   'engine/deno-native-frame.patch':self.native_frame_patch,
  }}
  self.value={
   'schema':1,'engine':'deno','version':'2.1.4','target':'x86_64-unknown-linux-gnu',
   'capabilities':['standalone-inspector-v5','main-inspector-ephemeral-v1','isolate-resources-v3','runtime-init-v1','native-frame-v1'],
   'archive_sha256':'4'*64,'denort_sha256':'5'*64,'deno_cli_sha256':'6'*64,
   'source_tar_sha256':'7'*64,'patch_sha256':self.patch,
   'native_frame_patch_sha256':self.native_frame_patch,'toolchain_image':'sha256:'+'8'*64,
   'build_flags':copy.deepcopy(c.ENGINE_BUILD_FLAGS),
   'build_inputs_sha256':{
    'engine/Dockerfile.builder':'2'*64,
    'engine/deno-inspector.patch':self.patch,
    'engine/deno-native-frame.patch':self.native_frame_patch,
   },
  }
 def validate(self):c.validate_custom('engine-build-manifest.json',self.value,self.manifest,Path('/unused'))
 def test_exact_build_input_and_patch_binding(self):self.validate()
 def test_build_input_omission_is_rejected(self):
  self.value['build_inputs_sha256'].pop('engine/Dockerfile.builder')
  with self.assertRaisesRegex(c.ContractError,'exact build inputs'):self.validate()
 def test_patch_hash_forgery_is_rejected(self):
  forged='0'*64;self.value['patch_sha256']=forged;self.value['build_inputs_sha256']['engine/deno-inspector.patch']=forged
  with self.assertRaisesRegex(c.ContractError,'exact build inputs|patch hash'):self.validate()
 def test_native_frame_patch_hash_forgery_is_rejected(self):
  forged='0'*64;self.value['native_frame_patch_sha256']=forged;self.value['build_inputs_sha256']['engine/deno-native-frame.patch']=forged
  with self.assertRaisesRegex(c.ContractError,'exact build inputs|native frame patch hash'):self.validate()
 def test_boolean_schema_is_rejected(self):
  self.value['schema']=True
  with self.assertRaisesRegex(c.ContractError,'schema type/value'):self.validate()
 def test_float_build_flag_is_rejected(self):
  self.value['build_flags']['jobs']=2.0
  with self.assertRaisesRegex(c.ContractError,'build flag jobs'):self.validate()
 def test_integer_cannot_impersonate_boolean_build_flag(self):
  self.value['build_flags']['release_lto']=0
  with self.assertRaisesRegex(c.ContractError,'build flag release_lto'):self.validate()


class EngineImageAttestationContractMutations(unittest.TestCase):
 def setUp(self):
  self.temporary=tempfile.TemporaryDirectory();self.reports=Path(self.temporary.name)
  self.addCleanup(self.temporary.cleanup)
  self.a=c.engine_image_attestation
  self.source_snapshot='a'*64;self.wrapper_sha='b'*64
  self.build={
   'schema':1,'engine':'deno','version':'2.1.4','target':'x86_64-unknown-linux-gnu',
   'capabilities':copy.deepcopy(self.a.REQUIRED_CAPABILITIES),
   'archive':'denort-x86_64-unknown-linux-gnu.zip',
   'archive_sha256':'c'*64,'denort_sha256':'d'*64,'deno_cli_sha256':'e'*64,
   'source_tar_sha256':'1'*64,'patch_sha256':'2'*64,
   'native_frame_patch_sha256':'4'*64,'toolchain_image':'sha256:'+'3'*64,
   'build_inputs_sha256':{
    'engine/Dockerfile.builder':'5'*64,
    'engine/deno-inspector.patch':'2'*64,
    'engine/deno-native-frame.patch':'4'*64,
   },
   'build_flags':copy.deepcopy(c.ENGINE_BUILD_FLAGS),
  }
  build_path=self.reports/'engine-build-manifest.json'
  build_path.write_text(json.dumps(self.build,indent=2,sort_keys=True)+'\n')
  build_sha=hashlib.sha256(build_path.read_bytes()).hexdigest()
  self.images={
   'engine':self.image_record('5','go-edge-deno-engine:2.1.4-resources-v5'),
   'go':self.image_record('6','go-edge-runtime:local'),
   'tests':self.image_record('7','go-edge-runtime-tests:local'),
   'native':self.image_record('8','native:pinned'),
   's3':self.image_record('9','s3:pinned'),
  }
  runtime_attestation={
   'schema':self.a.PIN_SCHEMA,'engine':'deno','version':'2.1.4',
   'target':'x86_64-unknown-linux-gnu','archive_sha256':self.build['archive_sha256'],
   'deno_cli_sha256':self.build['deno_cli_sha256'],
   'required_capabilities':copy.deepcopy(self.a.REQUIRED_CAPABILITIES),
  }
  evidence_images={}
  for role,digit in (('engine','5'),('go','6'),('tests','7')):
   files={
    'engine_manifest':self.file(self.a.MANIFEST_PATH,build_sha),
    'engine_archive':self.file(self.a.ENGINE_DIRECTORY+'/'+self.build['archive'],self.build['archive_sha256']),
    'archive_denort':{'member':'denort','sha256':self.build['denort_sha256'],'size_bytes':11},
    'deno_cli':self.file(self.a.CLI_PATH,self.build['deno_cli_sha256']),
   }
   record={'id':'sha256:'+digit*64,'files':files}
   if role=='go':
    files['runtime']=self.file(self.a.PROD_RUNTIME_PATH,'f'*64)
    record['runtime_attestation']=copy.deepcopy(runtime_attestation)
   elif role=='tests':
    files['runtime']=self.file(self.a.TEST_RUNTIME_PATH,'f'*64)
    files['go_wrapper']=self.file(self.a.TEST_GO_WRAPPER_PATH,self.wrapper_sha)
    files['go_real']=self.file(self.a.TEST_GO_REAL_PATH,'0'*64)
    record['runtime_attestation']=copy.deepcopy(runtime_attestation)
    record['environment']=copy.deepcopy(self.a.TEST_REQUIRED_ENVIRONMENT)
   evidence_images[role]=record
  evidence={
   'source':{
    'verification_path':'reports/verification.json',
    'verification_sha256':'8'*64,
    'verification_source_snapshot_sha256':self.source_snapshot,
    'verification_image_records_sha256':self.a.canonical_sha256({role:self.images[role] for role in self.a.IMAGE_ROLES}),
    'engine_build_manifest_path':'reports/engine-build-manifest.json',
    'engine_build_manifest_sha256':build_sha,
    'go_wrapper_source_path':'scripts/go_with_engine_pins.sh',
    'go_wrapper_source_sha256':self.wrapper_sha,
   },
   'manifest':copy.deepcopy(self.build),
   'images':evidence_images,
   'runtime_probe_contract':copy.deepcopy(self.a.PROBE_CONTRACT),
   'relationships':{},
  }
  evidence['relationships']=self.a.relationship_values(evidence)
  self.report={
   'schema':self.a.REPORT_SCHEMA,'command':'collect','status':'passed',
   'recorded_at':'2026-01-01T00:00:00Z','expected':None,
   'evidence':evidence,'errors':[],
  }
  self.manifest={
   'images':self.images,'source_snapshot_sha256':self.source_snapshot,
   'source_sha256':{'scripts/go_with_engine_pins.sh':self.wrapper_sha},
  }
 def image_record(self,digit,ref):
  return {'ref':ref,'id':'sha256:'+digit*64,'repo_digests':[],'size_bytes':123}
 def file(self,path,digest):return {'path':path,'sha256':digest,'size_bytes':11}
 def validate(self,value=None):
  c.validate_custom('engine-image-attestation.json',value or self.report,self.manifest,self.reports)
 def rejected(self,value,needle):
  with self.assertRaisesRegex(c.ContractError,needle):self.validate(value)
 def test_exact_contract_is_accepted(self):self.validate()
 def test_role_id_drift_is_rejected_after_relationship_recomputation(self):
  value=copy.deepcopy(self.report);value['evidence']['images']['go']['id']='sha256:'+'a'*64
  value['evidence']['relationships']=self.a.relationship_values(value['evidence'])
  self.rejected(value,'image ID go')
 def test_canonical_image_record_hash_forgery_is_rejected(self):
  value=copy.deepcopy(self.report);value['evidence']['source']['verification_image_records_sha256']='0'*64
  self.rejected(value,'canonical verification image records')
 def test_source_snapshot_drift_is_rejected(self):
  value=copy.deepcopy(self.report);value['evidence']['source']['verification_source_snapshot_sha256']='0'*64
  self.rejected(value,'source snapshot')
 def test_exact_source_paths_are_required(self):
  for field,replacement,needle in (
   ('verification_path','reports/alternate-verification.json','verification path'),
   ('engine_build_manifest_path','reports/alternate-build.json','build manifest path'),
   ('go_wrapper_source_path','scripts/alternate-wrapper.sh','wrapper path'),
  ):
   with self.subTest(field=field):
    value=copy.deepcopy(self.report);value['evidence']['source'][field]=replacement
    self.rejected(value,needle)
 def test_build_manifest_raw_hash_is_required_even_if_relationships_are_rewritten(self):
  value=copy.deepcopy(self.report);replacement='9'*64
  value['evidence']['source']['engine_build_manifest_sha256']=replacement
  for role in self.a.IMAGE_ROLES:value['evidence']['images'][role]['files']['engine_manifest']['sha256']=replacement
  value['evidence']['relationships']=self.a.relationship_values(value['evidence'])
  self.rejected(value,'build manifest raw hash')
 def test_embedded_build_manifest_must_strictly_match_disk(self):
  value=copy.deepcopy(self.report);value['evidence']['manifest']['source_tar_sha256']='9'*64
  self.rejected(value,'embedded build manifest differs')
 def test_wrapper_hash_drift_is_rejected_even_when_image_relationship_is_rewritten(self):
  value=copy.deepcopy(self.report);replacement='9'*64
  value['evidence']['source']['go_wrapper_source_sha256']=replacement
  value['evidence']['images']['tests']['files']['go_wrapper']['sha256']=replacement
  value['evidence']['relationships']=self.a.relationship_values(value['evidence'])
  self.rejected(value,'wrapper source hash')
 def test_report_verdict_fields_fail_closed(self):
  for field,replacement in (
   ('schema','invented'),('command','verify'),('status','failed'),('expected',{}),('errors',['forged']),
  ):
   with self.subTest(field=field):
    value=copy.deepcopy(self.report);value[field]=replacement
    self.rejected(value,'invalid attestation')
 def test_pre_setup_whole_journal_hash_is_not_compared_to_final_file(self):
  self.report['evidence']['source']['verification_sha256']='0'*64
  self.validate()


class EnvironmentSnapshotContractMutations(unittest.TestCase):
 def setUp(self):
  self.images={
   role:{'id':'sha256:'+digit*64,'ref':role+':ref'}
   for role,digit in zip(('go','native','engine','tests','s3'),'12345')
  }
  def record(digit,digests=None):
   return {'id':'sha256:'+digit*64,'digests':digests or [],'size_bytes':123}
  self.value={
   'native_source':{'head':'c662d97c2e57c42d1f6a94fb1951ff6c730d8010','dirty':False},
   'images':{
    'supabase/edge-runtime:v1.76.2':record('2'),
    'denoland/deno:2.1.4':record('6',[c.DENO_REPO_DIGEST]),
    'go-edge-runtime:local':record('1'),
    'go-edge-runtime-tests:local':record('4'),
    'go-edge-deno-engine:2.1.4-resources-v5':record('3'),
    'quay.io/minio/minio:RELEASE.2025-09-07T16-13-09Z':record('5'),
   },
   'compose':{
    role:{'container_id':digit*64,'image_id':self.images[role]['id']}
    for role,digit in (('go','a'),('native','b'),('s3','c'))
   },
  }
 def validate(self,value=None):c.validate_custom('environment.json',value or self.value,{'images':self.images},Path('/unused'))
 def rejected(self,value,needle):
  with self.assertRaisesRegex(c.ContractError,needle):self.validate(value)
 def test_exact_six_aliases_and_tests_binding_are_accepted(self):self.validate()
 def test_tests_image_id_drift_is_rejected(self):
  value=copy.deepcopy(self.value);value['images']['go-edge-runtime-tests:local']['id']='sha256:'+'9'*64
  self.rejected(value,'image mismatch go-edge-runtime-tests')
 def test_missing_or_extra_alias_is_rejected(self):
  for mutate in (
   lambda images:images.pop('denoland/deno:2.1.4'),
   lambda images:images.__setitem__('invented:latest',{'id':'sha256:'+'9'*64,'digests':[],'size_bytes':1}),
  ):
   with self.subTest(mutate=mutate):
    value=copy.deepcopy(self.value);mutate(value['images']);self.rejected(value,'exact image aliases')
 def test_image_record_types_are_exact(self):
  for field,replacement,needle in (
   ('id','sha256:short','image ID'),('size_bytes',True,'image size'),('digests',[1],'image digests'),
  ):
   with self.subTest(field=field):
    value=copy.deepcopy(self.value);value['images']['go-edge-runtime:local'][field]=replacement
    self.rejected(value,needle)
 def test_image_record_extra_field_is_rejected(self):
  value=copy.deepcopy(self.value);value['images']['go-edge-runtime:local']['invented']=True
  self.rejected(value,'image record')
 def test_deno_pinned_repo_digest_drift_is_rejected(self):
  value=copy.deepcopy(self.value);value['images']['denoland/deno:2.1.4']['digests']=[]
  self.rejected(value,'pinned Deno repo digest')
 def test_compose_role_set_record_shape_and_binding_are_strict(self):
  mutations=(
   (lambda value:value['compose'].pop('s3'),'exact compose roles'),
   (lambda value:value['compose']['go'].__setitem__('extra',True),'compose record'),
   (lambda value:value['compose']['go'].__setitem__('container_id','short'),'compose container ID'),
   (lambda value:value['compose']['go'].__setitem__('image_id','sha256:'+'9'*64),'compose image binding'),
  )
  for mutate,needle in mutations:
   with self.subTest(needle=needle):
    value=copy.deepcopy(self.value);mutate(value);self.rejected(value,needle)


class EngineTestContractMutations(unittest.TestCase):
 def setUp(self):
  self.temporary=tempfile.TemporaryDirectory();self.reports=Path(self.temporary.name)
  self.image_id='sha256:'+'1'*64
  self.image={'ref':self.image_id,'id':self.image_id}
  self.manifest={'images':{'tests':{'ref':'go-edge-runtime-tests:contract','id':self.image_id}},'source_snapshot_sha256':'source-snapshot'}
  self.events=[
   {'Action':'run','Package':'example/pkg','Test':'TestContract'},
   {'Action':'output','Package':'example/pkg','Test':'TestContract','Output':'ordinary test output\n'},
   {'Action':'pass','Package':'example/pkg','Test':'TestContract','Elapsed':.1},
   {'Action':'pass','Package':'example/pkg','Elapsed':.2},
  ]
  self.report={
   'schema_version':1,'status':'passed','started_at':'2026-01-02T00:00:00Z',
   'finished_at':'2026-01-02T00:00:01Z','image':self.image,
   'source_snapshot_sha256':'source-snapshot',
   'command':c.expected_engine_test_command(self.image_id,self.reports),
   'race':True,'exit_code':0,'stderr':'','parse_error':None,
   'packages':[{'package':'example/pkg','action':'pass','elapsed_seconds':.2}],
   'tests':[{'package':'example/pkg','action':'pass','elapsed_seconds':.1,'test':'TestContract'}],
   'summary':{'packages':1,'tests':1,'failed_packages':0,'failed_tests':0},
  }
  self.registry=mock.patch.dict(c.REGISTRY['artifacts'],{'engine-tests.json':{
   'kind':'engine-tests',
   'terminal_tests':[{'package':'example/pkg','test':'TestContract','action':'pass'}],
   'terminal_packages':[{'package':'example/pkg','action':'pass'}],
  }})
  self.registry.start();self.write_events()
 def tearDown(self):
  self.registry.stop();self.temporary.cleanup()
 def write_events(self):
  path=self.reports/'engine-tests.jsonl'
  path.write_text(''.join(json.dumps(row,separators=(',',':'))+'\n' for row in self.events))
  self.report['events']=copy.deepcopy(self.events);self.report['event_count']=len(self.events)
  self.report['events_sha256']=hashlib.sha256(path.read_bytes()).hexdigest()
 def validate(self):c.validate_custom('engine-tests.json',self.report,self.manifest,self.reports)
 def rejected(self,needle=None):
  with self.assertRaises(c.ContractError) as got:self.validate()
  if needle:self.assertIn(needle,str(got.exception))
 def test_valid_minimal_event_stream(self):self.validate()
 def test_mutable_tag_cannot_impersonate_engine_test_image_ref(self):
  self.report['image']['ref']=self.manifest['images']['tests']['ref'];self.rejected('immutable test image')
 def test_mutable_tag_cannot_enter_engine_test_command(self):
  self.report['command']=c.expected_engine_test_command(self.image_id,self.reports)
  self.report['command'][self.report['command'].index(self.image_id)]='go-edge-runtime-tests:contract'
  self.rejected('exact command')
 def test_parse_error_cannot_coexist_with_passed_status(self):
  self.report['parse_error']='line 1 is not a Go test event';self.rejected('parse')
 def test_schema_version_boolean_is_rejected(self):
  self.report['schema_version']=True;self.rejected('schema')
 def test_boolean_failed_count_is_rejected(self):
  self.report['summary']['failed_tests']=False;self.rejected('summary')
 def test_unknown_go_event_action_is_rejected(self):
  self.events[0]['Action']='invented';self.write_events();self.rejected('event')
 def test_unknown_go_event_field_is_rejected(self):
  self.events[0]['invented']=True;self.write_events();self.rejected('field')
 def test_output_field_and_action_must_agree(self):
  self.events[1].pop('Output');self.write_events();self.rejected('Output')
 def test_any_terminal_failure_is_rejected_even_if_later_pass_overwrites_it(self):
  self.events[0]['Action']='fail';self.write_events();self.rejected('failed')
 def test_terminal_action_cannot_be_downgraded_to_skip(self):
  self.events[2]['Action']='skip';self.report['tests'][0]['action']='skip';self.write_events();self.rejected('terminal')
 def test_race_marker_in_json_output_is_rejected(self):
  self.events[1]['Output']='WARNING: DATA RACE\n';self.write_events();self.rejected('race')
 def test_terminal_package_and_test_identity_sets_are_exact(self):
  for event in self.events:event['Package']='invented/pkg'
  for event in self.events:
   if event.get('Test'):event['Test']='TestInvented'
  self.report['packages'][0]['package']='invented/pkg'
  self.report['tests'][0].update({'package':'invented/pkg','test':'TestInvented'})
  self.write_events();self.rejected('identity')
 def test_unregistered_terminal_test_is_rejected_even_when_report_matches_stream(self):
  self.events[3:3]=[
   {'Action':'run','Package':'example/pkg','Test':'TestUnregistered'},
   {'Action':'pass','Package':'example/pkg','Test':'TestUnregistered','Elapsed':.05},
  ]
  self.report['tests'].append({
   'package':'example/pkg','action':'pass','elapsed_seconds':.05,
   'test':'TestUnregistered',
  })
  self.report['summary']['tests']=2
  self.write_events();self.rejected('identity')
 def test_resource_flag_values_must_be_adjacent_and_exact(self):
  index=self.report['command'].index('--cpus');self.report['command'][index+1]='99';self.report['command'].insert(1,'2');self.rejected('resource')


class StrictParserMutations(unittest.TestCase):
 def test_go_rfc3339_nano_fractional_widths_are_accepted(self):
  for width in range(1,10):
   timestamp='2026-10-09T07:19:18.'+('1'*width)+'Z'
   with self.subTest(width=width):
    self.assertTrue(engine_runner.valid_time(timestamp))
    event=engine_runner.strict_event(json.dumps({
     'Time':timestamp,'Action':'pass','Package':'example/pkg','Elapsed':0,
    }),1)
    self.assertEqual(event['Time'],timestamp)
    expected_fraction=(('1'*width)+'000000')[:6]
    self.assertEqual(
     c.parse_time(timestamp).isoformat(),
     '2026-10-09T07:19:18.'+expected_fraction+'+00:00',
    )
 def test_go_rfc3339_nano_rejects_more_than_nine_fractional_digits(self):
  timestamp='2026-10-09T07:19:18.1234567890Z'
  self.assertFalse(engine_runner.valid_time(timestamp))
  with self.assertRaisesRegex(ValueError,'invalid Time'):
   engine_runner.strict_event(json.dumps({
    'Time':timestamp,'Action':'pass','Package':'example/pkg','Elapsed':0,
   }),1)
  with self.assertRaisesRegex(c.ContractError,'bad timestamp'):
   c.parse_time(timestamp)
 def test_production_report_duplicate_key_is_rejected(self):
  with self.assertRaisesRegex(production_gate.GateFailure,'duplicate'):
   production_gate.strict_json_loads('{"status":"failed","status":"passed"}','report')
 def test_jsonl_duplicate_key_is_rejected(self):
  with tempfile.TemporaryDirectory() as directory:
   path=Path(directory)/'events.jsonl';path.write_text('{"Action":"pass","Action":"fail"}\n')
   with self.assertRaisesRegex(ValueError,'duplicate JSON key'):c.load_jsonl(path)
 def test_jsonl_nonfinite_exponent_is_rejected(self):
  with tempfile.TemporaryDirectory() as directory:
   path=Path(directory)/'events.jsonl';path.write_text('{"Action":"pass","nested":{"value":1e999}}\n')
   with self.assertRaisesRegex(ValueError,'non-finite'):c.load_jsonl(path)
 def test_runner_rejects_unknown_event_action(self):
  with self.assertRaisesRegex(ValueError,'Action'):
   engine_runner.strict_event('{"Action":"invented","Package":"example/pkg"}',1)
 def test_runner_rejects_duplicate_and_nonfinite_values(self):
  for raw,needle in (
   ('{"Action":"pass","Action":"fail","Package":"example/pkg"}','duplicate'),
   ('{"Action":"pass","Package":"example/pkg","Elapsed":1e999}','non-finite'),
  ):
   with self.subTest(raw=raw):
    with self.assertRaisesRegex(ValueError,needle):engine_runner.strict_event(raw,1)
 def test_runner_rejects_output_action_mismatch(self):
  with self.assertRaisesRegex(ValueError,'Output/Action'):
   engine_runner.strict_event('{"Action":"output","Package":"example/pkg"}',1)


class EngineRunnerMutations(unittest.TestCase):
 def run_runner(self,stdout='',returncode=0,stderr='',side_effect=None):
  temporary=tempfile.TemporaryDirectory();directory=Path(temporary.name)
  output=directory/'engine-tests.json';events=directory/'engine-tests.jsonl'
  image_id='sha256:'+'1'*64
  argv=['run_engine_tests.py','--image',image_id,'--output',str(output),'--events',str(events)]
  result=SimpleNamespace(stdout=stdout,stderr=stderr,returncode=returncode)
  run_patch=mock.patch.object(engine_runner.subprocess,'run',side_effect=side_effect,return_value=result)
  with mock.patch.object(sys,'argv',argv),run_patch, \
       mock.patch.object(engine_runner,'sources',return_value={'go.mod':'0'*64}), \
       mock.patch.object(engine_runner,'resolve_test_image',return_value={'ref':image_id,'id':image_id}), \
       mock.patch('builtins.print'):
   code=engine_runner.main()
  report=c.load_json(output);raw=events.read_text();temporary.cleanup()
  return code,report,raw
 def stream(self,*events):return ''.join(json.dumps(event,separators=(',',':'))+'\n' for event in events)
 def test_valid_stream_recomputes_terminal_rows_and_summary(self):
  raw=self.stream(
   {'Action':'start','Package':'example/pkg'},
   {'Action':'run','Package':'example/pkg','Test':'TestContract'},
   {'Action':'pass','Package':'example/pkg','Test':'TestContract','Elapsed':.1},
   {'Action':'pass','Package':'example/pkg','Elapsed':.2},
  )
  code,report,preserved=self.run_runner(raw)
  self.assertEqual(code,0);self.assertEqual(report['status'],'passed');self.assertEqual(preserved,raw)
  self.assertEqual(report['summary'],{'packages':1,'tests':1,'failed_packages':0,'failed_tests':0})
 def test_fail_then_pass_cannot_be_overwritten(self):
  raw=self.stream(
   {'Action':'fail','Package':'example/pkg','Test':'TestContract','Elapsed':.1},
   {'Action':'pass','Package':'example/pkg','Test':'TestContract','Elapsed':.2},
   {'Action':'fail','Package':'example/pkg','Elapsed':.3},
  )
  code,report,_=self.run_runner(raw,returncode=1)
  self.assertEqual(code,1);self.assertEqual(report['status'],'failed')
  self.assertEqual(report['summary']['failed_tests'],1);self.assertEqual(report['summary']['failed_packages'],1)
  self.assertIn('duplicates terminal',report['parse_error'])
 def test_race_output_fails_closed(self):
  raw=self.stream(
   {'Action':'output','Package':'example/pkg','Test':'TestContract','Output':'WARNING: DATA RACE\n'},
   {'Action':'pass','Package':'example/pkg','Test':'TestContract','Elapsed':.1},
   {'Action':'pass','Package':'example/pkg','Elapsed':.2},
  )
  code,report,_=self.run_runner(raw)
  self.assertEqual(code,1);self.assertEqual(report['status'],'failed')
 def test_subprocess_timeout_writes_failed_report(self):
  timeout=subprocess.TimeoutExpired(['docker'],engine_runner.ENGINE_TEST_TIMEOUT_SECONDS,output=b'',stderr=b'stuck')
  code,report,_=self.run_runner(side_effect=timeout)
  self.assertEqual(code,1);self.assertEqual(report['exit_code'],124)
  self.assertIn('timed out',report['parse_error'])


class ESZIPSubprocessMutations(unittest.TestCase):
 def inspect(self,stdout,returncode=0,stderr=''):
  result=SimpleNamespace(stdout=stdout,stderr=stderr,returncode=returncode)
  with mock.patch.object(c.subprocess,'run',return_value=result):
   return c.inspect_eszips([Path('/evidence/archive.eszip')],Path('/workspace'))
 def test_nonzero_go_parser_exit_is_rejected(self):
  with self.assertRaisesRegex(c.ContractError,'parser failed'):self.inspect('',1,'bad archive')
 def test_invalid_go_parser_json_is_rejected(self):
  with self.assertRaisesRegex(c.ContractError,'invalid JSON'):self.inspect('{')
 def test_go_parser_timeout_is_fail_closed(self):
  with mock.patch.object(c.subprocess,'run',side_effect=subprocess.TimeoutExpired(['go'],120)):
   with self.assertRaisesRegex(c.ContractError,'timed out'):
    c.inspect_eszips([Path('/evidence/archive.eszip')],Path('/workspace'))
 def test_go_parser_start_failure_is_fail_closed(self):
  with mock.patch.object(c.subprocess,'run',side_effect=OSError('no go')):
   with self.assertRaisesRegex(c.ContractError,'could not start'):
    c.inspect_eszips([Path('/evidence/archive.eszip')],Path('/workspace'))
 def test_go_parser_overrides_home_derived_cache_with_private_temporary_cache(self):
  captured={}
  result=SimpleNamespace(
   stdout='[{"path":"/evidence/archive.eszip","modules":1,"checksum":0,"npm_roots":0}]',
   stderr='',returncode=0,
  )
  def run(*args,**kwargs):
   captured.update(kwargs['env'])
   return result
  with mock.patch.dict(c.os.environ, {
   'HOME':'/usr/share/empty', 'GOCACHE':'/usr/share/empty/.cache/go-build',
  }, clear=False):
   with mock.patch.object(c.subprocess,'run',side_effect=run):
    self.assertEqual(
     c.inspect_eszips([Path('/evidence/archive.eszip')],Path('/workspace')),
     {'archive.eszip': {'path':'/evidence/archive.eszip','modules':1,'checksum':0,'npm_roots':0}},
    )
  self.assertIn('GOCACHE',captured)
  self.assertNotEqual(captured['GOCACHE'],'/usr/share/empty/.cache/go-build')
  self.assertFalse(Path(captured['GOCACHE']).exists())
  for name in ('GOPATH','GOMODCACHE'):
   self.assertIn(name,captured)
   self.assertNotIn('/usr/share/empty',captured[name])
   self.assertFalse(Path(captured[name]).exists())
  self.assertEqual(captured['GOENV'],'off')
 def test_duplicate_go_parser_json_key_is_rejected(self):
  raw='[{"path":"/evidence/other.eszip","path":"/evidence/archive.eszip","modules":1,"checksum":0,"npm_roots":0}]'
  with self.assertRaisesRegex(c.ContractError,'duplicate'):self.inspect(raw)
 def test_nonfinite_go_parser_field_is_rejected(self):
  raw='[{"path":"/evidence/archive.eszip","modules":1,"checksum":NaN,"npm_roots":0}]'
  with self.assertRaisesRegex(c.ContractError,'non-finite'):self.inspect(raw)
 def test_go_parser_path_must_match_requested_path(self):
  raw='[{"path":"/forged/archive.eszip","modules":1,"checksum":0,"npm_roots":0}]'
  with self.assertRaisesRegex(c.ContractError,'path'):self.inspect(raw)
 def test_go_parser_schema_rejects_extra_fields(self):
  raw='[{"path":"/evidence/archive.eszip","modules":1,"checksum":0,"npm_roots":0,"ignored":true}]'
  with self.assertRaisesRegex(c.ContractError,'schema'):self.inspect(raw)
 def test_go_parser_numeric_fields_have_exact_types_and_ranges(self):
  for field,value,needle in (
   ('modules',True,'modules'),('modules',0,'modules'),
   ('checksum',-1,'checksum'),('checksum',256,'checksum'),('checksum',False,'checksum'),
   ('npm_roots',-1,'npm_roots'),('npm_roots',False,'npm_roots'),
  ):
   with self.subTest(field=field,value=value):
    row={'path':'/evidence/archive.eszip','modules':1,'checksum':0,'npm_roots':0}
    row[field]=value
    with self.assertRaisesRegex(c.ContractError,needle):self.inspect(json.dumps([row]))
if __name__=='__main__':unittest.main(verbosity=2)
