#!/usr/bin/env python3
"""Run filesystem contracts against two runtimes and the disposable S3 service."""
import argparse,json,time
from pathlib import Path
from urllib.request import urlopen
from urllib.error import HTTPError

p=argparse.ArgumentParser();p.add_argument('--go',default='http://127.0.0.1:19080');p.add_argument('--native',default='http://127.0.0.1:19081');p.add_argument('--output',default='reports/s3-functional.json');a=p.parse_args()
expected={
 'bench-read':{'size':8192,'valid':True},
 'file-fetch':{'status':200,'type':'basic','url':True,'headers':[],'immutable':'TypeError','text':'initialized','clone':'initialized','missing':{'name':'TypeError'}},
 'node-stat-sync-init':{'size':11,'file':True,'proto':'Stats','bigSize':'11','bigType':'bigint','bigProto':'BigIntStats'},
 'basic':{'initialized':'initialized','text':'hello 世界','size':12,'isFile':True,'mtime':True,'mode':0},
 'directory':{'list':[{'name':'sub','isFile':False,'isDirectory':True,'isSymlink':False},{'name':'a.txt','isFile':True,'isDirectory':False,'isSymlink':False}],'isDirectory':True,'size':0,'mtime':None,'after':[]},
 'copy':{'text':'copy-data','removed':{'name':'NotFound'},'missing':{'name':'NotFound'}},
 'handle':{'before':{'name':'NotFound'},'text':'hello','first':2,'firstText':'he','second':3,'eof':None,'unsupported':{'name':'NotSupported'},'exclusive':{'name':'AlreadyExists'}},
 'dispose':{'text':'disposed','doubleDispose':{'name':None},'readAfter':{'name':'BadResource'},'zeroReadAfter':{'name':None},'writeAfter':{'name':'BadResource'},'closeAfter':{'name':'BadResource'},'terminal':{'name':'BadResource'},'raw':{'name':None}},
 'multipart':{'size':6*1024*1024+19,'valid':True},
 'multipart-large':{'size':50*1024*1024+7,'valid':True},
 'stream':{'text':'hello stream'},
 'node':{'text':'node-data','size':9,'isFile':True},
 'node-handle':{'written':6,'read':6,'text':'handle'},
 'node-descriptor':{'read':10,'text':'descriptor'},
 'node-stream':{'text':'node stream'},
 'errors':{'rootOpen':{'name':'TypeError'},'missing':{'name':'NotFound'},'mkdirParent':{'name':'Error'},'realPath':{'name':'NotSupported'},'syncCallback':{'name':'PermissionDenied'}},
}
stat={'size':'11','sizeType':'number','proto':'Stats','instance':True,'file':True,'directory':False,'atime':None,'ctime':None,'birthtime':None,'atimeMs':None,'mtimeType':'number','mtimeDate':True,'ns':'undefined','nsValid':None}
expected['node-handle-extra']={'methods':['function']*5+['undefined']*2+['function'],'stat':stat,'big':dict(stat,sizeType='bigint',proto='BigIntStats',instance=False,mtimeType='bigint',ns='bigint',nsValid=True),'callback':stat,'text':'file-handle','closeResult':None,'closed':{'name':'BadResource'},'doubleClose':{'name':'BadResource'}}
targets=[('native',a.native),('go',a.go)]
for label,base in targets:
 with urlopen(base+'/_internal/cleanup',timeout=10) as r:r.read()
time.sleep(.3)
results=[]
for case,want in expected.items():
 row={'name':'s3-'+case,'expected':want}
 for label,base in targets:
  start=time.monotonic()
  try:
   try:
    query='multipart&bytes='+str(50*1024*1024+7) if case=='multipart-large' else case
    with urlopen(base+'/s3fs?case='+query,timeout=60) as r:status,body=r.status,r.read()
   except HTTPError as r:status,body=r.code,r.read()
   value={'size':len(body),'valid':body==bytes(i%251 for i in range(8192))} if case=='bench-read' and status==200 else json.loads(body)
   row[label]={'pass':status==200 and value==want,'status':status,'body':value,'seconds':time.monotonic()-start}
  except Exception as e:row[label]={'pass':False,'error':str(e)}
 row['equal']=all(row[label]['pass'] for label,_ in targets)
 results.append(row);print(('PASS' if row['equal'] else 'FAIL')+' '+row['name'],flush=True)
 if not row['equal']:print(json.dumps(row,ensure_ascii=False),flush=True)
report={'timestamp':time.strftime('%Y-%m-%dT%H:%M:%SZ',time.gmtime()),'go':a.go,'native':a.native,'passed':sum(r['equal'] for r in results),'total':len(results),'cases':results,'storage':'Dedicated local MinIO containers/buckets; no AWS provider validation'}
Path(a.output).write_text(json.dumps(report,ensure_ascii=False,indent=2)+'\n')
print(f"{report['passed']}/{report['total']} S3 contracts equivalent")
raise SystemExit(0 if report['passed']==report['total'] else 1)
