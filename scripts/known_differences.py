#!/usr/bin/env python3
"""Record bounded native/Go differences separately from positive parity gates."""
import json, time
from pathlib import Path
from urllib.request import urlopen

targets={'native':'http://127.0.0.1:19081','go':'http://127.0.0.1:19080'}
probes=[
 ('npm-file-offset-eof','/npm-assets?handles=1&force=1',lambda value:{key:value['open']['value'][key] for key in ('tail','eof')},'Native VFS ignores read offsets and does not reach EOF. Go retains ordinary seek/EOF behavior; consuming an unbounded native readable stream exhausted the 1 GiB test container.'),
 ('npm-bare-require-error','/npm-assets?requireprobe=1&force=1',lambda value:value['require'],'A top-level createRequire of the npm package.json fails in both runtimes, with a different error class.'),
]
rows=[]
for name,path,select,explanation in probes:
 row={'name':name,'path':path,'explanation':explanation}
 for runtime,base in targets.items():
  with urlopen(base+path,timeout=20) as response:
   assert response.status==200
   value=json.load(response)
  row[runtime]={'observed':select(value),'full_response':value}
 row['equal']=row['go']['observed']==row['native']['observed']
 rows.append(row)
 print(('NOW EQUAL ' if row['equal'] else 'KNOWN DIFFERENCE ')+name,flush=True)
report={'timestamp':time.strftime('%Y-%m-%dT%H:%M:%SZ',time.gmtime()),'scope':'Two bounded diagnostic probes; this is not an exhaustive list of parity gaps. These differences are not counted as positive parity passes.','different':sum(not r['equal'] for r in rows),'total':len(rows),'cases':rows}
Path('reports/known-differences.json').write_text(json.dumps(report,indent=2)+'\n')
