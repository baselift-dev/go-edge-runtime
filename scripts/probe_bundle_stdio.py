try:
    from scripts.release_images import image as release_image
except ModuleNotFoundError:
    from release_images import image as release_image
import argparse,hashlib,json,os,subprocess,tempfile
from pathlib import Path
root=Path(os.environ.get('GO_EDGE_PROBE_ROOT',Path(__file__).resolve().parents[1]));rows=[]
parser=argparse.ArgumentParser()
parser.add_argument('--go-image',default=release_image('go'))
parser.add_argument('--output',type=Path,default=root/'reports/bundle-stdio-functional.json')
args=parser.parse_args()
refs={'native':release_image('native'),'go':args.go_image}
images={kind:subprocess.check_output(['docker','image','inspect',ref,'--format','{{.Id}}'],text=True).strip() for kind,ref in refs.items()}
with tempfile.TemporaryDirectory(prefix='bundle-stdout-',dir=root/'.cache') as folder:
 for syntax in ['separate','equals']:
  for runtime,image in images.items():
   work=Path(folder)/(runtime+'-'+syntax);work.mkdir();row={'runtime':runtime,'syntax':syntax,'image':image,'pass':False}
   try:
    flags=['--output','-'] if syntax=='separate' else ['--output=-']
    command=['docker','run','--rm','--network','none','--user',f'{os.getuid()}:{os.getgid()}','--cpus','1','--memory','1g','-v',str(root/'integration/functions')+':/app/functions:ro','-v',str(work)+':/out','-w','/out',image,'bundle','--entrypoint','/app/functions/hello/index.ts',*flags]
    result=subprocess.run(command,capture_output=True,timeout=40)
    row.update(exit=result.returncode,stderr=result.stderr.decode(errors='replace'),size=len(result.stdout),prefix=result.stdout[:8].decode(errors='replace'),sha256=hashlib.sha256(result.stdout).hexdigest(),files_before=list(p.name for p in work.iterdir()))
    assert result.returncode==0 and result.stdout.startswith(b'ESZIP2.'),row
    assert not row['files_before'],row
    (work/'stdout.eszip').write_bytes(result.stdout)
    accepted=subprocess.run(['docker','run','--rm','--network','none','--user',f'{os.getuid()}:{os.getgid()}','--cpus','1','--memory','512m','-v',str(work)+':/out',images['native'],'unbundle','--eszip','/out/stdout.eszip','--output','/out/extracted'],capture_output=True,text=True,timeout=15)
    row.update(native_unbundle_exit=accepted.returncode,native_unbundle_stdout=accepted.stdout,native_unbundle_stderr=accepted.stderr)
    assert accepted.returncode==0,row
    assert (work/'extracted/index.ts').read_bytes()==b'Deno.serve(()=>new Response("Hello, World!"));\n'
    row['pass']=True
   except Exception as error:row['error']=str(error)or repr(error)
   rows.append(row);args.output.write_text(json.dumps(rows,indent=2)+'\n');print('PASS'if row['pass']else'FAIL',runtime,syntax,row.get('error',''),flush=True)
raise SystemExit(0 if all(row['pass']for row in rows)else 1)
