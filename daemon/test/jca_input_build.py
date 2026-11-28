from pathlib import Path
import subprocess,sys,json,shutil
root,out=map(Path,sys.argv[1:3]);out.mkdir(parents=True,exist_ok=True)
here=Path(sys.argv[4]) if len(sys.argv)>4 else root/'daemon/test/fixtures'
source=here/'JcaBridgeProbe.java'
c=here/'jca_bridge_probe.c'
commands=[]
def run(args,expected=0):
 r=subprocess.run(list(map(str,args)),capture_output=True,text=True,timeout=60)
 commands.append({'command':list(map(str,args)),'stdout':r.stdout,'stderr':r.stderr,'exitStatus':r.returncode})
 (out/'RESULT.json').write_text(json.dumps({'commands':commands},indent=2))
 if r.returncode!=expected:print(r.stdout);print(r.stderr,file=sys.stderr);sys.exit(r.returncode or 1)
 return r
jdk=Path(shutil.which('javac')).resolve().parent.parent
run(['cc','-shared','-fPIC','-I'+str(jdk/'include'),'-I'+str(jdk/'include/linux'),c,'-o',out/'libprobe.so'])
run(['javac','-d',out,*sorted((root/'agent/java/com/adh/agent').glob('*.java')),source])
case=sys.argv[3]if len(sys.argv)>3 else'chain'
r=run(['java','-cp',out,'JcaBridgeProbe',out/'libprobe.so',case])
print(r.stdout,end='')
