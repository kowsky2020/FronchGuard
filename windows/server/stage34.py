"""Build D32-34 in an isolated folder with the verified D31.1 sources."""
from pathlib import Path
from hashlib import sha256
import shutil,sys,subprocess as sp
src=Path(__file__).resolve().parent
prev=Path(sys.argv[1]).resolve(strict=True)
mm=Path(sys.argv[2]).resolve(strict=True)
work=Path(sys.argv[3]).resolve(strict=True)
lib=work/'target/i686-unknown-linux-gnu/release/libfronchguard_auth.a'
if (work/'auth.ok').read_text().strip()!='OK': raise ValueError('Auth not built')
orig=prev/'trial1/overlay27'
for name,pin in {
    'metamod/dllapi.cpp':'68eaf364797c3133418c95c103a06f3aef0e198f99333441f9978b78d4acd33b',
    'metamod/engine_api.cpp':'ce64d519f7e1b86aeecd196714af531f1adc16e9e972f2329ca4c6a481dce467',
    'metamod/fg_aim_evidence.h':'d433fbe28821d731c7e949751c6dcd736f0d1b137af379835ab6f1431ea8b078',
    'host/fixture27.h':'d66e93054d791495431f07df1fac13d6df20c8308aac60c9b3ff271b6e9ce0dd',
    'host/native_gate_hooks_check.cpp':'1de1c184f4a36177422155e2d9d74dfad403ea5b8f452d494eba4e6f399573bd',
}.items():
    if sha256((orig/name).read_bytes()).hexdigest()!=pin: raise ValueError(name)
mod=Path('metamod')
shutil.copytree(orig/'metamod',mod,symlinks=True)
shutil.copytree(orig/'host','host')
shutil.copyfile(src/'defense34.h',mod/'defense34.h')
api=mod/'dllapi.cpp'
text=api.read_text()
for marker,line in [('    FG_AimEvidence aim_evidence;', '    std::uint64_t hidden32=0,deferred32=0;'),
                    ('static void FG_ClientCommand(', '#include "defense34.h"'),
                    ('            const auto &snap=aim.snap;', '            FG_Status34(slot);')]:
    if text.count(marker)!=1:raise ValueError(marker)
    text=text.replace(marker,line+'\n'+marker)
lines=text.splitlines(keepends=True)
hooks=[i for i,l in enumerate(lines) if 'pfnAddToFullPack' in l]
if len(hooks)!=2 or not lines[hooks[0]].strip().startswith('NULL,'):raise ValueError('hook table')
lines[hooks[0]]=lines[hooks[0]].replace('NULL,','FG_Pack32,')
api.write_text(''.join(lines))
for path in Path('host').iterdir():
    with path.open('a') as f:
        f.write('\nextern "C" int fg_auth_review_snapshot(const char*,unsigned int,unsigned char*,unsigned int){return -3;}\n')
def run(*args):sp.run(args,check=True)
flags=(mm/'d3/CMakeFiles/fronchguard.dir/flags.make').read_text().splitlines()
inc=next(s for s in flags if s.startswith('CXX_INCLUDES = ')).split()[2:]
if not all(i.startswith('-I/') for i in inc):raise ValueError('include paths')
for test in [Path('host/native_gate_hooks_check.cpp'),src/'test_defense34.cpp',
             *(prev/name for name in ('test_snap27.cpp','test_behavior31.cpp','batch31.cpp','control31.cpp','test_group31.cpp'))]:
    exe=Path(test.stem).resolve()
    run('g++','-m32','-O2','-std=c++17','-Dlinux','-D__linux__','-D__USE_GNU',
        '-Ihost','-Imetamod',*inc,test,'-o',exe)
    run(exe)
run('cmake','-S',mod,'-B','build34','-DCMAKE_CXX_FLAGS=-m32','-DFG_AUTH_STATICLIB='+str(lib))
run('cmake','--build','build34','-j2')
so=Path('build34/fronchguard_mm_i386.so')
run('g++','-m32',mm/'host/dlopen_check.cpp','-ldl','-o','abi34')
run('./abi34',so)
print('D34 BUILT',sha256(so.read_bytes()).hexdigest())
