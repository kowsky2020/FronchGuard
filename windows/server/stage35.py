"""D35 uses the D34 source tree and unchanged Auth library from this VM."""
from pathlib import Path
from hashlib import sha256
import shutil,sys,subprocess as sp
src=Path(__file__).resolve().parent
prev,mm,work=map(lambda p:Path(p).resolve(strict=True),sys.argv[1:4])
lib=work/'target/i686-unknown-linux-gnu/release/libfronchguard_auth.a'
orig=work/'final'
mod=Path('metamod')
for f,h in [(lib,'4f1e982bb7a9d517096f640e42ff60ec4ff964ec642c94ef465ba4172ec3c9fd'),
            (orig/mod/'dllapi.cpp','dd8cc54a6c8192fd807114ec769ab0aa026be58c3ac15a7b174d0ea5b434c32a'),
            (orig/mod/'defense34.h','28e6c81f61e1c3fd829c182cfd9d8da62e8b75d0a1732485345660011ca4a162')]:
    if sha256(f.read_bytes()).hexdigest()!=h:raise ValueError(f)
shutil.copytree(orig/mod,mod,symlinks=True)
shutil.copytree(orig/'host','host')
for h in ['visibility35.h','status35.h']:shutil.copyfile(src/h,mod/h)
api=mod/'dllapi.cpp'
s=api.read_text()
for old,new in [
 ('struct FG_Session\n{','#include "visibility35.h"\nstruct FG_Session\n{\n    FG_Visibility35 visibility35;'),
 ('#include "defense34.h"','#include "defense34.h"\n#include "status35.h"'),
 ('fg_health_map_active=true;', 'FG_FrameSample35(-1);\n    fg_health_map_active=true;'),
 ('    fg_command_frame_ms=clock_ok?', '    FG_FrameSample35(clock_ok?now*1000000+ts.tv_nsec/1000:-1);\n    fg_command_frame_ms=clock_ok?'),
 ('FG_Status34(slot);','FG_Status34(slot);\n            FG_Status35(slot);')]:
    if s.count(old)!=1:raise ValueError(old)
    s=s.replace(old,new)
hooks=[line for line in s.splitlines() if 'pfnAddToFullPack' in line]
if len(hooks)!=2 or 'FG_Pack32,' not in hooks[0] or 'NULL,' not in hooks[1]:raise ValueError(hooks)
api.write_text(s.replace(hooks[1],hooks[1].replace('NULL,','FG_Post35,')))
def run(*args):sp.run(args,check=True)
flags=(mm/'d3/CMakeFiles/fronchguard.dir/flags.make').read_text().splitlines()
inc=next(s for s in flags if s.startswith('CXX_INCLUDES = ')).split()[2:]
if not all(i.startswith('-I/') for i in inc):raise ValueError('include paths')
for test in [Path('host/native_gate_hooks_check.cpp'),work.parent/'test_defense34.cpp',src/'test_visibility35.cpp',
             *(prev/name for name in ('test_snap27.cpp','test_behavior31.cpp','batch31.cpp','control31.cpp','test_group31.cpp'))]:
    exe=Path(test.stem).resolve()
    run('g++','-m32','-O2','-std=c++17','-Dlinux','-D__linux__','-D__USE_GNU',
        '-Ihost','-Imetamod',*inc,test,'-o',exe)
    run(exe)
run('cmake','-S',mod,'-B','build35','-DCMAKE_CXX_FLAGS=-m32','-DFG_AUTH_STATICLIB='+str(lib))
run('cmake','--build','build35','-j2')
so=Path('build35/fronchguard_mm_i386.so')
run('g++','-m32',mm/'host/dlopen_check.cpp','-ldl','-o','abi35')
run('./abi35',so)
print('D35 BUILT',sha256(so.read_bytes()).hexdigest())
