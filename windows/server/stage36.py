"""D36 uses the D35 source tree and unchanged Auth library from this VM."""
from pathlib import Path
from hashlib import sha256
import shutil,sys,subprocess as sp
src=Path(__file__).resolve().parent
prev,mm,work=map(lambda p:Path(p).resolve(strict=True),sys.argv[1:4])
lib=work/'target/i686-unknown-linux-gnu/release/libfronchguard_auth.a'
d35=Path(sys.argv[4]).resolve(strict=True)
orig=d35/'t1'
mod=Path('metamod')
for f,h in [(lib,'4f1e982bb7a9d517096f640e42ff60ec4ff964ec642c94ef465ba4172ec3c9fd'),
            (orig/mod/'dllapi.cpp','bffcb7ec1234e8031a3b456ed5232300b68dbe8a7258f701b296aed7bafda58d'),
            (orig/mod/'fg_behavior31.h','787f69cde179a42b8e484c804616c4235cd24bedebdf0d0e414aca044f37eddd')]:
    if sha256(f.read_bytes()).hexdigest()!=h:raise ValueError(f)
shutil.copytree(orig/mod,mod,symlinks=True)
shutil.copytree(orig/'host','host')
shutil.copyfile(src/'pattern36.h',mod/'pattern36.h')
def patch(name,changes):
    api=mod/name
    s=api.read_text()
    for old,new in changes:
        if s.count(old)!=1:raise ValueError(old)
        s=s.replace(old,new)
    api.write_text(s)
patch('fg_behavior31.h',[
 ('struct FG_Behavior31 {','#include "pattern36.h"\nstruct FG_Behavior31 {\n    FG_Pattern36 d36;\n    bool humanHit=false;'),
 ('last=edge=air=', 'd36.interrupt();humanHit=false;\n        last=edge=air='),
 ('in={ms,keys,','humanHit=false;in={ms,keys,'),
 ('        in.valid=false;', '''        d36.observe({now,p,y,postP-in.preP,postY-in.preY,in.buttons,in.ground,trace && humanHit});
        in.valid=false;''')])
patch('dllapi.cpp',[
 ('    aim.trace();','''    aim.trace();
    if(aim.open && !FG_LiveExempt(target) && FG_InputAllowed(target))
        aim.behavior.humanHit=true;'''),
 ('    char embedded_msg[160];','''    const auto &f36=fg_complete35;
    char stats36[220];
    std::snprintf(stats36,sizeof(stats36),"  D36_frames=%u span_us=%lld peak_us=%lld gt10ms=%u gt20ms=%u end_us=%lld\\n",
        f36.n,f36.last-f36.start,f36.peak,f36.over10,f36.over20,f36.last);
    g_engfuncs.pfnServerPrint(stats36);
    char embedded_msg[160];'''),
 ('            char diagnostic[512];','''            char diagnostic[512];
            b.d36.report(diagnostic,sizeof(diagnostic),slot,now31,fg_aim_trace_ready);
            g_engfuncs.pfnServerPrint(diagnostic);''')])
def run(*args):sp.run(args,check=True)
flags=(mm/'d3/CMakeFiles/fronchguard.dir/flags.make').read_text().splitlines()
inc=next(s for s in flags if s.startswith('CXX_INCLUDES = ')).split()[2:]
if not all(i.startswith('-I/') for i in inc):raise ValueError('include paths')
for test in [Path('host/native_gate_hooks_check.cpp'),work.parent/'test_defense34.cpp',d35/'test_visibility35.cpp',src/'test_pattern36.cpp',
             *(prev/name for name in ('test_snap27.cpp','test_behavior31.cpp','batch31.cpp','control31.cpp','test_group31.cpp'))]:
    exe=Path(test.stem).resolve()
    run('g++','-m32','-O2','-std=c++17','-Dlinux','-D__linux__','-D__USE_GNU',
        '-Ihost','-Imetamod',*inc,test,'-o',exe)
    run(exe)
for label,incdir in [('old',orig/mod),('new',mod)]:
    run('g++','-m32','-O2','-std=c++17','-I'+str(incdir),src/'replay36.cpp','-o',label)
for label in ['old','new','new','old','old','new']:run('./'+label,label)
run('cmake','-S',mod,'-B','build36','-DCMAKE_CXX_FLAGS=-m32','-DFG_AUTH_STATICLIB='+str(lib))
run('cmake','--build','build36','-j2')
so=Path('build36/fronchguard_mm_i386.so')
run('g++','-m32',mm/'host/dlopen_check.cpp','-ldl','-o','abi36')
run('./abi36',so)
print('D36 BUILT',sha256(so.read_bytes()).hexdigest())
