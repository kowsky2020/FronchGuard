"""D37 uses the D36b source tree and unchanged Auth library from this VM."""
from pathlib import Path
from hashlib import sha256
import shutil,sys,subprocess as sp
src=Path(__file__).resolve().parent
prev,mm,work=map(lambda p:Path(p).resolve(strict=True),sys.argv[1:4])
lib=work/'target/i686-unknown-linux-gnu/release/libfronchguard_auth.a'
d35=Path(sys.argv[4]).resolve(strict=True)
d36=Path(sys.argv[5]).resolve(strict=True)
orig=d36/'t3'
mod=Path('metamod')
for f,h in [(lib,'4f1e982bb7a9d517096f640e42ff60ec4ff964ec642c94ef465ba4172ec3c9fd'),
            (orig/mod/'dllapi.cpp','d5f37041f0af9f82fad2455c19a91ff0fb0d6e28c4a11d65a73c12ba8fc376b7'),
            (orig/mod/'fg_behavior31.h','4db54d6336aeb4dff52342632c873b452f7f93bc5de6fdea2511e8fedf07588c'),
            (orig/mod/'pattern36.h','c19b4c1da0a51e317d947c287d594e5b42df2b8e90f07d456694beb522910f4c'),
            (orig/mod/'visibility35.h','c3f388e9bcd4e66a28c744b8e6e869eff27cbfb7fdb676a8cefa43ec9c6cfc6c')]:
    if sha256(f.read_bytes()).hexdigest()!=h:raise ValueError(f)
shutil.copytree(orig/mod,mod,symlinks=True)
shutil.copytree(orig/'host','host')
shutil.copyfile(src/'review37.h',mod/'review37.h')
def patch(name,changes):
    api=mod/name
    s=api.read_text()
    for old,new in changes:
        if s.count(old)!=1:raise ValueError(old)
        s=s.replace(old,new)
    api.write_text(s)
patch('visibility35.h',[
 ('last=-1,peak=0;', 'last=-1,peak=0,peakAt=-1;'),
 ('if(gap>w.peak)w.peak=gap;', 'if(gap>w.peak){w.peak=gap;w.peakAt=us;}')])
patch('dllapi.cpp',[
 ('#include "visibility35.h"','#include "visibility35.h"\n#include "review37.h"'),
 ('    FG_Visibility35 visibility35;', '    FG_Visibility35 visibility35;\n    FG_Review37 review37;'),
 ('static void FG_StartFrame()', '''static void FG_ReviewTick37(long long now){
    static long long previous=-1;
    if(now>=0 && previous>=0 && now>=previous && now-previous<1000)return;
    previous=now;
    for(int i=1;i<=fg_max_clients;i++){
        auto &s=fg_sessions[i];
        if(!s.active || s.exempt)continue;
        auto *pl=g_engfuncs.pfnPEntityOfEntIndex(i);
        auto &r=s.review37;
        if(now<0 || !fg_health_map_active || !pl || pl->free || !FG_InputAllowed(pl)){
            r.invalidate(now);continue;
        }
        if(r.evaluate(s.aim_evidence.behavior.d36,now,fg_aim_trace_ready)){
            char msg[340];
            r.format(msg,sizeof msg,i,s.connection);
            if(!FG_Review37::journal(msg))++r.unsent;
        }
    }
}
static void FG_StartFrame()'''),
 ('    FG_EnforceTick(now);','    FG_EnforceTick(now);\n    FG_ReviewTick37(fg_command_frame_ms);'),
 ('    g_engfuncs.pfnServerPrint(stats36);','''    g_engfuncs.pfnServerPrint(stats36);
    std::snprintf(stats36,sizeof stats36,"  D37_peak_end_us=%lld\\n",f36.peakAt);
    g_engfuncs.pfnServerPrint(stats36);'''),
 ('            char diagnostic[512];','''            char diagnostic[512];
            s.review37.format(diagnostic,500,slot,s.connection);
            std::strcat(diagnostic,"\\n");
            g_engfuncs.pfnServerPrint(diagnostic);''')])
def run(*args):sp.run(args,check=True)
flags=(mm/'d3/CMakeFiles/fronchguard.dir/flags.make').read_text().splitlines()
inc=next(s for s in flags if s.startswith('CXX_INCLUDES = ')).split()[2:]
if not all(i.startswith('-I/') for i in inc):raise ValueError('include paths')
for test in [Path('host/native_gate_hooks_check.cpp'),work.parent/'test_defense34.cpp',d35/'test_visibility35.cpp',d36/'test_pattern36.cpp',src/'test_review37.cpp',
             *(prev/name for name in ('test_snap27.cpp','test_behavior31.cpp','batch31.cpp','control31.cpp','test_group31.cpp'))]:
    exe=Path(test.stem).resolve()
    run('g++','-m32','-O2','-std=c++17','-Dlinux','-D__linux__','-D__USE_GNU',
        '-Ihost','-Imetamod',*inc,test,'-o',exe)
    run(exe)
for label,incdir in [('old',orig/mod),('new',mod)]:
    run('g++','-m32','-O2','-std=c++17','-I'+str(incdir),d36/'replay36.cpp','-o',label)
for label in ['old','new','new','old','old','new']:run('./'+label,label)
run('cmake','-S',mod,'-B','build37','-DCMAKE_CXX_FLAGS=-m32','-DFG_AUTH_STATICLIB='+str(lib))
run('cmake','--build','build37','-j2')
so=Path('build37/fronchguard_mm_i386.so')
run('g++','-m32',mm/'host/dlopen_check.cpp','-ldl','-o','abi37')
run('./abi37',so)
print('D37 BUILT',sha256(so.read_bytes()).hexdigest())
