"""D38 uses the D37 source tree and unchanged Auth library from this VM."""
from pathlib import Path
from hashlib import sha256
import shutil,sys,subprocess as sp
src=Path(__file__).resolve().parent
prev,mm,work=map(lambda p:Path(p).resolve(strict=True),sys.argv[1:4])
lib=work/'target/i686-unknown-linux-gnu/release/libfronchguard_auth.a'
d35=Path(sys.argv[4]).resolve(strict=True)
d36=Path(sys.argv[5]).resolve(strict=True)
d37=Path(sys.argv[6]).resolve(strict=True)
orig=d37/'t1'
mod=Path('metamod')
for f,h in [(lib,'4f1e982bb7a9d517096f640e42ff60ec4ff964ec642c94ef465ba4172ec3c9fd'),
            (orig/mod/'dllapi.cpp','e03371bcd8c78529e49fb320da0a90e2d7d88cc1b972b0b78f2d3c800c491f78'),
            (orig/mod/'status35.h','6dfaaedf7b9b160ddfa3b55e0694445dcccf4db18c8fb1971182e89daa0814cb'),
            (orig/mod/'review37.h','00f309cdaa786238947ebe472dbcab995fe479180cb04f2dd201048a8b62fb9f'),
            (orig/mod/'visibility35.h','ef2c4c1130db834dbab1d43a3736353a350ec4d9073946d0dc16905af78cefef')]:
    if sha256(f.read_bytes()).hexdigest()!=h:raise ValueError(f)
shutil.copytree(orig/mod,mod,symlinks=True)
shutil.copytree(orig/'host','host')
def patch(name,changes):
    api=mod/name
    s=api.read_text()
    for old,new in changes:
        if s.count(old)!=1:raise ValueError(old)
        s=s.replace(old,new)
    api.write_text(s)
patch('dllapi.cpp',[
 ('static void FG_ReviewTick37(long long now){','''static unsigned long long calls38=0,errors38=0;
static long long peak38=0,wall38=0;
static void FG_ReviewTick37(long long now){'''),
 ('    previous=now;\n    for(int i=1;i<=fg_max_clients;i++){','''    previous=now;
    timespec a{},b{};
    const bool ok=clock_gettime(CLOCK_MONOTONIC,&a)==0;
    for(int i=1;i<=fg_max_clients;i++){'''),
 ('}\nstatic void FG_StartFrame()', '''    if(ok && clock_gettime(CLOCK_MONOTONIC,&b)==0){
        long long ns=(static_cast<long long>(b.tv_sec)-a.tv_sec)*1000000000LL+b.tv_nsec-a.tv_nsec;
        if(ns>=0){++calls38;wall38=ns;if(ns>peak38)peak38=ns;}
        else ++errors38;
    }else ++errors38;
}
static void FG_StartFrame()'''),
 ('    char embedded_msg[160];','''    std::snprintf(stats36,sizeof stats36,"  D38_ticks=%llu latest_ns=%lld peak_ns=%lld clock_errors=%llu\\n",calls38,wall38,peak38,errors38);
    g_engfuncs.pfnServerPrint(stats36);
    char embedded_msg[160];''')])
def run(*args):sp.run(args,check=True)
flags=(mm/'d3/CMakeFiles/fronchguard.dir/flags.make').read_text().splitlines()
inc=next(s for s in flags if s.startswith('CXX_INCLUDES = ')).split()[2:]
if not all(i.startswith('-I/') for i in inc):raise ValueError('include paths')
for test in [Path('host/native_gate_hooks_check.cpp'),work.parent/'test_defense34.cpp',d35/'test_visibility35.cpp',d36/'test_pattern36.cpp',d37/'test_review37.cpp',
             *(prev/name for name in ('test_snap27.cpp','test_behavior31.cpp','batch31.cpp','control31.cpp','test_group31.cpp'))]:
    exe=Path(test.stem).resolve()
    run('g++','-m32','-O2','-std=c++17','-Dlinux','-D__linux__','-D__USE_GNU',
        '-Ihost','-Imetamod',*inc,test,'-o',exe)
    run(exe)
for label,incdir in [('old',orig/mod),('new',mod)]:
    run('g++','-m32','-O2','-std=c++17','-I'+str(incdir),d36/'replay36.cpp','-o',label)
for label in ['old','new','new','old','old','new']:run('./'+label,label)
run('cmake','-S',mod,'-B','build38','-DCMAKE_CXX_FLAGS=-m32','-DFG_AUTH_STATICLIB='+str(lib))
run('cmake','--build','build38','-j2')
so=Path('build38/fronchguard_mm_i386.so')
run('g++','-m32',mm/'host/dlopen_check.cpp','-ldl','-o','abi38')
run('./abi38',so)
print('D38 BUILT',sha256(so.read_bytes()).hexdigest())
