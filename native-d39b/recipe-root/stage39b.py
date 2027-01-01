"""D39b uses D38 and the locally built Auth library from this VM."""
from pathlib import Path
from hashlib import sha256
import shutil,sys,subprocess as sp
src=Path(__file__).resolve().parent
prev,mm,work=map(lambda p:Path(p).resolve(strict=True),sys.argv[1:4])
lib=src/'rust'/'target/i686-unknown-linux-gnu/release/libfronchguard_auth.a'
d35=Path(sys.argv[4]).resolve(strict=True)
d36=Path(sys.argv[5]).resolve(strict=True)
d37=Path(sys.argv[6]).resolve(strict=True)
orig=Path(sys.argv[7]).resolve(strict=True)/'t1'
mod=Path('metamod')
for f,h in [(lib,'266fabf9b31fbf361aaf299d4ce31d06cf60cdddfaa462da15a21613e63ab077'),
            (orig/mod/'dllapi.cpp','103c57244b9ec3e1581b8720d6ff4dafc461d9b8019a1288c587c1ed43c7ff9a'),
            (orig/mod/'pattern36.h','c19b4c1da0a51e317d947c287d594e5b42df2b8e90f07d456694beb522910f4c'),
            (orig/mod/'fg_behavior31.h','4db54d6336aeb4dff52342632c873b452f7f93bc5de6fdea2511e8fedf07588c'),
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
shutil.copyfile(src/'evidence39b.h',mod/'evidence39.h')
patch('fg_behavior31.h',[
 ('#include "pattern36.h"','#include "pattern36.h"\n#include "evidence39.h"'),
 ('FG_Window31 taps,recoil,landing,strafe,duck,groundDuck;', 'FG_Pattern36::Window taps,recoil,landing,strafe,duck,groundDuck;'),
 ('FG_Pattern36 d36;','FG_Pattern36 d36;\n    FG_Evidence39 d39;'),
 ('d36.interrupt();humanHit=false;', 'd36.interrupt();d39={};humanHit=false;'),
 ('d36.observe({now,','d39.observe({now,p,y,postP-in.preP,postY-in.preY,in.buttons,in.ground,trace && humanHit});\n        d36.observe({now,')])
patch('dllapi.cpp',[
 ('r.invalidate(now);continue;', 's.aim_evidence.behavior.d39={};r.invalidate(now);continue;'),
 ('b.d36.report(diagnostic,','b.d39.report(diagnostic,sizeof(diagnostic),slot,now31,fg_aim_trace_ready);\n            g_engfuncs.pfnServerPrint(diagnostic);\n            b.d36.report(diagnostic,')])
def run(*args):sp.run(args,check=True)
flags=(mm/'d3/CMakeFiles/fronchguard.dir/flags.make').read_text().splitlines()
inc=next(s for s in flags if s.startswith('CXX_INCLUDES = ')).split()[2:]
if not all(i.startswith('-I/') for i in inc):raise ValueError('include paths')
for test in [src/'coverage39.cpp',src/'test_evidence39.cpp',src/'test_pair39.cpp',Path('host/native_gate_hooks_check.cpp'),work.parent/'test_defense34.cpp',d35/'test_visibility35.cpp',d36/'test_pattern36.cpp',d37/'test_review37.cpp',
             *(prev/name for name in ('test_snap27.cpp','test_behavior31.cpp','batch31.cpp','control31.cpp','test_group31.cpp'))]:
    exe=Path(test.stem).resolve()
    run('g++','-m32','-O2','-std=c++17','-Dlinux','-D__linux__','-D__USE_GNU',
        '-Ihost','-Imetamod',*inc,test,'-o',exe)
    run(exe)
for label,incdir in [('old',orig/mod),('new',mod)]:
    run('g++','-m32','-O2','-std=c++17','-I'+str(incdir),d36/'replay36.cpp','-o',label)
for label in ['old','new','new','old','old','new']:run('./'+label,label)
run('cmake','-S',mod,'-B','build39','-DCMAKE_CXX_FLAGS=-m32','-DFG_AUTH_STATICLIB='+str(lib))
run('cmake','--build','build39','-j2')
so=Path('build39/fronchguard_mm_i386.so')
run('g++','-m32',mm/'host/dlopen_check.cpp','-ldl','-o','abi39')
run('./abi39',so)
print('D39 BUILT',sha256(so.read_bytes()).hexdigest())
