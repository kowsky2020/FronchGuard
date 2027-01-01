"""D27–31. Build only inside a new, private working directory."""
from pathlib import Path
from hashlib import sha256
import subprocess as sp
import sys, shutil, os

os.umask(0o077)
src=Path(__file__).resolve().parent
mm=Path(sys.argv[1]).resolve(strict=True)
lib=Path(sys.argv[2]).resolve(strict=True)
def check(path,pin):
    if sha256(path.read_bytes()).hexdigest()!=pin:
        raise ValueError(path.name)
check(lib,'3d526cbd468afbdfc861c0f4c4939174af93d6768afabbe7c9dc87842a17c44b')
check(mm/'metamod/engine_api.cpp','d9c4ad1107bb87620f55da56d91fd96cd3b434c2423df71c595d9afabc1c4920')
def run(*cmd):
    sp.run(cmd,check=True)
run(sys.executable,'-IB',src/'stage27.py',mm)
out=Path('overlay27')
mod=out/'metamod'
for f in (mm/'metamod').iterdir():
    if (f.suffix in ('.h','.cpp') or f.name=='CMakeLists.txt') and not (mod/f.name).exists():
        shutil.copyfile(f,mod/f.name)
(mod/'include').symlink_to(mm/'metamod/include',target_is_directory=True)
for name in ('fg_snap27.h','fg_behavior31.h'):
    shutil.copyfile(src/name,mod/name)
def edit(file,old,new):
    f=mod/file
    text=f.read_text()
    if text.count(old)!=1:raise ValueError(old)
    f.write_text(text.replace(old,new))
aim='fg_aim_evidence.h'
api='dllapi.cpp'
engine='engine_api.cpp'
edit(aim,'#include "fg_snap27.h"','#include "fg_snap27.h"\n#include "fg_behavior31.h"')
edit(aim,'FG_Snap27 snap;','FG_Snap27 snap; FG_Behavior31 behavior;')
edit(aim,'snap.interrupt();','snap.interrupt();behavior.interrupt();')
edit(api,'            aim.jump.begin(','''            aim.behavior.begin(cmd->msec,cmd->buttons,cmd->sidemove,p.punchangle[0],p.punchangle[1],
                ground,aim.open && p.movetype==MOVETYPE_WALK && !p.fixangle && p.waterlevel<2);
            aim.jump.begin(''')
edit(api,'                a.end();','''                a.behavior.finish(fg_command_frame_ms,a.pitch,a.yaw,a.hit,v.punchangle[0],v.punchangle[1],
                    a.open && alive && v.movetype==MOVETYPE_WALK && !v.fixangle && v.waterlevel<2);
                a.end();''')
edit(api,'void FG_RecordAimTrace(edict_t *attacker,edict_t *target) {',
     'void FG_RecordAimTrace(edict_t *attacker,edict_t *target,float x=0,float y=0,float z=0) {')
edit(api,'    fg_sessions[slot].aim_evidence.trace();','''    auto &aim=fg_sessions[slot].aim_evidence;
    aim.trace();
    if(aim.open)aim.behavior.direction(x,y,z);''')
edit(engine,'extern void FG_RecordAimTrace(edict_t *,edict_t *);',
     'extern void FG_RecordAimTrace(edict_t *,edict_t *,float,float,float);')
edit(engine,'FG_RecordAimTrace(attacker->pContainingEntity,tr->pHit);',
     'FG_RecordAimTrace(attacker->pContainingEntity,tr->pHit,direction.x,direction.y,direction.z);')
edit(api,'            char aim_msg[640];',r'''            const auto &b=aim.behavior;
            const auto now31=fg_command_frame_ms;
            const auto tap=b.taps.read(now31,12,90,fg_aim_trace_ready);
            const auto kick=b.recoil.read(now31,12,90);
            const auto hop=b.landing.read(now31,10,90);
            const auto duck=b.duck.read(now31,10,90);
            const auto turn=b.strafe.read(now31,16,95);
            const auto crouch=b.groundDuck.read(now31,12,95);
            char diagnostic[512];
            std::snprintf(diagnostic,sizeof(diagnostic),
                "  slot=%d D311_batch=%llu snap_grouped=%llu grouped_returns=%llu taps_untimed=%llu landings=%llu turns=%llu floor_duck=%s:%u/%u observation_only\n",
                slot,(unsigned long long)b.batched,(unsigned long long)aim.snap.grouped,
                (unsigned long long)aim.snap.grouped_returns,(unsigned long long)b.shortGrouped,
                (unsigned long long)b.landings,(unsigned long long)b.turns,crouch.state,crouch.yes,crouch.n);
            g_engfuncs.pfnServerPrint(diagnostic);
            std::snprintf(diagnostic,sizeof(diagnostic),
                "  slot=%d D28_tap=%s:%u/%u D29_counter=%s:%u/%u trace_close=%llu/%llu spread=UNDETERMINED D30_clock=%s blocks=%llu ratio=%.3f D31_jump=%s:%u/%u duck=%s:%u/%u turn=%s:%u/%u observation_only\n",
                slot,tap.state,tap.yes,tap.n,kick.state,kick.yes,kick.n,
                (unsigned long long)b.closeRays,(unsigned long long)b.rays,b.timing(now31),
                (unsigned long long)b.blocks,b.ratio,hop.state,hop.yes,hop.n,
                duck.state,duck.yes,duck.n,turn.state,turn.yes,turn.n);
            g_engfuncs.pfnServerPrint(diagnostic);
            char aim_msg[640];''')
flags=(mm/'d3/CMakeFiles/fronchguard.dir/flags.make').read_text().splitlines()
inc=next(s for s in flags if s.startswith('CXX_INCLUDES = ')).split()[2:]
for test in [out/'host/native_gate_hooks_check.cpp',src/'test_snap27.cpp',src/'test_behavior31.cpp',
             src/'batch31.cpp',src/'control31.cpp',src/'test_group31.cpp']:
    exe=(out/(test.stem+'-31')).resolve()
    run('g++','-m32','-O2','-std=c++17','-Dlinux','-D__linux__','-D__USE_GNU',
        '-I'+str(out/'host'),'-I'+str(mod),*inc,test,'-o',exe)
    run(exe)
run('cmake','-S',mod,'-B','build31','-DCMAKE_CXX_FLAGS=-m32','-DFG_AUTH_STATICLIB='+str(lib))
run('cmake','--build','build31','-j2')
print('D31.1 BUILT',sha256(Path('build31/fronchguard_mm_i386.so').read_bytes()).hexdigest())
