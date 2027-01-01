"""Build a private test overlay from the reviewed Linux Metamod sources."""
from pathlib import Path
from hashlib import sha256
import subprocess, sys

mm=Path(sys.argv[1]).resolve(strict=True)
src=Path(__file__).resolve().parent
def read(name,digest):
    data=(mm/name).read_bytes()
    if sha256(data).hexdigest()!=digest:
        raise ValueError(name)
    return data.decode()

hooks=read('host/native_gate_hooks_check.cpp','1de1c184f4a36177422155e2d9d74dfad403ea5b8f452d494eba4e6f399573bd')
api=read('metamod/dllapi.cpp','631c084d39024c3a4bf5cbdf2be8564ed4bafa972ecb4c1789f028fe52e92c6f')
aim=read('metamod/fg_aim_evidence.h','b8ef6b15e0d2f2236431e01783bb07b7a567e1ea68afbfb8a59224fc7c299965')
def insert(text,where,part):
    if text.count(where)!=1:
        raise ValueError(where)
    return text.replace(where,part+where)

aim='#include "fg_snap27.h"\n'+insert(aim,'    bool open=false, previous_valid','    FG_Snap27 snap;\n')
aim=insert(aim,'        episodes.reset();','        snap.interrupt();\n')
api=insert(api,'                a.end();','''                if(a.open && alive && fg_aim_trace_ready && v.movetype==MOVETYPE_WALK && !v.fixangle)
                    a.snap.observe(fg_command_frame_ms,a.pitch,a.yaw,a.attack,a.hit);
                else a.snap.interrupt();
''')
api=insert(api,'            char aim_msg[640];','''            const auto &snap=aim.snap;
            char snap_msg[256];
            std::snprintf(snap_msg,sizeof(snap_msg),
                "  slot=%d snap27=%s total_edges=%llu total_linked_jumps=%llu total_returns=%llu discarded=%llu observation_only\\n",
                slot,snap.status(fg_command_frame_ms,fg_aim_trace_ready),
                (unsigned long long)snap.edges,(unsigned long long)snap.linked,
                (unsigned long long)snap.returns,(unsigned long long)snap.discarded);
            g_engfuncs.pfnServerPrint(snap_msg);
''')
out=Path('overlay27')
out.mkdir(mode=0o700)
pre,body=hooks.split('int main(){',1)
fixture=pre+body.split('\n}\n',1)[1]
for name,data in [('metamod/dllapi.cpp',api),('metamod/fg_aim_evidence.h',aim),
                  ('host/native_gate_hooks_check.cpp',hooks),('host/fixture27.h',fixture)]:
    (out/name).parent.mkdir(exist_ok=True)
    (out/name).write_text(data)
flags=(mm/'d3/CMakeFiles/fronchguard.dir/flags.make').read_text().splitlines()
inc=next(s for s in flags if s.startswith('CXX_INCLUDES = ')).split()[2:]
if not all(i.startswith('-I/') for i in inc):
    raise ValueError('include paths')
for test in [out/'host/native_gate_hooks_check.cpp',src/'test_snap27.cpp']:
    exe=(out/test.stem).resolve()
    subprocess.run(['g++','-m32','-O2','-std=c++17','-Dlinux','-D__linux__','-D__USE_GNU',
                    '-I'+str(src),'-I'+str(out/'host'),*inc,str(test),'-o',str(exe)],check=True)
    subprocess.run([str(exe)],check=True)
    print(test.stem,'OK')
