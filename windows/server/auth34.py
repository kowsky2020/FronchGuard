"""Apply D33/D34 to a new, source-only lab copy of Auth."""
from pathlib import Path
from hashlib import sha256
from shutil import copyfile

src=Path(__file__).resolve().parent
root=Path('auth/src')
gate=root/'gate.rs'
embedded=root/'embedded.rs'
for f,h in [(gate,'659eaa01bf1a5f9c1186f6766b3eca2034a95740e0459af3fc40135cb4238db3'),
            (embedded,'eeebe5fa1e3b8f5e7d32c4e0af08b84bd3c6b253d0e39f8d507605d99ad30ee8')]:
    if sha256(f.read_bytes()).hexdigest()!=h:
        raise ValueError(f)
g=gate.read_text()
def edit(old,new):
    global g
    if g.count(old)!=1: raise ValueError(old)
    g=g.replace(old,new)
edit('struct Session { decision:D,','struct Session { runtime33:Runtime33, decision:D,')
edit('Session { decision:D::Pending,','Session { runtime33:Runtime33::default(), decision:D::Pending,')
edit('        s.decision=next;', '''        if !s.decision.denied() && next!=D::Pending {
            s.runtime33.observe(e.runtime);
        }
        if next==D::Ready && s.runtime33.pin.is_none() {
            s.runtime33.pin=s.integrity.as_ref().map(|i|(i.report.profile,i.report.manifest,i.report.reference));
        }
        s.decision=next;''')
edit('        s.integrity=Some(StoredReport', '''        // Do not replace the identity of an already admitted report, even
        // when a second manifest is also approved for other connections.
        if s.runtime33.pin.is_some_and(|v|v!=(r.profile,r.manifest,r.reference)){
            return ir::ACK_REJECTED;
        }
        s.integrity=Some(StoredReport''')
edit('    include!("central_gate.rs");','    include!("central_gate.rs");\n    include!("tests34.rs");')
g+='\ninclude!("evidence34.rs");\n'
e=embedded.read_text()
start=e.index('#[unsafe(no_mangle)]\npub unsafe extern "C" fn fg_auth_loaded_snapshot')
end=e.index('\n}',start)+2
review=e[start:end].replace('loaded_snapshot','review_snapshot')
for name in ['tests34.rs','evidence34.rs']:
    copyfile(src/name,root/name)
gate.write_text(g)
embedded.write_text(e+'\n'+review+'\n')
