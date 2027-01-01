"""Report only counts and failed check locations. Never log login or OTP."""
import sys
from pathlib import Path
import traceback
import os
import pwd
root=Path('/usr/local/lib/fg-central')
sys.path.insert(0,str(root/'d26'))
import central_guard26 as g

g.require(os.getuid()==pwd.getpwnam('fgcentral').pw_uid)
c=g.Guard('/var/lib/fg-central',root/'public')
with c.tx() as db:
    now=g.trust.now()
    print('timer',tuple(db.execute("""SELECT r.prior=?,r.prior=?,r.requested,i.expires
        FROM renewal r JOIN identity i USING(id) WHERE i.fp=?""",
        (g.FIRST,g.SECOND,g.SECOND)).fetchone() or ()))
    for row in db.execute("""SELECT at,action FROM audit WHERE subject IN
        (SELECT id FROM identity WHERE fp=?) AND actor IN ('clock','d16-lab')
        AND action IN ('renewal-due','temporary-link','temporary-resume','temporary-unlink','rotated-2')
        ORDER BY seq DESC LIMIT 18""",(g.SECOND,)):
        print(*row)
    for label,query,args in [
        ('prior','SELECT count(*) FROM identity WHERE fp=?',(g.SECOND,)),
        ('alias','SELECT count(*) FROM identity WHERE fp=? AND login=?',(g.SECOND,g.ALIAS)),
        ('active','SELECT count(*) FROM identity WHERE fp=? AND status="active" AND expires<=?',(g.SECOND,now)),
        ('web','SELECT count(*) FROM player24',()),
        ('recent','SELECT count(*) FROM view24 WHERE expires>?',(now+600,)),
        ('device','SELECT count(*) FROM fg_device',()),
        ('denied','SELECT count(*) FROM fg_deny WHERE login=?',(g.ALIAS,)),
        ('renewal','SELECT count(*) FROM renewal JOIN identity USING(id) WHERE fp=?',(g.SECOND,))]:
        print(label,db.execute(query,args).fetchone()[0])
    active=db.execute('SELECT login FROM view24 WHERE expires>?',(now+600,)).fetchall()
    try:
        g.candidate(c,db,active[0][0] if len(active)==1 else '')
        print('eligible')
    except Exception as e:
        print('blocked',type(e).__name__,[f.lineno for f in traceback.extract_tb(e.__traceback__)])
