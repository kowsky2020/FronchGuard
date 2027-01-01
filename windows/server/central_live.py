"""D12 operator diagnostic. One bounded pause for the approved lab profile only."""
from pathlib import Path
import sys
import os
import pwd
sys.path.insert(0,'/usr/local/lib/fg-central')
from central_portal import Portal,trust,require,one,event

def probe(c,pause=False):
    with c.tx() as db:
        now=trust.now()
        server='server-dynamic'
        player='lab-d8@device.invalid'
        row=one(db,"""SELECT c.id, a.seen FROM panel_activity a
            JOIN identity c ON c.id=a.client JOIN identity s ON s.id=a.server
            JOIN permit p ON p.server=s.id AND p.player=c.login
            WHERE s.id=? AND c.login=? AND c.fp=? AND s.fp=?""",server,player,
            'f6dc6c52fcd10e020ebf97d87a27ba116cdfac68ad9c45775df67e31fd62621e',
            '2d9b4d988a71e64e59ae07cd70e38daa7ab59aa1f53588c79d343765e5027a37')
        c.live(db,server,'server')
        c.live(db,row['id'],'client')
        print('Last positive policy check (UTC epoch)',row['seen'],'age',now-row['seen'])
        if pause:
            require(0<=now-row['seen']<=24)
            require(not db.execute('SELECT 1 FROM panel_pause WHERE server=? AND player=? AND until>?',
                                   (server,player,now)).fetchone())
            require(not db.execute("SELECT 1 FROM audit WHERE action='d12-30s'").fetchone())
            db.execute('INSERT OR REPLACE INTO panel_pause VALUES(?,?,?,?)',(server,player,now+30,'requested'))
            event(db,'operator','d12-30s',server+'/'+player)
            print('D12 pause expires (UTC epoch)',now+30)
        else:
            print('Trust versions',list(tuple(r) for r in db.execute('SELECT role,number FROM trust')))
            print('D12 check OK')

if __name__=='__main__':
    require(os.getuid()==pwd.getpwnam('fgcentral').pw_uid)
    require(sys.argv[1:] in (['pause'],['check']))
    probe(Portal('/var/lib/fg-central','/usr/local/lib/fg-central/public'),sys.argv[1]=='pause')
