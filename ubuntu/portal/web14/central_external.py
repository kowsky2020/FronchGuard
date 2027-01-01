"""D15. Public setup for authenticated players. No CA access or game listener."""
from pathlib import Path
from central_portal import HOST, trust, one, event, tag, require, member, digest

ZIP='FronchGuard-D15-Beta.zip'
SHA='f7265bf64086936e215bd2bf8aec32e6bc094fe206f5db3f26f9e7f03b04bc59'
SCHEMA="""
CREATE TABLE IF NOT EXISTS web_device(
 code TEXT PRIMARY KEY REFERENCES panel_device(code) ON DELETE CASCADE);
"""


def current(db):
    now=trust.now()
    one(db,'SELECT 1 FROM policy WHERE protocol=9 AND manifest IN (?,?) AND expires>?',
        trust.RC3,trust.RC4,now)
    require(now<trust.RELEASES[trust.RC4][2])
    require(one(db,'SELECT count(*) FROM trust WHERE start<=? AND end>?',now,now)[0]==2)


def eligible(db,login):
    current(db)
    one(db,"""SELECT 1 FROM account WHERE login=? AND blocked=0 AND kind='player'
       AND secret IS NOT NULL AND (EXISTS(SELECT 1 FROM panel_offer WHERE player=? AND deadline>?)
       OR EXISTS(SELECT 1 FROM permit WHERE player=?))""",login,login,trust.now(),login)


def player(c,session,login):
    with c.tx() as db:
        require(member(db,login,session)=='player')
        one(db,"SELECT 1 FROM web_method WHERE id=? AND kind='passkey'",tag(session))
        eligible(db,login)


def download(c,session,login):
    player(c,session,login)
    data=trust.read(Path(__file__).parent/ZIP,20*1024*1024)
    require(digest(data)==SHA)
    return data


def issue(c,session,login,args):
    player(c,session,login)
    code=c.action(login,session,'device',{'previous':args.get('previous')})['once']
    host,prefix,raw=code.partition(':d11-')
    require(host==HOST and prefix)
    with c.tx() as db:
        eligible(db,login)
        one(db,'SELECT 1 FROM panel_device WHERE login=? AND code=? AND bound IS NULL',login,tag(raw))
        db.execute('INSERT INTO web_device VALUES(?)',(tag(raw),))
        event(db,login,'web-device','renew' if args.get('previous') else 'new')
    return {'once':HOST+':d15-'+raw}


def bind(c,code,csr):
    with c.tx() as db:
        login=one(db,"""SELECT login FROM web_device JOIN panel_device USING(code)
            WHERE code=? AND deadline>?""",tag(code),trust.now())[0]
        eligible(db,login)
    # Portal.bind rechecks deadline, login, CSR signature, previous identity
    # and exact proof under BEGIN IMMEDIATE. Only a live cert can be returned.
    return c.bind(login,code,csr)
