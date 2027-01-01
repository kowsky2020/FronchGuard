"""D14.1 factors. Only the operator-configured administrator can request Gmail."""
import hashlib
import re
import secrets
import socket
from central_portal import token, tag, one, event, require, trust

SCHEMA="""
CREATE TABLE IF NOT EXISTS web_method(
 id TEXT PRIMARY KEY REFERENCES web_session(id) ON DELETE CASCADE,
 kind TEXT NOT NULL, cid BLOB, created INTEGER NOT NULL);
CREATE TABLE IF NOT EXISTS web_extra(
 cid BLOB PRIMARY KEY, login TEXT NOT NULL REFERENCES account,
 credential BLOB UNIQUE NOT NULL, label TEXT NOT NULL, created INTEGER NOT NULL);
CREATE VIEW IF NOT EXISTS web_devices AS
 SELECT login,cid,credential,'Llave inicial' AS label,NULL AS created FROM web_key
 UNION ALL SELECT login,cid,credential,label,created FROM web_extra;
CREATE TABLE IF NOT EXISTS web_backup(
 proof TEXT PRIMARY KEY, login TEXT NOT NULL REFERENCES account, secret TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS web_mail(
 login TEXT PRIMARY KEY REFERENCES account, secret TEXT NOT NULL, ticket TEXT UNIQUE,
 proof TEXT, deadline INTEGER NOT NULL, tries INTEGER NOT NULL);
CREATE TABLE IF NOT EXISTS web_mail_rate(at INTEGER NOT NULL);
CREATE TRIGGER IF NOT EXISTS web_reset_factors AFTER UPDATE OF secret ON account
 WHEN OLD.secret IS NOT NEW.secret BEGIN
 DELETE FROM web_backup WHERE login=NEW.login;
 DELETE FROM web_mail WHERE login=NEW.login;
 DELETE FROM web_pending WHERE login=NEW.login;
END;
"""


def session_for(db,login,secret,kind,cid=None):
    one(db,'SELECT 1 FROM account WHERE login=? AND secret=? AND blocked=0',login,secret)
    now=trust.now()
    session=token()
    db.execute('DELETE FROM session WHERE until<=? OR login=?',(now,login))
    db.execute('INSERT INTO session VALUES(?,?,?)',(tag(session),login,now+900))
    db.execute('INSERT INTO web_session VALUES(?)',(tag(session),))
    db.execute('INSERT INTO web_method VALUES(?,?,?,?)',(tag(session),kind,cid,now))
    db.execute('DELETE FROM web_mail WHERE login=?',(login,))
    db.execute('DELETE FROM web_pending WHERE login=?',(login,))
    event(db,login,'web-login-'+kind,login)
    return session


def deliver(login,code):
    with socket.socket(socket.AF_UNIX) as conn:
        conn.settimeout(24)
        conn.connect('/nonexistent/d407-disabled')
        conn.sendall((login+' '+code+'\n').encode('ascii'))
        with conn.makefile('rb') as stream:
            require(stream.readline(8)==b'OK\n')


def mail_proof(ticket,code):
    return hashlib.sha256((ticket+':'+code).encode('ascii')).hexdigest()


def request_mail(c,args):
    ticket=token()
    code=f'{secrets.randbelow(100000000):08d}'
    secret=tag(args['code'])
    with c.tx() as db:
        now=trust.now()
        login=one(db,"""SELECT login FROM account JOIN panel_admin USING(login)
            JOIN web_key USING(login) WHERE secret=? AND blocked=0""",secret)[0]
        db.execute('DELETE FROM web_mail_rate WHERE at<=?',(now-3600,))
        count,last=one(db,'SELECT count(*),max(at) FROM web_mail_rate')
        require(count<6 and (last is None or last<=now-60))
        db.execute('INSERT INTO web_mail_rate VALUES(?)',(now,))
        db.execute('INSERT OR REPLACE INTO web_mail VALUES(?,?,?,?,?,5)',
                   (login,secret,tag(ticket),mail_proof(ticket,code),now+300))
        event(db,login,'web-mail-request',login)
    try:
        deliver(login,code)
    except Exception:
        with c.tx() as db:
            db.execute('DELETE FROM web_mail WHERE ticket=?',(tag(ticket),))
        raise
    return {'ticket':ticket}


def confirm_mail(c,args):
    ticket=args['ticket']
    code=args['otp']
    require(re.fullmatch('[0-9]{8}',code))
    with c.tx() as db:
        row=one(db,"""SELECT * FROM web_mail JOIN panel_admin USING(login)
            WHERE ticket=? AND deadline>? AND tries>0""",tag(ticket),trust.now())
        if secrets.compare_digest(row['proof'],mail_proof(ticket,code)):
            return session_for(db,row['login'],row['secret'],'email')
        db.execute('UPDATE web_mail SET tries=tries-1 WHERE ticket=?',(tag(ticket),))
    raise ValueError('denied')


def recover(c,args):
    with c.tx() as db:
        secret=tag(args['code'])
        row=one(db,'DELETE FROM web_backup WHERE proof=? AND secret=? RETURNING login',
                tag(args['backup']),secret)
        return session_for(db,row['login'],secret,'recovery')


def method(db,login,session):
    return one(db,"""SELECT m.* FROM web_method m JOIN session s ON s.token=m.id
        JOIN account a ON s.login=a.login
        WHERE m.id=? AND s.login=? AND s.until>? AND blocked=0""",tag(session),login,trust.now())


def manage(db,login,session,op,args):
    auth=method(db,login,session)
    if op=='security':
        keys=[dict(id=hashlib.sha256(r['cid']).hexdigest(),name=r['label'],created=r['created'],
                   current=auth['cid']==r['cid']) for r in db.execute(
                   'SELECT * FROM web_devices WHERE login=? ORDER BY created',(login,))]
        return dict(keys=keys,method=auth['kind'],remaining=one(db,
                    'SELECT count(*) FROM web_backup WHERE login=?',login)[0])
    require(auth['kind']=='passkey' and auth['created']>trust.now()-300)
    if op=='backups':
        codes=[token() for _ in range(8)]
        db.execute('DELETE FROM web_backup WHERE login=?',(login,))
        for value in codes:
            db.execute('INSERT INTO web_backup SELECT ?,login,secret FROM account WHERE login=?',
                       (tag(value),login))
        event(db,login,'web-backup-renew',login)
        return {'codes':codes}
    require(op=='remove-key')
    keys=list(db.execute('SELECT * FROM web_devices WHERE login=? ORDER BY created',(login,)))
    require(len(keys)>1)
    cid=next(k['cid'] for k in keys if hashlib.sha256(k['cid']).hexdigest()==args['id'])
    require(cid!=auth['cid'])
    if cid==keys[0]['cid']:
        replacement=keys[1]
        db.execute('DELETE FROM web_extra WHERE cid=?',(replacement['cid'],))
        db.execute('UPDATE web_key SET cid=?,credential=? WHERE login=?',
                   (replacement['cid'],replacement['credential'],login))
    else:
        db.execute('DELETE FROM web_extra WHERE login=? AND cid=?',(login,cid))
    db.execute('DELETE FROM web_pending WHERE login=?',(login,))
    event(db,login,'web-key-removed',login)
    return {}
