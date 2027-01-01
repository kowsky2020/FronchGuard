"""D413-H7: native player renewal only. No game admission or web/admin routes."""
import re
import secrets
from cryptography import x509
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec

ACCESS_SECONDS = 900
IDLE_SECONDS = 7 * 86400
ABSOLUTE_SECONDS = 30 * 86400
OPS = ('h7finish', 'h7remember', 'h7resume', 'h7forget')
SCHEMA = """
CREATE TABLE IF NOT EXISTS h7_fresh(
 access_hash TEXT PRIMARY KEY, login TEXT NOT NULL UNIQUE REFERENCES account(login) ON DELETE CASCADE,
 expires INTEGER NOT NULL);
CREATE TABLE IF NOT EXISTS h7_remember(
 login TEXT PRIMARY KEY REFERENCES account(login) ON DELETE CASCADE,
 gid TEXT NOT NULL UNIQUE, device TEXT NOT NULL,
 token_hash TEXT NOT NULL UNIQUE, access_hash TEXT NOT NULL,
 created INTEGER NOT NULL, idle_until INTEGER NOT NULL, absolute_until INTEGER NOT NULL);
CREATE TRIGGER IF NOT EXISTS h7_grant_deleted AFTER DELETE ON h7_remember BEGIN
 DELETE FROM session WHERE token=OLD.access_hash;
END;
CREATE TRIGGER IF NOT EXISTS h7_access_deleted AFTER DELETE ON session BEGIN
 DELETE FROM h7_fresh WHERE access_hash=OLD.token;
END;
CREATE TRIGGER IF NOT EXISTS h7_account_changed AFTER UPDATE OF blocked,secret,kind ON account
 WHEN OLD.blocked IS NOT NEW.blocked OR OLD.secret IS NOT NEW.secret OR OLD.kind IS NOT NEW.kind BEGIN
 DELETE FROM h7_remember WHERE login=OLD.login;
 DELETE FROM h7_fresh WHERE login=OLD.login;
END;
CREATE TRIGGER IF NOT EXISTS h7_credentials_changed AFTER UPDATE OF salt,verifier,backup ON fg_player
 WHEN OLD.salt IS NOT NEW.salt OR OLD.verifier IS NOT NEW.verifier OR OLD.backup IS NOT NEW.backup BEGIN
 DELETE FROM h7_remember WHERE login=OLD.login;
 DELETE FROM h7_fresh WHERE login=OLD.login;
END;
CREATE TRIGGER IF NOT EXISTS h7_player_deleted BEFORE DELETE ON fg_player BEGIN
 DELETE FROM h7_remember WHERE login=OLD.login;
 DELETE FROM h7_fresh WHERE login=OLD.login;
END;
CREATE TRIGGER IF NOT EXISTS h7_admin_added AFTER INSERT ON panel_admin BEGIN
 DELETE FROM h7_remember WHERE login=NEW.login;
 DELETE FROM h7_fresh WHERE login=NEW.login;
END;
CREATE TRIGGER IF NOT EXISTS h7_device_deleted BEFORE DELETE ON fg_device BEGIN
 DELETE FROM h7_remember WHERE device=OLD.id;
 DELETE FROM h7_fresh WHERE login IN (SELECT login FROM fg_player WHERE gid=OLD.gid);
END;
CREATE TRIGGER IF NOT EXISTS h7_device_changed AFTER UPDATE OF gid,id,device ON fg_device
 WHEN OLD.gid IS NOT NEW.gid OR OLD.id IS NOT NEW.id OR OLD.device IS NOT NEW.device BEGIN
 DELETE FROM h7_remember WHERE device=OLD.id;
 DELETE FROM h7_fresh WHERE login IN (SELECT login FROM fg_player WHERE gid=OLD.gid);
END;
"""

def need(ok):
    if not ok:
        raise ValueError('H7 denied')

def token(value):
    need(isinstance(value, str) and re.fullmatch('[0-9a-f]{64}', value) and value != '0'*64)
    return value

def unique(db, sql, *args):
    row = db.execute(sql, args).fetchone()
    need(row is not None)
    return row

def clean(db, now):
    db.execute('DELETE FROM h7_fresh WHERE expires<=?', (now,))
    db.execute('DELETE FROM h7_remember WHERE idle_until<=? OR absolute_until<=?', (now,now))

def player(c, db, login, gid):
    c.ready(db)
    row = unique(db, """SELECT p.login,p.gid,d.id FROM fg_player p
        JOIN account a ON a.login=p.login JOIN fg_device d ON d.gid=p.gid
        JOIN identity i ON i.id=d.id AND i.login=p.login
        JOIN fg_assignment z ON z.gid=p.gid AND z.name=d.id
        WHERE p.login=? AND p.gid=? AND a.kind='player' AND a.blocked=0
        AND a.secret IS NOT NULL AND i.role='client'
        AND NOT EXISTS(SELECT 1 FROM panel_admin WHERE login=p.login)""", login,gid)
    c.clear(db,gid,None)
    device = c.live(db,row['id'],'client')
    return row['id'],device['cert']

def proof(cert, purpose, value, raw):
    need(purpose in ('ISSUE','RESUME') and 1<=len(raw)<=160)
    sig=raw.decode('ascii')
    need(re.fullmatch('[0-9a-f]+',sig) and len(sig)%2==0)
    key=x509.load_pem_x509_certificate(cert).public_key()
    need(isinstance(key,ec.EllipticCurvePublicKey) and isinstance(key.curve,ec.SECP256R1))
    key.verify(bytes.fromhex(sig),f'FG-H7-{purpose}-1\n{token(value)}\n'.encode(),ec.ECDSA(hashes.SHA256()))

def mark_fresh(db, login, access_hash, timestamp):
    """Only called by Network.finish inside the existing successful OTP transaction."""
    clean(db,timestamp)
    db.execute('DELETE FROM h7_remember WHERE login=?',(login,))
    db.execute('DELETE FROM h7_fresh WHERE login=?',(login,))
    db.execute('INSERT INTO h7_fresh VALUES(?,?,?)',(access_hash,login,timestamp+ACCESS_SECONDS))

def execute(c, op, raw, credential, *, tag, now, event):
    """Uses Central's existing transaction, session tag, readiness and live-cert checks."""
    token(credential)
    if op=='h7finish':
        # Existing password + OTP flow; mark_fresh is committed in the same DB transaction.
        result=c.finish(credential,raw.decode('ascii'),remember_h7=True)
        need(result)
        return '\n'.join(result[k] for k in ('session','gid','backup')).encode()
    with c.tx() as db:
        t=now()
        key=tag(credential)
        if op=='h7forget':
            need(raw==b'-')
            row=db.execute('SELECT login,gid FROM h7_remember WHERE token_hash=?',(key,)).fetchone()
            if row:
                db.execute('DELETE FROM h7_fresh WHERE login=?',(row['login'],))
                db.execute('DELETE FROM h7_remember WHERE token_hash=?',(key,))
                event(db,row['login'],'h7-logout',row['gid'])
            return b'OK'
        clean(db,t)
        if op=='h7remember':
            p=c.player(db,credential)
            unique(db,'SELECT 1 FROM h7_fresh WHERE access_hash=? AND login=? AND expires>?',key,p['login'],t)
            device,cert=player(c,db,p['login'],p['gid'])
            proof(cert,'ISSUE',credential,raw)
            refresh=secrets.token_hex(32)
            db.execute('DELETE FROM h7_remember WHERE login=?',(p['login'],))
            db.execute('DELETE FROM h7_fresh WHERE access_hash=?',(key,))
            db.execute('INSERT INTO h7_remember VALUES(?,?,?,?,?,?,?,?)',
                       (p['login'],p['gid'],device,tag(refresh),key,t,t+IDLE_SECONDS,t+ABSOLUTE_SECONDS))
            event(db,p['login'],'h7-remember',p['gid'])
            return refresh.encode()
        need(op=='h7resume')
        row=unique(db,'SELECT * FROM h7_remember WHERE token_hash=? AND idle_until>? AND absolute_until>?',key,t,t)
        device,cert=player(c,db,row['login'],row['gid'])
        need(device==row['device'])
        proof(cert,'RESUME',credential,raw)
        refresh,access=secrets.token_hex(32),secrets.token_hex(32)
        # Match native login's one-account session policy. Token rotation is atomic.
        db.execute('DELETE FROM session WHERE login=? OR until<=?',(row['login'],t))
        db.execute('INSERT INTO session VALUES(?,?,?)',(tag(access),row['login'],t+ACCESS_SECONDS))
        need(db.execute('UPDATE h7_remember SET token_hash=?,access_hash=?,idle_until=? WHERE token_hash=?',
             (tag(refresh),tag(access),min(t+IDLE_SECONDS,row['absolute_until']),key)).rowcount==1)
        event(db,row['login'],'h7-resume',row['gid'])
        return f'{access}\n{row["gid"]}\n{refresh}'.encode()
