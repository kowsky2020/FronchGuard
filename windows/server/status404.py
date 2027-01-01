"""Read-only counts for three operator-selected accounts, no credentials."""
import hashlib, sqlite3, time, sys
from contextlib import closing

def report(db, name, digest):
    def query(sql):
        return db.execute(sql, (digest,)).fetchone()[0]
    counts = {
        "admin": "SELECT count(*) FROM panel_admin WHERE hashlogin(login)=?",
        "player": "SELECT count(*) FROM fg_player WHERE hashlogin(login)=?",
        "blocked": "SELECT count(*) FROM account WHERE hashlogin(login)=? AND blocked=1",
        "hour": "SELECT count(*) FROM fg_rate WHERE hashlogin(login)=? AND at>unixepoch()-3600",
        "challenge": "SELECT count(*) FROM fg_challenge WHERE hashlogin(login)=? AND expires>unixepoch()",
        "ok30m": "SELECT count(*) FROM audit WHERE hashlogin(actor)=? AND action='d16-login' AND at>unixepoch()-1800",
        "active": "SELECT count(*) FROM identity WHERE hashlogin(login)=? AND role='client' AND status='active'",
    }
    print(name, *[f'{k}={query(v)}' for k,v in counts.items()])

if __name__ == '__main__':
    if len(sys.argv)!=4: raise SystemExit(2)
    with closing(sqlite3.connect('file:/var/lib/fg-central/central.db?mode=ro',uri=True)) as db:
        db.execute('PRAGMA query_only=ON')
        db.create_function('hashlogin',1,lambda x:hashlib.sha256((x or '').encode()).hexdigest())
        db.execute('BEGIN')
        for label,h in zip(('gmail','alias','hotmail'),sys.argv[1:]): report(db,label,h)
