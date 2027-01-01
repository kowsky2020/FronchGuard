"""D12 client enrollment reconciliation. Public certificates and registry only."""
from contextlib import closing
import sqlite3
import sys
import tempfile
from pathlib import Path
sys.path.insert(0,str(Path(__file__).resolve().parent))
from central_rotation import BASE, PUBLIC, fresh, trust, registry, require, digest
from cryptography import x509
from cryptography.hazmat.primitives.serialization import Encoding

CLIENT=BASE/'authority/client'

def reconcile(root, bundle, expected=None,role='client'):
    require(role in trust.ROLES)
    # Never replace a generation or resurrect an entry with a revocation.
    mode='ro' if expected is None else 'rw'
    with closing(sqlite3.connect((root/'registry.db').as_uri()+'?mode='+mode,uri=True,timeout=8)) as db,db:
        db.row_factory=sqlite3.Row
        db.execute('BEGIN' if mode=='ro' else 'BEGIN IMMEDIATE')
        missing=db.execute("""SELECT r.* FROM requests r WHERE r.state='ISSUED'
              AND NOT EXISTS(SELECT 1 FROM life l WHERE l.id=r.id)""").fetchall()
        todo=[]
        for row in missing:
            addr=[row['ip'],row['game'],row['auth']] if role=='server' else None
            ident,proof,kh=trust.request(role,row['csr'],addr)
            require(ident==row['id'] and proof==row['approval_hash'] and kh==row['key_hash'])
            csr=x509.load_pem_x509_csr(row['csr'])
            require(digest(csr.public_bytes(Encoding.DER))==row['csr_hash'])
            serial,fp,_=trust.certificate(PUBLIC,dict(role=role,id=ident,kh=kh,ip=addr[0] if addr else None),row['cert'],bundle)
            require(int(serial,16)==int(row['serial'],16))
            require(not db.execute('SELECT 1 FROM life WHERE key_hash=? OR serial=?',(kh,serial.upper())).fetchone())
            todo.append((fp,ident,serial.upper(),kh,row['cert']))
        if expected is not None:
            matches=[r for r in todo if r[0]==expected]
            require(len(matches)==1)
            db.execute('INSERT INTO life(id,generation,serial,key_hash,cert,revoked) VALUES(?,1,?,?,?,NULL)',matches[0][1:])
        return [r[0] for r in todo]

def rehearsal(bundle):
    with tempfile.TemporaryDirectory() as tmp:
        dest=Path(tmp)
        with registry(CLIENT) as source,closing(sqlite3.connect(dest/'registry.db')) as target:
            source.backup(target)
        todo=reconcile(dest,bundle)
        for fp in todo:
            reconcile(dest,bundle,fp)
            try: reconcile(dest,bundle,fp)
            except ValueError: pass
            else: raise ValueError('replay accepted')
        require(not reconcile(dest,bundle))
        print('D12 missing',len(todo),*todo)

if __name__=='__main__':
    b=fresh('client')
    if sys.argv[1:]==['audit']: rehearsal(b)
    elif len(sys.argv)==3 and sys.argv[1]=='attach':
        reconcile(CLIENT,b,sys.argv[2])
        print('D12 registered, missing',len(reconcile(CLIENT,b)))
    else: raise SystemExit('audit | attach PUBLIC_CERT_SHA256')
