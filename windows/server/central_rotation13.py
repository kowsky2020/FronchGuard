"""Offline D13 rehearsal only. No CA, key, Linux service or operational DB writes."""
import sys
from pathlib import Path
ROOT=Path(__file__).resolve().parent
sys.path.insert(0,str(ROOT))
import tempfile
from central_portal import Portal, trust, require, one, event
from central_migrate import migrate, fp, ADDR
from cryptography import x509
from cryptography.hazmat.primitives.serialization import Encoding
from d9 import digest

SERVER='server-dynamic'
PUBLIC=ROOT/'public'
FIX=ROOT/'fixtures'


def transition(c,old_fp,new_fp,csr,proof,pem):
    with c.tx() as db:
        old=one(db,"""SELECT i.*,t.data FROM identity i JOIN trust t USING(role)
            JOIN account a USING(login) WHERE id=? AND role='server' AND blocked=0
            AND status='crl' AND fp=?""",SERVER,old_fp)
        addr=[old['ip'],old['game'],old['auth']]
        name,expected,kh=trust.request('server',csr,addr)
        require(name==SERVER and addr==ADDR and expected==proof and kh!=old['kh'])
        _,_,_,ca,crl=trust.envelope(PUBLIC,'server',old['data'])
        previous=x509.load_pem_x509_certificate(old['cert'])
        previous.verify_directly_issued_by(ca)
        require(previous.serial_number==int(old['serial'],16)
                and digest(previous.public_bytes(Encoding.DER))==old_fp
                and trust.key_hash(previous.public_key())==old['kh']
                and crl.get_revoked_certificate_by_serial_number(previous.serial_number) is not None)
        row=dict(role='server',id=name,ip=addr[0],kh=kh)
        serial,current,until=trust.certificate(PUBLIC,row,pem,old['data'])
        require(current==new_fp and until>old['expires'])
        db.execute('''UPDATE identity SET csr=?,proof=?,kh=?,cert=?,serial=?,fp=?,expires=?,status='active'
            WHERE id=?''',(csr,proof,kh,pem,serial,current,until,name))
        c.live(db,name,'server')
        db.execute('DELETE FROM renewal WHERE id=?',(name,))
        event(db,'rehearsal','server-rotation',old_fp+'/'+current)


def rehearse():
    with tempfile.TemporaryDirectory() as tmp:
        c=Portal(Path(tmp)/'state',PUBLIC)
        for role in trust.ROLES:
            c.sync(role,trust.read(PUBLIC/(role+'.bundle'),4194437))
        c.update(PUBLIC/'rc3')
        c.bootstrap('test@example.invalid')
        migrate(c)
        prev=trust.read(FIX/'retired.crt')
        cert=x509.load_pem_x509_certificate(prev)
        old=digest(cert.public_bytes(Encoding.DER))
        oldcsr=trust.read(FIX/'retired.csr')
        _,prior,kh=trust.request('server',oldcsr,ADDR)
        with c.tx() as db:
            db.execute("""UPDATE identity SET csr=?,proof=?,kh=?,cert=?,serial=?,fp=?,expires=?,status='crl'
                WHERE id=?""",(oldcsr,prior,kh,prev,format(cert.serial_number,'x'),old,
                int(cert.not_valid_after_utc.timestamp()),SERVER))
            permits=list(map(tuple,db.execute('SELECT * FROM permit ORDER BY player')))
        csr=trust.read(FIX/'server.csr')
        _,proof,_=trust.request('server',csr,ADDR)
        args=[old,fp('server'),csr,proof,trust.read(FIX/'server.crt')]
        def reject(values):
            try:
                transition(c,*values)
            except ValueError:
                return
            raise AssertionError('unexpected rotation')
        for i,bad in enumerate(['0'*64,'0'*64,oldcsr,prior,prev]):
            reject(args[:i]+[bad]+args[i+1:])
        transition(c,*args)
        reject(args)
        restarted=Portal(c.state,PUBLIC)
        with restarted.tx() as db:
            require(permits==list(map(tuple,db.execute('SELECT * FROM permit ORDER BY player'))))
            require(one(db,'PRAGMA quick_check')[0]=='ok')
        for client in ('1','player'):
            require(restarted.policy(fp('server'),fp(client)))
        try:
            restarted.policy(old,fp('1'))
        except ValueError:
            print('D13 offline rotation OK, six refusals, two permits retained, old server denied')
            return
        raise AssertionError('old identity accepted')


if __name__=='__main__':
    rehearse()
