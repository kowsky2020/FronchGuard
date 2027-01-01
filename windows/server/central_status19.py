import sys
import sqlite3
from pathlib import Path
sys.path.insert(0,'/opt/fg19')
from central_isolated19 import rpc,CA,require
from central_auto17 import trust
from cryptography import x509
from cryptography.hazmat.primitives import hashes

base=Path('/var/lib/fg19core')
db=sqlite3.connect('file:/var/lib/fg19core/central.db?mode=ro',uri=True)
db.row_factory=sqlite3.Row
require(rpc(CA,'counts',None)==[2,1])
for table in ('fg_player','fg_device','done17'):
    require(db.execute('SELECT count(*) FROM '+table).fetchone()[0]==1)
require(db.execute('SELECT count(*) FROM roll17').fetchone()[0]==0)
for name,data in rpc(CA,'roots',None).items():
    require(name in ('client-ca.crt','server-ca.crt','updates.pub'))
    require(bytes.fromhex(data)==(base/'public'/name).read_bytes())
    trust.PINS[name]=trust.digest(bytes.fromhex(data))
row=db.execute("SELECT * FROM identity JOIN fg_device USING(id) WHERE status='active'").fetchone()
new=bytes.fromhex(rpc(CA,'bundle','client'))
require(trust.certificate(base/'public',row,row['cert'],new)[1]==row['fp'])
old=int(db.execute("SELECT serial FROM denied WHERE role='client'").fetchone()[0],16)
require(trust.envelope(base/'public','client',new)[4].get_revoked_certificate_by_serial_number(old) is not None)
print('D19 RECOVERY OK 2/1')
