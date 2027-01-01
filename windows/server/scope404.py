"""Exercise the installed policy on fictitious rows only."""
import sys,sqlite3
sys.path[:0]=['/usr/local/lib/fg-central/web14','/usr/local/lib/fg-central']
from central_network import Network,SCHEMA
db=sqlite3.connect(':memory:')
db.row_factory=sqlite3.Row
db.execute('pragma foreign_keys=off')
db.executescript(SCHEMA.split('CREATE TRIGGER')[0])
n=Network.__new__(Network)
db.executemany('insert into fg_player values(?,?,?,?,?)',[(u,u,b'',b'',u) for u in ['a','b']])
db.executemany('insert into fg_public values(?)',[('one',),('two',)])
def allowed(s,u):
 try:n.admit(db,s,u)
 except ValueError:return False
 return True
def matrix():
 return [allowed(s,u) for s in ['one','two'] for u in ['a','b']]
assert matrix()==[True]*4
db.execute("insert into fg_case(ref,gid,server,reason,evidence,issuer,created) values('r','a','one','rules','synthetic','test',1)")
assert matrix()==[False,True,True,True]
db.execute("update fg_case set server=NULL")
assert matrix()==[False,True,False,True]
db.execute("update fg_case set lifted=1")
assert matrix()==[True]*4
db.execute("insert into fg_device values('1','a','dev1')")
try:db.execute("insert into fg_device values('2','a','dev2')")
except sqlite3.IntegrityError:pass
else:raise ValueError()
print('D404 SYNTHETIC OK 16 + 1')
