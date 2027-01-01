"""Prepare and exercise the signed candidate offline. No live web writes."""
from pathlib import Path
import sys, runpy, hashlib
root=Path(__file__).resolve().parent
base=Path.home()/'fg-d25.8Hz1nUuu'
sys.path.insert(0,str(base))
source=(base/'central_download25.py').read_bytes()
if hashlib.sha256(source).hexdigest()!='7f2e908419c84e407733e9d850273feda23d1f556e52741ebe7fa35890836eea':
    raise ValueError('unexpected D25 source')
digest='17d3b8073fe3c63e4c4994a5d0767ded40c8184044775a4a483186e4f9d940c9'
data=source.decode()
for old,new in [('31298048','31304704'),('1798314495','1798503055'),
                ('fdfde8fde6b734a05e6380c5f848714ed8f95f1dbad9326be7068359c8e3b1c5',digest)]:
    if data.count(old)!=1:raise ValueError('revision mismatch')
    data=data.replace(old,new)
path=root/'central_download25.py'
if not path.exists():
    with path.open('x') as f:f.write(data)
if path.read_text()!=data:raise ValueError('drift')
m=runpy.run_path(str(path))
app=m['Download'](None,base,root/'candidate')
def fetch(url,status,method='GET',host=m['SITE']):
    responses=[]
    env=dict(PATH_INFO=url,REMOTE_ADDR='127.0.0.1',REQUEST_METHOD=method,HTTP_HOST=host)
    blob=b''.join(app(env,lambda code,_:responses.append(code)))
    if responses!=[status]:raise ValueError((url,responses))
    return blob
url=m['PREFIX']+m['NAME']
if url.encode() not in fetch('/central/','200 OK'):raise ValueError('missing download')
if hashlib.sha256(fetch(url,'200 OK')).hexdigest()!=digest:raise ValueError('download')
if fetch(url,'200 OK','HEAD'):raise ValueError('HEAD')
fetch(url,'403 Forbidden',host='invalid.invalid')
fetch(url,'403 Forbidden','POST')
fetch(url+'.other','403 Forbidden')
print('D402 offline anonymous download OK')
