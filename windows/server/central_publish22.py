"""Offline preparation. Never signs, deploys, or uses member credentials."""
import sys
from pathlib import Path
sys.path.insert(0,str(Path(__file__).resolve().parent))
from central_vps20 import routes, v17
from central_open21 import SITE, EXE, artifact, digest, trust, require
from central_service17 import release


def profile(binary,host,delivery):
    ip=delivery.decode('ascii').strip().removesuffix(':27032')
    if host!=SITE.split(':')[0]:
        routes(host,ip)
    v17.address(ip,delivery)
    marker=f'FG-BUILD-22|PUBLIC|{host}|{ip}|{digest(delivery)}|END'.encode()
    # The signed RC5 lab GUI still copies the private address. Require the
    # rebuilt selector to agree with the approved public player endpoint.
    require(b'connect 192.0.2.10:27018' not in binary)
    require(f'connect {ip}:27018'.encode() in binary)
    require(binary.startswith(b'MZ') and binary.count(b'FG-BUILD-22|PUBLIC|')==binary.count(marker)
            and marker in binary and b'FG-BUILD-22|LAB|END' not in binary)


def review(binary,host,public):
    delivery=trust.read(public/'delivery.addr',128)
    profile(binary,host,delivery)
    v17.check(delivery.decode().strip().split(':')[0],public)
    return trust.RELEASES[release()][2]


def prepare(source,host,public,out):
    data=trust.read(source,64*1024*1024)
    expiry=review(data,host,public)
    start=trust.now()
    end=min(start+30*86400,expiry)
    require(end>start+7*86400)
    raw=f'FG-PUBLIC-21\n{SITE}\n{EXE}\n{start}\n{end}\n{digest(data)}\n'.encode()
    out.mkdir(mode=0o700)
    (out/EXE).write_bytes(data)
    (out/'release21.txt').write_bytes(raw)
    print('UNSIGNED',digest(data),'expires',end)


def check(folder,host,public):
    data,_,end=artifact(folder,SITE)
    require(end<=review(data,host,public))
    print('D22 SIGNATURE OK',digest(data))


if __name__=='__main__':
    if len(sys.argv)==6 and sys.argv[1]=='prepare':
        prepare(Path(sys.argv[2]),sys.argv[3],Path(sys.argv[4]),Path(sys.argv[5]))
    elif len(sys.argv)==5 and sys.argv[1]=='check':
        check(Path(sys.argv[2]),sys.argv[3],Path(sys.argv[4]))
    else:
        raise SystemExit('prepare EXE API_HOST PUBLIC NEW_FOLDER | check FOLDER API_HOST PUBLIC')
