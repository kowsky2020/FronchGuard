"""Offline only. No DNS queries, network changes, key access or deployment."""
import json
import sys
from pathlib import Path
sys.path.insert(0,str(Path(__file__).resolve().parent))
import central_vps17 as v17
from central_trust import release,require,RC4,RELEASES,now
from central_check20 import ARCHIVE,check
from d9 import digest


def routes(host,ip):
    base=v17.render(host,ip)
    require(host not in ('example.com','example.org','example.net') and
            not host.endswith(('.example.org','.example.net','.example.com')))
    require(base.count('/central/d17/rotate')==1)
    return base.replace('/central/d17/rotate','/central/d17/rotate /central/d17/host')


def plan(host,ip,public,kit,out):
    proxy=routes(host,ip)
    check(kit/ARCHIVE)
    require(public.resolve()==public and out.is_absolute() and not out.exists())
    name,proof=v17.check(ip,public)
    require(release(public/'rc4')[0]==RC4 and RELEASES[RC4][2]>now()+7*86400)
    meta=dict(mode='STAGING_ONLY',host=host,server=name,proof=proof,
              FG_D17_HOST=host,FG_D17_IP=ip,FG_D17_DELIVERY_SHA256=digest((public/'delivery.addr').read_bytes()),
              ports=['443/tcp','27018/udp','27031/tcp','27032/tcp'],
              kit=digest((kit/ARCHIVE).read_bytes()),policy_exclusive_end=RELEASES[RC4][2],
              checks=['DNS and VPS ownership','new signed launcher','local LAB04 and Guard',
                      'mail and isolated issuer','two external players','rollback and expiry alarms'])
    out.mkdir(mode=0o700)
    (out/'Caddyfile.candidate').write_text(proxy)
    (out/'deployment.json').write_text(json.dumps(meta,indent=2)+'\n')


if __name__=='__main__':
    if sys.argv[1:]==['--test']:
        proxy=routes('portal.fronchguard.ar','203.0.113.11')
        require('method POST' in proxy and '/central/d17/host' in proxy and
                '127.0.0.1:27447' in proxy and 'admin' not in proxy and 'respond 404' in proxy)
        for host,ip in [('example.org','203.0.113.11'),('beta.ts.net','203.0.113.11'),
                        ('portal.fronchguard.ar','192.0.2.10'),('site.test','203.0.113.11'),
                        ('host.org','100.64.0.1'),('host.org','127.0.0.1')]:
            try:
                routes(host,ip)
            except ValueError:
                continue
            raise AssertionError('unsafe endpoint')
        print('D20 routing preflight OK. No live target selected.')
    elif len(sys.argv)==6:
        plan(sys.argv[1],sys.argv[2],*map(Path,sys.argv[3:]))
    else:
        raise SystemExit('HOST IPv4 PUBLIC_FOLDER KIT_FOLDER NEW_OUTPUT | --test')
