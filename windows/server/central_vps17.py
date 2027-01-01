"""Offline migration preparation. Generate public settings, never deploy or copy PKI."""
import ipaddress
import json
import sys
from pathlib import Path
ROOT=Path(__file__).resolve().parent
sys.path.insert(0,str(ROOT))
sys.path.append(str(ROOT/'deps/usr/lib/python3/dist-packages'))
from central_service17 import valid_host,require
from central_vps import check,address
from d9 import digest


def render(host,ip):
    valid_host(host)
    require(not host.endswith(('.local','.localhost','.test','.invalid','.example','.internal','.ts.net')))
    require(ip==str(ipaddress.IPv4Address(ip)))
    address(ip,(ip+':27032').encode())
    return f"""{host} {{
    @api {{
        method POST
        path /central/d17/version /central/d17/begin /central/d17/finish /central/d17/assign /central/d17/device /central/d17/certificate /central/d17/due /central/d17/rotate /central/d17/logout /central/d17/cases /central/d17/appeal
    }}
    handle @api {{
        request_body {{
            max_size 4096
        }}
        reverse_proxy 127.0.0.1:27447
    }}
    handle {{
        respond 404
    }}
}}
"""


def plan(host,ip,public,out):
    proxy=render(host,ip)
    name,proof=check(ip,public)
    delivery=(public/'delivery.addr').read_bytes()
    meta=dict(host=host,game=ip+':27018',auth=ip+':27031',delivery=ip+':27032',
              server=name,proof=proof,FG_D17_HOST=host,FG_D17_IP=ip,
              FG_D17_DELIVERY_SHA256=digest(delivery),ports=['443/tcp','27018/udp','27031/tcp','27032/tcp'])
    out.mkdir(mode=0o700,exist_ok=False)
    (out/'Caddyfile').write_text(proxy)
    (out/'deployment.json').write_text(json.dumps(meta,indent=2)+'\n')
    print('D17 public migration inputs verified')


if __name__=='__main__':
    if sys.argv[1:]==['--test']:
        proxy=render('central.example.org','203.0.113.11')
        require('127.0.0.1:27447' in proxy and '/central/d17/rotate' in proxy and 'admin' not in proxy)
        for host,ip in [('bad','203.0.113.11'),('bad.host\nx','203.0.113.11'),('host.ts.net','203.0.113.11'),
                        ('ok.host','10.1.1.1'),('ok.host','100.64.0.1'),('ok.host','224.1.2.3')]:
            try: render(host,ip)
            except ValueError: continue
            raise AssertionError('unsafe endpoint')
        print('D17 offline routing OK')
    elif len(sys.argv)==5:
        plan(sys.argv[1],sys.argv[2],Path(sys.argv[3]),Path(sys.argv[4]))
    else:
        raise SystemExit('HOST IPv4 PUBLIC_FOLDER NEW_OUTPUT | --test')
