"""D25. Separate the signed installer from the signed delivery endpoint."""
import sys
from pathlib import Path
ROOT = Path(__file__).resolve().parent
sys.path.insert(0, str(ROOT))
sys.path.append(str(ROOT/'deps/usr/lib/python3/dist-packages'))
from central_auto17 import Gateway, current
from central_open21 import SITE, EXE, artifact, digest, trust, require, Ed25519PublicKey
import central_vps as v17

RC6 = '67180d309f95206e6a4b16ebaa0d513ade435be9ed2a5ae750920319f41a06f4'
LIMIT = trust.RELEASES[trust.RC4][2]
MARK = f'FG-BUILD-22|CENTRAL|{SITE}|{RC6}|END'.encode()


def profile(data):
    require(data.startswith(b'MZ') and MARK in data and data.count(b'FG-BUILD-22|') == 1)
    require(b'connect 192.0.2.10' not in data)
    trust.RELEASES[RC6] = (6, 9, LIMIT)
    require(trust.release(ROOT/'rc6')[0] == RC6)
    for name in (*trust.FILES, 'fg-release.tsv', 'fg-release.sig'):
        require(trust.read(ROOT/'rc6'/name, 32 << 20) in data)


def window():
    start = trust.now()
    end = min(start + 30*86400, LIMIT)
    require(end > start + 7*86400)
    return start, end


def prepare(folder):
    data = trust.read(folder/EXE, 64 << 20)
    profile(data)
    start, end = window()
    with (folder/'release21.txt').open('xb') as out:
        out.write(f'FG-PUBLIC-21\n{SITE}\n{EXE}\n{start}\n{end}\n{digest(data)}\n'.encode())
    print('D25 UNSIGNED', digest(data), end)


def address(folder):
    ip = trust.read(folder/'delivery.addr', 128).decode('ascii').strip().split(':')[0]
    v17.check(ip, folder)
    return ip


def message(ip, start, end):
    return f'FG-DELIVERY-25\n{SITE}\n{RC6}\n{start}\n{end}\n{ip}\n'.encode()


def verify(raw, ip):
    require(64 < len(raw) <= 512)
    Ed25519PublicKey.from_public_bytes(trust.RELEASE_KEY).verify(raw[:64], raw[64:])
    parts = raw[64:].decode('ascii').split('\n')
    require(len(parts) == 7)
    start, end = map(int, parts[3:5])
    require(start <= trust.now() < end <= LIMIT and end-start <= 30*86400)
    v17.address(ip, (ip+':27032').encode())
    require(raw[64:] == message(ip, start, end))
    return raw


class RouteGateway(Gateway):
    ops = Gateway.ops + ('route25',)

    def __init__(self, c, deliver, panel):
        profile(panel.binary)
        self.end = panel.end
        self.ip = address(c.public)
        self.route = verify(trust.read(c.public/'route25.bin', 512), self.ip)
        super().__init__(c, SITE, RC6, deliver)

    def native(self, op, raw, session):
        if op in ('route25', 'version', 'begin', 'device', 'assign', 'rotate', 'certificate'):
            require(trust.now() < self.end)
            verify(self.route, self.ip)
        if op == 'route25':
            require(raw == b'-' and session == '0'*64)
            with self.c.tx() as db:
                current(db)
            return self.route
        return super().native(op, raw, session)


if __name__ == '__main__':
    action, name = sys.argv[1:]
    folder = Path(name)
    if action == 'prepare':
        prepare(folder)
    elif action == 'check':
        data, _, end = artifact(folder, SITE)
        profile(data)
        print('D25 INSTALLER OK', digest(data), end)
    elif action == 'route-text':
        raw = message(address(folder), *window())
        with (folder/'route25.txt').open('xb') as out:
            out.write(raw)
    elif action == 'check-route':
        verify(trust.read(folder/'route25.bin', 512), address(folder))
        print('D25 ROUTE OK')
    else:
        raise SystemExit('prepare|check DIR | route-text|check-route PUBLIC')
