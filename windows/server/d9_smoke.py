"""Local Tailscale Serve smoke test with an already-issued public CSR only."""
import hashlib
import json
from pathlib import Path
import subprocess
import sys

host = 'fg-beta.example.invalid'
data = Path('1.csr').read_bytes()
if hashlib.sha256(data).hexdigest() != 'fa020e4405fc4ff7d6a2741031a315475609caa6a32b6f057a375a8ae7ce62da':
    sys.exit('unexpected public fixture')
status = json.loads(subprocess.check_output(['tailscale','status','--json']))
login = status['User'][str(status['Self']['UserID'])]['LoginName'].lower()
if status['Self']['DNSName'] != host+'.':
    sys.exit('wrong node')


def queue(*args):
    return subprocess.check_output(['sudo','-n','-u','fgd9','/usr/bin/python3','-IB',
                                    '/usr/local/lib/fg-d9/d9.py',*args],text=True).strip()


def post(body):
    # Pass the invitation via stdin, never in a command line or a log.
    result = subprocess.check_output(['curl','--noproxy','*','--resolve',host+':443:100.94.132.18',
        '--max-time','12','--silent','--show-error','-o','/dev/null','-w','%{http_code}',
        '-H','@-','--data-binary',body,'https://'+host+'/v1/enroll'],
        input=('X-FG-Invite: '+token+'\n').encode())
    print('HTTPS',result.decode())
    return int(result)


token = queue('invite',host,login).split(':')[1]
try:
    if [post(data),post(data),post(b'invalid')] != [202,202,403]:
        sys.exit('unexpected HTTP result')
finally:
    queue('cancel',login)
if post(data) != 403:
    sys.exit('cancel failed')
print('D9 HTTPS smoke OK')
