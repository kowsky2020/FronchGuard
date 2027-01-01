"""One disposable D10 lifecycle. Existing public certificates only."""
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import time
import shutil
from contextlib import contextmanager

import central_api as api
import central_provider as provider
from central import Central,trust,require

os.umask(0o077)
tools=Path.home()/'fronchguard-experiments/v031f2e3b/pki-lab'
authority=Path.home()/'fg-dynamic-v031f2e3b/authority'
public=Path('public').resolve()


@contextmanager
def service(state):
    proc=subprocess.Popen([sys.executable,'-IB','central_api.py','--state',str(state),
                           '--public',str(public),'serve'],stdin=subprocess.DEVNULL)
    try:
        for _ in range(150):
            require(proc.poll() is None)
            if (state/'central.sock').is_socket():
                try:
                    import socket
                    with socket.socket(socket.AF_UNIX) as sock:
                        sock.connect(str(state/'central.sock'))
                        sock.sendall(b'{}\n')
                        require(b'denied' in sock.recv(200))
                        break
                except ConnectionRefusedError:
                    pass
            time.sleep(.1)
        else:
            raise RuntimeError('startup timeout')
        yield
    finally:
        if proc.poll() is None:
            proc.terminate()
        proc.wait(timeout=10)


def wait_for(test):
    for _ in range(150):
        if test():
            return
        time.sleep(.1)
    raise RuntimeError('provider timeout')


def gate(tmp, args, expect):
    if not os.environ.get('FG_GATE_ROOT'):
        return
    request = dict(args,client_fp='CLIENT_FP',server_fp='SERVER_FP')
    (tmp/'request.json').write_text(json.dumps(dict(v=1,action='decision',args=request))+'\n')
    for name in ['player.crt','server.crt','0.crt']:
        shutil.copyfile(Path('fixtures')/name,tmp/name)
    for role in trust.ROLES:
        shutil.copyfile(public/(role+'-ca.crt'),tmp/(role+'-ca.crt'))
        bundle=trust.fetch(public,role)
        trust.envelope(public,role,bundle)
        (tmp/(role+'.crl')).write_bytes(bundle[69:-64])
    result=subprocess.run(['cargo','test','--locked','--offline','-p','fronchguard-auth',
                           '--lib','central_d10_combined','--','--ignored'],
                          cwd=os.environ['FG_GATE_ROOT'],check=True,stdout=subprocess.PIPE,
                          env=dict(os.environ,FG_CONTROL_TEST=str(tmp),FG_CONTROL_EXPECT=expect))
    require(b'1 passed; 0 failed' in result.stdout)
    print('OK Auth v9 Steam and GoldClient',expect,flush=True)


def exercise(tmp):
    state=tmp/'state'
    sock=state/'central.sock'
    db=Central(state,public)
    sessions={}
    ids={}
    address=['192.0.2.10',27018,27031]
    with service(state):
        for role,kind,fixture,endpoint in [('client','player','player',None),('server','owner','server',address)]:
            login=kind+'@example.invalid'
            invitation=db.invite(login,kind)
            cred=api.call(sock,'register',invitation=invitation,login=login)
            sessions[role]=session=api.call(sock,'login',login=login,credential=cred)
            csr=Path('fixtures',fixture+'.csr').read_text()
            rec=api.call(sock,'enroll',session=session,csr=csr,address=endpoint)
            ids[role]=rec['id']
            db.approve(rec['id'],rec['proof'],endpoint)
        wait_for(lambda: len(list((state/'out').glob('*.json')))==2)
        for path in (state/'out').glob('*.json'):
            job=json.loads(path.read_text())
            # Only the read-only export path is exercised. No signing invocation.
            require(provider.process(job,tools,authority,tmp,job['proof'])=='EXPORTED')
            os.replace(tmp/(path.stem+'.crt'),state/'in'/(path.stem+'.crt'))
        wait_for(lambda: db.health()['counts'].get('active')==2)
        api.call(sock,'grant',session=sessions['server'],server=ids['server'],player='player@example.invalid',allow=True)
        prepared=api.stage(sock,sessions['client'],tmp)
        require(trust.release(prepared)[0]==trust.RC3)
        print('OK independent CA registry match, public export, automatic intake, verified RC3 staging',flush=True)
    with service(state):
        with db.tx() as con:
            fps={r['role']:r['fp'] for r in con.execute('SELECT role,fp FROM identity')}
        args=dict(session=sessions['server'],server=ids['server'],player=ids['client'],
                  server_fp=fps['server'],client_fp=fps['client'],protocol=9,manifest=trust.RC3)
        require(api.call(sock,'decision',**args)['policy']=='eligible')
        gate(tmp,args,'allow')
        db.revoke(ids['client'])
        gate(tmp,args,'deny')
        try:
            api.call(sock,'decision',**args)
        except ValueError:
            pass
        else:
            raise RuntimeError('revocation ineffective')
        require(db.status(sessions['server'])[0]['status']=='active')
        print('OK restart, persistent grant, local denial, independent server')
    with service(state):
        require(db.status(sessions['client'])[0]['status']=='revoked')
        print('OK restart after revocation')


if __name__=='__main__':
    with tempfile.TemporaryDirectory() as folder:
        exercise(Path(folder))
