"""D11 disposable browser test on loopback, no operational accounts or profiles."""
from central_panel_tests import *
from wsgiref.simple_server import make_server
import tempfile
import time
from urllib.request import Request,urlopen
from pathlib import Path

def call(path,data=None,method=None):
    raw=json.dumps(data).encode() if data is not None else None
    req=Request('http://127.0.0.1:4477'+path,data=raw,method=method,headers={'Content-Type':'application/json'})
    with urlopen(req,timeout=40) as response:
        return json.load(response)['value']

def poll(fn):
    for _ in range(80):
        if fn():
            return
        time.sleep(.15)
    raise RuntimeError('browser timeout')

def exercise(base):
    c=Portal(base/'db',PUBLIC)
    for role in trust.ROLES:
        c.sync(role,(PUBLIC/(role+'.bundle')).read_bytes())
    c.update(PUBLIC/'rc3')
    panel=Panel(c)
    users=[(ADMIN,c.bootstrap(ADMIN),'Invitar')]
    from central_migrate import migrate
    migrate(c)
    for login,kind,title in [(OWNER,'owner','Registrar servidor'),(PLAYER,'player','Vincular equipo')]:
        users.append((login,c.register(login,c.invite(login,kind)),title))
    def local(env,start):
        env['HTTP_HOST']=HOST
        env['HTTP_TAILSCALE_USER_LOGIN']=account
        if env.get('HTTP_ORIGIN')==origin:
            env['HTTP_ORIGIN']=ORIGIN
        return panel(env,start)
    with make_server('127.0.0.1',0,local) as server:
        origin='http://127.0.0.1:'+str(server.server_port)
        threading.Thread(target=server.serve_forever,daemon=True).start()
        session='/session/'+call('/session',{'capabilities':{'alwaysMatch':{
            'browserName':'firefox','moz:firefoxOptions':{'args':['-headless']}}}})['sessionId']
        def js(code,*args):
            return call(session+'/execute/sync',dict(script=code,args=args))
        try:
            for account,code,title in users:
                call(session+'/url',{'url':origin+'/central/'})
                js('document.querySelector("#key").value=arguments[0]; document.querySelector("#signin").requestSubmit()',code)
                poll(lambda:js('return document.querySelector("#view table")!==null'))
                count=js('return document.querySelectorAll("#tabs button").length')
                assert count==(5 if account==ADMIN else 4)
                for i in range(count):
                    assert js('document.querySelectorAll("#tabs button")[arguments[0]].click(); return !!document.querySelector("#view section")',i)
                js('document.querySelectorAll("#tabs button")[arguments[0]].click()',3 if account==ADMIN else 1)
                assert js('const b=document.querySelector("#view button");b.click();return b.textContent===arguments[0] && document.querySelector("dialog").open',title)
                js('document.querySelector("#close").click()')
                if account==ADMIN:
                    js('document.querySelectorAll("#tabs button")[2].click();Array.from(document.querySelectorAll("#view button")).find(b=>b.textContent.startsWith("Nuevo jugador")).click()')
                    js('document.querySelector("#body input").value="beta@example.invalid";document.querySelector("#body form").requestSubmit()')
                    poll(lambda:js('return document.querySelector("#body code")?.textContent.length===64'))
                    js('document.querySelector("#close").click()')
                    poll(lambda:js('return document.querySelector("#view").textContent.includes("beta@example.invalid")'))
                    print('Firefox OK D13 offer',flush=True)
                if account==PLAYER:
                    assert js('return document.querySelector("#view").textContent.includes("Descargar beta")')
                js('document.querySelector("#logout").click()')
                poll(lambda:js('return document.querySelector("#dashboard").hidden'))
                print('Firefox OK',title,flush=True)
        finally:
            call(session,method='DELETE')
            server.shutdown()

if __name__=='__main__':
    with tempfile.TemporaryDirectory(dir=Path.cwd()) as tmp:
        driver=subprocess.Popen(['geckodriver','--host','127.0.0.1','--port','4477','--profile-root',tmp],
            stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL)
        try:
            time.sleep(2)
            assert driver.poll() is None
            exercise(Path(tmp))
        finally:
            driver.terminate()
            driver.wait(timeout=10)
