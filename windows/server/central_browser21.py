"""Disposable browser and anonymous D21 download, no live cookies or user profile."""
from pathlib import Path
import os
import sys
import subprocess
import threading
import tempfile
import time
from wsgiref.simple_server import make_server
from central_browser import call,poll
from central_tests21 import Tests,SITE,EXE
from d9 import require,digest


def exercise(tmp):
    fixture=Tests()
    require(sys.argv[1:] in ([],['--d22'],['--compat23'],['--d25']))
    d25=sys.argv[1:]==['--d25']
    d22=sys.argv[1:]==['--d22']
    compat=sys.argv[1:]==['--compat23']
    if d25:
        from central_download25 import compose,NAME,RC6
        fixture.payload=Path('beta',NAME).read_bytes()
    elif compat:
        from central_compat23 import Compat,NAME
        fixture.payload=Path(NAME).read_bytes()
    else:
        fixture.payload=Path('FronchGuard-D22-Check.exe' if d22 else 'FronchGuard-D21-Lab.exe').read_bytes()
    if d22:
        from central_publish22 import profile
        require(b'FG-BUILD-22|LAB|END' in fixture.payload)
        try:
            profile(fixture.payload,'api.fronchguard.ar',b'203.0.113.11:27032')
        except ValueError:
            print('D22 LAB rejected by publication check')
        else:
            raise AssertionError('unexpected publishable LAN binary')
    sha=digest(fixture.payload)
    fixture.setUp()
    try:
        if d25:
            fixture.web=compose(fixture.web,Path.cwd())
            fixture.request('/central/descargar/'+NAME,403,'POST')
            fixture.request('/central/descargar/../central.py',403)
            fixture.request('/central/descargar/FronchGuard-Compatibilidad.exe',403)
            fixture.request('/central/descargar/version25')
        elif compat:
            fixture.web=Compat(fixture.web,Path.cwd())
            fixture.request('/central/descargar/'+NAME,403,'POST')
            fixture.request('/central/descargar/../central.py',403)
            fixture.request('/central/descargar/'+NAME,200,'HEAD')
        def app(env,start):
            env['HTTP_HOST']=SITE
            if env.get('HTTP_ORIGIN')==origin:
                env['HTTP_ORIGIN']='https://'+SITE
            require('HTTP_COOKIE' not in env)
            return fixture.web(env,start)
        with make_server('127.0.0.1',0,app) as srv:
            origin='http://127.0.0.1:'+str(srv.server_port)
            threading.Thread(target=srv.serve_forever,daemon=True).start()
            prefs={'browser.download.folderList':2,'browser.download.dir':str(tmp),
                   'browser.helperApps.neverAsk.saveToDisk':'application/octet-stream',
                   'browser.download.useDownloadDir':True}
            options={'args':['-headless'],'prefs':prefs}
            session='/session/'+call('/session',{'capabilities':{'alwaysMatch':{
                'browserName':'firefox','moz:firefoxOptions':options}}})['sessionId']
            try:
                call(session+'/url',{'url':origin+'/central/'})
                click="""const b=document.querySelector('#access a.compat23, #download21');
                    if(!b)return false; b.click(); return true;"""
                poll(lambda:call(session+'/execute/sync',dict(script=click,args=[])))
                file=tmp/(NAME if compat else EXE)
                poll(lambda:file.is_file() and digest(file.read_bytes())==sha)
                with fixture.c.tx() as db:
                    for t in ('session','account','identity','permit'):
                        require(db.execute('SELECT count(*) FROM '+t).fetchone()[0]==0)
                print('D25' if d25 else 'D23' if compat else 'D22' if d22 else 'D21','anonymous download OK',sha)
            finally:
                call(session,method='DELETE')
                srv.shutdown()
    finally:
        fixture.doCleanups()


if __name__=='__main__':
    os.umask(0o077)
    with tempfile.TemporaryDirectory(dir=Path.cwd()) as tmp:
        driver=subprocess.Popen(['geckodriver','--host','127.0.0.1','--port','4477','--profile-root',tmp],
            stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL)
        try:
            time.sleep(2)
            require(driver.poll() is None)
            exercise(Path(tmp))
        finally:
            driver.terminate()
            driver.wait(timeout=10)
