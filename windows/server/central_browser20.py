"""Disposable browser and authenticated fixture, no live cookies or user profile."""
from pathlib import Path
import os
import subprocess
import threading
import tempfile
import time
from wsgiref.simple_server import make_server
from central_browser import call,poll
from central_external_tests import External,PLAYER,web
from d9 import require,digest


def exercise(tmp):
    fixture=External()
    fixture.setUp()
    try:
        fixture.setup_player()
        def app(env,start):
            env['HTTP_HOST']=web.SITE
            if env.get('HTTP_ORIGIN')==origin:
                env['HTTP_ORIGIN']=web.ORIGIN
            env['HTTP_COOKIE']=fixture.panel.sessions[PLAYER]
            if env['PATH_INFO']=='/central/panel.js':
                data=Path('/usr/local/lib/fg-central/web14/central.js').read_bytes()
                require(digest(data)=='978d29ef125f309d307dcf183e5829eb4c356f1be44e67aea6cfca690e69182c')
                start('200 OK',[('Content-Type','text/javascript; charset=utf-8')])
                return [data]
            return fixture.app(env,start)
        with make_server('127.0.0.1',0,app) as srv:
            origin='http://127.0.0.1:'+str(srv.server_port)
            threading.Thread(target=srv.serve_forever,daemon=True).start()
            prefs={'browser.download.folderList':2,'browser.download.dir':str(tmp),
                   'browser.helperApps.neverAsk.saveToDisk':'application/zip',
                   'browser.download.useDownloadDir':True}
            options={'args':['-headless'],'prefs':prefs}
            session='/session/'+call('/session',{'capabilities':{'alwaysMatch':{
                'browserName':'firefox','moz:firefoxOptions':options}}})['sessionId']
            try:
                call(session+'/url',{'url':origin+'/central/'})
                click="""const b=Array.from(document.querySelectorAll('#view button'))
                    .find(el=>el.textContent==='Descargar FronchGuard');
                    if(!b)return false; b.click(); return true;"""
                poll(lambda:call(session+'/execute/sync',dict(script=click,args=[])))
                file=tmp/web.external.ZIP
                poll(lambda:file.is_file() and digest(file.read_bytes())==web.external.SHA)
                print('D20 Firefox verified authorized D15 download')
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
