"""Single, reviewed D404 promotion. No signing or DB access here."""
from pathlib import Path
import hashlib, os, socket, subprocess, tempfile, time, urllib.request, sys

APP=Path('/usr/local/lib/fg-central/app403')
HOST='fg-beta.example.invalid:8443'
OLD='17d3b8073fe3c63e4c4994a5d0767ded40c8184044775a4a483186e4f9d940c9'
NEW='1cc75d52ea6e0a5b52f1e85b59ce8f9f0ab0a7a8803417db8206e0cf84a1ef7a'
FILES={'FronchGuard.exe':NEW,'release21.txt':'c0d7c9c09305a387766d50963a52754a967ec58c570eb1278ba562a6cb5b9a76',
       'release21.sig':'b0f1a6135d97d0cf0c9719c33dbf299578144057fb8970e2aad2aeab7153f39d'}
SOURCES={'download403candidate.py':'9b041a9ebf5c1f64c497a2330bc8c061bcf90d038703985a4a4ca1b20d60959f',
         'native403.py':'eee331cdb17f8cd7a9780fe61cbb0eafae87e8603e6f227e8c4e58cd83fc1c9e'}
def check(ok,reason):
    if not ok: raise ValueError(reason)
def sha(data):
    return hashlib.sha256(data).hexdigest()
def replace(text,old,new):
    check(text.count(old)==1,old[:25])
    return text.replace(old,new)
def update(name,raw):
    text=raw.decode()
    if name=='download403candidate.py':
        for a,b in [(OLD,NEW),('31304704','22900224'),('1798503055','1798545384'),
                    ('Elegí «Instalar y comprobar Windows».','Ingresá con tu cuenta de jugador y confirmá el código del correo.'),
                    ('instalador · RC6','instalador · D40.4')]:
            text=replace(text,a,b)
    else:
        text=replace(text,'En el instalador iniciá sesión con tu correo y verificá el equipo. Elegí Steam o GoldClient y copiá el comando del Launcher a la consola del juego.',
                     'Elegí Steam o GoldClient. Una vez en el juego, entrá al servidor adherido que prefieras.')
        text=replace(text,'    outer=players.Players(package,c)',"""    outer=players.Players(package,c)
    outer.form=outer.form.replace('La descarga disponible comprueba Windows. El acceso al juego por Internet sigue en preparación.'.encode(),
        'Abrí FronchGuard e ingresá con tu usuario o correo de jugador.'.encode())""")
    compile(text,name,'exec')
    return text.encode()
def empty():
    with socket.socket(socket.AF_INET,socket.SOCK_DGRAM) as s:
        s.settimeout(3)
        s.connect(('192.0.2.10',27018))
        q=b'\xff'*4+b'TSource Engine Query\0'
        s.send(q)
        r=s.recv(2048)
        if r[:5]==b'\xff'*4+b'A' and len(r)==9:
            s.send(q+r[5:])
            r=s.recv(2048)
        check(r[:5]==b'\xff'*4+b'I','A2S')
        data=r[6:].split(b'\0',4)[4]
        check(len(data)>=7 and data[2]==0 and data[3]>0,'players or invalid reply')
        print('HLDS EMPTY',flush=True)
def health(want):
    get=urllib.request.build_opener(urllib.request.ProxyHandler({})).open
    def fetch(path):
        req=urllib.request.Request('http://127.0.0.1:27445/central/'+path,headers={'Host':HOST})
        with get(req,timeout=5) as f: return f.read(32000000)
    for i in range(25):
        try:
            page=fetch('').decode()
            break
        except OSError:
            if i==24: raise
            time.sleep(.5)
    check(want in page,'page hash')
    if want==NEW:
        for t in ('copiá el comando','Instalar y comprobar Windows','sigue en preparación'):
            check(t not in page,t)
        for name,h in FILES.items():
            check(sha(fetch('descargar/'+name))==h,name)
def put(path,data):
    with tempfile.NamedTemporaryFile(dir=path.parent,delete=False) as f:
        f.write(data)
        f.flush()
        os.fsync(f.fileno())
        os.fchmod(f.fileno(),0o644)
    os.replace(f.name,path)
def publish():
    check(os.geteuid()==0,'root')
    old={}
    new={}
    for name,h in SOURCES.items():
        p=APP/name
        old[p]=p.read_bytes()
        check(sha(old[p])==h,name)
        new[p]=update(name,old[p])
    for name,h in FILES.items():
        p=APP/'beta'/name
        old[p]=p.read_bytes()
        new[p]=(Path(__file__).parent/name).read_bytes()
        check(sha(new[p])==h,name)
    check(sha(old[APP/'beta'/'FronchGuard.exe'])==OLD,'prior version')
    backup=Path(tempfile.mkdtemp(prefix='fg404-',dir='/var/backups'))
    for p,data in old.items(): (backup/p.name).write_bytes(data)
    print('Backup',backup,flush=True)
    def restart():
        subprocess.run(['systemctl','restart','fg-public.service'],check=True,timeout=45)
    try:
        for p,data in new.items(): put(p,data)
        subprocess.run(['runuser','-u','fgcentral','--','python3','-IB',str(APP/'native403.py'),'test'],check=True,timeout=30)
        restart()
        health(NEW)
    except BaseException:
        for p,data in old.items(): put(p,data)
        restart()
        health(OLD)
        print('D404 ROLLBACK OK')
        raise
    print('D404 SITE OK',flush=True)
if __name__=='__main__':
    if sys.argv[1:]==['empty']: empty()
    elif sys.argv[1:]==['publish']: publish()
    else: raise SystemExit(2)
