"""Build from pinned public inputs in the lab workspace. No signing key here."""
import sys
from pathlib import Path
import hashlib
import zipfile
sys.path.insert(0,str(Path(__file__).resolve().parent))
from central_verify19 import SERVER,CLIENT,EXE,manifest,verify
from central_server19 import PINS,require

GUIDE="""# FronchGuard para servidores Linux i386 · D19 asistido

Usá el verificador externo de confianza antes de extraer. El dueño debe coordinar con Central la identidad, las direcciones, el supervisor LAB04 y el servicio de admisión local. Estos servicios son requisitos externos. Mantené el acceso de jugadores cerrado hasta completar todas las pruebas.

1. Con HLDS detenido, como usuario de HLDS, desde la carpeta extraída, ejecutá
   python3 -IB install.py verify
2. Requiere Python 3.10+, glibc con renameat2, OpenSSL, HLDS i386 y Metamod ya instalados. Sustituí RUTA por la ruta absoluta de HLDS, IP_LOCAL por la IPv4 de escucha de Auth y IP_ENTREGA por la IPv4 del servicio de confianza acordado.
   python3 -IB install.py install --hlds RUTA --bind IP_LOCAL --delivery IP_ENTREGA
   Se crea cstrike/addons/fronchguard sin sobrescribir instalaciones. No cambia plugins.ini ni inicia el juego.
3. Con el ID asignado por Central, el operador ejecuta una vez
   python3 -IB install.py request --hlds RUTA --id ID_ASIGNADO
   Enviá solo server.csr y confirmá su huella con el administrador por otro canal. Conservá server.key local, modo 0600. No reutilices identidades.
4. El administrador valida propiedad, IP y puertos, registra el servidor y entrega server.crt y accepted.bundle vigentes para pki. Debe validar cadena, IP, correspondencia de clave y revocación. Integrar LAB04 y el agente de admisión en el host con /run/fronchguard-lab04/health.sock y /run/fg-panel/guard.sock. No copies la configuración de otra máquina.
5. Ejecutá python3 -IB install.py check --hlds RUTA. Solo revisa archivos, permisos y sockets. Requiere además validar las respuestas reales de ambos servicios.
6. En mantenimiento y con ingreso externo cerrado, agregá una sola vez a cstrike/addons/metamod/plugins.ini
   linux addons/fronchguard/dlls/fronchguard_mm_i386.so
   Verificá carga, autorización LAB04, entrega TCP 27032, mTLS TCP 27031 y juego UDP 27018. Probá admisión y expulsión de ensayo con Steam y GoldClient antes de habilitar invitados. Sin autorización válida mantené el servidor cerrado.
7. Para retirar, cerrá el acceso, detené HLDS, solicitá revocación, quitá solo esa línea y resguardá la carpeta con permisos privados. Nunca publiques el directorio instalado.
"""
NOTE="""# D19 · Ensayo LAN exclusivo del operador
Verificá la firma con el verificador externo antes de extraer. Ejecutá FronchGuard-D19-Lab.exe solo en la PC habilitada y con los servicios de ensayo activos. Usa el TPM local y HTTPS en 192.0.2.10:27448 con confianza de laboratorio. Conservá el respaldo en tu gestor. Si ya tenés cuenta, no repitas el alta. Esta versión no habilita partidas ni es para invitados.
"""


def inputs():
    lab=Path.home()/'fronchguard-dynamic-lab/cstrike/addons/fronchguard'
    server={'install.py':Path('central_server19.py').read_bytes(),'LEEME.md':GUIDE.encode()}
    for n,h in PINS.items():
        p=Path('public')/Path(n).name if n.startswith('pki/') else lab/n
        value=p.read_bytes()
        require(hashlib.sha256(value).hexdigest()==h,n)
        server['payload/'+n]=value
    exe=Path(EXE).read_bytes()
    require(hashlib.sha256(exe).hexdigest()=='132bd85e4f827217955a7f4a4c4e0bef6bf520750c995f9fa59e8fc9e1f2c25a',EXE)
    return {SERVER:server,CLIENT:{EXE:exe,'LEEME.md':NOTE.encode()}}


def write(name,data):
    with zipfile.ZipFile(name,'x') as z:
        for path,value in sorted(data.items()):
            i=zipfile.ZipInfo(path)
            i.external_attr=0o100644<<16
            z.writestr(i,value,compress_type=zipfile.ZIP_DEFLATED)
    print(hashlib.sha256(Path(name).read_bytes()).hexdigest(),name)


if __name__=='__main__':
    for name,data in inputs().items():
        m=manifest(name,data)
        f=Path(name+'.manifest')
        if sys.argv[1]=='prepare':
            with f.open('xb') as out:
                out.write(m)
            print(hashlib.sha256(m).hexdigest(),f)
        elif sys.argv[1]=='finish':
            require(f.read_bytes()==m,'manifest')
            write(name,dict(data,**{'package.sig':Path(name+'.sig').read_bytes()}))
            verify(Path(name))
        else:
            raise ValueError('prepare o finish')
    if sys.argv[1]=='finish':
        write('delivery19.zip',{n:Path(n).read_bytes() for n in (SERVER,CLIENT)})
