"""Build an offline server kit from a verified D19 payload and public anchors only."""
import sys
import zipfile
from pathlib import Path
sys.path.insert(0,str(Path(__file__).resolve().parent))
from central_verify19 import SERVER,verify,FILES
from central_package19 import write
from central_server19 import PINS
from central_trust import pinned
from central_check20 import ARCHIVE,manifest,check

GUIDE="""# FronchGuard Servidor D20 · Laboratorio Linux i386

Verificá el ZIP con central_check20.py y la firma externa desde un canal de confianza. Extraé en una carpeta privada fuera del árbol de HLDS. Requiere Python 3.11+, cryptography 43+, OpenSSL, Linux glibc con renameat2, HLDS i386 y Metamod. Usá la cuenta de HLDS, sin sudo. En este candidato Auth y entrega comparten una IPv4 local fija. No está habilitado para el servicio D15.

1. Detené HLDS y mantené cerrado el acceso externo. Sustituí RUTA, IP y NOMBRE por la ruta absoluta, la dirección asignada al host y el ID de servidor autorizado.
   python3 -IB central_host20.py prepare --hlds RUTA --ip IP --id NOMBRE
   Ejecutá prepare solo una vez. El operador genera una clave local en pki. No compartas server.key ni el directorio instalado. Para probar solo la copia en un árbol descartable usá stage sin --id.
2. En Central, como propietario, registrá el servidor con server.csr, IP, UDP 27018 y TCP 27031. Confirmá la huella por otro canal. El operador debe comprobar propiedad y autorizar el endpoint. El código de vinculación dura 15 minutos y se consume una vez. Nunca lo pongas en la línea de comandos.
3. Cuando el operador habilite el servicio D20 usá el dominio HTTPS acordado, sin ruta.
   python3 -IB central_host20.py link --hlds RUTA --ip IP --central DOMINIO
   Se verifican las dos listas firmadas, la raíz, IP y clave pública del certificado. Si se pierde la respuesta, solicitá un código nuevo. No borres ni reemplaces la clave.
4. Requiere LAB04 registrado para el módulo de este host, admisión local de Central y entrega TCP 27032. Estos servicios se preparan con el operador. Ejecutá
   python3 -IB central_host20.py check --hlds RUTA --ip IP
   Es un control previo a la activación. Confirmá el certificado contra la clave con el servicio Auth. En mantenimiento, después de validar los servicios, agregá una sola línea a cstrike/addons/metamod/plugins.ini
   linux addons/fronchguard/dlls/fronchguard_mm_i386.so
5. Antes de abrir el servidor confirmá la concesión LAB04, mTLS, rechazo sin autorización, revocación, visibilidad y partidas Steam y GoldClient. Para retirar, cerrá el acceso, detené HLDS, pedí revocación, quitá solo esa línea y protegé la carpeta instalada.
"""

if __name__=='__main__':
    archive=Path(ARCHIVE)
    if sys.argv[1:]==['build']:
        src=Path(SERVER)
        verify(src)
        with zipfile.ZipFile(src) as z:
            data={'payload/'+n:z.read('payload/'+n) for n in PINS}
        for n in ('central_server19.py','central_host20.py','central_trust.py','d9.py'):
            data[n]=Path(n).read_bytes()
        if data['central_server19.py']!=zipfile.ZipFile(src).read('install.py'):
            raise ValueError('installer mismatch')
        data['server-ca.crt']=pinned(Path('public'),'server-ca.crt')
        data['LEEME.md']=GUIDE.encode()
        write(ARCHIVE,data)
        with Path(ARCHIVE+'.manifest').open('xb') as f:
            f.write(manifest(archive))
    elif sys.argv[1:]==['verify']:
        check(archive)
    else:
        raise SystemExit('build | verify')
