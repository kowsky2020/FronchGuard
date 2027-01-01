"""Linux i386, assisted owner installation. This program never starts HLDS."""
import argparse
import hashlib
import ipaddress
import os
from pathlib import Path
import re
import shutil
import stat
import subprocess
import tempfile

ROOT=Path(__file__).resolve().parent
SO='dlls/fronchguard_mm_i386.so'
RULES='configs/approved-integrity.tsv'
PINS={
 SO:'319589865f000a4134d78df4a8fd0a8f448b8051a96df6a961482c70265996f8',
 RULES:'c86dcb74456d982fc33d0e470ae432cdc17adedc6f9ca0250c94007e875b33b1',
 'pki/updates.pub':'97034a171fa0b79c6bc7a4091cc1e63e0a4cc871e2d2f55c6f446adb39c60aee',
 'pki/transport-ca.crt':'a039b8894a6971a4fdee521013182cb7066aaa91f8f5edcaca2d0c817280804a',
 'pki/client-ca.crt':'703cc29888066b0e7df129fed71e194851bfc60f0d5c8fa1fdeca45a302a0029'}
ENTRY='linux addons/fronchguard/dlls/fronchguard_mm_i386.so'


def require(ok,reason):
    if not ok:
        raise ValueError(reason)


def verify(folder):
    for name,pin in PINS.items():
        f=folder/name
        require(f.resolve()==f and f.is_file() and hashlib.sha256(f.read_bytes()).hexdigest()==pin,name)
    print('Archivos verificados')


def address(value):
    ip=ipaddress.IPv4Address(value)
    require(not (ip.is_multicast or ip.is_loopback or ip.is_link_local or ip.is_reserved or ip.is_unspecified),'IPv4')
    return str(ip)


def stage(base,ip,delivery):
    verify(ROOT/'payload')
    require(base.resolve()==base and base.is_dir() and not base.stat().st_mode&0o022,'directorio de destino inseguro')
    target=base/'fronchguard'
    require(not target.exists() and not target.is_symlink(),'ya existe fronchguard')
    with tempfile.TemporaryDirectory(dir=base) as tmp:
        d=Path(tmp)/'fronchguard'
        for name in PINS:
            (d/name).parent.mkdir(mode=0o700,parents=True,exist_ok=True)
            shutil.copyfile(ROOT/'payload'/name,d/name)
        (d/SO).chmod(0o700)
        (d/'logs').mkdir()
        (d/'configs/fronchguard.cfg').write_text(f'bind={address(ip)}:27031\nenforce=1\n')
        (d/'pki/delivery.addr').write_text(f'{address(delivery)}:27032\n')
        verify(d)
        # renameat2 prevents replacement, including empty concurrent installs.
        import ctypes
        libc=ctypes.CDLL(None,use_errno=True)
        require(libc.renameat2(-100,os.fsencode(d),-100,os.fsencode(target),1)==0,'no se instaló el directorio')
    print('Preparado sin activar',target)


def inspect(hlds):
    require(hlds.resolve()==hlds,'ruta indirecta')
    game=hlds/'cstrike/addons'
    plugins=game/'metamod/plugins.ini'
    require(plugins.is_file() and plugins.resolve()==plugins,'falta Metamod')
    binary=hlds/'hlds_linux'
    require(binary.is_file() and binary.resolve()==binary,'binario indirecto')
    with binary.open('rb') as f:
        header=f.read(20)
        require(header[:6]==b'\x7fELF\x01\x01' and header[18:20]==b'\x03\x00','HLDS no es i386')
    require(not any('fronchguard' in line.lower() and not line.lstrip().startswith((';','#','//'))
                    for line in plugins.read_text(errors='replace').splitlines()),'entrada previa en Metamod')
    require(game.resolve()==game,'enlace de addons')
    return game


def request(folder,name):
    require(re.fullmatch('[a-z0-9][a-z0-9-]{0,47}',name),'ID de servidor')
    verify(folder)
    p=folder/'pki'
    require(not (p/'server.crt').exists(),'identidad existente')
    csr=p/'server.csr'
    require(not csr.exists() and not csr.is_symlink(),'CSR existente')
    key=p/'server.key'
    with key.open('xb') as out:
        subprocess.run(['openssl','genpkey','-algorithm','EC','-pkeyopt','ec_paramgen_curve:P-256'],stdout=out,check=True)
    with csr.open('xb') as out:
        subprocess.run(['openssl','req','-new','-key',key,'-subj','/CN='+name],stdout=out,check=True)
    print('Compartí únicamente',csr)


def check(folder):
    verify(folder)
    for path in ('/run/fronchguard-lab04/health.sock','/run/fg-panel/guard.sock'):
        require(stat.S_ISSOCK(os.lstat(path).st_mode) and os.access(path,os.W_OK),path)
    for item in ('server.key','server.crt','accepted.bundle'):
        f=folder/'pki'/item
        require(f.resolve()==f and f.is_file() and f.stat().st_size>0,item)
    require((folder/'pki/server.key').stat().st_mode&0o077==0,'permisos de clave')
    require((folder/'configs/fronchguard.cfg').read_text().splitlines()[-1]=='enforce=1','enforce')
    print('Requisitos locales presentes. Verificá la concesión de LAB04 y Central antes de abrir el puerto.')


if __name__=='__main__':
    os.umask(0o077)
    p=argparse.ArgumentParser()
    p.add_argument('action',choices=['verify','install','request','check'])
    p.add_argument('--hlds',type=Path)
    p.add_argument('--bind')
    p.add_argument('--delivery')
    p.add_argument('--id')
    a=p.parse_args()
    if a.action=='verify':
        verify(ROOT/'payload')
    else:
        require(os.getuid()!=0 and a.hlds and a.hlds.is_absolute(),'ejecutar como usuario de HLDS con ruta absoluta')
        if a.action=='install':
            stage(inspect(a.hlds),a.bind,a.delivery)
        else:
            folder=a.hlds/'cstrike/addons/fronchguard'
            if a.action=='request':request(folder,a.id)
            else:check(folder)
