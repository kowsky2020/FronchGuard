#!/usr/bin/env python3
"""Local Central operator only; no HTTP exposure. Run with Central DB owner."""
import argparse
from pathlib import Path
import re
import sqlite3
import time
import sys
sys.path.insert(0,str(Path(__file__).resolve().parent))
from central_remember_h7 import SCHEMA

AUDIT = """CREATE TABLE IF NOT EXISTS h7_operator_audit(
 gid TEXT NOT NULL, at INTEGER NOT NULL, grants INTEGER NOT NULL, fresh INTEGER NOT NULL);"""
def main():
    p=argparse.ArgumentParser()
    p.add_argument('--db',required=True,type=Path)
    p.add_argument('operation',choices=['migrate','status','revoke'])
    p.add_argument('--gid')
    p.add_argument('--confirm')
    a=p.parse_args()
    if not a.db.is_absolute() or a.db.resolve()!=a.db or not a.db.is_file():
        p.error('Usar ruta absoluta de una base existente, sin enlace')
    if a.operation=='migrate' and a.confirm!='D413-H7':
        p.error('Para migrar una copia confirmada: --confirm D413-H7')
    if a.operation=='revoke' and (not a.gid or not re.fullmatch(r'FG-[a-f0-9]{32}',a.gid) or a.confirm!=a.gid):
        p.error('Indicar --gid FG-... --confirm FG-...')
    with sqlite3.connect(a.db.as_uri()+'?mode=rw',uri=True,timeout=10) as db:
        db.execute('PRAGMA foreign_keys=ON')
        db.execute('PRAGMA trusted_schema=OFF')
        if a.operation=='migrate':
            db.executescript('BEGIN IMMEDIATE;\n'+SCHEMA+AUDIT+'\nCOMMIT;')
            print('D413-H7 SCHEMA OK')
            return
        db.execute('BEGIN IMMEDIATE')
        if a.operation=='status':
            now=int(time.time())
            print('Sesiones persistentes vigentes:',db.execute(
                'SELECT count(*) FROM h7_remember WHERE idle_until>? AND absolute_until>?',(now,now)).fetchone()[0])
            for gid,created,idle,absolute in db.execute('SELECT gid,created,idle_until,absolute_until FROM h7_remember ORDER BY created'):
                print(gid,'creada',created,'vence por inactividad',idle,'vence definitivamente',absolute)
            return
        row=db.execute('SELECT login FROM fg_player WHERE gid=?',(a.gid,)).fetchone()
        if not row:
            p.error('GID desconocido')
        login=row[0]
        fresh=db.execute('SELECT count(*) FROM h7_fresh WHERE login=?',(login,)).fetchone()[0]
        db.execute('DELETE FROM session WHERE token IN (SELECT access_hash FROM h7_fresh WHERE login=?)',(login,))
        db.execute('DELETE FROM h7_fresh WHERE login=?',(login,))
        removed=db.execute('DELETE FROM h7_remember WHERE login=?',(login,)).rowcount
        db.execute('INSERT INTO h7_operator_audit VALUES(?,?,?,?)',(a.gid,int(time.time()),removed,fresh))
        print('D413-H7 REVOKED',a.gid,'grants',removed,'pending',fresh)
if __name__=='__main__':
    main()
