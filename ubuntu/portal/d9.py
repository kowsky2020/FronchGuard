"""FronchGuard beta enrollment. Local backend for Tailscale Serve only."""
import argparse
import hashlib
import os
from pathlib import Path
import re
import secrets
import sqlite3
from contextlib import closing
import time
from http.server import BaseHTTPRequestHandler, HTTPServer

from cryptography import x509
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import NameOID, SignatureAlgorithmOID

DB = Path('/var/lib/fg-d9/queue.db')
ID = r'client-[a-f0-9]{32}'
LOGIN = r'[a-z0-9_.+-]+@[a-z0-9.-]+'
HOST = r'[a-z0-9-]+\.[a-z0-9-]+\.ts\.net'
CA_HASH = '703cc29888066b0e7df129fed71e194851bfc60f0d5c8fa1fdeca45a302a0029'


def digest(data):
    return hashlib.sha256(data).hexdigest()


def require(ok):
    if not ok:
        raise ValueError('invalid request or state')


def init():
    with closing(sqlite3.connect(DB)) as db, db:
        db.execute('''CREATE TABLE IF NOT EXISTS invites(
            token TEXT PRIMARY KEY, login TEXT NOT NULL, expires INTEGER NOT NULL,
            previous TEXT, id TEXT UNIQUE, csr BLOB, proof TEXT UNIQUE, cert BLOB,
            cancelled INTEGER NOT NULL DEFAULT 0)''')


def invite(login, previous=None):
    require(re.fullmatch(LOGIN, login) and (previous is None or re.fullmatch(ID, previous)))
    token = secrets.token_hex(32)
    with closing(sqlite3.connect(DB)) as db, db:
        db.execute('BEGIN IMMEDIATE')
        last = db.execute('SELECT id FROM invites WHERE login=? AND cert IS NOT NULL ORDER BY rowid DESC LIMIT 1', (login,)).fetchone()
        require((last[0] if last else None) == previous)
        require(not db.execute('SELECT 1 FROM invites WHERE login=? AND cancelled=0 AND cert IS NULL AND expires>?', (login, time.time())).fetchone())
        db.execute('INSERT INTO invites(token,login,expires,previous) VALUES(?,?,?,?)',
                   (digest(token.encode()), login, int(time.time()) + 86400, previous))
    return token


def parse(data):
    require(len(data) <= 4096 and re.fullmatch(rb'-----BEGIN CERTIFICATE REQUEST-----\r?\n[A-Za-z0-9+/=\r\n]+-----END CERTIFICATE REQUEST-----\s*', data))
    req = x509.load_pem_x509_csr(data)
    names = req.subject.get_attributes_for_oid(NameOID.COMMON_NAME)
    key = req.public_key()
    require(len(names) == len(req.subject) == 1 and re.fullmatch(ID, names[0].value)
            and not req.attributes and not req.extensions
            and isinstance(key, ec.EllipticCurvePublicKey) and isinstance(key.curve, ec.SECP256R1)
            and req.signature_algorithm_oid == SignatureAlgorithmOID.ECDSA_WITH_SHA256 and req.is_signature_valid)
    name = names[0].value
    ch = digest(req.public_bytes(serialization.Encoding.DER))
    kh = digest(key.public_bytes(serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo))
    return name, digest(f'FG-CLIENT-LAB-v1\n{name}\n{ch}\n{kh}\n'.encode())


def submit(login, token, data):
    require(re.fullmatch(r'[0-9a-f]{64}', token) and re.fullmatch(LOGIN, login))
    tag = digest(token.encode())
    with closing(sqlite3.connect(DB)) as db, db:
        db.execute('BEGIN IMMEDIATE')
        row = db.execute('SELECT csr,cert FROM invites WHERE token=? AND login=? AND cancelled=0 AND expires>?',
                         (tag, login, time.time())).fetchone()
        require(row)
        if row[0] is not None:
            require(row[0] == data)
            return row[1]
        name, proof = parse(data)
        db.execute('UPDATE invites SET id=?,csr=?,proof=?,expires=? WHERE token=?',
                   (name, data, proof, int(time.time()) + 3*86400, tag))
    return None


def publish(name, data, ca_bytes):
    require(digest(ca_bytes) == CA_HASH)
    issuer = x509.load_pem_x509_certificate(ca_bytes)
    cert = x509.load_pem_x509_certificate(data)
    cert.verify_directly_issued_by(issuer)
    require(cert.subject.rfc4514_string() == 'CN=' + name)
    require(cert.not_valid_before_utc.timestamp() <= time.time() < cert.not_valid_after_utc.timestamp())
    with closing(sqlite3.connect(DB)) as db, db:
        db.execute('BEGIN IMMEDIATE')
        row = db.execute('SELECT csr FROM invites WHERE id=? AND cert IS NULL AND cancelled=0 AND expires>?', (name, time.time())).fetchone()
        require(row and x509.load_pem_x509_csr(row[0]).public_key() == cert.public_key())
        db.execute('UPDATE invites SET cert=? WHERE id=?', (cert.public_bytes(serialization.Encoding.PEM), name))


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def do_POST(self):
        self.connection.settimeout(5)
        try:
            def header(k):
                values = self.headers.get_all(k)
                require(values and len(values) == 1)
                return values[0]
            require(self.path == '/v1/enroll' and not self.headers.get('Transfer-Encoding'))
            length = int(header('Content-Length'))
            require(0 < length <= 4096)
            body = self.rfile.read(length)
            require(len(body) == length)
            cert = submit(header('Tailscale-User-Login').lower(), header('X-FG-Invite'), body)
            content, status = (cert, 200) if cert else (b'pending', 202)
        except Exception:
            content, status = b'denied', 403
        self.send_response(status)
        self.send_header('Content-Type', 'application/octet-stream')
        self.send_header('Cache-Control', 'no-store')
        self.send_header('Content-Length', str(len(content)))
        self.end_headers()
        self.wfile.write(content)


class Server(HTTPServer):
    def get_request(self):
        sock, addr = super().get_request()
        sock.settimeout(5)
        return sock, addr


def main():
    os.umask(0o077)
    parser = argparse.ArgumentParser()
    parser.add_argument('action', choices=['serve','invite','pending','export','publish','cancel'])
    parser.add_argument('args', nargs='*')
    a = parser.parse_args()
    init()
    if a.action == 'serve':
        Server(('127.0.0.1', 27443), Handler).serve_forever()
    elif a.action == 'invite':
        host, login, *old = a.args
        require(re.fullmatch(HOST, host) and len(old) <= 1)
        print(host + ':' + invite(login, *old))
    elif a.action == 'publish':
        name, crt, ca = a.args
        require(crt.endswith('.crt') and ca.endswith('.crt'))
        publish(name, Path(crt).read_bytes(), Path(ca).read_bytes())
    else:
        with closing(sqlite3.connect(DB)) as db, db:
            if a.action == 'pending':
                for row in db.execute('SELECT login,id,proof,previous FROM invites WHERE cert IS NULL AND cancelled=0 AND expires>?', (time.time(),)):
                    print(*row)
            elif a.action == 'export':
                name, = a.args
                row = db.execute('SELECT csr FROM invites WHERE id=? AND cancelled=0 AND expires>? AND cert IS NULL', (name,time.time())).fetchone()
                require(row)
                import sys
                sys.stdout.buffer.write(row[0])
            else:
                login, = a.args
                db.execute('UPDATE invites SET cancelled=1 WHERE login=? AND cert IS NULL', (login,))


if __name__ == '__main__':
    main()
