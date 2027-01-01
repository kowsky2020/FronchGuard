#!/usr/bin/env python3
"""LAB04: local, root-managed firewall lease for UDP 49946 only."""
import hashlib
import json
import os
import pwd
import re
import socket
import stat
import struct
import subprocess
import time
from pathlib import Path

TABLE = 'fg_lab04'
SOCKET_PATH = Path('/run/fronchguard-lab04/health.sock')
CONFIG = Path('/etc/fronchguard-lab04/config.json')
RULES = Path(__file__).with_name('guard.nft')
LEASE = 'flush set inet fg_lab04 open_udp\nadd element inet fg_lab04 open_udp { 49946 timeout 8s }\n'
CLOSE = 'flush set inet fg_lab04 open_udp\n'


def nft(*args, script=None):
    return subprocess.run(['/usr/sbin/nft', *args], input=script, text=True,
                          capture_output=True, check=True, timeout=3).stdout


def init_guard():
    # Replace only our dedicated table, as one transaction. No global flush.
    tables = nft('list', 'tables').splitlines()
    prefix = 'delete table inet fg_lab04\n' if 'table inet fg_lab04' in tables else ''
    nft('-f', '-', script=prefix + RULES.read_text())


def parse_pulse(data, now):
    m = re.fullmatch(rb'FG04 ([0-9]{1,10})\n', data)
    if not m:
        return None
    n = int(m[1])
    return n if 0 < n <= 0xffffffff and 0 <= now - n < 3 else None


def identity(st):
    return st.st_dev, st.st_ino


def stamp(st):
    return st.st_dev, st.st_ino, st.st_size, st.st_mtime_ns, st.st_ctime_ns


def mapped_module(maps, expected):
    major, minor, inode = os.major(expected[0]), os.minor(expected[0]), expected[1]
    for line in maps.splitlines():
        fields = line.split(None, 5)
        if len(fields) < 5 or 'x' not in fields[1]:
            continue
        try:
            a, b = (int(part, 16) for part in fields[3].split(':'))
            if (a, b, int(fields[4])) == (major, minor, inode):
                return True
        except ValueError:
            continue
    return False


class ApprovedProcess:
    def __init__(self):
        cfg = json.loads(CONFIG.read_text())
        self.uid = pwd.getpwnam('fronch').pw_uid
        self.exe = Path('/home/fronchguard-example/account-11/hlds_linux')
        self.module = Path('/home/fronchguard-example/account-11/cstrike/addons/fronchguard/dlls/fronchguard_mm_i386.so')
        self.exe_stamp = stamp(self.exe.stat())
        before = self.module.stat()
        if not stat.S_ISREG(before.st_mode):
            raise RuntimeError('module not regular')
        with self.module.open('rb') as f:
            digest = hashlib.file_digest(f, 'sha256').hexdigest()
        self.module_stamp = stamp(self.module.stat())
        if stamp(before) != self.module_stamp or digest != cfg['module_sha256']:
            raise RuntimeError('module digest mismatch')

    def check(self, pid, uid):
        if pid <= 0 or uid != self.uid:
            return False
        try:
            if stamp(self.exe.stat()) != self.exe_stamp or stamp(self.module.stat()) != self.module_stamp:
                return False
            proc = Path('/proc') / str(pid)
            if identity((proc / 'exe').stat()) != self.exe_stamp[:2]:
                return False
            with (proc / 'maps').open() as f:
                maps = f.read(2 * 1024 * 1024 + 1)
            return len(maps) <= 2 * 1024 * 1024 and mapped_module(maps, self.module_stamp[:2])
        except (OSError, ValueError):
            return False


def credentials(ancillary):
    for level, kind, data in ancillary:
        if level == socket.SOL_SOCKET and kind == socket.SCM_CREDENTIALS and len(data) == struct.calcsize('3i'):
            return struct.unpack('3i', data)
    return None


def run():
    init_guard()  # closed even if config/socket setup subsequently fails
    approved = ApprovedProcess()
    if SOCKET_PATH.exists():
        if not stat.S_ISSOCK(SOCKET_PATH.lstat().st_mode):
            raise RuntimeError('unexpected socket path')
        SOCKET_PATH.unlink()
    with socket.socket(socket.AF_UNIX, socket.SOCK_DGRAM) as s:
        s.setsockopt(socket.SOL_SOCKET, socket.SO_PASSCRED, 1)
        s.bind(str(SOCKET_PATH))
        os.chmod(SOCKET_PATH, 0o660)
        print('LAB04 READY; UDP 49946 closed until verified pulse', flush=True)
        last = 0
        while True:
            data, ancillary, flags, _ = s.recvmsg(64, socket.CMSG_SPACE(struct.calcsize('3i')))
            if flags & (socket.MSG_TRUNC | socket.MSG_CTRUNC):
                continue
            n = parse_pulse(data, time.monotonic())
            cred = credentials(ancillary)
            if n is None or n <= last or cred is None:
                continue
            pid, uid, _ = cred
            if not approved.check(pid, uid):
                continue
            if parse_pulse(data, time.monotonic()) is None:
                continue
            # Atomic replacement refreshes only the one port lease. If this
            # process dies, the kernel drops packets after its timeout.
            nft('-f', '-', script=LEASE)
            if last == 0 or n-last > 8:
                print(f'LAB04 LEASE GRANTED pid={pid}', flush=True)
            last = n


if __name__ == '__main__':
    if os.geteuid() != 0:
        raise SystemExit('root-managed systemd service only')
    try:
        run()
    finally:
        # SIGKILL, power loss and nft failures are not covered by finally;
        # the kernel timeout is the independent fallback while kernel runs.
        try:
            nft('-f', '-', script=CLOSE)
        except Exception:
            pass
