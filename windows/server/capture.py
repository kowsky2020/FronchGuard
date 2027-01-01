"""Collect the dedicated LAN screen window. Never write to HLDS stdin."""
import hashlib
import io
import os
from pathlib import Path
import re
import sqlite3
import stat
import subprocess
import time

import incidents

RUN = Path("/run/fronchguard-d5")
DB = Path("/var/lib/fronchguard-d5/events.sqlite")
GAME = Path("/home/fronchguard-example/account-11/hlds_linux")


def source():
    for sock in Path("/run/screen/S-fronch").glob("*.fg-d3-lab"):
        if not re.fullmatch(r"[0-9]+\.fg-d3-lab", sock.name) or not sock.is_socket():
            continue
        parent = Path("/proc") / sock.name.split(".")[0]
        try:
            if not (parent / "exe").samefile("/usr/bin/screen"):
                continue
            for child in (parent / "task" / parent.name / "children").read_text().split():
                proc = Path("/proc") / child
                if (proc / "exe").samefile(GAME):
                    boot = Path("/proc/sys/kernel/random/boot_id").read_text().strip()
                    birth = (proc / "stat").read_text().rsplit(")", 1)[1].split()[19]
                    token = hashlib.sha256(f"{boot}:{child}:{birth}".encode()).hexdigest()
                    return sock.name, parent, token[:32]
        except (FileNotFoundError, ProcessLookupError):
            continue
    return None


def attached(parent, path):
    for fd in (parent / "fd").iterdir():
        try:
            if fd.samefile(path):
                return True
        except FileNotFoundError:
            continue
    return False


def connect(name, parent, path):
    if attached(parent, path):
        return
    for args in (("logfile", str(path)), ("logfile", "flush", "1"), ("log", "on")):
        subprocess.run(["/usr/bin/screen", "-S", name, "-p", "0", "-X", *args],
                       timeout=4, check=True)
    time.sleep(0.3)
    if not attached(parent, path):
        raise RuntimeError("screen did not open the expected spool")


def initialize(db):
    incidents.initialize(db)
    db.execute("CREATE TABLE IF NOT EXISTS offsets(run TEXT PRIMARY KEY, pos INTEGER, skipping INTEGER)")


def drain(db, path):
    run = path.stem
    if not re.fullmatch("[0-9a-f]{32}", run):
        raise ValueError("invalid spool name")
    row = db.execute("SELECT pos,skipping FROM offsets WHERE run=?", (run,)).fetchone()
    pos, skipping = row or (0, False)
    with os.fdopen(os.open(path, os.O_RDWR | os.O_NOFOLLOW | os.O_NONBLOCK), "r+b") as f:
        info = os.fstat(f.fileno())
        if (not stat.S_ISREG(info.st_mode) or info.st_nlink != 1 or
                info.st_uid != os.getuid() or info.st_mode & 0o077 or info.st_size < pos):
            raise ValueError("unsafe or truncated spool")
        f.seek(pos)
        data = f.read(65536)
        if not data:
            return
        cut = data.rfind(b"\n") + 1
        if not cut and len(data) < 512:
            return
        block = data[:cut]
        if skipping:
            block = block.partition(b"\n")[2]
        rows = list(incidents.records(io.BytesIO(block), run))
        with db:
            if rows:
                db.executemany("""INSERT OR IGNORE INTO events
                    (run,session,seq,decision,runtime,windows,disk,loaded,resources)
                    VALUES(?,?,?,?,?,?,?,?,?)""", rows)
                incidents.trim(db)
            end = pos + (cut or len(data))
            db.execute("INSERT OR REPLACE INTO offsets VALUES(?,?,?)", (run, end, not cut))
        # Discard only committed bytes. The append offset and unread tail stay intact.
        subprocess.run(["/usr/bin/fallocate", "-p", "-o", str(pos), "-l", str(end-pos),
                        f"/proc/self/fd/{f.fileno()}"], pass_fds=(f.fileno(),), check=True, timeout=4)


def main():
    os.umask(0o077)
    db = sqlite3.connect(DB)
    initialize(db)
    previous = None
    deadline = 0
    while True:
        now = time.monotonic()
        if now >= deadline:
            incidents.prune(db)
            deadline = now + 3600
        current = source()
        if current:
            name, parent, run = current
            path = RUN / (run + ".log")
            if not path.exists():
                path.touch(mode=0o600, exist_ok=False)
            connect(name, parent, path)
        if previous != current:
            print("D5 attached" if current else "D5 waiting for HLDS")
            previous = current
        for path in RUN.glob("*.log"):
            drain(db, path)
        time.sleep(1)


if __name__ == "__main__":
    main()
