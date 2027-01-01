"""Read only FG_D3 records from the server console. Never grants or revokes access."""
import argparse
import io
import os
import re
import select
import sqlite3
import sys
import time

RECORD = re.compile(
    rb"FG_D3 session=([1-9][0-9]{0,19}) seq=([1-9][0-9]{0,19}) "
    rb"decision=(Pending|Ready|Windows|Profile|Loaded|Memory|Module|Timeout|Continuity|Invalid) "
    rb"runtime=([0-5]) windows=([0-9]{1,3}) disk=(NOT_BOUND|EXPIRED|NO_REPORT|UNAVAILABLE|OBSERVED|UNAPPROVED|REPORTED_DIFFERENT|REPORTED_INCOMPLETE|REPORTED_MATCH) "
    rb"loaded_ack=([012]) resources_ack=([012])"
)
REVIEWS = ("pending", "technical", "false_positive", "confirmed")
LIMIT = 10000
DAYS = 30

def initialize(db):
    db.execute("""CREATE TABLE IF NOT EXISTS events(
        id INTEGER PRIMARY KEY AUTOINCREMENT, observed TEXT DEFAULT CURRENT_TIMESTAMP,
        run TEXT, session TEXT, seq TEXT, decision TEXT, runtime INTEGER,
        windows INTEGER, disk TEXT, loaded INTEGER, resources INTEGER,
        review TEXT DEFAULT 'pending', UNIQUE(run,session,seq))""")
    db.execute("CREATE INDEX IF NOT EXISTS by_observed ON events(observed)")

def trim(db):
    db.execute("DELETE FROM events WHERE id <= (SELECT id FROM events ORDER BY id DESC LIMIT 1 OFFSET ?)", (LIMIT,))

def prune(db):
    with db:
        db.execute("DELETE FROM events WHERE observed <= datetime('now', ?)",
                   (f"-{DAYS} days",))
        trim(db)

def validate_run(run):
    if not re.fullmatch(r"[a-zA-Z0-9_-]{1,48}", run):
        raise ValueError("invalid run id")

def records(stream, run):
    while line := stream.readline(512):
        if not line.endswith(b"\n"):
            while line and not line.endswith(b"\n"):
                line = stream.readline(512)
            continue
        match = RECORD.fullmatch(line.rstrip(b"\r\n"))
        if not match:
            continue
        fields = [x.decode("ascii") for x in match.groups()]
        if int(fields[4]) > 255 or max(map(int, fields[:2])) >= 2**64:
            continue
        yield [run]+fields

def insert(db, rows):
    if not rows:
        return
    with db:
        db.executemany("""INSERT OR IGNORE INTO events
                       (run,session,seq,decision,runtime,windows,disk,loaded,resources)
                       VALUES(?,?,?,?,?,?,?,?,?)""", rows)
        trim(db)

def ingest(db, stream, run):
    validate_run(run)
    for row in records(stream, run):
        insert(db, [row])

def follow(db, fd, run, interval=3600):
    """Linux pipe from a trusted producer. EOF ends the run, even on a partial line."""
    validate_run(run)
    pending = b""
    discard = False
    deadline = 0
    while True:
        now = time.monotonic()
        if now >= deadline:
            prune(db)
            deadline = now + interval
        if not select.select([fd], [], [], max(0, deadline - time.monotonic()))[0]:
            continue
        block = os.read(fd, 16384)
        if not block:
            return
        if discard:
            _, delim, block = block.partition(b"\n")
            if not delim:
                continue
            discard = False
        complete, delim, pending = (pending + block).rpartition(b"\n")
        if delim:
            insert(db, list(records(io.BytesIO(complete + delim), run)))
        if len(pending) >= 512:
            pending = b""
            discard = True

def review(db, event, state):
    if state not in REVIEWS:
        raise ValueError("invalid review")
    with db:
        if db.execute("UPDATE events SET review=? WHERE id=?", (state,event)).rowcount != 1:
            raise ValueError("unknown event")

def main():
    os.umask(0o077)
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("database")
    sub = parser.add_subparsers(dest="action",required=True)
    sub.add_parser("ingest").add_argument("run")
    sub.add_parser("follow").add_argument("run")
    sub.add_parser("prune")
    sub.add_parser("list")
    update = sub.add_parser("review")
    update.add_argument("id",type=int)
    update.add_argument("state",choices=REVIEWS)
    args = parser.parse_args()
    db = sqlite3.connect(args.database)
    try:
        initialize(db)
        if args.action == "follow":
            follow(db, sys.stdin.fileno(), args.run)
        elif args.action == "prune":
            prune(db)
        elif args.action == "ingest":
            prune(db)
            ingest(db,sys.stdin.buffer,args.run)
        elif args.action == "review":
            review(db,args.id,args.state)
        else:
            for row in db.execute("SELECT id,observed,run,session,seq,decision,runtime,windows,disk,review FROM events ORDER BY id DESC LIMIT 100"):
                print(*row, sep="\t")
    finally:
        db.close()

if __name__ == "__main__":
    main()
