import io
import sqlite3
import unittest
from unittest.mock import patch
import incidents as events

LINE=b"FG_D3 session=1 seq=3 decision=Memory runtime=2 windows=255 disk=REPORTED_MATCH loaded_ack=0 resources_ack=0\n"
class Audit(unittest.TestCase):
    def setUp(self):
        self.db=sqlite3.connect(":memory:")
        events.initialize(self.db)
        self.addCleanup(self.db.close)
    def count(self):
        return self.db.execute("SELECT count(*) FROM events").fetchone()[0]
    def test_isolation(self):
        events.ingest(self.db,io.BytesIO(LINE*2),"A")
        events.ingest(self.db,io.BytesIO(LINE),"B")
        self.assertEqual(self.count(),2)
        events.review(self.db,1,"false_positive")
        self.assertEqual(self.db.execute("SELECT review,decision FROM events WHERE id=1").fetchone(),("false_positive","Memory"))
        with self.assertRaises(ValueError):events.review(self.db,1,"ban")
    def test_private_and_malformed(self):
        for line in (b"private\n",b"x"*512+LINE,LINE[:-1],LINE.replace(b"255",b"999"),LINE.replace(b"Memory",b"unknown")):
            events.ingest(self.db,io.BytesIO(line),"A")
        self.assertEqual(self.count(),0)
    def test_retention(self):
        old=events.LIMIT
        try:
            events.LIMIT=2
            for run in ["A","B","C"]:events.ingest(self.db,io.BytesIO(LINE),run)
            self.assertEqual(self.count(),2)
        finally:events.LIMIT=old
    def test_expiry(self):
        for run in ("old", "recent"):
            events.ingest(self.db,io.BytesIO(LINE),run)
        self.db.execute("UPDATE events SET observed=datetime('now','-30 days') WHERE run='old'")
        events.prune(self.db)
        self.assertEqual(self.db.execute("SELECT run FROM events").fetchall(),[("recent",)])
    def test_stream(self):
        chunks=[b"x"*900, LINE, LINE[:10], LINE[10:]+LINE+b"private\n"+LINE[:-1], b""]
        with patch.object(events.select,'select',return_value=([1],[],[])), \
             patch.object(events.os,'read',side_effect=chunks):
            events.follow(self.db,1,"lab")
        self.assertEqual(self.count(),1)
    def test_follow_idle(self):
        with patch.object(events.select,'select',side_effect=[([],[],[]),([1],[],[])]), \
             patch.object(events.os,'read',return_value=b''), \
             patch.object(events.time,'monotonic',side_effect=[1,1,3602,3602]), \
             patch.object(events,'prune') as clean:
            events.follow(self.db,1,"lab")
            self.assertEqual(clean.call_count,2)
    def test_run_name(self):
        with self.assertRaises(ValueError):
            events.follow(self.db,1,"lab\n")
    def test_follow_limit_across_partial_blocks(self):
        payload=b"".join(LINE.replace(b"seq=3",f"seq={i}".encode()) for i in range(1,10026))
        stream=io.BytesIO(payload)
        with patch.object(events.select,'select',return_value=([1],[],[])), \
             patch.object(events.os,'read',side_effect=lambda fd,n: stream.read(n)):
            events.follow(self.db,1,"lab")
        self.assertEqual(self.db.execute(
            "SELECT count(*),min(cast(seq AS INTEGER)),max(cast(seq AS INTEGER)) FROM events"
        ).fetchone(),(10000,26,10025))
