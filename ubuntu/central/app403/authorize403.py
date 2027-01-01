"""D403 read-only Central authorization validator."""

import sys
import sqlite3
import json
from pathlib import Path
from contextlib import closing

sys.path.insert(0, str(Path(__file__).resolve().parent))
from native403 import Accounts, route, require

BASE = Path('/usr/local/lib/fg-central')
DB = Path('/var/lib/fg-central/central.db')


def authorize(job):
    require(isinstance(job, dict))
    require(job.get('role') == 'client')
    require(job.get('address') is None)

    route()

    # Avoid constructors that initialize or modify SQLite.
    account = Accounts.__new__(Accounts)
    account.public = BASE / 'public'
    account.state = DB.parent
    account.file = DB

    with closing(sqlite3.connect(
        DB.as_uri() + '?mode=ro',
        uri=True,
        timeout=5
    )) as db:
        db.row_factory = sqlite3.Row
        db.execute('PRAGMA query_only=ON')
        db.execute('PRAGMA foreign_keys=ON')
        db.execute('BEGIN')

        account.vetted(db, job)

        db.rollback()

    return True


def main():
    raw = sys.stdin.buffer.read(12289)

    try:
        require(0 < len(raw) <= 12288)
        job = json.loads(raw)
        require(authorize(job))
    except Exception:
        print('D403 DENIED', flush=True)
        return 1

    print('D403 AUTHORIZED', flush=True)
    return 0


if __name__ == '__main__':
    sys.exit(main())
