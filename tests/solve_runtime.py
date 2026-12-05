"""Independent fixed Runtime and its original solve/fee ledger for X16."""
import asyncio
from concurrent.futures import ThreadPoolExecutor
from contextlib import closing
import faulthandler
import hashlib
import json
import os
from pathlib import Path
import sqlite3
import sys

sys.path.insert(0, str(Path(os.environ["RISK_S1_FIXTURE"]).parent))
from risk_fixture import candidate, encode, pipe_loop


def solve(database, request):
    with closing(sqlite3.connect(database)) as db:
        db.execute("PRAGMA synchronous=FULL")
        db.execute("CREATE TABLE IF NOT EXISTS solves(dispatch TEXT PRIMARY KEY, input_digest TEXT, report TEXT, fee INTEGER)")
        digest = hashlib.sha256(encode(request["fact"]).encode()).hexdigest()
        with db:
            db.execute("BEGIN IMMEDIATE")
            original = db.execute("SELECT input_digest,report FROM solves WHERE dispatch=?", (request["dispatch"],)).fetchone()
            if original:
                if original[0] != digest:
                    raise ValueError("Original solve input changed")
                return json.loads(original[1])
            with ThreadPoolExecutor(max_workers=1) as worker:
                result = worker.submit(lambda: asyncio.run(candidate(request["fact"]), loop_factory=pipe_loop)).result()
            db.execute("INSERT INTO solves VALUES(?,?,?,2)", (request["dispatch"],digest,encode(result)))
            return result


def read_original(database, request):
    with closing(sqlite3.connect(database.resolve().as_uri()+"?mode=ro",uri=True)) as db:
        report, fee = db.execute("SELECT report,fee FROM solves WHERE dispatch=?", (request["dispatch"],)).fetchone()
        count, = db.execute("SELECT count(*) FROM solves").fetchone()
        return {"dispatch":request["dispatch"],"report":json.loads(report),"reportDigest":hashlib.sha256(report.encode()).hexdigest(),
                "fee":str(fee),"solves":count}


if __name__ == "__main__":
    def reject_network(event, _):
        if event in ("socket.connect", "socket.bind", "socket.getaddrinfo"):
            raise PermissionError("X16 Runtime fixture has no network access")
    sys.addaudithook(reject_network)
    faulthandler.dump_traceback_later(120, exit=True)
    action, location = sys.argv[1:]
    handler = {"solve":solve,"read-original":read_original}[action]
    print(encode(handler(Path(location), json.load(sys.stdin))))
