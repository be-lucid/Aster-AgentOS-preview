"""Durable original-packet replay for the V40-2 stop reconciliation probe."""

from contextlib import closing
import json
import sqlite3
import threading
import time


class StopRejected(RuntimeError):
    def __init__(self, reason):
        super().__init__("Stop reconciliation: " + reason)
        self.reason = reason


class StopJournal:
    def __init__(self, path, encode=None):
        self.path = path
        self.encode = encode or (lambda value: json.dumps(value, sort_keys=True).encode("utf-8"))
        self.lock = threading.RLock()
        with closing(self.connect()) as db, db:
            db.execute("""CREATE TABLE IF NOT EXISTS packets (
                dispatch TEXT NOT NULL, request TEXT NOT NULL,
                packet BLOB NOT NULL, receipt BLOB, PRIMARY KEY(dispatch,request))""")
            db.execute("""CREATE TABLE IF NOT EXISTS recovery (
                dispatch TEXT NOT NULL, request TEXT NOT NULL, state TEXT NOT NULL,
                reason TEXT NOT NULL, attempted_at INTEGER NOT NULL, PRIMARY KEY(dispatch,request))""")

    def connect(self):
        db = sqlite3.connect(self.path)
        db.execute("PRAGMA synchronous=FULL")
        return db

    def stage(self, dispatch, role, command, witnesses):
        request = command["requestId"]
        packet = self.encode({"role": role, "command": command, "witnesses": witnesses})
        with closing(self.connect()) as db, db:
            db.execute("INSERT OR IGNORE INTO packets VALUES(?,?,?,NULL)", (dispatch, request, packet))
            stored, = db.execute("SELECT packet FROM packets WHERE dispatch=? AND request=?",
                                 (dispatch, request)).fetchone()
            if stored != packet:
                raise ValueError("Original stop packet changed")

    def acknowledge(self, dispatch, request, receipt):
        if receipt["status"] == "REJECTED":
            reason = receipt.get("error", {}).get("code", "REJECTED")
            self.record_failure(dispatch, request, "BLOCKED", reason)
            raise StopRejected(reason)
        if receipt["status"] != "COMMITTED":
            raise RuntimeError("Stop reconciliation: " + receipt["status"])
        body = self.encode(receipt)
        with closing(self.connect()) as db, db:
            db.execute("UPDATE packets SET receipt=? WHERE dispatch=? AND request=? AND receipt IS NULL",
                       (body, dispatch, request))
            stored = db.execute("SELECT receipt FROM packets WHERE dispatch=? AND request=?",
                                (dispatch, request)).fetchone()
            if stored != (body,):
                raise ValueError("Original stop receipt changed or packet is missing")
            db.execute("DELETE FROM recovery WHERE dispatch=? AND request=?", (dispatch, request))

    def receipt(self, dispatch, request):
        with closing(self.connect()) as db:
            row = db.execute("SELECT receipt FROM packets WHERE dispatch=? AND request=?",
                             (dispatch, request)).fetchone()
        return json.loads(row[0]) if row and row[0] is not None else None

    def record_failure(self, dispatch, request, state, reason):
        with closing(self.connect()) as db, db:
            db.execute(
                "INSERT INTO recovery SELECT dispatch,request,?,?,? FROM packets "
                "WHERE dispatch=? AND request=? AND receipt IS NULL "
                "ON CONFLICT(dispatch,request) DO UPDATE SET state=excluded.state, "
                "reason=excluded.reason,attempted_at=excluded.attempted_at "
                "WHERE recovery.state<>'BLOCKED'",
                (state, reason, time.time_ns(), dispatch, request),
            )

    def _heads(self):
        with closing(self.connect()) as db:
            return db.execute(
                "SELECT p.dispatch,p.request,p.packet,COALESCE(r.state,'PENDING'),r.reason "
                "FROM packets p LEFT JOIN recovery r USING(dispatch,request) "
                "WHERE p.rowid IN (SELECT min(rowid) FROM packets WHERE receipt IS NULL GROUP BY dispatch) "
                "ORDER BY COALESCE(r.attempted_at,0),p.rowid"
            ).fetchall()

    def pending(self):
        return [{"dispatch": dispatch, "request": request, "role": json.loads(raw)["role"],
                 "state": state, "reason": reason}
                for dispatch, request, raw, state, reason in self._heads()]

    def recover(self, rpc, dispatch, *, lookup=None, deadline=None, only=None):
        with self.lock:
            return self._recover(rpc, dispatch, lookup, deadline, only)

    def _recover(self, rpc, dispatch, lookup, deadline, only):
        with closing(self.connect()) as db:
            rows = db.execute(
                "SELECT request,packet,r.state FROM packets p LEFT JOIN recovery r USING(dispatch,request) "
                "WHERE dispatch=? AND receipt IS NULL ORDER BY p.rowid", (dispatch,)
            ).fetchall()
        results = {}
        for request, raw, state in rows:
            if deadline is not None and time.monotonic() >= deadline:
                break
            if only is not None and request != only:
                raise RuntimeError("Earlier stop packet must be resolved first")
            if state == "BLOCKED":
                raise StopRejected("ORIGINAL_STOP_REJECTED")
            packet = json.loads(raw)
            command = packet["command"]
            if command["requestId"] != request:
                raise ValueError("Pending stop packet request does not match its journal key")
            role = packet["role"]
            try:
                receipt = lookup(role, command) if state == "UNKNOWN" and lookup else None
                if receipt is None:
                    self.record_failure(dispatch, request, "UNKNOWN", "SUBMISSION_IN_PROGRESS")
                    receipt = rpc(role, "submit", {"command": command}, packet["witnesses"])
            except (TimeoutError, ConnectionError) as error:
                self.record_failure(dispatch, request, "UNKNOWN", type(error).__name__)
                raise
            self.acknowledge(dispatch, request, receipt)
            results[request] = receipt
            if only is not None:
                break
        return results

    def recover_pending(self, rpc, *, lookup=None, seconds=10):
        """Give each unblocked dispatch a turn without reordering its packets."""
        deadline = time.monotonic() + seconds
        recovered = {}
        for dispatch, _, _, state, _ in self._heads():
            if time.monotonic() >= deadline:
                break
            if state == "BLOCKED":
                continue
            try:
                receipts = self.recover(rpc, dispatch, lookup=lookup, deadline=deadline)
            except (StopRejected, TimeoutError, ConnectionError):
                continue
            if receipts:
                recovered[dispatch] = receipts
        return recovered
