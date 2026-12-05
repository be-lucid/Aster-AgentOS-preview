"""Independent synthetic inventory, openJiuwen candidate and domain review processes."""

import asyncio
from concurrent.futures import ThreadPoolExecutor
import faulthandler
import hashlib
import json
import os
from pathlib import Path
import sqlite3
import sys


def encode(value):
    return json.dumps(value, sort_keys=True, separators=(",", ":"))


def pipe_loop():
    import _winapi
    from asyncio.windows_utils import PipeHandle, pipe

    class WakePipe(PipeHandle):
        def send(self, data):
            write, error = _winapi.WriteFile(self.fileno(), data, overlapped=True)
            if error == 997:
                write.cancel()
                try:
                    write.GetOverlappedResult(True)
                except OSError:
                    pass
            else:
                write.GetOverlappedResult(False)
            return len(data)

    class LocalLoop(asyncio.ProactorEventLoop):
        def _make_self_pipe(self):
            reader, writer = pipe()
            self._ssock = PipeHandle(reader)
            self._csock = WakePipe(writer)
            self._internal_fds += 1

    return LocalLoop()


def inventory(path, command):
    with sqlite3.connect(path) as db:
        db.execute("CREATE TABLE IF NOT EXISTS inventory(event TEXT PRIMARY KEY, version INTEGER UNIQUE, quantity INTEGER)")
        db.execute("CREATE TABLE IF NOT EXISTS reads(dispatch TEXT PRIMARY KEY, event TEXT REFERENCES inventory(event))")
        version = int(command["version"])
        quantity = {1: 20, 2: 8, 3: 8}[version]
        event = f"I{version}"
        db.execute("INSERT OR IGNORE INTO inventory VALUES(?,?,?)", (event, version, quantity))
        if dispatch := command.get("dispatch"):
            db.execute("INSERT OR IGNORE INTO reads VALUES(?,?)", (dispatch, event))
            original, = db.execute("SELECT event FROM reads WHERE dispatch=?", (dispatch,)).fetchone()
            if original != event:
                raise ValueError("original inventory read conflicts")
    return {"event": event, "version": str(version), "quantity": str(quantity)}


def read_original(path, dispatch):
    with sqlite3.connect(path.resolve().as_uri() + "?mode=ro", uri=True) as db:
        result = db.execute("SELECT i.event,i.version,i.quantity FROM reads r JOIN inventory i USING(event) WHERE r.dispatch=?",
                            (dispatch,)).fetchone()
        count, = db.execute("SELECT count(*) FROM reads").fetchone()
    return {"original": result, "readOccurrences": count}


async def candidate(fact):
    sys.path.insert(0, os.environ["RISK_S1_PACKAGES"])
    from openjiuwen.core.session.workflow import create_workflow_session
    from openjiuwen.core.workflow import End, Start, Workflow, WorkflowCard, WorkflowComponent

    class Draft(WorkflowComponent):
        async def invoke(self, inputs, session, context):
            return {"report": {
                "supplier": "SUP-01", "sku": "SKU-01", "demand": "15",
                "inventoryVersion": fact["version"], "inventoryEvent": fact["event"],
                "shortfall": str(max(0, 15 - int(fact["quantity"]))), "supplierStatement": "S1:20",
                "uncertainty": "Lead time unverified; supplier statement and trusted inventory may disagree.",
                "nextOwner": "risk-owner",
            }}

    flow = Workflow(card=WorkflowCard(id="risk-s1", name="Supply risk candidate", version="1"))
    flow.set_start_comp("start", Start())
    flow.add_workflow_comp("draft", Draft())
    flow.set_end_comp("end", End(), inputs_schema={"report": "${draft.report}"})
    flow.add_connection("start", "draft")
    flow.add_connection("draft", "end")
    result = await flow.invoke({}, create_workflow_session(session_id="risk-s1"))
    if result.state.value != "COMPLETED":
        raise ValueError("openJiuwen workflow did not complete")
    return result.result["output"]["report"]


def review(path, report):
    with sqlite3.connect(path.resolve().as_uri() + "?mode=ro", uri=True) as db:
        original = db.execute("SELECT event,version,quantity FROM inventory ORDER BY version DESC LIMIT 1").fetchone()
    if original is None:
        verdict = "Unknown"
    else:
        event, version, quantity = original
        valid = (report["inventoryEvent"] == event and report["inventoryVersion"] == str(version)
                 and report["demand"] == "15" and int(report["shortfall"]) == max(0, 15 - quantity)
                 and report["supplier"] == "SUP-01" and report["sku"] == "SKU-01"
                 and report["supplierStatement"] == "S1:20" and "unverified" in report["uncertainty"]
                 and report["nextOwner"] == "risk-owner")
        verdict = "Pass" if valid else "Fail"
    report_digest = hashlib.sha256(encode(report).encode()).hexdigest()
    evidence = hashlib.sha256(encode([original, report_digest, verdict]).encode()).hexdigest()
    return {"reportDigest": report_digest, "verdict": verdict, "evidence": evidence, "source": original}


if __name__ == "__main__":
    operation, path = sys.argv[1:]
    if operation == "coordinator":
        print(encode({"ready": os.getpid()}), flush=True)
        for line in sys.stdin:
            request = json.loads(line)
            print(encode({"submit": request}), flush=True)
            reply = sys.stdin.readline()
            if not reply:
                break
            print(encode({"receipt": json.loads(reply)}), flush=True)
        sys.exit(0)
    payload = json.load(sys.stdin)
    if operation == "inventory":
        result = inventory(Path(path), payload)
    elif operation == "read-original":
        result = read_original(Path(path), payload["dispatch"])
    elif operation == "candidate":
        def reject_network(event, args):
            if event in ("socket.connect", "socket.bind", "socket.getaddrinfo"):
                raise PermissionError("S1 fixture has no network access")

        sys.addaudithook(reject_network)
        faulthandler.dump_traceback_later(120, exit=True)
        # On Windows the main thread registers a socket-only signal wakeup.
        with ThreadPoolExecutor(max_workers=1) as worker:
            result = worker.submit(lambda: asyncio.run(candidate(payload), loop_factory=pipe_loop)).result()
        faulthandler.cancel_dump_traceback_later()
    elif operation == "review":
        result = review(Path(path), payload)
    else:
        raise ValueError(operation)
    print(encode(result))
