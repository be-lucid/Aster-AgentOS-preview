"""Execute the fixed local R3 reference profile from B's original pending steps."""

from contextlib import closing
from hashlib import sha256
import json
import logging
import os
from pathlib import Path
import sqlite3
import subprocess
from threading import Event, Thread

from kernel_client import canonical, extension_wire
from risk_review_service import evaluate


LOG = logging.getLogger(__name__)
ROOT = Path(__file__).resolve().parents[1]
ACTORS = {"Inventory": "inventory-source", "Model": "risk-runner", "Review": "risk-reviewer"}
RETRY = {"VERSION_CONFLICT", "RISK_STALE_COORDINATOR"}


class ReferenceRiskEndpoints:
    """The locked inventory and original model ledger used by V40-REF-WIN1."""

    def __init__(self, image, inventory_db, model_db):
        self.image = Path(image).resolve()
        registered = json.loads((ROOT / "config/native-image.json").read_text("utf-8-sig"))["image"]
        if self.image != Path(registered).resolve():
            raise ValueError("REFERENCE_RUNTIME_IMAGE_MISMATCH")
        self.inventory_db, self.model_db = Path(inventory_db).resolve(), Path(model_db).resolve()
        if not all(path.is_relative_to(ROOT / "evidence") for path in (self.inventory_db, self.model_db)):
            raise ValueError("REFERENCE_SOURCE_ROOT_SCOPE")
        self.runtime_home = self.model_db.parent / "reference-runtime-home"
        self.runtime_home.mkdir(exist_ok=True)

    def _call(self, script, operation, database, payload):
        environment = {name: value for name, value in os.environ.items()
                       if name.upper() in {"SYSTEMROOT", "WINDIR"}}
        environment.update(RISK_S1_PACKAGES=str(self.image / "packages"),
                           RISK_S1_FIXTURE=str(ROOT / "tests/risk_fixture.py"), OPENBLAS_NUM_THREADS="1",
                           USERPROFILE=str(self.runtime_home), TEMP=str(self.runtime_home), TMP=str(self.runtime_home))
        result = subprocess.run([self.image / "python/python.exe", "-I", "-B", ROOT / script,
                                 operation, database], input=canonical(payload), capture_output=True,
                                env=environment, timeout=45, creationflags=subprocess.CREATE_NO_WINDOW)
        if result.returncode:
            error_file = database.parent / ("reference-" + sha256(canonical([script, operation,
                payload.get("dispatch")])).hexdigest()[:16] + ".stderr")
            if not error_file.exists():
                with error_file.open("xb") as stream:
                    stream.write(result.stderr)
            raise RuntimeError("REFERENCE_ORIGINAL_UNAVAILABLE:" + operation)
        return json.loads(result.stdout.splitlines()[-1])

    def inventory(self, step, basis, *, original):
        if original:
            receipt = self._call("tests/risk_fixture.py", "read-original", self.inventory_db,
                                 {"dispatch": step["dispatch"]})
            if receipt["original"] is None:
                raise RuntimeError("REFERENCE_ORIGINAL_UNAVAILABLE:inventory")
            event, version, quantity = receipt["original"]
            return {"event": event, "version": str(version), "quantity": str(quantity)}
        return self._call("tests/risk_fixture.py", "inventory", self.inventory_db,
                          {"dispatch": step["dispatch"], "version": basis["version"]})

    def model(self, step, fact, *, original):
        operation = "read-original" if original else "solve"
        value = self._call("tests/solve_runtime.py", operation, self.model_db,
                           {"dispatch": step["dispatch"], "fact": fact})
        return value["report"] if original else value

    def review(self, report):
        return evaluate(report, self.inventory_db)

    def candidate(self, result):
        return result


class ReferenceRiskExecutor:
    def __init__(self, rpc, work_ref, domain_ref, deadline, journal, endpoints):
        self.rpc, self.work, self.domain, self.deadline = rpc, work_ref, domain_ref, deadline
        self.journal, self.endpoints = Path(journal).resolve(), endpoints
        if not self.journal.is_relative_to(ROOT / "evidence"):
            raise ValueError("REFERENCE_EXECUTOR_ROOT_SCOPE")
        with closing(self._database()) as db, db:
            db.execute("CREATE TABLE IF NOT EXISTS identity(singleton INTEGER PRIMARY KEY CHECK(singleton=1),"
                       "work BLOB NOT NULL)")
            db.execute("INSERT OR IGNORE INTO identity VALUES(1,?)", (canonical(work_ref),))
            identity = db.execute("SELECT work FROM identity").fetchall()
            if identity != [(canonical(work_ref),)]:
                raise ValueError("REFERENCE_EXECUTOR_WORK_MISMATCH")
            db.execute("CREATE TABLE IF NOT EXISTS jobs(dispatch TEXT PRIMARY KEY,round_id TEXT NOT NULL,"
                       "lane TEXT NOT NULL,step BLOB NOT NULL,result BLOB)")
            db.execute("CREATE TABLE IF NOT EXISTS commands(request_id TEXT PRIMARY KEY,intent TEXT NOT NULL,"
                       "actor TEXT NOT NULL,body BLOB NOT NULL,receipt BLOB)")
        self.stop = Event()
        self.thread = Thread(target=self._run, name="reference-risk-executor", daemon=True)
        self.last_error = None

    def _database(self):
        db = sqlite3.connect(self.journal, timeout=2)
        db.execute("PRAGMA synchronous=FULL")
        return db

    def start(self):
        self.thread.start()

    def close(self):
        self.stop.set()
        self.thread.join(timeout=50)
        if self.thread.is_alive():
            raise RuntimeError("REFERENCE_EXECUTOR_SHUTDOWN_TIMEOUT")

    def _run(self):
        while not self.stop.is_set():
            try:
                self.tick()
            except (OSError, RuntimeError, sqlite3.Error, subprocess.TimeoutExpired) as error:
                if str(error) != self.last_error:
                    LOG.warning("R3 reference executor waiting: %s", error)
                self.last_error = str(error)
            except Exception as error:
                self.last_error = "REFERENCE_EXECUTOR_FAILED:" + type(error).__name__ + ":" + str(error)
                LOG.exception("R3 reference executor stopped with its original pending work")
                self.stop.set()
            else:
                self.last_error = None
            self.stop.wait(0.25)

    def _head(self):
        return self.rpc("risk-coordinator", "risk-service-head", {"work": self.work["objectId"]})

    def _result(self, round_id, lane):
        with closing(self._database()) as db:
            row = db.execute("SELECT result FROM jobs WHERE round_id=? AND lane=?",
                             (round_id, lane)).fetchone()
        if row is None or row[0] is None:
            raise RuntimeError("REFERENCE_ORIGINAL_RESULT_REQUIRED:" + lane)
        return json.loads(row[0])

    def _execute(self, step, basis):
        dispatch, lane = step["dispatch"], step["lane"]
        with closing(self._database()) as db, db:
            row = db.execute("SELECT step,result FROM jobs WHERE dispatch=?", (dispatch,)).fetchone()
            if row is not None:
                if json.loads(row[0]) != step:
                    raise RuntimeError("REFERENCE_DISPATCH_CONFLICT")
                if row[1] is not None:
                    return json.loads(row[1])
            else:
                db.execute("INSERT INTO jobs VALUES(?,?,?,?,NULL)",
                           (dispatch, step["round"], lane, canonical(step)))
        original = row is not None
        if lane == "Inventory":
            value = self.endpoints.inventory(step, basis, original=original)
            if value != basis:
                raise RuntimeError("REFERENCE_INVENTORY_BASIS_CHANGED")
        elif lane == "Model":
            fact = self._result(step["round"], "Inventory")
            value = self.endpoints.model(step, fact, original=original)
        elif lane == "Review":
            value = self.endpoints.review(self._result(step["round"], "Model"))
            if value["verdict"] != "Pass":
                raise RuntimeError("REFERENCE_INDEPENDENT_REVIEW_REQUIRED")
        else:
            raise RuntimeError("REFERENCE_LANE_UNSUPPORTED")
        with closing(self._database()) as db, db:
            db.execute("UPDATE jobs SET result=? WHERE dispatch=? AND result IS NULL", (canonical(value), dispatch))
            stored, = db.execute("SELECT result FROM jobs WHERE dispatch=?", (dispatch,)).fetchone()
            if stored != canonical(value):
                raise RuntimeError("REFERENCE_ORIGINAL_RESULT_CONFLICT")
        return value

    def _submit(self, actor, intent, payload):
        head = self._head()
        domain = self.rpc(actor, "domain")
        with closing(self._database()) as db:
            row = db.execute("SELECT request_id,body,receipt FROM commands WHERE intent=? ORDER BY rowid DESC LIMIT 1",
                             (intent,)).fetchone()
        command = None
        if row is not None:
            command = json.loads(row[1])
            if row[2] is not None:
                receipt = json.loads(row[2])
                if receipt["status"] == "COMMITTED":
                    return receipt
                if receipt["error"]["code"] not in RETRY:
                    raise RuntimeError("REFERENCE_COMMAND_REJECTED:" + receipt["error"]["code"])
                if (command["expectedVersions"]["risk"]["revision"] == head["riskRevision"]
                        and command["expectedVersions"]["domain"]["revision"] == domain["revision"]):
                    return receipt
                command = None
        if command is None:
            versions = {"domain": {"ref": self.domain, "revision": domain["revision"]},
                        "risk": {"ref": self.work, "revision": head["riskRevision"]}}
            body = dict(payload)
            if body["operation"] == "Candidate":
                body["epoch"] = head["leaseEpoch"]
            key = sha256(canonical([intent, versions, body])).hexdigest()
            command = extension_wire("r3-executor-" + key, "RiskReview", "risk-s1-1",
                                     self.work, body, versions, self.deadline)
            with closing(self._database()) as db, db:
                db.execute("INSERT INTO commands VALUES(?,?,?,?,NULL)",
                           (command["requestId"], intent, actor, canonical(command)))
        receipt = self.rpc(actor, "submit", {"command": command})
        with closing(self._database()) as db, db:
            db.execute("UPDATE commands SET receipt=? WHERE request_id=?",
                       (canonical(receipt), command["requestId"]))
        return receipt

    def _candidate(self, step, report):
        return self._submit("risk-runner", step["dispatch"] + ":candidate",
            {"operation": "Candidate", "round": step["round"], "report": self.endpoints.candidate(report)})

    def _reconcile(self):
        with closing(self._database()) as db:
            pending = db.execute("SELECT request_id,actor,body FROM commands WHERE receipt IS NULL ORDER BY rowid").fetchall()
        for request, actor, body in pending:
            receipt = self.rpc(actor, "submit", {"command": json.loads(body)})
            with closing(self._database()) as db, db:
                db.execute("UPDATE commands SET receipt=? WHERE request_id=? AND receipt IS NULL",
                           (canonical(receipt), request))

    def _complete(self, step, value):
        evidence = value["evidence"] if step["lane"] == "Review" else sha256(canonical(value)).hexdigest()
        receipt = self._submit(ACTORS[step["lane"]], step["dispatch"] + ":complete",
            {"operation": "Complete", "round": step["round"], "ordinal": step["ordinal"],
             "dispatch": step["dispatch"], "evidence": evidence})
        if step["lane"] == "Review" and receipt["status"] == "COMMITTED":
            with closing(self._database()) as db:
                model_step, model_result = db.execute(
                    "SELECT step,result FROM jobs WHERE round_id=? AND lane='Model'",
                    (step["round"],)).fetchone()
            self._candidate(json.loads(model_step), json.loads(model_result))

    def tick(self):
        reconcile = getattr(self.endpoints, "reconcile", None)
        if reconcile is not None:
            original = reconcile()
            if isinstance(original, dict) and original.get("state") == "ORIGINAL_CONFIRMED":
                step, value = original["step"], original["result"]
                with closing(self._database()) as db, db:
                    row = db.execute("SELECT step,result FROM jobs WHERE dispatch=?", (step["dispatch"],)).fetchone()
                    if row is None or json.loads(row[0]) != step:
                        raise RuntimeError("REFERENCE_ORIGINAL_JOB_REQUIRED")
                    if row[1] is not None and json.loads(row[1]) != value:
                        raise RuntimeError("REFERENCE_ORIGINAL_RESULT_CONFLICT")
                    db.execute("UPDATE jobs SET result=? WHERE dispatch=? AND result IS NULL",
                               (canonical(value), step["dispatch"]))
        domain = self.rpc("risk-coordinator", "domain")
        if domain["mode"] != "SERVING":
            return
        self._reconcile()
        head = self._head()
        if not head["ownLease"] or not head["inspected"]:
            return
        if head["activeRound"] is not None:
            with closing(self._database()) as db:
                reviews = db.execute("SELECT step,result FROM jobs WHERE round_id=? AND lane='Review' AND result IS NOT NULL",
                                     (head["activeRound"],)).fetchall()
            for step, result in reviews:
                self._complete(json.loads(step), json.loads(result))
        step = head["pendingStep"]
        if step is None or head["inventoryBasis"] is None:
            return
        value = self._execute(step, head["inventoryBasis"])
        self._complete(step, value)
