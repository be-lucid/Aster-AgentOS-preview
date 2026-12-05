"""Run the fixed R3 profile through admitted native Workers and the original B steps."""

from contextlib import closing
from hashlib import sha256
import json
from pathlib import Path
import sqlite3

from capabilities import describe
from kernel_client import canonical, parse_strict, ref
from reference_risk_executor import ReferenceRiskEndpoints, ReferenceRiskExecutor
from risk_review_service import RiskReviewService
from risk_services import RiskServices


ROLES = {"risk-coordinator": "coordinator", "inventory-source": "source",
         "risk-runner": "runner", "risk-reviewer": "reviewer"}
ROOT = Path(__file__).resolve().parents[1]


class FixedRiskModelSource:
    """A deterministic local model substitute with an original request and fee ledger."""

    def __init__(self, database):
        self.database = Path(database)
        with closing(sqlite3.connect(self.database)) as db, db:
            db.execute("CREATE TABLE IF NOT EXISTS requests(dispatch TEXT PRIMARY KEY,fingerprint TEXT NOT NULL,"
                       "request BLOB NOT NULL,result BLOB NOT NULL,fee INTEGER NOT NULL)")

    def invoke(self, step, fact, request):
        fingerprint = sha256(canonical([fact, request])).hexdigest()
        with closing(sqlite3.connect(self.database)) as db, db:
            db.execute("PRAGMA synchronous=FULL")
            db.execute("BEGIN IMMEDIATE")
            prior = db.execute("SELECT fingerprint,result FROM requests WHERE dispatch=?",
                               (step["dispatch"],)).fetchone()
            if prior is not None:
                if prior[0] != fingerprint:
                    raise RuntimeError("HOSTED_MODEL_ORIGINAL_CONFLICT")
                return json.loads(prior[1])
            report = {"supplier": "SUP-01", "sku": "SKU-01", "demand": "15",
                      "inventoryVersion": fact["version"], "inventoryEvent": fact["event"],
                      "shortfall": str(max(0, 15 - int(fact["quantity"]))), "supplierStatement": "S1:20",
                      "uncertainty": "Lead time unverified; supplier statement cannot replace trusted inventory.",
                      "nextOwner": "risk-owner"}
            result = {"content": canonical(report).decode("utf-8"), "tool_calls": []}
            db.execute("INSERT INTO requests VALUES(?,?,?,?,2)",
                       (step["dispatch"], fingerprint, canonical(request), canonical(result)))
            return result

    def read_original(self, step, fact, request):
        fingerprint = sha256(canonical([fact, request])).hexdigest()
        with closing(sqlite3.connect(self.database.resolve().as_uri() + "?mode=ro", uri=True)) as db:
            row = db.execute("SELECT fingerprint,result FROM requests WHERE dispatch=?", (step["dispatch"],)).fetchone()
        if row is None:
            return None
        if row[0] != fingerprint:
            raise RuntimeError("HOSTED_MODEL_ORIGINAL_CONFLICT")
        return json.loads(row[1])


class HostedRiskEndpoints:
    def __init__(self, manager, original, event, target, selection, source, model_source, journal, observer):
        self.manager, self.original, self.event = manager, original, event
        self.target, self.selection = target, selection
        self.source, self.model_source = source, model_source
        self.journal, self.observer = Path(journal), observer
        self.predecessor_supervisor = manager.supervisor
        self.model_run = None
        self.model_event = None
        self.handoff = None
        self.native = {}
        self.finished = set()
        self.cleaned = set()
        with closing(sqlite3.connect(self.journal)) as db, db:
            db.execute("CREATE TABLE IF NOT EXISTS operations(dispatch TEXT PRIMARY KEY,lane TEXT NOT NULL,"
                       "step BLOB NOT NULL,reply BLOB)")

    def _record(self, step):
        with closing(sqlite3.connect(self.journal)) as db, db:
            db.execute("PRAGMA synchronous=FULL")
            prior = db.execute("SELECT step,reply FROM operations WHERE dispatch=?", (step["dispatch"],)).fetchone()
            if prior is not None:
                if json.loads(prior[0]) != step:
                    raise RuntimeError("HOSTED_RISK_DISPATCH_CONFLICT")
                return True, None if prior[1] is None else json.loads(prior[1])
            db.execute("INSERT INTO operations VALUES(?,?,?,NULL)",
                       (step["dispatch"], step["lane"], canonical(step)))
            return False, None

    def _save(self, step, reply):
        if reply.get("status") != "COMMITTED":
            raise RuntimeError("HOSTED_NATIVE_RESULT_UNAVAILABLE:" + str(reply.get("reasonCode", reply.get("error"))))
        with closing(sqlite3.connect(self.journal)) as db, db:
            db.execute("UPDATE operations SET reply=? WHERE dispatch=?", (canonical(reply), step["dispatch"]))
        self.native[step["lane"]] = reply

    def _event(self, run):
        while (event := self.manager.supervisor.read_event(run["prepare"])) is not None:
            self.observer(event)
            if event["event"] == "worker-error":
                raise RuntimeError(event["error"])
            if event["event"] in ("adapter-request", "request", "finished"):
                return event
        raise RuntimeError("HOSTED_RISK_WORKER_CLOSED")

    def _finish(self, run):
        if run["prepare"] not in self.finished:
            event = self._event(run)
            if event["event"] != "finished":
                raise RuntimeError("HOSTED_RISK_UNEXPECTED_REQUEST")
            self.finished.add(run["prepare"])
        receipt = self.manager.supervisor.wait_cleanup(run["prepare"])
        if not receipt["jobZeroActive"] or not receipt["cleanupComplete"] or receipt["exitCode"] != 0:
            raise RuntimeError("HOSTED_RISK_CLEANUP_UNPROVEN")
        self.manager.observation(run, receipt, "EXITED", "FINISHED")
        self.cleaned.add(run["prepare"])

    def inventory(self, step, basis, *, original):
        _, cached = self._record(step)
        request = self.event["request"]
        if any(request[key] != step[key] for key in ("round", "ordinal", "dispatch")):
            raise RuntimeError("HOSTED_READ_STEP_MISMATCH")
        if cached is None:
            cached = self.manager.adapter_reply(self.original, self.event, None)
            self._save(step, cached)
            self.manager.supervisor.respond(self.original["prepare"], cached)
            self._finish(self.original)
        elif self.original["prepare"] not in self.cleaned:
            self._finish(self.original)
        fact = parse_strict(cached["result"]["content"].encode("utf-8"))
        if fact != basis:
            raise RuntimeError("HOSTED_READ_BASIS_CHANGED")
        observed = self.source.inventory(step, basis, original=original)
        if observed != fact:
            raise RuntimeError("HOSTED_INDEPENDENT_SOURCE_MISMATCH")
        return fact

    def model(self, step, fact, *, original):
        existed, cached = self._record(step)
        if cached is not None:
            return cached["result"]
        if existed and self.model_event is None:
            raise RuntimeError("HOSTED_ORIGINAL_TRANSITION_RECOVERY_REQUIRED")
        if self.model_run is None:
            target = self.target
            self.manager.supervisor, self.manager.engine = target["supervisor"], target["engine"]
            self.manager.profile, self.manager.qualification = target["profile"], target["qualification"]
            self.manager.engine_build = target["build"]
            self.manager.capabilities = describe(target["supervisor"])
            name = "r3-hosted-" + sha256(step["dispatch"].encode()).hexdigest()[:16]
            self.handoff = self.manager.prepare_continuation(self.original["binding"], name, selection=self.selection)
            bound = self.manager.commit_continuation(self.handoff, name + "-run")
            run = self.manager.apply(dict(bound, bindingRef=bound["newBindingRef"]),
                                     self.handoff["context"], reference_phases=True)
            run.update(adapterProofRef=self.selection["proofRef"], adapterProofDigest=self.selection["proofDigest"],
                       hostedMapping=self.selection["mapping"])
            self.model_run = run
            self.manager.start(run, {"task": "Review the current inventory.",
                "riskModelStep": {key: step[key] for key in ("round", "ordinal", "dispatch")}})
            self.model_event = self._event(run)
        expected = {key: step[key] for key in ("round", "ordinal", "dispatch")}
        if (self.model_event.get("operation") != "RiskModel"
                or self.model_event["request"]["riskModelStep"] != expected):
            raise RuntimeError("HOSTED_MODEL_STEP_MISMATCH")
        reply = self.manager.adapter_reply(self.model_run, self.model_event,
            lambda parameters: self.model_source.invoke(step, fact, parameters))
        self._save(step, reply)
        # Keep the admitted Worker awaiting its original reply while B validates
        # Candidate and the review. Observing EXITED here retires its authority.
        return reply["result"]

    def candidate(self, result):
        return parse_strict(result["content"].encode("utf-8"))

    def review(self, result):
        return self.source.review(self.candidate(result))

    def close(self):
        for run, supervisor in ((self.original, self.predecessor_supervisor),
                                (self.model_run, self.target["supervisor"])):
            if run is None or run["prepare"] in self.cleaned:
                continue
            reply = self.native.get("Model") if run is self.model_run else None
            if reply is not None:
                self.manager.supervisor = supervisor
                supervisor.respond(run["prepare"], reply)
                self._finish(run)
                continue
            supervisor.stop(run["prepare"], "hosted-r3-close-" + run["dispatch"])
            receipt = supervisor.wait_cleanup(run["prepare"])
            if not receipt["jobZeroActive"] or not receipt["cleanupComplete"]:
                raise RuntimeError("HOSTED_RISK_CLOSE_UNPROVEN")
            self.manager.observation(run, receipt, "EXITED", "STOPPED")
            self.cleaned.add(run["prepare"])


class HostedRiskServices:
    def __init__(self, manager, original, event, target, selection, image, inventory, root, observer):
        root = Path(root).resolve()
        if not root.is_relative_to(ROOT / "evidence"):
            raise ValueError("HOSTED_R3_REFERENCE_ROOT_SCOPE")
        root.mkdir()
        self.manager = manager
        self.trace = []
        self.source = ReferenceRiskEndpoints(image, inventory, root / "model-source.db")
        self.model_source = FixedRiskModelSource(root / "model-source.db")
        self.endpoints = HostedRiskEndpoints(manager, original, event, target, selection, self.source,
                                            self.model_source, root / "native-journal.db", observer)
        self.coordinator = RiskServices(lambda method, args=None: self.rpc("risk-coordinator", method, args),
                                        ref(manager.work_id), ref("d"), manager.deadline)
        self.executor = ReferenceRiskExecutor(self.rpc, ref(manager.work_id), ref("d"), manager.deadline,
                                              root / "executor.db", self.endpoints)
        self.reviewer = RiskReviewService(lambda method, args=None: self.rpc("risk-reviewer", method, args),
                                         ref(manager.work_id), ref("d"), manager.deadline, inventory)

    def rpc(self, actor, method, args=None):
        result = self.manager.kernel.rpc(ROLES[actor], method, args)
        if method == "submit":
            self.trace.append({"actor": actor, "command": args["command"], "receipt": result})
        return result

    def start(self):
        self.coordinator.start()
        self.executor.start()
        self.reviewer.start()

    def close(self):
        failures = []
        for component in (self.reviewer, self.executor, self.coordinator, self.endpoints):
            try:
                component.close()
            except RuntimeError as error:
                failures.append(str(error))
        if failures:
            raise RuntimeError("HOSTED_R3_SHUTDOWN:" + ",".join(failures))
