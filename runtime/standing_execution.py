"""Execute the managed X20 risk template using the original B Work and receipts."""

from copy import copy
from datetime import datetime, timedelta, timezone
from hashlib import sha256
import json

from kernel_client import canonical, extension_wire, ref, wire
from risk_review_service import evaluate


def command_deadline():
    return (datetime.now(timezone.utc)+timedelta(seconds=30)).strftime("%Y-%m-%dT%H:%M:%S.000Z")


def dispatches(rpc, mandate):
    """Read the durable outbox. The cursor is local to this traversal."""
    args = {"mandateRef": mandate, "limit": "16"}
    while True:
        page = rpc("operator", "standing-dispatches", args)
        yield from page["messages"]
        if len(page["messages"]) < 16:
            return
        args["afterSequence"] = page["afterSequence"]


class StandingRiskWork:
    """One accepted Work with separate source, coordinator, reviewer and acceptor roles."""

    def __init__(self, managed, dispatch, source_scope, selection, *, prompt_trial=None):
        self.runtime = copy(managed)
        self.rpc = getattr(managed, 'service_rpc', managed.kernel.rpc)
        self.source_scope = source_scope
        self.selection = selection
        self.prompt_trial = prompt_trial
        self.message = dispatch["messageId"]
        body = dispatch["body"]
        self.work = body["workRef"]
        candidate = self.rpc("operator", "standing-candidate", {key: body[key] for key in ("mandateRef", "candidateRef")})
        self.admission = candidate["admission"]
        if (candidate["state"] != "ADMITTED" or self.admission["workRef"] != self.work
                or self.admission["admissionRef"] != body["admissionRef"]
                or self.admission.get("templateRef") != ref("risk-review-managed/1")):
            raise RuntimeError("STANDING_MANAGED_ADMISSION_REQUIRED")
        self.name = self.work["objectId"]
        scope = self.rpc("artifact", "context-scope", {"work": self.name})
        self.runtime.work_id, self.runtime.purpose, self.runtime.deadline = self.name, scope["purpose"], scope["deadline"]
        self.runtime.documents = ()
        self.runtime.descriptors, self.runtime.environment = {}, {}
        self.runtime.operations, self.runtime.events = [], []
        self.minimum = int(self.admission["triggerBasis"]["facts"][-1]["sourceVersion"]) + 1

    def request_id(self, phase):
        return "x20-" + sha256(canonical([self.message, phase])).hexdigest()

    def receipt(self, role, phase):
        record = self.rpc(role, "request", {"request": self.request_id(phase)})
        return self.committed(record["result"]) if record else None

    @staticmethod
    def committed(receipt):
        if receipt["status"] != "COMMITTED":
            raise RuntimeError(receipt)
        return receipt

    def versions(self, **entries):
        return self.runtime.versions(**entries)

    def risk(self, role, phase, operation, **fields):
        original = self.receipt(role, phase)
        if original is not None:
            return original
        revision = "0" if operation == "Enroll" else self.head()["riskRevision"]
        command = extension_wire(self.request_id(phase), "RiskReview", "risk-s1-1", self.work,
                                 dict(operation=operation, **fields), self.versions(risk=(self.name, revision)),
                                 command_deadline())
        return self.committed(self.rpc(role, "submit", {"command": command}))

    def receive(self):
        return self.risk("operator", "enroll", "Enroll")

    def head(self):
        return self.rpc("coordinator", "risk-service-head", {"work": self.name})

    def source_fact(self):
        return self.rpc("operator", "standing-source-head", self.source_scope)["current"]

    def inventory(self, phase, fact):
        return self.risk("source", phase, "Inventory", event=fact["eventId"],
                         version=fact["sourceVersion"], quantity=fact["onHand"])

    def lease(self):
        head = self.head()
        if not head["ownLease"]:
            if not head["canTake"]:
                raise RuntimeError("RISK_ORIGINAL_LEASE_PENDING")
            epoch = self.risk("coordinator", "take-"+head["riskRevision"], "Take")["result"]["epoch"]
        else:
            epoch = head["leaseEpoch"]
        self.risk("coordinator", "inspect-"+epoch, "Inspect", epoch=epoch)
        return epoch

    def prepare(self):
        self.receive()
        original = self.receipt("coordinator", "wait")
        if original is not None:
            return original
        self.rpc("operator", "hosted-enroll", {"work": self.name})
        fact = self.source_fact()
        if fact is None:
            return None
        self.inventory("initial-inventory", fact)
        return self.risk("coordinator", "wait", "Wait", epoch=self.lease(), minVersion=str(self.minimum))

    def asset_wait(self):
        if self.admission.get("assetWait") is None:
            return None
        return self.rpc("operator", "standing-asset-wait", {"work": self.name})

    def asset_bind_command(self, phase, binding, round_id, artifact, group_digest):
        wait = self.admission["assetWait"]
        return extension_wire(self.request_id(phase), "BindWorkAsset", "v40-asset-1", self.work,
                              {"waitRef": wait["waitRef"], "bindingRef": binding, "round": round_id,
                               "artifact": artifact, "expectedAssetSetDigest": group_digest},
                              self.versions(work=(self.name, 0)), command_deadline())

    def run_ready(self, model, inventory_db):
        """Wait for the original supplemental fact before spending a native launch."""
        if self.admission.get("assetWait") is not None:
            wait = self.asset_wait()
            if wait["requiredSlots"] != ["PROMPT"] or wait["state"] != "CONSUMED" or self.prompt_trial is None:
                return None
        candidate = self.receipt("runner", "candidate")
        if candidate is not None:
            return candidate
        mode = self.rpc("operator", "domain")["mode"]
        bound = self.receipt("operator", "bind")
        original = self.original_launch(bound) if bound is not None else None
        if original is not None:
            return self.recover_native(bound, original, mode, inventory_db)
        if mode != "SERVING":
            return None
        if self.prepare() is None:
            return None
        head = self.head()
        if head["needsScan"]:
            self.risk("coordinator", "scan-"+head["riskRevision"], "Scan")
            head = self.head()
        wait = head["wait"]
        if wait["state"] == "WAITING":
            fact = self.source_fact()
            if fact is None or int(fact["sourceVersion"]) < self.minimum:
                return None
            self.inventory("supplement", fact)
            self.risk("coordinator", "scan-"+self.head()["riskRevision"], "Scan")
            wait = self.head()["wait"]
        if wait["state"] not in ("READY", "CONSUMED"):
            return None
        epoch = self.lease()
        round_id = wait["resume_round"]
        self.risk("coordinator", "begin", "Begin", epoch=epoch, round=round_id)
        dispatch = self.risk("coordinator", "model-dispatch", "Dispatch", epoch=epoch, round=round_id,
                             ordinal="0", lane="Model", reserved=False)["result"]["dispatch"]
        step = {"round": round_id, "ordinal": "0", "dispatch": dispatch}
        return self.run_native(bound, step, model, inventory_db)

    def advance_one(self, model, inventory_db):
        """Legacy explicit driver compatibility; normal Services use phased Work."""
        return self.run_ready(model, inventory_db)

    def original_launch(self, bound):
        binding = bound["result"]["bindingRef"]["objectId"]
        activation = self.rpc("supervisor", "request", {"request": "activate-"+binding})
        if activation is not None:
            start = self.committed(activation["result"])["result"]["startDispatchId"]
            launch = self.rpc("supervisor", "launch", {"dispatch": start})
            if launch is not None:
                return start, launch

    def recover_native(self, bound, original, mode, inventory_db):
        """Read or retire the original launch. Continue only from an adopted result."""
        start, launch = original
        binding = bound["result"]["bindingRef"]["objectId"]
        if launch["bindingRef"] != ref(binding) or launch["newStartAllowed"]:
            raise RuntimeError("STANDING_ORIGINAL_LAUNCH_MISMATCH")
        step = self.original_model_step()
        head = self.rpc("supervisor", "run", {"binding": binding})
        if mode == "RECOVERY_ONLY" and head["observation"] == "RUNNING" and launch["state"] == "RUNNING":
            prepare = bound["result"]["prepareDispatchId"]
            self.runtime.supervisor.stop(prepare, "standing-recover-"+start)
            receipt = self.runtime.supervisor.wait_cleanup(prepare)
            self.runtime.observation({"binding": binding, "dispatch": start}, receipt, "EXITED")
            self.runtime.supervisor.release_completed(prepare)
            head = self.rpc("supervisor", "run", {"binding": binding})
        if head["slotState"] != "RELEASED":
            return None
        outcome = self.read_original_model(dict(step, binding=binding, kind="MODEL"))
        if outcome is None:
            return None
        if outcome["bindingRef"] != ref(binding) or outcome["startDispatchId"] != start or outcome["sendAllowed"]:
            raise RuntimeError("STANDING_ORIGINAL_MODEL_MISMATCH")
        if mode == "RECOVERY_ONLY" and outcome["state"] == "STARTED":
            try:
                self.runtime.finish(outcome["operationRef"]["objectId"], outcome, {"state": "UNKNOWN"}, False)
            except RuntimeError as error:
                # A concurrently delivered original result takes precedence over an unknown observation.
                if str(error) != "HOST:DISPUTED":
                    raise
        if mode != "SERVING" or outcome["state"] != "DONE":
            return None
        response = outcome["result"]
        return self.adopt_model(step, response, json.loads(response["content"]), inventory_db)

    def original_model_step(self):
        wait = self.head()["wait"]
        dispatched = self.receipt("coordinator", "model-dispatch")
        if dispatched is None or not wait or wait["state"] != "CONSUMED":
            raise RuntimeError("STANDING_ORIGINAL_WAIT_REQUIRED")
        return {"round": wait["resume_round"], "ordinal": "0", "dispatch": dispatched["result"]["dispatch"]}

    def record_model_result(self, receipt):
        """Submit a model source receipt for this Work's original operation."""
        bound = self.receipt("operator", "bind")
        if bound is None:
            raise RuntimeError("STANDING_ORIGINAL_MODEL_REQUIRED")
        binding = bound["result"]["bindingRef"]["objectId"]
        outcome = self.read_original_model(dict(self.original_model_step(), binding=binding, kind="MODEL"))
        if outcome is None:
            raise RuntimeError("STANDING_ORIGINAL_MODEL_REQUIRED")
        return self.rpc("broker", "native-standing-model-result",
                        {"operation": outcome["operationRef"]["objectId"], "receipt": receipt})

    def run_native(self, bound, step, model, inventory_db, *, continuation_context=None, review_reserved=True):
        if bound is None:
            payload = {"workRef": self.work, "runId": self.request_id("run"),
                       "deploymentRef": self.runtime.profile["deploymentRef"],
                       "scope": {"allowedRefs": [], "purposes": [self.runtime.purpose]},
                       "capabilityRequirements": [], "executionIntent": {"kind": "START"}}
            command = wire(self.request_id("bind"), "BindRun", payload, self.versions(
                work=(self.name, 0), contract=(self.admission["contractRef"]["objectId"], 0)), self.runtime.deadline)
            bound = self.committed(self.rpc("operator", "submit", {"command": command, "hostedSelection": self.selection}))
        binding = bound["result"]["bindingRef"]["objectId"]
        arguments = dict(step, binding=binding, kind="MODEL")
        fact = self.source_fact()
        if fact is None:
            raise RuntimeError("STANDING_SOURCE_UNAVAILABLE")
        if continuation_context is None:
            run = self.runtime.apply(bound["result"])
        else:
            run = self.runtime.apply(bound["result"], continuation_context, reference_phases=True)
        run.update(adapterProofRef=self.selection["proofRef"], adapterProofDigest=self.selection["proofDigest"],
                   hostedMapping=self.selection["mapping"])
        task = "Assess the supplier inventory against demand 15 using this adopted observation: " + canonical(fact).decode("utf-8")
        if self.prompt_trial is not None:
            task = self.prompt_trial.bind(self, run, step)
            self.runtime.prompt_trial_refresh = self.lease
        launch = self.runtime.start(run, {"task": task, "riskModelStep": step})
        if launch.get("newStartAllowed") is False:
            raise RuntimeError("STANDING_ORIGINAL_LAUNCH_PENDING")
        results, errors = [], []

        def adopt(terminal):
            try:
                outcome = self.read_original_model(arguments)
                if outcome is None or outcome["state"] != "DONE" or outcome["sendAllowed"]:
                    raise RuntimeError("STANDING_ORIGINAL_MODEL_PENDING")
                response = outcome["result"]
                report = json.loads(response["content"])
                if terminal["event"] != "finished" or json.loads(terminal["result"]) != report:
                    raise RuntimeError("STANDING_NATIVE_RESULT_MISMATCH")
                results.append(self.adopt_model(step, response, report, inventory_db, review_reserved=review_reserved))
            except (RuntimeError, ValueError) as error:
                errors.append(error)

        send_original = getattr(model, "send_original", None)

        def send(parameters):
            original = self.read_original_model(arguments)
            if original is None or original["state"] != "STARTED" or "modelSourceRequest" not in original:
                raise RuntimeError("STANDING_ORIGINAL_MODEL_REQUIRED")
            return send_original(parameters, original["modelSourceRequest"])

        self.runtime.drive(run, send if send_original else model, on_terminal=adopt)
        if errors:
            raise errors[0]
        result, = results
        return result

    def read_original_model(self, arguments):
        try:
            return self.rpc("broker", "hosted-risk-inventory", arguments)
        except RuntimeError as error:
            if str(error) != "HOST:NOT_VISIBLE":
                raise
            return None

    def adopt_model(self, step, response, report, inventory_db, *, review_reserved=True):
        self.risk("runner", "complete-model", "Complete", **step,
                  evidence=sha256(canonical(response)).hexdigest())
        verdict = self.independent_review(report, inventory_db)
        epoch = self.lease()
        review = self.risk("coordinator", "review-dispatch", "Dispatch", epoch=epoch,
                           round=step["round"], ordinal="1", lane="Review", reserved=review_reserved)["result"]
        self.risk("reviewer", "complete-review", "Complete", round=step["round"], ordinal="1",
                  dispatch=review["dispatch"], evidence=verdict["evidence"])
        # Review dispatch/completion can cross the original 15-second lease.
        # Reinspect or lawfully Take it now; retain the same R3 round and result.
        epoch = self.lease()
        candidate = self.risk("runner", "candidate", "Candidate", epoch=epoch, round=step["round"], report=report)
        if candidate["result"].get("reportDigest") != verdict["reportDigest"]:
            raise RuntimeError("STANDING_CANDIDATE_NOT_ADOPTED")
        return candidate

    @staticmethod
    def independent_review(report, inventory_db):
        verdict = evaluate(report, inventory_db)
        if verdict["verdict"] != "Pass":
            raise RuntimeError("STANDING_INDEPENDENT_REVIEW_UNSATISFIED")
        return verdict

    def review(self, inventory_db):
        """Settle the original round and verify it against the independent source ledger."""
        original = self.receipt("reviewer", "verify")
        if original is not None:
            return original
        wait = self.head()["wait"]
        round_id = wait["resume_round"]
        epoch = self.lease()
        if self.receipt("reviewer", "settle") is None:
            self.risk("coordinator", "patch", "Patch", epoch=epoch, round=round_id)
            epoch = self.lease()
            self.risk("reviewer", "settle", "Settle", epoch=epoch, round=round_id)
        report = self.rpc("reviewer", "risk-review-head", {"work": self.name})["report"]
        verdict = self.independent_review(report, inventory_db)
        return self.risk("reviewer", "verify", "Verify", **{k:verdict[k] for k in ("reportDigest","verdict","evidence")})

    def accept(self):
        original = self.receipt("acceptor", "decide-delivery")
        if original is not None:
            return original
        question = self.risk("operator", "delivery", "OpenDelivery")["result"]["question"]
        self.risk("acceptor", "claim-delivery", "Claim", question=question)
        return self.risk("acceptor", "decide-delivery", "Decide", question=question, decision="Accept")

    def close_and_return(self, acceptance):
        """The caller supplies the independent acceptance. B validates it at both close phases."""
        original = self.receipt("operator", "return")
        if original is not None:
            return original
        payload = {"workRef": self.work, "basisRefs": [acceptance], "unresolvedDispositionRefs": []}
        for phase in ("BEGIN", "FINALIZE"):
            if self.receipt("operator", "close-"+phase) is None:
                head = self.rpc("operator", "context-control-head", {"work": self.name})
                self.submit("close-"+phase, "CloseWork", dict(payload, phase=phase), work=(self.name,head["workRevision"]))
        allocation = self.admission["allocationRef"]
        balance = self.rpc("operator", "allocation", {"allocation": allocation["objectId"]})
        if int(balance["childNet"]) or int(balance["outstanding"]):
            raise RuntimeError("STANDING_ORIGINAL_ALLOCATION_PENDING")
        amount = int(balance["approved"]) - int(balance["charged"])
        return self.submit("return", "ReturnAllocation", {"allocationRef": allocation, "amount": str(amount),
                           "finalityEvidenceRefs": []}, allocation=(allocation["objectId"],balance["revision"]))

    def submit(self, phase, kind, payload, **entries):
        command = wire(self.request_id(phase), kind, payload, self.versions(**entries), command_deadline())
        return self.committed(self.rpc("operator", "submit", {"command": command}))
