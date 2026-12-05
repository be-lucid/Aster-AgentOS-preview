"""Work-scoped catalog and the existing H01/H02/H03 and H08/H09 commands."""

from kernel_client import ref, wire


class CapabilityCatalog:
    def __init__(self, manager):
        self.manager = manager
        self.rpc = manager.kernel.rpc

    def discover(self, operation, *, role="operator"):
        return self.rpc(role, "hosted-discover", {"work": self.manager.work_id, "operation": operation})

    def enroll(self):
        return self.rpc("operator", "hosted-enroll", {"work": self.manager.work_id})

    def register(self, name, profile, revision, attestation, *, role="operator"):
        return self.manager.extension(name, "RegisterEngineProfile", {"profile": profile},
            {"deployment": (profile["deploymentRef"]["objectId"], revision)},
            {"engine-attestations": {"engine:" + profile["profileRef"]["objectId"]: attestation}}, role=role)

    def qualify(self, name, profile, qualification, head_revision, attestation, *, role="operator"):
        return self.manager.extension(name, "RecordQualification", {"qualification": qualification},
            {"deployment": (profile["deploymentRef"]["objectId"], qualification["deploymentRevision"]),
             "qualificationHead": (qualification["scopeRef"]["objectId"], head_revision)},
            {"qualification-attestations": {
                "qualification:" + qualification["qualificationRef"]["objectId"]: attestation}}, role=role)

    def verify(self, candidate, selection, *, old_binding=None):
        return self.rpc("operator", "hosted-verify", {
            "work": self.manager.work_id, "deployment": candidate["deploymentRef"]["objectId"],
            "deploymentRevision": candidate["deploymentRevision"], "profile": candidate["profileRef"]["objectId"],
            "scope": candidate["scopeRef"]["objectId"], "operation": candidate["operationContractRef"]["objectId"],
            "qualification": candidate["qualification"], "oldBinding": old_binding, "selection": selection,
        })

    def bind(self, run, candidate, selection, *, work_revision, contract_revision):
        self.verify(candidate, selection)
        work = self.manager.work_id
        versions = self.manager.versions(work=(work, work_revision),
            contract=(f"contract:{work}:{contract_revision}", contract_revision))
        payload = {"workRef": ref(work), "runId": run, "deploymentRef": candidate["deploymentRef"],
                   "scope": {"allowedRefs": [ref(name) for name in self.manager.documents],
                             "purposes": [self.manager.purpose]},
                   "capabilityRequirements": [], "executionIntent": {"kind": "START"}}
        command = wire("bind-" + run, "BindRun", payload, versions, self.manager.deadline)
        receipt = self.rpc("operator", "submit", {"command": command, "hostedSelection": selection})
        if receipt["status"] != "COMMITTED":
            raise RuntimeError("HOST:" + receipt["error"]["code"])
        return receipt["result"]

    def prepare_replacement(self, old_binding, name, candidate, selection):
        if self.manager.profile["deploymentRef"] != candidate["deploymentRef"]:
            raise ValueError("CAPABILITY_TARGET_DEPLOYMENT")
        self.verify(candidate, selection, old_binding=old_binding)
        return self.manager.prepare_continuation(old_binding, name, selection=selection)

    def isolate(self, run, reason):
        supervisor = self.manager.supervisor
        supervisor.stop(run["prepare"], reason)
        receipt = supervisor.wait_cleanup(run["prepare"])
        state = self.manager.observation(run, receipt, "EXITED")
        if not receipt["jobZeroActive"] or not receipt["cleanupComplete"] or state["slotState"] != "RELEASED":
            raise RuntimeError("CAPABILITY_PREDECESSOR_NOT_ISOLATED")
        return {"pid": receipt["pid"], "slot": state["slotState"], "exitCode": receipt["exitCode"]}

    def commit_replacement(self, prepared, run):
        return self.manager.commit_continuation(prepared, run)

    def withdraw(self, name, candidate, reason, *, critical, role="operator"):
        scope = candidate["scopeRef"]
        qualification = candidate["qualification"]
        if qualification is None:
            raise ValueError("QUALIFICATION_REQUIRED")
        return self.manager.extension(name, "WithdrawQualification",
            {"qualificationRef": qualification["ref"], "affectedScope": scope, "reason": reason, "critical": critical},
            {"qualificationHead": (scope["objectId"], qualification["headRevision"])}, role=role)
