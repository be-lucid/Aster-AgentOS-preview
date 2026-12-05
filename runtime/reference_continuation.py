"""Managed H08/H09 over the reference envelope."""

from continuation_managed import ContinuationManaged
from hetero_managed import typed
from purchase_start_reconciliation import submit_reference


class ReferenceContinuationManaged(ContinuationManaged):
    def prepare_continuation(self, old, name, *, selection=None, prepared=None):
        prepared = prepared if prepared is not None else self.continuation_manifest(old, name)
        manifest = prepared["manifest"]
        work = manifest["workRef"]
        entries = self.continuation_versions(prepared["basis"], old)
        entries["continuationHead"] = (old, 0)
        versions = self.versions(**entries)
        basis = self.kernel.rpc("operator", "reference-continuation-prepare-basis",
                                {"work": work["objectId"], "binding": old})
        versions.update(control=basis["control"], context=basis["context"])
        payload = {"manifest": manifest, "basis": basis["basis"]}
        result = submit_reference(self, "operator", name + "-prepare", "PrepareContinuation",
                                  work, payload, versions, {"artifacts": self.witnesses()}, selection=selection)
        return dict(prepared, result=result)

    def commit_continuation(self, prepared, run, name=None):
        manifest = prepared["manifest"]
        old = manifest["oldBindingRef"]["objectId"]
        work = manifest["workRef"]
        continuation = manifest["continuationRef"]
        basis = self.kernel.rpc("operator", "continuation-basis", {"work": work["objectId"], "binding": old})
        entries = self.continuation_versions(basis, old)
        entries["continuation"] = (continuation["objectId"], 0)
        versions = self.versions(**entries)
        pinned = self.kernel.rpc("operator", "reference-continuation-commit-basis",
                                 {"continuation": continuation["objectId"]})
        if not pinned["recoveryWitnessRefs"]:
            raise RuntimeError("EVIDENCE_REQUIRED")
        versions.update({key: pinned[key] for key in ("control", "context", "qualification")})
        payload = {"continuationRef": continuation, "manifestDigest": typed("CONTINUATION_MANIFEST", manifest),
                   "targetRunId": run, "recoveryWitnessRefs": pinned["recoveryWitnessRefs"],
                   "basisDigest": pinned["basisDigest"], "ledgerWatermark": pinned["ledgerWatermark"]}
        return submit_reference(self, "operator", name or run + "-commit", "CommitContinuation",
                                work, payload, versions, {"artifacts": self.witnesses()})
