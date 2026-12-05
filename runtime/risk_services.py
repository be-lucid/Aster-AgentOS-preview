"""Resume the reference R3 coordinator from B's persistent state."""

import hashlib
import logging
from threading import Event, Thread
from time import monotonic
from uuid import uuid4

from kernel_client import canonical, wire


LOG = logging.getLogger(__name__)
RETRY = {"VERSION_CONFLICT", "RISK_COORDINATOR_HELD", "RISK_STALE_COORDINATOR",
         "RISK_ORIGINAL_STEP_PENDING", "DEPENDENCY_STALE", "DOMAIN_EXECUTION_DENIED"}


class RiskServices:
    def __init__(self, rpc, work_ref, domain_ref, deadline):
        self.rpc = rpc
        self.work_ref = work_ref
        self.domain_ref = domain_ref
        self.deadline = deadline
        self.stop = Event()
        self.thread = Thread(target=self._run, name="risk-services", daemon=True)
        self.rejected = None
        self.last_error = None

    def start(self):
        self.thread.start()

    def close(self):
        self.stop.set()
        self.thread.join(timeout=5)
        if self.thread.is_alive():
            raise RuntimeError("RISK_SERVICES_SHUTDOWN_TIMEOUT")

    def _run(self):
        while not self.stop.is_set():
            try:
                self.tick()
            except (ConnectionError, OSError, RuntimeError) as error:
                message = str(error)
                if message != self.last_error:
                    LOG.warning("R3 coordinator will retry: %s", message)
                self.last_error = message
            else:
                self.last_error = None
            self.stop.wait(0.25)

    def tick(self):
        head = self.rpc("risk-service-head", {"work": self.work_ref["objectId"]})
        domain = self.rpc("domain")
        if head["needsScan"]:
            action = {"operation": "Scan"}
        elif domain["mode"] != "SERVING":
            return
        elif head["advance"] is None and head["activeRound"] is None:
            return
        elif not head["ownLease"]:
            if not head["canTake"]:
                return
            action = {"operation": "Take"}
        elif not head["inspected"]:
            action = {"operation": "Inspect", "epoch": head["leaseEpoch"]}
        elif head["advance"] is None:
            # The original executor or independent reviewer owns this next step.
            return
        else:
            action = dict(head["advance"], epoch=head["leaseEpoch"])

        revision = (domain["revision"], head["riskRevision"])
        if self.rejected is not None and self.rejected[0] == revision and monotonic() < self.rejected[1]:
            return
        receipt = self._submit(action, *revision)
        if receipt["status"] != "COMMITTED":
            code = receipt["error"]["code"]
            if code not in RETRY:
                retry_at = monotonic() + 1 if code == "TIME_UNTRUSTED" else float("inf")
                self.rejected = (revision, retry_at)
                LOG.warning("R3 coordinator blocked at revision %s: %s", revision, code)

    def _submit(self, action, domain_revision, risk_revision):
        versions = {
            "domain": {"ref": self.domain_ref, "revision": domain_revision},
            "risk": {"ref": self.work_ref, "revision": risk_revision},
        }
        command = wire("r3-service-" + uuid4().hex, "RiskReview", action, versions, self.deadline)
        command.update(extensionId="risk-s1-1", targetRef=self.work_ref)
        body = {key: command[key] for key in (
            "protocolVersion", "schemaVersion", "extensionId", "payloadType",
            "targetRef", "expectedVersions", "payload",
        )}
        body.update(kind="COMMAND_PAYLOAD", tenantId=self.work_ref["tenantId"],
                    authorityDomain=self.work_ref["authorityDomain"])
        command["payloadDigest"]["hex"] = hashlib.sha256(canonical(body)).hexdigest()
        return self.rpc("submit", {"command": command})
