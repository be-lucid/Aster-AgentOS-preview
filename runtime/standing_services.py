"""Poll B for due X20 work over the private Services Host connection."""

from datetime import datetime, timedelta, timezone
from logging import getLogger
from threading import Event, Thread
from time import monotonic
from uuid import uuid4

from kernel_client import extension_wire

LOG = getLogger(__name__)


class StandingServices:
    def __init__(self, rpc, mandate_ref, *, page_size=16, execution=None):
        self.rpc = rpc
        self.mandate = mandate_ref
        self.domain = dict(mandate_ref, objectId=mandate_ref["authorityDomain"])
        self.page_size = page_size
        if execution is not None and execution.mandate != mandate_ref:
            raise ValueError("STANDING_EXECUTION_MANDATE_MISMATCH")
        self.execution = execution
        self.stop = Event()
        self.thread = Thread(target=self.run, name="standing-services", daemon=True)

    def start(self):
        if self.execution is not None:
            self.execution.start()
        try:
            self.thread.start()
        except BaseException:
            if self.execution is not None:
                self.execution.close()
            raise

    def close(self):
        self.stop.set()
        try:
            if self.thread.ident is not None:
                self.thread.join(timeout=5)
            if self.thread.is_alive():
                raise RuntimeError("STANDING_SERVICES_SHUTDOWN_TIMEOUT")
        finally:
            if self.execution is not None:
                self.execution.close()

    def run(self):
        last_error = None
        while not self.stop.is_set():
            try:
                receipts = self.tick()
                self.wait_for_next_scan(receipts)
            except (ConnectionError, OSError, RuntimeError) as error:
                if str(error) != last_error:
                    LOG.warning("Standing scanner will retry: %s", error)
                last_error = str(error)
                self.stop.wait(1)
            else:
                last_error = None

    def head(self):
        return self.rpc("standing-scan-head", {"mandateRef": self.mandate})

    def wait_for_next_scan(self, receipts):
        if not receipts or receipts[0].get("result", {}).get("head", {}).get("capacityAvailable") is not False:
            self.stop.wait(1)
            return
        # Detect durable quota release between discovery scans without issuing extra scan writes.
        deadline = monotonic() + 1
        while not self.stop.wait(max(0, min(0.125, deadline - monotonic()))):
            if monotonic() >= deadline or self.head().get("capacityAvailable") is True:
                return

    def tick(self):
        domain = self.rpc("domain")
        if domain["mode"] not in ("SERVING", "RECOVERY_ONLY"):
            return []
        head = self.head()
        scan = self._submit("ScanStandingMandate", {"mandateRef": self.mandate,
                            "limit": str(self.page_size)}, "mandate", self.mandate,
                            head["mandateRevision"], domain["revision"])
        if scan["status"] != "COMMITTED" or domain["mode"] != "SERVING":
            return [scan]
        candidates = {item["candidateRef"]["objectId"]: item for item in scan["result"]["entries"]
                      if "candidateRef" in item}
        return [scan] + [
            self._submit("AdmitTriggeredWork", {"candidateRef": item["candidateRef"]},
                         "candidate", item["candidateRef"], item["revision"], domain["revision"])
            for item in candidates.values() if item["state"] == "PENDING"
        ]

    def _submit(self, kind, payload, compare, reference, revision, domain_revision):
        deadline = (datetime.now(timezone.utc) + timedelta(seconds=30)).strftime("%Y-%m-%dT%H:%M:%S.000Z")
        versions = {"domain": {"ref": self.domain, "revision": domain_revision},
                    compare: {"ref": reference, "revision": revision}}
        command = extension_wire("standing-" + uuid4().hex, kind, "v40-standing-1",
                                 self.mandate, payload, versions, deadline)
        return self.rpc("submit", {"command": command})
