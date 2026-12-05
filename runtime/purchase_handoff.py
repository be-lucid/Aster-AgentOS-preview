"""Use the original R5 outcome adoption command at the P1 boundary."""

from uuid import uuid4

from kernel_client import extension_wire


class PurchaseHandoff:
    def __init__(self, rpc, role, work, deadline):
        self.rpc = rpc
        self.role = role
        self.work = work.copy()
        self.deadline = deadline

    def prepare(self, handoff, producer, report_digest, work_revision, request_id):
        domain = self.rpc(self.role, "domain")
        versions = {"domain": {"ref": dict(self.work, objectId=self.work["authorityDomain"]),
                               "revision": domain["revision"]},
                    "work": {"ref": self.work.copy(), "revision": work_revision}}
        payload = {"operation": "Adopt", "handoff": handoff, "producerRef": producer.copy(),
                   "reportDigest": report_digest, "scope": "inventory-shortfall"}
        return extension_wire(request_id, "PurchaseS2", "purchase-s2-1",
                              self.work.copy(), payload, versions, self.deadline)

    def adopt(self, command):
        if (command.get("targetRef") != self.work or command.get("extensionId") != "purchase-s2-1"
                or command.get("payloadType") != "PurchaseS2"
                or command.get("payload", {}).get("operation") != "Adopt"):
            raise ValueError("PURCHASE_ADOPTION_COMMAND")
        receipt = self.rpc(self.role, "submit", {"command": command})
        if receipt["status"] != "COMMITTED":
            raise RuntimeError("HOST:" + receipt["error"]["code"])
        return receipt["result"]

    def recover_wait(self, *, work_revision=None, control_deadline=None):
        wait = self.rpc(self.role, "purchase-dependency-wait", {"work": self.work["objectId"]})
        if not wait or not wait['recheckDue'] or control_deadline is None:
            return wait
        if work_revision is None:
            raise ValueError('PURCHASE_WAIT_WORK_REVISION')
        domain = self.rpc(self.role, 'domain')
        versions = {'domain': {'ref': dict(self.work, objectId=self.work['authorityDomain']),
                               'revision': domain['revision']},
                    'work': {'ref': self.work, 'revision': work_revision}}
        command = extension_wire('purchase-wait-recheck-' + uuid4().hex, 'PurchaseS2', 'purchase-s2-1',
            self.work, {'operation': 'RecheckDependencyWait', 'waitRef': wait['ref']},
            versions, control_deadline)
        receipt = self.rpc(self.role, 'submit', {'command': command})
        if receipt['status'] != 'COMMITTED':
            raise RuntimeError('HOST:' + receipt['error']['code'])
        return receipt['result']
