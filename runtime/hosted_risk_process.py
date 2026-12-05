"""Separate R3 decision process; the gateway retains owned Supervisor channels."""

import json
from pathlib import Path
import subprocess
import sys
from threading import Event, Lock, Thread

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / "runtime"), str(ROOT / "clients/python")]
from kernel_client import canonical, ref


class HostedRiskProcess:
    def __init__(self, manager, endpoints, inventory, root, trace):
        self.manager, self.endpoints, self.root, self.trace = manager, endpoints, Path(root), trace
        self.inventory = str(inventory)
        self.pids = []
        self.last_error = None
        self.after = None

    def start(self):
        self.ready = Event()
        self.last_error = None
        log_index=len(self.pids)
        while (self.root / ("services-" + str(log_index) + ".stderr")).exists():log_index+=1
        self.log = (self.root / ("services-" + str(log_index) + ".stderr")).open("xb")
        self.process = subprocess.Popen([sys.executable, "-I", "-B", __file__, str(self.root),
            self.manager.deadline, self.inventory, self.manager.work_id], stdin=subprocess.PIPE,
            stdout=subprocess.PIPE, stderr=self.log, cwd=self.root, creationflags=subprocess.CREATE_NO_WINDOW)
        self.pids.append(self.process.pid)
        self.thread = Thread(target=self._relay, name="hosted-r3-supervisor-gateway", daemon=True)
        self.thread.start()
        if not self.ready.wait(8) or self.last_error or self.process.poll() is not None:
            raise RuntimeError("HOSTED_SERVICES_START_FAILED:" + str(self.last_error))

    def _relay(self):
        from hosted_risk_services import ROLES
        try:
            for line in self.process.stdout:
                packet = json.loads(line)
                if packet == {"ready": True}:
                    self.ready.set()
                    continue
                try:
                    if packet["kind"] == "rpc":
                        role, method, args = packet["actor"], packet["method"], packet["args"]
                        if role not in ROLES or method not in {"domain", "risk-service-head", "risk-review-head", "submit"}:
                            raise RuntimeError("HOSTED_SERVICES_RPC_SCOPE")
                        value = self.manager.kernel.rpc(ROLES[role], method, args)
                        if method == "submit":
                            self.trace.append(dict(actor=role, command=args["command"], receipt=value, pid=self.process.pid))
                        if self.after is not None:
                            self.after("service-rpc", dict(role=role, method=method, args=args, result=value))
                    elif packet["kind"] == "endpoint" and packet["method"] in {"inventory", "model", "review", "candidate", "reconcile"}:
                        method, args = packet["method"], packet["args"]
                        if method == "reconcile":
                            value = self.endpoints.reconcile()
                        elif method in {"inventory", "model"}:
                            value = getattr(self.endpoints, method)(args["step"], args["basis"], original=args["original"])
                        else:
                            value = getattr(self.endpoints, method)(args["result"])
                    else:
                        raise RuntimeError("HOSTED_SERVICES_FRAME_SCOPE")
                    response = {"ok": value}
                except Exception as error:
                    response = {"error": str(error)}
                self.process.stdin.write(canonical(response) + b"\n")
                self.process.stdin.flush()
        except BaseException as error:
            self.last_error = str(error)
            self.ready.set()

    def stop_process(self):
        if getattr(self, "closed_pid", None) == self.process.pid:
            return
        if self.process.poll() is None:
            self.process.kill()
        self.process.wait(timeout=5)
        self.thread.join(timeout=5)
        if self.thread.is_alive():
            raise RuntimeError("HOSTED_SERVICES_GATEWAY_INFLIGHT")
        # Windows can report EINVAL while flushing a pipe whose peer was killed.
        # The process wait and gateway join above establish the actual exit.
        for stream in (self.process.stdin, self.process.stdout, self.log):
            try:
                stream.close()
            except OSError:
                pass
        self.closed_pid = self.process.pid

    def close(self):
        self.stop_process()
        self.endpoints.close()


def child(root, deadline, inventory, work):
    from reference_risk_executor import ReferenceRiskExecutor
    from risk_services import RiskServices
    from risk_review_service import RiskReviewService
    lock = Lock()

    def exchange(packet):
        with lock:
            try:
                sys.stdout.buffer.write(canonical(packet) + b"\n")
                sys.stdout.buffer.flush()
                line = sys.stdin.buffer.readline()
            except OSError:
                import os
                os._exit(86)
            if not line:
                # The owned gateway disappeared. A replacement must reconstruct
                # from journals; this child must not outlive its private endpoint.
                import os
                os._exit(86)
            result = json.loads(line)
        if "error" in result:
            raise RuntimeError(result["error"])
        return result["ok"]

    def rpc(actor, method, args=None):
        return exchange(dict(kind="rpc", actor=actor, method=method, args=args or {}))

    class Endpoints:
        def reconcile(self):
            return exchange(dict(kind="endpoint", method="reconcile", args={}))
        def inventory(self, step, basis, *, original):
            return exchange(dict(kind="endpoint", method="inventory", args=dict(step=step, basis=basis, original=original)))
        def model(self, step, fact, *, original):
            return exchange(dict(kind="endpoint", method="model", args=dict(step=step, basis=fact, original=original)))
        def review(self, result):
            return exchange(dict(kind="endpoint", method="review", args=dict(result=result)))
        def candidate(self, result):
            return exchange(dict(kind="endpoint", method="candidate", args=dict(result=result)))

    coordinator = RiskServices(lambda method, args=None: rpc("risk-coordinator", method, args), ref(work), ref("d"), deadline)
    executor = ReferenceRiskExecutor(rpc, ref(work), ref("d"), deadline, root / "executor.db", Endpoints())
    reviewer = RiskReviewService(lambda method, args=None: rpc("risk-reviewer", method, args),
                                 ref(work), ref("d"), deadline, inventory)
    sys.stdout.buffer.write(canonical({"ready": True}) + b"\n")
    sys.stdout.buffer.flush()
    coordinator.start()
    executor.start()
    reviewer.start()
    while executor.thread.is_alive():
        executor.thread.join(timeout=1)
    raise RuntimeError(executor.last_error or "HOSTED_SERVICES_EXECUTOR_STOPPED")


if __name__ == "__main__":
    child(Path(sys.argv[1]).resolve(), sys.argv[2], sys.argv[3], sys.argv[4])
