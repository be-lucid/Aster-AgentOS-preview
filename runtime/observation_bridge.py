"""Opt-in, asynchronous delivery of authorized diagnostics to fixed peers."""

import asyncio
from collections import deque
import http.client
import json
import secrets
import time
from urllib.parse import urlsplit

from observation_service import ObservationService


class ObservationBridge(ObservationService):
    def __init__(self, scopes, *, otlp_endpoint=None, mcp_session=None, capacity=64, timeout=1.0):
        super().__init__(scopes, capacity=capacity)
        self._endpoint = urlsplit(otlp_endpoint) if otlp_endpoint else None
        self._mcp = mcp_session
        if self._endpoint:
            endpoint = self._endpoint
            if (not endpoint.hostname or endpoint.path != "/v1/traces" or endpoint.username is not None
                    or endpoint.password is not None or endpoint.query or endpoint.fragment
                    or (endpoint.scheme != "https" and not (endpoint.scheme == "http"
                        and endpoint.hostname in ("127.0.0.1", "::1")))):
                raise ValueError("OBSERVATION_ENDPOINT")
            endpoint.port  # Validate the explicitly configured port.
        if not 0 < timeout <= 5 or (self._endpoint is None and self._mcp is None):
            raise ValueError("OBSERVATION_EXPORT_CONFIGURATION")
        self._timeout = timeout
        self._pending = {}
        if self._endpoint:
            self._pending['otlp'] = deque()
        if self._mcp is not None:
            self._pending['mcp'] = deque()
        self._workers = {}

    async def run(self, stop):
        """Consume diagnostics independently of Host commands until the owner stops it."""
        while not stop.is_set():
            self._distribute()
            try:
                await asyncio.wait_for(stop.wait(), timeout=0.1)
            except TimeoutError:
                continue

    async def flush(self):
        self._distribute()
        await asyncio.gather(*(asyncio.shield(task) for task in self._workers.values()))

    def _distribute(self):
        spans = [self._span(event['status']) for event in self.drain()]
        for sink, pending in self._pending.items():
            room = self._capacity - len(pending)
            pending.extend(spans[:room])
            if room < len(spans):
                with self._lock:
                    self._counters[sink + 'Dropped'] += len(spans) - room
            task = self._workers.get(sink)
            if pending and (task is None or task.done()):
                self._workers[sink] = asyncio.create_task(self._export(sink, pending))

    async def _export(self, sink, pending):
        send = self._send_otlp if sink == 'otlp' else self._send_mcp
        while pending:
            spans = list(pending)
            pending.clear()
            await send(spans)

    @staticmethod
    def _span(status):
        timestamp = str(time.time_ns())
        return {"traceId": secrets.token_hex(16), "spanId": secrets.token_hex(8),
                "name": "agentos.host.command.observed", "kind": 1, "startTimeUnixNano": timestamp,
                "endTimeUnixNano": timestamp, "attributes": [
                    {"key": "agentos.receipt.status", "value": {"stringValue": status}}]}

    def _account(self, sink, delivered, total):
        with self._lock:
            self._counters[sink + "Sent"] += delivered
            self._counters[sink + "Dropped"] += total - delivered

    async def _send_otlp(self, spans):
        try:
            delivered = await asyncio.to_thread(self._post, spans)
        except (OSError, http.client.HTTPException, ValueError, TypeError):
            delivered = 0
        self._account("otlp", delivered, len(spans))

    def _post(self, spans):
        endpoint = self._endpoint
        transport = http.client.HTTPSConnection if endpoint.scheme == "https" else http.client.HTTPConnection
        connection = transport(endpoint.hostname, endpoint.port, timeout=self._timeout)
        payload = {"resourceSpans": [{"scopeSpans": [
            {"scope": {"name": "agentos.observation"}, "spans": spans}]}]}
        try:
            connection.request("POST", "/v1/traces", json.dumps(payload).encode("utf-8"),
                               {"Content-Type": "application/json"})
            response = connection.getresponse()
            if response.status != 200:
                return 0
            value = json.loads(response.read(8193) or b"{}")
            if not isinstance(value, dict) or not isinstance(value.get("partialSuccess", {}), dict):
                return 0
            rejected = int(value.get("partialSuccess", {}).get("rejectedSpans", 0))
            return max(0, len(spans) - max(0, rejected))
        finally:
            connection.close()

    async def _send_mcp(self, spans):
        from mcp_types import RequestParamsMeta

        delivered = 0
        try:
            async with asyncio.timeout(self._timeout):
                for span in spans:
                    traceparent = f"00-{span['traceId']}-{span['spanId']}-01"
                    response = await self._mcp.call_tool("agentos.observe",
                        {"status": span["attributes"][0]["value"]["stringValue"]},
                        meta=RequestParamsMeta(traceparent=traceparent))
                    if response.is_error:
                        break
                    delivered += 1
        except Exception:  # SDK session/transport failure affects diagnostics only.
            pass
        self._account("mcp", delivered, len(spans))
