"""Narrow Worker request and Supervisor routing for original purchase recovery."""


def request_original_purchase(rpc, send, attempt):
    if not isinstance(attempt, str) or not attempt:
        raise ValueError("INVALID_ORIGINAL_ATTEMPT")
    result = rpc("ORIGINAL_PURCHASE_DISPOSITION", {"attemptId": attempt})
    if result.get("attemptId") != attempt or result.get("effectKnowledge") != "CONFIRMED":
        raise RuntimeError("ORIGINAL_PURCHASE_UNCONFIRMED")
    send({"event": "original-disposition-confirmed", **result})


def original_disposition_attempt(frame):
    if (set(frame) != {"event", "kind", "call", "request"} or frame["event"] != "request"
            or frame["kind"] != "ORIGINAL_PURCHASE_DISPOSITION" or not isinstance(frame["call"], str)
            or not isinstance(frame["request"], dict) or set(frame["request"]) != {"attemptId"}
            or not isinstance(frame["request"]["attemptId"], str) or not frame["request"]["attemptId"]):
        raise ValueError("INVALID_ORIGINAL_DISPOSITION_FRAME")
    return frame["request"]["attemptId"]
