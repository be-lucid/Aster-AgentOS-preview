"""agentos/1 phase-1 contract client. No network retries or business transport.

Canonicalization is the protocol's integer/string-only RFC 8785 profile.
Floats, unsafe bare integers, duplicate names and surrogate codepoints are rejected.
"""
import hashlib
import json
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
MAX_FRAME = 256 * 1024
MAX_DEPTH = 64


def _pairs(pairs):
    value = {}
    for key, item in pairs:
        if key in value:
            raise ValueError("INVALID_CONTRACT: duplicate key")
        value[key] = item
    return value


def _check(value, depth=0):
    if depth > MAX_DEPTH:
        raise ValueError("INVALID_CONTRACT: depth")
    if isinstance(value, str):
        value.encode("utf-8", errors="strict")
    elif type(value) is int:
        if abs(value) > 9007199254740991:
            raise ValueError("INVALID_CONTRACT: unsafe integer")
    elif type(value) is float:
        raise ValueError("INVALID_CONTRACT: float")
    elif isinstance(value, list):
        for item in value:
            _check(item, depth+1)
    elif isinstance(value, dict):
        for k, v in value.items():
            _check(k)
            _check(v, depth+1)
    elif value is not None and type(value) is not bool:
        raise ValueError("INVALID_CONTRACT: value")


def parse_strict(data):
    if not data or len(data) > MAX_FRAME:
        raise ValueError("INVALID_CONTRACT: frame")
    try:
        value = json.loads(data.decode("utf-8", errors="strict"), object_pairs_hook=_pairs,
                           parse_constant=lambda _: (_ for _ in ()).throw(ValueError("nonfinite")))
    except RecursionError as error:
        raise ValueError("INVALID_CONTRACT: depth") from error
    _check(value)
    return value


def canonical(value):
    _check(value)

    def ordered(x):
        if isinstance(x, dict):
            return {k: ordered(x[k]) for k in sorted(x, key=lambda k: k.encode("utf-16be"))}
        if isinstance(x, list):
            return [ordered(v) for v in x]
        return x

    return json.dumps(ordered(value), ensure_ascii=False, separators=(",", ":"), allow_nan=False).encode("utf-8")


def digest(kind, data):
    return {"kind": kind, "schemaVersion": "1", "algorithm": "SHA-256", "hex": hashlib.sha256(data).hexdigest()}


def command_payload_digest(command):
    target = command["targetRef"]
    body = {k: command[k] for k in ("protocolVersion", "schemaVersion", "payloadType", "targetRef", "expectedVersions", "payload")}
    body.update(kind="COMMAND_PAYLOAD", tenantId=target["tenantId"], authorityDomain=target["authorityDomain"])
    return digest("COMMAND_PAYLOAD", canonical(body))


def fingerprint(command):
    payload_digest = command_payload_digest(command)
    if payload_digest != command["payloadDigest"]:
        raise ValueError("INVALID_CONTRACT: payloadDigest")
    body = {k: command[k] for k in ("protocolVersion", "schemaVersion", "deadline", "payloadDigest")}
    body["kind"] = "COMMAND_FINGERPRINT"
    if "correlationRef" in command:
        if command["correlationRef"] is None:
            raise ValueError("INVALID_CONTRACT: null correlationRef")
        body["correlationRef"] = command["correlationRef"]
    return digest("COMMAND_FINGERPRINT", canonical(body))


def validate(command):
    from jsonschema import Draft202012Validator, FormatChecker
    from datetime import datetime
    checker = FormatChecker()

    @checker.checks("date-time", raises=ValueError)
    def instant(value):
        if not isinstance(value, str):
            return True
        datetime.strptime(value, "%Y-%m-%dT%H:%M:%S.%fZ")
        return True

    schema = json.loads((ROOT / "contracts/commands.schema.json").read_text(encoding="utf-8"))
    Draft202012Validator(schema, format_checker=checker).validate(command)
    return fingerprint(command)
