"""Lossless PSP to native time conversion; never truncate microseconds.

An interval is trusted host input, not a client assertion or a clock proof.
Passing check_interval does not bridge the check-to-CreateProcess gap (F03).
"""
from datetime import datetime, timezone
import re

_UTC=re.compile(r'[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}(?:\.[0-9]{1,6})?Z',re.ASCII)


def _instant(value):
    if not isinstance(value,str) or _UTC.fullmatch(value) is None:
        raise ValueError('INVALID_PSP_TIME')
    try:instant=datetime.fromisoformat(value[:-1]+'+00:00')
    except ValueError as error:raise ValueError('INVALID_PSP_TIME') from error
    if instant<datetime(1970,1,1,tzinfo=timezone.utc):
        raise ValueError('NATIVE_TIME_RANGE_UNSUPPORTED')
    return instant


def exact_native_instant(value):
    instant=_instant(value)
    if instant.microsecond%1000:
        raise ValueError('NATIVE_TIME_PRECISION_UNSUPPORTED')
    return instant.isoformat(timespec='milliseconds').replace('+00:00','Z')


def check_interval(issued,expires,lower,upper):
    issued,expires,lower,upper=map(_instant,(issued,expires,lower,upper))
    if not issued<=lower<=upper<expires:
        raise ValueError('TRUSTED_TIME_INTERVAL_OUTSIDE_COMMAND_WINDOW')
