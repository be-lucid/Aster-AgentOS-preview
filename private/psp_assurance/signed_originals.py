"""Detached original verification for the private PSP intake seam.

Keys, detached originals and the bounded clock are trusted host inputs. No
signature field is added to PSP wire objects. This does not compare native B
heads or establish external issuer registration, freshness or independence.
"""
from dataclasses import dataclass
import hashlib
import json
import re
from types import MappingProxyType

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
from conformance.wire import canonicalize
from native_time import check_interval
from psp_assurance_intake import VerifiedArtifact

SIGNING_CONTEXT=b'agentos-psp-authenticated-original/1\0'
_SHA=re.compile(r'sha256:[0-9a-f]{64}',re.ASCII)
_FIELDS={'version','contentDigest','authorityRef','role','purpose','policyDigest','notBefore','notAfter'}


@dataclass(frozen=True)
class AuthorityKey:
    authority_ref:str
    role:str
    purposes:frozenset
    policy_digest:str
    public_key:bytes


def _object(pairs):
    result={}
    for key,value in pairs:
        if key in result:raise ValueError('DUPLICATE_ORIGINAL_FIELD')
        result[key]=value
    return result


def _canonical_object(raw):
    if type(raw) is not bytes or not 0<len(raw)<=256*1024:
        raise ValueError('INVALID_ORIGINAL_BYTES')
    try:
        value=json.loads(raw,object_pairs_hook=_object)
        if not isinstance(value,dict) or canonicalize(value)!=raw:raise ValueError('NONCANONICAL_ORIGINAL')
        return value
    except (UnicodeError,RecursionError) as error:raise ValueError('INVALID_ORIGINAL_BYTES') from error


class SignedOriginalVerifier:
    def __init__(self,authorities,originals,*,clock_interval,verification_kind='TEST_ONLY'):
        if verification_kind not in ('TEST_ONLY','EXTERNAL_ADAPTER') or not callable(clock_interval):
            raise ValueError('INVALID_TRUSTED_VERIFIER_CONFIGURATION')
        keys={}
        for authority in authorities:
            if (not isinstance(authority,AuthorityKey)
                    or not isinstance(authority.authority_ref,str) or not authority.authority_ref
                    or not isinstance(authority.role,str) or not authority.role
                    or type(authority.purposes) is not frozenset or not authority.purposes
                    or any(not isinstance(p,str) or not p for p in authority.purposes)
                    or not isinstance(authority.policy_digest,str) or _SHA.fullmatch(authority.policy_digest) is None
                    or type(authority.public_key) is not bytes or len(authority.public_key)!=32):
                raise ValueError('INVALID_AUTHORITY_KEY')
            for purpose in authority.purposes:
                key=(authority.authority_ref,authority.role,purpose,authority.policy_digest)
                if key in keys:raise ValueError('AMBIGUOUS_AUTHORITY_KEY')
                keys[key]=Ed25519PublicKey.from_public_bytes(authority.public_key)
        stored={}
        for pin,raw in originals.items():
            if not isinstance(pin,str) or _SHA.fullmatch(pin) is None:raise ValueError('INVALID_ORIGINAL_DIGEST')
            envelope=_canonical_object(raw)
            if (set(envelope)!={'statement','signature'} or not isinstance(envelope['statement'],dict)
                    or set(envelope['statement'])!=_FIELDS
                    or not all(isinstance(value,str) for value in envelope['statement'].values())
                    or envelope['statement']['version']!='psp-authenticated-original/1'
                    or envelope['statement']['contentDigest']!=pin
                    or not isinstance(envelope['signature'],str)
                    or re.fullmatch('[0-9a-f]{128}',envelope['signature'],re.ASCII) is None):
                raise ValueError('INVALID_SIGNED_ORIGINAL')
            stored[pin]=raw
        self._keys=MappingProxyType(keys);self._originals=MappingProxyType(stored)
        self._clock_interval=clock_interval;self._kind=verification_kind

    def __call__(self,raw,expected):
        _canonical_object(raw)
        if (not isinstance(expected,dict) or set(expected)!={'digest','authority_ref','role','purpose','policy_digest'}
                or not all(isinstance(value,str) for value in expected.values())):
            raise ValueError('INVALID_EXPECTED_ORIGINAL')
        pin='sha256:'+hashlib.sha256(raw).hexdigest()
        if expected['digest']!=pin:raise ValueError('ORIGINAL_CONTENT_CHANGED')
        envelope_raw=self._originals.get(pin)
        key=self._keys.get(tuple(expected[name] for name in ('authority_ref','role','purpose','policy_digest')))
        if envelope_raw is None or key is None:raise ValueError('ORIGINAL_TRUST_NOT_REGISTERED')
        envelope=_canonical_object(envelope_raw);body=envelope['statement']
        for field,name in [('contentDigest','digest'),('authorityRef','authority_ref'),('role','role'),
                           ('purpose','purpose'),('policyDigest','policy_digest')]:
            if body[field]!=expected[name]:raise ValueError('ORIGINAL_AUTHORITY_CONTEXT_CHANGED')
        try:key.verify(bytes.fromhex(envelope['signature']),SIGNING_CONTEXT+canonicalize(body))
        except InvalidSignature as error:raise ValueError('ORIGINAL_SIGNATURE_INVALID') from error
        interval=self._clock_interval()
        if not isinstance(interval,tuple) or len(interval)!=2:raise ValueError('TRUSTED_CLOCK_INTERVAL_REQUIRED')
        check_interval(body['notBefore'],body['notAfter'],*interval)
        return VerifiedArtifact(pin,expected['authority_ref'],expected['role'],expected['purpose'],expected['policy_digest'],self._kind,
                                body['notBefore'],body['notAfter'],
                                'sha256:'+hashlib.sha256(envelope_raw).hexdigest(),
                                'sha256:'+hashlib.sha256(key.public_bytes_raw()).hexdigest())
