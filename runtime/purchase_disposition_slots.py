"""One-time DEV original-disposition slot finalization, never authorization.

Only an installer-declared empty digest can be filled. The original slot's
path, public key and every other field remain fixed. Already filled slots may
be retained unchanged, never rotated, including after another controller exit.
Core must still recompute the complete basis, current C, deadline and scope.
This helper neither signs proofs nor writes configuration or creates grants.
Formal /2 requires separate real prerequisites: NOT_IMPLEMENTED here.
"""
from datetime import datetime
from pathlib import Path
import hashlib
import json
import re

from kernel_client import canonical

H08 = 'ORIGINAL_DISPOSITION_H08'
RECOVERY = 'ORIGINAL_DISPOSITION_RECOVERY'
LIVE = 'ORIGINAL_DISPOSITION_LIVE_SDK_EXIT'
PURPOSES = frozenset((H08, RECOVERY, LIVE))
GUARANTEES = ['contextFence', 'managedCut', 'originalResult', 'workContinuation']
_HEX = re.compile(r'[0-9a-f]{64}', re.ASCII)
_SIGNATURE = re.compile(r'[0-9a-f]{128}', re.ASCII)
_UINT = re.compile(r'(?:0|[1-9][0-9]*)', re.ASCII)
_UTC = re.compile(r'[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}\.[0-9]{3}Z', re.ASCII)
_SCOPE_REFS = frozenset(('workRef', 'predecessorBindingRef', 'targetProfileRef',
                        'actionRef', 'executeAttemptRef', 'sourceAccountRef',
                        'obligationRef', 'ownerRef', 'recoveryBudgetRef'))
_STATEMENT = frozenset(('version', 'kind', 'scope', 'purpose', 'issuerRef',
                        'proofRef', 'basis', 'enabledFeatures', 'notAfter', 'guarantees'))


class DispositionSlotError(ValueError):
    def __init__(self, code, slot_index=None):
        self.code = code
        self.slot_index = slot_index
        super().__init__(code)


def _require(condition, code):
    if not condition:
        raise DispositionSlotError(code)


def _text(value):
    return isinstance(value, str) and bool(value) and all(ord(c) >= 32 for c in value)


def _matches(pattern, value):
    return isinstance(value, str) and pattern.fullmatch(value) is not None


def _ref(value, tenant, domain):
    return (isinstance(value, dict) and set(value) == {'tenantId', 'authorityDomain', 'objectId'}
            and value['tenantId'] == tenant and value['authorityDomain'] == domain
            and _text(value['objectId']))


def _unique(pairs):
    value = {}
    for key, item in pairs:
        _require(key not in value, 'DISPOSITION_DUPLICATE_JSON_KEY')
        value[key] = item
    return value


def _strict_point(encoded):
    """Canonical Edwards25519 point, excluding the cofactor-eight torsion.

    This is point validation, not a replacement signature implementation.
    OpenSSL's Ed25519 verifier alone accepts identity-key forgeries that Core's
    dalek verify_strict rejects. Reject small-order A and R before delegating
    signature verification. Doubling three times detects every torsion point.
    Decode/addition formulas: RFC 8032 sections 5.1.3 and 5.1.4.
    """
    if len(encoded) != 32:
        return False
    p = 2**255 - 19
    d = -121665 * pow(121666, p-2, p) % p
    packed = int.from_bytes(encoded, 'little')
    y, sign = packed & (2**255-1), packed >> 255
    if y >= p:
        return False
    square = (y*y-1) * pow(d*y*y+1, p-2, p) % p
    x = pow(square, (p+3)//8, p)
    if x*x % p != square:
        x = x * pow(2, (p-1)//4, p) % p
    if x*x % p != square or (x == 0 and sign):
        return False
    if x & 1 != sign:
        x = p-x
    for _ in range(3):
        product = d*x*x*y*y % p
        x, y = (2*x*y * pow(1+product, p-2, p) % p,
                (y*y+x*x) * pow(1-product, p-2, p) % p)
    return (x, y) != (0, 1)


def _statement(statement, slot, tenant, domain, issuer, work, owner, successor_roots):
    _require(isinstance(statement, dict), 'DISPOSITION_STATEMENT_SHAPE')
    if ('formal' in statement or statement.get('scope') == 'FORMAL_DIRECTIONAL_COMBINATION'
            or statement.get('version') == 'v40-original-disposition-proof/2'):
        raise DispositionSlotError('FORMAL_DISPOSITION_NOT_IMPLEMENTED')
    purpose = slot['operation']
    keys = _STATEMENT | ({'recovery'} if 'recovery' in statement else set()) | ({'liveRecovery'} if purpose==LIVE else set())
    _require(set(statement) == keys, 'DISPOSITION_STATEMENT_SHAPE')
    if 'recovery' in statement:
        _require(purpose == RECOVERY and isinstance(statement['recovery'], dict),
                 'DISPOSITION_RECOVERY_SHAPE')
    if purpose==LIVE:
        _require('recovery' not in statement and isinstance(statement.get('liveRecovery'),dict), 'DISPOSITION_LIVE_RECOVERY_SHAPE')
    _require(statement['version'] == 'v40-original-disposition-proof/1'
             and statement['kind'] == 'COMBINATION_QUALIFIED'
             and statement['scope'] == 'DEV_REGISTERED'
             and statement['purpose'] == purpose
             and statement['enabledFeatures'] == []
             and statement['guarantees'] == GUARANTEES, 'DISPOSITION_STATEMENT_SCOPE')
    _require(_ref(statement['issuerRef'], tenant, domain) and statement['issuerRef'] == issuer
             and _ref(statement['proofRef'], tenant, domain), 'DISPOSITION_ISSUER_OR_PROOF_SCOPE')
    utc = statement['notAfter']
    _require(_matches(_UTC, utc), 'DISPOSITION_NATIVE_UTC_REQUIRED')
    try:
        instant = datetime.strptime(utc, '%Y-%m-%dT%H:%M:%S.%fZ')
    except ValueError as error:
        raise DispositionSlotError('DISPOSITION_NATIVE_UTC_REQUIRED') from error
    _require(instant.year >= 1970, 'DISPOSITION_NATIVE_UTC_REQUIRED')
    # UTC syntax only. Expiry/current C must be checked by Core at admission;
    # a local wall clock cannot renew or authorize this original deadline.
    basis = statement['basis']
    _require(isinstance(basis, dict)
             and set(basis) == {'scope', 'installationId', 'writerGeneration', 'senderFence', 'mode'},
             'DISPOSITION_BASIS_SHAPE')
    _require(_text(basis['installationId']) and _matches(_UINT, basis['writerGeneration'])
             and _matches(_UINT, basis['senderFence'])
             and basis['mode'] == ('SERVING' if purpose == H08 else 'RECOVERY_ONLY'),
             'DISPOSITION_BASIS_SCOPE')
    scope = basis['scope']
    successor_keys={'rootBindingRef','predecessorProofDigest'}
    successor=isinstance(scope,dict) and bool(successor_keys & set(scope))
    _require(isinstance(scope, dict)
             and set(scope) == _SCOPE_REFS | {'targetProfileDigest', 'mappedRequestDigest'} | (successor_keys if successor else set()) | ({'successorBindingRef'} if purpose==LIVE else set()),
             'DISPOSITION_SCOPE_SHAPE')
    if successor:
        _require(purpose in (RECOVERY,LIVE) and isinstance(successor_roots,dict)
                 and slot['binding'] in successor_roots
                 and _ref(scope['rootBindingRef'],tenant,domain)
                 and scope['rootBindingRef']==successor_roots[slot['binding']]
                 and _matches(_HEX,scope['predecessorProofDigest']),
                 'DISPOSITION_SUCCESSOR_DECLARATION_REQUIRED')
    if purpose==LIVE:_require(successor and _ref(scope['successorBindingRef'],tenant,domain),'DISPOSITION_SUCCESSOR_DECLARATION_REQUIRED')
    _require(all(_ref(scope[key], tenant, domain) for key in _SCOPE_REFS)
             and all(_matches(_HEX, scope[key]) for key in ('targetProfileDigest', 'mappedRequestDigest')),
             'DISPOSITION_SCOPE_SHAPE')
    _require(scope['workRef'] == work and scope['ownerRef'] == owner
             and scope['predecessorBindingRef']['objectId'] == slot['binding']
             and scope['sourceAccountRef']['objectId'] == slot['source_account_ref'],
             'DISPOSITION_ORIGINAL_SCOPE_MISMATCH')
    _require(issuer != owner, 'DISPOSITION_INDEPENDENT_ISSUER_REQUIRED')


def validate_disposition_slots(before, after, *, tenant_id=None, authority_domain=None,
                               issuer_ref=None, work_ref=None, owner_ref=None,successor_roots=None):
    """Raise DispositionSlotError on incompatibility; success returns None.

    issuer_ref is a trusted installation input, never obtained from the proof.
    work_ref/owner_ref default to this P installation's p/purchase-owner. A
    caller supporting another original Work must supply its trusted fixed refs.
    Unchanged entries (including other v1 proof slots) are preserved, not
    requalified. Every changed entry must be one of the two narrow DEV slots.
    """
    _require(_text(tenant_id) and _text(authority_domain), 'DISPOSITION_TRUSTED_CONTEXT_REQUIRED')
    def fixed_ref(name):
        return dict(tenantId=tenant_id, authorityDomain=authority_domain, objectId=name)
    work = fixed_ref('p') if work_ref is None else work_ref
    owner = fixed_ref('purchase-owner') if owner_ref is None else owner_ref
    _require(all(_ref(r, tenant_id, authority_domain) for r in (issuer_ref, work, owner)),
             'DISPOSITION_TRUSTED_CONTEXT_REQUIRED')
    _require(isinstance(before, list) and isinstance(after, list) and len(before) == len(after),
             'DISPOSITION_PREDECLARED_SLOTS_REQUIRED')
    seen = set()
    for index, (old, new) in enumerate(zip(before, after)):
        try:
            _require(isinstance(old, dict) and isinstance(new, dict), 'DISPOSITION_SLOT_SHAPE')
            identity = (old.get('binding'), old.get('operation'))
            _require(all(_text(x) for x in identity) and identity not in seen,
                     'DISPOSITION_DUPLICATE_OR_INVALID_SLOT')
            seen.add(identity)
            if canonical(old) == canonical(new):
                continue
            _require(old.get('operation') in PURPOSES, 'DISPOSITION_PREDECLARED_PURPOSE_REQUIRED')
            _require(old.get('formal_disposition') is None, 'FORMAL_DISPOSITION_NOT_IMPLEMENTED')
            required = {'binding', 'operation', 'manifest_path', 'manifest_sha256',
                        'issuer_public_key_hex', 'source_account_ref'}
            _require(required <= set(old), 'DISPOSITION_SLOT_SHAPE')
            _require(old['manifest_sha256'] == '' and _matches(_HEX, new.get('manifest_sha256')),
                     'DISPOSITION_ONCE_FINALIZE_ONLY')
            _require(canonical({k: v for k, v in old.items() if k != 'manifest_sha256'})
                     == canonical({k: v for k, v in new.items() if k != 'manifest_sha256'}),
                     'DISPOSITION_FIXED_SLOT_CHANGED')
            _require(_text(old['manifest_path']) and _text(old['source_account_ref'])
                     and _matches(_HEX, old['issuer_public_key_hex']), 'DISPOSITION_SLOT_SHAPE')
            raw = Path(old['manifest_path']).read_bytes()
            _require(hashlib.sha256(raw).hexdigest() == new['manifest_sha256'], 'DISPOSITION_MANIFEST_DIGEST')
            envelope = json.loads(raw, object_pairs_hook=_unique)
            _require(isinstance(envelope, dict) and set(envelope) == {'statement', 'signature'},
                     'DISPOSITION_ENVELOPE_SHAPE')
            _require(_matches(_SIGNATURE, envelope['signature']), 'DISPOSITION_SIGNATURE_SHAPE')
            _statement(envelope['statement'], old, tenant_id, authority_domain, issuer_ref, work, owner,successor_roots)
            public_key = bytes.fromhex(old['issuer_public_key_hex'])
            signature = bytes.fromhex(envelope['signature'])
            _require(_strict_point(public_key) and _strict_point(signature[:32])
                     and int.from_bytes(signature[32:], 'little') < 2**252+27742317777372353535851937790883648493,
                     'DISPOSITION_STRICT_ED25519_REQUIRED')
            from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
            from cryptography.exceptions import InvalidSignature
            message = b'agentos-recovery/1\0'+hashlib.sha256(canonical(envelope['statement'])).digest()
            try:
                Ed25519PublicKey.from_public_bytes(public_key).verify(signature, message)
            except InvalidSignature as error:
                raise DispositionSlotError('DISPOSITION_INVALID_SIGNATURE') from error
        except DispositionSlotError as error:
            error.slot_index = index
            raise
        except (ValueError, KeyError, TypeError, OSError, UnicodeError, RecursionError) as error:
            raise DispositionSlotError('DISPOSITION_INVALID_EVIDENCE', index) from error


def disposition_slots_verdict(before, after, **trusted_context):
    """Structured diagnostic. compatible never means a grant or qualification."""
    try:
        validate_disposition_slots(before, after, **trusted_context)
    except DispositionSlotError as error:
        return dict(compatible=False, reason=error.code, slotIndex=error.slot_index,
                    scope='DEV_SLOT_COMPATIBILITY_ONLY', formal='NOT_IMPLEMENTED')
    return dict(compatible=True, reason='COMPATIBLE', slotIndex=None,
                scope='DEV_SLOT_COMPATIBILITY_ONLY', formal='NOT_IMPLEMENTED')


def disposition_slots_compatible(before, after, **trusted_context):
    return disposition_slots_verdict(before, after, **trusted_context)['compatible']
