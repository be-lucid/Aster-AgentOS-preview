"""Signed operational acknowledgement of an original B obligation.

This ledger grants no B permission, changes no owner and starts no recovery.
Original disposition commands must independently pass B's current guards.
"""
from contextlib import closing
from datetime import datetime, timezone
from pathlib import Path
import hashlib
import json
import re
import sqlite3

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey


def canonical(value):
    return json.dumps(value, sort_keys=True, separators=(',', ':'), ensure_ascii=False).encode()


def digest(value):
    return hashlib.sha256(value).hexdigest()


class OwnedEscalationClaims:
    def __init__(self, path, escalation_path, authority_database, registration, *, now=None):
        self.path = Path(path)
        self.escalation_path = Path(escalation_path)
        self.authority_database = Path(authority_database)
        self.registration = dict(registration)
        self.now = now
        with closing(sqlite3.connect(self.path)) as db, db:
            db.executescript('''
                CREATE TABLE IF NOT EXISTS claims(
                    escalation_sha256 TEXT PRIMARY KEY, statement TEXT NOT NULL,
                    signature TEXT NOT NULL, receipt TEXT NOT NULL);
                CREATE TRIGGER IF NOT EXISTS claims_no_update BEFORE UPDATE ON claims
                    BEGIN SELECT RAISE(ABORT,'immutable claim'); END;
                CREATE TRIGGER IF NOT EXISTS claims_no_delete BEFORE DELETE ON claims
                    BEGIN SELECT RAISE(ABORT,'immutable claim'); END;
            ''')

    def claim(self, statement, signature):
        raw = self.escalation_path.read_bytes()
        original = json.loads(raw)
        owner = original['ownerAtEnqueue']
        basis = original['authorityBasis']
        obligation = basis.get('ownerObligation', basis.get('owner'))
        expected = dict(version='owned-escalation-claim/1',
            escalationDigest=digest(canonical(original)), escalationFileSha256=digest(raw),
            candidateManifestSha256=original['candidateManifestSha256'],
            checkpointSha256=original['checkpointSha256'], workRef=original['workRef'],
            obligationRef=original['obligationRef'], obligationRevision=str(obligation[3]),
            claimant=owner, nonce=statement.get('nonce'),
            notAfter=original['originalDispositionNotAfter'])
        if (statement != expected or original['state'] != 'OWNED_REVIEW_REQUIRED'
                or self.registration['owner'] != owner
                or obligation[:2] != [original['obligationRef'], owner]
                or not isinstance(statement.get('nonce'),str)
                or not re.fullmatch('[0-9a-f]{64}', statement['nonce'])):
            raise ValueError('ORIGINAL_ESCALATION_SCOPE_REQUIRED')
        from purchase_disposition_slots import _strict_point
        public=bytes.fromhex(self.registration['publicKey']);signed=bytes.fromhex(signature)
        if (len(signed)!=64 or not _strict_point(public) or not _strict_point(signed[:32])
                or int.from_bytes(signed[32:],'little')>=2**252+27742317777372353535851937790883648493):
            raise ValueError('STRICT_ED25519_SIGNATURE_REQUIRED')
        Ed25519PublicKey.from_public_bytes(public).verify(
            signed, b'agentos-owned-escalation-claim/1\0' + canonical(statement))
        encoded = canonical(statement).decode()
        with closing(sqlite3.connect(self.path)) as db, db:
            db.execute('PRAGMA synchronous=FULL')
            db.execute('BEGIN IMMEDIATE')
            found = db.execute('SELECT statement,signature,receipt FROM claims WHERE escalation_sha256=?',
                               (digest(raw),)).fetchone()
            if found:
                if found[:2] != (encoded, signature):
                    raise ValueError('ORIGINAL_ESCALATION_ALREADY_CLAIMED')
                return json.loads(found[2])
            now = self.now() if callable(self.now) else self.now or datetime.now(timezone.utc)
            if now >= datetime.fromisoformat(statement['notAfter'].replace('Z', '+00:00')):
                raise ValueError('ORIGINAL_DISPOSITION_WINDOW_EXPIRED')
            with closing(sqlite3.connect(self.authority_database.resolve().as_uri()+'?mode=ro', uri=True)) as authority:
                current = authority.execute(
                    "SELECT work_id,owner,status,revision FROM obligations WHERE tenant_id='t' AND domain_id='d' AND obligation_id=?",
                    (statement['obligationRef'],)).fetchone()
            if current != (statement['workRef'], owner, obligation[2], obligation[3]):
                raise ValueError('CURRENT_ORIGINAL_B_OBLIGATION_REQUIRED')
            receipt = dict(version='owned-escalation-claim-receipt/1',
                statement=statement, signature=signature,
                claimedAt=now.isoformat(), authority='OPERATIONAL_ACKNOWLEDGEMENT_ONLY',
                bBusinessWrites=0, newExecutionOrQueryPermissions=0)
            db.execute('INSERT INTO claims VALUES(?,?,?,?)',
                       (digest(raw), encoded, signature, canonical(receipt).decode()))
            return receipt
