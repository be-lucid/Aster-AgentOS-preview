"""Bind the fixed Source signing identity to its original private SQLite ledger."""
from contextlib import closing, contextmanager
import msvcrt
import os
from pathlib import Path
import sqlite3

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.serialization import Encoding, NoEncryption, PrivateFormat, PublicFormat
from installation_security import assert_secret_path, atomic_write_secret


@contextmanager
def _initialization_lock(root):
    leaf = root / '.source-identity.lock'
    if not os.path.lexists(leaf):
        try:
            atomic_write_secret(leaf, b'0', create_only=True)
        except FileExistsError:
            pass
    assert_secret_path(leaf)
    with leaf.open('r+b') as stream:
        msvcrt.locking(stream.fileno(), msvcrt.LK_LOCK, 1)
        try:
            yield
        finally:
            stream.seek(0)
            msvcrt.locking(stream.fileno(), msvcrt.LK_UNLCK, 1)


def _read_key(path):
    assert_secret_path(path)
    with path.open('rb') as stream:
        raw = stream.read(33)
    if len(raw) != 32:
        raise RuntimeError('SOURCE_ORIGINAL_SIGNING_KEY_REQUIRED')
    return Ed25519PrivateKey.from_private_bytes(raw)


def _open_identity(root):
    database = root / 'source.db'
    active = root / 'receipt-signing.key'
    pending = root / '.receipt-signing.pending'
    sidecars = [database.with_name(database.name + suffix) for suffix in ('-wal', '-shm', '-journal')]
    for leaf in [database, active, pending, *sidecars]:
        if os.path.lexists(leaf):
            assert_secret_path(leaf)
    if not database.exists() and (active.exists() or any(p.exists() for p in sidecars)):
        raise RuntimeError('SOURCE_ORIGINAL_DATABASE_REQUIRED')
    if active.exists() and pending.exists():
        raise RuntimeError('SOURCE_AMBIGUOUS_SIGNING_IDENTITY')
    if not active.exists() and not pending.exists():
        if database.exists():
            raise RuntimeError('SOURCE_ORIGINAL_SIGNING_KEY_REQUIRED')
        raw = Ed25519PrivateKey.generate().private_bytes(Encoding.Raw, PrivateFormat.Raw, NoEncryption())
        atomic_write_secret(pending, raw, create_only=True)

    key = _read_key(active if active.exists() else pending)
    public = key.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw).hex()
    identity = (public, os.path.normcase(str(root)))
    if not database.exists():
        # Publish a complete first SQLite image. Until the final key rename, a
        # stopped initialization can resume but no Source can produce receipts.
        with closing(sqlite3.connect(':memory:')) as db:
            db.execute('CREATE TABLE source_signing_identity(singleton INTEGER PRIMARY KEY CHECK(singleton=1),'
                       'public_key TEXT NOT NULL, state_path TEXT NOT NULL)')
            db.execute('INSERT INTO source_signing_identity VALUES(1,?,?)', identity)
            db.commit()
            atomic_write_secret(database, db.serialize(), create_only=True)
    try:
        with closing(sqlite3.connect(database.as_uri() + '?mode=ro', uri=True)) as db:
            db.execute('PRAGMA trusted_schema=OFF')
            table = db.execute("SELECT type FROM sqlite_schema WHERE name='source_signing_identity'").fetchone()
            if table != ('table',):
                raise RuntimeError('SOURCE_LEDGER_IDENTITY_REQUIRED')
            saved = db.execute('SELECT public_key,state_path FROM source_signing_identity WHERE singleton=1').fetchone()
    except sqlite3.DatabaseError as error:
        raise RuntimeError('SOURCE_LEDGER_IDENTITY_REQUIRED') from error
    if saved != identity:
        raise RuntimeError('SOURCE_LEDGER_SIGNING_IDENTITY_MISMATCH')
    if not active.exists():
        # On Windows rename refuses an existing destination. Moving the sole
        # pending leaf removes the right to recreate a database after activation.
        pending.rename(active)
    return key, public


def original_signer(root):
    root = Path(root).resolve()
    with _initialization_lock(root):
        return _open_identity(root)
