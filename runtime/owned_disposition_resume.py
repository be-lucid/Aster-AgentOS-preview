"""Signed operational continuations; no B ownership or permission is granted.

The owner signs original byte hashes and predeath-pinned collector evidence.
Accepting the same envelope only reads its receipt. The execution entry point
separately consumes an exclusive resume-start intent before opening a writer.
"""
from contextlib import closing
from datetime import datetime, timezone
from pathlib import Path
import json
import re
import sqlite3

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
from owned_escalation_claim import canonical, digest


def read(path):
    return json.loads(Path(path).read_bytes())


def file_sha(path):
    return digest(Path(path).read_bytes())


def close_permit(preclose, session):
    """Operational coordination only; no B authority or new send is granted."""
    return dict(version='manual-original-close-permit/1',precloseSha256=digest(canonical(preclose)),
        sessionSha256=digest(canonical(session)),closeNonce=preclose['closeNonce'],collectorPinnedAllActorsBeforeClose=True,
        actorPins={role:dict(identity=json.loads(canonical(actor)),liveAtPin=True,handlePinnedBeforeActorExit=True)
            for role,actor in session['actors'].items()})


def resume_paths(manual, sequence):
    """The first resume's existing paths remain byte-for-byte compatible."""
    manual=Path(manual)
    if type(sequence) is not int or sequence not in (1,2,3,4,5,6,7,8,9):
        raise ValueError('EXPLICIT_RESUME_SEQUENCE_REQUIRED')
    if sequence==1:
        return dict(root=manual,start=manual/'resume-start.json',session=manual/'resume-session.json',
            cut=manual/'resume-cut-ready.json',exits=manual/'resume-crash-exits.json',actual=manual/'actual-resume-exits.json',
            stdout=manual/'manual-resume.stdout',stderr=manual/'manual-resume.stderr',before=manual,
            prepared=manual/'resume-prepared-result.json')
    root=manual/'resume-chain'/f'{sequence:06d}'
    return dict(root=root,start=root/'start.json',session=root/('delivery-session.json' if sequence>=4 else 'session.json'),cut=root/'cut-ready.json',
        exits=root/'crash-exits.json',actual=root/'actual-exits.json',stdout=root/'stdout',stderr=root/'stderr',before=root/'before',
        prepared=root/'prepared-result.json',closed=root/'prepared-closed-result.json',
        preclose=root/'preclose-ready.json',permit=root/'close-permit.json',delivery=root/'delivery-session.json',
        delivery_prepared=root/'prepared-delivery-result.json')


def resume_receipt(manual, sequence):
    with closing(sqlite3.connect((Path(manual)/'resumes.db').resolve().as_uri()+'?mode=ro',uri=True)) as db:
        if sequence==1:
            rows=db.execute('SELECT receipt FROM resumes').fetchall()
        else:
            rows=db.execute('SELECT receipt FROM resume_chain WHERE sequence=?',(sequence,)).fetchall()
    if len(rows)!=1:
        raise RuntimeError('EXACT_PREVIOUS_RESUME_RECEIPT_REQUIRED')
    return json.loads(rows[0][0])


def closed_settlement(manual, authorization):
    """Read the rc3 original; later delivery metadata never substitutes for it."""
    sequence=authorization['explicitResumes'];anchor=authorization
    if type(sequence) is not int or sequence not in (4,5,6,7,8,9):
        raise RuntimeError('ORIGINAL_CLOSED_RESULT_BYTES_REQUIRED')
    while anchor['explicitResumes']>4:
        previous=resume_receipt(manual,anchor['explicitResumes']-1)
        if (previous['explicitResumes']!=anchor['explicitResumes']-1
                or digest(canonical(previous))!=anchor['statement']['previousReceiptSha256']):
            raise RuntimeError('ORIGINAL_CLOSED_RESULT_BYTES_REQUIRED')
        anchor=previous
    paths=resume_paths(manual,3);statement=anchor['statement']
    if (file_sha(paths['closed'])!=statement['previousPreparedResultSha256']
            or file_sha(paths['actual'])!=statement['previousActualExitsSha256']
            or file_sha(paths['session'])!=statement['previousSessionSha256']):
        raise RuntimeError('ORIGINAL_CLOSED_RESULT_BYTES_REQUIRED')
    return read(paths['closed']),read(paths['session']),anchor


def delivery_result(closed, authorization, session_sha256):
    result=json.loads(canonical(closed))
    result.update(settlementAuthorization=closed['resumeAuthorization'],settlementExplicitResumes=3,
        resumeAuthorization=authorization,explicitResumes=authorization['explicitResumes'],
        deliveryMode='ORIGINAL_CLOSED_RESULT_ONLY',deliverySessionSha256=session_sha256)
    return result


def original_cached_receipts(commands):
    receipts=[]
    with closing(sqlite3.connect(Path(commands).resolve().as_uri()+'?mode=ro',uri=True)) as db:
        if db.execute('SELECT count(*) FROM native_rpc').fetchone()[0]!=3:
            raise RuntimeError('ORIGINAL_RECEIPTS_NOT_ALL_CACHED')
        for name in ('observe','bill-PURCHASE','bill-QUERY'):
            row=db.execute('SELECT receipt FROM native_rpc WHERE identity=?',('command:logical:purchase-owner:manual-original-'+name,)).fetchone()
            if row is None or row[0] is None:
                raise RuntimeError('ORIGINAL_RECEIPTS_NOT_ALL_CACHED')
            receipt=json.loads(row[0])
            if receipt.get('status')!='COMMITTED':raise RuntimeError('ORIGINAL_RECEIPTS_NOT_ALL_CACHED')
            receipts.append(receipt)
    return receipts


def verify_original_native_commands(commands, authority_database):
    """Join every known local packet to B's original bytes before launch.

    A local NULL receipt can hide a native commit. The initial prefix
    snapshot cannot protect packets first created by a later worker.
    Missing B rows do not prove non-occurrence: a pending original remains
    untouched for B to judge on exact replay under its original deadline.
    """
    def raw(value):
        return value.encode('utf-8') if isinstance(value,str) else bytes(value)
    with closing(sqlite3.connect(Path(commands).resolve().as_uri()+'?mode=ro',uri=True)) as local,closing(
            sqlite3.connect(Path(authority_database).resolve().as_uri()+'?mode=ro',uri=True)) as authority:
        local.execute('BEGIN');authority.execute('BEGIN')
        for packet,cached in local.execute('SELECT packet,receipt FROM native_rpc'):
            role,method,args,witnesses=json.loads(packet)
            command=args['command'];request=command['requestId']
            identity=('t','d',role[len('logical:'):],request)
            inbox=authority.execute('SELECT fingerprint,canonical_body,origin,state,commit_seq FROM command_inbox '
                'WHERE tenant_id=? AND domain_id=? AND logical_client_id=? AND request_id=?',identity).fetchone()
            result=authority.execute('SELECT fingerprint,status,commit_seq,result_body,retired FROM command_results '
                'WHERE tenant_id=? AND domain_id=? AND logical_client_id=? AND request_id=?',identity).fetchone()
            if inbox is None and result is None:
                if cached is not None:
                    raise RuntimeError('ORIGINAL_NATIVE_B_RESULT_REQUIRED')
                continue
            if (inbox is None or inbox[1] is None or raw(inbox[1])!=canonical(command)
                    or inbox[2]!='RECEIVED'):
                raise RuntimeError('ORIGINAL_NATIVE_B_COMMAND_BYTES_REQUIRED')
            if result is None:
                if cached is not None or inbox[3]!='PENDING' or inbox[4] is not None:
                    raise RuntimeError('ORIGINAL_NATIVE_B_RESULT_REQUIRED')
                continue
            body=raw(result[3]);receipt=json.loads(body)
            if (inbox[3]!='FINAL' or inbox[4]!=result[2] or inbox[0]!=result[0] or result[4]!=0
                    or receipt.get('requestId')!=request or receipt.get('status')!=result[1]
                    or canonical(receipt)!=body
                    or (cached is not None and canonical(json.loads(cached))!=body)):
                raise RuntimeError('ORIGINAL_NATIVE_B_RESULT_REQUIRED')


def verify(registration, statement, signature, domain):
    from purchase_disposition_slots import _strict_point
    public = bytes.fromhex(registration['publicKey'])
    signed = bytes.fromhex(signature)
    if (len(signed) != 64 or not _strict_point(public) or not _strict_point(signed[:32])
            or int.from_bytes(signed[32:], 'little') >= 2**252+27742317777372353535851937790883648493):
        raise ValueError('STRICT_ED25519_SIGNATURE_REQUIRED')
    Ed25519PublicKey.from_public_bytes(public).verify(signed, domain + canonical(statement))


def original_claim(root, registration):
    """Read and independently verify the original signed receipt, without writes."""
    root = Path(root)
    outbox = root/'controller/bootstrap-supervisor/escalation.json'
    original = read(outbox)
    with closing(sqlite3.connect((root/'controller/owned-disposition/claims.db').resolve().as_uri()+'?mode=ro', uri=True)) as db:
        rows = db.execute('SELECT statement,signature,receipt FROM claims WHERE escalation_sha256=?', (file_sha(outbox),)).fetchall()
    if len(rows) != 1:
        raise RuntimeError('RESUME_ORIGINAL_CLAIM_REQUIRED')
    encoded, signature, raw = rows[0]
    statement, receipt = json.loads(encoded), json.loads(raw)
    obligation = original['authorityBasis']['ownerObligation']
    expected = dict(version='owned-escalation-claim/1', escalationDigest=digest(canonical(original)),
        escalationFileSha256=file_sha(outbox), candidateManifestSha256=original['candidateManifestSha256'],
        checkpointSha256=original['checkpointSha256'], workRef=original['workRef'], obligationRef=original['obligationRef'],
        obligationRevision=str(obligation[3]), claimant=original['ownerAtEnqueue'], nonce=statement.get('nonce'),
        notAfter=original['originalDispositionNotAfter'])
    if (statement != expected or registration['owner'] != statement['claimant']
            or original['state'] != 'OWNED_REVIEW_REQUIRED'
            or receipt.get('statement') != statement or receipt.get('signature') != signature
            or receipt.get('authority') != 'OPERATIONAL_ACKNOWLEDGEMENT_ONLY'
            or receipt.get('bBusinessWrites') != 0 or receipt.get('newExecutionOrQueryPermissions') != 0):
        raise RuntimeError('RESUME_ORIGINAL_SIGNED_CLAIM_REQUIRED')
    verify(registration, statement, signature, b'agentos-owned-escalation-claim/1\0')
    return original, receipt


def validate_exits(session, exits):
    actors = session.get('actors', {})
    if (session.get('sourceCreationState') != 'CREATED'
            or set(actors) != {'manualController', 'WRITER', 'SOURCE'}
            or session.get('sourceLaunches') != [actors.get('SOURCE')]
            or exits.get('version') != 'manual-original-exits/1'
            or exits.get('sessionSha256') != digest(canonical(session))
            or exits.get('writerGeneration') != session.get('writerGeneration')
            or exits.get('originalPopenWaitCompleted') is not True
            or set(exits.get('actors', {})) != set(actors)):
        raise RuntimeError('RESUME_ORIGINAL_CREATED_SOURCE_EXITS_REQUIRED')
    for role, identity in actors.items():
        evidence = exits['actors'][role]
        if (not str(identity.get('pid', '')).isdigit() or int(identity['pid']) <= 0
                or not str(identity.get('creationTime', '')).isdigit()
                or any(evidence.get(k) != v for k, v in identity.items())
                or evidence.get('waitCompleted') is not True
                or evidence.get('handlePinnedBeforeParentDeath') is not True
                or type(evidence.get('exitCode')) is not int or evidence['exitCode'] == 259):
            raise RuntimeError('RESUME_ORIGINAL_PINNED_ACTOR_EXIT_REQUIRED:'+role)


class OwnedDispositionResumes:
    def __init__(self, path, case_root, registration, *, now=None):
        self.path, self.root = Path(path), Path(case_root).resolve()
        self.registration, self.now = dict(registration), now
        if self.path.resolve() != self.root/'controller/owned-disposition/resumes.db':
            raise RuntimeError('RESUME_LEDGER_SCOPE_REQUIRED')
        with closing(sqlite3.connect(self.path)) as db, db:
            db.executescript('''CREATE TABLE IF NOT EXISTS resumes(
                original_start_sha256 TEXT PRIMARY KEY,statement TEXT NOT NULL,
                signature TEXT NOT NULL,receipt TEXT NOT NULL);
                CREATE TRIGGER IF NOT EXISTS resumes_no_update BEFORE UPDATE ON resumes
                    BEGIN SELECT RAISE(ABORT,'immutable resume'); END;
                CREATE TRIGGER IF NOT EXISTS resumes_no_delete BEFORE DELETE ON resumes
                    BEGIN SELECT RAISE(ABORT,'immutable resume'); END;
                CREATE TABLE IF NOT EXISTS resume_chain(sequence INTEGER PRIMARY KEY,
                    previous_receipt_sha256 TEXT UNIQUE NOT NULL,statement TEXT NOT NULL,
                    signature TEXT NOT NULL,receipt TEXT NOT NULL);
                CREATE TRIGGER IF NOT EXISTS resume_chain_no_update BEFORE UPDATE ON resume_chain
                    BEGIN SELECT RAISE(ABORT,'immutable resume chain'); END;
                CREATE TRIGGER IF NOT EXISTS resume_chain_no_delete BEFORE DELETE ON resume_chain
                    BEGIN SELECT RAISE(ABORT,'immutable resume chain'); END;''')

    def accept(self, statement, signature):
        if (not isinstance(statement, dict) or statement.get('version') not in ('owned-original-resume/1','owned-original-resume/2','owned-original-resume/3','owned-original-resume/4','owned-original-resume/5','owned-original-resume/6','owned-original-resume/7','owned-original-resume/8','owned-original-resume/9')
                or statement.get('claimant') != self.registration['owner']
                or not isinstance(statement.get('nonce'), str)
                or not re.fullmatch('[0-9a-f]{64}', statement['nonce'])):
            raise ValueError('RESUME_SIGNED_SCOPE_REQUIRED')
        chained=statement['version']!='owned-original-resume/1'
        if chained:
            self._chain_limit(statement)
        verify(self.registration,statement,signature,b'agentos-'+statement['version'].encode()+b'\0')
        encoded = canonical(statement).decode()
        with closing(sqlite3.connect(self.path)) as db, db:
            db.execute('PRAGMA synchronous=FULL')
            db.execute('BEGIN IMMEDIATE')
            if chained:
                prior=db.execute('SELECT statement,signature,receipt FROM resume_chain WHERE sequence=?',(statement['sequence'],)).fetchone()
                if prior:
                    if prior[:2] != (encoded,signature):
                        raise RuntimeError('EXPLICIT_ORIGINAL_RESUME_ALREADY_ACCEPTED')
                    return json.loads(prior[2])
                receipt=self._validate_chain(statement,signature,db)
                db.execute('INSERT INTO resume_chain VALUES(?,?,?,?,?)',(statement['sequence'],statement['previousReceiptSha256'],
                    encoded,signature,canonical(receipt).decode()))
                return receipt
            # An exact duplicate reads a receipt, including after expiry. It does
            # not imply a second execution or bypass resume-start.json.
            prior = db.execute('SELECT statement,signature,receipt FROM resumes').fetchall()
            if prior:
                if len(prior) == 1 and prior[0][:2] == (encoded, signature):
                    return json.loads(prior[0][2])
                raise RuntimeError('EXPLICIT_ORIGINAL_RESUME_ALREADY_ACCEPTED')
            receipt = self._validate(statement, signature)
            db.execute('INSERT INTO resumes VALUES(?,?,?,?)',
                (statement['startSha256'], encoded, signature, canonical(receipt).decode()))
            return receipt

    def _validate(self, statement, signature):
        root, manual = self.root, self.root/'controller/owned-disposition'
        original, claim = original_claim(root, self.registration)
        checkpoint = Path(original['checkpoint']).resolve()
        saved = read(checkpoint)
        if (checkpoint.parent != root/'controller/checkpoints'
                or file_sha(checkpoint) != original['checkpointSha256']
                or Path(saved['hostConfig']['managerRoot']).resolve() != root
                or Path(saved['hostConfig']['database']).resolve() != root/'authority/b.db'
                or saved['candidateManifestSha256'] != original['candidateManifestSha256']):
            raise RuntimeError('RESUME_ORIGINAL_CHECKPOINT_CANDIDATE_REQUIRED')
        from installation_manifest import pinned_manifest
        pinned_manifest(saved['candidateManifest'],saved['candidateManifestSha256'])
        start, session, exits = (read(manual/name) for name in ('start.json','manual-session.json','manual-crash-exits.json'))
        expected = dict(version='owned-original-resume/1', claimSha256=digest(canonical(claim)),
            claimsFileSha256=file_sha(manual/'claims.db'), startSha256=file_sha(manual/'start.json'),
            sessionSha256=file_sha(manual/'manual-session.json'), commandsSha256=file_sha(manual/'commands.db'),
            exitReceiptSha256=file_sha(manual/'manual-crash-exits.json'),
            candidateManifestSha256=original['candidateManifestSha256'], checkpointSha256=original['checkpointSha256'],
            writerGeneration=session['writerGeneration'], workRef=original['workRef'], obligationRef=original['obligationRef'],
            obligationRevision=claim['statement']['obligationRevision'], claimant=original['ownerAtEnqueue'],
            nonce=statement['nonce'], notAfter=original['originalDispositionNotAfter'])
        if (statement != expected or start != dict(version='manual-original-start/1', claimSha256=expected['claimSha256'],
                checkpointSha256=expected['checkpointSha256'], automaticRestarts=0, manualStarts=1)
                or session.get('version') != 'manual-original-session/1'
                or any(session.get(k) != expected[k] for k in ('claimSha256','startSha256','checkpointSha256','candidateManifestSha256'))
                or int(session['writerGeneration']) <= int(saved['writerGeneration'])
                or (manual/'result.json').exists()):
            raise RuntimeError('RESUME_ORIGINAL_START_SCOPE_REQUIRED')
        validate_exits(session, exits)
        self._policy(saved, original, checkpoint)
        now = self.now() if callable(self.now) else self.now or datetime.now(timezone.utc)
        until = datetime.fromisoformat(expected['notAfter'].replace('Z','+00:00'))
        credentials = root/'authority/credentials.json'
        if credentials.exists():
            from controller_recovery import credential_scope_digest
            config = read(credentials)
            scope = credential_scope_digest(config)
            if (scope != session.get('credentialScopeDigest')
                    or scope not in {saved.get('credentialScopeDigest'),saved.get('pendingCredentialScopeDigest')}):
                raise RuntimeError('RESUME_ORIGINAL_CREDENTIAL_SCOPE_REQUIRED')
            credential_until = min(datetime.fromisoformat(c['not_after'].replace('Z','+00:00')) for c in config['credentials'])
            if credential_until.isoformat() != datetime.fromisoformat(session['credentialNotAfter'].replace('Z','+00:00')).isoformat():
                raise RuntimeError('RESUME_ORIGINAL_CREDENTIAL_WINDOW_REQUIRED')
            until = min(until, credential_until)
        if now >= until:
            raise RuntimeError('ORIGINAL_DISPOSITION_WINDOW_EXPIRED')
        obligation = original['authorityBasis']['ownerObligation']
        with closing(sqlite3.connect((root/'authority/b.db').as_uri()+'?mode=ro', uri=True)) as authority:
            current = authority.execute("SELECT work_id,owner,status,revision FROM obligations WHERE tenant_id='t' AND domain_id='d' AND obligation_id=?",
                (expected['obligationRef'],)).fetchone()
        if current != (expected['workRef'], expected['claimant'], obligation[2], obligation[3]):
            raise RuntimeError('CURRENT_ORIGINAL_B_OBLIGATION_REQUIRED')
        return dict(version='owned-original-resume-receipt/1', statement=statement, signature=signature,
            acceptedAt=now.isoformat(), authority='OPERATIONAL_CONTINUATION_ONLY', explicitResumes=1,
            manualStarts=1, automaticRestarts=0, newExecutionOrQueryPermissions=0, bBusinessWrites=0)

    def _chain_limit(self, statement):
        declaration=self.registration.get('resumeChain')
        if (not isinstance(declaration,dict) or declaration not in (
                    {'version':'owned-original-resume/2','maxExplicitResumes':2},
                    {'version':'owned-original-resume/3','maxExplicitResumes':3},
                    {'version':'owned-original-resume/4','maxExplicitResumes':4},
                    {'version':'owned-original-resume/5','maxExplicitResumes':5},
                    {'version':'owned-original-resume/6','maxExplicitResumes':6},
                    {'version':'owned-original-resume/7','maxExplicitResumes':7},
                    {'version':'owned-original-resume/8','maxExplicitResumes':8},
                    {'version':'owned-original-resume/9','maxExplicitResumes':9})
                or type(declaration.get('maxExplicitResumes')) is not int
                or type(statement.get('sequence')) is not int or statement['sequence'] not in (2,3,4,5,6,7,8,9)
                or statement['sequence']>declaration['maxExplicitResumes']
                or statement['version']!='owned-original-resume/'+str(statement['sequence'])):
            raise RuntimeError('PINNED_EXPLICIT_RESUME_CHAIN_LIMIT_REQUIRED')

    def _validate_chain(self, statement, signature, db):
        root,manual=self.root,self.root/'controller/owned-disposition'
        original,claim=original_claim(root,self.registration)
        checkpoint=Path(original['checkpoint']).resolve();saved=read(checkpoint)
        if (checkpoint.parent!=root/'controller/checkpoints' or file_sha(checkpoint)!=original['checkpointSha256']
                or Path(saved['hostConfig']['managerRoot']).resolve()!=root
                or Path(saved['hostConfig']['database']).resolve()!=root/'authority/b.db'
                or saved['candidateManifestSha256']!=original['candidateManifestSha256']):
            raise RuntimeError('RESUME_ORIGINAL_CHECKPOINT_CANDIDATE_REQUIRED')
        from installation_manifest import pinned_manifest
        pinned_manifest(saved['candidateManifest'],saved['candidateManifestSha256'])
        sequence=statement['sequence']
        rows=db.execute('SELECT statement,signature,receipt FROM resumes').fetchall()
        chain=db.execute('SELECT sequence,statement,signature,receipt FROM resume_chain ORDER BY sequence').fetchall()
        if len(rows)!=1 or [row[0] for row in chain]!=list(range(2,sequence)):
            raise RuntimeError('EXACT_PREVIOUS_RESUME_RECEIPT_REQUIRED')
        first=json.loads(rows[0][0]);first_receipt=json.loads(rows[0][2])
        self._receipt_matches(1,first,rows[0][1],first_receipt)
        self._first_original_bytes(manual,first)
        scope=dict(claimSha256=digest(canonical(claim)),claimsFileSha256=file_sha(manual/'claims.db'),
            startSha256=file_sha(manual/'start.json'),candidateManifestSha256=original['candidateManifestSha256'],
            checkpointSha256=original['checkpointSha256'],workRef=original['workRef'],obligationRef=original['obligationRef'],
            obligationRevision=claim['statement']['obligationRevision'],claimant=original['ownerAtEnqueue'],
            notAfter=original['originalDispositionNotAfter'])
        if (any(first.get(k)!=v for k,v in scope.items())
                or read(manual/'start.json')!=dict(version='manual-original-start/1',claimSha256=scope['claimSha256'],
                    checkpointSha256=scope['checkpointSha256'],automaticRestarts=0,manualStarts=1)
                or (manual/'result.json').exists()):
            raise RuntimeError('EXACT_PREVIOUS_RESUME_CHAIN_SCOPE_REQUIRED')
        previous_statement,previous_receipt=first,first_receipt
        prefix=manual/'commands-before-resume.db'
        for number,encoded,old_signature,raw in chain:
            old_statement,old_receipt=json.loads(encoded),json.loads(raw)
            self._receipt_matches(number,old_statement,old_signature,old_receipt)
            before=resume_paths(manual,number)['before']
            expected=self._chain_statement(number,scope,previous_receipt,manual,before/'commands.db',old_statement.get('nonce'))
            if old_statement!=expected:
                raise RuntimeError('EXACT_PREVIOUS_RESUME_CHAIN_SCOPE_REQUIRED')
            old_session,old_exits=self._previous_scope(manual,number-1,scope,previous_statement,previous_receipt)
            if number==3:self._result_ready(manual,scope,previous_receipt,old_session,old_exits)
            if number==4:self._result_closed(manual,previous_receipt,old_session,old_exits)
            if number in (5,6,7,8,9):self._delivery_ready(manual,previous_receipt,old_session,old_exits)
            self._chain_snapshot(before,old_statement)
            self._commands_preserved(prefix,before/'commands.db')
            prefix=before/'commands.db'
            previous_statement,previous_receipt=old_statement,old_receipt
        expected=self._chain_statement(sequence,scope,previous_receipt,manual,manual/'commands.db',statement['nonce'])
        if statement!=expected:
            raise RuntimeError('EXACT_PREVIOUS_RESUME_CHAIN_SCOPE_REQUIRED')
        session,exits=self._previous_scope(manual,sequence-1,scope,previous_statement,previous_receipt)
        self._commands_preserved(prefix,manual/'commands.db')
        self._native_authority_commands(manual/'commands.db')
        if sequence==3:
            self._result_ready(manual,scope,previous_receipt,session,exits)
        if sequence==4:
            self._result_closed(manual,previous_receipt,session,exits)
        if sequence in (5,6,7,8,9):
            self._delivery_ready(manual,previous_receipt,session,exits)
        now=self._chain_current_authority(original,saved,checkpoint,session)
        return dict(version='owned-original-resume-receipt/'+str(sequence),sequence=sequence,statement=statement,signature=signature,
            acceptedAt=now.isoformat(),authority='OPERATIONAL_CONTINUATION_ONLY',explicitResumes=sequence,
            manualStarts=1,automaticRestarts=0,newExecutionOrQueryPermissions=0,bBusinessWrites=0)

    def _receipt_matches(self, sequence, statement, signature, receipt):
        if (receipt.get('statement')!=statement or receipt.get('signature')!=signature
                or receipt.get('version')!='owned-original-resume-receipt/'+str(sequence)
                or (sequence>1 and receipt.get('sequence')!=sequence)
                or receipt.get('authority')!='OPERATIONAL_CONTINUATION_ONLY'
                or receipt.get('explicitResumes')!=sequence or receipt.get('manualStarts')!=1
                or receipt.get('automaticRestarts')!=0 or receipt.get('newExecutionOrQueryPermissions')!=0
                or receipt.get('bBusinessWrites')!=0):
            raise RuntimeError('PREVIOUS_SIGNED_OPERATIONAL_RECEIPT_REQUIRED')
        if sequence>1:self._chain_limit(statement)
        verify(self.registration,statement,signature,b'agentos-owned-original-resume/'+str(sequence).encode()+bytes([0]))

    def _chain_statement(self, sequence, scope, previous, manual, commands, nonce):
        paths=resume_paths(manual,sequence-1);session=read(paths['session'])
        expected=dict(scope,version='owned-original-resume/'+str(sequence),sequence=sequence,
            previousReceiptSha256=digest(canonical(previous)),previousStartSha256=file_sha(paths['start']),
            previousSessionSha256=file_sha(paths['session']),previousCommandsSha256=file_sha(commands),
            previousExitReceiptSha256=file_sha(paths['exits']),
            writerGeneration=session['settlementWriterGeneration'] if sequence in (5,6,7,8,9) else session['writerGeneration'],nonce=nonce)
        if sequence==3:
            expected.update(previousPreparedResultSha256=file_sha(paths['prepared']),previousCutReceiptSha256=file_sha(paths['cut']))
        if sequence==4:
            expected.update(previousPreparedResultSha256=file_sha(paths['closed']),previousCutReceiptSha256=file_sha(paths['cut']),
                previousActualExitsSha256=file_sha(paths['actual']),previousPrecloseReceiptSha256=file_sha(paths['preclose']),
                previousClosePermitSha256=file_sha(paths['permit']))
        if sequence in (5,6,7,8,9):
            expected.update(previousPreparedResultSha256=file_sha(paths['delivery_prepared']),previousCutReceiptSha256=file_sha(paths['cut']))
        return expected

    def _previous_scope(self, manual, sequence, scope, statement, receipt):
        if sequence in (4,5,6,7,8):return self._previous_delivery_scope(manual,statement,receipt,sequence)
        paths=resume_paths(manual,sequence);start,session,exits=(read(paths[k]) for k in ('start','session','exits'))
        expected=dict(version='manual-original-resume-start/'+str(sequence),resumeReceiptSha256=digest(canonical(receipt)),
            explicitResumes=sequence,automaticRestarts=0,manualStarts=1)
        if sequence>1:expected['sequence']=sequence
        if (start!=expected or session.get('version')!='manual-original-session/1'
                or any(session.get(k)!=scope[k] for k in ('claimSha256','startSha256','candidateManifestSha256','checkpointSha256'))
                or int(session['writerGeneration'])<=int(statement['writerGeneration'])
                or (sequence>1 and (session.get('resumeSequence')!=sequence
                    or session.get('resumeStartSha256')!=file_sha(paths['start'])
                    or session.get('resumeReceiptSha256')!=digest(canonical(receipt))))):
            raise RuntimeError('EXACT_PREVIOUS_RESUME_CHAIN_SCOPE_REQUIRED')
        validate_exits(session,exits)
        return session,exits

    def _previous_delivery_scope(self, manual, statement, receipt, sequence):
        paths=resume_paths(manual,sequence);start,session,exits=(read(paths[k]) for k in ('start','session','exits'))
        closed,settlement,anchor=closed_settlement(manual,receipt)
        expected=dict(version='manual-original-resume-start/'+str(sequence),sequence=sequence,resumeReceiptSha256=digest(canonical(receipt)),
            explicitResumes=sequence,automaticRestarts=0,manualStarts=1)
        if (start!=expected or session.get('version')!='manual-original-delivery-session/1'
                or session.get('resumeSequence')!=sequence or session.get('resumeReceiptSha256')!=digest(canonical(receipt))
                or session.get('resumeStartSha256')!=file_sha(paths['start']) or session.get('deliveryMode')!='ORIGINAL_CLOSED_RESULT_ONLY'
                or session.get('originalActorLifecycle')!='CREATED_THEN_EXITED'
                or session.get('originalSessionSha256')!=anchor['statement']['previousSessionSha256']
                or session.get('originalActualExitsSha256')!=anchor['statement']['previousActualExitsSha256']
                or session.get('settlementWriterGeneration')!=closed['writerGeneration']
                or any(session.get(k)!=settlement.get(k) for k in ('credentialScopeDigest','credentialNotAfter'))
                or session.get('newWriterProcesses')!=0 or session.get('newSourceProcesses')!=0
                or set(session.get('actors',{}))!={'manualController'} or 'sourceCreationState' in session):
            raise RuntimeError('ORIGINAL_DELIVERY_MANUAL_SESSION_REQUIRED')
        if (exits.get('version')!='manual-original-delivery-crash/1' or exits.get('sessionSha256')!=file_sha(paths['session'])
                or exits.get('actorLifecycle')!='DELIVERY_MANUAL_ONLY' or exits.get('originalActorLifecycle')!='CREATED_THEN_EXITED'
                or exits.get('settlementActualExitsSha256')!=closed['actualExitsSha256']
                or exits.get('originalPopenWaitCompleted') is not True or set(exits.get('actors',{}))!={'manualController'}
                or exits.get('newWriterProcesses')!=0 or exits.get('newSourceProcesses')!=0 or 'sourceCreationState' in exits):
            raise RuntimeError('ORIGINAL_DELIVERY_MANUAL_EXIT_REQUIRED')
        identity=session['actors']['manualController'];actor=exits['actors']['manualController']
        if (not str(identity.get('pid','')).isdigit() or int(identity['pid'])<=0 or not str(identity.get('creationTime','')).isdigit()
                or any(actor.get(k)!=v for k,v in identity.items()) or actor.get('waitCompleted') is not True
                or actor.get('handlePinnedBeforeParentDeath') is not True or actor.get('creationHandleMatched') is not True
                or type(actor.get('exitCode')) is not int or actor['exitCode']==259):
            raise RuntimeError('ORIGINAL_DELIVERY_MANUAL_EXIT_REQUIRED')
        return session,exits

    def _chain_snapshot(self, before, statement):
        sources=[('commands.db','previousCommandsSha256'),('claims.db','claimsFileSha256'),
                ('original-start.json','startSha256'),('previous-start.json','previousStartSha256'),
                ('previous-session.json','previousSessionSha256'),('previous-exits.json','previousExitReceiptSha256'),
                ('previous-receipt.json','previousReceiptSha256')]
        if statement['sequence']>=3:
            sources.extend([('previous-prepared-result.json','previousPreparedResultSha256'),('previous-cut-ready.json','previousCutReceiptSha256')])
        if statement['sequence']==4:
            sources.extend([('previous-actual-exits.json','previousActualExitsSha256'),('previous-preclose-ready.json','previousPrecloseReceiptSha256'),
                ('previous-close-permit.json','previousClosePermitSha256')])
        for name,field in sources:
            if file_sha(before/name)!=statement[field]:
                raise RuntimeError('PREVIOUS_SIGNED_ORIGINAL_BYTES_REQUIRED:'+name)

    def _result_ready(self, manual, scope, previous, session, exits):
        paths=resume_paths(manual,2);ready=read(paths['cut']);prepared=read(paths['prepared'])
        if (ready.get('cut')!='result-ready-before-delivery' or ready.get('sessionSha256')!=file_sha(paths['session'])
                or ready.get('preparedResultSha256')!=file_sha(paths['prepared'])
                or ready.get('allOriginalReceiptsCached') is not True or ready.get('resultWritten') is not False
                or exits.get('cut')!=ready):
            raise RuntimeError('ORIGINAL_PREPARED_RESULT_CUT_REQUIRED')
        self._result_facts(manual,previous,session,prepared,2)

    def _result_facts(self, manual, previous, session, prepared, sequence):
        _,claim=original_claim(self.root,self.registration)
        expected=dict(version='manual-original-disposition/1',state='ORIGINAL_EFFECT_AND_FEES_SETTLED',claim=claim,
            writerGeneration=session['writerGeneration'],mode='RECOVERY_ONLY',automaticRestarts=0,manualStarts=1,
            explicitResumes=sequence,newExecuteOrQuery=0,p5='NOT_ATTEMPTED',resumeAuthorization=previous)
        receipts=original_cached_receipts(manual/'commands.db')
        with closing(sqlite3.connect((self.root/'authority/b.db').as_uri()+'?mode=ro',uri=True)) as db:
            allocations=[list(row) for row in db.execute("SELECT dimension,approved,charged,outstanding FROM allocations WHERE work_id='p' ORDER BY dimension")]
        if (any(prepared.get(k)!=v for k,v in expected.items()) or prepared.get('receipts')!=receipts
                or allocations!=[['PURCHASE',24,21,0],['QUERY',4,2,0]] or prepared.get('allocations')!=allocations):
            raise RuntimeError('ORIGINAL_PREPARED_RESULT_FACTS_REQUIRED')

        with closing(sqlite3.connect((manual/'commands.db').as_uri()+'?mode=ro',uri=True)) as db:
            usages=[json.loads(db.execute('SELECT packet FROM native_rpc WHERE identity=?',('command:logical:purchase-owner:manual-original-bill-'+dimension,)).fetchone()[0])[2]['command']['payload'] for dimension in ('PURCHASE','QUERY')]
        if (not isinstance(prepared.get('bills'),list) or len(prepared['bills'])!=2
                or any(any(bill.get(k)!=usage[v] for k,v in [('recordId','recordId'),('revision','revision'),('amount','amount'),('final','finalFlag')])
                    for bill,usage in zip(prepared['bills'],usages))):
            raise RuntimeError('ORIGINAL_PREPARED_RESULT_FACTS_REQUIRED')

    def _result_closed(self, manual, previous, session, exits):
        paths=resume_paths(manual,3)
        preclose,permit,actual,ready,prepared=(read(paths[k]) for k in ('preclose','permit','actual','cut','closed'))
        payload=dict(prepared);payload.pop('actualExitsSha256',None)
        if (preclose.get('version')!='manual-original-preclose/1' or preclose.get('cut')!='actors-closed-before-delivery'
                or preclose.get('sessionSha256')!=file_sha(paths['session'])
                or not isinstance(preclose.get('closeNonce'),str) or not re.fullmatch('[0-9a-f]{64}',preclose['closeNonce'])
                or preclose.get('preparedPayloadSha256')!=digest(canonical(payload))
                or preclose.get('allOriginalReceiptsCached') is not True or preclose.get('resultWritten') is not False
                or preclose.get('actorLifecycle')!='CREATED_LIVE' or permit!=close_permit(preclose,session)):
            raise RuntimeError('ORIGINAL_PREPIN_CLOSE_PERMIT_REQUIRED')
        expected=dict(version='manual-original-closed-cut/1',cut='actors-closed-before-delivery',sessionSha256=file_sha(paths['session']),
            precloseSha256=file_sha(paths['preclose']),closePermitSha256=file_sha(paths['permit']),actualExitsSha256=file_sha(paths['actual']),
            preparedResultSha256=file_sha(paths['closed']),allOriginalReceiptsCached=True,resultWritten=False,
            actorLifecycle='CREATED_THEN_EXITED',manualStillLive=True,childrenExitedNormally=True)
        if (ready!=expected or exits.get('cut')!=ready or prepared.get('actualExitsSha256')!=file_sha(paths['actual'])
                or exits.get('actorLifecycle')!='CREATED_THEN_EXITED_BEFORE_MANUAL_DEATH'
                or exits.get('sourceCreationState')!='CREATED' or exits.get('sourceLaunches')!=session['sourceLaunches']
                or any(exits.get(k)!=expected[k] for k in ('precloseSha256','closePermitSha256','actualExitsSha256'))):
            raise RuntimeError('ORIGINAL_CLOSED_LIFECYCLE_REQUIRED')
        if set(actual)!={'writer','source'}:raise RuntimeError('ORIGINAL_CLOSED_ACTOR_NORMAL_EXIT_REQUIRED')
        for name,role in [('writer','WRITER'),('source','SOURCE')]:
            original=actual[name];pinned=exits['actors'][role]
            if (any(original.get(k)!=session['actors'][role][k] for k in ('pid','creationTime'))
                    or original.get('originalPopenWaitCompleted') is not True or type(original.get('exitCode')) is not int
                    or original['exitCode']!=0 or pinned.get('exitCode')!=0 or pinned.get('collectorTerminated') is not False):
                raise RuntimeError('ORIGINAL_CLOSED_ACTOR_NORMAL_EXIT_REQUIRED')
        if any(v.get('liveAtPin') is not True or v.get('handlePinnedBeforeActorExit') is not True for v in exits['actors'].values()):
            raise RuntimeError('ORIGINAL_PREPIN_CLOSE_PERMIT_REQUIRED')
        self._result_facts(manual,previous,session,prepared,3)

    def _delivery_ready(self, manual, previous, session, exits):
        paths=resume_paths(manual,previous['explicitResumes']);closed,settlement,anchor=closed_settlement(manual,previous)
        ready=read(paths['cut'])
        expected=dict(version='manual-original-delivery-cut/1',cut='delivery-ready-before-delivery',sessionSha256=file_sha(paths['session']),
            preparedResultSha256=file_sha(paths['delivery_prepared']),deliveryMode='ORIGINAL_CLOSED_RESULT_ONLY',
            originalActorLifecycle='CREATED_THEN_EXITED',settlementActualExitsSha256=closed['actualExitsSha256'],
            manualStillLive=True,resultWritten=False,newWriterProcesses=0,newSourceProcesses=0)
        if (ready!=expected or exits.get('cut')!=ready
                or paths['delivery_prepared'].read_bytes()!=canonical(delivery_result(closed,previous,file_sha(paths['session'])))):
            raise RuntimeError('ORIGINAL_DELIVERY_PREPARED_RESULT_REQUIRED')

    def _first_original_bytes(self, manual, first):
        for name,field in [('commands-before-resume.db','commandsSha256'),('claims-before-resume.db','claimsFileSha256'),
                ('manual-session-before-resume.json','sessionSha256'),('start-before-resume.json','startSha256'),
                ('manual-crash-exits-before-resume.json','exitReceiptSha256')]:
            if file_sha(manual/name)!=first.get(field):
                raise RuntimeError('PREVIOUS_SIGNED_ORIGINAL_BYTES_REQUIRED:'+name)

    def _commands_preserved(self, before, current):
        def packets(path):
            with closing(sqlite3.connect(Path(path).resolve().as_uri()+'?mode=ro',uri=True)) as journal:
                return {key:(packet,receipt) for key,packet,receipt in journal.execute('SELECT identity,packet,receipt FROM native_rpc')}
        old,new=packets(before),packets(current)
        for key,(packet,receipt) in old.items():
            if key not in new or new[key][0]!=packet or (receipt is not None and new[key][1]!=receipt):
                raise RuntimeError('PREVIOUS_ORIGINAL_NATIVE_PACKET_CHANGED')
        expected={'manual-original-observe':'ObserveEffect','manual-original-bill-PURCHASE':'RecordUsage','manual-original-bill-QUERY':'RecordUsage'}
        for key,(packet,_) in new.items():
            value=json.loads(packet);command=value[2].get('command',{}) if isinstance(value,list) and len(value)==4 else {}
            request=command.get('requestId')
            if (request not in expected or value[:2]!=['logical:purchase-owner','submit']
                    or key!='command:logical:purchase-owner:'+request or command.get('payloadType')!=expected[request]):
                raise RuntimeError('ORIGINAL_DISPOSITION_NATIVE_COMMANDS_ONLY')

    def _native_authority_commands(self, commands):
        return verify_original_native_commands(commands,self.root/'authority/b.db')

    def _chain_current_authority(self, original, saved, checkpoint, session):
        self._policy(saved,original,checkpoint)
        now=self.now() if callable(self.now) else self.now or datetime.now(timezone.utc)
        until=datetime.fromisoformat(original['originalDispositionNotAfter'].replace('Z','+00:00'))
        credentials=self.root/'authority/credentials.json'
        if credentials.exists():
            from controller_recovery import credential_scope_digest
            config=read(credentials);scope=credential_scope_digest(config)
            if scope!=session.get('credentialScopeDigest') or scope not in {saved.get('credentialScopeDigest'),saved.get('pendingCredentialScopeDigest')}:
                raise RuntimeError('RESUME_ORIGINAL_CREDENTIAL_SCOPE_REQUIRED')
            credential_until=min(datetime.fromisoformat(c['not_after'].replace('Z','+00:00')) for c in config['credentials'])
            if credential_until!=datetime.fromisoformat(session['credentialNotAfter'].replace('Z','+00:00')):
                raise RuntimeError('RESUME_ORIGINAL_CREDENTIAL_WINDOW_REQUIRED')
            until=min(until,credential_until)
        if now>=until:raise RuntimeError('ORIGINAL_DISPOSITION_WINDOW_EXPIRED')
        obligation=original['authorityBasis']['ownerObligation']
        with closing(sqlite3.connect((self.root/'authority/b.db').as_uri()+'?mode=ro',uri=True)) as authority:
            current=authority.execute("SELECT work_id,owner,status,revision FROM obligations WHERE tenant_id='t' AND domain_id='d' AND obligation_id=?",
                (original['obligationRef'],)).fetchone()
        if current!=(original['workRef'],original['ownerAtEnqueue'],obligation[2],obligation[3]):
            raise RuntimeError('CURRENT_ORIGINAL_B_OBLIGATION_REQUIRED')
        return now

    def _policy(self, saved, original, checkpoint):
        from controller_restart_policy import RestartBudget
        budget = object.__new__(RestartBudget)
        budget.path = self.root/'controller/restart-policy.db'
        with closing(sqlite3.connect(budget.path.as_uri()+'?mode=ro', uri=True)) as db:
            budget.delays = tuple(json.loads(db.execute('SELECT body FROM policy WHERE id=1').fetchone()[0]))
            budget.scope = json.loads(db.execute('SELECT body FROM restart_scope WHERE id=1').fetchone()[0])
        state = budget.snapshot()
        if (budget.delays != (.2,1,5)
                or set(budget.scope) != {'checkpointRoot','candidateManifestSha256'}
                or Path(budget.scope['checkpointRoot']).resolve() != checkpoint.parent
                or budget.scope['candidateManifestSha256'] != original['candidateManifestSha256']
                or state != original['restartPolicy'] or state != saved['recoveryPolicyAnchor']
                or state['allowedRestarts'] != 3 or state['deniedRequests'] != 1 or not state['stopped']):
            raise RuntimeError('RESUME_ORIGINAL_AUTOMATIC_STOP_REQUIRED')
