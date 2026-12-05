"""Private C role selection and read-only signed original financial provenance."""
from contextlib import closing
from datetime import datetime,timezone
from pathlib import Path
import hashlib,json,sqlite3

SCOPE={'tenant','domain','work','owner','account','dimension','unit','reservation','original','meter','recordId'}
GRANT={'principal','obligation_id','allocation_id','scope','source_issuer','not_after'}
ERROR='ORIGINAL_FINANCIAL_AUTHORITY_REQUIRED'

def _need(condition):
    if not condition:raise ValueError(ERROR)

def _instant(value):
    parsed=datetime.strptime(value,'%Y-%m-%dT%H:%M:%S.%fZ')
    _need(parsed.strftime('%Y-%m-%dT%H:%M:%S.%f')[:-3]+'Z'==value)
    return value

def validate_roles(permissions,principals,declarations):
    """Validate explicit private declarations without creating any authority."""
    declarations={} if declarations is None else declarations
    _need(isinstance(declarations,dict) and set(declarations)<=set(permissions))
    for role,granted in permissions.items():
        entries=declarations.get(role,[])
        _need(isinstance(entries,list))
        if 'usage.observe.original' not in granted:
            _need(not entries);continue
        _need(role.startswith('logical:') and 'usage.observe' in granted and role in principals and entries)
        for entry in entries:
            _need(isinstance(entry,dict) and set(entry) in (GRANT,GRANT|{'correction_issuer'}) and entry['principal']==principals[role])
            scope=entry['scope'];_need(isinstance(scope,dict) and set(scope)==SCOPE)
            _need(all(isinstance(v,str) and v and v.isascii() and len(v)<=128 for v in scope.values()))
            _need({'QUERY':'TEST_QUERY_UNITS','PURCHASE':'TEST_CNY_FEN'}.get(scope['dimension'])==scope['unit'])
            _need(all(isinstance(entry[k],str) and entry[k] and len(entry[k])<=128 for k in ('principal','obligation_id','allocation_id')))
            key=entry['source_issuer'];_need(isinstance(key,str) and len(key)==64 and all(c in '0123456789abcdef' for c in key))
            if 'correction_issuer' in entry:
                key=entry['correction_issuer'];_need(isinstance(key,str) and len(key)==64 and all(c in '0123456789abcdef' for c in key) and key!=entry['source_issuer'])
            _instant(entry['not_after'])
    return declarations


def verify_correction_authorization(scope,source_issuer,correction_issuer,envelope,bill,previous_bill,admitted_at=None):
    """Verify the original Source-accepted approval, never issue a correction.

    Source enforces the approval's publication window. Current C separately
    authorizes its potentially late Native adoption; historical reads use the
    actual Native admission time, not the reader's present clock.
    """
    import re
    from purchase_billing import canonical,bill_digest
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
    from cryptography.exceptions import InvalidSignature
    _need(isinstance(correction_issuer,str) and len(correction_issuer)==64 and correction_issuer!=source_issuer)
    _need(set(envelope)=={'statement','signature'});statement=envelope['statement']
    fields={'version','authorizationId','sourceIssuer','scope','previousBillDigest','previousRevision','correctionOf','bill','notBefore','notAfter'}
    _need(set(statement)==fields and statement['version']=='agentos-source-bill-correction/1')
    _need(isinstance(statement['authorizationId'],str) and re.fullmatch(r'[A-Za-z0-9][A-Za-z0-9._:-]{0,127}',statement['authorizationId']) is not None)
    previous=bill_digest(previous_bill)
    _need(statement['scope']==scope and statement['sourceIssuer']==source_issuer and statement['bill']==bill)
    _need(statement['previousBillDigest']==previous and statement['previousRevision']==previous_bill['revision'])
    _need(statement['correctionOf']==dict(billDigest=previous,recordId=previous_bill['recordId'],revision=previous_bill['revision']))
    begin,end=_instant(statement['notBefore']),_instant(statement['notAfter']);_need(begin<end)
    if admitted_at is not None:_need(begin<=_instant(admitted_at))
    try:
        Ed25519PublicKey.from_public_bytes(bytes.fromhex(correction_issuer)).verify(bytes.fromhex(envelope['signature']),b'agentos-source-bill-correction/1\0'+canonical(statement))
    except InvalidSignature as error:raise ValueError(ERROR) from error
    return bill_digest(statement)

def plan(kernel,scope,source_issuer):
    """Return an existing configured role and CAS, or the unchanged legacy path.

    A legacy test/dispatcher without private C metadata grants no new authority;
    its existing RecordUsage still faces native Work authorization.
    """
    if not hasattr(kernel,'tokens') or not hasattr(kernel,'config'):return None
    try:
        from agentos_contracts import parse_strict
        from object_identity import object_id
        from installation_security import assert_private_ancestry,assert_private_path
        path=Path(kernel.config).resolve();assert_private_ancestry(path.parent);assert_private_path(path)
        raw=path.read_bytes();_need(len(raw)<=8*1024*1024);config=parse_strict(raw)
        _need(config['tenant']==scope['tenant'] and config['domain']==scope['domain'])
        database=Path(kernel.database).resolve()
        with closing(sqlite3.connect(database.as_uri()+'?mode=ro',uri=True)) as db:
            db.execute('BEGIN')
            row=db.execute('''SELECT a.allocation_id,a.work_id,a.dimension,a.unit,w.owner FROM reservations r
              JOIN allocations a USING(tenant_id,domain_id,allocation_id)
              JOIN work_items w ON w.tenant_id=a.tenant_id AND w.domain_id=a.domain_id AND w.work_id=a.work_id
              WHERE r.tenant_id=? AND r.domain_id=? AND r.reservation_id=?''',(scope['tenant'],scope['domain'],scope['reservation'])).fetchone()
            _need(row is not None and row[1:]==(scope['work'],scope['dimension'],scope['unit'],scope['owner']))
            obligation=object_id('owner',[scope['work']])
            current=db.execute('SELECT work_id,owner,revision FROM obligations WHERE tenant_id=? AND domain_id=? AND obligation_id=?',(scope['tenant'],scope['domain'],obligation)).fetchone()
            _need(current is not None and current[0]==scope['work'] and type(current[2]) is int and current[2]>=0)
            table=db.execute("SELECT 1 FROM sqlite_schema WHERE type='table' AND name='original_financial_observations59'").fetchone()
            enrolled=table is not None and db.execute('SELECT 1 FROM original_financial_observations59 WHERE tenant_id=? AND domain_id=? AND reservation_id=?',(scope['tenant'],scope['domain'],scope['reservation'])).fetchone() is not None
        now=datetime.now(timezone.utc).strftime('%Y-%m-%dT%H:%M:%S.%f')[:-3]+'Z'
        directive=enrolled;candidates=[]
        for credential in config['credentials']:
            for grant in credential.get('original_financial_authorizations',[]):
                if grant.get('scope')!=scope:continue
                directive=True
                if (grant['principal']!=credential['principal'] or credential['principal']!=current[1]
                        or grant['source_issuer']!=source_issuer or grant['allocation_id']!=row[0] or grant['obligation_id']!=obligation
                        or _instant(grant['not_after'])<=now or credential['not_after']<=now
                        or credential['audience']!='agentos-local-host/1'
                        or not {'usage.observe','usage.observe.original'}<=set(credential['permissions'])
                        or not {'submit','domain'}<=set(credential['methods'])
                        or not {'meters','original-bills'}<=set(credential['witnesses'])):continue
                for role,token in kernel.tokens.items():
                    if (role.startswith('logical:') and credential['logical_client']==role[len('logical:'):]
                            and credential['token_hash']==hashlib.sha256(token.encode()).hexdigest()):
                        candidates.append((role[len('logical:'):],grant.get('correction_issuer')))
        if not directive:return None
        _need(len(candidates)==1)
        ref=dict(tenantId=scope['tenant'],authorityDomain=scope['domain'],objectId=obligation)
        result=dict(role=candidates[0][0],entries=dict(obligation=(obligation,current[2])),obligationRef=ref,obligationRevision=str(current[2]))
        if candidates[0][1] is not None:result['correctionIssuer']=candidates[0][1]
        return result
    except (ValueError,KeyError,TypeError,IndexError,OSError,sqlite3.Error) as error:
        raise RuntimeError(ERROR) from error

def verify_observation(db,scope,issuer,usage,fact,principal,seq,correction_issuer=None):
    """Validate a historical foreign-owner fee without current send authority."""
    try:return _verify_observation(db,scope,issuer,usage,fact,principal,seq,correction_issuer)
    except (ValueError,KeyError,TypeError,IndexError,sqlite3.Error,OverflowError) as error:
        raise ValueError(ERROR) from error


def rejected_original(database,client,command,receipt,*,correction_upgrade=False):
    """A new financial command needs positive, immutable rejection evidence.

    An absent result, transport error, DENIED or a caller-supplied receipt never
    permits this continuation. Neither the old packet nor its receipt changes.
    """
    from agentos_contracts import canonical,fingerprint
    from purchase_billing import bill_digest
    def need(value):
        if not value:raise RuntimeError('ORIGINAL_FINANCIAL_REJECTION_REQUIRED')
    need(command.get('payloadType')=='RecordUsage')
    need(receipt.get('status')=='REJECTED' and receipt.get('requestId')==command['requestId'])
    codes={'VERSION_CONFLICT','DEADLINE_EXCEEDED'}
    if correction_upgrade:codes.update(('ORIGINAL_FINANCIAL_AUTHORITY_REQUIRED','ORIGINAL_CORRECTION_AUTHORITY_REQUIRED'))
    need(receipt.get('error',{}).get('code') in codes)
    need(receipt['error'].get('durableAdmission') is True)
    target=command['targetRef'];args=(target['tenantId'],target['authorityDomain'],client,command['requestId'])
    with closing(sqlite3.connect(Path(database).resolve().as_uri()+'?mode=ro',uri=True)) as db:
        db.execute('BEGIN')
        rows=db.execute('SELECT fingerprint,status,commit_seq,result_body FROM command_results WHERE tenant_id=? AND domain_id=? AND logical_client_id=? AND request_id=?',args).fetchall()
        need(len(rows)==1);digest,status,seq,body=rows[0]
        need(status=='REJECTED' and body==canonical(receipt) and digest==fingerprint(command)['hex'])
        rows=db.execute('SELECT fingerprint,canonical_body,origin,state,commit_seq FROM command_inbox WHERE tenant_id=? AND domain_id=? AND logical_client_id=? AND request_id=?',args).fetchall()
        need(rows==[(digest,canonical(command),'RECEIVED','FINAL',seq)])
        rows=db.execute('SELECT event_index,body FROM facts WHERE tenant_id=? AND domain_id=? AND commit_seq=?',(args[0],args[1],seq)).fetchall()
        need(len(rows)==1 and rows[0][0]==0);fact=json.loads(rows[0][1])
        need(fact['command']==command and fact['result']==receipt)
    return bill_digest(dict(client=client,command=command,receipt=receipt))


def submit_original(service,name,payload,selected,witnesses):
    """Keep one bill intent; link fresh CAS attempts to definite rejections.

    Each attempt still enters Native authorization, signature and normal CAS.
    The same bill revision remains Native-idempotent. This path issues only
    RecordUsage; it cannot replay QUERY admission, EXECUTE or another command.
    """
    from purchase_billing import canonical
    role=selected['role'];client=role;current=name
    for _ in range(128):
        key='command:logical:'+role+':purchase-service-'+current
        known=service.commands.known(key)
        if not known:
            return service.command(role,current,'RecordUsage',payload,selected['entries'],witnesses)
        with closing(sqlite3.connect(service.commands.path)) as db:
            packet,raw=db.execute('SELECT packet,receipt FROM native_rpc WHERE identity=?',(key,)).fetchone()
        try:actor,method,args,original_witnesses=json.loads(packet);command=args['command']
        except (ValueError,KeyError,TypeError) as error:raise RuntimeError('ORIGINAL_FINANCIAL_PACKET_CONFLICT') from error
        correction_upgrade=selected.get('correctionIssuer') is not None and 'original-corrections' in witnesses
        base=lambda value:{k:v for k,v in value.items() if k!='original-corrections'}
        if (actor!='logical:'+role or method!='submit' or not isinstance(command,dict) or command.get('payloadType')!='RecordUsage'
                or command.get('payload')!=payload or not isinstance(original_witnesses,dict) or base(original_witnesses)!=base(witnesses)
                or (original_witnesses!=witnesses and not correction_upgrade)):
            raise RuntimeError('ORIGINAL_FINANCIAL_PACKET_CONFLICT')
        receipt=service.commands.replay(key) if raw is None else json.loads(raw)
        if receipt.get('status')=='COMMITTED':return receipt['result']
        proof=rejected_original(service.manager.kernel.database,client,command,receipt,correction_upgrade=correction_upgrade)
        current='bill-retry-'+proof
    raise RuntimeError('ORIGINAL_FINANCIAL_REJECTION_CHAIN_MAINTENANCE')

def _verify_observation(db,scope,issuer,usage,fact,principal,seq,correction_issuer):
    from purchase_billing import PurchaseBilling,canonical,bill_digest,quantity
    from prepared_query_ownership import committed
    from object_identity import object_id
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
    from cryptography.exceptions import InvalidSignature
    _need(db.in_transaction and isinstance(issuer,str) and len(issuer)==64)
    tenant,domain=scope['tenant'],scope['domain'];args=(tenant,domain,scope['reservation'],quantity(usage['revision']))
    rows=db.execute('SELECT bill_digest,usage_digest,body FROM original_financial_observations59 WHERE tenant_id=? AND domain_id=? AND reservation_id=? AND bill_revision=?',args).fetchall()
    _need(len(rows)==1);bd,ud,raw=rows[0];audit=json.loads(raw)
    _need((raw.encode() if isinstance(raw,str) else raw)==canonical(audit))
    fields={'version','scope','sourceIssuer','envelope','billDigest','usageDigest','principal','obligationRef','obligationRevision','logicalClient','requestId'}
    _need((audit['version']=='59/1' and set(audit)==fields) or (audit['version']=='60/1' and set(audit)==fields|{'correctionIssuer','correctionAuthorization'}))
    _need(audit['scope']==scope and audit['sourceIssuer']==issuer and audit['principal']==principal)
    _need(audit['billDigest']==bd and audit['usageDigest']==ud==bill_digest(usage))
    verifier=object.__new__(PurchaseBilling);verifier.scope=scope;verifier.key=Ed25519PublicKey.from_public_bytes(bytes.fromhex(issuer))
    try:bill,_=PurchaseBilling.verify(verifier,audit['envelope'])
    except InvalidSignature as error:raise ValueError(ERROR) from error
    _need(bill_digest(bill)==bd and {k:usage[k] for k in ('revision','amount','finalFlag')}==dict(revision=bill['revision'],amount=bill['amount'],finalFlag=bill['final']))
    anchor=dict(tenant=tenant,domain=domain);proof=committed(db,anchor,seq,'RecordUsage',principal)
    _need(proof['command']==fact['command'] and proof['result']==fact['result']['result'] and proof['command']['payload']==usage)
    _need(proof['client']==audit['logicalClient'] and proof['command']['requestId']==audit['requestId'])
    if audit['version']=='60/1':
        _need(audit['correctionIssuer']==correction_issuer)
        prior=db.execute('SELECT body FROM usage_observations WHERE tenant_id=? AND domain_id=? AND meter=? AND account=? AND stream=? AND record_id=? AND revision=?',(tenant,domain,scope['meter'],scope['account'],scope['original'],scope['recordId'],quantity(usage['revision'])-1)).fetchall()
        _need(len(prior)==1);prior=json.loads(prior[0][0])
        previous_bill=dict(dimension=scope['dimension'],original=scope['original'],recordId=scope['recordId'],revision=prior['revision'],amount=prior['amount'],final=prior['finalFlag'])
        _need(quantity(bill['amount'])<quantity(previous_bill['amount']))
        verify_correction_authorization(scope,issuer,correction_issuer,audit['correctionAuthorization'],bill,previous_bill,fact['admittedAt'])
    obligation=object_id('owner',[scope['work']]);ref=dict(tenantId=tenant,authorityDomain=domain,objectId=obligation)
    ov=quantity(audit['obligationRevision']);versions=proof['command']['expectedVersions']
    _need(set(versions)=={'domain','obligation'} and audit['obligationRef']==ref and versions['obligation']==dict(ref=ref,revision=str(ov)))
    _need(versions['domain']['ref']==dict(ref,objectId=domain))
    current=db.execute('SELECT work_id,owner,revision FROM obligations WHERE tenant_id=? AND domain_id=? AND obligation_id=?',(tenant,domain,obligation)).fetchone()
    _need(current is not None and current[0]==scope['work'] and current[2]>=ov)
    owner=scope['owner'];at_commit=owner;last_revision=-1;last_seq=-1
    transfers=db.execute('SELECT transfer_id,old_owner,new_owner,receiver_decision_id,old_revision FROM obligation_transfers WHERE tenant_id=? AND domain_id=? AND obligation_id=? ORDER BY old_revision',(tenant,domain,obligation)).fetchall()
    for transfer,old,new,decision,revision in transfers:
        _need(old==owner and type(revision) is int and last_revision<revision<current[2])
        found=db.execute("SELECT commit_seq FROM facts WHERE tenant_id=? AND domain_id=? AND event_index=0 AND json_extract(CAST(body AS TEXT),'$.command.payloadType')='TransferObligation' AND json_extract(CAST(body AS TEXT),'$.result.status')='COMMITTED' AND json_extract(CAST(body AS TEXT),'$.result.result.transferRef.objectId')=?",(tenant,domain,transfer)).fetchall()
        _need(len(found)==1);moved=committed(db,anchor,found[0][0],'TransferObligation')
        _need(moved['seq']>last_seq and moved['command']['expectedVersions']['obligation']==dict(ref=ref,revision=str(revision)))
        _need(moved['command']['payload']==dict(obligationRef=ref,receiverAcceptanceRef=dict(ref,objectId=decision)))
        _need(moved['result']==dict(transferRef=dict(ref,objectId=transfer),newOwnerRef=dict(ref,objectId=new)))
        _need(transfer==object_id('transfer',[moved['client'],moved['command']['requestId']]))
        if moved['seq']<seq:
            _need(revision<ov);at_commit=new
        else:_need(revision>=ov)
        owner=new;last_revision=revision;last_seq=moved['seq']
    _need(owner==current[1] and at_commit==principal)
    return True
