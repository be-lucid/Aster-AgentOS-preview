"""Explicit current-liability adoption of a signed, already completed QUERY."""
from contextlib import closing
from datetime import datetime,timezone
from pathlib import Path
import hashlib,json,sqlite3

SCOPE={'tenant','domain','work','owner','account','action','original','query','parametersDigest'}
GRANT={'principal','obligation_id','scope','source_issuer','not_after'}
ERROR='ORIGINAL_EFFECT_AUTHORITY_REQUIRED'

def need(value):
    if not value:raise ValueError(ERROR)

def instant(value):
    parsed=datetime.strptime(value,'%Y-%m-%dT%H:%M:%S.%fZ')
    need(parsed.strftime('%Y-%m-%dT%H:%M:%S.%f')[:-3]+'Z'==value);return value

def validate_roles(permissions,principals,declarations):
    declarations={} if declarations is None else declarations
    need(isinstance(declarations,dict) and set(declarations)<=set(permissions))
    for role,permissions_for_role in permissions.items():
        entries=declarations.get(role,[]);need(isinstance(entries,list))
        if 'effect.observe.original' not in permissions_for_role:need(not entries);continue
        need(role.startswith('logical:') and role in principals and 'effect.observe' in permissions_for_role and entries)
        for entry in entries:
            need(isinstance(entry,dict) and set(entry) in (GRANT,GRANT|{'receipt_version'}) and entry['principal']==principals[role])
            need(entry.get('receipt_version','1') in ('1','2'))
            scope=entry['scope'];need(isinstance(scope,dict) and set(scope)==SCOPE)
            need(all(isinstance(v,str) and v and v.isascii() and len(v)<=128 for v in scope.values()))
            for k in ('source_issuer',):need(isinstance(entry[k],str) and len(entry[k])==64 and all(c in '0123456789abcdef' for c in entry[k]))
            need(len(scope['parametersDigest'])==64 and all(c in '0123456789abcdef' for c in scope['parametersDigest']))
            need(all(isinstance(entry[k],str) and entry[k] and entry[k].isascii() and len(entry[k])<=128 for k in ('principal','obligation_id')))
            instant(entry['not_after'])
    return declarations

def scope_for_profile(profile):
    from purchase_billing import canonical
    source=profile['services']['PURCHASE']['scope']
    return dict({k:source[k] for k in ('tenant','domain','work','owner','account')},action='p-action',original=source['original'],query=profile['services']['QUERY']['scope']['original'],parametersDigest=hashlib.sha256(canonical(profile['expectedParameters'])).hexdigest())

def plan(kernel,profile,query):
    """Read current private C and one B snapshot; never create a grant."""
    if not hasattr(kernel,'tokens') or not hasattr(kernel,'config'):return None
    from agentos_contracts import parse_strict
    from installation_security import assert_private_ancestry,assert_private_path
    from purchase_billing_scope import validate_installation_profile,verify_query_original
    path=Path(kernel.config).absolute();assert_private_ancestry(path.parent);assert_private_path(path)
    database=Path(kernel.database).absolute();assert_private_ancestry(database.parent);assert_private_path(database)
    raw=path.read_bytes();need(len(raw)<=8*1024*1024);config=parse_strict(raw)
    directed=any('effect.observe.original' in x['permissions'] or x.get('original_effect_authorizations') for x in config['credentials'])
    if not directed:return None
    validate_installation_profile(profile);verify_query_original(profile,query,kernel.database)
    scope=scope_for_profile(profile);need(scope['query']==query['task'])
    need(config['tenant']==scope['tenant'] and config['domain']==scope['domain'])
    now=datetime.now(timezone.utc).strftime('%Y-%m-%dT%H:%M:%S.%f')[:-3]+'Z'
    with closing(sqlite3.connect(Path(kernel.database).resolve().as_uri()+'?mode=ro',uri=True)) as db:
        db.execute('BEGIN')
        owner,status,revision=db.execute('SELECT owner,status,revision FROM obligations WHERE tenant_id=? AND domain_id=? AND obligation_id=?',(scope['tenant'],scope['domain'],'owner:'+scope['work'])).fetchone()
        action_revision=db.execute('SELECT revision FROM actions WHERE tenant_id=? AND domain_id=? AND action_id=?',(scope['tenant'],scope['domain'],scope['action'])).fetchone()[0]
        need(type(revision) is int and type(action_revision) is int and 0<=revision<=9223372036854775807 and 0<=action_revision<=9223372036854775807)
        # Host removes formal issuers without a live formal-issue credential,
        # even when an adapter's formal registration has active=false.
        formal={r['formal_disposition']['issuer'] for r in config.get('reference_qualifications',[]) if r.get('formal_disposition') is not None}
        formal.update(r['issuerRef'] for r in config.get('adapter_qualifications',[]) if r.get('formalRegistration') is not None)
        if owner in formal:need(any(c['principal']==owner and c['audience']=='agentos-local-host/1' and c['not_after']>now and 'qualification.issue.formal' in c['permissions'] for c in config['credentials']))
        candidates=[]
        for role,token in kernel.tokens.items():
            if not role.startswith('logical:'):continue
            digest=hashlib.sha256(token.encode()).hexdigest()
            # Match the Host's FIRST valid token selection before permissions.
            first=next((c for c in config['credentials'] if c['token_hash']==digest and c['audience']=='agentos-local-host/1' and c['not_after']>now),None)
            for credential in ([] if first is None else [first]):
                if not (credential['token_hash']==digest and credential['principal']==owner and credential['logical_client']==role[len('logical:'):] and credential['audience']=='agentos-local-host/1' and credential['not_after']>now and {'effect.observe','effect.observe.original'}<=set(credential['permissions']) and {'domain','submit','request'}<=set(credential['methods']) and {'source','original-effects'}<=set(credential['witnesses'])):continue
                # Match Native cardinality before checking full scope/expiry.
                # An expired or foreign-issuer grant for the same QUERY is still
                # ambiguous to Native and cannot authorize a read-only shortcut.
                grants=[g for g in credential.get('original_effect_authorizations',[]) if g['principal']==owner and g['obligation_id']=='owner:'+scope['work'] and all(g['scope'].get(k)==scope[k] for k in ('tenant','domain','work','action','query'))]
                if len(grants)==1:
                    g=grants[0]
                    if g['scope']!=scope or g['source_issuer']!=profile['sourceIssuer'] or instant(g['not_after'])<=now:continue
                    version=g.get('receipt_version','1');need(version in ('1','2'))
                    from purchase_billing import canonical
                    candidates.append((role[len('logical:'):],version,hashlib.sha256(canonical(credential)).hexdigest()))
        need(len(candidates)==1)
    return dict(role=candidates[0][0],principal=owner,receiptVersion=candidates[0][1],scope=scope,authorizationFingerprint=candidates[0][2],configurationDigest=hashlib.sha256(raw).hexdigest(),entries=dict(action=(scope['action'],action_revision),obligation=('owner:'+scope['work'],revision)))

def verify_envelope(profile,scope,observation,envelope,receipt_version='1'):
    from purchase_billing import canonical
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
    from cryptography.exceptions import InvalidSignature
    need(isinstance(envelope,dict) and set(envelope)=={'statement','signature'})
    need(receipt_version in ('1','2'));protocol='agentos-source-query-effect/'+receipt_version
    statement=envelope['statement'];fields={'version','scope','receipt'}|({'queryReceiptFinal'} if receipt_version=='2' else set())
    need(set(statement)==fields and statement['version']==protocol and statement['scope']==scope)
    if receipt_version=='2':need(statement['queryReceiptFinal'] is True)
    receipt=statement['receipt'];need(isinstance(receipt,dict))
    if receipt.get('state')=='COMMITTED':
        need(set(receipt)=={'state','orderId','amount','quoteRevision'})
        expected=dict(receipt,knowledge='CONFIRMED',businessKey=profile['businessKey'],parametersDigest=scope['parametersDigest'])
    else:
        need(receipt_version=='2' and set(receipt)=={'state','code'} and (receipt==dict(state='UNKNOWN',code='NOT_FOUND') or receipt['state']=='REJECTED' and receipt['code'] in ('SOURCE_CONDITION_FAILED','BUSINESS_CONFLICT')))
        expected=dict(receipt,knowledge='UNKNOWN',businessKey=profile['businessKey'])
    need(observation['rawResponse']==expected and observation['purpose']=='QUERY')
    try:Ed25519PublicKey.from_public_bytes(bytes.fromhex(profile['sourceIssuer'])).verify(bytes.fromhex(envelope['signature']),(protocol+'\0').encode('ascii')+canonical(statement))
    except InvalidSignature as error:raise ValueError(ERROR) from error
    return envelope

def rejected_original(database,client,command,receipt):
    """Only a matching Native FINAL rejection permits a new CAS attempt."""
    from agentos_contracts import canonical,fingerprint
    from purchase_billing import bill_digest
    need(command.get('payloadType')=='ObserveOriginalQueryEffect')
    need(receipt.get('status')=='REJECTED' and receipt.get('requestId')==command['requestId'])
    need(receipt.get('error',{}).get('code') in {'VERSION_CONFLICT','DEADLINE_EXCEEDED'} and receipt['error'].get('durableAdmission') is True)
    target=command['targetRef'];args=(target['tenantId'],target['authorityDomain'],client,command['requestId'])
    with closing(sqlite3.connect(Path(database).resolve().as_uri()+'?mode=ro',uri=True)) as db:
        db.execute('BEGIN');rows=db.execute('SELECT fingerprint,status,commit_seq,result_body FROM command_results WHERE tenant_id=? AND domain_id=? AND logical_client_id=? AND request_id=?',args).fetchall()
        need(len(rows)==1);digest,status,seq,body=rows[0];need(status=='REJECTED' and body==canonical(receipt) and digest==fingerprint(command)['hex'])
        rows=db.execute('SELECT fingerprint,canonical_body,origin,state,commit_seq FROM command_inbox WHERE tenant_id=? AND domain_id=? AND logical_client_id=? AND request_id=?',args).fetchall();need(rows==[(digest,canonical(command),'RECEIVED','FINAL',seq)])
        rows=db.execute('SELECT event_index,body FROM facts WHERE tenant_id=? AND domain_id=? AND commit_seq=?',(args[0],args[1],seq)).fetchall();need(len(rows)==1 and rows[0][0]==0);fact=json.loads(rows[0][1]);need(fact['command']==command and fact['result']==receipt)
    return bill_digest(dict(client=client,command=command,receipt=receipt))

def _native_final(db,client,command,receipt):
    """One exact inbox/result/fact; cached FINAL is never its own evidence."""
    from agentos_contracts import canonical,fingerprint
    target=command['targetRef'];args=(target['tenantId'],target['authorityDomain'],client,command['requestId'])
    need(receipt.get('status') in ('COMMITTED','REJECTED') and receipt.get('requestId')==command['requestId'])
    rows=db.execute('SELECT fingerprint,status,commit_seq,result_body FROM command_results WHERE tenant_id=? AND domain_id=? AND logical_client_id=? AND request_id=?',args).fetchall();need(len(rows)==1)
    digest,status,seq,body=rows[0];need(status==receipt['status'] and body==canonical(receipt) and digest==fingerprint(command)['hex'])
    rows=db.execute('SELECT fingerprint,canonical_body,origin,state,commit_seq FROM command_inbox WHERE tenant_id=? AND domain_id=? AND logical_client_id=? AND request_id=?',args).fetchall();need(rows==[(digest,canonical(command),'RECEIVED','FINAL',seq)])
    rows=db.execute('SELECT event_index,principal,body FROM facts WHERE tenant_id=? AND domain_id=? AND commit_seq=?',args[:2]+(seq,)).fetchall();need(len(rows)==1 and rows[0][0]==0)
    fact=json.loads(rows[0][2]);need(fact['command']==command and fact['result']==receipt)
    return dict(fact=fact,principal=rows[0][1],sequence=seq)

def _packet(packet,role,payload,witnesses,identity):
    from purchase_billing import canonical
    actor,method,args,old_witnesses=json.loads(packet);command=args['command']
    need(actor=='logical:'+role and method=='submit' and command['payloadType']=='ObserveOriginalQueryEffect' and canonical(command['payload'])==canonical(payload) and canonical(old_witnesses)==canonical(witnesses))
    need(identity=='command:logical:'+role+':'+command['requestId'])
    return command

def _local_original_chain(service,selected,payload,witnesses,native,root_identity):
    """Check reachable local intents against one Native snapshot, including
    legacy FINAL-CAS retries before the single authority edge. Pending
    packets stay pending; B originals may supply their actual outcome.
    """
    from purchase_billing import bill_digest
    role=selected['role'];current=root_identity;seen=set();edges_seen=set();authority_root=None
    with closing(sqlite3.connect(service.commands.path)) as journal:
        journal.execute('BEGIN')
        has_edges=journal.execute("SELECT 1 FROM sqlite_master WHERE type='table' AND name='original_effect_recovery_packets65'").fetchone() is not None
        for _ in range(128):
            need(current not in seen);seen.add(current)
            row=journal.execute('SELECT packet,receipt FROM native_rpc WHERE identity=?',(current,)).fetchone()
            if row is None:
                need(current==root_identity)
                if has_edges:need(journal.execute('SELECT 1 FROM original_effect_recovery_packets65 WHERE parent_identity=?',(current,)).fetchone() is None)
                break
            command=_packet(row[0],role,payload,witnesses,current);cached=None if row[1] is None else json.loads(row[1])
            target=command['targetRef'];key=(target['tenantId'],target['authorityDomain'],role,command['requestId'])
            parent_ref=dict(tenant=target['tenantId'],domain=target['authorityDomain'],client=role,request=command['requestId']);parent_key=bill_digest(parent_ref)
            outgoing=[] if not has_edges else journal.execute('SELECT parent_key,root_key,parent_identity,child_identity,name,proof_digest,packet,initial FROM original_effect_recovery_packets65 WHERE parent_key=? OR parent_identity=?',(parent_key,current)).fetchall()
            need(len(outgoing)<=1)
            original=native.execute('SELECT result_body FROM command_results WHERE tenant_id=? AND domain_id=? AND logical_client_id=? AND request_id=?',key).fetchone()
            final=None
            if cached is not None:
                need(cached.get('status') in ('COMMITTED','REJECTED','UNKNOWN','PENDING'))
                if cached['status'] in ('COMMITTED','REJECTED'):_native_final(native,role,command,cached);final=cached
            if original is not None:
                accepted=json.loads(original[0]);_native_final(native,role,command,accepted)
                if final is not None:need(final==accepted)
                final=accepted
            if final is None or final['status']=='COMMITTED':
                need(not outgoing);break
            error=final['error'];code=error['code']
            if code not in ('ORIGINAL_EFFECT_AUTHORITY_REQUIRED','VERSION_CONFLICT','DEADLINE_EXCEEDED'):
                need(not outgoing);break
            need(error.get('durableAdmission') is True)
            if code=='ORIGINAL_EFFECT_AUTHORITY_REQUIRED' and authority_root is not None:
                need(not outgoing);break
            if code in ('VERSION_CONFLICT','DEADLINE_EXCEEDED') and authority_root is None:
                need(not outgoing)
                name='effect-retry-'+bill_digest(dict(client=role,command=command,receipt=final))
                following='command:logical:'+role+':purchase-service-'+name
                if journal.execute('SELECT 1 FROM native_rpc WHERE identity=?',(following,)).fetchone() is None:break
                current=following;continue
            if not outgoing:
                if code=='ORIGINAL_EFFECT_AUTHORITY_REQUIRED' and has_edges:need(journal.execute('SELECT 1 FROM original_effect_recovery_packets65 WHERE root_key=?',(parent_key,)).fetchone() is None)
                break
            parent,root,parent_identity,child,name,proof,packet,initial=outgoing[0]
            ref=dict(tenant=target['tenantId'],domain=target['authorityDomain'],client=role,request=command['requestId'])
            need(parent==bill_digest(ref) and parent_identity==current and proof==bill_digest(dict(ref=ref,command=command,receipt=final)))
            if code=='ORIGINAL_EFFECT_AUTHORITY_REQUIRED':
                need(initial==1 and root==parent);authority_root=root
            else:need(initial==0 and root==authority_root)
            need(child=='command:logical:'+role+':purchase-service-'+name and child not in seen)
            _packet(packet,role,payload,witnesses,child)
            need(journal.execute('SELECT packet FROM native_rpc WHERE identity=?',(child,)).fetchone()==(packet,))
            edges_seen.add(parent);current=child
        else:raise RuntimeError('ORIGINAL_EFFECT_CHAIN_MAINTENANCE_REQUIRED')
        if authority_root is not None:
            rows=journal.execute('SELECT parent_key,initial FROM original_effect_recovery_packets65 WHERE root_key=?',(authority_root,)).fetchall()
            need({r[0] for r in rows}==edges_seen and sum(r[1] for r in rows)==1)


def _committed_original(service,profile,query,observation,selected,envelope):
    """Read accepted originals in one B snapshot; conflicts are not absence."""
    from purchase_billing import canonical,bill_digest
    from kernel_client import ref
    from purchase_service import h
    current_authority=plan(service.manager.kernel,profile,query)
    need(current_authority is not None and current_authority==selected)
    scope=selected['scope'];identifier=observation['observationId'];payload=dict(actionRef=ref(scope['action']),attemptRef=ref(query['attempt']),sourceObservationRef=ref(identifier),obligationRef=ref('owner:'+scope['work']))
    verify_envelope(profile,scope,observation,envelope,selected.get('receiptVersion','1'))
    witnesses={'source':{identifier:observation},'original-effects':{identifier:envelope}}
    key='command:logical:'+selected['role']+':purchase-service-query-effect-'+h(observation)
    with closing(sqlite3.connect(Path(service.manager.kernel.database).resolve().as_uri()+'?mode=ro',uri=True)) as db:
        db.execute('BEGIN')
        _local_original_chain(service,selected,payload,witnesses,db,key)
        row=db.execute('SELECT body FROM original_effect_observations61 WHERE tenant_id=? AND domain_id=? AND observation_id=?',(scope['tenant'],scope['domain'],identifier)).fetchone()
        actual=db.execute('SELECT body FROM source_observations WHERE tenant_id=? AND domain_id=? AND observation_id=?',(scope['tenant'],scope['domain'],identifier)).fetchone()
        facts=db.execute("SELECT commit_seq,body FROM facts WHERE tenant_id=? AND domain_id=? AND event_index=0 AND json_extract(CAST(body AS TEXT),'$.command.payloadType')='ObserveOriginalQueryEffect' AND json_extract(CAST(body AS TEXT),'$.command.payload.sourceObservationRef.objectId')=? AND json_extract(CAST(body AS TEXT),'$.result.status')='COMMITTED'",(scope['tenant'],scope['domain'],identifier)).fetchall()
        if row is None and actual is None and not facts:return None
        need(row is not None and actual is not None and actual[0]==canonical(observation) and facts)
        audit=json.loads(row[0]);need(row[0]==canonical(audit) and audit['envelope']==envelope and audit['sourceIssuer']==profile['sourceIssuer'] and audit['observationDigest']==bill_digest(observation) and audit['obligationRef']==payload['obligationRef'])
        accepted=[];births=[]
        for commit_seq,raw in facts:
            fact=json.loads(raw);command=fact['command'];receipt=fact['result']
            need(command['payload']==payload)
            rows=db.execute('SELECT logical_client_id FROM command_results WHERE tenant_id=? AND domain_id=? AND request_id=? AND commit_seq=? AND result_body=?',(scope['tenant'],scope['domain'],command['requestId'],commit_seq,canonical(receipt))).fetchall();need(len(rows)==1)
            verified=_native_final(db,rows[0][0],command,receipt);accepted.append((verified['sequence'],receipt['result']))
            versions=command['expectedVersions']
            if rows[0][0]==audit['logicalClient'] and verified['principal']==audit['principal'] and fact['admittedAt']==audit['admittedAt'] and versions['action']['revision']==audit['actionRevision'] and versions['obligation']['revision']==audit['obligationRevision']:births.append(verified['sequence'])
        need(len(births)==1)
        current=db.execute('SELECT effect_knowledge,revision FROM actions WHERE tenant_id=? AND domain_id=? AND action_id=?',(scope['tenant'],scope['domain'],scope['action'])).fetchone()
        owner=db.execute('SELECT owner,revision FROM obligations WHERE tenant_id=? AND domain_id=? AND obligation_id=?',(scope['tenant'],scope['domain'],'owner:'+scope['work'])).fetchone()
        need(current is not None and current[1]==selected['entries']['action'][1] and owner is not None and owner==(selected['principal'],selected['entries']['obligation'][1]))
        matches=[(seq,result) for seq,result in accepted if result.get('evidenceRef')==ref(identifier) and result.get('effectKnowledge')==current[0]];need(matches)
        if selected.get('receiptVersion','1')=='2':
            need(audit['version']=='62/1' and audit['receiptVersion']=='2' and audit['queryReceiptFinal'] is True)
            need(db.execute('SELECT state FROM recovery_query_tasks WHERE tenant_id=? AND domain_id=? AND task_id=?',(scope['tenant'],scope['domain'],query['task'])).fetchone()==('TERMINAL',))
        else:need(audit['version']=='61/1')
    return max(matches,key=lambda item:item[0])[1]

def _recovery_packet(service,role,payload,selected,witnesses,command,receipt,*,authority):
    """One immutable parent edge and exact native_rpc intent, committed together."""
    from purchase_billing import canonical,bill_digest
    database=Path(service.manager.kernel.database).resolve()
    with closing(sqlite3.connect(database.as_uri()+'?mode=ro',uri=True)) as native:
        native.execute('BEGIN');_native_final(native,role,command,receipt)
    codes={'ORIGINAL_EFFECT_AUTHORITY_REQUIRED'} if authority else {'VERSION_CONFLICT','DEADLINE_EXCEEDED'}
    need(receipt.get('status')=='REJECTED' and receipt['error'].get('durableAdmission') is True and receipt['error']['code'] in codes)
    ref=dict(tenant=command['targetRef']['tenantId'],domain=command['targetRef']['authorityDomain'],client=role,request=command['requestId'])
    parent=bill_digest(ref);parent_identity='command:logical:'+role+':'+command['requestId'];proof=bill_digest(dict(ref=ref,command=command,receipt=receipt))
    need(isinstance(selected.get('authorizationFingerprint'),str) and len(selected['authorizationFingerprint'])==64)
    name=('effect-authority-recovery-' if authority else 'effect-retry-')+bill_digest(dict(parent=parent,proof=proof,authorization=selected['authorizationFingerprint'],entries=selected['entries']))
    def existing(db):
        ancestor=db.execute('SELECT root_key FROM original_effect_recovery_packets65 WHERE child_identity=?',(parent_identity,)).fetchone()
        if authority:need(ancestor is None)
        else:need(ancestor is not None)
        root=parent if authority else ancestor[0]
        row=db.execute('SELECT root_key,parent_identity,child_identity,name,proof_digest,packet,initial FROM original_effect_recovery_packets65 WHERE parent_key=?',(parent,)).fetchone()
        if row is None:return root,None
        stored_root,stored_parent,child,stored_name,stored_proof,stored_packet,initial=row
        need(stored_root==root and stored_parent==parent_identity and stored_proof==proof and initial==int(authority))
        need(child=='command:logical:'+role+':purchase-service-'+stored_name and child!=parent_identity)
        _packet(stored_packet,role,payload,witnesses,child)
        need(db.execute('SELECT packet FROM native_rpc WHERE identity=?',(child,)).fetchone()==(stored_packet,))
        return root,stored_name
    # An immutable committed edge already contains the only packet to replay.
    # Do not require another live domain read to prepare a discarded candidate.
    with closing(sqlite3.connect(service.commands.path)) as db:
        db.execute('BEGIN')
        if db.execute("SELECT 1 FROM sqlite_master WHERE type='table' AND name='original_effect_recovery_packets65'").fetchone():
            _,stored_name=existing(db)
            if stored_name is not None:return stored_name
    candidate=service.prepare(role,name,'ObserveOriginalQueryEffect',payload,selected['entries'])
    identity='command:logical:'+role+':'+candidate['requestId'];packet=canonical(['logical:'+role,'submit',dict(command=candidate),witnesses])
    with closing(sqlite3.connect(service.commands.path)) as db:
        db.execute('PRAGMA synchronous=FULL');db.execute('BEGIN IMMEDIATE')
        try:
            db.execute('CREATE TABLE IF NOT EXISTS original_effect_recovery_packets65(parent_key TEXT PRIMARY KEY,root_key TEXT NOT NULL,parent_identity TEXT NOT NULL,child_identity TEXT NOT NULL UNIQUE,name TEXT NOT NULL,proof_digest TEXT NOT NULL,packet BLOB NOT NULL,initial INTEGER NOT NULL CHECK(initial IN(0,1)))')
            db.execute("CREATE UNIQUE INDEX IF NOT EXISTS effect_recovery_root65 ON original_effect_recovery_packets65(root_key) WHERE initial=1")
            db.execute("CREATE TRIGGER IF NOT EXISTS effect_recovery65_no_update BEFORE UPDATE ON original_effect_recovery_packets65 BEGIN SELECT RAISE(ABORT,'immutable original effect recovery'); END")
            db.execute("CREATE TRIGGER IF NOT EXISTS effect_recovery65_no_delete BEFORE DELETE ON original_effect_recovery_packets65 BEGIN SELECT RAISE(ABORT,'immutable original effect recovery'); END")
            root,stored_name=existing(db)
            if stored_name is not None:
                db.commit();return stored_name
            else:
                old=db.execute('SELECT packet FROM native_rpc WHERE identity=?',(identity,)).fetchone()
                if old is not None:packet=old[0];_packet(packet,role,payload,witnesses,identity)
                else:db.execute('INSERT INTO native_rpc VALUES(?,?,NULL)',(identity,packet))
                db.execute('INSERT INTO original_effect_recovery_packets65 VALUES(?,?,?,?,?,?,?,?)',(parent,root,parent_identity,identity,name,proof,packet,int(authority)))
            need(db.execute('SELECT packet FROM native_rpc WHERE identity=?',(identity,)).fetchone()==(packet,));db.commit()
        except BaseException:db.rollback();raise
    return name

def submit_original(service,name,payload,selected,witnesses):
    """Keep the original intent and every RPC; never retry UNKNOWN as new."""
    from purchase_billing import canonical
    role=selected['role'];current=name;authority_used=False
    for _ in range(128):
        key='command:logical:'+role+':purchase-service-'+current
        if not service.commands.known(key):return service.command(role,current,'ObserveOriginalQueryEffect',payload,selected['entries'],witnesses)
        with closing(sqlite3.connect(service.commands.path)) as db:packet,raw=db.execute('SELECT packet,receipt FROM native_rpc WHERE identity=?',(key,)).fetchone()
        actor,method,args,original_witnesses=json.loads(packet);command=args['command']
        _packet(packet,role,payload,witnesses,key)
        receipt=service.commands.replay(key) if raw is None else json.loads(raw)
        if receipt.get('status')=='COMMITTED':return receipt['result']
        if receipt.get('error',{}).get('code')=='ORIGINAL_EFFECT_AUTHORITY_REQUIRED':
            if authority_used:raise RuntimeError('ORIGINAL_EFFECT_AUTHORITY_RECOVERY_EXHAUSTED')
            current=_recovery_packet(service,role,payload,selected,witnesses,command,receipt,authority=True);authority_used=True
        elif authority_used:current=_recovery_packet(service,role,payload,selected,witnesses,command,receipt,authority=False)
        else:current='effect-retry-'+rejected_original(service.manager.kernel.database,role,command,receipt)
    raise RuntimeError('ORIGINAL_EFFECT_MAINTENANCE_REQUIRED')

def observe(service,profile,query,observation,selected):
    from kernel_client import ref
    from purchase_service import h
    envelope=service.source.call(dict(method='queryEffectEnvelope',requestId=selected['scope']['original'],occurrence=query['task']))
    version=selected.get('receiptVersion','1');verify_envelope(profile,selected['scope'],observation,envelope,version)
    identifier=observation['observationId'];payload=dict(actionRef=ref('p-action'),attemptRef=ref(query['attempt']),sourceObservationRef=ref(identifier),obligationRef=ref('owner:p'))
    result=_committed_original(service,profile,query,observation,selected,envelope)
    if result is None:
        submitted=submit_original(service,'query-effect-'+h(observation),payload,selected,{'source':{identifier:observation},'original-effects':{identifier:envelope}})
        fresh=plan(service.manager.kernel,profile,query)
        need(fresh is not None and fresh['role']==selected['role'] and fresh['authorizationFingerprint']==selected['authorizationFingerprint'])
        result=_committed_original(service,profile,query,observation,fresh,envelope);need(result is not None and result==submitted)
    # A local cached receipt is a selector. Check Native originals before
    # declaring this response complete or publishing application progress.
    from purchase_billing import canonical,bill_digest
    with closing(sqlite3.connect(Path(service.manager.kernel.database).resolve().as_uri()+'?mode=ro',uri=True)) as db:
        db.execute('BEGIN')
        row=db.execute('SELECT body FROM original_effect_observations61 WHERE tenant_id=? AND domain_id=? AND observation_id=?',(selected['scope']['tenant'],selected['scope']['domain'],identifier)).fetchone();need(row is not None);audit=json.loads(row[0])
        need(audit['envelope']==envelope and audit['sourceIssuer']==profile['sourceIssuer'] and audit['observationDigest']==bill_digest(observation))
        actual=db.execute('SELECT body FROM source_observations WHERE tenant_id=? AND domain_id=? AND observation_id=?',(selected['scope']['tenant'],selected['scope']['domain'],identifier)).fetchone();need(actual is not None and actual[0]==canonical(observation))
        need(result.get('evidenceRef')==ref(identifier))
        facts=db.execute("SELECT body FROM facts WHERE tenant_id=? AND domain_id=? AND event_index=0 AND json_extract(CAST(body AS TEXT),'$.command.payloadType')='ObserveOriginalQueryEffect' AND json_extract(CAST(body AS TEXT),'$.command.payload.sourceObservationRef.objectId')=? AND json_extract(CAST(body AS TEXT),'$.result.status')='COMMITTED'",(selected['scope']['tenant'],selected['scope']['domain'],identifier)).fetchall()
        need(any(json.loads(row[0])['result']['result']==result for row in facts))
        current=db.execute('SELECT effect_knowledge FROM actions WHERE tenant_id=? AND domain_id=? AND action_id=?',(selected['scope']['tenant'],selected['scope']['domain'],selected['scope']['action'])).fetchone()
        need(current is not None and current[0]==result.get('effectKnowledge'))
        if version=='2':
            need(audit['version']=='62/1' and audit['queryReceiptFinal'] is True and audit['receiptVersion']=='2')
            need(db.execute('SELECT state FROM recovery_query_tasks WHERE tenant_id=? AND domain_id=? AND task_id=?',(selected['scope']['tenant'],selected['scope']['domain'],query['task'])).fetchone()==('TERMINAL',))
        else:need(audit['version']=='61/1')
    if version=='2':service.journal.put('original-query-receipt',dict(query=query,observation=observation,envelope=envelope,nativeResult=result,queryReceiptFinal=True,effectConfirmed=result.get('effectKnowledge')=='CONFIRMED'))
    return result
