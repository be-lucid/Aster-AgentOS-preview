"""Read-only original QUERY ownership provenance, never a send authorization.

The installer supplies the anchor and trusted B connection. All reads use the
caller's one snapshot. COMMITTED B facts remain the trust boundary for prior
credential/acceptance verification; these rows do not confer external qualification.
"""
from datetime import datetime
import json,re,sqlite3
from agentos_contracts import canonical,fingerprint
from object_identity import object_id

ERROR='ORIGINAL_QUERY_OWNERSHIP_REQUIRED'
FIELDS={'protocolVersion','schemaVersion','requestId','targetRef','payloadType','payload','expectedVersions','deadline','payloadDigest'}

def _need(condition):
    if not condition:raise ValueError(ERROR)

def _id(value):
    _need(isinstance(value,str) and re.fullmatch(r'[A-Za-z0-9][A-Za-z0-9._:-]{0,127}',value) is not None)
    return value

def _qty(value):
    _need(isinstance(value,str) and re.fullmatch(r'0|[1-9][0-9]*',value) is not None)
    number=int(value);_need(number<=9223372036854775807);return number

def _integer(value):
    _need(type(value) is int and 0<=value<=9223372036854775807);return value

def _instant(value):
    parsed=datetime.strptime(value,'%Y-%m-%dT%H:%M:%S.%fZ')
    _need(parsed.strftime('%Y-%m-%dT%H:%M:%S.%f')[:-3]+'Z'==value);return value

def _raw(value):
    _need(isinstance(value,(bytes,str)));return value.encode('utf8') if isinstance(value,str) else value

def _document(value):
    raw=_raw(value);decoded=json.loads(raw);_need(raw==canonical(decoded));return decoded

def _ref(anchor,name):return dict(tenantId=anchor['tenant'],authorityDomain=anchor['domain'],objectId=name)

def _versions(command,anchor,refs,optional=None):
    versions=command['expectedVersions'];optional=optional or {}
    _need(isinstance(versions,dict) and set(refs)<=set(versions)<=set(refs)|set(optional))
    for slot,value in versions.items():
        _need(set(value)=={'ref','revision'} and value['ref']==_ref(anchor,(refs|optional)[slot]));_qty(value['revision'])

def committed(db,anchor,seq,kind,principal=None):
    """Verify one original result/fact/inbox triple inside the existing snapshot."""
    _need(db.in_transaction);_integer(seq)
    args=(anchor['tenant'],anchor['domain'],seq)
    facts=db.execute('SELECT event_index,principal,body FROM facts WHERE tenant_id=? AND domain_id=? AND commit_seq=?',args).fetchall()
    results=db.execute('SELECT logical_client_id,request_id,fingerprint,status,result_body FROM command_results WHERE tenant_id=? AND domain_id=? AND commit_seq=?',args).fetchall()
    _need(len(facts)==len(results)==1 and facts[0][0]==0)
    actor=_id(facts[0][1]);fact=_document(facts[0][2]);client,request,digest,status,body=results[0]
    _id(client);_id(request);result=_document(body);command=fact['command']
    _need(isinstance(command,dict) and set(command)==FIELDS and command['protocolVersion']=='agentos/1' and command['schemaVersion']=='1')
    _need(command['requestId']==request and command['targetRef']==_ref(anchor,anchor['domain']) and command['payloadType']==kind)
    _need(principal is None or actor==principal)
    _need(status=='COMMITTED' and set(result)=={'requestId','status','result','resultingVersions'} and result['requestId']==request and result['status']=='COMMITTED')
    _need(fact['result']==result and fingerprint(command)['hex']==digest)
    _need(_instant(fact['admittedAt'])<_instant(command['deadline']))
    inbox=db.execute('SELECT fingerprint,canonical_body,origin,state,commit_seq FROM command_inbox WHERE tenant_id=? AND domain_id=? AND logical_client_id=? AND request_id=?',
        (anchor['tenant'],anchor['domain'],client,request)).fetchone()
    _need(inbox is not None and inbox[0]==digest and _raw(inbox[1])==canonical(command) and tuple(inbox[2:])==('RECEIVED','FINAL',seq))
    return dict(command=command,result=result['result'],principal=actor,client=client,seq=seq)

def _by_result(db,anchor,kind,field,value):
    rows=db.execute("""SELECT commit_seq FROM facts WHERE tenant_id=? AND domain_id=? AND event_index=0
      AND json_extract(CAST(body AS TEXT),'$.command.payloadType')=?
      AND json_extract(CAST(body AS TEXT),'$.result.status')='COMMITTED'
      AND json_extract(CAST(body AS TEXT),?)=?""",
      (anchor['tenant'],anchor['domain'],kind,'$.result.result.'+field+'.objectId',value)).fetchall()
    _need(len(rows)==1);return committed(db,anchor,rows[0][0],kind)

def _binding(db,anchor,key):
    row=db.execute('SELECT action_id,obligation_id,owner,allocation_id,query_task_id,query_request_id,revision,expires_at,body,fenced FROM recovery_bindings WHERE tenant_id=? AND domain_id=? AND recovery_id=?',
      (anchor['tenant'],anchor['domain'],key)).fetchone();_need(row is not None)
    _need(tuple(row[:2])==(anchor['action'],anchor['obligation']) and row[3]==anchor['allocation'])
    _id(row[2]);_integer(row[6]);_instant(row[7]);_need(row[9] in (0,1))
    return dict(id=key,owner=row[2],task=row[4],queryRequest=row[5],revision=row[6],expiresAt=row[7],body=_document(row[8]),fenced=row[9])

def _verify(db,a,payload):
    keys={'tenant','domain','work','action','obligation','allocation','binding','task','queryRequest','owner','bindRequest','bindClient'}
    _need(set(a)==keys)
    for value in a.values():_id(value)
    tenant,domain=a['tenant'],a['domain']
    original=_binding(db,a,a['binding']);_need(original['owner']==a['owner'] and original['body']==payload)
    _need(payload['actionRef']==_ref(a,a['action']) and payload['obligationRef']==_ref(a,a['obligation']) and payload['resourceAllocationRef']==_ref(a,a['allocation']))
    root=_by_result(db,a,'BindRecovery','recoveryBindingRef',a['binding'])
    _need(root['principal']==a['owner'] and root['client']==a['bindClient'] and root['command']['requestId']==a['bindRequest'] and root['command']['payload']==payload)
    _versions(root['command'],a,dict(domain=domain,action=a['action'],obligation=a['obligation'],allocation=a['allocation']),dict(work=a['work']))
    _need(root['result']==dict(recoveryBindingRef=_ref(a,a['binding']),queryTaskId=a['task'],queryRequestId=a['queryRequest'],queryDispatchId=object_id('prepare',[a['task']])))
    obligation=db.execute('SELECT work_id,owner,status,revision FROM obligations WHERE tenant_id=? AND domain_id=? AND obligation_id=?',(tenant,domain,a['obligation'])).fetchone()
    _need(obligation is not None and obligation[0]==a['work']);_id(obligation[1]);_integer(obligation[3])
    allocation=db.execute('SELECT work_id,dimension,unit FROM allocations WHERE tenant_id=? AND domain_id=? AND allocation_id=?',(tenant,domain,a['allocation'])).fetchone()
    _need(allocation is not None and tuple(allocation)==(a['work'],'QUERY','TEST_QUERY_UNITS'))
    reservation=db.execute('SELECT allocation_id FROM reservations WHERE tenant_id=? AND domain_id=? AND reservation_id=?',(tenant,domain,a['task'])).fetchone()
    _need(reservation is not None and reservation[0]==a['allocation'])
    task=db.execute('SELECT recovery_id,query_request_id,reservation_id,state FROM recovery_query_tasks WHERE tenant_id=? AND domain_id=? AND task_id=?',(tenant,domain,a['task'])).fetchone()
    _need(task is not None and tuple(task[1:3])==(a['queryRequest'],a['task']) and task[3] in ('PREPARED','ADMITTED','UNKNOWN','TERMINAL'))
    transfers=[];owner=a['owner'];last_revision=-1;last_seq=-1
    for transfer,old,new,decision,revision in db.execute('SELECT transfer_id,old_owner,new_owner,receiver_decision_id,old_revision FROM obligation_transfers WHERE tenant_id=? AND domain_id=? AND obligation_id=? ORDER BY old_revision',(tenant,domain,a['obligation'])):
        _integer(revision);_id(new);_need(old==owner and revision>last_revision and revision<obligation[3])
        proof=_by_result(db,a,'TransferObligation','transferRef',transfer)
        _versions(proof['command'],a,dict(domain=domain,obligation=a['obligation']))
        _need(proof['command']['expectedVersions']['obligation']['revision']==str(revision))
        _need(proof['command']['payload']==dict(obligationRef=_ref(a,a['obligation']),receiverAcceptanceRef=_ref(a,decision)))
        _need(proof['result']==dict(transferRef=_ref(a,transfer),newOwnerRef=_ref(a,new)))
        _need(transfer==object_id('transfer',[proof['client'],proof['command']['requestId']]) and proof['seq']>last_seq)
        transfers.append(dict(oldOwner=old,owner=new,oldRevision=revision,seq=proof['seq'],transfer=transfer))
        owner=new;last_revision=revision;last_seq=proof['seq']
    _need(owner==obligation[1])
    def owner_at(seq):
        owner=a['owner']
        for t in transfers:
            if t['seq']<seq:owner=t['owner']
        return owner
    _need(owner_at(root['seq'])==a['owner'])
    has_audit=db.execute("SELECT 1 FROM sqlite_schema WHERE type='table' AND name='prepared_query_rebindings57'").fetchone() is not None
    chain=[];visited={a['binding']};current=original;prior_seq=root['seq']
    while has_audit:
        rows=db.execute('SELECT new_recovery_id,task_id,body FROM prepared_query_rebindings57 WHERE tenant_id=? AND domain_id=? AND old_recovery_id=?',(tenant,domain,current['id'])).fetchall()
        if not rows:break
        _need(len(rows)==1);new_id,original_task,audit_body=rows[0]
        _id(new_id);_need(new_id not in visited and original_task==a['task']);visited.add(new_id)
        audit=_document(audit_body);new=_binding(db,a,new_id)
        _need(current['fenced']==1 and current['task']==a['task'] and current['queryRequest']==a['queryRequest'])
        _need(new['body']==payload and new['expiresAt']<=current['expiresAt'])
        _need(audit.get('version') in ('57/1','57/2','58/1'))
        if audit['version']=='57/1':_need(new['owner']!=current['owner'])
        proof=_by_result(db,a,'RebindPreparedRecovery','recoveryBindingRef',new_id)
        _need(proof['seq']>prior_seq and proof['principal']==new['owner']==owner_at(proof['seq']))
        _versions(proof['command'],a,dict(domain=domain,action=a['action'],obligation=a['obligation'],recoveryBinding=current['id']))
        ov=_qty(proof['command']['expectedVersions']['obligation']['revision'])
        _need(_qty(proof['command']['expectedVersions']['recoveryBinding']['revision'])==current['revision'])
        applicable=[t for t in transfers if t['seq']<proof['seq']]
        _need(applicable and applicable[-1]['owner']==new['owner'] and applicable[-1]['oldRevision']<ov<=obligation[3])
        p=proof['command']['payload'];_need(set(p)=={'actionRef','obligationRef','originalRecoveryBindingRef','originalQueryTaskRef','environmentQualificationRef'})
        _need(p['actionRef']==_ref(a,a['action']) and p['obligationRef']==_ref(a,a['obligation']) and p['originalRecoveryBindingRef']==_ref(a,current['id']) and p['originalQueryTaskRef']==_ref(a,a['task']))
        _need(set(p['environmentQualificationRef'])=={'tenantId','authorityDomain','objectId'} and p['environmentQualificationRef']==_ref(a,_id(p['environmentQualificationRef']['objectId'])))
        _need(new_id==object_id('recovery',[proof['client'],proof['command']['requestId']]))
        _need(proof['result']==dict(recoveryBindingRef=_ref(a,new_id),queryTaskId=a['task'],queryRequestId=a['queryRequest'],queryDispatchId=object_id('prepare-rebound',[a['task'],new_id])))
        expected=dict(kind='PREPARED_QUERY_OWNER_REBIND',version=audit['version'],originalRecoveryBindingRef=_ref(a,current['id']),recoveryBindingRef=_ref(a,new_id),obligationRef=_ref(a,a['obligation']),obligationRevision=str(ov),oldOwner=current['owner'],owner=new['owner'],queryTaskId=a['task'],queryRequestId=a['queryRequest'],reservationId=a['task'],expiresAt=new['expiresAt'])
        _need(audit==expected)
        _need(not db.execute('SELECT 1 FROM attempts WHERE tenant_id=? AND domain_id=? AND binding_id=?',(tenant,domain,current['id'])).fetchone())
        chain.append(dict(binding=current['id'],newBinding=new_id,owner=new['owner'],seq=proof['seq']));current=new;prior_seq=proof['seq']
    _need(task[0]==current['id'])
    if has_audit:
        count=db.execute('SELECT count(*) FROM prepared_query_rebindings57 WHERE tenant_id=? AND domain_id=? AND task_id=?',(tenant,domain,a['task'])).fetchone()[0]
        _need(count==len(chain))
    return dict(binding=current['id'],bindingOwner=current['owner'],obligationOwner=obligation[1],obligationRevision=obligation[3],task=a['task'],queryRequest=a['queryRequest'],state=task[3],rootSeq=root['seq'],rebindings=chain,transfers=transfers)

def verify(db,anchor,original_payload):
    if not db.in_transaction:raise ValueError('QUERY_OWNERSHIP_SNAPSHOT_REQUIRED')
    try:return _verify(db,anchor,original_payload)
    except (sqlite3.Error,KeyError,TypeError,IndexError,ValueError,OverflowError) as error:
        raise ValueError(ERROR) from error
