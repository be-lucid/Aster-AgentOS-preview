"""First creation of the original approved Action, without a send opportunity."""
from contextlib import closing
from pathlib import Path
import hashlib,json,sqlite3


def require(value):
    if not value:raise RuntimeError('UNRESERVED_ORIGINAL_REQUIRED')


def hashed(value):return hashlib.sha256(json.dumps(value,sort_keys=True,separators=(',',':'),ensure_ascii=False).encode()).hexdigest()


def capture_origin(s,db):
    j=s.journal;require(s.phase in ('PREPARE','ACTIVATE','RESERVE'))
    approved=j.get('approved');request=j.get('approval-request');inputs=j.get('sdk-inputs')
    require(bool(approved) and bool(request) and bool(inputs))
    spec=s.spec();require(request['command']['payload']['specDigest']==hashed(spec))
    binding=db.execute("SELECT work_id,admission,desired_mode FROM run_bindings WHERE binding_id='p-run:0'").fetchone()
    require(binding==('p','PREPARING' if s.phase in ('PREPARE','ACTIVATE') else 'ACTIVE','RUN'))
    counts=dict(actions=db.execute("SELECT count(*) FROM actions WHERE work_id='p'").fetchone()[0],
        attempts=db.execute("SELECT count(*) FROM attempts WHERE binding_id IN (SELECT binding_id FROM run_bindings WHERE work_id='p')").fetchone()[0],
        reservations=db.execute("SELECT count(*) FROM reservations r JOIN allocations a USING(allocation_id) WHERE a.work_id='p'").fetchone()[0])
    limits=[list(row) for row in db.execute("SELECT dimension,approved,charged,outstanding FROM allocations WHERE work_id='p' ORDER BY dimension")]
    require(counts==dict(actions=0,attempts=0,reservations=0) and limits==[['PURCHASE',24,0,0],['QUERY',4,0,0]])
    spec['approvalRefs']=[dict(tenantId='t',authorityDomain='d',objectId='p-approval')]
    return j.put('normal-unreserved-origin',dict(phase=s.phase,work='p',binding='p-run:0',plannedAction='p-action',plannedAttempt='p-execute',
        counts=counts,allocations=limits,originalDeadline=s.deadline,originalCommitSequence=str(db.execute('SELECT commit_seq FROM domain_state').fetchone()[0]),
        spec=spec,specSha256=hashed(spec),approvedSpecDigest=request['command']['payload']['specDigest'],sdkInputsSha256=hashed(inputs)))


def reserve_original(s):
    from kernel_client import extension_wire,ref
    j=s.journal;origin=j.get('normal-unreserved-origin');require(origin is not None and origin['originalDeadline']==s.deadline)
    from services_purchase_prepared import verify_original
    verify_original(s)
    role='logical:purchase-owner';name='services-first-send-reserve-unissued';key='command:'+role+':'+name
    if s.commands.known(key):receipt=s.commands.replay(key)
    else:
        basis=s.manager.kernel.rpc(role,'first-send-basis',dict(operation='ReserveUnissued',attempt=origin['plannedAttempt'],action=origin['plannedAction'],binding=origin['binding'],spec=origin['spec']))
        payload=dict(operation='ReserveUnissued',attemptRef=ref(origin['plannedAttempt']),actionRef=ref(origin['plannedAction']),bindingRef=ref(origin['binding']),spec=origin['spec'],basisDigest=basis['basisDigest'])
        command=extension_wire(name,'FirstSend','v40-first-send-1',ref(origin['work']),payload,basis['expectedVersions'],s.deadline)
        receipt=s.commands.rpc(role,'submit',dict(command=command))
    require(receipt['status']=='COMMITTED')
    result=receipt['result'];require(result['nonConsuming'] is True and result['ordinarySendAllowed'] is False and result['attemptCreated'] is False)
    j.put('normal-unreserved-reservation',result);j.put('reserved',True)


def verify_scope(database,origin):
    require(origin['phase'] in ('PREPARE','ACTIVATE','RESERVE') and origin['counts']==dict(actions=0,attempts=0,reservations=0)
        and origin['allocations']==[['PURCHASE',24,0,0],['QUERY',4,0,0]] and origin['work']=='p' and origin['binding']=='p-run:0'
        and origin['plannedAction']=='p-action' and origin['plannedAttempt']=='p-execute' and origin['specSha256']==hashed(origin['spec']))
    with closing(sqlite3.connect(Path(database).resolve().as_uri()+'?mode=ro',uri=True)) as db:
        facts=[];ordinary=[];approvals=[]
        for seq,raw in db.execute('SELECT commit_seq,body FROM facts WHERE event_index=0 ORDER BY commit_seq'):
            fact=json.loads(raw);c=fact['command']
            if fact['result']['status']!='COMMITTED':continue
            p=c['payload']
            if c['payloadType']=='FirstSend' and p.get('operation')=='ReserveUnissued':facts.append((seq,c,fact['result']['result']))
            if c['payloadType']=='ReserveAction':ordinary.append(c)
            if c['payloadType']=='PurchaseS2' and p.get('operation')=='Approve':approvals.append(p)
        require(len(facts)==1 and not ordinary and len(approvals)==1)
        seq,c,result=facts[0];require(seq>int(origin['originalCommitSequence']) and c['payload']['spec']==origin['spec'] and c['deadline']==origin['originalDeadline']
            and c['payload']['attemptRef']['objectId']==origin['plannedAttempt'] and c['payload']['actionRef']['objectId']==origin['plannedAction']
            and result['nonConsuming'] is True and result['ordinarySendAllowed'] is False and result['attemptCreated'] is False)
        require(db.execute("SELECT count(*) FROM outbox WHERE causal_seq=? AND destination='EGRESS'",(seq,)).fetchone()==(0,))
        action=db.execute("SELECT binding_id,body FROM actions WHERE action_id='p-action'").fetchone()
        require(action is not None and action[0]=='p-run:0' and json.loads(action[1])==origin['spec'])
        unapproved=dict(origin['spec']);unapproved.pop('approvalRefs')
        require(hashed(unapproved)==origin['approvedSpecDigest']==approvals[0]['specDigest'])
        require(db.execute("SELECT maximum FROM reservations WHERE reservation_id='p-action:PURCHASE:TEST_CNY_FEN'").fetchall()==[(24,)])
        contract=json.loads(db.execute("SELECT body FROM work_contracts WHERE work_id='p'").fetchone()[0]);require(contract['deadline']==origin['originalDeadline'])
    return True
