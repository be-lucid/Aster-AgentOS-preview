"""Read-only fixed billing scopes shared by normal runtime; no tools or signing."""
from contextlib import closing
from datetime import datetime
import hashlib,json,sqlite3
from pathlib import Path
from agentos_contracts import canonical,fingerprint
from object_identity import object_id
OWNER='purchase-owner'
REQUEST='purchase-service-query-bind'
def reference(name):return dict(tenantId='t',authorityDomain='d',objectId=name)

def validate_installation_profile(profile):
    """Only the original installer fixture and two exact namespaces are valid."""
    try:
        fields={'version','sourceIssuer','authorizationIssuer','installerPublicKey','businessKey','expectedParameters','services','firstQuery','sourcePackage','candidateManifest','qualification'}
        if set(profile)!=fields or profile['version']!='purchase-billing-installation/1' or profile['qualification']!='DEV_ONLY_NOT_ISSUED':raise ValueError()
        issuers=[profile[k] for k in ('sourceIssuer','authorizationIssuer','installerPublicKey')]
        if any(not isinstance(v,str) or len(v)!=64 or any(c not in '0123456789abcdef' for c in v) for v in issuers) or len(set(issuers))!=3:raise ValueError()
        if profile['expectedParameters']!=fixed_parameters():raise ValueError()
        identity={k:fixed_parameters()[k] for k in ('organizationId','requisitionId','approvedBatchId')};identity['obligationType']='PURCHASE_SUBMIT'
        business=hashlib.sha256(canonical(identity)).hexdigest()
        if profile['businessKey']!=business:raise ValueError()
        task=object_id('query',[OWNER,REQUEST,'0'])
        first=dict(state='PREDECLARED_NOT_AUTHORIZED',logicalClient=OWNER,requestId=REQUEST,recovery=object_id('recovery',[OWNER,REQUEST]),queryTask=task,queryRequest=object_id('query-request',[OWNER,REQUEST,'0']))
        if profile['firstQuery']!=first or set(profile['services'])!={'PURCHASE','QUERY'}:raise ValueError()
        for dimension,unit,original,reservation in [('PURCHASE','TEST_CNY_FEN','p-'+business,'p-action:PURCHASE:TEST_CNY_FEN'),('QUERY','TEST_QUERY_UNITS',task,task)]:
            scope=dict(tenant='t',domain='d',work='p',owner=OWNER,account='synthetic-account',dimension=dimension,unit=unit,original=original,reservation=reservation,meter='s2-source-meter',recordId='bill-'+dimension+'-'+hashlib.sha256(canonical(original)).hexdigest())
            if profile['services'][dimension]!=dict(version='purchase-billing-service/1',scope=scope,sourceIssuer=profile['sourceIssuer']):raise ValueError()
        for name in ('sourcePackage','candidateManifest'):
            pin=profile[name]
            if set(pin)!={'path','sha256'} or not Path(pin['path']).is_absolute() or len(pin['sha256'])!=64 or any(c not in '0123456789abcdef' for c in pin['sha256']):raise ValueError()
    except (KeyError,TypeError,ValueError):raise ValueError('TRUSTED_BILLING_INSTALLATION_PROFILE_REQUIRED') from None
    return json.loads(canonical(profile))


def _committed(db,request,kind,version_refs):
    row=db.execute('SELECT fingerprint,status,commit_seq,result_body FROM command_results WHERE tenant_id=? AND domain_id=? AND logical_client_id=? AND request_id=?',('t','d',OWNER,request)).fetchone()
    if row is None or row[1]!='COMMITTED':raise ValueError('ORIGINAL_QUERY_HEADER_REQUIRED')
    receipt=json.loads(row[3])
    facts=db.execute('SELECT principal,body FROM facts WHERE tenant_id=? AND domain_id=? AND commit_seq=?',('t','d',row[2])).fetchall()
    if len(facts)!=1 or facts[0][0]!=OWNER:raise ValueError('ORIGINAL_QUERY_ACTOR_REQUIRED')
    fact=json.loads(facts[0][1]);command=fact['command']
    fields={'protocolVersion','schemaVersion','requestId','targetRef','payloadType','payload','expectedVersions','deadline','payloadDigest'}
    if set(command)!=fields or command['protocolVersion']!='agentos/1' or command['schemaVersion']!='1' or command['requestId']!=request or command['targetRef']!=reference('d') or command['payloadType']!=kind:raise ValueError('ORIGINAL_QUERY_HEADER_REQUIRED')
    deadline=command['deadline'];parsed=datetime.strptime(deadline,'%Y-%m-%dT%H:%M:%S.%fZ')
    if parsed.strftime('%Y-%m-%dT%H:%M:%S.%f')[:-3]+'Z'!=deadline:raise ValueError('ORIGINAL_QUERY_HEADER_REQUIRED')
    versions=command['expectedVersions']
    if set(versions)!=set(version_refs):raise ValueError('ORIGINAL_QUERY_HEADER_REQUIRED')
    for slot,object_id_value in version_refs.items():
        version=versions[slot]
        if set(version)!={'ref','revision'} or version['ref']!=reference(object_id_value) or not isinstance(version['revision'],str) or not version['revision'].isascii() or not version['revision'].isdecimal():raise ValueError('ORIGINAL_QUERY_HEADER_REQUIRED')
    if set(receipt)!={'requestId','status','result','resultingVersions'} or fingerprint(command)['hex']!=row[0] or fact['result']!=receipt or receipt.get('requestId')!=request or receipt.get('status')!='COMMITTED':raise ValueError('ORIGINAL_QUERY_HEADER_REQUIRED')
    inbox=db.execute('SELECT fingerprint,canonical_body,origin,state,commit_seq FROM command_inbox WHERE tenant_id=? AND domain_id=? AND logical_client_id=? AND request_id=?',('t','d',OWNER,request)).fetchone()
    if inbox is None or inbox[0]!=row[0] or (inbox[1].encode('utf-8') if isinstance(inbox[1],str) else inbox[1])!=canonical(command) or inbox[2:]!=('RECEIVED','FINAL',row[2]):raise ValueError('ORIGINAL_QUERY_HEADER_REQUIRED')
    return command,receipt['result']


def verify_query_original(profile,query,authority_database):
    """Verify original Bind/QUERY Admit headers, actor, mapping and stored grant.

    These historical bytes prove accounting identity only. Expired original
    grants are never refreshed or returned as authorization to send again.
    """
    first=profile['firstQuery'];task=first['queryTask'];path=Path(authority_database).resolve()
    if not path.is_file() or not isinstance(query,dict) or query.get('attempt')!='p-original-query' or query.get('task')!=task :raise ValueError('ORIGINAL_QUERY_BINDING_REQUIRED')
    try:
        with closing(sqlite3.connect(path.as_uri()+'?mode=ro',uri=True)) as db:
            db.execute('BEGIN')
            command,bound=_committed(db,REQUEST,'BindRecovery',dict(domain='d',action='p-action',obligation='owner:p',allocation='p:QUERY:TEST_QUERY_UNITS'))
            # The existing verifier checks exact original payload, task,
            # reservation, owner obligation and original Action spec.
            declared,provenance=_verify_first_query_binding_on_connection(profile,bound,db)
            binding=first['recovery'] if provenance is None else provenance['binding']
            if query.get('binding')!=reference(binding):raise ValueError('ORIGINAL_QUERY_BINDING_REQUIRED')
            if provenance is None:
                admit,admitted=_committed(db,'purchase-service-query-admit','AdmitAttempt',dict(domain='d',action='p-action',binding=binding))
            else:
                from prepared_query_ownership import committed
                rows=db.execute("SELECT commit_seq FROM facts WHERE tenant_id='t' AND domain_id='d' AND event_index=0 AND json_extract(CAST(body AS TEXT),'$.command.payloadType')='AdmitAttempt' AND json_extract(CAST(body AS TEXT),'$.command.payload.attemptId')='p-original-query' AND json_extract(CAST(body AS TEXT),'$.result.status')='COMMITTED'").fetchall()
                if len(rows)!=1:raise ValueError('ORIGINAL_QUERY_ATTEMPT_REQUIRED')
                anchor=dict(tenant='t',domain='d')
                proof=committed(db,anchor,rows[0][0],'AdmitAttempt',provenance['bindingOwner'])
                admit,admitted=proof['command'],proof['result']
                if admit['requestId']!='purchase-service-query-admit' or set(admit['expectedVersions'])!={'domain','action','binding'}:raise ValueError('ORIGINAL_QUERY_HEADER_REQUIRED')
                for slot,key in [('domain','d'),('action','p-action'),('binding',binding)]:
                    v=admit['expectedVersions'][slot]
                    if set(v)!={'ref','revision'} or v['ref']!=reference(key) or not isinstance(v['revision'],str) or not v['revision'].isascii() or not v['revision'].isdecimal():raise ValueError('ORIGINAL_QUERY_HEADER_REQUIRED')
            expected_payload=dict(actionRef=reference('p-action'),attemptId='p-original-query',purpose='QUERY',mappedRequestRef=reference('mapping'),bindingRef=reference(binding),previousAttemptRefs=[],retryProofRefs=[])
            if admit['payload']!=expected_payload or admit['expectedVersions']['action']['revision']!=query.get('actionRevision'):raise ValueError('ORIGINAL_QUERY_ATTEMPT_REQUIRED')
            attempt=db.execute('SELECT action_id,purpose,binding_id,mapped_digest,mapped_body,send_grant FROM attempts WHERE tenant_id=? AND domain_id=? AND attempt_id=?',('t','d','p-original-query')).fetchone()
            if attempt is None or attempt[:3]!=('p-action','QUERY',binding):raise ValueError('ORIGINAL_QUERY_ATTEMPT_REQUIRED')
            mapping=dict(businessKey=profile['businessKey'],requestId='p-'+profile['businessKey'],queryOccurrence=task)
            digest=hashlib.sha256(canonical(mapping)).hexdigest()
            if attempt[3]!=digest or json.loads(attempt[4])!=mapping:raise ValueError('ORIGINAL_QUERY_MAPPING_REQUIRED')
            grant=json.loads(attempt[5]);grant_fields={'tenant','domain','attempt_id','subject_id','purpose','sender_fence','mapped_request_digest','not_after'}
            expected=dict(tenant='t',domain='d',attempt_id='p-original-query',subject_id='p-action',purpose='QUERY',mapped_request_digest=digest)
            if set(grant)!=grant_fields or any(grant[k]!=v for k,v in expected.items()):raise ValueError('ORIGINAL_QUERY_GRANT_REQUIRED')
            fence=grant['sender_fence']
            if isinstance(fence,bool) or not str(fence).isascii() or not str(fence).isdecimal() or not 0<int(fence)<=9223372036854775807 or str(int(fence))!=str(fence):raise ValueError('ORIGINAL_QUERY_GRANT_REQUIRED')
            expires=datetime.strptime(grant['not_after'],'%Y-%m-%dT%H:%M:%S.%fZ')
            if expires.strftime('%Y-%m-%dT%H:%M:%S.%f')[:-3]+'Z'!=grant['not_after']:raise ValueError('ORIGINAL_QUERY_GRANT_REQUIRED')
            expected_admitted=dict(attemptRef=reference('p-original-query'),sendGrantRef=reference(object_id('send-grant',['p-original-query'])),notAfter=grant['not_after'])
            if admitted!=expected_admitted:raise ValueError('ORIGINAL_QUERY_GRANT_REQUIRED')
            if db.execute('SELECT task_id FROM query_attempt_tasks WHERE tenant_id=? AND domain_id=? AND attempt_id=?',('t','d','p-original-query')).fetchone()!=(task,):raise ValueError('ORIGINAL_QUERY_ATTEMPT_REQUIRED')
            if db.execute('SELECT subject_kind FROM attempt_identities WHERE tenant_id=? AND domain_id=? AND attempt_id=?',('t','d','p-original-query')).fetchone()!=('ACTION',):raise ValueError('ORIGINAL_QUERY_ATTEMPT_REQUIRED')
            return declared
    except (sqlite3.Error,KeyError,TypeError,json.JSONDecodeError) as error:raise ValueError('ORIGINAL_QUERY_BINDING_REQUIRED') from error

def fixed_parameters():
    # PurchaseService.root is the fixed controller/purchase directory.
    return dict(organizationId='case-purchase',requisitionId='REQ-01',approvedBatchId='LOT-01',supplierId='SUP-01',lineItems=[dict(itemId='SKU-01',quantity='7',unitPriceMinor='3')],totalMinor='21',currency='TEST_CNY_FEN',expectedRequisitionRevision='1')

def spec_projection(profile):
    parameters=json.loads(json.dumps(profile['expectedParameters']))
    identity={k:parameters[k] for k in ('organizationId','requisitionId','approvedBatchId')};identity['obligationType']='PURCHASE_SUBMIT'
    parameter_digest=dict(kind='ACTION_PARAMETERS',schemaVersion='1',algorithm='SHA-256',hex=hashlib.sha256(canonical(dict(kind='ACTION_PARAMETERS',schemaVersion='1',value=parameters))).hexdigest())
    return dict(parameters=parameters,parametersDigest=parameter_digest,originWorkRef=reference('p'),planStepRef=reference('purchase-step'),occurrenceRef=reference('purchase-occurrence'),sourceAccountRef=reference('synthetic-account'),operationContractRef=reference('synthetic.purchase.submit.1'),effectDomain='synthetic-purchase',businessConflictRef=dict(identity,effectScope='synthetic-account:PURCHASE_SUBMIT'),maxExposure=[dict(dimension='PURCHASE',unit='TEST_CNY_FEN',amount='24')],contextManifestRef=reference('context'))

def validate_purchase_spec(profile,spec):
    expected=spec_projection(profile)
    if set(spec)-set(expected)-{'approvalRefs'} or any(spec.get(key)!=value for key,value in expected.items()):raise ValueError('ACTUAL_PURCHASE_SPEC_MISMATCH')
    if 'approvalRefs' in spec and spec['approvalRefs']!=[reference('p-approval')]:raise ValueError('ACTUAL_PURCHASE_SPEC_MISMATCH')
    if hashlib.sha256(canonical({k:expected['businessConflictRef'][k] for k in ('organizationId','requisitionId','approvedBatchId','obligationType')})).hexdigest()!=profile['businessKey']:raise ValueError('ACTUAL_PURCHASE_SPEC_MISMATCH')
    return profile['services']['PURCHASE']

def _verify_first_query_binding_on_connection(profile,bound,db):
    if not db.in_transaction:raise ValueError('QUERY_OWNERSHIP_SNAPSHOT_REQUIRED')
    first=profile['firstQuery'];scope=profile['services']['QUERY']['scope'];task=scope['original']
    expected=dict(recoveryBindingRef=reference(first['recovery']),queryTaskId=task,queryRequestId=first['queryRequest'],queryDispatchId=object_id('prepare',[task]))
    if bound!=expected:raise ValueError('ORIGINAL_QUERY_BINDING_REQUIRED')
    receipt=db.execute('SELECT status,commit_seq,result_body FROM command_results WHERE tenant_id=? AND domain_id=? AND logical_client_id=? AND request_id=?',('t','d',OWNER,REQUEST)).fetchone()
    if receipt is None or receipt[0]!='COMMITTED':raise ValueError('ORIGINAL_QUERY_BINDING_REQUIRED')
    result=json.loads(receipt[2])
    if result.get('status')!='COMMITTED' or result.get('result')!=bound:raise ValueError('ORIGINAL_QUERY_BINDING_REQUIRED')
    facts=db.execute('SELECT principal,body FROM facts WHERE tenant_id=? AND domain_id=? AND commit_seq=?',('t','d',receipt[1])).fetchall()
    if len(facts)!=1 or facts[0][0]!=OWNER:raise ValueError('ORIGINAL_QUERY_BINDING_REQUIRED')
    fact=json.loads(facts[0][1]);command=fact['command'];payload=command['payload']
    if command['payloadType']!='BindRecovery' or command['requestId']!=REQUEST or command['targetRef']!=reference('d') or fact['result']!=result:raise ValueError('ORIGINAL_QUERY_BINDING_REQUIRED')
    spec=spec_projection(profile)
    required=dict(actionRef=reference('p-action'),obligationRef=reference('owner:p'),queryContractRef=reference('synthetic.purchase.query.1'),resourceAllocationRef=reference('p:QUERY:TEST_QUERY_UNITS'),queryParameters={k:spec[k] for k in ('sourceAccountRef','businessConflictRef')})
    if any(payload.get(k)!=v for k,v in required.items()):raise ValueError('ORIGINAL_QUERY_BINDING_REQUIRED')
    binding=db.execute('SELECT action_id,obligation_id,owner,allocation_id,query_task_id,query_request_id,body FROM recovery_bindings WHERE tenant_id=? AND domain_id=? AND recovery_id=?',('t','d',first['recovery'])).fetchone()
    if binding is None or tuple(binding[:4])!=('p-action','owner:p',OWNER,'p:QUERY:TEST_QUERY_UNITS') or json.loads(binding[6])!=payload:raise ValueError('ORIGINAL_QUERY_BINDING_REQUIRED')
    task_row=db.execute('SELECT recovery_id,query_request_id,reservation_id FROM recovery_query_tasks WHERE tenant_id=? AND domain_id=? AND task_id=?',('t','d',task)).fetchone()
    owner_row=db.execute('SELECT work_id,owner FROM obligations WHERE tenant_id=? AND domain_id=? AND obligation_id=?',('t','d','owner:p')).fetchone()
    audit_table=db.execute("SELECT 1 FROM sqlite_schema WHERE type='table' AND name='prepared_query_rebindings57'").fetchone()
    has_audit=audit_table is not None and db.execute('SELECT 1 FROM prepared_query_rebindings57 WHERE tenant_id=? AND domain_id=? AND task_id=?',('t','d',task)).fetchone() is not None
    changed=(has_audit or task_row!=(first['recovery'],first['queryRequest'],task) or owner_row!=('p',OWNER)
        or tuple(binding[4:6])!=(task,first['queryRequest']))
    provenance=None
    if changed:
        from prepared_query_ownership import verify
        anchor=dict(tenant='t',domain='d',work='p',action='p-action',obligation='owner:p',allocation='p:QUERY:TEST_QUERY_UNITS',binding=first['recovery'],task=task,queryRequest=first['queryRequest'],owner=OWNER,bindRequest=REQUEST,bindClient=OWNER)
        provenance=verify(db,anchor,payload)
    else:
        task_row=db.execute('SELECT recovery_id,query_request_id,reservation_id FROM recovery_query_tasks WHERE tenant_id=? AND domain_id=? AND task_id=?',('t','d',task)).fetchone()
        if task_row!=(first['recovery'],first['queryRequest'],task):raise ValueError('ORIGINAL_QUERY_BINDING_REQUIRED')
        if db.execute('SELECT allocation_id FROM reservations WHERE tenant_id=? AND domain_id=? AND reservation_id=?',('t','d',task)).fetchone()!=('p:QUERY:TEST_QUERY_UNITS',):raise ValueError('ORIGINAL_QUERY_BINDING_REQUIRED')
        if db.execute('SELECT work_id,owner FROM obligations WHERE tenant_id=? AND domain_id=? AND obligation_id=?',('t','d','owner:p')).fetchone()!=('p',OWNER):raise ValueError('ORIGINAL_QUERY_BINDING_REQUIRED')
    action=db.execute('SELECT work_id,body FROM actions WHERE tenant_id=? AND domain_id=? AND action_id=?',('t','d','p-action')).fetchone()
    if action is None or action[0]!='p':raise ValueError('ORIGINAL_QUERY_BINDING_REQUIRED')
    validate_purchase_spec(profile,json.loads(action[1]))
    return profile['services']['QUERY'],provenance


def verify_first_query_binding(profile,bound,authority_database):
    """Check original declared scope and any proven ownership chain in one snapshot."""
    path=Path(authority_database).resolve()
    if not path.is_file():raise ValueError('ORIGINAL_QUERY_BINDING_REQUIRED')
    try:
        with closing(sqlite3.connect(path.as_uri()+'?mode=ro',uri=True)) as db:
            db.execute('BEGIN')
            return _verify_first_query_binding_on_connection(profile,bound,db)[0]
    except (sqlite3.Error,KeyError,TypeError,json.JSONDecodeError) as error:raise ValueError('ORIGINAL_QUERY_BINDING_REQUIRED') from error
