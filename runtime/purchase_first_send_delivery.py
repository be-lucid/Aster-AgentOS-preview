"""Original-owner P5 readiness after a consumed SDK actually failed.

The expired first-send token is evidence of an already consumed original, never
a new send permission. B remains the authority for every P5 operation.
"""
from contextlib import closing
from datetime import datetime,timezone
from pathlib import Path
import json,sqlite3
from purchase_first_send import sha,source_original


def final_usage(db,dimension,original,bill):
    expected=dict(recordId=bill['recordId'],streamId=original,resourceDimension=dimension,
                  amount=bill['amount'],revision=bill['revision'],finalFlag=True)
    for row in db.execute("SELECT body FROM facts WHERE tenant_id='t' AND domain_id='d'"):
        fact=json.loads(row[0]);command=fact.get('command',{})
        if (command.get('payloadType')=='RecordUsage' and fact.get('result',{}).get('status')=='COMMITTED'
                and all(command.get('payload',{}).get(k)==v for k,v in expected.items())):return True
    return False


def original_query(s,db,effect,mapping):
    query=s.journal.get('original-query');intent=s.journal.get('query-send-intent')
    if not query or effect.get('query')!=query or not intent or intent.get('query')!=query:return None
    expected=dict(businessKey=mapping['businessKey'],requestId=effect['requestId'],queryOccurrence=query['task'])
    if intent.get('mapping')!=expected:return None
    row=db.execute("SELECT action_id,binding_id,purpose,mapped_digest,mapped_body FROM attempts WHERE tenant_id='t' AND domain_id='d' AND attempt_id=?",(query['attempt'],)).fetchone()
    observed=effect['observation']
    if (row is None or row[:4]!=('p-action',query['binding']['objectId'],'QUERY',sha(expected))
            or json.loads(row[4])!=expected or observed['attemptId']!=query['attempt']
            or observed['purpose']!='QUERY' or observed['mappedRequestDigest']!=sha(expected)):return None
    bill=s.journal.get('query-bill')
    if 'billingInstallation' in s.profile:
        from purchase_billing_original import verified_original_bill
        bill=verified_original_bill(s,'QUERY',bill)
    if (not bill or bill.get('dimension')!='QUERY' or bill.get('original')!=query['task']
            or bill.get('amount')!='2' or bill.get('final') is not True
            or not final_usage(db,'QUERY',query['task'],bill)):return None
    reservation=db.execute("SELECT maximum,confirmed,finality FROM reservations WHERE tenant_id='t' AND domain_id='d' AND reservation_id=?",(query['task'],)).fetchone()
    if reservation!=(2,2,1):return None
    return query


def ready(s):
    target=getattr(s,'first_target',None)
    if target is None or not s.profile.get('firstSendContinuation'):return False
    j=target.journal;failed=j.get('sdk-failed-exit');started=j.get('sdk-started');run=j.get('sdk-run')
    intent=s.journal.get('first-send-consumption-intent');effect=s.journal.get('effect');settled=s.journal.get('settled')
    if not all((failed,started,run,intent,effect,settled)) or j.get('sdk-exited') is not None:return False
    try:
        receipt=failed['receipt'];identity=dict(pid=str(started['pid']),creationTime=started['creationTime'])
        if (receipt.get('state') not in ('EXITED','FAILED') or int(started['pid'])<=0
                or any(failed['head'].get(k)!=v for k,v in dict(observation='EXITED',result='FAILED',slotState='RELEASED').items())
                or str(receipt['pid'])!=identity['pid'] or receipt['creationTime']!=identity['creationTime']
                or receipt.get('jobZeroActive') is not True or receipt.get('cleanupComplete') is not True
                or receipt.get('activeProcesses')!=0):return False
        if not all(j.get(k) is not None for k in ('sdk-loaded','sdk-candidate','sdk-barrier')):return False
        auth=intent['authorization'];mapping=s.journal.get('mapping');observation=effect['observation'];raw=observation['rawResponse']
        signed='billingInstallation' in s.profile
        if signed:
            from purchase_billing_original import verified_original_bill
            settled=verified_original_bill(s,'PURCHASE',settled)
        unsigned=dict(auth);auth_digest=unsigned.pop('authorizationDigest')
        binding=target.config['targetRunId']+':0';scope=auth['scope'];grant=auth['grant']
        if (sha(unsigned)!=auth_digest or auth.get('kind')!='UNCONSUMED_FIRST_SEND'
                or auth['executionBindingRef']['objectId']!=binding or run['binding']!=binding
                or scope['targetRunId']+':0'!=binding
                or intent['mapping']!=mapping):return False
        if (grant['attempt_id']!='p-execute' or grant['subject_id']!='p-action' or grant['purpose']!='EXECUTE'
                or grant['mapped_request_digest']!=sha(mapping) or auth['authorizationRef']!=sha(grant)
                or observation['subjectId']!='p-action' or raw.get('knowledge')!='CONFIRMED'
                or raw.get('businessKey')!=mapping['businessKey']
                or effect['requestId']!='p-'+mapping['businessKey'] or raw.get('parametersDigest')!=sha(mapping['parameters'])):return False
        query_effect=observation['purpose']=='QUERY'
        if not query_effect and (observation['purpose']!='EXECUTE' or observation['attemptId']!='p-execute'
                or observation['mappedRequestDigest']!=sha(mapping) or raw.get('requestId')!=effect['requestId']):return False
        if query_effect and raw.get('requestId',effect['requestId'])!=effect['requestId']:return False
        now=datetime.now(timezone.utc).strftime('%Y-%m-%dT%H:%M:%S.%f')[:-3]+'Z'
        if now>=s.deadline:return False
        config=json.loads(Path(s.manager.kernel.config).read_bytes())
        # Current C grants owner delivery authority. The historical token only
        # identifies an already consumed original and is never revalidated for
        # another send. Both generations/fences remain monotone independently.
        if int(config['sender_fence'])<int(grant['sender_fence']):return False
        with closing(sqlite3.connect(Path(s.manager.kernel.database).resolve().as_uri()+'?mode=ro',uri=True)) as db:
            db.execute('BEGIN')
            domain=db.execute("SELECT mode,writer_generation FROM domain_state WHERE tenant_id='t' AND domain_id='d'").fetchone()
            if domain is None or domain[0]!='SERVING' or int(domain[1])<int(scope['writerGeneration']):return False
            generation=domain[1]
            proof=db.execute("SELECT statement FROM requalification_proofs WHERE tenant_id='t' AND domain_id='d' AND writer_generation=? AND consumed=1 AND not_after>? ORDER BY rowid DESC LIMIT 1",(generation,now)).fetchone()
            if proof is None or int(json.loads(proof[0])['newSenderFence'])!=int(config['sender_fence']):return False
            work=db.execute("SELECT w.owner,w.commitment,c.body FROM work_items w JOIN work_contracts c ON c.tenant_id=w.tenant_id AND c.domain_id=w.domain_id AND c.work_id=w.work_id AND c.revision=w.contract_revision WHERE w.tenant_id='t' AND w.domain_id='d' AND w.work_id='p'").fetchone()
            if work is None or work[:2]!=('purchase-owner','ACCEPTED') or json.loads(work[2])['deadline']!=s.deadline:return False
            if db.execute("SELECT binding_id,effect_knowledge FROM actions WHERE tenant_id='t' AND domain_id='d' AND action_id='p-action' AND work_id='p'").fetchone()!=('p-run:0','CONFIRMED'):return False
            original=db.execute("SELECT action_id,binding_id,purpose,mapped_digest,mapped_body FROM attempts WHERE tenant_id='t' AND domain_id='d' AND attempt_id='p-execute'").fetchone()
            adopted=db.execute("SELECT body FROM source_observations WHERE tenant_id='t' AND domain_id='d' AND observation_id=?",(observation['observationId'],)).fetchone()
            token=db.execute("SELECT body FROM first_send_authorizations WHERE tenant_id='t' AND domain_id='d' AND attempt_id='p-execute' AND ticket_id=? AND authorization_ref=?",(s.profile['firstSendContinuation']['ticketId'],auth['authorizationRef'])).fetchone()
            current_auth=db.execute("SELECT authorization_ref FROM first_send_authorization_heads WHERE tenant_id='t' AND domain_id='d' AND attempt_id='p-execute' ORDER BY revision DESC LIMIT 1").fetchone()
            head=db.execute("SELECT h.observation,h.result,h.slot_state,h.body,b.admission,b.desired_mode FROM runtime_run_heads h JOIN run_bindings b USING(tenant_id,domain_id,binding_id) WHERE h.tenant_id='t' AND h.domain_id='d' AND h.binding_id=? AND b.work_id='p'",(binding,)).fetchone()
            if (original is None or original[:4]!=('p-action','p-run:0','EXECUTE',sha(mapping)) or json.loads(original[4])!=mapping
                    or adopted is None or json.loads(adopted[0])!=observation or token is None or json.loads(token[0])!=auth or current_auth!=(auth['authorizationRef'],)
                    or head is None or head[:3]!=('EXITED','FAILED','RELEASED') or head[4:]!=('RETIRED','STOP')
                    or json.loads(head[3])['processIdentity']!=identity):return False
            costs=db.execute("SELECT dimension,approved,charged,outstanding FROM allocations WHERE tenant_id='t' AND domain_id='d' AND work_id='p' ORDER BY dimension").fetchall()
            if costs!=[('PURCHASE',24,21,0),('QUERY',4,2 if query_effect else 0,0)]:return False
            if db.execute("SELECT maximum,confirmed,finality FROM reservations WHERE tenant_id='t' AND domain_id='d' AND reservation_id='p-action:PURCHASE:TEST_CNY_FEN'").fetchone()!=(24,21,1):return False
            if not final_usage(db,'PURCHASE',effect['requestId'],settled):return False
            query=original_query(s,db,effect,mapping) if query_effect else None
            if query_effect and query is None:return False
        with closing(sqlite3.connect((s.root/'d.db').resolve().as_uri()+'?mode=ro',uri=True)) as db:
            consumed=db.execute("SELECT body FROM first_send_consumption WHERE tenant='t' AND domain='d' AND attempt_id='p-execute' AND authorization_ref=? AND authorization_digest=?",(auth['authorizationRef'],auth_digest)).fetchone()
            if consumed is None or json.loads(consumed[0])!=auth:return False
            sent=db.execute("SELECT state,fingerprint FROM send_journal WHERE tenant='t' AND domain='d' AND attempt_id='p-execute'").fetchone()
            spool=db.execute("SELECT body FROM observation_spool WHERE tenant='t' AND domain='d' AND attempt_id=? AND observation_id=?",(observation['attemptId'],observation['observationId'])).fetchone()
            if sent!=('SEND_STARTED',auth['authorizationRef']):return False
            if not query_effect and (spool is None or json.loads(spool[0])!=observation):return False
            if query_effect and spool is not None and json.loads(spool[0])!=observation:return False
        with closing(sqlite3.connect((s.root/'source.db').resolve().as_uri()+'?mode=ro',uri=True)) as db:
            actual=db.execute('SELECT receipt FROM requests WHERE request_id=?',(effect['requestId'],)).fetchone()
            bill=db.execute("SELECT body FROM s2_bills WHERE dimension='PURCHASE' AND original=?",(effect['requestId'],)).fetchone()
            if actual is None or (not signed and (bill is None or json.loads(bill[0])!=settled)) or settled.get('final') is not True:return False
            actual=json.loads(actual[0])
            if settled.get('dimension')!='PURCHASE' or settled.get('original')!=effect['requestId'] or settled.get('amount')!='21':return False
            if query_effect:
                bill=db.execute("SELECT body FROM s2_bills WHERE dimension='QUERY' AND original=?",(query['task'],)).fetchone()
                if not signed and (bill is None or json.loads(bill[0])!=s.journal.get('query-bill')):return False
        if query_effect:
            from controller_application import PurchaseOriginal
            reader=PurchaseOriginal(getattr(s.manager,'root',s.root),dict(action='p-action',attempt=query['attempt'],
                account='synthetic-account',d=str(s.root/'d.db'),source=str(s.root/'source.db'),
                bills=[dict(dimension='PURCHASE',original=effect['requestId']),dict(dimension='QUERY',original=query['task'])]),
                authority=s.manager.kernel.database)
            original=reader.readback()
            if original is None:return False
            if spool is None and (observation!=original or effect.get('sourceReadback')!=reader.provenance):return False
        source_original(s,mapping,actual)
        if any(raw.get(k)!=v for k,v in actual.items()):return False
        return True
    except (KeyError,TypeError,ValueError,OSError,sqlite3.Error,RuntimeError):return False
