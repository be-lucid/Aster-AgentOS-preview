"""Read signed Source history, then reconcile original billing without effects.

The installed profile owns scope/key selection. This adapter calls only Source
billHistory/billEnvelope and B RecordUsage, never EXECUTE, paid QUERY or Serving.
"""
from contextlib import closing
import json,sqlite3
from pathlib import Path
from cryptography.exceptions import InvalidSignature
from purchase_billing import PurchaseBilling,canonical,bill_digest,quantity


class _HistoryBilling(PurchaseBilling):
    """Allow authoritative historical adoption when B already has a later head.

    No synthetic database/view is made. The old opaque Ref must be reachable via
    actual immutable B charges/facts and the current cumulative correction chain.
    """
    verified=None
    def _original_usage(self,usage):
        proof,status=super()._original_usage(usage)
        if status!='B_CURRENT_USAGE_DIFFERENT' or self.verified is None:return proof,status
        source_history=json.loads(self.verified)
        s=self.scope
        with closing(sqlite3.connect(self.authority.as_uri()+'?mode=ro',uri=True)) as db:
            db.execute('BEGIN')
            owner=db.execute('''SELECT w.owner,a.work_id,a.dimension,a.unit FROM reservations r
                JOIN allocations a USING(tenant_id,domain_id,allocation_id)
                JOIN work_items w ON w.tenant_id=a.tenant_id AND w.domain_id=a.domain_id AND w.work_id=a.work_id
                WHERE r.tenant_id=? AND r.domain_id=? AND r.reservation_id=?''',(s['tenant'],s['domain'],s['reservation'])).fetchone()
            if owner!=(s['owner'],s['work'],s['dimension'],s['unit']):return None,'B_WORK_OWNER_SCOPE_MISMATCH'
            row=db.execute('SELECT body FROM usage_meter_states WHERE tenant_id=? AND domain_id=? AND reservation_id=?',(s['tenant'],s['domain'],s['reservation'])).fetchone()
            if row is None:return None,'B_CURRENT_HEAD_REQUIRED'
            state=json.loads(row[0]);current=state.get('cumulative') or {};last=quantity(str(current.get('revision')))
            target=quantity(usage['revision'])
            if not target<last<=len(source_history):return None,'B_HEAD_OUTSIDE_VERIFIED_SOURCE_HISTORY'
            db.row_factory=sqlite3.Row
            charges=[dict(r) for r in db.execute('SELECT usage_id,debit,refund,before_total,after_total,body FROM usage_charge_entries WHERE tenant_id=? AND domain_id=? AND reservation_id=?',(s['tenant'],s['domain'],s['reservation']))]
            if len(charges)!=last:return None,'B_ORIGINAL_CHARGE_HISTORY_INCOMPLETE'
            prior_ref=None;previous_amount=0;debits=refunds=0;proofs={};payloads={}
            for revision in range(1,last+1):
                bill=source_history[revision-1]['bill']
                expected=self.usage(bill,prior_ref)
                matched=[r for r in charges if json.loads(r['body']).get('revision')==str(revision)]
                if len(matched)!=1 or json.loads(matched[0]['body'])!=expected:return None,'B_SOURCE_CORRECTION_CHAIN_MISMATCH'
                charge=matched[0];amount=quantity(bill['amount']);debit=max(0,amount-previous_amount);refund=max(0,previous_amount-amount)
                if (charge['before_total'],charge['after_total'],charge['debit'],charge['refund'])!=(previous_amount,amount,debit,refund):return None,'B_CHARGE_ARITHMETIC_MISMATCH'
                ref=self.ref(charge['usage_id']);digest=bill_digest(expected)
                observations=db.execute('SELECT fingerprint,body FROM usage_observations WHERE tenant_id=? AND domain_id=? AND meter=? AND account=? AND stream=? AND record_id=? AND revision=?',(s['tenant'],s['domain'],s['meter'],s['account'],s['original'],s['recordId'],revision)).fetchall()
                if len(observations)!=1 or observations[0]['fingerprint']!=digest or json.loads(observations[0]['body'])!=expected:return None,'B_ORIGINAL_USAGE_OBSERVATION_REQUIRED'
                facts=db.execute("SELECT body FROM facts WHERE tenant_id=? AND domain_id=? AND json_extract(CAST(body AS TEXT),'$.command.payloadType')='RecordUsage' AND json_extract(CAST(body AS TEXT),'$.command.payload.billableInvocationRef.objectId')=? AND json_extract(CAST(body AS TEXT),'$.result.status')='COMMITTED' ORDER BY commit_seq",(s['tenant'],s['domain'],s['reservation'])).fetchall()
                fact=next((json.loads(r['body']) for r in facts if json.loads(r['body'])['command']['payload']==expected and json.loads(r['body'])['result']['result'].get('usageRef')==ref),None)
                if fact is None:return None,'B_ORIGINAL_COMMITTED_RECEIPT_MISSING'
                proofs[revision]=dict(usageRef=ref,payloadDigest=digest,originalFactDigest=bill_digest(fact),result=fact['result']['result'])
                payloads[revision]=expected;prior_ref=ref;previous_amount=amount;debits+=debit;refunds+=refund
            if (current.get('receipt'),current.get('digest'),str(current.get('amount')))!=(prior_ref['objectId'],bill_digest(payloads[last]),str(previous_amount)):return None,'B_CUMULATIVE_HEAD_CHAIN_MISMATCH'
            if (str(state.get('recognized')),str(state.get('debited')),str(state.get('refunded')))!=(str(previous_amount),str(debits),str(refunds)):return None,'B_CUMULATIVE_TOTALS_MISMATCH'
            if payloads[target]!=usage:return None,'B_HISTORICAL_PAYLOAD_MISMATCH'
            proof=proofs[target]
            proof['historicalReadback']=dict(currentReceipt=prior_ref,chainDigest=bill_digest([proofs[i] for i in range(1,last+1)]))
            return proof,'MATCH'


class PurchaseBillingService:
    def __init__(self,root,profile,authority_database,source_channel,submit):
        if set(profile)!={'version','scope','sourceIssuer'} or profile['version']!='purchase-billing-service/1':raise ValueError('TRUSTED_BILLING_PROFILE_REQUIRED')
        self.root=Path(root);self.root.mkdir(parents=True,exist_ok=True)
        self.profile=json.loads(canonical(profile));self.source,self.submit=source_channel,submit
        self.billing=_HistoryBilling(self.root/'lineage.db',self.profile['scope'],self.profile['sourceIssuer'],authority_database)
        self.path=self.root/'service.db'
        with closing(sqlite3.connect(self.path)) as db,db:
            db.executescript('CREATE TABLE IF NOT EXISTS identity(singleton INTEGER PRIMARY KEY,body BLOB NOT NULL);CREATE TABLE IF NOT EXISTS state(name TEXT PRIMARY KEY,body BLOB NOT NULL);')
            identity=canonical(dict(profile=self.profile,authority=str(Path(authority_database).resolve())))
            db.execute('INSERT OR IGNORE INTO identity VALUES(1,?)',(identity,))
            if db.execute('SELECT body FROM identity').fetchone()[0]!=identity:raise ValueError('BILLING_SERVICE_IDENTITY_CONFLICT')
    def get(self,name):
        with closing(sqlite3.connect(self.path)) as db:row=db.execute('SELECT body FROM state WHERE name=?',(name,)).fetchone()
        return None if row is None else json.loads(row[0])
    def put(self,name,value):
        with closing(sqlite3.connect(self.path)) as db,db:
            db.execute('PRAGMA synchronous=FULL')
            db.execute('INSERT INTO state VALUES(?,?) ON CONFLICT(name) DO UPDATE SET body=excluded.body',(name,canonical(value)))
        return value
    def wait(self,state,detail=None):return dict(state=state,owner=self.profile['scope']['owner'],detail=detail)
    def verify_history(self,history,current):
        if not isinstance(history,dict) or history.get('state')!='KNOWN' or history.get('scope')!=self.profile['scope'] or history.get('sourceIssuer')!=self.profile['sourceIssuer']:raise ValueError('SOURCE_HISTORY_SCOPE_REQUIRED')
        entries=history.get('history')
        if not isinstance(entries,list) or not 1<=len(entries)<=128:raise ValueError('SOURCE_COMPLETE_HISTORY_REQUIRED')
        previous=None
        for revision,entry in enumerate(entries,1):
            bill,parent=self.billing.verify(entry['envelope'])
            if (bill!=entry['bill'] or bill['revision']!=str(revision) or bill['final'] is not True or entry['billDigest']!=bill_digest(bill)
                    or parent!=previous or entry.get('previousBillDigest')!=previous):raise ValueError('SOURCE_HISTORY_PREDECESSOR_MISMATCH')
            authorization=entry.get('authorizationDigest')
            if revision==1 and authorization is not None:raise ValueError('SOURCE_ORIGINAL_REVISION_REQUIRED')
            if revision>1 and (not isinstance(authorization,str) or len(authorization)!=64 or any(c not in '0123456789abcdef' for c in authorization)):raise ValueError('SOURCE_AUTHORIZATION_HISTORY_REQUIRED')
            previous=entry['billDigest']
        if history.get('headBillDigest')!=previous or current!=entries[-1]['envelope']:raise ValueError('SOURCE_CURRENT_HEAD_MISMATCH')
        self.billing.verify(current)
        return entries
    def tick(self):
        pending=self.get('pending')
        if pending is not None:
            # A lost B reply may only read back the exact original. No new B
            # request, Source call, effect or paid QUERY is sent on this path.
            cached=self.get('verified')
            if cached is None:return self.wait('WAIT_ORIGINAL_B_RECEIPT','VERIFIED_SOURCE_HISTORY_MISSING')
            try:
                entries=self.verify_history(dict(state='KNOWN',scope=self.profile['scope'],sourceIssuer=self.profile['sourceIssuer'],history=cached['history'],headBillDigest=cached['headBillDigest']),cached['history'][-1]['envelope'])
                if pending['envelope'] not in [entry['envelope'] for entry in entries]:raise ValueError('PENDING_BILL_NOT_IN_VERIFIED_HISTORY')
            except (ValueError,KeyError,TypeError,IndexError,InvalidSignature) as error:return self.wait('WAIT_ORIGINAL_B_RECEIPT',str(error))
            self.billing.verified=canonical(entries)
            def read_only(*args):raise RuntimeError('ORIGINAL_B_RECEIPT_STILL_UNKNOWN')
            result=self.billing.observe(pending['envelope'],read_only)
            if result['state'] not in ('ADOPTED_ORIGINAL','RECORDED','REPLAY','STALE'):return self.wait('WAIT_ORIGINAL_B_RECEIPT',result)
            self.put('pending',None)
            return dict(state='BILLING_ORIGINAL_RECEIPT_RECOVERED',owner=self.profile['scope']['owner'],result=result,effectKnowledge='NOT_INFERRED_FROM_BILL')
        if self.source is None:return self.wait('WAIT_SOURCE_BILL_CHANNEL')
        try:
            s=self.profile['scope'];history=self.source.call(dict(method='billHistory',dimension=s['dimension'],original=s['original']))
            current=self.source.call(dict(method='billEnvelope',dimension=s['dimension'],original=s['original']))
            entries=self.verify_history(history,current)
        except (ValueError,KeyError,TypeError,RuntimeError,OSError,InvalidSignature) as error:return self.wait('WAIT_SOURCE_BILL_HISTORY',str(error))
        self.billing.verified=canonical(entries);self.put('verified',dict(history=entries,headBillDigest=history['headBillDigest']))
        results=[]
        for entry in entries:
            attempted=False
            def submit(name,usage):
                nonlocal attempted
                attempted=True
                try:return self.submit(name,usage)
                except (RuntimeError,OSError,TimeoutError):
                    self.put('pending',dict(envelope=entry['envelope']))
                    raise
            result=self.billing.observe(entry['envelope'],submit);results.append(result)
            if result['state'] not in ('ADOPTED_ORIGINAL','RECORDED','REPLAY','STALE'):
                if attempted and result['state'] in ('WAIT_B_RECEIPT','WAIT_ORIGINAL_USAGE') and self.get('pending') is None:self.put('pending',dict(envelope=entry['envelope']))
                return self.wait('WAIT_BILL_RECONCILIATION',result)
        with self.billing.db() as db:
            row=db.execute('SELECT payload FROM intents WHERE digest=?',(history['headBillDigest'],)).fetchone()
        proof,status=self.billing.original_usage(json.loads(row[0])) if row else (None,'B_HEAD_INTENT_REQUIRED')
        if proof is None or proof['usageRef']!=results[-1]['usageRef']:return self.wait('WAIT_ORIGINAL_B_HEAD',status)
        return dict(state='BILLING_CURRENT',owner=s['owner'],headBillDigest=history['headBillDigest'],amount=entries[-1]['bill']['amount'],costFinal=True,results=results,effectKnowledge='NOT_INFERRED_FROM_BILL')
