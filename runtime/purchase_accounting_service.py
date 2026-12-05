"""Normal Service accounting facade: original fees only, no execution path."""
from contextlib import closing
import json,sqlite3
from cryptography.exceptions import InvalidSignature
from pathlib import Path
from purchase_billing import canonical,bill_digest,quantity
from purchase_billing_service import PurchaseBillingService
from purchase_billing_scope import validate_installation_profile,validate_purchase_spec,verify_query_original,reference


class _CurrentSource:
    def __init__(self,service,scope):self.service,self.scope=service,scope
    def call(self,frame):
        expected=dict(dimension=self.scope['dimension'],original=self.scope['original'])
        if set(frame)!={'method','dimension','original'} or frame['method'] not in ('billHistory','billEnvelope') or any(frame[k]!=v for k,v in expected.items()):raise RuntimeError('BILLING_SOURCE_READ_ONLY')
        channel=self.service.source
        if channel is None:raise RuntimeError('ORIGINAL_SOURCE_CHANNEL_REQUIRED')
        return channel.call(frame)


class PurchaseAccountingService:
    def __init__(self,service):
        self.service=service
        self.profile=validate_installation_profile(service.profile.get('billingInstallation'))
        self.authority=Path(service.manager.kernel.database).resolve()
        self.root=Path(service.root)/'accounting';self.root.mkdir(exist_ok=True)
        identity=canonical(dict(profile=self.profile,authority=str(self.authority)))
        with closing(sqlite3.connect(self.root/'identity.db')) as db,db:
            db.execute('PRAGMA synchronous=FULL');db.execute('CREATE TABLE IF NOT EXISTS identity(singleton INTEGER PRIMARY KEY,body BLOB NOT NULL)')
            db.execute('INSERT OR IGNORE INTO identity VALUES(1,?)',(identity,))
            if db.execute('SELECT body FROM identity').fetchone()[0]!=identity:raise ValueError('BILLING_INSTALLATION_IDENTITY_CONFLICT')
        self.adapters={};self.channels={};self._checkpoint_failure=None

    @staticmethod
    def current(result):
        return isinstance(result,dict) and result.get('state')=='BILLING_CURRENT' and result.get('costFinal') is True

    def wait(self,state,dimension,detail=None):
        return dict(state=state,owner='purchase-owner',dimension=dimension,detail=detail,retainOriginalReserve=True,effectKnowledge='NOT_INFERRED_FROM_BILL')

    def _spec(self):
        validate_purchase_spec(self.profile,self.service.spec())
        with closing(sqlite3.connect(self.authority.as_uri()+'?mode=ro',uri=True)) as db:
            db.execute('BEGIN')
            row=db.execute('SELECT work_id,effect_knowledge,body FROM actions WHERE tenant_id=? AND domain_id=? AND action_id=?',('t','d','p-action')).fetchone()
            if row is None or row[0]!='p' or db.execute('SELECT owner FROM work_items WHERE tenant_id=? AND domain_id=? AND work_id=?',('t','d','p')).fetchone()!=('purchase-owner',):raise ValueError('ORIGINAL_PURCHASE_ACTION_OWNER_REQUIRED')
            validate_purchase_spec(self.profile,json.loads(row[2]))
            return row[1]

    def _submit(self,dimension,name,usage):
        scope=self.profile['services'][dimension]['scope']
        required=dict(meterAuthority=reference(scope['meter']),accountRef=reference(scope['account']),resourceDimension=dimension,unit=scope['unit'],billableInvocationRef=reference(scope['reservation']),streamId=scope['original'],recordId=scope['recordId'],mode='CUMULATIVE',finalFlag=True,evidenceRef=reference(scope['recordId']))
        if set(usage) not in (set(required)|{'amount','revision'},set(required)|{'amount','revision','correctionOf'}) or any(usage.get(k)!=v for k,v in required.items()):raise RuntimeError('EXACT_ORIGINAL_BILLING_PAYLOAD_REQUIRED')
        quantity(usage['amount']);quantity(usage['revision'])
        if quantity(usage['revision'])<1:raise RuntimeError('EXACT_ORIGINAL_BILLING_PAYLOAD_REQUIRED')
        correction=usage.get('correctionOf')
        if correction is not None and (set(correction)!={'tenantId','authorityDomain','objectId'} or correction['tenantId']!='t' or correction['authorityDomain']!='d' or not isinstance(correction['objectId'],str) or not correction['objectId']):raise RuntimeError('EXACT_ORIGINAL_BILLING_PAYLOAD_REQUIRED')
        if name!='bill-lineage-'+bill_digest(dict(scope=scope,usage=usage)):raise RuntimeError('ORIGINAL_BILLING_COMMAND_ID_REQUIRED')
        payload=json.loads(canonical(usage))
        checkpoint=getattr(self.service,'checkpoint',None)
        if dimension=='PURCHASE' and checkpoint is not None:
            # Source history/current envelope and this financial intent were
            # durably verified before the adapter invokes its submit callback.
            # Keep the precise old cut before entering service.command.
            adapter=self.adapters[dimension]
            with adapter.billing.db() as db:
                original=db.execute('SELECT i.payload,s.envelope FROM intents i JOIN source_attestations s ON s.digest=i.attestation WHERE i.name=?',(name,)).fetchone()
            if original is None or original[0]!=canonical(payload):raise RuntimeError('ORIGINAL_BILLING_CHECKPOINT_INTENT_REQUIRED')
            try:checkpoint('purchase-bill-source')
            except (RuntimeError,OSError,TimeoutError) as error:
                # A synchronous exception here proves this exact invocation
                # never entered command. A hard process exit takes no except
                # path. Never infer this from an absent B/Source receipt.
                self._checkpoint_failure=dict(pending=dict(envelope=json.loads(original[1])),name=name,reason=type(error).__name__)
                raise
        from original_financial_observation import plan
        selected=plan(self.service.manager.kernel,scope,self.profile['sourceIssuer'])
        if selected is None:
            return self.service.command(scope['owner'],name,'RecordUsage',payload,witnesses={'meters':{scope['recordId']:payload}})
        adapter=self.adapters[dimension]
        with adapter.billing.db() as db:
            original=db.execute('SELECT i.payload,s.envelope FROM intents i JOIN source_attestations s ON s.digest=i.attestation WHERE i.name=?',(name,)).fetchone()
        if original is None or original[0]!=canonical(payload):raise RuntimeError('ORIGINAL_BILLING_CHECKPOINT_INTENT_REQUIRED')
        from original_financial_observation import submit_original
        witnesses={'meters':{scope['recordId']:payload},'original-bills':{scope['recordId']:json.loads(original[1])}}
        if selected.get('correctionIssuer') is not None and quantity(payload['revision'])>1:
            if selected['correctionIssuer']!=self.profile['authorizationIssuer']:raise RuntimeError('ORIGINAL_CORRECTION_AUTHORITY_REQUIRED')
            from original_financial_observation import verify_correction_authorization
            from datetime import datetime,timezone
            try:
                cached=adapter.get('verified');entries=cached['history'];revision=quantity(payload['revision'])
                if len(entries)<revision:raise ValueError('ORIGINAL_CORRECTION_AUTHORITY_REQUIRED')
                entry,prior=entries[revision-1],entries[revision-2]
                approval=entry.get('authorization')
                now=datetime.now(timezone.utc).strftime('%Y-%m-%dT%H:%M:%S.%f')[:-3]+'Z'
                if approval is None or verify_correction_authorization(scope,self.profile['sourceIssuer'],selected['correctionIssuer'],approval,entry['bill'],prior['bill'],now)!=entry['authorizationDigest']:
                    raise ValueError('ORIGINAL_CORRECTION_AUTHORITY_REQUIRED')
            except (ValueError,KeyError,TypeError,IndexError) as error:
                raise RuntimeError('ORIGINAL_CORRECTION_AUTHORITY_REQUIRED') from error
            witnesses['original-corrections']={scope['recordId']:approval}
        return submit_original(self.service,name,payload,selected,witnesses)

    def _tick(self,dimension):
        if dimension not in self.adapters:
            profile=self.profile['services'][dimension]
            channel=self.channels[dimension]=_CurrentSource(self.service,profile['scope'])
            self.adapters[dimension]=PurchaseBillingService(self.root/dimension.lower(),profile,self.authority,channel,lambda name,usage:self._submit(dimension,name,usage))
        adapter=self.adapters[dimension]
        adapter.source=self.channels[dimension] if self.service.source is not None else None
        pending=adapter.get('pending')
        if pending is not None:
            # Only the persisted, previously verified financial intent can be
            # continued. A lost reply uses its exact original RPC first. Only
            # an independently checked Native rejection allows fresh CAS.
            cached=adapter.get('verified')
            try:
                entries=adapter.verify_history(dict(state='KNOWN',scope=adapter.profile['scope'],sourceIssuer=adapter.profile['sourceIssuer'],history=cached['history'],headBillDigest=cached['headBillDigest']),cached['history'][-1]['envelope'])
                if pending['envelope'] not in [entry['envelope'] for entry in entries]:raise ValueError('PENDING_BILL_NOT_IN_VERIFIED_HISTORY')
                with adapter.billing.db() as db:
                    rows=db.execute('SELECT i.name,i.payload FROM intents i JOIN source_attestations a ON a.digest=i.attestation WHERE a.envelope=?',(canonical(pending['envelope']),)).fetchall()
                if len(rows)!=1:raise ValueError('ORIGINAL_BILLING_CHECKPOINT_INTENT_REQUIRED')
                from original_financial_observation import plan
                if plan(self.service.manager.kernel,adapter.profile['scope'],adapter.profile['sourceIssuer']) is not None:
                    self._submit(dimension,rows[0][0],json.loads(rows[0][1]))
            except (RuntimeError,OSError,TimeoutError,ValueError,KeyError,TypeError,IndexError,InvalidSignature):
                pass  # The read-only pending path below retains the original hold.
        self._checkpoint_failure=None
        result=adapter.tick()
        failed=self._checkpoint_failure
        if failed is not None and adapter.get('pending')==failed['pending']:
            # The adapter conservatively marked callback failure UNKNOWN. Only
            # this same stack's exact pre-command failure is proven unentered;
            # retain its original intent/cache for a legal first submission.
            adapter.put('pending',None)
            return self.wait('WAIT_BILL_CHECKPOINT',dimension,dict(originalIntent=failed['name'],financialCommandEntered=False,reason=failed['reason']))
        return result

    def purchase(self):
        try:knowledge=self._spec()
        except (ValueError,KeyError,TypeError,sqlite3.Error) as error:return self.wait('P_WAIT_BILLING_SCOPE','PURCHASE',str(error))
        if knowledge!='CONFIRMED':return self.wait('P_WAIT_ORIGINAL_EFFECT','PURCHASE')
        return self._tick('PURCHASE')

    def query(self,queryOriginal):
        try:
            self._spec()
            verify_query_original(self.profile,queryOriginal,self.authority)
        except (ValueError,KeyError,TypeError,sqlite3.Error) as error:return self.wait('P_WAIT_QUERY_BILLING_SCOPE','QUERY',str(error))
        return self._tick('QUERY')
