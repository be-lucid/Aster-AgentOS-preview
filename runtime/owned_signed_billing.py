"""Original signed revision-one fees through the existing manual native slots.

No execution/QUERY path or native deadline is defined here. The caller supplies
the original bounded submit/replay callback and the original disposition end.
"""
from contextlib import closing
from copy import deepcopy
from datetime import datetime,timezone
from pathlib import Path
from types import SimpleNamespace
import json,sqlite3
from purchase_accounting_service import PurchaseAccountingService
from purchase_billing import bill_digest
from purchase_billing_original import verified_original_bill
from purchase_installation_pin import read_pinned_purchase_installation

class _OriginalIntents:
    def __init__(self,path):self.path=path
    def get(self,name):
        with closing(sqlite3.connect(self.path.as_uri()+'?mode=ro',uri=True)) as db:
            row=db.execute('SELECT body FROM controller_intent WHERE name=?',(name,)).fetchone()
        return None if row is None else json.loads(row[0])

class _RevisionOneSource:
    def __init__(self,source,profile):self.source,self.profile=source,profile
    def call(self,frame):
        if (not isinstance(frame,dict) or set(frame)!={'method','dimension','original'}
            or frame['method'] not in ('billHistory','billEnvelope') or frame['dimension'] not in self.profile['services']
            or frame['original']!=self.profile['services'][frame['dimension']]['scope']['original']):raise RuntimeError('OWNED_SIGNED_SOURCE_SCOPE')
        result=self.source.call(frame)
        if frame['method']=='billHistory':
            entries=result.get('history') if isinstance(result,dict) else None
            if not isinstance(entries,list) or len(entries)!=1 or entries[0].get('bill',{}).get('revision')!='1':raise RuntimeError('OWNED_SIGNED_MULTI_REVISION_NOT_SUPPORTED')
        return result

class OwnedSignedBilling:
    def __init__(self,root,profile,pin,authority,source,submit,*,not_after):
        self.root=Path(root).resolve();self.profile=deepcopy(profile);self.pin=deepcopy(pin)
        self.authority=Path(authority).resolve();self.submit=submit;self.not_after=not_after;self.called=False
        self.current()
        purchase=self.root/'controller/purchase'
        self.service=SimpleNamespace(root=purchase,profile=self.profile,source=None,
            manager=SimpleNamespace(kernel=SimpleNamespace(database=self.authority)),journal=_OriginalIntents(purchase/'service.db'),
            spec=self.spec,command=self.command)
        self.facade=PurchaseAccountingService(self.service)
        self.service.source=_RevisionOneSource(source,self.facade.profile)
    def current(self):
        if datetime.now(timezone.utc)>=self.not_after:raise RuntimeError('MANUAL_ORIGINAL_WINDOW_EXPIRED')
        try:original=read_pinned_purchase_installation(self.root,self.pin,required=True,signed_required=True)
        except (ValueError,OSError,RuntimeError) as error:raise RuntimeError('OWNED_SIGNED_ORIGINAL_INSTALLATION_REQUIRED') from error
        if original!=self.profile:raise RuntimeError('OWNED_SIGNED_ORIGINAL_INSTALLATION_REQUIRED')
    def spec(self):
        with closing(sqlite3.connect(self.authority.as_uri()+'?mode=ro',uri=True)) as db:
            row=db.execute("SELECT body FROM actions WHERE tenant_id='t' AND domain_id='d' AND action_id='p-action'").fetchone()
        if row is None:raise RuntimeError('OWNED_SIGNED_ORIGINAL_ACTION_REQUIRED')
        return json.loads(row[0])
    def fixed_submit(self,dimension,usage,witnesses):
        self.current()
        result=self.submit('bill-'+dimension,'RecordUsage',deepcopy(usage),deepcopy(witnesses))
        self.called=True
        return result
    def command(self,role,name,kind,payload,*,witnesses):
        dimension=payload.get('resourceDimension');scope=self.facade.profile['services'].get(dimension,{}).get('scope')
        if (role!='purchase-owner' or kind!='RecordUsage' or scope is None or payload.get('revision')!='1' or 'correctionOf' in payload
            or name!='bill-lineage-'+bill_digest(dict(scope=scope,usage=payload))
            or witnesses!={'meters':{scope['recordId']:payload}}):raise RuntimeError('OWNED_SIGNED_ORIGINAL_USAGE_REQUIRED')
        return self.fixed_submit(dimension,payload,witnesses)
    def settle(self,dimension,original):
        self.current();self.called=False
        selected=self.facade.profile['services'].get(dimension)
        if selected is None or original!=selected['scope']['original']:raise RuntimeError('OWNED_SIGNED_ORIGINAL_SCOPE_REQUIRED')
        summary=None
        for _ in range(2):
            summary=self.facade.purchase() if dimension=='PURCHASE' else self.facade.query(self.service.journal.get('original-query'))
            if summary.get('state')!='BILLING_ORIGINAL_RECEIPT_RECOVERED':break
        if not self.facade.current(summary):raise RuntimeError('OWNED_SIGNED_BILLING_NOT_CURRENT:'+str(summary))
        try:bill=verified_original_bill(self.service,dimension,summary)
        except ValueError as error:raise RuntimeError('OWNED_SIGNED_ORIGINAL_BILL_REQUIRED') from error
        path=self.service.root/'accounting'/dimension.lower()/'lineage.db'
        with closing(sqlite3.connect(path.as_uri()+'?mode=ro',uri=True)) as db:
            row=db.execute('SELECT payload FROM intents WHERE digest=?',(summary['headBillDigest'],)).fetchone()
        if row is None:raise RuntimeError('OWNED_SIGNED_ORIGINAL_USAGE_REQUIRED')
        usage=json.loads(row[0]);witnesses={'meters':{selected['scope']['recordId']:usage}}
        # Adoption from B can bypass the adapter callback, including a native
        # reply lost after commit. Always complete the existing manual packet
        # slot once; its outer journal preserves the exact original header.
        if not self.called:self.fixed_submit(dimension,usage,witnesses)
        try:verified_original_bill(self.service,dimension,summary)
        except ValueError as error:raise RuntimeError('OWNED_SIGNED_ORIGINAL_BILL_REQUIRED') from error
        return dict(bill=bill,usage=usage,witnesses=witnesses,summary=summary)
