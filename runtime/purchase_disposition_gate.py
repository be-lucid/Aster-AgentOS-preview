"""Additional parent pipe restriction; B and D still authorize every QUERY.

This fresh scope never asserts continuity of a dead first-send owner. It cannot
send an EXECUTE, infer absence, or bypass the normal B/D recheck protocol.
"""
from contextlib import closing
from datetime import datetime,timezone
from pathlib import Path
import json,sqlite3
from purchase_first_send import sha

class OriginalDispositionGate:
    def __init__(self,root,authority,configuration,business_key):
        self.root=Path(root);self.authority=Path(authority);self.configuration=Path(configuration)
        self.business=business_key;self.request='p-'+business_key;self.state='READY'
        with closing(self.readonly(self.authority)) as db:
            row=db.execute("SELECT mapped_body FROM attempts WHERE tenant_id='t' AND domain_id='d' AND action_id='p-action' AND attempt_id='p-execute' AND purpose='EXECUTE'").fetchone()
        if row is None or json.loads(row[0]).get('businessKey')!=business_key:raise RuntimeError('ORIGINAL_DISPOSITION_EXEC_ANCHOR_REQUIRED')
        self.parameters_digest=sha(json.loads(row[0])['parameters'])
        from purchase_authorized_channel import OriginalFinancialScope
        self.financial=OriginalFinancialScope(self.root,business_key)
    def readonly(self,path):return sqlite3.connect(Path(path).resolve().as_uri()+'?mode=ro',uri=True)
    def current(self,grant,mapping):
        if getattr(self,'authorization',None) is not None:
            from purchase_query import query_first_send_authorization
            if query_first_send_authorization(self.authority,grant['attempt_id'],mapping,self.configuration)!=self.authorization:raise RuntimeError('ORIGINAL_DISPOSITION_CURRENT_B_AUTHORIZATION_REQUIRED')
            if mapping.get('businessKey')!=self.business or mapping.get('requestId')!=self.request:raise RuntimeError('ORIGINAL_DISPOSITION_QUERY_SCOPE')
            return
        now=datetime.now(timezone.utc).strftime('%Y-%m-%dT%H:%M:%S.%f')[:-3]+'Z'
        if (grant.get('purpose')!='QUERY' or grant.get('subject_id')!='p-action' or grant.get('tenant')!='t' or grant.get('domain')!='d'
            or grant.get('not_after','')<=now or str(grant.get('sender_fence'))!=str(json.loads(self.configuration.read_bytes())['sender_fence'])
            or mapping.get('businessKey')!=self.business or mapping.get('requestId')!=self.request or not mapping.get('queryOccurrence')
            or set(mapping)!={'businessKey','requestId','queryOccurrence'}):raise RuntimeError('ORIGINAL_DISPOSITION_QUERY_SCOPE')
        with closing(self.readonly(self.authority)) as db:
            row=db.execute("SELECT action_id,purpose,mapped_digest,mapped_body,send_grant FROM attempts WHERE tenant_id='t' AND domain_id='d' AND attempt_id=?",(grant.get('attempt_id'),)).fetchone()
        if row is None or row[:3]!=('p-action','QUERY',sha(mapping)) or json.loads(row[3])!=mapping or json.loads(row[4])!=grant:raise RuntimeError('ORIGINAL_DISPOSITION_CURRENT_B_GRANT_REQUIRED')
    def consumed(self):
        if getattr(self,'authorization',None) is None:return
        from purchase_query import consumed_query_grant
        from types import SimpleNamespace
        service=SimpleNamespace(root=self.root,manager=SimpleNamespace(kernel=SimpleNamespace(database=self.authority)))
        if consumed_query_grant(service,dict(attempt=self.grant['attempt_id']),self.mapping)!=self.grant:raise RuntimeError('ORIGINAL_DISPOSITION_TYPED_D_REQUIRED')
    def incurred_bill(self,frame):
        if self.financial.profile is not None:
            if not self.financial.permits(frame):return False
        else:
            self.financial.current()
            if set(frame)!={'method','dimension','original'} or frame['method']!='bill':return False
        with closing(self.readonly(self.root/'source.db')) as db:
            if frame['dimension']=='PURCHASE':return frame['original']==self.request and db.execute('SELECT 1 FROM orders WHERE request_id=?',(self.request,)).fetchone() is not None
            if frame['dimension']=='QUERY':return db.execute('SELECT 1 FROM s2_queries WHERE occurrence=? AND request=?',(frame['original'],self.request)).fetchone() is not None
        return False
    def transfer(self,io,role,operation,frame=None):
        if role=='SOURCE' and operation=='call':
            if frame==dict(method='counts') or isinstance(frame,dict) and set(frame)=={'method','senderFence'} and frame['method']=='advanceSenderFence':return io(role,operation,frame)
            if isinstance(frame,dict) and self.incurred_bill(frame):return io(role,operation,frame)
        next_state=None
        if role=='D' and operation=='send':
            if self.state=='READY' and isinstance(frame,dict) and set(frame)=={'firstSendAuthorization','mapping'}:
                self.authorization=frame['firstSendAuthorization'];self.grant=self.authorization['grant'];self.mapping=frame['mapping']
                self.current(self.grant,self.mapping);next_state='RECHECK'
            elif self.state=='READY' and isinstance(frame,dict) and set(frame)=={'grant','mapping'}:
                self.current(frame['grant'],frame['mapping']);self.grant=frame['grant'];self.mapping=frame['mapping'];next_state='RECHECK'
            elif self.state=='CHECKED' and frame==dict(ok=True):
                self.current(self.grant,self.mapping);next_state='TRANSPORT'
            elif self.state=='RESULT' and isinstance(frame,dict) and set(frame)=={'ok'}:
                raw=frame['ok']
                expected=dict(self.actual,knowledge='CONFIRMED' if self.actual.get('state')=='COMMITTED' else 'UNKNOWN',businessKey=self.business)
                if self.actual.get('state')=='COMMITTED':expected['parametersDigest']=self.parameters_digest
                if raw==expected:next_state='FINAL'
        elif role=='D' and operation=='receive' and self.state in ('RECHECK','TRANSPORT','FINAL'):
            before=self.state;self.state='UNKNOWN';result=io(role,operation,frame)
            expected=dict(event='recheck-first-send',authorization=self.authorization) if getattr(self,'authorization',None) is not None else dict(event='recheck',grant=self.grant)
            if before=='RECHECK' and result==expected:self.state='CHECKED';return result
            if before=='TRANSPORT' and getattr(self,'authorization',None) is not None:
                expected=dict(event='transport-first-send',purpose='QUERY',mapping=self.mapping,actualSenderFence=str(self.grant['sender_fence']),authorizationRef=self.authorization['authorizationRef'],authorization=self.authorization)
                if result==expected:self.current(self.grant,self.mapping);self.consumed();self.state='SOURCE';return result
            elif before=='TRANSPORT' and isinstance(result,dict) and result.get('event')=='transport' and result.get('purpose')=='QUERY' and result.get('mapping')==self.mapping:self.state='SOURCE';return result
            if before=='FINAL' and isinstance(result,dict) and ('result' in result or 'error' in result):self.state='DONE';return result
            self.state='UNKNOWN';raise RuntimeError('ORIGINAL_DISPOSITION_ACTUAL_D_FRAME_REQUIRED')
        elif role=='SOURCE' and operation=='call' and self.state=='SOURCE' and frame==dict(method='query',requestId=self.request,occurrence=self.mapping['queryOccurrence']):
            self.current(self.grant,self.mapping);self.consumed();self.state='UNKNOWN'
            result=io(role,operation,frame)
            if not isinstance(result,dict):raise RuntimeError('ORIGINAL_DISPOSITION_SOURCE_REPLY_REQUIRED')
            self.actual=result;self.state='RESULT';return result
        if next_state is None:raise RuntimeError('ORIGINAL_DISPOSITION_QUERY_ONLY')
        self.state='UNKNOWN'
        result=io(role,operation,frame);self.state=next_state;return result
