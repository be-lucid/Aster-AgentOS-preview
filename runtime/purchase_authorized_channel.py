"""One exact B authorization over physical parent-owned D/Source pipes."""
from copy import deepcopy
from contextlib import closing,nullcontext
from datetime import datetime,timezone
from pathlib import Path
import hashlib,json,os,sqlite3,subprocess,time
from kernel_client import canonical
from purchase_first_send import sha,source_request

class OriginalFinancialScope:
    """Fixed original installation, never a scope or key supplied by an RPC."""
    def __init__(self,root,business):
        self.root=None if root is None else Path(root).resolve();self.business=business
        self.profile=None;self.pin=None;self.checkpoint=None;self.checkpoint_sha=None
        if self.root is None:return
        self.case=self.root.parent.parent
        self.installation=self.case/'purchase-installation.json'
        if not self.installation.exists():return
        from agentos_contracts import parse_strict
        from purchase_installation_pin import read_pinned_purchase_installation
        self.checkpoint=self.case/'services/controller-checkpoint.json'
        try:
            raw=self.checkpoint.read_bytes();self.pin=deepcopy(parse_strict(raw)['purchaseInstallationPin'])
            declared=read_pinned_purchase_installation(self.case,self.pin,required=True)
        except (OSError,ValueError,KeyError,TypeError) as error:raise RuntimeError('ORIGINAL_FINANCIAL_INSTALLATION_PIN_REQUIRED') from error
        self.checkpoint_sha=hashlib.sha256(raw).hexdigest()
        if 'billingInstallation' in declared:
            from purchase_billing_scope import validate_installation_profile
            self.profile=validate_installation_profile(declared['billingInstallation'])
            if self.profile['businessKey']!=business:raise RuntimeError('ORIGINAL_FINANCIAL_BUSINESS_REQUIRED')
    def current(self):
        if self.root is None:return
        from purchase_installation_pin import read_pinned_purchase_installation
        if self.checkpoint is None:
            if self.installation.exists():raise RuntimeError('PURCHASE_INSTALLATION_CHANGED')
            return
        try:current_sha=hashlib.sha256(self.checkpoint.read_bytes()).hexdigest()
        except OSError as error:raise RuntimeError('ORIGINAL_FINANCIAL_CHECKPOINT_CHANGED') from error
        if current_sha!=self.checkpoint_sha:raise RuntimeError('ORIGINAL_FINANCIAL_CHECKPOINT_CHANGED')
        read_pinned_purchase_installation(self.case,self.pin,required=True,signed_required=self.profile is not None)
    def permits(self,frame):
        if (not isinstance(frame,dict) or set(frame)!={'method','dimension','original'}
            or any(not isinstance(frame[k],str) for k in ('method','dimension','original'))
            or frame['method'] not in ('bill','billHistory','billEnvelope')):return False
        self.current()
        if self.profile is None:return frame==dict(method='bill',dimension='PURCHASE',original='p-'+self.business)
        dimension=frame['dimension']
        if dimension not in self.profile['services'] or frame['original']!=self.profile['services'][dimension]['scope']['original']:return False
        if dimension=='QUERY':
            from purchase_billing_scope import verify_query_original
            try:
                with closing(sqlite3.connect((self.root/'service.db').as_uri()+'?mode=ro',uri=True)) as db:
                    row=db.execute("SELECT body FROM controller_intent WHERE name='original-query'").fetchone()
                verify_query_original(self.profile,None if row is None else json.loads(row[0]),self.case/'authority/b.db')
                with closing(sqlite3.connect((self.root/'source.db').as_uri()+'?mode=ro',uri=True)) as db:
                    if db.execute('SELECT 1 FROM s2_queries WHERE occurrence=? AND request=?',(frame['original'],'p-'+self.business)).fetchone() is None:return False
            except (ValueError,KeyError,TypeError,sqlite3.Error) as error:raise RuntimeError('ORIGINAL_FINANCIAL_QUERY_REQUIRED') from error
        return True

class FrozenHostVerifier:
    def __init__(self,candidate,database,configuration,*,observe=None,retain_image=False):
        self.executable=Path(candidate['root'])/'target/debug/kernel-host.exe'
        self.expected=candidate['files']['target/debug/kernel-host.exe'];self.database=database;self.configuration=configuration
        self.observe=observe;self.image=None;self.closed=False
        if retain_image:
            from readonly_executable import PinnedReadonlyExecutable
            self.image=PinnedReadonlyExecutable(self.executable,self.expected)
    def close(self):
        if self.image is not None:self.image.close()
        self.closed=True
    def __call__(self,authorization):
        if self.closed:raise RuntimeError('FIRST_SEND_HOST_VERIFIER_CLOSED')
        with self.image.borrow() if self.image is not None else nullcontext(self.executable) as executable:
            started=time.perf_counter_ns()
            if self.image is None and hashlib.sha256(executable.read_bytes()).hexdigest()!=self.expected:raise RuntimeError('FIRST_SEND_HOST_IMAGE_CHANGED')
            hashed=time.perf_counter_ns()
            env={k:v for k,v in os.environ.items() if k.upper() in ('SYSTEMROOT','WINDIR')}
            try:result=subprocess.run([str(executable),str(self.database),str(self.configuration),'--verify-first-send'],input=canonical(authorization),stdout=subprocess.PIPE,stderr=subprocess.PIPE,timeout=2,creationflags=getattr(subprocess,'CREATE_NO_WINDOW',0),env=env)
            finally:
                if self.observe is not None:self.observe(dict(imageHashNanoseconds=str(hashed-started),readonlyProcessNanoseconds=str(time.perf_counter_ns()-hashed),processLimitNanoseconds='2000000000'))
        if result.returncode!=0:raise RuntimeError('FIRST_SEND_READONLY_HOST_FAILED')
        try:reply=json.loads(result.stdout)
        except (ValueError,UnicodeError):raise RuntimeError('FIRST_SEND_READONLY_HOST_INVALID') from None
        if reply!={'ok':True}:raise RuntimeError('FIRST_SEND_AUTHORITY_DENIED:'+str(reply.get('error','INVALID_RESPONSE')))
        return True

class AuthorizedPurchaseChannel:
    def __init__(self,owner,authorization,mapping,verifier):
        self.owner=owner;self.authorization=deepcopy(authorization);self.mapping=deepcopy(mapping);self.verifier=verifier;self.state='READY'
        grant=authorization.get('grant',{});unsigned=dict(authorization);digest=unsigned.pop('authorizationDigest',None)
        if (grant.get('attempt_id') not in owner.frozen or grant.get('attempt_id')!=owner.current_origin['attempt']
            or grant.get('subject_id')!=owner.current_origin['action'] or grant.get('purpose')!='EXECUTE'
            or grant.get('mapped_request_digest')!=sha(mapping) or owner.current_origin['mappingDigest']!=sha(mapping)
            or str(grant.get('sender_fence'))!=str(owner.fence) or authorization.get('kind')!='UNCONSUMED_FIRST_SEND'
            or authorization.get('authorizationRef')!=sha(grant) or digest!=sha(unsigned)):
            raise RuntimeError('FIRST_SEND_CHANNEL_SCOPE')
        self.financial=OriginalFinancialScope(getattr(owner,'root',None),mapping['businessKey'])
        self.check();owner.authorized_channel=self
    def check(self):
        now=datetime.now(timezone.utc).strftime('%Y-%m-%dT%H:%M:%S.%f')[:-3]+'Z'
        if self.authorization['grant']['not_after']<=now or self.verifier(self.authorization) is not True:raise RuntimeError('FIRST_SEND_AUTHORITY_DENIED')
        now=datetime.now(timezone.utc).strftime('%Y-%m-%dT%H:%M:%S.%f')[:-3]+'Z'
        if self.authorization['grant']['not_after']<=now:raise RuntimeError('FIRST_SEND_AUTHORITY_DENIED')
    def close(self):
        close=getattr(self.verifier,'close',None)
        if close is not None:close()
    def io(self,role,operation,frame=None):
        try:return self.owner.authorized_io(self,role,operation,frame)
        except BaseException:self.state='UNKNOWN';raise
    def transfer(self,role,operation,frame=None):
        with self.owner.lock if hasattr(self.owner,'lock') else _NoLock():return self._transfer(role,operation,frame)
    def require_original_owner(self,authorization):
        if (authorization!=self.authorization or self.owner.authorized_channel is not self
            or str(self.owner.fence)!=str(self.authorization['grant']['sender_fence'])
            or set(self.owner.pipes)!={'PURCHASE_D','PURCHASE_SOURCE'}
            or any(pipe.child.poll() is not None for pipe in self.owner.pipes.values())):
            raise RuntimeError('FIRST_SEND_ORIGINAL_CHANNEL_OWNER_REQUIRED')
        self.owner.export_unsigned()
    def resume_first_consumption(self,authorization):
        with self.owner.lock if hasattr(self.owner,'lock') else _NoLock():
            self.require_original_owner(authorization)
            if self.state == 'D_REFUSED':
                return self.refusal()
            if self.state in ('SOURCE_INFLIGHT','UNKNOWN'):
                return dict(state='WAIT_ORIGINAL_RESULT',phase=self.state,authorizationRef=authorization['authorizationRef'])
            a=self.authorization;m=self.mapping
            if self.state in ('READY','RECHECK_REPLY','RECHECK_ASKED','TRANSPORT_REPLY','SOURCE_READY'):self.check()
            if self.state=='READY':self._transfer('D','send',dict(firstSendAuthorization=a,mapping=m))
            if self.state=='RECHECK_REPLY':self._transfer('D','receive',None)
            if self.state=='RECHECK_ASKED':self._transfer('D','send',dict(ok=True))
            if self.state=='TRANSPORT_REPLY':self._transfer('D','receive',None)
            if self.state=='SOURCE_READY':
                # Recheck after D's one consumption, before the one physical
                # Source call. B separately validates that exact D increment.
                self.check()
                self._transfer('SOURCE','call',dict(method='execute',senderFence=str(a['grant']['sender_fence']),purchase=source_request(m)))
            return self.recover_committed_result(authorization)
    def refusal(self):
        return dict(state='ORIGINAL_D_REFUSED', response=deepcopy(self.d_refusal),
                    authorizationRef=self.authorization['authorizationRef'],
                    authorizationDigest=self.authorization['authorizationDigest'])

    def recover_committed_result(self,authorization):
        with self.owner.lock if hasattr(self.owner,'lock') else _NoLock():
            self.require_original_owner(authorization)
            if self.state == 'D_REFUSED':
                return self.refusal()
            if self.state not in ('SOURCE_DONE','FINAL_REPLY','DONE'):
                return dict(state='WAIT_ORIGINAL_RESULT',phase=self.state,authorizationRef=self.authorization['authorizationRef'])
            # Source already committed on this exact live channel. Only finish
            # its original D response; this method has no Source.execute path.
            if self.state=='SOURCE_DONE':
                m=self.mapping
                self._transfer('D','send',dict(ok=dict(self.source_reply,requestId='p-'+m['businessKey'],knowledge='CONFIRMED',businessKey=m['businessKey'],parametersDigest=sha(m['parameters']))))
            if self.state=='FINAL_REPLY':self._transfer('D','receive',None)
            return dict(state='COMMITTED_ORIGINAL_REPLY',originalReplyOnly=True,authorizationRef=self.authorization['authorizationRef'],authorizationDigest=self.authorization['authorizationDigest'],mappingDigest=sha(self.mapping),sourceReply=deepcopy(self.source_reply),result=deepcopy(self.final_reply))
    def _transfer(self,role,operation,frame):
        a=self.authorization;m=self.mapping
        if role == 'D' and operation == 'exchange' and self.state in ('READY', 'RECHECK_ASKED'):
            self._transfer('D', 'send', frame)
            return self._transfer('D', 'receive', None)
        # Retrieving the exact incurred bill grants no new EXECUTE or QUERY.
        if role=='SOURCE' and operation=='call' and self.state=='DONE' and self.financial.permits(frame):
            if self.financial.profile is not None:self.require_original_owner(a)
            return self.io(role,operation,frame)
        if role=='D' and operation=='send':
            if self.state=='READY' and frame==dict(firstSendAuthorization=a,mapping=m):
                self.check();self.state='RECHECK_REPLY';return self.io(role,operation,frame)
            if self.state=='RECHECK_ASKED' and frame==dict(ok=True):
                self.check();self.state='TRANSPORT_REPLY';return self.io(role,operation,dict(ok=True))
            if self.state=='SOURCE_DONE':
                expected=dict(ok=dict(self.source_reply,requestId='p-'+m['businessKey'],knowledge='CONFIRMED',businessKey=m['businessKey'],parametersDigest=sha(m['parameters'])))
                if frame==expected:self.state='FINAL_REPLY';return self.io(role,operation,frame)
        elif role=='D' and operation=='receive' and self.state in ('RECHECK_REPLY','TRANSPORT_REPLY','FINAL_REPLY'):
            previous=self.state;result=self.io(role,operation)
            if previous in ('RECHECK_REPLY', 'TRANSPORT_REPLY') and result == {'error': 'SEND_GRANT_EXPIRED'}:
                self.d_refusal = deepcopy(result)
                self.state = 'D_REFUSED'
                return result
            if previous=='RECHECK_REPLY' and result==dict(event='recheck-first-send',authorization=a):self.state='RECHECK_ASKED';return result
            if previous=='TRANSPORT_REPLY' and result==dict(event='transport-first-send',purpose='EXECUTE',mapping=m,actualSenderFence=str(a['grant']['sender_fence']),authorizationRef=a['authorizationRef'],authorization=a):self.state='SOURCE_READY';return result
            if previous=='FINAL_REPLY' and isinstance(result,dict) and ('result' in result or 'error' in result):self.final_reply=deepcopy(result);self.state='DONE';return result
            self.state='UNKNOWN';raise RuntimeError('FIRST_SEND_ACTUAL_D_FRAME_MISMATCH')
        elif role=='SOURCE' and operation=='call' and self.state=='SOURCE_READY':
            expected=dict(method='execute',senderFence=str(a['grant']['sender_fence']),purchase=source_request(m))
            if frame==expected:
                now=datetime.now(timezone.utc).strftime('%Y-%m-%dT%H:%M:%S.%f')[:-3]+'Z'
                if a['grant']['not_after']<=now:raise RuntimeError('FIRST_SEND_AUTHORITY_EXPIRED')
                self.state='SOURCE_INFLIGHT';result=self.io(role,operation,expected)
                if (not isinstance(result,dict) or result.get('state')!='COMMITTED' or result.get('amount')!=m['parameters']['totalMinor']
                        or result.get('quoteRevision')!=m['parameters']['expectedRequisitionRevision']
                        or result.get('requestId',expected['purchase']['requestId'])!=expected['purchase']['requestId']):
                    self.state='UNKNOWN';return result
                self.source_reply=deepcopy(result);self.state='SOURCE_DONE';return result
        raise RuntimeError('FIRST_SEND_CHANNEL_PHASE_OR_FRAME_DENIED')

class _NoLock:
    def __enter__(self):return self
    def __exit__(self,*args):return False
