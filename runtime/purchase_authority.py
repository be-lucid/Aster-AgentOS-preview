"""Exact-command authority inbox; signing keys live outside the controller."""
from datetime import datetime,timezone
from pathlib import Path
import hashlib,json,os
from kernel_client import canonical

def reply_message(reply):
    return b'agentos-authority-inbox/1\0'+canonical({k:reply[k] for k in ('requestDigest','decision')})

def write_new(path,value):
    from atomic_authority_file import publish_new
    publish_new(path,canonical(value))

class AuthorityInbox:
    def __init__(self,root,issuer):
        self.root=Path(root);self.root.mkdir(parents=True,exist_ok=True);self.issuer=issuer;self.rejected=[]
    def request(self,name,request):
        if request.get('version')!='agentos-authority-inbox/1' or not name.replace('-','').isalnum():raise RuntimeError('INBOX_SCOPE')
        folder=self.root/name;folder.mkdir(exist_ok=True);(folder/'replies').mkdir(exist_ok=True);path=folder/'request.json'
        if path.exists():
            if json.loads(path.read_bytes())!=request:raise RuntimeError('INBOX_IDENTITY_CONFLICT')
        else:write_new(path,request)
        return folder
    def poll(self,name,request):
        from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
        folder=self.request(name,request)
        if datetime.now(timezone.utc)>=datetime.fromisoformat(request['deadline'].replace('Z','+00:00')):raise RuntimeError('INBOX_EXPIRED')
        expected=hashlib.sha256(canonical(request)).hexdigest();self.rejected=[]
        for path in sorted((folder/'replies').glob('*.json')):
            raw=path.read_bytes()
            try:
                reply=json.loads(raw)
                if reply['requestDigest']!=expected or reply['decision'] not in ('APPROVE','REJECT'):raise ValueError('INBOX_ORIGINAL_REQUIRED')
                Ed25519PublicKey.from_public_bytes(bytes.fromhex(self.issuer)).verify(bytes.fromhex(reply['signature']),reply_message(reply))
            except (ValueError,KeyError,TypeError) as error:
                self.record_rejection(folder,path,raw,expected,type(error).__name__);continue
            except Exception as error:
                from cryptography.exceptions import InvalidSignature
                if not isinstance(error,InvalidSignature):raise
                self.record_rejection(folder,path,raw,expected,'InvalidSignature');continue
            return reply
        return None
    def record_rejection(self,folder,path,raw,expected,reason):
        digest=hashlib.sha256(raw).hexdigest();self.rejected.append(dict(path=str(path),sha256=digest,reason=reason))
        acknowledgements=folder/'rejections';acknowledgements.mkdir(exist_ok=True);target=acknowledgements/(digest+'.json')
        value=dict(version='authority-rejection-ack/1',replyPath=str(path),replySha256=digest,expectedRequestDigest=expected,reason=reason)
        if not target.exists():write_new(target,value)
        elif json.loads(target.read_bytes())!=value:raise RuntimeError('INBOX_REJECTION_ORIGINAL_CONFLICT')

def first_send_phase_context(database,declaration):
    """Bind phase adoption to the initial declaration and B's original ticket.

    This permits no business operation; current B launch/Authorize guards still
    verify the original reservation, business window and complete read set.
    """
    if not declaration or not declaration.get('profile'):return None
    from contextlib import closing
    import sqlite3
    from kernel_client import ref
    if declaration['profile']['profileRef']!=ref(declaration['targetProfile']):return None
    with closing(sqlite3.connect(Path(database).resolve().as_uri()+'?mode=ro',uri=True)) as db:
        row=db.execute("SELECT body FROM first_send_tickets WHERE tenant_id='t' AND domain_id='d' AND ticket_id=? AND root_attempt_id='p-execute'",(declaration['ticketId'],)).fetchone()
        revised=db.execute("SELECT body FROM first_send_ticket_requalifications WHERE tenant_id='t' AND domain_id='d' AND ticket_id=? ORDER BY revision DESC LIMIT 1",(declaration['ticketId'],)).fetchone()
    if row is None:return None
    scope=json.loads((revised or row)[0])['scope']
    expected=dict(tenant='t',domain='d',rootAttemptId='p-execute',oldAttemptId='p-execute',workId='p',continuationId=declaration['continuationId'],targetRunId=declaration['targetRunId'],sourceAccount=declaration['proofSlot']['source_account_ref'])
    slots=[declaration['proofSlot']]+declaration.get('successorSlots',[])
    if scope.get('authorizationHeadRevision')!='0' or scope.get('oldBindingId')!=scope.get('originalBindingId'):
        expected.update(continuationId=declaration['continuationId']+'-g'+scope['writerGeneration'],targetRunId=declaration['targetRunId']+'-g'+scope['writerGeneration'])
    if any(scope.get(k)!=v for k,v in expected.items()) or scope['targetRunId']+':0' not in [v['binding'] for v in slots]:return None
    return dict(bindingRef=ref(scope['targetRunId']+':0'),workRef=ref('p'))

def reference_slots_compatible(before,after,*,disposition_context=None,first_send_context=None):
    """Dispatch original slot kinds without a fallback between proof protocols."""
    narrow={'ORIGINAL_DISPOSITION_H08','ORIGINAL_DISPOSITION_RECOVERY','ORIGINAL_DISPOSITION_LIVE_SDK_EXIT'}
    if len(before)!=len(after):return False
    identities=set()
    for old,new in zip(before,after):
        if old==new:continue
        if old.get('operation') in narrow or new.get('operation') in narrow:
            if disposition_context is None:return False
            from purchase_disposition_slots import disposition_slots_compatible
            if not disposition_slots_compatible([old],[new],**disposition_context):return False
        elif not _combination_slots_compatible([old],[new],first_send_context=first_send_context):return False
    # Mixed lists retain their original order/count and original unique slots.
    if any(old.get('operation') in narrow for old in before):
        for old in before:
            identity=(old.get('binding'),old.get('operation'))
            if identity in identities:return False
            identities.add(identity)
    return True

def _combination_slots_compatible(before,after,*,first_send_context=None):
    """Finalize a declared slot, or advance its fixed three-phase proof chain."""
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
    if len(before)!=len(after):return False
    for old,new in zip(before,after):
        if old==new:continue
        rotating=old.get('manifest_sha256')!=''
        ignored=('manifest_sha256','manifest_path') if rotating else ('manifest_sha256',)
        if {k:v for k,v in old.items() if k not in ignored}!={k:v for k,v in new.items() if k not in ignored}:return False
        try:
            previous=None
            if rotating:
                phases=['combination-proof-prepare.json','combination-proof-activate.json','combination-proof-consume.json']
                first=Path(old['manifest_path']).resolve();last=Path(new['manifest_path']).resolve()
                if first.parent!=last.parent or first.name not in phases[:-1] or last.name!=phases[phases.index(first.name)+1]:return False
                original=first.read_bytes();previous=json.loads(original)
                if hashlib.sha256(original).hexdigest()!=old['manifest_sha256']:return False
            raw=Path(new['manifest_path']).read_bytes();envelope=json.loads(raw)
            if hashlib.sha256(raw).hexdigest()!=new['manifest_sha256']:return False
            issuer=Ed25519PublicKey.from_public_bytes(bytes.fromhex(old['issuer_public_key_hex']))
            for proof in (envelope,previous):
                if proof is not None:issuer.verify(bytes.fromhex(proof['signature']),b'agentos-v40-combination/1\0'+canonical(proof['statement']))
            if previous is not None:
                a=previous['statement'];b=envelope['statement']
                if any(a[k]!=b[k] for k in ('kind','qualificationRef','validUntil','guarantees')):return False
                changing={'bindingRevision','bindingDigest','admission','environmentRef','environmentNotAfter'}
                if first.name=='combination-proof-activate.json':
                    original_first_send=(first_send_context is not None
                        and old.get('operation')=='PURCHASE_EXECUTE'
                        and a['basis'].get('operation')==b['basis'].get('operation')=='PURCHASE_EXECUTE'
                        and a['basis'].get('bindingRef')==b['basis'].get('bindingRef')==first_send_context['bindingRef']
                        and a['basis'].get('workRef')==b['basis'].get('workRef')==first_send_context['workRef'])
                    if original_first_send:
                        # The original EXEC already owns its reservation. Its
                        # continuation cannot reserve the same Work a second time.
                        if a['basis']['workRevision']!=b['basis']['workRevision']:return False
                    elif old.get('operation')=='PURCHASE_ORIGINAL_QUERY':
                        # Original QUERY creates no new business reservation.
                        if a['basis'].get('operation')!='PURCHASE_ORIGINAL_QUERY' or a['basis']['workRevision']!=b['basis']['workRevision']:return False
                    else:
                        # EXEC ReserveAction advances the same Work once.
                        if int(b['basis']['workRevision'])!=int(a['basis']['workRevision'])+1:return False
                        changing.add('workRevision')
                if {k:v for k,v in a['basis'].items() if k not in changing}!={k:v for k,v in b['basis'].items() if k not in changing}:return False
        except (ValueError,KeyError,TypeError,OSError):return False
        except Exception as error:
            from cryptography.exceptions import InvalidSignature
            if isinstance(error,InvalidSignature):return False
            raise
    return True
