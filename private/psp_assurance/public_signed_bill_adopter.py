"""Authenticated references to a signed Source history; only a dedicated meter writes B."""
import copy,json,re,sqlite3
from pathlib import Path
from threading import RLock
from cryptography.exceptions import InvalidSignature
from purchase_billing import canonical
from purchase_billing_service import PurchaseBillingService
from native_host_auth import NativeHostAuth
from public_current_reader import NativePublicCurrentReader,object_pairs,integer,identifier
from native_meter_client import NativeMeterUsage

VERSION='NATIVE_SIGNED_BILL_ADOPTION/1'
class _PinnedHistory:
 def __init__(self,history,current):self.history=copy.deepcopy(history);self.current=copy.deepcopy(current)
 def call(self,frame):
  if frame==dict(method='billHistory',dimension=self.history['scope']['dimension'],original=self.history['scope']['original']):return copy.deepcopy(self.history)
  if frame==dict(method='billEnvelope',dimension=self.history['scope']['dimension'],original=self.history['scope']['original']):return copy.deepcopy(self.current)
  raise ValueError('BILLING_SOURCE_READ_SCOPE')

class PublicSignedBillAdopter:
 def __init__(self,*,auth,current_reader,meter,profile,authority_database,source_channel,root,enabled=False,allowed_roles=('owner',)):
  if (not isinstance(auth,NativeHostAuth) or not isinstance(current_reader,NativePublicCurrentReader) or current_reader.auth is not auth
      or not isinstance(meter,NativeMeterUsage) or type(enabled) is not bool or not allowed_roles):raise ValueError('INVALID_PUBLIC_BILL_CONFIGURATION')
  self.profile=json.loads(canonical(profile));scope=self.profile['scope']
  if meter.scope!=scope or auth.scope!=(scope['tenant'],scope['domain']) or current_reader.installation_ref!=meter.installation_ref:raise ValueError('PUBLIC_BILL_SCOPE_MISMATCH')
  self.auth=auth;self.reader=current_reader;self.meter=meter;self.source=source_channel;self.root=Path(root);self.authority=Path(authority_database);self.enabled=enabled;self.allowed_roles=frozenset(allowed_roles);self.lock=RLock()
  self.service=PurchaseBillingService(self.root,self.profile,self.authority,source_channel,meter.submit)
 def capabilities(self):return dict(profileVersion='0.2.1',extensionVersion=VERSION,signedBillAdoptionSupported=self.enabled,scope='VERIFIED_SOURCE_HISTORY_HEAD_ADOPTION_ONLY',clientAmountsAccepted=False,sourceExecuteEnabled=False,paidQueryEnabled=False,qualification='NOT_ISSUED',certification='NOT_CERTIFIED',proof='NOT_PROVEN')
 def apply_wire(self,bearer,raw):
  if not self.enabled:return dict(ok=False,error='PUBLIC_SIGNED_BILL_ADOPTION_DISABLED')
  try:
   if not isinstance(raw,bytes) or not 0<len(raw)<=4096:raise ValueError('INVALID_BILL_REFERENCE')
   request=json.loads(raw.decode('utf-8'),object_pairs_hook=object_pairs,parse_constant=lambda value:(_ for _ in ()).throw(ValueError('NON_JSON_NUMBER')))
   if (not isinstance(request,dict) or set(request)!={'profileVersion','extensionVersion','workId','billDigest','revision'}
       or request['profileVersion']!='0.2.1' or request['extensionVersion']!=VERSION or not identifier(request['workId'],bounded=True)
       or not integer(request['revision'],positive=True) or not isinstance(request['billDigest'],str) or re.fullmatch('[0-9a-f]{64}',request['billDigest']) is None):raise ValueError('INVALID_BILL_REFERENCE')
   scope=self.profile['scope'];caller=self.auth.authenticate(bearer)
   if caller.role not in self.allowed_roles or caller.subject_ref!=scope['owner'] or request['workId']!=scope['work']:raise ValueError('BILL_NOT_AUTHORIZED')
   view=self.reader.read_current(bearer,'WORK',scope['work'])
   if not view.get('ok') or view['native']['work']['contract']['ownerRef']!=dict(tenantId=scope['tenant'],authorityDomain=scope['domain'],objectId=caller.subject_ref):raise ValueError('BILL_CURRENT_WORK_NOT_VISIBLE')
   with self.lock:
    pending=self.service.get('pending')
    if pending is not None:
     cached=self.service.get('verified')
     if cached is None:raise ValueError('VERIFIED_PENDING_SOURCE_HISTORY_MISSING')
     history=dict(state='KNOWN',scope=scope,sourceIssuer=self.profile['sourceIssuer'],history=cached['history'],headBillDigest=cached['headBillDigest']);current=history['history'][-1]['envelope']
    else:
     if self.source is None:raise ValueError('SOURCE_BILL_CHANNEL_UNAVAILABLE')
     history=self.source.call(dict(method='billHistory',dimension=scope['dimension'],original=scope['original']));current=self.source.call(dict(method='billEnvelope',dimension=scope['dimension'],original=scope['original']))
    entries=self.service.verify_history(history,current)
    if request['revision']!=entries[-1]['bill']['revision'] or request['billDigest']!=history['headBillDigest']:raise ValueError('SOURCE_HEAD_REFERENCE_CHANGED')
    # Freeze exactly this independently verified history for tick. A later
    # Source correction must never silently change the requested head.
    service=PurchaseBillingService(self.root,self.profile,self.authority,_PinnedHistory(history,current),self.meter.submit)
    result=service.tick()
   return dict(ok=True,profileVersion='0.2.1',extensionVersion=VERSION,scope='VERIFIED_SOURCE_HISTORY_HEAD_ADOPTION_ONLY',state=result['state'],observedSignedHead=request['billDigest'],revision=request['revision'],result=result,assurance=None,effectKnowledge='NOT_INFERRED_FROM_BILL',formalRowsAccepted=0,qualification='NOT_ISSUED',certification='NOT_CERTIFIED',proof='NOT_PROVEN')
  except (ValueError,KeyError,TypeError,UnicodeError,RecursionError,InvalidSignature):return dict(ok=False,error='BILL_REFERENCE_OR_AUTHORITY_REFUSED')
  except (RuntimeError,OSError,TimeoutError):return dict(ok=False,error='BILL_ADOPTION_UNAVAILABLE')
  except sqlite3.Error:return dict(ok=False,error='BILL_ADOPTION_UNAVAILABLE')
