"""Bounded authenticated current views. No command receipt, write or Source call."""
import copy,json,re
from native_host_auth import NativeHostAuth
from native_time import exact_native_instant

VERSION='NATIVE_CURRENT_PROJECTION/1'
def invalid(message):raise ValueError(message)
def object_pairs(pairs):
    value={}
    for key,item in pairs:
        if key in value:invalid('DUPLICATE_FIELD')
        value[key]=item
    return value
def identifier(value,*,bounded=False):
    if not isinstance(value,str) or not value:return False
    try:size=len(value.encode('utf-8'))
    except UnicodeEncodeError:return False
    return size<=256 if bounded else True
def integer(value,*,positive=False):
    return isinstance(value,str) and re.fullmatch(r'0|[1-9][0-9]*',value) is not None and len(value)<=19 and int(value)<=2**63-1 and (not positive or int(value)>0)

class NativePublicCurrentReader:
    def __init__(self,*,auth,installation_ref,enabled=False,allowed_roles=('owner','reader')):
        if (not isinstance(auth,NativeHostAuth) or type(enabled) is not bool or not identifier(installation_ref)
                or not isinstance(allowed_roles,(tuple,list,set,frozenset)) or not allowed_roles
                or not all(isinstance(role,str) and role for role in allowed_roles)
                or not all(identifier(part) for part in auth.scope)):
            invalid('INVALID_PUBLIC_CURRENT_READ_CONFIGURATION')
        self.auth=auth;self.installation_ref=installation_ref;self.enabled=enabled;self.allowed_roles=frozenset(allowed_roles)
    def capabilities(self):
        return dict(profileVersion='0.2.1',viewVersion=VERSION,currentReadSupported=self.enabled,publicWritesEnabled=False,
            scope='LOCAL_DEVELOPMENT_INSTALLATION_ONLY',qualification='NOT_ISSUED',certification='NOT_CERTIFIED',proof='NOT_PROVEN')
    def _reference(self,value,caller,expected=None):
        return (isinstance(value,dict) and set(value)=={'tenantId','authorityDomain','objectId'}
            and value['tenantId']==caller.tenant_id and value['authorityDomain']==caller.authority_domain
            and identifier(value['objectId']) and (expected is None or value['objectId']==expected))
    def _validate(self,value,caller,kind,object_id):
        if not isinstance(value,dict) or set(value)!={'version','installationId','kind','objectRef','nativeCaller','observedAt','writerGeneration','work','action','assurance'}:invalid('NATIVE_VIEW_SHAPE')
        expected_caller=dict(tenantId=caller.tenant_id,authorityDomain=caller.authority_domain,logicalClientId=caller.logical_client_id,subjectRef=caller.subject_ref)
        if (value['version']!=VERSION or value['installationId']!=self.installation_ref or value['nativeCaller']!=expected_caller
                or value['kind']!=kind or not self._reference(value['objectRef'],caller,object_id) or value['assurance'] is not None
                or not integer(value['writerGeneration'],positive=True)):invalid('NATIVE_VIEW_CONTEXT')
        exact_native_instant(value['observedAt'])
        work=value['work']
        if (not isinstance(work,dict) or set(work)!={'ref','state','revision','contractRevision','contract'}
                or not self._reference(work['ref'],caller,object_id if kind=='WORK' else None)
                or work['state'] not in ('ACCEPTED','CLOSING','CLOSED') or not integer(work['revision']) or not integer(work['contractRevision'])
                or not isinstance(work['contract'],dict) or not self._reference(work['contract'].get('ownerRef'),caller)):invalid('NATIVE_WORK_VIEW')
        action=value['action']
        if kind=='WORK':
            if action is not None:invalid('NATIVE_WORK_ACTION_SCOPE')
        elif (not isinstance(action,dict) or set(action)!={'ref','workRef','revision','bindingRef','admissionMode','effectKnowledge','spec'}
                or not self._reference(action['ref'],caller,object_id) or action['workRef']!=work['ref']
                or not self._reference(action['bindingRef'],caller) or not integer(action['revision'])
                or action['admissionMode'] not in (None,'WORK_CAS','PSP_READSET')
                or action['effectKnowledge'] not in ('NO_ATTEMPT','POSSIBLE','CONFIRMED','CONFIRMED_ABSENT','PARTIAL','DISPUTED')
                or not isinstance(action['spec'],dict)):invalid('NATIVE_ACTION_VIEW')
    def read_current(self,bearer,kind,object_id):
        if not self.enabled:return dict(ok=False,error='PUBLIC_CURRENT_READ_DISABLED')
        if not isinstance(kind,str) or kind not in ('WORK','ACTION') or not identifier(object_id,bounded=True):return dict(ok=False,error='INVALID_PUBLIC_CURRENT_READ')
        try:caller=self.auth.authenticate(bearer)
        except (ValueError,KeyError,TypeError,OSError,RuntimeError):return dict(ok=False,error='AUTHENTICATION_FAILED')
        if caller.role not in self.allowed_roles or 'psp-read-current' not in caller.methods:return dict(ok=False,error='NOT_VISIBLE')
        try:
            value=self.auth.kernel.rpc(caller.role,'psp-read-current',dict(kind=kind,objectId=object_id))
            self._validate(value,caller,kind,object_id)
        except RuntimeError as error:
            return dict(ok=False,error='NOT_VISIBLE' if str(error) in ('HOST:NOT_VISIBLE','HOST:DENIED') else 'CURRENT_VIEW_UNAVAILABLE')
        except (ValueError,KeyError,TypeError,OSError,OverflowError):return dict(ok=False,error='CURRENT_VIEW_UNAVAILABLE')
        return dict(ok=True,profileVersion='0.2.1',view='CURRENT_NATIVE_PROJECTION',subjectRef=caller.subject_ref,
            logicalClientId=caller.logical_client_id,native=copy.deepcopy(value))
    def read_current_wire(self,bearer,raw):
        if not self.enabled:return dict(ok=False,error='PUBLIC_CURRENT_READ_DISABLED')
        if not isinstance(raw,bytes) or not 0<len(raw)<=4096:return dict(ok=False,error='INVALID_PUBLIC_CURRENT_READ')
        try:command=json.loads(raw.decode('utf-8'),object_pairs_hook=object_pairs,parse_constant=lambda value:invalid('NON_JSON_NUMBER'))
        except (UnicodeError,ValueError,RecursionError):return dict(ok=False,error='INVALID_PUBLIC_CURRENT_READ')
        if not isinstance(command,dict) or set(command)!={'profileVersion','viewVersion','kind','objectId'}:return dict(ok=False,error='INVALID_PUBLIC_CURRENT_READ')
        if command['profileVersion']!='0.2.1':return dict(ok=False,error='UNSUPPORTED_PROFILE')
        if command['viewVersion']!=VERSION:return dict(ok=False,error='UNSUPPORTED_CURRENT_VIEW')
        return self.read_current(bearer,command['kind'],command['objectId'])
