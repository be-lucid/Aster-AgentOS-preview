"""Reuse native Host credentials; all actual reads still pass through B.

This adapter issues no credential and enables no public write operation.
Returned identity is informational, never accepted as a bearer substitute.
"""
from dataclasses import dataclass
from datetime import datetime, timezone
import hashlib
import hmac
import json


def _object(pairs):
    value={}
    for key,item in pairs:
        if key in value:raise ValueError('INVALID_HOST_CREDENTIAL_CONFIGURATION')
        value[key]=item
    return value


def _canonical(value):
    return json.dumps(value,sort_keys=True,separators=(',',':'),allow_nan=False)


@dataclass(frozen=True)
class NativeCaller:
    tenant_id:str
    authority_domain:str
    logical_client_id:str
    subject_ref:str
    role:str
    methods:frozenset


class NativeHostAuth:
    def __init__(self,kernel,roles,*,clock=lambda:datetime.now(timezone.utc),profile='LEGACY'):
        if profile not in ('LEGACY','PSP_READSET'):raise ValueError('INVALID_NATIVE_AUTH_PROFILE')
        self.submit_method,self.receipt_method=(('psp-submit','psp-original') if profile=='PSP_READSET' else ('submit','request'))
        self.kernel=kernel;self.roles=tuple(roles);self.clock=clock
        if not self.roles or len(set(self.roles))!=len(self.roles) or any(r not in kernel.tokens for r in self.roles):
            raise ValueError('INVALID_NATIVE_ROLE_ALLOWLIST')
        document=self._document()
        self.scope=(document['tenant'],document['domain'])
        self.bindings={}
        for role in self.roles:
            digest=hashlib.sha256(kernel.tokens[role].encode('utf-8')).hexdigest()
            credential=self._record(document,digest)
            self.bindings[role]=(digest,_canonical(credential))

    def _document(self):
        raw=self.kernel.config.read_bytes()
        if not 0<len(raw)<=1024*1024:raise ValueError('INVALID_HOST_CREDENTIAL_CONFIGURATION')
        return json.loads(raw,object_pairs_hook=_object)

    @staticmethod
    def _record(document,digest):
        records=[c for c in document['credentials'] if isinstance(c.get('token_hash'),str)
                 and hmac.compare_digest(c['token_hash'],digest)]
        if len(records)!=1:raise ValueError('AUTHENTICATION_FAILED')
        return records[0]

    def authenticate(self,bearer,echo=None):
        if not isinstance(bearer,str) or not 0<len(bearer.encode('utf-8'))<=1024:
            raise ValueError('AUTHENTICATION_FAILED')
        digest=hashlib.sha256(bearer.encode('utf-8')).hexdigest()
        roles=[r for r,(expected,_) in self.bindings.items() if hmac.compare_digest(expected,digest)]
        if len(roles)!=1:raise ValueError('AUTHENTICATION_FAILED')
        role=roles[0];document=self._document();credential=self._record(document,digest)
        if ((document['tenant'],document['domain'])!=self.scope or
            _canonical(credential)!=self.bindings[role][1] or
            not hmac.compare_digest(self.kernel.tokens.get(role,''),bearer)):
            raise ValueError('AUTHENTICATION_CONTEXT_CHANGED')
        if credential['audience']!='agentos-local-host/1':raise ValueError('AUTHENTICATION_FAILED')
        expiry=credential['not_after']
        if not expiry.endswith('Z'):raise ValueError('INVALID_NATIVE_CREDENTIAL_TIME')
        now=self.clock()
        if now.tzinfo is None or now.utcoffset() is None:raise ValueError('UNTRUSTED_TIME_OBSERVATION')
        if now>=datetime.fromisoformat(expiry[:-1]+'+00:00'):raise ValueError('CREDENTIAL_EXPIRED')
        identity=dict(tenantId=self.scope[0],authorityDomain=self.scope[1],
            logicalClientId=credential['logical_client'],subjectRef=credential['principal'])
        if echo is not None:
            if not isinstance(echo,dict) or set(echo)-set(identity):raise ValueError('UNTRUSTED_CLIENT_CONTEXT')
            if any(value!=identity[key] for key,value in echo.items()):
                raise ValueError('AUTHENTICATED_IDENTITY_MISMATCH')
        # This is an actual native read: its original token is checked again
        # by B, not replaced by the context returned below.
        self.kernel.rpc(role,'domain')
        return NativeCaller(*self.scope,credential['logical_client'],credential['principal'],
                            role,frozenset(credential['methods']))

    def read_original(self,bearer,request_id):
        if not isinstance(request_id,str) or not 0<len(request_id)<=256:raise ValueError('INVALID_REQUEST_ID')
        caller=self.authenticate(bearer)
        if self.receipt_method not in caller.methods:raise ValueError('RECEIPT_READ_NOT_AUTHORIZED')
        return self.kernel.rpc(caller.role,self.receipt_method,{'request':request_id})

    def close_expired_original(self,bearer,native_command_bytes):
        caller=self.authenticate(bearer)
        if self.receipt_method!='psp-original' or 'psp-close-expired-original' not in caller.methods:
            raise ValueError('EXPIRED_ORIGINAL_CLOSE_NOT_AUTHORIZED')
        command=json.loads(native_command_bytes,object_pairs_hook=_object)
        if not isinstance(command,dict) or command.get('targetRef',{}).get('tenantId')!=caller.tenant_id or command.get('targetRef',{}).get('authorityDomain')!=caller.authority_domain:
            raise ValueError('NATIVE_COMMAND_SCOPE')
        # Host owns the clock, permission, exact original/fingerprint and the
        # IMMEDIATE rejection transaction. This adapter never resends EXECUTE.
        return self.kernel.rpc(caller.role,'psp-close-expired-original',{'command':command})
