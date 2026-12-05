"""Private native T1/T2 client. No public listener or automatic retries."""
import json
from conformance.wire import canonicalize
from decision_receipts import DecisionReceiptService
from native_host_auth import NativeHostAuth
from signed_originals import _canonical_object


class NativeDecisionClient:
    def __init__(self,service,*,witnesses):
        self.service=service;self.witnesses=witnesses
        self._auth()
        if not callable(witnesses):raise ValueError('TRUSTED_SERVER_WITNESSES_REQUIRED')

    def _auth(self):
        auth=getattr(self.service,'auth',None)
        if (not isinstance(self.service,DecisionReceiptService) or not isinstance(auth,NativeHostAuth)
                or (auth.submit_method,auth.receipt_method)!=('psp-submit','psp-original')):
            raise ValueError('PRIVATE_PSP_SERVICE_REQUIRED')
        return auth

    def submit(self,bearer,native_command_bytes,collection):
        command=_canonical_object(native_command_bytes);payload=command.get('payload',{})
        if (not isinstance(payload,dict) or not (
                command.get('payloadType')=='ReserveAction' and payload.get('admissionMode')=='PSP_READSET'
                or command.get('payloadType')=='AdmitAttempt' and payload.get('purpose')=='EXECUTE')):
            raise ValueError('PSP_NATIVE_OPERATION_UNSUPPORTED')
        request=command.get('requestId')
        if not isinstance(request,str) or not 0<len(request)<=256:raise ValueError('INVALID_REQUEST_ID')
        auth=self._auth();caller=auth.authenticate(bearer)
        if 'psp-submit' not in caller.methods:raise ValueError('NATIVE_SUBMIT_NOT_AUTHORIZED')
        target=command.get('targetRef')
        if not isinstance(target,dict) or (target.get('tenantId'),target.get('authorityDomain'))!=(caller.tenant_id,caller.authority_domain):
            raise ValueError('NATIVE_COMMAND_SCOPE')
        original=auth.read_original(bearer,request)
        args=dict(command=command,verifierRef=self.service.verifier_ref,decision=None)
        if original is not None:
            # B checks the original four-tuple and fingerprint. No new signer,
            # Source mapping, identity, window or admission is created here.
            return auth.kernel.rpc(caller.role,'psp-submit',args)
        witnesses=json.loads(canonicalize(self.witnesses(caller,json.loads(native_command_bytes))))
        if not isinstance(witnesses,dict):raise ValueError('TRUSTED_SERVER_WITNESSES_REQUIRED')
        artifact=self.service.issue(bearer,native_command_bytes,collection);args['decision']=artifact['envelope']
        # Preserve all transport/COMMIT_UNKNOWN exceptions. The caller retains
        # its original command and request ID; this client never resends.
        return auth.kernel.rpc(caller.role,'psp-submit',args,witnesses=witnesses)
