"""Versioned public/native codec. Caller identity and admission stay with B."""
import base64,hashlib,json,re
from conformance.wire import canonicalize,parse_command,typed_digest
from native_time import exact_native_instant

MAPPING_VERSION='native-psp-v021/1'

def public_digests(command):
    return (typed_digest('PSP_COMMAND_FINGERPRINT',command),typed_digest('PSP_COMMAND_PAYLOAD',
        {k:command[k] for k in ('tenantId','authorityDomain','targetRef','operation','expectedVersions','payload')}))

def native_request_id(command,trial=0):
    if type(trial) is not int or not 0<=trial<2**32:raise ValueError('INVALID_NATIVE_TRIAL')
    key=[command[k] for k in ('tenantId','authorityDomain','logicalClientId','requestId')]
    return 'psp021-'+hashlib.sha256(canonicalize(key)).hexdigest()+'-'+str(trial)

def metadata(command):
    full,payload=public_digests(command);raw=bytes.fromhex(full[7:]+payload[7:])
    return 'psp021n1:'+('A' if command['operation']=='AdmitAction' else 'T')+':'+base64.urlsafe_b64encode(raw).decode().rstrip('=')

def decode_metadata(ref):
    try:
        prefix,operation,encoded=ref['objectId'].split(':',2)
        raw=base64.b64decode(encoded+'='*((-len(encoded))%4),altchars=b'-_',validate=True)
        if prefix!='psp021n1' or operation not in ('A','T') or len(raw)!=64 or base64.urlsafe_b64encode(raw).decode().rstrip('=')!=encoded:raise ValueError()
        return operation,'sha256:'+raw[:32].hex(),'sha256:'+raw[32:].hex()
    except (ValueError,KeyError,TypeError) as error:raise ValueError('UNSUPPORTED_PUBLIC_ORIGIN_METADATA') from error

class NativePublicMapping:
    def __init__(self,*,native_t1,obligation_key,source_operation_id,verifier_ref,egress_ref='main'):
        if native_t1.get('payloadType')!='ReserveAction' or 'correlationRef' in native_t1:raise ValueError('UNSUPPORTED_NATIVE_MAPPING_TEMPLATE')
        self._template=canonicalize(native_t1);self.obligation_key=obligation_key;self.source_operation_id=source_operation_id;self.verifier_ref=verifier_ref;self.egress_ref=egress_ref

    def _command(self,command):
        command=parse_command(canonicalize(command));template=json.loads(self._template);ref=template['payload']['spec']['originWorkRef']
        if (command['tenantId'],command['authorityDomain'],command['targetRef'])!=(ref['tenantId'],ref['authorityDomain'],ref['objectId']):raise ValueError('PUBLIC_NATIVE_SCOPE_MISMATCH')
        return command,template

    @staticmethod
    def _finish(native,command,trial):
        native['requestId']=native_request_id(command,trial);native['deadline']=min(exact_native_instant(command['expiresAt']),exact_native_instant(native['deadline']))
        native['correlationRef']=dict(tenantId=command['tenantId'],authorityDomain=command['authorityDomain'],objectId=metadata(command))
        native['expectedVersions']['work']['revision']=command['expectedVersions']['work']
        body=dict(kind='COMMAND_PAYLOAD',protocolVersion=native['protocolVersion'],schemaVersion=native['schemaVersion'],payloadType=native['payloadType'],
            tenantId=native['targetRef']['tenantId'],authorityDomain=native['targetRef']['authorityDomain'],targetRef=native['targetRef'],expectedVersions=native['expectedVersions'],payload=native['payload'])
        native['payloadDigest']=dict(kind='COMMAND_PAYLOAD',schemaVersion='1',algorithm='SHA-256',hex=hashlib.sha256(canonicalize(body)).hexdigest())
        return canonicalize(native)

    def action(self,command,*,trial=0):
        command,native=self._command(command);payload=command['payload']
        if command['operation']!='AdmitAction':raise ValueError('UNSUPPORTED_OPERATION')
        if (payload['obligationKey'],payload['sourceOperationId'],payload['amount'])!=(self.obligation_key,self.source_operation_id,native['payload']['spec']['parameters']['totalMinor']):
            raise ValueError('PUBLIC_SOURCE_MAPPING_MISMATCH')
        native['payload']['actionId']=payload['actionId'];native['payload']['admissionMode']='PSP_READSET'
        return self._finish(native,command,trial)

    def attempt(self,command,basis,*,trial=0):
        command,template=self._command(command);payload=command['payload']
        if command['operation']!='AdmitAttempt':raise ValueError('UNSUPPORTED_OPERATION')
        if not basis.get('assurance') or basis['assurance']['verifierRef']!=self.verifier_ref or basis['admissionMode']!='PSP_READSET':raise ValueError('PSP_ORIGINAL_ASSURANCE_REQUIRED')
        operation,_,digest=decode_metadata(basis['correlationRef'])
        if operation!='A' or payload['actionDigest']!=digest:raise ValueError('ORIGINAL_ACTION_DIGEST_MISMATCH')
        if basis['spec']!=template['payload']['spec'] or payload['actionId']!=basis['actionRef']['objectId']:raise ValueError('PUBLIC_SOURCE_MAPPING_MISMATCH')
        if (payload['bindingRef'],payload['executionEpoch'],payload['egressRef'])!=(basis['bindingRef']['objectId'],basis['writerGeneration'],self.egress_ref):raise ValueError('PUBLIC_EXECUTION_BINDING_MISMATCH')
        ref=lambda name:dict(tenantId=command['tenantId'],authorityDomain=command['authorityDomain'],objectId=name)
        native=dict(protocolVersion=template['protocolVersion'],schemaVersion=template['schemaVersion'],targetRef=template['targetRef'],payloadType='AdmitAttempt',deadline=template['deadline'],
            expectedVersions=dict(domain=template['expectedVersions']['domain'],work=dict(ref=ref(command['targetRef']),revision=basis['workRevision']),
                action=dict(ref=basis['actionRef'],revision=basis['actionRevision']),binding=dict(ref=basis['bindingRef'],revision=basis['bindingRevision'])),
            payload=dict(actionRef=basis['actionRef'],attemptId=payload['attemptId'],purpose='EXECUTE',mappedRequestRef=ref('mapping'),bindingRef=basis['bindingRef'],previousAttemptRefs=[],retryProofRefs=[]))
        return self._finish(native,command,trial)

    def receipt(self,record,public_request_id,caller):
        if not record.get('assurance') or record['assurance']['verifierRef']!=self.verifier_ref:raise ValueError('PSP_ORIGINAL_ASSURANCE_REQUIRED')
        native=record['command'];ref=native['targetRef']
        if (ref['tenantId'],ref['authorityDomain'])!=(caller.tenant_id,caller.authority_domain):raise ValueError('PUBLIC_NATIVE_SCOPE_MISMATCH')
        key=dict(tenantId=caller.tenant_id,authorityDomain=caller.authority_domain,logicalClientId=caller.logical_client_id,requestId=public_request_id)
        expected=native_request_id(key).rsplit('-',1)[0]+'-'
        if not native['requestId'].startswith(expected) or re.fullmatch(r'0|[1-9][0-9]*',native['requestId'][len(expected):]) is None:raise ValueError('PUBLIC_NATIVE_SCOPE_MISMATCH')
        operation,full,payload=decode_metadata(native['correlationRef'])
        if not (operation=='A' and native.get('payloadType')=='ReserveAction' and native.get('payload',{}).get('admissionMode')=='PSP_READSET'
                or operation=='T' and native.get('payloadType')=='AdmitAttempt' and native.get('payload',{}).get('purpose')=='EXECUTE'):
            raise ValueError('PUBLIC_NATIVE_OPERATION_MISMATCH')
        result=record['result'];versions=result.get('resultingVersions',{})
        work=native['payload']['spec']['originWorkRef']['objectId'] if operation=='A' else native['expectedVersions']['work']['ref']['objectId']
        version=versions.get('version.work:'+work,{}).get('revision');related=[native['payload']['actionId']] if operation=='A' else [native['payload']['actionRef']['objectId'],native['payload']['attemptId']]
        return dict(profileVersion='0.2.1',tenantId=caller.tenant_id,authorityDomain=caller.authority_domain,logicalClientId=caller.logical_client_id,
            requestId=public_request_id,commandDigest=full,payloadDigest=payload,mappingVersion=MAPPING_VERSION,
            referenceCommandDigest=typed_digest('PSP_NATIVE_MAPPING_V1',dict(mappingVersion=MAPPING_VERSION,nativeCommand=native)),
            disposition=result['status'],reasonCode='OK' if result['status']=='COMMITTED' else result['error']['code'],commitRef='B:'+record['commitSeq'],
            objectVersions={'work':version} if version is not None else {},relatedRefs=related,observedAt=record['admittedAt'])
