"""The existing R/P managed implementation, attached to the Services Kernel."""
from reference_continuation import ReferenceContinuationManaged
from services_runtime import attach_managed,close_managed
from services_commands import ServicesCommands
from kernel_client import wire,ref
from hetero_managed import typed
from copy import deepcopy


class ServicesManaged(ReferenceContinuationManaged):
    hosted_capabilities=True
    phased_standing=True

    def attach(self,kernel,root,engine,deadline):
        # register_engine below uses this same immutable-packet command path.
        self.principals=dict(kernel.principals)
        self.services_commands=ServicesCommands(root/'commands.db',kernel.rpc)
        self.service_rpc=self.services_commands.rpc
        attach_managed(self,kernel,root,engine,deadline)

    def close_services(self):
        close_managed(self)

    def continuation_versions(self,basis,old):
        versions=super().continuation_versions(basis,old)
        contract=basis.get('contractRef') or getattr(self,'continuation_contract_ref',None)
        if contract is not None:versions['contract']=(contract['objectId'],int(basis['contractRevision']))
        return versions

    def extension(self,name,kind,payload,entries,witnesses=None,*,role='operator'):
        original=self.services_commands.original(role,name)
        if original is not None:
            packet=original['args'];witnesses=original['witnesses']
            expected=deepcopy(payload);recorded=packet['command']['payload']
            if kind=='RecordQualification' and recorded.get('qualification'):
                # Reattachment reads the original assessment, including its
                # original expiry; it cannot refresh qualification by rebooting.
                expected['qualification']['assessedAt']=recorded['qualification']['assessedAt']
            if packet['command']['payloadType']!=kind or recorded!=expected:
                raise RuntimeError('SERVICES_ORIGINAL_COMMAND_CONFLICT:'+name)
            if kind=='RecordQualification':self.qualification=deepcopy(recorded['qualification'])
        else:
            packet=dict(command=self.extension_command(name,kind,payload,entries))
        receipt=self.service_rpc(role,'submit',packet,witnesses)
        if receipt['status']!='COMMITTED':raise RuntimeError('SERVICES_EXTENSION:'+str(receipt))
        return receipt['result']

    def command(self,role,name,kind,payload,entries=None,witnesses=None):
        if kind=='ObserveRun':
            for value in witnesses['runs'].values():
                value.update(engineNamespace=self.engine,profileDigest=typed('ENGINE_PROFILE',self.profile),
                    deploymentRef=self.profile['deploymentRef'],coverageClass='HOSTED_OS',
                    runtimeInstance=payload['bindingRef']['objectId'],nativeSession='managed-agentscope',
                    nativeInvocation=value['nativeRef']['objectId'],sourceGeneration='1')
        original=self.services_commands.original(role,name)
        if original is not None:
            packet=original['args'];witnesses=original['witnesses']
            if packet['command']['payloadType']!=kind or packet['command']['payload']!=payload:
                raise RuntimeError('SERVICES_ORIGINAL_COMMAND_CONFLICT:'+name)
        else:
            packet=dict(command=wire(name,kind,payload,self.versions(**(entries or {})),self.deadline))
        if kind=='ObserveRun':
            witness=(witnesses or {}).get('runs',{}).get(payload['observationId'],{})
            if witness.get('inflightStartCleared') and witness.get('cleanupComplete'):
                receipt=self.supervisor.submit_stop_observation(self.service_rpc,witness['startDispatchId'],
                    role,packet['command'],witnesses)
                return receipt['result']
        receipt=self.service_rpc(role,'submit',packet,witnesses)
        if receipt['status']!='COMMITTED':raise RuntimeError('SERVICES_COMMAND:'+str(receipt))
        return receipt['result']
