"""Development managed Runtime: B admission, private artifacts, owned worker, bounded broker.

No public HTTP or arbitrary code loading. Native results remain candidates.
"""
import datetime as dt
import hashlib
import json
from pathlib import Path
import sys
from artifacts import Artifacts
from kernel_client import Kernel,ref,wire
from supervisor import Supervisor,TERMINAL
from agentos_contracts import canonical,parse_strict
ROOT=Path(__file__).resolve().parents[1]
DOCUMENTS=['policy.md','requirements.md','supplier-a.md','supplier-b.md','office-costs.csv']
QUERIES=['approval','supplier','currency']
def instant(value):return value.strftime('%Y-%m-%dT%H:%M:%S.000Z')
PERMISSIONS={
 'operator':'resource.grant work.accept identity.register run.bind run.control wait.register signal.append wait.consume wait.expire callback.register checkpoint.record context.build operations.backup',
 'supervisor':'environment.confirm run.activate run.observe supervisor.start reference.prepare.attest',
 'broker':'native.admit native.observe usage.observe',
 'artifact':'artifact.publish context.build'}

class Managed:
    documents=DOCUMENTS
    queries=QUERIES
    fixture_root=ROOT/'fixtures/native-baseline'
    work_id='work'
    purpose='managed-read'

    def __init__(self,root,adaptive=False,*,context_control=False,observations=None):
        self.root=Path(root);self.root.mkdir(parents=True,exist_ok=True)
        self.deadline=instant(dt.datetime.now(dt.timezone.utc)+dt.timedelta(hours=12))
        permissions={k:v.split() for k,v in PERMISSIONS.items()}
        if context_control:
            permissions['operator'].append('context.revoke')
        if adaptive:
            permissions['operator']+='adaptive.migrate adaptive.coordinate adaptive.read adaptive.feedback adaptive.evaluate source.attest work.read.all artifact.read.all input.publish evidence.append native.admit native.observe artifact.publish human.open'.split()
            permissions['artifact']+=['input.publish','artifact.read.all','work.read.all']
        self.kernel=Kernel(self.root/'authority',permissions,initialize=True,adaptive=adaptive,observations=observations)
        if adaptive:self.kernel.rpc('operator','adaptive-enable',{'backup':str(self.root/'pre-adaptive.db')})
        self.artifacts=Artifacts(self.root/'artifacts','t','d');self.supervisor=Supervisor(self.root/'supervisor', recovery_rpc=self.kernel.rpc)
        from capabilities import describe
        self.capabilities=describe(self.supervisor)
        self.engine_build=hashlib.sha256(canonical({'image':self.supervisor.image.name,'adapter':self.supervisor.adapter.name})).hexdigest()
        self.descriptors={};self.environment={};self.events=[];self.operations=[]
    def versions(self,**entries):
        snap=self.kernel.rpc('operator','domain')
        return {'domain':{'ref':ref('d'),'revision':snap['revision']},**{k:{'ref':ref(name),'revision':str(version)} for k,(name,version) in entries.items()}}
    def command(self,role,name,kind,payload,entries=None,witnesses=None):
        versions = self.versions(**(entries or {}))
        if kind == "ObserveRun":
            witness = (witnesses or {}).get("runs", {}).get(payload["observationId"], {})
            if witness.get("inflightStartCleared") and witness.get("cleanupComplete"):
                command = wire(name, kind, payload, versions, self.deadline)
                receipt = self.supervisor.submit_stop_observation(
                    self.kernel.rpc, witness["startDispatchId"], role, command, witnesses)
                return receipt["result"]
        return self.kernel.submit(role,name,kind,payload,versions,self.deadline,witnesses)
    def witnesses(self,names=None):
        return {n:self.artifacts.witness(n) for n in (names if names is not None else self.descriptors)}
    def publish(self,name,data,*,media='text/plain',derived_from=None):
        args={'work':self.work_id,'purpose':self.purpose}
        witnesses={}
        if derived_from is not None:
            sources=list(derived_from)
            args['derivedFrom']=[ref(source) for source in sources]
            for source in sources:
                try:
                    witnesses[source]=self.artifacts.witness(source)
                except KeyError:
                    continue
        descriptor=self.artifacts.publish(name,data,self.work_id,self.purpose,media)
        args['artifact']=descriptor
        witnesses[name]=self.artifacts.witness(name)
        self.kernel.rpc('artifact','artifact',args,{'artifacts':witnesses})
        self.descriptors[name]=descriptor
        return descriptor
    def setup(self,missing=None):
        self.kernel.rpc('operator','principal',{'name':'owner','kind':'HUMAN'})
        payload={'grantId':'grant','resourceScopeRef':ref('scope'),'beneficiaryRef':ref('owner'),'resources':[{'dimension':'MODEL','unit':'TEST_UNITS','amount':'50'}],'purpose':'managed-read','approvalRef':ref('approval'),'expiresAt':self.deadline}
        approved=dict(payload);del approved['approvalRef']
        self.command('operator','grant','GrantRootResources',payload,{'resourceScope':('scope',0)},{'approvals':{'approval':hashlib.sha256(canonical(approved)).hexdigest()}})
        scope=lambda names:{'allowedRefs':[ref(n) for n in names],'purposes':['managed-read']}
        contract={'mode':'DISCOVERY','purpose':'managed-read','goal':'read approved fixtures; candidate report only','nonGoals':['business writes'],'ownerRef':ref('owner'),'dataScope':scope(self.documents),'toolScope':scope(['native.read.1','native.search.1','native.model.1','native.report.1']),'modelScope':scope(['deepseek-flash']),'delegationScope':{'allowedPrincipals':[ref('owner')],'maxDepth':'1','maxChildren':'0'},'resourceLimits':[{'dimension':'MODEL','unit':'TEST_UNITS','amount':'50'}],'deadline':self.deadline,'stopConditions':[],'criteria':[],'closeRules':{'requireAcceptedDelivery':False,'allowUnresolvedWithOwner':True},'recoveryPolicy':{'ownerRef':ref('owner'),'queryContractRef':ref('query-contract'),'maxAutomaticQueries':'0','queryReserve':[]},'amendmentRules':{'decisionRole':'approver','requireImpactReview':True},'adaptiveBounds':{'maxCandidates':'1','maxNoProgressRounds':'1','maxChildDepth':'1','maxChildren':'0'}}
        self.command('operator','accept','AcceptWork',{'workId':self.work_id,'contract':contract,'rootAllocationRefs':[ref('grant')],'inputRefs':[]})
        for name in self.documents:
            if name!=missing:self.publish(name,(self.fixture_root/name).read_bytes())
    def context(self):
        return self._context_services().rebuild(self.documents)
    def _context_services(self, *, install_cut=None, owner_role='operator', egress_role='egress'):
        from context_services import ContextServices
        return ContextServices(self.kernel.rpc,self.artifacts,ref(self.work_id),self.purpose,self.deadline,
                               owner_role=owner_role,egress_role=egress_role,install_cut=install_cut,
                               stop_binding=self._stop_context_binding)
    def revoke_context(self, artifact_ref, *, install_cut=None, owner_role='operator', egress_role='egress'):
        return self._context_services(install_cut=install_cut,owner_role=owner_role,egress_role=egress_role).revoke(artifact_ref)
    def reconcile_context(self, *, install_cut=None, owner_role='operator', egress_role='egress'):
        return self._context_services(install_cut=install_cut,owner_role=owner_role,egress_role=egress_role).reconcile()
    def _stop_context_binding(self, run):
        if run['dispatch'] is None or self.supervisor.row(run['prepare']) is None:
            return
        self.supervisor.stop(run['prepare'],'context-stop-'+run['dispatch'])
        receipt = self.supervisor.wait_cleanup(run['prepare'])
        if not receipt['jobZeroActive'] or not receipt['cleanupComplete']:
            raise RuntimeError('CONTEXT_STOP_WITNESS_INCOMPLETE')
        self.observation(run, receipt, 'EXITED')
    def service_inference(self, sender, provider, *, role='operator', egress_role='egress'):
        return self.kernel.service_inference(ref(self.work_id),self.deadline,sender,provider,
                                             role=role,egress_role=egress_role)
    def bind(self,run,old=None):
        if old:
            return self.command('operator','continue-'+run,'ContinueAsNewRun',{'workRef':ref(self.work_id),'oldRunRef':ref(old),'newRunId':run,'confirmedArtifactRefs':[self.descriptors[n] for n in self.documents],'unresolvedRefs':[ref('owner:'+self.work_id)],'deploymentRef':ref('staged-python')},{'work':(self.work_id,0)},{'artifacts':self.witnesses()})
        return self.command('operator','bind-'+run,'BindRun',{'workRef':ref(self.work_id),'runId':run,'deploymentRef':ref('staged-python'),'scope':{'allowedRefs':[ref(n) for n in self.documents],'purposes':['managed-read']},'capabilityRequirements':[],'executionIntent':{'kind':'START'}},{'work':(self.work_id,0),'contract':('contract:'+self.work_id+':0',0)})
    def apply(self,bound,manifest=None,*,reference_activation=False):
        binding=(bound.get('bindingRef') or bound['newBindingRef'])['objectId'];prepare=bound['prepareDispatchId']
        if manifest is None:manifest=self.context()
        protected=self.kernel.rpc('supervisor','binding',{'binding':binding}).get('referencePrepareRequired')
        if reference_activation and not protected:
            raise RuntimeError('REFERENCE_ACTIVATION_UNAVAILABLE')
        if protected:
            self.kernel.rpc('supervisor','reference-release-purchase-prepare',{'binding':binding,'dispatch':prepare})
        prepared_input={'binding':binding,'manifest':manifest,'adapter':str(self.supervisor.adapter)}
        receipt=self.supervisor.prepare(prepare,prepared_input,self.kernel.database)
        if receipt['probe']['authorityError']!=5:raise RuntimeError('AUTHORITY_NOT_PRIVATE')
        rid='environment-'+binding
        self.environment={rid:{'bindingId':binding,'prepareDispatchId':prepare,'environmentId':'appcontainer-'+binding,'profile':'DEV_SYNTHETIC','notAfter':self.deadline}}
        if protected:
            from purchase_start_reconciliation import record_prepare_projection
            record_prepare_projection(self,prepared_input,prepare,rid)
        confirmed=self.command('supervisor','confirm-'+binding,'ConfirmEnvironment',{'bindingRef':ref(binding),'appliedReceiptRef':ref(rid)},{'binding':(binding,0)},{'environment':self.environment})
        if reference_activation:
            from purchase_start_reconciliation import activate_reference_binding
            activated=activate_reference_binding(self,binding)
        else:
            activated=self.command('supervisor','activate-'+binding,'ActivateBinding',{'bindingRef':ref(binding),'confirmationRef':confirmed['confirmationRef']},{'binding':(binding,1)},{'environment':self.environment})
        return {'binding':binding,'prepare':prepare,'dispatch':activated['startDispatchId'],'manifest':manifest}
    def recover_purchase_stops(self):
        from purchase_start_reconciliation import recover_purchase_stops
        self.supervisor.recover_stops()
        return recover_purchase_stops(self)
    def start(self,run,boot):
        from purchase_start_reconciliation import checkpoint_purchase_start, record_denied_start
        from adapter_v40 import valid_id
        self.recover_purchase_stops()
        witnesses={'environment':self.environment,'artifacts':self.witnesses()}
        args={'binding':run['binding'],'dispatch':run['dispatch'],'manifest':run['manifest']['manifestRef']['objectId'],'configuration':{'boot':boot,'qualificationKey':self.capabilities['qualificationKey']}}
        adapter_proof=run.get('adapterProofRef')
        disposition=boot.get('originalDisposition')
        if 'originalDisposition' in boot and (set(boot)!={'originalDisposition'} or not valid_id(disposition) or adapter_proof):
            raise ValueError('ADAPTER_OPERATION_FIELDS')
        adapter=bool(adapter_proof or disposition)
        if adapter_proof:
            args['configuration']['adapterProofRef']=adapter_proof
            args['configuration']['adapterProofDigest']=run['adapterProofDigest']
        claim=self.kernel.rpc('supervisor','claim',args,witnesses)
        if not claim['newStartAllowed']:return claim
        protected = self.kernel.rpc('supervisor','binding',{'binding':run['binding']}).get('referencePrepareRequired')
        def recheck():
            if protected:
                try:
                    checkpoint_purchase_start(self.supervisor, run)
                except Exception:
                    self.supervisor.stop(run['prepare'], 'start-checkpoint-error')
                    raise
            try:return self.kernel.rpc('supervisor','recheck',{'binding':run['binding'],'dispatch':run['dispatch']},witnesses) is True
            except RuntimeError as error:
                if str(error) == 'HOST:COMBINATION_UNSUPPORTED':
                    try:
                        record_denied_start(self.supervisor, run)
                    except Exception:
                        self.supervisor.stop(run['prepare'], 'denied-start-journal-error')
                        raise
                return False
        from start_guard import bind as bind_start_guard
        bind_start_guard(recheck,self.kernel,run,witnesses,boot)
        options={}
        if adapter:
            import time
            deadline=dt.datetime.fromisoformat(self.deadline.replace('Z','+00:00'))
            options={'adapter_binding':ref(run['binding']),'adapter_profile':self.profile['profileRef'],
                     'adapter_deadline':time.monotonic()+max(0,(deadline-dt.datetime.now(dt.timezone.utc)).total_seconds()),
                     'adapter_context':{'contextManifestRef':run['manifest']['manifestRef'],
                                        'contextEpoch':run['manifest']['value'].get('contextEpoch','0')}}
        try:
            created=self.supervisor.start(run['prepare'],boot,recheck,start_dispatch=run['dispatch'],**options)
        except (ValueError,OSError,EOFError,TimeoutError):
            if adapter:
                terminal=self.supervisor.wait_cleanup(run['prepare'])
                self.observation(run,terminal,'EXITED')
            raise
        if created.get('pid') and created['state']=='CREATED_SUSPENDED':
            self.observation(run,created,'RUNNING')
            if adapter:
                def project():
                    if disposition:
                        scope=self.kernel.rpc('supervisor','adapter-original-disposition',
                            {'binding':run['binding'],'dispatch':run['dispatch'],'attempt':disposition},witnesses,timeout=5)
                        return scope['attemptRef']==ref(disposition)
                    return self.kernel.rpc('supervisor','adapter-project',
                        {'binding':run['binding'],'dispatch':run['dispatch']},witnesses,timeout=5) is True
                self.supervisor.authorize_projection(run['prepare'],project)
        self.recover_purchase_stops()
        return created
    def observation(self,run,receipt,state,result=None):
        binding=run['binding'];seq=int(self.kernel.rpc('supervisor','run',{'binding':binding})['sourceRevision'])+1
        identity={'pid':str(receipt['pid']),'creationTime':receipt['creationTime']}
        native='native-'+hashlib.sha256(canonical(identity)).hexdigest()
        name='os-'+binding+'-'+str(seq)
        payload={'bindingRef':ref(binding),'nativeRef':ref(native),'observationId':name,'sourceRevision':str(seq),'observation':state}
        if result:payload['result']=result
        if state=='EXITED':payload['exitEvidenceRef']=ref('exit-'+native)
        witness={'payload':payload,'nativeRef':ref(native),'startDispatchId':run['dispatch'],'processIdentity':identity,'engineBuild':{'kind':'APPLICATION_RELEASE','schemaVersion':'1','algorithm':'SHA-256','hex':self.engine_build},'jobZeroActive':receipt.get('jobZeroActive',False),'cleanupComplete':receipt.get('cleanupComplete',False),'inflightStartCleared':state=='EXITED' and receipt.get('jobZeroActive',False)}
        self.command('supervisor',name,'ObserveRun',payload,witnesses={'runs':{name:witness}})
        return self.kernel.rpc('supervisor','run',{'binding':binding})
    def broker(self,run,event,scripted,missing=None):
        fields={'event','call','kind','request'}
        if set(event) not in (fields,fields|{'operationProposal'}):raise ValueError('WORKER_FRAME_SHAPE')
        kind=event['kind'];request=event['request'];artifacts=[]
        if kind=='READ':
            if set(request)!={'documentId'} or request['documentId'] not in self.documents:raise ValueError('READ_SCOPE')
            if request['documentId'] in self.descriptors:artifacts=[self.descriptors[request['documentId']]]
        elif kind=='SEARCH':
            if set(request)!={'query'} or request['query'] not in self.queries:raise ValueError('SEARCH_SCOPE')
            artifacts=[self.descriptors[n] for n in self.documents if n in self.descriptors]
        elif kind=='MODEL':
            if set(request)!={'messages','tools'}:raise ValueError('MODEL_SHAPE')
            artifacts=[entry['artifactRef'] for entry in run['manifest']['value']['entries']]
        else:raise ValueError('UNSUPPORTED_WORKER_METHOD')
        admitted=dict(request,artifacts=artifacts)
        if kind=='MODEL':
            admitted.update(modelRef=ref('deepseek-flash'),maxOutputTokens='2048',contextManifestRef=run['manifest']['manifestRef'])
            if getattr(scripted, "provider_profile", None) == "s4-native-dev/1":
                admitted["providerProfile"] = scripted.provider_profile
        witnesses={'environment':self.environment,'artifacts':self.witnesses()}
        occurrence=event.get('operationProposal',run.get('operationProposal'))
        if occurrence is not None and (not isinstance(occurrence,dict)
                or not {'step','proposal','goalRevision'} <= occurrence.keys()
                or occurrence.keys()-{'step','proposal','goalRevision','originalOccurrenceRef','expectedOccurrenceHeadRevision'}):
            raise ValueError('ADAPTER_PROPOSAL_FIELDS')
        if run.get('adapterProofRef') and not occurrence:
            raise RuntimeError('RECONCILIATION_REQUIRED')
        if occurrence:
            begin=self.kernel.rpc('broker','occurrence-propose',
                dict(occurrence,binding=run['binding'],kind=kind,request=admitted),witnesses)
        else:
            begin=self.kernel.rpc('broker','begin',{'binding':run['binding'],'call':event['call'],'kind':kind,'request':admitted},witnesses)
        if not begin['sendAllowed']:
            if begin['state']!='DONE':raise RuntimeError('ORIGINAL_OPERATION_UNKNOWN_NO_RESEND')
            return begin['result']
        op=begin['operationRef']['objectId']
        try:
            if kind=='READ':
                name=request['documentId']
                if name==missing:result={'state':'MISSING','documentId':name}
                else:
                    data=self.artifacts.read(name);result={'documentId':name,'content':data.decode('utf-8'),'sha256':hashlib.sha256(data).hexdigest()}
            elif kind=='SEARCH':
                hits=[]
                for name in self.documents:
                    if name not in self.descriptors:continue
                    data=self.artifacts.read(name)
                    for number,line in enumerate(data.decode('utf-8').splitlines(),1):
                        if request['query'].casefold() in line.casefold():hits.append({'documentId':name,'line':number,'text':line,'sha256':hashlib.sha256(data).hexdigest()})
                result={'query':request['query'],'hits':hits}
            elif admitted.get("providerProfile"):
                original = self.kernel.rpc("broker", "native-provider-status", {"operation": op})
                scripted.invoke_original(original)
                raise RuntimeError("PROVIDER_ORIGINAL_QUERY_REQUIRED")
            else:result=scripted(request)
        except BaseException:
            unknown={'state':'UNKNOWN','reason':'original source response unavailable'}
            self.finish(op,begin,unknown,False);raise
        self.finish(op,begin,result,True)
        self.operations.append({'binding':run['binding'],'call':event['call'],'kind':kind,'operationRef':begin['operationRef'],'fingerprint':begin['fingerprint'],'input':request if kind!='MODEL' else {'contextManifestRef':run['manifest']['manifestRef']}})
        return result

    def risk_inventory(self,run,event):
        step=event['request']
        if set(step)!={'round','ordinal','dispatch','documentId'} or step['documentId'] not in self.descriptors:
            raise ValueError('ADAPTER_OPERATION_FIELDS')
        document=step['documentId']
        if run.get('hostedMapping',{}).get('endpoint')!=document:
            raise ValueError('CAPABILITY_MAPPING_SCOPE')
        original={'binding':run['binding'],**{k:step[k] for k in ('round','ordinal','dispatch')}}
        admitted={'documentId':document,'artifacts':[self.descriptors[document]]}
        witnesses={'environment':self.environment,'artifacts':self.witnesses()}
        begin=self.kernel.rpc('broker','hosted-risk-inventory',dict(original,request=admitted),witnesses)
        op=begin['operationRef']['objectId']
        if not begin['sendAllowed']:
            if begin['state']!='DONE':raise RuntimeError('ORIGINAL_OPERATION_UNKNOWN_NO_RESEND')
            return {'result':begin['result'],'originalRef':begin['logicalOccurrenceRef']}
        try:
            data=self.artifacts.read(document)
            result={'documentId':document,'content':data.decode('utf-8'),'sha256':hashlib.sha256(data).hexdigest()}
            self.finish(op,begin,result,True)
        except Exception:
            self.finish(op,begin,{'state':'UNKNOWN'},False)
            raise
        self.operations.append({'binding':run['binding'],'call':event['call'],'kind':'READ',
                                'operationRef':begin['operationRef'],'input':step})
        return {'result':result,'originalRef':begin['logicalOccurrenceRef']}
    def finish(self,op,begin,result,known):
        witness={'purpose':'NATIVE_OPERATION','operationRef':ref(op),'fingerprint':begin['fingerprint'],'known':known,'result':result}
        self.kernel.rpc('broker','finish',{'operation':op,'result':result,'known':known},{'source':{op:witness}})
    def risk_model(self,run,event,model):
        request=event['request']
        step,parameters=request['riskModelStep'],request['parameters']
        if set(step)!={'round','ordinal','dispatch'} or set(parameters)!={'messages','tools'} or not callable(model):
            raise ValueError('ADAPTER_OPERATION_FIELDS')
        mapping=run.get('hostedMapping',{})
        if mapping.get('operationContract')!='native.model.1':
            raise ValueError('CAPABILITY_MAPPING_SCOPE')
        manifest=run['manifest']
        admitted=dict(parameters,artifacts=[entry['artifactRef'] for entry in manifest['value']['entries']],
                      modelRef=ref(mapping['endpoint']),maxOutputTokens='2048',contextManifestRef=manifest['manifestRef'])
        refresh = getattr(self, 'prompt_trial_refresh', None)
        if refresh is not None:
            refresh()
        witnesses={'environment':self.environment,'artifacts':dict(self.witnesses(), **getattr(self, 'prompt_trial_witnesses', {}))}
        begin=self.kernel.rpc('broker','hosted-risk-inventory',dict(step,binding=run['binding'],kind='MODEL',
                              request=admitted),witnesses)
        if not begin['sendAllowed']:
            if begin['state']!='DONE':raise RuntimeError('ORIGINAL_OPERATION_UNKNOWN_NO_RESEND')
            return {'result':begin['result'],'originalRef':begin['logicalOccurrenceRef']}
        op=begin['operationRef']['objectId']
        try:
            result=model(parameters)
            self.finish(op,begin,result,True)
        except Exception:
            self.finish(op,begin,{'state':'UNKNOWN'},False)
            raise
        self.operations.append({'binding':run['binding'],'call':event['call'],'kind':'MODEL',
                                'operationRef':begin['operationRef'],'input':step})
        return {'result':result,'originalRef':begin['logicalOccurrenceRef']}
    def adapter_reply(self,run,event,model,missing=None):
        from adapter_v40 import valid_id, reference
        reply={'call':event['call']}
        try:
            if event['event']=='request':
                reply.update(status='COMMITTED',result=self.broker(run,event,model,missing))
                return reply
            operation,request=event['operation'],event['request']
            if operation=='RiskInventory':
                reply.update(status='COMMITTED',**self.risk_inventory(run,event))
                return reply
            if operation=='RiskModel':
                reply.update(status='COMMITTED',**self.risk_model(run,event,model))
                return reply
            if operation=='Reconcile' and (set(request).issubset({'step','stepRef','cursor','expectedOccurrenceHeadRevision'})):
                request=dict(request)
                if 'stepRef' in request:
                    step=request.pop('stepRef')
                    if 'step' in request or not isinstance(step,dict) or step!=ref(step.get('objectId')):
                        raise ValueError('ADAPTER_OPERATION_FIELDS')
                    request['step']=step['objectId']
                if 'step' not in request:raise ValueError('ADAPTER_OPERATION_FIELDS')
                result=self.kernel.rpc('broker','occurrence-reconcile',dict(request,binding=run['binding']))
            elif operation=='QueryOriginal' and set(request) in ({'occurrence'},{'originalRef'}):
                occurrence=request.get('occurrence')
                if 'originalRef' in request:
                    original=request['originalRef']
                    if not isinstance(original,dict) or original!=ref(original.get('objectId')):
                        raise ValueError('ADAPTER_OPERATION_FIELDS')
                    occurrence=original['objectId']
                result=self.kernel.rpc('broker','occurrence-original',{'binding':run['binding'],'occurrence':occurrence},
                                       {'artifacts':self.witnesses()})
                # Original interpretation is bound to the actual operation's launch.
                binding=result.get('bindingRef')
                if binding and run.get('hostedMapping'):
                    result['originalMapping']=self.kernel.rpc('broker','hosted-mapping',
                        {'binding':binding['objectId'],'active':False})
            elif operation=='ContributeCandidate':
                if (set(request)!={'contextManifestRef','contextEpoch','artifactRef','artifactDigest'}
                        or not reference(request['artifactRef']) or not reference(request['contextManifestRef'])):
                    raise ValueError('ADAPTER_OPERATION_FIELDS')
                name=request['artifactRef']['objectId']
                if name not in self.descriptors or request['artifactRef']!=ref(name):
                    raise ValueError('NOT_VISIBLE')
                try:
                    entry=parse_strict(self.artifacts.read(name))
                except (ValueError, OSError):
                    raise ValueError('INVALID_CONTRACT') from None
                result=self.kernel.rpc('supervisor','adapter-contribute-candidate',
                    {'binding':run['binding'],'dispatch':run['dispatch'],'request':request,'entry':entry},
                    {'environment':self.environment,'artifacts':self.witnesses()})
                reply.update(status='COMMITTED',result=result,originalRef=result['candidateRef'])
                return reply
            elif operation=='OriginalDisposition':
                if set(request)!={'attemptId'} or not valid_id(request['attemptId']):
                    raise ValueError('ADAPTER_OPERATION_FIELDS')
                result=self.kernel.rpc('supervisor','adapter-original-disposition',
                    {'binding':run['binding'],'dispatch':run['dispatch'],'attempt':request['attemptId']},
                    {'environment':self.environment,'artifacts':self.witnesses()})
            else:
                raise ValueError('ADAPTER_OPERATION_FIELDS')
            reply.update(status='OBSERVED',result=result)
        except (RuntimeError,ValueError) as error:
            reason=str(error)
            if reason=='ORIGINAL_OPERATION_UNKNOWN_NO_RESEND':
                reply.update(status='SUBMISSION_UNKNOWN',reasonCode=reason)
            elif reason.startswith(('HOST:COMMIT_UNKNOWN','HOST_TRANSPORT_UNKNOWN:')):
                reply.update(status='SUBMISSION_UNKNOWN',reasonCode='ADAPTER_AUTHORITY_RESULT_UNKNOWN')
            elif reason.startswith('HOST:'):
                reply.update(status='REJECTED',reasonCode=reason.removeprefix('HOST:').split(':',1)[0])
            elif reason in {'RECONCILIATION_REQUIRED','ADAPTER_OPERATION_FIELDS','ADAPTER_PROPOSAL_FIELDS','COMBINATION_UNSUPPORTED',
                            'READ_SCOPE','SEARCH_SCOPE','MODEL_SHAPE','UNSUPPORTED_WORKER_METHOD','CAPABILITY_MAPPING_SCOPE',
                            'NOT_VISIBLE','INVALID_CONTRACT'}:
                reply.update(status='REJECTED',reasonCode=reason)
            else:
                raise
        return reply
    def drive(self,run,model,missing=None,on_terminal=None):
        terminal=None
        adapter=run['prepare'] in self.supervisor.adapter_channels
        while True:
            try:
                event=self.supervisor.read_event(run['prepare'])
            except (ValueError,OSError,TimeoutError):
                if adapter:
                    receipt=self.supervisor.wait_cleanup(run['prepare'])
                    self.observation(run,receipt,'EXITED')
                raise
            if event is None:break
            if adapter and event['event'] in {'request','adapter-request'}:
                self.supervisor.respond(run['prepare'],self.adapter_reply(run,event,model,missing))
            elif event['event']=='request':
                self.supervisor.respond(run['prepare'],{'call':event['call'],'result':self.broker(run,event,model,missing)})
            else:
                self.events.append(event)
                if event['event']=='worker-error':raise RuntimeError('NATIVE:'+event['error'])
                if event['event'] in {'finished','interrupted'}:
                    terminal=event
                    if on_terminal:on_terminal(event)
        if not terminal:raise RuntimeError('NO_NATIVE_TERMINAL')
        receipt=self.supervisor.wait_cleanup(run['prepare'])
        if receipt['exitCode']!=0 or not receipt.get('cleanupComplete'):raise RuntimeError('NATIVE_EXIT_NOT_CLEAN:'+json.dumps(receipt))
        snapshot=self.observation(run,receipt,'EXITED','FINISHED' if terminal['event']=='finished' else None)
        if snapshot['slotState']!='RELEASED':raise RuntimeError('SLOT_NOT_RELEASED')
        return {'event':terminal,'receipt':receipt,'snapshot':snapshot}
    def close(self):
        self.supervisor.close();self.kernel.close();self.artifacts.close()
