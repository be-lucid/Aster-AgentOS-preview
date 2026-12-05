"""Trusted Host coordinator for one office-source supplement and Run-boundary handoff.

Proposal bytes and original envelopes are persisted before submission. Unknown
submissions are queried by the same request id; callers must not restart this flow
with a new id to hide an unresolved operation.
"""
import datetime as dt
import json
from adaptive_contracts import wire,digest
from adaptive_policy import choose,diagnose,POLICY
from agentos_contracts import canonical
from kernel_client import ref,wire as original_wire

def instant(value):return value.strftime('%Y-%m-%dT%H:%M:%S.000Z')

class Coordinator:
    def __init__(self,kernel,work,role,source,publish,witnesses,deadline,versions):
        self.kernel=kernel;self.work=work;self.role=role;self.source=source;self.publish=publish
        self.witnesses=witnesses;self.deadline=deadline;self.versions=versions;self.prepared={}
    def call(self,request,kind,payload):
        command=wire(request,kind,payload,self.versions(),self.deadline,ref('d'))
        result=self.kernel.rpc(self.role,'submit',{'command':command},self.witnesses())
        if result['status']!='COMMITTED':raise RuntimeError('ADAPTIVE_REJECTED:'+result['error']['code'])
        return result['result']
    def observe_source(self,run,subject,request,expected_source=None,current_source=None):
        clock=self.kernel.rpc(self.source,'adaptive-feedback-stamp',{'work':self.work,'event':request+'-feedback'})['receivedAt']
        expiry=min(self.deadline,instant(dt.datetime.fromisoformat(clock.replace('Z','+00:00'))+dt.timedelta(seconds=100)))
        kind=diagnose(expected_source,current_source) if expected_source is not None else 'MISSING'
        if kind=='RESOLVED':raise RuntimeError('SOURCE_ALREADY_VALID_NO_EXPLORATION')
        reason={'MISSING':'SOURCE_MISSING','INVALIDATED':'SOURCE_STALE','CONFLICT':'SOURCE_DEFINITION_CONFLICT'}[kind]
        assessment={'ruleVersion':'office-rules-1','subjectRef':ref(subject),'kind':kind,'expected':expected_source,'observed':current_source,'originalRunRef':ref(run['binding'])}
        ar=self.publish(request+'-assessment',canonical(assessment))
        evidence_payload={'type':'ARTIFACT','subjectRefs':[ref(self.work)],'sourceRef':ref(self.source_principal),'sourceRevision':'1','observedAt':clock,'artifactRef':ar,'purpose':self.purpose}
        command=original_wire(request+'-assessment','AppendEvidence',evidence_payload,self.versions(),self.deadline)
        ev=self.kernel.rpc(self.source,'submit',{'command':command},{'artifacts':self.witnesses()['artifacts']})
        if ev['status']!='COMMITTED':raise RuntimeError('ASSESSMENT_REJECTED:'+ev['error']['code'])
        evidence=ev['result']['evidenceRef']
        feedback={'schemaVersion':'adapt-1','workRef':ref(self.work),'sourceRef':ref(self.source_principal),'eventId':request+'-feedback','sourceRevision':'1','subjectRef':ref(subject),'observedAt':clock,'receivedAt':clock,'notAfter':expiry,'ruleVersion':'office-rules-1','kind':kind,'basisRefs':[evidence],'reasonCode':reason}
        fr=self.publish(request+'-feedback-body',canonical(feedback))
        command=wire(request+'-feedback','AdoptFeedback',{'feedback':feedback,'bodyRef':fr,'digest':digest('Feedback',feedback)},self.versions(),self.deadline,ref('d'))
        witnesses={'artifacts':self.witnesses()['artifacts'],'source':{feedback['eventId']:{'purpose':'ADAPTIVE_FEEDBACK','feedback':feedback}}}
        adopted=self.kernel.rpc(self.source,'submit',{'command':command},witnesses)
        if adopted['status']!='COMMITTED':raise RuntimeError('FEEDBACK_REJECTED:'+adopted['error']['code'])
        return adopted,evidence,clock,expiry,kind,reason
    def prepare(self,run,manifest,subject,artifact,request,work_revision='0',contract_revision='0',plan_revision='0',expected_epoch='0',expected_source=None,current_source=None):
        adopted,evidence,clock,expiry,kind,reason=self.observe_source(run,subject,request,expected_source,current_source)
        epoch=self.call(request+'-coordinator','AcquireCoordinator',{'workRef':ref(self.work),'expectedEpoch':expected_epoch,'bindingRef':ref(run['binding'])})['epoch']
        status=self.kernel.rpc(self.role,'adaptive-state',{'work':self.work},self.witnesses())
        counters=status['counters'];hard=int(counters['explored'])>=3 or int(counters['noProgress'])>=self.max_no_progress or clock>=counters['deadline']
        selected=choose(invalid_dependency=True,resolvable_gap=True,permitted_source=True,hard_limit=hard)
        if selected!='EXPLORE':
            # This disposition cannot grant new scope or approve a business effect.
            question=self.kernel.rpc(self.role,'human-open',{'workRef':ref(self.work),'questionType':'RESOLVE_SOURCE_GAP','subject':{'workRef':ref(self.work),'ownerRef':self.owner_ref,'sourceRefs':[ref(subject)],'reasonCode':'ADAPTIVE_HARD_LIMIT'},'notAfter':self.deadline},self.witnesses())
            binding=self.kernel.rpc(self.role,'binding',{'binding':run['binding']});versions=self.versions();versions['binding']={'ref':ref(run['binding']),'revision':binding['revision']}
            command=original_wire(request+'-stop','SetRunMode',{'bindingRef':ref(run['binding']),'mode':'STOP','reason':'ADAPTIVE_HARD_LIMIT_OWNER_DISPOSITION'},versions,self.deadline)
            self.kernel.rpc(self.role,'submit',{'command':command},self.witnesses())
            self.publish(request+'-disposition',canonical({'humanWorkRef':question['humanWorkRef'],'ownerRef':self.owner_ref,'mode':'STOP'}))
            raise RuntimeError('ADAPTIVE_STOP_OWNER_DISPOSITION_RECORDED')
        mr=self.publish(manifest['manifestRef']['objectId'],canonical(manifest['value']))
        scope={'workRef':ref(self.work),'runRef':ref(run['binding']),'bindingRevision':'2','environmentGeneration':'2'}
        basis={'workRevision':work_revision,'contractRevision':contract_revision,'planRevision':plan_revision,'eventCursor':self.kernel.rpc(self.role,'domain')['commitSeq'],'manifestRef':mr,'evaluatorVersion':'office-rules-1','dependencyRefs':[evidence],'notAfter':expiry}
        state={'schemaVersion':'adapt-1','scope':scope,'basis':basis,'observed':[evidence],'hypotheses':[],
               'uncertainties':[{'id':'source-gap','kind':'STALE' if kind=='INVALIDATED' else kind,'subjectRefs':[ref(subject)],'reasonCode':reason}],'assessmentRef':evidence}
        sr=self.publish(request+'-state',canonical(state))
        native=wire(request+'-supplement','BeginNativeEvidence',{'workRef':ref(self.work),'bindingRef':ref(run['binding']),'callId':request+'-supplement','kind':'READ','request':{'documentId':artifact['ref']['objectId'],'artifacts':[artifact]}},self.versions(),self.deadline,ref('d'))
        steps=[{'stepId':'supplement','command':native,'dependsOn':[]}]
        proposal=self.publish(request+'-proposal',canonical(steps))
        decision={'schemaVersion':'adapt-1','scope':scope,'basis':basis,'decisionId':request,'coordinatorEpoch':epoch,'stateRef':sr,'policyVersion':POLICY,'feedbackRefs':[adopted['result']['feedbackRef']],
                  'candidates':[{'id':'supplement','mode':'EXPLORE','gapRefs':[ref('source-gap')],'expectedChange':'read the approved source once, then replace the Run context','resources':[{'dimension':'MODEL','unit':'TEST_UNITS','amount':'1'}],'expiresAt':expiry,'proposalRef':proposal}],
                  'chosenId':'supplement','goal':'CONTINUE','rationaleRefs':[evidence]}
        dr=self.publish(request+'-decision',canonical(decision))
        record=self.call(request+'-record','RecordAdaptiveDecision',{'decision':decision,'state':state,'bodyRef':dr,'digest':digest('Decision',decision),'steps':steps})
        wrapper=wire(native['requestId'],'SubmitAdaptiveStep',{'decisionRef':record['decisionRef'],'stepId':'supplement','command':native},self.versions(),self.deadline,ref('d'))
        self.prepared={'decisionRef':record['decisionRef'],'wrapper':wrapper,'targetManifestRef':mr,'request':request,'feedbackRef':adopted['result']['feedbackRef']}
        self.publish(request+'-recovery',canonical(self.prepared))
        return self.prepared
    def supplement(self,read_source):
        result=self.kernel.rpc(self.role,'submit',{'command':self.prepared['wrapper']},self.witnesses())
        if result['status']!='COMMITTED':raise RuntimeError('STEP_REJECTED:'+result['error']['code'])
        op=result['result']['operationRef']['objectId']
        claim=self.kernel.rpc(self.role,'adaptive-claim',{'operation':op},self.witnesses())
        if not claim['sendAllowed']:raise RuntimeError('ORIGINAL_OPERATION_QUERY_REQUIRED')
        try:value=read_source(claim['request']['documentId']);known=True
        except Exception:
            value={'state':'UNKNOWN'};known=False
        witnesses=self.witnesses();witnesses['source']={op:{'purpose':'NATIVE_OPERATION','operationRef':ref(op),'fingerprint':claim['fingerprint'],'known':known,'result':value}}
        self.kernel.rpc(self.role,'finish',{'operation':op,'result':value,'known':known},witnesses)
        if not known:raise RuntimeError('ORIGINAL_OPERATION_UNKNOWN_NO_RESEND')
        return {'operationRef':ref(op),'result':value}
    def change(self):
        p=self.prepared
        return self.call(p['request']+'-change','RequestAdaptiveChange',{'decisionRef':p['decisionRef'],'changeId':p['request'],'targetManifestRef':p['targetManifestRef'],'targetPolicyVersion':POLICY})
    def phase(self,phase,new_binding=None):
        p={'workRef':ref(self.work),'changeId':self.prepared['request'],'phase':phase}
        if new_binding:p['newBindingRef']=ref(new_binding)
        return self.call(self.prepared['request']+'-'+phase,'AdvanceAdaptiveChange',p)
