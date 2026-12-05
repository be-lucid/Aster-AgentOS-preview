"""Actual openJiuwen Workflow over approved P inputs; no procurement authority."""
import hashlib,inspect,re
from pathlib import Path
from agentos_contracts import canonical,parse_strict

def sha(value):return hashlib.sha256(canonical(value)).hexdigest()

def reference(name):return dict(tenantId='t',authorityDomain='d',objectId=name)

def material_hashes(materials):
    return [dict(artifactRef=item['artifactRef'],sha256=hashlib.sha256(item['text'].encode('utf-8')).hexdigest()) for item in materials]

def quantity(value):
    if not isinstance(value,str) or not re.fullmatch(r'(0|[1-9][0-9]{0,17})',value):raise ValueError('PURCHASE_INPUT_QUANTITY')
    return int(value)

DEV_FAULTS=frozenset(('error-before-candidate','silence-before-candidate','error-after-effect'))

def declared_fault(boot):
    fault=boot.get('purchaseTestFault')
    if fault is not None and (not isinstance(fault,str) or fault not in DEV_FAULTS):raise ValueError('PURCHASE_DEV_FAULT_SCOPE')
    return fault

def fault_at(fault,phase):
    if fault=='error-before-candidate' and phase=='before-candidate':raise RuntimeError('PURCHASE_DEV_ERROR_BEFORE_CANDIDATE')
    if fault=='error-after-effect' and phase=='after-effect':raise RuntimeError('PURCHASE_DEV_ERROR_AFTER_EFFECT')
    return fault=='silence-before-candidate' and phase=='before-candidate'

def candidate_from_boot(boot):
    """Pure candidate derivation, also used by Host to compare the exact hash."""
    inputs=boot['purchaseInputs'];materials=boot['contextMaterials']
    if boot.get('application')!='purchase-workflow' or not isinstance(inputs,dict) or not isinstance(materials,list) or set(inputs)!={'r5Ref','specRef','inputsSha256'} or len(materials)!=2:raise ValueError('PURCHASE_INPUT_SCOPE')
    if inputs['r5Ref']==inputs['specRef'] or [item.get('artifactRef') for item in materials]!=[inputs['r5Ref'],inputs['specRef']]:raise ValueError('PURCHASE_INPUT_SCOPE')
    for item in materials:
        if set(item)!={'artifactRef','text'} or not isinstance(item['text'],str) or len(item['text'].encode())>65536:raise ValueError('PURCHASE_INPUT_SCOPE')
        if item['artifactRef']!=reference(item['artifactRef'].get('objectId')):raise ValueError('PURCHASE_INPUT_SCOPE')
    if sha(material_hashes(materials))!=inputs['inputsSha256']:raise ValueError('PURCHASE_INPUT_HASH')
    message,approved=[parse_strict(item['text'].encode('utf-8')) for item in materials]
    accepted=message['accepted'];report=accepted['outcome']['report'];projection=message['projection'];spec=approved['spec']
    if accepted['decision']!='Accept' or accepted['reportDigest']!=message['reportDigest'] or accepted['outcome']['reportDigest']!=message['reportDigest'] or projection!={key:report[key] for key in ('inventoryEvent','inventoryVersion','shortfall')}:raise ValueError('PURCHASE_R5_REQUIRED')
    if approved['specSha256']!=sha(spec) or approved['approvalSpecSha256']!=sha(spec) or spec['originWorkRef']!=reference('p'):raise ValueError('PURCHASE_APPROVED_SPEC_REQUIRED')
    parameters=spec['parameters'];lines=parameters['lineItems']
    if len(lines)!=1 or parameters['supplierId']!=report['supplier'] or lines[0]['itemId']!=report['sku'] or lines[0]['quantity']!=projection['shortfall']:raise ValueError('PURCHASE_R5_SPEC_MISMATCH')
    amount=quantity(lines[0]['quantity'])*quantity(lines[0]['unitPriceMinor'])
    if amount<=0 or amount!=quantity(parameters['totalMinor']):raise ValueError('PURCHASE_APPROVED_AMOUNT')
    identity={key:parameters[key] for key in ('organizationId','requisitionId','approvedBatchId')};identity['obligationType']='PURCHASE_SUBMIT'
    return dict(version='purchase-workflow-candidate/1',decision='PROPOSE_ONLY',workRef=reference('p'),reportDigest=message['reportDigest'],inputsSha256=inputs['inputsSha256'],specSha256=sha(spec),approvalRef=approved['approvalRef'],businessKey=sha(identity),parameters=parameters)

def barrier_request(candidate):
    return dict(version='purchase-effect-barrier/1',candidateSha256=sha(candidate),inputsSha256=candidate['inputsSha256'],specSha256=candidate['specSha256'],businessKey=candidate['businessKey'])

def validate_effect(candidate,result):
    expected=dict(barrier_request(candidate),actionRef=reference('p-action'),attemptRef=reference('p-execute'),requestId='p-'+candidate['businessKey'],effectKnowledge='CONFIRMED')
    if not isinstance(result,dict) or set(result)!=set(expected)|{'observationId'} or any(result.get(key)!=value for key,value in expected.items()) or not isinstance(result['observationId'],str) or not result['observationId']:raise ValueError('PURCHASE_ORIGINAL_EFFECT_REQUIRED')
    return result

async def run(boot,rpc,send):
    fault=declared_fault(boot)
    import asyncio
    from openjiuwen.core.workflow import Workflow,WorkflowCard,WorkflowComponent,Start,End
    from openjiuwen.core.session.workflow import create_workflow_session
    class Draft(WorkflowComponent):
        async def invoke(self,inputs,session,context):
            request=dict(application='purchase-workflow',contextMaterials=inputs['contextMaterials'],purchaseInputs=inputs['purchaseInputs'])
            return dict(candidate=candidate_from_boot(request))
    send(dict(event='native-loaded',application='purchase-workflow',engineNamespace='openjiuwen/python',sources={component.__name__:dict(path=inspect.getfile(component),sha256=hashlib.sha256(Path(inspect.getfile(component)).read_bytes()).hexdigest()) for component in (Workflow,WorkflowComponent,Start,End)}))
    workflow=Workflow(card=WorkflowCard(id='purchase-workflow',name='Approved purchase candidate',version='1'))
    workflow.set_start_comp('start',Start(),inputs_schema={'contextMaterials':'${contextMaterials}','purchaseInputs':'${purchaseInputs}'})
    workflow.add_workflow_comp('draft',Draft(),inputs_schema={'contextMaterials':'${start.contextMaterials}','purchaseInputs':'${start.purchaseInputs}'})
    workflow.set_end_comp('end',End(),inputs_schema={'candidate':'${draft.candidate}'})
    workflow.add_connection('start','draft');workflow.add_connection('draft','end')
    output=await workflow.invoke({key:boot[key] for key in ('contextMaterials','purchaseInputs')},create_workflow_session(session_id=boot['sessionId']))
    if output.state.value!='COMPLETED' or not isinstance(output.result,dict):raise RuntimeError('PURCHASE_WORKFLOW_NOT_COMPLETED')
    candidate=output.result.get('candidate',output.result.get('output',{}).get('candidate'))
    if candidate!=candidate_from_boot(boot):raise ValueError('PURCHASE_WORKFLOW_CANDIDATE_CHANGED')
    if fault_at(fault,'before-candidate'):await asyncio.Event().wait() # declared DEV fault after the actual Workflow
    send(dict(event='purchase-candidate',workflowState='COMPLETED',candidate=candidate,candidateSha256=sha(candidate)))
    effect=validate_effect(candidate,rpc('PURCHASE_EFFECT_BARRIER',barrier_request(candidate)))
    fault_at(fault,'after-effect')
    send(dict(event='finished',result=effect,nativeSession='purchase-workflow',authority='ORIGINAL_OBSERVED',application='purchase-workflow'))
