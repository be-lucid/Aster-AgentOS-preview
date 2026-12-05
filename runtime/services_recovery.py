"""Owner recovery of a lost standing SDK using the original R/P contracts."""
import json,re
from hashlib import sha256
from kernel_client import canonical,ref
from standing_cooperative import OriginalIoPump


def recovered_request_projection(original,current):
    """Only SDK-local message occurrences may differ in a lawful new session.

    No projected packet is submitted to Provider/B as a new Model request.
    Content, tools, step and every other metadata byte remain exact originals.
    """
    old=json.loads(canonical(original));new=json.loads(canonical(current));ids=[]
    old_messages=old.get('parameters',{}).get('messages',[]);new_messages=new.get('parameters',{}).get('messages',[])
    for index,(left,right) in enumerate(zip(old_messages,new_messages)):
        a=left.get('metadata',{});b=right.get('metadata',{})
        if 'context_message_id' in a and 'context_message_id' in b:
            prior=a['context_message_id'];next_id=b['context_message_id']
            if not all(isinstance(value,str) and re.fullmatch('[0-9a-f]{32}',value) for value in (prior,next_id)):
                raise RuntimeError('SERVICES_RECOVERY_MODEL_REQUEST_CHANGED')
            ids.append(dict(index=index,original=prior,successor=next_id));a.pop('context_message_id');b.pop('context_message_id')
    if old!=new:raise RuntimeError('SERVICES_RECOVERY_MODEL_REQUEST_CHANGED')
    return dict(originalRequestSha256=sha256(canonical(original)).hexdigest(),successorRequestSha256=sha256(canonical(current)).hexdigest(),sdkLocalMessageOccurrences=ids)


def expire_standing_asset(work):
    """Use B's unstarted timeout basis; release only after original close."""
    data=work.data
    def submit(phase,kind,payload,**entries):
        journal=work.runtime.services_commands;request=work.request_id(phase)
        original=journal.original('operator',request)
        if original is not None:
            return work.committed(journal.rpc('operator','submit',original['args'],original['witnesses']))
        return work.submit(phase,kind,payload,**entries)
    if work.phase=='ASSET_EXPIRE':
        wait=data['expiredAssetWait']
        result=submit('asset-expire','ExpireWait',dict(waitRef=wait['waitRef'],observedDeadline=wait['deadline']),
            wait=(wait['waitRef']['objectId'],wait['revision']))
        work.save('ASSET_CLOSE_BEGIN',assetExpiration=result['result'])
    elif work.phase in ('ASSET_CLOSE_BEGIN','ASSET_CLOSE_FINALIZE'):
        phase='BEGIN' if work.phase=='ASSET_CLOSE_BEGIN' else 'FINALIZE'
        head=work.rpc('operator','context-control-head',dict(work=work.name))
        result=submit('asset-close-'+phase,'CloseWork',dict(workRef=work.work,phase=phase,
            basisRefs=[data['assetExpiration']['timeoutRef']],unresolvedDispositionRefs=[]),work=(work.name,head['workRevision']))
        work.save('ASSET_CLOSE_FINALIZE' if phase=='BEGIN' else 'ASSET_RETURN',assetClose=result)
    elif work.phase=='ASSET_RETURN':
        allocation=work.admission['allocationRef'];balance=work.rpc('operator','allocation',dict(allocation=allocation['objectId']))
        if int(balance['childNet']) or int(balance['outstanding']):raise RuntimeError('STANDING_ORIGINAL_ALLOCATION_PENDING')
        amount=int(balance['approved'])-int(balance['charged'])
        result=submit('asset-return','ReturnAllocation',dict(allocationRef=allocation,amount=str(amount),finalityEvidenceRefs=[]),
            allocation=(allocation['objectId'],balance['revision']))
        work.save('ASSET_DISPOSED',assetReturn=result)
        return result
    elif work.phase=='ASSET_DISPOSED':return data['assetReturn']


def lost_standing_worker(work):
    run=work.data.get('run',{});supervisor=getattr(work.runtime,'supervisor',None)
    processes=getattr(supervisor,'processes',None)
    if (not run.get('dispatch') or processes is None or run['prepare'] in processes
            or work.phase not in ('STARTED','EVENTS','MODEL_ADMIT','MODEL')):return False
    receipt=supervisor.observe(run['prepare'])
    return bool(receipt.get('state') in ('EXITED','FAILED','STOPPED_BEFORE_START')
        and receipt.get('cleanupComplete') and receipt.get('jobZeroActive') and receipt.get('activeProcesses')==0)


def recover_standing(work,model):
    runtime=work.runtime;data=work.data;run=data['run']
    if work.phase=='RECOVERY_SETTLE':
        original=data.get('modelOriginal')
        if original is not None:
            known=work.read_original_model(dict(data['step'],binding=run['binding'],kind='MODEL'))
            if known is None:return
            if known['state']!='DONE':
                if not hasattr(runtime,'standing_io'):
                    from phased_standing import model_exchange
                    runtime.standing_io=OriginalIoPump(runtime.root/'standing-io.db',model_exchange(model))
                observed=runtime.standing_io.poll(data['ioOperation'])
                if observed['state']=='UNKNOWN':
                    reader=getattr(model,'read_original_local',None)
                    if reader is not None:
                        raw=runtime.standing_io.load_packet(data['ioOperation'])
                        if type(raw) is not bytes:return
                        packet=json.loads(raw)
                        # This optional adapter reads a bounded local original.
                        # It receives no RPC/Managed callback or send authority.
                        reply=reader(packet)
                        if reply is not None:
                            body=canonical(reply)
                            observed=runtime.standing_io.resolve_original(data['ioOperation'],raw,body)
                            work.save('RECOVERY_SETTLE',recoveryOriginalRead=dict(packetSha256=sha256(raw).hexdigest(),replySha256=sha256(body).hexdigest()))
                if observed['state']!='READY_IO':return
                runtime.finish(original['operationRef']['objectId'],original,json.loads(observed['reply']),True)
                return
            if known['sendAllowed'] or known['logicalOccurrenceRef']!=original['logicalOccurrenceRef']:
                raise RuntimeError('SERVICES_RECOVERY_ORIGINAL_MODEL_CONFLICT')
            data['recoveryModel']=known
        receipt=runtime.supervisor.observe(run['prepare'])
        if not (receipt.get('state') in ('EXITED','FAILED','STOPPED_BEFORE_START') and receipt.get('cleanupComplete')
                and receipt.get('jobZeroActive') and receipt.get('activeProcesses')==0):return
        head=work.rpc('supervisor','run',dict(binding=run['binding']))
        if head['slotState']!='RELEASED':
            binding=work.rpc('supervisor','binding',dict(binding=run['binding']))
            if binding['admission']!='RETIRED' and binding['desiredMode']!='STOP':
                runtime.command('operator','services-recovery-stop-'+run['binding'],'SetRunMode',
                    dict(bindingRef=ref(run['binding']),mode='STOP',reason='Original owned SDK exited'),dict(binding=(run['binding'],int(binding['revision']))))
                return
            head=runtime.observation(run,receipt,'EXITED')
            if head['slotState']!='RELEASED':return
        work.save('RECOVERY_SERVING',recoveryExit=receipt)
    elif work.phase=='RECOVERY_SERVING':
        if work.rpc('operator','domain')['mode']!='SERVING':return
        # A successor consumes the same round and original Model occurrence.
        # It does not create a Wait, Dispatch, allocation or Provider request.
        identity='recovery-'+sha256(canonical([work.message,run['binding']])).hexdigest()[:24]
        work.journal.archive(run['binding'],data)
        work.save('RECOVERY_PREPARE',recoveryName=identity,predecessor=run['binding'],recoveryBoot=data.get('boot'),
            recoveryModelRequest=data.get('recoveryModelRequest',(data.get('modelEvent') or {}).get('request')),
            recoveryReviewReserved=data.get('recoveryReviewReserved',not data.get('continued',False)),continued=True)
    elif work.phase=='RECOVERY_PREPARE':
        runtime.continuation_contract_ref=work.admission['contractRef']
        prepared=data.get('recoveryPrepared')
        if prepared is None:
            prepared=runtime.continuation_manifest(data['predecessor'],data['recoveryName'])
            # Journal the original context/resources before the first H08 send.
            # A lost response must not manufacture a different preparation.
            work.save('RECOVERY_PREPARE',recoveryPrepared=prepared)
        prepared=runtime.prepare_continuation(data['predecessor'],data['recoveryName'],
            selection=work.selection,prepared=prepared)
        work.save('RECOVERY_COMMIT',continuation=prepared)
    elif work.phase=='RECOVERY_COMMIT':
        prepared=data['continuation'];committed=runtime.commit_continuation(prepared,data['recoveryName']+'-run')
        old=data['run'];fields=dict(run=dict(binding=committed['newBindingRef']['objectId'],prepare=committed['prepareDispatchId'],
            manifest=prepared['context']),continuationCommit=committed,recoveryOriginalBinding=old['binding'])
        work.save('CONTEXT',**fields)
