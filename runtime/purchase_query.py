"""One original paid QUERY after a consumed EXECUTE, never an EXECUTE replay."""
from contextlib import closing
from pathlib import Path
import json,sqlite3
from kernel_client import ref

def _query_authorization_history(db,attempt,mapping):
    """Validate immutable root/head1 and the optional, single append-only head2."""
    from purchase_first_send import sha
    if not db.execute("SELECT 1 FROM sqlite_master WHERE name='query_first_send_authorizations' AND type='table'").fetchone():return []
    rows=db.execute("SELECT a.authorization_ref,a.body,h.revision,h.authorization_ref FROM query_first_send_authorizations a LEFT JOIN query_first_send_authorization_heads h USING(tenant_id,domain_id,attempt_id) WHERE a.tenant_id='t' AND a.domain_id='d' AND a.attempt_id=?",(attempt,)).fetchall()
    child_table=db.execute("SELECT 1 FROM sqlite_master WHERE name='query_first_send_authorization_successors' AND type='table'").fetchone()
    children=db.execute("SELECT revision,parent_authorization_ref,authorization_ref,body FROM query_first_send_authorization_successors WHERE tenant_id='t' AND domain_id='d' AND attempt_id=?",(attempt,)).fetchall() if child_table else []
    if not rows:
        if children:raise RuntimeError('QUERY_FIRST_SEND_HEAD_REQUIRED')
        return []
    if len(rows)!=1 or len(children)>1:raise RuntimeError('QUERY_FIRST_SEND_HEAD_REQUIRED')
    authref,body,revision,head=rows[0]
    if revision!=1 or head!=authref:raise RuntimeError('QUERY_FIRST_SEND_HEAD_REQUIRED')
    history=[json.loads(body)]
    if children:
        number,parent,childref,childbody=children[0]
        if number!=2 or parent!=authref:raise RuntimeError('QUERY_FIRST_SEND_HEAD_REQUIRED')
        child=json.loads(childbody)
        if child.get('authorizationRef')!=childref:raise RuntimeError('QUERY_FIRST_SEND_HEAD_REQUIRED')
        history.append(child)
    row=db.execute("SELECT action_id,binding_id,purpose,mapped_digest,mapped_body,send_grant FROM attempts WHERE tenant_id='t' AND domain_id='d' AND attempt_id=?",(attempt,)).fetchone()
    if row is None or row[:4]!=('p-action',history[0]['originalBindingRef']['objectId'],'QUERY',sha(mapping)) or json.loads(row[4])!=mapping:raise RuntimeError('QUERY_FIRST_SEND_ORIGINAL_REQUIRED')
    old=json.loads(row[5]);installation=db.execute('SELECT installation_id FROM authority_installation WHERE installation_key=1').fetchone()
    base={'kind','authorizationRef','authorizationDigest','grant','originalBindingRef','currentRecoveryProofDigest','scope','headRevision'}
    for number,a in enumerate(history,1):
        keys=base if number==1 else base|{'previousAuthorizationRef','previousAuthorizationDigest'}
        unsigned=dict(a);digest=unsigned.pop('authorizationDigest',None)
        if (set(a)!=keys or a['kind']!='UNCONSUMED_QUERY_FIRST_SEND' or a['headRevision']!=str(number)
                or a['authorizationRef']!=sha(a['grant']) or digest!=sha(unsigned)
                or number==1 and a['authorizationRef']!=authref):raise RuntimeError('QUERY_FIRST_SEND_HEAD_REQUIRED')
        g=a['grant'];scope=a['scope']
        if (a['originalBindingRef']!=ref(row[1]) or g!=dict(old,sender_fence=g.get('sender_fence'))
                or type(g.get('sender_fence')) is not int or g['sender_fence']<=int(old['sender_fence'])
                or any(g.get(k)!=v for k,v in dict(tenant='t',domain='d',attempt_id=attempt,subject_id='p-action',purpose='QUERY',mapped_request_digest=sha(mapping)).items())
                or set(scope)!={'tenant','domain','installationId','writerGeneration','oldSenderFence','senderFence','queryTask','originalGrantDigest'}
                or any(scope.get(k)!=v for k,v in dict(tenant='t',domain='d',oldSenderFence=str(old['sender_fence']),senderFence=str(g['sender_fence']),queryTask=mapping['queryOccurrence'],originalGrantDigest=sha(old)).items())):raise RuntimeError('QUERY_FIRST_SEND_ORIGINAL_REQUIRED')
        proof=db.execute("SELECT not_after FROM requalification_proofs WHERE tenant_id='t' AND domain_id='d' AND writer_generation=? AND consumed=1 AND digest=?",(int(scope['writerGeneration']),a['currentRecoveryProofDigest'])).fetchone()
        if installation!=(scope['installationId'],) or proof is None:raise RuntimeError('QUERY_FIRST_SEND_CURRENT_C_REQUIRED')
        if number==2:
            parent=history[0]
            if (a['previousAuthorizationRef']!=parent['authorizationRef'] or a['previousAuthorizationDigest']!=parent['authorizationDigest']
                    or int(scope['writerGeneration'])<=int(parent['scope']['writerGeneration']) or g['sender_fence']<=parent['grant']['sender_fence']
                    or scope['installationId']!=parent['scope']['installationId'] or a['currentRecoveryProofDigest']==parent['currentRecoveryProofDigest']):raise RuntimeError('QUERY_FIRST_SEND_PARENT_REQUIRED')
    return history


def query_first_send_authorization(authority,attempt,mapping,configuration=None,*,authorization_ref=None):
    """Read B's immutable history/latest head; this never creates permission."""
    from datetime import datetime,timezone
    with closing(sqlite3.connect(Path(authority).resolve().as_uri()+'?mode=ro',uri=True)) as db:
        db.execute('BEGIN');history=_query_authorization_history(db,attempt,mapping)
        if not history:return None
        a=history[-1] if authorization_ref is None else next((v for v in history if v['authorizationRef']==authorization_ref),None)
        if a is None:raise RuntimeError('QUERY_FIRST_SEND_AUTHORIZATION_REQUIRED')
        if configuration is not None:
            now=datetime.now(timezone.utc).strftime('%Y-%m-%dT%H:%M:%S.%f')[:-3]+'Z';scope=a['scope']
            current=db.execute("SELECT writer_generation,mode FROM domain_state WHERE tenant_id='t' AND domain_id='d'").fetchone()
            proof=db.execute("SELECT not_after FROM requalification_proofs WHERE tenant_id='t' AND domain_id='d' AND writer_generation=? AND consumed=1 AND digest=?",(int(scope['writerGeneration']),a['currentRecoveryProofDigest'])).fetchone()
            if (a!=history[-1] or current!=(int(scope['writerGeneration']),'SERVING')
                    or str(json.loads(Path(configuration).read_bytes())['sender_fence'])!=scope['senderFence']
                    or proof is None or proof[0]<=now or a['grant']['not_after']<=now):raise RuntimeError('QUERY_FIRST_SEND_CURRENT_C_REQUIRED')
        return a


def consumed_query_grant(service,query,mapping):
    """Resolve D's actual historical token, never substitute the latest head."""
    from purchase_first_send import sha
    with closing(sqlite3.connect((service.root/'d.db').resolve().as_uri()+'?mode=ro',uri=True)) as db:
        db.execute('BEGIN')
        sent=db.execute("SELECT state,fingerprint FROM send_journal WHERE tenant='t' AND domain='d' AND attempt_id=?",(query['attempt'],)).fetchone()
        table=db.execute("SELECT 1 FROM sqlite_master WHERE name='first_send_consumption' AND type='table'").fetchone()
        token=db.execute("SELECT authorization_ref,authorization_digest,body FROM first_send_consumption WHERE tenant='t' AND domain='d' AND attempt_id=?",(query['attempt'],)).fetchone() if table else None
    authority=service.manager.kernel.database
    if token is not None:
        a=query_first_send_authorization(authority,query['attempt'],mapping,authorization_ref=token[0])
        if a is None or token[:2]!=(a['authorizationRef'],a['authorizationDigest']) or json.loads(token[2])!=a:raise RuntimeError('ORIGINAL_QUERY_TYPED_CONSUMPTION_REQUIRED')
        latest=query_first_send_authorization(authority,query['attempt'],mapping)
        if latest['authorizationRef']!=a['authorizationRef']:raise RuntimeError('ORIGINAL_QUERY_TYPED_HEAD_CONFLICT')
        grant=a['grant']
    else:
        if query_first_send_authorization(authority,query['attempt'],mapping) is not None:raise RuntimeError('ORIGINAL_QUERY_TYPED_CONSUMPTION_REQUIRED')
        with closing(sqlite3.connect(Path(authority).resolve().as_uri()+'?mode=ro',uri=True)) as db:row=db.execute("SELECT send_grant FROM attempts WHERE tenant_id='t' AND domain_id='d' AND attempt_id=?",(query['attempt'],)).fetchone()
        if row is None:raise RuntimeError('ORIGINAL_QUERY_D_CONSUMPTION_REQUIRED')
        grant=json.loads(row[0])
    if sent!=('SEND_STARTED',sha(grant)):raise RuntimeError('ORIGINAL_QUERY_D_CONSUMPTION_REQUIRED')
    return grant

class PurchaseOriginalQuery:
    def __init__(self,service):self.service=service
    def prepare_original(self,query):
        """Recover a never-issued task through B's immutable ownership chain.

        No transport or new reservation occurs here. The subsequent native
        command still checks live C, owner, versions and the original deadline.
        """
        s=self.service
        if not self.signed():return query,'purchase-owner'
        try:
            if s.journal.get('query-send-intent') is not None:raise ValueError('ORIGINAL_QUERY_DISPOSITION_REQUIRED')
            from purchase_billing_scope import validate_installation_profile,_verify_first_query_binding_on_connection
            from prepared_query_ownership import verify
            from object_identity import object_id
            from agentos_contracts import canonical
            import hashlib
            profile=validate_installation_profile(s.profile['billingInstallation']);first=profile['firstQuery']
            task=profile['services']['QUERY']['scope']['original'];kernel=s.manager.kernel
            anchor=dict(tenant='t',domain='d',work='p',action='p-action',obligation='owner:p',allocation='p:QUERY:TEST_QUERY_UNITS',binding=first['recovery'],task=task,queryRequest=first['queryRequest'],owner='purchase-owner',bindRequest='purchase-service-query-bind',bindClient='purchase-owner')
            bound=dict(recoveryBindingRef=ref(first['recovery']),queryTaskId=task,queryRequestId=first['queryRequest'],queryDispatchId=object_id('prepare',[task]))
            def snapshot():
                with closing(sqlite3.connect(Path(kernel.database).resolve().as_uri()+'?mode=ro',uri=True)) as db:
                    db.execute('BEGIN');_verify_first_query_binding_on_connection(profile,bound,db)
                    payload=json.loads(db.execute("SELECT body FROM recovery_bindings WHERE tenant_id='t' AND domain_id='d' AND recovery_id=?",(first['recovery'],)).fetchone()[0])
                    proof=verify(db,anchor,payload)
                    binding=db.execute("SELECT revision,fenced,expires_at FROM recovery_bindings WHERE tenant_id='t' AND domain_id='d' AND recovery_id=?",(proof['binding'],)).fetchone()
                    action=db.execute("SELECT revision FROM actions WHERE tenant_id='t' AND domain_id='d' AND action_id='p-action'").fetchone()[0]
                    if proof['state'] not in ('PREPARED','ADMITTED'):raise ValueError('ORIGINAL_QUERY_DISPOSITION_REQUIRED')
                    if proof['state']=='PREPARED' and db.execute("SELECT 1 FROM query_attempt_tasks WHERE tenant_id='t' AND domain_id='d' AND task_id=?",(task,)).fetchone():raise ValueError('ORIGINAL_QUERY_DISPOSITION_REQUIRED')
                    ids=[first['recovery']]+[row['newBinding'] for row in proof['rebindings']]
                    for key in ids:
                        if proof['state']=='PREPARED' and db.execute("SELECT 1 FROM attempts WHERE tenant_id='t' AND domain_id='d' AND binding_id=?",(key,)).fetchone():raise ValueError('ORIGINAL_QUERY_DISPOSITION_REQUIRED')
                    if query.get('attempt')!='p-original-query' or query.get('task')!=task or query.get('binding') not in [ref(key) for key in ids]:raise ValueError('ORIGINAL_QUERY_PROJECTION_REQUIRED')
                    return proof,binding,action,payload
            proof,binding,action,payload=snapshot()
            # Select a credential already configured by C, bound to its token,
            # principal and logical client. Public journal data grants no role.
            from datetime import datetime,timezone
            now=datetime.now(timezone.utc).strftime('%Y-%m-%dT%H:%M:%S.%f')[:-3]+'Z'
            candidates=[]
            config=json.loads(Path(kernel.config).read_bytes())
            selected_owner=proof['bindingOwner'] if proof['state']=='ADMITTED' else proof['obligationOwner']
            for role,token in kernel.tokens.items():
                if not role.startswith('logical:'):continue
                digest=hashlib.sha256(token.encode()).hexdigest()
                for credential in config['credentials']:
                    if (credential['token_hash']==digest and credential['principal']==selected_owner
                            and credential['logical_client']==role[len('logical:'):] and credential['audience']=='agentos-local-host/1'
                            and credential['not_after']>now and {'attempt.admit','recovery.query'}<=set(credential['permissions'])
                            and {'submit','domain'}<=set(credential['methods']) and {'environment','mappings'}<=set(credential['witnesses'])):
                        candidates.append(role[len('logical:'):])
            if len(candidates)!=1:raise ValueError('ORIGINAL_QUERY_CURRENT_CREDENTIAL_REQUIRED')
            role=candidates[0]
            if proof['state']=='ADMITTED':
                # A retained local original packet is required: absence of a
                # send intent cannot authorize a second admission or grant.
                from purchase_billing_scope import verify_query_original
                verify_query_original(profile,query,kernel.database)
                if not s.commands.known('command:logical:'+role+':purchase-service-query-admit'):raise ValueError('ORIGINAL_QUERY_DISPOSITION_REQUIRED')
                return query,role
            if binding[1] or proof['bindingOwner']!=proof['obligationOwner']:
                name='query-rebind-'+hashlib.sha256(canonical([proof['binding'],proof['obligationRevision']])).hexdigest()[:32]
                if binding[2]<=now:raise ValueError('ORIGINAL_QUERY_DEADLINE_EXPIRED')
                result=s.command(role,name,'RebindPreparedRecovery',dict(actionRef=ref('p-action'),obligationRef=ref('owner:p'),originalRecoveryBindingRef=ref(proof['binding']),originalQueryTaskRef=ref(task),environmentQualificationRef=payload['environmentQualificationRef']),
                    {'action':('p-action',action),'obligation':('owner:p',proof['obligationRevision']),'recoveryBinding':(proof['binding'],binding[0])},
                    {'environment':{payload['environmentQualificationRef']['objectId']:dict(bindingId='p-run:0',prepareDispatchId='prepare:p-run:0',environmentId=payload['environmentQualificationRef']['objectId'],profile='DEV_SYNTHETIC',notAfter=binding[2])}})
                if result['queryTaskId']!=task:raise ValueError('ORIGINAL_QUERY_TASK_REQUIRED')
                s.checkpoint('query-rebind-committed')
                proof,binding,action,payload=snapshot()
                if result['recoveryBindingRef']!=ref(proof['binding']):raise ValueError('ORIGINAL_QUERY_OWNERSHIP_CHANGED')
            if binding[1] or proof['bindingOwner']!=proof['obligationOwner']:raise ValueError('ORIGINAL_QUERY_OWNERSHIP_CHANGED')
            projected=dict(attempt=query['attempt'],binding=ref(proof['binding']),task=task,actionRevision=str(action))
            s.journal.put('original-query',projected)
            return projected,role
        except (ValueError,KeyError,TypeError,IndexError,OSError,sqlite3.Error,RuntimeError) as error:
            s.status=dict(state='P_WAIT_ORIGINAL_QUERY',detail=str(error),retainOriginalReserve=True)
            return None
    def signed(self):return 'billingInstallation' in getattr(self.service,'profile',{}) or getattr(self.service,'accounting',None) is not None
    def signed_original(self,query):
        """Historical identity and actual D consumption, never a fresh grant."""
        s=self.service
        try:
            from purchase_billing_scope import validate_installation_profile,verify_query_original
            from purchase_first_send import sha
            profile=validate_installation_profile(s.profile.get('billingInstallation'))
            accounting=getattr(s,'accounting',None)
            if accounting is None or accounting.profile!=profile:raise ValueError('ORIGINAL_SIGNED_ACCOUNTING_REQUIRED')
            mapping=s.journal.get('mapping')
            expected=dict(businessKey=profile['businessKey'],requestId='p-'+profile['businessKey'],queryOccurrence=profile['firstQuery']['queryTask'])
            if (mapping.get('businessKey')!=profile['businessKey'] or s.journal.get('original-query')!=query
                or s.journal.get('query-send-intent')!=dict(query=query,mapping=expected)):
                raise ValueError('ORIGINAL_QUERY_SEND_INTENT_REQUIRED')
            verify_query_original(profile,query,s.manager.kernel.database)
            consumed_query_grant(s,query,expected)
            return True
        except (ValueError,KeyError,TypeError,AttributeError,OSError,sqlite3.Error,RuntimeError) as error:
            s.status=dict(state='P_WAIT_ORIGINAL_QUERY_IDENTITY',detail=str(error),retainOriginalReserve=True)
            return False
    def started(self):
        path=self.service.root/'d.db'
        with closing(sqlite3.connect(path.resolve().as_uri()+'?mode=ro',uri=True)) as db:
            if not db.execute("SELECT 1 FROM sqlite_master WHERE type='table' AND name='send_journal'").fetchone():return False
            row=db.execute("SELECT state FROM send_journal WHERE tenant='t' AND domain='d' AND attempt_id='p-execute'").fetchone()
        return row is not None and row[0]=='SEND_STARTED'
    def original(self,query):
        from controller_application import PurchaseOriginal
        from purchase_service import original_scope
        s=self.service;mapping=s.journal.get('mapping')
        return PurchaseOriginal(original_scope(s.manager),dict(action='p-action',attempt=query['attempt'],account='synthetic-account',
            d=str(s.root/'d.db'),source=str(s.root/'source.db'),bills=[dict(dimension='PURCHASE',original='p-'+mapping['businessKey']),dict(dimension='QUERY',original=query['task'])]),authority=s.manager.kernel.database)
    def charge(self,query):
        s=self.service;accounting=getattr(s,'accounting',None)
        if accounting is not None:
            result=accounting.query(query)
            if not accounting.current(result):
                s.status=dict(state='P_WAIT_ORIGINAL_BILL',dimension='QUERY',billing=result);return False
            s.journal.put('query-bill',result);return True
        bill=self.original(query).bill('QUERY',query['task'])
        if bill is None:
            path=s.root/'source.db'
            with closing(sqlite3.connect(path.resolve().as_uri()+'?mode=ro',uri=True)) as db:
                row=db.execute("SELECT body FROM s2_bills WHERE dimension='QUERY' AND original=?",(query['task'],)).fetchone()
                known=db.execute('SELECT request FROM s2_queries WHERE occurrence=?',(query['task'],)).fetchone()
            if row is not None:bill=json.loads(row[0])
            elif known is not None and s.source is not None:
                expected='p-'+s.journal.get('mapping')['businessKey']
                if known[0]!=expected:raise RuntimeError('PURCHASE_QUERY_BILL_ORIGINAL')
                value=s.source.call(dict(method='bill',dimension='QUERY',original=query['task']))
                if value.get('recordId') is not None:bill=value
        if bill is None:return False
        if bill.get('dimension')!='QUERY' or bill.get('original')!=query['task']:raise RuntimeError('PURCHASE_QUERY_BILL_ORIGINAL')
        record=bill['recordId'];usage=dict(meterAuthority=ref('s2-source-meter'),accountRef=ref('synthetic-account'),resourceDimension='QUERY',unit='TEST_QUERY_UNITS',billableInvocationRef=ref(query['task']),streamId=query['task'],recordId=record,revision=bill['revision'],mode='CUMULATIVE',amount=bill['amount'],finalFlag=bill['final'],evidenceRef=ref(record))
        from purchase_service import h
        s.command('purchase-owner','query-bill-'+h(usage),'RecordUsage',usage,witnesses={'meters':{record:usage}})
        s.journal.put('query-bill',bill);return bill['final'] is True
    def observe(self,query):
        s=self.service;signed=self.signed()
        if signed and not self.signed_original(query):return False
        reader=self.original(query);observation=reader.observation()
        # Incurred QUERY cost does not depend on a confirmed purchase result.
        charged=self.charge(query)
        if signed and not charged:return False
        if observation is None:return False
        from purchase_service import h
        selected=None
        if signed:
            try:
                from original_effect_observation import plan,observe
                selected=plan(s.manager.kernel,s.profile['billingInstallation'],query)
                if selected is not None:result=observe(s,s.profile['billingInstallation'],query,observation,selected)
            except (ValueError,KeyError,TypeError,IndexError,OSError,sqlite3.Error,RuntimeError) as error:
                s.status=dict(state='P_WAIT_ORIGINAL_EFFECT',attempt=query['attempt'],detail=str(error),retainOriginalReserve=True);return False
        if selected is None:
            result=s.command('purchase-owner','query-observe-'+h(observation),'ObserveEffect',dict(actionRef=ref('p-action'),attemptRef=ref(query['attempt']),sourceObservationRef=ref(observation['observationId'])),witnesses={'source':{observation['observationId']:observation}})
        if result.get('effectKnowledge')!='CONFIRMED':
            if selected is not None and selected.get('receiptVersion')=='2':s.status=dict(state='P_WAIT_ORIGINAL_EFFECT',attempt=query['attempt'],queryReceiptFinal=True,effectKnowledge=result.get('effectKnowledge'),retainOriginalReserve=True)
            return False
        s.journal.put('effect',dict(observation=observation,requestId='p-'+s.journal.get('mapping')['businessKey'],query=query,sourceReadback=reader.provenance));return True
    def authorize_original(self,query):
        """Publish/read B's cap1 or cap2 head, without starting D consumption."""
        s=self.service;version=getattr(s,'profile',{}).get('queryFirstSend')
        if version not in (dict(version='query-unconsumed-first-send/1'),dict(version='query-unconsumed-first-send/2')):return None
        mapping=dict(businessKey=s.journal.get('mapping')['businessKey'],requestId='p-'+s.journal.get('mapping')['businessKey'],queryOccurrence=query['task'])
        if s.journal.get('original-query')!=query or s.journal.get('query-send-intent')!=dict(query=query,mapping=mapping):return None
        try:
            with closing(sqlite3.connect((s.root/'d.db').resolve().as_uri()+'?mode=ro',uri=True)) as db:
                if db.execute("SELECT 1 FROM send_journal WHERE tenant='t' AND domain='d' AND attempt_id=?",(query['attempt'],)).fetchone():return None
                for table in ('first_send_consumption','observation_spool'):
                    if db.execute("SELECT 1 FROM sqlite_master WHERE type='table' AND name=?",(table,)).fetchone() and db.execute('SELECT 1 FROM '+table+" WHERE tenant='t' AND domain='d' AND attempt_id=?",(query['attempt'],)).fetchone():return None
            # Positive Source incidence forbids a new transport. Absence does
            # not grant authority; B independently checks current signed D.
            with closing(sqlite3.connect((s.root/'source.db').resolve().as_uri()+'?mode=ro',uri=True)) as db:
                if db.execute('SELECT 1 FROM s2_queries WHERE occurrence=?',(query['task'],)).fetchone():return None
            a=query_first_send_authorization(s.manager.kernel.database,query['attempt'],mapping)
            current=None
            if a is not None:
                try:current=query_first_send_authorization(s.manager.kernel.database,query['attempt'],mapping,s.manager.kernel.config)
                except RuntimeError as error:
                    if str(error)!='QUERY_FIRST_SEND_CURRENT_C_REQUIRED':raise
            if current is None:
                from kernel_client import extension_wire
                from datetime import datetime,timezone
                with closing(sqlite3.connect(Path(s.manager.kernel.database).resolve().as_uri()+'?mode=ro',uri=True)) as db:
                    db.execute('BEGIN')
                    grant=json.loads(db.execute("SELECT send_grant FROM attempts WHERE tenant_id='t' AND domain_id='d' AND attempt_id=?",(query['attempt'],)).fetchone()[0])
                    work=db.execute("SELECT revision FROM work_items WHERE tenant_id='t' AND domain_id='d' AND work_id='p'").fetchone()
                    actual=db.execute("SELECT writer_generation,mode FROM domain_state WHERE tenant_id='t' AND domain_id='d'").fetchone()
                    now=datetime.now(timezone.utc).strftime('%Y-%m-%dT%H:%M:%S.%f')[:-3]+'Z'
                    proof=db.execute("SELECT statement,not_after FROM requalification_proofs WHERE tenant_id='t' AND domain_id='d' AND writer_generation=? AND consumed=1 AND not_after>? ORDER BY rowid DESC LIMIT 1",(actual[0],now)).fetchone()
                fence=str(json.loads(Path(s.manager.kernel.config).read_bytes())['sender_fence'])
                if grant['not_after']<=now or actual[1]!='SERVING' or proof is None or str(json.loads(proof[0]).get('newSenderFence'))!=fence:raise RuntimeError('QUERY_FIRST_SEND_CURRENT_C_REQUIRED')
                domain=s.manager.kernel.rpc('logical:purchase-owner','domain')
                if str(domain['writerGeneration'])!=str(actual[0]) or domain['mode']!='SERVING':raise RuntimeError('QUERY_FIRST_SEND_CURRENT_C_REQUIRED')
                if a is None:
                    if s.journal.get('query-first-send-consumption-intent') is not None:raise RuntimeError('QUERY_FIRST_SEND_HEAD_REQUIRED')
                    name='query-first-send-authorize-'+query['attempt'];payload=dict(operation='QueryAuthorize',attemptRef=ref(query['attempt']))
                else:
                    if version!=dict(version='query-unconsumed-first-send/2') or a['headRevision']!='1':raise RuntimeError('QUERY_FIRST_SEND_CHAIN_EXHAUSTED')
                    if actual[0]<=int(a['scope']['writerGeneration']) or int(fence)<=int(a['scope']['senderFence']):raise RuntimeError('QUERY_FIRST_SEND_NEW_C_REQUIRED')
                    name='query-first-send-reauthorize-'+query['attempt']+'-'+str(actual[0]);payload=dict(operation='QueryReauthorize',attemptRef=ref(query['attempt']),previousAuthorizationRef=a['authorizationRef'])
                prepared=extension_wire('purchase-service-'+name,'FirstSend','v40-first-send-1',ref('p'),payload,dict(domain=dict(ref=ref('d'),revision=domain['revision']),work=dict(ref=ref('p'),revision=str(work[0]))),min(s.deadline,grant['not_after']))
                s.command('purchase-owner',name,'FirstSend',payload,extension='v40-first-send-1',prepared=prepared)
                current=query_first_send_authorization(s.manager.kernel.database,query['attempt'],mapping,s.manager.kernel.config)
            if current is None or version==dict(version='query-unconsumed-first-send/1') and current['headRevision']!='1':raise RuntimeError('QUERY_FIRST_SEND_AUTHORIZATION_REQUIRED')
            if s.manager.kernel.rpc('logical:purchase-egress','query-first-send-grant',dict(attempt=query['attempt']))!=current:raise RuntimeError('QUERY_FIRST_SEND_AUTHORIZATION_REQUIRED')
            if version==dict(version='query-unconsumed-first-send/2'):
                key='query-first-send-authorization-'+current['headRevision'];recorded=s.journal.get(key)
                if recorded is not None and recorded!=current:raise RuntimeError('QUERY_FIRST_SEND_LOCAL_HISTORY_CHANGED')
                if recorded is None:s.journal.put(key,current)
            return current
        except (ValueError,KeyError,TypeError,OSError,sqlite3.Error,RuntimeError) as error:
            s.status=dict(state='P_WAIT_ORIGINAL_QUERY',attempt=query['attempt'],detail=str(error),retainOriginalReserve=True)
            return None

    def first_send_original(self,query,*,_authorization=None):
        """Consume the current B head once; fresh-C head2 never rewrites head1."""
        s=self.service;version=getattr(s,'profile',{}).get('queryFirstSend')
        if version not in (dict(version='query-unconsumed-first-send/1'),dict(version='query-unconsumed-first-send/2')):return self.observe(query)
        mapping=dict(businessKey=s.journal.get('mapping')['businessKey'],requestId='p-'+s.journal.get('mapping')['businessKey'],queryOccurrence=query['task'])
        if s.journal.get('original-query')!=query or s.journal.get('query-send-intent')!=dict(query=query,mapping=mapping):return False
        if version==dict(version='query-unconsumed-first-send/1') and s.journal.get('query-first-send-consumption-intent') is not None:return self.observe(query)
        with closing(sqlite3.connect((s.root/'d.db').resolve().as_uri()+'?mode=ro',uri=True)) as db:
            if db.execute("SELECT 1 FROM send_journal WHERE tenant='t' AND domain='d' AND attempt_id=?",(query['attempt'],)).fetchone():return self.observe(query)
        with closing(sqlite3.connect((s.root/'source.db').resolve().as_uri()+'?mode=ro',uri=True)) as db:
            if db.execute('SELECT 1 FROM s2_queries WHERE occurrence=?',(query['task'],)).fetchone():return self.observe(query)
        if s.d is None or s.source is None:return False
        try:
            # Internal handoff from the same authorize-before-retirement path.
            # The channel gate, native D and B recheck still validate the exact
            # current immutable envelope and its original deadline before IO.
            a=self.authorize_original(query) if _authorization is None else _authorization
            if a is None:return False
            key='query-first-send-consumption-intent' if a['headRevision']=='1' else 'query-first-send-consumption-intent-2'
            if s.journal.get(key) is not None:return self.observe(query)
            s.journal.put(key,dict(query=query,authorization=a,mapping=mapping))
            s.d.send(dict(firstSendAuthorization=a,mapping=mapping))
            if s.d.receive()!=dict(event='recheck-first-send',authorization=a):raise RuntimeError('QUERY_FIRST_SEND_D_RECHECK')
            if s.manager.kernel.rpc('logical:purchase-egress','recheck-first-send',dict(authorization=a)) is not True:raise RuntimeError('QUERY_FIRST_SEND_AUTHORITY_DENIED')
            s.d.send(dict(ok=True))
            expected=dict(event='transport-first-send',purpose='QUERY',mapping=mapping,actualSenderFence=str(a['grant']['sender_fence']),authorizationRef=a['authorizationRef'],authorization=a)
            if s.d.receive()!=expected:raise RuntimeError('QUERY_FIRST_SEND_TRANSPORT_SCOPE')
            consumed_query_grant(s,query,mapping)
            actual=s.source.call(dict(method='query',requestId=mapping['requestId'],occurrence=query['task']));s.checkpoint('query-source')
            from purchase_first_send import sha
            raw=dict(actual,knowledge='CONFIRMED' if actual.get('state')=='COMMITTED' else 'UNKNOWN',businessKey=mapping['businessKey'])
            if actual.get('state')=='COMMITTED':raw['parametersDigest']=sha(s.journal.get('mapping')['parameters'])
            s.d.send(dict(ok=raw));result=s.d.receive();s.checkpoint('query-spool')
            if not isinstance(result,dict) or 'result' not in result:raise RuntimeError('QUERY_FIRST_SEND_OBSERVATION_REQUIRED')
            if not self.signed():
                s.source.call(dict(method='bill',dimension='QUERY',original=query['task']));s.checkpoint('query-bill')
            return self.observe(query)
        except (ValueError,KeyError,TypeError,OSError,sqlite3.Error,RuntimeError) as error:
            s.status=dict(state='P_WAIT_ORIGINAL_QUERY',attempt=query['attempt'],detail=str(error),retainOriginalReserve=True)
            return False
    def tick(self):
        s=self.service;query=s.journal.get('original-query')
        if query is not None and s.journal.get('query-send-intent') is not None:
            if self.first_send_original(query):return True
            if s.status.get('state') not in ('P_WAIT_ORIGINAL_BILL','P_WAIT_ORIGINAL_QUERY_IDENTITY','P_WAIT_ORIGINAL_QUERY') and not (s.status.get('state')=='P_WAIT_ORIGINAL_EFFECT' and s.status.get('queryReceiptFinal') is True):
                s.status=dict(state='P_WAIT_ORIGINAL_QUERY',attempt=query['attempt'])
            return False
        if query is not None and self.signed():
            # A missing local intent is not proof that the original was never
            # sent. Either retained D consumption or Source incidence forbids
            # reentering Admit/send, even when those originals are inconsistent.
            try:
                with closing(sqlite3.connect((s.root/'d.db').resolve().as_uri()+'?mode=ro',uri=True)) as db:
                    consumed=db.execute("SELECT 1 FROM send_journal WHERE tenant='t' AND domain='d' AND attempt_id=?",(query['attempt'],)).fetchone()
                with closing(sqlite3.connect((s.root/'source.db').resolve().as_uri()+'?mode=ro',uri=True)) as db:
                    incurred=db.execute('SELECT 1 FROM s2_queries WHERE occurrence=?',(query['task'],)).fetchone()
                if consumed is not None or incurred is not None:raise ValueError('ORIGINAL_QUERY_SEND_INTENT_REQUIRED')
            except (ValueError,KeyError,TypeError,OSError,sqlite3.Error) as error:
                s.status=dict(state='P_WAIT_ORIGINAL_QUERY_IDENTITY',detail=str(error),retainOriginalReserve=True);return False
        if not self.started():s.status=dict(state='P_WAIT_ORIGINAL_EFFECT');return False
        if s.d is None or s.source is None:s.status=dict(state='P_WAIT_ORIGINAL_QUERY_CHANNEL');return False
        if query is None:
            owner='purchase-owner';kernel=s.manager.kernel;action=kernel.rpc('logical:'+owner,'action',dict(action='p-action'))
            allocation='p:QUERY:TEST_QUERY_UNITS'
            with closing(sqlite3.connect(Path(kernel.database).resolve().as_uri()+'?mode=ro',uri=True)) as db:
                obligation=db.execute("SELECT revision,owner FROM obligations WHERE tenant_id='t' AND domain_id='d' AND obligation_id='owner:p'").fetchone()
                budget=db.execute("SELECT revision FROM allocations WHERE tenant_id='t' AND domain_id='d' AND allocation_id=? AND work_id='p' AND dimension='QUERY' AND unit='TEST_QUERY_UNITS'",(allocation,)).fetchone()
            if obligation is None or obligation[1]!=owner:raise RuntimeError('PURCHASE_QUERY_ORIGINAL_OWNER')
            if budget is None:raise RuntimeError('PURCHASE_QUERY_ORIGINAL_ALLOCATION')
            # The original query horizon is independent of the P business
            # deadline; B recomputes the same window from the first T2 fact.
            from datetime import datetime,timedelta
            with closing(sqlite3.connect(Path(kernel.database).resolve().as_uri()+'?mode=ro',uri=True)) as db:
                admitted=db.execute("SELECT json_extract(CAST(body AS TEXT),'$.admittedAt') FROM facts WHERE tenant_id='t' AND domain_id='d' AND json_extract(CAST(body AS TEXT),'$.command.payloadType')='AdmitAttempt' AND json_extract(CAST(body AS TEXT),'$.command.payload.actionRef.objectId')='p-action' AND json_extract(CAST(body AS TEXT),'$.command.payload.purpose')='EXECUTE' AND json_extract(CAST(body AS TEXT),'$.result.status')='COMMITTED' ORDER BY commit_seq LIMIT 1").fetchone()
            if admitted is None:raise RuntimeError('PURCHASE_QUERY_ORIGINAL_ADMISSION_REQUIRED')
            until=(datetime.fromisoformat(admitted[0].replace('Z','+00:00'))+timedelta(seconds=180)).strftime('%Y-%m-%dT%H:%M:%S.%f')[:-3]+'Z'
            environment={'environment':{'p-query-env':dict(bindingId='p-run:0',prepareDispatchId='prepare:p-run:0',environmentId='p-query-env',profile='DEV_SYNTHETIC',notAfter=until)}}
            spec=s.spec();bound=s.command(owner,'query-bind','BindRecovery',dict(actionRef=ref('p-action'),obligationRef=ref('owner:p'),queryContractRef=ref('synthetic.purchase.query.1'),queryParameters={k:spec[k] for k in ('sourceAccountRef','businessConflictRef')},resourceAllocationRef=ref(allocation),environmentQualificationRef=ref('p-query-env')),
                {'action':('p-action',action['revision']),'obligation':('owner:p',obligation[0]),'allocation':(allocation,budget[0])},environment)
            query=s.journal.put('original-query',dict(attempt='p-original-query',binding=bound['recoveryBindingRef'],task=bound['queryTaskId'],actionRevision=action['revision']))
        mapping=dict(businessKey=s.journal.get('mapping')['businessKey'],requestId='p-'+s.journal.get('mapping')['businessKey'],queryOccurrence=query['task'])
        resumed=self.prepare_original(query)
        if resumed is None:return False
        query,query_owner=resumed
        s.command(query_owner,'query-admit','AdmitAttempt',dict(actionRef=ref('p-action'),attemptId=query['attempt'],purpose='QUERY',mappedRequestRef=ref('mapping'),bindingRef=query['binding'],previousAttemptRefs=[],retryProofRefs=[]),{'action':('p-action',query['actionRevision']),'binding':(query['binding']['objectId'],0)},{'mappings':{'mapping':mapping}})
        grant=s.manager.kernel.rpc('logical:purchase-egress','send-grant',dict(attempt=query['attempt']))
        from purchase_service import at
        current=json.loads(Path(s.manager.kernel.config).read_bytes())['sender_fence']
        if int(grant['sender_fence'])!=int(current) or grant['not_after']<=at(0):
            s.status=dict(state='P_WAIT_QUERY_FIRST_SEND_AUTHORIZATION',attempt=query['attempt']);return False
        s.journal.put('query-send-intent',dict(query=query,mapping=mapping));s.checkpoint('query-send-intent')
        s.d.send(dict(grant=grant,mapping=mapping));checked=s.d.receive()
        if checked.get('event')!='recheck' or checked.get('grant')!=grant:raise RuntimeError('PURCHASE_QUERY_D_RECHECK')
        s.d.send(dict(ok=s.manager.kernel.rpc('logical:purchase-egress','recheck-send',dict(grant=grant))));transport=s.d.receive()
        if transport.get('event')!='transport' or transport.get('mapping')!=mapping:raise RuntimeError('PURCHASE_QUERY_D_TRANSPORT')
        actual=s.source.call(dict(method='query',requestId=mapping['requestId'],occurrence=query['task']))
        s.checkpoint('query-source')
        raw=dict(actual,knowledge='CONFIRMED' if actual.get('state')=='COMMITTED' else 'UNKNOWN',businessKey=mapping['businessKey'])
        if actual.get('state')=='COMMITTED':
            from purchase_service import h
            raw['parametersDigest']=h(s.journal.get('mapping')['parameters'])
        s.d.send(dict(ok=raw));s.d.receive();s.checkpoint('query-spool')
        # Bill creation remains a separate Source operation with the same original
        # occurrence. A lost reply is recovered by reading that original row.
        s.source.call(dict(method='bill',dimension='QUERY',original=query['task']));s.checkpoint('query-bill')
        if self.observe(query):return True
        if not (s.status.get('state')=='P_WAIT_ORIGINAL_EFFECT' and s.status.get('queryReceiptFinal') is True):s.status=dict(state='P_WAIT_ORIGINAL_QUERY',attempt=query['attempt'])
        return False
