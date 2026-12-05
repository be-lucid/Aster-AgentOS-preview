"""Private Host client, never imported into native workers."""
import hashlib
import datetime as dt
import json
from pathlib import Path
import secrets
import subprocess
import sys
import threading
import time
ROOT=Path(__file__).resolve().parents[1]
sys.path.insert(0,str(ROOT/'clients/python'))
from agentos_contracts import canonical,fingerprint,parse_strict
from v40_host_queue import HostQueue,classify

class HostRpcNotAdmitted(TimeoutError):
    """The caller exhausted its budget before any transport admission."""

def ref(name):return {'tenantId':'t','authorityDomain':'d','objectId':name}
def wire(name,kind,payload,versions,deadline):
    command={'protocolVersion':'agentos/1','schemaVersion':'1','requestId':name,'targetRef':ref('d'),'payloadType':kind,'payload':payload,'expectedVersions':versions,'deadline':deadline}
    body={k:command[k] for k in ['protocolVersion','schemaVersion','payloadType','targetRef','expectedVersions','payload']}
    body.update(kind='COMMAND_PAYLOAD',tenantId='t',authorityDomain='d')
    command['payloadDigest']={'kind':'COMMAND_PAYLOAD','schemaVersion':'1','algorithm':'SHA-256','hex':hashlib.sha256(canonical(body)).hexdigest()}
    return command

def extension_wire(name, kind, extension, target, payload, versions, deadline):
    command = wire(name, kind, payload, versions, deadline)
    command.update(extensionId=extension, targetRef=target)
    keys = ('protocolVersion', 'schemaVersion', 'extensionId', 'targetRef', 'payloadType', 'payload', 'expectedVersions')
    body = {key: command[key] for key in keys}
    body.update(kind='COMMAND_PAYLOAD', tenantId=target['tenantId'], authorityDomain=target['authorityDomain'])
    command['payloadDigest']['hex'] = hashlib.sha256(canonical(body)).hexdigest()
    return command

def submit_work_extension(rpc, role, work, work_revision, deadline, kind, extension, payload, witnesses=None):
    domain = rpc(role, 'domain')
    domain_ref = dict(work, objectId=work['authorityDomain'])
    versions = {'domain':{'ref':domain_ref,'revision':domain['revision']},
                'work':{'ref':work,'revision':work_revision}}
    command = extension_wire(extension + '-' + secrets.token_hex(16), kind, extension,
                             work, payload, versions, deadline)
    receipt = rpc(role, 'submit', {'command':command}, witnesses)
    if receipt['status'] != 'COMMITTED':
        raise RuntimeError('HOST:' + receipt['error']['code'])
    return receipt['result']

def validate_first_send_owners(entries,application_root):
    fields={'attemptId','continuationId','targetRunId','targetProfile','ownerPublicKey','dDatabase','sourceDatabase'}
    if not isinstance(entries,list):raise ValueError('SERVICES_FIRST_SEND_OWNER_DECLARATION')
    seen=set();root=Path(application_root).resolve()
    for entry in entries:
        if not isinstance(entry,dict) or set(entry)!=fields or any(not isinstance(value,str) or not value for value in entry.values()):raise ValueError('SERVICES_FIRST_SEND_OWNER_DECLARATION')
        if entry['attemptId'] in seen:raise ValueError('SERVICES_FIRST_SEND_OWNER_DECLARATION')
        seen.add(entry['attemptId'])
        try:
            if len(bytes.fromhex(entry['ownerPublicKey']))!=32:raise ValueError()
        except ValueError:raise ValueError('SERVICES_FIRST_SEND_OWNER_PUBLIC_KEY') from None
        if any(not Path(entry[field]).resolve().is_relative_to(root) for field in ('dDatabase','sourceDatabase')):raise ValueError('SERVICES_FIRST_SEND_ORIGINAL_DATABASE_SCOPE')
    return entries

def recovery_query_send_policy(install,enabled):
    """Read the installation declaration; a legacy/disabled sender stays unchanged."""
    path=Path(install)/'config/recovery-query-send-policy.json'
    if not path.exists():return {}
    if path.stat().st_size>4096:raise ValueError('RECOVERY_QUERY_SEND_POLICY')
    policy=parse_strict(path.read_bytes())
    if (not isinstance(policy,dict) or set(policy)!={'version','horizonSeconds'}
            or policy['version']!='recovery-query-send-window/1'
            or type(policy['horizonSeconds']) is not int or not 0<=policy['horizonSeconds']<=17):
        raise ValueError('RECOVERY_QUERY_SEND_POLICY')
    return {'recovery_query_send_horizon_seconds':policy['horizonSeconds']} if enabled else {}


def validate_psp_role_profiles(permissions,principals,profiles,work_authorizations=None):
    """Trusted private role selection; never inferred from a public request."""
    if profiles is None:return {}
    if not isinstance(profiles,dict):raise ValueError('PSP_ROLE_PROFILES_REQUIRED')
    declarations={
        'CURRENT_READ':({'work.read'},{'work.read','work.read.all'},['domain','psp-read-current'],[]),
        'ORIGINAL_QUERY':({'recovery.query','attempt.admit'},{'recovery.query','attempt.admit'},['domain','psp-original','psp-query-basis','psp-query-submit'],['environment','mappings']),
        'SIGNED_METER':({'usage.observe'},{'usage.observe'},['domain','psp-original','psp-meter-basis','psp-meter-submit'],['meters']),
        'SIGNED_ADMISSION':({'action.propose','attempt.admit','psp.readset'},{'action.propose','attempt.admit','psp.readset','psp.close-original'},['domain','psp-original','psp-submit','psp-action-basis','psp-readset'],['approvals','mappings']),
        'CONFIGURATION_ADMIN':({'psp.prepare','psp.readset'},{'psp.prepare','psp.readset','psp.migrate','psp.migrate.resume','psp.head.advance'},['domain','psp-prepare','psp-readset'],[])}
    result={}
    for role,profile in profiles.items():
        if (role not in permissions or role not in principals or not isinstance(principals[role],str) or not principals[role]
                or not isinstance(profile,str) or profile not in declarations):raise ValueError('PSP_ROLE_PROFILE_SCOPE')
        required,allowed,methods,witnesses=declarations[profile];granted=set(permissions[role])
        if not required<=granted<=allowed:raise ValueError('PSP_ROLE_PERMISSION_SCOPE')
        methods=list(methods)
        if profile=='CONFIGURATION_ADMIN':
            for permission,method in [('psp.migrate','psp-migrate'),('psp.migrate.resume','psp-migrate-resume'),('psp.head.advance','psp-publish-head')]:
                if permission in granted:methods.append(method)
            if 'psp.migrate.resume' in granted and 'psp.migrate' not in granted:raise ValueError('PSP_ROLE_PERMISSION_SCOPE')
        if profile=='SIGNED_ADMISSION' and 'psp.close-original' in granted:methods.append('psp-close-expired-original')
        if profile=='SIGNED_METER':
            grants=(work_authorizations or {}).get(role,[])
            if not isinstance(grants,list) or len(grants)!=1:raise ValueError('PSP_METER_SINGLE_WORK_DELEGATION_REQUIRED')
            grant=grants[0]
            if (not isinstance(grant,dict) or set(grant)!={'principal','owner','work_id','contract_revision','permissions','not_after'}
                    or grant['principal']!=principals[role] or grant['owner']==principals[role] or not isinstance(grant['owner'],str) or not grant['owner']
                    or not isinstance(grant['work_id'],str) or not grant['work_id'] or type(grant['contract_revision']) is not int or grant['contract_revision']<0
                    or set(grant['permissions'])!={'usage.observe'} or not isinstance(grant['not_after'],str) or not grant['not_after'].endswith('Z')):raise ValueError('PSP_METER_SINGLE_WORK_DELEGATION_REQUIRED')
        result[role]=dict(methods=methods,witnesses=list(witnesses))
    return result


class Kernel:
    def __init__(self,root,permissions,initialize=False,database=None,adaptive=False,hetero=False,development_profile=None,*,principals=None,
                 work_authorizations=None, risk_service=None, risk_review=None, observations=None,
                 standing_sources=(), standing_mandates=(), standing_service=None, standing_services=(),
                 standing_execution_configs=(), background_service_configs=(), installation_configuration=None, artifact_reader=None,
                 psp_role_profiles=None, original_financial_authorizations=None, original_effect_authorizations=None):
        if development_profile not in {None,'DELIVERY_DEMO','X27_DEMO'}:raise ValueError('UNSUPPORTED_DEVELOPMENT_PROFILE')
        delivery_demo = development_profile in {'DELIVERY_DEMO', 'X27_DEMO'}
        principals=principals or {}
        self.principals = dict(principals)
        from original_financial_observation import validate_roles
        financial_roles=validate_roles(permissions,principals,original_financial_authorizations)
        from original_effect_observation import validate_roles as validate_effect_roles
        effect_roles=validate_effect_roles(permissions,principals,original_effect_authorizations)
        self.artifact_reader = artifact_reader
        installation_configuration = dict(installation_configuration or {})
        allowed_configuration = {'prompt_evaluation_roles','reference_qualifications','reference_cut_consumer',
            'standing_authority_issuers','recovery_sources','qualification_proofs','sender_fence','first_send_owners',
            'adapter_qualifications','psp_profile','psp_verifiers','psp_head_publishers'}
        if set(installation_configuration)-allowed_configuration:raise ValueError('SERVICES_INSTALLATION_CONFIGURATION_SCOPE')
        psp_roles=validate_psp_role_profiles(permissions,principals,psp_role_profiles,work_authorizations)
        if psp_roles and installation_configuration.get('psp_profile')!='LOCAL_DEV_BOUNDED':raise ValueError('PSP_LOCAL_DEVELOPMENT_PROFILE_REQUIRED')
        if 'first_send_owners' in installation_configuration:validate_first_send_owners(installation_configuration['first_send_owners'],Path(root).resolve().parent)
        background_configs = list(background_service_configs)
        for service_config in background_configs:
            service_config.validate(permissions, principals)
        self.observations = observations
        services = list(standing_services)
        if standing_service is not None:
            services.append(standing_service)
        if len({mandate for _, mandate in services}) != len(services):
            raise ValueError("DUPLICATE_STANDING_SERVICE")
        executions = {}
        for execution in standing_execution_configs:
            mandate = execution.mandate['objectId']
            if execution.mandate != ref(mandate):
                raise ValueError('STANDING_EXECUTION_MANDATE_SCOPE_MISMATCH')
            if mandate in executions:
                raise ValueError('DUPLICATE_STANDING_EXECUTION')
            if mandate not in {item for _, item in services}:
                raise ValueError('STANDING_EXECUTION_SCANNER_REQUIRED')
            execution.validate(permissions, principals)
            executions[mandate] = execution
        self.standing_queue = bool(standing_sources or standing_mandates or services or development_profile == 'X27_DEMO')
        required = {"standing.trigger", "standing.admit", "standing.read"}
        for standing_role, _ in services:
            if not required <= set(permissions.get(standing_role, ())):
                raise ValueError("STANDING_SERVICES_ACTOR_REQUIRED")
        if risk_service is not None:
            risk_role, work_id = risk_service
            if principals.get(risk_role, risk_role) != 'risk-coordinator' or not {'risk.s1', 'plan.edit'} <= set(permissions.get(risk_role, ())):
                raise ValueError('RISK_SERVICES_COORDINATOR_REQUIRED')
        if risk_review is not None:
            review_role, review_work, inventory_db = risk_review
            if principals.get(review_role, review_role) != 'risk-reviewer' or not {'risk.s1', 'risk.verify'} <= set(permissions.get(review_role, ())):
                raise ValueError('RISK_SERVICES_REVIEWER_REQUIRED')
        self.root=Path(root);self.root.mkdir(parents=True,exist_ok=True)
        from installation_security import assert_private_path,assert_private_ancestry
        assert_private_ancestry(self.root)
        self.tokens={role:secrets.token_hex(32) for role in permissions}
        common=['domain','binding','run','launch','wait','allocation']
        methods={'operator':['submit','request','principal','callback','context','map','backup'], 'supervisor':['submit','request','claim','recheck','reference-pending-purchase-stops','reference-record-prepare-projection','reference-activation-basis','reference-confirmation-basis'], 'broker':['begin','finish'], 'artifact':['artifact','context']}
        witnesses={'operator':['approvals','artifacts'], 'supervisor':['environment','runs','artifacts'], 'broker':['source','environment','artifacts'], 'artifact':['artifacts']}
        if delivery_demo:
            methods['operator']+=['action']
            for role in ['requester','approver','reviewer','acceptor']:
                methods[role]=['submit','request','workbench','human-open','action','binding','allocation','wait']
                witnesses[role]=['artifacts']
        if 'egress' in permissions:
            methods['egress']=['submit','send-grant','recheck-send'];witnesses['egress']=['source','mappings','meters','artifacts','environment']
        if adaptive:
            methods['operator']+=['adaptive-enable','adaptive-feedback-stamp','adaptive-state','adaptive-claim','product-publish','artifact','finish','human-open']
            witnesses['operator']+=['source','environment']
            methods['artifact']+=['product-publish']
        if hetero:
            methods['operator']+=['hetero-describe','continuation-basis','workbench','request','reference-continuation-prepare-basis','reference-continuation-commit-basis']
            witnesses['operator']+=['engine-attestations','qualification-attestations','service-attestations','mappings','environment','source','meters']
            witnesses['supervisor']+=['engine-attestations']
        for role, granted in permissions.items():
            methods.setdefault(role,[])
            witnesses.setdefault(role,[])
            if 'identity.register' in granted and 'principal' not in methods[role]:methods[role].append('principal')
            if any(permission.startswith('asset.') for permission in granted):
                methods[role].extend(name for name in ('submit','request') if name not in methods[role])
                if 'artifacts' not in witnesses[role]:witnesses[role].append('artifacts')
            if 'asset.evaluate' in granted:methods[role].append('asset-trial-evidence')
            if 'artifact.publish' in granted and 'artifact' not in methods[role]:methods[role].append('artifact')
            if "risk.s1" in granted and "submit" not in methods[role]:
                methods[role].extend(("submit","request"))
            if "context.build" in granted:
                methods[role].append("context-scope")
                methods[role].append("context-register-derivation")
                if "context" not in methods[role]:
                    methods[role].append("context")
                if "artifacts" not in witnesses[role]:
                    witnesses[role].append("artifacts")
            if "context.revoke" in granted:
                methods[role].append("context-control-head")
            if "context.cut.confirm" in granted and "approvals" not in witnesses[role]:
                witnesses[role].append("approvals")
            if "inference.s4" in granted:
                methods[role].append("inference-head")
                if "artifacts" not in witnesses[role]:
                    witnesses[role].append("artifacts")
            if {"context.revoke", "inference.s4", "purchase.s2"} & set(granted):
                methods[role].extend(name for name in ("submit", "request") if name not in methods[role])
            if "purchase.s2" in granted:
                methods[role].extend(('purchase-dependency-wait','action','reference-qualification-basis','reference-negotiate',
                    'reference-release-purchase-prepare','reference-record-prepare-projection','reference-confirmation-basis','reference-activation-basis'))
                needed=['approvals']
                for permission,name in (('environment.confirm','environment'),('attempt.admit','mappings'),('effect.observe','source'),('usage.observe','meters'),('run.observe','runs')):
                    if permission in granted:needed.append(name)
                for name in needed:
                    if name not in witnesses[role]:witnesses[role].append(name)
            if {'recovery.query','attempt.admit'}<=set(granted) and role not in psp_roles:
                # Transport access for already C-authorized query owners.
                # Native command permissions and ownership remain authoritative.
                methods[role].extend(name for name in ('submit','request','action') if name not in methods[role])
                witnesses[role].extend(name for name in ('environment','mappings') if name not in witnesses[role])
            if 'effect.observe.original' in granted:
                methods[role].extend(name for name in ('submit','request') if name not in methods[role])
                witnesses[role].extend(name for name in ('source','original-effects') if name not in witnesses[role])
            if 'usage.observe.original' in granted:
                methods[role].extend(name for name in ('submit','request') if name not in methods[role])
                witnesses[role].extend(name for name in ('meters','original-bills','original-corrections') if name not in witnesses[role])
            if 'supervisor.start' in granted:
                methods[role].extend(('claim','recheck','launch','reference-pending-purchase-stops'))
            if 'egress.dispatch' in granted:
                methods[role].extend(('send-grant','recheck-send','reference-purchase-cuts','reference-ack-purchase-cut'))
                if installation_configuration.get('first_send_owners'):methods[role].append('recheck-first-send')
            if 'first-send.authorize' in granted:
                methods[role].append('first-send-basis')
            if {'run.continue.prepare','run.continue.commit'} & set(granted):
                methods[role].extend(('continuation-basis','reference-continuation-prepare-basis','reference-continuation-commit-basis'))
            if "inference.result.observe" in granted and "source" not in witnesses[role]:
                witnesses[role].append("source")
            if "inference.bill.observe" in granted and "meters" not in witnesses[role]:
                witnesses[role].append("meters")
            if "native.result.read" in granted:
                methods[role].append("native-original-result")
            if "native.occurrence.approve" in granted:
                methods[role].append("occurrence-preallocate")
            if "native.occurrence.reconcile" in granted:
                methods[role].extend(("occurrence-reconcile","occurrence-original","hosted-mapping"))
            if "capability.bind" in granted:
                methods[role].extend(("hosted-enroll","hosted-installation","hosted-discover","hosted-verify"))
            if {"catalog.engine.write", "qualification.record", "qualification.withdraw"} & set(granted):
                methods[role].extend(name for name in ("submit","request") if name not in methods[role])
            if "engine.attest" in granted and "engine-attestations" not in witnesses[role]:
                witnesses[role].append("engine-attestations")
            if "qualification.attest" in granted and "qualification-attestations" not in witnesses[role]:
                witnesses[role].append("qualification-attestations")
            if "native.occurrence.propose" in granted:
                methods[role].extend(("occurrence-propose","hosted-risk-inventory"))
            if role == "supervisor" and "supervisor.start" in granted:
                methods[role].extend(("adapter-proof-basis","adapter-project","hosted-prepare",
                                      "adapter-contribute-candidate","adapter-original-disposition"))
            if "recovery.qualify" in granted:
                methods[role].extend(("recovery-basis","adapter-recovery-qualification"))
                if "domain.control" in granted:
                    methods[role].extend(("recovery-adopt", "submit", "request"))
            if {"risk.s1", "plan.edit"} <= set(granted) and principals.get(role,role) == 'risk-coordinator':
                methods[role].extend(("risk-service-head", "risk-wait-scan-head"))
            if "risk.verify" in granted and principals.get(role,role) == 'risk-reviewer':
                methods[role].append("risk-review-head")
            if "native.provider.reconcile" in granted:
                methods[role].extend(("native-provider-status", "native-provider-observe"))
            if "native.standing.reconcile" in granted:
                methods[role].append("native-standing-model-result")
            if "native.deepseek.hold" in granted:
                methods[role].extend(("native-deepseek-hold", "native-deepseek-status"))
            if "native.deepseek.bill" in granted:
                methods[role].append("native-deepseek-bill")
                if "native-deepseek-status" not in methods[role]:
                    methods[role].append("native-deepseek-status")
            if "asset.release.read" in granted:
                methods[role].extend(("asset-release-head", "asset-release-original", "joint-release-review"))
            if {"asset.release.bind", "standing.read"} <= set(granted):
                methods[role].append("standing-asset-wait")
        expires=(dt.datetime.now(dt.timezone.utc)+dt.timedelta(hours=12)).strftime('%Y-%m-%dT%H:%M:%S.000Z')
        config={'tenant':'t','domain':'d','send_horizon_seconds':10 if hetero else 0,'credentials':[{'token_hash':hashlib.sha256(token.encode()).hexdigest(),'principal':principals.get(role,role if delivery_demo and role in {'approver','reviewer','acceptor'} else 'owner'),'logical_client':'d4-host-'+role,'audience':'agentos-local-host/1','not_after':expires,'permissions':permissions[role],'methods':common+methods[role],'witnesses':witnesses[role]} for role,token in self.tokens.items()]}
        config.update(recovery_query_send_policy(ROOT,hetero))
        for credential, credential_role in zip(config['credentials'], self.tokens):
            if credential_role.startswith('logical:'):credential['logical_client']=credential_role[len('logical:'):]
            grant = (work_authorizations or {}).get(credential_role)
            if grant is not None:
                credential['work_authorizations'] = grant
            if credential_role in effect_roles:
                credential['original_effect_authorizations']=effect_roles[credential_role]
                if set(permissions[credential_role])=={'effect.observe','effect.observe.original'}:
                    credential['methods']=['domain','submit','request']
                    credential['witnesses']=['source','original-effects']
            if credential_role in financial_roles:
                credential['original_financial_authorizations']=financial_roles[credential_role]
                if set(permissions[credential_role])=={'usage.observe','usage.observe.original'}:
                    credential['methods']=['domain','submit','request']
                    credential['witnesses']=['meters','original-bills','original-corrections']
            if risk_service is not None and credential_role == risk_role:
                credential['principal'] = 'risk-coordinator'
                credential['methods'].append('risk-service-head')
            if risk_review is not None and credential_role == review_role:
                credential['principal'] = 'risk-reviewer'
                credential['methods'].append('risk-review-head')
            granted = set(permissions[credential_role])
            if any(permission.startswith("standing.") for permission in granted):
                credential["methods"].extend(name for name in ("submit", "request") if name not in credential["methods"])
            if "standing.read" in granted:
                credential["methods"].extend(("standing-scan-head", "standing-candidate", "standing-source-head"))
            if "standing.observe" in granted:
                credential["witnesses"].append("standing-observations")
            if "standing.dispatch" in granted:
                credential["methods"].append("standing-dispatches")
            if "standing.authority.adopt" in granted:
                credential["methods"].append("standing-authority-adopt")
            if "workbench.read" in granted:
                credential["methods"].append("workbench-portfolio")
            if "wait.read" in granted:
                credential["methods"].extend(("wait-recovery", "wait-recovery-page"))
            if "wait.dispatch.receive" in granted:
                credential["methods"].extend(name for name in ("submit", "request") if name not in credential["methods"])
            if {"human.claim","human.reclaim","human.renew"} & granted:
                credential["methods"].append("human-lease")
        if standing_sources:
            config["standing_sources"] = list(standing_sources)
        if standing_mandates:
            config["standing_mandates"] = list(standing_mandates)
        self.artifact_reader_roles={role for role,names in witnesses.items() if 'artifacts' in names}
        for credential,credential_role in zip(config['credentials'],self.tokens):
            if credential_role in psp_roles:
                credential['methods']=psp_roles[credential_role]['methods']
                credential['witnesses']=psp_roles[credential_role]['witnesses']
        self.artifact_reader_roles-=set(psp_roles)
        config.update(installation_configuration)
        self.config=self.root/'credentials.json'
        from installation_security import atomic_write_secret
        atomic_write_secret(self.config,canonical(config))
        self.database=Path(database) if database else self.root/'b.db'
        assert_private_ancestry(self.database.parent)
        if self.database.exists():assert_private_path(self.database)
        self.transport_lock = threading.RLock()
        self.command_line = [str(ROOT/'target/debug/kernel-host.exe'),str(self.database),str(self.config)]
        command = self.command_line.copy()
        if initialize:
            profile = {'DELIVERY_DEMO': '--initialize-dev-delivery', 'X27_DEMO': '--initialize-dev-x27'}
            command.append(profile.get(development_profile, '--initialize-dev-hetero' if hetero else '--initialize-dev'))
        self.initialize_service_owners(standing=self.standing_queue)
        self._open_transport(command)
        try:
            if risk_service is not None:
                from risk_services import RiskServices
                self.risk_services = RiskServices(lambda method, args=None: self.rpc(risk_role, method, args),
                                                  ref(work_id), ref('d'), expires)
                self.risk_services.start()
            if risk_review is not None:
                from risk_review_service import RiskReviewService
                self.risk_reviewer = RiskReviewService(lambda method, args=None: self.rpc(review_role, method, args),
                                                       ref(review_work), ref('d'), expires, inventory_db)
                self.risk_reviewer.start()
            from standing_services import StandingServices
            for service_config in background_configs:
                service = service_config.create(self)
                self.background_services.append(service)
                service.start()
            for role, mandate in services:
                execution = executions[mandate].create(self) if mandate in executions else None
                scanner = StandingServices(lambda method, args=None, role=role: self.rpc(role, method, args),
                                           ref(mandate), execution=execution)
                self.standing_services.append(scanner)
                scanner.start()
        except BaseException as start_error:
            try:self.close()
            except BaseException as cleanup_error:
                start_error.cleanup_owner=self
                start_error.add_note('Startup cleanup incomplete; original responsibility retained: '+str(cleanup_error))
                raise start_error from cleanup_error
            raise

    def initialize_service_owners(self, *, standing=False):
        """Initialize empty lifecycle state before opening a fresh/restored Host.

        Checkpoint restoration bypasses __init__; it must not start or revive
        scanners until its original application is explicitly reconstructed.
        """
        self.standing_queue = standing
        if not hasattr(self,'transport_lock'):self.transport_lock=threading.RLock()
        self.risk_services = None
        self.risk_reviewer = None
        self.standing_services = []
        self.background_services = []

    def _open_transport(self, command):
        with self.transport_lock:
            return self._open_transport_locked(command)

    def _open_transport_locked(self, command):
        original=getattr(self,'process',None)
        actor=getattr(self,'actor',None)
        thread=getattr(actor,'_thread',None) if actor is not None else None
        if (original is not None and original.poll() is None
                or actor is not None and (thread is None or thread.is_alive())):
            raise RuntimeError('HOST_TRANSPORT_ALREADY_OPEN')
        self.process=None;self.actor=None
        self.error=(self.root/'kernel-stderr.txt').open('ab')
        process=None
        try:
            process=subprocess.Popen(command,stdin=subprocess.PIPE,stdout=subprocess.PIPE,stderr=self.error,creationflags=subprocess.CREATE_NO_WINDOW)
            self.process=process
            self.actor=HostQueue(self._exchange, standing=self.standing_queue)
        except BaseException as start_error:
            errors=[]
            if process is not None:
                try:
                    if process.poll() is None:process.kill()
                    process.wait(5)
                except BaseException as error:errors.append(error)
                for stream in (process.stdin,process.stdout):
                    if stream is not None:
                        try:stream.close()
                        except BaseException as error:errors.append(error)
            try:self.error.close()
            except BaseException as error:errors.append(error)
            if errors:
                start_error.cleanup_owner=self
                start_error.add_note('Host startup cleanup incomplete: '+'; '.join(map(str,errors)))
                raise start_error from errors[0]
            raise

    def _exchange(self,data):
        process = self.process
        process.stdin.write(data+b'\n');process.stdin.flush()
        line=process.stdout.readline(256*1024+1)
        if not line:raise RuntimeError('HOST_CLOSED')
        return line

    def request_packet(self,role,method,args=None,witnesses=None):
        reader=getattr(self,'artifact_reader',None)
        if reader is not None and role in getattr(self,'artifact_reader_roles',()):
            materials=reader()
            if materials:
                witnesses=dict(witnesses or {})
                witnesses['artifacts']=dict(materials,**witnesses.get('artifacts',{}))
        packet={'token':self.tokens[role],'method':method,'args':args or {}}
        if witnesses:packet['witnesses']=witnesses
        return packet

    def start_guard_request(self,role,args,witnesses):
        return dict(configuration=str(self.config.resolve()),database=str(self.database.resolve()),
                    request=self.request_packet(role,'recheck',args,witnesses))

    def rpc(self,role,method,args=None,witnesses=None,*,timeout=None):
        packet=self.request_packet(role,method,args,witnesses)
        data=canonical(packet)
        if len(data)>256*1024:raise ValueError('FRAME_LIMIT')
        future=None
        try:
            queued_at=time.monotonic()
            with self.transport_lock:
                actor = self.actor
                remaining=2 if timeout is None else max(0,timeout-(time.monotonic()-queued_at))
                if timeout is not None and remaining<=0:raise HostRpcNotAdmitted('HOST_RPC_NOT_ADMITTED_DEADLINE')
                lane=classify(role,method,args or {},standing=self.standing_queue)
                admit=getattr(actor,'admit',None)
                future=actor.submit(data,lane) if admit is None else admit(data,lane,timeout=remaining)
            remaining=None if timeout is None else max(0,timeout-(time.monotonic()-queued_at))
            line = future.result(timeout=remaining)
        except (TimeoutError, RuntimeError) as error:
            if isinstance(error,HostRpcNotAdmitted):raise
            cancel=getattr(actor,'cancel_not_started',None) if future is not None else None
            if isinstance(error,TimeoutError) and cancel is not None and cancel(future):
                raise HostRpcNotAdmitted('HOST_RPC_CANCELLED_BEFORE_EXCHANGE') from error
            if timeout is None or (not isinstance(error, TimeoutError)
                                   and not str(error).startswith(('HOST_TRANSPORT_UNKNOWN:', 'HOST_NOT_SENT_TRANSPORT_CLOSED',
                                                                  'HOST_QUEUE_CLOSED'))):
                raise
            with self.transport_lock:
                if self.actor is actor:
                    if self.process.poll() is None:
                        self.process.kill()
                    self.process.wait(timeout=5)
                    self._close_transport()
                    self._open_transport(self.command_line)
            raise ConnectionError("Stop Host submission unknown; original Host stopped") from error
        result=parse_strict(line)
        if 'error' in result:raise RuntimeError('HOST:'+result['error'])
        if self.observations is not None and method == 'submit':
            command = packet['args'].get('command')
            work = command.get('targetRef') if isinstance(command, dict) else None
            if isinstance(work, dict):
                scope = tuple(work.get(field) for field in ('tenantId', 'authorityDomain', 'objectId'))
                self.observations.offer(role, scope, command.get('requestId'), method,
                                        result['ok'].get('status'))
        return result['ok']

    def stop_rpc(self, role, method, args, witnesses):
        return self.rpc(role, method, args, witnesses, timeout=2)

    def service_inference(self, work, deadline, sender, provider, *, role='operator', egress_role='egress'):
        from service_inference import ServiceInference
        return ServiceInference(self.rpc, work, deadline, sender, provider, role=role, egress_role=egress_role)

    def purchase_handoff(self, work, deadline, *, role):
        from purchase_handoff import PurchaseHandoff
        return PurchaseHandoff(self.rpc, role, work, deadline)

    def dispatch_waits(self, work, *, reader, receiver):
        from wait_dispatch import dispatch_work
        return dispatch_work(self.rpc, work, reader=reader, receiver=receiver)

    def stop_result(self, role, command):
        record = self.rpc(role, 'request', {'request': command['requestId']}, timeout=2)
        if record is None:
            return None
        if record['fingerprint'] != fingerprint(command)['hex'] or not record['result']:
            return {'status': 'REJECTED', 'error': {'code': 'ORIGINAL_STOP_RESULT_CONFLICT'}}
        return record['result']
    def submit(self,role,name,kind,payload,versions,deadline,witnesses=None):
        result=self.rpc(role,'submit',{'command':wire(name,kind,payload,versions,deadline)},witnesses)
        if result['status']!='COMMITTED':raise RuntimeError('COMMAND:'+json.dumps(result))
        return result['result']
    def close(self):
        errors = []
        services = self.standing_services + self.background_services + [self.risk_services, self.risk_reviewer]
        for service in services:
            if service is not None:
                try:
                    service.close()
                except Exception as error:
                    errors.append(error)
        try:
            self._close_transport()
        except Exception as error:
            errors.append(error)
        if errors:
            raise RuntimeError('KERNEL_SERVICES_CLOSE_FAILED: ' + '; '.join(map(str, errors))) from errors[0]

    def _close_transport(self):
        if self.actor is not None:
            try:self.actor.close()
            except RuntimeError:
                self.process.kill();self.process.wait(5);self.actor.close()
        if self.process is None:
            self.error.close();return
        try:self.process.stdin.close()
        except BrokenPipeError:pass
        try:self.process.wait(10)
        except subprocess.TimeoutExpired:self.process.kill();self.process.wait(5)
        self.process.stdout.close();self.error.close()
