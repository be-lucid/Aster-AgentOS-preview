"""Normal private Services entry; roles and independent authorities are inputs."""
from pathlib import Path
from threading import Lock
from kernel_client import Kernel
from services_runtime import AttachedRuntimeFactory
from services_managed import ServicesManaged
from standing_execution_service import StandingExecutionConfig


class ServicesApplication:
    def __init__(self,root,permissions,principals,mandate,source_scope,selection,model,inventory_db,deadline,
                 *,standing_sources,standing_mandates,scanner_role='scanner',engine='openjiuwen/python',
                 background_service_configs=(),initialize=False,database=None,development_profile=None,execution_poll_interval=0.025,
                 installation_configuration=None,asset_material_refs=(),trial_plan=None,purchase_profile=None,work_authorizations=None,purchase_first_send=None,
                 owned_image_leases=None,psp_role_profiles=None,original_financial_authorizations=None,original_effect_authorizations=None):
        self.root=Path(root)
        # Private capability transfer from a trusted live owner, never JSON or
        # a disk/PID cache. The application owns this mapping after validation;
        # the caller must stop mutating/closing it. Every use still passes the
        # Supervisor's registered-manifest and current-namespace verification.
        if owned_image_leases is not None:
            from image_lease import VerifiedImageLease
            if type(owned_image_leases) is not dict:raise ValueError('SERVICES_IMAGE_LEASE_OWNERSHIP')
            for image,lease in owned_image_leases.items():
                if (not isinstance(image,str) or not Path(image).is_absolute()
                        or image!=str(Path(image).resolve())
                        or type(lease) is not VerifiedImageLease
                        or getattr(lease,'closed',None) is not False
                        or getattr(lease,'image',None)!=Path(image)):
                    raise ValueError('SERVICES_IMAGE_LEASE_OWNERSHIP')
        from services_purchase_handover import PurchaseHandover
        factory=AttachedRuntimeFactory(self.root/'managed',ServicesManaged,engine=engine,deadline=deadline,
            settings=dict(trial_plan=trial_plan if trial_plan is not None else {},purchase_profile=purchase_profile),
            image_leases={} if owned_image_leases is None else owned_image_leases,purchase_handover=PurchaseHandover(),purchase_broker=purchase_first_send)
        execution=StandingExecutionConfig(mandate,factory,source_scope,selection,model,inventory_db,poll_interval=execution_poll_interval)
        self.lifecycle_lock=Lock()
        self._close_requested=False
        self.factory=factory;self.mandate=mandate;self.scanner_role=scanner_role
        self.execution_arguments=(source_scope,selection,model,inventory_db)
        self.execution_options=dict(poll_interval=execution_poll_interval)
        self.background_configs=tuple(background_service_configs)
        try:
            from services_artifacts import ArtifactReader
            reader=ArtifactReader(self.root/'managed/artifacts',asset_material_refs)
            self.kernel=Kernel(self.root/'authority',permissions,initialize=initialize,database=database,hetero=True,
                principals=principals,standing_sources=standing_sources,standing_mandates=standing_mandates,
                standing_services=[(scanner_role,mandate['objectId'])],standing_execution_configs=[execution],
                background_service_configs=self.background_configs,development_profile=development_profile,
                installation_configuration=installation_configuration,artifact_reader=reader,work_authorizations=work_authorizations,
                psp_role_profiles=psp_role_profiles,original_financial_authorizations=original_financial_authorizations,original_effect_authorizations=original_effect_authorizations)
        except BaseException as start_error:
            # Keep handles reachable when cleanup is unknown. Releasing an
            # image lease before its original owner is reaped is unsafe.
            start_error.services_factory=factory
            if getattr(start_error,'cleanup_owner',None) is not None:
                start_error.add_note('Original Kernel cleanup must finish before factory resources are released')
                raise
            try:
                factory.purchase_handover.close_pending()
                if purchase_first_send is not None:purchase_first_send.close()
                factory.close_images()
            except BaseException as cleanup_error:
                start_error.add_note('Application startup cleanup incomplete; original factory retained: '+str(cleanup_error))
                raise start_error from cleanup_error
            raise
        self.execution=self.kernel.standing_services[0].execution
        if purchase_first_send is not None:purchase_first_send.kernel=self.kernel

    def restart_services(self,*,reopen_host=False,before_start=None,retain_purchase=True):
        """Replace a quiesced owner using its original configuration and journals.

        Cold Host open remains RecoveryOnly. Current component qualification
        and original settlement are independent obligations, never inferred by
        this lifecycle operation. Failed closure prevents a second owner.
        """
        from standing_services import StandingServices
        with self.lifecycle_lock:
            if getattr(self,'_close_requested',False):raise RuntimeError('SERVICES_APPLICATION_CLOSED')
            kernel=self.kernel
            # The old business loop must stop before its live P resources can
            # be claimed. A Host cold open still uses durable recovery.
            for scanner in kernel.standing_services:
                execution=getattr(scanner,'execution',None)
                if execution is not None:execution.retain_purchase=retain_purchase and not reopen_host
            for service in kernel.standing_services+kernel.background_services:service.close()
            kernel.standing_services=[];kernel.background_services=[]
            with kernel.transport_lock:
                if reopen_host:
                    kernel._close_transport();kernel._open_transport(kernel.command_line)
                if before_start is not None:before_start(kernel)
            self.factory=self.factory.fresh()
            config=StandingExecutionConfig(self.mandate,self.factory,*self.execution_arguments,**self.execution_options)
            self.execution=config.create(kernel)
            scanner=StandingServices(lambda method,args=None:kernel.rpc(self.scanner_role,method,args),self.mandate,execution=self.execution)
            try:
                for background in self.background_configs:
                    service=background.create(kernel);kernel.background_services.append(service);service.start()
                kernel.standing_services.append(scanner);scanner.start()
            except BaseException:
                for service in kernel.standing_services+kernel.background_services:service.close()
                raise
            return self.execution

    def close(self):
        with self.lifecycle_lock:
            # Terminal intent prevents new owners even when cleanup must be
            # retried. It is not a receipt that cleanup has completed.
            self._close_requested=True
            self.factory.purchase_handover.close_pending()
            self.kernel.close()
            if self.factory.purchase_broker is not None:self.factory.purchase_broker.close()
            self.factory.close_images()

    def __enter__(self):return self
    def __exit__(self,*args):self.close()
