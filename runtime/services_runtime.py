"""Application-owned Managed attachment to one existing private Kernel."""
from pathlib import Path
from threading import get_ident


class AttachedRuntimeFactory:
    def __init__(self,root,runtime_type,*,engine='openjiuwen/python',deadline,settings=None,image_leases=None,purchase_handover=None,purchase_broker=None):
        self.root=Path(root);self.runtime_type=runtime_type;self.engine=engine;self.deadline=deadline
        self.attached=False
        self.pending_runtime=None
        self.settings=dict(settings or {})
        self.image_leases=image_leases
        self.purchase_handover=purchase_handover
        self.purchase_broker=purchase_broker

    def fresh(self):
        if self.pending_runtime is not None:raise RuntimeError('SERVICES_FACTORY_PREVIOUS_CLEANUP_UNKNOWN')
        return type(self)(self.root,self.runtime_type,engine=self.engine,deadline=self.deadline,settings=self.settings,image_leases=self.image_leases,purchase_handover=self.purchase_handover,purchase_broker=self.purchase_broker)

    def close_pending(self):
        if self.pending_runtime is not None:
            close_managed(self.pending_runtime)
            self.pending_runtime=None

    def close_images(self):
        if self.pending_runtime is not None:raise RuntimeError('SERVICES_FACTORY_PREVIOUS_CLEANUP_UNKNOWN')
        if self.image_leases is not None:
            for lease in self.image_leases.values():lease.close()
            self.image_leases.clear()

    def __call__(self,kernel):
        if self.pending_runtime is not None:raise RuntimeError('SERVICES_FACTORY_PREVIOUS_CLEANUP_UNKNOWN')
        if self.attached:raise RuntimeError('SERVICES_FACTORY_ALREADY_ATTACHED')
        runtime=self.runtime_type.__new__(self.runtime_type)
        runtime.services_settings=self.settings
        runtime.services_image_leases=self.image_leases
        runtime.services_purchase_handover=self.purchase_handover
        runtime.services_purchase_broker=self.purchase_broker
        try:runtime.attach(kernel,self.root,self.engine,self.deadline)
        except BaseException as error:
            if getattr(error,'cleanup_runtime',None) is runtime:self.pending_runtime=runtime
            raise
        if runtime.kernel is not kernel:
            error=ValueError('SERVICES_FACTORY_KERNEL_MISMATCH')
            try:close_managed(runtime)
            except BaseException as cleanup_error:
                self.pending_runtime=runtime;error.cleanup_runtime=runtime
                raise error from cleanup_error
            raise error
        self.attached=True
        return runtime


def attach_managed(runtime,kernel,root,engine,deadline):
    """Reuse the existing Runtime implementation, catalog and OS Supervisor.

    No Kernel construction, Work setup, credentials, approval or authority
    registration occurs here. The application provides those before starting.
    """
    import hashlib
    from artifacts import Artifacts
    from capabilities import registered_image,describe
    from cooperative_supervisor import CooperativeSupervisor as Supervisor
    from kernel_client import canonical
    root=Path(root).resolve()
    if not root.is_relative_to(Path(kernel.root).resolve().parent):
        raise ValueError('SERVICES_RUNTIME_ROOT_SCOPE')
    runtime.kernel=kernel;runtime.root=root;runtime.deadline=deadline;runtime.engine=engine
    runtime.services_owner=get_ident();runtime.root.mkdir(parents=True,exist_ok=True)
    runtime.artifacts=None
    shared=getattr(runtime,'services_image_leases',None)
    runtime.image_leases={} if shared is None else shared
    runtime.supervisor=None
    try:
        runtime.artifacts=Artifacts(root/'artifacts','t','d')
        registered=registered_image(engine);image=Path(registered['image']).resolve();lease=runtime.image_leases.get(str(image))
        options={} if lease is None else dict(image_lease=lease)
        runtime.supervisor=Supervisor(root/'supervisor',image,recovery_rpc=kernel.rpc,**options)
        runtime.capabilities=describe(runtime.supervisor)
        runtime.engine_build=hashlib.sha256(canonical(dict(image=runtime.supervisor.image.name,adapter=runtime.supervisor.adapter.name))).hexdigest()
        runtime.descriptors={};runtime.environment={};runtime.events=[];runtime.operations=[]
        runtime.register_engine()
        if runtime.services_settings.get('purchase_profile') is not None:
            from image_lease import VerifiedImageLease
            if str(image) not in runtime.image_leases:
                runtime.image_leases[str(image)]=VerifiedImageLease(image,{row['path']:row['sha256'] for row in registered['files']})
            # A Supervisor attached with the held lease just checked names,
            # sizes and reparse points. Publish that check's identity. Older
            # Supervisors and freshly acquired leases still need their own read.
            identity=getattr(runtime.supervisor,'verified_image_identity',None) if lease is not None else None
            runtime.image_lease_config=identity if identity is not None else runtime.image_leases[str(image)].identity()
            (runtime.root/'controller').mkdir(exist_ok=True)
    except BaseException as attach_error:
        if runtime.artifacts is None:
            runtime.artifacts=getattr(attach_error,'artifact_store',None)
        try:close_managed(runtime)
        except BaseException as cleanup_error:
            attach_error.cleanup_runtime=runtime
            attach_error.add_note('Original attached runtime cleanup incomplete: '+str(cleanup_error))
            raise attach_error from cleanup_error
        raise


def close_managed(runtime):
    if runtime.services_owner!=get_ident():raise RuntimeError('SERVICES_RUNTIME_OWNER_REQUIRED')
    errors=[]
    for resource in (runtime.supervisor,runtime.artifacts):
        if resource is not None:
            try:resource.close()
            except BaseException as error:errors.append(error)
    if errors:
        raise RuntimeError('SERVICES_RUNTIME_CLOSE_FAILED: '+'; '.join(map(str,errors))) from errors[0]
    if getattr(runtime,'services_image_leases',None) is None:
        for lease in getattr(runtime,'image_leases',{}).values():lease.close()
