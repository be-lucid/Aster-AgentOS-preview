"""Application-owned P resources, handed over only after owner quiescence."""
from pathlib import Path
from threading import Lock,get_ident
import time
from kernel_client import canonical


class PurchaseHandover:
    def __init__(self):
        self.lock=Lock();self.entry=None;self.closed=False

    @property
    def pending(self):
        with self.lock:return self.entry is not None

    def publish(self,service,thread):
        """Return False after final close; the original owner keeps cleanup."""
        with self.lock:
            if self.closed:return False
            if self.entry is not None:raise RuntimeError('PURCHASE_HANDOVER_OCCUPIED')
            self.entry=dict(service=service,thread=thread,kernel=service.manager.kernel,
                root=Path(service.manager.root).resolve(),profile=canonical(service.profile),deadline=service.deadline,
                image=canonical(service.manager.image_lease_config))
            return True

    def claim(self,manager):
        with self.lock:
            entry=self.entry
            if entry is None:return None
            service=entry['service'];old=entry['thread']
            if old.is_alive():raise RuntimeError('PURCHASE_HANDOVER_OLD_OWNER_ACTIVE')
            if (manager.kernel is not entry['kernel'] or Path(manager.root).resolve()!=entry['root']
                    or Path(service.root).resolve()!=entry['root']/'controller/purchase'):
                raise RuntimeError('PURCHASE_HANDOVER_APPLICATION_SCOPE')
            if (canonical(service.profile)!=entry['profile']
                    or canonical(manager.services_settings.get('purchase_profile'))!=entry['profile']
                    or canonical(manager.image_lease_config)!=entry['image']):
                raise RuntimeError('PURCHASE_HANDOVER_PROFILE_CHANGED')
            if service.deadline!=entry['deadline'] or service.journal.get('deadline')!=entry['deadline']:
                raise RuntimeError('PURCHASE_HANDOVER_DEADLINE_CHANGED')
            supervisor=getattr(service.workflow,'supervisor',None)
            if supervisor is not None:
                if supervisor.owner!=old.ident:raise RuntimeError('PURCHASE_HANDOVER_SUPERVISOR_OWNER')
            service.journal.put('normal-owner-handover',dict(previousOwner=str(old.ident),currentOwner=str(get_ident()),
                phase=service.phase,deadline=service.deadline,atNs=str(time.monotonic_ns())))
            if supervisor is not None:supervisor.owner=get_ident()
            service.manager=manager
            self.entry=None
            return service

    def close_pending(self):
        # A failed application restart can leave the original capsule waiting
        # for an owner. Close it while the original Kernel is still available.
        with self.lock:
            entry=self.entry
            if entry is None:
                self.closed=True
                return
            if entry['thread'].is_alive():raise RuntimeError('PURCHASE_HANDOVER_OLD_OWNER_ACTIVE')
            service=entry['service'];supervisor=getattr(service.workflow,'supervisor',None)
            if supervisor is not None:supervisor.owner=get_ident()
            service.close()
            self.entry=None
            self.closed=True
