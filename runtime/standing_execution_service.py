"""Resume admitted standing Work from B's original outbox in a private Service.

No local cursor is an acknowledgement or authority. Each traversal repeats the
durable originals; StandingRiskWork retains its original per-phase request IDs.
The owner supplies an already configured managed runtime and model capability.
Independent review/acceptance/close are deliberately left to their owners.
"""
from logging import getLogger
from threading import get_ident
from background_service import BackgroundService

from standing_execution import StandingRiskWork
from collections import OrderedDict

LOG = getLogger(__name__)


class StandingExecutionConfig:
    """Explicit private-host configuration; never grants or rewrites credentials.

    runtime_factory attaches an already prepared managed runtime to this exact
    Kernel. Its Supervisor/model capability remains owned by the application.
    """
    def __init__(self, mandate_ref, runtime_factory, source_scope, selection, model, inventory_db,
                 *, page_size=16, poll_interval=0.25):
        self.mandate = mandate_ref
        self.runtime_factory = runtime_factory
        self.arguments = (source_scope, selection, model, inventory_db)
        self.options = dict(page_size=page_size, poll_interval=poll_interval)

    def validate(self, permissions, principals):
        required = dict(operator={'standing.read', 'standing.dispatch', 'risk.s1', 'capability.bind'},
                        source={'risk.s1'}, coordinator={'risk.s1', 'plan.edit'}, runner={'risk.s1'},
                        reviewer={'risk.s1'}, artifact={'context.build'}, broker={'native.result.read'}, supervisor=set())
        for role, grants in required.items():
            if role not in permissions or not grants <= set(permissions[role]):
                raise ValueError('STANDING_EXECUTION_ROLE_REQUIRED:' + role)
        for role in ('coordinator', 'runner', 'reviewer'):
            if principals.get(role, role) != 'risk-' + role:
                raise ValueError('STANDING_EXECUTION_PRINCIPAL_REQUIRED:' + role)
        if not callable(self.runtime_factory):
            raise ValueError('STANDING_EXECUTION_RUNTIME_FACTORY_REQUIRED')

    def create(self, kernel):
        return StandingExecutionService(None, self.mandate, *self.arguments,
            kernel=kernel, runtime_factory=self.runtime_factory, **self.options)


class StandingExecutionService(BackgroundService):
    def __init__(self, managed, mandate_ref, source_scope, selection, model, inventory_db,
                 *, page_size=16, poll_interval=0.25, kernel=None, runtime_factory=None):
        if not 1 <= page_size <= 16 or poll_interval <= 0:
            raise ValueError('INVALID_STANDING_EXECUTION_SCAN')
        super().__init__('standing-execution', poll_interval)
        self.managed = managed
        self.kernel = kernel if kernel is not None else managed.kernel
        self.runtime_factory = runtime_factory
        self.rpc = self.kernel.rpc
        self.mandate = mandate_ref
        self.source_scope = source_scope
        self.selection = selection
        self.model = model
        self.inventory_db = inventory_db
        self.page_size = page_size
        self.after_sequence = '0'
        self.jobs = OrderedDict()
        self.completed = set()
        self.max_jobs = 64
        self.last_results = []
        self.phase_trace = []
        self.last_errors = {}
        self.owner_failure = None
        self.shutdown_errors = []
        self.retain_purchase = False

    def run(self):
        try:
            super().run()
        except BaseException as error:
            import traceback
            self.owner_failure=error;self.last_error_trace=traceback.format_exc()
        finally:
            handover=getattr(self.runtime_factory,'purchase_handover',None)
            if self.managed is None and handover is not None and handover.pending:
                try:self.managed=self.runtime_factory(self.kernel)
                except BaseException as error:self.shutdown_errors.append(error)
            if self.runtime_factory is not None and self.managed is not None:
                purchase=getattr(self,'purchase',None)
                if purchase is None and handover is not None:
                    try:purchase=handover.claim(self.managed)
                    except BaseException as error:self.shutdown_errors.append(error)
                retained=bool(purchase is not None and self.retain_purchase and handover is not None
                    and not getattr(handover,'closed',False) and self.owner_failure is None)
                cleanups=[purchase.close] if purchase is not None and not retained else []
                close=getattr(self.managed,'close_services',None)
                if close is not None:cleanups.append(close)
                for work in self.jobs.values():
                    io=getattr(work.runtime,'standing_io',None)
                    if io is not None:cleanups.append(io.close)
                for cleanup in cleanups:
                    try:cleanup()
                    except BaseException as error:self.shutdown_errors.append(error)
                if retained:
                    if self.shutdown_errors:
                        try:purchase.close()
                        except BaseException as error:self.shutdown_errors.append(error)
                    else:
                        try:published=handover.publish(purchase,self.thread)
                        except BaseException as error:
                            self.shutdown_errors.append(error)
                            try:purchase.close()
                            except BaseException as cleanup_error:self.shutdown_errors.append(cleanup_error)
                        else:
                            # Final application close may race publication. A
                            # refused transfer leaves cleanup with this owner.
                            if published is False:
                                try:purchase.close()
                                except BaseException as error:self.shutdown_errors.append(error)
            pending_cleanup=getattr(self.runtime_factory,'close_pending',None)
            if pending_cleanup is not None:
                try:pending_cleanup()
                except BaseException as error:self.shutdown_errors.append(error)

    def close(self):
        super().close()
        errors=([self.owner_failure] if self.owner_failure is not None else [])+self.shutdown_errors
        if errors:raise RuntimeError('STANDING_EXECUTION_OWNER_FAILED: '+'; '.join(map(str,errors))) from errors[0]

    def tick(self):
        if self.stop.is_set():
            return []
        # Keep direct diagnostics and the background loop from driving one Work
        # concurrently within the owning Services instance.
        if self.thread.ident is not None and self.thread.ident != get_ident():
            return []
        if not self.tick_lock.acquire(blocking=False):
            return []
        try:
            if self.managed is None:
                managed = self.runtime_factory(self.kernel)
                if managed.kernel is not self.kernel:
                    raise ValueError('STANDING_EXECUTION_KERNEL_MISMATCH')
                self.managed = managed
                # Attachment may block while close requests cancellation. Keep
                # ownership for run()'s finally cleanup, but start no traversal.
                if self.stop.is_set():
                    return []
            if getattr(self,'purchase',None) is None:
                managed=self.managed
                handover=getattr(managed,'services_purchase_handover',None)
                if handover is not None:
                    purchase=handover.claim(managed)
                    if purchase is not None:self.purchase=purchase
            if self.rpc('operator', 'domain')['mode'] not in ('SERVING', 'RECOVERY_ONLY'):
                return []
            if self.stop.is_set():
                return []
            page = self.rpc('operator', 'standing-dispatches', dict(
                mandateRef=self.mandate, afterSequence=self.after_sequence, limit=str(self.page_size)))
            if self.stop.is_set():
                return []
            results = []
            queued = OrderedDict((key, dict(messageId=key)) for key in self.jobs if key not in self.completed)
            for original in page['messages']:
                queued[original['messageId']] = original
            for message in queued.values():
                if self.stop.is_set():
                    break
                try:
                    work = self.jobs.get(message['messageId'])
                    if work is None:
                        if len(self.jobs)>=self.max_jobs:
                            retired=next((key for key in self.jobs if key in self.completed),None)
                            if retired is None:
                                results.append(dict(messageId=message['messageId'],state='WAIT_OWNER_CAPACITY'));continue
                            self.jobs.pop(retired);self.completed.discard(retired)
                        kind=StandingRiskWork
                        if getattr(self.managed,'phased_standing',False):
                            from phased_standing import PhasedStandingWork
                            kind=PhasedStandingWork
                        work = kind(self.managed, message, self.source_scope, self.selection)
                        self.jobs[message['messageId']] = work
                    before=getattr(work,'phase',None)
                    receipt = work.advance_one(self.model, self.inventory_db)
                    after=getattr(work,'phase',None)
                    if before!=after:
                        from time import monotonic
                        self.phase_trace.append(dict(messageId=message['messageId'],before=before,after=after,at=monotonic()))
                        self.phase_trace=self.phase_trace[-4096:]
                    result = dict(messageId=message['messageId'], state='WAITING')
                    if receipt is not None:
                        result.update(state='TERMINAL_DISPOSITION' if after=='ASSET_DISPOSED' else 'CANDIDATE', receipt=receipt)
                        self.completed.add(message['messageId'])
                    results.append(result)
                    self.last_errors.pop(message['messageId'],None)
                except (OSError, RuntimeError) as error:
                    # A pending lease or missing original cannot starve other
                    # admitted Work. The next traversal retries this same item.
                    results.append(dict(messageId=message['messageId'], state='WAIT_ERROR', error=str(error)))
                    import traceback
                    self.last_error_trace=traceback.format_exc()
                    if self.last_errors.get(message['messageId'])!=str(error):
                        LOG.warning('Standing Work %s waits on original: %s', message['messageId'], error)
                    self.last_errors[message['messageId']]=str(error)
            if not self.stop.is_set() and getattr(self.managed,'phased_standing',False):
                from services_purchase import advance_purchase
                advance_purchase(self)
            self.after_sequence = page['afterSequence'] if len(page['messages']) == self.page_size else '0'
            self.last_results = results
            return results
        finally:
            self.tick_lock.release()
