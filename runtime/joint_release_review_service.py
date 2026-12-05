"""Discover original release controls read-only; B owns review and escalation.

This private Host service cannot create D/Supervisor witnesses, approve a
replacement, roll back a release, or renew an original review deadline.
"""
from contextlib import closing
from logging import getLogger
from pathlib import Path
import json
import sqlite3
from background_service import BackgroundService

LOG = getLogger(__name__)


class JointReleaseReviewConfig:
    def __init__(self, tenant, domain, principal, *, role='release', page_size=16, poll_interval=0.125):
        self.tenant, self.domain, self.principal = tenant, domain, principal
        self.role = role
        self.options = dict(page_size=page_size, poll_interval=poll_interval)

    def validate(self, permissions, principals):
        if 'asset.release.read' not in permissions.get(self.role, ()):
            raise ValueError('JOINT_REVIEW_ROLE_REQUIRED')
        if principals.get(self.role) != self.principal:
            raise ValueError('JOINT_REVIEW_PRINCIPAL_MISMATCH')

    def create(self, kernel):
        scope = json.loads(kernel.config.read_text(encoding='utf-8'))
        if (scope['tenant'], scope['domain']) != (self.tenant, self.domain):
            raise ValueError('JOINT_REVIEW_KERNEL_SCOPE_MISMATCH')
        return JointReleaseReviewService(kernel.database, kernel.rpc, self.tenant, self.domain,
                                         self.principal, role=self.role, **self.options)


class JointReleaseReviewService(BackgroundService):
    def __init__(self, database, rpc, tenant, domain, principal, *, role='release', page_size=16,
                 poll_interval=0.125):
        if not 1 <= page_size <= 16 or poll_interval <= 0 or not all((tenant, domain, principal, role)):
            raise ValueError('INVALID_JOINT_REVIEW_CONFIGURATION')
        super().__init__('joint-release-review', poll_interval)
        self.database = Path(database).resolve()
        self.rpc = rpc
        self.tenant, self.domain, self.principal = tenant, domain, principal
        self.role = role
        self.page_size = page_size
        self.after = None

    def controls(self):
        # Discovery is not authority: B rechecks the original control's owner,
        # clock, scan cursor and witnesses on every review RPC.
        query = ('SELECT control_id,review_at,owner_id,escalation_id FROM joint_release_controls '
                 'WHERE tenant_id=? AND domain_id=? AND (owner_id=? OR escalation_id=?)')
        parameters = [self.tenant, self.domain, self.principal, self.principal]
        if self.after is not None:
            query += ' AND (review_at,control_id)>(?,?)'
            parameters.extend(self.after)
        query += ' ORDER BY review_at,control_id LIMIT ?'
        parameters.append(self.page_size)
        with closing(sqlite3.connect(self.database.as_uri()+'?mode=ro', uri=True, timeout=1)) as db:
            return db.execute(query, parameters).fetchall()

    def review(self, control, deadline, owner, escalation, after=None):
        args = dict(control=control)
        if after is not None:
            args['scanAfter'] = after
        result = self.rpc(self.role, 'joint-release-review', args)
        expected = dict(tenantId=self.tenant, authorityDomain=self.domain, objectId=control)
        if result['controlRef'] != expected:
            raise RuntimeError('JOINT_REVIEW_ORIGINAL_CONTROL_MISMATCH')
        owner_ref = dict(expected, objectId=owner)
        escalation_ref = dict(expected, objectId=escalation)
        if (result['nextReviewAt'] != deadline or result['ownerRef'] != owner_ref
                or result['escalationRoleRef'] != escalation_ref):
            raise RuntimeError('JOINT_REVIEW_ORIGINAL_TERMS_MISMATCH')
        return result

    def tick(self):
        if not self.tick_lock.acquire(blocking=False):
            return []
        try:
            if self.rpc(self.role, 'domain')['mode'] not in ('SERVING', 'RECOVERY_ONLY'):
                return []
            controls = self.controls()
            results = []
            for control, deadline, owner, escalation in controls:
                if self.stop.is_set():
                    break
                try:
                    result = self.review(control, deadline, owner, escalation)
                    scan = result.get('scan')
                    if scan is not None and int(scan['scanned']) < int(scan['total']):
                        # One bounded page, using B's current head rather than a
                        # locally reconstructed progress or replacement control.
                        result = self.review(control, deadline, owner, escalation, scan['scanned'])
                    results.append(result)
                except (OSError, RuntimeError) as error:
                    results.append(dict(control=control, state='WAIT_ERROR', error=str(error)))
                    LOG.warning('Joint control %s waits: %s', control, error)
            self.after = (controls[-1][1], controls[-1][0]) if len(controls) == self.page_size else None
            return results
        finally:
            self.tick_lock.release()
