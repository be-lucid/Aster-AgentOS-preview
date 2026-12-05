"""Independent deterministic R5 review over the registered inventory source."""

from contextlib import closing
from hashlib import sha256
import logging
from pathlib import Path
import sqlite3
from threading import Event, Thread
from uuid import uuid4

from kernel_client import canonical, extension_wire


LOG = logging.getLogger(__name__)


def evaluate(report, inventory_db):
    with closing(sqlite3.connect(Path(inventory_db).resolve().as_uri() + '?mode=ro', uri=True, timeout=1)) as source:
        original = source.execute('SELECT event,version,quantity FROM inventory ORDER BY version DESC LIMIT 1').fetchone()
    if original is None or not (isinstance(original[0], str) and isinstance(original[1], int)
                                and isinstance(original[2], int) and min(original[1:]) >= 0):
        verdict = 'Unknown'
        original = None
    else:
        event, version, quantity = original
        expected = {'inventoryEvent':event, 'inventoryVersion':str(version), 'demand':'15',
                    'shortfall':str(max(0, 15-quantity)), 'supplier':'SUP-01', 'sku':'SKU-01',
                    'supplierStatement':'S1:20', 'nextOwner':'risk-owner'}
        good = all(report.get(key) == value for key, value in expected.items())
        verdict = 'Pass' if good and 'unverified' in report.get('uncertainty', '').lower() else 'Fail'
        original = list(original)
    digest = sha256(canonical(report)).hexdigest()
    evidence = sha256(canonical([original, digest, verdict])).hexdigest()
    return {'reportDigest':digest, 'verdict':verdict, 'evidence':evidence, 'source':original}


class RiskReviewService:
    def __init__(self, rpc, work_ref, domain_ref, deadline, inventory_db):
        self.rpc = rpc
        self.work = work_ref
        self.domain = domain_ref
        self.deadline = deadline
        self.inventory_db = inventory_db
        self.stop = Event()
        self.thread = Thread(target=self._run, name='risk-review', daemon=True)

    def start(self):
        self.thread.start()

    def close(self):
        self.stop.set()
        self.thread.join(timeout=5)
        if self.thread.is_alive():
            raise RuntimeError('RISK_REVIEW_SHUTDOWN_TIMEOUT')

    def _run(self):
        last_error = None
        while not self.stop.is_set():
            try:
                self.tick()
                last_error = None
            except (OSError, RuntimeError, sqlite3.Error) as error:
                if str(error) != last_error:
                    LOG.warning('R5 review waiting: %s', error)
                last_error = str(error)
            self.stop.wait(0.25)

    def tick(self):
        domain = self.rpc('domain')
        mode = domain['mode']
        if mode not in ('SERVING', 'RECOVERY_ONLY'):
            return None
        head = self.rpc('risk-review-head', {'work':self.work['objectId']})
        wait = head.get('verificationWait')
        if mode == 'RECOVERY_ONLY' and not wait:
            return None
        progress = head['progressReview'] if mode == 'SERVING' else None
        if progress is not None:
            review = evaluate(progress['report'], self.inventory_db)
            if review['verdict'] != 'Pass':
                return None
            payload = {'operation':'Settle', 'round':progress['round'], 'epoch':progress['epoch']}
        elif head['report'] is not None and (head['verification'] is None or wait):
            review = evaluate(head['report'], self.inventory_db)
            if review['reportDigest'] != head['reportDigest']:
                raise RuntimeError('RISK_REPORT_DIGEST_MISMATCH')
            payload = {key: review[key] for key in ('reportDigest', 'verdict', 'evidence')}
            payload['operation'] = 'Verify'
            if wait:
                if review['verdict'] == 'Unknown':
                    return None
                payload['resolvesMissingEvidence'] = wait['evidence']
        else:
            return None
        versions = {'domain':{'ref':self.domain,'revision':domain['revision']},
                    'risk':{'ref':self.work,'revision':head['riskRevision']}}
        command = extension_wire('r5-review-' + uuid4().hex, 'RiskReview', 'risk-s1-1',
                                 self.work, payload, versions, self.deadline)
        return self.rpc('submit', {'command':command})
