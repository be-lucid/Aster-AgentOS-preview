"""Lifecycle only: callers retain their original RPC roles and durable state."""
from logging import getLogger
from math import isfinite
import sqlite3
from threading import Event, Lock, Thread

LOG = getLogger(__name__)


class BackgroundService:
    def __init__(self, name, poll_interval):
        if not isfinite(poll_interval) or poll_interval <= 0:
            raise ValueError('INVALID_BACKGROUND_SERVICE_INTERVAL')
        self.poll_interval = poll_interval
        self.stop = Event()
        self.tick_lock = Lock()
        self.thread = Thread(target=self.run, name=name, daemon=True)

    def start(self):
        if self.stop.is_set():
            raise RuntimeError('BACKGROUND_SERVICE_CLOSED:' + self.thread.name)
        self.thread.start()

    def close(self):
        self.stop.set()
        if self.thread.ident is not None:
            self.thread.join(timeout=5)
        if self.thread.is_alive():
            raise RuntimeError('BACKGROUND_SERVICE_SHUTDOWN_TIMEOUT:' + self.thread.name)

    def run(self):
        last_error = None
        while not self.stop.is_set():
            try:
                self.tick()
                last_error = None
            except (OSError, RuntimeError, sqlite3.Error) as error:
                if str(error) != last_error:
                    LOG.warning('%s waits on original state: %s', self.thread.name, error)
                last_error = str(error)
            self.stop.wait(self.poll_interval)
