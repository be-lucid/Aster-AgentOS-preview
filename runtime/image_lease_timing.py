"""Bounded diagnostics only; never caches, verifies, leases, or authorizes bytes."""
from contextlib import contextmanager
from copy import deepcopy
from math import ceil
from threading import Lock
from time import perf_counter_ns

PHASES=frozenset(('image.acquire_total','image.expected_index','image.namespace_walk','image.snapshot_digest','image.close_total',
                 'image.identity_total','image.pool_wait','file.open_handle','file.final_path',
                 'file.open_reader','file.hash_content','file.close_reader','file.close_lease','file.hold_total',
                 'capabilities.verify_total','capabilities.describe_total','lease.lookup','lease.live_check'))


class ImageLeaseTimings:
    def __init__(self,run_id,*,sample_limit=8,image_limit=8,quantile_limit=32768,clock=perf_counter_ns):
        if not isinstance(run_id,str) or not 1<=len(run_id)<=128 or not 0<=sample_limit<=32 or not 1<=image_limit<=16:
            raise ValueError('IMAGE_TIMING_CONFIGURATION')
        self.run_id,self.sample_limit,self.image_limit=run_id,sample_limit,image_limit
        if type(quantile_limit) is not int or not 1<=quantile_limit<=65536:
            raise ValueError('IMAGE_TIMING_QUANTILE_LIMIT')
        self.quantile_limit=quantile_limit
        self.clock=clock;self.started=clock();self.lock=Lock();self.images={};self.active=0;self.peak=0

    @contextmanager
    def span(self,image,phase,*,byte_count=0,relative_file=None):
        if (not isinstance(image,str) or not 1<=len(image)<=512 or phase not in PHASES
                or type(byte_count) is not int or byte_count<0
                or relative_file is not None and (not isinstance(relative_file,str) or len(relative_file)>1024)):
            raise ValueError('IMAGE_TIMING_PHASE_OR_METADATA')
        with self.lock:
            if image not in self.images and len(self.images)>=self.image_limit:
                raise ValueError('IMAGE_TIMING_IMAGE_LIMIT')
            phases=self.images.setdefault(image,{})
            phases.setdefault(phase,dict(calls=0,bytes=0,errors=0,workerNanoseconds=0,maxNanoseconds=0,slowSamples=[],_durations=[]))
            self.active+=1;self.peak=max(self.peak,self.active)
        started=self.clock();error_type=None
        try:
            yield
        except BaseException as error:
            error_type=type(error).__name__
            raise
        finally:
            elapsed=max(0,self.clock()-started)
            with self.lock:
                self.active-=1
            self.record(image,phase,elapsed,byte_count=byte_count,relative_file=relative_file,error_type=error_type)

    def record(self,image,phase,elapsed_ns,*,byte_count=0,relative_file=None,error_type=None):
        """Observe a completed operation; the observer never calls it itself."""
        if phase not in PHASES or type(elapsed_ns) is not int or elapsed_ns<0 or type(byte_count) is not int or byte_count<0:
            raise ValueError('IMAGE_TIMING_PHASE_OR_METADATA')
        with self.lock:
            if image not in self.images and len(self.images)>=self.image_limit:
                raise ValueError('IMAGE_TIMING_IMAGE_LIMIT')
            row=self.images.setdefault(image,{}).setdefault(phase,dict(calls=0,bytes=0,errors=0,workerNanoseconds=0,maxNanoseconds=0,slowSamples=[],_durations=[]))
            row['calls']+=1;row['bytes']+=byte_count;row['errors']+=int(error_type is not None)
            row['workerNanoseconds']+=elapsed_ns;row['maxNanoseconds']=max(row['maxNanoseconds'],elapsed_ns)
            if len(row['_durations'])<self.quantile_limit:row['_durations'].append(elapsed_ns)
            if self.sample_limit:
                row['slowSamples'].append(dict(nanoseconds=elapsed_ns,relativeFile=relative_file,errorType=error_type))
                row['slowSamples'].sort(key=lambda sample:sample['nanoseconds'],reverse=True)
                del row['slowSamples'][self.sample_limit:]

    def measure(self,image,phase,operation,**metadata):
        with self.span(image,phase,**metadata):
            return operation()

    def snapshot(self):
        elapsed=max(0,self.clock()-self.started)
        with self.lock:
            images=deepcopy(self.images)
            for phases in images.values():
                for row in phases.values():
                    durations=sorted(row.pop('_durations'))
                    complete=len(durations)==row['calls']
                    row.update(p50Nanoseconds=durations[ceil(len(durations)*0.5)-1] if complete and durations else None,
                               p95Nanoseconds=durations[ceil(len(durations)*0.95)-1] if complete and durations else None,
                               percentileStatus='EXACT_ALL_OBSERVATIONS' if complete else 'MISSING_BOUNDED_QUANTILE_LIMIT_EXCEEDED')
            return dict(version='image-lease-timing/1',runId=self.run_id,elapsedNanoseconds=elapsed,
                        images=images,activeSpans=self.active,peakActiveSpans=self.peak,
                        aggregation='INCLUSIVE_WORKER_SUMS_ARE_NOT_CRITICAL_PATH_OR_WALL_ELAPSED',
                        authorizationMeaning='NONE_DIAGNOSTICS_ONLY',cachePolicy='NO_CACHE_OR_VALIDATION_BYPASS_IMPLEMENTED')
