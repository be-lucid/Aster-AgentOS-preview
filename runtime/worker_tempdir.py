"""CPython 3.12 probe compatibility: delete denial is not a name collision.

Preserve directory usability checks and failures. No path or ACL is changed.
Reference: https://github.com/python/cpython/blob/3.12/Lib/tempfile.py
"""
import errno,sys

def default_tempdir(module):
    os=module._os;names=module._RandomNameSequence();directories=module._candidate_tempdir_list();delete_denied=set()
    for directory in directories:
        if directory!=os.curdir:directory=os.path.abspath(directory)
        normalized=os.path.normcase(directory)
        if normalized in delete_denied:continue
        for attempt in range(100):
            filename=os.path.join(directory,next(names));deleting=False
            try:
                fd=os.open(filename,module._bin_openflags,0o600)
                try:
                    try:os.write(fd,b'blat')
                    finally:os.close(fd)
                finally:
                    deleting=True;os.unlink(filename);deleting=False
                return directory
            except FileExistsError:continue
            except PermissionError as error:
                if deleting and os.name=='nt' and getattr(error,'winerror',None)==5:
                    delete_denied.add(normalized);break
                if os.name=='nt' and os.path.isdir(directory) and os.access(directory,os.W_OK):continue
                break
            except OSError:break
    raise FileNotFoundError(errno.ENOENT,'No usable temporary directory found in %s'%directories)

def install_tempdir_probe(module):
    if sys.version_info[:2]!=(3,12) or module.__name__!='tempfile' or module._os.name!='nt':
        raise RuntimeError('WORKER_TEMP_PROBE_PRIVATE_ABI_UNSUPPORTED')
    original=module._get_default_tempdir
    if original.__name__!='_get_default_tempdir' or original.__module__!='tempfile':raise RuntimeError('WORKER_TEMP_PROBE_ALREADY_WRAPPED')
    def probe():return default_tempdir(module)
    module._get_default_tempdir=probe
    return original
