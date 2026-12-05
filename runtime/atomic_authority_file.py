"""Expose a completed authority file with exclusive final-name publication.

The Host owns this directory. A private, same-directory pending file is closed
and flushed before publishing its bytes at the final name. On Windows rename
rejects an existing destination; other platforms use an exclusive hard link.
Readers and signature checks retain the original JSON
protocol; no incomplete final file needs to be accepted or retried as valid.
"""
from pathlib import Path
import os,secrets

def publish_new(path,raw):
    path=Path(path);pending=path.with_name('.'+path.name+'.pending-'+secrets.token_hex(16));created=False;moved=False
    try:
        with pending.open('xb') as out:
            created=True;out.write(raw);out.flush();os.fsync(out.fileno())
        if os.name=='nt':os.rename(pending,path);moved=True
        else:os.link(pending,path)
    finally:
        if created and not moved:pending.unlink()
