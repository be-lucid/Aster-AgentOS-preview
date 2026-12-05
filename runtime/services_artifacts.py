"""Bounded, read-only witnesses of explicitly installed shared artifact bytes."""
from contextlib import closing
import json,re,sqlite3
from pathlib import Path
from artifacts import content_digest
from kernel_client import ref


class ArtifactReader:
    def __init__(self,root,names):
        self.root=Path(root).resolve();self.names=tuple(names)
        if len(self.names)>16 or len(set(self.names))!=len(self.names) or any(not isinstance(n,str) or not n for n in self.names):raise ValueError('SERVICES_ARTIFACT_ALLOWLIST')
    def __call__(self):
        database=self.root/'content.db'
        if not self.names or not database.is_file():return {}
        result={}
        # Last-writer WAL teardown can briefly exclude a fresh reader during
        # owner cleanup. Spend at most the SQLite 50 ms busy budget on the
        # original read; never substitute empty/cached witnesses on failure.
        # B still checks the original absolute authorization deadlines.
        with closing(sqlite3.connect(database.as_uri()+'?mode=ro',uri=True,timeout=.05)) as db:
            for name in self.names:
                row=db.execute('SELECT descriptor,work,purpose FROM content WHERE id=?',(name,)).fetchone()
                if row is None:continue
                descriptor=json.loads(row[0]);identity=descriptor.get('digest',{}).get('hex','')
                if descriptor.get('ref')!=ref(name) or not re.fullmatch('[0-9a-f]{64}',identity):raise RuntimeError('SERVICES_ARTIFACT_ORIGINAL_SCOPE')
                path=self.root/identity
                if not path.resolve().is_relative_to(self.root):raise RuntimeError('SERVICES_ARTIFACT_ORIGINAL_SCOPE')
                available=path.is_file() and path.stat().st_size<=1024*1024 and content_digest(path.read_bytes())==descriptor['digest']
                result[name]=dict(artifactRef=descriptor,workRef=ref(row[1]),purpose=row[2],available=available)
        return result
