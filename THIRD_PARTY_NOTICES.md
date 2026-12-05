# Third-party notices for this source archive

Project code is licensed under Apache-2.0 by its author. This does not relicense third-party material.

Seven compatibility patches modify openJiuwen 0.1.19 and AgentScope 2.0.11 source excerpts. Their paths and before/after digests are in `adapters/sdk-patches/PATCHES.json`. Original source notices and the inspected distribution licenses are retained in `third_party/openjiuwen-LICENSE.txt` and `third_party/agentscope-LICENSE.txt`, including AgentScope's component notices. No SDK wheel or image is bundled.

The optional `agent_runtime` input is the unmodified official GitCode `openJiuwen/agent-solution` subtree at commit `6ebb17e8f58ea8da98faa81f8c039aa57c67f972`. The upstream Apache-2.0 license is in `third_party/openjiuwen-agent-solution-LICENSE.txt`. This archive ships digests and preparation code, not that runtime source tree or historical local patches. The preparation tool also supplies the checked upstream README at the path declared by upstream packaging; Python source remains unmodified. Upstream notices remain applicable to independently obtained source.

`runtime/worker_tempdir.py` adapts the CPython 3.12 `tempfile` temporary-directory selection logic. The Python Software Foundation License and copyright notices for the Python 3.12.10 reference are retained in `third_party/cpython-3.12.10-LICENSE.txt`. The adaptation changes handling of Windows delete-access denial, rejects unsupported Python/private-API versions and installs the probe only for the Worker; it is not the unmodified CPython module. CPython source: https://github.com/python/cpython/blob/v3.12.10/Lib/tempfile.py.

`Cargo.lock` and the files in `third_party/` record Rust dependency versions, declared licenses and source checksums. They are not a binary bill of materials. No vendor crates, SQLite amalgamation, Windows import libraries or linked binary are distributed in this archive. SQLite's Rust wrapper and underlying SQLite code have distinct licensing records.

Python lockfiles describe independently obtained wheels. They are not included here. Optional dependencies include multiple-license and MPL components; a dependency's top-level license does not settle obligations for every bundled native component. In particular, independently distributing PDFium, RocksDB or Windows import libraries requires review of the actual artifacts and their notices. Historical SDK images are excluded.

Preserve the original licenses and applicable notices when obtaining, modifying or redistributing dependencies. This source-only review does not clear future SDK-image or binary releases.
