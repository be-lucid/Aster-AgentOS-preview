# Official agent_runtime input

This preview uses unmodified Python source from the official GitCode repository `openJiuwen/agent-solution`, commit `6ebb17e8f58ea8da98faa81f8c039aa57c67f972`, subtree `common/agent-runtime-ext-python/agent_runtime`. It does not reconstruct the historical C67 runtime differences. Original notices and Apache-2.0 license remain applicable.

In a fresh independent checkout:

```powershell
git clone https://gitcode.com/openJiuwen/agent-solution.git .local-build/upstream-agent-solution
git -C .local-build/upstream-agent-solution checkout --detach 6ebb17e8f58ea8da98faa81f8c039aa57c67f972
python -B tools/reconstruct_agent_runtime.py --source .local-build/upstream-agent-solution/common/agent-runtime-ext-python/agent_runtime --out .local-build/official-agent-runtime
python -B tools/prepare_agent_runtime_package.py --source .local-build/official-agent-runtime --checkout .local-build/upstream-agent-solution --out .local-build/runtime-package
```

The first helper normalizes LF and checks all 566 official Python file digests without a historical patch. The second verifies upstream packaging metadata and supplies its checked README at the otherwise missing `agent_runtime/README.md` path. It does not modify Python source or change the upstream package-exclusion list.

Install the 172-entry `requirements/openjiuwen-runtime-win-py312.lock` into a separate CPython 3.12 environment, then build/install this local package with a trusted setuptools and wheel toolchain. Run `pip check`. Apply the two openJiuwen SDK patches to a separate verified development copy as described in [BUILD.md](../../docs/BUILD.md).

The upstream wheel excludes 30 Python files under `bootstrap/legacy_compat`; it contains 536 Python files. Current Worker imports use `AgentCoreHandler`, not the legacy bootstrap. The legacy cache-wiring entry imports an excluded module and is outside this preview's supported path. SDK installation is separate from a protected managed installation and does not establish production qualification.
