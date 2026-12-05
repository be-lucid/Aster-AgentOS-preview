# C67 SDK compatibility patches

These seven local patches affect two openJiuwen 0.1.19 files and five AgentScope 2.0.11 files. Both inspected C67 installed distributions contain Apache 2.0 license texts. See the unmodified license files in `../../third_party/` and the patch headers for changed paths. Patch digests and before/after installed bytes are recorded in `PATCHES.json`.

No SDK distribution is bundled. These patches are not needed by the offline synthetic example. Applying them requires the exact verified source versions and independent review of applicable upstream notices, copyright and redistribution terms. Their local byte match does not establish end-to-end SDK compatibility.

Use `python -B tools/apply_c67_sdk_patches.py --engine <openjiuwen|agentscope> --image-root <local-copy>` after acquiring an authorized exact version. The image must be under `.local-build`; this checks original and resulting digests. See [build instructions](../../docs/BUILD.md).

The verified wheel extractor is `tools/extract_c67_sdk_wheel.py`; openJiuwen requires the explicit pinned LF-to-CRLF conversion described in the build guide before patching.
