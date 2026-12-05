# Architecture overview

AgentOS associates ongoing work with authority, execution and evidence. The authority kernel maintains local durable state and decisions; Services organize work, Runtime selects execution and the Host routes commands. Distinct components own authorization, egress and source effects; a local commit alone does not prove an external effect.

- `src/`: Rust authority, storage, protocol and host components.
- `runtime/`: Python orchestration, adapters and process management.
- `contracts/`: message schemas, SQL and test vectors.
- `clients/`: Python protocol and client helpers.
- `adapters/sdk-patches/`: seven C67 compatibility patches; no SDK image is included.
- `examples/`: deterministic offline scripted example, not a Worker.

The code is a development migration and is not a qualified production installation. See [known limitations](../REVIEW-STATUS.md) and [build instructions](BUILD.md).
