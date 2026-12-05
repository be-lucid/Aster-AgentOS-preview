# Aster AgentOS source preview v0.1.0

[中文](README.zh-CN.md) · [User guide](docs/USER-GUIDE.md) · [Build](docs/BUILD.md) · [Architecture](docs/ARCHITECTURE.md)

AgentOS connects durable work identities with authority, execution, results and unresolved responsibility. This developer preview contains the C67 Rust kernel, Python orchestration, contracts, tests and SDK integration source. Project code is Apache-2.0; see [third-party notices](THIRD_PARTY_NOTICES.md).

From the extracted directory, using Windows PowerShell and Python 3.12:

```powershell
python -B verify_candidate.py
python -B examples/offline_report.py
python -B -m unittest discover -s tests/migration -v
```

Expect a successful inventory check, `REPORT_ONLY` with `totalMinor` equal to `60`, and tests ending in `OK`. Each command must exit 0. The example uses synthetic data, requires no network or credentials, and starts no Host or Worker.

Managed Workers require a separate build, SDK images, private ACLs, installation manifests and B admission. This source archive contains no prebuilt binaries, SDK images, wheels, credentials or business state. See [scope and limitations](REVIEW-STATUS.md).
