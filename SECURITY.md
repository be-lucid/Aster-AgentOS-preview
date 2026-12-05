# Security policy

This is a developer source preview. Use synthetic data and isolated development state. Do not place credentials or sensitive business information in examples, public issues or logs shared publicly.

For a hosted GitHub repository, use **Security → Advisories → Report a vulnerability**. The repository administrator must enable **Settings → Security and quality → Advanced Security → Private vulnerability reporting** before publishing. See [GitHub's instructions](https://docs.github.com/en/code-security/how-tos/report-and-fix-vulnerabilities/configure-vulnerability-reporting/configure-for-a-repository). If the private reporting button is unavailable, do not open a public issue containing exploit details; request a private reporting channel from the maintainer without disclosing those details. The source archive itself does not provide a reporting endpoint.

The Rust lock includes `curve25519-dalek 4.1.3`. RUSTSEC-2026-0620 concerns its conditional nightly AVX-512 backend. Use stable Rust and do not enable the affected nightly/AVX-512 override. Advisory: https://rustsec.org/advisories/RUSTSEC-2026-0620.html. This constraint addresses that recorded condition and is not a complete dependency security guarantee.

The archive contains no SDK images or dependency binaries. Historical images are not cleared for redistribution; independently build and assess dependencies before real-provider use. Preserve unknown external effects and original request responsibility during recovery. See [known limitations](REVIEW-STATUS.md).
