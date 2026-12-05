# AgentOS-DEMO C67：源码开发预览版

[English](README.md) · [用户手册](docs/USER-GUIDE.md) · [构建](docs/BUILD.md) · [架构](docs/ARCHITECTURE.md)

AgentOS 用持久的工作身份连接授权、执行、成果和未决责任。这个预览版提供候选 67 的 Rust 内核、Python 编排、契约、测试及 SDK 适配源码，供开发者阅读和实验。项目代码采用 Apache-2.0，第三方材料见 [许可声明](THIRD_PARTY_NOTICES.md)。

在 Windows PowerShell、Python 3.12 下进入解压后的目录：

```powershell
python -B verify_candidate.py
python -B examples/offline_report.py
python -B -m unittest discover -s tests/migration -v
```

清单检查应成功；示例输出 `REPORT_ONLY`、`totalMinor` 为 `60`；测试应以 `OK` 结束。每条命令退出码应为 0。示例无需网络或密钥，使用合成数据，不启动 Host 或 Worker。

真实 Worker 还需要独立构建、SDK、私有 ACL、安装清单及 B 准入配置；请按[用户手册](docs/USER-GUIDE.md)选择后续步骤。包内不含预编译程序、SDK 镜像、wheel、凭据或业务状态。已知恢复与时延限制见[版本范围](REVIEW-STATUS.md)。
