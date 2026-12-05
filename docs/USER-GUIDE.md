# 用户手册

[快速开始](../README.zh-CN.md) · [English quick start](../README.md) · [构建说明](BUILD.md)

## 选择你的入口

| 目标 | 操作 | 成功意味着什么 |
|---|---|---|
| 第一次使用 | 执行 README 的三个 Python 命令 | 文件完整、离线合成示例及包内 Python 测试通过 |
| 理解系统 | 阅读[架构](ARCHITECTURE.md)，从 `src/host.rs`、`src/storage.rs` 和 `runtime/managed.py` 跟踪请求 | 找到提交、执行和核对原结果的边界 |
| 修改 Rust | 按[构建说明](BUILD.md)配置 Windows GNU 工具链与锁定依赖 | 对选定源码运行本地测试；不自动授予执行资格 |
| 准备 SDK | 按构建说明校验官方 wheel、应用补丁，准备固定官方运行时 | 得到独立开发输入；还需安装、权限与受管验证 |
| 排查 Worker | 先读[下面的排错步骤](#worker-排错) | 区分准入拒绝、启动失败、SDK 导入失败和清理未决 |

## 离线示例

`examples/offline_report.py` 从 `fixtures/native-baseline` 读取合成费用数据，结果总额为 60 个测试单位，结论为 `REPORT_ONLY`。修改示例数据前保留原件，并重新生成对应的测试预期和清单。这个示例不调用模型、不下单、不启动服务，也不验证真实业务权限。

若 Python 不存在，先修正命令解析或使用 Python 3.12 的绝对路径。若清单报文件变化，先核对原压缩包和摘要；不要为消除错误直接改清单。若测试失败，保留失败用例、完整异常和退出码。命令均在解压根目录执行。

## 从源码到受管运行

源码包、SDK 包安装、镜像摘要、受保护安装、B 准入和 Worker 退出清理是不同步骤。不要把 `pip check` 或 `cargo test` 成功解释为完整安装成功。当前没有面向最终用户的一键安装器；完整装配仍面向了解 Windows ACL 和本项目契约的开发者。

B 在创建和恢复线程前分别检查当前启动授权；Supervisor 用独立 AppContainer 和 Job 管理进程树。Worker 只有自己的工作目录和只读 SDK，模型和工具请求经 Host 路由。无凭据 SDK 冒烟成功仅证明相应导入路径，不证明真实提供商、费用终局或生产安全。

每个 Worker 使用新的私有非交互窗口站和桌面。其 ACL 只允许可信启动者和该 Worker SID，Worker 无权修改 DACL 或所有者；启动时显式指定桌面，不开放宿主交互桌面。AppContainer 能力、B 守卫、Job 和网络限制仍分别有效。

## Worker 排错

1. 先核对所用安装清单、后端摘要、SDK 摘要和当前状态根。保留数据库、回执和未决请求身份。
2. 若没有创建 PID，查看 B 准入拒绝或私有 OS 回执的 `error` 与 `probe`；不要跳过检查强行启动。
3. 若创建后立即退出，查看 Worker 事件、启动计时和进程退出码。`worker-error` 与正常 `native-loaded` 是不同结果；单有 `booted` 不算 SDK 加载通过。
4. 在 SYSTEM 会话 0 中出现 `_ctypes` 的 DLL 初始化错误时，核对后端是否包含私有桌面修复。只验证文件可读、延迟导入或普通进程通过不足以排除桌面访问问题。不要向共享桌面或全部 AppContainer 授权。
5. 停止后分别核对 `jobZeroActive` 和 `cleanupComplete`，以及原 B 启动守卫记录；进程退出不等于清理完成或业务没有发生。

`tools/probe_c67_managed_worker.py` 面向开发阶段安装收据，验证真实 B 的创建/恢复检查、SDK 加载、无凭据事件和清理；它不负责安装。`tools/probe_worker_desktop.c` 是独立合成原生回归，检查 `_ctypes` 加载、其他 Worker 窗口站访问被拒和 DACL/所有者修改被拒；编译与操作条件见构建说明。

### 检查结果的顺序

先运行离线示例，确认源码包可读；再分别准备两个 SDK 和官方运行时。构建说明中的 wheel 提取和补丁操作只写入 `.local-build` 的开发副本，不会把 SDK 安装成可运行服务。SDK 准备完成后仍需要可信环境中的安装清单、受保护状态根、匹配的原生后端及 B 授权。当前源码包没有自动完成这些步骤的安装器，也没有一个可由普通用户复制执行的完整产品安装命令；不要将 SDK 虚拟环境当成受管安装。

为已有开发安装排错时，先核对该安装收据及其根目录与状态根，再由可信管理员按 `python -B tools/probe_c67_managed_worker.py --help` 查看探针参数。该探针会创建受管进程并写入安装内的合成测试状态；只对专用开发安装使用。保存输出和收据，分别检查 `booted`、`native-loaded`、进程退出码、`jobZeroActive` 和 `cleanupComplete`。若任何一步失败或超时，应保留日志和状态供分析，勿将已有工作请求替换为新请求。

## 未知结果与恢复

外部响应丢失时，保持原 Action、Attempt 和原查询身份，保留在途占用、费用和责任人。沿原身份核对，不以超时认定失败、不创建替代业务来掩盖未决状态。`RECOVERY_ONLY` 只允许对应入口定义的恢复操作。

产品自动管理进程冷恢复、跨登录会话恢复、全路径旧 sender 代际围栏及历史并行清理超时根因修复仍是已知限制。强 F03 仍要求截止原子强制或硬时延上界，尚未验收。适用范围和其他限制见[版本状态](../REVIEW-STATUS.md)。

## 运行时兼容层

公开预览采用固定官方提交的 `agent_runtime`，不携带来源未完全确认的历史差异。上游 wheel 排除 30 个 `bootstrap/legacy_compat` Python 文件。当前 Worker 使用 `AgentCoreHandler`；它的受测导入路径不使用该兼容层。`bootstrap/cache_wiring.py` 会导入其中的 `env_bridge`，因此不能用这个 wheel 承诺旧启动器、旧通道或该缓存装配入口可用。需要这些功能时，先独立审查打包、依赖和定向测试。

## 许可与反馈

源码包不包含第三方 wheel、DLL、导入库或完整 SDK。自行取得和安装依赖时，保留其各自许可与 NOTICE；再分发二进制需要按实际组件另做清单与义务核对。安全问题按 [SECURITY.md](../SECURITY.md) 私密报告，不在公开问题中粘贴密钥、完整业务日志或未修复利用步骤。
