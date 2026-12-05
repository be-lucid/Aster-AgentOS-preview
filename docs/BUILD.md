# 构建与验证

[用户手册](USER-GUIDE.md) · [版本范围](../REVIEW-STATUS.md)

## 环境与离线检查

目标为 Windows x86-64、CPython 3.12、支持 edition 2024 的稳定版 Windows GNU Rust、GCC/C 链接器和 Git。SDK 依赖准备需要网络；本文第一个示例只使用 Python 标准库。受管启动及原生桌面回归需要有权创建命名窗口站的可信管理上下文；本轮验证为 Sandbox SYSTEM 会话 0，普通非管理员启动尚未验证，权限不足时拒绝启动。

```powershell
python -B verify_candidate.py
python -B examples/offline_report.py
python -B -m unittest discover -s tests/migration -v
```

每一步都应退出 0；示例输出 `REPORT_ONLY`、`totalMinor` 为 `60`。清单检查验证包中文件摘要，不验证权限或执行资格。`-B` 不生成字节码缓存。

## 原生源码

准备 `Cargo.lock` 所需的依赖，可先在独立环境按锁文件执行 `cargo fetch --locked`，或为 Cargo 配置指向可信本地 vendor 的 source replacement。已有完整离线依赖时：

```powershell
cargo test --locked --offline --test contracts -- --test-threads=1
```

使用稳定版 Rust，不启用受影响的 nightly AVX-512 backend；见 [SECURITY.md](../SECURITY.md)。其他测试可能需要受保护状态根及固定摘要的本地助手，不能把它们当成任意环境可直接运行的命令。

在新的本地目录构建助手；将下面编译器占位符替换为可信 GCC 的绝对路径：

```powershell
python -B tools/build_native_helpers.py --cc <gcc.exe绝对路径> --out .local-build/helpers
python -B tools/prepare_preview_dev_source.py --helpers .local-build/helpers --out .local-build/development
```

第二步生成新的源码副本并绑定助手摘要，不修改原源码。构建本机副本时，Cargo 的工作目录应为 `.local-build/development/source`；配置编译器及受保护测试状态后再运行所需目标。助手、状态根、安装清单、镜像和当前授权仍需独立核对。当前没有最终用户一键安装器。

## 私有桌面原生回归

`tools/probe_worker_desktop.c` 使用与产品后端相同的 `runtime/win_worker_desktop.h`。以 Windows GNU GCC 编译：

```powershell
gcc -O2 -Wall -Wextra -Werror -Wno-misleading-indentation -municode tools/probe_worker_desktop.c -o .local-build/desktop-test.exe -luserenv -ladvapi32 -lws2_32 -luser32 -static-libgcc
```

先创建 `.local-build`。把 CPython 3.12 解释器目录复制到专用私有 NTFS 测试目录，并创建一个空的私有工作目录；使用两个目录的绝对路径作为程序参数。不要传入系统 Python 安装或共享目录：探针会临时向该副本、探针自身及工作目录授予一个新建 AppContainer SID 的访问，并在结束时撤销。工作目录会标为低完整性，仅用于合成测试。建议在无网络 Windows Sandbox 中执行，保留失败结果，完成后销毁整个临时客体。

```powershell
.local-build/desktop-test.exe <私有Python目录副本> <新建空工作目录>
```

预期退出 0，输出 `childExit: 0`、`cleanupError: 0`。它验证 DLL 加载、其他 Worker 窗口站访问被拒及 DACL/所有者修改被拒，不验证 B 或外部业务。产品后端新增此头文件后，编译链接必须包含 `-luser32`，并将该头文件纳入源码摘要和构建收据。

## SDK 输入及补丁

从可信索引取得 `openjiuwen==0.1.19`、`agentscope==2.0.11` 的官方 wheel。工具接受固定 wheel 摘要并拒绝非法压缩包路径、大小或 CRC；替换下方路径：

```powershell
python -B tools/extract_c67_sdk_wheel.py --engine openjiuwen --wheel <openjiuwen-wheel路径> --out .local-build/sdk-open
python -B tools/extract_c67_sdk_wheel.py --engine agentscope --wheel <agentscope-wheel路径> --out .local-build/sdk-agent
python -B tools/normalize_c67_openjiuwen.py --image-root .local-build/sdk-open
python -B tools/apply_c67_sdk_patches.py --engine openjiuwen --image-root .local-build/sdk-open
python -B tools/apply_c67_sdk_patches.py --engine agentscope --image-root .local-build/sdk-agent
```

openJiuwen 的两个原 wheel 文件是 LF，C67 补丁基线是 CRLF。规范化工具仅接受固定原摘要，保留原件后转换并校验 C67 基线。不要对未知文件直接转换或重新登记摘要。七个补丁的目标、摘要和上游许可见 [SDK 补丁说明](../adapters/sdk-patches/README.md)。

## 依赖与官方运行时

使用相互独立的 CPython 3.12 环境。AgentScope 锁 96 项；openJiuwen 与运行时联合锁 172 项，包含原 openJiuwen 158 项解析集合。示例：

```powershell
python -m venv .local-build/venv-agent
.local-build/venv-agent/Scripts/python.exe -m pip --timeout 180 install --require-hashes --only-binary=:all: -r requirements/agentscope-win-py312.lock
.local-build/venv-agent/Scripts/python.exe -m pip check
python -m venv .local-build/venv-open
.local-build/venv-open/Scripts/python.exe -m pip --timeout 180 install --require-hashes --only-binary=:all: -r requirements/openjiuwen-runtime-win-py312.lock
```

openJiuwen Worker 还需要 `agent_runtime`。按[官方运行时说明](../adapters/agent-runtime-patches/README.md)取得固定提交，核验并准备源码包，然后在同一 `venv-open` 中用预先准备的可信 setuptools/wheel 构建工具安装：

```powershell
.local-build/venv-open/Scripts/python.exe -m pip install --no-index --no-build-isolation --no-deps .local-build/runtime-package
.local-build/venv-open/Scripts/python.exe -m pip check
```

`--no-deps` 在此仅避免重新解析已经按联合哈希锁安装的依赖；`pip check` 必须通过。锁文件适用于记录的 Windows/Python 平台与解析时点；不保证其他平台或未来索引可用。包不携带 wheel 或完整 SDK，二进制再分发义务须按实际组件另核查。

直接导入 SDK、受管 Worker、真实业务和正式资格分别验证。不要将未经核对的历史镜像复制进新安装，也不要将未知原请求换成新业务重发。
