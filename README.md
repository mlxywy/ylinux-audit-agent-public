# ylinux_old 安全审计 Agent

这个项目用一个支持 Tool Calling 的模型审计 [gwind/ylinux_old](https://github.com/gwind/ylinux_old)，重点检查认证和对象授权。模型自行选择工具和阅读路径，程序负责执行调用、校验证据，并在初审结束后自动完成复核和报告生成。

仓库包含代码、分析结果和设计说明。结果来自实际的 Agent 审计，保留了分析结论和源码证据，省略了配置和运行元数据。

## 项目内容

| 内容 | 位置 |
| --- | --- |
| 工具调用与审计流程 | `src/sec_agent/llm.py`、`src/sec_agent/agent.py` |
| 依赖与配置 | `pyproject.toml`、`.env.example` |
| 离线测试 | `tests/` |
| Agent 分析结果 | [analysis-results.json](outputs/analysis-results.json) |
| 逐项核验记录 | [source-review.json](outputs/source-review.json) |
| 分析报告 | [FINAL_REPORT.md](docs/FINAL_REPORT.md) |
| 设计与取舍 | [DESIGN.md](docs/DESIGN.md) |
| 核验方法 | [VALIDATION.md](docs/VALIDATION.md) |

## 范围与结论

审计范围限定为认证和对象授权，相关配置用于补充上下文。提示词限制调查方向和候选数量，具体查哪些文件、使用哪些工具、何时结束由模型决定。

现有结果为两项静态确认、一项待验证。分析基于源码，尚未进行动态利用验证，覆盖范围也仅限于报告列出的路径。

## 依赖与安装

需要 Git 和 Python >= 3.10。运行依赖为 `httpx`、`pydantic`、`python-dotenv`、`rich`，离线测试使用 `pytest`。具体依赖约束见 `pyproject.toml`。

以下为 PowerShell 命令示例，在项目根目录执行：

```powershell
python -m venv .venv
.\.venv\Scripts\python.exe -m pip install -e ".[dev]"
Copy-Item .env.example .env
```

在 `.env` 中填写 `LLM_API_KEY`、`LLM_BASE_URL` 和 `LLM_MODEL`，替换示例中的占位值。模型服务需要兼容 OpenAI Chat Completions API，支持 `tools`、`tool_calls`、自动工具选择和配置的温度参数。

`LLM_TIMEOUT_SEC` 设置请求超时，`LLM_TEMPERATURE` 设置采样温度。`AUDIT_MAX_STEPS` 和 `VERIFY_MAX_STEPS` 分别设置初审和复核的最大轮数，也可以通过下面的命令行参数指定。

## 获取目标与运行

```powershell
git clone https://github.com/gwind/ylinux_old.git target/ylinux_old
git -C target/ylinux_old checkout --detach 8a7316deec88287d020eca21c38dad921b623ffc

# 本地静态预检，不调用模型
.\.venv\Scripts\python.exe -m sec_agent preflight --target-dir target/ylinux_old

# 开始审计，结果保存到 runs/local-audit
.\.venv\Scripts\python.exe -m sec_agent audit --target-dir target/ylinux_old --output-dir runs/local-audit --max-steps 70 --verify-max-steps 35
```

每次审计请使用新的输出目录。程序会生成 `findings.json`、`report.md` 和 `trace.jsonl`。这些原始文件包含运行信息，`runs/` 已加入 Git 忽略规则；分享结果前需要检查并脱敏。

退出码 0 表示流程完成，1 表示运行错误，2 表示初审或复核尚未完成。退出码为 2 时，输出中仍可能保留部分分析。更换模型、预算或采样参数可能得到不同结果。

## 离线验证

```powershell
.\.venv\Scripts\python.exe -m pytest -q
.\.venv\Scripts\python.exe scripts/verify_results.py --target-dir target/ylinux_old
```

测试使用预设模型响应，不调用真实 API。涉及目标源码的测试需要先完成上面的源码获取步骤。

`verify_results.py` 检查保存结果的结构、状态一致性和源码引文。具体检查方法见 [核验说明](docs/VALIDATION.md)。

## 如何理解结果

“确认”表示源码证据支持报告中的主张；“待验证”表示关键前提或部分影响还需要补证，不计入确认漏洞。逐项依据和剩余条件见 [分析报告](docs/FINAL_REPORT.md)。

`outputs/analysis-results.json` 只保留分析所需字段，不能作为 `verify` 命令的续跑输入。文件中的路径和行号指向上游源码。引用匹配可以检查证据出处，安全判断是否成立仍需结合业务语义复查。
