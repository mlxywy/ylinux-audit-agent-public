# ylinux_old 安全审计 Agent

针对 [gwind/ylinux_old](https://github.com/gwind/ylinux_old) 的有限范围静态安全审计作业。模型通过标准 Tool Calling 自主选择工具、读取源码、推进调查与提交判断，程序自动串联初审、复核和报告生成。

本仓库仅包含可运行代码、脱敏分析结果和说明文档。公开结果从已完成的 Agent 输出裁剪而来，保留实际分析结论，不包含运行日期、时间、原始日志、调用轨迹、执行环境或本机信息。仓库由脱敏交付文件建立独立历史，不包含原工作仓库的提交历史。

## 题目要求与交付文件

| 题目要求 | 对应交付 |
| --- | --- |
| 指定项目作为数据来源 | 固定上游源码版本，见下方目标获取步骤 |
| 真正 Tool Calling | `src/sec_agent/llm.py` 与 `src/sec_agent/agent.py`，模型决定调用哪些工具和调用顺序 |
| 自动分析闭环 | 初审、源码门槛、复核、结果统计与报告自动串联，见 [设计说明](docs/DESIGN.md) |
| 代码、配置、依赖与运行说明 | `src/`、`tests/`、`pyproject.toml`、`.env.example` 和本文 |
| Agent 实际结果 | [脱敏分析结果](outputs/analysis-results.json) |
| 人类可读分析报告 | [最终分析报告](docs/FINAL_REPORT.md) |
| 设计、准确性确认、问题与取舍 | [设计说明](docs/DESIGN.md)、[验证说明](docs/VALIDATION.md) |

## 范围与结论

默认关注认证与对象授权，相关配置作为上下文。提示模型控制调查主题和候选数量，具体工具、源码位置、调查路径及结束时机由模型决定。当前脱敏结果包含两项静态确认和一项待验证；未声明覆盖全项目，也未进行动态利用验证。

## 依赖与安装

需要 Git 和 Python >= 3.10。运行依赖为 `httpx`、`pydantic`、`python-dotenv`、`rich`，离线测试使用 `pytest`。具体依赖约束见 `pyproject.toml`。

以下为 PowerShell 命令示例，在项目根目录执行：

```powershell
python -m venv .venv
.\.venv\Scripts\python.exe -m pip install -e ".[dev]"
Copy-Item .env.example .env
```

在本地 `.env` 中填入自己的密钥、供应商提供的接口地址和模型标识。模型服务须支持 OpenAI Chat Completions 风格的 `tools`、`tool_calls` 和自动工具选择，并支持所配置的温度参数。示例中的地址和模型标识是占位值，需替换为自己的配置；没有发布实际使用的供应商配置或账号信息。

`LLM_TIMEOUT_SEC` 控制请求超时，`LLM_TEMPERATURE` 控制采样参数；`AUDIT_MAX_STEPS` 和 `VERIFY_MAX_STEPS` 控制轮次预算。下面的命令显式设置有限审计预算。

## 获取目标与运行

```powershell
git clone https://github.com/gwind/ylinux_old.git target/ylinux_old
git -C target/ylinux_old checkout --detach 8a7316deec88287d020eca21c38dad921b623ffc

# 本地静态预检，不调用模型
.\.venv\Scripts\python.exe -m sec_agent preflight --target-dir target/ylinux_old

# 新的本地审计；原始运行输出放入忽略的私有目录
.\.venv\Scripts\python.exe -m sec_agent audit --target-dir target/ylinux_old --output-dir runs/local-audit --max-steps 70 --verify-max-steps 35
```

每次审计使用新的本地输出目录。Agent 的本地原始输出仍可能包含执行元信息，应保留在忽略的目录中，不直接作为公开提交材料。`runs/`、原始日志和调用轨迹已加入忽略规则。

退出码 0 表示配置的阶段完成，1 表示运行错误，2 表示分析或复核未完成。已保存的部分结果不能被解释为正常完成。模型、预算和采样会影响再次运行的结果。

## 离线验证

```powershell
.\.venv\Scripts\python.exe -m pytest -q
.\.venv\Scripts\python.exe scripts/verify_results.py --target-dir target/ylinux_old
```

测试使用脚本化模型替身，不需要真实模型凭据；依赖目标源码的测试需要先获取固定版本。核验脚本只检查脱敏结果结构、判定一致性和源码引文，不读取或重放原始运行日志。

## 公开结果的含义

“确认”表示静态源码支持相应原主张；“待验证”表示尚有必要前提或影响未获充分支持，不计入确认漏洞。程序对来源与状态的一致性检查不能证明模型语义判断始终正确。

`outputs/analysis-results.json` 是面向提交的字段裁剪结果，不是完整内部运行文件，不用作续跑输入。原始运行资料、机器与接口配置以及过程日志不属于本交付目录。源码路径和代码行仅用于指向上游项目，不代表审计执行位置。
