# 二进制 ReAct Agent 静态分析实验

## 实验目标

本实验使用 ReAct 模式组织 radare2 与 Ghidra 的只读静态分析结果，对
`targets/challenge` 进行漏洞定位。Agent 不执行目标文件，不生成利用代码，
也不会预先写入或猜测漏洞结论。

## 项目结构

```text
binary-react-static-agent/
  targets/challenge
  src/
    tools_r2.py
    tools_ghidra.py
    react_agent.py
    main.py
    validate_outputs.py
    ghidra_scripts/export_decompile.py
  logs/run.txt
  output/vuln.json
  README.md
  requirements.txt
```

## 环境依赖

- Python 3.10 或更高版本
- radare2
- Ghidra 及其支持的 JDK
- Python 依赖：`pip install -r requirements.txt`

## radare2 安装说明

从 radare2 官方发布页安装后，确保 `r2` 或 `radare2` 位于 `PATH`。
也可以将 `R2_BIN` 设置为可执行文件的绝对路径。

## Ghidra headless 路径说明

从 Ghidra 官方发布页解压，并安装对应版本要求的 JDK。将
`GHIDRA_HEADLESS` 设置为 `support/analyzeHeadless` 或
`support/analyzeHeadless.bat` 的绝对路径。若命令已在 `PATH` 中，程序会
自动查找。

## 环境变量说明

- `R2_BIN`：radare2 可执行文件路径。
- `GHIDRA_HEADLESS`：Ghidra headless 启动脚本路径。
- `JAVA_HOME`：运行 Ghidra 的 JDK 根目录。
- `OPENAI_API_KEY`：可选，仅用于生成规划文字，不影响工具证据。
- `OPENAI_MODEL`：可选，默认使用 `gpt-4.1-mini`。

## 一键运行命令

在本目录执行：

```bash
python src/main.py
```

## 输出文件

- `logs/run.txt`：完整的五轮 ReAct 交互日志。
- `output/vuln.json`：由 Agent 的 Final Answer 自动生成的结构化结论。

本实验只做静态分析，不执行 `challenge`，不生成 exploit。
`vuln.json` 由 Agent Final Answer 自动生成，不允许手工编造。
`logs/run.txt` 必须与 `output/vuln.json` 一致。
