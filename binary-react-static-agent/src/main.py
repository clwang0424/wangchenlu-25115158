"""第二个作业的一键运行入口。"""

from __future__ import annotations

from pathlib import Path

from react_agent import StaticReactAgent
from validate_outputs import validate_outputs


PROJECT_ROOT = Path(__file__).resolve().parents[1]


def main() -> None:
    target = PROJECT_ROOT / "targets" / "challenge"
    if not target.is_file():
        raise SystemExit(
            "缺少 binary-react-static-agent/targets/challenge。"
            "请先上传 challenge，程序不会生成假日志或假漏洞结论。"
        )

    agent = StaticReactAgent(
        target=target,
        log_path=PROJECT_ROOT / "logs" / "run.txt",
        output_path=PROJECT_ROOT / "output" / "vuln.json",
    )
    answer = agent.run()
    print("静态分析完成，Agent Final Answer 已写入 output/vuln.json。")
    print(answer.model_dump_json(indent=2))
    for message in validate_outputs():
        print(f"验证通过：{message}")


if __name__ == "__main__":
    main()
