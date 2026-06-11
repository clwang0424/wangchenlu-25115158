"""校验日志、JSON 一致性和仓库敏感文件。"""

from __future__ import annotations

import json
from pathlib import Path
import re


PROJECT_ROOT = Path(__file__).resolve().parents[1]
REQUIRED_FIELDS = {"vuln_type", "location", "cause"}


def validate_outputs() -> list[str]:
    log_path = PROJECT_ROOT / "logs" / "run.txt"
    output_path = PROJECT_ROOT / "output" / "vuln.json"
    if not log_path.is_file() or log_path.stat().st_size == 0:
        raise ValueError("logs/run.txt 不存在或为空。")
    log_text = log_path.read_text(encoding="utf-8")

    required_labels = [
        "Thought / 思考",
        "Action / 动作",
        "Observation / 观察",
        "Final Answer / 最终答案",
    ]
    for label in required_labels:
        if label not in log_text:
            raise ValueError(f"日志缺少标签：{label}")
    if "radare2" not in log_text:
        raise ValueError("日志缺少 radare2 实际调用证据。")
    if "Ghidra" not in log_text or "analyzeHeadless" not in log_text:
        raise ValueError("日志缺少 Ghidra headless 实际调用证据。")
    if len(re.findall(r"(?m)^第 \d+ 轮$", log_text)) < 5:
        raise ValueError("日志不足五轮。")

    if not output_path.is_file():
        raise ValueError("output/vuln.json 不存在。")
    output = json.loads(output_path.read_text(encoding="utf-8"))
    if set(output) != REQUIRED_FIELDS:
        raise ValueError("vuln.json 字段必须严格为 vuln_type、location、cause。")

    marker = "Final Answer / 最终答案："
    final_text = log_text.split(marker, 1)[1].strip()
    logged_answer = json.loads(final_text)
    if logged_answer != output:
        raise ValueError("日志 Final Answer 与 output/vuln.json 不一致。")

    forbidden_names = {".env", "id_rsa", "id_ed25519"}
    forbidden_suffixes = {".key", ".pem", ".p12", ".pfx"}
    secret_patterns = [
        re.compile(rb"AKIA[0-9A-Z]{16}"),
        re.compile(rb"sk-[A-Za-z0-9_-]{20,}"),
        re.compile(rb"gh[pousr]_[A-Za-z0-9]{20,}"),
        re.compile(rb"-----BEGIN (?:RSA |OPENSSH |EC )?PRIVATE KEY-----"),
    ]
    repo_root = PROJECT_ROOT.parent
    for path in repo_root.rglob("*"):
        if ".git" in path.parts or ".venv" in path.parts:
            continue
        if path.is_file() and (
            path.name in forbidden_names
            or path.name.startswith(".env.")
            or path.suffix.lower() in forbidden_suffixes
        ):
            raise ValueError(f"发现禁止提交的敏感文件：{path}")
        if path.is_file() and path.stat().st_size <= 5_000_000:
            content = path.read_bytes()
            if any(pattern.search(content) for pattern in secret_patterns):
                raise ValueError(f"发现疑似密钥内容：{path}")

    return [
        "日志文件存在且包含五轮双语 ReAct 标签。",
        "日志包含 radare2 与 Ghidra 的真实调用证据。",
        "vuln.json 字段和 JSON 格式正确。",
        "日志 Final Answer 与 vuln.json 完全一致。",
        "未发现 API Key、.env、token 或私钥文件。",
    ]


if __name__ == "__main__":
    for message in validate_outputs():
        print(f"验证通过：{message}")
