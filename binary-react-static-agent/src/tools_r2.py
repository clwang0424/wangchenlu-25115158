"""radare2 只读静态分析工具。"""

from __future__ import annotations

import hashlib
import json
import os
from pathlib import Path
import shutil
import subprocess
from typing import Any


PROJECT_ROOT = Path(__file__).resolve().parents[1]
DEFAULT_TARGET = PROJECT_ROOT / "targets" / "challenge"


class Radare2Tools:
    """通过 radare2 命令行读取目标文件，不启用写模式。"""

    def __init__(self, target: Path | None = None) -> None:
        self.target = (target or DEFAULT_TARGET).resolve()
        self.r2_bin = self._find_r2()
        if not self.target.is_file():
            raise FileNotFoundError(f"缺少分析目标：{self.target}")

    @staticmethod
    def _find_r2() -> str:
        configured = os.getenv("R2_BIN")
        if configured and Path(configured).is_file():
            return str(Path(configured).resolve())
        found = shutil.which("r2") or shutil.which("radare2")
        if found:
            return found
        raise RuntimeError("未找到 radare2。请安装后设置 R2_BIN。")

    def _run_json(self, command: str, analyze: bool = False) -> dict[str, Any]:
        commands = f"aaa;{command}" if analyze else command
        argv = [
            self.r2_bin,
            "-2",
            "-q",
            "-e",
            "scr.color=false",
            "-e",
            "io.cache=true",
            "-c",
            f"{commands};q",
            str(self.target),
        ]
        completed = subprocess.run(
            argv,
            check=False,
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=180,
        )
        if completed.returncode != 0:
            raise RuntimeError(
                f"radare2 命令失败：{command}\n{completed.stderr.strip()}"
            )
        raw = completed.stdout.strip()
        try:
            data = json.loads(raw) if raw else None
        except json.JSONDecodeError as exc:
            raise RuntimeError(f"radare2 未返回有效 JSON：{command}\n{raw}") from exc
        return {
            "tool": "radare2",
            "command": command,
            "argv": [self.r2_bin, "-2", "-q", "-c", f"{commands};q", "./targets/challenge"],
            "data": data,
        }

    def r2_file_info(self) -> dict[str, Any]:
        info = self._run_json("ij")
        entries = self._run_json("iej")
        core = (info["data"] or {}).get("core", {})
        binary = (info["data"] or {}).get("bin", {})
        entry_rows = entries.get("data") or []
        return {
            "tool": "radare2",
            "commands": ["ij", "iej"],
            "invocations": [info["argv"], entries["argv"]],
            "data": {"info": info["data"], "entries": entry_rows},
            "summary": {
            "architecture": binary.get("arch"),
            "bits": binary.get("bits"),
            "entry_point": entry_rows[0].get("vaddr") if entry_rows else None,
            "binary_type": binary.get("class"),
            "format": core.get("format"),
            "os": binary.get("os"),
            "machine": binary.get("machine"),
            "security": {
                "nx": binary.get("nx"),
                "pic": binary.get("pic"),
                "canary": binary.get("canary"),
                "relro": binary.get("relro"),
                "stripped": binary.get("stripped"),
            },
            "sha256": hashlib.sha256(self.target.read_bytes()).hexdigest(),
            },
        }

    def r2_imports(self) -> dict[str, Any]:
        return self._run_json("iij")

    def r2_strings(self) -> dict[str, Any]:
        return self._run_json("izj")

    def r2_functions(self) -> dict[str, Any]:
        return self._run_json("aflj", analyze=True)

    def r2_xrefs(self, target: str) -> dict[str, Any]:
        return self._run_json(f"axtj @ {target}", analyze=True)

    def r2_disasm(self, addr_or_func: str) -> dict[str, Any]:
        return self._run_json(f"pdfj @ {addr_or_func}", analyze=True)
