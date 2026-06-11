"""Ghidra headless 只读静态分析工具。"""

from __future__ import annotations

import json
import os
from pathlib import Path
import shutil
import subprocess
import tempfile
from typing import Any


PROJECT_ROOT = Path(__file__).resolve().parents[1]
DEFAULT_TARGET = PROJECT_ROOT / "targets" / "challenge"
SCRIPT_DIR = Path(__file__).resolve().parent / "ghidra_scripts"


class GhidraTools:
    """在临时工程中导入目标并导出反编译信息。"""

    def __init__(self, target: Path | None = None) -> None:
        self.target = (target or DEFAULT_TARGET).resolve()
        self.headless = self._find_headless()
        self._analysis: dict[str, Any] | None = None
        self._invocation: dict[str, Any] | None = None
        if not self.target.is_file():
            raise FileNotFoundError(f"缺少分析目标：{self.target}")

    @staticmethod
    def _find_headless() -> str:
        configured = os.getenv("GHIDRA_HEADLESS")
        if configured and Path(configured).is_file():
            return str(Path(configured).resolve())
        found = shutil.which("analyzeHeadless") or shutil.which("analyzeHeadless.bat")
        if found:
            return found
        raise RuntimeError("未找到 Ghidra headless。请设置 GHIDRA_HEADLESS。")

    def ghidra_analyze(self) -> dict[str, Any]:
        if self._analysis is not None:
            return {
                "tool": "Ghidra",
                "command": "analyzeHeadless（复用本次真实分析结果）",
                "data": {
                    "program": self._analysis.get("program"),
                    "language": self._analysis.get("language"),
                    "compiler": self._analysis.get("compiler"),
                    "function_count": len(self._analysis.get("functions", [])),
                },
            }

        with tempfile.TemporaryDirectory(prefix="react-ghidra-") as temp_dir:
            temp = Path(temp_dir)
            export_path = temp / "ghidra-export.json"
            project_dir = temp / "project"
            project_dir.mkdir()
            argv = [
                self.headless,
                str(project_dir),
                "ReactStaticProject",
                "-import",
                str(self.target),
                "-scriptPath",
                str(SCRIPT_DIR),
                "-postScript",
                "export_decompile.py",
                str(export_path),
                "-readOnly",
                "-deleteProject",
            ]
            env = os.environ.copy()
            # Ghidra 首次运行会保存 JDK 选择和用户配置，统一放入临时目录。
            user_home = temp / "user-home"
            app_data = temp / "app-data"
            user_home.mkdir()
            app_data.mkdir()
            env["USERPROFILE"] = str(user_home)
            env["HOME"] = str(user_home)
            env["APPDATA"] = str(app_data)
            existing_java_options = env.get("GHIDRA_JAVA_OPTIONS", "")
            env["GHIDRA_JAVA_OPTIONS"] = (
                f'{existing_java_options} -Duser.home="{user_home}" '
                f'-Dapplication.settingsdir="{app_data}"'
            ).strip()
            if env.get("JAVA_HOME"):
                env["GHIDRA_JAVA_HOME"] = env["JAVA_HOME"]
                env["PATH"] = str(Path(env["JAVA_HOME"]) / "bin") + os.pathsep + env.get(
                    "PATH", ""
                )
            completed = subprocess.run(
                argv,
                check=False,
                capture_output=True,
                text=True,
                encoding="utf-8",
                errors="replace",
                timeout=900,
                env=env,
            )
            if completed.returncode != 0 or not export_path.is_file():
                raise RuntimeError(
                    "Ghidra headless 分析失败。\n"
                    + completed.stdout[-4000:]
                    + "\n"
                    + completed.stderr[-4000:]
                )
            self._analysis = json.loads(export_path.read_text(encoding="utf-8"))
            self._invocation = {
                "tool": "Ghidra",
                "command": (
                    "analyzeHeadless -import ./targets/challenge "
                    "-postScript export_decompile.py"
                ),
                "stdout_tail": completed.stdout[-1200:],
            }

        return {
            **self._invocation,
            "data": {
                "program": self._analysis.get("program"),
                "language": self._analysis.get("language"),
                "compiler": self._analysis.get("compiler"),
                "function_count": len(self._analysis.get("functions", [])),
            },
        }

    def _functions(self) -> list[dict[str, Any]]:
        self.ghidra_analyze()
        assert self._analysis is not None
        return self._analysis.get("functions", [])

    def ghidra_decompile_functions(self) -> dict[str, Any]:
        candidates = [
            function
            for function in self._functions()
            if function.get("source_calls") or function.get("sink_calls")
        ]
        return {
            "tool": "Ghidra",
            "command": "读取 export_decompile.py 的候选函数反编译输出",
            "data": candidates,
        }

    def ghidra_find_calls(self) -> dict[str, Any]:
        calls = []
        for function in self._functions():
            if function.get("source_calls") or function.get("sink_calls"):
                calls.append(
                    {
                        "function": function.get("name"),
                        "address": function.get("address"),
                        "source_calls": function.get("source_calls"),
                        "sink_calls": function.get("sink_calls"),
                    }
                )
        return {
            "tool": "Ghidra",
            "command": "汇总输入源与危险函数调用",
            "data": calls,
        }

    def ghidra_export_summary(self) -> dict[str, Any]:
        summaries = []
        for function in self._functions():
            sources = function.get("source_calls", [])
            sinks = function.get("sink_calls", [])
            if not sources and not sinks:
                continue
            summaries.append(
                {
                    "function": function.get("name"),
                    "address": function.get("address"),
                    "input_sources": sources,
                    "dangerous_sinks": sinks,
                    "called_functions": function.get("called_functions", []),
                    "stack_variables": function.get("stack_variables", []),
                    "pseudocode": function.get("pseudocode", ""),
                }
            )
        return {
            "tool": "Ghidra",
            "command": "导出与输入源、危险操作、缓冲区和数据流有关的函数摘要",
            "data": summaries,
        }
