"""基于真实静态分析证据的 ReAct Agent。"""

from __future__ import annotations

import json
import os
import re
from pathlib import Path
from typing import Any

from pydantic import BaseModel

from tools_ghidra import GhidraTools
from tools_r2 import Radare2Tools


class VulnerabilityAnswer(BaseModel):
    vuln_type: str
    location: str
    cause: str


class StaticReactAgent:
    """执行五轮静态分析并从证据中生成最终 JSON。"""

    def __init__(self, target: Path, log_path: Path, output_path: Path) -> None:
        self.target = target.resolve()
        self.log_path = log_path.resolve()
        self.output_path = output_path.resolve()
        self.r2 = Radare2Tools(self.target)
        self.ghidra = GhidraTools(self.target)
        self.entries: list[str] = []

    @staticmethod
    def _json(value: Any) -> str:
        return json.dumps(value, ensure_ascii=False, indent=2, sort_keys=True)

    def _thought(self, fallback: str, context: dict[str, Any]) -> str:
        if not os.getenv("OPENAI_API_KEY"):
            return fallback
        try:
            from openai import OpenAI

            response = OpenAI().responses.create(
                model=os.getenv("OPENAI_MODEL", "gpt-4.1-mini"),
                input=(
                    "请用一句简体中文写静态分析 ReAct 的 Thought。"
                    "不得发明工具输出或漏洞结论。计划："
                    f"{fallback}\n已有上下文：{self._json(context)[-6000:]}"
                ),
            )
            return response.output_text.strip() or fallback
        except Exception:
            return fallback

    def _round(
        self,
        number: int,
        thought: str,
        action: str,
        observation: Any,
        context: dict[str, Any],
    ) -> None:
        planned = self._thought(thought, context)
        context[f"round_{number}"] = observation
        self.entries.append(
            f"第 {number} 轮\n"
            f"Thought / 思考：{planned}\n"
            f"Action / 动作：{action}\n"
            f"Observation / 观察：\n{self._json(observation)}\n"
        )

    @staticmethod
    def _import_names(import_observation: dict[str, Any]) -> list[str]:
        return [
            str(item.get("name", ""))
            for item in (import_observation.get("data") or [])
            if item.get("name")
        ]

    def _select_r2_targets(
        self, imports: dict[str, Any], functions: dict[str, Any]
    ) -> list[str]:
        suspicious = {
            "fgets",
            "gets",
            "read",
            "recv",
            "scanf",
            "strcpy",
            "__strcpy_chk",
            "strcat",
            "sprintf",
            "__sprintf_chk",
            "snprintf",
            "__snprintf_chk",
            "memcpy",
            "__memcpy_chk",
        }
        names = self._import_names(imports)
        targets = [
            f"sym.imp.{name}"
            for name in names
            if name in suspicious or name.lstrip("_") in suspicious
        ]
        if targets:
            return targets
        function_rows = functions.get("data") or []
        return [
            str(row.get("name"))
            for row in function_rows
            if row.get("name") in {"main", "entry0"}
        ][:2]

    @staticmethod
    def _infer_answer(summary: dict[str, Any]) -> VulnerabilityAnswer:
        """仅根据 Ghidra 摘要中的伪代码和调用关系推导结论。"""
        candidates = summary.get("data") or []
        source_names = {"fgets", "gets", "read", "recv", "scanf", "__isoc99_scanf"}
        copy_sinks = {
            "strcpy",
            "__strcpy_chk",
            "strcat",
            "__strcat_chk",
            "memcpy",
            "__memcpy_chk",
        }
        format_sinks = {"sprintf", "__sprintf_chk", "snprintf", "__snprintf_chk"}

        direct_sink_functions: dict[str, set[str]] = {}
        for candidate in candidates:
            sinks = set(candidate.get("dangerous_sinks") or [])
            if sinks:
                direct_sink_functions[str(candidate.get("function"))] = sinks

        for candidate in candidates:
            sources = set(candidate.get("input_sources") or [])
            sinks = set(candidate.get("dangerous_sinks") or [])
            pseudocode = candidate.get("pseudocode") or ""
            if not sources.intersection(source_names):
                continue

            function_name = str(candidate.get("function"))
            address = str(candidate.get("address"))
            location = f"{function_name}（{address}）"
            lower = pseudocode.lower()
            called_names = {
                str(item.get("name"))
                for item in (candidate.get("called_functions") or [])
                if item.get("name")
            }
            wrapper_sinks = {
                name: direct_sink_functions[name]
                for name in called_names
                if name in direct_sink_functions
            }
            effective_sinks = set(sinks)
            for values in wrapper_sinks.values():
                effective_sinks.update(values)

            source_match = re.search(
                r"fgets\s*\(\s*(\w+)\s*,\s*(0x[0-9a-f]+|\d+)",
                lower,
            )
            if source_match and wrapper_sinks:
                source_var = source_match.group(1)
                source_limit = int(source_match.group(2), 0)
                for wrapper, wrapper_sink_names in wrapper_sinks.items():
                    call_match = re.search(
                        re.escape(wrapper.lower())
                        + r"\s*\(\s*&?(\w+)\s*,\s*"
                        + re.escape(source_var)
                        + r"\s*,\s*(0x[0-9a-f]+|\d+)\s*\)",
                        lower,
                    )
                    if not call_match:
                        continue
                    destination = call_match.group(1)
                    destination_size = int(call_match.group(2), 0)
                    if source_limit > destination_size and destination.startswith("local_"):
                        sink = sorted(wrapper_sink_names)[0]
                        return VulnerabilityAnswer(
                            vuln_type="stack_buffer_overflow",
                            location=location,
                            cause=(
                                f"不可信输入最多按 {source_limit} 字节读入后，经 {wrapper} "
                                f"流向 {sink}，但栈上目标 {destination} 的对象大小参数仅为 "
                                f"{destination_size} 字节。"
                            ),
                        )

            if effective_sinks.intersection(copy_sinks):
                sink = sorted(effective_sinks.intersection(copy_sinks))[0]
                return VulnerabilityAnswer(
                    vuln_type="buffer_overflow",
                    location=location,
                    cause=f"不可信输入在缺少充分长度约束的情况下流入 {sink}，可能覆盖目标缓冲区。",
                )

            if effective_sinks.intersection(format_sinks):
                sink = sorted(effective_sinks.intersection(format_sinks))[0]
                size_match = re.search(
                    r"(?:snprintf|__snprintf_chk)\s*\([^,]+,\s*(0x[0-9a-f]+|\d+)",
                    lower,
                )
                size_text = size_match.group(1) if size_match else "固定长度缓冲区"
                return VulnerabilityAnswer(
                    vuln_type="buffer_overflow",
                    location=location,
                    cause=f"不可信输入经格式化处理到达 {sink}，其写入边界与 {size_text} 目标缓冲区约束不匹配。",
                )

        raise RuntimeError("现有 radare2 与 Ghidra 证据不足以形成漏洞结论。")

    def run(self) -> VulnerabilityAnswer:
        context: dict[str, Any] = {}

        round1 = {
            "r2_file_info": self.r2.r2_file_info(),
            "r2_imports": self.r2.r2_imports(),
            "r2_strings": self.r2.r2_strings(),
            "r2_functions": self.r2.r2_functions(),
        }
        self._round(
            1,
            "需要识别文件元数据、体系结构、导入函数、字符串和基础函数列表。",
            "调用 r2_file_info()、r2_imports()、r2_strings()、r2_functions()。",
            round1,
            context,
        )

        targets = self._select_r2_targets(
            round1["r2_imports"], round1["r2_functions"]
        )
        round2: dict[str, Any] = {"selected_targets": targets, "evidence": []}
        for target in targets:
            xrefs = self.r2.r2_xrefs(target)
            callers = sorted(
                {
                    str(item.get("fcn_name"))
                    for item in (xrefs.get("data") or [])
                    if item.get("fcn_name")
                }
            )
            round2["evidence"].append(
                {
                    "target": target,
                    "xrefs": xrefs,
                    "caller_disassembly": [
                        self.r2.r2_disasm(caller) for caller in callers
                    ],
                }
            )
        self._round(
            2,
            "需要根据导入函数和交叉引用识别输入源及危险操作所在函数。",
            "对可疑导入调用 r2_xrefs() 和 r2_disasm()。",
            round2,
            context,
        )

        round3 = {
            "ghidra_analyze": self.ghidra.ghidra_analyze(),
            "ghidra_decompile_functions": self.ghidra.ghidra_decompile_functions(),
            "ghidra_find_calls": self.ghidra.ghidra_find_calls(),
        }
        self._round(
            3,
            "需要使用 Ghidra 反编译验证候选函数及其调用关系。",
            "调用 ghidra_analyze()、ghidra_decompile_functions()、ghidra_find_calls()。",
            round3,
            context,
        )

        ghidra_summary = self.ghidra.ghidra_export_summary()
        round4 = {"ghidra_export_summary": ghidra_summary, "r2_corroboration": []}
        for target in targets:
            round4["r2_corroboration"].append(self.r2.r2_xrefs(target))
        self._round(
            4,
            "需要比较 radare2 证据和 Ghidra 伪代码，确认不可信输入是否到达危险操作。",
            "调用 ghidra_export_summary()，并用 r2_xrefs() 复核关键调用。",
            round4,
            context,
        )

        answer = self._infer_answer(ghidra_summary)
        answer_dict = answer.model_dump()
        self.output_path.parent.mkdir(parents=True, exist_ok=True)
        self.output_path.write_text(
            self._json(answer_dict) + "\n", encoding="utf-8"
        )
        self._round(
            5,
            "需要只依据前四轮观察生成结构化漏洞结论。",
            "从已记录证据生成 Final Answer JSON，并写入 output/vuln.json。",
            {"written": "./output/vuln.json", "content": answer_dict},
            context,
        )

        mode = "可选 LLM 规划" if os.getenv("OPENAI_API_KEY") else "确定性 ReAct 规划"
        final_section = (
            "Final Answer / 最终答案：\n"
            f"{self._json(answer_dict)}\n"
        )
        header = (
            "二进制 ReAct Agent 静态分析日志\n"
            f"模式：{mode}\n"
            "目标：./targets/challenge\n"
            "约束：只进行静态分析，未执行目标程序，未生成利用代码。\n\n"
        )
        self.log_path.parent.mkdir(parents=True, exist_ok=True)
        self.log_path.write_text(
            header + "\n".join(self.entries) + "\n" + final_section,
            encoding="utf-8",
        )
        return answer
