# -*- coding: utf-8 -*-
# @category ReActAgent

"""Ghidra headless 导出脚本。输出仅来自当前静态分析工程。"""

from ghidra.app.decompiler import DecompInterface
from ghidra.util.task import ConsoleTaskMonitor
import json


SOURCES = set(["fgets", "gets", "read", "recv", "scanf", "__isoc99_scanf"])
SINKS = set(
    [
        "strcpy",
        "__strcpy_chk",
        "strcat",
        "__strcat_chk",
        "sprintf",
        "__sprintf_chk",
        "snprintf",
        "__snprintf_chk",
        "memcpy",
        "__memcpy_chk",
        "gets",
    ]
)


def variable_to_dict(variable):
    storage = str(variable.getVariableStorage())
    return {
        "name": variable.getName(),
        "data_type": str(variable.getDataType()),
        "length": variable.getLength(),
        "storage": storage,
        "is_stack": variable.isStackVariable(),
        "stack_offset": variable.getStackOffset() if variable.isStackVariable() else None,
    }


def main():
    args = getScriptArgs()
    if not args:
        raise RuntimeError("缺少导出文件路径")
    output_path = args[0]
    monitor = ConsoleTaskMonitor()
    decompiler = DecompInterface()
    decompiler.openProgram(currentProgram)
    functions = []

    iterator = currentProgram.getFunctionManager().getFunctions(True)
    while iterator.hasNext():
        function = iterator.next()
        called = []
        called_iterator = function.getCalledFunctions(monitor).iterator()
        while called_iterator.hasNext():
            called_function = called_iterator.next()
            called.append(
                {
                    "name": called_function.getName(),
                    "address": str(called_function.getEntryPoint()),
                }
            )

        result = decompiler.decompileFunction(function, 60, monitor)
        pseudocode = ""
        if result.decompileCompleted() and result.getDecompiledFunction():
            pseudocode = result.getDecompiledFunction().getC()

        variables = [variable_to_dict(v) for v in function.getAllVariables()]
        called_names = set([item["name"] for item in called])
        source_calls = sorted(list(called_names.intersection(SOURCES)))
        sink_calls = sorted(list(called_names.intersection(SINKS)))
        functions.append(
            {
                "name": function.getName(),
                "address": str(function.getEntryPoint()),
                "size": int(function.getBody().getNumAddresses()),
                "called_functions": called,
                "source_calls": source_calls,
                "sink_calls": sink_calls,
                "stack_variables": variables,
                "pseudocode": pseudocode,
            }
        )

    payload = {
        "program": currentProgram.getName(),
        "language": str(currentProgram.getLanguageID()),
        "compiler": str(currentProgram.getCompilerSpec().getCompilerSpecID()),
        "functions": functions,
    }
    with open(output_path, "w") as handle:
        json.dump(payload, handle, ensure_ascii=True, indent=2)
    print("GHIDRA_EXPORT_OK:" + output_path)


main()
