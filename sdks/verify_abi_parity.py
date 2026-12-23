#!/usr/bin/env python3
"""Static ABI parity verification across C++/Python/C#/EPL wrappers.

Python 3.9+, standard library only. Parses the authoritative C header, derives
expected wrapper signatures from it, and fails with a non-zero exit code and a
precise reason whenever any wrapper drifts. Built-in negative self-tests ensure
the checker itself rejects representative ABI regressions.
"""

from __future__ import annotations

import ast
import re
import sys
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

for _stream in (sys.stdout, sys.stderr):
    if hasattr(_stream, "reconfigure"):
        _stream.reconfigure(encoding="utf-8", errors="replace")

ROOT = Path(__file__).resolve().parents[1]
HEADER = ROOT / "crates" / "lizen-sdk-core" / "include" / "lizen_core.h"
CPP_HEADER = ROOT / "sdks" / "cpp" / "include" / "lizen.hpp"
PY_FFI = ROOT / "sdks" / "python" / "lizen" / "_ffi.py"
PY_ERRORS = ROOT / "sdks" / "python" / "lizen" / "errors.py"
CS_NATIVE = ROOT / "sdks" / "csharp" / "Lizen.Sdk" / "NativeMethods.cs"
CS_STATUS = ROOT / "sdks" / "csharp" / "Lizen.Sdk" / "LizenStatus.cs"
EPL_SDK = ROOT / "sdks" / "epl" / "LizenSDK.e.txt"
EPL_EXAMPLE = ROOT / "sdks" / "epl" / "example_main.e.txt"

EXPECTED_FUNCTION_COUNT = 16
EXPECTED_STATUS_COUNT = 13

# C header type -> wrapper type mappings (derived from the C ABI contract).
PY_PARAM_TYPES = {
    "LizenClient*": "c_void_p",
    "const LizenClient*": "c_void_p",
    "LizenClient**": "POINTER(c_void_p)",
    "const char*": "c_char_p",
    "char*": "c_void_p",
    "bool": "c_bool",
    "int64_t": "c_int64",
    "char**": "POINTER(c_void_p)",
    "void*": "c_void_p",
    "LizenPushCallback": "PushCallbackType",
}
PY_RETURN_TYPES = {
    "uint8_t": "c_uint8",
    "const char*": "c_void_p",
    "void": None,
    "int32_t": "c_int32",
}
CS_RETURN_TYPES = {
    "uint8_t": "byte",
    "const char*": "IntPtr",
    "void": "void",
    "int32_t": "int",
}
EPL_PARAM_TYPES = {
    "LizenClient*": "整数型",
    "const LizenClient*": "整数型",
    "LizenClient**": "整数型",
    "const char*": "整数型",
    "char*": "整数型",
    "bool": "逻辑型",
    "int64_t": "长整数型",
    "char**": "整数型",
    "void*": "整数型",
    "LizenPushCallback": "整数型",
}
EPL_RETURN_TYPES = {
    "uint8_t": "字节型",
    "const char*": "整数型",
    "void": "无返回值",
    "int32_t": "整数型",
}


def read(path: Path) -> str:
    if not path.is_file():
        raise SystemExit("FAIL: required file missing: {}".format(path.relative_to(ROOT)))
    return path.read_text(encoding="utf-8")


def strip_c_comments(text: str) -> str:
    text = re.sub(r"/\*.*?\*/", "", text, flags=re.S)
    return re.sub(r"//[^\n]*", "", text)


def normalize_c_type(text: str) -> str:
    normalized = re.sub(r"\s+", " ", text).strip()
    normalized = re.sub(r"\s*\*", "*", normalized)
    return normalized.strip()


def split_top_level(text: str, separator: str = ",") -> List[str]:
    parts: List[str] = []
    depth = 0
    current: List[str] = []
    for character in text:
        if character in "([<":
            depth += 1
        elif character in ")]>":
            depth = max(0, depth - 1)
        if character == separator and depth == 0:
            parts.append("".join(current))
            current = []
        else:
            current.append(character)
    if current or parts:
        parts.append("".join(current))
    return parts


def parse_header_declarations(
    header_text: str,
) -> Tuple[List[str], Dict[str, Dict[str, Any]]]:
    stripped = strip_c_comments(header_text)
    declarations: Dict[str, Dict[str, Any]] = {}
    order: List[str] = []
    for match in re.finditer(r"\b(lizen_[a-z0-9_]+)\s*\(", stripped):
        name = match.group(1)
        if name in declarations:
            continue
        line_start = stripped.rfind("\n", 0, match.start()) + 1
        return_text = normalize_c_type(stripped[line_start : match.start()])
        if not return_text:
            raise SystemExit("FAIL: could not parse return type for {}".format(name))
        closing = stripped.find(");", match.end())
        if closing == -1:
            raise SystemExit("FAIL: unterminated declaration for {}".format(name))
        params_text = stripped[match.end() : closing].strip()
        params: List[Tuple[str, str]] = []
        if params_text and params_text != "void":
            for raw_param in split_top_level(params_text):
                part = raw_param.strip()
                if not part:
                    continue
                param_match = re.match(r"^(.*?)([A-Za-z_][A-Za-z0-9_]*)$", part, flags=re.S)
                if param_match is None:
                    raise SystemExit(
                        "FAIL: could not parse parameter `{}` of {}".format(part, name)
                    )
                param_type = normalize_c_type(param_match.group(1))
                param_name = param_match.group(2)
                if not param_type:
                    raise SystemExit(
                        "FAIL: could not parse parameter type `{}` of {}".format(part, name)
                    )
                params.append((param_name, param_type))
        declarations[name] = {"return": return_text, "params": params}
        order.append(name)
    return order, declarations


def parse_header_statuses(header_text: str) -> List[Tuple[str, int]]:
    stripped = strip_c_comments(header_text)
    match = re.search(
        r"typedef\s+enum\s+LizenStatus\s*\{(.*?)\}\s*LizenStatus\s*;", stripped, flags=re.S
    )
    if not match:
        raise SystemExit("FAIL: could not locate `typedef enum LizenStatus { ... } LizenStatus;`")
    return parse_name_value_pairs(match.group(1))


def parse_name_value_pairs(text: str) -> List[Tuple[str, int]]:
    return [
        (match.group(1), int(match.group(2)))
        for match in re.finditer(r"\b(LIZEN_[A-Z0-9_]+)\s*=\s*(-?\d+)", text)
    ]


class Checker:
    def __init__(self) -> None:
        self.failures: List[str] = []

    def fail(self, message: str) -> None:
        self.failures.append(message)

    def expect(self, condition: bool, message: str) -> bool:
        if not condition:
            self.fail(message)
        return condition

    def report(self, name: str) -> None:
        if not self.failures:
            print("[OK] {}".format(name))
            return
        print("[FAIL] {}".format(name))
        for failure in self.failures:
            print("       - {}".format(failure))


def compare_statuses(
    checker: Checker, expected: List[Tuple[str, int]], actual: List[Tuple[str, int]], language: str
) -> None:
    expected_dict: Dict[str, int] = {}
    for name, value in expected:
        expected_dict[name] = value
    actual_dict: Dict[str, int] = {}
    for name, value in actual:
        if name in actual_dict:
            checker.fail("{}: duplicate status constant {}".format(language, name))
        actual_dict[name] = value
    for name, value in expected_dict.items():
        if name not in actual_dict:
            checker.fail("{}: missing status code {}".format(language, name))
        elif actual_dict[name] != value:
            checker.fail(
                "{}: status {} value mismatch (expected {}, found {})".format(
                    language, name, value, actual_dict[name]
                )
            )
    for name in actual_dict:
        if name not in expected_dict:
            checker.fail("{}: unexpected status constant {}".format(language, name))
    if len(actual_dict) != EXPECTED_STATUS_COUNT or len(actual) != EXPECTED_STATUS_COUNT:
        checker.fail(
            "{}: expected exactly {} status codes, found {} unique / {} declarations".format(
                language, EXPECTED_STATUS_COUNT, len(actual_dict), len(actual)
            )
        )


# --------------------------------------------------------------------------- C++
def check_cpp(
    checker: Checker,
    order: List[str],
    declarations: Dict[str, Dict[str, Any]],
    statuses: List[Tuple[str, int]],
    cpp_text: Optional[str] = None,
) -> None:
    text = cpp_text if cpp_text is not None else read(CPP_HEADER)
    missing = [
        name for name in order if re.search(r"\b" + re.escape(name) + r"\b", text) is None
    ]
    if missing:
        checker.fail("C++ lizen.hpp: missing exported functions: {}".format(", ".join(missing)))
    enum_block = re.search(
        r"enum\s+class\s+Status\s*:\s*(?:std::)?int32_t\s*\{(.*?)\}\s*;", text, flags=re.S
    )
    if enum_block is None:
        checker.fail("C++ lizen.hpp: enum class Status : std::int32_t block not found")
        actual_statuses: List[Tuple[str, int]] = []
    else:
        actual_statuses = parse_name_value_pairs(enum_block.group(1))
    compare_statuses(checker, statuses, actual_statuses, "C++ lizen.hpp")


# ------------------------------------------------------------------------ Python
def _python_type_expr(node: ast.AST) -> Any:
    if isinstance(node, ast.Attribute):
        if isinstance(node.value, ast.Name) and node.value.id == "ctypes":
            return node.attr
        return "UNSUPPORTED_ATTR"
    if isinstance(node, ast.Name):
        if node.id == "PushCallbackType":
            return "PushCallbackType"
        if node.id == "None":
            return None
        return "UNSUPPORTED_NAME:" + node.id
    if isinstance(node, ast.Constant):
        if node.value is None:
            return None
        return "UNSUPPORTED_CONSTANT"
    if isinstance(node, ast.Call):
        if (
            isinstance(node.func, ast.Attribute)
            and isinstance(node.func.value, ast.Name)
            and node.func.value.id == "ctypes"
            and node.func.attr == "POINTER"
            and len(node.args) == 1
            and not node.keywords
        ):
            return "POINTER({})".format(_python_type_expr(node.args[0]))
        return "UNSUPPORTED_CALL"
    if isinstance(node, (ast.List, ast.Tuple)):
        return [_python_type_expr(element) for element in node.elts]
    return "UNSUPPORTED_EXPR:" + type(node).__name__


def extract_python_prototypes(ffi_text: str) -> Tuple[Dict[Tuple[str, str], Any], List[str]]:
    try:
        tree = ast.parse(ffi_text)
    except SyntaxError as exc:
        return {}, ["Python _ffi.py: syntax error: {}".format(exc)]
    results: Dict[Tuple[str, str], Any] = {}
    problems: List[str] = []
    for node in ast.walk(tree):
        if not isinstance(node, ast.Assign):
            continue
        for target in node.targets:
            if not (
                isinstance(target, ast.Attribute)
                and target.attr in ("argtypes", "restype")
                and isinstance(target.value, ast.Attribute)
                and isinstance(target.value.value, ast.Name)
                and target.value.value.id == "lib"
            ):
                continue
            key = (target.value.attr, target.attr)
            if key in results:
                problems.append(
                    "Python _ffi.py: duplicate assignment lib.{}.{} (line {})".format(
                        key[0], key[1], node.lineno
                    )
                )
            results[key] = (_python_type_expr(node.value), node.lineno)
    return results, problems


def check_python(
    checker: Checker,
    order: List[str],
    declarations: Dict[str, Dict[str, Any]],
    statuses: List[Tuple[str, int]],
    ffi_text: Optional[str] = None,
    errors_text: Optional[str] = None,
) -> None:
    ffi = ffi_text if ffi_text is not None else read(PY_FFI)
    errors_source = errors_text if errors_text is not None else read(PY_ERRORS)
    prototypes, problems = extract_python_prototypes(ffi)
    for problem in problems:
        checker.fail(problem)

    for name in order:
        declaration = declarations[name]
        expected_args: List[Any] = []
        for param_name, param_type in declaration["params"]:
            if param_type not in PY_PARAM_TYPES:
                checker.fail(
                    "Python _ffi.py: no mapping for C type `{}` of {}({})".format(
                        param_type, name, param_name
                    )
                )
                expected_args.append("UNMAPPED:" + param_type)
            else:
                expected_args.append(PY_PARAM_TYPES[param_type])
        if declaration["return"] not in PY_RETURN_TYPES:
            checker.fail(
                "Python _ffi.py: no return mapping for C type `{}` of {}".format(
                    declaration["return"], name
                )
            )
            expected_return: Any = "UNMAPPED:" + declaration["return"]
        else:
            expected_return = PY_RETURN_TYPES[declaration["return"]]

        arg_key = (name, "argtypes")
        if arg_key not in prototypes:
            checker.fail("Python _ffi.py: missing lib.{}.argtypes assignment".format(name))
        else:
            actual_args, line = prototypes[arg_key]
            if actual_args != expected_args:
                checker.fail(
                    "Python _ffi.py: lib.{}.argtypes mismatch at line {}: expected {}, found {}".format(
                        name, line, expected_args, actual_args
                    )
                )
        ret_key = (name, "restype")
        if ret_key not in prototypes:
            checker.fail("Python _ffi.py: missing lib.{}.restype assignment".format(name))
        else:
            actual_return, line = prototypes[ret_key]
            if actual_return != expected_return:
                checker.fail(
                    "Python _ffi.py: lib.{}.restype mismatch at line {}: expected {!r}, found {!r}".format(
                        name, line, expected_return, actual_return
                    )
                )

    for function_name, assignment_kind in prototypes:
        if function_name.startswith("lizen_") and function_name not in declarations:
            checker.fail(
                "Python _ffi.py: unexpected prototype for unknown export lib.{}.{}".format(
                    function_name, assignment_kind
                )
            )
    if prototypes.get(("lizen_string_free", "argtypes"), (None, 0))[0] != ["c_void_p"]:
        checker.fail(
            "Python _ffi.py: lizen_string_free.argtypes must be exactly [ctypes.c_void_p]"
        )
    for (function_name, assignment_kind), (value, _line) in prototypes.items():
        values = value if isinstance(value, list) else [value]
        if assignment_kind == "restype" and "c_char_p" in values:
            checker.fail(
                "Python _ffi.py: lib.{}.restype must not be c_char_p".format(function_name)
            )
    if re.search(r"POINTER\(\s*ctypes\.c_char_p\s*\)", ffi):
        checker.fail("Python _ffi.py: an output slot is declared as POINTER(c_char_p)")

    status_block = re.search(
        r"class\s+LizenStatus\(IntEnum\):(.*?)(?=\nclass\s|\Z)", errors_source, flags=re.S
    )
    if status_block is None:
        checker.fail("Python errors.py: LizenStatus(IntEnum) class not found")
        actual_statuses: List[Tuple[str, int]] = []
    else:
        actual_statuses = parse_name_value_pairs(status_block.group(1))
    compare_statuses(checker, statuses, actual_statuses, "Python errors.py")


# --------------------------------------------------------------------------- C#
def _csharp_param_type(param_name: str, param_type: str) -> str:
    if param_type in ("LizenClient*", "const LizenClient*", "void*", "char*"):
        return "IntPtr"
    if param_type == "LizenClient**":
        return "out IntPtr"
    if param_type == "const char*":
        return "byte[]?" if param_name.endswith("_nullable") else "byte[]"
    if param_type == "char**":
        return "out IntPtr"
    if param_type == "bool":
        return "bool"
    if param_type == "int64_t":
        return "long"
    if param_type == "LizenPushCallback":
        return "NativePushCallback"
    return "UNMAPPED:" + param_type


def check_csharp(
    checker: Checker,
    order: List[str],
    declarations: Dict[str, Dict[str, Any]],
    statuses: List[Tuple[str, int]],
    native_text: Optional[str] = None,
    status_text: Optional[str] = None,
) -> None:
    native = native_text if native_text is not None else read(CS_NATIVE)
    status_source = status_text if status_text is not None else read(CS_STATUS)
    stripped = strip_c_comments(native)
    blocks = list(
        re.finditer(r"\[DllImport\((?P<attr>[^\]]*)\)\](?P<sig>[^;]*);", stripped, flags=re.S)
    )
    found: List[str] = []
    for block in blocks:
        attr = re.sub(r"\s+", " ", block.group("attr")).strip()
        signature = re.sub(r"\s+", " ", block.group("sig").strip())
        name_match = re.search(r"\b(lizen_[a-z0-9_]+)\s*\(", signature)
        if name_match is None:
            checker.fail("C# NativeMethods.cs: DllImport without lizen_* method: {}".format(signature))
            continue
        name = name_match.group(1)
        found.append(name)
        if re.match(r'^"lizen_sdk_core"\s*(?:,|$)', attr) is None:
            checker.fail(
                "C# NativeMethods.cs: {} DllImport must target exactly \"lizen_sdk_core\"".format(
                    name
                )
            )
        if re.search(r"CallingConvention\s*=\s*CallingConvention\.Cdecl\b", attr) is None:
            checker.fail("C# NativeMethods.cs: {} missing CallingConvention.Cdecl".format(name))
        if re.search(r"ExactSpelling\s*=\s*true\b", attr) is None:
            checker.fail("C# NativeMethods.cs: {} missing ExactSpelling = true".format(name))
        if "UnmanagedType.Bool" in signature:
            checker.fail("C# NativeMethods.cs: {} uses 4-byte UnmanagedType.Bool".format(name))

        match = re.match(
            r"^(?:(?:public|internal|private|protected|static|extern|unsafe)\s+)*"
            r"(?P<ret>[A-Za-z0-9_\[\]\?]+)\s+(?P<name>lizen_[a-z0-9_]+)\s*\((?P<params>.*)\)$",
            signature,
            flags=re.S,
        )
        if match is None:
            checker.fail(
                "C# NativeMethods.cs: could not parse signature for {}: {}".format(name, signature)
            )
            continue
        if name not in declarations:
            checker.fail("C# NativeMethods.cs: unexpected export {}".format(name))
            continue
        declaration = declarations[name]
        expected_return = CS_RETURN_TYPES.get(declaration["return"], "UNMAPPED:" + declaration["return"])
        if match.group("ret") != expected_return:
            checker.fail(
                "C# NativeMethods.cs: {} return type mismatch: expected {}, found {}".format(
                    name, expected_return, match.group("ret")
                )
            )
        params_text = match.group("params").strip()
        raw_params = [] if not params_text else split_top_level(params_text)
        if len(raw_params) != len(declaration["params"]):
            checker.fail(
                "C# NativeMethods.cs: {} parameter count mismatch: expected {}, found {}".format(
                    name, len(declaration["params"]), len(raw_params)
                )
            )
        for index, (param_name, param_type) in enumerate(declaration["params"]):
            if index >= len(raw_params):
                break
            raw_param = raw_params[index].strip()
            marshal_match = re.match(
                r"^\[\s*MarshalAs\(\s*([^)]*)\)\s*\]\s*(.*)$", raw_param, flags=re.S
            )
            marshal_type = marshal_match.group(1).strip() if marshal_match else None
            remainder = marshal_match.group(2).strip() if marshal_match else raw_param
            if remainder.startswith("["):
                checker.fail(
                    "C# NativeMethods.cs: {} param {} has unsupported additional attributes".format(
                        name, param_name
                    )
                )
            parsed = re.match(
                r"^(?P<out>out\s+)?(?P<type>[A-Za-z0-9_\[\]\?]+)\s+(?P<name>[A-Za-z_][A-Za-z0-9_]*)$",
                remainder,
            )
            if parsed is None:
                checker.fail(
                    "C# NativeMethods.cs: {} could not parse param `{}`".format(name, raw_param)
                )
                continue
            csharp_type = ("out " if parsed.group("out") else "") + parsed.group("type")
            expected_type = _csharp_param_type(param_name, param_type)
            if csharp_type != expected_type:
                checker.fail(
                    "C# NativeMethods.cs: {} param {} type mismatch: expected {} ({}), found {}".format(
                        name, param_name, expected_type, param_type, csharp_type
                    )
                )
            if csharp_type == "bool":
                if marshal_type is None or re.fullmatch(
                    r"UnmanagedType\.I1", marshal_type
                ) is None:
                    checker.fail(
                        "C# NativeMethods.cs: {}({}) bool parameter is not individually marked "
                        "[MarshalAs(UnmanagedType.I1)] (found {!r})".format(
                            name, param_name, marshal_type
                        )
                    )
            elif marshal_type is not None:
                checker.fail(
                    "C# NativeMethods.cs: {}({}) has unexpected MarshalAs({}) on non-bool".format(
                        name, param_name, marshal_type
                    )
                )

    missing = [name for name in order if name not in found]
    if missing:
        checker.fail("C# NativeMethods.cs: missing DllImports: {}".format(", ".join(missing)))
    duplicates = sorted({name for name in found if found.count(name) > 1})
    if duplicates:
        checker.fail("C# NativeMethods.cs: duplicate DllImports: {}".format(", ".join(duplicates)))
    unexpected = sorted({name for name in found if name not in declarations})
    if unexpected:
        checker.fail("C# NativeMethods.cs: unexpected lizen_* DllImports: {}".format(", ".join(unexpected)))
    if len(found) != EXPECTED_FUNCTION_COUNT or len(blocks) != EXPECTED_FUNCTION_COUNT:
        checker.fail(
            "C# NativeMethods.cs: expected exactly {} DllImport declarations, found {} (parsed {})".format(
                EXPECTED_FUNCTION_COUNT, len(blocks), len(found)
            )
        )
    if re.search(
        r"\[\s*UnmanagedFunctionPointer\(\s*CallingConvention\.Cdecl\s*\)\s*\]\s*"
        r"(?:public\s+|internal\s+)?delegate\s+void\s+NativePushCallback\s*\(\s*"
        r"IntPtr\s+[A-Za-z_][A-Za-z0-9_]*\s*,\s*IntPtr\s+[A-Za-z_][A-Za-z0-9_]*\s*\)\s*;",
        stripped,
    ) is None:
        checker.fail(
            "C# NativeMethods.cs: NativePushCallback must be a Cdecl [UnmanagedFunctionPointer] delegate"
        )

    status_block = re.search(
        r"enum\s+LizenStatus\s*(?::\s*\w+\s*)?\{(.*?)\}", status_source, flags=re.S
    )
    if status_block is None:
        checker.fail("C# LizenStatus.cs: enum LizenStatus definition not found")
        actual_statuses: List[Tuple[str, int]] = []
    else:
        actual_statuses = parse_name_value_pairs(status_block.group(1))
    compare_statuses(checker, statuses, actual_statuses, "C# LizenStatus.cs")


# -------------------------------------------------------------------------- EPL
def parse_epl_commands(epl_text: str, checker: Checker) -> List[Dict[str, Any]]:
    commands: List[Dict[str, Any]] = []
    current: Optional[Dict[str, Any]] = None
    for lineno, raw in enumerate(epl_text.splitlines(), 1):
        line = raw.strip()
        if line.startswith(".DLL命令"):
            match = re.match(
                r'^\.DLL命令\s+([^\s,]+)\s*,\s*"([^"]+)"\s*,\s*"([^"]+)"\s*,\s*([^,\s]+)(?:\s*,\s*[^,]*)?$',
                line,
            )
            if match is None:
                checker.fail(
                    "EPL LizenSDK.e.txt:{}: malformed .DLL命令: {}".format(lineno, line)
                )
                current = None
                continue
            current = {
                "name": match.group(1),
                "dll": match.group(2),
                "export": match.group(3),
                "return": match.group(4),
                "params": [],
                "line": lineno,
            }
            commands.append(current)
        elif line.startswith(".参数"):
            if current is None:
                # Subroutine parameters also start with `.参数`; only DLL command
                # parameter blocks are relevant here.
                continue
            match = re.match(
                r"^\.参数\s+([^,]+?)\s*,\s*([^,\s]+)(?:\s*,\s*([^,]*))?(?:\s*,\s*(.*))?$",
                line,
            )
            if match is None:
                checker.fail(
                    "EPL LizenSDK.e.txt:{}: malformed .参数: {}".format(lineno, line)
                )
                continue
            current["params"].append(
                {
                    "name": match.group(1).strip(),
                    "type": match.group(2).strip(),
                    "modifier": (match.group(3) or "").strip(),
                    "line": lineno,
                }
            )
        else:
            current = None
    return commands


def check_epl_syntax(checker: Checker, text: str, label: str) -> None:
    """Enforces basic EasyLanguage block syntax that commonly breaks IDE import."""

    stack: List[Tuple[str, int]] = []
    for lineno, raw in enumerate(text.splitlines(), 1):
        line = raw.strip()
        if not line or line.startswith("'"):
            continue
        if line.startswith("如果真 ("):
            stack.append(("如果真", lineno))
        elif line.startswith("如果 ("):
            stack.append(("如果", lineno))
        elif line == "否则":
            if stack and stack[-1][0] == "如果真":
                checker.fail(
                    "{}:{}: `否则` is illegal inside `如果真`; use `如果 (...) ... 否则 ... 如果结束`".format(
                        label, lineno
                    )
                )
            elif not stack:
                checker.fail("{}:{}: `否则` without matching `如果`".format(label, lineno))
        elif line == "如果真结束":
            if not stack or stack[-1][0] != "如果真":
                checker.fail("{}:{}: unmatched `如果真结束`".format(label, lineno))
            else:
                stack.pop()
        elif line == "如果结束":
            if not stack or stack[-1][0] != "如果":
                checker.fail("{}:{}: unmatched `如果结束`".format(label, lineno))
            else:
                stack.pop()
        if re.match(
            r"^\.判断(?:开始)?\s*\(\s*[^\s()＝=≠<>＜＞≤≥]+\s*\)", line
        ):
            checker.fail(
                "{}:{}: `.判断`/`.判断开始` condition must be a logical comparison, found: {}".format(
                    label, lineno, line
                )
            )
    for kind, lineno in stack:
        checker.fail("{}:{}: unclosed `{}` block".format(label, lineno, kind))


def check_epl(
    checker: Checker,
    order: List[str],
    declarations: Dict[str, Dict[str, Any]],
    statuses: List[Tuple[str, int]],
    epl_text: Optional[str] = None,
) -> None:
    text = epl_text if epl_text is not None else read(EPL_SDK)
    check_epl_syntax(checker, text, "EPL LizenSDK.e.txt")
    commands = parse_epl_commands(text, checker)
    lizen_commands = [
        command
        for command in commands
        if command["dll"].lower() == "lizen_sdk_core.dll"
        or command["name"].startswith("lizen_")
        or command["export"].lstrip("@").startswith("lizen_")
    ]
    found: List[str] = []
    seen: Dict[str, Dict[str, Any]] = {}
    for command in lizen_commands:
        export = command["export"]
        if command["dll"] != "lizen_sdk_core.dll":
            checker.fail(
                "EPL LizenSDK.e.txt:{}: {} must use exactly lizen_sdk_core.dll, found {}".format(
                    command["line"], command["name"], command["dll"]
                )
            )
        if not export.startswith("@"):
            checker.fail(
                "EPL LizenSDK.e.txt:{}: export {} is missing the @ cdecl prefix".format(
                    command["line"], export
                )
            )
            export_name = export
        else:
            export_name = export[1:]
        if command["name"] != export_name:
            checker.fail(
                "EPL LizenSDK.e.txt:{}: command name {} does not match export {}".format(
                    command["line"], command["name"], export_name
                )
            )
        if export_name in seen:
            checker.fail(
                "EPL LizenSDK.e.txt: duplicate declaration for {} at lines {} and {}".format(
                    export_name, seen[export_name]["line"], command["line"]
                )
            )
        else:
            seen[export_name] = command
        found.append(export_name)
        if export_name not in declarations:
            checker.fail(
                "EPL LizenSDK.e.txt:{}: unexpected export {}".format(command["line"], export_name)
            )
            continue
        declaration = declarations[export_name]
        expected_return = EPL_RETURN_TYPES.get(
            declaration["return"], "UNMAPPED:" + declaration["return"]
        )
        if command["return"] != expected_return:
            checker.fail(
                "EPL LizenSDK.e.txt:{}: {} return type mismatch: expected {}, found {}".format(
                    command["line"], export_name, expected_return, command["return"]
                )
            )
        expected_params = declaration["params"]
        if len(command["params"]) != len(expected_params):
            checker.fail(
                "EPL LizenSDK.e.txt:{}: {} parameter count mismatch: expected {}, found {}".format(
                    command["line"],
                    export_name,
                    len(expected_params),
                    len(command["params"]),
                )
            )
        for index, (param_name, param_type) in enumerate(expected_params):
            if index >= len(command["params"]):
                break
            actual = command["params"][index]
            expected_type = EPL_PARAM_TYPES.get(param_type, "UNMAPPED:" + param_type)
            if actual["type"] != expected_type:
                checker.fail(
                    "EPL LizenSDK.e.txt:{}: {}({}) type mismatch: expected {}, found {}".format(
                        command["line"],
                        export_name,
                        param_name,
                        expected_type,
                        actual["type"],
                    )
                )
            needs_by_ref = param_type in ("char**", "LizenClient**")
            has_by_ref = "参考" in actual["modifier"]
            if needs_by_ref and not has_by_ref:
                checker.fail(
                    "EPL LizenSDK.e.txt:{}: {}({}) output pointer must be marked 参考".format(
                        command["line"], export_name, param_name
                    )
                )
            if not needs_by_ref and has_by_ref:
                checker.fail(
                    "EPL LizenSDK.e.txt:{}: {}({}) must not be marked 参考".format(
                        command["line"], export_name, param_name
                    )
                )

    missing = [name for name in order if name not in seen]
    if missing:
        checker.fail("EPL LizenSDK.e.txt: missing DLL commands: {}".format(", ".join(missing)))
    if len(lizen_commands) != EXPECTED_FUNCTION_COUNT or len(found) != EXPECTED_FUNCTION_COUNT:
        checker.fail(
            "EPL LizenSDK.e.txt: expected exactly {} lizen_sdk_core.dll commands, found {}".format(
                EXPECTED_FUNCTION_COUNT, len(lizen_commands)
            )
        )

    actual_statuses: List[Tuple[str, int]] = []
    constant_lines = 0
    for match in re.finditer(
        r'^\.常量\s+(LIZEN_[A-Z0-9_]+)\s*,\s*"(-?\d+)"', text, flags=re.M
    ):
        constant_lines += 1
        actual_statuses.append((match.group(1), int(match.group(2))))
    compare_statuses(checker, statuses, actual_statuses, "EPL LizenSDK.e.txt")
    if constant_lines != EXPECTED_STATUS_COUNT:
        checker.fail(
            "EPL LizenSDK.e.txt: expected {} .常量 status lines, found {}".format(
                EXPECTED_STATUS_COUNT, constant_lines
            )
        )


def check_epl_example(checker: Checker, example_text: Optional[str] = None) -> None:
    text = example_text if example_text is not None else read(EPL_EXAMPLE)
    check_epl_syntax(checker, text, "EPL example_main.e.txt")


# ------------------------------------------------------------------- self-tests
def run_self_tests(
    order: List[str], declarations: Dict[str, Dict[str, Any]], statuses: List[Tuple[str, int]]
) -> Tuple[int, List[str]]:
    ffi = read(PY_FFI)
    errors = read(PY_ERRORS)
    native = read(CS_NATIVE)
    cs_status = read(CS_STATUS)
    epl = read(EPL_SDK)
    epl_example = read(EPL_EXAMPLE)
    cpp = read(CPP_HEADER)
    failures: List[str] = []
    rejected = 0

    def expect_rejected(label: str, mutated_call: Any) -> None:
        nonlocal rejected
        checker = Checker()
        mutated_call(checker)
        if checker.failures:
            rejected += 1
        else:
            failures.append("self-test mutation was not rejected: {}".format(label))

    heartbeat_block = re.compile(r"(lib\.lizen_heartbeat\.argtypes\s*=\s*\[.*?\])", re.S)
    mutated, count = heartbeat_block.subn(
        lambda m: m.group(1).replace("ctypes.POINTER(ctypes.c_void_p)", "ctypes.c_char_p", 1),
        ffi,
        count=1,
    )
    if count == 0 or mutated == ffi:
        failures.append("self-test setup failed: could not mutate lizen_heartbeat.argtypes")
    else:
        expect_rejected(
            "Python out_json declared as ctypes.c_char_p",
            lambda c, m=mutated: check_python(
                c, order, declarations, statuses, ffi_text=m, errors_text=errors
            ),
        )

    mutated = ffi.replace(
        "lib.lizen_protocol_version.restype = ctypes.c_uint8",
        "lib.lizen_protocol_version.restype = ctypes.c_int",
        1,
    )
    if mutated == ffi:
        failures.append("self-test setup failed: could not mutate lizen_protocol_version.restype")
    else:
        expect_rejected(
            "Python restype changed to ctypes.c_int",
            lambda c, m=mutated: check_python(
                c, order, declarations, statuses, ffi_text=m, errors_text=errors
            ),
        )

    mutated = re.sub(
        r"(?m)^(\s*)(lib\.lizen_heartbeat\.argtypes\s*=\s*\[.*?\])",
        r"\1# \2",
        ffi,
        count=1,
        flags=re.S,
    )
    if mutated == ffi:
        failures.append("self-test setup failed: could not comment out lizen_heartbeat.argtypes")
    else:
        expect_rejected(
            "Python argtypes assignment commented out",
            lambda c, m=mutated: check_python(
                c, order, declarations, statuses, ffi_text=m, errors_text=errors
            ),
        )

    activate_line = next(
        (line for line in native.splitlines() if "lizen_activate_key" in line), ""
    )
    if activate_line.count("[MarshalAs(UnmanagedType.I1)]") < 2:
        failures.append("self-test setup failed: activate bool attributes not found on one line")
    else:
        mutated_line = activate_line.replace("[MarshalAs(UnmanagedType.I1)] ", "", 1)
        mutated = native.replace(activate_line, mutated_line, 1)
        expect_rejected(
            "C# one of two bool parameters missing UnmanagedType.I1 on same line",
            lambda c, m=mutated: check_csharp(
                c, order, declarations, statuses, native_text=m, status_text=cs_status
            ),
        )
        mutated = native.replace(
            '[DllImport("lizen_sdk_core"', '[DllImport("evil_core"', 1
        )
        expect_rejected(
            "C# DllImport library name changed",
            lambda c, m=mutated: check_csharp(
                c, order, declarations, statuses, native_text=m, status_text=cs_status
            ),
        )
        mutated = native.replace("ExactSpelling = true", "ExactSpelling = false", 1)
        expect_rejected(
            "C# ExactSpelling removed",
            lambda c, m=mutated: check_csharp(
                c, order, declarations, statuses, native_text=m, status_text=cs_status
            ),
        )
        mutated = native.replace(
            "[UnmanagedFunctionPointer(CallingConvention.Cdecl)]",
            "[UnmanagedFunctionPointer(CallingConvention.StdCall)]",
            1,
        )
        expect_rejected(
            "C# callback delegate changed from Cdecl",
            lambda c, m=mutated: check_csharp(
                c, order, declarations, statuses, native_text=m, status_text=cs_status
            ),
        )

    heartbeat_line = next(
        (line for line in epl.splitlines() if line.strip().startswith(".DLL命令 lizen_heartbeat")),
        "",
    )
    if not heartbeat_line:
        failures.append("self-test setup failed: EPL heartbeat .DLL命令 not found")
    else:
        mutated = epl + "\n" + heartbeat_line + "\n"
        expect_rejected(
            "EPL duplicate lizen_heartbeat .DLL命令",
            lambda c, m=mutated: check_epl(c, order, declarations, statuses, epl_text=m),
        )
        mutated = epl.replace('"@lizen_heartbeat"', '"lizen_heartbeat"', 1)
        expect_rejected(
            "EPL missing @ cdecl prefix on lizen_heartbeat",
            lambda c, m=mutated: check_epl(c, order, declarations, statuses, epl_text=m),
        )

    mutated = (
        epl
        + "\n如果真 (1 ＝ 1)\n    输出调试文本 (“x”)\n否则\n    输出调试文本 (“y”)\n如果真结束\n"
    )
    expect_rejected(
        "EPL 如果真 ... 否则 ... 如果真结束 syntax error",
        lambda c, m=mutated: check_epl(c, order, declarations, statuses, epl_text=m),
    )
    mutated = epl_example.replace(
        ".判断开始 (状态码 ＝ #LIZEN_ERR_INVALID_ARG)", ".判断开始 (状态码)", 1
    )
    if mutated == epl_example:
        failures.append("self-test setup failed: EPL judge condition mutation not applied")
    else:
        expect_rejected(
            "EPL .判断开始 with a bare variable name",
            lambda c, m=mutated: check_epl_example(c, example_text=m),
        )

    mutated = cpp.replace("LIZEN_ERR_NO_SESSION = -11", "LIZEN_ERR_NO_SESSION = -12", 1)
    if mutated == cpp:
        failures.append("self-test setup failed: C++ status mutation not applied")
    else:
        expect_rejected(
            "C++ status value changed",
            lambda c, m=mutated: check_cpp(c, order, declarations, statuses, cpp_text=m),
        )

    return rejected, failures


# -------------------------------------------------------------------------- main
def main() -> int:
    header_text = read(HEADER)
    functions, declarations = parse_header_declarations(header_text)
    statuses = parse_header_statuses(header_text)
    if len(functions) != EXPECTED_FUNCTION_COUNT or len(statuses) != EXPECTED_STATUS_COUNT:
        raise SystemExit(
            "FAIL: header parse produced {} functions and {} status codes (expected {} and {})".format(
                len(functions),
                len(statuses),
                EXPECTED_FUNCTION_COUNT,
                EXPECTED_STATUS_COUNT,
            )
        )
    print(
        "[OK] parsed lizen_core.h: {} exported functions (with full signatures), {} status codes".format(
            len(functions), len(statuses)
        )
    )

    all_ok = True
    for name, check in (
        ("C++ lizen.hpp: 16 functions + 13 status values", lambda c: check_cpp(c, functions, declarations, statuses)),
        (
            "Python _ffi.py/errors.py: exact 16 prototypes/restypes + 13 statuses + c_void_p release safety",
            lambda c: check_python(c, functions, declarations, statuses),
        ),
        (
            "C# NativeMethods.cs/LizenStatus.cs: exact 16 DllImports + DLL name + Cdecl + ExactSpelling + per-param I1 + 13 statuses",
            lambda c: check_csharp(c, functions, declarations, statuses),
        ),
        (
            "EPL LizenSDK.e.txt: exact 16 @cdecl DLL commands (params/types/参考) + 13 constants",
            lambda c: check_epl(c, functions, declarations, statuses),
        ),
        (
            "EPL example_main.e.txt: valid 如果/否则/如果结束 and logical .判断 conditions",
            lambda c: check_epl_example(c),
        ),
    ):
        checker = Checker()
        check(checker)
        checker.report(name)
        if checker.failures:
            all_ok = False

    rejected, self_failures = run_self_tests(functions, declarations, statuses)
    if self_failures:
        print("[FAIL] verifier mutation self-tests")
        for failure in self_failures:
            print("       - {}".format(failure))
        all_ok = False
    else:
        print("[OK] verifier mutation self-tests: {} negative ABI drift mutations rejected".format(rejected))

    if not all_ok:
        print("ABI parity check FAILED")
        return 1
    print(
        "ABI parity check PASSED: 16 functions x 4 languages, 13 status codes x 4 languages, "
        "exact Python/C#/EPL signatures, C# bool marshalling + EPL @cdecl + Python pointer release verified"
    )
    return 0


if __name__ == "__main__":
    sys.exit(main())
