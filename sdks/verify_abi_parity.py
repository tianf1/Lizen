#!/usr/bin/env python3
"""Static ABI parity verification across C++/Python/C#/EPL wrappers.

Python 3.9+, standard library only. Parses the authoritative C header and fails
with a non-zero exit code and a precise reason whenever any wrapper drifts.
"""

from __future__ import annotations

import re
import sys
from pathlib import Path
from typing import Dict, List, Tuple

ROOT = Path(__file__).resolve().parents[1]
HEADER = ROOT / "crates" / "lizen-sdk-core" / "include" / "lizen_core.h"
CPP_HEADER = ROOT / "sdks" / "cpp" / "include" / "lizen.hpp"
PY_FFI = ROOT / "sdks" / "python" / "lizen" / "_ffi.py"
PY_ERRORS = ROOT / "sdks" / "python" / "lizen" / "errors.py"
CS_NATIVE = ROOT / "sdks" / "csharp" / "Lizen.Sdk" / "NativeMethods.cs"
CS_STATUS = ROOT / "sdks" / "csharp" / "Lizen.Sdk" / "LizenStatus.cs"
EPL_SDK = ROOT / "sdks" / "epl" / "LizenSDK.e.txt"

EXPECTED_FUNCTION_COUNT = 16
EXPECTED_STATUS_COUNT = 13


def read(path: Path) -> str:
    if not path.is_file():
        raise SystemExit("FAIL: required file missing: {}".format(path.relative_to(ROOT)))
    return path.read_text(encoding="utf-8")


def strip_c_comments(text: str) -> str:
    text = re.sub(r"/\*.*?\*/", "", text, flags=re.S)
    return re.sub(r"//[^\n]*", "", text)


def parse_header_functions(header_text: str) -> List[str]:
    stripped = strip_c_comments(header_text)
    names: List[str] = []
    for match in re.finditer(r"\b(lizen_[a-z0-9_]+)\s*\(", stripped):
        name = match.group(1)
        if name not in names:
            names.append(name)
    return names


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
    expected_dict: Dict[str, int] = dict(expected)
    actual_dict: Dict[str, int] = {}
    for name, value in actual:
        if name in actual_dict and actual_dict[name] != value:
            checker.fail("{}: conflicting duplicate constants for {}".format(language, name))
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
    for name, value in actual_dict.items():
        if name not in expected_dict:
            checker.fail("{}: unexpected status constant {}={}".format(language, name, value))
    if len(actual_dict) != EXPECTED_STATUS_COUNT:
        checker.fail(
            "{}: expected {} status codes, found {}".format(
                language, EXPECTED_STATUS_COUNT, len(actual_dict)
            )
        )


def compare_functions(
    checker: Checker, expected: List[str], actual: List[str], language: str
) -> None:
    missing = [name for name in expected if name not in actual]
    unexpected = [name for name in actual if name not in expected]
    if missing:
        checker.fail("{}: missing exported functions: {}".format(language, ", ".join(missing)))
    if unexpected:
        checker.fail("{}: unexpected lizen_* symbols: {}".format(language, ", ".join(unexpected)))


def check_cpp(checker: Checker, functions: List[str], statuses: List[Tuple[str, int]]) -> None:
    text = read(CPP_HEADER)
    found = [name for name in functions if re.search(r"\b" + re.escape(name) + r"\b", text)]
    compare_functions(checker, functions, found, "C++ lizen.hpp")
    compare_statuses(checker, statuses, parse_name_value_pairs(text), "C++ lizen.hpp")


def check_python(checker: Checker, functions: List[str], statuses: List[Tuple[str, int]]) -> None:
    ffi = read(PY_FFI)
    missing_proto = []
    for name in functions:
        has_argtypes = re.search(
            r"lib\.{}\.argtypes\s*=".format(re.escape(name)), ffi
        ) is not None
        has_restype = re.search(
            r"lib\.{}\.restype\s*=".format(re.escape(name)), ffi
        ) is not None
        if not (has_argtypes and has_restype):
            missing_proto.append(name)
    if missing_proto:
        checker.fail(
            "Python _ffi.py: missing argtypes/restype for: {}".format(", ".join(missing_proto))
        )
    if re.search(r"lib\.lizen_string_free\.argtypes\s*=\s*\[\s*ctypes\.c_void_p\s*\]", ffi) is None:
        checker.fail("Python _ffi.py: lizen_string_free.argtypes must be [ctypes.c_void_p]")
    if re.search(r"\.restype\s*=\s*ctypes\.c_char_p\b", ffi):
        checker.fail("Python _ffi.py: a need-to-free return pointer is declared as c_char_p")
    if re.search(r"POINTER\(\s*ctypes\.c_char_p\s*\)", ffi):
        checker.fail("Python _ffi.py: an output slot is declared as POINTER(c_char_p)")
    void_slot_count = len(re.findall(r"POINTER\(\s*ctypes\.c_void_p\s*\)", ffi))
    if void_slot_count < EXPECTED_FUNCTION_COUNT:
        checker.fail(
            "Python _ffi.py: only {} c_void_p output slots found (expected at least {})".format(
                void_slot_count, EXPECTED_FUNCTION_COUNT
            )
        )

    errors_text = read(PY_ERRORS)
    status_block = re.search(
        r"class\s+LizenStatus\(IntEnum\):(.*?)(?=\nclass\s|\Z)", errors_text, flags=re.S
    )
    if status_block is None:
        checker.fail("Python errors.py: LizenStatus(IntEnum) class not found")
        actual_statuses: List[Tuple[str, int]] = []
    else:
        actual_statuses = parse_name_value_pairs(status_block.group(1))
    compare_statuses(checker, statuses, actual_statuses, "Python errors.py")


def check_csharp(checker: Checker, functions: List[str], statuses: List[Tuple[str, int]]) -> None:
    native = read(CS_NATIVE)
    stripped_native = strip_c_comments(native)
    declarations = list(
        re.finditer(r"\[DllImport\((?P<attr>[^\]]*)\)\](?P<sig>.*?);", stripped_native, flags=re.S)
    )
    found: List[str] = []
    dll_imports = 0
    for match in declarations:
        attr = match.group("attr")
        signature = match.group("sig")
        name_match = re.search(r"\b(lizen_[a-z0-9_]+)\s*\(", signature)
        if name_match is None:
            continue
        dll_imports += 1
        name = name_match.group(1)
        found.append(name)
        if "CallingConvention.Cdecl" not in attr:
            checker.fail("C# NativeMethods.cs: {} missing CallingConvention.Cdecl".format(name))
        for line in signature.splitlines():
            if re.search(r"\bbool\b", line) and "UnmanagedType.I1" not in line:
                checker.fail(
                    "C# NativeMethods.cs: bool parameter in {} is not [MarshalAs(UnmanagedType.I1)]: {}".format(
                        name, line.strip()
                    )
                )
        if "UnmanagedType.Bool" in signature:
            checker.fail("C# NativeMethods.cs: {} uses 4-byte UnmanagedType.Bool".format(name))
    compare_functions(checker, functions, found, "C# NativeMethods.cs")
    if dll_imports != EXPECTED_FUNCTION_COUNT:
        checker.fail(
            "C# NativeMethods.cs: expected {} DllImport declarations, found {}".format(
                EXPECTED_FUNCTION_COUNT, dll_imports
            )
        )
    if native.count("CallingConvention.Cdecl") < EXPECTED_FUNCTION_COUNT:
        checker.fail("C# NativeMethods.cs: fewer than 16 CallingConvention.Cdecl attributes")

    status_text = read(CS_STATUS)
    status_block = re.search(
        r"enum\s+LizenStatus\s*(?::\s*\w+\s*)?\{(.*?)\}", status_text, flags=re.S
    )
    if status_block is None:
        checker.fail("C# LizenStatus.cs: enum LizenStatus definition not found")
        actual_statuses: List[Tuple[str, int]] = []
    else:
        actual_statuses = parse_name_value_pairs(status_block.group(1))
    compare_statuses(checker, statuses, actual_statuses, "C# LizenStatus.cs")


def check_epl(checker: Checker, functions: List[str], statuses: List[Tuple[str, int]]) -> None:
    text = read(EPL_SDK)
    found: List[str] = []
    for line in text.splitlines():
        stripped = line.strip()
        if not stripped.startswith(".DLL命令"):
            continue
        match = re.search(
            r'\.DLL命令\s+([^\s,]+)\s*,\s*"([^"]+)"\s*,\s*"([^"]+)"', stripped
        )
        if match is None:
            checker.fail("EPL LizenSDK.e.txt: malformed .DLL命令 line: {}".format(stripped))
            continue
        dll_name = match.group(2)
        export = match.group(3)
        if dll_name.lower() != "lizen_sdk_core.dll" and not export.lstrip("@").startswith(
            "lizen_"
        ):
            continue  # Win32 kernel32 helper declarations
        if dll_name.lower() != "lizen_sdk_core.dll":
            checker.fail(
                "EPL LizenSDK.e.txt: {} must use lizen_sdk_core.dll, found {}".format(
                    export, dll_name
                )
            )
        if not export.startswith("@"):
            checker.fail(
                "EPL LizenSDK.e.txt: export {} is missing the @ cdecl prefix".format(export)
            )
            export_name = export
        else:
            export_name = export[1:]
        found.append(export_name)
    compare_functions(checker, functions, found, "EPL LizenSDK.e.txt")

    actual_statuses: List[Tuple[str, int]] = []
    for match in re.finditer(
        r'^\.常量\s+(LIZEN_[A-Z0-9_]+)\s*,\s*"(-?\d+)"', text, flags=re.M
    ):
        actual_statuses.append((match.group(1), int(match.group(2))))
    compare_statuses(checker, statuses, actual_statuses, "EPL LizenSDK.e.txt")


def main() -> int:
    header_text = read(HEADER)
    functions = parse_header_functions(header_text)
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
        "[OK] parsed lizen_core.h: {} exported functions, {} status codes".format(
            len(functions), len(statuses)
        )
    )

    all_ok = True
    for name, check in (
        ("C++ lizen.hpp: 16 functions + 13 status values", lambda c: check_cpp(c, functions, statuses)),
        (
            "Python _ffi.py/errors.py: 16 prototypes + 13 status values + c_void_p release safety",
            lambda c: check_python(c, functions, statuses),
        ),
        (
            "C# NativeMethods.cs/LizenStatus.cs: 16 DllImports + Cdecl + UnmanagedType.I1 + 13 statuses",
            lambda c: check_csharp(c, functions, statuses),
        ),
        (
            "EPL LizenSDK.e.txt: 16 @cdecl DLL commands + 13 constants",
            lambda c: check_epl(c, functions, statuses),
        ),
    ):
        checker = Checker()
        check(checker)
        checker.report(name)
        if checker.failures:
            all_ok = False

    if not all_ok:
        print("ABI parity check FAILED")
        return 1
    print(
        "ABI parity check PASSED: 16 functions x 4 languages, 13 status codes x 4 languages, "
        "C# bool marshalling + EPL @cdecl + Python pointer release verified"
    )
    return 0


if __name__ == "__main__":
    sys.exit(main())
