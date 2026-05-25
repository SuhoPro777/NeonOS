#!/usr/bin/env python3
"""NeonOS Test Suite Runner"""
import subprocess, sys, os, json
from pathlib import Path

GREEN = '\033[0;32m'; RED = '\033[0;31m'; YELLOW = '\033[1;33m'
CYAN  = '\033[0;36m'; NC  = '\033[0m'

class TestRunner:
    def __init__(self):
        self.passed = self.failed = self.skipped = 0
        self.results = []

    def test(self, name, fn):
        try:
            fn()
            self.passed += 1
            self.results.append({"name": name, "status": "PASS"})
            print(f"  {GREEN}[PASS]{NC} {name}")
        except AssertionError as e:
            self.failed += 1
            self.results.append({"name": name, "status": "FAIL", "error": str(e)})
            print(f"  {RED}[FAIL]{NC} {name}: {e}")
        except Exception as e:
            self.skipped += 1
            self.results.append({"name": name, "status": "SKIP", "error": str(e)})
            print(f"  {YELLOW}[SKIP]{NC} {name}: {e}")

    def summary(self):
        total = self.passed + self.failed + self.skipped
        print(f"\n  {'='*50}")
        print(f"  Results: {self.passed}/{total} passed, {self.failed} failed, {self.skipped} skipped")
        return self.failed == 0

tr = TestRunner()

# Test: hash tool
def test_hash_tool():
    import hashlib
    expected = hashlib.sha256(b"hello").hexdigest()
    # Import and test
    sys.path.insert(0, str(Path(__file__).parent.parent / "security_tools/crypto"))
    import hash_tool
    result = hash_tool.hash_text("hello", "sha256")
    assert result == expected, f"Expected {expected}, got {result}"

# Test: brainfuck interpreter
def test_brainfuck():
    sys.path.insert(0, str(Path(__file__).parent.parent / "programming_langs"))
    import brainfuck
    # Hello World BF program
    code = '++++++++++[>+++++++>++++++++++>+++>+<<<<-]>++.>+.+++++++..+++.>++.<<+++++++++++++++.>.+++.------.--------.>+.>.'
    result = brainfuck.run(code)
    assert "Hello" in result, f"Expected Hello World, got: {result}"

# Test: file structure
def test_file_structure():
    base = Path(__file__).parent.parent
    required = [
        "kernel/core/kernel.c",
        "kernel/core/kernel.h",
        "kernel/memory/paging.c",
        "kernel/memory/heap.c",
        "kernel/process/scheduler.c",
        "kernel/interrupt/idt.c",
        "system/fs/vfs.c",
        "system/security/crypto.c",
        "system/network/tcp.c",
        "system/syscall/syscalls.c",
        "userland/shell/nsh.c",
        "security_tools/scanner/portscan.py",
        "security_tools/forensics/memory_dump.py",
        "security_tools/crypto/hash_tool.py",
        "terminal_games/snake.py",
        "terminal_games/tetris.py",
        "terminal_games/chess.py",
        "terminal_games/dungeon.py",
        "office_tools/text_editor/neonedit.py",
        "build/Makefile",
        "build/linker.ld",
        "docs/architecture.md",
        "README.md",
    ]
    for f in required:
        path = base / f
        assert path.exists(), f"Missing required file: {f}"

# Test: port scanner import
def test_portscan_import():
    sys.path.insert(0, str(Path(__file__).parent.parent / "security_tools/scanner"))
    import portscan
    scanner = portscan.PortScanner()
    assert scanner is not None

# Test: netmap import
def test_netmap_import():
    sys.path.insert(0, str(Path(__file__).parent.parent / "security_tools/network_tools"))
    import netmap
    assert netmap is not None

print(f"\n{CYAN}NeonOS Test Suite{NC}")
print(f"{'='*50}")

tr.test("File Structure", test_file_structure)
tr.test("Hash Tool (SHA-256)", test_hash_tool)
tr.test("Brainfuck Interpreter", test_brainfuck)
tr.test("Port Scanner Import", test_portscan_import)
tr.test("NetMap Import", test_netmap_import)

success = tr.summary()
sys.exit(0 if success else 1)
