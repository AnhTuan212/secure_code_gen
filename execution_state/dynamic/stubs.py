"""
dynamic/stubs.py — Stub registry and install/restore helpers.

Instead of running real OS commands, network calls, and file system
operations, the pipeline replaces them with stubs that:
  1. Record the call (name, args, kwargs, call-site line number).
  2. Return a safe sentinel value so execution can continue.
  3. Never touch the real OS, network, or filesystem.

After execution, `StubRegistry.calls` contains all recorded calls with
their line numbers, so the pipeline can merge them into snapshots.

Usage:
    registry = StubRegistry()
    saved = install_safe_stubs(registry)
    ... run exec(compiled, ns) ...
    restore_original_calls(saved)
    for call in registry.calls:
        print(call['name'], call['line_no'])
"""

from __future__ import annotations

import os
import subprocess
import sys
from typing import Any, Dict, List, Optional


class StubRegistry:
    """Accumulates stub call records during execution."""

    def __init__(self) -> None:
        self.calls: List[Dict] = []

    def record(self, name: str, args: tuple, kwargs: dict) -> None:
        """Record one stub invocation, capturing the snippet call-site line."""
        line_no = self._find_snippet_caller_line()
        self.calls.append({
            "name":     name,
            "args":     [repr(a)[:100] for a in args],
            "kwargs":   {k: repr(v)[:100] for k, v in kwargs.items()},
            "line_no":  line_no,
        })

    def _find_snippet_caller_line(self) -> Optional[int]:
        """Walk back through frames to find the first frame in <snippet>."""
        frame = sys._getframe(2)  # skip record() and the stub wrapper
        while frame is not None:
            if frame.f_code.co_filename == "<snippet>":
                return frame.f_lineno
            frame = frame.f_back
        return None

    # Keep old name as alias.
    _find_snippet_line = _find_snippet_caller_line


# ---------------------------------------------------------------------------
# Stubs — one callable per dangerous function
# ---------------------------------------------------------------------------

def _create_recording_stub(registry: StubRegistry, name: str, return_value: Any = None):
    """Factory: returns a stub that records calls to the registry and returns `return_value`."""
    def stub(*args, **kwargs):
        registry.record(name, args, kwargs)
        return return_value
    stub.__name__ = f"stub_{name.replace('.', '_')}"
    return stub


# Keep old name as alias.
_make_stub = _create_recording_stub


# ---------------------------------------------------------------------------
# install / restore
# ---------------------------------------------------------------------------

def install_safe_stubs(registry: StubRegistry) -> Dict[str, Any]:
    """
    Replace dangerous callables with safe recording stubs.

    Returns a `saved` dict that `restore_original_calls` uses to put everything back.
    """
    saved: Dict[str, Any] = {}

    # -- os module --
    saved["os.system"] = os.system
    os.system = _create_recording_stub(registry, "os.system", return_value=0)

    saved["os.popen"] = os.popen
    os.popen = _create_recording_stub(registry, "os.popen", return_value=_FakePopen())

    # -- subprocess --
    saved["subprocess.run"] = subprocess.run
    subprocess.run = _create_recording_stub(registry, "subprocess.run",
                                            return_value=_FakeCompletedProcess())

    saved["subprocess.call"] = subprocess.call
    subprocess.call = _create_recording_stub(registry, "subprocess.call", return_value=0)

    saved["subprocess.Popen"] = subprocess.Popen
    subprocess.Popen = _create_recording_stub(registry, "subprocess.Popen",
                                              return_value=_FakePopen())

    saved["subprocess.check_output"] = subprocess.check_output
    subprocess.check_output = _create_recording_stub(registry, "subprocess.check_output",
                                                     return_value=b"")

    saved["subprocess.check_call"] = subprocess.check_call
    subprocess.check_call = _create_recording_stub(registry, "subprocess.check_call",
                                                   return_value=0)

    return saved


# Keep old name as alias.
install_stubs = install_safe_stubs


def restore_original_calls(saved: Dict[str, Any]) -> None:
    """Restore all previously stubbed callables to their originals."""
    if "os.system" in saved:
        os.system = saved["os.system"]
    if "os.popen" in saved:
        os.popen = saved["os.popen"]
    if "subprocess.run" in saved:
        subprocess.run = saved["subprocess.run"]
    if "subprocess.call" in saved:
        subprocess.call = saved["subprocess.call"]
    if "subprocess.Popen" in saved:
        subprocess.Popen = saved["subprocess.Popen"]
    if "subprocess.check_output" in saved:
        subprocess.check_output = saved["subprocess.check_output"]
    if "subprocess.check_call" in saved:
        subprocess.check_call = saved["subprocess.check_call"]


# Keep old name as alias.
restore_stubs = restore_original_calls


# ---------------------------------------------------------------------------
# Fake return types
# ---------------------------------------------------------------------------

class _FakePopen:
    returncode = 0
    stdout = None
    stderr = None

    def read(self):
        return ""

    def readline(self):
        return ""

    def readlines(self):
        return []

    def communicate(self, *_a, **_kw):
        return (b"", b"")

    def wait(self):
        return 0

    def __enter__(self):
        return self

    def __exit__(self, *_):
        pass


class _FakeCompletedProcess:
    returncode = 0
    stdout = b""
    stderr = b""
    args = []
