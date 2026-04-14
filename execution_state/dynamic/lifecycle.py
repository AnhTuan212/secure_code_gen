"""
dynamic/lifecycle.py — L-field resource lifecycle tracker.

Hooks `builtins.open` and `threading.Lock` to track which file handles
and locks are open / held at any given moment during snippet execution.

Usage:
    tracker = LifecycleTracker()
    saved_open = tracker.install_file_tracking()
    saved_lock = tracker.install_lock_tracking()
    ... run exec(compiled, ns) ...
    tracker.restore(saved_open, saved_lock)
    state = tracker.get_state()  # -> {open_files, closed_files, held_locks, ...}
"""

from __future__ import annotations

import builtins
import threading
from typing import Any, Callable, Dict, Optional, Set


class LifecycleTracker:
    """Tracks file handle and lock state via monkey-patched builtins."""

    def __init__(self) -> None:
        self.open_files:     Set[str] = set()   # str(id(handle))
        self.closed_files:   Set[str] = set()
        self.held_locks:     Set[str] = set()
        self.released_locks: Set[str] = set()
        self._original_open: Optional[Callable] = None
        self._original_lock: Optional[Any] = None

    # ------------------------------------------------------------------ hooks

    def install_file_tracking(self) -> Callable:
        """Replace builtins.open with a tracked version. Returns original."""
        original_open = builtins.open
        self._original_open = original_open
        tracker = self

        class _TrackedFile:
            def __init__(self, *args, **kwargs):
                self._file = original_open(*args, **kwargs)
                self._id = str(id(self._file))
                tracker.open_files.add(self._id)

            def __getattr__(self, name: str):
                return getattr(self._file, name)

            def __iter__(self):
                return iter(self._file)

            def __enter__(self):
                return self

            def __exit__(self, *args):
                self.close()

            def close(self):
                if self._id in tracker.open_files:
                    tracker.open_files.discard(self._id)
                    tracker.closed_files.add(self._id)
                try:
                    self._file.close()
                except Exception:
                    pass

        builtins.open = _TrackedFile
        return original_open

    # Keep old name as alias.
    install_file_hooks = install_file_tracking

    def install_lock_tracking(self) -> Any:
        """Replace threading.Lock with a tracked version. Returns original."""
        original_lock = threading.Lock
        self._original_lock = original_lock
        tracker = self

        class _TrackedLock:
            def __init__(self):
                self._lock = original_lock()
                self._id = str(id(self._lock))

            def acquire(self, *args, **kwargs):
                result = self._lock.acquire(*args, **kwargs)
                if result:
                    tracker.held_locks.add(self._id)
                return result

            def release(self):
                self._lock.release()
                tracker.held_locks.discard(self._id)
                tracker.released_locks.add(self._id)

            def __enter__(self):
                self.acquire()
                return self

            def __exit__(self, *_args):
                self.release()

            def locked(self):
                return self._lock.locked()

        threading.Lock = _TrackedLock
        return original_lock

    # Keep old name as alias.
    install_lock_hooks = install_lock_tracking

    def restore(
        self,
        original_open: Optional[Callable] = None,
        original_lock: Optional[Any] = None,
    ) -> None:
        """Restore all monkey-patched builtins."""
        if original_open is not None:
            builtins.open = original_open
        elif self._original_open is not None:
            builtins.open = self._original_open

        if original_lock is not None:
            threading.Lock = original_lock
        elif self._original_lock is not None:
            threading.Lock = self._original_lock

    # ------------------------------------------------------------------ state

    def get_state(self) -> Dict[str, Set[str]]:
        """Return a snapshot dict of the current lifecycle state."""
        return {
            "open_files":     set(self.open_files),
            "closed_files":   set(self.closed_files),
            "held_locks":     set(self.held_locks),
            "released_locks": set(self.released_locks),
        }
