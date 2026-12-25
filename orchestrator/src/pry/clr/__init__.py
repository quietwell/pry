"""The .NET runtimes of a target, through a helper program on this PC.

The helper (``pry-clrhost.exe``) knows .NET and nothing about pry; pry feeds it
the target's memory. Nothing is installed or started on the target.

:mod:`frames` is the wire format between the two, :mod:`memory` serves the
helper's reads for one call, :mod:`host` runs one helper, :mod:`sessions` keeps
one per inspected process or dump, :mod:`errors` is what they all raise."""
from __future__ import annotations

from .errors import ClrError
from .sessions import ClrSession, ClrSessions

__all__ = ["ClrError", "ClrSession", "ClrSessions"]
