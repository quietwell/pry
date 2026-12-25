"""The target's own copy of the debugging DLL (the "DAC") of its .NET runtime.

It is the last source, for when neither the cache nor Microsoft's symbol server
has the DLL. Nothing is checked or loaded here: the helper does both, and it
refuses a DLL that Microsoft did not sign."""
from __future__ import annotations

import asyncio
import contextlib
import hashlib
import logging
import os
import re
import uuid
from dataclasses import dataclass
from pathlib import Path
from typing import Any

import grpc

from ..agent_client._errors import AgentRpcError

log = logging.getLogger(__name__)

MAX_BYTES = 16 << 20      # they are about 1.5 MB

# the name goes into a path on the target and one here
_NAME = re.compile(r"mscordac(core|wks)[A-Za-z0-9_.]{0,80}\.dll", re.IGNORECASE)
_USUAL = {"core": "mscordaccore.dll", "framework": "mscordacwks.dll"}
_LINK_LOST = (grpc.StatusCode.UNAVAILABLE, grpc.StatusCode.DEADLINE_EXCEEDED)


@dataclass(frozen=True)
class Copy:
    path: Path
    sha256: str
    is_new: bool          # it was not in the cache before

    def discard(self) -> None:
        """Take a copy that was of no use out of the cache again."""
        if self.is_new:
            with contextlib.suppress(OSError):
                self.path.unlink()
                self.path.parent.rmdir()


def names(runtime: dict[str, Any]) -> list[str]:
    """What the DLL of this runtime may be called, the likeliest name first."""
    wanted = runtime.get("dac")
    named = str(wanted.get("name") or "") if isinstance(wanted, dict) else ""
    found = [named] if _NAME.fullmatch(named) else []
    usual = _USUAL.get(str(runtime.get("flavor")))
    if usual and usual != named.lower():
        found.append(usual)
    return found


async def from_target(client: Any, folder: str, wanted: list[str], cache: Path) -> Copy | None:
    """The first of ``wanted`` that ``folder`` on the target has, in the cache."""
    for name in wanted:
        part = cache / f"{uuid.uuid4().hex}.partial"
        try:
            await asyncio.to_thread(cache.mkdir, parents=True, exist_ok=True)
            await client.file_download(f"{folder}\\{name}", str(part), length=MAX_BYTES + 1)
            return await asyncio.to_thread(_keep, part, name, cache)
        except AgentRpcError as exc:
            if exc.code in _LINK_LOST:
                raise
            log.info("clr: no %s from the target: %s", name, exc)
        except (RuntimeError, OSError) as exc:
            log.info("clr: no %s from the target: %s", name, exc)
        finally:
            with contextlib.suppress(OSError):
                part.unlink()
    return None


def _keep(part: Path, name: str, cache: Path) -> Copy:
    if part.stat().st_size > MAX_BYTES:
        raise RuntimeError("it is too large to be a debugging DLL")
    digest = _sha256(part)
    path = cache / digest / name
    if path.is_file() and _sha256(path) == digest:
        return Copy(path, digest, False)
    path.parent.mkdir(exist_ok=True)
    os.replace(part, path)
    return Copy(path, digest, True)


def _sha256(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()
