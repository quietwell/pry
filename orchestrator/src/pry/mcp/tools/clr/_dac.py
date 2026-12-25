"""Why a runtime cannot be inspected, and what helps. Mostly that is about its
debugging DLL (the "DAC"), which is of no use without Microsoft's signature."""
from __future__ import annotations

import re
from typing import Any

from ....clr.errors import quoted
from ._text import own_words

# in the helper's ``reason``: where a DLL that it refused was from
_REFUSED = re.compile(r"\((config|cache|symbol_server|target)\) is not signed")
# that it did not look for one, because the name comes from there
_UNREAD = "module could not be read"
# and that a symbol server was asked
_ASKED = re.compile(r"\.dll (is not on|from) ")


def why_not(runtime: dict[str, Any]) -> str:
    """Why this runtime cannot be inspected; "" if it can. The helper's own
    ``reason`` says it exactly."""
    status, reason = str(runtime.get("status")), own_words(runtime.get("reason") or "")
    detail = f" ({reason})" if reason else ""
    if status == "ready":
        return ""
    if status == "dac_missing" and _UNREAD in reason:
        return f"which debugging DLL it needs is not known{detail}"
    if status == "dac_missing":
        return f"{_name(runtime)} of exactly this build was not found{detail}"
    if status == "dac_untrusted":
        return (f"{_name(runtime)} was found, but not with the signature that Microsoft gives "
                f"its debugging DLLs, so it is not loaded{detail}")
    if status == "unsupported" and not reason:
        return ("that is so for NativeAOT programs, .NET Framework before 4, and a 32-bit "
                "program in a dump that a 64-bit one wrote, as dump_manage does")
    return reason or f"its status is {status}"


def advice(kind: str, runtime: dict[str, Any], may_download: bool) -> str:
    """What to do about the error ``kind`` of this runtime."""
    flavor = runtime.get("flavor")
    if kind == "clr_unsupported":
        return ("a NativeAOT program is machine code: use bin_manage and IDA"
                if flavor == "nativeaot" else
                "clr_manage(action='runtimes') says which runtimes are there")
    reason = str(runtime.get("reason") or "")
    if kind == "dac_missing" and _UNREAD in reason:
        return ("call again: a part of the runtime's module could not be read, and that part "
                "says which DLL to look for. If it stays so, use the kernel view; a dump has to "
                "be taken with full memory")
    fetch = "symbols.allow_download is off: turn it on to fetch the DLL from Microsoft"
    if kind == "dac_missing":
        steps = [fetch] if not may_download else [
            "the symbol server does not have it or was not reached: call again"] \
            if _ASKED.search(reason) else []
        return "; ".join([*steps, "clr.dac_path can name a copy of Microsoft's DLL of exactly "
                                  "this build"])
    refused = set(_REFUSED.findall(reason))
    steps = []
    if "config" in refused:
        steps.append("clr.dac_path names a file without that signature: clear it, or name "
                     f"Microsoft's own {_name(runtime)} of this build")
    if not may_download:
        steps.append(fetch)
    if refused != {"config"}:
        steps.append("old .NET Framework builds such as 4.8.9032 have no DLL with that "
                     "signature: update .NET Framework on the target"
                     if flavor == "framework" else
                     "a .NET build that is not from Microsoft, or whose files were changed, has "
                     "no DLL with that signature")
    return "; ".join([*steps, "no setting turns the check off"])


def _name(runtime: dict[str, Any]) -> str:
    name = (runtime.get("dac") or {}).get("name")
    if not name:
        return "its debugging DLL"
    return name if re.fullmatch(r"[\w.]{1,100}", str(name), re.ASCII) else quoted(name)
