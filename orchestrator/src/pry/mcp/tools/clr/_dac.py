"""Why a runtime cannot be inspected, and what helps. Mostly that is about its
debugging DLL (the "DAC"), which is of no use without Microsoft's signature."""
from __future__ import annotations

import re
from typing import Any

from ....clr.errors import quoted
from ....clr.host import CLOSED_HINT, LACKS_HINT
from ._text import own_words

# in the helper's ``reason``: where a DLL that it refused was from
_REFUSED = re.compile(r"\((config|cache|symbol_server|target)\) is not signed")
# and what a symbol server that was asked had to say
_NOT_THERE = re.compile(r"\.dll is not on ")
_NO_ANSWER = re.compile(r"\bno [\w.]+\.dll from ")
_OUT_OF_TIME = "the time of this call ran out"
_TOO_SLOW = "too slow for any call"


def why_not(runtime: dict[str, Any]) -> str:
    """Why this runtime cannot be inspected; "" if it can. The helper's own
    ``reason`` says it exactly."""
    status, reason = str(runtime.get("status")), own_words(runtime.get("reason") or "")
    detail = f" ({reason})" if reason else ""
    if status == "ready":
        return ""
    if status == "dac_missing":
        return f"{_name(runtime)} of exactly this build was not found{detail}"
    if status == "dac_untrusted":
        return (f"{_name(runtime)} was found, but not with the signature that Microsoft gives "
                f"its debugging DLLs, so it is not loaded{detail}")
    if status == "unsupported" and not reason:
        return ("that is so for NativeAOT programs, .NET Framework before 4, and a 32-bit "
                "program in a dump that a 64-bit one wrote, as dump_manage does")
    if status == "unreadable" and not reason:
        return "a part of its module could not be read"
    return reason or f"its status is {status}"


def advice(kind: str, runtime: dict[str, Any], *, may_download: bool, is_dump: bool,
           more_time: float) -> str:
    """What to do about the error ``kind`` of this runtime. ``more_time``: how far
    timeout_s can be raised; 0 when it was that much already."""
    flavor = runtime.get("flavor")
    if kind == "clr_unsupported":
        return ("a NativeAOT program is machine code: use bin_manage and IDA"
                if flavor == "nativeaot" else
                "clr_manage(action='runtimes') says which runtimes are there")
    if kind == "read_failed":
        return LACKS_HINT if is_dump else CLOSED_HINT
    reason = str(runtime.get("reason") or "")
    fetch = "symbols.allow_download is off: turn it on to fetch the DLL from Microsoft"
    if kind == "dac_missing":
        steps = [fetch] if not may_download else []
        if _NOT_THERE.search(reason):
            steps.append("the symbol server does not have it")
        steps += _about_time(reason, more_time)
        if any(_NO_ANSWER.search(place) and _OUT_OF_TIME not in place and _TOO_SLOW not in place
               for place in reason.split("; ")):
            steps.append("the symbol server could not be asked: see that pry's PC can reach it")
        return "; ".join([*steps, "clr.dac_path can name a copy of Microsoft's DLL of exactly "
                                  "this build"])
    refused = set(_REFUSED.findall(reason))
    steps = []
    if "config" in refused:
        steps.append("clr.dac_path names a file without that signature: clear it, or name "
                     f"Microsoft's own {_name(runtime)} of this build")
    if not may_download:
        steps.append(fetch)
    late = _about_time(reason, more_time)
    steps += late
    if refused != {"config"} and not late:     # else nobody knows what the server has
        steps.append("old .NET Framework builds such as 4.8.9032 have no DLL with that "
                     "signature: update .NET Framework on the "
                     + ("PC that the dump is from, and take another one" if is_dump else "target")
                     if flavor == "framework" else
                     "a .NET build that is not from Microsoft, or whose files were changed, has "
                     "no DLL with that signature")
    return "; ".join([*steps, "no setting turns the check off"])


def _about_time(reason: str, more_time: float) -> list[str]:
    if _OUT_OF_TIME in reason and more_time:
        return ["the symbol server had not answered or was still sending when the time ran out: "
                f"raise timeout_s ({more_time:g} at most)"]
    if _OUT_OF_TIME in reason or _TOO_SLOW in reason:
        return ["the symbol server is too slow even for the longest call: try again later"]
    return []


def _name(runtime: dict[str, Any]) -> str:
    name = (runtime.get("dac") or {}).get("name")
    if not name:
        return "its debugging DLL"
    return name if re.fullmatch(r"[\w.]{1,100}", str(name), re.ASCII) else quoted(name)
