"""The setup line pry adds to the PowerShell it runs."""

from __future__ import annotations

import re

#: No CLIXML progress stream on stderr, and stdout in UTF-8 instead of the OEM
#: code page.
PREAMBLE = ("$ProgressPreference='SilentlyContinue'; "
            "$ErrorActionPreference='Continue'; "
            "[Console]::OutputEncoding=[Text.Encoding]::UTF8")

_TRIVIA = re.compile(r"(?:\s|<#.*?#>|#[^\n]*)*", re.S)
_USING = re.compile(r"using\s+(?:namespace|module|assembly)\b[^\n;]*;?", re.I)
_PARAM = re.compile(r"param\s*\(", re.I)
_NAMED_BLOCK = re.compile(r"(?:dynamicparam|begin|process|end|clean)\s*\{", re.I)
_TOKEN = re.compile(
    r"""<\#.*?\#> | \#[^\n]* | @'\r?\n.*?\n'@ | @"\r?\n.*?\n"@ | '[^']*'
        | "(?:`.|[^"`])*" | `. | [()\[\]{}]""", re.S | re.X)


def _closing(script: str, start: int) -> int | None:
    """Just after the bracket that closes the one at *start*."""
    depth = 0
    for token in _TOKEN.finditer(script, start):
        if token[0] in ("(", "[", "{"):
            depth += 1
        elif token[0] in (")", "]", "}"):
            depth -= 1
            if not depth:
                return token.end()
    return None


def _first_statement(script: str) -> int | None:
    """Where a statement may be added at the earliest: ``using`` lines and the
    ``param()`` block have to come first. None when there is no such place."""
    pos = allowed = 0
    while True:
        pos = _skip(script, pos)
        if using := _USING.match(script, pos):
            pos = allowed = using.end()
        elif script.startswith("[", pos):       # an attribute of param(), or code
            end = _closing(script, pos)
            if end is None:
                return allowed
            pos = end
        else:
            break
    if param := _PARAM.match(script, pos):
        end = _closing(script, param.end() - 1)
        if end is None:
            return None
        pos = allowed = end
    return None if _NAMED_BLOCK.match(script, _skip(script, pos)) else allowed


def _skip(script: str, pos: int) -> int:
    trivia = _TRIVIA.match(script, pos)
    return trivia.end() if trivia else pos


def with_preamble(script: str, separator: str = "; ") -> str:
    """*script* with :data:`PREAMBLE` as its first statement, or unchanged
    when it cannot have one."""
    if PREAMBLE in script:
        return script
    at = _first_statement(script)
    if at is None:
        return script
    if not at:
        return PREAMBLE + separator + script
    return f"{script[:at]}\n{PREAMBLE}\n{script[at:]}"
