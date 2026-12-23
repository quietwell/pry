"""``0x7ff6_0000+0x1c`` as an address: agents add an offset to a base they
already have instead of doing the sum themselves."""
from __future__ import annotations

import pytest

from pry.mcp.tools._runtime.addrs import _addr, _addr_resolve


@pytest.mark.parametrize(("text", "value"), [
    ("0x7ff7c1f40000+0xc0568", 0x7FF7C2000568),
    ("0x1000 + 0x20", 0x1020),
    ("0X1000+32", 0x1020),
    ("0x1000+0x20+0x3", 0x1023),
    ("0x1000", 0x1000),
])
async def test_hex_sums(text, value) -> None:
    assert _addr(text) == value
    assert await _addr_resolve(text, None) == value


@pytest.mark.parametrize("text", ["0x1000+", "0x1000+zz", "0x1000++0x20",
                                  "0x1000+-0x20", "+0x20"])
async def test_a_broken_sum_is_refused(text) -> None:
    with pytest.raises(ValueError, match="address"):
        _addr(text)
