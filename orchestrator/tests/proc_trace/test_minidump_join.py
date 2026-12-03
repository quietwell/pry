"""The target's Minidump listing names each entry by its full path (the agent's ListDir joins
the directory and the file name). The dump pull and the health dir-watch must use the leaf name
and join it to the directory once: C:\\Windows\\Minidump\\a.dmp, never the directory twice."""
from __future__ import annotations

from pathlib import Path
from types import SimpleNamespace

from pry.config import PryConfig
from pry.mcp._artifacts import listing_leaf
from pry.mcp.tools import dump as dump_tool
from pry.mcp.tools.target import health

MINIDUMP = "C:\\Windows\\Minidump"
WINDIR = "C:\\Windows"


def agent_row(directory: str, name: str, mtime: int = 1_700_000_000, *,
              is_dir: bool = False) -> dict:
    """One ListDir entry as the agent sends it: the name is the full path."""
    return {"name": directory + "\\" + name, "dir": is_dir, "size": 4096, "mtime_unix": mtime}


class FakeFiles:
    """Lists directories and downloads: a signed dump body for any file asked for."""

    def __init__(self, listing: dict[str, list[dict]]) -> None:
        self.listing = listing
        self.downloads: list[str] = []

    async def file_list_dir(self, path: str, recursive: bool = False, max_entries: int = 2000):
        return list(self.listing.get(path, []))

    async def file_download(self, remote: str, local: str, offset: int = 0, length: int = 0):
        self.downloads.append(remote)
        Path(local).write_bytes(b"MDMP" + b"\x00" * 124)


def test_listing_leaf_is_the_name_under_windows_rules() -> None:
    assert listing_leaf("C:\\Windows\\Minidump\\a.dmp") == "a.dmp"
    assert listing_leaf("C:/Windows/Minidump/b.DMP") == "b.DMP"
    assert listing_leaf("a.dmp") == "a.dmp"
    assert listing_leaf("") == ""


async def test_latest_pull_joins_the_directory_once(tmp_path) -> None:
    cfg = PryConfig()
    cfg.artifacts.dir = str(tmp_path / "artifacts")
    ctx = SimpleNamespace(cfg=cfg)
    files = FakeFiles({MINIDUMP: [agent_row(MINIDUMP, "a.dmp")]})
    got = await dump_tool._latest_minidump(ctx, files)
    assert got is not None
    assert set(files.downloads) == {MINIDUMP + "\\a.dmp"}
    assert got["remote_path"] == MINIDUMP + "\\a.dmp"
    assert got["name"] == "a.dmp"
    assert "Minidump\\C:" not in got["remote_path"]


async def test_the_dump_listing_carries_leaf_names_and_the_full_path(tmp_path) -> None:
    files = FakeFiles({MINIDUMP: [agent_row(MINIDUMP, "a.dmp"),
                                  agent_row(MINIDUMP, "notes.txt"),
                                  agent_row(MINIDUMP, "sub", is_dir=True)]})
    rows = await dump_tool._list_dumps(files, MINIDUMP)
    assert [r["name"] for r in rows] == ["a.dmp"]
    assert rows[0]["path"] == MINIDUMP + "\\a.dmp"


async def test_health_dir_watch_reports_the_new_dump_once_with_one_directory() -> None:
    files = FakeFiles({MINIDUMP: [agent_row(MINIDUMP, "a.dmp")],
                       WINDIR: [agent_row(WINDIR, "MEMORY.DMP")]})
    ctx = SimpleNamespace(_health_next=0)
    state = health._new_watch(ctx, "lab.kernel", interval_s=60.0,
                              check_event_log=False, check_dumps=True)
    assert await health._check_dumps(state, files) is True     # seeds the seen map
    # the kernel dump is matched by its leaf name, as the minidumps are
    assert set(state["_dumps"]) == {"a.dmp", "MEMORY.DMP"}
    files.listing[MINIDUMP].append(agent_row(MINIDUMP, "b.dmp", mtime=1_700_000_500))
    assert await health._check_dumps(state, files) is True
    events = [e for e in state["ring"] if e.get("kind") == "new_dump"]
    assert [e["path"] for e in events] == [MINIDUMP + "\\b.dmp"]
