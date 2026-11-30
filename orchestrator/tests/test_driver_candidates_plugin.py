"""driver_candidates plugin test — fake registry/disk/module enumeration
plus a fake kernel memory space, following the code_integrity/irp_hook
FakeClient-style harness."""
from __future__ import annotations

import importlib.util
import sys
from pathlib import Path
from types import SimpleNamespace

import pytest

import _pefixture as fx

PLUGIN_PATH = (Path(__file__).resolve().parents[2]
               / "plugins" / "driver_candidates" / "run.py")

pytestmark = pytest.mark.asyncio

BASE = 0xFFFFF80000000000


def _load():
    spec = importlib.util.spec_from_file_location(
        "driver_candidates_run", PLUGIN_PATH)
    mod = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = mod
    spec.loader.exec_module(mod)
    return mod


def _map_image(file_data: bytes, size: int = 0x4000) -> bytes:
    """Re-layout a file-layout fixture into image layout (sections at
    their RVA instead of their file raw_off) — what a loaded driver
    actually looks like in kernel memory."""
    img = bytearray(size)
    img[:0x200] = file_data[:0x200]
    for rva, off in fx.SEC_RAW.items():
        img[rva:rva + fx.SEC_FILE] = file_data[off:off + fx.SEC_FILE]
    return bytes(img)


class _FakeClient:
    """Serves the registry, disk and download surfaces run.py calls
    through sdk.mem.view('kernel').client."""

    def __init__(self, services: dict | None = None,
                 disk_files: dict[str, bytes] | None = None):
        self._services = services or {}
        self._disk_files = disk_files or {}

    async def reg_enum(self, hive, key, want_subkeys=True, want_values=False):
        return {"subkeys": list(self._services.keys())}

    async def reg_get(self, hive, key, value):
        """Mirrors the real (non-raw_hex) reg_get shape: one canonical
        'value' field holding the properly-typed data, regardless of
        REG_ type."""
        name = key.rsplit("\\", 1)[-1]
        svc = self._services.get(name, {})
        if value not in svc:
            raise RuntimeError("no such value")
        return {"value": svc[value]}

    async def file_list_dir(self, path, recursive=False, max_entries=8192):
        """Mirrors the real DirEntry wire shape: {name, dir, size,
        mtime_unix} only — no 'path' field — and 'name' is the full
        resolved path the live agent returns, not a bare filename."""
        out = []
        for full_path in self._disk_files:
            parent = full_path.rsplit("\\", 1)[0]
            if parent.lower() != path.lower():
                continue
            out.append({"name": full_path,
                       "size": len(self._disk_files[full_path]), "dir": False})
        return out

    async def file_download(self, remote_path, local_path, offset=0, length=0):
        data = self._disk_files.get(remote_path)
        if data is None:
            raise RuntimeError(f"not found: {remote_path}")
        Path(local_path).write_bytes(data)
        return {"path": local_path, "bytes": len(data)}


def _findings():
    recorded: list[dict] = []

    class _F:
        def record(self, severity, title, description, refs=""):
            recorded.append({"severity": severity, "title": title})
            return f"f{len(recorded)}"
    return _F(), recorded


def _sdk(tmp_path, *, client: _FakeClient, modules=None,
         mem_image: bytes | None = None, mem_base: int = BASE):
    findings, recorded = _findings()

    async def mods_list(pid=0, kernel=False, view=""):
        return modules or []

    async def mem_read(pid, addr, size, space="kernel", view=""):
        if mem_image is None:
            raise RuntimeError("no memory mapped")
        off = addr - mem_base
        if off < 0 or off >= len(mem_image):
            return b""
        return mem_image[off:off + size]

    sdk = SimpleNamespace(
        mem=SimpleNamespace(
            view=lambda name="": SimpleNamespace(client=client),
            read=mem_read,
        ),
        mods=SimpleNamespace(list=mods_list),
        artifacts_dir=str(tmp_path),
        findings=findings,
    )
    return sdk, recorded


# --- Tests -------------------------------------------------------------------

async def test_leftover_disk_driver_with_suspect_import(tmp_path) -> None:
    """A .sys dropped on disk with no service and not loaded — the classic
    BYOVD staging pattern — must survive even though it isn't 'running',
    and a physical-mem import must be caught by the default catalog."""
    mod = _load()
    pe = fx.build_pe(imports={"ntoskrnl.exe": ["MmMapIoSpace"]})
    path = r"C:\Windows\System32\drivers\evil.sys"
    client = _FakeClient(disk_files={path: pe})
    sdk, recorded = _sdk(tmp_path, client=client)

    res = await mod.run(sdk, {})
    assert res["ok"] is True
    names = {c["name"]: c for c in res["candidates"]}
    assert "evil.sys" in names
    hit = names["evil.sys"]
    assert "unregistered_on_disk" in hit["flags"]
    assert hit["acquire"] == "disk"
    assert any(m["api"] == "mmmapiospace" and m["class"] == "physical-mem"
              for m in hit["matched_imports"])
    assert recorded and recorded[0]["severity"] == "high"


async def test_canonical_clean_driver_suppressed_by_default(tmp_path) -> None:
    """Fully-accounted-for canonical driver with zero hits is suppressed
    unless include_microsoft=True — same convention as driver_hygiene."""
    mod = _load()
    pe = fx.build_pe()  # no imports at all
    path = r"C:\Windows\System32\drivers\clean.sys"
    services = {"clean": {"ImagePath": path, "Start": 0, "Type": 1}}
    client = _FakeClient(services=services, disk_files={path: pe})
    modules = [{"name": "clean.sys", "path": path, "base": BASE, "size": 0x4000}]
    sdk, _ = _sdk(tmp_path, client=client, modules=modules)

    res = await mod.run(sdk, {})
    names = {c["name"] for c in res["candidates"]}
    assert "clean.sys" not in names
    assert res["totals"]["unique_names"] == 1

    res2 = await mod.run(sdk, {"include_microsoft": True})
    names2 = {c["name"] for c in res2["candidates"]}
    assert "clean.sys" in names2


async def test_loaded_with_no_disk_image_falls_back_to_memory(tmp_path) -> None:
    """A loaded module with no on-disk copy at all is flagged on
    provenance alone, and the memory-reconstruction fallback still
    recovers its import table."""
    mod = _load()
    pe = fx.build_pe(imports={"ntoskrnl.exe": ["ZwLoadDriver"]})
    live = _map_image(pe)
    modules = [{"name": "ghost.sys", "path": r"\SystemRoot\ghost.sys",
               "base": BASE, "size": 0x4000}]
    client = _FakeClient()
    sdk, recorded = _sdk(tmp_path, client=client, modules=modules,
                        mem_image=live, mem_base=BASE)

    res = await mod.run(sdk, {})
    names = {c["name"]: c for c in res["candidates"]}
    assert "ghost.sys" in names
    hit = names["ghost.sys"]
    assert "loaded_no_disk_image" in hit["flags"]
    assert hit["acquire"] == "memory"
    assert any(m["api"] == "zwloaddriver" and m["class"] == "loader"
              for m in hit["matched_imports"])
    assert recorded  # filed as a finding


async def test_custom_suspect_imports(tmp_path) -> None:
    """suspect_imports flags an API outside the default catalog classes
    without needing a code change."""
    mod = _load()
    pe = fx.build_pe(imports={"ntoskrnl.exe": ["ZwTerminateProcess"]})
    path = r"C:\Windows\System32\drivers\other.sys"
    client = _FakeClient(disk_files={path: pe})
    sdk, _ = _sdk(tmp_path, client=client)

    res_default = await mod.run(sdk, {})
    hit_default = next(c for c in res_default["candidates"]
                       if c["name"] == "other.sys")
    assert hit_default["matched_imports"] == []  # 'process' class off by default

    res_custom = await mod.run(sdk, {"suspect_imports": ["ZwTerminateProcess"]})
    hit_custom = next(c for c in res_custom["candidates"]
                      if c["name"] == "other.sys")
    assert any(m["source"] == "custom" and m["api"] == "zwterminateprocess"
              for m in hit_custom["matched_imports"])


async def test_hits_only_drops_clean_unflagged_rows(tmp_path) -> None:
    """hits_only keeps a row with a provenance flag (e.g. unregistered on
    disk) even with zero import matches, but drops a fully-accounted-for
    driver (loaded + registered + on-disk, matching path) that has
    neither flags nor matches."""
    pe_hit = fx.build_pe(imports={"ntoskrnl.exe": ["MmMapIoSpace"]})
    pe_clean = fx.build_pe()
    mod = _load()
    hit_path = r"C:\Windows\System32\drivers\hit.sys"
    quiet_path = r"C:\Windows\System32\drivers\quiet.sys"
    services = {"quiet": {"ImagePath": quiet_path, "Start": 0, "Type": 1}}
    client = _FakeClient(services=services,
                         disk_files={hit_path: pe_hit, quiet_path: pe_clean})
    modules = [{"name": "quiet.sys", "path": quiet_path,
               "base": BASE, "size": 0x4000}]
    sdk, _ = _sdk(tmp_path, client=client, modules=modules)

    res = await mod.run(sdk, {"include_microsoft": True, "hits_only": True})
    names = {c["name"] for c in res["candidates"]}
    assert "hit.sys" in names
    assert "quiet.sys" not in names
