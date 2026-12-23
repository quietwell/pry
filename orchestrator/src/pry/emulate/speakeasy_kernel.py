"""What Speakeasy's kernel lacks and ordinary drivers need to get through
DriverEntry and serve a request: a driver object's extension, a request's
file object, a few routines and SeExports. Two of them replace handlers
that answer without doing their work: RtlQueryRegistryValuesEx leaves the
defaults out and fails without a path, IoDeleteDevice deletes nothing.

Chosen by what stopped the drivers of a Windows 11 installation. A
routine missing here still answers — with a made-up STATUS_SUCCESS that
the run names.
"""

from __future__ import annotations

import struct
from typing import Any

_STATUS_BUFFER_OVERFLOW = 0x80000005
_STATUS_OBJECT_NAME_NOT_FOUND = 0xC0000034
_STATUS_OBJECT_NAME_COLLISION = 0xC0000035

# RTL_QUERY_REGISTRY_TABLE: flags, value types, and a bound for the walk.
_QUERY_SUBKEY, _QUERY_REQUIRED, _QUERY_DIRECT = 0x1, 0x4, 0x20
_REG_SZ, _REG_EXPAND_SZ, _REG_DWORD = 1, 2, 4
_MAX_QUERIES = 256

#: SE_EXPORTS as the kernel of Windows 11 24H2 has it: privileges (LUIDs)
#: and pointers to SIDs. Older ones end earlier.
_SE_EXPORTS: tuple[int | str, ...] = (
    2, 3, 4, 5, 6, 7, 8, 9, 10, 15, 14, 11, 12, 13, 16, 17, 18, 19, 20, 21, 22,
    23, 24, "0-0", "1-0", "2-0", "3-0", "3-1", "5", "5-1", "5-2", "5-3", "5-4",
    "5-18", "5-32-544", "5-32-545", "5-32-546", "5-32-547", "5-32-548",
    "5-32-549", "5-32-550", "5-32-551", "5-11", "5-12", "5-7", 25, 26, 27,
    "5-19", "5-20", 28, 29, 30, 31, 32, 33, 34, 35, "5-17", "16-0", "16-4096",
    "16-8192", "16-12288", "16-16384", "3-4", "15-2-1", "5-84-0-0-0-0-0",
    "19-1024-8192",
    "5-80-956008885-3418522649-1831038044-1853292631-2271478464", 36,
    "15-3-65536",
    "15-3-65536-1888954469-739942743-1668119174-2468466756-4239452838-"
    "1296943325-355587736",
    "15-3-65536-4045685566-1323397456-4055816110-285687253-194181-4019357623-"
    "1925838800",
    "15-3-65536-3824507126-3536883880-1892970411-4196641476-2379744348-"
    "824817663-547559155",
    "15-3-65536-509389445-3675524077-1716841325-2011005795-3412030966-"
    "3732123021-197586076", "15-2-2")


def extend() -> None:
    """Add the routines to Speakeasy's ntoskrnl. It builds the emulated
    kernel from this class, so before a driver loads."""
    from speakeasy.winenv.api.api import ApiHandler
    from speakeasy.winenv.api.kernelmode.ntoskrnl import Ntoskrnl
    if hasattr(Ntoskrnl, "SeExports"):
        return
    for argc, routine in ((5, RtlQueryRegistryValues),
                          (5, RtlQueryRegistryValuesEx),
                          (2, IoQueryFullDriverPath),
                          (4, IoAllocateDriverObjectExtension),
                          (2, IoGetDriverObjectExtension),
                          (1, IoDeleteDevice),
                          (3, RtlUnicodeStringToAnsiString)):
        name = routine.__name__
        setattr(Ntoskrnl, name, ApiHandler.apihook(name, argc=argc)(routine))
    Ntoskrnl.SeExports = ApiHandler.impdata("SeExports")(SeExports)


def complete_objects(emu: Any) -> None:
    """Fill the fields Speakeasy leaves NULL and Windows never does."""
    create, new_irp = emu.create_driver_object, emu.new_dispatch_irp
    size = emu.get_ptr_size()

    def create_driver_object(pe, name=None):
        # A WDM driver stores its AddDevice routine there first thing.
        driver = create(pe=pe, name=name)
        extension = emu.mem_map(0x100, tag="emu.object.DriverExtension")
        emu.mem_write(extension, driver.address.to_bytes(size, "little"))
        driver.read_back()
        driver.object.DriverExtension = extension
        driver.write_back()
        return driver

    def new_dispatch_irp(major, dev):
        irp = new_irp(major, dev)
        dev.file_object.object.DeviceObject = dev.address
        dev.file_object.write_back()
        location = irp.get_next_stack_loc()
        location.object.FileObject = dev.file_object.address
        location.write_back()
        return irp

    emu.create_driver_object = create_driver_object
    emu.new_dispatch_irp = new_dispatch_irp


def _write_string(emu: Any, at: int, buffer: int, length: int) -> None:
    """Fill a UNICODE_STRING / ANSI_STRING whose text ends in a NUL."""
    form = "<HH4xQ" if emu.get_ptr_size() == 8 else "<HHI"
    nul = 2 if length % 2 == 0 else 1
    emu.mem_write(at, struct.pack(form, length, length + nul, buffer))


def IoQueryFullDriverPath(self, emu, argv, ctx=None):
    driver_object, path = argv
    driver = emu.get_object_from_addr(driver_object)
    text = "\\SystemRoot\\System32\\drivers\\" + \
        driver.pe.emu_path.rpartition("\\")[2]
    data = text.encode("utf-16le")
    buffer = self.mem_alloc(len(data) + 2, tag="api.pool.IoQueryFullDriverPath")
    emu.mem_write(buffer, data + b"\0\0")
    _write_string(emu, path, buffer, len(data))
    return 0


def RtlUnicodeStringToAnsiString(self, emu, argv, ctx=None):
    destination, source, allocate = argv
    data = emu.read_unicode_string(source).encode("cp1252", "replace")
    size = emu.get_ptr_size()
    status = 0
    if allocate & 0xFF:
        buffer = self.mem_alloc(len(data) + 1,
                                tag="api.pool.RtlUnicodeStringToAnsiString")
        maximum = len(data) + 1
    else:
        maximum = int.from_bytes(emu.mem_read(destination + 2, 2), "little")
        buffer = int.from_bytes(emu.mem_read(destination + size, size),
                                "little")
        if maximum == 0:
            return _STATUS_BUFFER_OVERFLOW
        if len(data) + 1 > maximum:
            data = data[:maximum - 1]
            status = _STATUS_BUFFER_OVERFLOW
    emu.mem_write(buffer, data + b"\0")
    emu.mem_write(destination, struct.pack("<HH", len(data), maximum))
    emu.mem_write(destination + size, buffer.to_bytes(size, "little"))
    return status


def RtlQueryRegistryValues(self, emu, argv, ctx=None):
    """No value a driver looks for exists in the emulated registry: it gets
    the defaults of its table, or STATUS_OBJECT_NAME_NOT_FOUND."""
    _, path, table, _, _ = argv
    if path and ctx is not None:
        ctx.args["Path"].display = self.read_wide_string(path)
    size = emu.get_ptr_size()

    def pointer(at):
        return int.from_bytes(emu.mem_read(at, size), "little")

    for at in range(table, table + _MAX_QUERIES * 7 * size, 7 * size):
        routine, flags, _, context, kind, data, length = (
            pointer(at + field * size) for field in range(7))
        flags &= 0xFFFFFFFF
        if not routine and not flags & (_QUERY_SUBKEY | _QUERY_DIRECT):
            break
        if flags & _QUERY_REQUIRED:
            return _STATUS_OBJECT_NAME_NOT_FOUND
        kind, length = kind & 0xFF, length & 0xFFFFFFFF
        if not (flags & _QUERY_DIRECT and kind and data):
            continue
        if kind in (_REG_SZ, _REG_EXPAND_SZ):
            text = self.read_wide_string(data).encode("utf-16le") + b"\0\0"
            maximum = int.from_bytes(emu.mem_read(context + 2, 2), "little")
            buffer = pointer(context + size)
            if not buffer:
                maximum = len(text)
                buffer = self.mem_alloc(maximum, tag="api.pool.Registry")
            if len(text) <= maximum:
                emu.mem_write(buffer, text)
                emu.mem_write(context, struct.pack("<HH", len(text) - 2, maximum))
                emu.mem_write(context + size, buffer.to_bytes(size, "little"))
        else:
            if not length and kind == _REG_DWORD:
                length = 4
            emu.mem_write(context, emu.mem_read(data, length))
    return 0


def RtlQueryRegistryValuesEx(self, emu, argv, ctx=None):
    return RtlQueryRegistryValues(self, emu, argv, ctx)


def _extensions(emu: Any) -> dict[tuple[int, int], int]:
    if not hasattr(emu, "pry_driver_extensions"):
        emu.pry_driver_extensions = {}
    return emu.pry_driver_extensions


def IoAllocateDriverObjectExtension(self, emu, argv, ctx=None):
    driver_object, client_id, length, out = argv
    size = emu.get_ptr_size()
    known = _extensions(emu)
    if (driver_object, client_id) in known:
        emu.mem_write(out, bytes(size))
        return _STATUS_OBJECT_NAME_COLLISION
    block = self.mem_alloc(length or 1, tag="api.pool.DriverObjectExtension")
    emu.mem_write(block, bytes(length))
    known[driver_object, client_id] = block
    emu.mem_write(out, block.to_bytes(size, "little"))
    return 0


def IoGetDriverObjectExtension(self, emu, argv, ctx=None):
    return _extensions(emu).get((argv[0], argv[1]), 0)


def IoDeleteDevice(self, emu, argv, ctx=None):
    """Take the device off its driver's list. Drivers unload with ``while
    (DriverObject->DeviceObject) IoDeleteDevice(...)``."""
    for driver in emu.drivers:
        if not any(device.address == argv[0] for device in driver.devices):
            continue
        driver.read_back()
        for device in driver.devices:
            device.read_back()
        after = next(device.object.NextDevice for device in driver.devices
                     if device.address == argv[0])
        if driver.object.DeviceObject == argv[0]:
            driver.object.DeviceObject = after
            driver.write_back()
        for device in driver.devices:
            if device.object.NextDevice == argv[0]:
                device.object.NextDevice = after
                device.write_back()


def SeExports(self, ptr):
    emu = self.emu
    size = emu.get_ptr_size()
    base = emu.mem_map(0x1000, tag="emu.struct.SeExports")
    table = sids = b""
    for field in _SE_EXPORTS:
        if isinstance(field, int):
            table += struct.pack("<II", field, 0)
            continue
        authority, *parts = (int(part) for part in field.split("-"))
        table += (base + 0x400 + len(sids)).to_bytes(size, "little")
        sids += bytes([1, len(parts)]) + authority.to_bytes(6, "big")
        sids += struct.pack(f"<{len(parts)}I", *parts)
    emu.mem_write(base, table.ljust(0x400, b"\0") + sids)
    emu.mem_write(ptr, base.to_bytes(size, "little"))
    return ptr
