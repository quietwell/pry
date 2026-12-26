"""The verbs about objects on the main fixture: against its manifest, against SOS,
on WinForms controls, and while the garbage collector moves everything."""
from __future__ import annotations

import asyncio
import ctypes
import json
import re
import sys
from contextlib import contextmanager
from ctypes import wintypes

import pytest

from ._fixture import (  # noqa: F401 — pytest finds the fixtures by name
    VARIANTS,
    WINFORMS_VARIANTS,
    ask_debugger,
    start_target,
    target,
)
from .test_clr_real import HELPERS, Tool
from .test_objects_real import rows_of
from ._objects_rig import dump_of, fixture_program, text_of, whole, zoo

pytestmark = [
    pytest.mark.skipif(sys.platform != "win32", reason="Windows only"),
    *(pytest.mark.skipif(not (HELPERS / arch / "pry-clrhost.exe").is_file(),
                         reason=f"helper {arch} is not built: run scripts/build_clrhost.ps1")
      for arch in ("win-x64", "win-x86"))]


@pytest.fixture(scope="module")
def store(tmp_path_factory):
    return tmp_path_factory.mktemp("store")


@pytest.fixture(scope="module")
def target_dump(target, store):  # noqa: F811
    return dump_of(target, store)


@pytest.fixture(params=["live", "dump"])
async def ask(request, target, target_dump, store):  # noqa: F811
    where = {"pid": target.pid} if request.param == "live" else {"path": target_dump}
    async with Tool(store, target.client) as rig:
        async def call(verb: str, **args) -> dict:
            return await rig.call(verb, **{"limit": 256, **where, **args})

        call.source = request.param
        yield call


# ---------------------------------------------------------- the manifest ----

def plain(row: dict) -> dict:
    """A row of ours in the words of the manifest, without the parts of an object."""
    kind = {"number": "primitive", "bool": "primitive"}.get(row["kind"], row["kind"])
    out = {"kind": kind, "type": row["type"]}
    if kind == "primitive":
        out["value"] = whole(row["value"])
    elif kind in ("string", "null", "char"):
        out["value"] = row["value"]
    elif kind == "enum":
        out.update(value=row["value"], label=row["label"])
    elif kind == "array":
        out["length"] = row["length"]
    if "name" in row:
        out.update(name=row["name"], field_type=row.get("declared") or row["type"])
        if "property" in row:
            out["auto_property"] = row["property"]
    return out


async def compare(ask, path: str, wanted: dict, row: dict, owner: str = "") -> int:
    """Goes down through everything that the manifest has; how many values that were."""
    expected = {k: v for k, v in wanted.items() if k not in ("fields", "items", "declaring_type")}
    assert plain(row) == expected, path
    if owner and "declaring_type" in wanted:
        assert row.get("declared_by", owner) == wanted["declaring_type"], path
    count = 1
    if "items" in wanted:
        items = rows_of(await ask("read_path", value=path + "[*]"))
        assert len(items) == wanted["length"] == len(wanted["items"])
        for i, item in enumerate(items):
            count += await compare(ask, f"{path}[{i}]", wanted["items"][i], item)
    if "fields" in wanted:
        fields = row.get("fields")
        if fields is None:
            [again] = rows_of(await ask("read_path", value=path))
            fields = again["fields"]
        assert [f["name"] for f in fields] == [f["name"] for f in wanted["fields"]], path
        for theirs, ours in zip(wanted["fields"], fields):
            # a name that a derived class hides is reached by way of the base class
            base = ".base" if "declared_by" in ours and row["kind"] == "object" else ""
            count += await compare(ask, f"{path}{base}.{theirs['name']}" if "<" not in theirs["name"]
                                   else f"{path}{base}[\"{theirs['name']}\"]", theirs, ours, row["type"])
    return count


async def test_every_static_of_the_manifest(ask, target):  # noqa: F811
    seen = 0
    by_type: dict[str, list[dict]] = {}
    for entry in target.manifest["statics"]:
        by_type.setdefault(entry["declaring_type"], []).append(entry)
    for type_name, entries in by_type.items():
        rows = {r["name"]: r for r in rows_of(await ask("statics", type=type_name))}
        for entry in entries:
            path = f"{type_name}.{entry.get('auto_property') or entry['name']}"
            seen += await compare(ask, path, entry, rows[entry["name"]])
            [row] = rows_of(await ask("read_path", value=path))
            assert text_of(row) == text_of(rows[entry["name"]])
    assert seen > 60
    assert "Pry.Fixture.Known" in by_type


async def test_all_widgets(ask, target):  # noqa: F811
    count = target.manifest["widgets"]
    seen, cursor = set(), ""
    while cursor is not None:
        # with fields= the rows are objects, and not lines of text as in any long list
        body = await ask("find_objects", type="Pry.Fixture.Widget", limit=500, cursor=cursor,
                         fields=["address", "preview"])
        cursor = body["summary"].get("next_cursor")
        assert (cursor is not None) == body["summary"]["truncated"]
        assert body["summary"]["matches"] == body["summary"]["item_total"] == count
        for row in body["data"]["items"]:
            found = re.fullmatch(r'Id=(\d+), Name="widget-(\d+)"', row["preview"])
            assert found and found[1] == found[2], row
            seen.add(int(found[1]))
    assert seen == set(range(count))
    [one] = rows_of(await ask("find_objects", type="Pry.Fixture.Widget", where={"Name": "widget-77"}))
    rows = rows_of(await ask("object", address=one["address"], type="Pry.Fixture.Widget"))
    assert {r["name"]: r["value"] for r in rows} == {"Id": 77, "Name": "widget-77"}


# --------------------------------------------------- SOS as second judge ----

@pytest.mark.parametrize("variant", ["net48-x64", "net48-x86"])
async def test_sos_sees_the_same_object(variant, store):
    """!do on the objects of our answers and !da on an array, in .NET Framework."""
    with fixture_program(variant) as on:
        async with Tool(store, on.client) as rig:
            async def get(path: str) -> dict:
                return rows_of(await rig.call("read_path", value=f"Pry.Fixture.Known.{path}", pid=on.pid))[0]

            root, primes, box = await get("Root"), await get("Primes"), await get("IntBox")
            items = rows_of(await rig.call("object", address=primes["address"], pid=on.pid))
            info = (await rig.call("object", address=root["address"], pid=on.pid))["data"]["object"]
        texts = ask_debugger(on, f"!do {root['address']}", f"!da -details {primes['address']}",
                             f"!do {box['address']}")
    do, da, do_box = texts
    assert re.search(r"^Name:\s+Pry\.Fixture\.Node\s*$", do, re.M)
    assert int(re.search(r"^MethodTable:\s+([0-9a-f`]+)", do, re.M)[1].replace("`", ""), 16) \
        == int(info["method_table"], 16)
    assert int(re.search(r"^Size:\s+(\d+)", do, re.M)[1]) == info["size"]
    for text, row in ((do, root), (do_box, box)):
        # MT Field Offset Type VT Attr Value Name
        theirs = [(m[1], m[2]) for m in re.finditer(r"instance\s+(\S+)\s+(\S+)\s*$", text, re.M)]
        assert sorted(name for _, name in theirs) == sorted(f["name"] for f in row["fields"])
        for value, name in theirs:
            ours = [f for f in row["fields"] if f["name"] == name]
            if len(ours) != 1 or ours[0]["kind"] == "struct":
                continue
            [field] = ours
            if "address" in field:
                assert int(value.replace("`", ""), 16) == int(field["address"], 16), name
            elif field["kind"] == "null":
                assert int(value.replace("`", ""), 16) == 0, name
            else:
                assert int(value) == whole(field["value"]), name
    assert f"Array:       Rank 1, Number of elements {len(items)}" in da or \
        re.search(rf"Number of elements {len(items)}\b", da)
    values = [int(v) for v in re.findall(r"instance\s+(-?\d+)\s+m_value", da)]
    assert values == [i["value"] for i in items] == [2, 3, 5, 7, 11]


# -------------------------------------------------------------- WinForms ----

@pytest.fixture(scope="module", params=WINFORMS_VARIANTS)
def desktop(request):
    with fixture_program(request.param) as made:
        yield made


@pytest.fixture(scope="module")
def desktop_dump(desktop, store):
    return dump_of(desktop, store)


@pytest.fixture(params=["live", "dump"])
async def look(request, desktop, desktop_dump, store):
    where = {"pid": desktop.pid} if request.param == "live" else {"path": desktop_dump}
    async with Tool(store, desktop.client) as rig:
        async def call(verb: str, **args) -> dict:
            return await rig.call(verb, **{"limit": 256, **where, **args})

        call.source = request.param
        yield call


async def test_an_empty_text_field_is_not_an_empty_text(look, desktop):
    boxes = {b["name"]: b for b in desktop.manifest["winforms"]["text_boxes"]}
    shown, hidden = boxes["pryTextBox"], boxes["pryHiddenBox"]
    body = await look("find_objects", type="System.Windows.Forms.TextBox")
    rows = rows_of(body)
    assert len(rows) == 2
    by_window = {r["control"]["hwnd"]: r["control"] for r in rows}
    assert by_window[None]["value"] == hidden["text"]
    held = by_window[hex(int(shown["hwnd"], 16))]
    assert held["kind"] == "in_window" and held["value"] is None and "Windows holds" in held["note"]
    warning = next(w for w in body["warnings"] if "held by Windows" in w)
    assert "NOT known" in warning and held["hwnd"] in warning and "desktop_manage" in warning
    if look.source == "live":
        steps = body["next"]
        assert set(steps) == {"capture", "window_tree"}
        assert steps["capture"] == {
            "tool": "desktop_manage", "action": "capture",
            "args": {"action": "capture", "hwnd": held["hwnd"], "name": "lab.user"}}
    else:
        assert "next" not in body          # the window may be gone by now

    # the same by path: the property, and the field that is null
    body = await look("read_path", value=shown["path"] + ".Text")
    [row] = body["data"]["items"]
    assert body["coverage"] == {"scope": "enumeration", "status": "partial", "limits": ["text_in_windows"]}
    assert (row["kind"], row["value"], row["hwnd"]) == ("in_window", None, held["hwnd"])
    assert any("getter, which was not run" in w for w in body["warnings"])
    [row] = rows_of(await look("read_path", value=hidden["path"] + ".Text"))
    assert row["value"] == hidden["text"]
    field = shown["text_field"]["name"]
    [row] = rows_of(await look("read_path", value=f"{shown['path']}.{field}"))
    assert row["kind"] == "null" and "does not mean that it is empty" in row["note"], row
    [row] = rows_of(await look("read_path", value=shown["path"]))
    assert row["control"]["kind"] == "in_window"

    # and as one of all fields of the object
    body = await look("object", address=row["address"], type="System.Windows.Forms.TextBox")
    [text] = [r for r in rows_of(body) if r["name"] == field]
    assert text["hwnd"] == held["hwnd"] and "does not mean" in text["note"]
    assert body["data"]["object"]["control"]["kind"] == "in_window"


async def test_a_control_with_names_of_its_own(look):
    """Its _text is not the text of the control, although WinForms calls it so."""
    wanted = "text of the control with names of its own"
    body = await look("read_path", value="Pry.Fixture.Desktop.OwnHidden.Text")
    assert rows_of(body)[0]["value"] == wanted
    for name, value in (("_text", "not the text of the control"), ("text", "not this one, too"), ("window", 5)):
        [row] = rows_of(await look("read_path", value=f"Pry.Fixture.Desktop.OwnHidden.{name}"))
        assert row["value"] == value
    [row] = rows_of(await look("read_path", value="Pry.Fixture.Desktop.OwnHidden"))
    assert (row["control"]["value"], row["control"]["hwnd"]) == (wanted, None)
    # the one on the form has a window, and what WinForms keeps of its text then differs by version
    body = await look("read_path", value="Pry.Fixture.Desktop.Own.Text")
    [row] = body["data"]["items"]
    assert row["hwnd"] and (row["kind"] == "in_window" or row["value"] == wanted), body
    body = await look("find_objects", type="Pry.Fixture.OwnNames", where={"Text": wanted})
    assert body["summary"]["matches"] >= 1


async def test_from_the_process_to_a_field_of_its_window(look, desktop):
    """The example of docs/CLR.md: nothing has to be known about the program."""
    [form] = rows_of(await look("find_objects", type="System.Windows.Forms.Form", derived=True))
    assert form["type"] == "Pry.Fixture.FixtureForm" and form["control"]["kind"] == "in_window"
    body = await look("object", address=form["address"], type=form["type"])
    own = [row["name"] for row in body["data"]["items"] if "declared_by" not in row]
    assert own == ["Box", "HiddenBox"]
    names = {row["name"] for row in rows_of(await look(
        "statics", type="System.Windows.Forms.Application", filter="forms"))}
    windows = "forms.list" if "forms" in names else "s_forms.InnerList"
    path = f"System.Windows.Forms.Application.{windows}[0]"
    hidden = {b["name"]: b for b in desktop.manifest["winforms"]["text_boxes"]}["pryHiddenBox"]
    [row] = rows_of(await look("read_path", value=path + ".HiddenBox.Text"))
    assert row["value"] == hidden["text"]
    body = await look("read_path", value=path + ".Box.Text")
    assert body["data"]["items"][0]["kind"] == "in_window"
    assert body["coverage"]["limits"] == ["text_in_windows"]
    body = await look("read_path", value=path + ".Nope")
    assert "Box: System.Windows.Forms.TextBox" in body["data"]["fields"]


async def test_a_text_in_a_window_is_no_reason_to_leave_out_a_control(look, desktop):
    """No match on Text may look like 'there is no such control'."""
    shown, hidden = desktop.manifest["winforms"]["text_boxes"]
    assert shown["hwnd"]
    body = await look("find_objects", type="System.Windows.Forms.TextBox", where={"Text": shown["text"]})
    assert body["coverage"] == {"scope": "enumeration", "status": "partial", "limits": ["text_in_windows"]}, body
    assert "held by Windows" in str(body["warnings"])
    body = await look("find_objects", type="System.Windows.Forms.TextBox", where={"Text": hidden["text"]})
    assert body["summary"]["matches"] == 1 and body["coverage"]["status"] == "partial"


# ------------------------------------------------------- moving objects ----

@pytest.mark.parametrize("variant", ["net48-x64", "net48-x86", "net10-x64", "net10-x86"])
async def test_values_are_right_while_everything_moves(variant, store):
    """Thing i has number i and text 'thing i', always; what is not that was put
    together from two objects."""
    said = 0
    with zoo(variant, "--sway", "3") as on:
        async with Tool(store, on.client) as rig:
            for i in range(0, 200, 5):
                body = await rig.call("read_path", value=f"Pry.Zoo.Moving.Things[{i}]", pid=on.pid)
                assert body["ok"], body
                for row in body["data"]["items"]:
                    if row["kind"] == "unstable":
                        assert row["value"] is None and row.keys() <= {"path", "type", "kind", "value"}
                        assert "moving_objects" in body["coverage"]["limits"]
                        continue
                    values = {f["name"]: f["value"] for f in row["fields"] if f["name"] != "Partner"}
                    assert values == {"Number": i, "Text": f"thing {i}"}, body
                    said += 1
                if not body["data"]["items"]:
                    assert body["coverage"]["status"] == "unknown", body
                    assert "moving_objects" in body["coverage"]["limits"]
            body = await rig.call("read_path", value="Pry.Zoo.Moving.Things[*]", pid=on.pid, limit=200)
            for row in body["data"]["items"]:
                if row["kind"] == "object":
                    assert row["type"] == "Pry.Zoo.Thing"
            body = await rig.call("find_objects", type="Pry.Zoo.Thing", where={"Number": 7}, pid=on.pid)
            assert body["ok"]
            for row in body["data"]["items"]:
                if row.get("kind") == "unstable":
                    assert "address" not in row and "moving_objects" in body["coverage"]["limits"]
                    continue
                assert row["preview"].startswith('Number=7, Text="thing 7"'), row
        assert on.proc.poll() is None
    assert said > 20, "nothing was ever stable, so this test has shown nothing"


@contextmanager
def stopped(on):
    """As process_manage(action='suspend') does it."""
    kernel32, ntdll = ctypes.WinDLL("kernel32", use_last_error=True), ctypes.WinDLL("ntdll")
    kernel32.OpenProcess.restype = wintypes.HANDLE
    process = wintypes.HANDLE(kernel32.OpenProcess(0x0800, False, on.pid))
    assert process, ctypes.get_last_error()
    try:
        assert ntdll.NtSuspendProcess(process) == 0
        try:
            yield
        finally:
            ntdll.NtResumeProcess(process)
    finally:
        kernel32.CloseHandle(process)


@pytest.mark.parametrize("variant", VARIANTS)
async def test_churn(variant, store):
    """The object is replaced several times a millisecond. Nobody can read that from
    outside, so the answer says so, and what it advises works."""
    with fixture_program(variant, "--churn") as on:
        churn = on.manifest["churn"]["static"]
        path = f"{churn['declaring_type']}.{churn['name']}"
        wanted = {f["name"]: f["value"] for f in churn["fields"]}

        def judge(body: dict) -> bool:
            assert body["ok"], body
            rows = body["data"]["items"]
            if not rows or rows[0]["kind"] in ("unstable", "unreadable"):
                assert body["coverage"]["status"] != "complete", body
                said = str(body["warnings"])
                assert "call again" in said, body
                if "moving_objects" in body["coverage"]["limits"]:
                    assert "suspend" in said and "dump" in said, body
                return False
            fields = {f["name"]: f for f in rows[0]["fields"]}
            assert fields.keys() == wanted.keys(), body
            missing = [f for f in fields.values() if f["kind"] == "unreadable"]
            # a null that is claimed to be one would be wrong: there never is any
            assert all(f["value"] == wanted[n] for n, f in fields.items() if f not in missing), \
                json.dumps(rows[0])
            if missing:
                assert body["coverage"]["status"] != "complete", body
                assert all(f["value"] is None and f["note"] for f in missing), body
            return not missing

        async with Tool(store, on.client) as rig:
            for _ in range(8):
                judge(await rig.call("read_path", value=path, pid=on.pid))
                body = await rig.call("find_objects", type=churn["type"], pid=on.pid)
                assert body["ok"], body
                for row in body["data"]["items"]:
                    if row.get("kind") == "unstable":
                        assert "address" not in row, row
                        continue
                    assert row["preview"] in ('Number=77, Text="rrr-restless"', "Number=0, Text=null",
                                              "Number=77, Text=null"), body
            for _ in range(20):
                with stopped(on):          # not while the garbage collector is at work
                    if judge(await rig.call("read_path", value=path, pid=on.pid)):
                        break
                await asyncio.sleep(0.01)
            else:
                pytest.fail("never right, not even while the process stood still")
        assert on.proc.poll() is None


@pytest.mark.parametrize("variant", ["net48-x64", "net10-x64", "net10-x86"])
async def test_an_address_of_before_is_not_trusted(variant, store):
    with zoo(variant) as on:
        async with Tool(store, on.client) as rig:
            [row] = rows_of(await rig.call("read_path", value="Pry.Zoo.Moving.Thing", pid=on.pid))
            old = row["address"]
            on.command("move")
            [row] = rows_of(await rig.call("read_path", value="Pry.Zoo.Moving.Thing", pid=on.pid))
            assert row["address"] != old, "it has not moved, so this test shows nothing"
            assert row["fields"][0]["value"] == 12345
            body = await rig.call("object", address=old, type="Pry.Zoo.Thing", pid=on.pid)
            if body["ok"] and body["data"]["items"]:
                # another Thing may be there by now, but then it is a whole one
                values = {r["name"]: r["value"] for r in body["data"]["items"]}
                assert values["Text"] == f"thing {values['Number']}"
            else:
                assert body.get("error", {}).get("kind") == "invalid_address" or \
                    body["coverage"]["status"] == "unknown", body
                assert "garbage collector moves objects" in str(body)
