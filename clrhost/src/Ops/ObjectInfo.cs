using System.Collections.Generic;
using System.Text.Json;
using Microsoft.Diagnostics.Runtime;

namespace Pry.ClrHost.Ops;

/// <summary>One object: all of its fields, or the items of an array.</summary>
internal sealed class ObjectInfo : IOp
{
    public string Name => "object";

    public object Run(Session s, JsonElement args)
    {
        ulong address = Args.Address(args, "address", 0);
        string wanted = Args.Text(args, "type");
        var rows = new RowList(s.Reader);
        Row? about = null;
        object? refusal = null;
        string? token = null;
        bool calm = false;
        long total = 0;
        ObjectsLook.Attempt(s, () =>
        {
            var look = new ObjectsLook(s, args);
            try
            {
                if (look.ObjectAt(address, out string why) is not ClrType type)
                {
                    throw new ObjectsRefusal("invalid_address", $"there is no object at {Text.Hex(address)}: {why}",
                        "the garbage collector moves objects, so an address from an earlier answer may be out of date. "
                        + "Find the object again with find_objects or read_path");
                }
                Expect(look, type, wanted, address);
                about = Describe(look, address, type, rows, out total);
            }
            catch (ObjectsRefusal e)
            {
                refusal = e.ToAnswer();
            }
            (token, calm) = (look.Token, look.Heap.CanWalkHeap);
        });
        return new { @object = about, rows, total, refusal, calm, token };
    }

    /// <summary>The object may be another one by now; somebody who knows its type can have that noticed.</summary>
    public static void Expect(ObjectsLook look, ClrType type, string wanted, ulong address)
    {
        if (wanted.Length == 0)
            return;
        (string place, string name, string unknown) = ObjectsTypes.Split(wanted, look.Types.IsPlace);
        string key = ObjectsNames.Key(name);
        for (ClrType? level = type; level is not null; level = level.BaseType)
        {
            if (ObjectsNames.IsMeant(key, look.NameOf(level)) && (place.Length == 0 || (level.Module is ClrModule module && ObjectsTypes.IsNamed(module, place))))
                return;
        }
        if (unknown.Length != 0)
            throw ObjectsWalk.NoPlace(unknown);
        throw new ObjectsRefusal("invalid_address", $"the object at {Text.Hex(address)} is a {Text.Quote(look.NameOf(type))}, not a {Text.Quote(wanted)}",
            "the garbage collector moves objects, so another one may be there by now. Find the object again with find_objects or read_path");
    }

    private static Row Describe(ObjectsLook look, ulong address, ClrType type, RowList rows, out long total)
    {
        var values = new ObjectsValues(look);
        Found found = values.ReadObject(address, type);
        Row about = found.Into(new Row());
        about["address"] = Text.Hex(address);
        about.Set("size", look.SizeOf(address, type))
            .Text("module", type.Module?.Name is string module ? RuntimeNames.Leaf(module) : null)
            .Address("method_table", type.MethodTable)
            .Set("generation", GenerationOf(look, address));

        var walk = new ObjectsWalk(look, values);
        if (found.Kind == Found.Array)
        {
            total = (int)about["length"]!;
            walk.Rows(found, total).TrueForAll(rows.Add);
            return about;
        }
        total = 0;
        foreach ((ClrInstanceField field, System.Func<Found> read) in values.FieldsOf(found))
        {
            if (look.Session.IsStopped || rows.IsFull)
                break;
            look.Seen.Row = (int)total++;
            Found value = values.Expand(read());
            Row row = ObjectsValues.Name(new Row(), field);
            if (found.Kind == Found.Object && field.ContainingType.MethodTable != type.MethodTable)
                row.Text("declared_by", look.NameOf(field.ContainingType));
            rows.Add(value.Into(row));
        }
        look.Seen.Row = -1;
        if (ObjectsControls.IsControl(type) && new ObjectsControls(look, values).Describe(found) is Row control)
            about.Set("control", control);
        return about;
    }

    public static string? GenerationOf(ObjectsLook look, ulong address) => look.Heap.GetSegmentByAddress(address) is ClrSegment segment
        ? segment.Kind switch
        {
            GCSegmentKind.Large => "large",
            GCSegmentKind.Pinned => "pinned",
            GCSegmentKind.Frozen => "frozen",
            _ => segment.GetGeneration(address) switch { Generation.Generation0 => "0", Generation.Generation1 => "1", Generation.Generation2 => "2", _ => null },
        } : null;
}
