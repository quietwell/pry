using System.Collections.Generic;
using System.Linq;
using System.Text.Json;
using Microsoft.Diagnostics.Runtime;

namespace Pry.ClrHost.Ops;

/// <summary>The value that a path of fields, items and keys leads to. The whole way is gone anew each time.</summary>
internal sealed class ReadPath : IOp
{
    public string Name => "read_path";

    public object Run(Session s, JsonElement args)
    {
        string value = Args.Text(args, "value");
        // Whether an exclamation mark ends the name of a module takes a look at the modules.
        ObjectsPath? path = value.Contains('!') ? null : ObjectsPath.Parse(value);
        string wanted = Args.Text(args, "type");
        var rows = new RowList(s.Reader);
        object? refusal = null;
        string? token = null;
        bool calm = false;
        long? total = null;
        ObjectsWalk? walk = null;
        ObjectsLook.Attempt(s, () =>
        {
            var look = new ObjectsLook(s, args);
            var values = new ObjectsValues(look);
            path ??= ObjectsPath.Parse(value, look.Types.IsPlace);
            int from = look.FirstChar;
            look.FirstChar = 0;
            walk = new ObjectsWalk(look, values) { WantLast = () => look.FirstChar = from };
            try
            {
                if (path.Address != 0 && look.ObjectAt(path.Address, out _) is ClrType type)
                    ObjectInfo.Expect(look, type, wanted, path.Address);
                if (path.Steps.Count == 0)
                    look.FirstChar = from;
                Found found = walk.Follow(path);
                if (walk.WantsAll)
                {
                    look.FirstChar = 0;
                    (total, List<Row> items) = walk.All(found);
                    items.TrueForAll(rows.Add);
                }
                else
                {
                    rows.Add(Describe(look, values, walk, found, path));
                }
            }
            catch (ObjectsRefusal e)
            {
                refusal = look.Refuse(e, isByName: path.Address == 0);
            }
            (token, calm) = (look.Token, look.Heap.CanWalkHeap);
        });
        return new { rows, total, refusal, notes = walk?.Notes ?? [], way = walk?.Way ?? [], calm, token };
    }

    private static Row Describe(ObjectsLook look, ObjectsValues values, ObjectsWalk walk, Found found, ObjectsPath path)
    {
        look.FirstChar = 0;
        Row row = values.Expand(found, isWanted: true).Into(new Row().Text("path", path.UpTo(path.Steps.Count)));
        if (found.Kind == Found.Array)
            row.Set("items", walk.Rows(found, (int)found.More.First(m => m.Key == "length").Value!, isPart: true));
        if (found.ObjectType is not null && ObjectsControls.IsControl(found.ObjectType)
            && new ObjectsControls(look, values).Describe(found) is Row control)
            row.Set("control", control);
        return row;
    }
}
