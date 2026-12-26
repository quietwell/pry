using System;
using System.Collections.Generic;
using System.Linq;
using System.Text.Json;
using Microsoft.Diagnostics.Runtime;

namespace Pry.ClrHost.Ops;

/// <summary>The static fields of a type with their values.</summary>
internal sealed class Statics : IOp
{
    public string Name => "statics";

    public object Run(Session s, JsonElement args)
    {
        string name = Args.Text(args, "type").Trim();
        if (name.Length is 0 or > 4096)
            throw new OpException("bad_arg", "'type' has to be the full name of a type", "like MyApp.Settings, or MyApp.Cache<System.Int32>");
        var rows = new RowList(s.Reader);
        var notes = new List<string>();
        object? refusal = null;
        string? token = null;
        bool calm = false;
        ObjectsLook.Attempt(s, () =>
        {
            var look = new ObjectsLook(s, args);
            try
            {
                List(look, name, rows, notes);
            }
            catch (ObjectsRefusal e)
            {
                refusal = look.Refuse(e, isByName: true);
            }
            (token, calm) = (look.Token, look.Heap.CanWalkHeap);
        });
        return new { rows, refusal, notes, calm, token };
    }

    private static void List(ObjectsLook look, string name, RowList rows, List<string> notes)
    {
        var values = new ObjectsValues(look);
        var walk = new ObjectsWalk(look, values);
        List<ClrType> types = walk.TypesNamed(name);
        if (types.Count == 1 && !look.IsWhole && !name.StartsWith("0x", StringComparison.OrdinalIgnoreCase))
            notes.Add($"these are the values in {walk.MayBeOthers(types[0].Module)}");
        var statics = new ObjectsStatics(look, values);
        bool hasDomains = look.Runtime.AppDomains.Length > 1;
        foreach (ClrType type in types)
        {
            foreach (ClrField field in type.StaticFields.Concat<ClrField>(type.ThreadStaticFields))
            {
                if (look.Session.IsStopped || rows.IsFull)
                    return;
                look.Session.AttemptOne(() =>
                {
                    look.Seen.Row = rows.Count;
                    if (field is ClrThreadStaticField perThread)
                    {
                        foreach ((ClrThread? thread, ClrAppDomain? domain, Found value) in statics.Read(perThread))
                        {
                            look.Seen.Row = rows.Count;
                            Add(value, field, r => InDomain(r, domain).Set("managed_id", thread?.ManagedThreadId).Set("tid", thread?.OSThreadId));
                        }
                    }
                    else if (field is ClrStaticField own)
                    {
                        foreach ((ClrAppDomain domain, Found value) in statics.Read(own))
                        {
                            look.Seen.Row = rows.Count;
                            Add(value, field, r => InDomain(r, domain));
                        }
                    }
                });
            }

            Row InDomain(Row row, ClrAppDomain? domain) =>
                hasDomains ? row.Text("app_domain", domain is null ? null : ObjectsLook.NameOf(domain)) : row;

            void Add(Found value, ClrField field, Action<Row> more)
            {
                Row row = ObjectsValues.Name(new Row(), field);
                if (types.Count > 1)
                    row.Text("module", look.Session.NameOf(type.Module)).Text("module_base", ObjectsTypes.BaseOf(type.Module));
                more(row);
                rows.Add(values.Expand(value).Into(row));
            }
        }
        look.Seen.Row = -1;
    }
}
