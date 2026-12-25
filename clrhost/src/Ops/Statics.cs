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
        string module = "";
        if (name.IndexOfAny(['!', '<', '[']) is > 0 and int mark && name[mark] == '!')
            (module, name) = (name[..mark], name[(mark + 1)..]);
        var rows = new RowList(s.Reader);
        object? refusal = null;
        string? token = null;
        bool calm = false;
        s.Attempt(() =>
        {
            var look = new ObjectsLook(s, args);
            try
            {
                List(look, name, module, rows);
            }
            catch (ObjectsRefusal e)
            {
                refusal = e.ToAnswer();
            }
            (token, calm) = (look.Token, look.Heap.CanWalkHeap);
        });
        return new { rows, refusal, calm, token };
    }

    private static void List(ObjectsLook look, string name, string module, RowList rows)
    {
        var values = new ObjectsValues(look);
        List<(ClrType Type, string Module)> types = new ObjectsWalk(look, values).TypesNamed(name, module);
        var statics = new ObjectsStatics(look, values);
        bool hasDomains = look.Runtime.AppDomains.Length > 1;
        foreach ((ClrType type, string from) in types)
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
                        List<(ClrThread? Thread, ClrAppDomain? Domain, Found Value)> all = statics.Read(perThread);
                        if (all.Count == 0)
                        {
                            all.Add((null, type.Module.AppDomain, new Found { Kind = Found.Uninitialized, Type = look.ShapeOf(field).Name,
                                Note = "each thread has its own value, and none has used the type so far" }));
                        }
                        foreach ((ClrThread? thread, ClrAppDomain? domain, Found value) in all)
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
                    row.Text("module", from);
                more(row);
                rows.Add(values.Expand(value).Into(row));
            }
        }
        look.Seen.Row = -1;
    }
}
