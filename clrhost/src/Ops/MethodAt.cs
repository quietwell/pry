using System.Collections.Generic;
using System.Linq;
using System.Text.Json;
using Microsoft.Diagnostics.Runtime;

namespace Pry.ClrHost.Ops;

/// <summary>Tells which method the machine code at an address belongs to.</summary>
internal sealed class MethodAt : IOp
{
    private const int MaxAddresses = 1024;

    public string Name => "method_at";

    public object Run(Session s, JsonElement args)
    {
        List<ulong> addresses = Args.List(args, "addresses").Select(a => Args.Address(a, "addresses")).ToList();
        if (addresses.Count > MaxAddresses)
            throw new OpException("bad_arg", $"{addresses.Count} addresses at once; at most {MaxAddresses}");

        ClrRuntime? runtime = null;
        s.Attempt(() => runtime = s.Runtime(args));
        using CodeFinder? finder = runtime is null ? null : new CodeFinder(s, runtime);
        var rows = new RowList(s.Reader);
        foreach (ulong address in addresses)
            rows.Add(InOrder(Look(s, finder, address), address));
        return new { rows };
    }

    private static Row Look(Session s, CodeFinder? finder, ulong address)
    {
        CodeOwner found = finder?.Find(address) ?? new CodeOwner(s.IsStopped || s.Reader.CanExist(address) ? CodeKind.Unknown : CodeKind.None);
        var row = new Row();
        if (found.Kind == CodeKind.Method)
            s.AttemptOne(() => Methods.Describe(s, row, found, address));
        if (s.IsStopped)                // what was read last may be wrong
            return new Row().Set("status", "unknown");
        if (found.Note is not null)
            row.Set("note", found.Note);
        return found.Kind switch
        {
            CodeKind.Method => row.Set("status", "method"),
            CodeKind.Helper => row.Set("status", "jit_helper").Text("method", found.Helper),
            CodeKind.None => row.Set("status", "not_managed"),
            _ => row.Set("status", "unknown"),
        };
    }

    private static Row InOrder(Row row, ulong address)
    {
        Row ordered = new Row().Set("address", Text.Hex(address));
        foreach (string key in (string[])["status", "method", "signature", "type", "module", "token", "il_offset",
                                          "native_start", "native_size", "offset", "compilation"])
            ordered.Set(key, row.GetValueOrDefault(key));
        foreach (string key in (string[])["kind", "note", "truncated"])
        {
            if (row.TryGetValue(key, out object? value))
                ordered.Set(key, value);
        }
        return ordered;
    }
}
