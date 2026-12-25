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
        var rows = new RowList(s.Reader);
        foreach (ulong address in addresses)
            rows.Add(Look(s, runtime, address));
        return new { rows };
    }

    private static Row Look(Session s, ClrRuntime? runtime, ulong address)
    {
        var row = new Row();
        if (!s.IsStopped && !s.Reader.CanExist(address))        // ClrMD would cut it to 32 bits and find what is there
            return InOrder(row.Set("status", "not_managed"), address);
        if (runtime is not null && !s.IsStopped)
        {
            // "Not managed" is a claim about everything that the runtime has compiled: ClrMD finds nothing,
            // too, when a list that leads to the method cannot be read. But the debugging DLL also takes the
            // bytes at the address for pointers and follows them; where no method can be, that says nothing.
            bool isWhole = false;
            s.Reader.Trial(() =>
            {
                long failures = s.Reader.Failures;
                bool ok = s.AttemptOne(() => Find(s, row, runtime, address));
                bool isFound = row.ContainsKey("status");
                isWhole = ok && (isFound || s.Reader.Failures == failures);
                bool isStray = !isWhole && !isFound && !s.IsStopped && s.CannotBeManaged(runtime, address);
                isWhole |= isStray;
                return !isStray;
            });
            if (isWhole && !s.IsStopped)
            {
                row.TryAdd("status", "not_managed");
                return InOrder(row, address);
            }
        }
        return InOrder(new Row().Set("status", "unknown"), address);
    }

    private static void Find(Session s, Row row, ClrRuntime runtime, ulong address)
    {
        if (runtime.GetMethodByInstructionPointer(address) is ClrMethod method)
        {
            row.Set("status", "method");
            Methods.Describe(s, row, method, address);
        }
        else if (runtime.GetJitHelperFunctionName(address) is { Length: > 0 } helper)
        {
            row.Set("status", "jit_helper").Text("method", helper);
        }
    }

    private static Row InOrder(Row row, ulong address)
    {
        Row ordered = new Row().Set("address", Text.Hex(address));
        foreach (string key in (string[])["status", "method", "signature", "type", "module", "token", "il_offset",
                                          "native_start", "native_size", "offset", "compilation"])
            ordered.Set(key, row.GetValueOrDefault(key));
        foreach (string key in (string[])["kind", "truncated"])
        {
            if (row.TryGetValue(key, out object? value))
                ordered.Set(key, value);
        }
        return ordered;
    }
}
