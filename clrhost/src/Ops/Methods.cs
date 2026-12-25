using Microsoft.Diagnostics.Runtime;

namespace Pry.ClrHost.Ops;

/// <summary>What <c>method_at</c> and <c>stack</c> say about a method.</summary>
internal static class Methods
{
    public static void Describe(Session s, Row row, ClrMethod method, ulong address)
    {
        string? signature = SignatureOf(s, method);
        row.Text("method", NameOf(s, method))
           .Text("signature", signature)
           .Text("type", s.NameOf(method.Type))
           .Text("module", ModuleOf(method))
           .Set("token", (method.MetadataToken & 0xFFFFFF) != 0 ? $"0x{method.MetadataToken:x8}" : null);

        if ((method.MetadataToken & 0xFFFFFF) == 0)
            row.Set("kind", "dynamic");         // made at run time, or a stub: it is in no assembly
        else if (s.WhyNameless(method.Type) is string why)
            row.Set("kind", why);

        // Not method.HotColdInfo: ClrMD describes only the code that the method uses now. .NET compiles a busy method
        // again, and the address may be in an older version; and of some methods that were compiled in advance
        // the runtime notes no code at all. The debugging DLL knows the code at every address.
        using var dac = new JitDac(method.Type.Heap.Runtime);
        if (!dac.TryGetCode(address, out JitCode code))
            return;                             // a stub that leads to the method, or a refused read, which is counted
        bool hot = Contains(code.Start, code.Size, address);
        if (!hot && !Contains(code.ColdStart, code.ColdSize, address))
            return;
        row.Set("il_offset", ILOffset(method, address))
           .Address("native_start", code.Start)
           .Set("native_size", code.Size)
           .Set("offset", hot ? address - code.Start : null)
           .Set("compilation", code.IsPrecompiled ? "ngen" : "jit");
    }

    /// <summary>
    /// The full name with the parameters; null when the target does not give all of it. The debugging DLL says
    /// "program.exe!Unknown" then, or leaves out the parameters: "Type.Method()".
    /// </summary>
    public static string? SignatureOf(Session s, ClrMethod method) => s.SignatureOf(method).Whole;

    /// <summary>The name alone, which may be known when the parameters are not.</summary>
    public static string? NameOf(Session s, ClrMethod method) =>
        s.NameOf(method);

    public static string? ModuleOf(ClrMethod method) =>
        method.Type.Module?.Name is string name ? RuntimeNames.Leaf(name) : null;

    /// <summary>
    /// The IL offset of the statement that the address belongs to. Null when the runtime does not say, as for
    /// the code that sets up and removes the stack frame. ClrMethod.GetILOffset gives a made-up number then.
    /// </summary>
    public static int? ILOffset(ClrMethod method, ulong address)
    {
        HotColdRegions code = method.HotColdInfo;
        if (!Contains(code.HotStart, code.HotSize, address) && !Contains(code.ColdStart, code.ColdSize, address))
            return null;
        ILToNativeMap? best = null;
        var map = method.ILOffsetMap;
        for (int i = 0; !map.IsDefault && i < map.Length; i++)
        {
            if (map[i].StartAddress <= address && address <= map[i].EndAddress
                && (best is null || map[i].StartAddress >= best.Value.StartAddress))
                best = map[i];
        }
        return best is { ILOffset: >= 0 } found ? found.ILOffset : null;
    }

    private static bool Contains(ulong start, uint size, ulong address) =>
        start != 0 && address >= start && address - start < size;
}
