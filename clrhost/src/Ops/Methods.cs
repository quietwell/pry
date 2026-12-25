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

        // .NET compiles a busy method again. ClrMD describes the newest code only; about an address in an
        // older version it would tell the numbers of the wrong one.
        HotColdRegions code = method.HotColdInfo;
        bool hot = Contains(code.HotStart, code.HotSize, address);
        if (!hot && !Contains(code.ColdStart, code.ColdSize, address))
            return;
        row.Set("il_offset", ILOffset(method, address))
           .Address("native_start", code.HotStart)
           .Set("native_size", code.HotSize)
           .Set("offset", hot ? address - code.HotStart : null)
           .Set("compilation", method.CompilationType switch
           {
               MethodCompilationType.Jit => "jit",
               MethodCompilationType.Ngen => "ngen",
               _ => null,
           });
    }

    /// <summary>
    /// The full name with the parameters; null when the target does not give all of it. The debugging DLL says
    /// "program.exe!Unknown" then, or leaves out the parameters: "Type.Method()".
    /// </summary>
    public static string? SignatureOf(Session s, ClrMethod method) => s.SignatureOf(method).Whole;

    /// <summary>The name alone, which may be known when the parameters are not.</summary>
    public static string? NameOf(Session s, ClrMethod method) =>
        s.SignatureOf(method) is { Whole: null, Name: null } ? null : method.Name;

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
