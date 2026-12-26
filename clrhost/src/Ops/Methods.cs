using Microsoft.Diagnostics.Runtime;

namespace Pry.ClrHost.Ops;

/// <summary>What <c>method_at</c> and <c>stack</c> say about a method.</summary>
internal static class Methods
{
    /// <param name="owner">Has a method.</param>
    public static void Describe(Session s, Row row, CodeOwner owner, ulong address)
    {
        if (owner.Method is not ClrMethod method)
        {
            Describe(row, owner.Image!, address);
            return;
        }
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
        if (owner.Code is not JitCode code)
            return;                             // a stub that leads to the method
        row.Set("il_offset", ILOffset(method, address))
           .Address("native_start", code.Start)
           .Set("native_size", code.Size)
           .Set("offset", code.IsHot(address) ? address - code.Start : null)
           .Set("compilation", !code.IsPrecompiled ? "jit" : method.Type.Heap.Runtime.ClrInfo.Flavor == ClrFlavor.Core ? "r2r" : "ngen");
    }

    /// <summary>
    /// A method that the program has not used yet: the runtime knows nothing of it, and so not either which statement belongs
    /// to the address.
    /// </summary>
    private static void Describe(Row row, ImageOwner method, ulong address) => row
        .Text("method", method.Names?.Name)
        .Text("signature", method.Names?.Signature)
        .Text("type", method.Names?.Type)
        .Text("module", ModuleOf(method.Module))
        .Set("token", $"0x{method.Token:x8}")
        .Address("native_start", method.Code.Start)
        .Set("native_size", method.Code.Size)
        .Set("offset", method.Code.IsCold ? null : address - method.Code.Start)
        .Set("compilation", "r2r");

    /// <summary>
    /// The full name with the parameters; null when the target does not give all of it. The debugging DLL says
    /// "program.exe!Unknown" then, or leaves out the parameters: "Type.Method()".
    /// </summary>
    public static string? SignatureOf(Session s, ClrMethod method) => s.SignatureOf(method).Whole;

    /// <summary>The same for what is at an address; null, too, when that is no method.</summary>
    public static string? SignatureOf(Session s, CodeOwner owner) => owner.Method is ClrMethod method ? SignatureOf(s, method) : owner.Image?.Names?.Signature;

    /// <summary>The name alone, which may be known when the parameters are not.</summary>
    public static string? NameOf(Session s, ClrMethod method) =>
        s.NameOf(method);

    public static string? ModuleOf(ClrMethod method) => ModuleOf(method.Type.Module);

    public static string? ModuleOf(CodeOwner owner) => owner.Method is ClrMethod method ? ModuleOf(method) : ModuleOf(owner.Image?.Module);

    private static string? ModuleOf(ClrModule? module) => module?.Name is string name ? RuntimeNames.Leaf(name) : null;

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
