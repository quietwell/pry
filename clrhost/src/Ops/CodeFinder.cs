using System;
using System.Linq;
using Microsoft.Diagnostics.Runtime;

namespace Pry.ClrHost.Ops;

internal enum CodeKind
{
    /// <summary>It could not be told; the answer has a hole for it.</summary>
    Unknown,

    /// <summary>Certainly no code of a .NET method.</summary>
    None,
    Method,

    /// <summary>A routine of the runtime itself.</summary>
    Helper,
}

/// <summary>What is at an address.</summary>
internal sealed record CodeOwner(CodeKind Kind)
{
    /// <summary>Null for a method that the runtime does not know yet; then there is <see cref="Image"/>.</summary>
    public ClrMethod? Method { get; init; }

    /// <summary>The code that the address is in; null for the entry of a method, a stub that leads to its code.</summary>
    public JitCode? Code { get; init; }

    /// <summary>The method as its image describes it.</summary>
    public ImageOwner? Image { get; init; }

    public string? Helper { get; init; }

    /// <summary>Why it could not be told, or not all of it, when that is more than memory which was not there.</summary>
    public string? Note { get; init; }
}

/// <summary>A method in a ReadyToRun image that the program has not used yet.</summary>
/// <param name="Names">Null when they could not be read, which is counted.</param>
internal sealed record ImageOwner(ClrModule Module, int Token, ImageCode Code, ImageMethod? Names)
{
    /// <summary>The runtime could not be asked whether it knows the method. If so, it knows more than the image does.</summary>
    public bool MayBeUsed { get; init; }
}

/// <summary>
/// Finds the method whose code is at an address, and names none that is not proven to be it.
/// <para>
/// The debugging DLL alone is no proof. It answers with the nearest method before the address that it knows: for what lies
/// behind the end of a method, and for each method of a ReadyToRun image that the program has not used yet. So the address has
/// to be inside of the code that it tells, or the image has to say whose code it is, or the bytes at the address have
/// to be a stub that leads to the method.
/// </para>
/// </summary>
internal sealed class CodeFinder(Session session, ClrRuntime runtime) : IDisposable
{
    private const string OfSeveral = "the code of several assemblies is in this image, and the part of it that says which method "
        + "is where is not read. A method that the program has used already is found";
    private const string OfOther = "it is code of a generic method of another assembly, made for certain types; which method is not read";
    private const string NoArguments = "it is made for certain types, and what these are is not read";
    private const string Unclear = "the image does not give this code to one method";
    private const string NoStub = "the debugging DLL of the runtime takes it for the entry of a method, but the bytes there do not lead to one";

    private readonly TargetReader _reader = session.Reader;
    private readonly JitDac _dac = new(runtime);

    private bool IsCore => runtime.ClrInfo.Flavor == ClrFlavor.Core;

    /// <summary>When it is unknown, that is counted as missing; what was missing on the way to a proven answer is not.</summary>
    public CodeOwner Find(ulong address)
    {
        if (session.IsStopped)
            return new CodeOwner(CodeKind.Unknown);
        if (!_reader.CanExist(address))             // ClrMD would cut it to 32 bits and find what is there
            return new CodeOwner(CodeKind.None);
        CodeOwner found = new(CodeKind.Unknown);
        _reader.Trial(() =>
        {
            long failures = _reader.Failures;
            if (!session.AttemptOne(() => found = Look(address)) || session.IsStopped)
                found = new CodeOwner(CodeKind.Unknown);
            // The debugging DLL also takes the bytes at the address for pointers and follows them. Where no method can
            // be, that they lead nowhere says nothing.
            if (found is { Kind: CodeKind.Unknown, Note: null } && !session.IsStopped && (session.CannotBeManaged(runtime, address) || HasNothingAt(address)))
                found = new CodeOwner(CodeKind.None);
            // Only what lies in a module that is known, or in none of all of them, is certainly no method.
            if (found.Kind == CodeKind.None && !session.PlacesOf(runtime).IsWhole && session.PlacesOf(runtime).At(address) is null)
                found = new CodeOwner(CodeKind.Unknown);
            if (found.Kind == CodeKind.Unknown && _reader.Failures == failures)
                _reader.Miss(session.PlacesOf(runtime).IsWhole ? Gap.Inconsistent : Gap.Refused);
            return found is { Kind: CodeKind.Unknown } or { Image.Names: null, Method: null, Kind: CodeKind.Method } or { Image.MayBeUsed: true };
        });
        return found;
    }

    /// <summary>
    /// Whether the address lies in an image, but where that has no memory. The debugging DLL is refused there on every call. That
    /// alone does not tell it from a page that is refused for another reason, but the headers do.
    /// </summary>
    private bool HasNothingAt(ulong address)
    {
        ClrModule? module = session.PlacesOf(runtime).At(address);
        ulong image = module?.ImageBase ?? _reader.PlaceOf(address)?.Base ?? 0;
        return image != 0 && PortableExecutable.HasNothingAt(_reader, image, module?.MetadataAddress ?? 0, address) && !_reader.Read(address, out byte _);
    }

    private CodeOwner Look(ulong address)
    {
        long failures = _reader.Failures;
        bool isNearCode = _dac.TryGetCode(address, out JitCode code);
        if (isNearCode && code.Contains(address))
            return Known(code);
        bool isAsked = _reader.Failures == failures;
        if (IsCore && InImage(address) is CodeOwner inImage)
            return inImage.Image is null || isAsked ? inImage : AskAgain(inImage, inImage.Image, address);
        if (isNearCode)
        {
            // Behind the end of a method, and before the next one. But a ReadyToRun image has to say so itself.
            return new CodeOwner((IsCore && code.IsPrecompiled) || _reader.Failures != failures ? CodeKind.Unknown : CodeKind.None);
        }
        if (runtime.GetMethodByInstructionPointer(address) is ClrMethod method)
        {
            // The runtime's own C++ code can be a method, too, which then has no other code.
            if (method.NativeCode == address || Stubs.LeadsTo(_reader, address, method.MethodDesc))
                return new CodeOwner(CodeKind.Method) { Method = method };
            return _reader.Failures == failures ? Unreadable(NoStub) : new CodeOwner(CodeKind.Unknown);
        }
        if (runtime.GetJitHelperFunctionName(address) is { Length: > 0 } helper)
            return new CodeOwner(CodeKind.Helper) { Helper = helper };
        // "None" is a claim about everything that the runtime has compiled: it finds nothing, too, when a list
        // that leads to the method cannot be read.
        return new CodeOwner(_reader.Failures == failures ? CodeKind.None : CodeKind.Unknown);
    }

    private CodeOwner Known(JitCode code) => runtime.GetMethodByHandle(code.MethodDesc) is ClrMethod owner
        ? new CodeOwner(CodeKind.Method) { Method = owner, Code = code } : new CodeOwner(CodeKind.Unknown);

    /// <summary>
    /// The image tells the method, but something was refused when the debugging DLL was asked for it. That may be a list of the
    /// methods in use. Or it is only what the DLL took for a stub, but at an odd address it looks for none; or it has looked
    /// for a method in use until the memory ended.
    /// </summary>
    private CodeOwner AskAgain(CodeOwner found, ImageOwner owner, ulong address)
    {
        ulong odd = owner.Code.Start | 1;
        JitCode code = default;
        bool isUsed = false, isUnused = false;
        _reader.Trial(() =>
        {
            long failures = _reader.Failures;
            isUsed = _dac.TryGetCode(odd, out code) && code.Contains(odd);
            isUnused = !isUsed && (_reader.Failures == failures || session.Images[owner.Module.ImageBase]!.IsEndOfSearch(_reader.LastShort));
            return false;
        });
        if (isUsed && code.Contains(address))
            return Known(code);
        return isUnused ? found : found with { Image = owner with { MayBeUsed = true } };
    }

    private CodeOwner Unreadable(string note)
    {
        _reader.Miss(Gap.Unsupported);
        return new CodeOwner(CodeKind.Unknown) { Note = note };
    }

    // ----------------------------------------------- ReadyToRun images ----

    /// <summary>What an image says about its code; null when the address is in none.</summary>
    private CodeOwner? InImage(ulong address)
    {
        long failures = _reader.Failures;
        ClrModule? module = session.PlacesOf(runtime).At(address);
        ulong image = module?.ImageBase ?? _reader.PlaceOf(address)?.Base ?? 0;
        if (image == 0)
            return null;
        if (!session.Images.TryGetValue(image, out ReadyToRunImage? tables))
        {
            tables = Open(image, module);
            if (_reader.Failures != failures)
                return new CodeOwner(CodeKind.Unknown);     // it is not kept, so that the next one who asks has a hole, too
            session.Images[image] = tables;
        }
        if (tables is null)
            return null;                                    // only IL, or no .NET at all
        ImageCode? code = tables.Find(address);
        if (_reader.Failures != failures)
            return new CodeOwner(CodeKind.Unknown);
        if (code is not ImageCode part)
            return new CodeOwner(CodeKind.None);
        return module is null || tables.IsComposite ? Unreadable(OfSeveral) : Name(tables, part, module);
    }

    private ReadyToRunImage? Open(ulong image, ClrModule? module)
    {
        if (module is not null)
            return PortableExecutable.TryFindNativeHeader(_reader, image, out ulong header) ? ReadyToRunImage.Read(_reader, image, header, isComposite: false) : null;
        // A composite image is no assembly, so the runtime does not list it.
        return _reader.ExportOf(image, "RTR_HEADER") is ulong found and not 0 ? ReadyToRunImage.Read(_reader, image, found, isComposite: true) : null;
    }

    private CodeOwner Name(ReadyToRunImage tables, ImageCode code, ClrModule module)
    {
        int row = code.Row;
        if (code.Instance >= 0)
        {
            int at = code.Instance;
            ReadyToRunSignature.Method signature = ReadyToRunSignature.Read(tables.Signatures, ref at, names: null);
            if (signature.IsOfOtherModule)
                return Unreadable(OfOther);
            row = signature.Row;
        }
        if (row == 0)
            return Unreadable(Unclear);
        ImageMethod? names = null;
        string? note = null;
        long failures = _reader.Failures;
        if (ObjectsMetadata.Read(session, module) is ObjectsMetadata metadata)
        {
            try
            {
                names = new ReadyToRunNames(session, runtime, module, metadata).Describe(tables, code, row);
            }
            catch (NotSupportedException e)
            {
                Log.Write($"no name for the code at 0x{code.Start:x}: {e.Message}");
                _reader.Miss(Gap.Unsupported);
                note = NoArguments;
            }
        }
        else if (_reader.Failures == failures)
        {
            session.MissName();                             // there is code of it, so it has metadata
        }
        if (_reader.Failures != failures)
            names = null;                                   // a part of them may be missing or another one
        const int MethodTable = 0x06000000;
        return new CodeOwner(CodeKind.Method) { Image = new ImageOwner(module, MethodTable | row, code, names), Note = note };
    }

    public void Dispose() => _dac.Dispose();
}

/// <summary>
/// The small pieces of code that .NET makes for a method before it has any: they hand over the method to the compiler, or jump
/// to its code later. A stub names its method; that proves that one starts at an address.
/// </summary>
internal static class Stubs
{
    private const int MaxLength = 24;

    /// <summary>Whether the bytes at an address are such a stub for a method. False, too, when they cannot be read.</summary>
    public static bool LeadsTo(TargetReader reader, ulong address, ulong methodDesc)
    {
        Span<byte> code = stackalloc byte[MaxLength];
        return reader.Read(address, code) == code.Length
            && (reader.PointerSize == 8 ? LeadsTo64(reader, address, code, methodDesc) : LeadsTo32(reader, address, code, methodDesc));
    }

    private static bool LeadsTo64(TargetReader reader, ulong address, ReadOnlySpan<byte> code, ulong methodDesc)
    {
        // .NET Framework: mov r10, method
        if (code[0] == 0x49 && code[1] == 0xBA)
            return BitConverter.ToUInt64(code[2..]) == methodDesc;
        // .NET 7 and later: mov r10, [method], for some behind jmp [target]
        int at = code[0] == 0xFF && code[1] == 0x25 ? 6 : 0;
        if (code[at] == 0x4C && code[at + 1] == 0x8B && code[at + 2] == 0x15)
            return Is(reader, address + (uint)at + 7 + (ulong)(long)BitConverter.ToInt32(code[(at + 3)..]), methodDesc);
        return IsNumbered(reader, address, code, methodDesc, alignment: 8);
    }

    private static bool LeadsTo32(TargetReader reader, ulong address, ReadOnlySpan<byte> code, ulong methodDesc)
    {
        // .NET Framework: mov eax, method, for objects of other domains behind a nop
        int at = code[0] == 0x90 ? 1 : 0;
        if (code[at] == 0xB8)
            return BitConverter.ToUInt32(code[(at + 1)..]) == methodDesc;
        // .NET 7 and later: mov eax, [method], for some behind jmp [target]
        at = code[0] == 0xFF && code[1] == 0x25 ? 6 : 0;
        if (code[at] == 0xA1)
            return Is(reader, BitConverter.ToUInt32(code[(at + 1)..]), methodDesc);
        // .NET Framework: mov al, number; jmp to where all of a group make the method of it:
        // movzx eax, al; shl eax, 2; add eax, first method of the group
        if (code[0] == 0xB0 && code[2] == 0xEB)
        {
            ulong end = address + 4 + (ulong)(sbyte)code[3];
            Span<byte> common = stackalloc byte[11];
            return reader.Read(end, common) == common.Length && common[..7].SequenceEqual((ReadOnlySpan<byte>)[0x0F, 0xB6, 0xC0, 0xC1, 0xE0, 0x02, 0x05])
                && BitConverter.ToUInt32(common[7..]) + code[1] * 4u == methodDesc;
        }
        return IsNumbered(reader, address, code, methodDesc, alignment: 4);
    }

    /// <summary>
    /// Before .NET 7: 8 bytes, a call or a jump and then 5E or 5F, the number of the method in its group, and how many such stubs
    /// follow; behind the last one is the place of the group.
    /// </summary>
    private static bool IsNumbered(TargetReader reader, ulong address, ReadOnlySpan<byte> code, ulong methodDesc, uint alignment) =>
        code[0] is 0xE8 or 0xE9 && code[5] is 0x5E or 0x5F
        && reader.ReadPointer(address + 8 * (code[7] + 1UL), out ulong group) && group + code[6] * alignment == methodDesc;

    private static bool Is(TargetReader reader, ulong address, ulong value) => reader.ReadPointer(address, out ulong found) && found == value;
}
