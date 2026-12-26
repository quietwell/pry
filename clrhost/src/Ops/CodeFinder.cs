using System;
using System.Collections.Generic;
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

    /// <summary>For one that could not be told: the note is the only reason, whatever was refused on the way.</summary>
    public bool IsExplained { get; init; }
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
    private const string Changed = "the program has overwritten headers or tables of this image, as protectors do: only a method that it has used is found in there";
    private const string TooLarge = "the tables that say which method is where are larger than those of any usual program, and are not read: ask for fewer addresses at once";
    private const string OwnCode = "a small piece of code of the runtime itself (a stub), or data beside one; it can lead to a method";
    private const string NoStub = "the debugging DLL of the runtime takes it for the entry of a method, but the bytes there do not lead to one";

    private readonly TargetReader _reader = session.Reader;
    private readonly JitDac _dac = new(runtime);
    private readonly Dictionary<ulong, TableStart?> _starts = new();        // by the place of the image
    private readonly Dictionary<ulong, (uint Table, uint Size)?> _tables = new();   // the same
    private readonly Dictionary<ulong, bool> _areRight = new();             // by the place of the image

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
            return found is { Kind: CodeKind.Unknown, IsExplained: false } or { Image.Names: null, Method: null, Kind: CodeKind.Method } or { Image.MayBeUsed: true };
        });
        if (found.IsExplained)
            _reader.Miss(Gap.Unsupported);
        return found;
    }

    /// <summary>
    /// Whether the address lies in an image, but where that has no memory. The debugging DLL is refused there on every call. That
    /// alone does not tell it from a page that is refused for another reason, but the headers do.
    /// </summary>
    private bool HasNothingAt(ulong address)
    {
        ulong image = ImageAt(address, out ClrModule? module);
        return image != 0 && PortableExecutable.HasNothingAt(_reader, image, module?.MetadataAddress ?? 0, address) && !_reader.Read(address, out byte _);
    }

    private CodeOwner Look(ulong address)
    {
        long failures = _reader.Failures;
        bool isNearCode = TryGetCode(address, out JitCode code, out bool isAtStart);
        if (isNearCode && IsCore && code.IsPrecompiled && !IsFunction(code, address))
            return new CodeOwner(CodeKind.Unknown) { Note = Changed, IsExplained = true };
        if (isNearCode && code.Contains(address))
            return Known(code);
        bool isAsked = _reader.Failures == failures;
        if (IsCore && InImage(address, isNearCode ? code : null, isAtStart, isAsked ? null : _reader.LastShort, out bool isAnswered) is CodeOwner inImage)
        {
            if (inImage.Image is null)
                return inImage with { IsExplained = isAnswered && inImage is { Kind: CodeKind.Unknown, Note: not null } };
            return isAsked ? inImage : AskAgain(inImage, inImage.Image, address);
        }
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
        if (!IsCore && BehindProxy(address) is ClrMethod behind)
            return new CodeOwner(CodeKind.Method) { Method = behind };
        if (runtime.GetJitHelperFunctionName(address) is { Length: > 0 } helper)
            return new CodeOwner(CodeKind.Helper) { Helper = helper };
        // "None" is a claim about everything that the runtime has compiled: it finds nothing, too, when a list
        // that leads to the method cannot be read.
        if (_reader.Failures != failures)
            return new CodeOwner(CodeKind.Unknown);
        return IsForOwnCode(address) switch
        {
            true => new CodeOwner(CodeKind.Helper) { Note = OwnCode },
            false => new CodeOwner(CodeKind.None),
            null => new CodeOwner(CodeKind.Unknown),
        };
    }

    /// <summary>
    /// False when the table of functions of the image has none where the debugging DLL says that one starts. Somebody has written into the table then, and what
    /// the DLL has made of that is worth nothing: with zeros, a function that starts at the headers, or the right one with any size.
    /// It has just looked for the function in the same way, so this reads next to nothing.
    /// </summary>
    private bool IsFunction(JitCode code, ulong address)
    {
        ulong image = ImageAt(address, out ClrModule? module);
        if (image == 0 || code.Start <= image)
            return image == 0;
        bool isThere = true;
        _reader.Trial(() =>
        {
            if (!_tables.TryGetValue(image, out (uint Table, uint Size)? place))
                _tables[image] = place = HeaderOf(image, module, out ulong header) == NativeHeader.Found ? TableStart.PlaceOf(_reader, header) : null;
            uint entry = TableStart.EntryOf(_reader);
            if (place is not (uint table, uint size) || size < entry)
                return false;                               // the headers are gone, but the DLL does not need them
            long low = 0, high = size / entry - 1;
            while (low <= high)
            {
                long middle = (low + high) / 2;
                if (!_reader.Read(image + table + (ulong)middle * entry, out uint begin))
                    return false;
                if (image + begin == code.Start)
                    return false;
                if (image + begin < code.Start)
                    low = middle + 1;
                else
                    high = middle - 1;
            }
            isThere = false;
            return false;
        });
        return isThere;
    }

    /// <summary>
    /// The method behind an entry that the debugging DLL does not know; null when there is none. It has to know the method at least, and
    /// say that the entry jumps to it.
    /// </summary>
    private ClrMethod? BehindProxy(ulong address)
    {
        ClrMethod? method = null;
        _reader.Trial(() =>
        {
            if (Stubs.IsForProxies(_reader, address, out ulong start, out ulong methodDesc) && IsEntry(start, methodDesc))
                method = runtime.GetMethodByHandle(methodDesc);
            return false;
        });
        return method;
    }

    /// <summary>Whether the debugging DLL says that the code of a method starts here, or a stub for it.</summary>
    private bool IsEntry(ulong address, ulong methodDesc) =>
        _dac.TryGetCode(address, out JitCode code) ? code.Start == address && code.MethodDesc == methodDesc
            : runtime.GetMethodByInstructionPointer(address) is ClrMethod method && method.MethodDesc == methodDesc && Stubs.LeadsTo(_reader, address, methodDesc);

    /// <summary>
    /// Whether the runtime keeps small pieces of code of its own around an address: those that find the method of an
    /// interface, that take an argument away for a delegate, or that hand over a struct in a box. The debugging DLL lists such memory,
    /// but does not know what is in there. Null when a part of the list is missing.
    /// </summary>
    private bool? IsForOwnCode(ulong address)
    {
        const ulong Reserved = 0x10000;             // Windows gives memory in such blocks, so what lies in the same one is of the same owner
        if (session.PlacesOf(runtime).At(address) is not null || _reader.PlaceOf(address) is not null)
            return false;
        if (session.HeapsOf(runtime) is not ClrNativeHeapInfo[] heaps)
            return null;
        ClrNativeHeapInfo[] here = heaps.Where(h => h.MemoryRange.Contains(address)).ToArray();
        if (here.Length != 0)
        {
            return here.Any(h => h.Kind is NativeHeapKind.StubHeap or NativeHeapKind.FixupPrecodeHeap or NativeHeapKind.NewStubPrecodeHeap or NativeHeapKind.LookupHeap
                or NativeHeapKind.ResolveHeap or NativeHeapKind.DispatchHeap or NativeHeapKind.VtableHeap or NativeHeapKind.ThunkHeap or NativeHeapKind.ExecutableHeap
                or NativeHeapKind.LoaderCodeHeap or NativeHeapKind.HostCodeHeap);
        }
        // .NET Framework has a heap for code beside the others that the debugging DLL does not list.
        return heaps.Any(h => h.Kind is NativeHeapKind.StubHeap or NativeHeapKind.LowFrequencyHeap or NativeHeapKind.HighFrequencyHeap
            && address / Reserved >= h.MemoryRange.Start / Reserved && address / Reserved <= (h.MemoryRange.End - 1) / Reserved);
    }

    /// <summary>The nearest code that is at an address or before it, as the debugging DLL says, but in a ReadyToRun image not beyond the first function.</summary>
    /// <param name="address">The address.</param>
    /// <param name="code">The code.</param>
    /// <param name="isAtStart">Whether it has looked at all functions of the image before the address, and none of them is in use.</param>
    private bool TryGetCode(ulong address, out JitCode code, out bool isAtStart)
    {
        isAtStart = false;
        ClrModule? module = null;
        ulong image = IsCore ? ImageAt(address, out module) : 0;
        if (image == 0)
            return _dac.TryGetCode(address, out code);
        // The DLL keeps what it has read. So this has to be known before it is asked for the first time.
        if (!_starts.TryGetValue(image, out TableStart? start))
        {
            _reader.Trial(() =>
            {
                if (HeaderOf(image, module, out ulong header) == NativeHeader.Found)
                    start = TableStart.Of(_reader, _dac, image, header);
                return false;
            });
            _starts[image] = start;
        }
        return start is TableStart known ? known.TryGetCode(_reader, _dac, address, out code, out isAtStart) : _dac.TryGetCode(address, out code);
    }

    /// <summary>The image around an address; 0 when there is none.</summary>
    private ulong ImageAt(ulong address, out ClrModule? module)
    {
        module = session.PlacesOf(runtime).At(address);
        return module?.ImageBase ?? _reader.PlaceOf(address)?.Base ?? 0;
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
            isUsed = TryGetCode(odd, out code, out bool isAtStart) && code.Contains(odd);
            isUnused = !isUsed && (isAtStart || _reader.Failures == failures || session.Images[owner.Module.ImageBase].Tables!.IsEndOfSearch(_reader.LastShort));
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

    /// <summary>
    /// What an image says about its code; null when the address is in none, or in one that has only IL.
    /// <para>
    /// The program can overwrite the headers and tables of its images. The debugging DLL does not need them: it goes by what the
    /// runtime noted when it loaded the image. It cannot say whose code it is that has not been used, but that there is
    /// some. So "no method" needs both of them.
    /// </para>
    /// </summary>
    /// <param name="address">The address.</param>
    /// <param name="near">The nearest method before it that the debugging DLL found; null for none.</param>
    /// <param name="isAtStart">Whether it came to the start of the table, so that there are only methods that were not used.</param>
    /// <param name="refused">Where it was refused something; null when it was not.</param>
    /// <param name="isAnswered">Whether it could say all the same that there is code, or that there is none.</param>
    private CodeOwner? InImage(ulong address, JitCode? near, bool isAtStart, ulong? refused, out bool isAnswered)
    {
        isAnswered = false;
        long failures = _reader.Failures;
        ulong image = ImageAt(address, out ClrModule? module);
        if (image == 0)
            return null;
        if (!session.Images.TryGetValue(image, out ImageLook look))
        {
            look = Open(image, module);
            if (_reader.Failures != failures || session.IsStopped)
                return new CodeOwner(CodeKind.Unknown);     // it is not kept, so that the next one who asks has a hole, too
            session.Images[image] = look;
        }
        // Whether the debugging DLL knows code of this image that starts at the address or before it; null when it was refused something else.
        bool? isBehindCode = near is JitCode found ? found.IsPrecompiled ? true : null : isAtStart ? true : refused is not ulong at ? false : IsEndOfSearch(image, at) ? true : null;
        isAnswered = isBehindCode is not null;
        if (look.Damage == ImageDamage.TooLarge)
            return Unreadable(TooLarge);
        if (look.Damage != ImageDamage.None || (isBehindCode == true && look.Tables?.FitsTo(address, near?.Start ?? 0) != true))
            return Unreadable(Changed);
        if (look.Tables is not ReadyToRunImage tables)
            return module is not null && isBehindCode == false ? new CodeOwner(CodeKind.None) : null;
        ImageCode? code = tables.Find(address);
        if (_reader.Failures != failures)
            return new CodeOwner(CodeKind.Unknown);
        if (code is not ImageCode part)
            return new CodeOwner(CodeKind.None);
        if (module is not null && (isBehindCode == false || !IsRight(tables, module, near)))
            return Unreadable(Changed);
        return module is null || tables.IsComposite ? Unreadable(OfSeveral) : Name(tables, part, module);
    }

    /// <summary>
    /// Whether the image gives the methods in use to the same code as the runtime does. If not, its tables are not those that the runtime
    /// has read: moved by one entry, they give each function to the method beside it. The nearest one is looked at for each address, and
    /// others of the image once: the nearest can be generic, and those have a table of their own.
    /// </summary>
    /// <param name="tables">What the image says.</param>
    /// <param name="module">Its module.</param>
    /// <param name="near">The nearest method in use before the address.</param>
    private bool IsRight(ReadyToRunImage tables, ClrModule module, JitCode? near)
    {
        const int MaxOthers = 256;
        if (tables.IsComposite)
            return true;
        if (!_areRight.TryGetValue(module.ImageBase, out bool isRight))
        {
            isRight = true;
            _reader.Trial(() =>
            {
                ulong at = module.ImageBase + module.Size - 1;
                for (int i = 0; i < MaxOthers && isRight && !session.IsStopped; i++)
                {
                    if (!TryGetCode(at, out JitCode used, out _) || !used.IsPrecompiled || used.Start <= module.ImageBase || used.Start > at)
                        break;
                    isRight = Fits(tables, used);
                    at = used.Start - 1;
                }
                return false;
            });
            if (!session.IsStopped)
                _areRight[module.ImageBase] = isRight;
        }
        if (isRight && near is JitCode nearest)
        {
            _reader.Trial(() =>
            {
                isRight = Fits(tables, nearest);
                return false;
            });
        }
        return isRight;
    }

    /// <summary>False when the image and the runtime name different methods for the same code; true, too, when one of them does not say.</summary>
    private bool Fits(ReadyToRunImage tables, JitCode used) => tables.OwnerOf(used.Start) is not int row
        || !_dac.TryGetMethod(used.MethodDesc, out JitMethodData method) || (method.Token & 0xFFFFFF) == 0 || (method.Token & 0xFFFFFF) == row;

    private ImageLook Open(ulong image, ClrModule? module)
    {
        NativeHeader found = HeaderOf(image, module, out ulong header);
        if (found != NativeHeader.Found)
            return new ImageLook(null, found == NativeHeader.None ? ImageDamage.None : ImageDamage.Inconsistent);
        int room = ReadyToRunImage.MaxTables - session.Images.Values.Sum(i => i.Tables?.Size ?? 0);
        ReadyToRunImage? tables = ReadyToRunImage.Read(_reader, image, module?.Size ?? 0, header, isComposite: module is null, room, out ImageDamage damage);
        return new ImageLook(tables, damage);
    }

    private NativeHeader HeaderOf(ulong image, ClrModule? module, out ulong header)
    {
        if (module is not null)
            return PortableExecutable.FindNativeHeader(_reader, image, module.Size, out header);
        // A composite image is no assembly, so the runtime does not list it.
        header = _reader.ExportOf(image, "RTR_HEADER");
        return header == 0 ? NativeHeader.None : NativeHeader.Found;
    }

    private bool IsEndOfSearch(ulong image, ulong refused)
    {
        bool isEnd = false;
        _reader.Trial(() =>
        {
            isEnd = ReadyToRunImage.IsEndOfSearch(_reader, image, refused);
            return false;
        });
        return isEnd;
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
            session.MissName(module);                             // there is code of it, so it has metadata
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

    /// <summary>
    /// The entry that .NET Framework gives to a method of a class whose objects can live elsewhere (MarshalByRefObject), when somebody asks
    /// for its address: it jumps to the method, except for an object that only stands for another one. The debugging DLL does
    /// not know this kind, so that it names a method is no proof yet.
    /// </summary>
    /// <param name="reader">The target.</param>
    /// <param name="address">Where the entry may be.</param>
    /// <param name="start">Where it jumps to.</param>
    /// <param name="methodDesc">The method that it names.</param>
    public static bool IsForProxies(TargetReader reader, ulong address, out ulong start, out ulong methodDesc)
    {
        // test rcx, rcx; je +12h; mov rax, [rcx]; mov r10, type of those objects; cmp rax, r10; je +0Ch; mov rax, start; jmp rax;
        // mov r10, method; mov rax, where all of them go; jmp rax
        const int Length = 57;
        start = methodDesc = 0;
        if (reader.PointerSize != 8 || !reader.Read(address, out ulong first) || (first & 0xFFFFFFFFFF) != 0x12_74C9_8548)
            return false;
        Span<byte> code = stackalloc byte[Length];
        if (reader.Read(address, code) != Length || !code[5..10].SequenceEqual((ReadOnlySpan<byte>)[0x48, 0x8B, 0x01, 0x49, 0xBA])
            || !code[18..25].SequenceEqual((ReadOnlySpan<byte>)[0x49, 0x3B, 0xC2, 0x74, 0x0C, 0x48, 0xB8])
            || !code[33..37].SequenceEqual((ReadOnlySpan<byte>)[0xFF, 0xE0, 0x49, 0xBA]) || !code[45..47].SequenceEqual((ReadOnlySpan<byte>)[0x48, 0xB8])
            || !code[55..57].SequenceEqual((ReadOnlySpan<byte>)[0xFF, 0xE0]))
            return false;
        start = BitConverter.ToUInt64(code[25..]);
        methodDesc = BitConverter.ToUInt64(code[37..]);
        return true;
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
