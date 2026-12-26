using System;
using System.Buffers.Binary;
using System.Collections.Generic;
using System.Linq;
using System.Reflection;
using System.Reflection.Metadata;
using System.Reflection.PortableExecutable;
using System.Runtime.InteropServices;
using System.Threading;
using ICSharpCode.Decompiler;
using ICSharpCode.Decompiler.CSharp;
using ICSharpCode.Decompiler.CSharp.OutputVisitor;
using ICSharpCode.Decompiler.CSharp.Syntax;
using ICSharpCode.Decompiler.Metadata;
using ICSharpCode.Decompiler.TypeSystem;

namespace Pry.ClrHost.Ops;

/// <summary>
/// An assembly as C#. Nothing of it is ever run or loaded. It comes from the target and may have been made to break
/// tools: what the decompiler throws becomes a problem of the one method, and a stop is obeyed. What it cannot be
/// protected from, like structures that are nested without end, ends this process and nothing else: <see cref="DeepThread"/>.
/// </summary>
internal sealed class AssemblyCode : IDisposable
{
    private const int MaxProblems = 20;
    private const int MaxNative = 100;

    private readonly AssemblyImage _image;
    private readonly PEReader _reader;
    private readonly PEFile _file;

    public AssemblyCode(AssemblyImage image)
    {
        _image = image;
        try
        {
            _reader = new PEReader(ImmutableCollectionsMarshal.AsImmutableArray(image.Bytes));
            // The name is ours: the decompiler makes paths of it.
            _file = new PEFile("assembly", _reader);
        }
        catch (Exception e) when (e is BadImageFormatException or MetadataFileNotSupportedException or InvalidOperationException
                                    or OverflowException or ArgumentException)
        {
            _reader?.Dispose();
            throw new OpException("pe_parse", $"its metadata is damaged: {Text.Quote(e.Message)}");
        }
    }

    public MetadataReader Metadata => _file.Metadata;

    /// <summary>The name of the assembly in its own metadata; null when there is none.</summary>
    public string? Name
    {
        get
        {
            try
            {
                return _file.Metadata.IsAssembly ? _file.Metadata.GetString(_file.Metadata.GetAssemblyDefinition().Name) : null;
            }
            catch (BadImageFormatException)
            {
                return null;
            }
        }
    }

    /// <summary>Methods whose code is damaged or was not read, also those of nested types.</summary>
    public List<Member> Problems { get; } = [];

    public int ProblemCount { get; private set; }

    /// <summary>
    /// Methods that a C++ compiler has made machine code of, also those of nested types. They have no IL. Of a native image
    /// of .NET Framework they are the methods that are marked so: it does not have their code, so nothing here proves it.
    /// </summary>
    public List<Member> Native { get; } = [];

    public int NativeCount { get; private set; }

    /// <summary>
    /// The text of a type or member. The type system reads the target, so it is made on this thread; the rest needs a
    /// larger stack. OperationCanceledException when the time is up or the call was stopped.
    /// </summary>
    public AssemblyText Decompile(Session s, AssemblyTypes types, EntityHandle handle, AssemblyReferences references, CancellationTokenSource limit)
    {
        var settings = new DecompilerSettings(LanguageVersion.Latest) { ShowXmlDocumentation = false, ThrowOnAssemblyResolveErrors = false };
        var text = new AssemblyText();
        Exception? error = null;
        references.Main = _file;
        try
        {
            var system = new DecompilerTypeSystem(_file, references, settings);
            DeepThread.Run("decompiler", () =>
            {
                try
                {
                    Write(text, types, handle, new CSharpDecompiler(system, settings)
                    {
                        CancellationToken = limit.Token,
                        DocumentationProvider = new NoDocumentation(),
                    }, settings);
                }
                catch (Exception e)
                {
                    error = e;
                }
            }, () =>
            {
                // When the decompiler does not stop soon after this, pry ends this process.
                if (s.IsStopped)
                    limit.Cancel();
            });
        }
        catch (Exception e) when (e is not OperationCanceledException)
        {
            error = e;
        }
        limit.Token.ThrowIfCancellationRequested();
        if (error is null)
            return text;
        Log.Write(error.ToString());
        throw new OpException("decode_failed", $"the decompiler gave up: {Explain(error)}",
            "the assembly may be damaged, or made to break decompilers. Take the members one by one with token=");
    }

    private void Write(AssemblyText text, AssemblyTypes types, EntityHandle handle, CSharpDecompiler decompiler, DecompilerSettings settings)
    {
        // Only a type that is not inside another one has a namespace to show.
        SyntaxTree tree = handle.Kind == HandleKind.TypeDefinition && types.OwnerOf(handle) is var type && !types.IsNested(type)
            ? decompiler.DecompileTypes([type]) : decompiler.Decompile(handle);
        foreach (DecompilerException problem in decompiler.Errors)
            Note(types, problem);
        decompiler.CancellationToken.ThrowIfCancellationRequested();
        try
        {
            tree.AcceptVisitor(new CSharpOutputVisitor(text, settings.CSharpFormattingOptions));
        }
        catch (AssemblyText.FullException)
        {
            // the text says so itself
        }
    }

    /// <summary>
    /// The members of a type with the size of their code; a property stands for its methods. A method that cannot be read
    /// is a problem: the decompiler leaves only a comment in its place.
    /// </summary>
    public List<Member> Look(AssemblyTypes types, EntityHandle handle, CancellationToken cancelled)
    {
        var members = new List<Member>();
        if (handle.Kind == HandleKind.MethodDefinition)
            Check(new Member(handle, "method", types.MemberName(handle)), cancelled);
        if (handle.Kind != HandleKind.TypeDefinition)
            return members;
        HashSet<EntityHandle> accessors = types.AccessorsOf((TypeDefinitionHandle)handle);
        var open = new Queue<TypeDefinitionHandle>([(TypeDefinitionHandle)handle]);
        var seen = new HashSet<TypeDefinitionHandle>(open);
        while (open.TryDequeue(out TypeDefinitionHandle type))
        {
            foreach (Member member in types.MembersOf(type))
            {
                cancelled.ThrowIfCancellationRequested();
                Member found = member.Kind == "method" ? Check(member, cancelled) : member;
                if (type == handle && !accessors.Contains(member.Handle))
                    members.Add(found);
                if (member.Kind == "type" && seen.Add((TypeDefinitionHandle)member.Handle))
                    open.Enqueue((TypeDefinitionHandle)member.Handle);
            }
        }
        return members;
    }

    public void Dispose()
    {
        _file.Dispose();
        _reader.Dispose();
    }

    private Member Check(Member method, CancellationToken cancelled)
    {
        if (method.Problem is not null)
            return Note(method);
        MethodDefinition definition = _file.Metadata.GetMethodDefinition((MethodDefinitionHandle)method.Handle);
        int address = definition.RelativeVirtualAddress;
        if (address == 0)
            return method;
        if (!definition.HasBody())                                  // the decompiler goes by this, too
            return CheckHidden(method, definition, cancelled);
        try
        {
            MethodBodyBlock body = _reader.GetMethodBody(address);
            Member found = method with { ILSize = body.GetILReader().Length };
            return _image.Lacks(new Piece(Math.Max(0, _image.ToOffset(address)), Math.Max(1, body.Size)))
                ? Note(found with { Problem = "a part of its code could not be read from the target" }) : found;
        }
        catch (Exception e) when (e is BadImageFormatException or InvalidOperationException or OverflowException or ArgumentException)
        {
            bool isMissing = _image.ToOffset(address) is var offset and >= 0 && _image.Lacks(new Piece(offset, SizeOf(offset)));
            return Note(method with
            {
                Problem = isMissing ? "its code could not be read from the target" : $"its code is damaged: {e.Message}",
            });
        }
    }

    /// <summary>
    /// A method that has an address but no IL, by its flags: the text has nothing but its declaration. That is all there is
    /// when a C++ compiler has made machine code of it. But anybody can set flags, so IL that hides behind them is a problem,
    /// and so is what cannot be told.
    /// </summary>
    private Member CheckHidden(Member method, MethodDefinition definition, CancellationToken cancelled)
    {
        const MethodImplAttributes MachineCode = MethodImplAttributes.Native | MethodImplAttributes.Unmanaged;
        const MethodImplAttributes KindOfCode = MethodImplAttributes.CodeTypeMask | MethodImplAttributes.ManagedMask | MethodImplAttributes.InternalCall;
        const int Header = 12;
        const string ByItsFlags = "by its flags it has no IL, so the text has only its declaration, but ";
        // These flags together are how C++/CLI marks its machine code.
        bool isMarked = (definition.ImplAttributes & KindOfCode) == MachineCode && (definition.Attributes & MethodAttributes.PinvokeImpl) != 0;
        int address = definition.RelativeVirtualAddress, offset = _image.ToOffset(address);
        if (isMarked && _image.Kind == "ngen")
            return NoteNative(method with { Native = address, IsElsewhere = true });
        if (offset < 0 || offset >= _image.Bytes.Length)
            return Note(method with { Problem = ByItsFlags + "its address is not in the file" });
        (int start, long size) = AssemblyIL.CodeAt(_image.Bytes, offset);
        // Behind what the file has of a section, Windows fills it up with zeros.
        (long inFile, long inMemory) = _image.ToEnd(address);
        var code = new Piece(start, (int)Math.Max(0, Math.Min(size, Math.Min(offset + inFile, _image.Bytes.Length) - start)));
        if (_image.Lacks(new Piece(offset, Header)) || (code.Size != 0 && _image.Lacks(code)))
            return Note(method with { Problem = ByItsFlags + "what is at its address could not be read from the target" });
        if (code.Size != 0 && start + size <= offset + inMemory && AssemblyIL.CanRun(_image.Bytes.AsSpan(code.Offset, code.Size), cancelled, size - code.Size))
            return Note(method with { ILSize = (int)size, Problem = ByItsFlags + $"the {size} bytes of code at its address can be read as IL" });
        if (isMarked && _image.Kind == "mixed" && IsExecutable(address))
            return NoteNative(method with { Native = address });
        return Note(method with { Problem = ByItsFlags + "something is at its address, and what it is cannot be told" });
    }

    private Member NoteNative(Member method)
    {
        NativeCount++;
        if (Native.Count < MaxNative)
            Native.Add(method);
        return method;
    }

    private bool IsExecutable(int address) =>
        _reader.PEHeaders.GetContainingSectionIndex(address) is var index and >= 0
        && (_reader.PEHeaders.SectionHeaders[index].SectionCharacteristics & SectionCharacteristics.MemExecute) != 0;

    /// <summary>How far a method reaches by its header, with the start of its exception table. What was not read is zero there.</summary>
    private int SizeOf(int offset)
    {
        const int FatHeader = 12, Table = 3 + 4;                    // aligned to 4 bytes
        ReadOnlySpan<byte> header = _image.Bytes.AsSpan(offset);
        if (header.Length < FatHeader || (header[0] & 3) != 3)
            return header.IsEmpty ? 1 : 1 + (header[0] >> 2);
        return (int)Math.Min(FatHeader + (long)BinaryPrimitives.ReadUInt32LittleEndian(header[4..]) + Table, header.Length);
    }

    private void Note(AssemblyTypes types, DecompilerException problem)
    {
        EntityHandle handle = problem.DecompiledEntity?.MetadataToken ?? default;
        if (handle.IsNil)
            Note(new Member(handle, "", null, Problem: Explain(problem)));
        else if (!Problems.Any(p => p.Handle == handle))
            Note(new Member(handle, AssemblyTypes.KindOf(handle), types.MemberName(handle), Problem: $"the decompiler gave up: {Explain(problem)}"));
    }

    private Member Note(Member member)
    {
        ProblemCount++;
        if (Problems.Count < MaxProblems)
            Problems.Add(member);
        return member;
    }

    /// <summary>What went wrong at the bottom of it: the decompiler wraps its errors, and names things of the target in them.</summary>
    private static string Explain(Exception e)
    {
        while (e.InnerException is not null)
            e = e.InnerException;
        return $"{e.GetType().Name}: {Text.Quote(e.Message)}";
    }
}
