using System;
using System.Collections.Immutable;
using System.Diagnostics;
using System.IO;
using System.Linq;
using System.Reflection;
using System.Reflection.Metadata;
using System.Reflection.Metadata.Ecma335;
using System.Reflection.PortableExecutable;
using System.Text.Json;
using System.Threading;

namespace Pry.ClrHost.Tests;

/// <summary>Assemblies made row by row, also such that no compiler would make.</summary>
internal sealed class AssemblySample
{
    private readonly BlobBuilder _code = new();
    private readonly MethodBodyStreamEncoder _bodies;

    public AssemblySample(string name = "Sample")
    {
        _bodies = new MethodBodyStreamEncoder(_code);
        Metadata.AddModule(0, Metadata.GetOrAddString(name + ".dll"), Metadata.GetOrAddGuid(new Guid("00000000-0000-0000-0000-000000000001")), default, default);
        Metadata.AddAssembly(Metadata.GetOrAddString(name), new Version(1, 2, 3, 4), default, default, 0, AssemblyHashAlgorithm.Sha1);
        Library = Metadata.AddAssemblyReference(Metadata.GetOrAddString("mscorlib"), new Version(4, 0, 0, 0), default, default, 0, default);
        Object = Metadata.AddTypeReference(Library, Metadata.GetOrAddString("System"), Metadata.GetOrAddString("Object"));
        Type("", "<Module>", default);
    }

    public MetadataBuilder Metadata { get; } = new();

    public AssemblyReferenceHandle Library { get; }

    public EntityHandle Object { get; }

    /// <summary>A type; the methods and fields that are added from now on belong to it.</summary>
    public TypeDefinitionHandle Type(string space, string name, EntityHandle parent, TypeAttributes how = TypeAttributes.Public) =>
        Metadata.AddTypeDefinition(how, Metadata.GetOrAddString(space), Metadata.GetOrAddString(name), parent,
            MetadataTokens.FieldDefinitionHandle(Metadata.GetRowCount(TableIndex.Field) + 1),
            MetadataTokens.MethodDefinitionHandle(Metadata.GetRowCount(TableIndex.MethodDef) + 1));

    /// <summary>A static method "int Name(int)" with this code and as many locals of type int.</summary>
    public MethodDefinitionHandle Method(string name, byte[] il, int locals = 0, Action<ExceptionRegionEncoder>? regions = null, int regionCount = 0,
                                         BlobHandle signature = default)
    {
        StandaloneSignatureHandle variables = default;
        if (locals != 0)
        {
            var blob = new BlobBuilder();
            LocalVariablesEncoder encoder = new BlobEncoder(blob).LocalVariableSignature(locals);
            for (int i = 0; i < locals; i++)
                encoder.AddVariable().Type().Int32();
            variables = Metadata.AddStandaloneSignature(Metadata.GetOrAddBlob(blob));
        }
        MethodBodyStreamEncoder.MethodBody body = _bodies.AddMethodBody(il.Length, 100, regionCount, false, variables, MethodBodyAttributes.InitLocals);
        new BlobWriter(body.Instructions).WriteBytes(il);
        regions?.Invoke(body.ExceptionRegions);
        return Metadata.AddMethodDefinition(MethodAttributes.Public | MethodAttributes.Static, MethodImplAttributes.IL,
            Metadata.GetOrAddString(name), signature.IsNil ? IntToInt() : signature, body.Offset, MetadataTokens.ParameterHandle(1));
    }

    /// <summary>A method "int Name(int)" with these flags, and with these bytes at its address, or so far behind them.</summary>
    public MethodDefinitionHandle Raw(string name, byte[] code, MethodAttributes how, MethodImplAttributes impl, int offset = 0)
    {
        _code.Align(4);
        offset += _code.Count;
        _code.WriteBytes(code);
        return Metadata.AddMethodDefinition(how, impl, Metadata.GetOrAddString(name), IntToInt(), offset, MetadataTokens.ParameterHandle(1));
    }

    public BlobHandle IntToInt() => Metadata.GetOrAddBlob(new byte[] { 0, 1, 8, 8 });

    /// <param name="kind">0 for one that also has machine code of its own.</param>
    public byte[] Build(bool suppressValidation = true, CorFlags kind = CorFlags.ILOnly)
    {
        var file = new BlobBuilder();
        new ManagedPEBuilder(new PEHeaderBuilder(imageCharacteristics: Characteristics.ExecutableImage | Characteristics.Dll),
                             new MetadataRootBuilder(Metadata, suppressValidation: suppressValidation), _code,
                             flags: kind, deterministicIdProvider: _ => new BlobContentId(Guid.Empty, 1)).Serialize(file);
        return file.ToArray();
    }

    public static byte[] Repeat(byte[] first, byte[] middle, int count, byte[] last) =>
        [.. first, .. Enumerable.Repeat(middle, count).SelectMany(b => b), .. last];
}

/// <summary>The helper as pry runs it: a process of its own, which may break without taking the tests with it.</summary>
internal sealed class HelperProcess : IDisposable
{
    private readonly Process _process;
    private readonly IMemorySource? _memory;
    private uint _calls;

    /// <param name="memory">What its READs are answered from.</param>
    /// <param name="exe">Another program than the helper that is shipped.</param>
    public HelperProcess(IMemorySource? memory = null, string exe = "pry-clrhost.exe", string[]? arguments = null)
    {
        _memory = memory;
        _process = Process.Start(new ProcessStartInfo(Path.Combine(AppContext.BaseDirectory, exe), arguments ?? [])
        {
            RedirectStandardInput = true,
            RedirectStandardOutput = true,
            RedirectStandardError = true,
            CreateNoWindow = true,
            Environment = { ["DOTNET_EnableDiagnostics"] = "0", ["DOTNET_GCHeapHardLimit"] = Programs.X86 ? "40000000" : "80000000" },
        })!;
        _process.ErrorDataReceived += (_, line) => LastWords = line.Data ?? LastWords;
        _process.BeginErrorReadLine();
        using var end = new Timer(_ => _process.Kill(), null, 30_000, Timeout.Infinite);       // the read then ends as well
        Hello = Frames.Read(_process.StandardOutput.BaseStream) is Frame frame ? JsonDocument.Parse(frame.Payload).RootElement
            : throw new InvalidOperationException($"it did not start: {LastWords}");
    }

    public JsonElement Hello { get; }

    public int Id => _process.Id;

    public string LastWords { get; private set; } = "";

    public int? ExitCode => _process.HasExited ? _process.ExitCode : null;

    /// <summary>The RESULT; null when the process ended, or did not answer in time and was ended here.</summary>
    public JsonElement? Call(string op, object args, int waitMs)
    {
        Frames.Write(_process.StandardInput.BaseStream, FrameType.Call, ++_calls, JsonSerializer.SerializeToUtf8Bytes(new { op, args }));
        Frame? answer = null;
        var reading = new Thread(() =>
        {
            try
            {
                while ((answer = Frames.Read(_process.StandardOutput.BaseStream)) is { Type: FrameType.Read } read)
                    Frames.Write(_process.StandardInput.BaseStream, FrameType.Data, read.Id, DataFor(read.Payload));
            }
            catch (Exception e) when (e is IOException or FrameException or InvalidOperationException)
            {
                // it has ended
            }
        });
        reading.Start();
        IsLate = !reading.Join(waitMs);
        if (IsLate)
            _process.Kill();
        reading.Join();
        _process.WaitForExit(answer is null ? 10_000 : 0);
        return answer is Frame frame ? JsonDocument.Parse(frame.Payload).RootElement : null;
    }

    public bool IsLate { get; private set; }

    private byte[] DataFor(byte[] read)
    {
        var wanted = new Chunk[BitConverter.ToInt32(read, 4)];
        for (int i = 0; i < wanted.Length; i++)
            wanted[i] = new Chunk(BitConverter.ToUInt64(read, 8 + i * 12), BitConverter.ToInt32(read, 16 + i * 12));
        var got = new ArraySegment<byte>[wanted.Length];
        StopReason stop = _memory!.Read(wanted, got);
        return [(byte)stop, 0, 0, 0, .. BitConverter.GetBytes(wanted.Length), .. got.SelectMany(g => (byte[])[.. BitConverter.GetBytes(g.Count), .. g])];
    }

    public void Dispose()
    {
        if (!_process.HasExited)
        {
            _process.StandardInput.Close();
            if (!_process.WaitForExit(5000))
                _process.Kill();
        }
        _process.Dispose();
    }
}
