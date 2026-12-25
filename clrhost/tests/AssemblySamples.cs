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

    public BlobHandle IntToInt() => Metadata.GetOrAddBlob(new byte[] { 0, 1, 8, 8 });

    public byte[] Build(bool suppressValidation = true)
    {
        var file = new BlobBuilder();
        new ManagedPEBuilder(new PEHeaderBuilder(imageCharacteristics: Characteristics.ExecutableImage | Characteristics.Dll),
                             new MetadataRootBuilder(Metadata, suppressValidation: suppressValidation), _code,
                             deterministicIdProvider: _ => new BlobContentId(Guid.Empty, 1)).Serialize(file);
        return file.ToArray();
    }

    public static byte[] Repeat(byte[] first, byte[] middle, int count, byte[] last) =>
        [.. first, .. Enumerable.Repeat(middle, count).SelectMany(b => b), .. last];
}

/// <summary>The helper as pry runs it: a process of its own, which may break without taking the tests with it.</summary>
internal sealed class HelperProcess : IDisposable
{
    private readonly Process _process;
    private uint _calls;

    public HelperProcess()
    {
        _process = Process.Start(new ProcessStartInfo(Path.Combine(AppContext.BaseDirectory, "pry-clrhost.exe"))
        {
            RedirectStandardInput = true,
            RedirectStandardOutput = true,
            RedirectStandardError = true,
            CreateNoWindow = true,
            Environment = { ["DOTNET_EnableDiagnostics"] = "0", ["DOTNET_GCHeapHardLimit"] = Programs.X86 ? "40000000" : "80000000" },
        })!;
        _process.ErrorDataReceived += (_, line) => LastWords = line.Data ?? LastWords;
        _process.BeginErrorReadLine();
        Frames.Read(_process.StandardOutput.BaseStream);           // HELLO
    }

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
                answer = Frames.Read(_process.StandardOutput.BaseStream);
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
