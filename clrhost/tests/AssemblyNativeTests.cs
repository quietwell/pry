using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Reflection;
using System.Reflection.Metadata;
using System.Reflection.Metadata.Ecma335;
using System.Reflection.PortableExecutable;
using System.Text.Json;
using System.Threading;
using ICSharpCode.Decompiler;
using Pry.ClrHost.Ops;
using Xunit;

namespace Pry.ClrHost.Tests;

/// <summary>Methods that are machine code, as C++/CLI makes them, and others that only say so.</summary>
public sealed class AssemblyNativeTests : IDisposable
{
    private const MethodImplAttributes MachineCode = MethodImplAttributes.Native | MethodImplAttributes.Unmanaged | MethodImplAttributes.PreserveSig;
    private const MethodAttributes Extern = MethodAttributes.Public | MethodAttributes.Static | MethodAttributes.PinvokeImpl;

    // sub rsp, 28h; call; xor eax, eax; add rsp, 28h; ret. And push 60h; mov eax, ...; call: its first byte is a header of IL
    private static readonly byte[] X64 = Convert.FromHexString("4883EC28E88306000033C04883C428C3");
    private static readonly byte[] X86 = Convert.FromHexString("6A60B87A420910E86CD101008B450C33C08BE55DC2080090909090909090");
    private static readonly byte[] AddOne = [0x02, 0x17, 0x58, 0x2A];

    private readonly string _path = Path.GetTempFileName();
    private readonly Helper _helper = new();

    public void Dispose()
    {
        _helper.Dispose();
        File.Delete(_path);
    }

    private static byte[] Tiny(byte[] il) => [(byte)(il.Length << 2 | 2), .. il];

    /// <summary>With exceptions, by a flag, but what follows is no table of them.</summary>
    private static byte[] Fat(byte[] il, byte flags = 0x03) =>
        [flags, 0x30, 8, 0, .. BitConverter.GetBytes(il.Length), 0, 0, 0, 0, .. il, .. Enumerable.Repeat((byte)0xEE, 16)];

    /// <summary>class T { static extern int M(int x); }, with this at its address.</summary>
    private JsonElement Look(byte[] code, CorFlags kind = 0, MethodAttributes how = Extern, MethodImplAttributes impl = MachineCode, int offset = 0)
    {
        var sample = new AssemblySample();
        sample.Type("N", "T", sample.Object);
        sample.Method("Add", AddOne);
        sample.Raw("M", code, how, impl, offset);
        File.WriteAllBytes(_path, sample.Build(kind: kind));
        JsonElement answer = _helper.Call("decompile", new { file = _path, type = "N.T" });
        Assert.True(Helper.IsComplete(answer), answer.ToString());
        JsonElement data = answer.GetProperty("data");
        Assert.Contains("return P_0 + 1;", data.GetProperty("text").GetString());
        return data;
    }

    private static string Problem(JsonElement data)
    {
        JsonElement row = data.GetProperty("row");
        Assert.Equal((0, 1), (row.GetProperty("native_count").GetInt32(), row.GetProperty("problem_count").GetInt32()));
        Assert.Empty(row.GetProperty("native").EnumerateArray());
        Assert.DoesNotContain("native_rva", data.GetProperty("members").ToString());
        JsonElement problem = Assert.Single(row.GetProperty("problems").EnumerateArray());
        Assert.Equal("M", problem.GetProperty("name").GetString());
        return problem.GetProperty("problem").GetString()!;
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public void Machine_code_is_no_damage(bool isX86)
    {
        JsonElement data = Look(isX86 ? X86 : X64);

        JsonElement row = data.GetProperty("row");
        Assert.Equal((1, 0), (row.GetProperty("native_count").GetInt32(), row.GetProperty("problem_count").GetInt32()));
        JsonElement native = Assert.Single(row.GetProperty("native").EnumerateArray());
        Assert.Equal(("M", "0x06000002"), (native.GetProperty("name").GetString(), native.GetProperty("token").GetString()));
        using var reader = new PEReader(File.OpenRead(_path));
        int address = Convert.ToInt32(native.GetProperty("native_rva").GetString(), 16);
        Assert.Equal(isX86 ? X86 : X64, reader.GetSectionData(address).GetContent(0, (isX86 ? X86 : X64).Length));
        JsonElement member = data.GetProperty("members")[1];
        Assert.Equal(native.ToString(), member.ToString());
        Assert.False(member.TryGetProperty("il_size", out _));
        Assert.Contains("extern int M(int", data.GetProperty("text").GetString());
    }

    public static TheoryData<string, byte[]> Hidden { get; } = new()
    {
        { "short", Tiny(AddOne) },
        { "long", Fat(AddOne) },
        { "behind a jump over bytes that are no IL", Tiny([0x2B, 0x02, 0xFF, 0xFF, .. AddOne]) },
        { "with bytes behind its end", Tiny([.. AddOne, 0xFF, 0xF0]) },
        { "with a damaged table of exceptions", Fat(AddOne, 0x0B) },
        { "without end", Tiny([0x2B, 0xFE]) },
        { "beside garbage that no way leads to", Tiny([0x16, 0x2D, 0x02, .. AddOne[..1], 0x2A, 0xC1, 0xC1]) },
    };

    /// <summary>The flags are easy to set, and the decompiler believes them.</summary>
    [Theory]
    [MemberData(nameof(Hidden))]
    public void IL_that_calls_itself_machine_code_is_not_passed_over(string how, byte[] code)
    {
        foreach (CorFlags kind in new[] { default, CorFlags.ILOnly })
        {
            JsonElement data = Look(code, kind);
            Assert.True(Problem(data).Contains("can be read as IL"), how);
            Assert.True(data.GetProperty("members")[1].GetProperty("il_size").GetInt32() > 0);
        }
    }

    /// <summary>Its last instruction reaches into the zeros with which Windows fills up the section. That is in no file.</summary>
    [Fact]
    public void IL_that_ends_behind_the_file_is_not_passed_over()
    {
        const int Size = 504, FatHeader = 12, InMemory = 0x10000;
        var sample = new AssemblySample();
        sample.Type("N", "T", sample.Object);
        sample.Method("Add", AddOne);
        sample.Raw("M", X64, Extern, MachineCode);
        byte[] file = sample.Build(kind: 0);
        int row, sections, count, address;
        using (var reader = new PEReader(new MemoryStream(file)))
        {
            MetadataReader metadata = reader.GetMetadataReader();
            row = reader.PEHeaders.MetadataStartOffset + metadata.GetTableMetadataOffset(TableIndex.MethodDef) + metadata.GetTableRowSize(TableIndex.MethodDef);
            count = reader.PEHeaders.SectionHeaders.Length;
            sections = reader.PEHeaders.PEHeaderStartOffset + reader.PEHeaders.CoffHeader.SizeOfOptionalHeader;
            address = reader.PEHeaders.SectionHeaders.Max(s => s.VirtualAddress + Math.Max(s.VirtualSize, s.SizeOfRawData)) + 0xFFFF & ~0xFFFF;
        }
        int raw = file.Length + 511 & ~511;
        Array.Resize(ref file, raw + 512);
        byte[] body = [0x03, 0x30, 8, 0, .. BitConverter.GetBytes(Size), 0, 0, 0, 0, .. AddOne];
        body.CopyTo(file, raw);
        // One way leads to something that is no IL, the other one to the last byte of the file: the first one of a jmp.
        new byte[] { 0x16, 0x39, 0xED, 0x01, 0, 0, 0xC1 }.CopyTo(file, raw + FatHeader);
        file[raw + 511] = 0x27;
        int header = sections + count * 40;
        "x\0\0\0\0\0\0\0"u8.CopyTo(file.AsSpan(header));
        foreach ((int at, int value) in new[] { (8, InMemory), (12, address), (16, 512), (20, raw), (36, 0x60000020) })
            BitConverter.GetBytes(value).CopyTo(file, header + at);
        BitConverter.GetBytes((ushort)(count + 1)).CopyTo(file, BitConverter.ToInt32(file, 0x3C) + 6);
        BitConverter.GetBytes(address).CopyTo(file, row);
        File.WriteAllBytes(_path, file);

        Assert.Contains($"the {Size} bytes of code at its address can be read as IL",
            Problem(_helper.Call("decompile", new { file = _path, type = "N.T" }).GetProperty("data")));
    }

    [Fact]
    public void Only_what_a_runtime_runs_as_machine_code_is_called_so()
    {
        const string Untold = "cannot be told";
        Assert.Contains(Untold, Problem(Look(X64, CorFlags.ILOnly)));
        Assert.Contains(Untold, Problem(Look(X64, impl: MethodImplAttributes.IL | MethodImplAttributes.PreserveSig)));
        Assert.Contains(Untold, Problem(Look(X64, impl: MethodImplAttributes.Native)));
        Assert.Contains(Untold, Problem(Look(X64, impl: MachineCode | MethodImplAttributes.InternalCall)));
        Assert.Contains(Untold, Problem(Look(X64, how: Extern & ~MethodAttributes.PinvokeImpl)));
        Assert.Contains("not in the file", Problem(Look(X64, offset: 0x1000000)));
    }

    /// <summary>A native image of .NET Framework keeps the addresses that the methods have in the file it was made of.</summary>
    [Fact]
    public void A_native_image_does_not_have_the_code()
    {
        const int ManagedNativeHeader = 64;
        var sample = new AssemblySample();
        sample.Type("N", "T", sample.Object);
        MethodDefinitionHandle magic = sample.Raw("Magic", [.. "NGE\0"u8], Extern, MachineCode);
        sample.Raw("Hidden", Tiny(AddOne), Extern, MethodImplAttributes.IL);
        byte[] file = sample.Build(kind: 0);
        using (var reader = new PEReader(new MemoryStream(file)))
        {
            int address = reader.GetMetadataReader().GetMethodDefinition(magic).RelativeVirtualAddress;
            BitConverter.GetBytes(address).CopyTo(file, reader.PEHeaders.CorHeaderStartOffset + ManagedNativeHeader);
        }
        File.WriteAllBytes(_path, file);

        JsonElement row = _helper.Call("decompile", new { file = _path, type = "N.T" }).GetProperty("data").GetProperty("row");

        Assert.Equal("ngen", row.GetProperty("image").GetString());
        JsonElement native = Assert.Single(row.GetProperty("native").EnumerateArray());
        Assert.True(native.GetProperty("is_elsewhere").GetBoolean() && native.GetProperty("name").GetString() == "Magic");
        // other marks do not say that the code is elsewhere
        Assert.Equal("Hidden", Assert.Single(row.GetProperty("problems").EnumerateArray()).GetProperty("name").GetString());
    }

    /// <summary>Without the flags it is what it was: damaged.</summary>
    [Fact]
    public void Machine_code_that_calls_itself_IL_is_damaged() => Assert.Contains("damaged",
        Problem(Look(X64, how: Extern & ~MethodAttributes.PinvokeImpl, impl: MethodImplAttributes.IL)));

    [Theory]
    [InlineData("2A", true)]
    [InlineData("0217582A", true)]
    [InlineData("582A", false)]                         // it adds, but there is nothing to add
    [InlineData("0258", false)]
    [InlineData("2658262A", false)]
    [InlineData("02", false)]                           // over the end
    [InlineData("20010000", false)]
    [InlineData("FE", false)]
    [InlineData("FE1900025802", false)]
    [InlineData("FE1900022A", true)]
    [InlineData("28010000065858582A", true)]            // what a call leaves behind is not known
    [InlineData("0245010000000100000000 2A", true)]
    [InlineData("024501000000050000002A", true)]        // only one of its ways leads over the end
    [InlineData("0245FFFFFFFF2A", false)]
    [InlineData("2B7F2A", false)]
    [InlineData("2B802A", false)]
    [InlineData("38FFFFFF7F2A", false)]
    [InlineData("242A", false)]
    [InlineData("F82A", false)]                         // a mark of OpCodes itself, no instruction
    [InlineData("0217DE0000000000", false)]
    [InlineData("0217DE012A2A", true)]
    [InlineData("27010000", false)]
    [InlineData("2701000006FF", true)]
    // a condition that is never true: the runtime does not look at what is there then, and runs these
    [InlineData("162D04021D5A2AC1C12A", true)]
    [InlineData("172C04021D5A2A58582A", true)]
    [InlineData("142D04021D5A2A582A", true)]
    [InlineData("1B4502000000040000000400000002 1D5A2A582A", true)]
    [InlineData("1B1C2E04021D5A2AC12A", true)]
    [InlineData("162D02 2BFE C1", true)]                // round in circles
    [InlineData("162D02 2B02 C1C1 C1", false)]          // all ways are broken
    [InlineData("162D01 C1 162DFA C1", false)]
    public void What_can_run(string code, bool can) =>
        Assert.Equal(can, AssemblyIL.CanRun(Convert.FromHexString(code.Replace(" ", "")), CancellationToken.None));

    [Fact]
    public void Random_bytes_do_no_harm()
    {
        var random = new Random(7);
        for (int i = 0; i < 20_000; i++)
        {
            byte[] bytes = new byte[random.Next(40)];
            random.NextBytes(bytes);
            int offset = random.Next(-1, 45);
            (int start, long size) = AssemblyIL.CodeAt(bytes, offset);
            Assert.True(size == 0 || (start > offset && start <= offset + 60 && size <= uint.MaxValue));
            AssemblyIL.CanRun(bytes, CancellationToken.None, random.Next(10));
        }
    }

    /// <summary>C++/CLI assemblies that are part of .NET Framework: whoever calls one kind the other is wrong here.</summary>
    [Theory]
    [InlineData("Framework64")]
    [InlineData("Framework")]
    public void Real_methods_are_told_apart(string framework)
    {
        string folder = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.Windows), "Microsoft.NET", framework, "v4.0.30319");
        int il = 0, native = 0;
        var wrong = new List<string>();
        foreach (string name in new[] { "System.Data.dll", "System.EnterpriseServices.Wrapper.dll", "ISymWrapper.dll", "CustomMarshalers.dll",
                                        "Microsoft.VisualBasic.Activities.Compiler.dll", "Microsoft.Transactions.Bridge.Dtc.dll", "mscorlib.dll" })
        {
            byte[] file = File.ReadAllBytes(Path.Combine(folder, name));
            AssemblyImage image = AssemblyImage.FromFile(Path.Combine(folder, name));
            using var reader = new PEReader(new MemoryStream(file));
            MetadataReader metadata = reader.GetMetadataReader();
            foreach (MethodDefinition method in metadata.MethodDefinitions.Select(metadata.GetMethodDefinition).Where(m => m.RelativeVirtualAddress != 0))
            {
                (int start, long size) = AssemblyIL.CodeAt(file, image.ToOffset(method.RelativeVirtualAddress));
                bool canRun = size != 0 && start + size <= file.Length && AssemblyIL.CanRun(file.AsSpan(start, (int)size), CancellationToken.None);
                bool isIL = method.HasBody();
                _ = isIL ? il++ : native++;
                if (canRun != isIL)
                    wrong.Add($"{name}: {metadata.GetString(method.Name)}");
            }
        }
        Assert.Empty(wrong);
        Assert.True(il > 30_000 && native > 300, $"{il} and {native}");
    }
}
