using System;
using System.Buffers.Binary;
using System.Collections.Generic;
using System.Diagnostics;
using System.Linq;
using System.Text.Json;
using Microsoft.Diagnostics.Runtime;
using Pry.ClrHost.Ops;
using Xunit;

namespace Pry.ClrHost.Tests;

/// <summary>
/// Which method the code at an address belongs to. Whether that is right for code which has not run yet is judged by
/// tests/clr/test_helper_real.py, which reads the tables of the images in its own way; here it is about names, and about
/// tables that are missing, damaged or made to do harm.
/// </summary>
[Collection(OnPrograms.Name)]
public sealed class CodeTests(RunningPrograms programs)
{
    public static TheoryData<string> CoreVariants => [.. Programs.Variants.Where(v => v.StartsWith("net10", StringComparison.Ordinal))];

    /// <summary>A runtime with the memory of a test program.</summary>
    private sealed class Opened : IDisposable
    {
        private readonly PrivateFolder _folder = new();

        public Opened(RunningProgram program, ProgramMemory memory, object? args = null)
        {
            Session = new Session(memory, _folder);
            new Calls(Session).Answer(JsonSerializer.SerializeToUtf8Bytes(new { op = "open", args = args ?? program.LiveArgs() }), default);
            Runtime = Session.Runtime(JsonSerializer.SerializeToElement(new { }));
        }

        public Session Session { get; }

        public ClrRuntime Runtime { get; }

        public (ReadyToRunImage Image, ulong Header)? TablesOf(ClrModule module) =>
            module.Layout != ModuleLayout.Flat && PortableExecutable.TryFindNativeHeader(Session.Reader, module.ImageBase, out ulong header)
            && ReadyToRunImage.Read(Session.Reader, module.ImageBase, header, isComposite: false) is ReadyToRunImage image ? (image, header) : null;

        public void Dispose()
        {
            Session.Dispose();
            _folder.Dispose();
        }
    }

    /// <summary>
    /// Of a method that has run, the debugging DLL knows name and size. What the image and the metadata say of the same
    /// one has to be the same, so that nobody sees a method change its name when it is called for the first time.
    /// </summary>
    [Variants]
    [MemberData(nameof(CoreVariants))]
    public void The_image_says_the_same_about_a_method_as_the_runtime(string variant)
    {
        using var open = new Opened(programs[variant], new ProgramMemory(programs[variant]));
        Session session = open.Session;
        using var dac = new JitDac(open.Runtime);
        var walk = new JitWalk(session, open.Runtime, dac);
        ClrModule[] modules = open.Runtime.EnumerateModules().ToArray();
        walk.Prefetch(modules);
        int compared = 0, generic = 0;
        foreach (ClrModule module in modules)
        {
            JitCode[] used = walk.Precompiled(module, withNgen: false).ToArray();
            if (used.Length == 0)
                continue;
            ReadyToRunImage image = open.TablesOf(module)!.Value.Image;
            var names = new ReadyToRunNames(session, open.Runtime, module, ObjectsMetadata.Read(session, module)!);
            foreach (JitCode code in used)
            {
                ClrMethod method = open.Runtime.GetMethodByHandle(code.MethodDesc)!;
                ImageCode found = Assert.NotNull(image.Find(code.Start + code.Size - 1));
                Assert.Equal((code.Start, code.Size), (found.Start, found.Size));
                int row = found.Row, at = found.Instance;
                if (at >= 0)
                    row = ReadyToRunSignature.Read(image.Signatures, ref at, names: null).Row;
                Assert.Equal(method.MetadataToken, 0x06000000 | row);
                ImageMethod named = names.Describe(image, found, row)!;
                (string? whole, string? name) = session.SignatureOf(method);
                // for a method that returns a pointer to a function, the debugging DLL writes "Name(UInt64*) Name()"
                if (whole!.IndexOf(") ", StringComparison.Ordinal) is > 0 and int end && whole.EndsWith("()", StringComparison.Ordinal))
                    whole = name + "()";
                Assert.Equal((session.NameOf(method.Type), whole), (named.Type, named.Signature));
                if (at < 0 || !named.Type.Contains('<', StringComparison.Ordinal))
                    Assert.Equal(session.NameOf(method), named.Name);
                compared++;
                generic += found.Instance >= 0 ? 1 : 0;
            }
        }
        Assert.Equal(0, session.Holes);
        Assert.True(compared > 500 && generic > 50, $"{compared} methods, {generic} of them generic: this tests nothing");
    }

    private static ulong[] Sample(Opened open, int count, out ClrModule core)
    {
        core = open.Runtime.BaseClassLibrary;
        var random = new Random(20261226);
        ulong start = core.ImageBase, size = core.Size;
        return Enumerable.Range(0, count).Select(_ => start + (ulong)random.NextInt64((long)size)).ToArray();
    }

    private static JsonElement[] Rows(JsonElement answer) => answer.GetProperty("data").GetProperty("rows").EnumerateArray().ToArray();

    /// <summary>Whatever cannot be read: what is said is right, and what is not said is a hole.</summary>
    [Variants]
    [MemberData(nameof(CoreVariants))]
    public void Without_a_part_of_the_tables_no_code_gets_a_wrong_method(string variant)
    {
        RunningProgram program = programs[variant];
        string[] asked;
        using (var open = new Opened(program, new ProgramMemory(program)))
            asked = Sample(open, 60, out _).Select(Text.Hex).ToArray();
        var memory = new ProgramMemory(program);
        using var helper = new Helper(memory);
        helper.Rows("open", program.LiveArgs(), "runtimes");
        memory.Restart();
        JsonElement[] whole = helper.Rows("method_at", new { addresses = asked });
        Assert.Contains(whole, r => r.GetProperty("status").GetString() == "not_managed");
        Assert.True(whole.Count(r => r.GetProperty("compilation").GetString() == "r2r") > 10);
        ulong[] pages = memory.Served.Order().ToArray();
        var random = new Random(20261226);
        int unknown = 0, harmed = 0;
        for (int trial = 0; trial < 60; trial++)
        {
            memory.Refused.Clear();
            memory.Refused.UnionWith(Enumerable.Range(0, trial % 2 == 0 ? 1 : 8).Select(_ => pages[random.Next(pages.Length)]));
            helper.Call("refresh", program.LiveArgs());
            JsonElement answer = helper.Call("method_at", new { addresses = asked });
            if (!answer.GetProperty("ok").GetBoolean())
                continue;
            bool isWhole = Helper.IsComplete(answer);
            foreach ((JsonElement right, JsonElement row) in whole.Zip(Rows(answer)))
            {
                if (row.GetProperty("status").GetString() == "unknown")
                {
                    unknown++;
                    Assert.False(isWhole, row.ToString());
                    continue;
                }
                Assert.All(row.EnumerateObject(), f => Assert.True((f.Value.ValueKind == JsonValueKind.Null && (!isWhole || right.GetProperty(f.Name).ValueKind == JsonValueKind.Null))
                    || f.Value.GetRawText() == right.GetProperty(f.Name).GetRawText(), $"trial {trial}: {row} instead of {right}"));
            }
            harmed += isWhole ? 0 : 1;
        }
        Assert.True(unknown > 100 && harmed > 10, $"{unknown} unknown, {harmed} harmed: this tests nothing");
    }

    /// <summary>The tables are data of the program, which can write there what it wants.</summary>
    [Variants]
    [MemberData(nameof(CoreVariants))]
    public void Changed_tables_do_no_harm(string variant)
    {
        RunningProgram program = programs[variant];
        ulong[] asked, tables;
        ulong header;
        using (var open = new Opened(program, new ProgramMemory(program)))
        {
            asked = Sample(open, 50, out ClrModule core);
            header = open.TablesOf(core)!.Value.Header;
            // the pages in which the tables start, and some further on
            tables = Enumerable.Range(0, BinaryPrimitives.ReadInt32LittleEndian(Bytes(program, header + 12, 4))).SelectMany(i =>
            {
                byte[] section = Bytes(program, header + 16 + (uint)i * 12, 12);
                ulong start = core.ImageBase + BinaryPrimitives.ReadUInt32LittleEndian(section.AsSpan(4));
                return BinaryPrimitives.ReadInt32LittleEndian(section) is 102 or 103 or 109 ? new[] { start, start + 0x1000, start + 0x9000 } : [];
            }).ToArray();
            Assert.Equal(9, tables.Length);
        }
        var random = new Random(20261226);
        uint[] values = [0, 1, 0x7FFF_FFFF, 0x8000_0000, 0xFFFF_FFFF, 0xFFFF, 0x1000_0000, 0x0F0F_0F0F];
        for (int trial = 0; trial < 120; trial++)
        {
            var memory = new ProgramMemory(program);
            for (int i = random.Next(1, 6); i > 0; i--)
            {
                ulong at = trial % 3 == 0 ? header + (uint)random.Next(2, 60) * 4 : tables[random.Next(tables.Length)] + (uint)random.Next(0, trial % 3 == 1 ? 16 : 0x1000);
                byte[] value = BitConverter.GetBytes(random.Next(2) == 0 ? values[random.Next(values.Length)] : (uint)random.NextInt64());
                for (uint b = 0; b < 4; b++)
                {
                    ulong page = PageCache.PageOf(at + b);
                    if (!memory.Changed.TryGetValue(page, out byte[]? bytes))
                        memory.Changed[page] = bytes = (byte[])program.Page(page).Clone();
                    bytes[at + b - page] = value[b];
                }
            }
            using var helper = new Helper(memory);
            helper.Call("open", program.LiveArgs());
            var watch = Stopwatch.StartNew();

            JsonElement answer = helper.Call("method_at", new { addresses = asked.Select(Text.Hex) });

            Assert.True(watch.ElapsedMilliseconds < 20_000, $"trial {trial} took {watch.ElapsedMilliseconds} ms");
            Assert.True(answer.GetProperty("ok").GetBoolean(), $"trial {trial}: {answer}");
            Assert.Equal(asked.Length, Rows(answer).Length);
            Assert.True(!answer.ToString().Contains("\"unknown\"", StringComparison.Ordinal) || answer.GetProperty("holes").GetInt32() != 0);
        }
    }

    private static byte[] Bytes(RunningProgram program, ulong at, int count) =>
        Enumerable.Range(0, count).Select(i => program.Page(PageCache.PageOf(at + (uint)i))[at + (uint)i - PageCache.PageOf(at + (uint)i)]).ToArray();

    /// <summary>
    /// An image with the code of several assemblies, made up here: where a function is, is the same in all images, and which
    /// method it belongs to is not read. So it says that, and never that there is none.
    /// </summary>
    [Variants]
    [MemberData(nameof(CoreVariants))]
    public void Code_in_a_composite_image_is_unknown_for_a_reason(string variant)
    {
        const ulong Image = 0x2000_0000;
        const int Header = 0x800, Functions = 0x900, Unwind = 0xA00;        // where the export of the image leads
        RunningProgram program = programs[variant];
        byte[] image = HostileTests.MakeImage("RTR_HEADER");
        void Put(int at, params uint[] values) => values.CopyTo(System.Runtime.InteropServices.MemoryMarshal.Cast<byte, uint>(image.AsSpan(at)));
        Put(Header, 0x00525452, 9, 0, 1, 102, Functions, Programs.X86 ? 16u : 24u);
        if (Programs.X86)
            Put(Functions, 0xB00, Unwind, 0xB40, Unwind + 4);
        else
            Put(Functions, 0xB00, 0xB20, Unwind, 0xB40, 0xB80, Unwind);
        Put(Unwind, 0x20, 0x40);
        var memory = new ProgramMemory(program) { Changed = { [Image] = image } };
        using var helper = new Helper(memory);
        helper.Rows("open", program.LiveArgs(more: [new { name = "framework.r2r.dll", @base = Text.Hex(Image) }]), "runtimes");

        JsonElement answer = helper.Call("method_at", new { addresses = new[] { 0xB00u, 0xB1Fu, 0xB20u, 0xB7Fu, 0xB80u }.Select(a => Text.Hex(Image + a)) });

        JsonElement[] rows = Rows(answer);
        Assert.Equal(["unknown", "unknown", "not_managed", "unknown", "not_managed"], rows.Select(r => r.GetProperty("status").GetString()!));
        Assert.All(rows, r => Assert.Equal(JsonValueKind.Null, r.GetProperty("method").ValueKind));
        Assert.Contains("the code of several assemblies is in this image", rows[0].GetProperty("note").GetString());
        Assert.Equal("""{"unsupported":3}""", answer.GetProperty("gaps").GetRawText());
    }

    /// <summary>
    /// The debugging DLL of .NET Framework takes any bytes for a stub that begin like one, and gives the method that a pointer
    /// behind them leads to: here a list of the runtime in which such pointers are.
    /// </summary>
    [Fact]
    public void Data_that_looks_like_a_stub_is_no_method()
    {
        if (Programs.X86)
            return;                                 // other bytes there; the same rule
        RunningProgram program = programs["net48-x64"];
        ulong place, methodDesc;
        using (var open = new Opened(program, new ProgramMemory(program)))
        {
            place = open.Runtime.EnumerateClrNativeHeaps().First(h => h.Kind == NativeHeapKind.HighFrequencyHeap && h.MemoryRange.Length > 0x1000).MemoryRange.Start + 0x800;
            methodDesc = open.Runtime.BaseClassLibrary.EnumerateTypeDefToMethodTableMap().Select(t => open.Runtime.GetTypeByMethodTable(t.MethodTable))
                .SelectMany(t => t?.Methods ?? []).First(m => m.Signature?.StartsWith("System.RuntimeFieldHandle.GetValue(", StringComparison.Ordinal) == true).MethodDesc;
        }
        byte[] page = (byte[])program.Page(PageCache.PageOf(place)).Clone();
        ulong[] list = [place - 0x90 & ~0xFFul | 0x90, 0x7FFD_D19E_A980, methodDesc];
        System.Runtime.InteropServices.MemoryMarshal.AsBytes(list.AsSpan()).CopyTo(page.AsSpan((int)(place - PageCache.PageOf(place))));
        var memory = new ProgramMemory(program) { Changed = { [PageCache.PageOf(place)] = page } };
        using (var open = new Opened(program, memory))
            Assert.Equal(methodDesc, open.Runtime.GetMethodByInstructionPointer(place)?.MethodDesc);
        using var helper = new Helper(memory);
        helper.Rows("open", program.LiveArgs(), "runtimes");

        JsonElement answer = helper.Call("method_at", new { addresses = new[] { Text.Hex(place) } });

        JsonElement row = Assert.Single(Rows(answer));
        Assert.Equal(("unknown", JsonValueKind.Null), (row.GetProperty("status").GetString(), row.GetProperty("method").ValueKind));
        Assert.Contains("the bytes there do not lead to one", row.GetProperty("note").GetString());
    }

    public static TheoryData<string> Variants => [.. Programs.Variants];

    /// <summary>The entry of a method that has not run is a stub, which names its method. A place inside of one is none.</summary>
    [Variants]
    [MemberData(nameof(Variants))]
    public void A_stub_is_its_method_and_a_place_inside_of_it_is_not(string variant)
    {
        using var open = new Opened(programs[variant], new ProgramMemory(programs[variant]));
        using var finder = new CodeFinder(open.Session, open.Runtime);
        using var dac = new JitDac(open.Runtime);
        int found = 0;
        foreach (ClrNativeHeapInfo heap in open.Runtime.EnumerateClrNativeHeaps().Where(h => h.MemoryRange.Length != 0
            && h.Kind is NativeHeapKind.FixupPrecodeHeap or NativeHeapKind.NewStubPrecodeHeap or NativeHeapKind.LoaderCodeHeap))
        {
            for (ulong at = heap.MemoryRange.Start; at < heap.MemoryRange.End && at < heap.MemoryRange.Start + 0x1000; at += 4)
            {
                ulong place = at;
                ClrMethod? method = null;
                bool isCode = false;
                open.Session.Reader.Trial(() =>
                {
                    method = open.Runtime.GetMethodByInstructionPointer(place);
                    isCode = dac.TryGetCode(place, out _);
                    return false;
                });
                if (method is null || isCode)
                    continue;
                CodeOwner owner = finder.Find(place);
                Assert.True(owner.Kind == CodeKind.Method && owner.Method!.MethodDesc == method.MethodDesc && owner.Code is null, $"{place:x} {method} {owner}");
                Assert.NotEqual(CodeKind.Method, finder.Find(place + 1).Kind);
                found++;
            }
        }
        Assert.True(found > 20, $"only {found} stubs: this tests nothing");
    }
}
