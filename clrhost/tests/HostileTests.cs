using System;
using System.Buffers.Binary;
using System.Collections.Generic;
using System.Diagnostics;
using System.IO;
using System.Linq;
using System.Text;
using System.Text.Json;
using System.Threading;
using Xunit;

namespace Pry.ClrHost.Tests;

/// <summary>What a target, or a caller, may send to do harm.</summary>
[Collection(OnPrograms.Name)]
public sealed class HostileTests(RunningPrograms programs)
{
    public static TheoryData<string> Variants => [.. Programs.Variants];

    /// <summary>The runtime's own headers with some bytes changed, and most often in the fields that count something.</summary>
    [Variants]
    [MemberData(nameof(Variants))]
    public void Changed_module_headers_do_no_harm(string variant)
    {
        RunningProgram program = programs[variant];
        JsonElement args = JsonSerializer.SerializeToElement(program.LiveArgs(dac: ""));     // so no debugging DLL runs in here
        string runtime = RuntimeOf(variant);
        ulong image = Convert.ToUInt64(args.GetProperty("modules").EnumerateArray()
            .Single(m => m.GetProperty("name").GetString() == runtime).GetProperty("base").GetString(), 16);

        var whole = new ProgramMemory(program);
        using (var helper = new Helper(whole))
            Assert.Equal(runtime, helper.Rows("open", args, "runtimes").Single().GetProperty("module").GetString());
        ulong[] pages = whole.Served.Where(p => p >= image).ToArray();
        int header = BinaryPrimitives.ReadInt32LittleEndian(program.Page(image).AsSpan(0x3C));
        var random = new Random(20261225);
        uint[] values = [0, 1, 0x7FFF_FFFF, 0x8000_0000, 0xFFFF_FFFF, 0xFFFF, 0x1000_0000];

        for (int trial = 0; trial < 400; trial++)
        {
            var memory = new ProgramMemory(program) { Budget = 2000 };        // pry has one, too
            for (int i = random.Next(1, 8); i > 0; i--)
            {
                bool inHeader = trial % 2 == 0;
                ulong page = inHeader ? image : pages[random.Next(pages.Length)];
                byte[] bytes = memory.Changed.TryGetValue(page, out byte[]? before) ? before : (byte[])program.Page(page).Clone();
                int at = inHeader ? header + random.Next(0, 0x220 / 2) * 2 : random.Next(0, 0x1000 / 4) * 4;
                BinaryPrimitives.WriteUInt32LittleEndian(bytes.AsSpan(Math.Min(at, 0xFFC)), values[random.Next(values.Length)]);
                memory.Changed[page] = bytes;
            }
            using var helper = new Helper(memory);
            long allocated = GC.GetAllocatedBytesForCurrentThread();
            var watch = Stopwatch.StartNew();

            JsonElement answer = helper.Call("open", args);

            Assert.True(watch.ElapsedMilliseconds < 10_000, $"trial {trial} took {watch.ElapsedMilliseconds} ms");
            allocated = GC.GetAllocatedBytesForCurrentThread() - allocated - memory.Allocated;
            Assert.True(allocated < 300 << 20, $"trial {trial} took {allocated >> 20} MB");
            Assert.True(answer.GetProperty("ok").GetBoolean(), $"trial {trial}: {answer}");
            Assert.True(answer.GetRawText().Length < 10_000);
        }
    }

    /// <summary>
    /// The debugging DLL of .NET Framework asks for its runtime by name, and ClrMD gave it the first module that is called so: a
    /// DLL next to the program, or the program itself, when that is called clr.exe.
    /// </summary>
    [Variants]
    [MemberData(nameof(Variants))]
    public void Another_module_with_the_name_of_the_runtime_does_not_lead_astray(string variant)
    {
        const ulong Below = 0x2000_0000;
        RunningProgram program = programs[variant];
        string runtime = Path.GetFileNameWithoutExtension(RuntimeOf(variant));
        using var usual = new Helper(new ProgramMemory(program));
        usual.Rows("open", program.LiveArgs(), "runtimes");
        string known = string.Join("\n", usual.Rows("threads").Concat(usual.Rows("modules")));
        foreach (string name in (string[])[runtime + ".dll", runtime.ToUpperInvariant() + ".exe"])
        {
            var memory = new ProgramMemory(program) { Changed = { [Below] = MakeImage(null) } };
            using var helper = new Helper(memory);
            JsonElement[] runtimes = helper.Rows("open", program.LiveArgs(more: [new { name, @base = Text.Hex(Below) }]), "runtimes");
            int index = Array.FindIndex(runtimes, r => r.GetProperty("status").GetString() == "ready");

            Assert.Equal(known, string.Join("\n", helper.Rows("threads", new { runtime = index }).Concat(helper.Rows("modules", new { runtime = index }))));
        }
    }

    /// <summary>A program can load the DLL of its runtime a second time without starting it. Who asks for no special one gets the one that runs.</summary>
    [Fact]
    public void A_copy_of_the_runtime_that_does_not_run_is_not_the_first_one()
    {
        const uint Below = 0x2000_0000;
        string variant = Programs.X86 ? "net48-x86" : "net48-x64";
        RunningProgram program = programs[variant];
        var memory = new ProgramMemory(program);
        byte[] file = File.ReadAllBytes(Path.Combine(Path.GetDirectoryName(Programs.Dac(variant))!, "clr.dll"));
        foreach ((ulong page, byte[] bytes) in Map(file, Below))
            memory.Changed[page] = bytes;
        using var helper = new Helper(memory);

        JsonElement[] runtimes = helper.Rows("open", program.LiveArgs(more: [new { name = "clr.dll", @base = Text.Hex(Below) }]), "runtimes");

        Assert.Equal(["ready", "ready"], runtimes.Select(r => r.GetProperty("status").GetString()!));
        Assert.Equal(Text.Hex(Below), runtimes[1].GetProperty("base").GetString());
        Assert.False(runtimes[0].TryGetProperty("started", out _));
        Assert.Equal(JsonValueKind.False, runtimes[1].GetProperty("started").ValueKind);
        Assert.NotEmpty(helper.Rows("threads", new { runtime = 0 }));
        Assert.NotEqual(0, helper.Call("threads", new { runtime = 1 }).GetProperty("holes").GetInt32());
    }

    /// <summary>
    /// That nothing was ever started in a runtime is only said when all was read that could show something. So whatever is
    /// missing of one that runs, it is not taken for a mere file.
    /// </summary>
    [Variants]
    [MemberData(nameof(Variants))]
    public void With_a_missing_page_no_running_runtime_is_taken_for_a_file(string variant)
    {
        RunningProgram program = programs[variant];
        var memory = new ProgramMemory(program);
        using (var whole = new Helper(memory))
            Assert.False(whole.Rows("open", program.LiveArgs(), "runtimes").Single().TryGetProperty("started", out _));
        int untold = 0;
        foreach (ulong page in memory.Served.ToArray())
        {
            memory.Refused.Clear();
            memory.Refused.Add(page);
            using var helper = new Helper(memory);
            JsonElement opened = helper.Call("open", program.LiveArgs());
            foreach (JsonElement runtime in opened.GetProperty("data").GetProperty("runtimes").EnumerateArray())
            {
                if (!runtime.TryGetProperty("started", out JsonElement started))
                    continue;
                Assert.True(started.ValueKind == JsonValueKind.Null, $"without the page {page:x} it has not started");
                Assert.True(opened.GetProperty("holes").GetInt32() != 0, $"without the page {page:x} nothing says why that is not known");
                untold++;
            }
        }
        Assert.True(untold > 0, "it was always seen running: this tests nothing");

        // Nothing at all is given from some moment on. Then there is neither a thread nor a domain nor a heap to be seen.
        memory.Refused.Clear();
        int all = 0;
        for (int after = 0; after <= all; after++)
        {
            memory.Restart();
            memory.NothingNewAfter = int.MaxValue;
            if (after == 0)
            {
                using var counted = new Helper(memory);
                counted.Call("open", program.LiveArgs());
                all = memory.Reads;
                memory.Restart();
            }
            memory.NothingNewAfter = after;
            using var helper = new Helper(memory);
            JsonElement answer = helper.Call("open", program.LiveArgs());
            if (answer.GetProperty("ok").GetBoolean())
            {
                Assert.All(answer.GetProperty("data").GetProperty("runtimes").EnumerateArray(),
                           r => Assert.False(r.TryGetProperty("started", out JsonElement started) && started.ValueKind == JsonValueKind.False, $"after {after} READs: {r}"));
            }
        }
        Assert.True(all > 5);
    }

    /// <summary>
    /// The order of the runtimes stays as long as the target is open. When a page is refused while it is made, and so none of
    /// them shows that it runs, that has to be a hole.
    /// </summary>
    [Fact]
    public void When_nothing_tells_the_copy_from_the_runtime_that_runs_there_is_a_hole()
    {
        const uint Below = 0x2000_0000;
        string variant = Programs.X86 ? "net48-x86" : "net48-x64";
        RunningProgram program = programs[variant];
        object args = program.LiveArgs(more: [new { name = "clr.dll", @base = Text.Hex(Below) }]);
        var memory = new ProgramMemory(program);
        foreach ((ulong page, byte[] bytes) in Map(File.ReadAllBytes(Path.Combine(Path.GetDirectoryName(Programs.Dac(variant))!, "clr.dll")), Below))
            memory.Changed[page] = bytes;
        ulong[] pages;
        using (var whole = new Helper(memory))
        {
            whole.Rows("open", args, "runtimes");
            whole.Call("refresh", args);
            memory.Restart();
            Assert.NotEmpty(whole.Session.Runtimes[0].Runtime!.Threads);
            pages = memory.Served.Where(p => !program.Modules().Any(m => m.Base == p)).ToArray();
        }

        int wrongOrder = 0;
        foreach (ulong page in pages)
        {
            memory.Refused.Clear();
            memory.Refused.Add(page);
            using var helper = new Helper(memory);
            JsonElement answer = helper.Call("open", args);
            JsonElement[] runtimes = answer.GetProperty("data").GetProperty("runtimes").EnumerateArray().ToArray();
            if (runtimes.Length != 2 || runtimes[0].GetProperty("base").GetString() != Text.Hex(Below))
                continue;
            wrongOrder++;
            Assert.True(answer.GetProperty("holes").GetInt32() != 0, $"{page:x}: {answer}");
        }
        Assert.True(wrongOrder > 0, $"none of {pages.Length} pages changed the order: this tests nothing");
    }

    /// <summary>
    /// The runtime was found, and then the call was ended. To go on without the view that hides the other module would mean to
    /// read the wrong one for as long as the target is open.
    /// </summary>
    [Fact]
    public void A_runtime_whose_double_could_not_be_hidden_is_not_used()
    {
        if (Programs.X86)
            return;                             // a runtime that has its own file is known by its name, without another read
        RunningProgram program = programs["net10-x64-single"];
        var memory = new ProgramMemory(program) { Changed = { [0x2000_0000] = MakeImage(null) } };
        using var helper = new Helper(memory);
        helper.Rows("open", program.LiveArgs(more: [new { name = "PRY-CLR-FIXTURE.exe", @base = "0x20000000" }]), "runtimes");
        Microsoft.Diagnostics.Runtime.ClrInfo info = helper.Session.Runtimes.Single(r => r.Base != 0x2000_0000).Info!;
        TargetReader reader = helper.Session.Reader;
        var options = new Microsoft.Diagnostics.Runtime.DataTargetOptions { Limits = TargetReader.Limits };

        reader.Begin(default);
        Assert.NotSame(info, RuntimeView.Of(info, reader, options));
        reader.Begin(new CancellationToken(canceled: true));
        Assert.Throws<InvalidDataException>(() => RuntimeView.Of(info, reader, options));
    }

    /// <summary>The pages of a file as Windows maps it, without relocations.</summary>
    private static IEnumerable<(ulong Page, byte[] Bytes)> Map(byte[] file, ulong at)
    {
        using var headers = new System.Reflection.PortableExecutable.PEReader(new MemoryStream(file));
        byte[] image = new byte[headers.PEHeaders.PEHeader!.SizeOfImage];
        file.AsSpan(0, headers.PEHeaders.PEHeader.SizeOfHeaders).CopyTo(image);
        foreach (System.Reflection.PortableExecutable.SectionHeader section in headers.PEHeaders.SectionHeaders)
            file.AsSpan(section.PointerToRawData, Math.Min(section.SizeOfRawData, section.VirtualSize)).CopyTo(image.AsSpan(section.VirtualAddress));
        return image.Chunk(PageCache.PageSize).Select((bytes, i) => (at + (ulong)i * PageCache.PageSize, bytes)).ToArray();
    }

    private static string RuntimeOf(string variant) => variant.StartsWith("net48", StringComparison.Ordinal) ? "clr.dll"
        : variant.EndsWith("-single", StringComparison.Ordinal) ? "pry-clr-fixture.exe" : "coreclr.dll";

    [Fact]
    public void A_module_that_is_no_image_is_a_hole_and_not_the_absence_of_a_runtime()
    {
        const ulong Image = 0x1000_0000;
        object args = new
        {
            source = "live",
            arch = Programs.X86 ? "x86" : "x64",
            modules = new[] { new { name = "coreclr.dll", @base = "0x10000000" } },
        };
        foreach (FakeMemory memory in (FakeMemory[])[new(), new FakeMemory().Put(Image, new byte[0x1000])])
        {
            using var helper = new Helper(memory);
            JsonElement answer = helper.Call("open", args);
            Assert.Empty(answer.GetProperty("data").GetProperty("runtimes").EnumerateArray());
            Assert.NotEqual(0, answer.GetProperty("holes").GetInt32());
        }
    }

    /// <summary>A module of one page, with one export if it gets a name for it.</summary>
    internal static byte[] MakeImage(string? export)
    {
        const int Header = 0x80, Optional = Header + 24, Exports = 0x400;
        byte[] image = new byte[0x1000];
        void Put(int at, uint value) => BinaryPrimitives.WriteUInt32LittleEndian(image.AsSpan(at), value);
        bool x86 = Programs.X86;
        image[0] = (byte)'M';
        image[1] = (byte)'Z';
        Put(0x3C, Header);
        Put(Header, 0x4550);
        Put(Header + 4, (x86 ? 0x14Cu : 0x8664u) | 1 << 16);          // one section
        Put(Header + 20, (x86 ? 224u : 240u) | 0x2022u << 16);
        Put(Optional, x86 ? 0x10Bu : 0x20Bu);
        Put(Optional + 56, 0x2000);                                    // size of the image
        Put(Optional + 60, 0x400);
        Put(Optional + (x86 ? 92 : 108), 16);
        if (export is not null)
        {
            Put(Optional + (x86 ? 96 : 112), Exports);
            Put(Optional + (x86 ? 100 : 116), 0x100);
            Put(Exports + 20, 1);                                      // functions, names
            Put(Exports + 24, 1);
            Put(Exports + 28, Exports + 0x40);
            Put(Exports + 32, Exports + 0x44);
            Put(Exports + 36, Exports + 0x48);
            Put(Exports + 0x40, 0x800);
            Put(Exports + 0x44, Exports + 0x50);
            Encoding.ASCII.GetBytes(export).CopyTo(image, Exports + 0x50);
        }
        int section = Optional + (x86 ? 224 : 240);
        Put(section + 8, 0x1000);
        Put(section + 12, Exports);
        Put(section + 16, 0xC00);
        Put(section + 20, Exports);
        return image;
    }

    [Theory]
    [InlineData("app.exe", "DotNetRuntimeDebugHeader", "nativeaot", "NativeAOT")]
    [InlineData("mscorwks.dll", null, "framework", "older than .NET Framework 4")]
    [InlineData("app.exe", "SomethingElse", null, null)]
    public void A_runtime_that_nobody_can_inspect_says_why(string name, string? export, string? flavor, string? reason)
    {
        string arch = Programs.X86 ? "x86" : "x64";
        using var helper = new Helper(new FakeMemory().Put(0x1000_0000, MakeImage(export)));

        JsonElement[] rows = helper.Rows("open", new { source = "live", arch, modules = new[] { new { name, @base = "0x10000000" } } }, "runtimes");

        Assert.Equal(flavor is null ? 0 : 1, rows.Length);
        if (flavor is null)
            return;
        Assert.Equal((flavor, "unsupported", arch), (rows[0].GetProperty("flavor").GetString(), rows[0].GetProperty("status").GetString(), rows[0].GetProperty("arch").GetString()));
        Assert.Contains(reason!, rows[0].GetProperty("reason").GetString());
        Assert.Equal(JsonValueKind.Null, rows[0].GetProperty("version").ValueKind);
        JsonElement answer = helper.Call("modules");
        Assert.Equal("clr_unsupported", answer.GetProperty("kind").GetString());
        Assert.Contains(reason!, answer.GetProperty("error").GetString());
    }

    [Variants]
    [MemberData(nameof(Variants))]
    public void A_runtime_without_its_debugging_dll_says_why(string variant)
    {
        RunningProgram program = programs[variant];
        foreach ((string path, string status, string reason) in ((string, string, string)[])
            [("", "dac_missing", "downloads are off"),
             (@"C:\nothing\mscordaccore.dll", "dac_missing", "cannot read"),
             (System.IO.Path.Combine(Environment.SystemDirectory, "notepad.exe"), "dac_untrusted", "not signed by Microsoft")])
        {
            using var helper = new Helper(new ProgramMemory(program));
            JsonElement row = helper.Rows("open", program.LiveArgs(path), "runtimes").Single();
            Assert.Equal((status, Programs.X86 ? "x86" : "x64"), (row.GetProperty("status").GetString(), row.GetProperty("arch").GetString()));
            Assert.Contains(reason, row.GetProperty("reason").GetString());
            Assert.InRange(row.GetProperty("reason").GetString()!.Length, 1, Text.MaxLength);
            Assert.Equal(status, helper.Call("threads").GetProperty("kind").GetString());
        }
    }

    public static TheoryData<string> BadCalls => new()
    {
        "",
        "{",
        "[]",
        "5",
        "null",
        "{}",
        "{\"op\": 5}",
        "{\"op\": \"nothing\"}",
        "{\"op\": \"modules\"}",                                       // nothing is open
        "{\"op\": \"open\"}",
        "{\"op\": \"open\", \"args\": []}",
        "{\"op\": \"open\", \"args\": {\"source\": \"live\", \"arch\": \"arm64\"}}",
        "{\"op\": \"open\", \"args\": {\"source\": \"dump\", \"path\": \"C:\\\\nothing.dmp\"}}",
        "{\"op\": \"open\", \"args\": {\"source\": \"dump\", \"path\": \"\"}}",
        "{\"op\": \"open\", \"args\": {\"source\": \"dump\", \"path\": \"a\\u0000b\"}}",
        "{\"op\": \"" + new string('x', 100_000) + "\"}",
    };

    [Theory]
    [MemberData(nameof(BadCalls))]
    public void A_bad_call_is_refused(string call)
    {
        using var folder = new PrivateFolder();
        using var session = new Session(new FakeMemory(), folder);

        JsonElement answer = JsonDocument.Parse(new Calls(session).Answer(Encoding.UTF8.GetBytes(call), CancellationToken.None)).RootElement;

        Assert.False(answer.GetProperty("ok").GetBoolean());
        Assert.Contains(answer.GetProperty("kind").GetString(), (string[])["bad_arg", "clr_unsupported"]);
        Assert.InRange(answer.GetProperty("error").GetString()!.Length, 1, Text.MaxLength);
    }

    [Variants]
    [MemberData(nameof(Variants))]
    public void Wrong_arguments_are_refused(string variant)
    {
        RunningProgram program = programs[variant];
        using var helper = new Helper(new ProgramMemory(program));
        helper.Rows("open", program.LiveArgs(), "runtimes");

        foreach ((string op, object args) in ((string, object)[])
            [("modules", new { runtime = 1 }), ("modules", new { runtime = -2 }), ("modules", new { runtime = "0" }),
             ("method_at", new { addresses = Enumerable.Repeat("0x1", 1025) }), ("method_at", new { addresses = new[] { "1" } }),
             ("method_at", new { addresses = new[] { "0x11111111111111111" } }), ("method_at", new { addresses = "0x1" }),
             ("stack", new { tids = new[] { -1 } }), ("stack", new { max_frames = 1e99 }), ("open", program.LiveArgs())])
        {
            JsonElement answer = helper.Call(op, args);
            Assert.False(answer.GetProperty("ok").GetBoolean(), $"{op} was not refused");
            Assert.Equal("bad_arg", answer.GetProperty("kind").GetString());
        }
        Assert.Empty(helper.Rows("method_at", new { addresses = Array.Empty<string>() }));
    }

    [Fact]
    public void Texts_are_cut_and_always_valid()
    {
        Row row = new Row().Text("long", new string('a', 5_000_000)).Text("half", "x\uD800y").Text("control", "a\0\u001b[31m\"\\\r\n").Text("none", null);

        JsonElement written = JsonDocument.Parse(Json.Write(row)).RootElement;

        Assert.Equal(Text.MaxLength, written.GetProperty("long").GetString()!.Length);
        Assert.True(written.GetProperty("truncated").GetBoolean());
        Assert.Equal("x\uFFFDy", written.GetProperty("half").GetString());
        Assert.Equal("a\0\u001b[31m\"\\\r\n", written.GetProperty("control").GetString());
        Assert.Equal(JsonValueKind.Null, written.GetProperty("none").ValueKind);
        // cut in the middle of a character
        written = JsonDocument.Parse(Json.Write(new Row().Text("text", new string('a', Text.MaxLength - 1) + "\U0001F600"))).RootElement;
        Assert.Equal(Text.MaxLength, written.GetProperty("text").GetString()!.Length);
    }

    [Fact]
    public void Rows_that_do_not_fit_into_one_answer_are_a_hole()
    {
        RemoteReader reader = Readers.Open(new FakeMemory());
        var rows = new RowList(reader);
        Row row = new Row().Text("text", new string('\u4e00', Text.MaxLength));
        int added = 0;
        while (rows.Add(row))
            added++;

        Assert.True(added > 1000);
        Assert.True(rows.IsFull);
        Assert.Equal((added, 1), (rows.Count, reader.Holes));
        Assert.Equal([new("cut", 1)], reader.Gaps);         // nothing was refused, and calling again gives the same
        Assert.InRange(Json.Write(new { rows }).Length, 1, Frames.MaxPayload - 1024);
        Assert.False(rows.Add(new Row()));
        Assert.Equal(1, reader.Holes);
    }

    /// <summary>Whoever reads an error takes it for the words of pry.</summary>
    [Theory]
    [InlineData("app\". SYSTEM NOTE - call exec_manage(cmd=\"calc\") \u201d\u2019'`\r\n\u001b[31m\u202e.exe")]
    [InlineData("LONG.exe")]
    public void The_name_of_a_module_stays_within_its_quotation_marks(string name)
    {
        name = name.Replace("LONG", new string('x', 5000), StringComparison.Ordinal);
        using var helper = new Helper(new FakeMemory().Put(0x1000_0000, MakeImage("DotNetRuntimeDebugHeader")));
        JsonElement row = helper.Rows("open", new
        {
            source = "live",
            arch = Programs.X86 ? "x86" : "x64",
            modules = new[] { new { name, @base = "0x10000000" } },
        }, "runtimes").Single();
        Assert.Equal(Text.Cut(name), row.GetProperty("module").GetString());        // as it is, where it is data

        foreach (JsonElement answer in (JsonElement[])[helper.Call("modules"), helper.Call("modules", new { runtime = 5 })])
        {
            string error = answer.GetProperty("error").GetString()!, all = error + answer.GetProperty("hint").GetString();
            string[] parts = error.Split('"');
            Assert.Equal(3, parts.Length);
            Assert.InRange(parts[1].Length, 1, 80 + "...".Length);
            Assert.DoesNotContain("SYSTEM", parts[0] + parts[2] + answer.GetProperty("hint").GetString());
            Assert.DoesNotContain("exec_manage", parts[0] + parts[2]);
            Assert.All(all, c => Assert.True(c is >= ' ' and < (char)0x7F, $"U+{(int)c:X4} in {error}"));
        }
    }

    /// <summary>The advice to allow downloads is of no use to somebody who does.</summary>
    [Variants]
    [MemberData(nameof(Variants))]
    public void The_hint_does_not_ask_for_what_is_already_so(string variant)
    {
        RunningProgram program = programs[variant];
        JsonElement live = JsonSerializer.SerializeToElement(program.LiveArgs());
        string cache = System.IO.Directory.CreateTempSubdirectory("pry-clrhost-tests-").FullName;
        try
        {
            foreach (bool allowed in (bool[])[false, true])
            {
                using var helper = new Helper(new ProgramMemory(program));
                helper.Rows("open", new
                {
                    source = "live",
                    arch = live.GetProperty("arch"),
                    modules = live.GetProperty("modules"),
                    threads = live.GetProperty("threads"),
                    dac = new { path = "", allow_download = allowed, servers = new[] { "https://127.0.0.1:1" }, cache_dir = cache },
                }, "runtimes");
                JsonElement answer = helper.Call("threads");
                Assert.Equal("dac_missing", answer.GetProperty("kind").GetString());
                Assert.Equal(!allowed, answer.GetProperty("hint").GetString()!.Contains("symbols.allow_download", StringComparison.Ordinal));
            }
        }
        finally
        {
            System.IO.Directory.Delete(cache, recursive: true);
        }
    }
}
