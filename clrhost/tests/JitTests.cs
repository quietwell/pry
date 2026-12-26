using System;
using System.Collections.Generic;
using System.IO;
using System.IO.Compression;
using System.Linq;
using System.Text.Json;
using Microsoft.Diagnostics.Runtime;
using Pry.ClrHost.Ops;
using Xunit;

namespace Pry.ClrHost.Tests;

/// <summary>
/// The programs of <see cref="JitTests"/>. They are not those of the other tests, and nothing else runs meanwhile: a
/// picture of the memory keeps each page as it was when it was first read, so it matters who reads what and when.
/// </summary>
[CollectionDefinition(Name, DisableParallelization = true)]
public sealed class OnJitPrograms : ICollectionFixture<RunningPrograms>
{
    public const string Name = "running programs for the map";
}

/// <summary>The map of the compiled code. What it says is compared with what ClrMD finds in another way: by the types.</summary>
[Collection(OnJitPrograms.Name)]
public sealed class JitTests(RunningPrograms programs)
{
    /// <summary>A piece of code, with everything that must be right whatever could not be read.</summary>
    private sealed record Body(string Start, uint Size, string? ColdStart, uint ColdSize, int Kind, string Method, string? Module, int Token);

    private sealed record Map(bool IsComplete, bool IsClean, Dictionary<string, Body> Bodies, Dictionary<string, string?> Names, string Modules);

    public static TheoryData<string> Variants => [.. Programs.Variants];

    private static byte[] Unpack(JsonElement data)
    {
        using var zlib = new ZLibStream(new MemoryStream(data.GetProperty("packed").GetBytesFromBase64()), CompressionMode.Decompress);
        var bytes = new MemoryStream();
        zlib.CopyTo(bytes);
        return bytes.ToArray();
    }

    private static Map Read(JsonElement answer)
    {
        Assert.True(answer.GetProperty("ok").GetBoolean(), answer.ToString());
        JsonElement data = answer.GetProperty("data"), table = JsonDocument.Parse(Unpack(data)).RootElement;
        JsonElement[] methods = table.GetProperty("methods").EnumerateArray().ToArray(), types = table.GetProperty("types").EnumerateArray().ToArray();
        var bodies = new Dictionary<string, Body>();
        var names = new Dictionary<string, string?>();
        foreach (JsonElement b in table.GetProperty("bodies").EnumerateArray())
        {
            JsonElement m = methods[b[0].GetInt32()];
            var body = new Body(b[1].GetString()!, b[2].GetUInt32(), b[3].GetString(), b[4].GetUInt32(), b[5].GetInt32(), m[0].GetString()!,
                                m[1].GetString(), m[2].GetInt32());
            Assert.True(bodies.TryAdd(body.Start, body), $"{body} is there twice");
            string type = m[3].GetInt32() < 0 ? "" : types[m[3].GetInt32()].GetString() + ".";
            names[body.Start] = m[8].GetString() ?? (m[4].GetString() is string name ? $"{type}{name}{m[5]}" : null);
        }
        Assert.Equal(bodies.Count, data.GetProperty("bodies").GetInt32());
        return new Map(data.GetProperty("complete").GetBoolean(), Helper.IsComplete(answer), bodies, names, data.GetProperty("modules").GetRawText());
    }

    private static JsonElement[] Rows(Map map) => JsonDocument.Parse(map.Modules).RootElement.EnumerateArray().ToArray();

    private static string?[] Ids(Map map) => Rows(map).Select(m => m.GetProperty("id").GetString()).ToArray();

    private static Map WholeOf(RunningProgram program, ProgramMemory memory)
    {
        using var helper = new Helper(memory);
        helper.Rows("open", program.LiveArgs(), "runtimes");
        JsonElement answer = helper.Call("jit_map");
        Assert.True(Helper.IsComplete(answer), $"{answer.GetProperty("stop")} {answer.GetProperty("holes")}");
        Map map = Read(answer);
        Assert.True(map.IsComplete);
        return map;
    }

    /// <summary>Whatever is missing: what is said is right, and "complete" means that no code is missing.</summary>
    private static void AssertNoFalseClaim(Map map, Map whole, string where)
    {
        foreach ((string start, Body body) in map.Bodies)
        {
            Assert.True(whole.Bodies.TryGetValue(start, out Body? right), $"{where}: makes up {body}");
            Assert.True(body == right || (!map.IsComplete && body with { Module = right!.Module, Token = right.Token } == right),
                        $"{where}: {body} instead of {right}");
            Assert.True(map.Names[start] is null || map.Names[start] == whole.Names[start], $"{where}: {map.Names[start]} instead of {whole.Names[start]}");
        }
        ILookup<string?, JsonElement> known = Rows(whole).ToLookup(m => m.GetProperty("id").GetString());
        foreach (JsonElement row in Rows(map))
        {
            Assert.True(known.Contains(row.GetProperty("id").GetString()), $"{where}: makes up {row}");
            JsonElement right = Assert.Single(known[row.GetProperty("id").GetString()]);
            Assert.True(row.EnumerateObject().All(f => f.Value.ValueKind == JsonValueKind.Null || f.Value.GetRawText() == right.GetProperty(f.Name).GetRawText()),
                        $"{where}: {row} instead of {right}");
        }
        if (map.IsComplete)
        {
            Assert.True(map.Bodies.Count == whole.Bodies.Count, $"{where}: complete with {map.Bodies.Count} of {whole.Bodies.Count}");
            Assert.Equal(Ids(whole), Ids(map));
        }
        if (map.IsClean)
        {
            Assert.True(map.IsComplete, $"{where}: nothing says why it is not complete");
            Assert.Equal(whole.Names, map.Names);
            Assert.Equal(whole.Modules, map.Modules);
        }
    }

    [Variants]
    [MemberData(nameof(Variants))]
    public void The_map_has_all_code_that_the_types_have(string variant)
    {
        RunningProgram program = programs[variant];
        using var helper = new Helper(new ProgramMemory(program));
        helper.Rows("open", program.LiveArgs(), "runtimes");
        Map map = Read(helper.Call("jit_map", new { ngen = new[] { "*" } }));
        Assert.True(map.IsComplete);
        using var folder = new PrivateFolder();
        using var session = new Session(new ProgramMemory(program), folder);
        var calls = new Calls(session);
        calls.Answer(JsonSerializer.SerializeToUtf8Bytes(new { op = "open", args = program.LiveArgs() }), default);
        ClrRuntime runtime = session.Runtime(JsonSerializer.SerializeToElement(new { }));
        int found = 0;
        foreach (ClrModule module in runtime.EnumerateModules())
        {
            foreach ((ulong table, int _) in module.EnumerateTypeDefToMethodTableMap())
            {
                foreach (ClrMethod method in runtime.GetTypeByMethodTable(table)?.Methods ?? [])
                {
                    // a method that the runtime itself implements, in C++, was not compiled from IL
                    if (method.NativeCode is 0 or uint.MaxValue or ulong.MaxValue || method.HotColdInfo.HotSize == 0
                        || IsIn(runtime.ClrInfo.ModuleInfo, method.NativeCode))
                        continue;
                    Assert.True(map.Bodies.TryGetValue(Text.Hex(method.HotColdInfo.HotStart), out Body? body), $"{method} is missing");
                    Assert.Equal((method.HotColdInfo.HotSize, method.HotColdInfo.ColdSize, method.MetadataToken), (body.Size, body.ColdSize, body.Token));
                    // a type also lists what it inherits, which may be of another module
                    if (runtime.GetMethodByHandle(method.MethodDesc) is ClrMethod same)
                    {
                        Assert.Equal(Text.Hex(same.Type.Module.Address), body.Module);
                        // "System.Core.dll!Unknown" is no name
                        Assert.Equal(same.Signature is string s && !s.EndsWith("!Unknown", StringComparison.Ordinal) ? Text.Cut(s) : null, map.Names[body.Start]);
                    }
                    found++;
                }
            }
        }
        Assert.True(found > 20, $"only {found} methods: this tests nothing");
    }

    private static bool IsIn(ModuleInfo module, ulong address) =>
        address >= module.ImageBase && address < module.ImageBase + (ulong)module.ImageSize;

    [Variants]
    [MemberData(nameof(Variants))]
    public void The_map_knows_the_methods_that_the_program_names(string variant)
    {
        RunningProgram program = programs[variant];
        Map map = WholeOf(program, new ProgramMemory(program));
        foreach (JsonElement thread in program.Manifest.GetProperty("threads").EnumerateArray())
        {
            ulong at = Convert.ToUInt64(thread.GetProperty("code_address").GetString(), 16);
            Body body = Assert.Single(map.Bodies.Values, b => Convert.ToUInt64(b.Start, 16) is ulong start && at >= start && at < start + b.Size);
            Assert.StartsWith(thread.GetProperty("method").GetString() + "(", map.Names[body.Start], StringComparison.Ordinal);
        }
        string made = program.Manifest.GetProperty("dynamic_method").GetString()!;
        Assert.Contains(map.Names.Values, n => n is not null && n.Contains(made, StringComparison.Ordinal));
    }

    /// <summary>
    /// Both tell the same facts. ClrMD knows only the code that a method uses now, and of some that were compiled in
    /// advance not even that: nobody would learn that something is missing.
    /// </summary>
    [Variants]
    [MemberData(nameof(Variants))]
    public void Method_at_knows_every_code_that_is_in_the_map(string variant)
    {
        RunningProgram program = programs[variant];
        var memory = new ProgramMemory(program);
        Map map = WholeOf(program, memory);
        using var helper = new Helper(memory);
        helper.Rows("open", program.LiveArgs(), "runtimes");
        foreach (Body[] some in map.Bodies.Values.Chunk(1000))
        {
            JsonElement[] rows = helper.Rows("method_at", new { addresses = some.Select(b => Text.Hex(Convert.ToUInt64(b.Start, 16) + b.Size - 1)).ToArray() });
            foreach ((Body body, JsonElement row) in some.Zip(rows))
            {
                Assert.True(row.GetProperty("native_start").GetString() == body.Start, $"{row} instead of {body}, {map.Names[body.Start]}");
                Assert.Equal((body.Size, body.Size - 1), (row.GetProperty("native_size").GetUInt32(), row.GetProperty("offset").GetUInt32()));
                Assert.Equal(((string[])["jit", "r2r", "ngen"])[body.Kind], row.GetProperty("compilation").GetString());
            }
        }

        // The native images of .NET Framework are in the map only when they are asked for; not everything in there has a name.
        map = Read(helper.Call("jit_map", new { ngen = new[] { "mscorlib" } }));
        Body[] native = map.Bodies.Values.Where(b => b.Kind != 0).Take(500).ToArray();
        JsonElement[] found = helper.Call("method_at", new { addresses = native.Select(b => b.Start).ToArray() }).GetProperty("data").GetProperty("rows")
            .EnumerateArray().Where(r => r.GetProperty("status").GetString() == "method").ToArray();
        Assert.True(found.Length > 450, $"only {found.Length} of {native.Length}");
        string expected = variant.StartsWith("net10", StringComparison.Ordinal) ? "r2r" : "ngen";
        Assert.All(found, r => Assert.Equal(expected, r.GetProperty("compilation").GetString()));
    }

    /// <summary>The table of functions of a ReadyToRun image: where its section is described, where it starts, its size and that of an entry.</summary>
    private static (ulong Section, ulong Start, uint Size, uint Entry) TableOf(RunningProgram program, ulong image)
    {
        uint Word(ulong at) => BitConverter.ToUInt32(Bytes(program, Text.Hex(at), 4));
        ulong options = image + Word(image + 0x3C) + 24;
        bool is64 = (Word(options) & 0xFFFF) == 0x20B;
        ulong header = image + Word(image + Word(options + (is64 ? 224u : 208u)) + 64);
        for (uint i = 0; i < Word(header + 12); i++)
        {
            ulong section = header + 16 + i * 12;
            if (Word(section) == 102)
                return (section, image + Word(section + 4), Word(section + 8), is64 ? 12u : 8u);
        }
        throw new InvalidOperationException("no table");
    }

    private static void Put(ProgramMemory memory, RunningProgram program, ulong address, params uint[] words)
    {
        foreach (byte b in words.SelectMany(BitConverter.GetBytes))
        {
            ulong page = PageCache.PageOf(address);
            if (!memory.Changed.TryGetValue(page, out byte[]? bytes))
                memory.Changed[page] = bytes = (byte[])program.Page(page).Clone();
            bytes[address++ - page] = b;
        }
    }

    private static (Map Whole, ulong Image, Body[] Used) CoreOf(RunningProgram program)
    {
        Map whole = WholeOf(program, new ProgramMemory(program));
        JsonElement core = Rows(whole).Single(m => m.GetProperty("name").GetString() == "System.Private.CoreLib.dll");
        Body[] used = whole.Bodies.Values.Where(b => b.Kind == 1 && b.Module == core.GetProperty("id").GetString()).OrderBy(b => Convert.ToUInt64(b.Start, 16)).ToArray();
        Assert.True(used.Length > 200);
        return (whole, Convert.ToUInt64(core.GetProperty("base").GetString(), 16), used);
    }

    public static TheoryData<string> CoreVariants => [.. Programs.Variants.Where(v => v.StartsWith("net10", StringComparison.Ordinal))];

    /// <summary>
    /// Asked for a method that was never used, the debugging DLL also takes what lies before the table of functions for entries of
    /// it. One of them begins, by chance, where a method in use does; the rest of it leads to where nothing is. In the plain
    /// WinForms program of .NET 10 this is so. No method is missing because of that.
    /// </summary>
    [Variants]
    [MemberData(nameof(CoreVariants))]
    public void What_looks_like_a_function_before_the_table_makes_no_hole(string variant)
    {
        RunningProgram program = programs[variant];
        Map whole = WholeOf(program, new ProgramMemory(program));
        var memory = new ProgramMemory(program);
        int planted = 0;
        foreach (JsonElement module in Rows(whole).Where(m => m.GetProperty("image").GetString() == "r2r"))
        {
            ulong image = Convert.ToUInt64(module.GetProperty("base").GetString(), 16);
            uint[] used = whole.Bodies.Values.Where(b => b.Kind == 1 && b.Module == module.GetProperty("id").GetString())
                .Select(b => (uint)(Convert.ToUInt64(b.Start, 16) - image)).Order().ToArray();
            (_, ulong table, _, uint entry) = TableOf(program, image);
            if (used.Length == 0 || BitConverter.ToUInt32(Bytes(program, Text.Hex(table), 4)) == used[0])
                continue;                       // it never gets to the start when the first function is in use
            uint nowhere = Enumerable.Range(0x20, 0x60).Select(i => (uint)i << 24)
                .First(rva => program.Page(PageCache.PageOf(entry == 12 ? image + rva : (uint)(image + rva))).Length == 0);
            Put(memory, program, table - 3 * entry, entry == 12 ? [used[^1], used[^1] + 1, nowhere] : [used[^1], nowhere]);
            planted++;
        }
        Assert.NotEqual(0, planted);
        using var helper = new Helper(memory);
        helper.Rows("open", program.LiveArgs(), "runtimes");

        JsonElement answer = helper.Call("jit_map");

        Assert.True(Helper.IsComplete(answer), $"{answer.GetProperty("stop")} {answer.GetProperty("gaps")}");
        Map map = Read(answer);
        Assert.True(map.IsComplete);
        Assert.Equal(whole.Bodies, map.Bodies);
    }

    /// <summary>The program has changed the header, so that the table seems to start behind the first methods in use.</summary>
    [Variants]
    [MemberData(nameof(CoreVariants))]
    public void A_table_that_starts_too_late_hides_no_code_silently(string variant)
    {
        RunningProgram program = programs[variant];
        (Map whole, ulong image, Body[] used) = CoreOf(program);
        (ulong section, ulong table, uint size, uint entry) = TableOf(program, image);
        uint middle = (uint)(Convert.ToUInt64(used[used.Length / 2].Start, 16) - image), skipped = 0;
        while (BitConverter.ToUInt32(Bytes(program, Text.Hex(table + skipped), 4)) != middle)
            skipped += entry;
        var memory = new ProgramMemory(program);
        Put(memory, program, section + 4, (uint)(table - image) + skipped, size - skipped);
        using var helper = new Helper(memory);
        helper.Rows("open", program.LiveArgs(), "runtimes");

        JsonElement answer = helper.Call("jit_map");

        Map map = Read(answer);
        AssertNoFalseClaim(map, whole, $"without {skipped / entry} functions");
        Assert.True(map.IsComplete || !Helper.IsComplete(answer), "nothing says why it is not complete");
        Assert.Contains(used[^1].Start, map.Bodies.Keys);
    }

    [Variants]
    [MemberData(nameof(Variants))]
    public void With_refused_pages_the_map_makes_no_false_claim(string variant)
    {
        RunningProgram program = programs[variant];
        var all = new ProgramMemory(program);
        Map whole = WholeOf(program, all);
        ulong[] pages = all.Served.Order().ToArray();
        var random = new Random(20261225);
        int harmed = 0, partial = 0;
        for (int trial = 0; trial < 90; trial++)
        {
            int count = trial % 3 == 0 ? 1 : trial % 3 == 1 ? 5 : pages.Length / 10;
            var memory = new ProgramMemory(program)
            {
                Refused = Enumerable.Range(0, count).Select(_ => pages[random.Next(pages.Length)]).ToHashSet(),
            };
            using var helper = new Helper(memory);
            JsonElement open = helper.Call("open", program.LiveArgs());
            if (!open.GetProperty("ok").GetBoolean())
                continue;
            JsonElement answer = helper.Call("jit_map");
            if (!answer.GetProperty("ok").GetBoolean())
                continue;
            Map map = Read(answer);
            AssertNoFalseClaim(map, whole, $"trial {trial}, {count} pages refused");
            harmed += map.IsClean ? 0 : 1;
            partial += map.IsComplete ? 0 : 1;
        }
        Assert.True(harmed > 10 && partial > 5, $"only {harmed} answers were harmed and {partial} not complete: this tests nothing");
    }

    /// <summary>
    /// The program has overwritten a part of the headers of its images. The runtime does not need them any more, and so does not the
    /// debugging DLL: all code is still in the map. Nor may the list of modules be complete with what is gone.
    /// </summary>
    [Variants]
    [MemberData(nameof(Variants))]
    public void Overwritten_headers_hide_no_code_from_the_map(string variant)
    {
        if (!variant.StartsWith("net10", StringComparison.Ordinal))
            return;                             // there the native images are left out, unless somebody asks for them
        RunningProgram program = programs[variant];
        Map whole = WholeOf(program, new ProgramMemory(program));
        JsonElement core = Rows(whole).Single(m => m.GetProperty("name").GetString() == "System.Private.CoreLib.dll");
        Assert.True(whole.Bodies.Values.Count(b => b.Module == core.GetProperty("id").GetString()) > 200);
        ulong image = Convert.ToUInt64(core.GetProperty("base").GetString(), 16);
        foreach ((string part, ulong at, int size) in Overwriting.PartsOf(program, image))
        {
            var memory = new ProgramMemory(program);
            Overwriting.Put(memory, program, at, new byte[size]);
            using var helper = new Helper(memory);
            helper.Call("open", program.LiveArgs());
            Map map = Read(helper.Call("jit_map"));
            Assert.True(whole.Bodies.Keys.ToHashSet().SetEquals(map.Bodies.Keys), $"without {part}: {map.Bodies.Count} of {whole.Bodies.Count}");

            JsonElement modules = helper.Call("modules");
            JsonElement row = modules.GetProperty("data").GetProperty("rows").EnumerateArray().Single(m => m.GetProperty("base").GetString() == Text.Hex(image));
            if (row.GetProperty("metadata_va").ValueKind == JsonValueKind.Null || row.GetProperty("pdb").ValueKind == JsonValueKind.Null)
                Assert.True(modules.GetProperty("holes").GetInt32() != 0, $"without {part}: {row}");
        }
    }

    /// <summary>
    /// The same for the native images of .NET Framework. Their methods cannot be listed without the headers. That there are some has to be
    /// said all the same, also when the headers now say that the image has only IL.
    /// </summary>
    [Variants]
    [MemberData(nameof(Variants))]
    public void Overwritten_headers_of_a_native_image_are_a_hole(string variant)
    {
        if (!variant.StartsWith("net48", StringComparison.Ordinal))
            return;
        RunningProgram program = programs[variant];
        ulong image = program.Modules().Single(m => m.Name.Equals("mscorlib.ni.dll", StringComparison.OrdinalIgnoreCase)).Base;
        ulong pe = image + Overwriting.Number(program, image + 0x3C), cor = pe + 24 + (Programs.X86 ? 96u : 112u) + 14 * 8;
        ulong native = image + Overwriting.Number(program, cor) + 64;
        foreach ((string part, ulong at, int size) in ((string, ulong, int)[])
            [("way to the code", native, 8), ("COR entry", cor, 8), ("COR header", native - 64, 72), ("signature", image + Overwriting.Number(program, native), 4), ("MZ", image, 2)])
        {
            foreach (string name in (string[])["mscorlib.ni.dll", "other.dll"])        // the program can change that, too
            {
                var memory = new ProgramMemory(program);
                Overwriting.Put(memory, program, at, new byte[size]);
                using var helper = new Helper(memory);
                object[] modules = program.Modules().Select(m => (object)new { name = m.Base == image ? name : m.Name, @base = Text.Hex(m.Base) }).ToArray();
                JsonElement live = JsonSerializer.SerializeToElement(program.LiveArgs());
                helper.Call("open", new { source = "live", arch = live.GetProperty("arch"), modules, threads = live.GetProperty("threads"), dac = live.GetProperty("dac") });

                JsonElement answer = helper.Call("jit_map", new { ngen = new[] { "mscorlib" } });

                Map map = Read(answer);
                Assert.False(Helper.IsComplete(answer), $"without {part}, called {name}: complete with {map.Bodies.Count} methods");
                Assert.False(map.IsComplete, $"without {part}, called {name}");
                if (name.Contains(".ni.", StringComparison.Ordinal))
                {
                    map = Read(helper.Call("jit_map"));
                    Assert.Equal("ngen", Rows(map).Single(m => m.GetProperty("base").GetString() == Text.Hex(image)).GetProperty("image").GetString());
                }
            }
        }
    }

    /// <summary>
    /// The program has changed an entry of the table of functions, which now names a method in use that is further on. There the search of
    /// the debugging DLL ends, although it has not come to the start. What it has not looked at must not be missing silently.
    /// </summary>
    [Variants]
    [MemberData(nameof(CoreVariants))]
    public void A_changed_entry_of_the_table_hides_no_code_silently(string variant)
    {
        RunningProgram program = programs[variant];
        (Map whole, ulong image, Body[] used) = CoreOf(program);
        (_, ulong table, uint size, uint entry) = TableOf(program, image);
        byte[] functions = Bytes(program, Text.Hex(table), size);
        uint BeginOf(int index) => BitConverter.ToUInt32(functions, index * (int)entry);
        uint[] begins = used.Select(b => (uint)(Convert.ToUInt64(b.Start, 16) - image)).ToArray();
        // the second function before a method in use, in the middle, that is no part of a method in use itself: the DLL finds the function before the
        // method by halves, and from there it goes back one by one
        int changed = Enumerable.Range(1, (int)(size / entry) - 3).First(i => BeginOf(i + 2) >= begins[begins.Length / 2] && begins.Contains(BeginOf(i + 2))
            && begins.Zip(used).Last(p => p.First < BeginOf(i + 2)) is var (start, body) && start + body.Size <= BeginOf(i));
        int last = Enumerable.Range(0, (int)(size / entry)).First(i => BeginOf(i) == begins[^1]);
        var memory = new ProgramMemory(program);
        Put(memory, program, table + (uint)changed * entry, Enumerable.Range(0, (int)entry / 4).Select(w => BitConverter.ToUInt32(functions, last * (int)entry + w * 4)).ToArray());
        using var helper = new Helper(memory);
        helper.Rows("open", program.LiveArgs(), "runtimes");

        JsonElement answer = helper.Call("jit_map");

        Map map = Read(answer);
        Assert.True(map.Bodies.Count < whole.Bodies.Count, "all code was found: this tests nothing");
        AssertNoFalseClaim(map, whole, $"with a changed entry {changed}");
        Assert.False(Helper.IsComplete(answer), $"{map.Bodies.Count} of {whole.Bodies.Count}, and nothing says so");
    }

    /// <summary>Zeros in the table: the debugging DLL finds nothing there, without a word.</summary>
    [Variants]
    [MemberData(nameof(CoreVariants))]
    public void Zeros_in_the_table_of_functions_hide_no_code_silently(string variant)
    {
        RunningProgram program = programs[variant];
        (Map whole, ulong image, _) = CoreOf(program);
        (_, ulong table, uint size, uint entry) = TableOf(program, image);
        uint page = PageCache.PageSize - (uint)(table % PageCache.PageSize), last = (uint)((table + size) % PageCache.PageSize) / entry * entry;
        foreach ((ulong at, uint length) in new[] { (table, page), (table + size - last, last), (table, size) })
        {
            var memory = new ProgramMemory(program);
            Put(memory, program, at, new uint[length / 4]);
            using var helper = new Helper(memory);
            helper.Rows("open", program.LiveArgs(), "runtimes");

            JsonElement answer = helper.Call("jit_map");

            Map map = Read(answer);
            AssertNoFalseClaim(map, whole, $"{length} zeros at 0x{at - table:x}");
            Assert.DoesNotContain(Text.Hex(image), map.Bodies.Values.Select(b => b.Start));
            Assert.False(Helper.IsComplete(answer) || map.IsComplete, $"{length} zeros at 0x{at - table:x}: {map.Bodies.Count} of {whole.Bodies.Count}, and nothing says so");
        }
    }

    /// <summary>All goes well up to some READ, and nothing new is given after it: a name begun before must not pass for a whole one.</summary>
    [Variants]
    [MemberData(nameof(Variants))]
    public void When_the_target_gives_no_more_from_some_moment_on_the_map_makes_no_false_claim(string variant)
    {
        RunningProgram program = programs[variant];
        var memory = new ProgramMemory(program);
        Map whole = WholeOf(program, memory);
        using var helper = new Helper(memory);
        helper.Rows("open", program.LiveArgs(), "runtimes");
        int harmed = 0;
        for (int after = 0; ; after++)
        {
            memory.NothingNewAfter = int.MaxValue;
            helper.Call("refresh", program.LiveArgs());
            memory.Restart();
            memory.NothingNewAfter = after;
            Map map = Read(helper.Call("jit_map"));
            AssertNoFalseClaim(map, whole, $"nothing new after {after} READs");
            if (memory.Reads <= after)
                break;
            harmed += map.IsClean ? 0 : 1;
        }
        Assert.True(harmed > 10, $"only {harmed} answers were harmed: this tests nothing");
    }

    [Variants]
    [MemberData(nameof(Variants))]
    public void After_a_stop_the_map_is_not_complete_and_the_next_one_is(string variant)
    {
        RunningProgram program = programs[variant];
        Map whole = WholeOf(program, new ProgramMemory(program));
        for (int budget = 0; ; budget = budget * 5 / 4 + 1)
        {
            var memory = new ProgramMemory(program);
            using var helper = new Helper(memory);
            helper.Rows("open", program.LiveArgs(), "runtimes");
            helper.Call("refresh", program.LiveArgs());
            memory.Budget = budget;

            JsonElement answer = helper.Call("jit_map");

            bool stopped = memory.Budget < 0;
            Assert.Equal(stopped ? "read_budget" : "", answer.GetProperty("stop").GetString());
            Map map = Read(answer);
            AssertNoFalseClaim(map, whole, $"after {budget} reads");
            Assert.False(stopped && map.IsClean);
            memory.Budget = int.MaxValue;
            helper.Call("refresh", program.LiveArgs());
            Assert.Equal(whole.Bodies, Read(helper.Call("jit_map")).Bodies);
            if (!stopped)
                break;
        }
    }

    [Variants]
    [MemberData(nameof(Variants))]
    public void Code_is_read_byte_for_byte_or_not_at_all(string variant)
    {
        RunningProgram program = programs[variant];
        var memory = new ProgramMemory(program);
        Map map = WholeOf(program, memory);
        Body[] bodies = map.Bodies.Values.OrderBy(b => b.Start, StringComparer.Ordinal).ToArray();
        Body refused = bodies[bodies.Length / 2];
        using var helper = new Helper(memory);
        helper.Rows("open", program.LiveArgs(), "runtimes");

        // the last two are not what they were: another method, and no start of a method
        object[] asked = [.. bodies.Select(b => new[] { b.Start, b.Method }), new[] { bodies[0].Start, bodies[^1].Method },
                          new[] { Text.Hex(Convert.ToUInt64(bodies[0].Start, 16) + 1), bodies[0].Method }];
        JsonElement answer = helper.Call("jit_read", new { bodies = asked });

        Assert.True(Helper.IsComplete(answer), answer.ToString()[..200]);
        JsonElement[] sizes = answer.GetProperty("data").GetProperty("sizes").EnumerateArray().ToArray();
        Assert.Equal(asked.Length, sizes.Length);
        Assert.All(sizes[^2..], s => Assert.Equal(JsonValueKind.Null, s.ValueKind));
        byte[] bytes = Unpack(answer.GetProperty("data"));
        int at = 0;
        foreach ((Body body, JsonElement size) in bodies.Zip(sizes))
        {
            Assert.Equal((body.Size, body.ColdSize), (size[0].GetUInt32(), size[1].GetUInt32()));
            Assert.Equal(Bytes(program, body.Start, body.Size), bytes[at..(at += (int)body.Size)]);
            Assert.Equal(Bytes(program, body.ColdStart, body.ColdSize), bytes[at..(at += (int)body.ColdSize)]);
        }
        Assert.Equal(bytes.Length, at);

        // a page that is not there: its code is left out, and that is said
        helper.Call("refresh", program.LiveArgs());
        memory.Refused.Add(PageCache.PageOf(Convert.ToUInt64(refused.Start, 16)));
        answer = helper.Call("jit_read", new { bodies = new[] { new[] { refused.Start, refused.Method } } });
        Assert.Equal(JsonValueKind.Null, Assert.Single(answer.GetProperty("data").GetProperty("sizes").EnumerateArray()).ValueKind);
        Assert.NotEqual(0, answer.GetProperty("holes").GetInt32());

        // a stop: no word about the rest
        memory.Refused.Clear();
        helper.Call("refresh", program.LiveArgs());
        memory.Budget = 0;
        answer = helper.Call("jit_read", new { bodies = asked });
        Assert.Equal(("read_budget", 0), (answer.GetProperty("stop").GetString(), answer.GetProperty("data").GetProperty("sizes").GetArrayLength()));
    }

    [Variants]
    [MemberData(nameof(Variants))]
    public void Pages_are_whole_or_not_there(string variant)
    {
        const ulong Size = PageCache.PageSize;
        RunningProgram program = programs[variant];
        var memory = new ProgramMemory(program);
        ulong first = WholeOf(program, memory).Bodies.Values.Where(b => b.Start is not null).Min(b => PageCache.PageOf(Convert.ToUInt64(b.Start, 16)));
        ulong refused = first + 2 * Size;
        memory.Refused.Add(refused);
        using var helper = new Helper(memory);
        helper.Rows("open", program.LiveArgs(), "runtimes");
        helper.Call("refresh", program.LiveArgs());
        bool IsThere(ulong page) => page != refused && program.Page(page).Length == (int)Size;

        ulong[] pages = [.. Enumerable.Range(-2, 40).Select(i => first + (ulong)i * Size), 0, 0x1000];
        JsonElement answer = helper.Call("jit_pages", new { pages = new[] { Range(first - 2 * Size, first + 38 * Size), Range(0, 0x2000) } });
        Assert.True(Helper.IsComplete(answer), "a page that is not there is an answer, no hole");
        JsonElement data = answer.GetProperty("data");
        Assert.Equal(string.Concat(pages.Select(p => IsThere(p) ? '1' : '0')), data.GetProperty("have").GetString());
        Assert.Equal(pages.Where(IsThere).SelectMany(p => program.Page(p)).ToArray(), Unpack(data));
        Assert.Equal(JsonValueKind.Null, data.GetProperty("free").ValueKind);

        ulong? Free(ulong low, ulong high, ulong size, ulong step, bool down)
        {
            JsonElement said = helper.Call("jit_pages", new { free = new[] { Range(low, low + size - Size), Range(low, high) }, size, step, down });
            Assert.True(Helper.IsComplete(said), said.ToString());
            return said.GetProperty("data").GetProperty("free").GetString() is string at ? Convert.ToUInt64(at, 16) : null;
        }

        bool IsFree(ulong at, ulong size) => Enumerable.Range(0, (int)(size / Size)).All(i => !IsThere(at + (ulong)i * Size));

        ulong up = Free(first, first + 0x1000_0000, 3 * Size, Size, down: false)!.Value;
        Assert.Equal(up, Steps(first, Size).First(at => IsFree(at, 3 * Size)));
        ulong low = first > 0x1000_0000 ? first - 0x1000_0000 : 0;
        ulong below = Free(low, first, Size, 0x10000, down: true)!.Value;
        Assert.Equal(below, Enumerable.Range(1, 0x1000).Select(i => (first - Size) / 0x10000 * 0x10000 - (ulong)(i - 1) * 0x10000).First(at => IsFree(at, Size)));
        Assert.Null(Free(first, first + Size, Size, Size, down: false));
        Assert.Null(Free(first, first + Size, Size, Size, down: true));

        helper.Call("refresh", program.LiveArgs());
        memory.Budget = 0;
        answer = helper.Call("jit_pages", new { pages = new[] { Range(first, first + Size) }, free = new[] { Range(first, first + 0x400_0000) } });
        Assert.Equal("read_budget", answer.GetProperty("stop").GetString());
        Assert.Equal("", answer.GetProperty("data").GetProperty("have").GetString());
        Assert.Equal(JsonValueKind.Null, answer.GetProperty("data").GetProperty("free").ValueKind);
    }

    private static string[] Range(ulong start, ulong end) => [Text.Hex(start), Text.Hex(end)];

    private static IEnumerable<ulong> Steps(ulong start, ulong step)
    {
        for (ulong at = start; ; at += step)
            yield return at;
    }

    private static byte[] Bytes(RunningProgram program, string? start, uint size)
    {
        ulong at = start is null ? 0 : Convert.ToUInt64(start, 16);
        var bytes = new List<byte>();
        while (bytes.Count < size)
        {
            byte[] page = program.Page(PageCache.PageOf(at));
            bytes.AddRange(page.Skip((int)(at % PageCache.PageSize)).Take((int)(size - bytes.Count)));
            at = PageCache.PageOf(at) + PageCache.PageSize;
        }
        return [.. bytes];
    }

    [Theory]
    [InlineData("""{"ngen": "*"}""", "jit_map")]
    [InlineData("""{"ngen": [1]}""", "jit_map")]
    [InlineData("""{"bodies": [["0x10"]]}""", "jit_read")]
    [InlineData("""{"bodies": ["0x10"]}""", "jit_read")]
    [InlineData("""{"bodies": [["x", "0x10"]]}""", "jit_read")]
    [InlineData("""{"pages": [["0x1000", "0x2001"]]}""", "jit_pages")]
    [InlineData("""{"pages": [["0x2000", "0x1000"]]}""", "jit_pages")]
    [InlineData("""{"pages": [["0x0", "0xfffffffffffff000"]]}""", "jit_pages")]
    [InlineData("""{"free": [["0x1000", "0x2000"]], "size": 5}""", "jit_pages")]
    [InlineData("""{"free": [["0x1000", "0x2000"]], "step": -4096}""", "jit_pages")]
    public void Bad_arguments_are_named(string args, string op)
    {
        using var helper = new Helper();
        JsonElement answer = helper.Call(op, JsonDocument.Parse(args).RootElement);
        Assert.False(answer.GetProperty("ok").GetBoolean());
        Assert.Contains(answer.GetProperty("kind").GetString(), new[] { "bad_arg", "not_open" });
    }
}
