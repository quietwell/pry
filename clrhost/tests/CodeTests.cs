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
            module.Layout != ModuleLayout.Flat && PortableExecutable.FindNativeHeader(Session.Reader, module.ImageBase, module.Size, out ulong header) == NativeHeader.Found
            && ReadyToRunImage.Read(Session.Reader, module.ImageBase, module.Size, header, isComposite: false, ReadyToRunImage.MaxTables, out _) is ReadyToRunImage image ? (image, header) : null;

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

    /// <summary>Where the methods in use of a ReadyToRun image start, from the last one to the first.</summary>
    private static List<uint> UsedIn(Opened open, JitDac dac, ClrModule module)
    {
        var used = new List<uint>();
        for (ulong at = module.ImageBase + module.Size - 1; ;)
        {
            JitCode code = default;
            open.Session.Reader.Trial(() => dac.TryGetCode(at, out code) && false);
            if (code.Start < module.ImageBase || code.Start > at || !code.IsPrecompiled)
                return used;
            used.Add((uint)(code.Start - module.ImageBase));
            at = code.Start - 1;
        }
    }

    private static ClrModule[] ReadyToRunIn(Opened open) =>
        [.. open.Runtime.EnumerateModules().Where(m => m.ImageBase != 0 && m.Layout != ModuleLayout.Flat && open.TablesOf(m) is not null)];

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
        helper.Call("refresh", program.LiveArgs());         // so that the pages of the list of modules are among them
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

    /// <summary>
    /// The debugging DLL runs out of an image when it looks for a method in use and there is none, and it takes the bytes at an
    /// address for a stub. What it is refused there is not missing in the answer.
    /// </summary>
    [Variants]
    [MemberData(nameof(CoreVariants))]
    public void Nothing_is_missing_when_nothing_was_refused(string variant)
    {
        RunningProgram program = programs[variant];
        var random = new Random(20261226);
        using var helper = new Helper(new ProgramMemory(program));
        helper.Rows("open", program.LiveArgs(), "runtimes");
        ClrModule[] mapped = ReadModules(helper.Session, program.LiveArgs()).EnumerateModules().Where(m => m.ImageBase != 0 && m.Layout == ModuleLayout.Mapped).ToArray();
        foreach (ClrModule module in mapped)
        {
            IEnumerable<string> asked = Enumerable.Range(0, 700).Select(_ => Text.Hex(module.ImageBase + (ulong)random.NextInt64((long)module.Size)));
            Assert.All(helper.Rows("method_at", new { addresses = asked }), r => Assert.NotEqual("unknown", r.GetProperty("status").GetString()));
        }
        Assert.True(mapped.Length > 5);
    }

    /// <summary>
    /// When the runtime cannot be asked, the image still tells whose code it is. But the runtime may know more about a method that
    /// was used, so an answer without that is not complete.
    /// </summary>
    [Variants]
    [MemberData(nameof(CoreVariants))]
    public void What_the_image_says_about_a_used_method_is_not_all(string variant)
    {
        RunningProgram program = programs[variant];
        var memory = new ProgramMemory(program);
        using var helper = new Helper(memory);
        helper.Rows("open", program.LiveArgs(), "runtimes");
        ClrRuntime runtime = ReadModules(helper.Session, program.LiveArgs());
        string[] used;
        using (var dac = new JitDac(runtime))
            used = new JitWalk(helper.Session, runtime, dac).Precompiled(runtime.BaseClassLibrary, withNgen: false).Where(c => c.Size > 200).Take(30).Select(c => Text.Hex(c.Start + 100)).ToArray();
        int fromImage = 0;
        foreach (string address in helper.Rows("method_at", new { addresses = used }).Where(r => r.GetProperty("il_offset").ValueKind == JsonValueKind.Number)
            .Take(3).Select(r => r.GetProperty("address").GetString()!))
        {
            helper.Call("refresh", program.LiveArgs());
            memory.Restart();
            string right = helper.Rows("method_at", new { addresses = new[] { address } })[0].GetRawText();
            foreach (ulong page in memory.Served.ToArray())
            {
                memory.Refused.Add(page);
                helper.Call("refresh", program.LiveArgs());
                JsonElement answer = helper.Call("method_at", new { addresses = new[] { address } });
                memory.Refused.Clear();
                if (!answer.GetProperty("ok").GetBoolean())
                    continue;
                JsonElement row = Rows(answer)[0];
                Assert.True(!Helper.IsComplete(answer) || row.GetRawText() == right, $"{page:x}: {row} instead of {right}");
                fromImage += row.GetProperty("status").GetString() == "method" && row.GetProperty("il_offset").ValueKind == JsonValueKind.Null ? 1 : 0;
            }
        }
        Assert.True(fromImage > 0, "the runtime could always be asked: this tests nothing");
    }

    /// <summary>What there is to read about where the modules are.</summary>
    private static ClrRuntime ReadModules(Session session, object args)
    {
        session.Refresh(JsonSerializer.SerializeToElement(args));
        session.Begin(default);
        ClrRuntime runtime = session.Runtime(JsonSerializer.SerializeToElement(new { }));
        foreach (ClrModule module in runtime.EnumerateModules())
            session.AttemptOne(() => _ = (module.ImageBase, module.Size, module.Layout, module.Name));
        return runtime;
    }

    /// <summary>
    /// ClrMD reads the list of the modules, and the facts about each of them, once in a call, and stays with what it got: who
    /// asks later sees no refused read, but a list that lacks a module. So each page that is read for the list is refused here,
    /// one after the other: through the whole call, and only while the list is made.
    /// </summary>
    [Variants]
    [MemberData(nameof(Variants))]
    public void While_the_list_of_modules_has_a_hole_no_address_outside_of_the_known_ones_is_not_managed(string variant)
    {
        RunningProgram program = programs[variant];
        object args = program.LiveArgs();
        var memory = new ProgramMemory(program);
        using var helper = new Helper(memory);
        helper.Rows("open", args, "runtimes");
        memory.Restart();
        ClrRuntime runtime = ReadModules(helper.Session, args);
        ulong[] pages = memory.Served.Order().ToArray();

        // code that ran and code that did not, places between functions and outside of all images
        var random = new Random(20261226);
        string[] some = runtime.EnumerateModules().Where(m => m.ImageBase != 0).OrderByDescending(m => m.Size).Take(4)
            .SelectMany(m => Enumerable.Range(0, 30).Select(_ => Text.Hex(m.ImageBase + (ulong)random.NextInt64((long)m.Size)))).ToArray();
        JsonElement[] found = helper.Rows("method_at", new { addresses = some });
        string native = Text.Hex(program.Modules().Single(m => m.Name.Equals("ntdll.dll", StringComparison.OrdinalIgnoreCase)).Base + 0x1800);
        string[] asked = [native, program.Manifest.GetProperty("threads")[0].GetProperty("code_address").GetString()!,
            .. found.GroupBy(r => (r.GetProperty("status").GetString(), r.GetProperty("module").ToString())).SelectMany(g => g.Take(2)).Take(10)
                .Select(r => r.GetProperty("address").GetString()!)];
        JsonElement[] right = helper.Rows("method_at", new { addresses = asked });
        Assert.Equal("not_managed", right[0].GetProperty("status").GetString());
        Assert.True(right.Count(r => r.GetProperty("status").GetString() == "method") > 2);

        int needed = 0, named = 0;
        var wrong = new List<string>();
        foreach (ulong page in pages)
        {
            memory.Refused.Add(page);
            try
            {
                ReadModules(helper.Session, args);
            }
            catch (Exception e) when (e is not Xunit.Sdk.XunitException)
            {
                // without this page there is no list at all
            }
            bool isNeeded = helper.Session.Holes != 0;
            if (isNeeded)
            {
                needed++;
                helper.Call("refresh", args);
                Check(helper.Call("method_at", new { addresses = asked }), "refused");
                Check(helper.Call("method_at", new { addresses = asked }), "refused, second call");
                for (int i = 1; i < asked.Length; i++)      // after no other one, and after one that has run
                {
                    Check(helper.Call("method_at", new { addresses = asked[i..(i + 1)] }), "refused, alone", i);
                    Check(helper.Call("method_at", new { addresses = new[] { asked[i], asked[0] } }), "refused, before", i, 0);
                    Check(helper.Call("method_at", new { addresses = new[] { asked[1], asked[i] } }), "refused, after", 1, i);
                    Check(helper.Call("method_at", new { addresses = new[] { asked[i], asked[1] } }), "refused, first", i, 1);
                }
                CheckLater(page);
            }
            memory.Refused.Clear();
            if (!isNeeded)
                continue;
            if (needed % 10 == 0)
            {
                helper.Call("refresh", args);
                Assert.Equal(right.Select(r => r.GetRawText()), helper.Rows("method_at", new { addresses = asked }).Select(r => r.GetRawText()));
            }

            // Everything can be read again when the first address is looked at, but not the list.
            void CheckLater(ulong page)
            {
                ClrRuntime? later = null;
                helper.Session.Refresh(JsonSerializer.SerializeToElement(args));
                helper.Session.Begin(default);
                helper.Session.Attempt(() => later = helper.Session.Runtime(JsonSerializer.SerializeToElement(new { })));
                memory.Refused.Clear();
                if (later is null || helper.Session.Holes == 0)
                    return;
                for (int round = 0; round < 2; round++)
                {
                    using var finder = new CodeFinder(helper.Session, later);
                    for (int i = 0; i < asked.Length; i++)
                    {
                        CodeOwner owner = finder.Find(Convert.ToUInt64(asked[i], 16));
                        string status = owner.Kind switch { CodeKind.Method => "method", CodeKind.None => "not_managed", _ => "unknown" };
                        if (status != "unknown" && (i == 0 || status != right[i].GetProperty("status").GetString()))
                            wrong.Add($"{page:x} later: {owner} instead of {right[i].GetRawText()}");
                    }
                }
            }

            void Check(JsonElement answer, string how, params int[] which)
            {
                if (!answer.GetProperty("ok").GetBoolean())
                    return;
                foreach ((JsonElement row, int i) in Rows(answer).Select((r, i) => (r, which.Length == 0 ? i : which[i])))
                {
                    string status = row.GetProperty("status").GetString()!;
                    named += status == "method" ? 1 : 0;
                    if (Helper.IsComplete(answer) ? row.GetRawText() != right[i].GetRawText() : status != "unknown" && (i == 0 || row.EnumerateObject().Any(f =>
                            f.Value.ValueKind != JsonValueKind.Null && f.Value.GetRawText() != right[i].GetProperty(f.Name).GetRawText())))
                        wrong.Add($"{page:x} {how}: {row.GetRawText()} instead of {right[i].GetRawText()}");
                }
            }
        }
        // each page is asked about in more than thirty calls, and most of what is known has to be told
        Assert.True(needed > 10 && named > needed * 10, $"{needed} pages, {named} methods named: this tests nothing");
        Assert.True(wrong.Count == 0, $"{wrong.Count}: {string.Join("\n", wrong.Take(5))}");
    }

    /// <summary>
    /// Between the sections of an image there is no memory, and nothing will ever be there. In .NET Framework the debugging DLL gets no
    /// answer for such an address, just as for one whose page is only refused: that one may have something. .NET 10 notes for each image
    /// whether it has code, and an image with IL only has none, whatever is missing in it.
    /// </summary>
    [Variants]
    [MemberData(nameof(Variants))]
    public void Between_the_sections_of_an_image_is_nothing_but_a_refused_page_is_not_nothing(string variant)
    {
        RunningProgram program = programs[variant];
        var memory = new ProgramMemory(program);
        ulong[] holes;
        (ulong Start, ulong End)[] onlyIl;
        using (var open = new Opened(program, memory))
        {
            ClrModule[] mapped = open.Runtime.EnumerateModules().Where(m => m.ImageBase != 0 && m.Layout != ModuleLayout.Flat).ToArray();
            // what Windows gives is the judge here, not the headers
            holes = mapped.SelectMany(m => Enumerable.Range(0, (int)(m.Size / PageCache.PageSize)).Select(i => m.ImageBase + (ulong)i * PageCache.PageSize)
                .Where(page => program.Page(page).Length == 0).Take(3)).ToArray();
            onlyIl = mapped.Where(m => m.Size < 0x20000 && open.TablesOf(m) is null).Select(m => (m.ImageBase, m.ImageBase + m.Size)).ToArray();
        }
        Assert.Equal(!variant.EndsWith("-single", StringComparison.Ordinal), holes.Length > 1);     // that one is not mapped by Windows
        using var helper = new Helper(memory);
        helper.Rows("open", program.LiveArgs(), "runtimes");

        string[] asked = holes.SelectMany(p => new[] { p, p + 0x10, p + 0x13, p + 0xFF8 }).Select(Text.Hex).ToArray();
        Assert.All(helper.Rows("method_at", new { addresses = asked }), r => Assert.Equal("not_managed", r.GetProperty("status").GetString()));

        int refused = 0;
        foreach (ulong page in onlyIl.SelectMany(image => Enumerable.Range(1, 0x1F).Select(i => image.Start + (ulong)i * PageCache.PageSize)
            .Where(page => page < image.End && program.Page(page).Length != 0).Take(2)))
        {
            string[] there = [Text.Hex(page + 0x10)];
            Assert.Equal("not_managed", helper.Rows("method_at", new { addresses = there })[0].GetProperty("status").GetString());
            memory.Refused.Add(page);
            helper.Call("refresh", program.LiveArgs());
            JsonElement answer = helper.Call("method_at", new { addresses = there });
            memory.Refused.Clear();
            helper.Call("refresh", program.LiveArgs());
            string status = Rows(answer)[0].GetProperty("status").GetString()!;
            ulong image = onlyIl.Single(i => page >= i.Start && page < i.End).Start, directories = image + Number(program, image + 0x3C) + 24 + (Programs.X86 ? 96u : 112u);
            bool hasHeader = page == PageCache.PageOf(image + Number(program, directories + 14 * 8));       // which says that there is IL only
            Assert.True(variant.StartsWith("net10", StringComparison.Ordinal) && !hasHeader ? status == "not_managed" && Helper.IsComplete(answer)
                : status == "unknown" && answer.GetProperty("holes").GetInt32() != 0, $"{page:x}: {answer}");
            refused++;
        }
        Assert.Equal(onlyIl.Length != 0, refused != 0);

        // and without the headers nobody can tell
        foreach ((ulong start, ulong end) in holes.Length == 0 ? [] : onlyIl)
        {
            memory.Refused.Add(start);
            helper.Call("refresh", program.LiveArgs());
            JsonElement answer = helper.Call("method_at", new { addresses = holes.Where(h => h > start && h < end).Select(h => Text.Hex(h + 0x10)) });
            Assert.All(Rows(answer), r => Assert.Equal("unknown", r.GetProperty("status").GetString()));
            memory.Refused.Clear();
        }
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

    private static uint Number(RunningProgram program, ulong at) => Overwriting.Number(program, at);

    private static void Put(ProgramMemory memory, RunningProgram program, ulong at, params byte[] bytes) => Overwriting.Put(memory, program, at, bytes);

    /// <summary>
    /// Protectors overwrite the headers of an image, so that nobody can save it out of the memory, and the runtime goes on without
    /// them. Then nobody can tell whose code it is that was not used yet, but the debugging DLL still knows that it is code. So it is
    /// unknown, for a reason, and never "not_managed"; and no method gets the name of another one. test_helper_real.py
    /// has programs that do it to themselves; this one has more parts, and an image that Windows did not map.
    /// </summary>
    [Variants]
    [MemberData(nameof(CoreVariants))]
    public void Overwritten_headers_and_tables_hide_no_code(string variant)
    {
        RunningProgram program = programs[variant];
        ulong[] asked;
        ulong image;
        using (var open = new Opened(program, new ProgramMemory(program)))
        {
            ulong[] anywhere = Sample(open, 3000, out ClrModule core);
            ReadyToRunImage tables = open.TablesOf(core)!.Value.Image;
            // Generic methods have a table of their own. Without it their code looks like a part of the method before.
            asked = [.. anywhere.Take(300), .. anywhere.Where(a => tables.Find(a) is { Instance: >= 0 }).Take(100)];
            image = core.ImageBase;
        }
        JsonElement[] right;
        using (var helper = new Helper(new ProgramMemory(program)))
        {
            helper.Rows("open", program.LiveArgs(), "runtimes");
            right = helper.Rows("method_at", new { addresses = asked.Select(Text.Hex) });
        }
        Assert.True(right.Count(r => r.GetProperty("status").GetString() == "method") > 50);

        foreach ((string part, ulong at, int size) in Overwriting.PartsOf(program, image))
        {
            var memory = new ProgramMemory(program);
            Put(memory, program, at, new byte[size]);
            using var helper = new Helper(memory);
            helper.Call("open", program.LiveArgs());
            JsonElement answer = helper.Call("method_at", new { addresses = asked.Select(Text.Hex) });
            JsonElement[] rows = Rows(answer);
            int unknown = 0;
            foreach ((JsonElement was, JsonElement row) in right.Zip(rows))
            {
                string status = row.GetProperty("status").GetString()!;
                if (status == "unknown")
                {
                    unknown++;
                    Assert.NotEmpty(row.GetProperty("note").GetString()!);
                    continue;
                }
                Assert.True(status == was.GetProperty("status").GetString() && row.GetProperty("token").ToString() == was.GetProperty("token").ToString(),
                    $"without {part}: {row}, and it is {was}");
            }
            Assert.Equal(unknown, answer.GetProperty("gaps").TryGetProperty("unsupported", out JsonElement count) ? count.GetInt32() : 0);
            Assert.True(part == "sections" ? unknown == 0 : unknown > 20, $"without {part}: {unknown}");       // nobody needs the sections
        }
    }

    /// <summary>
    /// The program changes one number of the header, which the runtime does not read any more: the table of functions begins one entry earlier or
    /// later, or the table of methods is a copy with its parts in another order. Both make sense for themselves, and would give each
    /// function to another method.
    /// </summary>
    [Variants]
    [MemberData(nameof(CoreVariants))]
    public void Tables_that_give_the_code_to_others_are_not_believed(string variant)
    {
        const string Moved = "functions, moved", Turned = "methods, turned";
        RunningProgram program = programs[variant];
        uint entry = Programs.X86 ? 8u : 12u;
        var random = new Random(20261226);
        var images = new List<ulong>();
        var asked = new List<string>();
        using (var open = new Opened(program, new ProgramMemory(program)))
        {
            using var dac = new JitDac(open.Runtime);
            foreach (ClrModule module in ReadyToRunIn(open).Where(m => UsedIn(open, dac, m).Count != 0))    // else nothing can tell
            {
                images.Add(module.ImageBase);
                asked.AddRange(Enumerable.Range(0, module.Name!.Contains("CoreLib") ? 300 : 60).Select(_ => Text.Hex(module.ImageBase + (ulong)random.NextInt64((long)module.Size))));
            }
        }
        JsonElement[] right;
        using (var helper = new Helper(new ProgramMemory(program)))
        {
            helper.Rows("open", program.LiveArgs(), "runtimes");
            right = helper.Rows("method_at", new { addresses = asked });
        }
        Assert.True(right.Count(r => r.GetProperty("status").GetString() == "method") > 100);

        foreach ((string part, int by) in new[] { (Moved, -1), (Moved, 1), (Turned, 0) })
        {
            var memory = new ProgramMemory(program);
            foreach (ulong image in images)
            {
                ulong section = Overwriting.PartsOf(program, image).Single(p => p.Part == (part == Moved ? "functions" : "methods")).At;
                uint table = Number(program, section + 4), size = Number(program, section + 8);
                if (part == Moved)
                {
                    Put(memory, program, section + 4, BitConverter.GetBytes((uint)(table + by * entry)));
                    continue;
                }
                byte[] methods = Turn(Bytes(program, image + table, (int)size));
                Put(memory, program, image + table, methods);
            }
            foreach (int[] some in new[] { Enumerable.Range(0, asked.Count).ToArray(), [asked.Count / 2], [asked.Count - 1] })
            {
                using var helper = new Helper(memory);
                helper.Call("open", program.LiveArgs());
                JsonElement[] rows = Rows(helper.Call("method_at", new { addresses = some.Select(i => asked[i]) }));
                foreach ((JsonElement row, JsonElement was) in rows.Zip(some.Select(i => right[i])))
                {
                    if (row.GetProperty("status").GetString() == "unknown")
                        Assert.Contains("has overwritten", row.GetProperty("note").GetString());
                    else
                        Assert.True(row.GetProperty("token").ToString() == was.GetProperty("token").ToString() && row.GetProperty("status").ToString() == was.GetProperty("status").ToString(),
                            $"{part} {by}: {row}, and it is {was}");
                }
                Assert.True(some.Length == 1 || rows.Count(r => r.GetProperty("status").GetString() == "unknown") > 100, $"{part} {by}: this tests nothing");
            }
        }
    }

    /// <summary>
    /// Only one method in use and the unused one behind it have changed places in the table of methods, and that far from the end of the image. The
    /// others are all right, so only the nearest one shows it.
    /// </summary>
    [Variants]
    [MemberData(nameof(CoreVariants))]
    public void Two_methods_that_have_changed_places_are_noticed(string variant)
    {
        const int Others = 256;                             // of the image, from its end, are looked at in any case
        RunningProgram program = programs[variant];
        uint entry = Programs.X86 ? 8u : 12u;
        ulong image;
        uint[] used;
        using (var open = new Opened(program, new ProgramMemory(program)))
        {
            using var dac = new JitDac(open.Runtime);
            image = open.Runtime.BaseClassLibrary.ImageBase;
            used = [.. UsedIn(open, dac, open.Runtime.BaseClassLibrary)];
        }
        Assert.True(used.Length > Others + 100);
        (uint functions, uint count) = (Table("functions", 4), Table("functions", 8) / entry);
        uint Table(string name, uint field) => Number(program, Overwriting.PartsOf(program, image).Single(p => p.Part == name).At + field);
        uint[] begins = Enumerable.Range(0, (int)count).Select(i => Number(program, image + functions + (uint)i * entry)).ToArray();
        uint methods = Table("methods", 4);
        byte[] table = Bytes(program, image + methods, (int)Table("methods", 8));
        Dictionary<uint, (int At, int Size, bool HasMore)> places = EntriesOf(table);
        var isUsed = used.ToHashSet();
        int tried = 0;
        foreach (uint one in used.Skip(Others + 1))
        {
            uint index = (uint)Array.BinarySearch(begins, one);
            if (index + 1 >= count || isUsed.Contains(begins[index + 1]) || !places.TryGetValue(index, out var first) || !places.TryGetValue(index + 1, out var second)
                || (first.Size, first.HasMore) != (second.Size, second.HasMore))
                continue;
            var memory = new ProgramMemory(program);
            Put(memory, program, image + methods + (uint)first.At, table[second.At..(second.At + second.Size)]);
            Put(memory, program, image + methods + (uint)second.At, table[first.At..(first.At + first.Size)]);
            using var helper = new Helper(memory);
            helper.Call("open", program.LiveArgs());
            JsonElement row = Rows(helper.Call("method_at", new { addresses = new[] { Text.Hex(image + begins[index + 1]) } })).Single();
            Assert.True(row.GetProperty("status").GetString() == "unknown", row.ToString());
            Assert.Contains("has overwritten", row.GetProperty("note").GetString());
            if (++tried == 5)
                break;
        }
        Assert.Equal(5, tried);
    }

    /// <summary>Where the table of methods has the number of a function, by this number; and whether something about its needs follows.</summary>
    private static Dictionary<uint, (int At, int Size, bool HasMore)> EntriesOf(byte[] table)
    {
        var found = new Dictionary<uint, (int, int, bool)>();
        (uint head, int start) = Packed(table, 0);
        int width = 1 << (int)(head & 3);
        for (uint row = 0; row < head >> 2; row++)
        {
            int group = start + (int)(row / 16) * width;
            int at = start + (int)(width == 1 ? table[group] : width == 2 ? BitConverter.ToUInt16(table, group) : BitConverter.ToUInt32(table, group));
            bool isThere = true;
            for (uint bit = 8; bit != 0 && isThere; bit >>= 1)
            {
                (uint node, int size) = Packed(table, at);
                if ((row & bit) != 0 && (node & 2) != 0)
                    at += (int)(node >> 2);
                else if ((row & bit) == 0 && (node & 1) != 0)
                    at += size;
                else if ((node & 3) == 0 && node >> 2 == (row & 15))
                    (at, bit) = (at + size, 1);
                else
                    isThere = false;
            }
            if (!isThere)
                continue;
            (uint value, int length) = Packed(table, at);
            found[(value & 1) != 0 ? value >> 2 : value >> 1] = (at, length, (value & 1) != 0);
        }
        return found;
    }

    /// <summary>A number of 1 to 5 bytes, and how many they are.</summary>
    private static (uint Value, int Size) Packed(byte[] table, int at)
    {
        int more = System.Numerics.BitOperations.TrailingZeroCount(~(uint)table[at]);
        return more >= 4 ? (BitConverter.ToUInt32(table, at + 1), 5)
            : ((uint)(Enumerable.Range(0, more + 1).Sum(i => (long)table[at + i] << (8 * i)) >> (more + 1)), more + 1);
    }

    /// <summary>The table of methods with the first of its groups of 16 behind all others.</summary>
    private static byte[] Turn(byte[] table)
    {
        (uint head, int start) = Packed(table, 0);
        int width = 1 << (int)(head & 3), groups = (int)(head >> 2) / 16;
        byte[] turned = (byte[])table.Clone();
        table.AsSpan(start + width, (groups - 1) * width).CopyTo(turned.AsSpan(start));
        table.AsSpan(start, width).CopyTo(turned.AsSpan(start + (groups - 1) * width));
        return turned;
    }

    /// <summary>
    /// The program has written into the table of functions itself. Even the debugging DLL finds wrong things then, or nothing: with zeros, that a
    /// method is as large as half of the image and starts at its headers.
    /// </summary>
    [Variants]
    [MemberData(nameof(CoreVariants))]
    public void Where_the_table_of_functions_is_damaged_nothing_wrong_is_said(string variant)
    {
        RunningProgram program = programs[variant];
        var random = new Random(20261226);
        var asked = new List<string>();
        int entry = Programs.X86 ? 8 : 12;
        var tables = new List<(ulong At, int Size, int ToUsed)>();
        using (var open = new Opened(program, new ProgramMemory(program)))
        {
            using var dac = new JitDac(open.Runtime);
            foreach (ClrModule module in ReadyToRunIn(open).Where(m => UsedIn(open, dac, m).Count != 0))
            {
                asked.Add(Text.Hex(module.ImageBase + 0x10));
                asked.AddRange(Enumerable.Range(0, 60).Select(_ => Text.Hex(module.ImageBase + (ulong)random.NextInt64((long)module.Size))));
                ulong section = Overwriting.PartsOf(program, module.ImageBase).Single(p => p.Part == "functions").At;
                (ulong table, int size, List<uint> used) = (module.ImageBase + Number(program, section + 4), (int)Number(program, section + 8), UsedIn(open, dac, module));
                int toUsed = Enumerable.Range(0, size / entry).First(i => Number(program, table + (uint)(i * entry)) == used[used.Count / 2]) * entry + entry;
                tables.Add((table, size, toUsed));
            }
        }
        JsonElement[] right;
        using (var helper = new Helper(new ProgramMemory(program)))
        {
            helper.Rows("open", program.LiveArgs(), "runtimes");
            right = helper.Rows("method_at", new { addresses = asked });
        }
        byte[] noise = new byte[256];
        new Random(5).NextBytes(noise);
        var damages = new (string How, Func<ulong, int, int, (int At, byte[] Bytes)> Of)[]
        {
            ("first page zero", (at, size, _) => (0, new byte[Math.Min(size, PageCache.PageSize - (int)(at % PageCache.PageSize))])),
            // the last zero is a method in use: for the debugging DLL that one starts at the headers then
            ("zero up to a method in use", (_, _, toUsed) => (0, new byte[toUsed])),
            ("second half zero", (_, size, _) => (size / 2, new byte[size - size / 2])),
            ("end zero", (_, size, _) => (size - Math.Min(size, 96), new byte[Math.Min(size, 96)])),
            ("noise", (_, size, _) => (size / 3, noise[..Math.Min(noise.Length, size / 3)])),
        };
        foreach ((string how, var damage) in damages)
        {
            var memory = new ProgramMemory(program);
            foreach ((ulong table, int size, int toUsed) in tables)
            {
                (int at, byte[] bytes) = damage(table, size, toUsed);
                Put(memory, program, table + (uint)at, bytes);
            }
            using var helper = new Helper(memory);
            helper.Call("open", program.LiveArgs());
            JsonElement[] rows = Rows(helper.Call("method_at", new { addresses = asked }));
            foreach ((JsonElement row, JsonElement was) in rows.Zip(right))
            {
                if (row.GetProperty("status").GetString() != "unknown")
                    Assert.True(row.GetProperty("token").ToString() == was.GetProperty("token").ToString() && row.GetProperty("status").ToString() == was.GetProperty("status").ToString(), $"{how}: {row}, and it is {was}");
            }
            Assert.True(rows.Count(r => r.GetProperty("status").GetString() == "unknown") > 50, $"{how}: this tests nothing");
        }
    }

    /// <summary>
    /// The same for an assembly without precompiled code: nobody can tell any more that it has none. And tables that claim a function where the
    /// debugging DLL knows that there is none are not those that the runtime uses.
    /// </summary>
    [Variants]
    [MemberData(nameof(CoreVariants))]
    public void What_headers_and_debugging_dll_do_not_agree_on_is_unknown(string variant)
    {
        RunningProgram program = programs[variant];
        ulong onlyIl, image, first, section;
        using (var open = new Opened(program, new ProgramMemory(program)))
        {
            onlyIl = open.Runtime.EnumerateModules().FirstOrDefault(m => m.ImageBase != 0 && m.Layout != ModuleLayout.Flat && open.TablesOf(m) is null)?.ImageBase ?? 0;
            image = open.Runtime.BaseClassLibrary.ImageBase;
            section = Overwriting.PartsOf(program, image).Single(p => p.Part == "functions").At;
            first = Number(program, image + Number(program, section + 4));
        }
        (string Status, string? Note) At(ulong address, params (ulong At, byte[] Bytes)[] changes)
        {
            var memory = new ProgramMemory(program);
            foreach ((ulong at, byte[] bytes) in changes)
                Put(memory, program, at, bytes);
            using var helper = new Helper(memory);
            helper.Call("open", program.LiveArgs());
            JsonElement row = Rows(helper.Call("method_at", new { addresses = new[] { Text.Hex(address) } })).Single();
            return (row.GetProperty("status").GetString()!, row.TryGetProperty("note", out JsonElement note) ? note.GetString() : null);
        }

        string status;
        string? why;
        Assert.Equal(!variant.EndsWith("-single", StringComparison.Ordinal), onlyIl != 0);          // there they lie in memory as in their files
        if (onlyIl != 0)
        {
            Assert.Equal(("not_managed", null), At(onlyIl + 0x1010));
            (status, why) = At(onlyIl + 0x1010, (onlyIl, new byte[2]));
            Assert.Equal("unknown", status);
            Assert.Contains("has overwritten", why);
        }

        // A copy of the table of functions, in which the first one starts too early, and the way there.
        uint copy = (uint)first + 0x100000;
        byte[] table = Bytes(program, image + Number(program, section + 4), (int)Number(program, section + 8));
        BitConverter.GetBytes((uint)first - 0x40).CopyTo(table, 0);
        Assert.Equal(("not_managed", null), At(image + first - 0x20));
        (status, why) = At(image + first - 0x20, (image + copy, table), (section + 4, BitConverter.GetBytes(copy)));
        Assert.Equal("unknown", status);
        Assert.Contains("has overwritten", why);
    }

    /// <summary>
    /// Before the first method in use the debugging DLL comes to the start of the table of functions, and takes what lies before it for entries, too. One of them
    /// can by chance begin where a method in use does; the rest of it leads to where nothing is. In the plain WinForms program of
    /// .NET 10 this is so. The image tells the method all the same, and nothing is missing.
    /// </summary>
    [Variants]
    [MemberData(nameof(CoreVariants))]
    public void Before_the_first_method_in_use_nothing_is_missing(string variant)
    {
        RunningProgram program = programs[variant];
        uint entry = Programs.X86 ? 8u : 12u;
        var memory = new ProgramMemory(program);
        var asked = new List<string>();
        using (var open = new Opened(program, new ProgramMemory(program)))
        {
            using var dac = new JitDac(open.Runtime);
            foreach (ClrModule module in ReadyToRunIn(open))
            {
                ulong image = module.ImageBase, table = image + Number(program, Overwriting.PartsOf(program, image).Single(p => p.Part == "functions").At + 4);
                List<uint> used = UsedIn(open, dac, module);
                if (used.Count == 0)
                    continue;
                string[] before = Enumerable.Range(0, 300).Select(i => Number(program, table + (uint)i * entry)).TakeWhile(begin => begin < used[^1])
                    .Select(begin => Text.Hex(image + begin + 1)).ToArray();
                if (before.Length == 0)
                    continue;                               // the first function is in use, so it never comes to the start
                asked.AddRange(before);
                uint nowhere = Enumerable.Range(0x20, 0x60).Select(i => (uint)i << 24)
                    .First(rva => program.Page(PageCache.PageOf(Programs.X86 ? (uint)(image + rva) : image + rva)).Length == 0);
                uint[] planted = Programs.X86 ? [used[0], nowhere] : [used[0], used[0] + 1, nowhere];
                Put(memory, program, table - 3 * entry, [.. planted.SelectMany(BitConverter.GetBytes)]);
            }
        }
        Assert.True(asked.Count > 20, $"only {asked.Count} functions before the first one in use: this tests nothing");

        string[][] calls = [.. asked.Chunk(1000), .. asked.Where((_, i) => i % (asked.Count / 10) == 0).Select(a => new[] { a })];
        foreach (string[] addresses in calls)
        {
            using var helper = new Helper(memory);          // the DLL has read nothing yet
            helper.Rows("open", program.LiveArgs(), "runtimes");
            JsonElement answer = helper.Call("method_at", new { addresses });
            Assert.All(Rows(answer), r => Assert.True(r.GetProperty("status").GetString() == "method" || r.TryGetProperty("note", out _), r.ToString()));
            Assert.True(Helper.IsComplete(answer), $"{addresses.Length} addresses: {answer.GetProperty("gaps")}");
        }
    }

    /// <summary>
    /// The tables are bounded: by the image, which the runtime has measured itself, by a sum for all images together, and by the
    /// work that they make. 20,000 generic methods that share one signature of 100 KB would take a minute.
    /// </summary>
    [Variants]
    [MemberData(nameof(CoreVariants))]
    public void Tables_that_are_made_to_cost_time_or_memory_are_refused(string variant)
    {
        RunningProgram program = programs[variant];
        using var open = new Opened(program, new ProgramMemory(program));
        ulong[] asked = Sample(open, 40, out ClrModule core);
        (ReadyToRunImage image, ulong header) = open.TablesOf(core)!.Value;
        ImageDamage Damage(TargetReader reader, int room)
        {
            Assert.Null(ReadyToRunImage.Read(reader, core.ImageBase, core.Size, header, isComposite: false, room, out ImageDamage damage));
            return damage;
        }
        Assert.Equal(ImageDamage.TooLarge, Damage(open.Session.Reader, image.Size - 1));

        ulong instances = Enumerable.Range(0, (int)Number(program, header + 12)).Select(i => header + 16 + (uint)i * 12).Single(at => Number(program, at) == 109);
        ulong table = core.ImageBase + Number(program, instances + 4);
        uint size = Number(program, instances + 8);
        Assert.True(size > 150_000);
        foreach ((string what, byte[] entry) in ((string, byte[])[])
            [("longer than the image", BitConverter.GetBytes((uint)core.Size)), ("4 GB", BitConverter.GetBytes(uint.MaxValue))])
        {
            var larger = new ProgramMemory(program);
            Put(larger, program, instances + 8, entry);
            using var changed = new Opened(program, larger);
            Assert.True(ImageDamage.Inconsistent == Damage(changed.Session.Reader, int.MaxValue), what);
        }

        // One bucket of entries of 6 bytes: a part of the hash, and the way to the signature, which is a method with 60 arguments of 60 arguments each...
        const int Entries = 8000;
        var forged = new List<byte> { 2 };
        forged.AddRange(BitConverter.GetBytes(8));
        forged.AddRange(BitConverter.GetBytes(8 + 6 * Entries));
        int signature = forged.Count + 6 * Entries;
        for (int i = 0; i < Entries; i++)
            forged.AddRange([0, 0x0F, .. BitConverter.GetBytes(signature - (forged.Count + 1))]);
        IEnumerable<byte> Type(int depth) => depth == 0 ? [0x08] : [0x15, 0x12, 0x04, 60, .. Enumerable.Repeat(Type(depth - 1), 60).SelectMany(t => t)];
        byte[] arguments = Type(2).ToArray();
        forged.AddRange([0x04, 0x01, 20, .. Enumerable.Repeat(arguments, 20).SelectMany(t => t), 0x02]);
        Assert.True(forged.Count < size, $"{forged.Count} bytes for {size}");
        var memory = new ProgramMemory(program);
        Put(memory, program, table, [.. forged]);
        using (var changed = new Opened(program, memory))
            Assert.Equal(ImageDamage.Inconsistent, Damage(changed.Session.Reader, int.MaxValue));
        using var helper = new Helper(memory);
        helper.Rows("open", program.LiveArgs(), "runtimes");
        var watch = Stopwatch.StartNew();
        JsonElement answer = helper.Call("method_at", new { addresses = asked.Select(Text.Hex) });
        Assert.True(watch.ElapsedMilliseconds < 5000, $"it took {watch.ElapsedMilliseconds} ms");
        Assert.True(answer.GetProperty("gaps").GetProperty("unsupported").GetInt32() > 10, answer.ToString());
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

    /// <summary>
    /// The runtime has more kinds of small pieces of code than are known here: they find the method of an interface, or change an
    /// argument for a delegate. Who comes to one of them by a call is not told that there is no .NET; and what is
    /// behind the end of a method is no method all the same.
    /// </summary>
    [Variants]
    [MemberData(nameof(Variants))]
    public void Memory_for_the_own_code_of_the_runtime_is_said_to_be_that(string variant)
    {
        using var open = new Opened(programs[variant], new ProgramMemory(programs[variant]));
        using var finder = new CodeFinder(open.Session, open.Runtime);
        using var dac = new JitDac(open.Runtime);
        int own = 0, behind = 0;
        foreach (ClrNativeHeapInfo heap in open.Runtime.EnumerateClrNativeHeaps().Where(h => h.MemoryRange.Length != 0
            && h.Kind is NativeHeapKind.StubHeap or NativeHeapKind.LoaderCodeHeap or NativeHeapKind.ResolveHeap or NativeHeapKind.DispatchHeap or NativeHeapKind.LookupHeap))
        {
            for (ulong at = heap.MemoryRange.Start; at < heap.MemoryRange.End && at < heap.MemoryRange.Start + 0x4000; at += 8)
            {
                ulong place = at;
                bool isThere = false, isNearCode = false;
                open.Session.Reader.Trial(() =>
                {
                    isThere = open.Session.Reader.Read(place, out ulong _);
                    isNearCode = dac.TryGetCode(place, out _);
                    return false;
                });
                if (!isThere)
                    break;
                CodeOwner owner = finder.Find(place);
                Assert.True(owner.Kind != CodeKind.None || isNearCode, $"{place:x} in {heap.Kind}");
                own += owner is { Kind: CodeKind.Helper, Helper: null, Note.Length: > 0 } ? 1 : 0;
                behind += owner.Kind == CodeKind.None ? 1 : 0;
            }
        }
        Assert.True(own > 100 && behind > 10, $"{own} places in such memory, {behind} behind a method: this tests nothing");
    }

    /// <summary>
    /// Types that are made at run time have no name for the debugging DLL. test_helper_real.py compares them with what the
    /// program says; here an argument has none either.
    /// </summary>
    [Variants]
    [MemberData(nameof(Variants))]
    public void An_argument_without_a_name_is_seen_in_the_name(string variant)
    {
        using var program = new RunningProgram(variant);
        program.Process.StandardInput.WriteLine("emit");
        Assert.Contains("\"ok\"", program.Process.StandardOutput.ReadLine());
        var memory = new ProgramMemory(program);
        ulong type = 0, slot = 0, nothing = 0;
        using (var open = new Opened(program, memory))
        {
            type = open.Runtime.Heap.EnumerateObjects().First(o => open.Session.NameOf(o.Type!) == "Made.Box<System.Int32>").Type!.MethodTable;
            TargetReader reader = open.Session.Reader;
            uint pointer = (uint)reader.PointerSize;
            ulong dictionaries = reader.ReadPointer(type + 16 + 4 * pointer);
            slot = reader.ReadPointer(dictionaries + (reader.Read<ushort>(dictionaries - 4) - 1u) * pointer);
            nothing = open.Runtime.BaseClassLibrary.ImageBase;
        }
        Put(memory, program, slot, BitConverter.GetBytes(nothing)[..(Programs.X86 ? 4 : 8)]);
        using var helper = new Helper(memory);
        helper.Rows("open", program.LiveArgs(), "runtimes");
        string?[] names = Rows(helper.Call("heap_stat", new { min_count = 1 })).Where(r => r.GetProperty("method_table").GetString() == Text.Hex(type))
            .Select(r => r.GetProperty("type").GetString()).ToArray();
        Assert.Equal("Made.Box<?>", Assert.Single(names));
    }
}
