using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Reflection.PortableExecutable;
using System.Text;
using System.Text.Json;
using System.Threading.Tasks;
using Microsoft.Diagnostics.Runtime;
using Pry.ClrHost.Ops;
using Xunit;

namespace Pry.ClrHost.Tests;

/// <summary>
/// Programs of their own, after all other tests. The picture of a program's memory is made page by page, when
/// somebody first wants one: tests that go on for minutes in between would leave the others one of two times.
/// </summary>
[CollectionDefinition(Name, DisableParallelization = true)]
public sealed class OnObjectPrograms : ICollectionFixture<RunningObjectPrograms>
{
    public const string Name = "running programs with objects";
}

/// <summary>
/// The ops about objects: whatever memory is missing, whenever a call is stopped and whatever the target has
/// written into its memory, nothing that they say may be wrong. The right answers are those to the same calls on
/// the same memory with nothing missing; tests/clr/test_objects_*.py compare these with what .NET says.
/// </summary>
[Collection(OnObjectPrograms.Name)]
public sealed class ObjectsTests(RunningObjectPrograms programs)
{
    private const string Z = "Pry.Zoo.";

    private static readonly (string Op, object Args)[] s_calls =
    [
        ("statics", new { type = Z + "Kinds" }),
        ("statics", new { type = Z + "Cache<int>" }),
        ("read_path", new { value = Z + "Program.OfText" }),
        ("read_path", new { value = Z + "Program.OfPair.Listed[0].Inside.Name" }),
        ("read_path", new { value = Z + "Maps.Ages[\"anna\"]" }),
        ("read_path", new { value = Z + "Maps.Removed[*]" }),
        ("read_path", new { value = Z + "Program.Child.Nope" }),
        ("read_path", new { value = Z + "Maps.Ages[\"bert\"]" }),
        ("read_path", new { value = Z + "Calls.Several" }),
        ("find_objects", new { type = Z + "Counted", where = new { Text = "counted 1" }, derived = true, count = 50 }),
        ("statics", new { type = Z + "Throws<int>" }),
        ("statics", new { type = Z + "Waits" }),
        ("read_path", new { value = Z + "Vague.Any[*]" }),
        ("find_objects", new { type = Z + "Sample", where = new { Rights = "Read, Write", Money = "3.70" }, count = 50 }),
        ("statics", new { type = Z + "Own" }),
    ];

    public static TheoryData<string> Zoos => [.. Programs.ObjectVariants];

    public static TheoryData<string> ZoosToHarm => [.. Programs.ObjectVariants.Where(z => s_harm != "" || (z.StartsWith("net10", StringComparison.Ordinal) && !z.Contains("single")))];

    private static readonly string s_harm = Environment.GetEnvironmentVariable("PRY_CLR_HARM") ?? "";

    private static readonly JsonSerializerOptions s_plain = new() { Encoder = System.Text.Encodings.Web.JavaScriptEncoder.UnsafeRelaxedJsonEscaping };

    private static JsonElement DataOf(JsonElement answer) => answer.GetProperty("data");

    private static string? TextOf(JsonElement row, string column) =>
        row.TryGetProperty(column, out JsonElement value) && value.ValueKind == JsonValueKind.String ? value.GetString() : null;

    /// <summary>The answer without what is new each time.</summary>
    private static string Lasting(JsonElement answer) => JsonSerializer.Serialize(DataOf(answer).EnumerateObject()
        .Where(p => p.Name != "token").ToDictionary(p => p.Name, p => p.Value), s_plain);

    private static Helper Open(RunningProgram program, IMemorySource memory)
    {
        var helper = new Helper(memory);
        helper.Call("open", program.LiveArgs());
        return helper;
    }

    private static (string[] Answers, ulong[] Pages) Whole(RunningProgram program)
    {
        var memory = new ProgramMemory(program);
        using Helper helper = Open(program, memory);
        var answers = new List<string>();
        foreach ((string op, object args) in s_calls)
        {
            JsonElement answer = helper.Call(op, args);
            // KeyValuePair<string, int> is in a native image of .NET Framework, which is not searched
            bool isKnownGap = op == "read_path" && JsonSerializer.Serialize(args).Contains("OfText") && program.Variant.StartsWith("net48", StringComparison.Ordinal);
            Assert.True(Helper.IsComplete(answer) || isKnownGap, $"{op} {JsonSerializer.Serialize(args)}: {answer.GetRawText()[..Math.Min(1500, answer.GetRawText().Length)]}");
            answers.Add(Lasting(answer));
        }
        return (answers.ToArray(), memory.Served.Order().ToArray());
    }

    // ---------------------------------------------------------- the judge ----

    /// <summary>What even an incomplete answer must not claim.</summary>
    private static void AssertNoFalseClaim(int call, JsonElement answer, string whole, string where)
    {
        (string op, object args) = s_calls[call];
        where = $"{where}: {op} {JsonSerializer.Serialize(args)}";
        if (!answer.GetProperty("ok").GetBoolean())
        {
            Assert.NotEqual("", answer.GetProperty("error").GetString());
            return;
        }
        if (Helper.IsComplete(answer))
        {
            Assert.True(whole == Lasting(answer), $"{where} claims to be complete and is not:\n{Lasting(answer)}\nis\n{whole}");
            return;
        }
        JsonElement right = JsonDocument.Parse(whole).RootElement, data = DataOf(answer);
        // A refusal says why; one that comes with holes is not passed on as a fact.
        if (data.GetProperty("refusal").ValueKind == JsonValueKind.Object)
            return;
        JsonElement[] expected = right.GetProperty("rows").EnumerateArray().ToArray();
        foreach (JsonElement row in data.GetProperty("rows").EnumerateArray())
            Assert.True(expected.Any(r => KeyOf(op, r) == KeyOf(op, row) && SaysNoMore(row, r)), $"{where}: something is wrong in\n{row}\nis\n{string.Join("\n", expected.Where(r => KeyOf(op, r) == KeyOf(op, row)))}");
        if (op == "find_objects" && data.GetProperty("whole").GetBoolean())
            Assert.Equal(right.GetProperty("matches").GetRawText(), data.GetProperty("matches").GetRawText());
    }

    private static string KeyOf(string op, JsonElement row) => op == "find_objects" ? TextOf(row, "address")!
        : $"{TextOf(row, "name")} {TextOf(row, "path")} {(row.TryGetProperty("index", out JsonElement index) ? index : null)}";

    /// <summary>Whether each part is the same, or is said to be unknown.</summary>
    private static bool SaysNoMore(JsonElement value, JsonElement right)
    {
        if (value.ValueKind == JsonValueKind.Object && right.ValueKind == JsonValueKind.Object)
        {
            string? kind = TextOf(value, "kind"), known = TextOf(right, "kind");
            if (kind == "unreadable")
                return value.GetProperty("value").ValueKind == JsonValueKind.Null && value.GetProperty("note").GetString() != "";
            if (kind == "string" && kind == known && TextOf(value, "note")?.Contains("could not be read", StringComparison.Ordinal) == true)
                return right.GetProperty("value").GetString()!.StartsWith(value.GetProperty("value").GetString()!, StringComparison.Ordinal);
            if (kind != known)
                return false;
            foreach (JsonProperty part in value.EnumerateObject())
            {
                if (part.Name == "fields" && value.TryGetProperty("more_fields", out _))
                {
                    if (!part.Value.EnumerateArray().Zip(right.GetProperty("fields").EnumerateArray()).All(p => SaysNoMore(p.First, p.Second)))
                        return false;
                    continue;
                }
                bool isExtra = part.Name is "note" or "call_note" or "code" or "preview" or "label" or "count" or "type" or "generation" or "method" or "more_fields";
                if (!right.TryGetProperty(part.Name, out JsonElement same))
                {
                    if (!isExtra)
                        return false;
                }
                else if (!SaysNoMore(part.Value, same) && !(isExtra && part.Name == "preview" && PreviewsAgree(part.Value.GetString()!, same.GetString()!)))
                {
                    return false;
                }
            }
            return true;
        }
        if (value.ValueKind == JsonValueKind.Array && right.ValueKind == JsonValueKind.Array)
            return value.GetArrayLength() == right.GetArrayLength() && value.EnumerateArray().Zip(right.EnumerateArray()).All(p => SaysNoMore(p.First, p.Second));
        return value.ValueKind == JsonValueKind.Null || (value.ValueKind == JsonValueKind.String && right.ValueKind == JsonValueKind.String
            ? value.GetString() == right.GetString() : value.GetRawText() == right.GetRawText());
    }

    /// <summary>
    /// In a preview "unreadable" can stand for any value. It is as long as a preview can be, so with that the fields after it
    /// may be some more or less.
    /// </summary>
    private static bool PreviewsAgree(string preview, string right)
    {
        string[] known = FieldsOf(right);
        int next = 0;
        foreach (string field in FieldsOf(preview))
        {
            string name = field[..(field.IndexOf('=') + 1)];
            int at = Array.FindIndex(known, next, f => f.StartsWith(name, StringComparison.Ordinal));
            if (at < 0)
                return right.EndsWith('…') && !known.Any(f => f.StartsWith(name, StringComparison.Ordinal));
            if (field != known[at] && !ValuesAgree(field, known[at]))
                return false;
            next = at + 1;
        }
        return preview.Contains("unreadable") || preview.EndsWith('…');

        static string[] FieldsOf(string text) => System.Text.RegularExpressions.Regex.Split(text.TrimEnd('…').TrimEnd(',', ' '), @", (?=[\w.<>]+=)");
    }

    private static bool ValuesAgree(string preview, string right)
    {
        string[] parts = preview.Split("unreadable");
        int at = 0;
        foreach (string part in parts)
        {
            int found = right.IndexOf(part, at, StringComparison.Ordinal);
            if (found < 0)
                return false;
            at = found + part.Length;
        }
        return parts.Length > 1;
    }

    // --------------------------------------------------- memory that lacks ----

    [Variants]
    [MemberData(nameof(Zoos))]
    public void With_refused_pages_no_answer_about_objects_is_wrong(string variant)
    {
        RunningProgram program = programs[variant];
        (string[] whole, ulong[] pages) = Whole(program);
        var random = new Random(20261225);
        int harmed = 0;
        for (int trial = 0; trial < 60; trial++)
        {
            int count = trial % 3 == 0 ? 1 : trial % 3 == 1 ? 5 : pages.Length / 12;
            var memory = new ProgramMemory(program)
            {
                Refused = Enumerable.Range(0, count).Select(_ => pages[random.Next(pages.Length)]).ToHashSet(),
            };
            using Helper helper = Open(program, memory);
            for (int i = 0; i < s_calls.Length; i++)
            {
                JsonElement answer = helper.Call(s_calls[i].Op, s_calls[i].Args);
                AssertNoFalseClaim(i, answer, whole[i], $"trial {trial}, {count} pages refused");
                harmed += Helper.IsComplete(answer) ? 0 : 1;
            }
        }
        Assert.True(harmed > 60, $"only {harmed} answers were harmed: this tests nothing");
    }

    /// <summary>
    /// ClrMD reads the list of threads once in a call and stays with what it got: the next field of a type sees no refused
    /// read, but fewer threads, or none. So each page that the call needs is refused, one after the other.
    /// </summary>
    [Variants]
    [MemberData(nameof(Zoos))]
    public void While_threads_cannot_be_read_no_field_is_said_to_be_empty(string variant)
    {
        RunningProgram program = programs[variant];
        var memory = new ProgramMemory(program);
        using Helper helper = Open(program, memory);
        object args = new { type = Z + "Own" };
        helper.Call("refresh", program.LiveArgs());
        memory.Served.Clear();
        JsonElement whole = helper.Call("statics", args);
        Assert.True(Helper.IsComplete(whole));
        string right = Lasting(whole);
        string[] names = DataOf(whole).GetProperty("rows").EnumerateArray().Select(r => TextOf(r, "name")!).Distinct().ToArray();
        Assert.Equal(["Long", "Number", "Pair", "Text", "Thing", "When"], names.Order());
        int harmed = 0, cut = 0;
        foreach (ulong[] group in memory.Served.Order().Chunk(8))
        {
            if (Ask(group) is null)
                continue;
            foreach (ulong page in group)
            {
                if (Ask(page) is not JsonElement answer)
                    continue;
                harmed++;
                AssertNoFalseClaim(s_calls.Length - 1, answer, right, $"without {page:x}");
                if (!answer.GetProperty("ok").GetBoolean() || DataOf(answer).GetProperty("refusal").ValueKind == JsonValueKind.Object)
                    continue;
                JsonElement[] rows = DataOf(answer).GetProperty("rows").EnumerateArray().ToArray();
                bool isCut = rows.Any(r => TextOf(r, "note")?.Contains("list of threads", StringComparison.Ordinal) == true);
                cut += isCut ? 1 : 0;
                Assert.True(!isCut || rows.Select(r => TextOf(r, "name")).Distinct().Count() == names.Length, $"a field is missing without a word, without {page:x}");
            }
        }
        Assert.True(harmed > 20 && cut > 2, $"only {harmed} answers were harmed, and {cut} by a cut list of threads: this tests nothing");

        // null when nothing was missing
        JsonElement? Ask(params ulong[] pages)
        {
            memory.Refused.UnionWith(pages);
            helper.Call("refresh", program.LiveArgs());
            JsonElement answer = helper.Call("statics", args);
            memory.Refused.Clear();
            if (!Helper.IsComplete(answer))
                return answer;
            Assert.Equal(right, Lasting(answer));
            return null;
        }
    }

    /// <summary>The parts of a struct belong together: if they are others in the second look, they may be of two moments in the first.</summary>
    [Variants]
    [MemberData(nameof(Zoos))]
    public void A_struct_that_changes_may_be_of_two_moments(string variant)
    {
        RunningProgram program = programs[variant];
        var memory = new ProgramMemory(program);
        using Helper helper = Open(program, memory);
        ulong of = Convert.ToUInt64(DataOf(helper.Call("read_path", new { value = Z + "Program.OfPair" })).GetProperty("rows")[0].GetProperty("address").GetString(), 16);
        ulong left = PlaceOf("Plain", "Left"), money = PlaceOf("Plain", "Inside", "Money"), mark = PlaceOf("Slot", "Mark");

        foreach ((string path, ulong changes, bool isMixed) in new[]
        {
            ("Plain", left, true), ("Plain", money, true), ("Plain", mark, false), ("Plain.Left", left, false), ("Plain.Left", money, false),
            ("Plain.Inside.Money", money, true), ("Plain.Inside.Money", left, false), ("Slot.Held", mark, false), ("Slot", mark, true),
        })
        {
            JsonElement said = DataOf(Look("read_path", new { value = $"{Z}Program.OfPair.{path}" }, changes, out JsonElement still));
            Assert.Equal((isMixed ? "[-1]" : "[]", "[]"), (still.GetProperty("mixed").GetRawText(), still.GetProperty("changed").GetRawText()));
            Assert.False(still.GetProperty("moved").GetBoolean());
            Assert.Single(said.GetProperty("rows").EnumerateArray());
        }
        // each row by itself
        Look("object", new { address = Text.Hex(of) }, left, out JsonElement rows);
        int plain = Array.FindIndex(helper.Rows("object", new { address = Text.Hex(of) }), r => TextOf(r, "name") == "Plain");
        Assert.Equal(($"[{plain}]", "[]"), (rows.GetProperty("mixed").GetRawText(), rows.GetProperty("changed").GetRawText()));

        JsonElement Look(string op, object args, ulong changes, out JsonElement still)
        {
            helper.Call("refresh", program.LiveArgs());
            JsonElement answer = helper.Call(op, args);
            Assert.True(Helper.IsComplete(answer), answer.GetRawText());
            byte[] page = new byte[PageCache.PageSize];
            helper.Session.Reader.Read(PageCache.PageOf(changes), page);
            page[(int)(changes - PageCache.PageOf(changes))]++;
            memory.Changed[PageCache.PageOf(changes)] = page;
            helper.Call("refresh", program.LiveArgs());
            still = DataOf(helper.Call("objects_still", new { token = DataOf(answer).GetProperty("token").GetString() }));
            memory.Changed.Clear();
            helper.Call("refresh", program.LiveArgs());
            return answer;
        }

        ulong PlaceOf(params string[] names)
        {
            helper.Session.Begin(default);
            ClrType type = helper.Session.Runtime(JsonSerializer.SerializeToElement(new { })).Heap.GetObjectType(of)!;
            ulong at = of + (uint)IntPtr.Size;
            foreach (string name in names)
            {
                ClrInstanceField field = type.Fields.Single(f => f.Name == name);
                (at, type) = (at + (uint)field.Offset, field.Type!);
                if (type.Name == Z + "Pair" || type.Fields.Length == 0 || name is "Plain" or "Held")
                    type = helper.Session.Runtime(JsonSerializer.SerializeToElement(new { })).Heap.EnumerateObjects().First(o => o.Type?.Name == Z + "Pair").Type!;
            }
            return at;
        }
    }

    /// <summary>
    /// What was read at a bad moment does not stay: when something in the metadata makes no sense, the next call reads it again.
    /// </summary>
    [Variants]
    [MemberData(nameof(Zoos))]
    public void Metadata_that_was_damaged_for_a_moment_is_read_again(string variant)
    {
        RunningProgram program = programs[variant];
        var memory = new ProgramMemory(program);
        using Helper helper = Open(program, memory);
        object args = new { type = Z + "Kinds" };
        string right = Lasting(helper.Call("statics", args));
        helper.Session.Begin(default);
        ClrModule own = helper.Session.Runtime(JsonSerializer.SerializeToElement(new { })).Heap.EnumerateObjects().First(o => o.Type?.Name == Z + "Counted").Type!.Module!;
        (ulong start, ulong size) = (own.MetadataAddress, own.MetadataLength);
        var random = new Random(41);
        int harmed = 0;
        for (int trial = 0; trial < 150; trial++)
        {
            // Behind the header, which is compared in each call anyway.
            ulong at = (start + 0x400 + (ulong)random.NextInt64((long)size - 0x500)) & ~7UL, page = PageCache.PageOf(at);
            byte[] content = new byte[PageCache.PageSize];
            helper.Call("refresh", program.LiveArgs());
            Assert.Equal(content.Length, helper.Session.Reader.Read(page, content));
            random.NextBytes(content.AsSpan((int)(at - page), 8));
            memory.Changed[page] = content;
            // Another session has read it already, so this one has to begin anew.
            using Helper fresh = Open(program, memory);
            JsonElement damaged = fresh.Call("statics", args);
            memory.Changed.Clear();
            if (Helper.IsComplete(damaged) && Lasting(damaged) == right)
                continue;
            if (Helper.IsComplete(damaged))
                continue;               // a letter in a name: nothing in it makes no sense
            harmed++;
            fresh.Call("refresh", program.LiveArgs());
            JsonElement again = fresh.Call("statics", args);
            if (!Helper.IsComplete(again))
            {
                fresh.Call("refresh", program.LiveArgs());
                again = fresh.Call("statics", args);
            }
            Assert.True(right == Lasting(again), $"trial {trial}, {at:x} stays: {again.GetRawText()[..Math.Min(1500, again.GetRawText().Length)]}");
        }
        Assert.True(harmed > 2, $"only {harmed} answers were harmed: this tests nothing");
    }

    /// <summary>A part of a number looks like another number, and one of "unreadable" like nothing at all.</summary>
    [Variants]
    [MemberData(nameof(Zoos))]
    public void A_preview_has_only_whole_values(string variant)
    {
        RunningProgram program = programs[variant];
        using Helper helper = Open(program, new ProgramMemory(program));
        string[] previews = DataOf(helper.Call("find_objects", new { type = Z + "Sample", count = 50 })).GetProperty("rows")
            .EnumerateArray().Select(r => r.GetProperty("preview").GetString()!).ToArray();
        Assert.Contains(previews, p => p.EndsWith(", …", StringComparison.Ordinal));
        Assert.All(previews, p => Assert.Matches(@"^(\w+=(""[^""]*""|[^=]*[^=…]), )+(\w+=[^=…]+|…)$", p));
        Assert.All(previews, p => Assert.InRange(p.Length, 100, 203));
    }

    /// <summary>
    /// Every page that a call needs is refused alone: chance finds a gap that matters only now and then, and a second
    /// gap can hide what the first one does. Most pages come only because their neighbours do, so groups that make no
    /// difference are left at that. This is for the call with values of every kind, on one program, for it takes
    /// minutes: PRY_CLR_HARM="0,2,5" takes these calls and all programs.
    /// </summary>
    [Variants]
    [MemberData(nameof(ZoosToHarm))]
    public void Whatever_page_is_missing_no_answer_about_objects_is_wrong(string variant)
    {
        RunningProgram program = programs[variant];
        (string[] whole, _) = Whole(program);
        foreach (int i in (s_harm != "" ? s_harm : "0").Split(',').Select(int.Parse))
        {
            var all = new ProgramMemory(program);
            using (Helper helper = Open(program, all))
            {
                all.Served.Clear();
                helper.Call(s_calls[i].Op, s_calls[i].Args);
            }
            int needed = 0;
            foreach (ulong[] group in all.Served.Order().Chunk(8))
            {
                if (IsAnsweredWithout(group))
                    continue;
                foreach (ulong page in group)
                    needed += IsAnsweredWithout(page) ? 0 : 1;
            }
            Assert.True(needed > 20, $"only {needed} pages were needed: this tests nothing");

            bool IsAnsweredWithout(params ulong[] pages)
            {
                using Helper helper = Open(program, new ProgramMemory(program) { Refused = pages.ToHashSet() });
                JsonElement answer = helper.Call(s_calls[i].Op, s_calls[i].Args);
                AssertNoFalseClaim(i, answer, whole[i], $"without {pages.Length} page(s) from {pages[0]:x}");
                return Helper.IsComplete(answer);
            }
        }
    }

    /// <summary>
    /// For every name of a type the debugging DLL of .NET Framework takes as much memory as all metadata of the module
    /// has, if a page of that is missing. It is asked only once then.
    /// </summary>
    [Variants]
    [MemberData(nameof(Zoos))]
    public void A_missing_page_of_metadata_does_not_use_up_the_memory(string variant)
    {
        RunningProgram program = programs[variant];
        (string[] whole, _) = Whole(program);
        (ulong start, ulong size) = CoreOf(program);
        using Helper harmed = Open(program, new ProgramMemory(program) { Refused = [PageCache.PageOf(start + size / 2)] });
        WastedMemory wasted = ((IWastesMemory)harmed.Session.Reader).Wasted;
        int harmedCalls = 0;
        for (int i = 0; i < s_calls.Length; i++)
        {
            wasted.Forget();
            long before = wasted.Measure();
            JsonElement answer = harmed.Call(s_calls[i].Op, s_calls[i].Args);
            AssertNoFalseClaim(i, answer, whole[i], "without a page of the metadata of .NET itself");
            harmedCalls += Helper.IsComplete(answer) ? 0 : 1;
            Assert.InRange(wasted.Measure() - before, long.MinValue, 100 << 20);
            // ClrMD itself asks for the type of each static field. The DLL of .NET 10 gives back what it takes.
            Assert.True(wasted.Bytes <= 120 * (long)size || variant.StartsWith("net10", StringComparison.Ordinal), $"{s_calls[i].Op} {s_calls[i].Args}: {wasted.Bytes >> 20} MB for nothing");
            Assert.Equal("", answer.GetProperty("stop").GetString());
        }
        Assert.True(harmedCalls > 3, "the page was not needed: this tests nothing");
    }

    /// <summary>The place and the size of the metadata of .NET itself.</summary>
    private static (ulong Start, ulong Size) CoreOf(RunningProgram program)
    {
        using Helper helper = Open(program, new ProgramMemory(program));
        JsonElement core = helper.Rows("modules").First(m => TextOf(m, "name") is "mscorlib.dll" or "System.Private.CoreLib.dll");
        return (Convert.ToUInt64(TextOf(core, "metadata_va"), 16), core.GetProperty("metadata_size").GetUInt64());
    }

    /// <summary>
    /// Without one page of the metadata of .NET itself its types and methods have no names. All else has to be there, and
    /// must not cost more than a moment of memory.
    /// </summary>
    [Variants]
    [MemberData(nameof(Zoos))]
    public void A_hole_in_the_metadata_costs_only_names(string variant)
    {
        RunningProgram program = programs[variant];
        (ulong start, ulong size) = CoreOf(program);
        var calls = new List<(string Op, object Args)> { ("heap_stat", new { }), ("stack", new { }), ("threads", new { }) };
        List<JsonElement[]> whole;
        using (Helper helper = Open(program, new ProgramMemory(program)))
        {
            string[] addresses = helper.Rows("stack").Where(f => TextOf(f, "kind") == "managed").Select(f => TextOf(f, "ip")!).Distinct().Take(30).ToArray();
            calls.Add(("method_at", new { addresses }));
            whole = calls.ConvertAll(c => helper.Rows(c.Op, c.Args));
        }
        int named = 0, nameless = 0;
        foreach (double at in new[] { 0.02, 0.35, 0.7, 0.99 })
        {
            using Helper harmed = Open(program, new ProgramMemory(program) { Refused = [PageCache.PageOf(start + (ulong)(size * at))] });
            WastedMemory wasted = ((IWastesMemory)harmed.Session.Reader).Wasted;
            foreach (((string op, object args), JsonElement[] right) in calls.Zip(whole))
            {
                string what = $"{op}, {at:P0}";
                long before = wasted.Measure();
                JsonElement answer = harmed.Call(op, args);
                Assert.True(wasted.Measure() - before < 100 << 20, $"{what}: {(wasted.Measure() - before) >> 20} MB");
                Assert.Equal("", answer.GetProperty("stop").GetString());
                JsonElement[] rows = DataOf(answer).GetProperty("rows").EnumerateArray().ToArray();
                Assert.True(right.Length == rows.Length, $"{what}: {rows.Length} rows instead of {right.Length}");
                int lost = 0;
                foreach ((JsonElement row, JsonElement same) in rows.Zip(right))
                {
                    foreach (JsonProperty part in same.EnumerateObject())
                    {
                        bool isName = part.Name is "type" or "method" or "signature";
                        // a frame of the runtime itself has a name of its own before that of the method: "[GCFrame] (Type.Method)"
                        bool isLost = isName && part.Value.ValueKind != JsonValueKind.Null && (row.GetProperty(part.Name).ValueKind == JsonValueKind.Null
                            || (TextOf(row, part.Name) is string left && left.EndsWith(']') && TextOf(same, part.Name)!.StartsWith(left + " (", StringComparison.Ordinal)));
                        Assert.True(isLost || row.GetProperty(part.Name).GetRawText() == part.Value.GetRawText(), $"{what}: {row}\nis\n{same}");
                        lost += isLost ? 1 : 0;
                        named += isName && !isLost ? 1 : 0;
                    }
                }
                nameless += lost;
                Assert.Equal(lost != 0 ? ["metadata"] : [], answer.GetProperty("gaps").EnumerateObject().Select(g => g.Name));
            }
        }
        Assert.True(named > 100 && nameless > 100, $"{named} names, {nameless} without one: this tests nothing");
    }

    /// <summary>
    /// When the debugging DLL has no name for a type, it is put together from the parts. That has to give the same name, and must
    /// not read where nothing is. In the native images of .NET Framework some arguments lie in another place.
    /// </summary>
    [Variants]
    [MemberData(nameof(Zoos))]
    public void A_name_made_of_parts_is_that_of_the_debugging_DLL(string variant)
    {
        using Helper helper = Open(programs[variant], new ProgramMemory(programs[variant]));
        Session session = helper.Session;
        session.Begin(default);
        ClrRuntime runtime = session.Runtime(JsonSerializer.SerializeToElement(new { }));
        ClrType[] types = runtime.Heap.EnumerateObjects().Select(o => o.Type).OfType<ClrType>().DistinctBy(t => t.MethodTable).ToArray();
        TypeNames names = TypeNames.Install(runtime, session.Reader);
        int same = 0, elsewhere = 0;
        foreach (ClrType type in types.Concat(types.Select(t => t.BaseType).OfType<ClrType>()).DistinctBy(t => t.MethodTable))
        {
            if (session.NameOf(type) is not string right || TypeNames.IsCut(right) || type.IsFree)
                continue;
            session.Begin(default);
            string? made = names.NameFromParts(type.Module.Address, type.MethodTable, type.MetadataToken);
            Assert.True(session.Holes == 0, $"{right}: {session.Holes} holes");
            Assert.True(made == right || (made is null && right.Contains('*')), $"{right} is not {made}");    // what a pointer leads to is not looked up
            same += made == right ? 1 : 0;
            elsewhere += !type.IsArray && right.EndsWith('>') && IsElsewhere(type) ? 1 : 0;
        }
        Assert.True(same > 300, $"{same} names");
        Assert.True(elsewhere > 0 || !variant.StartsWith("net48", StringComparison.Ordinal), "none has an argument in another place: this tests nothing");

        bool IsElsewhere(ClrType type)
        {
            uint pointer = (uint)session.Reader.PointerSize;
            return session.Reader.ReadPointer(type.MethodTable + 16 + 4 * pointer, out ulong all) && session.Reader.Read(all - 4, out ushort levels)
                && session.Reader.Read(all - 2, out ushort count) && session.Reader.ReadPointer(all + (levels - 1u) * pointer, out ulong own)
                && Enumerable.Range(0, count).Any(i => session.Reader.ReadPointer(own + (uint)i * pointer, out ulong argument) && (argument & 1) != 0);
        }
    }

    /// <summary>
    /// After a stop all reads fail, and the debugging DLL can take the room for all metadata for each name that somebody
    /// still asks for. ClrMD asks for names itself, so it is not enough that the ops look.
    /// </summary>
    [Variants]
    [MemberData(nameof(Zoos))]
    public void After_a_stop_nobody_asks_for_a_name(string variant)
    {
        RunningProgram program = programs[variant];
        (ulong start, ulong size) = CoreOf(program);
        using Helper helper = Open(program, new ProgramMemory(program) { Refused = [PageCache.PageOf(start + size / 2)] });
        Session session = helper.Session;
        using var late = new System.Threading.CancellationTokenSource();
        session.Begin(default);
        ClrRuntime runtime = session.Runtime(JsonSerializer.SerializeToElement(new { }));
        ClrType[] types = runtime.Heap.EnumerateObjects().Select(o => o.Type).OfType<ClrType>().DistinctBy(t => t.MethodTable).Take(300).ToArray();
        ClrType own = types.First(t => t.Name == Z + "Counted");
        ClrMethod method = types.Where(t => t.Module?.Address == own.Module.Address && !t.IsArray).SelectMany(t => t.Methods)
            .First(m => session.SignatureOf(m).Whole is not null);
        session.Begin(late.Token);
        long before = ((IWastesMemory)session.Reader).Wasted.Measure();
        late.Cancel();
        Assert.True(types.Count(t => t.Name is null) > 200);           // ClrMD knows some of them without the DLL
        Assert.All(types, t => Assert.Null(session.NameOf(t)));
        Assert.Null(method.Signature);
        Assert.Equal((null, null), session.SignatureOf(method));
        Assert.InRange(((IWastesMemory)session.Reader).Wasted.Measure() - before, long.MinValue, 100 << 20);

        session.Begin(default);         // and it says nothing about the type
        Assert.Equal(Z + "Counted", session.NameOf(own));
        Assert.NotNull(session.SignatureOf(method).Whole);
    }

    /// <summary>
    /// ClrMD reads the list of the modules once in a call and stays with what it got: who asks later sees no refused read, but
    /// a list that lacks a module, or one without a name. So each page that is read for it is refused, one after the other.
    /// </summary>
    [Variants]
    [MemberData(nameof(Zoos))]
    public void While_the_list_of_modules_has_a_hole_nothing_is_said_not_to_be_there(string variant)
    {
        RunningProgram program = programs[variant];
        object live = program.LiveArgs(), none = new { };
        string own = program.Manifest.GetProperty("module").GetString()!;
        (string Op, object Args)[] calls =
        [
            ("statics", new { type = Z + "Nope" }), ("statics", new { type = $"nope.dll!{Z}Program" }), ("statics", new { type = $"{own}!{Z}Outer" }),
            ("statics", new { type = Z + "Domains" }), ("statics", new { type = Z + "Generic<System.DateTime>" }),
            ("read_path", new { value = Z + "Nope.Thing" }), ("read_path", new { value = $"nope!{Z}Outer.Top" }), ("read_path", new { value = $"{own}!{Z}Outer.Top" }),
            ("read_path", new { value = Z + "Program.Nope" }), ("read_path", new { value = "Pry.Zoo.Plug.Plain.Text" }),
            ("find_objects", new { type = $"nope.dll!{Z}Counted" }), ("find_objects", new { type = $"{own}!{Z}Counted", count = 3 }),
            ("modules", none), ("jit_map", none), ("dump_assembly", new { module = "nope.dll", folder = Path.GetTempPath() }),
        ];
        var memory = new ProgramMemory(program);
        using Helper helper = Open(program, memory);
        helper.Call("refresh", live);
        memory.Restart();
        Assert.True(ReadList());
        ulong[] pages = memory.Served.Order().ToArray();
        string[] right = Array.ConvertAll(calls, Ask);
        Assert.Equal(["type_not_found", "type_not_found", "", "", "type_not_found", "type_not_found", "type_not_found", "", "member_not_found",
            "ambiguous_module", "type_not_found", "", "", "", "module_not_found"], right.Select(KindOf));

        int needed = 0;
        var wrong = new List<string>();
        foreach (ulong page in pages)
        {
            memory.Refused.Add(page);
            helper.Call("refresh", live);
            bool isWhole = false;
            try
            {
                isWhole = ReadList();
            }
            catch (Exception e) when (e is not Xunit.Sdk.XunitException)
            {
                // without this page there is no list at all
            }
            needed += isWhole ? 0 : 1;
            if (isWhole && Array.IndexOf(pages, page) % 4 != 0)
            {
                memory.Refused.Clear();
                continue;                       // most of them have nothing to do with the list
            }
            for (int i = 0; i < calls.Length; i++)
            {
                helper.Call("refresh", live);
                string said = Ask(calls[i]);
                if (said != "?" && (said != right[i] || (!isWhole && KindOf(said).EndsWith("_not_found", StringComparison.Ordinal))))
                    wrong.Add($"{page:x}{(isWhole ? "" : ", no whole list")}: {calls[i].Op} {JsonSerializer.Serialize(calls[i].Args)}: {said[..Math.Min(300, said.Length)]}");
            }
            memory.Refused.Clear();
        }
        Assert.True(wrong.Count == 0, $"{wrong.Count} wrong of {pages.Length} pages:\n{string.Join("\n", wrong.Take(20))}");
        Assert.True(needed > 10, $"only {needed} of {pages.Length} pages were needed: this tests nothing");
        helper.Call("refresh", live);
        Assert.Equal(right, calls.Select(Ask));

        bool ReadList()
        {
            helper.Session.Begin(default);
            ClrRuntime runtime = helper.Session.Runtime(JsonSerializer.SerializeToElement(none));
            return helper.Session.PlacesOf(runtime).IsWhole;
        }

        // the answer, or "?" when it says that something is missing
        string Ask((string Op, object Args) call)
        {
            JsonElement answer = helper.Call(call.Op, call.Args);
            if (answer.GetProperty("ok").GetBoolean())
                return Helper.IsComplete(answer) ? Lasting(answer) : "?";
            return TextOf(answer, "kind") is "read_failed" ? "?" : answer.GetRawText();
        }

        static string KindOf(string said)
        {
            if (said == "?")
                return "unknown";
            JsonElement answer = JsonDocument.Parse(said).RootElement;
            return TextOf(answer, "kind") ?? (answer.TryGetProperty("refusal", out JsonElement refusal) && refusal.ValueKind == JsonValueKind.Object ? TextOf(refusal, "kind")! : "");
        }
    }

    /// <summary>
    /// Three modules have this type. If the metadata of two is refused, the value of the third is right, but it is not that of the
    /// type, and the answer has to say so.
    /// </summary>
    [Variants]
    [MemberData(nameof(Zoos))]
    public void One_of_several_values_is_not_shown_as_the_only_one(string variant)
    {
        const string Type = "Pry.Zoo.Plug.Plain";
        RunningProgram program = programs[variant];
        using Helper whole = Open(program, new ProgramMemory(program));
        JsonElement refusal = DataOf(whole.Call("read_path", new { value = Type + ".Text" })).GetProperty("refusal");
        string[] bases = refusal.GetProperty("there").GetProperty("candidates").EnumerateArray().Select(c => c.GetString()!).ToArray();
        Dictionary<string, (ulong Start, ulong Size)> metadata = whole.Rows("modules").Where(m => bases.Contains(TextOf(m, "base")))
            .ToDictionary(m => TextOf(m, "base")!, m => (Convert.ToUInt64(TextOf(m, "metadata_va"), 16), m.GetProperty("metadata_size").GetUInt64()));
        Assert.Equal(3, metadata.Count);

        foreach (string kept in bases)
        {
            var memory = new ProgramMemory(program);
            foreach ((_, (ulong start, ulong size)) in metadata.Where(m => m.Key != kept))
            {
                for (ulong page = PageCache.PageOf(start); page < start + size; page += PageCache.PageSize)
                    memory.Refused.Add(page);
            }
            using Helper helper = Open(program, memory);
            foreach ((string op, object args) in new (string, object)[] { ("read_path", new { value = Type + ".Text" }), ("statics", new { type = Type }) })
            {
                JsonElement answer = helper.Call(op, args), data = DataOf(answer);
                Assert.False(Helper.IsComplete(answer), answer.ToString());
                JsonElement text = data.GetProperty("rows").EnumerateArray().Single(r => op == "read_path" || TextOf(r, "name") == "Text");
                Assert.StartsWith("plug ", TextOf(text, "value"), StringComparison.Ordinal);
                string? note = Assert.Single(data.GetProperty("notes").EnumerateArray()).GetString();
                Assert.True(note!.Contains("another module", StringComparison.Ordinal) && note.Contains(kept, StringComparison.Ordinal), note);
            }
            // who names the module gets the value of that one, and nobody has to be told anything
            JsonElement named = DataOf(helper.Call("read_path", new { value = $"{kept}!{Type}.Text" }));
            Assert.Empty(named.GetProperty("notes").EnumerateArray());
            Assert.StartsWith("plug ", TextOf(named.GetProperty("rows")[0], "value"), StringComparison.Ordinal);
        }
    }

    [Variants]
    [MemberData(nameof(Zoos))]
    public void After_a_stop_no_answer_about_objects_is_wrong_and_the_next_one_is_whole(string variant)
    {
        RunningProgram program = programs[variant];
        (string[] whole, _) = Whole(program);
        for (int i = 0; i < s_calls.Length; i++)
        {
            (string op, object args) = s_calls[i];
            for (int budget = 0; ; budget = budget * 3 / 2 + 1)
            {
                var memory = new ProgramMemory(program);
                using Helper helper = Open(program, memory);
                helper.Call("refresh", program.LiveArgs());
                memory.Budget = budget;
                JsonElement answer = helper.Call(op, args);
                bool stopped = memory.Budget < 0;
                AssertNoFalseClaim(i, answer, whole[i], $"after {budget} reads");
                Assert.Equal(stopped ? "read_budget" : "", answer.GetProperty("stop").GetString());

                memory.Budget = int.MaxValue;
                helper.Call("refresh", program.LiveArgs());
                Assert.True(whole[i] == Lasting(helper.Call(op, args)), $"{op}: wrong after a call that stopped after {budget} reads");
                if (!stopped)
                    break;
            }
        }
    }

    // --------------------------------------------- is it still the same? ----

    private static ulong Address(JsonElement row) => Convert.ToUInt64(TextOf(row, "address"), 16);

    private static void Write(RunningProgram program, ProgramMemory memory, ulong address, params ReadOnlySpan<byte> bytes)
    {
        ulong page = PageCache.PageOf(address);
        byte[] content = memory.Changed.GetValueOrDefault(page) ?? program.Page(page).ToArray();
        bytes.CopyTo(content.AsSpan((int)(address - page)));
        memory.Changed[page] = content;
    }

    [Variants]
    [MemberData(nameof(Zoos))]
    public void What_has_changed_since_is_noticed(string variant)
    {
        RunningProgram program = programs[variant];
        var memory = new ProgramMemory(program);
        using Helper helper = Open(program, memory);
        uint pointer = Programs.X86 ? 4u : 8u;

        (string Token, JsonElement Row) Ask(string path)
        {
            helper.Call("refresh", program.LiveArgs());
            JsonElement data = DataOf(helper.Call("read_path", new { value = Z + path }));
            return (data.GetProperty("token").GetString()!, data.GetProperty("rows")[0]);
        }

        JsonElement Still(string token)
        {
            Assert.True(helper.Call("refresh", program.LiveArgs()).GetProperty("ok").GetBoolean());
            JsonElement data = DataOf(helper.Call("objects_still", new { token }));
            memory.Changed.Clear();
            return data;
        }

        (string token, JsonElement row) = Ask("Program.OfText");
        JsonElement still = Still(token);
        Assert.True(still.GetProperty("known").GetBoolean() && still.GetProperty("calm").GetBoolean());
        Assert.False(still.GetProperty("moved").GetBoolean());
        Assert.Equal(0, still.GetProperty("changed").GetArrayLength());

        // another object behind the reference
        Write(program, memory, Address(row), 0, 0, 0, 0);
        Assert.NotEqual(0, Still(token).GetProperty("changed").GetArrayLength());

        // a text that is another one now
        (token, row) = Ask("Program.OfText.Plain");
        Write(program, memory, Address(row) + pointer + 4, "X"u8);
        Assert.NotEqual(0, Still(token).GetProperty("changed").GetArrayLength());

        // an item of an array that is a single row of the answer
        (token, row) = Ask("Lists.Mixed");
        ulong item = Address(row.GetProperty("items")[1]);
        Write(program, memory, item + pointer + 4, "X"u8);
        still = Still(token);
        Assert.Equal(-1, still.GetProperty("changed")[0].GetInt32());

        // a number is newer, but not wrong, as long as nothing has moved
        (token, row) = Ask("Program.OfInt");
        JsonElement text = row.GetProperty("fields").EnumerateArray().First(f => TextOf(f, "name") == "Plain");
        Assert.Equal(5, text.GetProperty("value").GetInt32());
        byte[] five = BitConverter.GetBytes(5);
        byte[] page = program.Page(PageCache.PageOf(Address(row)));
        int start = (int)(Address(row) % PageCache.PageSize), at = -1;
        for (int i = start + (int)pointer; i < Math.Min(start + 200, page.Length - 4) && at < 0; i += 4)
            at = page.AsSpan(i, 4).SequenceEqual(five) ? i : -1;
        if (at >= 0)            // the object can go over the end of its page
        {
            Write(program, memory, PageCache.PageOf(Address(row)) + (uint)at, 6, 0, 0, 0);
            Assert.Equal(0, Still(token).GetProperty("changed").GetArrayLength());
        }

        still = Still("0123456789abcdef");
        Assert.False(still.GetProperty("known").GetBoolean());
        Assert.Equal(-1, still.GetProperty("changed")[0].GetInt32());
    }

    // --------------------------------------------- why something is missing ----

    private static string Reasons(JsonElement answer) =>
        string.Join(",", answer.GetProperty("gaps").EnumerateObject().Select(g => $"{g.Name}:{g.Value.GetInt32()}"));

    /// <summary>
    /// ClrMD reads more than the name is long. At the end of a section there is nothing more, and that is no gap;
    /// but a name that goes over the end is one.
    /// </summary>
    [Variants]
    [MemberData(nameof(Zoos))]
    public void The_name_of_the_pdb_can_lie_at_the_end_of_a_section(string variant)
    {
        RunningProgram program = programs[variant];
        if (!variant.StartsWith("net48", StringComparison.Ordinal))
            return;                         // its assembly lies there in one piece, so a section ends at the next one
        using var file = new PEReader(File.OpenRead(Programs.Exe(variant)));
        DebugDirectoryEntry entry = file.ReadDebugDirectory().Single(e => e.Type == DebugDirectoryEntryType.CodeView);
        string path = file.ReadCodeViewDebugDirectoryData(entry).Path;
        byte[] data = [.. file.GetSectionData(entry.DataRelativeVirtualAddress).GetContent(0, 24), .. Encoding.ASCII.GetBytes(path + '\0')];

        JsonElement Ask(int cut)
        {
            var memory = new ProgramMemory(program);
            using Helper helper = Open(program, memory);
            ulong image = Convert.ToUInt64(TextOf(Own(helper.Call("modules")), "base"), 16);
            ulong end = image + (uint)entry.DataRelativeVirtualAddress;
            while (program.Page(PageCache.PageOf(end)).Length != 0)
                end = PageCache.PageOf(end) + PageCache.PageSize;
            Write(program, memory, image + (uint)entry.DataRelativeVirtualAddress, new byte[data.Length]);     // no second one
            Write(program, memory, end - (uint)(data.Length - cut), data.AsSpan(0, data.Length - cut));
            ulong header = image + (uint)file.PEHeaders.PEHeader!.DebugTableDirectory.RelativeVirtualAddress;
            Write(program, memory, header + 16, BitConverter.GetBytes(data.Length));
            Write(program, memory, header + 20, BitConverter.GetBytes((uint)(end - (uint)(data.Length - cut) - image)));
            helper.Call("refresh", program.LiveArgs());
            return helper.Call("modules");
        }

        JsonElement Own(JsonElement answer) => answer.GetProperty("data").GetProperty("rows").EnumerateArray()
            .First(m => TextOf(m, "name") == program.Manifest.GetProperty("module").GetString());

        JsonElement whole = Ask(cut: 0);
        Assert.Equal(("", path), (Reasons(whole), TextOf(Own(whole), "pdb")));

        JsonElement cut = Ask(cut: 5);
        Assert.Equal("refused:1", Reasons(cut));
        Assert.Null(TextOf(Own(cut), "pdb"));
        Assert.Equal(JsonValueKind.Number, Own(cut).GetProperty("size").ValueKind);
    }

    /// <summary>
    /// Each reason has its own remedy, so a value must not be counted under two of them, nor a thing that this
    /// program can never read as one that another try may get.
    /// </summary>
    [Variants]
    [MemberData(nameof(Zoos))]
    public void Each_gap_is_counted_once_and_for_its_own_reason(string variant)
    {
        RunningProgram program = programs[variant];
        var memory = new ProgramMemory(program);
        using Helper helper = Open(program, memory);
        uint pointer = Programs.X86 ? 4u : 8u;

        JsonElement Ask(string path)
        {
            helper.Call("refresh", program.LiveArgs());
            return helper.Call("read_path", new { value = Z + path });
        }

        ulong text = Address(DataOf(Ask("Kinds.Long")).GetProperty("rows")[0]);

        // memory that the target does not give
        memory.Refused.Add(PageCache.PageOf(text));
        JsonElement answer = Ask("Kinds.Long");
        Assert.Equal("refused:1", Reasons(answer));
        memory.Refused.Clear();

        // memory that is there, but cannot be right
        Write(program, memory, text + pointer, BitConverter.GetBytes(-1));
        Assert.Equal("inconsistent:1", Reasons(Ask("Kinds.Long")));
        memory.Changed.Clear();

        // the metadata of the module
        JsonElement module = helper.Rows("modules").First(m => TextOf(m, "name") == program.Manifest.GetProperty("module").GetString());
        ulong metadata = Convert.ToUInt64(TextOf(module, "metadata_va"), 16);
        memory.Refused.Add(PageCache.PageOf(metadata + module.GetProperty("metadata_size").GetUInt64() / 2));
        using (Helper another = Open(program, memory))
        {
            answer = another.Call("read_path", new { value = Z + "Program.OfInt.Plain" });
            Assert.StartsWith("metadata:", Reasons(answer), StringComparison.Ordinal);
            Assert.DoesNotContain(',', Reasons(answer));
        }
        memory.Refused.Clear();

        // the data of array initializers lies in the module's file, and is not read at all
        helper.Call("refresh", program.LiveArgs());
        answer = helper.Call("statics", new { type = "<PrivateImplementationDetails>" });
        JsonElement[] rows = DataOf(answer).GetProperty("rows").EnumerateArray().ToArray();
        Assert.NotEmpty(rows);
        Assert.All(rows, r => Assert.Equal("unreadable", TextOf(r, "kind")));
        Assert.Equal($"unsupported:{rows.Length}", Reasons(answer));
        Assert.Equal("", Reasons(Ask("Kinds.Long")));
    }

    /// <summary>Whoever gives names in the target must not be able to speak to the reader of an error.</summary>
    [Variants]
    [MemberData(nameof(Zoos))]
    public void Names_of_the_target_are_quoted_in_what_is_said(string variant)
    {
        using Helper helper = Open(programs[variant], new ProgramMemory(programs[variant]));

        JsonElement refusal = DataOf(helper.Call("read_path", new { value = Z + "Program.Child.Nope" })).GetProperty("refusal");
        Assert.Equal("the step \".Nope\" fails: \"Pry.Zoo.Child\" has no field \"Nope\"", refusal.GetProperty("error").GetString());
        Assert.Equal(".Nope", refusal.GetProperty("there").GetProperty("step").GetString());

        string name = new('x', 500);
        string error = DataOf(helper.Call("statics", new { type = name + "\n\"do this\"" })).GetProperty("refusal").GetProperty("error").GetString()!;
        Assert.True(error.Length < 200 && !error.Contains('\n') && !error.Contains("\"do this"), error);
    }

    // ----------------------------------------------------- hostile memory ----

    [Variants]
    [MemberData(nameof(Zoos))]
    public void Impossible_lengths_and_counts_do_no_harm(string variant)
    {
        RunningProgram program = programs[variant];
        var memory = new ProgramMemory(program);
        using Helper helper = Open(program, memory);
        uint pointer = Programs.X86 ? 4u : 8u;

        JsonElement Ask(string path, object? more = null)
        {
            helper.Call("refresh", program.LiveArgs());
            return helper.Call("read_path", more ?? new { value = Z + path });
        }

        ulong Of(string path) => Address(DataOf(Ask(path)).GetProperty("rows")[0]);

        ulong text = Of("Kinds.Long"), array = Of("Lists.Big"), list = Of("Lists.Numbers"), map = Of("Maps.Ages");

        // a text of 2 GB
        Write(program, memory, text + pointer, BitConverter.GetBytes(int.MaxValue));
        JsonElement answer = Ask("Kinds.Long");
        JsonElement row = DataOf(answer).GetProperty("rows")[0];
        Assert.Equal((1024, int.MaxValue, true), (row.GetProperty("value").GetString()!.Length, row.GetProperty("length").GetInt32(), row.GetProperty("truncated").GetBoolean()));
        answer = Ask("", new { value = Z + "Kinds.Long", from_char = int.MaxValue - 5, max_chars = int.MaxValue });
        Assert.False(Helper.IsComplete(answer));
        memory.Changed.Clear();

        // a length below zero is none
        Write(program, memory, text + pointer, BitConverter.GetBytes(-1));
        row = DataOf(answer = Ask("Kinds.Long")).GetProperty("rows")[0];
        Assert.Equal("unreadable", TextOf(row, "kind"));
        Assert.False(Helper.IsComplete(answer));
        memory.Changed.Clear();

        // an array that would go through all of the memory
        Write(program, memory, array + pointer, BitConverter.GetBytes(int.MaxValue));
        Assert.False(Helper.IsComplete(Ask("Lists.Big[2147483646]")));
        Assert.False(Helper.IsComplete(Ask("", new { value = Z + "Lists.Big[*]", first = int.MaxValue - 10, count = 4096 })));
        memory.Changed.Clear();

        // a list and a dictionary that claim to have more than they have room for
        byte[] many = BitConverter.GetBytes(1 << 30);
        for (uint at = pointer; at < 12 * pointer; at += 4)
        {
            Write(program, memory, list + at, many);
            _ = Ask("Lists.Numbers[3]");
            _ = Ask("Lists.Numbers[*]");
            memory.Changed.Clear();
            Write(program, memory, map + at, many);
            _ = Ask("Maps.Ages[\"anna\"]");
            _ = Ask("Maps.Ages[*]");
            memory.Changed.Clear();
        }
        Assert.Equal(30, DataOf(Ask("Maps.Ages[\"anna\"]")).GetProperty("rows")[0].GetProperty("value").GetInt32());
    }

    /// <summary>
    /// The target says what the base of a type is, and that can be a circle. ClrMD 4.2 follows it in
    /// ClrTypeFactory.GetOrCreateType until the stack is used up. The helper ends then, but at once and with a code
    /// that says why: nobody waits for a process that has crashed and does not leave.
    /// </summary>
    [Variants]
    [MemberData(nameof(Zoos))]
    public void A_type_below_itself_does_not_stop_the_helper(string variant)
    {
        const uint Parent = 0x10;           // in a method table, at both pointer sizes
        RunningProgram program = programs[variant];
        uint pointer = Programs.X86 ? 4u : 8u;
        ulong child, below, root;
        using (Helper helper = Open(program, new ProgramMemory(program)))
        {
            ulong at = Address(DataOf(helper.Call("read_path", new { value = Z + "Program.Child" })).GetProperty("rows")[0]);
            child = Word(at);
            below = Word(child + Parent);
            root = Word(below + Parent);
        }
        Assert.True(child != 0 && below != 0 && root != 0 && child != below, $"{child:x} {below:x} {root:x}");

        int ended = 0;
        foreach ((ulong type, ulong parent) in new[] { (child, child), (below, child), (below, below), (root, below) })
        {
            foreach ((string op, object args) in s_calls.Take(2).Prepend(("heap_stat", new { })))
            {
                var memory = new ProgramMemory(program);
                Write(program, memory, type + Parent, BitConverter.GetBytes(parent).AsSpan(0, (int)pointer));
                using var helper = new HelperProcess(memory);
                string what = $"{op} {JsonSerializer.Serialize(args)}, {type:x} is below {parent:x}";
                if (helper.Call("open", program.LiveArgs(), 30_000) is not null && helper.Call(op, args, 30_000) is not null)
                    continue;
                Assert.False(helper.IsLate, what);
                Assert.True(helper.ExitCode == StackWatch.NestedTooDeep, $"{what}: {helper.ExitCode:x}");
                Assert.Contains("nested in itself", helper.LastWords);
                ended++;
            }
        }
        Assert.True(ended > 3, "there was no circle: this tests nothing");

        ulong Word(ulong at)
        {
            byte[] page = program.Page(PageCache.PageOf(at));
            int offset = (int)(at - PageCache.PageOf(at));
            return pointer == 4 ? BitConverter.ToUInt32(page, offset) : BitConverter.ToUInt64(page, offset);
        }
    }

    /// <summary>What ClrMD throws for a damaged type is told as damage, and ends neither the call nor the helper.</summary>
    [Variants]
    [MemberData(nameof(Zoos))]
    public void What_ClrMD_stumbles_over_is_told_as_damage(string variant)
    {
        RunningProgram program = programs[variant];
        using Helper helper = Open(program, new ProgramMemory(program));
        foreach (Exception error in new Exception[] { new NullReferenceException(), new InvalidOperationException(), new IndexOutOfRangeException(), new OverflowException() })
        {
            helper.Session.Begin(default);
            Ops.ObjectsLook.Attempt(helper.Session, () => throw error);
            Assert.Equal(new Dictionary<string, int> { ["inconsistent"] = 1 }, helper.Session.Reader.Gaps);
        }
        Assert.Throws<OpException>(() => Ops.ObjectsLook.Attempt(helper.Session, () => throw new OpException("bad_arg", "of the caller")));
        foreach (string op in new[] { "FindObjects", "ObjectInfo", "Statics", "ReadPath" })
            Assert.Contains("ObjectsLook.Attempt(", File.ReadAllText(Path.Combine(Programs.Root, "clrhost", "src", "Ops", op + ".cs")));
    }

    [Variants]
    [MemberData(nameof(Zoos))]
    public void Damaged_memory_never_ends_in_a_crash(string variant)
    {
        // Microsoft's debugging DLL can go round for ever in damaged data, without a read that could end it. pry ends
        // the helper's process then. In here nothing can, and a lock of that DLL would hold all other tests as well.
        using var patience = new System.Threading.Timer(_ => Environment.FailFast(
            "Damaged_memory_never_ends_in_a_crash: a call did not return for a minute, most likely in Microsoft's debugging DLL"));
        RunningProgram program = programs[variant];
        (_, ulong[] pages) = Whole(program);
        JsonElement module;
        using (Helper helper = Open(program, new ProgramMemory(program)))
            module = helper.Rows("modules").First(m => TextOf(m, "name") == program.Manifest.GetProperty("module").GetString());
        ulong metadata = Convert.ToUInt64(TextOf(module, "metadata_va"), 16), size = module.GetProperty("metadata_size").GetUInt64();
        var random = new Random(7);
        for (int trial = 0; trial < 60; trial++)
        {
            var memory = new ProgramMemory(program);
            for (int i = 0; i < 40; i++)
            {
                ulong at = trial % 2 == 0 ? metadata + (ulong)random.NextInt64((long)size) : pages[random.Next(pages.Length)] + (uint)random.Next(PageCache.PageSize);
                if (program.Page(PageCache.PageOf(at)).Length == PageCache.PageSize)
                    Write(program, memory, at, (byte)random.Next(256));
            }
            using Helper helper = Open(program, memory);
            foreach ((string op, object args) in s_calls)
            {
                patience.Change(60_000, System.Threading.Timeout.Infinite);
                JsonElement answer = helper.Call(op, args);
                Assert.True(answer.GetProperty("ok").GetBoolean() || TextOf(answer, "kind") is not (null or "clr_helper_failed"),
                    $"trial {trial}: {op} {JsonSerializer.Serialize(args)}: {answer}");
            }
        }
    }

    /// <summary>Also the one before a gap that the garbage collector has left, which has a type without a base.</summary>
    [Variants]
    [MemberData(nameof(Zoos))]
    public void Every_object_that_is_listed_is_one(string variant)
    {
        RunningProgram program = programs[variant];
        using Helper helper = Open(program, new ProgramMemory(program));
        JsonElement[] all = helper.Call("find_objects", new { type = "System.Object", derived = true, count = 100_000 })
            .GetProperty("data").GetProperty("rows").EnumerateArray().ToArray();
        Assert.True(all.Length > 1000, $"only {all.Length} objects");
        var refused = new List<string>();
        for (int i = 0; i < all.Length; i += Math.Max(1, all.Length / 4000))
        {
            JsonElement data = DataOf(helper.Call("object", new { address = TextOf(all[i], "address"), count = 1 }));
            if (data.GetProperty("refusal").ValueKind != JsonValueKind.Null)
                refused.Add($"{all[i]}: {data.GetProperty("refusal")}");
        }
        Assert.True(refused.Count == 0, $"{refused.Count} are none:\n{string.Join("\n", refused.Take(5))}");
    }
}

/// <summary>What people write, and how types are called; no target is needed for this.</summary>
public sealed class ObjectsNamesTests
{
    [Theory]
    [InlineData("App.Main._x.Items[3].Name", "App|Main|_x|Items|[3]|Name")]
    [InlineData("A.B<System.Collections.Generic.List<int>, string>.C", "A|B<System.Collections.Generic.List<int>, string>|C")]
    [InlineData("A.Box`1[[System.Int32, mscorlib, Version=4.0.0.0]].Value[0]", "A|Box`1[[System.Int32, mscorlib, Version=4.0.0.0]]|Value|[0]")]
    [InlineData("A.<Title>k__BackingField", "A|<Title>k__BackingField")]
    [InlineData("A.<>c.<>9", "A|<>c|<>9")]
    [InlineData("A[ 1 , -2 ][0x10][\"a.b]\\\"c\"]['x']", "A|[1,-2]|[16]|\"a.b]\"c\"|\"x\"")]
    [InlineData("A.B[*]", "A|B|*")]
    public void A_path_is_taken_apart(string text, string steps) => Assert.Equal(steps, string.Join("|", ObjectsPath.Parse(text).Steps
        .Select(s => s.Kind switch
        {
            StepKind.Name => s.Name, StepKind.Quoted => $"\"{s.Name}\"", StepKind.All => "*", _ => $"[{string.Join(",", s.Numbers)}]",
        })));

    [Fact]
    public void A_path_can_begin_at_an_object_or_name_a_module()
    {
        ObjectsPath path = ObjectsPath.Parse("@0x1A2b.Next[2]");
        Assert.Equal((0x1A2bUL, ".Next", "@0x1a2b.Next"), (path.Address, path.Steps[0].Text, path.UpTo(1)));
        path = ObjectsPath.Parse("My App.exe!A.B", p => p == "My App.exe");
        Assert.Equal(("My App.exe", "A", "My App.exe!A.B"), (path.Module, path.Steps[0].Name, path.UpTo(2)));
        Assert.Equal("", ObjectsPath.Parse("A.B[\"x!y\"]", p => p == "x").Module);
    }

    /// <summary>An application domain can be called anything, and an exclamation mark can be in the name of a type.</summary>
    [Theory]
    [InlineData("app.dll!A.B", "app.dll", "A.B", "")]
    [InlineData("one!two!A.B", "one!two", "A.B", "")]
    [InlineData("Odd!Name.B", "", "Odd!Name.B", "Odd")]
    [InlineData("nope.dll!A.B", "", "nope.dll!A.B", "nope.dll")]
    [InlineData("A.B[\"app.dll!x\"]", "", "A.B[\"app.dll!x\"]", "")]
    [InlineData("A.B", "", "A.B", "")]
    public void Only_what_is_there_can_be_a_place(string text, string place, string name, string unknown) =>
        Assert.Equal((place, name, unknown), ObjectsTypes.Split(text, p => p is "app.dll" or "one!two"));

    [Theory]
    [InlineData("")]
    [InlineData("   ")]
    [InlineData(".")]
    [InlineData("A.")]
    [InlineData("A..B")]
    [InlineData("A[")]
    [InlineData("A[]")]
    [InlineData("A[x]")]
    [InlineData("A[\"x]")]
    [InlineData("A[*].B")]
    [InlineData("A.B<int")]
    [InlineData("A.B`1[[x")]
    [InlineData("[0]")]
    [InlineData("@")]
    [InlineData("@0x")]
    [InlineData("@0x0")]
    [InlineData("@12")]
    [InlineData("@0x1x.A")]
    public void A_path_that_makes_no_sense_is_refused(string text) => Assert.Equal("bad_arg", Assert.Throws<OpException>(() => ObjectsPath.Parse(text)).Kind);

    [Fact]
    public void An_endless_path_is_refused()
    {
        Assert.Throws<OpException>(() => ObjectsPath.Parse(new string('a', 5000)));
        Assert.Throws<OpException>(() => ObjectsPath.Parse("A" + new string('.', 1) + string.Join('.', Enumerable.Repeat("b", 400))));
        Assert.Throws<OpException>(() => ObjectsPath.Parse("A" + new string('<', 4000)));
    }

    [Theory]
    [InlineData("Outer<System.Int32>+Nested<System.String>", "Outer<System.Int32>.Nested<System.String>", "Outer`1.Nested`1")]
    [InlineData("A.Box<int>", "A.Box<System.Int32>", "A.Box`1")]
    [InlineData("A.Pair<int[], List<string>>", "A.Pair<System.Int32[],List<System.String>>", "A.Pair`2")]
    [InlineData("A.Box`1[[System.Int32, mscorlib, Version=4.0.0.0]]", "A.Box<System.Int32>", "A.Box`1")]
    [InlineData("A.Two`2[[System.Int32, mscorlib],[B.Box`1[[System.String, mscorlib]], b]]", "A.Two<System.Int32,B.Box<System.String>>", "A.Two`2")]
    [InlineData("A+<>c__DisplayClass1_0", "A.<>c__DisplayClass1_0", "A.<>c__DisplayClass1_0")]
    [InlineData("A.Printer", "A.Printer", "A.Printer")]            // no 'int' in the middle of a word
    [InlineData("A.Trio<int[,], long, int[,,][]>", "A.Trio<System.Int32[,],System.Int64,System.Int32[,,][]>", "A.Trio`3")]
    [InlineData("A.Box`1[[System.Int32[,], mscorlib]]", "A.Box<System.Int32[,]>", "A.Box`1")]
    [InlineData("A.Comma\\,Type", "A.Comma,Type", "A.Comma,Type")]
    [InlineData("A.Comma,Type", "A.Comma,Type", "A.Comma,Type")]
    [InlineData("A.Box<A.Comma\\,Type>", "A.Box<A.Comma\\,Type>", "A.Box`1")]
    [InlineData("A.Plus\\+Type+In", "A.Plus.Type.In", "A.Plus.Type.In")]
    public void Names_have_one_form(string name, string key, string open)
    {
        Assert.Equal(key, ObjectsNames.Key(name));
        Assert.Equal(open, ObjectsNames.OpenKey(ObjectsNames.Key(name)));
    }

    [Theory]
    [InlineData("P<System.__Canon, System.Int32>", "P<System.String, System.Int32>", true)]
    [InlineData("P<System.__Canon, System.__Canon>", "P<System.String, System.Int32>", false)]      // its fields are elsewhere
    [InlineData("P<System.String, System.String>", "P<System.String, System.Int32>", false)]
    [InlineData("P<Q<System.__Canon>, System.Int32>", "P<Q<System.String>, System.Int32>", true)]
    [InlineData("P<System.__Canon>", "Q<System.String>", false)]
    [InlineData("P<System.String>", "P<System.__Canon>", false)]
    [InlineData(null, "P", false)]
    public void A_shared_type_stands_for_references_only(string? runtimes, string name, bool isSame) =>
        Assert.Equal(isSame, ObjectsNames.AreEqual(runtimes, name, n => n != "System.Int32"));

    [Fact]
    public void Arguments_go_into_the_types_around_them()
    {
        Assert.Equal("Outer<A>+Nested<B, C>", ObjectsNames.Close("Outer`1+Nested`2", ["A", "B", "C"]));
        Assert.Equal(["A", "B<C, D>"], ObjectsNames.ArgumentsOf("X<A>+Y<B<C, D>>"));
        Assert.Equal(["System.Int32[,]", "B", "C[,,][]"], ObjectsNames.ArgumentsOf("X<System.Int32[,], B, C[,,][]>"));
        Assert.Equal(["A\\,B", "C"], ObjectsNames.ArgumentsOf("X<A\\,B, C>"));
        Assert.Empty(ObjectsNames.ArgumentsOf("X<A>[]"));
        Assert.Empty(ObjectsNames.ArgumentsOf("X+<>c"));
    }

    [Theory]
    [InlineData("A.Box`1", "A.Box<System.Int32>", true)]
    [InlineData("A.Box<System.Int32>", "A.Box<System.Int32>", true)]
    [InlineData("A.Box`1", "A.Box<System.Int32>[]", false)]
    [InlineData("A.Box`2", "A.Box<System.Int32>", false)]
    [InlineData("A.Box`1", null, false)]
    public void An_open_name_means_each_that_was_made_of_it(string wanted, string? runtimes, bool isMeant) =>
        Assert.Equal(isMeant, ObjectsNames.IsMeant(ObjectsNames.Key(wanted), runtimes));
}

/// <summary>
/// How where= compares. Every value has to fit the way in which this program itself writes it, nothing else may fit,
/// and what can never fit is told.
/// </summary>
public sealed class ObjectsWantedTests
{
    private static Found Of(object value) => value switch
    {
        bool => new Found { Kind = "bool", Value = value },
        double.PositiveInfinity => new Found { Kind = "number", Value = "Infinity" },       // so ObjectsValues has it
        char letter => new Found { Kind = "char", Value = letter.ToString() }.With("code", (int)letter),
        string text => new Found { Kind = Found.Text, Value = Encoding.UTF8.GetString(Encoding.UTF8.GetBytes(text)), Raw = text, Address = 8 }.With("length", text.Length),
        decimal money => new Found { Kind = "decimal", Value = money.ToString(System.Globalization.CultureInfo.InvariantCulture) },
        Guid id => new Found { Kind = "guid", Value = id.ToString("D") },
        TimeSpan span => new Found { Kind = "timespan", Value = span.ToString("c") },
        DateTime time => new Found { Kind = "datetime", Value = time.ToString("yyyy-MM-ddTHH:mm:ss.FFFFFFFK", System.Globalization.CultureInfo.InvariantCulture) },
        DateTimeOffset time => new Found { Kind = "datetime", Value = time.ToString("yyyy-MM-ddTHH:mm:ss.FFFFFFFzzz", System.Globalization.CultureInfo.InvariantCulture) },
        _ => new Found { Kind = "number", Value = value },
    };

    private static void Check(object value, string json, string fit)
    {
        Fit got = new ObjectsWanted(JsonDocument.Parse(json).RootElement).Compare(Of(value), null!, out string why);
        Assert.True(fit == got.ToString(), $"{value} ({value.GetType().Name}) and {json}: {got}, not {fit}");
        Assert.True(got != Fit.Never || why != "");
    }

    [Theory]
    [InlineData(5, "5", "Yes")]
    [InlineData(5, "5.0", "Yes")]
    [InlineData(5, "0.5e1", "Yes")]
    [InlineData(5, "\"5\"", "Yes")]
    [InlineData(5, "\"0x5\"", "Yes")]
    [InlineData(5, "6", "No")]
    [InlineData(5, "5.5", "Never")]
    [InlineData(5, "\"five\"", "Never")]
    [InlineData(5, "true", "Never")]
    [InlineData(5, "null", "Never")]
    [InlineData(5, "3000000000", "Never")]
    [InlineData((byte)5, "300", "Never")]
    [InlineData((byte)5, "-1", "Never")]
    [InlineData((1L << 53) + 1, "9007199254740993", "Yes")]
    [InlineData((1L << 53) + 1, "9007199254740992", "No")]
    [InlineData((1L << 53) + 1, "\"0x20000000000001\"", "Yes")]
    [InlineData(long.MinValue, "\"-0x8000000000000000\"", "Yes")]
    [InlineData(ulong.MaxValue, "\"0xFFFFFFFFFFFFFFFF\"", "Yes")]
    [InlineData(ulong.MaxValue, "\"0x1FFFFFFFFFFFFFFFF\"", "Never")]
    [InlineData(5, "\"0x\"", "Never")]
    [InlineData(5, "\" 5\"", "Never")]
    [InlineData(5, "1e999999999", "Never")]
    [InlineData(0.7, "0.7", "Yes")]
    [InlineData(0.7f, "0.7", "Yes")]
    [InlineData(0.7f, "0.699999988079071", "Yes")]
    [InlineData(0.7, "\"0.7\"", "Yes")]
    [InlineData(0.7, "0.70001", "No")]
    [InlineData(1e300, "1e300", "Yes")]
    [InlineData(9007199254740992.0, "9007199254740993", "No")]          // the next double is that far away
    [InlineData(16777216f, "16777217", "No")]
    [InlineData(-0.0, "0", "Yes")]
    [InlineData(double.PositiveInfinity, "1", "No")]
    [InlineData(double.PositiveInfinity, "\"Infinity\"", "Yes")]
    [InlineData(double.PositiveInfinity, "\"much\"", "Never")]
    [InlineData(1.0, "\"NaN\"", "No")]
    [InlineData(1.0, "\"nan\"", "Never")]
    [InlineData('b', "\"b\"", "Yes")]
    [InlineData('b', "\"B\"", "No")]
    [InlineData('b', "98", "Yes")]
    [InlineData('5', "5", "No")]
    [InlineData('b', "\"bb\"", "Never")]
    [InlineData('\ud800', "\"\\ufffd\"", "No")]
    [InlineData(true, "true", "Yes")]
    [InlineData(true, "\"true\"", "Yes")]
    [InlineData(true, "\"True\"", "Never")]
    [InlineData(true, "1", "Never")]
    [InlineData("abc", "\"abc\"", "Yes")]
    [InlineData("abc", "\"ABC\"", "No")]
    [InlineData("abc", "\"ab\"", "No")]
    [InlineData("end\ud800", "\"end\\ufffd\"", "No")]
    [InlineData("end\ufffd", "\"end\\ufffd\"", "Yes")]
    [InlineData("5", "5", "Never")]
    [InlineData("", "null", "No")]
    public void Simple_values(object value, string wanted, string fit) => Check(value, wanted, fit);

    [Fact]
    public void Values_made_of_parts()
    {
        Check(7.70m, "7.7", "Yes");
        Check(7.70m, "\"7.7\"", "Yes");
        Check(7.70m, "\"7.70\"", "Yes");
        Check(7.70m, "7.71", "No");
        Check(decimal.MaxValue, "\"79228162514264337593543950335\"", "Yes");
        Check(decimal.MaxValue, "\"79228162514264337593543950335.1\"", "No");
        Check(7.70m, "\"much\"", "Never");

        var id = new Guid("01234567-89ab-cdef-0123-456789abcdef");
        Check(id, "\"01234567-89ab-cdef-0123-456789abcdef\"", "Yes");
        Check(id, "\"{01234567-89AB-CDEF-0123-456789ABCDEF}\"", "Yes");
        Check(id, "\"01234567\"", "Never");

        Check(TimeSpan.FromSeconds(90), "\"00:01:30\"", "Yes");
        Check(TimeSpan.FromSeconds(90.5), "\"00:01:30.5\"", "Yes");
        Check(TimeSpan.FromDays(5), "\"5\"", "Never");                   // .NET itself takes that for days
        Check(TimeSpan.FromDays(5), "5", "Never");

        var time = new DateTime(2026, 1, 31, 12, 30, 0);
        Check(time, "\"2026-01-31T12:30:00\"", "Yes");
        Check(time, "\"2026-01-31 12:30\"", "Yes");
        Check(time, "\"2026-01-31\"", "No");
        Check(time.Date, "\"2026-01-31\"", "Yes");
        Check(time, "\"2026-01-31T12:30:00Z\"", "Other");                // whether it is that moment is not known, but the next one may have a zone
        Check(time, "\"2026-01-31T12:30:00+99:99\"", "Never");
        Check(time, "\"31.01.2026\"", "Never");
        Check(time, "\"2026-02-31\"", "Never");
        Check(DateTime.SpecifyKind(time, DateTimeKind.Utc), "\"2026-01-31T12:30:00Z\"", "Yes");
        Check(DateTime.SpecifyKind(time, DateTimeKind.Utc), "\"2026-01-31T14:30:00+02:00\"", "Yes");
        Check(DateTime.SpecifyKind(time, DateTimeKind.Utc), "\"2026-01-31T12:30:00\"", "Yes");
        var there = new DateTimeOffset(time, TimeSpan.FromHours(-2));
        Check(there, "\"2026-01-31T12:30:00-02:00\"", "Yes");
        Check(there, "\"2026-01-31T14:30:00Z\"", "Yes");
        Check(there, "\"2026-01-31T12:30:00\"", "Yes");
        Check(there, "\"2026-01-31T12:30:00+02:00\"", "No");
    }

    [Fact]
    public void What_is_not_known_is_no_mismatch()
    {
        var wanted = new ObjectsWanted(JsonDocument.Parse("\"abc\"").RootElement);
        Assert.Equal(Fit.Unknown, wanted.Compare(ObjectsValues.Missing(null, "why"), null!, out _));
        Assert.Equal(Fit.Unknown, wanted.Compare(new Found { Kind = Found.InWindow }, null!, out _));
        Assert.Equal(Fit.Unknown, wanted.Compare(new Found { Kind = Found.Text, Value = "ab" }.With("length", 3), null!, out _));
        Assert.Equal(Fit.No, wanted.Compare(new Found { Kind = Found.Text, Value = "xb" }.With("length", 3), null!, out _));
        Assert.Equal(Fit.Null, wanted.Compare(new Found { Kind = Found.Null }, null!, out _));
        var none = new ObjectsWanted(JsonDocument.Parse("null").RootElement);
        Assert.Equal(Fit.Yes, none.Compare(new Found { Kind = Found.Null }, null!, out _));
        Assert.Equal(Fit.No, none.Compare(new Found { Kind = "number", Value = 5, MayBeNull = true }, null!, out _));
        Assert.Equal("bad_arg", Assert.Throws<OpException>(() => new ObjectsWanted(JsonDocument.Parse("\"a\\ud800\"").RootElement)).Kind);
    }

    /// <summary>A JSON reader may round a whole number, and it tells one from a fraction by the point.</summary>
    [Theory]
    [InlineData(9007199254740992.0, "9007199254740992.0")]
    [InlineData(-0.0, "-0.0")]
    [InlineData(2f, "2.0")]
    [InlineData(1e300, "1E+300")]
    [InlineData(0.5, "0.5")]
    public void A_number_with_a_fraction_has_a_point(object value, string json) => Assert.Equal(json, Encoding.UTF8.GetString(Json.Write(Real.Of(value))));
}
