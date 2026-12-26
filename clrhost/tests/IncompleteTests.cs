using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Text.Json;
using System.Threading;
using Microsoft.Diagnostics.Runtime;
using Xunit;

namespace Pry.ClrHost.Tests;

/// <summary>
/// The promise of the helper: an answer without holes and without a stop is the whole truth. So it is compared
/// with the answer to the same call on the same memory with nothing missing.
/// </summary>
[Collection(OnPrograms.Name)]
public sealed class IncompleteTests(RunningPrograms programs)
{
    private static readonly string[] s_ops = ["modules", "threads", "stack", "method_at", "heap_stat"];

    /// <summary>Where a made-up name could stand.</summary>
    private static readonly string[] s_names =
        ["name", "assembly", "app_domain", "pdb", "type", "module", "method", "signature", "token", "flavor", "version"];

    private static readonly Dictionary<string, string[]> s_keys = new()
    {
        ["open"] = ["base"],
        ["modules"] = ["metadata_va"],
        ["threads"] = ["tid"],
        ["stack"] = ["tid", "kind", "ip", "sp"],
        ["method_at"] = ["address"],
        ["heap_stat"] = ["method_table"],
    };

    /// <summary>These are what was found so far, or depend on it: the hole tells that there may be more.</summary>
    private static readonly string[] s_counted = ["count", "bytes", "frame", "index", "status", "reason", "dac"];

    public static TheoryData<string> Variants => [.. Programs.Variants];

    private static object Args(RunningProgram program, string op) => op == "method_at"
        ? new { addresses = CodeOf(program) } : op == "stack" ? new { max_frames = 200 } : new { };

    private static string[] CodeOf(RunningProgram program) => program.Manifest.GetProperty("threads").EnumerateArray()
        .Select(t => t.GetProperty("code_address").GetString()!).ToArray();

    private static ulong BaseOf(RunningProgram program, string module) => Convert.ToUInt64(JsonSerializer.SerializeToElement(program.LiveArgs())
        .GetProperty("modules").EnumerateArray().Single(m => m.GetProperty("name").GetString() == module).GetProperty("base").GetString(), 16);

    /// <summary>The pages with the metadata of the test program itself.</summary>
    private static HashSet<ulong> MetadataOf(RunningProgram program, Helper helper)
    {
        JsonElement module = helper.Rows("modules").Single(m => TextOf(m, "name") == program.Manifest.GetProperty("module").GetString());
        ulong metadata = Convert.ToUInt64(TextOf(module, "metadata_va"), 16);
        var pages = new HashSet<ulong>();
        for (ulong page = PageCache.PageOf(metadata); page < metadata + module.GetProperty("metadata_size").GetUInt64(); page += PageCache.PageSize)
            pages.Add(page);
        return pages;
    }

    private static ulong PointerAt(RunningProgram program, ulong address)
    {
        byte[] page = program.Page(PageCache.PageOf(address));
        int at = (int)(address - PageCache.PageOf(address));
        return at + nint.Size > page.Length ? 0 : nint.Size == 8 ? BitConverter.ToUInt64(page, at) : BitConverter.ToUInt32(page, at);
    }

    private static string DataOf(JsonElement answer) => answer.GetProperty("data").GetRawText();

    private static (Dictionary<string, string> Answers, ulong[] Pages) Whole(RunningProgram program)
    {
        var memory = new ProgramMemory(program);
        using var helper = new Helper(memory);
        JsonElement open = helper.Call("open", program.LiveArgs());
        Assert.True(Helper.IsComplete(open), open.ToString());
        var answers = new Dictionary<string, string> { ["open"] = DataOf(open) };
        foreach (string op in s_ops)
        {
            JsonElement answer = helper.Call(op, Args(program, op));
            Assert.True(Helper.IsComplete(answer), $"{op}: {answer.GetRawText()[..200]} ... {answer.GetRawText()[^60..]}");
            answers[op] = DataOf(answer);
        }
        return (answers, memory.Served.Order().ToArray());
    }

    /// <summary>What even an incomplete answer must not claim.</summary>
    private static void AssertNoFalseClaim(string op, JsonElement answer, string whole, string where)
    {
        if (!answer.GetProperty("ok").GetBoolean())
        {
            Assert.NotEqual("", answer.GetProperty("error").GetString());
            return;
        }
        if (Helper.IsComplete(answer))
            Assert.True(whole == DataOf(answer), $"{where}: {op} claims to be complete and is not");
        // Whatever it does say is right: a field that could not be read is null.
        string list = op == "open" ? "runtimes" : "rows";
        JsonElement[] expected = JsonDocument.Parse(whole).RootElement.GetProperty(list).EnumerateArray().ToArray();
        JsonElement[] rows = answer.GetProperty("data").GetProperty(list).EnumerateArray().ToArray();
        ILookup<string, JsonElement> known = expected.ToLookup(r => KeyOf(op, r));
        foreach (JsonElement row in rows)
        {
            // A row for objects whose type could not be read would have a size that nobody measured.
            Assert.False(op == "heap_stat" && TextOf(row, "method_table") is null, $"{where}: {row}");
            if (known.Contains(KeyOf(op, row)))
                Assert.True(known[KeyOf(op, row)].Any(right => SaysNoMore(row, right)), $"{where}: something is wrong in {row}");
            else
                Assert.True(op is "stack" || HasNoKey(op, row), $"{where}: {op} makes up {row}");
        }
        foreach (string column in s_names)
        {
            HashSet<string?> names = expected.Select(r => TextOf(r, column)).ToHashSet();
            foreach (JsonElement row in rows)
                Assert.True(IsKnown(TextOf(row, column), names), $"{where}: {op} has {row}");
        }
        if (op != "method_at")
            return;
        Assert.Equal(expected.Length, rows.Length);
        foreach ((JsonElement row, JsonElement right) in rows.Zip(expected))
        {
            Assert.NotEqual("not_managed", row.GetProperty("status").GetString());
            Assert.True(TextOf(row, "method") is null || TextOf(row, "method") == TextOf(right, "method"), $"{where}: {row}");
        }
    }

    /// <summary>What tells the rows of an op apart. The rest of a stack depends on the registers of the frame before.</summary>
    private static string KeyOf(string op, JsonElement row) => string.Join(" ", s_keys[op].Select(k => row.GetProperty(k).ToString()));

    private static bool HasNoKey(string op, JsonElement row) => s_keys[op].All(k => row.GetProperty(k).ValueKind == JsonValueKind.Null);

    /// <summary>A frame of the runtime may lack the method that follows its name, and a method its parameters.</summary>
    private static bool IsKnown(string? name, HashSet<string?> known) => name is null || known.Contains(name)
        || (!name.Contains('(') && known.Any(k => k is not null && k.StartsWith(name + "(", StringComparison.Ordinal)))
        || (name[0] == '[' && known.Any(k => k is not null && k.StartsWith(name + " (", StringComparison.Ordinal)));

    /// <summary>Whether every field is either missing or the same.</summary>
    private static bool SaysNoMore(JsonElement value, JsonElement right)
    {
        if (value.ValueKind == JsonValueKind.Object && right.ValueKind == JsonValueKind.Object)
            return value.EnumerateObject().All(f => s_counted.Contains(f.Name)
                || (right.TryGetProperty(f.Name, out JsonElement same) ? SaysNoMore(f.Value, same) : IsLeftOut(f, right)));
        return value.ValueKind == JsonValueKind.Null || value.GetRawText() == right.GetRawText()
            || (value.ValueKind == JsonValueKind.String && right.ValueKind == JsonValueKind.String
                && IsKnown(value.GetString(), [right.GetString()]));
    }

    /// <summary>
    /// A row of modules has the name of the assembly only when the name of the module does not tell it already. It has null
    /// when it cannot be read, and the name when that of the module cannot be read. A row of open has "started" only when the
    /// runtime is not seen running; for one that runs, that can only be null.
    /// </summary>
    private static bool IsLeftOut(JsonProperty field, JsonElement right) => field.Name == "started" ? field.Value.ValueKind == JsonValueKind.Null
        : field.Name == "assembly_name"
        && (field.Value.ValueKind == JsonValueKind.Null || field.Value.GetString() == Path.GetFileNameWithoutExtension(TextOf(right, "name")));

    private static string? TextOf(JsonElement row, string column) =>
        row.TryGetProperty(column, out JsonElement value) && value.ValueKind == JsonValueKind.String ? value.GetString() : null;

    [Variants]
    [MemberData(nameof(Variants))]
    public void With_refused_pages_no_answer_claims_to_be_complete(string variant)
    {
        RunningProgram program = programs[variant];
        (Dictionary<string, string> whole, ulong[] pages) = Whole(program);
        var random = new Random(20261225);
        int harmed = 0;

        for (int trial = 0; trial < 60; trial++)
        {
            int count = trial % 3 == 0 ? 1 : trial % 3 == 1 ? 5 : pages.Length / 10;
            var memory = new ProgramMemory(program)
            {
                Refused = Enumerable.Range(0, count).Select(_ => pages[random.Next(pages.Length)]).ToHashSet(),
            };
            string where = $"trial {trial}, {count} pages refused";
            using var helper = new Helper(memory);
            JsonElement open = helper.Call("open", program.LiveArgs());
            AssertNoFalseClaim("open", open, whole["open"], where);
            foreach (string op in s_ops)
            {
                JsonElement answer = helper.Call(op, Args(program, op));
                AssertNoFalseClaim(op, answer, whole[op], where);
                harmed += Helper.IsComplete(answer) ? 0 : 1;
            }
        }
        Assert.True(harmed > 60, $"only {harmed} answers were harmed: this tests nothing");
    }

    [Variants]
    [MemberData(nameof(Variants))]
    public void After_a_stop_no_answer_claims_to_be_complete_and_the_next_one_is_whole(string variant)
    {
        RunningProgram program = programs[variant];
        (Dictionary<string, string> whole, _) = Whole(program);
        foreach (string op in s_ops)
        {
            for (int budget = 0; ; budget = budget * 5 / 4 + 1)
            {
                var memory = new ProgramMemory(program);
                using var helper = new Helper(memory);
                helper.Rows("open", program.LiveArgs(), "runtimes");
                Assert.True(helper.Call("refresh", program.LiveArgs()).GetProperty("ok").GetBoolean());

                memory.Budget = budget;
                JsonElement answer = helper.Call(op, Args(program, op));
                bool stopped = memory.Budget < 0;
                AssertNoFalseClaim(op, answer, whole[op], $"after {budget} reads");
                Assert.Equal(stopped ? "read_budget" : "", answer.GetProperty("stop").GetString());

                // pry asks again with a larger budget
                memory.Budget = int.MaxValue;
                helper.Call("refresh", program.LiveArgs());
                JsonElement again = helper.Call(op, Args(program, op));
                Assert.True(Helper.IsComplete(again), $"{op} after {budget} reads: {again.GetRawText()[^200..]}");
                Assert.True(whole[op] == DataOf(again), $"{op}: wrong in the call after one that stopped after {budget} reads");
                if (!stopped)
                    break;
            }
        }
    }

    [Variants]
    [MemberData(nameof(Variants))]
    public void An_open_that_is_stopped_does_not_say_that_there_is_no_runtime(string variant)
    {
        RunningProgram program = programs[variant];
        for (int budget = 0; ; budget++)
        {
            var memory = new ProgramMemory(program) { Budget = budget };
            using var helper = new Helper(memory);
            JsonElement answer = helper.Call("open", program.LiveArgs());

            Assert.True(answer.GetProperty("ok").GetBoolean(), answer.ToString());
            if (memory.Budget >= 0)
                break;
            Assert.Equal("read_budget", answer.GetProperty("stop").GetString());
        }
    }

    [Variants]
    [MemberData(nameof(Variants))]
    public void Every_address_is_judged_by_itself(string variant)
    {
        RunningProgram program = programs[variant];
        ulong[] code = [Convert.ToUInt64(CodeOf(program)[0], 16), 0];
        using (var whole = new Helper(new ProgramMemory(program)))
        {
            // a method of the framework, far away from those of the program
            whole.Rows("open", program.LiveArgs(), "runtimes");
            code[1] = Convert.ToUInt64(TextOf(whole.Rows("stack").First(f => TextOf(f, "kind") == "managed"
                && TextOf(f, "module") is "mscorlib.dll" or "System.Private.CoreLib.dll"), "ip"), 16);
        }
        ulong native = BaseOf(program, "ntdll.dll") + 0x1800;
        var memory = new ProgramMemory(program);
        using var helper = new Helper(memory);
        helper.Rows("open", program.LiveArgs(), "runtimes");
        string[] asked = new[] { native + 0x2000, code[0], 0x10UL, code[1] }.Select(Text.Hex).ToArray();
        // what leads to the second method, but not to the first
        helper.Rows("method_at", new { addresses = asked[..3] });
        HashSet<ulong> first = [.. memory.Served];
        helper.Rows("method_at", new { addresses = asked[3..] });
        memory.Refused.UnionWith(memory.Served.Except(first));
        Assert.NotEmpty(memory.Refused);
        helper.Call("refresh", program.LiveArgs());

        JsonElement answer = helper.Call("method_at", new { addresses = asked });

        JsonElement[] rows = answer.GetProperty("data").GetProperty("rows").EnumerateArray().ToArray();
        Assert.Equal(["not_managed", "method", "not_managed"], rows[..3].Select(r => TextOf(r, "status")!));
        Assert.True(rows[3].GetProperty("status").GetString() == "unknown" || TextOf(rows[3], "signature") is null, rows[3].ToString());
        Assert.Equal("", answer.GetProperty("stop").GetString());
        Assert.NotEqual(0, answer.GetProperty("holes").GetInt32());

        // after a stop nothing more is looked up
        helper.Call("refresh", program.LiveArgs());
        memory.Budget = 0;
        answer = helper.Call("method_at", new { addresses = asked });
        Assert.All(answer.GetProperty("data").GetProperty("rows").EnumerateArray(), r => Assert.Equal("unknown", TextOf(r, "status")));
        Assert.Equal("read_budget", answer.GetProperty("stop").GetString());
    }

    [Variants]
    [MemberData(nameof(Variants))]
    public void The_heap_tells_what_it_leaves_out_and_what_it_does_not_know(string variant)
    {
        RunningProgram program = programs[variant];
        var memory = new ProgramMemory(program);
        using var helper = new Helper(memory);
        helper.Rows("open", program.LiveArgs(), "runtimes");
        JsonElement all = helper.Call("heap_stat").GetProperty("data"), few = helper.Call("heap_stat", new { top = 5, min_count = 2 }).GetProperty("data");
        JsonElement[] rows = all.GetProperty("rows").EnumerateArray().ToArray();

        Assert.Equal(0, all.GetProperty("omitted_types").GetInt32());
        Assert.Equal(5, few.GetProperty("rows").GetArrayLength());
        Assert.Equal(rows.Count(r => r.GetProperty("count").GetInt32() >= 2) - 5, few.GetProperty("omitted_types").GetInt32());
        Assert.Equal((0, rows.Count(r => r.GetProperty("count").GetInt32() < 2)),
                     (all.GetProperty("types_below_min_count").GetInt32(), few.GetProperty("types_below_min_count").GetInt32()));
        foreach (string total in (string[])["objects", "bytes", "segments"])
            Assert.Equal(all.GetProperty(total).GetRawText(), few.GetProperty(total).GetRawText());

        helper.Call("refresh", program.LiveArgs());
        memory.Budget = 0;
        JsonElement nothing = helper.Call("heap_stat");
        Assert.Equal("read_budget", nothing.GetProperty("stop").GetString());
        foreach (string total in (string[])["objects", "bytes", "segments"])
            Assert.Equal(JsonValueKind.Null, nothing.GetProperty("data").GetProperty(total).ValueKind);
        Assert.Equal(0, nothing.GetProperty("data").GetProperty("omitted_types").GetInt32());
    }

    [Variants]
    [MemberData(nameof(Variants))]
    public void A_type_without_a_name_keeps_its_objects(string variant)
    {
        RunningProgram program = programs[variant];
        using var whole = new Helper(new ProgramMemory(program));
        whole.Rows("open", program.LiveArgs(), "runtimes");
        JsonElement widget = whole.Rows("heap_stat").Single(r => TextOf(r, "type") == "Pry.Fixture.Widget");
        var memory = new ProgramMemory(program) { Refused = MetadataOf(program, whole) };
        using var helper = new Helper(memory);
        helper.Call("open", program.LiveArgs());

        JsonElement answer = helper.Call("heap_stat");

        JsonElement same = answer.GetProperty("data").GetProperty("rows").EnumerateArray()
            .Single(r => TextOf(r, "method_table") == TextOf(widget, "method_table"));
        Assert.Null(TextOf(same, "type"));
        Assert.Equal((widget.GetProperty("count").GetInt32(), widget.GetProperty("bytes").GetInt32()),
                     (same.GetProperty("count").GetInt32(), same.GetProperty("bytes").GetInt32()));
        Assert.NotEqual(0, answer.GetProperty("holes").GetInt32());
    }

    [Variants]
    [MemberData(nameof(Variants))]
    public void A_cancelled_call_says_so(string variant)
    {
        RunningProgram program = programs[variant];
        using var helper = new Helper(new ProgramMemory(program));
        helper.Rows("open", program.LiveArgs(), "runtimes");
        helper.Call("refresh", program.LiveArgs());

        JsonElement answer = helper.Call("heap_stat", null, new CancellationToken(canceled: true));

        Assert.Equal("cancelled", answer.GetProperty("stop").GetString());
    }

    [Variants]
    [MemberData(nameof(Variants))]
    public void Without_registers_a_stack_is_incomplete(string variant)
    {
        RunningProgram program = programs[variant];
        using var helper = new Helper(new ProgramMemory(program));
        helper.Rows("open", program.LiveArgs(), "runtimes");
        JsonElement args = JsonSerializer.SerializeToElement(program.LiveArgs());
        var threads = args.GetProperty("threads").EnumerateArray().Select(t => new { tid = t.GetProperty("tid").GetInt32(), regs = new { } });
        helper.Call("refresh", new { modules = args.GetProperty("modules"), threads });

        JsonElement answer = helper.Call("stack");

        Assert.True(answer.GetProperty("ok").GetBoolean());
        Assert.True(answer.GetProperty("holes").GetInt32() >= 3, answer.ToString());
    }

    /// <summary>"Call again" has to be true: what was refused once is asked for again after a refresh.</summary>
    [Variants]
    [MemberData(nameof(Variants))]
    public void Refused_metadata_is_a_gap_of_its_own_and_a_refresh_forgets_it(string variant)
    {
        RunningProgram program = programs[variant];
        using var whole = new Helper(new ProgramMemory(program));
        whole.Rows("open", program.LiveArgs(), "runtimes");
        HashSet<ulong> metadata = MetadataOf(program, whole);
        var memory = new ProgramMemory(program) { Refused = [.. metadata] };
        using var helper = new Helper(memory);
        helper.Call("open", program.LiveArgs());
        foreach (string op in (string[])["heap_stat", "stack"])
        {
            memory.Refused.UnionWith(metadata);
            helper.Call("refresh", program.LiveArgs());
            JsonElement answer = helper.Call(op, Args(program, op));
            Assert.True(answer.GetProperty("gaps").TryGetProperty("metadata", out JsonElement count) && count.GetInt32() > 0, $"{op}: {answer.GetProperty("gaps")}");
            Assert.NotEqual(DataOf(whole.Call(op, Args(program, op))), DataOf(answer));

            memory.Refused.Clear();
            Assert.True(Helper.IsComplete(helper.Call("refresh", program.LiveArgs())));
            answer = helper.Call(op, Args(program, op));
            Assert.True(Helper.IsComplete(answer), $"{op}: {answer.GetProperty("gaps")}");
            Assert.Equal(DataOf(whole.Call(op, Args(program, op))), DataOf(answer));
        }
    }

    /// <summary>
    /// The debugging DLL takes the bytes at an address for pointers and follows them. Where no method can be,
    /// it says nothing that such an address is refused, and calling again would never help.
    /// </summary>
    [Variants]
    [MemberData(nameof(Variants))]
    public void An_address_outside_of_all_managed_memory_is_not_managed_whatever_is_there(string variant)
    {
        RunningProgram program = programs[variant];
        ulong native = BaseOf(program, "ntdll.dll") + 0x1000;
        var memory = new ProgramMemory(program) { Refused = [PageCache.PageOf(native + 0x3000)] };
        using var helper = new Helper(memory);
        helper.Rows("open", program.LiveArgs(), "runtimes");

        // plain code, a page of it that is refused, and places where there is nothing at all
        ulong[] asked = [.. Enumerable.Range(0, 900).Select(i => native + (ulong)i * 0x11), native + 0x3008, 0x10, 0x7F00_0000, 0x1_0000_0000];
        JsonElement[] rows = helper.Rows("method_at", new { addresses = asked.Select(Text.Hex) });

        Assert.All(rows, r => Assert.Equal("not_managed", TextOf(r, "status")));
    }

    /// <summary>A method made at run time has no type and is in no assembly. That is known, and nothing is missing.</summary>
    [Variants]
    [MemberData(nameof(Variants))]
    public void A_dynamic_method_has_no_type_and_says_why(string variant)
    {
        RunningProgram program = programs[variant];
        using var helper = new Helper(new ProgramMemory(program));
        helper.Rows("open", program.LiveArgs(), "runtimes");
        string ip = TextOf(helper.Rows("stack", new { max_frames = 200 })
            .First(f => TextOf(f, "method")?.StartsWith("DynamicClass.PryFixtureDynamic(", StringComparison.Ordinal) == true), "ip")!;

        JsonElement row = helper.Rows("method_at", new { addresses = new[] { ip } }).Single();

        Assert.Equal(("method", "dynamic"), (TextOf(row, "status"), TextOf(row, "kind")));
        Assert.Equal("DynamicClass.PryFixtureDynamic(Pry.Fixture.Parked)", TextOf(row, "signature"));
        Assert.True(TextOf(row, "type") is null or "(dynamicClass)", row.ToString());
        // a method from an assembly has no such mark
        row = helper.Rows("method_at", new { addresses = CodeOf(program)[..1] }).Single();
        Assert.False(row.TryGetProperty("kind", out _), row.ToString());
    }

    /// <summary>The sum of the reasons is the number of holes, whatever is missing.</summary>
    [Variants]
    [MemberData(nameof(Variants))]
    public void Every_hole_has_a_reason(string variant)
    {
        RunningProgram program = programs[variant];
        (_, ulong[] pages) = Whole(program);
        var random = new Random(7);
        string[] reasons = Enum.GetNames<Gap>().Select(g => g.ToLowerInvariant()).ToArray();
        for (int trial = 0; trial < 20; trial++)
        {
            var memory = new ProgramMemory(program) { Refused = random.GetItems(pages, 1 + trial * 5).ToHashSet(), Budget = trial % 4 == 3 ? 40 : int.MaxValue };
            using var helper = new Helper(memory);
            foreach ((string op, object args) in s_ops.Select(op => (op, Args(program, op))).Prepend(("open", program.LiveArgs())))
            {
                JsonElement answer = helper.Call(op, args);
                if (!answer.GetProperty("ok").GetBoolean())
                    continue;
                JsonProperty[] gaps = answer.GetProperty("gaps").EnumerateObject().ToArray();
                Assert.Equal(answer.GetProperty("holes").GetInt32(), gaps.Sum(g => g.Value.GetInt32()));
                Assert.All(gaps, g => Assert.True(reasons.Contains(g.Name) && g.Value.GetInt32() > 0, g.ToString()));
            }
        }
    }

    /// <summary>Passes everything on and notes where a number was read that is zero.</summary>
    private sealed class NotingReader(RemoteReader reader) : TargetReader
    {
        public HashSet<ulong> Zeros { get; } = [];

        public override string DisplayName => reader.DisplayName;

        public override System.Runtime.InteropServices.Architecture Architecture => reader.Architecture;

        public override int ProcessId => reader.ProcessId;

        public override IEnumerable<uint> EnumerateOSThreadIds() => reader.EnumerateOSThreadIds();

        protected override ulong FindTeb(uint osThreadId) => reader.GetThreadTeb(osThreadId);

        protected override IEnumerable<TargetModule> ListModules() => reader.EnumerateModules().Select(m => new TargetModule(m.ImageBase, m.FileName));

        protected override bool TryGetContext(uint threadId, Span<byte> context) => reader.GetThreadContext(threadId, 0, context);

        protected override int ReadPrefix(ulong address, Span<byte> buffer)
        {
            int got = reader.Read(address, buffer);
            if (buffer.Length == 4 && got == 4 && !buffer.ContainsAnyExcept((byte)0))
                Zeros.Add(address);
            return got;
        }
    }

    private static bool CanWalkHeap(ProgramMemory memory, RunningProgram program, HashSet<ulong>? zeros)
    {
        JsonElement args = JsonSerializer.SerializeToElement(program.LiveArgs());
        TargetModule[] modules = args.GetProperty("modules").EnumerateArray()
            .Select(m => new TargetModule(Convert.ToUInt64(m.GetProperty("base").GetString(), 16), m.GetProperty("name").GetString()!)).ToArray();
        var reader = new NotingReader(Readers.Open(memory, modules));
        using var target = new DataTarget(reader, new DataTargetOptions { Limits = TargetReader.Limits });
        using ClrRuntime runtime = target.ClrVersions.Single().CreateRuntime(Programs.Dac(program.Variant));
        reader.Zeros.Clear();
        bool can = runtime.Heap.CanWalkHeap;
        zeros?.UnionWith(reader.Zeros);
        return can;
    }

    /// <summary>
    /// The runtime counts who is changing the heap right now. The test looks for that number among all that are
    /// read to answer the question, and sets it.
    /// </summary>
    [Variants]
    [MemberData(nameof(Variants))]
    public void A_running_garbage_collection_is_the_reason_and_the_only_one(string variant)
    {
        RunningProgram program = programs[variant];
        var zeros = new HashSet<ulong>();
        Assert.True(CanWalkHeap(new ProgramMemory(program), program, zeros));
        ProgramMemory? collecting = null;
        foreach (ulong address in zeros)
        {
            var memory = new ProgramMemory(program);
            ulong page = PageCache.PageOf(address);
            memory.Changed[page] = (byte[])program.Page(page).Clone();
            memory.Changed[page][address - page] = 1;
            if (!CanWalkHeap(memory, program, null))
            {
                collecting = memory;
                break;
            }
        }
        Assert.True(collecting is not null, $"none of {zeros.Count} numbers tells of a collection");
        using var helper = new Helper(collecting);
        helper.Rows("open", program.LiveArgs(), "runtimes");

        JsonElement answer = helper.Call("heap_stat");

        Assert.Equal("""{"gc":1}""", answer.GetProperty("gaps").GetRawText());
        helper.Rows("modules");         // which has nothing to do with it
    }

    /// <summary>
    /// ClrMD has a stand-in for each type that it needs itself and cannot read. The stand-in has no size, and
    /// objects that were counted with the least possible one would look measured.
    /// </summary>
    [Variants]
    [MemberData(nameof(Variants))]
    public void Objects_whose_type_cannot_be_read_get_no_made_up_size(string variant)
    {
        RunningProgram program = programs[variant];
        using var whole = new Helper(new ProgramMemory(program));
        whole.Rows("open", program.LiveArgs(), "runtimes");
        Dictionary<string, JsonElement> right = whole.Rows("heap_stat").ToDictionary(r => TextOf(r, "method_table")!);
        ulong[] tables = right.Values.Where(r => TextOf(r, "type") is "System.String" or "Free" or "System.Object" or "System.Exception")
            .Select(r => Convert.ToUInt64(TextOf(r, "method_table"), 16)).ToArray();
        // the tables themselves, and what they point to
        IEnumerable<ulong> pages = tables.Concat(tables.SelectMany(t => Enumerable.Range(0, 16).Select(i => PointerAt(program, t + (ulong)(i * nint.Size)))));
        int tried = 0;
        foreach (ulong page in pages.Where(a => a >= 0x10000).Select(PageCache.PageOf).Distinct())
        {
            using var helper = new Helper(new ProgramMemory(program) { Refused = [page] });
            if (!helper.Call("open", program.LiveArgs()).GetProperty("ok").GetBoolean())
                continue;
            tried++;
            JsonElement answer = helper.Call("heap_stat");
            if (!answer.GetProperty("ok").GetBoolean())
                continue;
            foreach (JsonElement row in answer.GetProperty("data").GetProperty("rows").EnumerateArray())
            {
                Assert.True(TextOf(row, "method_table") is string table && right.ContainsKey(table), $"{page:x}: {row}");
                // no more than there are, and of a type with one size not a byte less for each
                (long count, long bytes) = (row.GetProperty("count").GetInt64(), row.GetProperty("bytes").GetInt64());
                JsonElement known = right[TextOf(row, "method_table")!];
                Assert.True(count <= known.GetProperty("count").GetInt64() && bytes <= known.GetProperty("bytes").GetInt64(), $"{page:x}: {row}");
                if (count == known.GetProperty("count").GetInt64())
                    Assert.Equal(known.GetProperty("bytes").GetInt64(), bytes);
            }
        }
        Assert.True(tried > 3);
    }

    /// <summary>
    /// The other tests refuse the same pages from the beginning to the end of a call. Here everything goes well up to
    /// some READ, and nothing new is given after it: what ClrMD has made by then, and what it makes later, must
    /// not be taken for each other.
    /// </summary>
    [Variants]
    [MemberData(nameof(Variants))]
    public void When_the_target_gives_no_more_from_some_moment_on_no_answer_is_wrong(string variant)
    {
        RunningProgram program = programs[variant];
        (Dictionary<string, string> whole, _) = Whole(program);
        var memory = new ProgramMemory(program);
        using var helper = new Helper(memory);
        helper.Rows("open", program.LiveArgs(), "runtimes");
        int harmed = 0;
        foreach (string op in s_ops)
        {
            for (int after = 0; ; after++)
            {
                memory.NothingNewAfter = int.MaxValue;
                helper.Call("refresh", program.LiveArgs());
                memory.Restart();
                memory.NothingNewAfter = after;
                JsonElement answer = helper.Call(op, Args(program, op));
                AssertNoFalseClaim(op, answer, whole[op], $"nothing new after {after} READs");
                if (memory.Reads <= after)
                    break;
                harmed += Helper.IsComplete(answer) ? 0 : 1;
            }
        }
        Assert.True(harmed > 50, $"only {harmed} answers were harmed: this tests nothing");
    }

    /// <summary>
    /// A program can erase its own headers in memory, so that nobody can dump it. Nothing in there has a name
    /// then, for good, but every object and frame is found as before.
    /// </summary>
    [Variants]
    [MemberData(nameof(Variants))]
    public void Erased_file_headers_take_the_names_and_nothing_else(string variant)
    {
        RunningProgram program = programs[variant];
        using var whole = new Helper(new ProgramMemory(program));
        whole.Rows("open", program.LiveArgs(), "runtimes");
        JsonElement module = whole.Rows("modules").Single(m => TextOf(m, "name") == program.Manifest.GetProperty("module").GetString());
        ulong image = Convert.ToUInt64(TextOf(module, "base"), 16);
        var memory = new ProgramMemory(program);
        memory.Changed[image] = [.. new byte[0x200], .. program.Page(image)[0x200..]];
        using var helper = new Helper(memory);
        // not complete if it is the program itself: nobody can tell then whether that holds a runtime, too
        JsonElement opened = helper.Call("open", program.LiveArgs());
        Assert.Equal("ready", opened.GetProperty("data").GetProperty("runtimes").EnumerateArray().Single().GetProperty("status").GetString());

        JsonElement heap = helper.Call("heap_stat"), stack = helper.Call("stack", new { max_frames = 200 });

        foreach (JsonElement answer in (JsonElement[])[heap, stack])
        {
            JsonProperty gap = Assert.Single(answer.GetProperty("gaps").EnumerateObject());
            Assert.Equal("metadata", gap.Name);
        }
        Assert.Contains(heap.GetProperty("data").GetProperty("rows").EnumerateArray(), r => TextOf(r, "type") is null);
        JsonElement right = whole.Call("heap_stat").GetProperty("data");
        foreach (string total in (string[])["objects", "bytes", "segments", "omitted_types"])
            Assert.Equal(right.GetProperty(total).GetRawText(), heap.GetProperty("data").GetProperty(total).GetRawText());
        Assert.Equal(whole.Rows("stack", new { max_frames = 200 }).Select(f => TextOf(f, "ip")),
                     stack.GetProperty("data").GetProperty("rows").EnumerateArray().Select(f => TextOf(f, "ip")));
    }
}
