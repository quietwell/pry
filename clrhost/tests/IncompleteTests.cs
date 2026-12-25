using System;
using System.Collections.Generic;
using System.Linq;
using System.Text.Json;
using System.Threading;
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

    /// <summary>A frame of the runtime may lack the method that follows its name.</summary>
    private static bool IsKnown(string? name, HashSet<string?> known) => name is null || known.Contains(name)
        || (name[0] == '[' && known.Any(k => k is not null && k.StartsWith(name + " (", StringComparison.Ordinal)));

    /// <summary>Whether every field is either missing or the same.</summary>
    private static bool SaysNoMore(JsonElement value, JsonElement right)
    {
        if (value.ValueKind == JsonValueKind.Object && right.ValueKind == JsonValueKind.Object)
            return value.EnumerateObject().All(f => s_counted.Contains(f.Name) || SaysNoMore(f.Value, right.GetProperty(f.Name)));
        return value.ValueKind == JsonValueKind.Null || value.GetRawText() == right.GetRawText()
            || (value.ValueKind == JsonValueKind.String && right.ValueKind == JsonValueKind.String
                && IsKnown(value.GetString(), [right.GetString()]));
    }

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
        ulong[] code = CodeOf(program).Select(a => Convert.ToUInt64(a, 16)).ToArray();
        ulong native = Convert.ToUInt64(JsonSerializer.SerializeToElement(program.LiveArgs()).GetProperty("modules").EnumerateArray()
            .Single(m => m.GetProperty("name").GetString() == "ntdll.dll").GetProperty("base").GetString(), 16) + 0x1800;
        var memory = new ProgramMemory(program) { Refused = [PageCache.PageOf(native + 0x2000), PageCache.PageOf(native + 0x4000)] };
        using var helper = new Helper(memory);
        helper.Rows("open", program.LiveArgs(), "runtimes");
        string[] asked = new[] { native + 0x2000, native, native + 0x4000, code[0], native + 0x2008, 0x10UL, code[1] }.Select(Text.Hex).ToArray();

        JsonElement answer = helper.Call("method_at", new { addresses = asked });

        Assert.Equal(["unknown", "not_managed", "unknown", "method", "unknown", "not_managed", "method"],
                     answer.GetProperty("data").GetProperty("rows").EnumerateArray().Select(r => TextOf(r, "status")!));
        Assert.Equal(("", 2), (answer.GetProperty("stop").GetString(), answer.GetProperty("holes").GetInt32()));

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
        JsonElement module = whole.Rows("modules").Single(m => m.GetProperty("name").GetString() == program.Manifest.GetProperty("module").GetString());
        JsonElement widget = whole.Rows("heap_stat").Single(r => TextOf(r, "type") == "Pry.Fixture.Widget");
        ulong metadata = Convert.ToUInt64(TextOf(module, "metadata_va"), 16);
        var memory = new ProgramMemory(program);
        for (ulong page = PageCache.PageOf(metadata); page < metadata + module.GetProperty("metadata_size").GetUInt64(); page += PageCache.PageSize)
            memory.Refused.Add(page);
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
}
