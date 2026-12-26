using System;
using System.Buffers.Binary;
using System.Collections.Generic;
using System.Diagnostics;
using System.IO;
using System.Linq;
using System.Reflection.PortableExecutable;
using System.Runtime.InteropServices;
using System.Text.Json;
using Microsoft.Win32.SafeHandles;
using Xunit;

namespace Pry.ClrHost.Tests;

internal static class Dumps
{
    public const uint Small = 0, WithFullMemory = 0x1826;       // the second as cdb's ".dump /ma"

    [DllImport("dbghelp", SetLastError = true)]
    private static extern bool MiniDumpWriteDump(SafeProcessHandle process, int processId, SafeFileHandle file, uint type,
                                                 nint exception, nint streams, nint callback);

    public static string NewPath() => Path.Combine(
        Directory.CreateDirectory(Path.Combine(Programs.Root, "out", "clrhost-tests")).FullName, $"{Guid.NewGuid():N}.dmp");

    public static void Write(Process process, string path, uint type)
    {
        using FileStream file = File.Create(path);
        Assert.True(MiniDumpWriteDump(process.SafeHandle, process.Id, file.SafeFileHandle, type, 0, 0, 0), $"error {Marshal.GetLastPInvokeError()}");
    }

    public static object Args(string path, string variant) => new
    {
        source = "dump",
        path,
        dac = new { path = Programs.Dac(variant), allow_download = false, servers = Array.Empty<string>(), cache_dir = "" },
    };

    /// <summary>Where a stream of a dump begins in the file.</summary>
    public static int FindStream(ReadOnlySpan<byte> dump, uint kind)
    {
        int count = BinaryPrimitives.ReadInt32LittleEndian(dump[8..]), at = BinaryPrimitives.ReadInt32LittleEndian(dump[12..]);
        for (int i = 0; i < count; i++, at += 12)
        {
            if (BinaryPrimitives.ReadUInt32LittleEndian(dump[at..]) == kind)
                return BinaryPrimitives.ReadInt32LittleEndian(dump[(at + 8)..]);
        }
        throw new InvalidDataException($"the dump has no stream {kind}");
    }
}

/// <summary>Dumps, written by a program of the target's own bitness: this one.</summary>
[Collection(OnPrograms.Name)]
public sealed class DumpTests(RunningPrograms programs) : IDisposable
{
    private const uint ThreadList = 3, ModuleList = 4;

    private readonly string _path = Dumps.NewPath();

    public static TheoryData<string> Variants => [.. Programs.Variants];

    public static TheoryData<string> NetFramework => [Programs.X86 ? "net48-x86" : "net48-x64"];

    public void Dispose() => File.Delete(_path);

    private object Write(RunningProgram program, uint type)
    {
        Dumps.Write(program.Process, _path, type);
        return Dumps.Args(_path, program.Variant);
    }

    /// <summary>A dump with some 32-bit values changed; the places are found in the dump itself.</summary>
    private object Damage(RunningProgram program, uint type, Func<byte[], IEnumerable<(int At, uint Value)>> find)
    {
        object args = Write(program, type);
        byte[] dump = File.ReadAllBytes(_path);
        foreach ((int at, uint value) in find(dump).ToArray())
            BinaryPrimitives.WriteUInt32LittleEndian(dump.AsSpan(at), value);
        File.WriteAllBytes(_path, dump);
        return args;
    }

    /// <summary>Without modules there is no runtime to be found, but every process has modules.</summary>
    [Variants]
    [MemberData(nameof(Variants))]
    public void A_dump_whose_modules_are_missing_does_not_say_that_there_is_no_runtime(string variant)
    {
        using var helper = new Helper();
        JsonElement answer = helper.Call("open", Damage(programs[variant], Dumps.Small, d => [(Dumps.FindStream(d, ModuleList), 0)]));

        Assert.Empty(answer.GetProperty("data").GetProperty("runtimes").EnumerateArray());
        Assert.Equal("""{"inconsistent":1}""", answer.GetProperty("gaps").GetRawText());
    }

    [Variants]
    [MemberData(nameof(Variants))]
    public void A_module_whose_name_cannot_be_read_may_be_the_runtime(string variant)
    {
        const int ModuleSize = 108, NameAt = 20;
        RunningProgram program = programs[variant];
        ulong runtime;
        using (var whole = new Helper())
        {
            runtime = Convert.ToUInt64(whole.Call("open", Write(program, Dumps.Small)).GetProperty("data").GetProperty("runtimes")
                .EnumerateArray().Single().GetProperty("base").GetString(), 16);
        }
        using var helper = new Helper();

        JsonElement answer = helper.Call("open", Damage(program, Dumps.Small, dump =>
        {
            int list = Dumps.FindStream(dump, ModuleList), count = BinaryPrimitives.ReadInt32LittleEndian(dump.AsSpan(list));
            return Enumerable.Range(0, count).Select(i => list + 4 + ModuleSize * i)
                .Where(at => BinaryPrimitives.ReadUInt64LittleEndian(dump.AsSpan(at)) == runtime).Select(at => (at + NameAt, 0xFFFF_FFF0u));
        }));

        Assert.Empty(answer.GetProperty("data").GetProperty("runtimes").EnumerateArray());
        Assert.True(answer.GetProperty("gaps").GetProperty("refused").GetInt32() > 0, answer.ToString());
    }

    /// <summary>
    /// In a small dump the names of methods may be there without what their parameters are. The debugging DLL
    /// says "Type.Method()" then, which is the signature of another method.
    /// </summary>
    [Variants]
    [MemberData(nameof(Variants))]
    public void A_signature_is_whole_or_missing(string variant)
    {
        RunningProgram program = programs[variant];
        string[] code = program.Manifest.GetProperty("threads").EnumerateArray().Select(t => t.GetProperty("code_address").GetString()!).ToArray();
        using var live = new Helper(new ProgramMemory(program));
        live.Rows("open", program.LiveArgs(), "runtimes");
        string[] known = live.Rows("stack", new { max_frames = 200 }).Select(f => f.GetProperty("method").GetString()!).ToArray();
        JsonElement[] right = live.Rows("method_at", new { addresses = code });
        using var dump = new Helper();
        dump.Call("open", Write(program, Dumps.Small));

        JsonElement methods = dump.Call("method_at", new { addresses = code }), stack = dump.Call("stack", new { max_frames = 200 });

        foreach ((JsonElement row, JsonElement whole) in methods.GetProperty("data").GetProperty("rows").EnumerateArray().Zip(right))
        {
            if (row.GetProperty("signature").GetString() is string signature)
                Assert.Equal(whole.GetProperty("signature").GetString(), signature);
            else
                Assert.NotEqual(0, methods.GetProperty("holes").GetInt32());
            Assert.True(row.GetProperty("method").GetString() is not string name || name == whole.GetProperty("method").GetString(), row.ToString());
        }
        foreach (JsonElement frame in stack.GetProperty("data").GetProperty("rows").EnumerateArray())
        {
            if (frame.GetProperty("kind").GetString() == "managed" && frame.GetProperty("method").GetString() is string method)
                Assert.True(known.Contains(method) || (!method.Contains('(') && known.Any(k => k.StartsWith(method + "(", StringComparison.Ordinal))), method);
        }
    }

    [Variants]
    [MemberData(nameof(Variants))]
    public void A_full_dump_says_the_same_as_the_process(string variant)
    {
        RunningProgram program = programs[variant];
        using var live = new Helper(new ProgramMemory(program));
        live.Rows("open", program.LiveArgs(), "runtimes");
        using var dump = new Helper();

        JsonElement runtime = dump.Rows("open", Write(program, Dumps.WithFullMemory), "runtimes").Single();

        Assert.Equal(("ready", Programs.X86 ? "x86" : "x64"), (runtime.GetProperty("status").GetString(), runtime.GetProperty("arch").GetString()));
        foreach (string op in (string[])["modules", "threads", "stack", "heap_stat"])
        {
            string[] a = Known(live.Rows(op)), b = Known(dump.Rows(op));
            Assert.True(a.SequenceEqual(b), $"{op}: only live {string.Join("\n", a.Except(b))}\nonly dump {string.Join("\n", b.Except(a))}");
        }

        // The runtime starts and ends threads of its own; those of the program stay as they are.
        string[] Known(JsonElement[] rows) => rows
            .Where(r => !r.TryGetProperty("tid", out JsonElement tid) || program.Manifest.GetProperty("threads").EnumerateArray()
                .Any(t => t.GetProperty("os_tid").GetInt32() == tid.GetInt32()))
            .Select(r => r.GetRawText()).ToArray();
        JsonElement widgets = dump.Rows("heap_stat").Single(r => r.GetProperty("type").GetString() == "Pry.Fixture.Widget");
        Assert.Equal(program.Manifest.GetProperty("widgets").GetInt32(), widgets.GetProperty("count").GetInt32());
        foreach (JsonElement thread in program.Manifest.GetProperty("threads").EnumerateArray())
        {
            JsonElement row = dump.Rows("method_at", new { addresses = new[] { thread.GetProperty("code_address").GetString() } }).Single();
            Assert.Equal(thread.GetProperty("method").GetString(), $"{row.GetProperty("type")}.{row.GetProperty("method")}");
        }
        Assert.Equal("bad_arg", dump.Call("refresh").GetProperty("kind").GetString());
    }

    [Variants]
    [MemberData(nameof(Variants))]
    public void A_dump_without_the_heap_never_looks_complete(string variant)
    {
        RunningProgram program = programs[variant];
        using var dump = new Helper();
        JsonElement open = dump.Call("open", Write(program, Dumps.Small));
        Assert.True(open.GetProperty("ok").GetBoolean(), open.ToString());
        Assert.True(open.GetProperty("holes").GetInt32() > 0 || open.GetProperty("data").GetProperty("runtimes").GetArrayLength() == 1, open.ToString());

        var calls = new Dictionary<string, object>
        {
            ["modules"] = new { },
            ["threads"] = new { },
            ["stack"] = new { },
            ["heap_stat"] = new { },
            ["method_at"] = new { addresses = new[] { program.Manifest.GetProperty("threads")[0].GetProperty("code_address").GetString() } },
        };
        foreach ((string op, object args) in calls)
        {
            JsonElement answer = dump.Call(op, args);
            Assert.False(Helper.IsComplete(answer), $"{op}: {answer}");
            Assert.DoesNotContain("not_managed", answer.ToString());
        }
    }

    [Theory]
    [InlineData(0)]
    [InlineData(100)]
    [InlineData(100_000)]
    public void A_file_that_is_no_dump_is_refused(int length)
    {
        byte[] bytes = new byte[length];
        new Random(1).NextBytes(bytes);
        "MDMP"u8[..Math.Min(4, length)].CopyTo(bytes);
        File.WriteAllBytes(_path, bytes);
        using var helper = new Helper();

        JsonElement answer = helper.Call("open", new { source = "dump", path = _path });

        Assert.Equal("bad_arg", answer.GetProperty("kind").GetString());
        Assert.Contains("cannot read the dump", answer.GetProperty("error").GetString());
    }

    /// <summary>The library that reads dumps tells of the damage with the path of the dump, and in its own way.</summary>
    [Variants]
    [MemberData(nameof(Variants))]
    public void A_dump_with_a_damaged_thread_list_is_a_bad_argument(string variant)
    {
        RunningProgram program = programs[variant];
        foreach (uint count in (uint[])[0xFFFF_FFF0, 0x10_0000])
        {
            using var helper = new Helper();
            object args = Damage(program, Dumps.Small, dump => [(Dumps.FindStream(dump, ThreadList), count)]);
            // it says so at once, and later calls find nothing open
            foreach (JsonElement answer in (JsonElement[])[helper.Call("open", args), helper.Call("threads"), helper.Call("stack")])
            {
                Assert.Equal("bad_arg", answer.GetProperty("kind").GetString());
                Assert.DoesNotContain(@":\", answer.GetProperty("error").GetString() + answer.GetProperty("hint").GetString());
            }
            Assert.Contains("damaged", helper.Call("open", args).GetProperty("error").GetString());
        }
    }

    /// <summary>
    /// A runtime without a heap, as every program has it in the first moments. A process gets one, so that call may be
    /// repeated; a dump never does. The page of the runtime's data that says so is another one in each build.
    /// </summary>
    [Variants]
    [MemberData(nameof(NetFramework))]
    public void A_runtime_that_is_still_starting_is_told_from_one_that_stays_so(string variant)
    {
        RunningProgram program = programs[variant];
        ulong[] pages = PagesOfTheRuntimesData(program);
        int found = 0;
        foreach (ulong page in pages)
        {
            var memory = new ProgramMemory(program);
            memory.Changed[page] = new byte[PageCache.PageSize];
            using var helper = new Helper(memory);
            AssertIsSeenOrAHole(helper.Call("open", program.LiveArgs()));
            JsonElement answer = helper.Call("heap_stat");
            if (answer.GetProperty("ok").GetBoolean())
                continue;

            found++;
            Assert.Equal("clr_starting", answer.GetProperty("kind").GetString());
            Assert.StartsWith("the runtime is not ready yet: call again", answer.GetProperty("hint").GetString(), StringComparison.Ordinal);
            memory.Changed.Clear();
            helper.Call("refresh", program.LiveArgs());
            Assert.True(Helper.IsComplete(helper.Call("heap_stat")), "the next call does not work");

            Dumps.Write(program.Process, _path, Dumps.WithFullMemory);
            byte[] dump = File.ReadAllBytes(_path);
            dump.AsSpan(PlaceOf(dump, page), PageCache.PageSize).Clear();
            File.WriteAllBytes(_path, dump);
            using var other = new Helper();
            Assert.Equal("ready", AssertIsSeenOrAHole(other.Call("open", Dumps.Args(_path, variant))).GetProperty("status").GetString());
            answer = other.Call("heap_stat");
            Assert.Equal("clr_unsupported", answer.GetProperty("kind").GetString());
            Assert.EndsWith("take another one", answer.GetProperty("hint").GetString(), StringComparison.Ordinal);
        }
        Assert.True(found > 0, $"none of {pages.Length} pages matters: this tests nothing");
    }

    /// <summary>
    /// The page can also be the one that leads to the threads, the domains and the heap. When all three are empty and everything was read, the
    /// runtime is in the state of one that has not started, and that is said: false. When something leads to nowhere it is not certain: null,
    /// and a hole. Nothing was refused, so a process may be asked again.
    /// </summary>
    private static JsonElement AssertIsSeenOrAHole(JsonElement open)
    {
        JsonElement runtime = open.GetProperty("data").GetProperty("runtimes").EnumerateArray().Single();
        if (!runtime.TryGetProperty("started", out JsonElement started) || started.ValueKind == JsonValueKind.False)
        {
            Assert.True(Helper.IsComplete(open), open.ToString());
            return runtime;
        }
        Assert.Equal(JsonValueKind.Null, started.ValueKind);
        Assert.True(open.GetProperty("gaps").TryGetProperty("inconsistent", out _) && !open.GetProperty("gaps").TryGetProperty("refused", out _), open.ToString());
        return runtime;
    }

    /// <summary>Those that heap_stat needs.</summary>
    private static ulong[] PagesOfTheRuntimesData(RunningProgram program)
    {
        ProcessModule runtime = program.Process.Modules.Cast<ProcessModule>().Single(m => m.ModuleName == "clr.dll");
        using var image = new PEReader(File.OpenRead(runtime.FileName));
        SectionHeader data = image.PEHeaders.SectionHeaders.Single(s => s.Name == ".data");
        ulong start = (ulong)runtime.BaseAddress + (uint)data.VirtualAddress, end = start + (uint)data.VirtualSize;
        var memory = new ProgramMemory(program);
        using var helper = new Helper(memory);
        helper.Call("open", program.LiveArgs());
        Assert.True(Helper.IsComplete(helper.Call("heap_stat")));
        return memory.Served.Where(p => p >= start && p < end).Order().ToArray();
    }

    /// <summary>Where a page of the program lies in a dump with full memory.</summary>
    private static int PlaceOf(ReadOnlySpan<byte> dump, ulong page)
    {
        const uint Memory64List = 9;
        ReadOnlySpan<byte> list = dump[Dumps.FindStream(dump, Memory64List)..];
        long count = BinaryPrimitives.ReadInt64LittleEndian(list), place = BinaryPrimitives.ReadInt64LittleEndian(list[8..]);
        for (int i = 0; i < count; i++)
        {
            ulong start = BinaryPrimitives.ReadUInt64LittleEndian(list[(16 + i * 16)..]), size = BinaryPrimitives.ReadUInt64LittleEndian(list[(24 + i * 16)..]);
            if (page >= start && page < start + size)
                return checked((int)(place + (long)(page - start)));
            place += (long)size;
        }
        throw new InvalidDataException($"the dump lacks 0x{page:x}");
    }
}
