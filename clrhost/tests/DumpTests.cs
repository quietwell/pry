using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Runtime.InteropServices;
using System.Text.Json;
using Microsoft.Win32.SafeHandles;
using Xunit;

namespace Pry.ClrHost.Tests;

/// <summary>Dumps, written by a program of the target's own bitness: this one.</summary>
[Collection(OnPrograms.Name)]
public sealed class DumpTests(RunningPrograms programs) : IDisposable
{
    private const uint Normal = 0, WithFullMemory = 0x1826;       // as cdb's ".dump /ma"

    private readonly string _path = Path.Combine(
        Directory.CreateDirectory(Path.Combine(Programs.Root, "out", "clrhost-tests")).FullName, $"{Guid.NewGuid():N}.dmp");

    public static TheoryData<string> Variants => [.. Programs.Variants];

    [DllImport("dbghelp", SetLastError = true)]
    private static extern bool MiniDumpWriteDump(SafeProcessHandle process, int processId, SafeFileHandle file, uint type,
                                                 nint exception, nint streams, nint callback);

    public void Dispose() => File.Delete(_path);

    private object Write(RunningProgram program, uint type)
    {
        using (FileStream file = File.Create(_path))
        {
            Assert.True(MiniDumpWriteDump(program.Process.SafeHandle, program.Process.Id, file.SafeFileHandle, type, 0, 0, 0),
                        $"error {Marshal.GetLastPInvokeError()}");
        }
        return new
        {
            source = "dump",
            path = _path,
            dac = new { path = Programs.Dac(program.Variant), allow_download = false, servers = Array.Empty<string>(), cache_dir = "" },
        };
    }

    [Variants]
    [MemberData(nameof(Variants))]
    public void A_full_dump_says_the_same_as_the_process(string variant)
    {
        RunningProgram program = programs[variant];
        using var live = new Helper(new ProgramMemory(program));
        live.Rows("open", program.LiveArgs(), "runtimes");
        using var dump = new Helper();

        JsonElement runtime = dump.Rows("open", Write(program, WithFullMemory), "runtimes").Single();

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
        JsonElement open = dump.Call("open", Write(program, Normal));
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
}
