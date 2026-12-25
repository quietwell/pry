using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.Globalization;
using System.IO;
using System.Linq;
using System.Runtime.InteropServices;
using System.Text;
using System.Text.Json;
using Microsoft.Diagnostics.Runtime;
using Microsoft.Win32.SafeHandles;
using Xunit;

namespace Pry.ClrHost.Tests;

/// <summary>
/// Windows PowerShell with things in it that the test programs of clrhost/fixture lack: .NET threads that run
/// native code only, an exception without a text, an array with a lower bound, what is left of an unloaded
/// AppDomain, and a thread that Windows has ended without the runtime. It has the bitness of this process, and runs on .NET Framework.
/// </summary>
public sealed class OddProgram : IDisposable
{
    private const string Source = """
        using System; using System.Runtime.InteropServices; using System.Threading;
        public class Odd : MarshalByRefObject {
            static object[] kept = new object[600];
            [DllImport("kernel32")] static extern IntPtr GetCurrentThread();
            [DllImport("kernel32")] static extern uint GetCurrentThreadId();
            [DllImport("kernel32")] static extern bool TerminateThread(IntPtr thread, uint code);
            public static uint Ended;
            [ThreadStatic] public static int PerThread;
            [ThreadStatic] public static string PerThreadText;
            static void End() { PerThread = 9; Ended = GetCurrentThreadId(); TerminateThread(GetCurrentThread(), 0); }
            public void Fill() { for (int i = 0; i < 500; i++) kept[i] = new LeftBehind(); }
            public static void Wait(object text) {
                PerThread = 5;
                try { if (text == null) throw new OddError(); throw new OddError((string)text); }
                catch (Exception) { Thread.Sleep(Timeout.Infinite); }
            }
            public static void Make(string file) {
                kept[0] = Array.CreateInstance(typeof(short), new int[] { 4 }, new int[] { 5 });
                kept[1] = Array.CreateInstance(typeof(OddError), new int[] { 1 }, new int[] { 1 });
                foreach (string text in new string[] { null, "", "a text" }) {
                    Thread t = new Thread(Wait); t.IsBackground = true; t.Start(text);
                }
                AppDomain gone = AppDomain.CreateDomain("gone");
                ((Odd)gone.CreateInstanceFromAndUnwrap(file, "Odd")).Fill();
                AppDomain.Unload(gone);
                Thread ended = new Thread(End); ended.IsBackground = true; ended.Start();
                Thread.Sleep(500);
            }
        }
        public class LeftBehind { public int Number = 7; }
        public class OddError : Exception {
            public OddError() : base(null) { }
            public OddError(string text) : base(text) { }
        }
        """;

    private const string NoObjects =
        "public class NoObjects { [System.ThreadStatic] public static int Number; public static void Use() { Number = 5; } }";

    private readonly string _folder = Directory.CreateTempSubdirectory("pry-clrhost-tests-").FullName;

    public OddProgram()
    {
        string file = Path.Combine(_folder, "odd.dll");
        string script = $"""
            Add-Type -TypeDefinition ([Text.Encoding]::UTF8.GetString([Convert]::FromBase64String('{Convert.ToBase64String(Encoding.UTF8.GetBytes(Source))}'))) -OutputAssembly '{file}'
            Add-Type -Path '{file}'
            [Odd]::Make('{file}')
            Add-Type -TypeDefinition '{NoObjects}'
            [NoObjects]::Use()
            [Console]::Out.WriteLine([Odd]::Ended)
            [void][Console]::In.ReadLine()
            """;
        Process = Process.Start(new ProcessStartInfo(Exe, ["-NoProfile", "-NonInteractive", "-EncodedCommand",
            Convert.ToBase64String(Encoding.Unicode.GetBytes(script))])
        {
            RedirectStandardInput = true,
            RedirectStandardOutput = true,
            CreateNoWindow = true,
        })!;
        EndedThread = uint.Parse(Process.StandardOutput.ReadLine() ?? "", CultureInfo.InvariantCulture);
    }

    /// <summary>The thread that is gone from Windows, but not from the runtime's list.</summary>
    public uint EndedThread { get; }

    /// <summary>For a 32-bit process, Windows makes that the 32-bit one.</summary>
    internal static string Exe { get; } = Path.Combine(Environment.SystemDirectory, "WindowsPowerShell", "v1.0", "powershell.exe");

    public Process Process { get; }

    public void Dispose()
    {
        Process.StandardInput.Close();
        if (!Process.WaitForExit(10_000))
            Process.Kill();
        Process.WaitForExit();
        Process.Dispose();
        Directory.Delete(_folder, recursive: true);
    }
}

[Collection(OnPrograms.Name)]
public sealed class OddTests(OddProgram program) : IClassFixture<OddProgram>, IDisposable
{
    private readonly string _path = Dumps.NewPath();

    public void Dispose() => File.Delete(_path);

    private Helper Open()
    {
        Dumps.Write(program.Process, _path, Dumps.WithFullMemory);
        var helper = new Helper();
        Assert.Equal("ready", helper.Rows("open", Dumps.Args(_path, "net48-x64"), "runtimes").Single().GetProperty("status").GetString());
        return helper;
    }

    /// <summary>
    /// Such a thread has no frames. ClrMD gives one, from what it finds in a borrowed buffer. In a dump, that
    /// was the CONTEXT of the thread itself, which its reader had put there a moment before.
    /// </summary>
    [Fact]
    public void A_thread_in_native_code_has_no_frames()
    {
        using Helper helper = Open();

        JsonElement[] stack = helper.Rows("stack");
        uint[] threads = helper.Rows("threads").Where(t => t.GetProperty("alive").GetBoolean()).Select(t => t.GetProperty("tid").GetUInt32()).ToArray();

        Assert.All(stack.Where(f => f.GetProperty("kind").GetString() == "managed"), f => Assert.NotNull(f.GetProperty("method").GetString()));
        uint[] without = threads.Except(stack.Select(f => f.GetProperty("tid").GetUInt32())).ToArray();
        Assert.True(without.Length > 3, "no such thread: this tests nothing");
        foreach (uint tid in without)
            Assert.Empty(helper.Rows("stack", new { tids = new[] { tid } }));
    }

    [Fact]
    public void An_array_with_a_lower_bound_has_the_name_that_reflection_gives_it()
    {
        using Helper helper = Open();
        string?[] types = helper.Rows("heap_stat").Select(r => r.GetProperty("type").GetString()).ToArray();

        Assert.Equal("System.Int16[*]", Array.CreateInstance(typeof(short), [4], [5]).GetType().ToString());
        Assert.Contains("System.Int16[*]", types);
        Assert.Contains("OddError[*]", types);
        Assert.DoesNotContain(types, t => t is not null && t.Contains("<*>", StringComparison.Ordinal));
    }

    /// <summary>Their names are gone for good. That is no gap: nothing can be read again.</summary>
    [Fact]
    public void Objects_of_an_unloaded_assembly_are_counted_and_their_types_say_why_they_have_no_name()
    {
        using Helper helper = Open();

        JsonElement left = helper.Rows("heap_stat").Single(r => r.GetProperty("count").GetInt32() == 500 && r.TryGetProperty("kind", out _));

        Assert.Equal(("unloaded", JsonValueKind.Null), (left.GetProperty("kind").GetString(), left.GetProperty("type").ValueKind));
        Assert.Equal(500 * (Programs.X86 ? 12 : 24), left.GetProperty("bytes").GetInt32());
        Assert.NotNull(left.GetProperty("method_table").GetString());
    }

    [Fact]
    public void An_object_of_an_unloaded_assembly_is_refused_for_that_reason()
    {
        using Helper helper = Open();
        string table = helper.Rows("heap_stat").Single(r => r.GetProperty("count").GetInt32() == 500 && r.TryGetProperty("kind", out _))
            .GetProperty("method_table").GetString()!;
        ulong address;
        using (DataTarget target = DataTarget.LoadDump(_path))
        using (ClrRuntime runtime = target.ClrVersions.Single().CreateRuntime(Programs.Dac("net48-x64")))
            address = runtime.Heap.EnumerateObjects().First(o => o.Type is ClrType type && Text.Hex(type.MethodTable) == table).Address;

        JsonElement answer = helper.Call("object", new { address = Text.Hex(address) }), refusal = answer.GetProperty("data").GetProperty("refusal");

        Assert.True(Helper.IsComplete(answer), answer.ToString());
        Assert.Equal("not_supported", refusal.GetProperty("kind").GetString());
        Assert.Contains("was unloaded", refusal.GetProperty("error").GetString(), StringComparison.Ordinal);
    }

    [Fact]
    public void A_thread_that_has_ended_has_no_values_of_its_own()
    {
        using Helper helper = Open();

        JsonElement answer = helper.Call("statics", new { type = "Odd" });
        JsonElement[] rows = answer.GetProperty("data").GetProperty("rows").EnumerateArray().Where(r => r.GetProperty("name").GetString() == "PerThread").ToArray();

        Assert.True(Helper.IsComplete(answer), answer.ToString());
        Assert.True(rows.Length == 3 && rows.All(r => r.GetProperty("value").ToString() == "5"), string.Join("\n", rows));
        Assert.DoesNotContain(rows, r => r.GetProperty("tid").GetUInt32() == program.EndedThread);
        Assert.All(rows, r => Assert.True(r.GetProperty("managed_id").GetInt32() > 0));
    }

    /// <summary>The program has set it. Microsoft's debugging DLL fails for a module like this one, and ClrMD calls that "not used".</summary>
    [Fact]
    public void That_no_thread_has_used_a_field_is_said_only_when_it_is_known()
    {
        using Helper helper = Open();

        JsonElement answer = helper.Call("statics", new { type = "NoObjects" });
        JsonElement row = answer.GetProperty("data").GetProperty("rows").EnumerateArray().Single();

        Assert.Equal("unreadable", row.GetProperty("kind").GetString());
        Assert.Equal(JsonValueKind.Null, row.GetProperty("value").ValueKind);
        Assert.Equal(1, answer.GetProperty("gaps").GetProperty("unsupported").GetInt32());
    }

    [Fact]
    public void An_exception_without_a_text_is_told_from_one_that_cannot_be_read()
    {
        using Helper helper = Open();

        string?[] texts = helper.Rows("threads").Select(t => t.GetProperty("exception"))
            .Where(e => e.ValueKind == JsonValueKind.Object && e.GetProperty("type").GetString() == "OddError")
            .Select(e => e.GetProperty("message").GetString()).Order().ToArray();

        // .NET itself has a text for the one without: "Exception of type 'OddError' was thrown."
        Assert.Equal((IEnumerable<string?>)["", "", "a text"], texts);
    }

    /// <summary>
    /// The runtime still lists a thread that Windows has ended, for a moment or, after TerminateThread, for good.
    /// There is nothing left of it to be read, so nothing is missing; and it is named, not only left out.
    /// </summary>
    [Fact]
    public void A_thread_that_windows_has_ended_is_named_and_is_no_gap()
    {
        using Helper helper = Open();

        JsonElement[] threads = helper.Rows("threads");
        JsonElement ended = threads.Single(t => t.GetProperty("tid").GetUInt32() == program.EndedThread);
        JsonElement stack = helper.Call("stack");

        Assert.Equal(("ended", false), (ended.GetProperty("kind").GetString(), ended.GetProperty("alive").GetBoolean()));
        Assert.True(threads.Count(t => t.GetProperty("alive").GetBoolean()) > 4);
        Assert.True(Helper.IsComplete(stack), stack.GetProperty("gaps").ToString());
        // PowerShell can have ended one of its own, too
        Assert.Contains(program.EndedThread, stack.GetProperty("data").GetProperty("ended_tids").EnumerateArray().Select(t => t.GetUInt32()));
        Assert.Empty(helper.Rows("stack", new { tids = new[] { program.EndedThread } }));
    }
}
