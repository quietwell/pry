using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.Globalization;
using System.IO;
using System.Linq;
using System.Runtime.InteropServices;
using System.Text;
using System.Text.Json;
using System.Threading;
using Microsoft.Diagnostics.Runtime;
using Microsoft.Win32.SafeHandles;
using Xunit;

namespace Pry.ClrHost.Tests;

/// <summary>
/// Windows PowerShell with things in it that the test programs of clrhost/fixture lack: .NET threads that run
/// native code only, an exception without a text, an array with a lower bound, what is left of an unloaded
/// AppDomain, a module without types that was made at run time in another one, and one with some, threads that have been in both of
/// them, a thread that Windows has ended without the runtime, and one that was never started, types with very long
/// names. It has the bitness of this process, and runs on .NET Framework.
/// </summary>
public sealed class OddProgram : IDisposable
{
    private const string Source = """
        using System; using System.Collections.Generic; using System.Reflection; using System.Reflection.Emit; using System.Runtime.InteropServices; using System.Threading;
        public class Odd : MarshalByRefObject {
            static object[] kept = new object[600];
            [DllImport("kernel32")] static extern IntPtr GetCurrentThread();
            [DllImport("kernel32")] static extern uint GetCurrentThreadId();
            [DllImport("kernel32")] static extern bool TerminateThread(IntPtr thread, uint code);
            public static uint Ended;
            public static int Then;                 // how many full garbage collections there were when the first domain was gone
            [ThreadStatic] public static int PerThread;
            [ThreadStatic] public static string PerThreadText;
            static void End(object file) {
                PerThread = 9; Ended = GetCurrentThreadId();
                while (!System.IO.File.Exists((string)file)) Thread.Sleep(200);
                TerminateThread(GetCurrentThread(), 0);
            }
            public void Fill() { for (int i = 0; i < 500; i++) kept[i] = new LeftBehind(); }
            public void Stay() { PerThread = 8; PerThreadText = "visitor in second"; Thread.Sleep(Timeout.Infinite); }
            static void Visit(object there) { PerThread = 6; PerThreadText = "visitor at home"; ((Odd)there).Stay(); }
            public void Emit() {
                PerThread = 7; PerThreadText = "main in second";
                kept[0] = AppDomain.CurrentDomain.DefineDynamicAssembly(new AssemblyName("Emitted"), AssemblyBuilderAccess.Run).DefineDynamicModule("Emitted");
                kept[1] = Nested("There", 2);
            }
            public static void Wait(object text) {
                PerThread = 5;
                try { if (text == null) throw new OddError(); throw new OddError((string)text); }
                catch (Exception) { Thread.Sleep(Timeout.Infinite); }
            }
            static object Nested(string space, int levels) {
                TypeBuilder type = AppDomain.CurrentDomain.DefineDynamicAssembly(new AssemblyName("Nested"), AssemblyBuilderAccess.Run).DefineDynamicModule("Nested").DefineType(space + ".N0", TypeAttributes.Public);
                List<TypeBuilder> all = new List<TypeBuilder>(); all.Add(type);
                for (int i = 1; i < levels; i++) all.Add(type = type.DefineNestedType("N" + i, TypeAttributes.NestedPublic));
                Type made = null;
                foreach (TypeBuilder each in all) made = each.CreateType();
                return Activator.CreateInstance(made);
            }
            static object Pairs(int levels) {
                Type type = typeof(OddError);
                for (int i = 0; i < levels; i++) type = typeof(Pair<,>.Of<>).MakeGenericType(type, type, typeof(int));
                return Activator.CreateInstance(type);
            }
            public static void Make(string file) {
                kept[3] = Nested("Made", 30); kept[4] = Pairs(3); kept[5] = Pairs(20);
                kept[0] = Array.CreateInstance(typeof(short), new int[] { 4 }, new int[] { 5 });
                kept[1] = Array.CreateInstance(typeof(OddError), new int[] { 1 }, new int[] { 1 });
                foreach (string text in new string[] { null, "", "a text" }) {
                    Thread t = new Thread(Wait); t.IsBackground = true; t.Start(text);
                }
                kept[2] = new Thread(Wait);
                AppDomain gone = AppDomain.CreateDomain("gone");
                ((Odd)gone.CreateInstanceFromAndUnwrap(file, "Odd")).Fill();
                AppDomain.Unload(gone); Then = GC.CollectionCount(2);
                Odd there = (Odd)AppDomain.CreateDomain("second").CreateInstanceFromAndUnwrap(file, "Odd");
                there.Emit();
                Thread visitor = new Thread(Visit); visitor.IsBackground = true; visitor.Start(there);
                Thread ended = new Thread(End); ended.IsBackground = true; ended.Start(file + ".end");
                while (Ended == 0) Thread.Sleep(20);
            }
        }
        public class LeftBehind { public int Number = 7; }
        public class Pair<A, B> { public class Of<C> { public int Number = 7; } }
        public class OddError : Exception {
            public OddError() : base(null) { }
            public OddError(string text) : base(text) { }
        }
        """;

    private const string NoObjects =
        "public class NoObjects { [System.ThreadStatic] public static int Number; public static void Use() { Number = 5; } }";

    private readonly string _folder = Directory.CreateTempSubdirectory("pry-clrhost-tests-").FullName;

    /// <summary>
    /// Only what was a static field of the unloaded assembly refers to its objects. The next full garbage collection takes all of
    /// that away and frees the types; a smaller one does not. Now and then there is one at once, and then nothing is left behind.
    /// </summary>
    public OddProgram()
    {
        const int MaxStarts = 6;
        for (int i = 1; ; i++)
        {
            Process = Start(Path.Combine(_folder, $"odd{i}.dll"), out uint ended, out int collections);
            EndedThread = ended;
            if (collections == 0)
                break;
            End(Process);
            Assert.True(i < MaxStarts, "in each start a full garbage collection came right after the unload");
        }
    }

    private static Process Start(string file, out uint endedThread, out int collections)
    {
        string script = $"""
            $ErrorActionPreference = 'Stop'
            Add-Type -TypeDefinition ([Text.Encoding]::UTF8.GetString([Convert]::FromBase64String('{Convert.ToBase64String(Encoding.UTF8.GetBytes(Source))}'))) -OutputAssembly '{file}'
            Add-Type -Path '{file}'
            [Odd]::Make('{file}')
            Add-Type -TypeDefinition '{NoObjects}'
            [NoObjects]::Use()
            [Console]::Out.WriteLine("" + [Odd]::Ended + " " + ([GC]::CollectionCount(2) - [Odd]::Then))
            [void][Console]::In.ReadLine()
            """;
        Process process = Process.Start(new ProcessStartInfo(Exe, ["-NoProfile", "-NonInteractive", "-EncodedCommand",
            Convert.ToBase64String(Encoding.Unicode.GetBytes(script))])
        {
            RedirectStandardInput = true,
            RedirectStandardOutput = true,
            RedirectStandardError = true,
            CreateNoWindow = true,
        })!;
        string line = process.StandardOutput.ReadLine() ?? "";
        if (line.Length == 0)
            Assert.Fail($"PowerShell did not get to the end of the script: {process.StandardError.ReadToEnd()}");
        string[] told = line.Split(' ');
        uint ended = endedThread = uint.Parse(told[0], CultureInfo.InvariantCulture);
        collections = int.Parse(told[1], CultureInfo.InvariantCulture);
        if (collections != 0)
            return process;
        // The next garbage collection after that thread has ended never comes back, and the program stands still wherever
        // it is. So it ends when all others are where they stay.
        for (int quiet = 0; quiet < 10; Thread.Sleep(100))
        {
            TimeSpan before = process.TotalProcessorTime;
            process.Refresh();
            quiet = process.TotalProcessorTime == before ? quiet + 1 : 0;
        }
        File.WriteAllText(file + ".end", "");
        while (process.Threads.Cast<ProcessThread>().Any(t => t.Id == ended))
        {
            Thread.Sleep(20);
            process.Refresh();
        }
        return process;
    }

    private static void End(Process process)
    {
        process.StandardInput.Close();
        if (!process.WaitForExit(10_000))
            process.Kill();
        process.WaitForExit();
        process.Dispose();
    }

    /// <summary>
    /// The process with a picture of its memory. Unlike the test programs it has a frame in a nested type of the
    /// framework: "System.IO.TextReader+SyncTextReader".
    /// </summary>
    internal RunningProgram Live => _live ??= Whole(new RunningProgram(Programs.X86 ? "net48-x86" : "net48-x64", Process, _ => "{}"));

    /// <summary>
    /// PowerShell now and then makes some objects while nobody asks it for anything. When that happens in the middle of a look, the
    /// objects do not lead to the end of the heap. The answer then says to call again; that needs a new picture.
    /// </summary>
    private static RunningProgram Whole(RunningProgram live)
    {
        const int MaxPictures = 10;
        for (int i = 1; ; i++, live.Forget())
        {
            using var helper = new Helper(new ProgramMemory(live));
            helper.Rows("open", live.LiveArgs(), "runtimes");
            JsonElement answer = helper.Call("heap_stat");
            if (Helper.IsComplete(answer))
                return live;
            Assert.True(i < MaxPictures, answer.GetProperty("gaps").GetRawText());
        }
    }

    private RunningProgram? _live;

    /// <summary>The thread that is gone from Windows, but not from the runtime's list.</summary>
    public uint EndedThread { get; }

    /// <summary>For a 32-bit process, Windows makes that the 32-bit one.</summary>
    internal static string Exe { get; } = Path.Combine(Environment.SystemDirectory, "WindowsPowerShell", "v1.0", "powershell.exe");

    public Process Process { get; }

    public void Dispose()
    {
        End(Process);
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

    /// <summary>
    /// The name of the first one doubled with each level, because it was put together the wrong way. That of the second one really
    /// is that long, 20 million characters here and gigabytes with some more levels. Neither may keep the others from
    /// being counted.
    /// </summary>
    [Fact]
    public void Types_inside_of_others_have_their_right_name_or_the_beginning_of_it()
    {
        using Helper helper = Open();
        long before = GC.GetAllocatedBytesForCurrentThread();
        JsonElement[] rows = helper.Rows("heap_stat");
        long allocated = GC.GetAllocatedBytesForCurrentThread() - before;
        Assert.True(allocated < 100 << 20, $"it took {allocated >> 20} MB");
        string?[] types = rows.Select(r => r.GetProperty("type").GetString()).ToArray();

        Assert.Equal(["Made." + string.Join('+', Enumerable.Range(0, 30).Select(i => $"N{i}")), "There.N0+N1"],
            types.Where(t => t?.Contains("N0+", StringComparison.Ordinal) == true).Order(StringComparer.Ordinal));
        Assert.Contains(NameOf(3), types);
        JsonElement cut = Assert.Single(rows, r => r.TryGetProperty("truncated", out _));
        Assert.Equal(NameOf(20)[..1024], cut.GetProperty("type").GetString());

        static string NameOf(int levels)
        {
            var text = new StringBuilder();
            void Write(int level)
            {
                if (text.Length > 1024)
                    return;                     // what follows is not looked at
                if (level == 0)
                {
                    text.Append("OddError");
                    return;
                }
                text.Append("Pair<");
                Write(level - 1);
                text.Append(", ");
                Write(level - 1);
                text.Append(">+Of<System.Int32>");
            }
            Write(levels);
            return text.ToString();
        }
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

    /// <summary>
    /// ClrMD looks for the metadata of a module once. If a page is refused then, the names of its types are missing, and nothing
    /// is refused any more when somebody asks for them. That looks like what is left of an unloaded assembly.
    /// </summary>
    [Fact]
    public void A_type_whose_name_is_refused_is_not_called_unloaded()
    {
        const string Name = "There.N0+N1";              // in an application domain that is not unloaded
        JsonElement args = JsonSerializer.SerializeToElement(program.Live.LiveArgs()), none = JsonSerializer.SerializeToElement(new { });
        var memory = new ProgramMemory(program.Live);
        using var helper = new Helper(memory);
        helper.Call("open", args);
        ulong table = Convert.ToUInt64(helper.Rows("heap_stat").Single(r => r.GetProperty("type").GetString() == Name).GetProperty("method_table").GetString(), 16);
        ClrType? Fresh()
        {
            ClrType? type = null;
            helper.Session.Refresh(args);
            helper.Session.Begin(default);
            helper.Session.Attempt(() => type = helper.Session.Runtime(none).GetTypeByMethodTable(table));
            return type;
        }
        memory.Restart();
        Assert.Equal(Name, helper.Session.NameOf(Fresh()!));

        int harmed = 0;
        foreach (ulong page in memory.Served.ToArray())
        {
            memory.Refused.Add(page);
            ClrType? type = Fresh();
            string? name = type is null ? null : helper.Session.NameOf(type);
            memory.Refused.Clear();
            if (type is null)
                continue;
            Assert.True(name == Name || (name is null && helper.Session.Holes != 0), $"{page:x}: {name}, {helper.Session.Holes} holes");
            Assert.Null(helper.Session.WhyNameless(type));
            harmed += name is null ? 1 : 0;
        }
        Assert.True(harmed > 0, "no name was harmed: this tests nothing");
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

        JsonElement[] rows = PerThread(helper.Call("statics", new { type = "Odd" })).Where(r => r.GetProperty("app_domain").GetString() == "DefaultDomain"
            && r.GetProperty("kind").GetString() != "unreadable").ToArray();

        Assert.True(rows.Length == 3 && rows.All(r => r.GetProperty("value").ToString() == "5"), string.Join("\n", rows));
        Assert.DoesNotContain(rows, r => r.GetProperty("tid").GetUInt32() == program.EndedThread);
        Assert.All(rows, r => Assert.True(r.GetProperty("managed_id").GetInt32() > 0));
    }

    private static JsonElement[] PerThread(JsonElement answer) => answer.GetProperty("data").GetProperty("rows").EnumerateArray()
        .Where(r => r.GetProperty("name").GetString() == "PerThread").ToArray();

    /// <summary>
    /// A thread has a value of its own in each application domain, and the debugging DLL tells only the one of the
    /// domain where the thread is. Here the main thread has set 7 in the second one and is back, and the visitor
    /// has set 6 at home before it left. Nothing may say that there are no such values.
    /// </summary>
    [Fact]
    public void What_a_thread_has_in_another_application_domain_is_not_denied()
    {
        using Helper helper = Open();

        JsonElement answer = helper.Call("statics", new { type = "Odd" });
        ILookup<string?, JsonElement> rows = PerThread(answer).ToLookup(r => r.GetProperty("app_domain").GetString());

        Assert.Equal(["DefaultDomain", "second"], rows.Select(d => d.Key).Order());
        foreach (IGrouping<string?, JsonElement> domain in rows)
        {
            Assert.Equal(domain.Key == "second" ? ["8"] : (string[])["5", "5", "5"],
                         domain.Where(r => r.GetProperty("kind").GetString() == "number").Select(r => r.GetProperty("value").ToString()));
            JsonElement others = Assert.Single(domain, r => r.GetProperty("kind").GetString() != "number");
            Assert.Equal(("unreadable", JsonValueKind.Null), (others.GetProperty("kind").GetString(), others.GetProperty("managed_id").ValueKind));
            int threads = helper.Rows("threads").Count(t => t.GetProperty("alive").GetBoolean());
            Assert.StartsWith(domain.Key == "second" ? $"{threads - 1} thread(s) run in another" : "1 thread(s) run in another", others.GetProperty("note").GetString());
        }
        Assert.Equal("""{"unsupported":4}""", answer.GetProperty("gaps").GetRawText());         // two fields in two domains

        // a module that both share
        JsonElement shared = helper.Call("statics", new { type = "System.Threading.Thread" });
        JsonElement[] all = shared.GetProperty("data").GetProperty("rows").EnumerateArray().Where(r => r.TryGetProperty("managed_id", out _)).ToArray();
        Assert.NotEmpty(all);
        Assert.All(all.GroupBy(r => r.GetProperty("name").GetString()), field => Assert.Equal(["DefaultDomain", "second"],
            field.Where(r => r.GetProperty("kind").GetString() == "unreadable").Select(r => r.GetProperty("app_domain").GetString()).Order()));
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
        // one that was never started, and those of which the runtime knows that they have ended
        JsonElement[] others = threads.Where(t => t.GetProperty("tid").GetUInt32() == 0).ToArray();
        Assert.NotEmpty(others);
        Assert.All(others, t => Assert.False(t.GetProperty("alive").GetBoolean() || t.TryGetProperty("kind", out _), t.ToString()));
        JsonElement[] ended = threads.Where(t => t.TryGetProperty("kind", out JsonElement kind) && kind.GetString() == "ended").ToArray();
        uint[] tids = ended.Select(t => t.GetProperty("tid").GetUInt32()).ToArray();
        JsonElement stack = helper.Call("stack");

        Assert.Contains(program.EndedThread, tids);
        Assert.All(ended, t => Assert.False(t.GetProperty("alive").GetBoolean()));
        Assert.True(threads.Count(t => t.GetProperty("alive").GetBoolean()) > 4);
        Assert.True(Helper.IsComplete(stack), stack.GetProperty("gaps").ToString());
        Assert.Equal(tids.Order(), stack.GetProperty("data").GetProperty("ended_tids").EnumerateArray().Select(t => t.GetUInt32()).Order());
        Assert.Empty(helper.Rows("stack", new { tids = new[] { program.EndedThread } }));
    }

    // ------------------------------------------- what is left of an assembly ----

    private static (int Dynamic, int InMemory, int Unloaded) Kinds(JsonElement answer)
    {
        JsonElement[] rows = answer.GetProperty("data").GetProperty("rows").EnumerateArray().ToArray();
        int Count(string field) => rows.Count(r => r.GetProperty(field).ValueKind == JsonValueKind.True);
        return (Count("dynamic"), Count("in_memory"), rows.Count(r => r.TryGetProperty("kind", out _)));
    }

    /// <summary>
    /// The debugging DLL takes it for an assembly that was made at run time. "In memory" is what one looks for in
    /// malware, so without the types that tell better it must not be said.
    /// </summary>
    [Fact]
    public void An_unloaded_assembly_is_never_called_dynamic_or_in_memory()
    {
        (int Dynamic, int InMemory, int Unloaded) right;
        using (Helper whole = Open())
        {
            JsonElement[] rows = whole.Rows("modules");
            right = Kinds(whole.Call("modules"));
            Assert.Equal(1, right.Unloaded);
            // Of what never was a file, one was not made at run time either: NoObjects was compiled, and loaded from bytes.
            JsonElement[] inMemory = rows.Where(r => r.GetProperty("in_memory").ValueKind == JsonValueKind.True).ToArray();
            Assert.Equal(right.Dynamic, inMemory.Count(r => r.GetProperty("dynamic").GetBoolean()));
            JsonElement loaded = Assert.Single(inMemory, r => !r.GetProperty("dynamic").GetBoolean());
            ClrRuntime runtime = whole.Session.Runtime(JsonSerializer.SerializeToElement(new { }));
            ClrModule module = runtime.EnumerateModules().Single(m => Text.Hex(m.ImageBase) == loaded.GetProperty("base").GetString());
            Assert.Contains("NoObjects", module.EnumerateTypeDefToMethodTableMap().Select(t => runtime.GetTypeByMethodTable(t.MethodTable)?.Name));
            Assert.All(rows.Where(r => r.GetProperty("app_domain").GetString() == "second" && r.GetProperty("base").ValueKind == JsonValueKind.Null),
                       r => Assert.True(r.GetProperty("dynamic").GetBoolean()));
            Assert.Contains(rows, r => r.GetProperty("app_domain").GetString() == "second" && r.GetProperty("dynamic").ValueKind == JsonValueKind.True);
        }

        // A small dump lacks its types, but not what the runtime knows of the domain. It does lack the names, so for
        // the one that was loaded from bytes nobody can tell whether it is a file.
        Dumps.Write(program.Process, _path, Dumps.Small);
        using (var helper = new Helper())
        {
            helper.Call("open", Dumps.Args(_path, "net48-x64"));
            Assert.Equal((right.Dynamic, right.Dynamic, right.Unloaded), Kinds(helper.Call("modules")));
        }

        // and in the process any page may be refused
        var memory = new ProgramMemory(program.Live);
        using var live = new Helper(memory);
        live.Call("open", program.Live.LiveArgs());
        live.Call("refresh", program.Live.LiveArgs());
        memory.Restart();
        right = Kinds(live.Call("modules"));
        foreach (ulong page in memory.Served.ToArray())
        {
            memory.Refused.Clear();
            memory.Refused.Add(page);
            live.Call("refresh", program.Live.LiveArgs());
            JsonElement answer = live.Call("modules");
            if (!answer.GetProperty("ok").GetBoolean())
                continue;
            (int isDynamic, int inMemory, _) = Kinds(answer);
            Assert.True(isDynamic <= right.Dynamic && inMemory <= right.InMemory, $"{page:x}: {answer}");
        }
    }

    // ----------------------------------------------- names, and when they are made ----

    /// <summary>
    /// ClrMD needs the names of types itself, for example to find the name of a method in its signature. If a page is
    /// refused right then, it puts together another name from the metadata, for a nested type the wrong way round, and
    /// would stay with it: nothing is refused any more when somebody here asks for the name.
    /// </summary>
    [Fact]
    public void A_name_that_was_made_while_a_page_was_refused_is_not_kept()
    {
        const string Nested = "System.IO.TextReader+SyncTextReader";
        JsonElement args = JsonSerializer.SerializeToElement(program.Live.LiveArgs()), none = JsonSerializer.SerializeToElement(new { });
        var memory = new ProgramMemory(program.Live);
        using var helper = new Helper(memory);
        helper.Call("open", args);
        ulong ip = Convert.ToUInt64(helper.Rows("stack", new { max_frames = 200 })
            .First(f => f.GetProperty("method").GetString()?.StartsWith(Nested + ".", StringComparison.Ordinal) == true).GetProperty("ip").GetString(), 16);
        // the reader remembers what was refused, as long as one look at the target lasts
        void Forget() => ((RemoteReader)helper.Session.Reader).Refresh(program.Live.Modules(), []);
        ClrType Fresh()
        {
            helper.Session.Refresh(args);
            helper.Session.Begin(default);
            ClrType type = helper.Session.Runtime(none).GetMethodByInstructionPointer(ip)!.Type;
            Forget();
            return type;
        }
        ClrType whole = Fresh();
        memory.Restart();
        Assert.Equal(Nested, whole.Name);

        int harmed = 0;
        foreach (ulong page in memory.Served.Where((_, i) => i % 5 == 0).ToArray())
        {
            ClrType type = Fresh();
            memory.Refused.Add(page);
            harmed += type.Name == Nested ? 0 : 1;
            memory.Refused.Clear();
            Forget();
            helper.Session.Begin(default);

            Assert.Equal(Nested, helper.Session.NameOf(type));
            Assert.Equal(0, helper.Session.Holes);
        }
        Assert.True(harmed > 10, "no name was harmed: this tests nothing");
    }
}
