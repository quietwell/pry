using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.IO;
using System.Linq;
using System.Runtime.InteropServices;
using System.Text.Json;
using System.Threading.Tasks;
using System.Threading;
using Microsoft.Win32.SafeHandles;
using Xunit;

namespace Pry.ClrHost.Tests;

/// <summary>
/// The test programs of clrhost/fixture that have the bitness of this process. Build them with
/// scripts/build_clr_fixture.ps1.
/// </summary>
internal static class Programs
{
    public static bool X86 { get; } = RuntimeInformation.ProcessArchitecture == Architecture.X86;

    public static string[] Variants { get; } = X86 ? ["net48-x86", "net10-x86"] : ["net48-x64", "net10-x64", "net10-x64-single"];

    /// <summary>The second test program, ObjectsZoo.cs.</summary>
    public static string[] ObjectVariants { get; } = Variants.Select(v => v + "-objects").ToArray();

    public static string Root { get; } = FindRoot();

    private static string Folder(string variant) => Path.Combine(Root, "build", "clrhost", "fixture", variant);

    public static string Exe(string variant) => Path.Combine(Folder(variant), "pry-clr-fixture.exe");

    /// <summary>The debugging DLL that belongs to a variant.</summary>
    public static string Dac(string variant) => variant.StartsWith("net48", StringComparison.Ordinal)
        ? Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.Windows), "Microsoft.NET",
                       X86 ? "Framework" : "Framework64", "v4.0.30319", "mscordacwks.dll")
        : Path.Combine(Folder(variant.Replace("-single", "", StringComparison.Ordinal)), "mscordaccore.dll");

    public static string? Missing { get; } = Variants.Concat(ObjectVariants).All(v => File.Exists(Exe(v)) && File.Exists(Dac(v)))
        ? null : "the test programs are not built: run scripts/build_clr_fixture.ps1";

    private static string FindRoot()
    {
        for (string? folder = AppContext.BaseDirectory; folder is not null; folder = Path.GetDirectoryName(folder))
        {
            if (File.Exists(Path.Combine(folder, "clrhost", "src", "pry-clrhost.csproj")))
                return folder;
        }
        throw new DirectoryNotFoundException("this test does not run inside the repository");
    }
}

/// <summary>A test for each variant; skipped when they are not built.</summary>
[AttributeUsage(AttributeTargets.Method)]
public sealed class VariantsAttribute : TheoryAttribute
{
    public VariantsAttribute() => Skip = Programs.Missing;
}

/// <summary>One running process per variant, for all the tests that use them.</summary>
public class RunningPrograms : IDisposable
{
    /// <summary>All of them at once, since each one takes some seconds to settle.</summary>
    private readonly Dictionary<string, Task<RunningProgram>> _running;

    public RunningPrograms() : this(Programs.Variants)
    {
    }

    protected RunningPrograms(string[] variants) => _running = variants.ToDictionary(v => v, v => Task.Run(() => new RunningProgram(v)));

    public static TheoryData<string> Variants => [.. Programs.Variants];

    internal RunningProgram this[string variant] => _running[variant].GetAwaiter().GetResult();

    public void Dispose()
    {
        foreach (Task<RunningProgram> program in _running.Values.Where(p => p.IsCompletedSuccessfully || !p.IsCompleted))
            program.GetAwaiter().GetResult().Dispose();
        GC.SuppressFinalize(this);
    }
}

/// <summary>The same for the second test program.</summary>
public sealed class RunningObjectPrograms() : RunningPrograms(Programs.ObjectVariants);

[CollectionDefinition(Name)]
public sealed class OnPrograms : ICollectionFixture<RunningPrograms>
{
    public const string Name = "running programs";
}

/// <summary>A test program, and a picture of its memory that stays the same from test to test.</summary>
internal sealed unsafe class RunningProgram : IDisposable
{
    private readonly Process _process;
    private readonly Dictionary<ulong, byte[]> _pages = new();
    private readonly object[] _threads;
    private readonly object[] _modules;

    [DllImport("kernel32")]
    private static extern bool ReadProcessMemory(SafeProcessHandle process, void* address, byte* buffer, nuint size, nuint* read);

    [DllImport("kernel32")]
    private static extern nint OpenThread(uint access, bool inherit, uint id);

    [DllImport("kernel32")]
    private static extern uint SuspendThread(nint thread);

    [DllImport("kernel32")]
    private static extern uint ResumeThread(nint thread);

    [DllImport("kernel32")]
    private static extern bool GetThreadContext(nint thread, byte* context);

    [DllImport("kernel32")]
    private static extern bool CloseHandle(nint handle);

    public RunningProgram(string variant)
        : this(variant, Process.Start(new ProcessStartInfo(Programs.Exe(variant))
        {
            RedirectStandardInput = true,         // the program ends when this closes, even if we are killed
            RedirectStandardOutput = true,
            CreateNoWindow = true,
        })!, p => p.StandardOutput.ReadLine() ?? "{}")
    {
    }

    /// <param name="variant">Tells which debugging DLL belongs to it.</param>
    /// <param name="process">Any program with the same runtime; it ends with this object.</param>
    /// <param name="wait">Waits until it is ready, and gives its manifest.</param>
    public RunningProgram(string variant, Process process, Func<Process, string> wait)
    {
        Variant = variant;
        _process = process;
        Manifest = JsonDocument.Parse(wait(process)).RootElement;
        Settle();
        _modules = _process.Modules.Cast<ProcessModule>()
            .Select(m => new { name = m.ModuleName, @base = $"0x{(nuint)m.BaseAddress:x}" }).ToArray<object>();
        _threads = _process.Threads.Cast<ProcessThread>()
            .Select(t => new { tid = t.Id, teb = 0, regs = Registers((uint)t.Id) }).ToArray<object>();
    }

    /// <summary>
    /// Waits until the program is done with starting. .NET 10 has a thread that compiles in the background and
    /// ends after 4 s without work. The picture of the memory is not taken in one moment, so it could have the
    /// thread in one half and not in the other.
    /// </summary>
    private void Settle()
    {
        const int Quiet = 5000;
        HashSet<int> threads = [];
        for (var quiet = Stopwatch.StartNew(); quiet.ElapsedMilliseconds < Quiet; Thread.Sleep(100))
        {
            _process.Refresh();
            HashSet<int> now = _process.Threads.Cast<ProcessThread>().Select(t => t.Id).ToHashSet();
            if (now.SetEquals(threads))
                continue;
            threads = now;
            quiet.Restart();
        }
    }

    public string Variant { get; }

    public Process Process => _process;

    /// <summary>What the program says about itself; see tests/clr/_fixture.py.</summary>
    public JsonElement Manifest { get; }

    /// <param name="dac">The debugging DLL, if it is not the right one.</param>
    /// <param name="more">Modules that the program does not have.</param>
    public object LiveArgs(string? dac = null, IEnumerable<object>? more = null) => new
    {
        source = "live",
        pid = _process.Id,
        arch = Programs.X86 ? "x86" : "x64",
        modules = _modules.Concat(more ?? []),
        threads = _threads,
        dac = new { path = dac ?? Programs.Dac(Variant), allow_download = false, servers = Array.Empty<string>(), cache_dir = "" },
    };

    public TargetModule[] Modules() => JsonSerializer.SerializeToElement(_modules).EnumerateArray()
        .Select(m => new TargetModule(Convert.ToUInt64(m.GetProperty("base").GetString(), 16), m.GetProperty("name").GetString()!)).ToArray();

    /// <summary>A page as it was when it was first read; shorter when the rest is refused.</summary>
    public byte[] Page(ulong page)
    {
        lock (_pages)
        {
            if (_pages.TryGetValue(page, out byte[]? bytes))
                return bytes;
            bytes = new byte[PageCache.PageSize];
            fixed (byte* at = bytes)
            {
                if (!ReadProcessMemory(_process.SafeHandle, (void*)page, at, PageCache.PageSize, null))
                    bytes = [];
            }
            return _pages[page] = bytes;
        }
    }

    /// <summary>The next reads give the memory as it is then.</summary>
    public void Forget()
    {
        lock (_pages)
            _pages.Clear();
    }

    private static Dictionary<string, ulong> Registers(uint id)
    {
        var registers = new Dictionary<string, ulong>();
        nint thread = OpenThread(0x0002 | 0x0008, false, id);
        int size = Contexts.SizeOf(RuntimeInformation.ProcessArchitecture);
        byte* context = (byte*)NativeMemory.AlignedAlloc((nuint)size, 16);
        new Span<byte>(context, size).Clear();
        *(uint*)(context + (Programs.X86 ? 0 : 0x30)) = Programs.X86 ? 0x10007u : 0x100007u;
        SuspendThread(thread);
        bool ok = GetThreadContext(thread, context);
        ResumeThread(thread);
        CloseHandle(thread);
        foreach (Contexts.Slot slot in Programs.X86 ? Contexts.X86 : Contexts.X64)
        {
            ulong value = 0;
            new ReadOnlySpan<byte>(context + slot.Offset, slot.Size).CopyTo(new Span<byte>(&value, 8));
            if (ok)
                registers[slot.Name] = value;
        }
        NativeMemory.AlignedFree(context);
        return registers;
    }

    public void Dispose()
    {
        _process.StandardInput.Close();
        if (!_process.WaitForExit(10_000))
            _process.Kill();
        _process.Dispose();
    }
}

/// <summary>Serves the memory of a test program, except for what a test wants to be missing.</summary>
internal sealed class ProgramMemory(RunningProgram program) : IMemorySource
{
    public HashSet<ulong> Refused { get; init; } = [];

    /// <summary>After so many READs, only pages are served that were served before.</summary>
    public int NothingNewAfter { get; set; } = int.MaxValue;

    /// <summary>Pages with other contents than those of the program.</summary>
    public Dictionary<ulong, byte[]> Changed { get; } = new();

    /// <summary>The pages that somebody asked for and that are there.</summary>
    public HashSet<ulong> Served { get; } = [];

    /// <summary>How many more READs are served.</summary>
    public int Budget { get; set; } = int.MaxValue;

    public int Reads { get; private set; }

    /// <summary>Starts to count READs, and what was served, from the beginning.</summary>
    public void Restart()
    {
        Reads = 0;
        Served.Clear();
    }

    /// <summary>The bytes of all answers, which are not the helper's to save.</summary>
    public long Allocated { get; private set; }

    public StopReason Read(ReadOnlySpan<Chunk> wanted, Span<ArraySegment<byte>> got)
    {
        Reads++;
        if (Budget-- <= 0)
            return StopReason.ReadBudget;
        for (int i = 0; i < wanted.Length; i++)
        {
            byte[] bytes = new byte[wanted[i].Size];
            Allocated += bytes.Length;
            int length = 0;
            while (length < bytes.Length)
            {
                ulong page = wanted[i].Address + (uint)length;
                byte[] content = Refused.Contains(page) || (Reads > NothingNewAfter && !Served.Contains(page)) ? [] : Changed.GetValueOrDefault(page) ?? program.Page(page);
                if (content.Length == 0)
                    break;
                Served.Add(page);
                content.CopyTo(bytes, length);
                length += content.Length;
            }
            got[i] = new ArraySegment<byte>(bytes, 0, length);
        }
        return StopReason.None;
    }
}

/// <summary>The helper without its process: takes calls as pry sends them.</summary>
internal sealed class Helper : IDisposable
{
    private readonly PrivateFolder _folder = new();
    private readonly Session _session;
    private readonly Calls _calls;

    public Session Session => _session;

    public Helper(IMemorySource? memory = null)
    {
        _session = new Session(memory ?? new FakeMemory(), _folder);
        _calls = new Calls(_session);
    }

    public static bool IsComplete(JsonElement answer) => answer.GetProperty("ok").GetBoolean()
        && answer.GetProperty("stop").GetString() == "" && answer.GetProperty("holes").GetInt32() == 0;

    public JsonElement Call(string op, object? args = null, CancellationToken cancelled = default) => JsonDocument.Parse(
        _calls.Answer(JsonSerializer.SerializeToUtf8Bytes(new { op, args = args ?? new { } }), cancelled)).RootElement;

    /// <summary>The rows of an answer that has to be complete.</summary>
    public JsonElement[] Rows(string op, object? args = null, string list = "rows")
    {
        JsonElement answer = Call(op, args);
        string text = answer.ToString();        // what is missing is at its end
        Assert.True(IsComplete(answer), text.Length <= 1000 ? text : $"{text[^300..]} is the end of {text[..500]}");
        return answer.GetProperty("data").GetProperty(list).EnumerateArray().ToArray();
    }

    public void Dispose()
    {
        _session.Dispose();
        _folder.Dispose();
    }
}
