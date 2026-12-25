using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Runtime.InteropServices;
using System.Text.Json;
using System.Threading;
using Microsoft.Diagnostics.Runtime;

namespace Pry.ClrHost;

/// <summary>A .NET runtime of the target, whether it can be inspected or not.</summary>
internal sealed class RuntimeEntry
{
    public const string Ready = "ready", DacMissing = "dac_missing", DacUntrusted = "dac_untrusted", Unsupported = "unsupported";

    /// <summary>"framework", "core" or "nativeaot".</summary>
    public required string Flavor { get; init; }

    public required string Module { get; init; }

    public required ulong Base { get; init; }

    /// <summary>"x64", "x86" and so on, as the runtime's own header says; null when that cannot be read.</summary>
    public string? Arch { get; init; }

    /// <summary>Null when it is not known.</summary>
    public string? Version { get; init; }

    public bool SingleFile { get; init; }

    /// <summary>Null when ClrMD does not know this kind of runtime.</summary>
    public ClrInfo? Info { get; init; }

    public string Status { get; set; } = Unsupported;

    /// <summary>Why the status is not "ready", for a person. It may say something for "ready", too.</summary>
    public string Reason { get; set; } = "";

    /// <summary>The debugging DLL's name in the runtime's own folder.</summary>
    public string DacName { get; set; } = "";

    public DacFile? Dac { get; set; }

    public ClrRuntime? Runtime { get; set; }
}

/// <summary>
/// The one target of this helper: a process or a dump, and its runtimes. All of it belongs to the thread that
/// works on the calls.
/// </summary>
internal sealed class Session(IMemorySource source, PrivateFolder folder) : IDisposable
{
    private readonly List<RuntimeEntry> _runtimes = [];
    private readonly Dictionary<ClrType, string?> _names = new();       // of this call
    private TargetReader? _reader;
    private DataTarget? _target;
    private DataTarget? _dump;
    private CancellationToken _cancelled;
    private bool _lacksMetadata;
    private bool _isStale;            // ClrMD may remember something from an earlier call

    public static string Architecture { get; } = RuntimeInformation.ProcessArchitecture == System.Runtime.InteropServices.Architecture.X86 ? "x86" : "x64";

    public bool IsOpen => _reader is not null;

    public IReadOnlyList<RuntimeEntry> Runtimes => _runtimes;

    public TargetReader Reader => _reader ?? throw new OpException("bad_arg", "nothing is open yet");

    /// <summary>Whether reading was cut short; what was read last may be wrong then.</summary>
    public bool IsStopped => Stop != StopReason.None;

    public StopReason Stop => _reader?.Stop ?? StopReason.None;

    public int Holes => _reader?.Holes ?? 0;

    /// <summary>Starts a new call.</summary>
    public void Begin(CancellationToken cancelled)
    {
        _cancelled = cancelled;
        _names.Clear();
        _reader?.Begin(cancelled);
        // ClrMD asks for a missing file once and remembers the answer, so later calls lack it silently.
        if (_lacksMetadata)
            _reader?.Miss();
    }

    // ---------------------------------------------------------------- opening ----

    public void OpenLive(JsonElement args, DacSources dacs)
    {
        string arch = Args.Text(args, "arch");
        if (arch != Architecture)
            throw new OpException("clr_unsupported", $"this helper inspects {Architecture} processes, not {arch}");
        var reader = new RemoteReader(source, RuntimeInformation.ProcessArchitecture, Args.Number(args, "pid", 0));
        reader.Refresh(ModulesOf(args), ThreadsOf(args));
        Open(reader, dacs);
    }

    public void OpenDump(string path, DacSources dacs)
    {
        try
        {
            _dump = DataTarget.LoadDump(path, Options());
        }
        catch (Exception e) when (e is IOException or InvalidDataException or NotSupportedException
                                    or UnauthorizedAccessException or ArgumentException or OverflowException)
        {
            throw new OpException("bad_arg", $"cannot read the dump: {e.Message}");
        }
        if (_dump.DataReader.Architecture != RuntimeInformation.ProcessArchitecture)
        {
            throw new OpException("clr_unsupported", $"the dump is from {_dump.DataReader.Architecture} code; "
                + $"this helper inspects {Architecture}");
        }
        Open(new DumpReader(_dump.DataReader), dacs);
    }

    private void Open(TargetReader reader, DacSources dacs)
    {
        _reader = reader;
        reader.Begin(_cancelled);
        _target = new DataTarget(reader, Options());
        Attempt(() => _runtimes.AddRange(FindRuntimes(_target, reader)));
        foreach (RuntimeEntry entry in _runtimes.Where(r => r.Info is not null && r.Reason.Length == 0))
            FindDac(entry, dacs);
    }

    private DataTargetOptions Options() => new()
    {
        FileLocator = new NoHostFiles(folder.EmptyImage, OnMissingFile),
        Limits = TargetReader.Limits,
    };

    private void OnMissingFile(string name)
    {
        Log.Write($"the target does not give the metadata or code of {Text.Cut(name)}");
        _reader?.Miss();
        // For a runtime module it is only memory, which is asked for again. After a stop the same is true of
        // the others: the target did not refuse anything, and the next call reads it.
        _lacksMetadata |= !IsStopped && !RuntimeNames.IsRuntime(name);
    }

    private static IEnumerable<RuntimeEntry> FindRuntimes(DataTarget target, TargetReader reader)
    {
        var known = new HashSet<ulong>();
        foreach (ClrInfo info in target.ClrVersions)
        {
            known.Add(info.ModuleInfo.ImageBase);
            yield return new RuntimeEntry
            {
                Flavor = info.Flavor == ClrFlavor.Desktop ? "framework" : "core",
                Module = info.ModuleInfo.FileName,
                Base = info.ModuleInfo.ImageBase,
                Version = info.Version.Major == 0 ? null : info.Version.ToString(),
                SingleFile = info.IsSingleFile,
                Info = info,
                Arch = ArchOf(info.ModuleInfo, reader),
                Reason = OtherBitness(ArchOf(info.ModuleInfo, reader)),
            };
        }
        foreach (ModuleInfo module in target.EnumerateModules())
        {
            if (known.Contains(module.ImageBase))
                continue;
            if (RuntimeNames.IsOldRuntime(module.FileName))
            {
                yield return new RuntimeEntry
                {
                    Flavor = "framework",
                    Module = module.FileName,
                    Base = module.ImageBase,
                    Version = module.Version.Major == 0 ? null : module.Version.ToString(),
                    Arch = ArchOf(module, reader),
                    Reason = "it is older than .NET Framework 4",
                };
            }
            else if (RuntimeNames.IsProgram(module.FileName) && module.GetExportSymbolAddress("DotNetRuntimeDebugHeader") != 0)
            {
                yield return new RuntimeEntry
                {
                    Flavor = "nativeaot",
                    Module = module.FileName,
                    Base = module.ImageBase,
                    Arch = ArchOf(module, reader),
                    Reason = "it was compiled to native code (NativeAOT); there is no runtime that could be asked",
                };
            }
        }
    }

    private static string? ArchOf(ModuleInfo module, TargetReader reader)
    {
        if (!reader.Read(module.ImageBase + 0x3C, out uint header) || !reader.Read(module.ImageBase + header + 4, out ushort machine))
            return null;
        return machine switch { 0x14C => "x86", 0x8664 => "x64", 0xAA64 => "arm64", _ => $"0x{machine:x}" };
    }

    /// <summary>
    /// Why no debugging DLL can be loaded for a runtime: a dump that a 64-bit program wrote of a 32-bit process
    /// claims to be from a 64-bit one, and has the registers of the emulation instead of those of the program.
    /// </summary>
    private static string OtherBitness(string? arch) => arch is null || arch == Architecture ? ""
        : arch == "x86" ? "it is 32-bit code in a dump that a 64-bit program wrote; a dump written by a 32-bit one can be inspected"
        : $"it is {arch} code, and this helper inspects {Architecture}";

    private void FindDac(RuntimeEntry entry, DacSources dacs)
    {
        WantedDac wanted = WantedDac.For(entry.Info!);
        entry.DacName = wanted.Name;
        var search = new Dac(dacs, folder.Path, _cancelled);
        entry.Dac = search.Find(wanted);
        entry.Status = entry.Dac is not null ? RuntimeEntry.Ready
            : search.FoundUntrusted ? RuntimeEntry.DacUntrusted : RuntimeEntry.DacMissing;
        entry.Reason = search.Reason;
        if (entry.Version is null && Holes != 0)
            entry.Reason = "a part of its module could not be read, so nothing tells which debugging DLL belongs to it";
        if (entry.Dac is null && entry.Reason.Length == 0)
            entry.Reason = "there is no place to look for its debugging DLL";
        if (entry.Reason.Length != 0)
            Log.Write($"{entry.Module} {entry.Version}: {entry.Reason}");
        if (entry.Dac is null)
            return;
        try
        {
            Load(entry);
        }
        catch (Exception e)
        {
            // Memory was missing, or the runtime is still starting. The next call tries again.
            Log.Write($"{entry.Module}: {e.Message}");
        }
    }

    private ClrRuntime Load(RuntimeEntry entry)
    {
        _isStale = true;
        return entry.Runtime ??= entry.Info!.CreateRuntime(entry.Dac!.Path, ignoreMismatch: false);
    }

    // ------------------------------------------------------------ for the ops ----

    /// <summary>
    /// Takes the target as it is now: drops all of its memory and everything ClrMD made of it. The runtimes stay
    /// those that were opened; when others are loaded, pry opens the target again in a new helper.
    /// </summary>
    public void Refresh(JsonElement args)
    {
        if (Reader is not RemoteReader reader)
            throw new OpException("bad_arg", "a dump does not change");
        reader.Refresh(ModulesOf(args), ThreadsOf(args));
        Flush();
    }

    /// <summary>The runtime that the call is about.</summary>
    public ClrRuntime Runtime(JsonElement args)
    {
        int index = Args.Number(args, "runtime", -1);
        if (index == -1 && _runtimes.Count == 1)
            index = 0;
        if (index < 0 || index >= _runtimes.Count)
        {
            string all = string.Join(", ", _runtimes.Select((r, i) => $"{i}: {r.Module} {r.Version}"));
            throw new OpException("bad_arg", $"'runtime' has to be one of {_runtimes.Count} ({all})");
        }
        RuntimeEntry entry = _runtimes[index];
        string what = $"{entry.Module} {entry.Version}".TrimEnd();
        switch (entry.Status)
        {
            case RuntimeEntry.Unsupported:
                throw new OpException("clr_unsupported", $"{what} cannot be inspected: {entry.Reason}");
            case RuntimeEntry.DacUntrusted:
                throw new OpException("dac_untrusted", $"the debugging DLL for {what} was refused: {entry.Reason}");
            case RuntimeEntry.DacMissing:
                throw new OpException("dac_missing", $"no debugging DLL for {what}: {entry.Reason}",
                    $"it is {entry.DacName} of exactly this version; set symbols.allow_download to fetch it from Microsoft");
        }
        if (_isStale)
            Flush();                // only for a dump; a refresh has come before any other call
        ClrRuntime runtime = Load(entry);
        // The domains have to come first. About some of them the 32-bit debugging DLL of .NET Framework is asked
        // for a file name that they do not have; it then follows a variable without a value. After any other
        // question that is left-over text, whose refused reads look like holes.
        CheckCount(runtime.AppDomains.Length, TargetReader.Limits.MaxAppDomains);
        return runtime;
    }

    public IReadOnlyList<ClrThread> ThreadsOf(ClrRuntime runtime)
    {
        CheckCount(runtime.Threads.Length, TargetReader.Limits.MaxThreads);
        return runtime.Threads;
    }

    /// <summary>
    /// Notes a hole when a list has nothing in it, or as much as ClrMD hands out at most. It is for the things
    /// that every running .NET program has: none of them means that they were not found.
    /// </summary>
    public void CheckCount(int count, int most)
    {
        if (count == 0 || count >= most)
            Reader.Miss();
    }

    /// <summary>
    /// What a type is called; null when the target does not give the name. ClrMD makes up another one then, like
    /// "Node+System.Collections.Concurrent.ConcurrentDictionary&lt;T1, T2&gt;", and stays with it.
    /// </summary>
    public string? NameOf(ClrType type)
    {
        if (_names.TryGetValue(type, out string? name))
            return name;
        long failures = Reader.Failures;
        name = type.Name;
        if (Reader.Failures != failures || IsStopped)
            name = null;
        else if (name is null)
            Reader.Miss();
        return _names[type] = name;
    }

    /// <summary>
    /// Does a step that may fail because of missing memory. ClrMD then throws something misleading, like
    /// "has not been initialized"; the account of the reader tells the truth, so nothing more is said.
    /// An error without such a reason goes on to the caller.
    /// </summary>
    public bool Attempt(Action step)
    {
        try
        {
            step();
            return true;
        }
        catch (Exception e) when (e is not OpException && Reader.Incomplete)
        {
            Log.Write($"given up after missing memory: {e.GetType().Name}: {e.Message}");
            return false;
        }
    }

    /// <summary>The same for one of many things, where any error costs only that one: it counts as a hole.</summary>
    public bool AttemptOne(Action step)
    {
        try
        {
            step();
            return true;
        }
        catch (Exception e) when (e is not OpException)
        {
            Log.Write($"left out: {e.GetType().Name}: {e.Message}");
            Reader.Miss();
            return false;
        }
    }

    public void Dispose()
    {
        foreach (RuntimeEntry entry in _runtimes)
        {
            entry.Runtime?.Dispose();
            entry.Dac?.Dispose();
        }
        _runtimes.Clear();
        _target?.Dispose();
        _dump?.Dispose();
    }

    private void Flush()
    {
        foreach (RuntimeEntry entry in _runtimes)
            entry.Runtime?.FlushCachedData();
        _isStale = false;
    }

    private static IEnumerable<TargetModule> ModulesOf(JsonElement args) =>
        Args.List(args, "modules").Select(m => new TargetModule(Args.Address(m, "base", 0), RuntimeNames.Leaf(Args.Text(m, "name"))));

    private static IEnumerable<TargetThread> ThreadsOf(JsonElement args) =>
        Args.List(args, "threads").Select(t => new TargetThread(
            (uint)Args.Address(t, "tid", 0), Args.Address(t, "teb", 0),
            t.TryGetProperty("regs", out JsonElement regs) ? Contexts.Build(RuntimeInformation.ProcessArchitecture, regs) : null));
}
