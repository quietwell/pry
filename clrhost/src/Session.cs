using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Runtime.InteropServices;
using System.Text.Json;
using System.Threading;
using Microsoft.Diagnostics.Runtime;
using Microsoft.Diagnostics.Runtime.DataReaders.Implementation;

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

    /// <summary>
    /// Whether anything runs, or ever ran, in it. False is certain: it has no domain, no thread and no heap, so only its file is
    /// there. Null when nothing is seen, but something could not be read, and for a runtime that cannot be asked.
    /// </summary>
    public bool? HasStarted { get; set; }
}

/// <summary>
/// The one target of this helper: a process or a dump, and its runtimes. All of it belongs to the thread that
/// works on the calls.
/// </summary>
internal sealed class Session(IMemorySource source, PrivateFolder folder, Action? whenLoaded = null) : IDisposable
{
    private readonly List<RuntimeEntry> _runtimes = [];
    private readonly Dictionary<ClrType, string?> _names = new();       // of this call, like the next
    private readonly Dictionary<ClrType, string> _nameless = new();
    private readonly Dictionary<ClrRuntime, ClrNativeHeapInfo[]?> _heaps = new();
    private readonly HashSet<ClrRuntime> _listed = new();               // those whose list of modules was read whole
    private readonly Dictionary<ClrRuntime, ModulePlaces> _places = new();
    private readonly HashSet<ClrRuntime> _cut = new();                  // those whose list of threads was not read whole
    private readonly Dictionary<ulong, (string? Whole, string? Name)> _signatures = new();
    private readonly List<TypeNames> _typeNames = [];           // of the runtimes that are loaded
    private TargetReader? _reader;
    private DataTarget? _target;
    private DataTarget? _dump;
    private CancellationToken _cancelled;
    private bool _isStale;            // ClrMD may remember something from an earlier call
    private bool _mayDownload;
    private bool _lacksMetadata;      // of a module, and no read will tell
    private bool _isLoaded;           // every debugging DLL that there is one for

    public static string Architecture { get; } = RuntimeInformation.ProcessArchitecture == System.Runtime.InteropServices.Architecture.X86 ? "x86" : "x64";

    public bool IsOpen => _reader is not null;

    public IReadOnlyList<RuntimeEntry> Runtimes => _runtimes;

    public TargetReader Reader => _reader ?? throw new OpException("bad_arg", "nothing is open yet");

    /// <summary>Whether reading was cut short; what was read last may be wrong then.</summary>
    public bool IsStopped => Stop != StopReason.None;

    public StopReason Stop => _reader?.Stop ?? StopReason.None;

    public int Holes => _reader?.Holes ?? 0;

    /// <summary>The holes by reason, see <see cref="Gap"/>.</summary>
    public IReadOnlyDictionary<string, int> Gaps => _reader?.Gaps ?? new Dictionary<string, int>();

    /// <summary>What of the metadata is missing, see <see cref="TargetReader.Lost"/>.</summary>
    public string? Lost => _reader?.Lost;

    /// <summary>The tables of ReadyToRun images that were read in this call, by the place of the image; null for one without.</summary>
    public Dictionary<ulong, Ops.ImageLook> Images { get; } = new();

    /// <summary>The file that the last answer was about, for pry to fetch what did not fit into it.</summary>
    public (string Sha256, byte[] Bytes)? Made { get; set; }

    /// <summary>How many calls there were, this one included.</summary>
    public long Calls { get; private set; }

    /// <summary>Starts a new call.</summary>
    public void Begin(CancellationToken cancelled)
    {
        Calls++;
        _cancelled = cancelled;
        if (!_isLoaded && IsOpen && _runtimes.All(r => r.Dac is null || r.Runtime is not null))
        {
            _isLoaded = true;
            whenLoaded?.Invoke();
        }
        _names.Clear();
        _nameless.Clear();
        _heaps.Clear();
        _signatures.Clear();
        _listed.Clear();
        _places.Clear();
        _cut.Clear();
        Images.Clear();
        _typeNames.ForEach(n => n.Begin());
        _reader?.Begin(cancelled);
        if (_lacksMetadata)
            _reader?.Miss(Gap.Metadata, ulong.MaxValue);        // it stays so, whichever module that is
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
        DataTarget? dump = null;
        try
        {
            dump = DataTarget.LoadDump(path, Options());
            // ClrMD reads the threads on the side and tells of damage only when somebody asks for them.
            _ = (dump.DataReader as IThreadReader)?.EnumerateOSThreadIds().Count();
        }
        catch (Exception e) when (e.GetBaseException() is IOException or InvalidDataException or NotSupportedException
                                    or UnauthorizedAccessException or ArgumentException or OverflowException)
        {
            dump?.Dispose();
            Log.Write("open", e);
            throw new OpException("bad_arg", $"cannot read the dump: it is damaged, or no dump at all ({e.GetBaseException().GetType().Name})");
        }
        _dump = dump;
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
        Attempt(() => _runtimes.AddRange(FindRuntimes(_target, reader, Options())));
        foreach (RuntimeEntry entry in _runtimes.Where(r => r.Info is not null && r.Reason.Length == 0))
            FindDac(entry, dacs);
        foreach (RuntimeEntry entry in _runtimes)
            entry.HasStarted = HasStarted(entry);
        PutCopiesLast();
    }

    /// <summary>
    /// A copy of the runtime that a program has only loaded looks like the one that runs, and may lie before it. Who does not
    /// say which one he means gets the first.
    /// </summary>
    private void PutCopiesLast()
    {
        IGrouping<string, RuntimeEntry>[] doubles = _runtimes.Where(r => r.Status == RuntimeEntry.Ready)
            .GroupBy(r => r.Module, StringComparer.OrdinalIgnoreCase).Where(g => g.Count() > 1).ToArray();
        if (doubles.Length == 0)
            return;
        HashSet<RuntimeEntry> running = _runtimes.Where(r => r.HasStarted == true).ToHashSet();
        foreach (IGrouping<string, RuntimeEntry> same in doubles.Where(g => !g.Any(running.Contains)))
            Reader.Miss(Gap.Refused);           // the order stays as long as the target is open, and may be the wrong one
        RuntimeEntry[] inOrder = _runtimes.OrderBy(r => r.Status == RuntimeEntry.Ready && !running.Contains(r)).ToArray();
        _runtimes.Clear();
        _runtimes.AddRange(inOrder);
    }

    /// <summary>
    /// See <see cref="RuntimeEntry.HasStarted"/>. What is missing in this look does not count: a copy that does not run has nothing
    /// where the runtime would have its threads, and that looks like a hole as well.
    /// </summary>
    private bool? HasStarted(RuntimeEntry entry)
    {
        bool? hasStarted = null;
        Reader.Trial(() =>
        {
            AttemptOne(() =>
            {
                if (entry.Runtime is not ClrRuntime runtime)
                    return;
                if (runtime.Threads.Length != 0)
                    hasStarted = true;
                else if (runtime.AppDomains.Length == 0 && runtime.SystemDomain is null && runtime.SharedDomain is null && !HasHeap(runtime)
                         && Reader.Failures == 0 && !IsStopped)     // since the open began: ClrMD has asked before, and keeps what it was told
                    hasStarted = false;
            });
            return false;
        });
        // The answer says null then, and nothing else tells why. In its first moments a runtime has not made everything yet, and the
        // debugging DLL follows a pointer to nowhere: that is not refused, and the next call can see more.
        if (hasStarted is null && entry.Runtime is not null && Reader.Failures == 0)
            Reader.Miss(Reader.CanExist(Reader.LastShort) ? Gap.Refused : Gap.Inconsistent);
        return hasStarted;
    }

    private static bool HasHeap(ClrRuntime runtime)
    {
        try
        {
            return runtime.Heap.Segments.Length != 0;
        }
        catch (InvalidDataException)
        {
            return false;           // how ClrMD says that there is none
        }
    }

    /// <remarks>
    /// ClrMD must not keep names: it uses them itself, long before somebody here asks for one, for example in
    /// <see cref="ClrMethod.Name"/> or <see cref="ClrType.ElementType"/>. If a read is refused then, it makes up
    /// another name and stays with it, and nobody could tell later that it is not the right one.
    /// </remarks>
    private DataTargetOptions Options() => new()
    {
        FileLocator = new NoHostFiles(folder.EmptyImage, OnMissingFile),
        Limits = TargetReader.Limits,
        CacheOptions = new CacheOptions
        {
            CacheTypeNames = StringCaching.None,
            CacheMethodNames = StringCaching.None,
            CacheFieldNames = StringCaching.None,
        },
    };

    private void OnMissingFile(string name)
    {
        if (IsStopped)
            return;                 // the target did not refuse anything; the next call reads it
        Log.Write($"the target does not give the metadata or code of {Text.Quote(name)}");
        if (RuntimeNames.IsRuntime(name))
            _reader?.MissUnlessExplained(0);        // only memory, whose refusal is counted as such
        else
            _lacksMetadata |= _reader?.MissMetadata() == false;
    }

    private static IEnumerable<RuntimeEntry> FindRuntimes(DataTarget target, TargetReader reader, DataTargetOptions options)
    {
        var known = new HashSet<ulong>();
        foreach (ClrInfo info in target.ClrVersions)
        {
            known.Add(info.ModuleInfo.ImageBase);
            yield return new RuntimeEntry
            {
                Flavor = info.Flavor == ClrFlavor.Desktop ? "framework" : "core",
                Module = reader.NameOfModule(info.ModuleInfo.ImageBase) ?? info.ModuleInfo.FileName,
                Base = info.ModuleInfo.ImageBase,
                Version = info.Version.Major == 0 ? null : info.Version.ToString(),
                SingleFile = info.IsSingleFile,
                Info = RuntimeView.Of(info, reader, options),
                Arch = ArchOf(info.ModuleInfo, reader),
                Reason = OtherBitness(ArchOf(info.ModuleInfo, reader), reader is DumpReader),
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
                    Module = reader.NameOfModule(module.ImageBase) ?? module.FileName,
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
    private static string OtherBitness(string? arch, bool isDump) => arch is null || arch == Architecture ? ""
        : arch == "x86" && isDump ? "it is 32-bit code in a dump that a 64-bit program wrote; a dump written by a 32-bit one can be inspected"
        : $"it is {arch} code, and this helper inspects {Architecture}";

    private void FindDac(RuntimeEntry entry, DacSources dacs)
    {
        WantedDac wanted = WantedDac.For(entry.Info!);
        entry.DacName = wanted.Name;
        _mayDownload = dacs.AllowDownload && dacs.Servers.Count != 0;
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
            Log.Write($"{Text.Quote(entry.Module)} {entry.Version}: {entry.Reason}");
        if (entry.Dac is null)
            return;
        try
        {
            Load(entry);
        }
        catch (Exception e)
        {
            // Memory was missing, or the runtime is still starting. The next call tries again.
            Log.Write(Text.Quote(entry.Module), e);
        }
    }

    private ClrRuntime Load(RuntimeEntry entry)
    {
        _isStale = true;
        if (entry.Runtime is null)
        {
            ClrRuntime runtime = entry.Info!.CreateRuntime(entry.Dac!.Path, ignoreMismatch: false);
            _typeNames.Add(TypeNames.Install(runtime, Reader));
            entry.Runtime = runtime;
        }
        return entry.Runtime;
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
            string all = string.Join(", ", _runtimes.Take(16).Select((r, i) => $"{i}: {Text.Quote(r.Module)} {r.Version}".TrimEnd()));
            throw new OpException("bad_arg", $"'runtime' has to be one of {_runtimes.Count} ({all})");
        }
        RuntimeEntry entry = _runtimes[index];
        string what = $"{Text.Quote(entry.Module)} {entry.Version}".TrimEnd();
        switch (entry.Status)
        {
            case RuntimeEntry.Unsupported:
                throw new OpException("clr_unsupported", $"{what} cannot be inspected: {entry.Reason}");
            case RuntimeEntry.DacUntrusted:
                throw new OpException("dac_untrusted", $"the debugging DLL for {what} was refused: {entry.Reason}");
            case RuntimeEntry.DacMissing:
                throw new OpException("dac_missing", $"no debugging DLL for {what}: {entry.Reason}",
                    $"it is {entry.DacName} of exactly this version" + (_mayDownload
                        ? ", and Microsoft's symbol server did not give it: it may be unknown there, or not reachable from this PC"
                        : "; set symbols.allow_download to fetch it from Microsoft"));
        }
        if (_isStale)
            Flush();                // only for a dump; a refresh has come before any other call
        ClrRuntime runtime = Load(entry);
        // The domains have to come first. About some of them the 32-bit debugging DLL of .NET Framework is asked
        // for a file name that they do not have; it then follows a variable without a value. After any other
        // question that is left-over text, whose refused reads look like holes.
        _listed.Remove(runtime);
        _places.Remove(runtime);
        Images.Clear();
        long failures = Reader.Failures;
        CheckCount(runtime.AppDomains.Length, TargetReader.Limits.MaxAppDomains);
        if (Reader.Failures == failures && !IsStopped)
            _listed.Add(runtime);           // ClrMD has read the modules of all domains with them
        return runtime;
    }

    /// <summary>
    /// Where the modules of a runtime lie. What is missing there is not counted here, since most answers do not need it; whoever
    /// does has to look at <see cref="ModulePlaces.IsWhole"/>.
    /// </summary>
    public ModulePlaces PlacesOf(ClrRuntime runtime)
    {
        if (_places.TryGetValue(runtime, out ModulePlaces? known))
            return known;
        Reader.Trial(() =>
        {
            long failures = Reader.Failures;
            ClrModule[] all = [];
            AttemptOne(() => all = runtime.EnumerateModules().ToArray());
            var found = new List<(ulong, ulong, ClrModule)>();
            bool isWhole = _listed.Contains(runtime) && all.Length != 0 && all.Length < TargetReader.Limits.MaxModules;
            foreach (ClrModule module in all)
            {
                AttemptOne(() =>
                {
                    long before = Reader.Failures;
                    if (!IsKnown(module))
                        isWhole = false;
                    else if (module.ImageBase != 0 && module.Layout != ModuleLayout.Flat && module.Size is not 0 and ulong size && Reader.Failures == before)
                        found.Add((module.ImageBase, module.ImageBase + size, module));
                });
            }
            known = new ModulePlaces(found.ToArray(), all.Select(m => m.ImageBase).ToHashSet(), isWhole && Reader.Failures == failures && !IsStopped);
            return false;
        });
        return _places[runtime] = known!;
    }

    /// <summary>
    /// Notes a hole when a module may be missing in the list, or what it is called. This is for an answer that depends on it,
    /// like that something is in none of them.
    /// </summary>
    public void CheckModules(ClrRuntime runtime)
    {
        if (!PlacesOf(runtime).IsWhole && !Reader.Incomplete)
            Reader.Miss(Gap.Refused);
    }

    /// <summary>
    /// Whether the name of a module and its place could be read, or that it has none. Somebody can have asked for them before, so
    /// that no read is refused now. The assembly is told after the place, and the layout with the size; .NET Framework
    /// tells no layout.
    /// </summary>
    private static bool IsKnown(ClrModule module) => module.AssemblyAddress != 0 && (module.IsDynamic || module.Name is not null)
        && (module.ImageBase == 0 || module.Layout != ModuleLayout.Unknown || module.AppDomain.Runtime.ClrInfo.Flavor != ClrFlavor.Core);

    /// <summary>
    /// What a module is called, without a folder. Null when it was made at run time, and when the name could not be read. That is
    /// counted, also when somebody else has asked for it before: ClrMD does not look again.
    /// </summary>
    public string? NameOf(ClrModule? module)
    {
        long failures = Reader.Failures;
        if (module?.Name is string name)
            return RuntimeNames.Leaf(name);
        if (module is { IsDynamic: false } && Reader.Failures == failures)
            Reader.Miss(Gap.Refused);
        return null;
    }

    /// <summary>The threads that a runtime knows. For whoever needs all of them: see <see cref="HasAllThreads"/>.</summary>
    public IReadOnlyList<ClrThread> ThreadsOf(ClrRuntime runtime)
    {
        long failures = Reader.Failures;
        CheckCount(runtime.Threads.Length, TargetReader.Limits.MaxThreads);
        if (Reader.Failures != failures || IsStopped)
            _cut.Add(runtime);
        return runtime.Threads;
    }

    /// <summary>
    /// Whether nothing was missing when the list of threads was read. ClrMD does that once in a call and stays with what it
    /// got, so whoever asks for the list again sees no refused read.
    /// </summary>
    public bool HasAllThreads(ClrRuntime runtime) => ThreadsOf(runtime).Count != 0 && !_cut.Contains(runtime);

    /// <summary>
    /// Notes a hole when a list has nothing in it, or as much as ClrMD hands out at most. It is for the things
    /// that every running .NET program has: none of them means that they were not found.
    /// </summary>
    public void CheckCount(int count, int most)
    {
        if (count >= most)
            Reader.Miss(Gap.Cut);
        else if (count == 0)
            Reader.MissUnlessExplained(0);
    }

    /// <summary>
    /// What a type is called; null when the target does not give the name. ClrMD makes up another one then, like
    /// "Node+System.Collections.Concurrent.ConcurrentDictionary&lt;T1, T2&gt;", and stays with it. It is also null,
    /// and nothing is missing, when there is no name: see <see cref="WhyNameless"/>.
    /// </summary>
    public string? NameOf(ClrType type)
    {
        if (_names.TryGetValue(type, out string? name))
            return name;
        if (IsStopped)
            return null;            // and that is nothing to remember: it says nothing about the type
        bool mayBeUnloaded = MayBeUnloaded(type.Module);
        if (mayBeUnloaded)
        {
            // When the debugging DLL has no name for a type, ClrMD looks into the metadata. For what is left of a
            // module, the DLL follows pointers to freed memory then. ClrMD does it once for a module: now.
            Reader.Trial(() =>
            {
                type.Module!.GetTypeByName("?");
                return false;
            });
        }
        long failures = Reader.Failures;
        name = type.Name;
        if (IsStopped)
            return null;
        if (Reader.Failures != failures)
            name = null;        // or ClrMD has made up another one
        else if (name is null && (type.MetadataToken & 0xFFFFFF) == 0)
            _nameless[type] = "dynamic";
        else if (name is null)
            ExplainNoName(type, mayBeUnloaded);
        // ClrMD takes the star of a one-dimensional array with a lower bound for a type argument.
        return _names[type] = name?.Replace("<*>", "[*]", StringComparison.Ordinal);
    }

    /// <summary>
    /// The look above may have missed something and ClrMD does not look again, so a name that is not there does not show that
    /// the module is gone. Its domain tells that.
    /// </summary>
    private void ExplainNoName(ClrType type, bool mayBeUnloaded)
    {
        bool? isUnloaded = mayBeUnloaded ? IsUnloaded(type.Module!.AppDomain) : false;
        if (isUnloaded == true)
            _nameless[type] = "unloaded";
        else if (isUnloaded == false)
            MissName(type.Module);  // otherwise nobody knows, which is counted already
    }

    /// <summary>
    /// Notes that something has no name although no read was refused. Names are in the metadata, and a program can
    /// destroy that, or the headers that lead to it, so that nobody can dump it. The thing itself was found, so
    /// nothing else is missing.
    /// </summary>
    /// <param name="module">Where the name should be; without it nobody can say later whether the same is missing again.</param>
    public void MissName(ClrModule? module = null) => Reader.Miss(Gap.Metadata, module?.Address ?? 0);

    /// <summary>
    /// The name of a method without its type; null when the target does not give it. ClrMethod.Name reads the
    /// signature and the name of the type again to find out where one ends and the other begins; here both are
    /// known already, except for types with arguments, whose name looks different in the signature.
    /// </summary>
    public string? NameOf(ClrMethod method)
    {
        (string? whole, string? known) = SignatureOf(method);
        if (known is null)
            return null;
        if (NameOf(method.Type) is string type && known.StartsWith(type + ".", StringComparison.Ordinal))
            return known[(type.Length + 1)..];
        // ClrMethod.Name is what is behind the last dot, but System.Collections.IEnumerator.get_Current is one name.
        if (EndOfArguments(known) is > 0 and int end && end < known.Length - 1 && known[end] == '.')
            return known[(end + 1)..];
        if (whole is null)
            return null;
        long failures = Reader.Failures;
        string? name = method.Name;
        return Reader.Failures == failures && !IsStopped ? name : null;
    }

    /// <summary>The place behind the arguments of the type in a signature like "List`1[[System.Int32, mscorlib]].Add"; 0 when there are none.</summary>
    private static int EndOfArguments(string signature)
    {
        int start = signature.IndexOf("[[", StringComparison.Ordinal), depth = 0;
        for (int i = start; i >= 0 && i < signature.Length; i++)
        {
            depth += signature[i] switch { '[' => 1, ']' => -1, _ => 0 };
            if (depth == 0)
                return i + 1;
        }
        return 0;
    }

    /// <summary>
    /// Whether no method can be at an address, whatever is there: it lies in a module without .NET, or
    /// outside of all modules and of all memory that the runtime has for code. This is for an address that the
    /// debugging DLL could not judge, because it took what is there for pointers. While a module may be missing in the
    /// list of the runtime, it is false for every address.
    /// <para>
    /// It is false in every module of the runtime, too. Their headers are not asked: the program can have overwritten them, and
    /// then they look like those of a native module.
    /// </para>
    /// </summary>
    public bool CannotBeManaged(ClrRuntime runtime, ulong address)
    {
        ModulePlaces places = PlacesOf(runtime);
        if (!places.IsWhole || places.At(address) is not null)
            return false;
        if (Reader.IsInNativeModule(address, places.Bases) is bool isNative)
            return isNative;
        if (HeapsOf(runtime) is not ClrNativeHeapInfo[] heaps || heaps.Any(h => h.MemoryRange.Contains(address)))
            return false;
        // A program in a single file maps the modules of the runtime where Windows does not know of them.
        bool isOutside = false;
        Reader.Trial(() =>
        {
            long failures = Reader.Failures;
            bool isOutsideOfAll = false;
            bool ok = AttemptOne(() => isOutsideOfAll = runtime.EnumerateModules().Where(m => m.ImageBase != 0).All(m => IsOutside(m, address)));
            isOutside = ok && isOutsideOfAll && Reader.Failures == failures && !IsStopped;
            return false;
        });
        return isOutside;
    }

    /// <summary>
    /// Whether an address is certainly not in a module.
    /// </summary>
    private static bool IsOutside(ClrModule module, ulong address) =>
        SizeOf(module) is not 0 and ulong size && (address < module.ImageBase || address - module.ImageBase >= size);

    /// <summary>
    /// The size of a module in memory; 0 when it cannot be told. .NET Framework takes it from the headers of the image, where the
    /// program can write what it wants. So the metadata at least has to be inside.
    /// </summary>
    public static ulong SizeOf(ClrModule module)
    {
        ulong size = module.Size, metadata = module.MetadataAddress;
        return metadata == 0 || (metadata >= module.ImageBase && metadata - module.ImageBase < size) ? size : 0;
    }

    /// <summary>
    /// The memory in which the runtime keeps what it makes for itself: code of methods, small pieces of code of its own, and its
    /// records. Null when a part of the list is missing, which is not counted here.
    /// </summary>
    public ClrNativeHeapInfo[]? HeapsOf(ClrRuntime runtime)
    {
        if (_heaps.TryGetValue(runtime, out ClrNativeHeapInfo[]? heaps))
            return heaps;
        Reader.Trial(() =>
        {
            long failures = Reader.Failures;
            ClrNativeHeapInfo[] found = [];
            if (AttemptOne(() => found = runtime.EnumerateClrNativeHeaps().Where(h => h.MemoryRange.Length != 0).ToArray())
                && Reader.Failures == failures && !IsStopped && found.Length != 0)
                heaps = found;
            return false;
        });
        return _heaps[runtime] = heaps;
    }

    /// <summary>
    /// The signature of a method. <c>Whole</c> is null when a part of it cannot be read; then <c>Name</c> is what
    /// is left for certain, "Type.Method", or null as well.
    /// </summary>
    public (string? Whole, string? Name) SignatureOf(ClrMethod method)
    {
        if (_signatures.TryGetValue(method.MethodDesc, out (string? Whole, string? Name) known))
            return known;
        if (IsStopped)
            return default;
        long failures = Reader.Failures;
        if (NameOf(method.Type) is string type && TypeNames.IsCut(type))
            return _signatures[method.MethodDesc] = NameInMetadata(method) is string name ? ($"{type}.{name}(...)", $"{type}.{name}") : (null, null);
        string? text = method.Signature;
        int end = text?.IndexOf('(', StringComparison.Ordinal) ?? -1;
        if (IsStopped)
            return default;
        if (end > 0 && Reader.Failures == failures)
        {
            known = (text, text![..end]);
        }
        else
        {
            if (Reader.Failures == failures)
                MissName(method.Type.Module);
            // Type arguments are read separately, like parameters, and may be missing or wrong as well.
            if (end > 0 && !text.AsSpan(0, end).ContainsAny('[', '<', '`'))
                known = (null, text![..end]);
        }
        return _signatures[method.MethodDesc] = known;
    }

    /// <summary>The name of a method alone, without type arguments; null, and that is counted, when it cannot be read.</summary>
    private string? NameInMetadata(ClrMethod method)
    {
        long failures = Reader.Failures;
        string? name = Ops.ObjectsMetadata.Read(this, method.Type.Module)?.MethodName(method.MetadataToken);
        if (name is null && Reader.Failures == failures)
            MissName(method.Type.Module);
        return name;
    }

    /// <summary>
    /// Why <see cref="NameOf"/> is null although nothing is missing: "dynamic" for the home of methods that were
    /// made at run time and are in no assembly, "unloaded" when its assembly is gone and only objects are
    /// left. Null for all others.
    /// </summary>
    public string? WhyNameless(ClrType type) => NameOf(type) is null ? _nameless.GetValueOrDefault(type) : null;

    /// <summary>
    /// Whether a module of .NET Framework is only what is left of one: its application domain was unloaded, but its
    /// memory is not collected yet. Its record looks like that of a module made at run time then, and the debugging DLL
    /// takes it for one. Null when nobody knows, and so not either whether it was a file.
    /// </summary>
    public bool? IsUnloaded(ClrModule module) =>
        module is { IsDynamic: true, ImageBase: 0, MetadataAddress: 0 } ? IsUnloaded(module.AppDomain) : false;

    /// <summary>
    /// Whether an application domain was unloaded and is only not collected yet. Null when nobody knows; that is
    /// counted as missing.
    /// </summary>
    public bool? IsUnloaded(ClrAppDomain domain)
    {
        const int FirstDomain = 1;          // it lives as long as the process
        if (domain.Runtime.ClrInfo.Flavor != ClrFlavor.Desktop || domain.Id == FirstDomain)
            return false;
        long failures = Reader.Failures;
        using var dac = new Ops.JitDac(domain.Runtime);
        if (dac.StageOf(domain.Address) is Ops.DomainStage stage and >= Ops.DomainStage.Creating and <= Ops.DomainStage.Closed)
            return stage >= Ops.DomainStage.Exited;
        Reader.MissUnlessExplained(failures);
        return null;
    }

    /// <summary>
    /// Only .NET Framework unloads AppDomains, and never the first one. That the module has an assembly tells
    /// that its record was read; otherwise all of it is zero, too.
    /// </summary>
    private static bool MayBeUnloaded(ClrModule? module) => module is { IsDynamic: true, ImageBase: 0, MetadataAddress: 0 }
        && module.AssemblyAddress != 0 && module.AppDomain is { Id: > 1 } domain
        && domain.Runtime.ClrInfo.Flavor == ClrFlavor.Desktop;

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
            Log.Write($"given up after missing memory: {e.GetType().Name}: {Text.Quote(e.Message)}");
            return false;
        }
    }

    /// <summary>The same for one of many things, where any error costs only that one: it counts as a hole.</summary>
    public bool AttemptOne(Action step)
    {
        long failures = Reader.Failures;
        try
        {
            step();
            return true;
        }
        catch (Exception e) when (e is not OpException)
        {
            Log.Write($"left out: {e.GetType().Name}: {Text.Quote(e.Message)}");
            Reader.MissUnlessExplained(failures);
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
        {
            entry.Runtime?.FlushCachedData();
            if (entry.Runtime is not null)
                Ops.ObjectsFresh.ForgetHeap(entry.Runtime);
        }
        (_reader as IWastesMemory)?.Wasted.Forget();
        _isStale = false;
    }

    private static IEnumerable<TargetModule> ModulesOf(JsonElement args) =>
        Args.List(args, "modules").Select(m => new TargetModule(Args.Address(m, "base", 0), RuntimeNames.Leaf(Args.Text(m, "name"))));

    private static IEnumerable<TargetThread> ThreadsOf(JsonElement args) =>
        Args.List(args, "threads").Select(t => new TargetThread(
            (uint)Args.Address(t, "tid", 0), Args.Address(t, "teb", 0),
            t.TryGetProperty("regs", out JsonElement regs) ? Contexts.Build(RuntimeInformation.ProcessArchitecture, regs) : null));
}
