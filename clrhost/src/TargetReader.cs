using System;
using System.Buffers;
using System.Collections.Generic;
using System.Linq;
using System.Runtime.InteropServices;
using System.Security.Cryptography;
using System.Threading;
using Microsoft.Diagnostics.Runtime;
using Microsoft.Diagnostics.Runtime.DataReaders.Implementation;

namespace Pry.ClrHost;

/// <summary>A range of the target's memory that somebody is going to read from start to end.</summary>
internal readonly record struct Extent(ulong Start, ulong End);

/// <summary>Why something is missing in an answer (contract C3).</summary>
internal enum Gap
{
    /// <summary>The target or the dump does not give this memory, or the registers of a thread.</summary>
    Refused,

    /// <summary>The same for the metadata of a module: without it nothing in there has a name.</summary>
    Metadata,

    /// <summary>A garbage collection is running, so the heap cannot be followed.</summary>
    Gc,

    /// <summary>What was read does not add up: it changed meanwhile, or it is damaged.</summary>
    Inconsistent,

    /// <summary>It was found, but did not fit into the answer.</summary>
    Cut,

    /// <summary>It is there, but this program cannot read such a thing; asking again gives the same.</summary>
    Unsupported,
}

/// <summary>
/// The target as ClrMD sees it, and the honest account of what could not be read.
/// <para>
/// ClrMD and the debugging DLL hide a failed read: they return a shorter list or a name like "Unknown".
/// So every read that did not give all of its bytes is noted here. Whoever answers a call has to look at
/// <see cref="Stop"/> and <see cref="Holes"/> after every step, and must not claim more than they allow.
/// </para>
/// </summary>
internal abstract class TargetReader : IDataReader, IThreadReader
{
    private const ulong LowestAddress = 0x10000;            // Windows maps nothing below
    private const ulong HighestAddress = 0x7FFF_FFFF_0000;  // nor above, for a process
    private const ulong HighestAddress32 = 0xFFFF_0000;
    private const ulong NoThreadBlock = 0x7FFF_FFFF_FFFF_0000;     // an address that no process has
    private const int MaxNoted = 1 << 20;

    private readonly HashSet<ulong> _refused = new();         // pages that somebody needed
    private readonly HashSet<ulong> _metadata = new();        // pages that belong to the metadata of a module
    private readonly int[] _gaps = new int[Enum.GetValues<Gap>().Length];     // those that are not a refused page
    private readonly HashSet<ulong> _nameless = new();        // the modules whose metadata does not say what it should, though no read was refused
    private bool _isUntold;                                   // the same of a module that nobody named
    private List<ulong>? _onTrial;                            // the pages that Trial has added to _refused
    private ulong? _lastRefused;
    private readonly HashSet<uint> _ended = new();
    private uint? _tebOf;                                     // the thread whose thread block is read next
    private ulong? _goneTeb;                                  // what is read next of one that is gone
    private ulong? _decoy;                                    // the page of an address that this program made up
    private Extent? _fence;                                   // what a search reads when it leaves its list
    private bool _isFenceReached;
    private StopReason _stop;
    private CancellationToken _cancelled;
    private ModuleInfo[]? _modules;
    private HashSet<ulong>? _bases;

    /// <summary>Limits for what a target may make ClrMD do.</summary>
    public static DataTargetLimits Limits { get; } = new()
    {
        MaxPESections = 96,         // the most that Windows loads
        MaxPEExportNames = 100_000,
        MaxPEDebugDirectories = 64,
        MaxThreads = 20_000,
        MaxModules = 20_000,
        MaxAppDomains = 1_000,
    };

    public abstract string DisplayName { get; }

    public abstract Architecture Architecture { get; }

    public abstract int ProcessId { get; }

    public bool IsThreadSafe => false;

    public OSPlatform TargetPlatform => OSPlatform.Windows;

    public int PointerSize => Architecture == Architecture.X86 ? 4 : 8;

    /// <summary>Why reading ended before its time. It stays that way until the next call.</summary>
    public StopReason Stop
    {
        get
        {
            if (_stop == StopReason.None && _cancelled.IsCancellationRequested)
                _stop = StopReason.Cancelled;
            return _stop;
        }

        protected set
        {
            if (_stop == StopReason.None)
                _stop = value;
        }
    }

    /// <summary>In how many places something is missing in this call.</summary>
    public int Holes => _refused.Count + _gaps.Sum();

    /// <summary>The same by reason; reasons that did not occur are left out.</summary>
    public IReadOnlyDictionary<string, int> Gaps
    {
        get
        {
            int metadata = _refused.Count(_metadata.Contains);
            var gaps = new Dictionary<string, int>();
            foreach (Gap gap in Enum.GetValues<Gap>())
            {
                int pages = gap switch { Gap.Refused => _refused.Count - metadata, Gap.Metadata => metadata, _ => 0 };
                if (pages + _gaps[(int)gap] is > 0 and int count)
                    gaps[gap.ToString().ToLowerInvariant()] = count;
            }
            return gaps;
        }
    }

    /// <summary>
    /// What it is that <see cref="Gap.Metadata"/> counts, in a few letters: the same in two calls, also of two helpers, when
    /// the same is missing in both. Null when nothing is, or when nobody can say what.
    /// </summary>
    public string? Lost
    {
        get
        {
            ulong[] pages = [.. _refused.Where(_metadata.Contains).Order()];
            if (_isUntold || _refused.Count >= MaxNoted || pages.Length + _nameless.Count == 0)
                return null;
            ulong[] all = [.. pages, 0, .. _nameless.Order()];
            return Convert.ToHexStringLower(SHA256.HashData(MemoryMarshal.AsBytes<ulong>(all)).AsSpan(0, 8));
        }
    }

    /// <summary>
    /// How often something was missing in this call, the same thing twice counted twice. A step was complete
    /// only if this is the same before and after it: <see cref="Holes"/> stays, too, when a step runs into a
    /// hole that is known already.
    /// </summary>
    public long Failures { get; private set; }

    /// <summary>Where the last read began that the target did not serve to its end.</summary>
    public ulong LastShort { get; private set; }

    /// <summary>Whether an answer of this call may leave something out.</summary>
    public bool Incomplete => Stop != StopReason.None || Holes != 0;

    /// <summary>
    /// Whether something was missing that a look at another moment, or in another dump, may well give. What does not fit into
    /// an answer, and what this program cannot read at all, says nothing about the rest.
    /// </summary>
    public bool HasHoles => Stop != StopReason.None || _refused.Count + _gaps[(int)Gap.Refused] + _gaps[(int)Gap.Metadata]
        + _gaps[(int)Gap.Gc] + _gaps[(int)Gap.Inconsistent] != 0;

    /// <summary>What is being walked, in ascending order; in whole pages.</summary>
    protected Extent[] Walked { get; private set; } = [];

    /// <summary>Starts the account of a new call.</summary>
    public void Begin(CancellationToken cancelled)
    {
        _refused.Clear();
        Array.Clear(_gaps);
        _nameless.Clear();
        _isUntold = false;
        Failures = 0;
        _lastRefused = null;
        _stop = StopReason.None;
        _cancelled = cancelled;
        _bases = null;
        Walk([]);
    }

    /// <summary>Whether a process of this bitness can have memory at an address at all.</summary>
    public bool CanExist(ulong address) =>
        address >= LowestAddress && address < (PointerSize == 8 ? HighestAddress : HighestAddress32);


    /// <summary>Whether Windows has loaded a module at exactly this address, so that it has a file.</summary>
    public bool IsLoadedModule(ulong address) =>
        (_bases ??= ListModules().Select(m => m.Base).ToHashSet()).Contains(address);

    /// <summary>
    /// Does a step in which ClrMD may use what an earlier user left in a buffer from the shared pool. All such
    /// buffers of this thread are filled with <paramref name="address"/>, all bits set, also after every
    /// read: some readers borrow the same buffers for a moment. That the address is refused, if somebody
    /// follows it, says nothing about the target, so it is no hole.
    /// </summary>
    public void WithDecoy(ulong address, Action step)
    {
        _decoy = PageCache.PageOf(address);
        try
        {
            PlaceDecoy();
            step();
        }
        finally
        {
            _decoy = null;
        }
    }

    /// <summary>
    /// Does a step in which the debugging DLL searches a list towards its start, but does not know where that is. The read
    /// of <paramref name="size"/> bytes at <paramref name="address"/>, the item before the first one, gets nothing, so the search ends
    /// there. The target has refused nothing, so it is no hole.
    /// </summary>
    /// <returns>Whether the search came that far. Then it has looked at all items before.</returns>
    public bool WithFence(ulong address, uint size, Action step)
    {
        _fence = new Extent(address, address + size);
        _isFenceReached = false;
        try
        {
            step();
            return _isFenceReached;
        }
        finally
        {
            _fence = null;
        }
    }

    /// <summary>
    /// Does a step on trial: if it returns false, nothing counts that was missing in it. This is for a look
    /// that can fail without a meaning. What stopped the reading stays.
    /// </summary>
    public bool Trial(Func<bool> step)
    {
        List<ulong>? outer = _onTrial;
        ulong? lastRefused = _lastRefused;
        long failures = Failures;
        int[] gaps = (int[])_gaps.Clone();
        ulong[] nameless = [.. _nameless];
        bool isUntold = _isUntold;
        _onTrial = [];
        bool counts = true;
        try
        {
            return counts = step();
        }
        finally
        {
            if (counts)
            {
                outer?.AddRange(_onTrial);
            }
            else
            {
                _refused.ExceptWith(_onTrial);
                gaps.CopyTo(_gaps, 0);
                _nameless.IntersectWith(nameless);
                _isUntold = isUntold;
                Failures = failures;
                _lastRefused = lastRefused;
            }
            _onTrial = outer;
        }
    }

    /// <summary>
    /// Notes that something is missing that no refused read tells of. After a stop it is only counted as a
    /// failure: what is missing then was not read, which is no gap.
    /// </summary>
    /// <param name="gap">Why it is missing.</param>
    /// <param name="module">For <see cref="Gap.Metadata"/>: the module whose metadata it is; 0 when that is not known.</param>
    public void Miss(Gap gap = Gap.Inconsistent, ulong module = 0)
    {
        Failures++;
        if (Stop != StopReason.None)
            return;
        _gaps[(int)gap]++;
        if (gap == Gap.Metadata && module != 0)
            _nameless.Add(module);
        else if (gap == Gap.Metadata)
            _isUntold = true;
    }

    /// <summary>
    /// Notes that something does not add up, unless something was missing since <paramref name="failures"/>
    /// was read: that explains it.
    /// </summary>
    public void MissUnlessExplained(long failures)
    {
        if (Failures == failures)
            Miss();
    }

    /// <summary>
    /// Notes that the read which was refused last was for the metadata of a module, and remembers the page:
    /// ClrMD asks for a file only once, but reads the memory again in every call. False when there was no such
    /// read: then no later call will tell that the metadata is missing.
    /// </summary>
    public bool MissMetadata()
    {
        if (_lastRefused is ulong page && _refused.Contains(page))
        {
            _metadata.Add(page);
            return true;
        }
        Miss(Gap.Metadata);
        return false;
    }

    /// <summary>
    /// Whether the address lies in a loaded module that has nothing to do with .NET (true), in another module
    /// (false), or in none (null). It is false, too, when that cannot be read.
    /// </summary>
    /// <param name="address">The address.</param>
    /// <param name="managed">Where the modules start that a runtime lists: whatever their headers say, they are not native.</param>
    public bool? IsInNativeModule(ulong address, IReadOnlySet<ulong> managed)
    {
        bool? isNative = false;
        Trial(() =>
        {
            long failures = Failures;
            if (PlaceOf(address) is not TargetModule module)
                isNative = Failures == failures ? null : false;
            else if (!managed.Contains(module.Base) && !RuntimeNames.IsRuntime(module.Name) && !RuntimeNames.IsProgram(module.Name) && Read(module.Base + 0x3C, out uint header))
                isNative = IsNative(module, header);
            return false;
        });
        return isNative;
    }

    /// <summary>The module that Windows has loaded around an address; null when there is none, or when its size cannot be read.</summary>
    public TargetModule? PlaceOf(ulong address)
    {
        TargetModule module = ListModules().Where(m => m.Base <= address).OrderByDescending(m => m.Base).FirstOrDefault();
        return module.Base != 0 && Read(module.Base + 0x3C, out uint header) && Read(module.Base + header + 24 + 56, out uint size)
            && address - module.Base < size ? module : null;
    }

    /// <summary>The address that a module exports under a name; 0 when it has no such export.</summary>
    public ulong ExportOf(ulong image, string name) => ModuleInfo.TryCreate(this, image, NameOfModule(image) ?? "", Limits)?.GetExportSymbolAddress(name) ?? 0;

    private bool IsNative(TargetModule module, uint header)
    {
        const int ComDescriptor = 14;       // the directory that every .NET module has
        if (!Read(module.Base + header + 24, out ushort magic))
            return false;
        ulong directories = module.Base + header + 24 + (magic == 0x20B ? 112u : 96u);
        return Read(directories - 4, out uint count)
            && (count <= ComDescriptor || (Read(directories + ComDescriptor * 8, out ulong found) && found == 0))
            && ModuleInfo.TryCreate(this, module.Base, module.Name, Limits)?.GetExportSymbolAddress("RTR_HEADER") == 0;
    }

    /// <summary>Announces a walk through these ranges, so that their memory can come in larger pieces.</summary>
    public void Walk(IEnumerable<Extent> extents)
    {
        Walked = extents.Where(e => e.Start < e.End && CanExist(e.End - 1))
                        .Select(e => new Extent(PageCache.PageOf(e.Start), PageCache.PageOf(e.End - 1) + PageCache.PageSize))
                        .OrderBy(e => e.Start).ToArray();
    }

    /// <summary>
    /// Reads the longest prefix that the target gives. This never throws: the debugging DLL calls it from
    /// native code, where an exception would end the process.
    /// </summary>
    public int Read(ulong address, Span<byte> buffer)
    {
        try
        {
            if (buffer.IsEmpty || Stop != StopReason.None)
                return 0;
            if (PointerSize == 4 && address >> 32 == uint.MaxValue)
                address = (uint)address;            // sign-extended by the debugging DLL
            if (_fence is Extent fence && address == fence.Start && address + (uint)buffer.Length == fence.End)
            {
                _isFenceReached = true;
                return 0;
            }

            uint? tebOf = _tebOf;
            _tebOf = null;
            int got = ReadPrefix(address, buffer);
            if (Stop != StopReason.None)
                return 0;
            if (got < buffer.Length && !IsOfEndedThread(tebOf, address, buffer.Length))
            {
                LastShort = address;
                Refuse(address + (uint)got);
            }
            return got;
        }
        catch (Exception e)
        {
            Log.Write($"a read at 0x{address:x} failed: {e.GetType().Name}");
            Miss(Gap.Refused);
            return 0;
        }
        finally
        {
            if (_decoy is not null)
                PlaceDecoy();
        }
    }

    public unsafe bool Read<T>(ulong address, out T value) where T : unmanaged
    {
        T read = default;
        bool ok = Read(address, new Span<byte>(&read, sizeof(T))) == sizeof(T);
        value = ok ? read : default;
        return ok;
    }

    public T Read<T>(ulong address) where T : unmanaged
    {
        Read(address, out T value);
        return value;
    }

    public bool ReadPointer(ulong address, out ulong value)
    {
        if (PointerSize == 8)
            return Read(address, out value);
        bool ok = Read(address, out uint half);
        value = half;
        return ok;
    }

    public ulong ReadPointer(ulong address)
    {
        ReadPointer(address, out ulong value);
        return value;
    }

    /// <summary>What the target calls the module at an address.</summary>
    public string? NameOfModule(ulong imageBase) => ListModules().FirstOrDefault(m => m.Base == imageBase).Name;

    /// <summary>
    /// The modules in which a .NET runtime may be, and no others: nobody asks for the rest, and every
    /// further module header is one more thing that a hostile target may have prepared.
    /// </summary>
    public IEnumerable<ModuleInfo> EnumerateModules()
    {
        if (_modules is not null)
            return _modules;
        TargetModule[] all = ListModules().ToArray();
        if (all.Length == 0)
            Miss();                 // every process has modules
        foreach (TargetModule nameless in all.Where(m => m.Name.Length == 0))
            Miss(Gap.Refused);      // any of them may be the one with the runtime
        TargetModule[] places = all.Where(m => RuntimeNames.MayHoldRuntime(m.Name)).ToArray();
        Prefetch(places.Select(m => new Extent(m.Base, m.Base + PageCache.PageSize)));
        var found = new List<ModuleInfo>();
        foreach (TargetModule place in places)
        {
            long failures = Failures;
            if (ModuleInfo.TryCreate(this, place.Base, RuntimeNames.ForClrMD(place.Name), Limits) is ModuleInfo module)
                found.Add(module);
            else
                MissUnlessExplained(failures);      // it is loaded, so it has a header, but not one that can be used
        }
        return _modules = found.ToArray();
    }

    public bool GetThreadContext(uint threadID, uint contextFlags, Span<byte> context)
    {
        try
        {
            if (Stop != StopReason.None)
                return false;
            if (TryGetContext(threadID, context))
                return true;
        }
        catch (Exception e)
        {
            Log.Write($"no registers of thread {threadID}: {e.GetType().Name}");
        }
        finally
        {
            if (_decoy is not null)
                PlaceDecoy();
        }
        Miss(Gap.Refused);          // without registers its stack looks empty
        return false;
    }

    public abstract IEnumerable<uint> EnumerateOSThreadIds();

    /// <summary>
    /// ClrMD asks for the thread block (TEB) of a thread and then reads the bounds of its stack there. When it gets
    /// none it takes the one that the runtime has noted. Without an id there is no thread in Windows, either no longer
    /// or not yet, and the .NET Framework has noted nothing for one that was never started: what was in that memory
    /// before would be taken for an address.
    /// </summary>
    public ulong GetThreadTeb(uint osThreadId)
    {
        _tebOf = osThreadId;
        return osThreadId == 0 ? NoThreadBlock : FindTeb(osThreadId);
    }

    protected abstract ulong FindTeb(uint osThreadId);

    /// <summary>
    /// Whether a thread that the runtime lists is gone from Windows: it is not in the list of threads, and not
    /// even its thread block is left. That happens for a moment whenever a thread ends, and for good when
    /// somebody has terminated it. A thread that is only too new for the list has a thread block.
    /// </summary>
    public bool HasEnded(uint osThreadId) => _ended.Contains(osThreadId);

    /// <summary>To be called when the target is looked at anew.</summary>
    protected void ForgetThreads() => _ended.Clear();

    /// <summary>
    /// Whether a refused read only shows that a thread has ended, or that there is none; that is no gap. ClrMD
    /// makes two of them: for the upper bound of the stack, and then for the lower one.
    /// </summary>
    private bool IsOfEndedThread(uint? tebOf, ulong address, int size)
    {
        bool isSecond = address == _goneTeb;
        _goneTeb = null;
        if (isSecond)
            return true;
        if (tebOf == 0 && address == NoThreadBlock + (uint)PointerSize)
        {
            _goneTeb = address + (uint)PointerSize;
            return true;
        }
        if (tebOf is not uint thread || size != PointerSize || address % PageCache.PageSize != (uint)PointerSize
            || !EnumerateOSThreadIds().Any() || EnumerateOSThreadIds().Contains(thread))
            return false;
        _ended.Add(thread);
        _goneTeb = address + (uint)PointerSize;
        return true;
    }

    /// <summary>Nothing to do: <see cref="RemoteReader.Refresh"/> has already dropped what was cached.</summary>
    public void FlushCachedData()
    {
    }

    /// <summary>All modules of the target; the names have no folder.</summary>
    protected abstract IEnumerable<TargetModule> ListModules();

    /// <summary>The bytes from <paramref name="address"/> on, up to the first one that is refused.</summary>
    protected abstract int ReadPrefix(ulong address, Span<byte> buffer);

    protected abstract bool TryGetContext(uint threadId, Span<byte> context);

    /// <summary>Brings memory that will be needed. What is refused here is no hole yet.</summary>
    protected virtual void Prefetch(IEnumerable<Extent> extents)
    {
    }

    /// <summary>The index of the walked range that contains the address; -1 when there is none.</summary>
    protected int FindWalked(ulong address)
    {
        int low = 0, high = Walked.Length - 1;
        while (low <= high)
        {
            int middle = (low + high) / 2;
            if (address < Walked[middle].Start)
                high = middle - 1;
            else if (address >= Walked[middle].End)
                low = middle + 1;
            else
                return middle;
        }
        return -1;
    }

    private void Refuse(ulong address)
    {
        ulong page = PageCache.PageOf(address);
        if (page == _decoy)
            return;
        Failures++;
        _lastRefused = page;
        if (_refused.Count < MaxNoted && _refused.Add(page))
            _onTrial?.Add(page);
    }

    /// <summary>The next buffer for a CONTEXT that this thread gets from the pool is the one that came back last.</summary>
    private void PlaceDecoy()
    {
        byte[] buffer = ArrayPool<byte>.Shared.Rent(Contexts.SizeOf(Architecture));
        Array.Fill(buffer, byte.MaxValue);
        ArrayPool<byte>.Shared.Return(buffer);
    }
}
