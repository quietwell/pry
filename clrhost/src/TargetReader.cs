using System;
using System.Collections.Generic;
using System.Linq;
using System.Runtime.InteropServices;
using System.Threading;
using Microsoft.Diagnostics.Runtime;
using Microsoft.Diagnostics.Runtime.DataReaders.Implementation;

namespace Pry.ClrHost;

/// <summary>A range of the target's memory that somebody is going to read from start to end.</summary>
internal readonly record struct Extent(ulong Start, ulong End);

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
    private const int MaxNoted = 1 << 20;

    private readonly HashSet<ulong> _refused = new();         // pages that somebody needed
    private int _missing;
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
    public int Holes => _refused.Count + _missing;

    /// <summary>
    /// How often something was missing in this call, the same thing twice counted twice. A step was complete
    /// only if this is the same before and after it: <see cref="Holes"/> stays, too, when a step runs into a
    /// hole that is known already.
    /// </summary>
    public long Failures { get; private set; }

    /// <summary>Whether an answer of this call may leave something out.</summary>
    public bool Incomplete => Stop != StopReason.None || Holes != 0;

    /// <summary>What is being walked, in ascending order; in whole pages.</summary>
    protected Extent[] Walked { get; private set; } = [];

    /// <summary>Starts the account of a new call.</summary>
    public void Begin(CancellationToken cancelled)
    {
        _refused.Clear();
        _missing = 0;
        Failures = 0;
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
    /// Does a step that may read an address which this program made up itself. That it is refused says
    /// nothing about the target, so it is no hole.
    /// </summary>
    public void WithDecoy(ulong address, Action step)
    {
        bool wasRefused = _refused.Contains(PageCache.PageOf(address));
        step();
        if (!wasRefused)
            _refused.Remove(PageCache.PageOf(address));
    }

    /// <summary>Notes that something is missing that no refused read tells of.</summary>
    public void Miss()
    {
        _missing++;
        Failures++;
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

            int got = ReadPrefix(address, buffer);
            if (Stop != StopReason.None)
                return 0;
            if (got < buffer.Length)
                Refuse(address + (uint)got);
            return got;
        }
        catch (Exception e)
        {
            Log.Write($"a read at 0x{address:x} failed: {e.Message}");
            Miss();
            return 0;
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

    /// <summary>
    /// The modules in which a .NET runtime may be, and no others: nobody asks for the rest, and every
    /// further module header is one more thing that a hostile target may have prepared.
    /// </summary>
    public IEnumerable<ModuleInfo> EnumerateModules()
    {
        if (_modules is not null)
            return _modules;
        TargetModule[] places = ListModules().Where(m => RuntimeNames.MayHoldRuntime(m.Name)).ToArray();
        Prefetch(places.Select(m => new Extent(m.Base, m.Base + PageCache.PageSize)));
        var found = new List<ModuleInfo>();
        foreach (TargetModule place in places)
        {
            if (ModuleInfo.TryCreate(this, place.Base, place.Name, Limits) is ModuleInfo module)
                found.Add(module);
            else
                Miss();             // it is loaded, so it has a header, but not one that can be used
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
            Log.Write($"no registers of thread {threadID}: {e.Message}");
        }
        Miss();                     // without registers its stack looks empty
        return false;
    }

    public abstract IEnumerable<uint> EnumerateOSThreadIds();

    public abstract ulong GetThreadTeb(uint osThreadId);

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
        Failures++;
        if (_refused.Count < MaxNoted)
            _refused.Add(PageCache.PageOf(address));
    }
}
