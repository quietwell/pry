using System;
using System.Collections.Generic;
using System.Linq;
using System.Runtime.InteropServices;
using Microsoft.Diagnostics.Runtime;

namespace Pry.ClrHost.Ops;

/// <summary>
/// Finds every piece of machine code that a runtime knows. It asks the debugging DLL for the method at one address
/// after the other, going from each method to its neighbour, so nothing depends on names, types or
/// metadata: code of generic methods, of methods made at run time and of versions that were replaced is found too.
/// </summary>
internal sealed class JitWalk(Session session, ClrRuntime runtime, JitDac dac)
{
    private const ulong Unit = 16;                          // the debugging DLL finds a method from any address in it
    private const int MaxHeaps = 100_000;
    public const uint MaxCodeSize = 1 << 28;
    private const uint ReadyToRun = 0x00525452, Ngen = 0x0045474E;      // "RTR\0", "NGE\0"
    private const uint ComponentOfComposite = 0x20;
    private const int RuntimeFunctions = 102;

    private readonly TargetReader _reader = session.Reader;

    private readonly Dictionary<ulong, JitImage> _images = new();

    private Extent[] _known = [];


    /// <summary>What precompiled code a module has; known after <see cref="Precompiled"/>.</summary>
    public JitImage ImageOf(ClrModule module) => _images.GetValueOrDefault(module.Address);

    private readonly record struct Region(ulong Start, ulong End);

    /// <summary>Announces the memory that this walk is going to read, so that it comes in large pieces.</summary>
    public void Prefetch(ClrModule[] modules)
    {
        var extents = new List<Extent>();
        extents.AddRange(CodeHeaps().Select(h => new Extent(h.Start, h.End)));
        var known = new List<Extent>(extents) { ImageAt(runtime.ClrInfo.ModuleInfo.ImageBase, runtime.ClrInfo.ModuleInfo.ImageSize) };
        known.AddRange(modules.Where(m => m.ImageBase != 0).Select(m => ImageAt(m.ImageBase, (long)m.Size)));
        IEnumerable<ClrAppDomain?> domains = runtime.AppDomains.Append(runtime.SystemDomain).Append(runtime.SharedDomain);
        IEnumerable<ClrNativeHeapInfo> heaps = domains.Where(d => d is not null).SelectMany(d => d!.EnumerateLoaderAllocatorHeaps())
            .Concat(modules.SelectMany(m => m.EnumerateLoaderAllocatorHeaps()));
        foreach (ClrNativeHeapInfo heap in heaps)
        {
            known.Add(new Extent(heap.MemoryRange.Start, heap.MemoryRange.End));
            if (heap.Kind is NativeHeapKind.HighFrequencyHeap or NativeHeapKind.LowFrequencyHeap)
                extents.Add(known[^1]);
        }
        _known = known.ToArray();
        _reader.Walk(Merge(extents));
    }

    private static Extent ImageAt(ulong start, long size) => new(start, start + (ulong)Math.Clamp(size, 0, uint.MaxValue));

    // ------------------------------------------------ compiled in the process ----

    public IEnumerable<JitCode> Jitted() => CodeHeaps().SelectMany(Forward);

    private Region[]? _heaps;

    /// <summary>The used parts of the code heaps.</summary>
    private Region[] CodeHeaps()
    {
        if (_heaps is not null)
            return _heaps;
        Region[] whole = runtime.EnumerateJitManagers().SelectMany(m => m.EnumerateNativeHeaps())
            .Select(h => new Region(h.MemoryRange.Start, h.MemoryRange.End)).Where(h => h.Start < h.End).Distinct().ToArray();
        session.CheckCount(whole.Length, MaxHeaps);
        return _heaps = Used(whole) ?? whole;
    }

    /// <summary>
    /// How far each heap is filled. The debugging DLL tells only how much is reserved, and to look there gives
    /// refused reads that cannot be told from holes. The runtime's own list knows it. Its entries start in the
    /// same way in every version that was looked at: next, heap, start, end, start of the first page. They are
    /// believed only if they fit to all that the debugging DLL says; null otherwise.
    /// </summary>
    private Region[]? Used(Region[] whole)
    {
        var used = new List<Region>();
        var left = whole.ToHashSet();
        ulong at = dac.FirstCodeHeap();
        for (int i = 0; at != 0; i++)
        {
            uint size = (uint)_reader.PointerSize;
            if (i > whole.Length || !_reader.ReadPointer(at, out ulong next) || !_reader.ReadPointer(at + 2 * size, out ulong start)
                || !_reader.ReadPointer(at + 3 * size, out ulong end) || !_reader.ReadPointer(at + 4 * size, out ulong first))
                return null;
            Region heap = whole.FirstOrDefault(h => h.Start == first);
            if (!left.Remove(heap) || start < first || start - first >= PageCache.PageSize || end < start || end > heap.End)
                return null;
            used.Add(new Region(start, end));
            at = next;
        }
        return left.Count == 0 ? used.ToArray() : null;
    }

    private IEnumerable<JitCode> Forward(Region heap)
    {
        ulong last = 0;
        for (ulong at = heap.Start; at < heap.End && !session.IsStopped;)
        {
            if (At(at) is not JitCode code || code.Start <= last || code.Start < heap.Start)
            {
                at = (at & ~(Unit - 1)) + Unit;             // the end of a method, a stub, or something freed
                continue;
            }
            foreach (JitCode one in Between(last, code))
                yield return one;
            last = code.Start;
            ulong end = Math.Max(at + 1, code.Start + code.Size);
            at = (end + Unit - 1) & ~(Unit - 1);
        }
    }

    /// <summary>This method, after those that start between the last one and it: two can share a unit.</summary>
    private Stack<JitCode> Between(ulong last, JitCode code)
    {
        var found = new Stack<JitCode>([code]);
        while (At(code.Start - 1) is JitCode before && before.Start > last && before.Start < code.Start)
            found.Push(code = before);
        return found;
    }

    /// <summary>The code at an address. Null when there is none, or when it makes no sense, which is a hole.</summary>
    private JitCode? At(ulong address, bool isOnlyCode = false)
    {
        if (!dac.TryGetCode(address, out JitCode code, isOnlyCode))
            return null;
        if (code.Start <= address && code.Size is > 0 and < MaxCodeSize && code.ColdSize < MaxCodeSize)
            return code;
        if (!session.IsStopped)
            _reader.Miss();
        return null;
    }

    // ------------------------------------------------ compiled before ----

    /// <summary>
    /// The code of an image. Of a ReadyToRun image these are the methods that the runtime has taken from it so
    /// far, as it does when one is called for the first time. An NGEN image has its methods ready, used or not.
    /// </summary>
    public IEnumerable<JitCode> Precompiled(ClrModule module, bool withNgen)
    {
        ulong image = module.ImageBase;
        // An assembly that lies in memory as in its file has no such code, and nothing is where its headers say.
        // .NET Framework does not tell the two forms apart, but it loads its NGEN images as Windows modules.
        bool isMapped = runtime.ClrInfo.Flavor == ClrFlavor.Core ? module.Layout != ModuleLayout.Flat : _reader.IsLoadedModule(image);
        if (image == 0 || !isMapped || !PortableExecutable.TryFindNativeHeader(_reader, image, out ulong header) || !_reader.Read(header, out uint signature))
            return [];
        switch (signature)
        {
            case ReadyToRun:
                if (!_reader.Read(header + 8, out uint flags))
                    return [];
                if ((flags & ComponentOfComposite) == 0)
                {
                    _images[module.Address] = JitImage.ReadyToRun;
                    return OfReadyToRun(image, header);
                }
                _images[module.Address] = JitImage.Composite;       // the code is in an image that several modules share
                return [];
            case Ngen:
                _images[module.Address] = JitImage.Ngen;
                return withNgen ? OfNgen(image, header) : [];
            default:
                return [];
        }
    }

    private IEnumerable<JitCode> OfReadyToRun(ulong image, ulong header)
    {
        if (!_reader.Read(header + 12, out uint sections))
            yield break;
        Region table = default;
        for (uint i = 0; i < Math.Min(sections, 1000) && table.End == 0; i++)
        {
            if (!_reader.Read(header + 16 + i * 12, out DirectoryEntry section))
                yield break;
            if (section.Type == RuntimeFunctions)
                table = new Region(image + section.Address, image + section.Address + section.Size);
        }
        uint entry = _reader.PointerSize == 8 ? 12u : 8u;
        ulong count = (table.End - table.Start) / entry;
        if (count == 0)
            yield break;
        if (!_reader.Read(table.Start, out uint first) || !_reader.Read(table.Start + (count - 1) * entry, out uint last))
            yield break;

        // Asked about a method that was never used, the debugging DLL looks for the next one before it that was,
        // and does not stop at the start of the table: it goes on until it hits memory that is not there.
        // That refused read says nothing about the target, unless the page is one that should be there: then it
        // may be the reason why a method was not found.
        // It may also stop sooner. It takes what lies before the table for entries, and one of them can happen to begin where a
        // method in use does. Then it follows the rest of this entry, to anywhere. So it is stopped where it leaves the table.
        ulong before = table.Start - entry;
        bool isStartKnown = IsStartOfTable(before, entry, image + first);
        if (!isStartKnown && !session.IsStopped)
            _reader.Miss();                                         // then the headers are not those that the runtime has read
        ulong nothing = isStartKnown ? 0 : FirstUnreadableBelow(table.Start);
        if (!isStartKnown && (nothing >= image || _known.Any(e => e.Start <= nothing && nothing < e.End)))
            _reader.Miss(Gap.Refused);
        for (ulong at = image + last; at >= image + first && !session.IsStopped;)
        {
            JitCode? code = null;
            ulong ip = at;
            long failures = _reader.Failures;
            bool isAtStart = false;
            if (isStartKnown)
                isAtStart = _reader.WithFence(before, entry, () => code = InImage(ip));
            else
                _reader.WithDecoy(nothing, () => code = InImage(ip));
            if (code is not JitCode found)
            {
                // It has looked at every function before this one only if it came to the start.
                if (isStartKnown && !isAtStart && !session.IsStopped)
                    _reader.MissUnlessExplained(failures);
                yield break;
            }
            yield return found;
            at = found.Start - 1;
        }
    }

    /// <summary>
    /// Whether the table of functions starts for the runtime, too, where the headers of the image say, which the program can
    /// overwrite. The debugging DLL goes by what the runtime noted: asked about the byte before the first function, it finds nothing at
    /// once. If the table went on there, it would look at the entry before.
    /// </summary>
    private bool IsStartOfTable(ulong before, uint entry, ulong firstFunction)
    {
        bool isEntry = true, isRead = false;
        _reader.Trial(() =>
        {
            long failures = _reader.Failures;
            isEntry = _reader.WithFence(before, entry, () => dac.TryGetCode(firstFunction - 1, out _));
            isRead = _reader.Failures == failures;
            return false;
        });
        return isRead && !isEntry;
    }

    /// <summary>The start of the first page below an address that the target does not give.</summary>
    private ulong FirstUnreadableBelow(ulong address)
    {
        ulong page = PageCache.PageOf(address);
        for (bool isThere = true; isThere && page > PageCache.PageSize && !session.IsStopped;)
        {
            page -= PageCache.PageSize;
            _reader.WithDecoy(page, () => isThere = _reader.Read(page, out byte _));
        }
        return page;
    }

    private JitCode? InImage(ulong address)
    {
        if (!dac.TryGetCode(address, out JitCode code))
            return null;
        // what lies before the table may look like an entry of it
        return code.Start <= address && code.IsPrecompiled && code.Size is > 0 and < MaxCodeSize ? code : null;
    }

    private IEnumerable<JitCode> OfNgen(ulong image, ulong header)
    {
        // CORCOMPILE_HEADER of .NET Framework 4: its ninth directory is the table of the code, which starts with
        // three regions: often used, other, and rarely used code.
        if (!_reader.Read(header + 4, out ushort version) || version != 1
            || !_reader.Read(header + 0x48, out uint table) || !_reader.Read(header + 0x4C, out uint size) || size != 0x2C)
        {
            _reader.Miss();
            yield break;
        }
        for (uint i = 0; i < 3; i++)
        {
            if (!_reader.Read(image + table + i * 8, out uint start) || !_reader.Read(image + table + i * 8 + 4, out uint length))
                yield break;
            for (ulong at = image + start + length; at > image + start && !session.IsStopped;)
            {
                // It would check the type of the method first, which may not have been made yet.
                if (At(at - 1, isOnlyCode: true) is not JitCode code)
                    break;
                bool isPart = code.Start < image + start;       // of a method that starts in another region
                if (isPart && (code.ColdStart < image + start || code.ColdStart >= at))
                    break;
                if (!isPart)
                    yield return code;
                at = isPart ? code.ColdStart : code.Start;
            }
        }
    }

    private static IEnumerable<Extent> Merge(IEnumerable<Extent> extents)
    {
        Extent? last = null;
        foreach (Extent extent in extents.OrderBy(e => e.Start))
        {
            if (last is Extent open && extent.Start <= open.End)
            {
                last = new Extent(open.Start, Math.Max(open.End, extent.End));
                continue;
            }
            if (last is Extent done)
                yield return done;
            last = extent;
        }
        if (last is Extent end)
            yield return end;
    }

    [StructLayout(LayoutKind.Sequential)]
    private readonly struct DirectoryEntry
    {
        public readonly uint Type;
        public readonly uint Address;
        public readonly uint Size;
    }
}

/// <summary>What precompiled code a module has.</summary>
internal enum JitImage
{
    None,
    ReadyToRun,

    /// <summary>ReadyToRun, but its code is in an image that it shares with others.</summary>
    Composite,
    Ngen,
}
