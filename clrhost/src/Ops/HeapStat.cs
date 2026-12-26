using System;
using System.Buffers.Binary;
using System.Collections.Generic;
using System.Linq;
using System.Text.Json;
using Microsoft.Diagnostics.Runtime;

namespace Pry.ClrHost.Ops;

/// <summary>Counts the objects on the garbage-collected heap by type.</summary>
internal sealed class HeapStat : IOp
{
    private const int MaxRows = 20_000;

    public string Name => "heap_stat";

    public object Run(Session s, JsonElement args)
    {
        int top = Args.Number(args, "top", 0);
        int minCount = Args.Number(args, "min_count", 0);
        var rows = new RowList(s.Reader);
        HeapWalk? walk = null;
        int types = 0, below = 0;
        s.Attempt(() =>
        {
            walk = new HeapWalk(s, s.Runtime(args).Heap);
            walk.Run();
            HeapKind[] kinds = walk.Kinds.Where(k => k.Count >= minCount).OrderByDescending(k => k.Bytes).ToArray();
            types = kinds.Length;
            below = walk.Kinds.Count(k => k.Count < minCount);
            foreach (HeapKind kind in kinds.Take(top is > 0 and < MaxRows ? top : MaxRows))
            {
                if (!rows.Add(Describe(s, kind)))
                    break;
            }
        });
        // Every running .NET program has objects: when none was found, nothing is known about them.
        bool isKnown = walk is { Objects: > 0 };
        return new
        {
            rows,
            objects = isKnown ? walk!.Objects : (long?)null,
            bytes = isKnown ? walk!.Bytes : (ulong?)null,
            segments = isKnown ? walk!.Segments : (int?)null,
            omitted_types = types - rows.Count,         // by top, or because the answer is full
            types_below_min_count = below,
        };
    }

    private static Row Describe(Session s, HeapKind kind)
    {
        // After a stop nobody gives a name any more, and to ask for it can cost as much memory as before: see WastedMemory.
        bool canAsk = !s.IsStopped;
        Row row = new Row()
            .Text("type", canAsk ? s.NameOf(kind.Type) : null)
            .Text("module", kind.Type.Module?.Name is string name ? RuntimeNames.Leaf(name) : null)
            .Address("method_table", kind.Type.MethodTable)
            .Set("count", kind.Count)
            .Set("bytes", kind.Bytes);
        return canAsk && s.WhyNameless(kind.Type) is string why ? row.Set("kind", why) : row;
    }
}

/// <summary>The objects of one type.</summary>
internal sealed class HeapKind(ClrType type)
{
    public ClrType Type => type;

    public long Count { get; set; }

    public ulong Bytes { get; set; }
}

/// <summary>
/// Goes through the heap object by object. ClrMD can do that as well, but it says nothing when it gives up in
/// the middle of a segment, and it takes the contents of arrays for pointers to find out things that nobody
/// needs here: their refused reads look like missing parts of the heap.
/// </summary>
internal sealed class HeapWalk(Session session, ClrHeap heap)
{
    private readonly TargetReader _reader = session.Reader;
    private readonly uint _pointer = (uint)session.Reader.PointerSize;
    private readonly Dictionary<ulong, HeapKind> _kinds = new();
    private readonly Dictionary<ulong, ulong> _buffers = new();
    private readonly byte[] _window = new byte[0x10000];
    private bool _isMoving;             // a garbage collection is running
    private bool _isExplained;          // why the walk through a segment ended
    private ulong _windowStart;
    private int _windowSize;

    public IEnumerable<HeapKind> Kinds => _kinds.Values;

    public long Objects { get; private set; }

    public ulong Bytes { get; private set; }

    /// <summary>How many segments were looked at.</summary>
    public int Segments { get; private set; }

    /// <summary>Gets every object: its type, address and size.</summary>
    public Action<ClrType, ulong, ulong>? OnObject { get; init; }

    public void Run()
    {
        _isMoving = !heap.CanWalkHeap;
        if (_isMoving)
            _reader.Miss(Gap.Gc);
        session.CheckCount(heap.Segments.Length, int.MaxValue);
        foreach (MemoryRange range in heap.EnumerateAllocationContexts())
            _buffers[range.Start] = range.End;
        _reader.Walk(heap.Segments.Select(s => new Extent(s.Start, s.End)));

        foreach (ClrSegment segment in heap.Segments)
        {
            long failures = _reader.Failures;
            _isExplained = _isMoving;
            bool complete = Walk(segment);
            if (session.IsStopped)
                return;
            if (!complete && !_isExplained)
                _reader.MissUnlessExplained(failures);
            Segments++;
        }
    }

    /// <summary>False when the objects do not lead to the end of the segment.</summary>
    private bool Walk(ClrSegment segment)
    {
        bool large = segment.Kind is GCSegmentKind.Large;
        uint unit = large || segment.Kind is GCSegmentKind.Pinned ? 8 : _pointer;
        ulong at = segment.Start;
        while (at < segment.End)
        {
            // A thread's allocation buffer is free memory without an object in it, followed by room for one.
            if (!large && segment.Kind is not GCSegmentKind.Frozen && _buffers.TryGetValue(at, out ulong end))
            {
                if (end < at || end >= segment.End)
                    return end == segment.End;
                at = end + Align(3 * _pointer, unit);
                continue;
            }

            if (!TryLook(at, segment.End, out ulong methodTable, out uint length) || session.IsStopped)
                return false;
            if (KindOf(methodTable) is not HeapKind kind || session.IsStopped)
                return false;
            // A string has a terminating zero that its length does not count.
            ulong size = (uint)kind.Type.StaticSize
                + (ulong)(uint)kind.Type.ComponentSize * (kind.Type.IsString ? length + 1UL : length);
            size = Math.Max(size, 3 * _pointer);
            if (size > segment.End - at)
                return false;
            kind.Count++;
            kind.Bytes += size;
            Objects++;
            Bytes += size;
            OnObject?.Invoke(kind.Type, at, size);
            at += Align(size, unit);
        }
        return true;
    }

    private HeapKind? KindOf(ulong methodTable)
    {
        methodTable &= ~1UL;            // the garbage collector's mark
        if (_kinds.TryGetValue(methodTable, out HeapKind? kind))
            return kind;
        ClrType? type = null;
        _reader.Trial(() =>
        {
            type = methodTable == 0 ? null : heap.GetTypeByMethodTable(methodTable);
            return type is not null || !_isMoving;      // what is no type leads anywhere while objects are moved
        });
        if (type is null || session.IsStopped)
            return null;
        // ClrMD has stand-ins without a method table and a size for the types that it needs itself, such as
        // System.String, when it cannot read them. Nobody knows where the next object is then.
        if (type.MethodTable != methodTable || type.StaticSize <= 2 * _pointer)
        {
            _reader.MissUnlessExplained(0);
            _isExplained = true;
            return null;
        }
        return _kinds[methodTable] = new HeapKind(type);
    }

    /// <summary>The first two fields of an object; the second one is a length only if the type has one.</summary>
    private bool TryLook(ulong at, ulong end, out ulong methodTable, out uint length)
    {
        methodTable = length = 0;
        uint needed = _pointer + 4;
        if (end - at < needed)
            return false;
        if (at < _windowStart || at + needed > _windowStart + (uint)_windowSize)
        {
            _windowStart = at;
            _windowSize = _reader.Read(at, _window.AsSpan(0, (int)Math.Min((ulong)_window.Length, end - at)));
            if (_windowSize < needed)
                return false;
        }
        ReadOnlySpan<byte> fields = _window.AsSpan((int)(at - _windowStart));
        methodTable = _pointer == 8 ? BinaryPrimitives.ReadUInt64LittleEndian(fields) : BinaryPrimitives.ReadUInt32LittleEndian(fields);
        length = BinaryPrimitives.ReadUInt32LittleEndian(fields[(int)_pointer..]);
        return true;
    }

    private static ulong Align(ulong value, uint unit) => (value + unit - 1) & ~(ulong)(unit - 1);
}
