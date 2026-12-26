using System;
using System.Collections.Generic;
using System.Linq;
using System.Runtime.CompilerServices;
using System.Security.Cryptography;
using System.Text.Json;
using Microsoft.Diagnostics.Runtime;

namespace Pry.ClrHost.Ops;

/// <summary>
/// What an answer about objects was read from, so that <c>objects_still</c> can look again whether it was right.
/// <para>
/// The garbage collector moves objects while they are read. A reference from before and the memory at that
/// address from after give the values of another object, often of the same type, and nothing looks wrong. But if
/// all references are the same after the last read as when they were followed, and so is the memory behind them,
/// then the objects were in their places.
/// </para>
/// </summary>
internal sealed class ObjectsSeen(TargetReader reader, ClrHeap heap)
{
    private const int MaxBytes = 32 << 20, MaxKept = 8;

    private static readonly ConditionalWeakTable<Session, List<ObjectsSeen>> s_kept = new();

    private readonly List<Note> _notes = [];
    private readonly bool _isLive = reader is RemoteReader;
    private readonly bool _wasCalm = heap.CanWalkHeap;
    private readonly HashSet<string> _young = Places(heap, young: true), _old = Places(heap, young: false);
    private int _bytes;

    private readonly record struct Note(int Row, ulong Address, byte[] Bytes, bool IsNumber)
    {
        public bool WasRefused { get; init; }

        /// <summary>Numbers that belong together. If they are others now, they may have been of two moments before.</summary>
        public bool IsWhole { get; init; }
    }

    public string Token { get; } = Convert.ToHexStringLower(RandomNumberGenerator.GetBytes(16));

    /// <summary>The row that is being read. What is read for row -1 belongs to all of them.</summary>
    public int Row { get; set; } = -1;

    /// <summary>While something is read that never moves, or that no answer will rest on: numbers are not noted.</summary>
    public bool IsFixed { get; set; }

    /// <summary>While many objects are tried of which only a few will be in the answer: nothing is noted.</summary>
    public bool IsOff { get; set; }

    /// <summary>
    /// Reads something, all of it or nothing. A number may change without anything having moved; a reference, a
    /// method table, a length and the text of a string may not.
    /// </summary>
    public bool Read(ulong address, Span<byte> buffer, bool isNumber = false)
    {
        if (reader.Read(address, buffer) == buffer.Length)
        {
            Add(address, buffer, isNumber);
            return true;
        }
        Refused(address, buffer.Length);
        return false;
    }

    public bool ReadPointer(ulong address, out ulong value)
    {
        Span<byte> bytes = stackalloc byte[reader.PointerSize];
        bool ok = Read(address, bytes);
        value = !ok ? 0 : bytes.Length == 8 ? BitConverter.ToUInt64(bytes) : BitConverter.ToUInt32(bytes);
        return ok;
    }

    public void Add(ulong address, ReadOnlySpan<byte> bytes, bool isNumber)
    {
        if (!_isLive || IsOff || (IsFixed && isNumber) || _bytes > MaxBytes)
            return;
        _bytes += bytes.Length + 32;
        _notes.Add(new Note(Row, address, bytes.ToArray(), isNumber));
    }

    /// <summary>
    /// Notes the bytes of a value that has several parts, or is too large for the processor to write it at once. The program
    /// can be in the middle of writing it, and then the value was never there.
    /// </summary>
    public void AddWhole(ulong address, int size)
    {
        const int Most = 4096;
        if (!_isLive || IsOff || size <= reader.PointerSize || size > Most || _bytes > MaxBytes)
            return;
        byte[] bytes = new byte[size];
        bool isRead = false;
        // What is in between of the parts, or was left out of the answer, is no gap in it.
        reader.Trial(() => isRead = reader.Read(address, bytes) == size);
        if (!isRead)
            return;
        _bytes += size + 32;
        _notes.Add(new Note(Row, address, bytes, true) { IsWhole = true });
    }

    /// <summary>Notes what could not be read, which is an answer too, and wrong if it can be read afterwards.</summary>
    public void Refused(ulong address, int size)
    {
        if (_isLive && !IsOff)
            _notes.Add(new Note(Row, address, new byte[size], false) { WasRefused = true });
    }

    /// <summary>Keeps this for the question that follows; null for a dump, where nothing moves.</summary>
    public string? Keep(Session session)
    {
        if (!_isLive)
            return null;
        List<ObjectsSeen> kept = s_kept.GetOrCreateValue(session);
        if (kept.Count == MaxKept)
            kept.RemoveAt(0);
        kept.Add(this);
        return Token;
    }

    public static ObjectsSeen? Find(Session session, string token) =>
        s_kept.GetOrCreateValue(session).Find(s => s.Token == token);

    /// <summary>The rows that cannot be relied on; all of them when -1 is among them.</summary>
    /// <param name="hasMoved">Whether objects may have moved in between, any of the whole heap.</param>
    /// <param name="mixed">The rows with a value whose parts may be of two moments.</param>
    public IReadOnlyCollection<int> Changed(ClrHeap now, out bool hasMoved, out IReadOnlyCollection<int> mixed)
    {
        hasMoved = true;
        mixed = [];
        // A number that differs is a newer value if no object has moved, and otherwise maybe that of another object.
        bool noneMoved = _wasCalm && _young.IsSubsetOf(Places(now, young: true)) && _old.SetEquals(Places(now, young: false));
        hasMoved = !noneMoved;
        if (_bytes > MaxBytes)
            return [-1];
        reader.Walk(Merge());
        HashSet<int> changed = [], others = [];
        foreach (Note note in _notes.OrderBy(n => n.Address))
        {
            if (changed.Contains(note.Row) || (note.IsNumber && noneMoved && !note.IsWhole))
                continue;
            byte[] again = new byte[note.Bytes.Length];
            bool isRead = false;
            // What was refused before is no hole now.
            if (note.WasRefused)
                reader.WithDecoy(note.Address, () => isRead = reader.Read(note.Address, again) == again.Length);
            else
                isRead = reader.Read(note.Address, again) == again.Length && again.AsSpan().SequenceEqual(note.Bytes);
            if (isRead == note.WasRefused)
                (note.IsWhole ? others : changed).Add(note.Row);
        }
        reader.Walk([]);
        others.ExceptWith(changed);
        mixed = others;
        return changed;
    }

    /// <summary>The ranges of the notes, with neighbours in one, for the reader.</summary>
    private IEnumerable<Extent> Merge()
    {
        ulong start = 0, end = 0;
        foreach (Note note in _notes.OrderBy(n => n.Address))
        {
            if (note.Address > end + PageCache.PageSize)
            {
                if (end != 0)
                    yield return new Extent(start, end);
                start = note.Address;
            }
            end = Math.Max(end, note.Address + (uint)note.Bytes.Length);
        }
        if (end != 0)
            yield return new Extent(PageCache.PageOf(start), end);
    }

    /// <summary>
    /// Where the generations are. Without a garbage collection new objects only fill the youngest one, or
    /// give it more room; each collection that moves objects changes the borders of the others.
    /// </summary>
    private static HashSet<string> Places(ClrHeap heap, bool young) => heap.Segments
        .Where(s => (s.Kind == GCSegmentKind.Generation0) == young)
        .Select(s => s.Kind switch
        {
            GCSegmentKind.Generation0 => $"{s.Start:x}",
            GCSegmentKind.Generation1 or GCSegmentKind.Generation2 => $"{s.Kind} {s.Start:x} {s.End:x}",
            GCSegmentKind.Ephemeral => $"{s.Start:x} {s.Generation0.Start:x} {s.Generation1.Start:x} {s.Generation2.Start:x}",
            _ => "",                // large objects stay where they are
        }).ToHashSet();
}

/// <summary>
/// Whether what an answer about objects was read from is still the same. Comes as a call of its own, so that
/// nothing on the way remembers the memory of the first look.
/// </summary>
internal sealed class ObjectsStill : IOp
{
    public string Name => "objects_still";

    public object Run(Session s, JsonElement args)
    {
        ObjectsSeen? seen = ObjectsSeen.Find(s, Args.Text(args, "token"));
        bool isCalm = false, hasMoved = true;
        IReadOnlyCollection<int> changed = [-1], mixed = [];
        ObjectsLook.Attempt(s, () =>
        {
            ClrHeap heap = ObjectsLook.HeapOf(s, s.Runtime(args));
            isCalm = heap.CanWalkHeap;          // false while a garbage collection is moving objects
            if (seen is not null && isCalm)
                changed = seen.Changed(heap, out hasMoved, out mixed);
        });
        return new { known = seen is not null, calm = isCalm && !s.IsStopped, moved = hasMoved, changed, mixed };
    }
}
