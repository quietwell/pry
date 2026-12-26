using System;
using System.Buffers.Binary;
using System.Collections.Generic;
using System.IO;
using System.Runtime.InteropServices;
using Microsoft.Diagnostics.Runtime;

namespace Pry.ClrHost.Ops;

/// <summary>A piece of code in a ReadyToRun image, and the method that the image gives it to.</summary>
/// <param name="Start">Where the code of the method starts.</param>
/// <param name="Size">Of the method's code with everything that follows its main part; without a rarely used part elsewhere.</param>
/// <param name="IsCold">Whether the address lies in that part.</param>
/// <param name="Row">Of the method in the metadata; 0 when the image does not tell.</param>
/// <param name="Instance">For a generic type or method: where its signature is, see <see cref="ReadyToRunImage.Signature"/>. Otherwise -1.</param>
internal readonly record struct ImageCode(ulong Start, uint Size, bool IsCold, int Row, int Instance);

/// <summary>
/// What a ReadyToRun image, code that was compiled before the program ran, says about its own code: where each
/// function is, and which method it belongs to.
/// <para>
/// The debugging DLL cannot be asked for that. It finds the methods that .NET has taken from the image so far; for
/// the code of any other one, and for what lies between two functions, it names the nearest method before it that was
/// taken, and does not say so.
/// </para>
/// <para>
/// The format is in docs/design/coreclr/botr/readytorun-format.md of dotnet/runtime. All of it comes from the target and
/// may be made to do harm, so every count is bounded by the size of what holds it.
/// </para>
/// </summary>
internal sealed class ReadyToRunImage
{
    private const uint Magic = 0x00525452;          // "RTR\0"
    private const uint IsComponent = 0x20;          // the code is in a composite image, which has that of several assemblies
    private const int RuntimeFunctions = 102, MethodEntries = 103, InstanceEntries = 109, HotColdMap = 120;
    private const int MaxSections = 1000, MaxTable = 64 << 20;

    private readonly TargetReader _reader;
    private readonly ulong _base;
    private readonly int _entrySize;                // x64: start, end, unwind data; x86: start, unwind data
    private readonly ulong _table;                  // where the functions are in the target
    private readonly byte[] _functions;
    private readonly int _count;
    private readonly byte[] _coldMap;
    private int[] _firsts = [];                     // the first function of each method, in ascending order
    private (int Row, int Instance)[] _methods = [];

    private ReadyToRunImage(TargetReader reader, ulong image, ulong table, byte[] functions, byte[] coldMap)
    {
        _table = table;
        _reader = reader;
        _base = image;
        _entrySize = reader.PointerSize == 8 ? 12 : 8;
        _functions = functions;
        _coldMap = coldMap;
        for (_count = functions.Length / _entrySize; _count > 0 && Begin(_count - 1) is 0 or uint.MaxValue; _count--)
        {
            // the table ends with entries that are none
        }
    }

    /// <summary>The image has the code of several assemblies, and its table of functions does not say which.</summary>
    public bool IsComposite { get; private init; }

    /// <summary>The section with the signatures of the generic methods.</summary>
    public byte[] Signatures { get; private set; } = [];

    /// <summary>
    /// The tables of the image at an address. Null when it has no such code, and when that, or a table, cannot be
    /// read or makes no sense: then the reader has a failure more than before.
    /// </summary>
    /// <param name="header">Where its header is.</param>
    public static ReadyToRunImage? Read(TargetReader reader, ulong image, ulong header, bool isComposite)
    {
        if (!reader.Read(header, out uint magic) || magic != Magic || !reader.Read(header + 8, out uint flags) || !reader.Read(header + 12, out uint sections))
            return null;
        if ((flags & IsComponent) != 0)
            return null;
        var places = new Dictionary<uint, Section>();
        for (uint i = 0; i < Math.Min(sections, MaxSections); i++)
        {
            if (!reader.Read(header + 16 + i * 12, out Section section))
                return null;
            places.TryAdd(section.Type, section);
        }
        if (Table(RuntimeFunctions) is not byte[] functions || Table(HotColdMap) is not byte[] coldMap)
            return null;
        var made = new ReadyToRunImage(reader, image, image + places.GetValueOrDefault((uint)RuntimeFunctions).Address, functions, coldMap) { IsComposite = isComposite };
        if (isComposite)
            return made;
        if (Table(MethodEntries) is not byte[] methods || Table(InstanceEntries) is not byte[] instances)
            return null;
        try
        {
            made.Signatures = instances;
            made.Assign(methods, instances);
            return made;
        }
        catch (Exception e) when (e is IndexOutOfRangeException or ArgumentException or OverflowException or InvalidDataException)
        {
            Log.Write($"the tables of the image at 0x{image:x} are damaged: {e.GetType().Name}");
            reader.Miss();
            return null;
        }

        byte[]? Table(uint type)
        {
            if (!places.TryGetValue(type, out Section section))
                return [];
            if (section.Size > MaxTable)
            {
                reader.Miss(Gap.Unsupported);
                return null;
            }
            byte[] bytes = new byte[section.Size];
            return reader.Read(image + section.Address, bytes) == bytes.Length ? bytes : null;
        }
    }

    /// <summary>
    /// Whether a refused read only shows that the debugging DLL found no method in use. It goes back from an address through the
    /// table of functions, entry by entry, to the nearest one whose method is in use. If there is none, it does not end at the
    /// start of the table, but where the memory ends: at the first place below the image that is not there.
    /// </summary>
    public bool IsEndOfSearch(ulong refused)
    {
        const int MaxPages = 1024;
        if (refused >= _base || (_table - refused) % (uint)_entrySize != 0 || _base - refused > MaxPages * PageCache.PageSize)
            return false;
        for (ulong page = PageCache.PageOf(refused) + PageCache.PageSize; page < _base; page += PageCache.PageSize)
        {
            if (!_reader.Read(page, out byte _))
                return false;
        }
        return true;
    }

    /// <summary>
    /// The code at an address; null when the image has no function there. It is also null, with a failure more, when
    /// that cannot be told.
    /// </summary>
    public ImageCode? Find(ulong address)
    {
        uint at = checked((uint)(address - _base));
        int index = FunctionAt(at);
        if (index < 0 || !TryGetEnd(index, out uint end) || at >= end)
            return null;
        int main = HotOf(index);
        int found = Array.BinarySearch(_firsts, main);
        if (found < 0)
            found = ~found - 1;                     // a funclet: it follows the main part of its method
        if (found < 0 || IsComposite)
            return new ImageCode(0, 0, false, 0, -1);
        int first = _firsts[found], next = found + 1 < _firsts.Length ? _firsts[found + 1] : _count;
        int last = Math.Min(next, FirstCold()) - 1;
        if (!TryGetEnd(Math.Max(first, last), out uint methodEnd))
            return null;
        if (methodEnd <= Begin(first))
        {
            _reader.Miss();                         // the functions are not in order
            return null;
        }
        return new ImageCode(_base + Begin(first), methodEnd - Begin(first), main != index, _methods[found].Row, _methods[found].Instance);
    }

    private uint Begin(int index) => BinaryPrimitives.ReadUInt32LittleEndian(_functions.AsSpan(index * _entrySize));

    /// <summary>The last function that starts at a place or before it; -1 when there is none.</summary>
    private int FunctionAt(uint at)
    {
        int low = 0, high = _count - 1;
        while (low <= high)
        {
            int middle = (low + high) / 2;
            if (Begin(middle) <= at)
                low = middle + 1;
            else
                high = middle - 1;
        }
        return high;
    }

    private bool TryGetEnd(int index, out uint end)
    {
        uint begin = Begin(index);
        uint second = BinaryPrimitives.ReadUInt32LittleEndian(_functions.AsSpan(index * _entrySize + 4));
        if (_entrySize == 12)
            end = second;
        else if (_reader.Read(_base + second, out uint length))         // the unwind data of x86 is nothing else
            end = unchecked(begin + length);
        else
            return (end = 0) != 0;
        if (end > begin && (index + 1 == _count || end <= Begin(index + 1)))
            return true;
        _reader.Miss();                             // they overlap, so nobody can tell whose code it is
        return false;
    }

    // Pairs of the first function of a rarely used part, and that of the method that it belongs to.
    private int FirstCold() => _coldMap.Length < 8 ? _count : BinaryPrimitives.ReadInt32LittleEndian(_coldMap);

    private int HotOf(int index)
    {
        int low = 0, high = _coldMap.Length / 8 - 1;
        while (low <= high)
        {
            int middle = (low + high) / 2;
            if (BinaryPrimitives.ReadInt32LittleEndian(_coldMap.AsSpan(middle * 8)) <= index)
                low = middle + 1;
            else
                high = middle - 1;
        }
        return high < 0 ? index : BinaryPrimitives.ReadInt32LittleEndian(_coldMap.AsSpan(high * 8 + 4));
    }

    // ------------------------------------------------------- which method ----

    private void Assign(byte[] methods, byte[] instances)
    {
        var owners = new Dictionary<int, (int Row, int Instance)>();
        foreach ((int function, int row) in Plain(methods))
            Add(function, (row, -1));
        foreach ((int function, int signature) in Generic(instances))
            Add(function, (0, signature));
        _firsts = [.. owners.Keys];
        Array.Sort(_firsts);
        _methods = Array.ConvertAll(_firsts, f => owners[f]);

        void Add(int function, (int, int) owner)
        {
            if ((uint)function >= (uint)_count)
                throw new InvalidDataException("a method without a function");
            if (!owners.TryAdd(function, owner))
                owners[function] = (0, -1);         // of several methods: no one of them is the right one
        }
    }

    /// <summary>
    /// The methods that are neither generic nor in a generic type. A NativeArray: groups of 16 rows of the metadata, each
    /// a binary tree of which only the branches with a method exist.
    /// </summary>
    private IEnumerable<(int Function, int Row)> Plain(byte[] table)
    {
        if (table.Length == 0)
            yield break;
        var data = new NativeData(table);
        int start = 0;
        uint head = data.Unsigned(ref start), count = head >> 2;
        int width = 1 << (int)(head & 3);
        if (width > 4 || (ulong)count / 16 * (uint)width > (uint)table.Length)
            throw new InvalidDataException("more methods than there is room for");
        for (uint row = 0; row < count; row++)
        {
            int at = checked(start + (int)data.Fixed(checked(start + (int)(row / 16) * width), width));
            bool isThere = true;
            for (uint bit = 8; bit != 0 && isThere; bit >>= 1)
            {
                int after = at;
                uint node = data.Unsigned(ref after);
                if ((row & bit) != 0 && (node & 2) != 0)
                    at = checked(at + (int)(node >> 2));
                else if ((row & bit) == 0 && (node & 1) != 0)
                    at = after;
                else if ((node & 3) == 0 && node >> 2 == (row & 15))
                    (at, bit) = (after, 1);         // the only one in this branch, which ends here
                else
                    isThere = false;
            }
            if (isThere)
                yield return (Function(data, at), checked((int)row + 1));
        }
    }

    /// <summary>The generic ones, each with its arguments. A NativeHashtable: per bucket pairs of a part of the hash and the way to the entry.</summary>
    private IEnumerable<(int Function, int Signature)> Generic(byte[] table)
    {
        if (table.Length == 0)
            yield break;
        var data = new NativeData(table);
        const int Start = 1;
        int width = 1 << (table[0] & 3), shift = table[0] >> 2;
        if (width > 4 || shift > 24 || (1L << shift) * width > table.Length)
            throw new InvalidDataException("more buckets than there is room for");
        int entries = 0;
        for (int bucket = 0; bucket < 1 << shift; bucket++)
        {
            int at = checked(Start + (int)data.Fixed(Start + bucket * width, width));
            int end = checked(Start + (int)data.Fixed(Start + (bucket + 1) * width, width));
            while (at < end)
            {
                if (++entries > _count)
                    throw new InvalidDataException("more methods than functions");
                int from = ++at, entry = checked(from + data.Signed(ref at));
                int function = entry;
                ReadyToRunSignature.Skip(table, ref function);
                yield return (Function(data, function), entry);
            }
        }
    }

    /// <summary>The number of the function at the end of an entry; the rest is about what has to be ready before it runs.</summary>
    private static int Function(NativeData data, int at)
    {
        uint entry = data.Unsigned(ref at);
        return checked((int)((entry & 1) != 0 ? entry >> 2 : entry >> 1));
    }

    [StructLayout(LayoutKind.Sequential)]
    private readonly struct Section
    {
        public readonly uint Type;
        public readonly uint Address;
        public readonly uint Size;
    }

    /// <summary>Numbers of 1 to 5 bytes: how many there are is in the lowest bits of the first one.</summary>
    private readonly struct NativeData(byte[] bytes)
    {
        public uint Fixed(int at, int width) => width switch
        {
            1 => bytes[at],
            2 => BinaryPrimitives.ReadUInt16LittleEndian(bytes.AsSpan(at)),
            _ => BinaryPrimitives.ReadUInt32LittleEndian(bytes.AsSpan(at)),
        };

        public uint Unsigned(ref int at) => (uint)Read(ref at, isSigned: false);

        public int Signed(ref int at) => (int)Read(ref at, isSigned: true);

        private long Read(ref int at, bool isSigned)
        {
            int more = System.Numerics.BitOperations.TrailingZeroCount(~(uint)bytes[at]);
            if (more >= 4)
            {
                uint whole = Fixed(at + 1, 4);
                at += 5;
                return isSigned ? (int)whole : whole;
            }
            uint value = 0;
            for (int i = 0; i <= more; i++)
                value |= (uint)bytes[at + i] << (8 * i);
            at += more + 1;
            int unused = 32 - 8 * (more + 1);
            return isSigned ? (int)(value << unused) >> (unused + more + 1) : value >> (more + 1);
        }
    }
}
