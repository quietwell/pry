using System;
using System.Buffers.Binary;
using System.Collections.Generic;
using System.IO;
using System.Linq;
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

/// <summary>Why the tables of an image cannot be used.</summary>
internal enum ImageDamage
{
    None,

    /// <summary>They make no sense, or do not fit to what the runtime has noted: somebody has changed them.</summary>
    Inconsistent,

    /// <summary>They are larger than those of any program, all images together.</summary>
    TooLarge,
}

/// <summary>What was found out about an image in this call.</summary>
/// <param name="Tables">Null when it has only IL or no .NET at all, and when they cannot be used.</param>
internal readonly record struct ImageLook(ReadyToRunImage? Tables, ImageDamage Damage);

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
    private const int RuntimeFunctions = 102, MethodEntries = 103, ExceptionInfo = 104, InstanceEntries = 109, HotColdMap = 120;
    private const int MaxRows = 0x00FFFFFF;        // the most methods that metadata can have
    private const int MaxSections = 1000;

    /// <summary>
    /// The most bytes of tables in one call, for all images together. 445 images of .NET 10, those of the SDK, have 16 MB. In the
    /// memory of this program it becomes several times as much for a moment.
    /// </summary>
    public static int MaxTables { get; } = Environment.Is64BitProcess ? 64 << 20 : 24 << 20;

    private readonly TargetReader _reader;
    private readonly ulong _base;
    private readonly int _entrySize;
    private readonly ulong _table;                  // where the functions are in the target
    private readonly byte[] _functions;
    private readonly int _count;
    private readonly byte[] _coldMap;
    private byte[] _exceptions = [];                // pairs: where a method starts, and where the list of its handlers is
    private int[] _firsts = [];                     // the first function of each method, in ascending order
    private (int Row, int Instance)[] _methods = [];

    private ReadyToRunImage(TargetReader reader, ulong image, ulong table, byte[] functions, byte[] coldMap)
    {
        _table = table;
        _reader = reader;
        _base = image;
        _entrySize = (int)TableStart.EntryOf(reader);
        _functions = functions;
        _coldMap = coldMap;
        _count = functions.Length / _entrySize;
        if (_count > 0 && Begin(_count - 1) == uint.MaxValue)
            _count--;                               // that one only marks the end
    }

    /// <summary>The image has the code of several assemblies, and its table of functions does not say which.</summary>
    public bool IsComposite { get; private init; }

    /// <summary>The section with the signatures of the generic methods.</summary>
    public byte[] Signatures { get; private set; } = [];

    /// <summary>The length of its tables.</summary>
    public int Size { get; private init; }

    /// <summary>
    /// The tables of an image. Null when it has no code of its own, because that is in a composite image, when they cannot be used,
    /// and when something was refused or reading was stopped.
    /// </summary>
    /// <param name="reader">The target.</param>
    /// <param name="image">Where the image is.</param>
    /// <param name="size">How large it is, as the runtime says; 0 when that is not known.</param>
    /// <param name="header">Where its header is.</param>
    /// <param name="isComposite">Whether it has the code of several assemblies.</param>
    /// <param name="room">How many bytes its tables may have together.</param>
    /// <param name="damage">Why they cannot be used, when that is not for a refused read: asking again would give the same.</param>
    public static ReadyToRunImage? Read(TargetReader reader, ulong image, ulong size, ulong header, bool isComposite, int room, out ImageDamage damage)
    {
        damage = ImageDamage.None;
        if (!reader.Read(header, out uint magic) || !reader.Read(header + 8, out uint flags) || !reader.Read(header + 12, out uint sections))
            return null;
        if (magic != Magic)
        {
            damage = ImageDamage.Inconsistent;
            return null;
        }
        if ((flags & IsComponent) != 0)
            return null;
        var places = new Dictionary<int, Section>();
        for (uint i = 0; i < Math.Min(sections, MaxSections); i++)
        {
            if (!reader.Read(header + 16 + i * 12, out Section section))
                return null;
            places.TryAdd((int)section.Type, section);
        }
        // Each image has a table of functions, if only one without an entry; and all tables are parts of the image.
        int[] needed = isComposite ? [RuntimeFunctions, HotColdMap] : [RuntimeFunctions, HotColdMap, MethodEntries, InstanceEntries, ExceptionInfo];
        long total = needed.Sum(type => (long)places.GetValueOrDefault(type).Size);
        if (sections > MaxSections || !places.ContainsKey(RuntimeFunctions)
            || (size != 0 && needed.Any(type => places.TryGetValue(type, out Section part) && (ulong)part.Address + part.Size > size)))
            damage = ImageDamage.Inconsistent;
        else if (total > room)
            damage = ImageDamage.TooLarge;
        if (damage != ImageDamage.None)
            return null;

        var tables = new byte[needed.Length][];
        for (int i = 0; i < needed.Length; i++)
        {
            Section place = places.GetValueOrDefault(needed[i]);
            tables[i] = new byte[place.Size];
            if (reader.Read(image + place.Address, tables[i]) != tables[i].Length)
                return null;
        }
        if (!Rises(tables[0], (int)TableStart.EntryOf(reader)))
        {
            damage = ImageDamage.Inconsistent;
            return null;
        }
        var made = new ReadyToRunImage(reader, image, image + places[RuntimeFunctions].Address, tables[0], tables[1]) { IsComposite = isComposite, Size = (int)total };
        if (isComposite)
            return made;
        try
        {
            made.Signatures = tables[3];
            made._exceptions = tables[4];
            return made.Assign(tables[2], tables[3]) ? made : null;
        }
        catch (Exception e) when (e is IndexOutOfRangeException or ArgumentException or OverflowException or InvalidDataException)
        {
            Log.Write($"the tables of the image at 0x{image:x} are damaged: {e.GetType().Name}");
            damage = ImageDamage.Inconsistent;
            return null;
        }
    }

    /// <summary>
    /// Whether each function starts behind the one before. It is so in every image that a compiler has made: everybody searches the
    /// table by halves, also the debugging DLL. If not, then somebody has written into it, and there may be code that nobody finds.
    /// </summary>
    public static bool Rises(ReadOnlySpan<byte> functions, int entrySize)
    {
        long last = 0;                              // at 0 are the headers of the image
        for (int at = 0; at + entrySize <= functions.Length; at += entrySize)
        {
            uint begin = BinaryPrimitives.ReadUInt32LittleEndian(functions[at..]);
            if (begin <= last)
                return false;
            last = begin;
        }
        return true;
    }

    /// <summary>
    /// The same for the table of an image in the target. True, too, when its headers do not lead to one, or when it cannot be
    /// read: that is told by those who need it.
    /// </summary>
    public static bool Rises(TargetReader reader, ClrModule module, ulong header)
    {
        bool isRising = true;
        reader.Trial(() =>
        {
            if (TableStart.PlaceOf(reader, header) is not (uint table, uint size) || (ulong)table + size > module.Size || size > MaxTables)
                return false;
            var functions = new byte[size];
            if (reader.Read(module.ImageBase + table, functions) == functions.Length)
                isRising = Rises(functions, (int)TableStart.EntryOf(reader));
            return false;
        });
        return isRising;
    }

    /// <summary>
    /// Whether a refused read only shows that the debugging DLL found no method in use. It goes back from an address through the
    /// table of functions, entry by entry, to the nearest one whose method is in use. If there is none, it does not end at the
    /// start of the table, but where the memory ends: at the first place below the image that is not there.
    /// </summary>
    public static bool IsEndOfSearch(TargetReader reader, ulong image, ulong refused)
    {
        const int MaxPages = 1024;
        if (refused >= image || image - refused > MaxPages * PageCache.PageSize)
            return false;
        for (ulong page = PageCache.PageOf(refused) + PageCache.PageSize; page < image; page += PageCache.PageSize)
        {
            if (!reader.Read(page, out byte _))
                return false;
        }
        return true;
    }

    /// <summary>The same, and that it went through this table.</summary>
    public bool IsEndOfSearch(ulong refused) => (_table - refused) % (uint)_entrySize == 0 && IsEndOfSearch(_reader, _base, refused);

    /// <summary>
    /// Whether these tables can be those that the debugging DLL uses. It has its own way to them: the runtime has noted where the
    /// table of functions is when it loaded the image. So this shows when somebody has changed the way that is used here.
    /// </summary>
    /// <param name="address">For the DLL a function of this image starts here or before it.</param>
    /// <param name="near">Where the nearest method in use starts; 0 when it has found none.</param>
    public bool FitsTo(ulong address, ulong near) => FunctionAt(checked((uint)(address - _base))) >= 0 && (near == 0 || (near >= _base && IsStart(near - _base)));

    /// <summary>
    /// The method that the image gives the function to that starts at an address, as its row in the metadata. Null when
    /// it is not one method of this assembly.
    /// </summary>
    public int? OwnerOf(ulong address)
    {
        int index = address >= _base && address - _base <= uint.MaxValue ? FunctionAt((uint)(address - _base)) : -1;
        if (index < 0 || Begin(index) != address - _base || Array.BinarySearch(_firsts, index) is not (>= 0 and int found))
            return null;
        (int row, int instance) = _methods[found];
        if (instance < 0)
            return row != 0 ? row : null;
        ReadyToRunSignature.Method signature = ReadyToRunSignature.Read(Signatures, ref instance, names: null);
        return signature.IsOfOtherModule ? null : signature.Row;
    }

    private bool IsStart(ulong at)
    {
        int index = at <= uint.MaxValue ? FunctionAt((uint)at) : -1;
        return index >= 0 && Begin(index) == at && (IsComposite || Array.BinarySearch(_firsts, index) >= 0);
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
        var nobodys = new ImageCode(0, 0, false, 0, -1);
        if ((uint)main >= (uint)_count)
            return nobodys;
        int found = Array.BinarySearch(_firsts, main);
        if (found < 0)
        {
            // A funclet, a handler of exceptions: it follows the main part of its method. If it is none, then a table
            // lacks its method.
            found = ~found - 1;
            long failures = _reader.Failures;
            if (found >= 0 && !IsHandler(Begin(main), Begin(_firsts[found])))
                return _reader.Failures == failures ? nobodys : null;
        }
        if (found < 0 || IsComposite)
            return nobodys;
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

    /// <summary>Whether the code of a method handles or filters exceptions at a place. False, too, when that cannot be read.</summary>
    private bool IsHandler(uint at, uint method)
    {
        const int MaxClauses = 0x10000;
        const uint IsFilter = 1;
        ReadOnlySpan<Handlers> all = MemoryMarshal.Cast<byte, Handlers>(_exceptions);
        int low = 0, high = all.Length - 2;             // the last one only tells the end of the one before
        while (low <= high)
        {
            int middle = (low + high) / 2;
            if (all[middle].Method == method)
            {
                uint end = Math.Min(all[middle + 1].List, all[middle].List + MaxClauses * (uint)Marshal.SizeOf<Clause>());
                for (uint clause = all[middle].List; clause < end; clause += (uint)Marshal.SizeOf<Clause>())
                {
                    if (!_reader.Read(_base + clause, out Clause one))
                        return false;
                    if (method + one.Handler == at || ((one.Flags & IsFilter) != 0 && method + one.TypeOrFilter == at))
                        return true;
                }
                return false;
            }
            if (all[middle].Method < method)
                low = middle + 1;
            else
                high = middle - 1;
        }
        return false;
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

    /// <summary>False when reading was stopped before it was done.</summary>
    private bool Assign(byte[] methods, byte[] instances)
    {
        const int Often = 0x1000;
        int added = 0;
        var owners = new Dictionary<int, (int Row, int Instance)>();
        foreach ((int function, int row) in Plain(methods))
        {
            if (!Add(function, (row, -1)))
                return false;
        }
        foreach ((int function, int signature) in Generic(instances))
        {
            if (!Add(function, (0, signature)))
                return false;
        }
        _firsts = [.. owners.Keys];
        Array.Sort(_firsts);
        _methods = Array.ConvertAll(_firsts, f => owners[f]);
        return true;

        bool Add(int function, (int, int) owner)
        {
            if ((uint)function >= (uint)_count)
                throw new InvalidDataException("a method without a function");
            if (!owners.TryAdd(function, owner))
                owners[function] = (0, -1);         // of several methods: no one of them is the right one
            return ++added % Often != 0 || _reader.Stop == StopReason.None;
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
        if (width > 4 || (ulong)count / 16 * (uint)width > (uint)table.Length || count > MaxRows)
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
        long left = table.Length;                   // each entry has a signature of its own, so all together are not longer than this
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
                if ((left -= function - entry) < 0)
                    throw new InvalidDataException("the same signatures again and again");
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
    private readonly struct Handlers
    {
        public readonly uint Method;
        public readonly uint List;
    }

    /// <summary>CORCOMPILE_EXCEPTION_CLAUSE; its places are counted from the start of the method.</summary>
    [StructLayout(LayoutKind.Sequential)]
    private readonly struct Clause
    {
        public readonly uint Flags;
        public readonly uint TryStart;
        public readonly uint TryEnd;
        public readonly uint Handler;
        public readonly uint HandlerEnd;
        public readonly uint TypeOrFilter;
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
