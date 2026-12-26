using System;
using System.Buffers.Binary;
using System.Collections.Generic;
using System.Linq;
using System.Reflection.Metadata;
using System.Reflection.Metadata.Ecma335;
using System.Runtime.InteropServices;
using System.Text;
using Microsoft.Diagnostics.Runtime;

namespace Pry.ClrHost.Ops;

/// <summary>
/// What an assembly calls itself. Not told when the target does not give it, or when it does not add up. Null when there
/// is no such name, as for a module that was built at run time.
/// </summary>
internal readonly record struct OwnName(bool IsTold, string? Name);

/// <summary>
/// Reads the names that assemblies have in their metadata. The runtime does not tell them: it knows the path of a file, and
/// for an assembly that was loaded from bytes the name of the module, which whoever made it may have set to anything.
/// <para>
/// Metadata can be megabytes, and the name is a few bytes of it. So only the pages that lead there are read, and those of
/// many modules at once: the header, how long the tables are, the row of the assembly, the name.
/// </para>
/// </summary>
internal static unsafe class AssemblyNames
{
    /// <summary>How many modules to take at once. One request to the target has room for a page of each.</summary>
    public const int AtOnce = Frames.MaxChunks;

    private const ulong MaxBytes = 128 << 20;
    private const int RootSize = 0x400;             // the header, with the places of the parts
    private const int TablesSize = 0x200;           // how many rows each table has
    private const int UsualName = 64;
    private const int MostName = Pry.ClrHost.Text.MaxLength + 1;       // one more than is shown, so that a cut is seen

    /// <summary>The names in the order of the modules. The reader has noted what is missing.</summary>
    public static OwnName[] Read(Session s, IReadOnlyList<ClrModule> modules) => Read(s.Reader, modules.Select(m =>
        m.IsDynamic || m.MetadataLength == 0 ? default : (m.MetadataAddress, m.MetadataLength)).ToArray());

    /// <param name="reader">Whose memory it is.</param>
    /// <param name="places">Address and size of the metadata; an address of 0 stands for none.</param>
    internal static OwnName[] Read(TargetReader reader, (ulong Address, ulong Size)[] places)
    {
        var names = new OwnName[places.Length];
        List<Look> open = [];
        for (int i = 0; i < places.Length; i++)
        {
            if (places[i].Address == 0)
                names[i] = new OwnName(true, null);
            else if (places[i].Size is >= 32 and <= MaxBytes)
                open.Add(new Look(i, places[i].Address, (int)places[i].Size));
            else
                reader.Miss(places[i].Size > MaxBytes ? Gap.Unsupported : Gap.Inconsistent);
        }
        open = Pass(l => (0, RootSize), (look, bytes) => look.FindTables(bytes));
        open = Pass(l => (l.Tables, TablesSize), (look, bytes) => look.FindRow(bytes));
        open = Pass(l => (l.Row, l.RowSize), (look, bytes) => look.FindName(bytes));
        reader.Walk(open.Select(l => l.Extent(l.Name, UsualName)));
        foreach (Look look in open)
            names[look.Index] = NameOf(reader, look);
        reader.Walk([]);
        return names;

        // One step for all of them: brings a part of each, and lets the look find the next part in it.
        List<Look> Pass(Func<Look, (int At, int Size)> next, Func<Look, byte[], bool> find)
        {
            reader.Walk(open.Select(l => l.Extent(next(l).At, next(l).Size)));
            List<Look> left = [];
            foreach (Look look in open)
            {
                (int at, int size) = next(look);
                byte[] bytes = new byte[Math.Min(size, look.Size - at)];
                if (reader.Read(look.Address + (uint)at, bytes) != bytes.Length)
                {
                    if (reader.Stop == StopReason.None)
                        reader.MissMetadata();
                    continue;
                }
                bool isFound = false;
                try
                {
                    isFound = find(look, bytes);
                }
                catch (Exception e) when (e is BadImageFormatException or ArgumentException or OverflowException or InvalidOperationException)
                {
                    Log.Write($"the metadata at 0x{look.Address:x} is damaged", e);
                }
                if (!isFound)
                    reader.Miss();
                else if (look.Row < 0)
                    names[look.Index] = new OwnName(true, null);
                else
                    left.Add(look);
            }
            return left;
        }
    }

    /// <summary>It ends with a zero. What comes behind that need not be there, so it is read page by page.</summary>
    private static OwnName NameOf(TargetReader reader, Look look)
    {
        byte[] bytes = new byte[Math.Min(MostName, look.Size - look.Name)];
        for (int got = 0; got < bytes.Length;)
        {
            ulong from = look.Address + (uint)(look.Name + got);
            int count = (int)Math.Min((ulong)(bytes.Length - got), PageCache.PageOf(from) + PageCache.PageSize - from);
            if (reader.Read(from, bytes.AsSpan(got, count)) != count)
            {
                if (reader.Stop == StopReason.None)
                    reader.MissMetadata();
                return default;
            }
            got += count;
            if (bytes.AsSpan(0, got).IndexOf((byte)0) is var length and >= 0)
                return new OwnName(true, length == 0 ? null : Encoding.UTF8.GetString(bytes, 0, length));
        }
        if (bytes.Length == MostName)
            return new OwnName(true, Encoding.UTF8.GetString(bytes));
        reader.Miss();                              // the metadata ends before the name does
        return default;
    }

    /// <summary>The way to one name. Every place is one within the metadata.</summary>
    private sealed class Look(int index, ulong address, int size)
    {
        private byte[] _root = [];

        public int Index => index;

        public ulong Address => address;

        public int Size => size;

        public int Tables { get; private set; }

        /// <summary>The row of the assembly; -1 when this module is a further one of an assembly that has several.</summary>
        public int Row { get; private set; }

        public int RowSize { get; private set; }

        public int Name { get; private set; }

        private int Names { get; set; }

        private bool HasLongName { get; set; }

        private bool HasLongKey { get; set; }

        public Extent Extent(int at, int count) => new(address + (uint)at, address + (uint)Math.Min((long)at + count, size));

        /// <summary>The parts are listed behind the version: place, size, name with zeros up to a multiple of 4.</summary>
        public bool FindTables(byte[] root)
        {
            _root = root;
            long at = 16 + (long)BinaryPrimitives.ReadUInt32LittleEndian(root.AsSpan(12));
            if (at > root.Length - 4)
                return false;
            int parts = BinaryPrimitives.ReadUInt16LittleEndian(root.AsSpan((int)at + 2));
            ReadOnlySpan<byte> rest = root.AsSpan((int)at + 4);
            for (; parts > 0 && rest.Length > 8; parts--)
            {
                int length = rest[8..].IndexOf((byte)0);
                if (length < 0)
                    return false;
                ReadOnlySpan<byte> name = rest.Slice(8, length);
                if (name.SequenceEqual("#~"u8) || name.SequenceEqual("#-"u8))
                {
                    uint place = BinaryPrimitives.ReadUInt32LittleEndian(rest);
                    Tables = (int)Math.Min(place, int.MaxValue);
                    return place < size;
                }
                rest = rest[Math.Min(rest.Length, 8 + (length + 4) / 4 * 4)..];
            }
            return false;
        }

        /// <summary>
        /// Where a row is depends on the length of all tables before it. The metadata reader knows how to tell; it gets a copy
        /// that is empty but for the header, and does not look at the rest for this.
        /// </summary>
        public bool FindRow(byte[] tables)
        {
            const int HeapSizes = 6;                // one byte: which indexes take 4 bytes
            byte* copy = (byte*)NativeMemory.AllocZeroed((nuint)size);
            try
            {
                _root.CopyTo(new Span<byte>(copy, size));
                tables.CopyTo(new Span<byte>(copy + Tables, size - Tables));
                var metadata = new MetadataReader(copy, size, MetadataReaderOptions.None);
                Row = metadata.IsAssembly ? metadata.GetTableMetadataOffset(TableIndex.Assembly) : -1;
                RowSize = metadata.GetTableRowSize(TableIndex.Assembly);
                Names = metadata.GetHeapMetadataOffset(HeapIndex.String);
                HasLongName = (tables[HeapSizes] & 1) != 0;
                HasLongKey = (tables[HeapSizes] & 4) != 0;
                return Row < size - RowSize;
            }
            finally
            {
                NativeMemory.Free(copy);
            }
        }

        /// <summary>A row is: 4 bytes of the hash algorithm, 8 of the version, 4 of flags, then the key, the name and the culture.</summary>
        public bool FindName(byte[] row)
        {
            ReadOnlySpan<byte> index = row.AsSpan(HasLongKey ? 20 : 18);
            uint offset = HasLongName ? BinaryPrimitives.ReadUInt32LittleEndian(index) : BinaryPrimitives.ReadUInt16LittleEndian(index);
            long at = Names + (long)offset;
            Name = (int)Math.Min(at, int.MaxValue);
            return at < size;
        }
    }
}
