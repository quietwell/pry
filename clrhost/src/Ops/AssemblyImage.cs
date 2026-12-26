using System;
using System.Buffers.Binary;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using Microsoft.Diagnostics.Runtime;

namespace Pry.ClrHost.Ops;

/// <summary>A piece of a file.</summary>
internal readonly record struct Piece(int Offset, int Size)
{
    public int End => Offset + Size;
}

/// <summary>
/// The file of an assembly, put together from the memory of the target.
/// <para>
/// A runtime keeps an assembly in one of two ways. "Flat" is the file as it is, byte for byte. "Mapped" is what
/// Windows, or the runtime in its place, made of it: every section lies at its virtual address, and some bytes were
/// changed. Then the sections go back to where the file has them, and what was changed stays changed.
/// </para>
/// Bytes that are not there are zero in <see cref="Bytes"/>, and each of them is in <see cref="Unreadable"/> or
/// <see cref="NotLoaded"/>.
/// </summary>
internal sealed class AssemblyImage
{
    private const int MaxSections = 96;             // the most that Windows loads
    private const int MaxHeaderOffset = 0x10000;
    private const int Block = 0x10000;
    private const int CorHeaderSize = 72;

    private readonly List<Piece> _unreadable = [];
    private readonly List<Piece> _loaded = [];

    private AssemblyImage(byte[] bytes, Headers headers)
    {
        Bytes = bytes;
        FileHeaders = headers;
    }

    /// <summary>The most bytes that a file may have here.</summary>
    public static int MaxSize { get; } = Environment.Is64BitProcess ? 256 << 20 : 128 << 20;

    public byte[] Bytes { get; }

    /// <summary>Whether the target has the file as it is. Null for a file of pry's store.</summary>
    public bool? IsFlat { get; private init; }

    /// <summary>False when the headers had to tell the length, which say nothing about data behind the last section.</summary>
    public bool IsSizeKnown { get; private init; } = true;

    /// <summary>What the target refused, in ascending order.</summary>
    public IReadOnlyList<Piece> Unreadable => _unreadable;

    /// <summary>Parts of the file that are never brought into memory.</summary>
    public IReadOnlyList<Piece> NotLoaded { get; private set; } = [];

    /// <summary>The signature of the file, which lies behind the sections and is not loaded either; it is not in <see cref="Bytes"/>.</summary>
    public Piece? Signature { get; private init; }

    public bool IsDll => (FileHeaders.Characteristics & 0x2000) != 0;

    public string Machine => FileHeaders.Machine switch
    {
        0x14C => "x86",
        0x8664 => "x64",
        0xAA64 => "arm64",
        _ => $"0x{FileHeaders.Machine:x}",
    };

    private Headers FileHeaders { get; }

    /// <summary>
    /// "il", "mixed" (with native code of its own), "readytorun" (IL, and machine code made of it), "ngen" (the same for
    /// .NET Framework, in a file of its own), or "none" when it has no .NET header.
    /// </summary>
    public string Kind
    {
        get
        {
            if (Slice(FileHeaders.CorHeader, CorHeaderSize) is not { IsEmpty: false } header)
                return "none";
            int native = BinaryPrimitives.ReadInt32LittleEndian(header[64..]);
            ReadOnlySpan<byte> magic = native == 0 ? default : Slice(native, 4);
            if (magic.SequenceEqual("RTR\0"u8))
                return "readytorun";
            if (magic.SequenceEqual("NGE\0"u8))
                return "ngen";
            return (BinaryPrimitives.ReadInt32LittleEndian(header[16..]) & 1) != 0 ? "il" : "mixed";
        }
    }

    /// <summary>Where the metadata lies in the file; empty when that cannot be told.</summary>
    public Piece Metadata
    {
        get
        {
            ReadOnlySpan<byte> header = Slice(FileHeaders.CorHeader, CorHeaderSize);
            if (header.IsEmpty)
                return default;
            int offset = FileHeaders.ToOffset(BinaryPrimitives.ReadInt32LittleEndian(header[8..]));
            int size = BinaryPrimitives.ReadInt32LittleEndian(header[12..]);
            return offset > 0 && size > 0 && size <= Bytes.Length - offset ? new Piece(offset, size) : default;
        }
    }

    /// <summary>Whether something is missing in a part of the file.</summary>
    public bool Lacks(Piece part) => _unreadable.Concat(NotLoaded).Any(p => p.Offset < part.End && part.Offset < p.End);

    /// <summary>The place of a virtual address in the file; -1 when no section has it.</summary>
    public int ToOffset(int address) => FileHeaders.ToOffset(address);

    /// <summary>
    /// How many bytes there are from a virtual address to the end of its section, in the file and in memory. Windows fills up with zeros what
    /// the file does not have.
    /// </summary>
    public (long InFile, long InMemory) ToEnd(int address) => FileHeaders.ToEnd(address);

    // ------------------------------------------------------- where it is from ----

    /// <summary>A file of pry's store. Its path comes from pry, never from the target.</summary>
    public static AssemblyImage FromFile(string path)
    {
        try
        {
            using var file = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.Read);
            if (file.Length > MaxSize)
                throw TooLarge((ulong)file.Length);
            byte[] bytes = new byte[file.Length];
            file.ReadExactly(bytes);
            Headers headers = Headers.Read((offset, buffer) =>
            {
                if (offset > bytes.Length - buffer.Length)
                    throw Damaged("it ends in the middle of its headers");
                bytes.AsSpan(offset, buffer.Length).CopyTo(buffer);
            });
            return new AssemblyImage(bytes, headers);
        }
        catch (Exception e) when (e is IOException or UnauthorizedAccessException)
        {
            throw new OpException("file_not_found", $"cannot read the file: {e.Message}");
        }
    }

    /// <summary>Null when reading was stopped before all of it was there.</summary>
    public static AssemblyImage? FromTarget(Session s, ClrModule module)
    {
        if (AssemblyModules.WhyNot(module) is OpException reason)
            throw reason;
        // .NET tells the layout, and the length of a file that it keeps as it is. .NET Framework tells neither.
        bool? isFlat = module.Layout switch { ModuleLayout.Flat => true, ModuleLayout.Mapped => false, _ => null };
        return FromTarget(s.Reader, module.ImageBase, module.MetadataAddress, isFlat, isFlat == true ? module.Size : 0);
    }

    /// <param name="metadata">Where the metadata is; 0 when it is not known.</param>
    /// <param name="isFlat">What the runtime says; null when it says nothing.</param>
    /// <param name="size">The length of a flat file; 0 when it is not known.</param>
    internal static AssemblyImage? FromTarget(TargetReader reader, ulong start, ulong metadata, bool? isFlat, ulong size)
    {
        try
        {
            Headers headers = Headers.Read((offset, buffer) => ReadAll(reader, start + (uint)offset, buffer));
            bool flat = IsFlatIn(reader, start, metadata, isFlat, headers);
            bool isSizeKnown = flat && size != 0;
            ulong length = isSizeKnown ? size : (ulong)(flat && headers.IsSignatureNext ? headers.Signature.End : headers.FileSize);
            if (length > (ulong)MaxSize || (!flat && headers.Sections.Sum(p => (long)p.RawSize) > MaxSize))
                throw TooLarge(length);

            var image = new AssemblyImage(new byte[length], headers)
            {
                IsFlat = flat,
                IsSizeKnown = isSizeKnown || (flat && EndsAt(reader, start + length)),
                Signature = !flat && headers.Signature.Size > 0 ? headers.Signature : null,
            };
            image.Load(reader, start);
            return reader.Stop == StopReason.None ? image : null;
        }
        catch (StoppedException)
        {
            return null;
        }
    }

    private void Load(TargetReader reader, ulong start)
    {
        if (IsFlat == true)
        {
            Copy(reader, start, new Piece(0, Bytes.Length));
            return;
        }
        Copy(reader, start, new Piece(0, Math.Min(FileHeaders.HeaderSize, Bytes.Length)));
        foreach (Section section in FileHeaders.Sections)
        {
            // Of a section that is larger in the file than in memory, the pages behind its virtual size are not there.
            long inMemory = PageEnd(section.VirtualSize != 0 ? section.VirtualSize : section.RawSize);
            Copy(reader, start + (uint)section.Address, new Piece(section.RawOffset, (int)Math.Min(section.RawSize, inMemory)));
        }
        NotLoaded = Gaps(_loaded, Bytes.Length);
    }

    /// <summary>Brings a piece of the file from an address of the target.</summary>
    private void Copy(TargetReader reader, ulong from, Piece to)
    {
        if (to.Size <= 0)
            return;
        _loaded.Add(to);
        reader.Walk([new Extent(from, from + (uint)to.Size)]);
        for (int done = 0; done < to.Size;)
        {
            int count = Math.Min(Block, to.Size - done);
            int got = reader.Read(from + (uint)done, Bytes.AsSpan(to.Offset + done, count));
            if (reader.Stop != StopReason.None)
                throw new StoppedException();
            if (got < count)
            {
                ulong at = from + (uint)(done + got);
                int lost = (int)Math.Min(PageCache.PageOf(at) + PageCache.PageSize - at, (ulong)(to.Size - done - got));
                Refused(new Piece(to.Offset + done + got, lost));
                got += lost;
                reader.Walk([]);          // from here on page by page: the answer to a large piece ends at the first hole
            }
            done += got;
        }
        reader.Walk([]);
    }

    private void Refused(Piece piece)
    {
        Bytes.AsSpan(piece.Offset, piece.Size).Clear();
        if (_unreadable.Count != 0 && _unreadable[^1].End == piece.Offset)
            _unreadable[^1] = new Piece(_unreadable[^1].Offset, _unreadable[^1].Size + piece.Size);
        else
            _unreadable.Add(piece);
    }

    /// <summary>What no piece covers.</summary>
    internal static List<Piece> Gaps(IEnumerable<Piece> pieces, int size)
    {
        var gaps = new List<Piece>();
        int at = 0;
        foreach (Piece piece in pieces.OrderBy(p => p.Offset))
        {
            if (piece.Offset > at)
                gaps.Add(new Piece(at, piece.Offset - at));
            at = Math.Max(at, piece.End);
        }
        if (at < size)
            gaps.Add(new Piece(at, size - at));
        return gaps;
    }

    // ------------------------------------------------------------- its layout ----

    /// <summary>
    /// Whether the .NET header lies where the file has it, or at its virtual address. What the runtime says is tried
    /// first; .NET Framework does not say it.
    /// </summary>
    private static bool IsFlatIn(TargetReader reader, ulong start, ulong metadata, bool? isFlat, Headers headers)
    {
        int offset = headers.ToOffset(headers.CorHeader);
        if (headers.CorHeader == 0)
            throw Damaged("it has no .NET header");
        bool isRefused = false;
        foreach (bool flat in (bool[])[isFlat == true, isFlat != true])
        {
            int at = flat ? offset : headers.CorHeader;
            if (at <= 0)
                continue;
            // One of the two places is a guess of ours, so nothing has to be there.
            byte[] header = new byte[CorHeaderSize];
            int got = 0;
            reader.WithDecoy(start + (uint)at, () => got = reader.Read(start + (uint)at, header));
            if (reader.Stop != StopReason.None)
                throw new StoppedException();
            isRefused |= got != header.Length;
            int found = BinaryPrimitives.ReadInt32LittleEndian(header.AsSpan(8));
            if (flat)
                found = headers.ToOffset(found);
            if (got == header.Length && BinaryPrimitives.ReadInt32LittleEndian(header) == CorHeaderSize
                && found > 0 && (metadata == 0 || metadata == start + (uint)found))
                return flat;
        }
        throw isRefused ? Unread() : Damaged("its .NET header is not where its headers say");
    }

    /// <summary>
    /// Whether the memory of a flat file ends here: nothing but zeros up to the end of the page, and no page after it.
    /// Data that was appended to the file would be there otherwise.
    /// </summary>
    private static bool EndsAt(TargetReader reader, ulong end)
    {
        ulong next = PageCache.PageOf(end + PageCache.PageSize - 1);
        byte[] rest = new byte[(int)(next - end)];
        bool isEmpty = false;
        reader.WithDecoy(end, () => isEmpty = reader.Read(end, rest) == rest.Length && !rest.AsSpan().ContainsAnyExcept((byte)0));
        reader.WithDecoy(next, () => isEmpty &= reader.Read(next, new byte[1]) == 0);
        return isEmpty && reader.Stop == StopReason.None;
    }

    private static void ReadAll(TargetReader reader, ulong address, Span<byte> buffer)
    {
        if (reader.Read(address, buffer) == buffer.Length)
            return;
        throw reader.Stop != StopReason.None ? new StoppedException() : Unread();
    }

    private ReadOnlySpan<byte> Slice(int address, int size)
    {
        int offset = address == 0 ? -1 : FileHeaders.ToOffset(address);
        return offset >= 0 && offset <= Bytes.Length - size ? Bytes.AsSpan(offset, size) : default;
    }

    private static long PageEnd(long size) => (size + PageCache.PageSize - 1) & ~(long)(PageCache.PageSize - 1);

    private static OpException Damaged(string why) => new("pe_parse", $"this is no valid .NET image: {why}");

    private static OpException Unread() => new("read_failed", "the target does not give the headers of this module");

    private static OpException TooLarge(ulong size) =>
        new("input_too_large", $"the file would have {size:N0} bytes; at most {MaxSize:N0} are possible here");

    private sealed class StoppedException : Exception;

    private readonly record struct Section(int Address, int VirtualSize, int RawOffset, int RawSize);

    /// <summary>The fields of the PE headers that are needed. All of them may be made up, so they are checked here once.</summary>
    private sealed record Headers(ushort Machine, ushort Characteristics, int HeaderSize, int CorHeader, Piece Signature, Section[] Sections)
    {
        public delegate void Reader(int offset, Span<byte> buffer);

        /// <summary>The end of the last section in the file.</summary>
        public int FileSize => Sections.Select(p => p.RawOffset + p.RawSize).Append(HeaderSize).Max();

        /// <summary>Whether the signature lies where signing tools put it: right behind the last section.</summary>
        public bool IsSignatureNext => Signature.Size > 0 && Signature.Offset >= FileSize && Signature.Offset - FileSize < 16;

        public static Headers Read(Reader read)
        {
            byte[] dos = new byte[64];
            read(0, dos);
            int at = BinaryPrimitives.ReadInt32LittleEndian(dos.AsSpan(60));
            if (!dos.AsSpan(0, 2).SequenceEqual("MZ"u8) || at is < 4 or > MaxHeaderOffset)
                throw Damaged("it does not begin like one");

            byte[] coff = new byte[24 + 2];
            read(at, coff);
            int count = U16(coff, 6), optionalSize = U16(coff, 20), magic = U16(coff, 24);
            int directories = magic switch { 0x10B => 96, 0x20B => 112, _ => 0 };
            if (!coff.AsSpan(0, 4).SequenceEqual("PE\0\0"u8) || directories == 0 || optionalSize < directories + 15 * 8)
                throw Damaged("its headers are not those of a .NET program");
            if (count > MaxSections)
                throw Damaged($"it claims to have {count} sections");

            byte[] optional = new byte[optionalSize];
            read(at + 24, optional);
            byte[] table = new byte[count * 40];
            read(at + 24 + optionalSize, table);

            // Windows ignores the low bits of a place in the file, unless it maps the file in one piece.
            int mask = Size(optional, 32) >= PageCache.PageSize ? ~0x1FF : ~0;
            var sections = new List<Section>(count);
            for (int i = 0; i < table.Length; i += 40)
            {
                var section = new Section(Size(table, i + 12), Size(table, i + 8), Size(table, i + 20) & mask, Size(table, i + 16));
                if (section.RawSize != 0 && section.RawOffset != 0)
                    sections.Add(section);
            }
            return new Headers(
                U16(coff, 4), U16(coff, 22), Size(optional, 60), Size(optional, directories + 14 * 8),
                new Piece(Size(optional, directories + 4 * 8), Size(optional, directories + 4 * 8 + 4)), sections.ToArray());
        }

        public int ToOffset(int address)
        {
            foreach (Section section in Sections)
            {
                if (address >= section.Address && address - section.Address < section.RawSize)
                    return section.RawOffset + (address - section.Address);
            }
            return address >= 0 && address < HeaderSize ? address : -1;
        }

        public (long InFile, long InMemory) ToEnd(int address)
        {
            foreach (Section section in Sections)
            {
                if (address < section.Address || address - section.Address >= section.RawSize)
                    continue;
                long inMemory = PageEnd(section.VirtualSize != 0 ? section.VirtualSize : section.RawSize) - (address - section.Address);
                return (Math.Min(section.RawSize - (address - section.Address), inMemory), inMemory);
            }
            return (HeaderSize - address, HeaderSize - address);
        }

        private static ushort U16(byte[] bytes, int at) => BinaryPrimitives.ReadUInt16LittleEndian(bytes.AsSpan(at));

        /// <summary>A size or place. Half of what an int holds, so that the sum of two of them is one, too.</summary>
        private static int Size(byte[] bytes, int at)
        {
            uint value = BinaryPrimitives.ReadUInt32LittleEndian(bytes.AsSpan(at));
            return value <= int.MaxValue / 2 ? (int)value : throw Damaged($"one of its sizes is {value:N0} bytes");
        }
    }
}
