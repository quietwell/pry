using System;
using System.Linq;

namespace Pry.ClrHost;

/// <summary>What the headers of an assembly in memory say about code that was compiled before the program ran.</summary>
internal enum NativeHeader
{
    /// <summary>There is none, only IL.</summary>
    None,
    Found,

    /// <summary>They are not those of an assembly, or could not be read; then a failure is noted.</summary>
    Unusable,
}

/// <summary>What the headers of a module in memory say.</summary>
internal static class PortableExecutable
{
    private const uint MaxHeaderOffset = 0x10000;

    /// <summary>
    /// Finds the header of the precompiled code in a module that a runtime lists as an assembly. The runtime has read the headers
    /// when it loaded the file. Later the program can overwrite them, as protectors do so that nobody can save it, and all goes on
    /// as before. So a header that is not there does not show that there is no such code: only those of an assembly
    /// that is whole in all that every assembly has can say that.
    /// </summary>
    /// <param name="size">How large the image is, as the runtime says; 0 when that is not known.</param>
    public static NativeHeader FindNativeHeader(TargetReader reader, ulong image, ulong size, out ulong header)
    {
        const uint CorHeaderSize = 72;
        header = 0;
        if (!IsImage(reader, image) || !reader.Read(image + 0x3C, out uint pe) || !reader.Read(image + pe + 24, out ushort magic))
            return NativeHeader.Unusable;
        uint directories = magic == 0x20B ? 112u : 96u;
        if (!reader.Read(image + pe + 24 + directories + 14 * 8, out uint com) || !IsInside(com, CorHeaderSize)
            || !reader.Read(image + com, out uint length) || length != CorHeaderSize || !reader.Read(image + com + 8, out uint metadata) || metadata == 0
            || !reader.Read(image + com + 64, out uint native))
            return NativeHeader.Unusable;
        if (native == 0)
            return NativeHeader.None;
        if (!IsInside(native, 16))
            return NativeHeader.Unusable;
        header = image + native;
        return NativeHeader.Found;

        bool IsInside(uint at, uint bytes) => at != 0 && (size == 0 || (ulong)at + bytes <= size);
    }

    /// <summary>Whether this is the start of a program file at all; false, too, when that cannot be read.</summary>
    public static bool IsImage(TargetReader reader, ulong image) => reader.Read(image, out ushort mz) && mz == 0x5A4D && reader.Read(image + 0x3C, out uint pe)
        && pe <= MaxHeaderOffset && reader.Read(image + pe, out uint signature) && signature == 0x4550
        && reader.Read(image + pe + 24, out ushort magic) && magic is 0x10B or 0x20B;

    /// <summary>
    /// Whether an image has nothing at an address: it lies behind the headers and in none of the sections, so there never was
    /// memory for it. False, too, when the headers cannot be read or make no sense. That a read is refused does not tell
    /// this: it may be a page of a section.
    /// </summary>
    /// <param name="metadata">Where its metadata lies; 0 when that is not known.</param>
    public static bool HasNothingAt(TargetReader reader, ulong image, ulong metadata, ulong address)
    {
        const int MaxSections = 96;                 // the most that Windows loads
        if (address < image || !reader.Read(image + 0x3C, out uint pe) || !reader.Read(image + pe, out uint signature) || signature != 0x4550
            || !reader.Read(image + pe + 6, out ushort count) || count is 0 or > MaxSections || !reader.Read(image + pe + 20, out ushort optional)
            || !reader.Read(image + pe + 24 + 56, out uint size) || !reader.Read(image + pe + 24 + 60, out uint headers))
            return false;
        var sections = new Section[count];
        for (int i = 0; i < count; i++)
        {
            if (!reader.Read(image + pe + 24 + optional + (uint)i * 40 + 8, out sections[i]))
                return false;
        }
        ulong at = address - image, data = metadata - image;
        if (IsFlat(reader, image, pe, metadata, sections))
            return at >= Pages(sections.Max(s => Math.Max(headers, (ulong)s.InFile + s.FileLength)));
        // The runtime has read the metadata from one of the sections. If it is in none now, they are not those of the file.
        if (metadata != 0 && !sections.Any(s => data >= s.Start && data < s.End))
            return false;
        return at < size && at >= Pages(headers)
            && sections.All(s => s.Start != 0 && s.End <= Pages(size) && (at < s.Start || at >= s.End));
    }

    /// <summary>
    /// Whether it lies there as it is in its file, as an assembly that a program has loaded from bytes. .NET Framework does not
    /// tell that; it shows in the place of the metadata.
    /// </summary>
    private static bool IsFlat(TargetReader reader, ulong image, uint pe, ulong metadata, Section[] sections)
    {
        if (metadata <= image || !reader.Read(image + pe + 24, out ushort magic)
            || !reader.Read(image + pe + 24 + (magic == 0x20B ? 112u : 96u) + 14 * 8, out uint com) || com == 0)
            return false;
        return InFile(com) is ulong header && reader.Read(image + header + 8, out uint start) && start != metadata - image
            && InFile(start) == metadata - image;

        ulong? InFile(uint rva)
        {
            foreach (Section section in sections)
            {
                if (rva >= section.Start && rva - section.Start < section.FileLength)
                    return (ulong)section.InFile + rva - section.Start;
            }
            return null;
        }
    }

    private static ulong Pages(ulong bytes) => (bytes + PageCache.PageSize - 1) / PageCache.PageSize * PageCache.PageSize;

    /// <summary>What a header has about a section behind its name.</summary>
    private readonly record struct Section(uint Length, uint Start, uint FileLength, uint InFile)
    {
        public ulong End => Start + Pages(Math.Max(Length, FileLength));
    }
}
