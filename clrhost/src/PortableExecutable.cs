using System;
using System.Linq;

namespace Pry.ClrHost;

/// <summary>What the headers of a module in memory say.</summary>
internal static class PortableExecutable
{
    /// <summary>The header of the precompiled code; false when a module has only IL, or when that cannot be read.</summary>
    public static bool TryFindNativeHeader(TargetReader reader, ulong image, out ulong header)
    {
        header = 0;
        if (!reader.Read(image, out ushort mz) || mz != 0x5A4D || !reader.Read(image + 0x3C, out uint pe)
            || !reader.Read(image + pe + 24, out ushort magic))
            return false;
        uint directories = magic == 0x20B ? 112u : 96u;
        if (!reader.Read(image + pe + 24 + directories + 14 * 8, out uint com) || com == 0)
            return false;
        if (!reader.Read(image + com + 64, out uint native) || native == 0)
            return false;
        header = image + native;
        return true;
    }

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
        ulong at = address - image;
        if (IsFlat(reader, image, pe, metadata, sections))
            return at >= Pages(sections.Max(s => Math.Max(headers, (ulong)s.InFile + s.FileLength)));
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
