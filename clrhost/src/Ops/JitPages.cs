using System;
using System.Collections.Generic;
using System.IO;
using System.IO.Compression;
using System.Linq;
using System.Text;
using System.Text.Json;

namespace Pry.ClrHost.Ops;

/// <summary>
/// What lies around the code that <c>jit_read</c> gives, and where the target has nothing. An export needs both: its
/// images consist of whole pages, and their own tables must not lie where the process has something else.
/// <para>
/// Args: <c>pages</c>, a list of ranges, each start and end. Data: <c>have</c>, one character for each page in this
/// order: 1 for a page that is there, 2 when only its first part is, 0 for nothing; <c>packed</c>, the bytes of those
/// with a 1, compressed with zlib, as base64. When they do not fit into one answer, <c>have</c> is shorter.
/// </para>
/// <para>
/// Args: <c>free</c>, a list of ranges in the order in which they are liked; <c>size</c> and <c>step</c> in bytes; <c>down</c>. Data:
/// <c>free</c>, the first address, or with <c>down</c> the last one, from which on so many bytes cannot be read. It is a
/// multiple of <c>step</c>. Null when there is none, or when the search was too long.
/// </para>
/// That a page is not there is an answer here, and no hole.
/// </summary>
internal sealed class JitPages : IOp
{
    private const int MaxLooks = 20_000;

    public string Name => "jit_pages";

    public object Run(Session s, JsonElement args)
    {
        Extent[] pages = Ranges(args, "pages"), free = Ranges(args, "free");
        ulong size = WholePages(args, "size"), step = WholePages(args, "step");
        bool isDown = Args.Flag(args, "down");
        var have = new StringBuilder();
        var buffer = new MemoryStream();
        ulong? place = null;
        using (var zlib = new ZLibStream(buffer, CompressionLevel.Fastest, leaveOpen: true))
        {
            s.Attempt(() => s.Reader.Trial(() =>
            {
                s.Reader.Walk(pages);
                Copy(s, pages, have, zlib, buffer);
                int looks = 0;
                for (int i = 0; i < free.Length && place is null; i++)
                    place = Find(s, free[i], size, step, isDown, ref looks);
                return false;
            }));
        }
        return new { have = have.ToString(), packed = Convert.ToBase64String(buffer.ToArray()), free = place is ulong at ? Text.Hex(at) : null };
    }

    private static void Copy(Session s, Extent[] pages, StringBuilder have, Stream to, MemoryStream buffer)
    {
        byte[] page = new byte[PageCache.PageSize];
        foreach (Extent range in pages)
        {
            for (ulong at = range.Start; at < range.End; at += PageCache.PageSize)
            {
                if (buffer.Length > JitRead.MaxPacked || have.Length * (long)PageCache.PageSize > JitRead.MaxBytes)
                    return;
                int got = s.Reader.Read(at, page);
                if (s.IsStopped)
                    return;
                have.Append(got == page.Length ? '1' : got > 0 ? '2' : '0');
                if (got == page.Length)
                    to.Write(page);
            }
        }
    }

    /// <summary>
    /// Tries one place after the other. A page that is there rules out all places with it, so the one that
    /// rules out most comes first; the others are asked for together.
    /// </summary>
    private static ulong? Find(Session s, Extent range, ulong size, ulong step, bool isDown, ref int looks)
    {
        if (size == 0 || range.End - range.Start < size)
            return null;
        ulong at = isDown ? (range.End - size) / step * step : Up(range.Start, step);
        while (at >= range.Start && at + size <= range.End)
        {
            ulong far = isDown ? at : at + size - PageCache.PageSize;
            ulong? used = FirstThere(s, [far], ref looks) ?? FirstThere(s, PagesOf(at, size), ref looks);
            if (s.IsStopped || looks > MaxLooks)
                return null;
            if (used is not ulong taken)
                return at;
            if (isDown && taken < size)
                return null;
            at = isDown ? (taken - size) / step * step : Up(taken + PageCache.PageSize, step);
        }
        return null;
    }

    private static ulong? FirstThere(Session s, IReadOnlyList<ulong> pages, ref int looks)
    {
        s.Reader.Walk(pages.Select(p => new Extent(p, p + PageCache.PageSize)));
        foreach (ulong page in pages)
        {
            if (s.IsStopped || ++looks > MaxLooks)
                return null;
            if (s.Reader.Read(page, out byte _))
                return page;
        }
        return null;
    }

    private static ulong[] PagesOf(ulong start, ulong size) =>
        Enumerable.Range(0, (int)(size / PageCache.PageSize)).Select(i => start + (ulong)i * PageCache.PageSize).ToArray();

    private static ulong Up(ulong address, ulong step) => (address + step - 1) / step * step;

    private static ulong WholePages(JsonElement args, string name)
    {
        int bytes = Args.Number(args, name, PageCache.PageSize);
        return bytes > 0 && bytes % PageCache.PageSize == 0 ? (ulong)bytes : throw new OpException("bad_arg", $"'{name}' has to be whole pages");
    }

    private static Extent[] Ranges(JsonElement args, string name) => Args.List(args, name).Select(r =>
        r.ValueKind == JsonValueKind.Array && r.GetArrayLength() == 2
            && new Extent(Args.Address(r[0], name), Args.Address(r[1], name)) is { } range
            && range.Start <= range.End && range.End <= 1UL << 48
            && (range.Start | range.End) % PageCache.PageSize == 0
            ? range : throw new OpException("bad_arg", $"'{name}' has to be a list of ranges of whole pages")).ToArray();
}
