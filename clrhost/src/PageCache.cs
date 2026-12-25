using System;
using System.Collections.Generic;

namespace Pry.ClrHost;

/// <summary>
/// Pages of the target. A page may be shorter than 4 KiB: the target refused the rest of it, or all of it.
/// Pages share the buffers they arrived in. When the cache is full the oldest ones go.
/// </summary>
internal sealed class PageCache(int capacity)
{
    public const int PageSize = 0x1000;

    private readonly Dictionary<ulong, ArraySegment<byte>> _pages = new();
    private readonly Queue<ulong> _age = new();

    public int Count => _pages.Count;

    public static ulong PageOf(ulong address) => address & ~(ulong)(PageSize - 1);

    public bool Has(ulong page) => _pages.ContainsKey(page);

    public bool TryGet(ulong page, out ArraySegment<byte> bytes) => _pages.TryGetValue(page, out bytes);

    /// <summary>
    /// Keeps the prefix that the target gave of a chunk. The page where it ends is known to be refused
    /// from there on; nothing is known about the pages after that one.
    /// </summary>
    public void Put(Chunk chunk, ArraySegment<byte> got)
    {
        if (got.Array is null)
            got = ArraySegment<byte>.Empty;
        for (int at = 0; at < chunk.Size && at <= got.Count; at += PageSize)
            Put(chunk.Address + (uint)at, got.Slice(at, Math.Min(PageSize, got.Count - at)));
    }

    public void Clear()
    {
        _pages.Clear();
        _age.Clear();
    }

    private void Put(ulong page, ArraySegment<byte> bytes)
    {
        if (!_pages.TryAdd(page, bytes))
            return;                     // the first look counts, so that one call sees one state
        _age.Enqueue(page);
        while (_pages.Count > capacity)
            _pages.Remove(_age.Dequeue());
    }
}
