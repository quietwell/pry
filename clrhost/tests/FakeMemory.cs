using System;
using System.Collections.Generic;
using System.Linq;
using System.Threading;

namespace Pry.ClrHost.Tests;

/// <summary>Memory that a test makes up, page by page. What is not there is refused.</summary>
internal sealed class FakeMemory : IMemorySource
{
    private readonly Dictionary<ulong, byte[]> _pages = new();

    /// <summary>Every READ that was asked for.</summary>
    public List<Chunk[]> Reads { get; } = [];

    /// <summary>From this READ on, counted from 0, nothing is served.</summary>
    public int StopAt { get; set; } = int.MaxValue;

    public StopReason StopWith { get; set; } = StopReason.ReadBudget;

    /// <summary>Puts bytes there; the rest of a page that is new is zero.</summary>
    public FakeMemory Put(ulong address, ReadOnlySpan<byte> bytes)
    {
        for (int i = 0; i < bytes.Length; i++)
        {
            ulong page = PageCache.PageOf(address + (uint)i);
            if (!_pages.TryGetValue(page, out byte[]? content))
                _pages[page] = content = new byte[PageCache.PageSize];
            content[address + (uint)i - page] = bytes[i];
        }
        return this;
    }

    /// <summary>Makes the target refuse the rest of a page.</summary>
    public void Cut(ulong page, int length) => _pages[page] = _pages[page][..length];

    public StopReason Read(ReadOnlySpan<Chunk> wanted, Span<ArraySegment<byte>> got)
    {
        Reads.Add(wanted.ToArray());
        if (Reads.Count > StopAt)
            return StopWith;
        for (int i = 0; i < wanted.Length; i++)
        {
            var bytes = new List<byte>();
            for (int at = 0; at < wanted[i].Size; at += PageCache.PageSize)
            {
                if (!_pages.TryGetValue(wanted[i].Address + (uint)at, out byte[]? page))
                    break;
                bytes.AddRange(page.Take(wanted[i].Size - at));
                if (page.Length < PageCache.PageSize)
                    break;
            }
            got[i] = bytes.ToArray();
        }
        return StopReason.None;
    }
}

internal static class Readers
{
    public static RemoteReader Open(IMemorySource source, params TargetModule[] modules)
    {
        var reader = new RemoteReader(source, System.Runtime.InteropServices.RuntimeInformation.ProcessArchitecture, 1);
        reader.Refresh(modules, []);
        reader.Begin(CancellationToken.None);
        return reader;
    }
}
