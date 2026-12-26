using System;
using System.Collections.Generic;
using System.Linq;
using System.Runtime.InteropServices;

namespace Pry.ClrHost;

/// <summary>A module of the target. The name has no folder.</summary>
internal readonly record struct TargetModule(ulong Base, string Name);

/// <summary>A thread of the target; without registers when it could not be stopped for a moment.</summary>
internal readonly record struct TargetThread(uint Id, ulong Teb, byte[]? Context);

/// <summary>
/// A running process, read through pry. Every read costs a trip over the network, so neighbouring pages come
/// along: the 64 KiB around a single read, and up to 4 MiB ahead of a walk.
/// </summary>
internal sealed class RemoteReader(IMemorySource source, Architecture architecture, int processId) : TargetReader, IWastesMemory
{
    private const int Block = 0x10000;

    private static readonly int s_cachedPages = (Environment.Is64BitProcess ? 512 : 256) * (0x100000 / PageCache.PageSize);

    private readonly PageCache _cache = new(s_cachedPages);
    private readonly List<Chunk> _wanted = new(Frames.MaxChunks);
    private readonly ArraySegment<byte>[] _got = new ArraySegment<byte>[Frames.MaxChunks];
    private TargetModule[] _modules = [];
    private Dictionary<uint, TargetThread> _threads = new();

    public WastedMemory Wasted { get; init; } = new();

    public override string DisplayName => $"pid {ProcessId}";

    public override Architecture Architecture => architecture;

    public override int ProcessId => processId;

    /// <summary>Forgets the memory, and takes the modules and threads as they are now.</summary>
    public void Refresh(IEnumerable<TargetModule> modules, IEnumerable<TargetThread> threads)
    {
        _cache.Clear();
        ForgetThreads();
        _modules = modules.ToArray();
        _threads = new Dictionary<uint, TargetThread>();
        foreach (TargetThread thread in threads)
            _threads[thread.Id] = thread;
    }

    public override IEnumerable<uint> EnumerateOSThreadIds() => _threads.Keys;

    protected override ulong FindTeb(uint osThreadId) =>
        _threads.TryGetValue(osThreadId, out TargetThread thread) ? thread.Teb : 0;

    protected override IEnumerable<TargetModule> ListModules() => _modules;

    protected override bool TryGetContext(uint threadId, Span<byte> context)
    {
        if (!_threads.TryGetValue(threadId, out TargetThread thread) || thread.Context is not byte[] registers)
            return false;
        context.Clear();
        registers.AsSpan(0, Math.Min(registers.Length, context.Length)).CopyTo(context);
        return true;
    }

    protected override void Prefetch(IEnumerable<Extent> extents)
    {
        foreach (Extent extent in extents)
        {
            foreach (Chunk chunk in InBlocks(PageCache.PageOf(extent.Start), extent.End))
            {
                if (!CanExist(chunk.Address) || _cache.Has(chunk.Address))
                    continue;
                _wanted.Add(chunk);
                if (_wanted.Count == Frames.MaxChunks)
                    Fetch();
            }
        }
        Fetch();
    }

    protected override int ReadPrefix(ulong address, Span<byte> buffer)
    {
        int done = 0;
        while (done < buffer.Length)
        {
            ulong at = address + (uint)done;
            ulong page = PageCache.PageOf(at);
            if (at < address || !CanExist(at))
                break;
            if (!_cache.TryGet(page, out ArraySegment<byte> bytes))
            {
                Load(page, address + (uint)buffer.Length);
                if (Stop != StopReason.None)
                    return 0;
                if (!_cache.TryGet(page, out bytes))
                    break;
            }
            int skip = (int)(at - page);
            int count = Math.Min(bytes.Count - skip, buffer.Length - done);
            if (count <= 0)
                break;
            bytes.AsSpan(skip, count).CopyTo(buffer[done..]);
            done += count;
        }
        if (!Wasted.Allows(buffer.Length, done))
            Stop = StopReason.HelperMemory;
        return done;
    }

    private static IEnumerable<Chunk> InBlocks(ulong start, ulong end)
    {
        for (ulong at = start; at < end; at += Block)
            yield return new Chunk(at, (int)Math.Min(Block, end - at));
    }

    /// <summary>Fetches the page, and what is likely to be wanted next.</summary>
    private void Load(ulong page, ulong end)
    {
        int i = FindWalked(page);
        if (i >= 0)
        {
            LoadAhead(page, i);
        }
        else
        {
            LoadAround(page, end);
        }
        Fetch();
    }

    /// <summary>What a walk reads from this page on, in this range and the next ones.</summary>
    private void LoadAhead(ulong page, int extent)
    {
        for (ulong at = page; ; at = Walked[extent].Start)
        {
            foreach (Chunk chunk in InBlocks(at, Walked[extent].End))
            {
                if (_wanted.Count == Frames.MaxChunks)
                    return;
                if (!_cache.Has(chunk.Address))
                    _wanted.Add(chunk);
            }
            if (++extent == Walked.Length)
                return;
        }
    }

    private void LoadAround(ulong page, ulong end)
    {
        ulong at = page;
        while (at < end && _wanted.Count < Frames.MaxChunks && CanExist(at) && !_cache.Has(at))
        {
            ulong stop = at + PageCache.PageSize;
            while (stop < end && stop - at < Block && !_cache.Has(stop))
                stop += PageCache.PageSize;
            _wanted.Add(new Chunk(at, (int)(stop - at)));
            at = stop;
        }

        // The rest of the 64 KiB block, page by page: the answer to a chunk ends at the first refused page,
        // and a read that nobody asked for must not hide the pages behind it.
        ulong first = page & ~(ulong)(Block - 1), last = ((at - 1) | (Block - 1)) + 1;
        for (ulong near = at; near < last; near += PageCache.PageSize)
            AddNear(near);
        for (ulong near = first; near < page; near += PageCache.PageSize)
            AddNear(near);
    }

    private void AddNear(ulong page)
    {
        if (_wanted.Count < Frames.MaxChunks && CanExist(page) && !_cache.Has(page))
            _wanted.Add(new Chunk(page, PageCache.PageSize));
    }

    private void Fetch()
    {
        if (_wanted.Count == 0)
            return;
        ReadOnlySpan<Chunk> wanted = CollectionsMarshal.AsSpan(_wanted);
        if (Stop == StopReason.None)
            Stop = source.Read(wanted, _got);
        if (Stop == StopReason.None)
        {
            for (int i = 0; i < wanted.Length; i++)
                _cache.Put(wanted[i], _got[i]);
        }
        Array.Clear(_got);
        _wanted.Clear();
    }
}
