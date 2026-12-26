using System;
using System.Collections.Generic;
using System.Linq;
using System.Threading;
using Xunit;

namespace Pry.ClrHost.Tests;

public class ReaderTests
{
    private const ulong Base = 0x100000;

    private static byte[] Pattern(int length) => Enumerable.Range(0, length).Select(i => (byte)(i * 7 + i / 256)).ToArray();

    [Fact]
    public void A_read_across_a_page_border_is_whole()
    {
        byte[] bytes = Pattern(0x3000);
        RemoteReader reader = Readers.Open(new FakeMemory().Put(Base, bytes));
        byte[] got = new byte[0x1800];

        Assert.Equal(got.Length, reader.Read(Base + 0xC00, got));
        Assert.Equal(bytes[0xC00..0x2400], got);
        Assert.False(reader.Incomplete);
    }

    [Fact]
    public void A_refused_page_ends_the_read_and_is_one_hole()
    {
        byte[] bytes = Pattern(0x1000);
        RemoteReader reader = Readers.Open(new FakeMemory().Put(Base, bytes).Put(Base + 0x2000, bytes));
        byte[] got = new byte[0x3000];

        Assert.Equal(0x1000, reader.Read(Base, got));
        Assert.Equal(bytes, got[..0x1000]);
        Assert.Equal(1, reader.Holes);
        Assert.False(reader.Read(Base + 0x1008, out ulong value));
        Assert.Equal(0u, value);
        Assert.Equal(1, reader.Holes);                 // the same page
        Assert.Equal(StopReason.None, reader.Stop);
        Assert.True(reader.Read(Base + 0x2000, out value));       // it hides nothing behind it
        Assert.True(reader.Incomplete);
    }

    /// <summary>
    /// ClrMD asks for the thread block, and when there is none it takes the one that the runtime has noted. For a
    /// thread that was never started that is whatever was in this memory before.
    /// </summary>
    [Fact]
    public void A_thread_without_an_id_has_no_stack_and_that_is_no_gap()
    {
        RemoteReader reader = Readers.Open(new FakeMemory());
        uint pointer = (uint)reader.PointerSize;

        ulong block = reader.GetThreadTeb(0);

        Assert.NotEqual(0u, block);
        Assert.Equal((0u, 0u), (reader.ReadPointer(block + pointer), reader.ReadPointer(block + 2 * pointer)));
        Assert.Equal((0, false), (reader.Holes, reader.HasEnded(0)));
        reader.ReadPointer(Base + pointer);
        Assert.Equal(1, reader.Holes);              // only those two
    }

    [Fact]
    public void A_short_page_is_served_as_far_as_it_goes()
    {
        FakeMemory memory = new FakeMemory().Put(Base, Pattern(0x1000));
        memory.Cut(Base, 0x100);
        RemoteReader reader = Readers.Open(memory);

        Assert.Equal(0x10, reader.Read(Base + 0xF0, new byte[0x20]));
        Assert.Equal(1, reader.Holes);
        Assert.False(reader.Read(Base + 0xFC, out ulong _));
        Assert.True(reader.Read(Base + 0xF8, out ulong _));
    }

    [Theory]
    [InlineData((byte)StopReason.ReadBudget)]
    [InlineData((byte)StopReason.Timeout)]
    [InlineData((byte)StopReason.Channel)]
    [InlineData((byte)StopReason.Cancelled)]
    public void A_stop_in_a_long_read_gives_nothing_and_lasts(byte reason)
    {
        // longer than one READ may be
        var memory = new FakeMemory { StopAt = 1, StopWith = (StopReason)reason };
        memory.Put(Base, new byte[0x600000]);
        RemoteReader reader = Readers.Open(memory);

        Assert.Equal(0, reader.Read(Base, new byte[0x600000]));
        Assert.Equal((StopReason)reason, reader.Stop);
        Assert.False(reader.Read(Base, out ulong _));             // although that part has arrived
        Assert.Equal(2, memory.Reads.Count);
        Assert.Equal(0, reader.Holes);                            // it was not refused, only not read

        memory.StopAt = int.MaxValue;
        reader.Begin(CancellationToken.None);
        Assert.True(reader.Read(Base + 0x5FFFF8, out ulong _));
        Assert.Equal(StopReason.None, reader.Stop);
    }

    [Fact]
    public void A_cancelled_call_reads_nothing()
    {
        var memory = new FakeMemory();
        RemoteReader reader = Readers.Open(memory.Put(Base, new byte[8]));
        reader.Begin(new CancellationToken(canceled: true));

        Assert.False(reader.Read(Base, out ulong _));
        Assert.Equal(StopReason.Cancelled, reader.Stop);
        Assert.Empty(memory.Reads);
    }

    private sealed class Broken : IMemorySource
    {
        public StopReason Read(ReadOnlySpan<Chunk> wanted, Span<ArraySegment<byte>> got) => throw new InvalidOperationException("no");
    }

    [Fact]
    public void No_exception_leaves_a_read()
    {
        RemoteReader reader = Readers.Open(new Broken());

        Assert.Equal(0, reader.Read(Base, new byte[8]));
        Assert.True(reader.Incomplete);
    }

    [Theory]
    [InlineData(0UL)]
    [InlineData(0xFFFFUL)]
    [InlineData(0x7FFF_FFFF_FFF0UL)]
    [InlineData(0xFFFF_8000_0000_0000UL)]
    [InlineData(0xFFFF_FFFF_FFFF_FFFFUL)]     // -1 for a 32-bit target, too
    public void An_address_that_no_process_has_is_refused_without_asking(ulong address)
    {
        var memory = new FakeMemory();
        RemoteReader reader = Readers.Open(memory);

        Assert.Equal(0, reader.Read(address, new byte[0x20]));
        Assert.Empty(memory.Reads);
        Assert.Equal(1, reader.Holes);
    }

    [Fact]
    public void Only_the_step_with_the_decoy_may_read_it()
    {
        RemoteReader reader = Readers.Open(new FakeMemory());

        reader.WithDecoy(nuint.MaxValue, () => reader.Read(nuint.MaxValue, new byte[4]));
        Assert.Equal(0, reader.Holes);
        reader.Read(nuint.MaxValue, new byte[4]);
        reader.WithDecoy(nuint.MaxValue, () => reader.Read(nuint.MaxValue, new byte[4]));
        Assert.Equal(1, reader.Holes);
    }

    [Fact]
    public void A_single_read_brings_its_surroundings_and_does_not_count_what_is_missing_there()
    {
        FakeMemory memory = new FakeMemory().Put(Base + 0x3000, new byte[0x1000]).Put(Base + 0xF000, new byte[0x1000]);
        RemoteReader reader = Readers.Open(memory);

        Assert.True(reader.Read(Base + 0x3000, out ulong _));
        Assert.True(reader.Read(Base + 0xF000, out ulong _));
        Assert.Single(memory.Reads);
        Assert.Equal(0, reader.Holes);
        Assert.False(reader.Read(Base + 0x4000, out ulong _));    // now somebody needs it
        Assert.Equal(1, reader.Holes);
    }

    [Fact]
    public void A_walk_comes_in_large_pieces_and_stays_in_its_ranges()
    {
        FakeMemory memory = new FakeMemory().Put(Base, new byte[0x480000]).Put(0x900000, new byte[0x2000]);
        RemoteReader reader = Readers.Open(memory);
        reader.Walk([new Extent(0x900010, 0x901F00), new Extent(Base, Base + 0x480000)]);

        for (ulong at = Base; at < Base + 0x480000; at += 0x1000)
            Assert.True(reader.Read(at, out ulong _));
        Assert.True(reader.Read(0x901000, out ulong _));

        Assert.Equal(2, memory.Reads.Count);
        Assert.All(memory.Reads, r => Assert.InRange(r.Sum(c => c.Size), 1, Frames.MaxRead));
        Assert.All(memory.Reads.SelectMany(r => r), c => Assert.True(
            c.Address + (uint)c.Size is <= Base + 0x480000 or 0x902000));
    }

    [Fact]
    public void A_look_on_trial_leaves_nothing_behind_when_it_fails()
    {
        RemoteReader reader = Readers.Open(new FakeMemory());
        reader.Read(0x1000, new byte[8]);
        reader.Miss(Gap.Gc);

        Assert.False(reader.Trial(() =>
        {
            reader.Read(0x1000, new byte[8]);
            reader.Read(0x5000, new byte[8]);
            reader.Miss();
            Assert.True(reader.Trial(() => reader.Read(0x9000, new byte[8]) == 0));
            Assert.Equal(6, reader.Failures);
            return false;
        }));
        Assert.Equal((2, 2L), (reader.Holes, reader.Failures));

        Assert.True(reader.Trial(() => reader.Read(0x5000, new byte[8]) == 0));
        Assert.Equal([new("refused", 2), new("gc", 1)], reader.Gaps);
        Assert.Throws<InvalidOperationException>(() => reader.Trial(() => throw new InvalidOperationException()));
    }

    /// <summary>ClrMD does not ask a second time, so either the page tells it in later calls, or the session has to.</summary>
    [Fact]
    public void Missing_metadata_is_counted_with_or_without_a_refused_read()
    {
        RemoteReader reader = Readers.Open(new FakeMemory());
        reader.Trial(() => reader.Read(0x5000, new byte[8]) != 0);          // forgotten, so it explains nothing
        Assert.False(reader.MissMetadata());
        Assert.Equal([new("metadata", 1)], reader.Gaps);

        reader.Begin(default);
        reader.Read(0x5000, new byte[8]);
        Assert.True(reader.MissMetadata());
        reader.Read(0x9000, new byte[8]);
        Assert.Equal([new("refused", 1), new("metadata", 1)], reader.Gaps);

        reader.Begin(default);
        Assert.Empty(reader.Gaps);
        reader.Read(0x5000, new byte[8]);
        Assert.Equal([new("metadata", 1)], reader.Gaps);
    }

    /// <summary>As much may be missing as before and still be something else, which another call may well give.</summary>
    [Fact]
    public void What_is_missing_of_the_metadata_can_be_compared()
    {
        var known = new HashSet<string>();
        string New(string? lost) => lost is not null && known.Add(lost) ? lost : throw new InvalidOperationException($"not new: {lost}");
        string? After(params Action<TargetReader>[] steps)
        {
            RemoteReader reader = Readers.Open(new FakeMemory());
            Array.ForEach(steps, step => step(reader));
            return reader.Lost;
        }

        static void Page(TargetReader reader, ulong address) { reader.Read(address, new byte[8]); reader.MissMetadata(); }

        string one = New(After(r => Page(r, 0x5000)));
        Assert.Equal(one, After(r => Page(r, 0x5000), r => Page(r, 0x5008)));                   // the same page
        Assert.Equal(one, After(r => Page(r, 0x5000), r => r.Read(0x9000, new byte[8])));       // the other one is no metadata
        New(After(r => Page(r, 0x6000)));
        string two = New(After(r => Page(r, 0x5000), r => Page(r, 0x6000)));
        Assert.Equal(two, After(r => Page(r, 0x6000), r => Page(r, 0x5000)));
        string module = New(After(r => r.Miss(Gap.Metadata, 0x5000)));                          // a module and not a page
        Assert.Equal(module, After(r => r.Miss(Gap.Metadata, 0x5000), r => r.Miss(Gap.Metadata, 0x5000), r => r.Miss()));
        New(After(r => r.Miss(Gap.Metadata, 0x6000)));
        New(After(r => Page(r, 0x5000), r => r.Miss(Gap.Metadata, 0x5000)));

        // what a look on trial has missed does not count, and what was missing before it does
        Assert.Equal(module, After(r => r.Miss(Gap.Metadata, 0x5000), r => r.Trial(() =>
        {
            Page(r, 0x7000);
            r.Miss(Gap.Metadata, 0x6000);
            r.Miss(Gap.Metadata);
            return false;
        })));

        // nothing to compare: nothing is missing, or nobody says what
        Assert.Null(After());
        Assert.Null(After(r => r.Miss(), r => r.Read(0x9000, new byte[8])));
        Assert.Null(After(r => Page(r, 0x5000), r => r.Miss(Gap.Metadata)));
        Assert.Null(After(r => Page(r, 0x5000), r => r.Begin(default)));
        Assert.Null(After(r => r.Miss(Gap.Metadata), r => r.Begin(default)));
        Assert.Equal(module, After(r => r.Miss(Gap.Metadata), r => r.Begin(default), r => r.Miss(Gap.Metadata, 0x5000)));
    }

    /// <summary>After that nothing was refused, only not asked for.</summary>
    [Fact]
    public void What_is_missing_after_a_stop_is_a_failure_but_no_gap()
    {
        RemoteReader reader = Readers.Open(new FakeMemory { StopAt = 0 });
        reader.Read(0x10_0000, new byte[8]);
        long failures = reader.Failures;
        reader.Miss();
        reader.Miss(Gap.Metadata);

        Assert.Equal((StopReason.ReadBudget, 0, failures + 2), (reader.Stop, reader.Holes, reader.Failures));
        Assert.Empty(reader.Gaps);
    }

    [Fact]
    public void A_refresh_forgets_the_memory()
    {
        FakeMemory memory = new FakeMemory().Put(Base, [1]);
        RemoteReader reader = Readers.Open(memory);
        Assert.Equal(1, reader.Read<byte>(Base));
        memory.Put(Base, [2]);
        Assert.Equal(1, reader.Read<byte>(Base));

        reader.Refresh([], []);

        Assert.Equal(2, reader.Read<byte>(Base));
    }

    [Fact]
    public void Missing_registers_are_a_hole()
    {
        RemoteReader reader = Readers.Open(new FakeMemory());
        reader.Refresh([], [new TargetThread(7, 0, null)]);

        Assert.False(reader.GetThreadContext(7, 0, new byte[16]));
        Assert.Equal(1, reader.Holes);
    }

    [Fact]
    public void The_cache_stays_within_its_size()
    {
        var cache = new PageCache(4);
        cache.Put(new Chunk(0x10000, 0x6000), new byte[0x5800]);

        Assert.Equal(4, cache.Count);
        Assert.False(cache.Has(0x10000));
        Assert.True(cache.TryGet(0x15000, out ArraySegment<byte> last));
        Assert.Equal(0x800, last.Count);
    }

    [Fact]
    public void Nothing_is_known_about_the_pages_behind_a_refused_one()
    {
        var cache = new PageCache(10);
        cache.Put(new Chunk(0x10000, 0x4000), new byte[0x1000]);

        Assert.True(cache.TryGet(0x11000, out ArraySegment<byte> refused));
        Assert.Equal(0, refused.Count);
        Assert.False(cache.Has(0x12000));
    }
}
