using System;
using System.Threading;
using Xunit;

namespace Pry.ClrHost.Tests;

/// <summary>
/// The debugging DLL of .NET Framework takes memory for a whole block of metadata before it finds out that a page of it
/// is missing, and keeps it. Without a bound that used up 39 GB of a PC. Here nobody takes any: it is only said to be gone.
/// </summary>
public sealed class WastedMemoryTests
{
    private const int Size = 3 << 20;

    /// <summary>The number of reads that fail until the call has to end, when each costs so much; 0 when it goes on.</summary>
    private static int ReadsUntilTheEnd(WastedMemory wasted, Action read)
    {
        for (int i = 1; i <= 4000; i++)
        {
            read();
            if (!wasted.Allows(Size, Size - 1))
                return i;
        }
        return 0;
    }

    [Fact]
    public void A_call_ends_before_all_memory_is_gone()
    {
        long memory = 5L << 30;                 // what the process had before does not count
        var wasted = new WastedMemory { Measure = () => memory };
        for (int round = 0; round < 2; round++)
        {
            int reads = ReadsUntilTheEnd(wasted, () => memory += Size);
            Assert.InRange(reads * (long)Size, new WastedMemory().Most, new WastedMemory().Most + (100 << 20));
            Assert.False(wasted.Allows(Size, 0) && ReadsUntilTheEnd(wasted, () => memory += Size) == 0, "it stays that way");
            wasted.Forget();                    // the next call begins with a flush
            Assert.Equal(0, wasted.Bytes);
        }
    }

    [Fact]
    public void Reads_that_cost_no_memory_go_on() =>
        Assert.Equal(0, ReadsUntilTheEnd(new WastedMemory { Measure = () => 1 << 20 }, () => { }));

    [Fact]
    public void Only_large_reads_that_fail_are_looked_at()
    {
        var wasted = new WastedMemory { Measure = () => throw new InvalidOperationException("nobody has to look") };
        for (int i = 0; i < 1000; i++)
            Assert.True(wasted.Allows(Size, Size) && wasted.Allows(8, 0) && wasted.Allows(0x1000, 0xFFF));
        Assert.Equal(0, wasted.Bytes);
    }

    [Fact]
    public void The_reader_says_why_the_call_ended()
    {
        const ulong Start = 0x10000000;
        long memory = 0;
        var reader = new RemoteReader(new FakeMemory().Put(Start, new byte[Size - 0x1000]),
            System.Runtime.InteropServices.RuntimeInformation.ProcessArchitecture, 1) { Wasted = new WastedMemory { Measure = () => memory } };
        reader.Refresh([], []);
        reader.Begin(CancellationToken.None);
        byte[] buffer = new byte[Size];
        for (int i = 0; i < 1000 && reader.Stop == StopReason.None; i++)
        {
            reader.Read(Start, buffer);
            memory += Size;
        }
        Assert.Equal(StopReason.HelperMemory, reader.Stop);
        Assert.Equal(0, reader.Read(Start, new byte[8]));
        reader.Wasted.Forget();
        reader.Begin(CancellationToken.None);
        Assert.Equal(8, reader.Read(Start, new byte[8]));
    }

    /// <summary>The measure itself: 64 MB more are 64 MB more.</summary>
    [Fact]
    public unsafe void The_memory_of_this_process_is_measured()
    {
        long before = new WastedMemory().Measure();
        nint more = System.Runtime.InteropServices.Marshal.AllocHGlobal(64 << 20);
        long after = new WastedMemory().Measure();
        System.Runtime.InteropServices.Marshal.FreeHGlobal(more);
        Assert.True(before > 1 << 20 && after - before > 32 << 20, $"{before} -> {after}");
    }
}
